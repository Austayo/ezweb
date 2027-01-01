/* The reverse proxy (<ez/proxy.h>): passes requests no route matches to an app behind this one.
 *
 * Nothing here waits. Each request has an exchange, driven from the worker's loop by the connection
 * to the app; the request is deferred until the app's headers are there, and its body then goes out
 * as a stream. When the visitor can't keep up, reading from the app stops until they can.
 *
 * The request is written anew from its parts, never copied as bytes, and the answer is read by a
 * strict parser (http_response.c), so that the app and ezweb can't disagree about where one ends.
 *
 * A WebSocket is an exchange too, until the app has agreed to it. From then on the two connections are a
 * tunnel: bytes, passed on as they are, with each side read only as fast as the other one takes it.
 *
 * Connections to the app are kept for the next request. Each may have been closed by the app at the
 * very moment it's used again, so only requests that are safe to send twice use one of those: a form
 * that's posted always gets a new connection, and is never sent again. */
#include "ez_internal.h"

#include "ez/proxy.h"
#include "ez/security.h"

#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <unistd.h>

#define MAX_ADDRS    8
#define MAX_IDLE     32          /* connections kept for later, per worker and app */
#define IDLE_MS      15000       /* and for how long */
#define MAX_HEAD     (64 * 1024) /* the app's status line and headers */
#define READ_SIZE    (32 * 1024)
#define READS        4           /* per event, so that others get a turn */
#define RESOLVE_MS   1000        /* looks the app's name up again at most this often */
#define ENOUGH       (64 * 1024) /* waiting for a WebSocket's visitor: no more from the app until it's gone */

typedef struct idle {
    int fd;
    ez_watch *watch;
    uint64_t until;
    struct idle *next;
    struct ez_proxy_mount *m;
} idle;

struct ez_proxy_mount {
    struct ez_proxy_mount *next;
    char *prefix;
    size_t depth;    /* segments in prefix */
    char *host, *port; /* NULL for a Unix socket */
    char *path;      /* of the Unix socket */
    char *authority; /* for the Host header, when the request has none */
    char *user_header;
    uint64_t connect_timeout, timeout;
    /* From here on, each worker's own. */
    struct {
        struct sockaddr_storage sa;
        socklen_t len;
    } addrs[MAX_ADDRS];
    size_t naddrs;
    uint64_t resolved_at;
    bool stale; /* the last connection failed: look the name up again */
    idle *idle;
    size_t nidle;
};

typedef struct exchange {
    ez_proxy_mount *m;
    ez_req *req;
    ez_res *res;
    ez_defer *defer; /* until the start of the app's answer is there, or it's clear it won't be */
    ez_stream *out;  /* its body, until the visitor has it all or has gone */
    int fd;
    ez_watch *watch;
    size_t addr;       /* the address being tried */
    bool connecting;
    bool reused;       /* the connection has served a request before */
    bool over;         /* nothing more to do with the app */
    bool sent;         /* all of the request has gone */
    bool send_failed;  /* or can't: the app may still have answered */
    bool paused;       /* the visitor has enough for now */
    bool live;         /* a text/event-stream: may be quiet for long */
    ez_buf head;       /* the request line and headers */
    size_t head_off, body_off;
    ez_response_parser rp;
    uint64_t deadline; /* 0: none */
    bool websocket;    /* the visitor asks for one */
    char accept[EZ_WS_ACCEPT_LEN]; /* and this is how the app agrees */
    struct exchange *prev, *next;
} exchange;

/* A WebSocket through to the app, once it has agreed. */
typedef struct tunnel {
    ez_proxy_mount *m;
    ez_ws *ws; /* the visitor's side */
    int fd;    /* the app's */
    ez_watch *watch;
    bool paused; /* the visitor has enough for now */
    bool full;   /* so has the app */
    bool deaf;   /* the app takes no more; it may still have said something */
    uint64_t deadline; /* for the app to take some, when it's full; 0: none */
    struct tunnel *prev, *next;
} tunnel;

static exchange *exchanges; /* this worker's, for the timeouts */
static tunnel *tunnels;

/* The same name, where dashes and underscores are too: what CGI, WSGI, PHP and the like make of header
 * names can't tell them apart. Compares the first n characters. */
static bool same_header(ez_str a, const char *b, size_t n)
{
    if (a.len < n)
        return false;
    for (size_t i = 0; i < n; i++) {
        char x = a.ptr[i] == '_' ? '-' : a.ptr[i], y = b[i] == '_' ? '-' : b[i];
        x = x >= 'A' && x <= 'Z' ? (char)(x + 32) : x;
        y = y >= 'A' && y <= 'Z' ? (char)(y + 32) : y;
        if (x != y)
            return false;
    }
    return true;
}

/* ---- Setting up ---- */

static bool is_port(const char *s)
{
    size_t n = strspn(s, "0123456789");
    return n > 0 && n <= 5 && !s[n] && atoi(s) >= 1 && atoi(s) <= 65535;
}

static const char *read_target(ez_proxy_mount *m, const char *target)
{
    if (strncmp(target, "unix:", 5) == 0) {
        struct sockaddr_un sa;
        if (target[5] != '/' || strlen(target + 5) >= sizeof sa.sun_path)
            return "after unix: comes the full path of a socket, up to 107 characters";
        m->path = strdup(target + 5);
        m->authority = strdup("localhost");
        return m->path && m->authority ? NULL : "out of memory";
    }
    if (strncmp(target, "https://", 8) == 0)
        return "https:// isn't supported: keep the app on this machine or a private network, and use http://";
    if (strncmp(target, "http://", 7) != 0)
        return "the app's address should start with http:// or unix:";
    const char *h = target + 7, *end = h + strcspn(h, "/");
    if (*end && end[1])
        return "the app's address can't have a path: requests keep their own";
    m->authority = strndup(h, (size_t)(end - h));
    if (!m->authority)
        return "out of memory";
    const char *host_end, *port = NULL;
    if (*h == '[') {
        host_end = memchr(h, ']', (size_t)(end - h));
        if (!host_end || (host_end + 1 < end && host_end[1] != ':'))
            return "the [address] isn't complete";
        h++;
        if (host_end + 1 < end)
            port = host_end + 2;
    } else {
        const char *colon = memchr(h, ':', (size_t)(end - h));
        host_end = colon ? colon : end;
        if (colon)
            port = colon + 1;
    }
    m->host = strndup(h, (size_t)(host_end - h));
    m->port = port ? strndup(port, (size_t)(end - port)) : strdup("80");
    if (!m->host || !m->port)
        return "out of memory";
    if (!*m->host || strspn(m->authority, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_:[]") !=
                         strlen(m->authority))
        return "the app's address has no host, or something in it that isn't one";
    return is_port(m->port) ? NULL : "the port should be a number from 1 to 65535";
}

static void free_mount(ez_proxy_mount *m)
{
    free(m->prefix);
    free(m->host);
    free(m->port);
    free(m->path);
    free(m->authority);
    free(m->user_header);
    free(m);
}

void ez_proxy_free(ez_app *app)
{
    while (app->proxies) {
        ez_proxy_mount *m = app->proxies;
        app->proxies = m->next;
        while (m->idle) { /* (only in a worker) */
            idle *i = m->idle;
            m->idle = i->next;
            close(i->fd);
            free(i);
        }
        free_mount(m);
    }
}

int ez_proxy(ez_app *app, const char *prefix, const char *target, const ez_proxy_opts *opts)
{
    static const ez_proxy_opts defaults = { 0 };
    if (!opts)
        opts = &defaults;
    if (!app || ez_in_worker() || !prefix || prefix[0] != '/' || !target)
        return -1;
    size_t n = 0;
    for (const ez_proxy_mount *o = app->proxies; o; o = o->next)
        n++;
    ez_proxy_mount *m = n < EZ_MAX_MOUNTS ? calloc(1, sizeof *m) : NULL;
    if (!m) {
        ez_log(EZ_LOG_ERROR, "ez_proxy: %s", n < EZ_MAX_MOUNTS ? "out of memory" : "at most 16");
        return -1;
    }
    const char *why = read_target(m, target);
    ez_str user = { opts->user_header, opts->user_header ? strlen(opts->user_header) : 0 };
    if (!why && user.ptr &&
        (!ez_is_token(user.ptr, user.len) || ez_proxy_drops_header(user, NULL) == 2 ||
         (user.len == 15 && (same_header(user, "x-forwarded-for", 15))) ||
         (user.len == 17 && same_header(user, "x-forwarded-proto", 17)) ||
         (user.len == 16 && same_header(user, "x-forwarded-host", 16))))
        why = "user_header isn't a header name, or is one ezweb needs for something else";
    if (!why && (opts->connect_timeout_ms < 0 || opts->timeout_ms < 0))
        why = "a timeout can't be negative";
    m->prefix = strdup(prefix);
    m->user_header = opts->user_header ? strdup(opts->user_header) : NULL;
    if (!why && (!m->prefix || (opts->user_header && !m->user_header)))
        why = "out of memory";
    if (why) {
        ez_log(EZ_LOG_ERROR, "ez_proxy(\"%s\", \"%s\"): %s", prefix, target, why);
        free_mount(m);
        return -1;
    }
    for (const char *p = prefix; *p; p++)
        m->depth += *p == '/' && p[1] && p[1] != '/';
    m->connect_timeout = opts->connect_timeout_ms ? (uint64_t)opts->connect_timeout_ms : 5000;
    m->timeout = opts->timeout_ms ? (uint64_t)opts->timeout_ms : 60000;
    m->next = app->proxies;
    app->proxies = m;
    return 0;
}

ez_proxy_mount *ez_proxy_match(const ez_app *app, const ez_req *req)
{
    ez_proxy_mount *best = NULL;
    for (ez_proxy_mount *m = app->proxies; m; m = m->next)
        if ((!best || m->depth > best->depth) && ez_req_under(req, m->prefix))
            best = m;
    return best;
}

/* ---- The request, for the app ---- */

/* Headers of the visitor's that don't go to the app. 1: what ezweb vouches for, and says itself if it's
 * to be said; 2: about the connection, or the message's framing. */
int ez_proxy_drops_header(ez_str name, const char *user_header)
{
    static const char *const hop[] = { "connection", "keep-alive", "proxy-connection", "te", "trailer",
                                       "transfer-encoding", "upgrade", "content-length", "expect", "host",
                                       "proxy-authorization", "proxy-authenticate", "proxy", "cookie" };
    for (size_t i = 0; i < sizeof hop / sizeof hop[0]; i++)
        if (name.len == strlen(hop[i]) && same_header(name, hop[i], name.len))
            return 2;
    if (same_header(name, "x-forwarded-", 12) || (name.len == 9 && same_header(name, "forwarded", 9)) ||
        (name.len == 9 && same_header(name, "x-real-ip", 9)) ||
        (user_header && name.len == strlen(user_header) && same_header(name, user_header, name.len)))
        return 1;
    return 0;
}

/* Whether a Connection header among these names the header: then it was for that connection only. */
static bool named_in_connection(const ez_header *hs, size_t n, ez_str name)
{
    return ez_headers_list(hs, n, "connection", name);
}

/* Whether the visitor asks for a WebSocket, and properly. If so, accept is what the app should say to it.
 * Other things to switch to, such as HTTP/2, aren't passed on: the request is then an ordinary one. */
static bool asks_for_websocket(const ez_req *req, char accept[EZ_WS_ACCEPT_LEN])
{
    ez_str key;
    return req->method == EZ_GET && req->http_major == 1 && req->http_minor == 1 && req->body.len == 0 &&
           ez_headers_list(req->headers, req->nheaders, "connection", (ez_str){ "upgrade", 7 }) &&
           ez_headers_list(req->headers, req->nheaders, "upgrade", (ez_str){ "websocket", 9 }) &&
           ez_req_header(req, "Sec-WebSocket-Key", &key) && ez_ws_accept_for(key, accept) == 0;
}

/* Paths that an app might take for other ones than ezweb does, and so get round ez_protect(): with
 * "." or ".." for a segment, or an empty one before the last, also when that only shows once %2F or a
 * backslash has become a slash, or what follows a ";" has gone. */
static bool path_is_plain(const ez_req *req)
{
    for (size_t s = 0; s < req->nseg; s++) {
        const char *p = req->seg[s].ptr, *end = p + req->seg[s].len;
        for (;;) {
            const char *q = p;
            while (q < end && *q != '/' && *q != '\\')
                q++;
            const char *semi = q > p ? memchr(p, ';', (size_t)(q - p)) : NULL;
            size_t n = (size_t)((semi ? semi : q) - p);
            bool last = q == end && s == req->nseg - 1 && p == req->seg[s].ptr;
            if ((n == 0 && !last) || (n == 1 && p[0] == '.') || (n == 2 && p[0] == '.' && p[1] == '.') ||
                (q > p && !ez_is_field_value(p, (size_t)(q - p))))
                return false;
            if (q == end)
                break;
            p = q + 1;
        }
    }
    return true;
}

static int put(ez_buf *b, const char *name, const char *value, size_t n)
{
    return ez_buf_puts(b, name) | ez_buf_append(b, ": ", 2) | ez_buf_append(b, value, n) | ez_buf_append(b, "\r\n", 2);
}

/* The visitor's cookies but for ezweb's own, which are nobody else's business. */
static int put_cookies(ez_buf *b, const ez_app *app, const ez_req *req)
{
    int rc = 0;
    bool any = false;
    for (size_t h = 0; h < req->nheaders; h++) {
        if (!ez_str_ieq_cstr(req->headers[h].name, "cookie"))
            continue;
        const char *p = req->headers[h].value.ptr, *end = p + req->headers[h].value.len;
        while (p < end) {
            const char *semi = memchr(p, ';', (size_t)(end - p)), *q = semi ? semi : end;
            while (p < q && (*p == ' ' || *p == '\t'))
                p++;
            const char *eq = q > p ? memchr(p, '=', (size_t)(q - p)) : NULL, *name_end = eq ? eq : q;
            while (name_end > p && (name_end[-1] == ' ' || name_end[-1] == '\t'))
                name_end--;
            if (q > p && !ez_security_cookie(app, (ez_str){ p, (size_t)(name_end - p) })) {
                rc |= ez_buf_puts(b, any ? "; " : "Cookie: ") | ez_buf_append(b, p, (size_t)(q - p));
                any = true;
            }
            p = q + 1;
        }
    }
    return any ? rc | ez_buf_append(b, "\r\n", 2) : rc;
}

static int write_request(exchange *x, const ez_app *app)
{
    ez_req *req = x->req;
    ez_buf *b = &x->head;
    int rc = ez_buf_append(b, req->method_name.ptr, req->method_name.len) | ez_buf_append(b, " ", 1) |
             ez_buf_append(b, req->target.ptr, req->target.len) | ez_buf_puts(b, " HTTP/1.1\r\n");
    ez_str host = { x->m->authority, strlen(x->m->authority) }, given;
    if (ez_req_header(req, "Host", &given) && given.len)
        host = given;
    rc |= put(b, "Host", host.ptr, host.len);
    for (size_t i = 0; i < req->nheaders; i++) {
        const ez_header *h = &req->headers[i];
        if (ez_proxy_drops_header(h->name, x->m->user_header) || named_in_connection(req->headers, req->nheaders, h->name))
            continue;
        rc |= ez_buf_append(b, h->name.ptr, h->name.len) | ez_buf_append(b, ": ", 2) |
              ez_buf_append(b, h->value.ptr, h->value.len) | ez_buf_append(b, "\r\n", 2);
    }
    rc |= put_cookies(b, app, req);
    const char *ip = ez_req_client_ip(req);
    rc |= put(b, "X-Forwarded-For", ip, strlen(ip));
    rc |= ez_buf_puts(b, ez_req_is_https(req) ? "X-Forwarded-Proto: https\r\n" : "X-Forwarded-Proto: http\r\n");
    ez_str outer = ez_req_outer_host(req);
    if (outer.len)
        rc |= put(b, "X-Forwarded-Host", outer.ptr, outer.len);
    const char *user = x->m->user_header ? ez_user(req) : NULL;
    if (user && ez_is_field_value(user, strlen(user)))
        rc |= put(b, x->m->user_header, user, strlen(user));
    else if (user)
        ez_log(EZ_LOG_WARN, "proxy: the name of who's signed in can't go in a header; leaving it out");
    if (req->body.len || (req->method != EZ_GET && req->method != EZ_HEAD && req->method != EZ_OPTIONS &&
                          req->method != EZ_DELETE))
        rc |= ez_buf_printf(b, "Content-Length: %zu\r\n", req->body.len);
    if (x->websocket)
        rc |= ez_buf_puts(b, "Connection: Upgrade\r\nUpgrade: websocket\r\n");
    return rc | ez_buf_append(b, "\r\n", 2);
}

/* ---- Connections ---- */

static void on_event(ez_watch *watch, int events, void *ctx);
static void connect_next(exchange *x);

static bool idempotent(const ez_req *req)
{
    return req->method == EZ_GET || req->method == EZ_HEAD || req->method == EZ_OPTIONS || req->method == EZ_PUT ||
           req->method == EZ_DELETE;
}

static void hang_up(exchange *x)
{
    if (x->watch)
        ez_unwatch(x->watch);
    x->watch = NULL;
    if (x->fd >= 0)
        close(x->fd);
    x->fd = -1;
    x->connecting = false;
    x->deadline = 0;
}

/* The app won't answer, or not in a way that can be passed on. */
static void fail(exchange *x, int status, const char *why)
{
    hang_up(x);
    x->over = true;
    ez_log(EZ_LOG_WARN, "proxy: %s%s%s", x->m->path ? x->m->path : x->m->authority, ": ", why);
    if (x->defer) {
        ez_defer *d = x->defer;
        x->defer = NULL;
        ez_res_error(x->res, status);
        ez_defer_done(d, 0);
    } else if (x->out) {
        ez_stream_abort(x->out); /* the status has gone: all that's left is to cut it short */
    }
}

static void idle_event(ez_watch *watch, int events, void *ctx)
{
    (void)events;
    idle *i = ctx; /* closed by the app, or saying something nobody asked for */
    for (idle **pp = &i->m->idle; *pp; pp = &(*pp)->next) {
        if (*pp == i) {
            *pp = i->next;
            i->m->nidle--;
            break;
        }
    }
    ez_unwatch(watch);
    close(i->fd);
    free(i);
}

static void keep_connection(exchange *x)
{
    ez_proxy_mount *m = x->m;
    idle *i = m->nidle < MAX_IDLE ? calloc(1, sizeof *i) : NULL;
    if (!i) {
        hang_up(x);
        return;
    }
    if (x->watch)
        ez_unwatch(x->watch);
    x->watch = NULL;
    *i = (idle){ .fd = x->fd, .until = ez_now_ms() + IDLE_MS, .next = m->idle, .m = m };
    x->fd = -1;
    x->deadline = 0;
    i->watch = ez_watch_fd(i->fd, EZ_IO_READ, idle_event, i);
    if (!i->watch) {
        close(i->fd);
        free(i);
        return;
    }
    m->idle = i;
    m->nidle++;
}

/* A connection kept from before that's still good, or -1. */
static int reuse_connection(ez_proxy_mount *m)
{
    while (m->idle) {
        idle *i = m->idle; /* the last one used: the least likely to be closed any moment */
        m->idle = i->next;
        m->nidle--;
        ez_unwatch(i->watch);
        int fd = i->fd;
        free(i);
        char c;
        if (recv(fd, &c, 1, MSG_PEEK | MSG_DONTWAIT) < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            return fd;
        close(fd);
    }
    return -1;
}

static void look_up(ez_proxy_mount *m)
{
    uint64_t now = ez_now_ms();
    if (m->naddrs && (!m->stale || now - m->resolved_at < RESOLVE_MS))
        return;
    m->stale = false;
    m->resolved_at = now;
    if (m->path) {
        struct sockaddr_un sa = { .sun_family = AF_UNIX };
        memcpy(sa.sun_path, m->path, strlen(m->path) + 1);
        memcpy(&m->addrs[0].sa, &sa, sizeof sa);
        m->addrs[0].len = sizeof sa;
        m->naddrs = 1;
        return;
    }
    struct addrinfo hints = { .ai_socktype = SOCK_STREAM }, *res = NULL;
    int rc = getaddrinfo(m->host, m->port, &hints, &res);
    if (rc != 0) { /* (the addresses there were, if any, may still do) */
        ez_log(EZ_LOG_WARN, "proxy: can't find %s: %s", m->host, gai_strerror(rc));
        return;
    }
    m->naddrs = 0;
    for (struct addrinfo *ai = res; ai && m->naddrs < MAX_ADDRS; ai = ai->ai_next) {
        memcpy(&m->addrs[m->naddrs].sa, ai->ai_addr, ai->ai_addrlen);
        m->addrs[m->naddrs++].len = ai->ai_addrlen;
    }
    freeaddrinfo(res);
}

static bool watch(exchange *x, int events)
{
    if (x->watch)
        return ez_watch_events(x->watch, events) == 0;
    x->watch = ez_watch_fd(x->fd, events, on_event, x);
    return x->watch != NULL;
}

static void send_more(exchange *x)
{
    ez_str body = x->req->body;
    while (x->head_off < x->head.len || x->body_off < body.len) {
        struct iovec iov[2];
        struct msghdr msg = { .msg_iov = iov };
        if (x->head_off < x->head.len)
            iov[msg.msg_iovlen++] = (struct iovec){ x->head.data + x->head_off, x->head.len - x->head_off };
        if (x->body_off < body.len)
            iov[msg.msg_iovlen++] = (struct iovec){ (char *)body.ptr + x->body_off, body.len - x->body_off };
        ssize_t n = sendmsg(x->fd, &msg, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                return;
            x->send_failed = true; /* what it may have said before is still worth reading */
            return;
        }
        size_t left = x->head.len - x->head_off, k = (size_t)n < left ? (size_t)n : left;
        x->head_off += k;
        x->body_off += (size_t)n - k;
        x->deadline = ez_now_ms() + x->m->timeout;
    }
    x->sent = true;
}

/* Waits for whatever can happen next. */
static void wait_for_app(exchange *x)
{
    if (x->over || x->fd < 0)
        return;
    int ev = (x->connecting || !(x->sent || x->send_failed) ? EZ_IO_WRITE : 0) | (x->connecting || x->paused ? 0 : EZ_IO_READ);
    if (ev == 0) { /* not even for a hang-up, which would wake the loop again and again */
        if (x->watch)
            ez_unwatch(x->watch);
        x->watch = NULL;
        x->deadline = 0; /* it's the visitor who takes their time */
    } else if (!watch(x, ev)) {
        fail(x, 502, "can't watch the connection");
    }
}

static void connected(exchange *x)
{
    int one = 1;
    if (!x->m->path)
        setsockopt(x->fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    x->connecting = false;
    x->deadline = ez_now_ms() + x->m->timeout;
    send_more(x);
    wait_for_app(x);
}

/* Tries the app's addresses, from x->addr on, until one takes the connection or is thinking about it. */
static void connect_next(exchange *x)
{
    ez_proxy_mount *m = x->m;
    int err = EHOSTUNREACH;
    hang_up(x);
    if (x->addr == 0)
        look_up(m);
    for (; x->addr < m->naddrs; x->addr++) {
        x->fd = socket(m->addrs[x->addr].sa.ss_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (x->fd < 0) {
            err = errno;
            continue;
        }
        if (connect(x->fd, (struct sockaddr *)&m->addrs[x->addr].sa, m->addrs[x->addr].len) == 0) {
            connected(x);
            return;
        }
        if (errno == EINPROGRESS) {
            x->connecting = true;
            x->deadline = ez_now_ms() + m->connect_timeout;
            wait_for_app(x);
            return;
        }
        err = errno;
        close(x->fd);
        x->fd = -1;
    }
    m->stale = true;
    fail(x, 502, m->naddrs ? strerror(err) : "its address isn't known");
}

static void begin(exchange *x, bool may_reuse)
{
    x->addr = 0;
    x->head_off = x->body_off = 0;
    x->sent = x->send_failed = x->reused = false;
    ez_response_next(&x->rp, x->req->method == EZ_HEAD);
    int fd = may_reuse && idempotent(x->req) ? reuse_connection(x->m) : -1;
    if (fd < 0) {
        connect_next(x);
        return;
    }
    x->fd = fd;
    x->reused = true;
    connected(x);
}

/* ---- The answer ---- */

static void visitor_ready(ez_stream *out, void *ctx)
{
    (void)out;
    exchange *x = ctx;
    if (!x->paused)
        return;
    x->paused = false;
    if (!x->live)
        x->deadline = ez_now_ms() + x->m->timeout;
    wait_for_app(x);
}

static void visitor_done(ez_stream *out, bool complete, void *ctx)
{
    (void)out;
    (void)complete;
    exchange *x = ctx;
    x->out = NULL;
    if (!x->over) { /* they left: let the app know */
        hang_up(x);
        x->over = true;
    }
}

static const ez_stream_events to_visitor = { .ready = visitor_ready, .close = visitor_done };

/* The headers of the app's answer that are for the visitor. */
static bool pass_headers(exchange *x)
{
    const ez_response_parser *rp = &x->rp;
    for (size_t i = 0; i < rp->nheaders; i++) {
        ez_str name = rp->headers[i].name, value = rp->headers[i].value;
        static const char *const ours[] = { "connection", "keep-alive", "proxy-connection", "te", "trailer", "date",
                                            "transfer-encoding", "upgrade", "content-length", "proxy-authenticate" };
        bool skip = named_in_connection(rp->headers, rp->nheaders, name);
        for (size_t k = 0; k < sizeof ours / sizeof ours[0] && !skip; k++)
            skip = ez_str_ieq_cstr(name, ours[k]);
        if (skip)
            continue;
        if (ez_str_ieq_cstr(name, "content-type") && value.len >= 17 && strncasecmp(value.ptr, "text/event-stream", 17) == 0)
            x->live = true;
        char *n = ez_arena_strndup(x->req->arena, name.ptr, name.len), *v = ez_arena_strndup(x->req->arena, value.ptr, value.len);
        if (!n || !v || ez_res_header(x->res, n, v) != 0) {
            fail(x, 502, "too many headers, or too much in them, to pass on");
            return false;
        }
    }
    return true;
}

/* ---- WebSockets ---- */

static void tunnel_event(ez_watch *watch, int events, void *ctx);

static void tunnel_over(ez_ws *ws)
{
    tunnel *t = ws->ctx;
    ws->ctx = NULL;
    if (t->watch)
        ez_unwatch(t->watch);
    close(t->fd);
    if (t->prev)
        t->prev->next = t->next;
    else
        tunnels = t->next;
    if (t->next)
        t->next->prev = t->prev;
    free(t);
}

/* Waits for whatever can happen next. False when it can't, and t is gone. */
static bool tunnel_wait(tunnel *t)
{
    int ev = (t->full ? EZ_IO_WRITE : 0) | (t->paused ? 0 : EZ_IO_READ);
    if (ev == 0) { /* not even for a hang-up, as above */
        if (t->watch)
            ez_unwatch(t->watch);
        t->watch = NULL;
        return true;
    }
    if (t->watch ? ez_watch_events(t->watch, ev) == 0 : (t->watch = ez_watch_fd(t->fd, ev, tunnel_event, t)) != NULL)
        return true;
    ez_log(EZ_LOG_WARN, "proxy: can't watch a WebSocket's connection");
    ez_worker_ws_end(t->ws);
    return false;
}

static void tunnel_open(ez_ws *ws)
{
    (void)tunnel_wait(ws->ctx);
}

/* From the visitor, for the app. */
static size_t tunnel_bytes(ez_ws *ws, const char *p, size_t n)
{
    tunnel *t = ws->ctx;
    size_t at = 0;
    while (at < n && !t->deaf) {
        ssize_t k = send(t->fd, p + at, n - at, MSG_NOSIGNAL);
        if (k >= 0) {
            at += (size_t)k;
        } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
            if (at || !t->full)
                t->deadline = ez_now_ms() + t->m->timeout;
            t->full = true;
            return tunnel_wait(t) ? at : n;
        } else if (errno != EINTR) {
            t->deaf = true; /* it has gone, which reading from it will tell */
        }
    }
    t->deadline = 0;
    return n;
}

static void tunnel_drained(ez_ws *ws)
{
    tunnel *t = ws->ctx;
    if (!t->paused)
        return;
    t->paused = false;
    (void)tunnel_wait(t);
}

static const ez_ws_raw through = { .open = tunnel_open, .bytes = tunnel_bytes, .drained = tunnel_drained, .over = tunnel_over };

static void tunnel_event(ez_watch *watch, int events, void *ctx)
{
    (void)watch;
    static char buf[READ_SIZE];
    tunnel *t = ctx;
    if (t->full && (events & (EZ_IO_WRITE | EZ_IO_ERROR))) {
        t->full = false;
        ez_worker_ws_more(t->ws);
    }
    for (int i = 0; i < READS && !t->paused && (events & (EZ_IO_READ | EZ_IO_ERROR)); i++) {
        ssize_t n = recv(t->fd, buf, sizeof buf, 0);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            break;
        if (n <= 0 || ez_ws_queue_raw(t->ws, buf, (size_t)n) != 0) {
            ez_worker_ws_end(t->ws); /* what it said last still goes out */
            return;
        }
        t->paused = t->ws->out.len - t->ws->out_off >= ENOUGH;
    }
    (void)tunnel_wait(t);
}

/* The app has switched to the WebSocket protocol. rest is what came right behind its headers. */
static void start_tunnel(exchange *x, const char *rest, size_t n)
{
    const ez_response_parser *rp = &x->rp;
    const ez_str *accept = NULL;
    for (size_t i = 0; i < rp->nheaders; i++)
        if (ez_str_ieq_cstr(rp->headers[i].name, "sec-websocket-accept"))
            accept = &rp->headers[i].value;
    if (!x->websocket) {
        fail(x, 502, "it switched protocols without being asked");
        return;
    }
    /* Only an app that understood the question can say this. Any other 101, such as one it fetched from
     * somewhere else, would leave the visitor with an open line to an app that's still reading HTTP. */
    if (!accept || !ez_str_eq_cstr(*accept, x->accept) || rp->minor != 1 || rp->has_length || rp->chunked ||
        !ez_headers_list(rp->headers, rp->nheaders, "connection", (ez_str){ "upgrade", 7 }) ||
        !ez_headers_list(rp->headers, rp->nheaders, "upgrade", (ez_str){ "websocket", 9 })) {
        fail(x, 502, "it didn't agree to a WebSocket in the way it should");
        return;
    }
    ez_res_status(x->res, 101);
    x->res->as_is = x->res->upgrade = true;
    if (!pass_headers(x))
        return;
    tunnel *t = calloc(1, sizeof *t);
    ez_ws *ws = t ? calloc(1, sizeof *ws) : NULL;
    if (ws) {
        ws->raw = &through;
        ws->ctx = t;
    }
    if (!ws || ez_worker_ws_attach(x->req, ws) != 0) {
        free(t);
        free(ws);
        fail(x, 502, "no room for another WebSocket");
        return;
    }
    if (!x->m->path)
        ez_probe_quiet(x->fd);
    *t = (tunnel){ .m = x->m, .ws = ws, .fd = x->fd, .next = tunnels };
    if (t->next)
        t->next->prev = t;
    tunnels = t;
    if (x->watch)
        ez_unwatch(x->watch);
    x->watch = NULL;
    x->fd = -1; /* the tunnel's now */
    x->deadline = 0;
    x->over = true;
    if (n && ez_ws_queue_raw(ws, rest, n) != 0)
        ez_worker_ws_end(ws);
    ez_defer *d = x->defer;
    x->defer = NULL;
    ez_defer_done(d, 0);
}

/* ---- The answer, if it's an ordinary one ---- */

/* The app's status and headers are there. They go out once all that came along with them has been looked
 * at (answer_begun()): if that's no good, the visitor can still be told so properly. */
static bool start_answer(exchange *x)
{
    ez_response_parser *rp = &x->rp;
    ez_res_status(x->res, rp->status);
    x->res->as_is = true;
    if (!pass_headers(x))
        return false;
    /* (A 304 may say how long the body would have been, and has none.) */
    bool known = rp->has_length && (!rp->no_body || rp->head_request);
    x->out = ez_res_stream(x->req, x->res, known ? rp->length : -1, &to_visitor, x);
    if (!x->out)
        fail(x, 502, "its answer can't be passed on");
    return x->out != NULL;
}

static void answer_begun(exchange *x)
{
    ez_defer *d = x->out ? x->defer : NULL;
    if (!d)
        return;
    x->defer = NULL;
    ez_defer_done(d, 0);
}

static void answer_done(exchange *x, bool nothing_left)
{
    x->over = true;
    if (x->out)
        ez_stream_end(x->out);
    if (nothing_left && x->sent && ez_response_reusable(&x->rp))
        keep_connection(x);
    else
        hang_up(x);
}

static void take(exchange *x, const char *p, size_t n)
{
    for (;;) {
        size_t used = 0;
        ez_str piece = { NULL, 0 };
        ez_response_event ev = ez_response_feed(&x->rp, p, n, &used, &piece);
        p += used;
        n -= used;
        switch (ev) {
        case EZ_RESPONSE_MORE:
            if (n == 0)
                return;
            break;
        case EZ_RESPONSE_INTERIM: break;
        case EZ_RESPONSE_HEAD:
            if (x->rp.status == 101) {
                start_tunnel(x, p, n);
                return;
            }
            if (!start_answer(x))
                return;
            break;
        case EZ_RESPONSE_BODY: {
            int rc = x->out ? ez_stream_write(x->out, piece.ptr, piece.len) : -1;
            if (rc < 0) { /* the visitor has gone, which visitor_done() will hear about */
                hang_up(x);
                x->over = true;
                if (x->out)
                    ez_stream_abort(x->out);
                return;
            }
            x->paused = x->paused || rc == 1;
            break;
        }
        case EZ_RESPONSE_DONE: answer_done(x, n == 0); return;
        case EZ_RESPONSE_BAD: {
            char why[160];
            snprintf(why, sizeof why, "its answer has %s", x->rp.why);
            fail(x, 502, why);
            return;
        }
        }
    }
}

/* The app closed the connection, or it broke (err). */
static void app_gone(exchange *x, int err)
{
    if (!err && ez_response_closed(&x->rp)) { /* which was how it said that was all */
        answer_done(x, false);
    } else if (x->reused && !x->rp.started) {
        begin(x, false); /* it closed just as it was used again: once more, on a new one */
    } else {
        fail(x, 502, x->rp.started ? "it went away part way through its answer" : "it closed the connection without an answer");
    }
}

static void receive(exchange *x)
{
    static char buf[READ_SIZE]; /* what's read is dealt with before anything else is */
    for (int i = 0; i < READS && !x->over && !x->paused; i++) {
        ssize_t n = recv(x->fd, buf, sizeof buf, 0);
        if (n > 0) {
            x->deadline = x->live ? 0 : ez_now_ms() + x->m->timeout;
            take(x, buf, (size_t)n);
            if (x->live)
                x->deadline = 0;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            break;
        } else {
            app_gone(x, n < 0 ? errno : 0);
            return;
        }
    }
}

static void on_event(ez_watch *w, int events, void *ctx)
{
    (void)w;
    exchange *x = ctx;
    if (x->connecting) {
        int err = 0;
        socklen_t n = sizeof err;
        if (getsockopt(x->fd, SOL_SOCKET, SO_ERROR, &err, &n) != 0)
            err = errno;
        if (err) {
            x->addr++;
            if (x->addr < x->m->naddrs) {
                connect_next(x);
            } else {
                x->m->stale = true;
                fail(x, 502, strerror(err));
            }
        } else if (events & EZ_IO_WRITE) {
            connected(x);
        }
        return;
    }
    if (!x->sent && !x->send_failed && (events & (EZ_IO_WRITE | EZ_IO_ERROR)))
        send_more(x);
    if (!x->paused && (events & (EZ_IO_READ | EZ_IO_ERROR)))
        receive(x);
    answer_begun(x);
    wait_for_app(x);
}

/* ---- From the worker ---- */

/* The request is over, whichever way: nothing of it may be left. */
static void request_over(ez_req *req, void *ctx)
{
    (void)req;
    exchange *x = ctx;
    hang_up(x);
    if (x->prev)
        x->prev->next = x->next;
    else
        exchanges = x->next;
    if (x->next)
        x->next->prev = x->prev;
    ez_buf_free(&x->head);
    ez_response_free(&x->rp);
    free(x);
}

int ez_proxy_handle(ez_req *req, ez_res *res, void *ctx)
{
    if (!path_is_plain(req))
        return ez_res_error(res, 400);
    if (ez_str_eq_cstr(req->method_name, "TRACE")) /* shows a page's script what it shouldn't see */
        return ez_res_error(res, 405);
    ez_proxy_mount *m = ctx;
    char accept[EZ_WS_ACCEPT_LEN] = "";
    const bool websocket = asks_for_websocket(req, accept);
    /* Another site's page can open a WebSocket here, and there's no telling whether the app minds. It
     * doesn't get to do so in the name of whoever is signed in here. */
    ez_str origin;
    if (websocket && m->user_header && ez_user(req) && ez_req_header(req, "Origin", &origin) &&
        !ez_req_same_origin(req, origin)) {
        ez_log(EZ_LOG_DEBUG, "proxy: refused a WebSocket from another site's page");
        return ez_res_error(res, 403);
    }
    exchange *x = calloc(1, sizeof *x);
    if (!x)
        return -1;
    x->m = m;
    x->websocket = websocket;
    memcpy(x->accept, accept, sizeof accept);
    x->req = req;
    x->res = res;
    x->fd = -1;
    ez_buf_init(&x->head, 256 * 1024);
    ez_response_init(&x->rp, MAX_HEAD);
    x->next = exchanges;
    if (x->next)
        x->next->prev = x;
    exchanges = x;
    if (ez_req_on_end(req, request_over, x) != 0) {
        request_over(req, x);
        return -1;
    }
    if (write_request(x, req->pipeline->app) != 0)
        return ez_res_error(res, 431);
    x->defer = ez_res_defer(req);
    if (!x->defer)
        return -1;
    begin(x, !x->websocket);
    return 0;
}

void ez_proxy_tick(const ez_app *app, uint64_t now)
{
    for (ez_proxy_mount *m = app->proxies; m; m = m->next) {
        idle **pp = &m->idle;
        while (*pp) {
            idle *i = *pp;
            if (now < i->until) {
                pp = &i->next;
                continue;
            }
            *pp = i->next;
            m->nidle--;
            ez_unwatch(i->watch);
            close(i->fd);
            free(i);
        }
    }
    for (exchange *x = exchanges, *next; x; x = next) {
        next = x->next;
        if (x->over || !x->deadline || now < x->deadline)
            continue;
        if (x->connecting && x->addr + 1 < x->m->naddrs) {
            x->addr++;
            connect_next(x);
        } else {
            x->m->stale = x->m->stale || x->connecting;
            fail(x, 504, x->connecting ? "it didn't take the connection in time"
                         : x->out      ? "it went quiet part way through its answer"
                                       : "it didn't answer in time");
        }
    }
    for (tunnel *t = tunnels, *next; t; t = next) {
        next = t->next;
        if (t->deadline && now >= t->deadline) {
            ez_log(EZ_LOG_WARN, "proxy: %s: it stopped reading from a WebSocket", t->m->path ? t->m->path : t->m->authority);
            ez_worker_ws_end(t->ws);
        }
    }
}
