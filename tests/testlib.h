/* Shared by the test programs that run a real server: checks, a small HTTP client, and helpers to
 * start and stop the server. Header-only; everything is static. */
#ifndef EZ_TESTLIB_H
#define EZ_TESTLIB_H

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int checks, failures;

#define CHECK(cond)                                                                  \
    do {                                                                             \
        checks++;                                                                    \
        if (!(cond)) {                                                               \
            failures++;                                                              \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #cond); \
        }                                                                            \
    } while (0)

#define RUN(fn)                                                       \
    do {                                                              \
        int before = failures;                                        \
        uint64_t t0 = now_ms();                                       \
        fn();                                                         \
        printf("%s %s (%llu ms)\n", failures == before ? "ok  " : "FAIL", #fn, \
               (unsigned long long)(now_ms() - t0));                  \
        fflush(stdout);                                               \
    } while (0)

static unsigned short port __attribute__((unused));
static pid_t server_pid __attribute__((unused)) = -1;

static inline uint64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static inline void sleep_ms(unsigned ms)
{
    struct timespec ts = { (time_t)(ms / 1000), (long)(ms % 1000) * 1000000L };
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {
    }
}

/* ---- A small HTTP client ---- */

typedef struct client {
    int fd;
    char *buf;
    size_t len, cap;
    /* When set, reads go through this instead of recv(): TLS, say. Same returns as recv(). */
    ssize_t (*read_fn)(void *ctx, void *buf, size_t n);
    void *read_ctx;
} client;

typedef struct resp {
    int status;
    char *head; /* status line and headers, ending with the blank line */
    char *body;
    size_t body_len;
} resp;

static inline int connect_raw(void)
{
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(port) };
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&sa, sizeof sa) != 0) {
        close(fd);
        return -1;
    }
    struct timeval tv = { 5, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    return fd;
}

static inline bool client_open(client *c)
{
    memset(c, 0, sizeof *c);
    c->fd = connect_raw();
    return c->fd >= 0;
}

static inline void client_close(client *c)
{
    if (c->fd >= 0)
        close(c->fd);
    free(c->buf);
    memset(c, 0, sizeof *c);
    c->fd = -1;
}

static inline bool send_all(int fd, const void *p, size_t n)
{
    const char *s = p;
    while (n) {
        ssize_t w = send(fd, s, n, MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return false;
        }
        s += w;
        n -= (size_t)w;
    }
    return true;
}

static inline bool client_send(client *c, const char *s)
{
    return send_all(c->fd, s, strlen(s));
}

/* Reads more bytes. Returns how many, 0 at end of stream, or -1 on an error or timeout. */
static inline ssize_t client_fill(client *c)
{
    if (c->cap - c->len < 65536) {
        size_t ncap = c->cap ? c->cap * 2 : 131072;
        char *nb = realloc(c->buf, ncap);
        if (!nb)
            return -1;
        c->buf = nb;
        c->cap = ncap;
    }
    for (;;) {
        ssize_t r = c->read_fn ? c->read_fn(c->read_ctx, c->buf + c->len, c->cap - c->len)
                               : recv(c->fd, c->buf + c->len, c->cap - c->len, 0);
        if (r < 0 && errno == EINTR)
            continue;
        if (r > 0)
            c->len += (size_t)r;
        return r;
    }
}

static inline void resp_free(resp *r)
{
    free(r->head);
    free(r->body);
    memset(r, 0, sizeof *r);
}

/* The value of a response header, or NULL. Valid until the next call. */
static inline const char *hdr(const resp *r, const char *name)
{
    static char val[1024];
    if (!r->head)
        return NULL;
    size_t nl = strlen(name);
    const char *p = strstr(r->head, "\r\n");
    while (p && p[2] != '\r' && p[2] != '\0') {
        p += 2;
        const char *eol = strstr(p, "\r\n");
        if (!eol)
            break;
        const char *colon = memchr(p, ':', (size_t)(eol - p));
        if (colon && (size_t)(colon - p) == nl && strncasecmp(p, name, nl) == 0) {
            const char *v = colon + 1;
            while (v < eol && (*v == ' ' || *v == '\t'))
                v++;
            size_t vl = (size_t)(eol - v);
            if (vl >= sizeof val)
                vl = sizeof val - 1;
            memcpy(val, v, vl);
            val[vl] = '\0';
            return val;
        }
        p = eol;
    }
    return NULL;
}

static inline bool hdr_is(const resp *r, const char *name, const char *want)
{
    const char *v = hdr(r, name);
    return v && strcmp(v, want) == 0;
}

static inline bool body_has(const resp *r, const char *s)
{
    return r->body && memmem(r->body, r->body_len, s, strlen(s)) != NULL;
}

/* Reads one response. A response to HEAD has no body even though it has a Content-Length. */
static inline bool client_read(client *c, resp *r, bool head_request)
{
    memset(r, 0, sizeof *r);
    r->status = -1;
    size_t head_len;
    for (;;) {
        char *e = c->len ? memmem(c->buf, c->len, "\r\n\r\n", 4) : NULL;
        if (e) {
            head_len = (size_t)(e - c->buf) + 4;
            break;
        }
        if (client_fill(c) <= 0)
            return false;
    }
    r->head = malloc(head_len + 1);
    if (!r->head)
        return false;
    memcpy(r->head, c->buf, head_len);
    r->head[head_len] = '\0';
    int minor;
    if (sscanf(r->head, "HTTP/1.%d %d", &minor, &r->status) != 2)
        return false;

    size_t blen = 0;
    if (!head_request && r->status >= 200 && r->status != 204 && r->status != 304) {
        const char *cl = hdr(r, "Content-Length");
        if (!cl)
            return false;
        blen = (size_t)strtoull(cl, NULL, 10);
    }
    while (c->len < head_len + blen)
        if (client_fill(c) <= 0)
            return false;
    r->body = malloc(blen + 1);
    if (!r->body)
        return false;
    memcpy(r->body, c->buf + head_len, blen);
    r->body[blen] = '\0';
    r->body_len = blen;
    memmove(c->buf, c->buf + head_len + blen, c->len - head_len - blen);
    c->len -= head_len + blen;
    return true;
}

/* Reads one response with a chunked body, put back together in r->body. False when it isn't chunked, or
 * ends before its last chunk: r->body then has what came. */
static inline bool client_read_chunked(client *c, resp *r)
{
    memset(r, 0, sizeof *r);
    r->status = -1;
    char *e;
    while (!(e = c->len ? memmem(c->buf, c->len, "\r\n\r\n", 4) : NULL))
        if (client_fill(c) <= 0)
            return false;
    size_t at = (size_t)(e - c->buf) + 4, cap = 0;
    r->head = strndup(c->buf, at);
    if (!r->head || sscanf(r->head, "HTTP/1.%*d %d", &r->status) != 1 || !hdr(r, "Transfer-Encoding"))
        return false;
    for (;;) {
        char *eol;
        while (!(eol = c->len > at ? memmem(c->buf + at, c->len - at, "\r\n", 2) : NULL))
            if (client_fill(c) <= 0)
                return false;
        char *end;
        size_t size = strtoul(c->buf + at, &end, 16);
        if (end != eol || end == c->buf + at)
            return false;
        at = (size_t)(eol - c->buf) + 2;
        while (c->len < at + size + 2)
            if (client_fill(c) <= 0)
                return false;
        if (r->body_len + size + 1 > cap) {
            cap = (r->body_len + size + 1) * 2;
            char *nb = realloc(r->body, cap);
            if (!nb)
                return false;
            r->body = nb;
        }
        if (memcmp(c->buf + at + size, "\r\n", 2) != 0)
            return false;
        memcpy(r->body + r->body_len, c->buf + at, size);
        r->body_len += size;
        r->body[r->body_len] = '\0';
        at += size + 2;
        if (size == 0) {
            memmove(c->buf, c->buf + at, c->len - at);
            c->len -= at;
            return true;
        }
    }
}

/* Waits for the server to close the connection, throwing away anything it sends first. Returns the
 * milliseconds waited, or -1 if it was still open after limit_ms. */
static inline long wait_closed(client *c, unsigned limit_ms)
{
    uint64_t t0 = now_ms();
    struct pollfd pfd = { .fd = c->fd, .events = POLLIN };
    for (;;) {
        uint64_t spent = now_ms() - t0;
        if (spent >= limit_ms)
            return -1;
        int pr = poll(&pfd, 1, (int)(limit_ms - spent));
        if (pr < 0 && errno == EINTR)
            continue;
        if (pr <= 0)
            return -1;
        char tmp[4096];
        ssize_t n = recv(c->fd, tmp, sizeof tmp, 0);
        if (n == 0 || (n < 0 && errno == ECONNRESET))
            return (long)(now_ms() - t0);
        if (n < 0 && errno != EINTR && errno != EAGAIN)
            return -1;
    }
}

/* Sends one request on a new connection and reads the response. */
static inline bool fetch(const char *request, resp *r)
{
    memset(r, 0, sizeof *r);
    r->status = -1;
    client c;
    if (!client_open(&c))
        return false;
    bool ok = client_send(&c, request) && client_read(&c, r, strncmp(request, "HEAD ", 5) == 0);
    client_close(&c);
    return ok;
}

static inline bool get(const char *path, resp *r)
{
    char req[4096];
    snprintf(req, sizeof req, "GET %s HTTP/1.1\r\nHost: test\r\n\r\n", path);
    return fetch(req, r);
}

static inline int status_of(const char *request)
{
    resp r;
    int st = fetch(request, &r) ? r.status : -1;
    resp_free(&r);
    return st;
}

static inline int get_status(const char *path)
{
    resp r;
    int st = get(path, &r) ? r.status : -1;
    resp_free(&r);
    return st;
}

static inline unsigned short pick_port(void)
{
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = 0 };
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t sl = sizeof sa;
    unsigned short p = 0;
    if (fd >= 0 && bind(fd, (struct sockaddr *)&sa, sizeof sa) == 0 &&
        getsockname(fd, (struct sockaddr *)&sa, &sl) == 0)
        p = ntohs(sa.sin_port);
    if (fd >= 0)
        close(fd);
    return p;
}

/* Starts args[0] with args, its output going to log, and waits until it accepts connections on
 * port (set port first, with pick_port()). */
static inline bool start_server_args(char *const args[], const char *log)
{
    server_pid = fork();
    if (server_pid < 0)
        return false;
    if (server_pid == 0) {
        int fd = open(log, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (fd >= 0) {
            dup2(fd, STDOUT_FILENO);
            dup2(fd, STDERR_FILENO);
        }
        execv(args[0], args);
        _exit(127);
    }
    for (int i = 0; i < 200; i++) {
        int fd = connect_raw();
        if (fd >= 0) {
            close(fd);
            return true;
        }
        int st;
        if (waitpid(server_pid, &st, WNOHANG) == server_pid) {
            server_pid = -1;
            return false;
        }
        sleep_ms(50);
    }
    return false;
}

/* Stops the server with SIGTERM, then SIGKILL after limit_ms. Returns its wait status, or -1. */
static inline int stop_server(unsigned limit_ms)
{
    if (server_pid <= 0)
        return -1;
    kill(server_pid, SIGTERM);
    uint64_t t0 = now_ms();
    int st = -1;
    for (;;) {
        pid_t p = waitpid(server_pid, &st, WNOHANG);
        if (p == server_pid)
            break;
        if (now_ms() - t0 > limit_ms) {
            kill(server_pid, SIGKILL);
            waitpid(server_pid, &st, 0);
            st = -1;
            break;
        }
        sleep_ms(20);
    }
    server_pid = -1;
    return st;
}

#endif
