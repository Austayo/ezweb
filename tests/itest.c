/* Integration tests: runs the hello example as a real server and talks to it over TCP, including
 * crashing a worker, rolling restarts under load and a graceful stop.
 *
 *   ez_itest path/to/hello
 *
 * The server's log goes to itest-server.log in the current directory. */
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

static unsigned short port;
static pid_t server_pid = -1;
static char www[64];

#define BIG_FILE_SIZE (3u * 1024 * 1024 + 123)

static uint64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static void sleep_ms(unsigned ms)
{
    struct timespec ts = { (time_t)(ms / 1000), (long)(ms % 1000) * 1000000L };
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {
    }
}

static unsigned char big_byte(size_t i)
{
    return (unsigned char)((i * 7u + i / 4096u) % 251u);
}

/* ---- A small HTTP client ---- */

typedef struct client {
    int fd;
    char *buf;
    size_t len, cap;
} client;

typedef struct resp {
    int status;
    char *head; /* status line and headers, ending with the blank line */
    char *body;
    size_t body_len;
} resp;

static int connect_raw(void)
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

static bool client_open(client *c)
{
    memset(c, 0, sizeof *c);
    c->fd = connect_raw();
    return c->fd >= 0;
}

static void client_close(client *c)
{
    if (c->fd >= 0)
        close(c->fd);
    free(c->buf);
    memset(c, 0, sizeof *c);
    c->fd = -1;
}

static bool send_all(int fd, const void *p, size_t n)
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

static bool client_send(client *c, const char *s)
{
    return send_all(c->fd, s, strlen(s));
}

/* Reads more bytes. Returns how many, 0 at end of stream, or -1 on an error or timeout. */
static ssize_t client_fill(client *c)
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
        ssize_t r = recv(c->fd, c->buf + c->len, c->cap - c->len, 0);
        if (r < 0 && errno == EINTR)
            continue;
        if (r > 0)
            c->len += (size_t)r;
        return r;
    }
}

static void resp_free(resp *r)
{
    free(r->head);
    free(r->body);
    memset(r, 0, sizeof *r);
}

/* The value of a response header, or NULL. Valid until the next call. */
static const char *hdr(const resp *r, const char *name)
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

static bool hdr_is(const resp *r, const char *name, const char *want)
{
    const char *v = hdr(r, name);
    return v && strcmp(v, want) == 0;
}

static bool body_has(const resp *r, const char *s)
{
    return r->body && memmem(r->body, r->body_len, s, strlen(s)) != NULL;
}

/* Reads one response. A response to HEAD has no body even though it has a Content-Length. */
static bool client_read(client *c, resp *r, bool head_request)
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

/* Waits for the server to close the connection, throwing away anything it sends first. Returns the
 * milliseconds waited, or -1 if it was still open after limit_ms. */
static long wait_closed(client *c, unsigned limit_ms)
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
static bool fetch(const char *request, resp *r)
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

static bool get(const char *path, resp *r)
{
    char req[4096];
    snprintf(req, sizeof req, "GET %s HTTP/1.1\r\nHost: test\r\n\r\n", path);
    return fetch(req, r);
}

static int status_of(const char *request)
{
    resp r;
    int st = fetch(request, &r) ? r.status : -1;
    resp_free(&r);
    return st;
}

static int get_status(const char *path)
{
    resp r;
    int st = get(path, &r) ? r.status : -1;
    resp_free(&r);
    return st;
}

/* ---- Fixtures ---- */

static bool write_file(const char *rel, const void *data, size_t len)
{
    char path[256];
    snprintf(path, sizeof path, "%s/%s", www, rel);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0)
        return false;
    bool ok = write(fd, data, len) == (ssize_t)len;
    return close(fd) == 0 && ok;
}

static bool make_www(void)
{
    strcpy(www, "/tmp/ezweb-itest-XXXXXX");
    if (!mkdtemp(www))
        return false;
    char path[256];
    snprintf(path, sizeof path, "%s/docs", www);
    if (mkdir(path, 0755) != 0)
        return false;
    static const char index_html[] = "<!doctype html><p>static index</p>\n";
    static const char docs_html[] = "<!doctype html><p>docs index</p>\n";
    static const char css[] = "body { margin: 2rem; }\n";
    static const char secret[] = "must never be served\n";
    if (!write_file("index.html", index_html, sizeof index_html - 1) ||
        !write_file("docs/index.html", docs_html, sizeof docs_html - 1) ||
        !write_file("site.css", css, sizeof css - 1) || !write_file(".hidden", secret, sizeof secret - 1))
        return false;

    unsigned char *big = malloc(BIG_FILE_SIZE);
    if (!big)
        return false;
    for (size_t i = 0; i < BIG_FILE_SIZE; i++)
        big[i] = big_byte(i);
    bool ok = write_file("big.bin", big, BIG_FILE_SIZE);
    free(big);
    if (!ok)
        return false;

    /* A link to a file inside the directory works; one leading outside it must not. */
    snprintf(path, sizeof path, "%s/alias.css", www);
    if (symlink("site.css", path) != 0)
        return false;
    snprintf(path, sizeof path, "%s/escape.txt", www);
    if (symlink("/etc/passwd", path) != 0)
        return false;
    snprintf(path, sizeof path, "%s/up.txt", www);
    return symlink("../../etc/passwd", path) == 0;
}

static void remove_www(void)
{
    static const char *const files[] = { "index.html", "docs/index.html", "site.css", ".hidden",
                                         "big.bin",    "alias.css",       "escape.txt", "up.txt" };
    char path[256];
    for (size_t i = 0; i < sizeof files / sizeof files[0]; i++) {
        snprintf(path, sizeof path, "%s/%s", www, files[i]);
        unlink(path);
    }
    snprintf(path, sizeof path, "%s/docs", www);
    rmdir(path);
    rmdir(www);
}

static unsigned short pick_port(void)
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

static bool start_server(const char *exe)
{
    port = pick_port();
    if (port == 0)
        return false;
    char port_s[16];
    snprintf(port_s, sizeof port_s, "%u", port);
    server_pid = fork();
    if (server_pid < 0)
        return false;
    if (server_pid == 0) {
        int log = open("itest-server.log", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (log >= 0) {
            dup2(log, STDOUT_FILENO);
            dup2(log, STDERR_FILENO);
        }
        setenv("HELLO_WWW", www, 1);
        setenv("HELLO_CRASH_ROUTE", "1", 1);
        char *const args[] = { (char *)exe,
                               (char *)"--bind",           (char *)"127.0.0.1",
                               (char *)"--port",           port_s,
                               (char *)"--workers",        (char *)"2",
                               (char *)"--header-timeout", (char *)"1000",
                               (char *)"--keepalive-timeout", (char *)"2000",
                               (char *)"--drain-timeout",  (char *)"3000",
                               (char *)"--max-body-bytes", (char *)"65536",
                               NULL };
        execv(exe, args);
        _exit(127);
    }
    /* Wait until it answers. */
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

/* Waits up to limit_ms for the server to exit. Returns its wait status, or -1. */
static int wait_server(unsigned limit_ms)
{
    uint64_t t0 = now_ms();
    while (now_ms() - t0 < limit_ms) {
        int st;
        pid_t p = waitpid(server_pid, &st, WNOHANG);
        if (p == server_pid) {
            server_pid = -1;
            return st;
        }
        sleep_ms(20);
    }
    return -1;
}

/* ---- Tests ---- */

static void test_pages(void)
{
    resp r;
    CHECK(get("/", &r) && r.status == 200);
    CHECK(body_has(&r, "ezweb is running"));
    CHECK(hdr_is(&r, "Content-Type", "text/html; charset=utf-8"));
    CHECK(hdr_is(&r, "X-Content-Type-Options", "nosniff"));
    CHECK(hdr_is(&r, "X-Frame-Options", "DENY"));
    CHECK(hdr(&r, "Date") != NULL);
    CHECK(hdr(&r, "Connection") == NULL); /* HTTP/1.1 keeps the connection by default */
    resp_free(&r);

    CHECK(get("/health", &r) && r.status == 200);
    CHECK(r.body && strcmp(r.body, "{\"status\":\"ok\"}\n") == 0);
    CHECK(hdr_is(&r, "Content-Type", "application/json"));
    CHECK(hdr_is(&r, "Cache-Control", "no-store"));
    resp_free(&r);

    CHECK(get("/nope", &r) && r.status == 404);
    CHECK(r.body && strcmp(r.body, "404 Not Found\n") == 0);
    resp_free(&r);

    CHECK(fetch("DELETE /health HTTP/1.1\r\nHost: t\r\n\r\n", &r) && r.status == 405);
    CHECK(hdr_is(&r, "Allow", "GET, HEAD"));
    resp_free(&r);

    /* A method llhttp knows but no route uses gets 405; one it has never heard of is a parse error. */
    CHECK(fetch("PROPFIND /health HTTP/1.1\r\nHost: t\r\n\r\n", &r) && r.status == 405);
    CHECK(hdr_is(&r, "Allow", "GET, HEAD"));
    resp_free(&r);
    CHECK(status_of("BREW /health HTTP/1.1\r\nHost: t\r\n\r\n") == 400);
}

static void test_escaping(void)
{
    resp r;
    CHECK(get("/hello/w%C3%B6rld%3Cb%3E", &r) && r.status == 200);
    CHECK(body_has(&r, "Hello, w\xc3\xb6rld&lt;b&gt;!"));
    resp_free(&r);

    CHECK(get("/search?q=fish+%26+chips", &r) && r.status == 200);
    CHECK(body_has(&r, "You searched for: fish &amp; chips"));
    resp_free(&r);

    CHECK(get("/search?q=%22%3E%3Cscript%3Ealert(1)%3C/script%3E", &r) && r.status == 200);
    CHECK(body_has(&r, "&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;"));
    CHECK(!body_has(&r, "<script>"));
    resp_free(&r);

    CHECK(get_status("/hello/%zz") == 400);
}

static void test_keep_alive_and_http10(void)
{
    client c;
    CHECK(client_open(&c));
    for (int i = 0; i < 3; i++) {
        resp r;
        CHECK(client_send(&c, "GET /health HTTP/1.1\r\nHost: t\r\n\r\n") && client_read(&c, &r, false));
        CHECK(r.status == 200);
        resp_free(&r);
    }
    client_close(&c);

    /* HTTP/1.0 closes unless asked not to. */
    CHECK(client_open(&c));
    resp r;
    CHECK(client_send(&c, "GET /health HTTP/1.0\r\n\r\n") && client_read(&c, &r, false));
    CHECK(r.status == 200 && strncmp(r.head, "HTTP/1.1 200", 12) == 0);
    resp_free(&r);
    CHECK(wait_closed(&c, 2000) >= 0);
    client_close(&c);

    CHECK(client_open(&c));
    CHECK(client_send(&c, "GET /health HTTP/1.0\r\nConnection: keep-alive\r\n\r\n") &&
          client_read(&c, &r, false));
    CHECK(r.status == 200 && hdr_is(&r, "Connection", "keep-alive"));
    resp_free(&r);
    CHECK(client_send(&c, "GET /health HTTP/1.0\r\n\r\n") && client_read(&c, &r, false));
    CHECK(r.status == 200);
    resp_free(&r);
    client_close(&c);

    /* Connection: close is honoured. */
    CHECK(client_open(&c));
    CHECK(client_send(&c, "GET /health HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n") &&
          client_read(&c, &r, false));
    CHECK(r.status == 200 && hdr_is(&r, "Connection", "close"));
    resp_free(&r);
    CHECK(wait_closed(&c, 2000) >= 0);
    client_close(&c);
}

static void test_pipelining(void)
{
    client c;
    CHECK(client_open(&c));
    CHECK(client_send(&c, "GET /hello/a HTTP/1.1\r\nHost: t\r\n\r\n"
                          "GET /hello/b HTTP/1.1\r\nHost: t\r\n\r\n"
                          "POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 3\r\n\r\nxyz"
                          "GET /hello/c HTTP/1.1\r\nHost: t\r\n\r\n"));
    static const char *const want[] = { "Hello, a!", "Hello, b!", "received 3 bytes", "Hello, c!" };
    for (size_t i = 0; i < 4; i++) {
        resp r;
        CHECK(client_read(&c, &r, false) && r.status == 200);
        CHECK(body_has(&r, want[i]));
        resp_free(&r);
    }
    client_close(&c);
}

static void test_head(void)
{
    client c;
    CHECK(client_open(&c));
    resp h, g;
    CHECK(client_send(&c, "HEAD / HTTP/1.1\r\nHost: t\r\n\r\n") && client_read(&c, &h, true));
    CHECK(h.status == 200 && h.body_len == 0);
    const char *cl = hdr(&h, "Content-Length");
    size_t head_cl = cl ? (size_t)strtoull(cl, NULL, 10) : 0;
    /* If HEAD had sent a body, it would be read here as the start of the next response. */
    CHECK(client_send(&c, "GET / HTTP/1.1\r\nHost: t\r\n\r\n") && client_read(&c, &g, false));
    CHECK(g.status == 200 && g.body_len > 0 && g.body_len == head_cl);
    resp_free(&h);
    resp_free(&g);

    CHECK(client_send(&c, "HEAD /static/big.bin HTTP/1.1\r\nHost: t\r\n\r\n") && client_read(&c, &h, true));
    CHECK(h.status == 200 && hdr(&h, "Content-Length") && strtoull(hdr(&h, "Content-Length"), NULL, 10) ==
                                                              BIG_FILE_SIZE);
    resp_free(&h);
    CHECK(client_send(&c, "GET /health HTTP/1.1\r\nHost: t\r\n\r\n") && client_read(&c, &g, false));
    CHECK(g.status == 200 && body_has(&g, "ok"));
    resp_free(&g);
    client_close(&c);
}

static void test_static(void)
{
    resp r;
    CHECK(get("/static/site.css", &r) && r.status == 200);
    CHECK(hdr_is(&r, "Content-Type", "text/css; charset=utf-8"));
    CHECK(hdr_is(&r, "Cache-Control", "no-cache"));
    CHECK(r.body && strcmp(r.body, "body { margin: 2rem; }\n") == 0);
    char etag[128] = "";
    if (hdr(&r, "ETag"))
        snprintf(etag, sizeof etag, "%s", hdr(&r, "ETag"));
    CHECK(etag[0] == '"');
    resp_free(&r);

    char req[512];
    snprintf(req, sizeof req, "GET /static/site.css HTTP/1.1\r\nHost: t\r\nIf-None-Match: %s\r\n\r\n", etag);
    CHECK(fetch(req, &r) && r.status == 304 && r.body_len == 0);
    CHECK(hdr(&r, "Content-Length") == NULL);
    resp_free(&r);
    CHECK(status_of("GET /static/site.css HTTP/1.1\r\nHost: t\r\nIf-None-Match: \"other\"\r\n\r\n") == 200);

    CHECK(get("/static/alias.css", &r) && r.status == 200 && body_has(&r, "margin"));
    resp_free(&r);

    CHECK(get("/static", &r) && r.status == 301 && hdr_is(&r, "Location", "/static/"));
    resp_free(&r);
    CHECK(get("/static/", &r) && r.status == 200 && body_has(&r, "static index"));
    CHECK(hdr_is(&r, "Content-Type", "text/html; charset=utf-8"));
    resp_free(&r);
    CHECK(get("/static/docs?x=1", &r) && r.status == 301 && hdr_is(&r, "Location", "/static/docs/?x=1"));
    resp_free(&r);
    CHECK(get("/static/docs/", &r) && r.status == 200 && body_has(&r, "docs index"));
    resp_free(&r);

    /* Things that must not be served. */
    static const char *const refused[] = {
        "/static/../hello/x",   "/static/%2e%2e/%2e%2e/etc/passwd", "/static/..%2f..%2fetc%2fpasswd",
        "/static/.hidden",      "/static/%2ehidden",                "/static/escape.txt",
        "/static/up.txt",       "/static/missing.css",              "/static//site.css",
        "/static/docs/../.hidden", "/static/site.css%00.png",       "/static/a%5c..%5csite.css",
    };
    for (size_t i = 0; i < sizeof refused / sizeof refused[0]; i++) {
        resp x;
        bool ok = get(refused[i], &x);
        if (!ok || x.status != 404 || body_has(&x, "root:") || body_has(&x, "must never")) {
            fprintf(stderr, "  %s -> %d\n", refused[i], x.status);
            CHECK(false);
        }
        resp_free(&x);
    }

    /* A file bigger than one sendfile() chunk arrives whole and correct. */
    CHECK(get("/static/big.bin", &r) && r.status == 200 && r.body_len == BIG_FILE_SIZE);
    CHECK(hdr_is(&r, "Content-Type", "application/octet-stream"));
    bool same = r.body_len == BIG_FILE_SIZE;
    for (size_t i = 0; same && i < r.body_len; i++)
        same = (unsigned char)r.body[i] == big_byte(i);
    CHECK(same);
    resp_free(&r);
}

static void test_post(void)
{
    resp r;
    CHECK(fetch("POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 11\r\n\r\nhello world", &r));
    CHECK(r.status == 200 && body_has(&r, "received 11 bytes"));
    resp_free(&r);

    CHECK(fetch("POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n"
                "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
                &r));
    CHECK(r.status == 200 && body_has(&r, "received 11 bytes"));
    resp_free(&r);

    CHECK(fetch("POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\n\r\n", &r));
    CHECK(r.status == 200 && body_has(&r, "received 0 bytes"));
    resp_free(&r);

    /* Expect: 100-continue: the server says go ahead before the body is sent. */
    client c;
    CHECK(client_open(&c));
    CHECK(client_send(&c, "POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n"));
    CHECK(client_read(&c, &r, false) && r.status == 100);
    resp_free(&r);
    CHECK(client_send(&c, "abcd") && client_read(&c, &r, false));
    CHECK(r.status == 200 && body_has(&r, "received 4 bytes"));
    resp_free(&r);
    client_close(&c);

    /* A body that arrives slowly, a byte at a time. */
    CHECK(client_open(&c));
    CHECK(client_send(&c, "POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\n\r\n"));
    for (int i = 0; i < 5; i++) {
        sleep_ms(20);
        CHECK(send_all(c.fd, "x", 1));
    }
    CHECK(client_read(&c, &r, false) && r.status == 200 && body_has(&r, "received 5 bytes"));
    resp_free(&r);
    client_close(&c);
}

static void test_limits(void)
{
    size_t n = 20000;
    char *big = malloc(n + 128);
    CHECK(big != NULL);
    if (!big)
        return;

    /* Headers over the 16 KiB default. */
    int o = snprintf(big, n + 128, "GET / HTTP/1.1\r\nHost: t\r\nX-Big: ");
    memset(big + o, 'a', n);
    memcpy(big + o + n, "\r\n\r\n", 5);
    client c;
    resp r;
    CHECK(client_open(&c));
    CHECK(client_send(&c, big) && client_read(&c, &r, false) && r.status == 431);
    CHECK(hdr_is(&r, "Connection", "close"));
    resp_free(&r);
    CHECK(wait_closed(&c, 3000) >= 0);
    client_close(&c);
    free(big);

    /* A body over --max-body-bytes is refused from the headers alone... */
    CHECK(client_open(&c));
    CHECK(client_send(&c, "POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 100000\r\n\r\n"));
    CHECK(client_read(&c, &r, false) && r.status == 413);
    resp_free(&r);
    CHECK(wait_closed(&c, 3000) >= 0);
    client_close(&c);

    /* ...and when the client sends it anyway, it still gets the 413 rather than a reset. */
    size_t blen = 100000;
    char *req = malloc(blen + 128);
    CHECK(req != NULL);
    if (!req)
        return;
    o = snprintf(req, 128, "POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: %zu\r\n\r\n", blen);
    memset(req + o, 'b', blen);
    CHECK(client_open(&c));
    CHECK(send_all(c.fd, req, (size_t)o + blen));
    CHECK(client_read(&c, &r, false) && r.status == 413);
    resp_free(&r);
    client_close(&c);
    free(req);

    /* Chunked bodies are counted as they arrive. */
    CHECK(client_open(&c));
    CHECK(client_send(&c, "POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n"));
    char chunk[8192 + 16];
    int ch = snprintf(chunk, sizeof chunk, "2000\r\n");
    memset(chunk + ch, 'c', 8192);
    memcpy(chunk + ch + 8192, "\r\n", 2);
    bool sent = true;
    for (int i = 0; i < 10 && sent; i++)
        sent = send_all(c.fd, chunk, (size_t)ch + 8192 + 2);
    CHECK(client_read(&c, &r, false) && r.status == 413);
    resp_free(&r);
    client_close(&c);
}

static void test_bad_requests(void)
{
    CHECK(status_of("HELLO\r\n\r\n") == 400);
    CHECK(status_of("GET / HTTP/1.1\r\n\r\n") == 400); /* no Host */
    CHECK(status_of("GET http://example.com/ HTTP/1.1\r\nHost: t\r\n\r\n") == 400);
    CHECK(status_of("GET * HTTP/1.1\r\nHost: t\r\n\r\n") == 400);
    CHECK(status_of("POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n"
                    "0\r\n\r\n") == 400);
    CHECK(status_of("POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabcd") ==
          400);
    CHECK(status_of("GET / HTTP/1.1\r\nHost: t\r\nBad Header: x\r\n\r\n") == 400);
    CHECK(status_of("GET / HTTP/1.1\r\nHost: t\r\n X-Folded: y\r\n\r\n") == 400);
    CHECK(status_of("GET / HTTP/9.9\r\nHost: t\r\n\r\n") == 400);

    char deep[256];
    size_t o = 0;
    for (int i = 0; i < 40; i++)
        o += (size_t)snprintf(deep + o, sizeof deep - o, "/a");
    CHECK(get_status(deep) == 414);

    /* After an error the connection is closed, even if more requests were sent. */
    client c;
    resp r;
    CHECK(client_open(&c));
    CHECK(client_send(&c, "HELLO\r\n\r\nGET /health HTTP/1.1\r\nHost: t\r\n\r\n"));
    CHECK(client_read(&c, &r, false) && r.status == 400);
    resp_free(&r);
    CHECK(wait_closed(&c, 3000) >= 0);
    client_close(&c);
}

static void test_timeouts(void)
{
    /* Headers that never finish ("slowloris"): closed after --header-timeout (1 s). */
    client c;
    CHECK(client_open(&c));
    CHECK(client_send(&c, "GET / HTTP/1.1\r\nHost: t\r\n"));
    long waited = wait_closed(&c, 5000);
    CHECK(waited >= 700 && waited <= 3000);
    client_close(&c);

    /* Dribbling a header byte now and then doesn't extend the deadline. */
    CHECK(client_open(&c));
    CHECK(client_send(&c, "GET / HTTP/1.1\r\n"));
    uint64_t t0 = now_ms();
    bool open = true;
    while (open && now_ms() - t0 < 4000) {
        sleep_ms(200);
        open = send_all(c.fd, "X", 1);
        struct pollfd pfd = { .fd = c.fd, .events = POLLIN };
        if (poll(&pfd, 1, 0) > 0)
            open = false;
    }
    CHECK(!open && now_ms() - t0 <= 3000);
    client_close(&c);

    /* An idle keep-alive connection closes after --keepalive-timeout (2 s). */
    CHECK(client_open(&c));
    resp r;
    CHECK(client_send(&c, "GET /health HTTP/1.1\r\nHost: t\r\n\r\n") && client_read(&c, &r, false));
    resp_free(&r);
    waited = wait_closed(&c, 6000);
    CHECK(waited >= 1500 && waited <= 4000);
    client_close(&c);

    /* So does a connection that never sends anything. */
    CHECK(client_open(&c));
    waited = wait_closed(&c, 6000);
    CHECK(waited >= 0 && waited <= 4000);
    client_close(&c);
}

static void test_worker_crash(void)
{
    resp r;
    CHECK(!get("/crash", &r)); /* the connection drops with no response */
    resp_free(&r);
    int good = 0;
    for (int i = 0; i < 20; i++)
        good += get_status("/health") == 200;
    CHECK(good == 20);
    /* Give the master time to replace the worker before the next test. */
    sleep_ms(300);
}

static void restart_load_child(int wfd, uint64_t until)
{
    int counts[2] = { 0, 0 }; /* ok, failed */
    while (now_ms() < until) {
        resp r;
        bool ok = fetch("GET /health HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", &r) &&
                  r.status == 200 && body_has(&r, "ok");
        resp_free(&r);
        counts[ok ? 0 : 1]++;
    }
    ssize_t w = write(wfd, counts, sizeof counts);
    _exit(w == (ssize_t)sizeof counts ? 0 : 1);
}

static void test_rolling_restart(void)
{
    enum { CLIENTS = 4 };
    int pfd[2];
    CHECK(pipe(pfd) == 0);
    uint64_t until = now_ms() + 3500;
    pid_t kids[CLIENTS];
    for (int i = 0; i < CLIENTS; i++) {
        kids[i] = fork();
        if (kids[i] == 0) {
            close(pfd[0]);
            restart_load_child(pfd[1], until);
        }
    }
    close(pfd[1]);

    sleep_ms(700);
    CHECK(kill(server_pid, SIGHUP) == 0);
    sleep_ms(1200);
    CHECK(kill(server_pid, SIGHUP) == 0);

    int ok = 0, failed = 0;
    for (int i = 0; i < CLIENTS; i++) {
        int counts[2];
        if (read(pfd[0], counts, sizeof counts) == (ssize_t)sizeof counts) {
            ok += counts[0];
            failed += counts[1];
        } else {
            failed++;
        }
    }
    close(pfd[0]);
    for (int i = 0; i < CLIENTS; i++) {
        int st;
        if (kids[i] > 0)
            waitpid(kids[i], &st, 0);
    }
    printf("  rolling restart: %d requests ok, %d failed\n", ok, failed);
    CHECK(failed == 0);
    CHECK(ok >= 100);

    /* The server is still there and still serving. */
    CHECK(get_status("/health") == 200);
}

static void test_graceful_stop(void)
{
    /* A request that is in flight when the stop begins still gets its answer. */
    client c;
    CHECK(client_open(&c));
    CHECK(client_send(&c, "POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 6\r\n\r\nabc"));
    sleep_ms(100);
    CHECK(kill(server_pid, SIGTERM) == 0);
    sleep_ms(200);
    resp r;
    CHECK(client_send(&c, "def") && client_read(&c, &r, false));
    CHECK(r.status == 200 && body_has(&r, "received 6 bytes") && hdr_is(&r, "Connection", "close"));
    resp_free(&r);
    client_close(&c);

    int st = wait_server(10000);
    CHECK(st != -1 && WIFEXITED(st) && WEXITSTATUS(st) == 0);

    /* Nothing is listening any more. */
    int fd = connect_raw();
    CHECK(fd < 0);
    if (fd >= 0)
        close(fd);
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s path/to/hello\n", argv[0]);
        return 2;
    }
    signal(SIGPIPE, SIG_IGN);
    if (!make_www()) {
        perror("can't create the test web directory");
        return 1;
    }
    if (!start_server(argv[1])) {
        fprintf(stderr, "the server didn't start; see itest-server.log\n");
        if (server_pid > 0) {
            kill(server_pid, SIGKILL);
            waitpid(server_pid, NULL, 0);
        }
        remove_www();
        return 1;
    }

    RUN(test_pages);
    RUN(test_escaping);
    RUN(test_keep_alive_and_http10);
    RUN(test_pipelining);
    RUN(test_head);
    RUN(test_static);
    RUN(test_post);
    RUN(test_limits);
    RUN(test_bad_requests);
    RUN(test_timeouts);
    RUN(test_worker_crash);
    RUN(test_rolling_restart);
    RUN(test_graceful_stop);

    if (server_pid > 0) {
        kill(server_pid, SIGKILL);
        waitpid(server_pid, NULL, 0);
    }
    remove_www();
    printf("%d checks, %d failed\n", checks, failures);
    return failures ? 1 : 0;
}
