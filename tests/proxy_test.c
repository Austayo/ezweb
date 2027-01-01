/* The reverse proxy, in inline and coroutine mode: what the app behind gets to see, what comes back from
 * it, and what happens when it's slow, broken, gone or up to no good. The app behind is a small one in
 * here that does as its paths say.
 *
 *   ez_proxy_test path/to/ez_proxy_app
 *
 * The server's log goes to proxy-server.log in the current directory. */
#include "testlib.h"

#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/un.h>

#define MB (1024LL * 1024)

static const char *exe;
static bool coroutines;
static char unix_path[64];
static unsigned short app_port; /* where the app behind listens, whenever it's up */

/* ---- The app behind ---- */

/* What it has seen, in memory it shares with the tests. */
static struct {
    int conns, requests, left; /* left: a visitor's connection closed while it was sending */
    long long written;
} *app;

static int app_listen(int family)
{
    int fd = socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0), one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (family == AF_UNIX) {
        struct sockaddr_un sa = { .sun_family = AF_UNIX };
        snprintf(sa.sun_path, sizeof sa.sun_path, "%s", unix_path);
        unlink(unix_path);
        return bind(fd, (struct sockaddr *)&sa, sizeof sa) == 0 && listen(fd, 512) == 0 ? fd : -1;
    }
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(app_port) };
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return bind(fd, (struct sockaddr *)&sa, sizeof sa) == 0 && listen(fd, 512) == 0 ? fd : -1;
}

static long long num(const char *req, const char *name, long long def)
{
    char key[24];
    snprintf(key, sizeof key, "%s=", name);
    const char *eol = strstr(req, "\r\n"), *p = strstr(req, key);
    return p && p < eol ? atoll(p + strlen(key)) : def;
}

static void fill(char *p, size_t n, long long at)
{
    for (size_t i = 0; i < n; i++)
        p[i] = (char)('a' + (at + (long long)i) / 7 % 26);
}

static bool right(const char *p, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (p[i] != (char)('a' + i / 7 % 26))
            return false;
    return true;
}

static bool say(int fd, const char *s)
{
    return send_all(fd, s, strlen(s));
}

/* Answers that come as they are, by number. */
static const char *const raw[] = {
    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    /* 1 to 23: broken in ways that could be read differently. */
    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nok!",
    "HTTP/1.1 200 OK\r\nContent-Length: 2, 2\r\n\r\nok",
    "HTTP/1.1 200 OK\r\nContent-Length: +2\r\n\r\nok",
    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
    "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
    "HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
    "HTTP/1.1 200 OK\nContent-Length: 2\n\nok\r\n\r\n",
    "HTTP/1.1 200 OK\r\nContent-Length : 2\r\n\r\nok",
    "HTTP/1.1 200 OK\r\nX: a\r\n b\r\nContent-Length: 2\r\n\r\nok",
    "HTTP/1.1 200 OK\r\nno colon\r\nContent-Length: 2\r\n\r\nok",
    "HTTP/1.1 200 OK\r\nX: a\rb\r\nContent-Length: 2\r\n\r\nok",
    "HTTP/1.1 200 OK\r\nX: a\nSet-Cookie: b\r\nContent-Length: 2\r\n\r\nok",
    "HTTP/1.1 999 Odd\r\nContent-Length: 2\r\n\r\nok",
    "HTTP/1.1 20 OK\r\nContent-Length: 2\r\n\r\nok",
    "HTTP/2 200\r\nContent-Length: 2\r\n\r\nok",
    "HTTP/1.1  200 OK\r\nContent-Length: 2\r\n\r\nok",
    "ICY 200 OK\r\nContent-Length: 2\r\n\r\nok",
    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: upgrade\r\n\r\n",
    "220 mail.example.com ESMTP\r\n\r\n",
    "\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    "HTTP/1.1 200 OK\r\n: empty\r\nContent-Length: 2\r\n\r\nok",
    "HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999\r\n\r\nok",
    /* 24 to 29: the headers are fine, what follows isn't. */
    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\nzz\r\n",
    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nokay\r\n0\r\n\r\n",
    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\nok\r\n0\r\n\r\n",
    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n-1\r\n",
    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n",
    "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nok",
    /* 30 on: unusual, and right. */
    "HTTP/1.1 200\r\nContent-Length: 2\r\n\r\nok",
    "HTTP/1.0 200 OK\r\n\r\nok",
    "HTTP/1.1 200 OK\r\ncontent-length:2\r\nX-Empty:\r\n\r\nok",
    "HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n1;a=b;c=\"d\"\r\no\r\n01\r\nk\r\n000\r\nX-Trailer: gone\r\n\r\n",
    "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
};
enum { RAW_BAD = 1, RAW_BAD_BODY = 24, RAW_GOOD = 30, RAW_ALL = sizeof raw / sizeof raw[0] };

#define AGREED "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"

/* Agreeing to a WebSocket in ways that don't count, by number. */
static const char *const no_ws[] = {
    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
    "Sec-WebSocket-Accept: S3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
    "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n" AGREED "\r\n",
    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\nConnection: Upgrade\r\n" AGREED "\r\n",
    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n" AGREED "\r\n",
    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nContent-Length: 5\r\n" AGREED "\r\n",
    "HTTP/1.0 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" AGREED "\r\n",
};
enum { NO_WS = sizeof no_ws / sizeof no_ws[0] };

/* /ws: agrees to a WebSocket and does as the path says. What goes back and forth here isn't in frames,
 * which ez_ws_test sees to: the proxy has no business knowing. */
static bool app_websocket(int fd, const char *req)
{
    static char buf[65536];
    long long n = num(req, "n", 0), at = 0;
    if (strncmp(req, "GET /ws/no", 10) == 0) {
        (void)say(fd, no_ws[num(req, "i", 0)]);
        app->written = recv(fd, buf, sizeof buf, 0); /* nothing of what the visitor sends may get here */
        return false;
    }
    sleep_ms((unsigned)num(req, "late", 0));
    (void)say(fd, "HTTP/1.1 101 Switching Protocols\r\nupgrade: WebSocket\r\nconnection: x, upgrade\r\n"
                  "Sec-WebSocket-Protocol: chat\r\nSec-WebSocket-Extensions: permessage-deflate\r\n"
                  "Set-Cookie: a=1\r\nX-Frame-Options: DENY\r\n" AGREED "\r\nfirst words|");
    if (strncmp(req, "GET /ws/bye", 11) == 0)
        return false;
    if (strncmp(req, "GET /ws/flood", 13) == 0) {
        app->written = 0;
        while (at < n) {
            size_t k = (long long)sizeof buf > n - at ? (size_t)(n - at) : sizeof buf;
            fill(buf, k, at);
            if (!send_all(fd, buf, k)) {
                app->left++;
                return false;
            }
            app->written = at += (long long)k;
        }
        return false;
    }
    if (strncmp(req, "GET /ws/sink", 12) == 0) { /* takes its time, then counts */
        sleep_ms((unsigned)num(req, "ms", 300));
        bool good = true;
        while (at < n) {
            ssize_t k = recv(fd, buf, sizeof buf, 0);
            if (k <= 0)
                return false;
            for (ssize_t i = 0; i < k; i++)
                good = good && buf[i] == (char)('a' + (at + i) / 7 % 26);
            at += k;
        }
        (void)say(fd, good ? "all there" : "garbled");
        return false;
    }
    for (;;) { /* an echo, for as long as there's somebody there */
        ssize_t k = recv(fd, buf, sizeof buf, 0);
        if (k <= 0) {
            app->left++;
            return false;
        }
        (void)send_all(fd, buf, (size_t)k);
    }
}

/* One request on fd. False when the connection is to be closed. */
static bool app_answer(int fd, const char *req, size_t head, size_t len, int conn, int nth)
{
    static char buf[65536];
    char h[512];
    const char *path = strchr(req, ' ') + 1;
#define IS(p) (strncmp(path, p, strlen(p)) == 0)
    bool no_body = strncmp(req, "HEAD ", 5) == 0;
    if (IS("/raw")) {
        const char *all = raw[num(req, "n", 0)], *rest = num(req, "split", 0) ? strstr(all, "\r\n\r\n") + 4 : all;
        (void)send_all(fd, all, (size_t)(rest - all));
        sleep_ms(rest > all ? 60 : 0);
        (void)say(fd, rest);
        return false;
    }
    if (IS("/big") || IS("/chunked") || IS("/to-close")) {
        long long n = num(req, "n", 1000), at = 0;
        bool chunked = IS("/chunked"), to_close = IS("/to-close");
        snprintf(h, sizeof h, "HTTP/1.1 200 OK\r\nContent-Type: text/x-test\r\n");
        if (!to_close)
            snprintf(h + strlen(h), sizeof h - strlen(h), chunked ? "Transfer-Encoding: chunked\r\n" : "Content-Length: %lld\r\n", n);
        app->written = 0;
        if (!say(fd, h) || !say(fd, "\r\n"))
            return false;
        while (at < n && !no_body) {
            size_t k = chunked ? 1 + (size_t)(at * 31 % 50000) : sizeof buf;
            k = (long long)k > n - at ? (size_t)(n - at) : k;
            fill(buf, k, at);
            char size[24];
            snprintf(size, sizeof size, "%zx\r\n", k);
            if ((chunked && !say(fd, size)) || !send_all(fd, buf, k) || (chunked && !say(fd, "\r\n"))) {
                app->left++;
                return false;
            }
            app->written = at += (long long)k;
        }
        return (!chunked || no_body || say(fd, "0\r\n\r\n")) && !to_close;
    }
    if (IS("/live")) { /* quieter between events than it may otherwise be */
        (void)say(fd, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\n\r\n");
        for (long long i = 0; i < num(req, "n", 3); i++) {
            snprintf(h, sizeof h, "data: %lld\n\n", i);
            if (!say(fd, h)) {
                app->left++;
                return false;
            }
            sleep_ms((unsigned)num(req, "ms", 900));
        }
        return false;
    }
    if (IS("/ws"))
        return app_websocket(fd, req);
    if (IS("/quiet")) {
        (void)say(fd, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n12345");
        sleep_ms(3000);
        return false;
    }
    if (IS("/never")) {
        sleep_ms(3000);
        return false;
    }
    if (IS("/drop-second")) {
        if (nth > 1)
            return false;
    } else if (IS("/drop")) {
        return false;
    } else if (IS("/slow")) {
        sleep_ms((unsigned)num(req, "ms", 300));
    } else if (IS("/extra")) { /* and an answer nobody asked for, for the next visitor */
        snprintf(h, sizeof h, "HTTP/1.1 200 OK\r\nX-Conn: %d\r\nContent-Length: 2\r\n\r\nok"
                              "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nPOISON", conn);
        return say(fd, h);
    } else if (IS("/late-extra")) {
        bool ok = say(fd, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        sleep_ms(50);
        return ok && say(fd, "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nPOISON");
    } else if (IS("/headers")) {
        return say(fd, "HTTP/1.1 418 I'm a teapot\r\nContent-Type: application/x-tea\r\nContent-Length: 3\r\n"
                       "Set-Cookie: a=1; Path=/\r\nSet-Cookie: b=2\r\nX-Frame-Options: SAMEORIGIN\r\n"
                       "Connection: keep-alive, X-Hop\r\nX-Hop: no\r\nKeep-Alive: timeout=5\r\nProxy-Authenticate: no\r\n"
                       "X-Many: 1\r\nX-Many: 2\r\nServer: old\r\nLocation: /elsewhere\r\n\r\ntea");
    } else if (IS("/not-modified")) {
        return say(fd, "HTTP/1.1 304 Not Modified\r\nETag: \"x\"\r\nContent-Length: 1234\r\n\r\n");
    } else if (IS("/no-content")) {
        return say(fd, "HTTP/1.1 204 No Content\r\nX-Done: yes\r\n\r\n");
    } else if (IS("/many-headers")) {
        say(fd, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n");
        for (long long i = 1; i < num(req, "n", 60); i++) {
            snprintf(h, sizeof h, "X-H%lld: %lld\r\n", i, i);
            say(fd, h);
        }
        return say(fd, "\r\n");
    }
    /* Everything else: the request itself, as it came. */
    snprintf(h, sizeof h, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Conn: %d\r\nX-Nth: %d\r\nContent-Length: %zu\r\n%s\r\n",
             conn, nth, head + len, IS("/closing") ? "Connection: close\r\n" : "");
    return say(fd, h) && (no_body || send_all(fd, req, head + len)) && !IS("/closing");
#undef IS
}

static void app_serve(int fd, int conn)
{
    client c = { .fd = fd };
    for (int nth = 1;; nth++) {
        char *e;
        while (!(e = c.len ? memmem(c.buf, c.len, "\r\n\r\n", 4) : NULL))
            if (client_fill(&c) <= 0)
                return;
        size_t head = (size_t)(e - c.buf) + 4, len = 0;
        char *req = strndup(c.buf, head);
        char *cl = strcasestr(req, "\r\nContent-Length:");
        __atomic_add_fetch(&app->requests, 1, __ATOMIC_SEQ_CST);
        if (strstr(req, " /early")) { /* an answer before the body has come */
            (void)say(fd, "HTTP/1.1 413 Too Much\r\nContent-Length: 7\r\nConnection: close\r\n\r\nenough\n");
            shutdown(fd, SHUT_WR);
            sleep_ms(300);
            return;
        }
        if (cl)
            len = (size_t)atoll(cl + 17);
        while (c.len < head + len)
            if (client_fill(&c) <= 0)
                return;
        req = realloc(req, head + len + 1);
        memcpy(req, c.buf, head + len);
        req[head + len] = '\0';
        memmove(c.buf, c.buf + head + len, c.len - head - len);
        c.len -= head + len;
        bool stay = app_answer(fd, req, head, len, conn, nth);
        free(req);
        if (!stay)
            return;
    }
}

static pid_t app_pid = -1;

static bool start_old_app(int family)
{
    int fd = app_listen(family);
    if (fd < 0)
        return false;
    app_pid = fork();
    if (app_pid == 0) {
        setpgid(0, 0);
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        signal(SIGCHLD, SIG_IGN);
        for (;;) {
            int c = accept(fd, NULL, NULL);
            int conn = ++app->conns;
            if (c >= 0 && fork() == 0) {
                prctl(PR_SET_PDEATHSIG, SIGKILL);
                app_serve(c, conn);
                close(c);
                _exit(0);
            }
            close(c);
        }
    }
    setpgid(app_pid, app_pid);
    close(fd);
    return app_pid > 0;
}

static void stop_old_app(void)
{
    if (app_pid > 0) {
        kill(-app_pid, SIGKILL);
        waitpid(app_pid, NULL, 0);
        app_pid = -1;
    }
}

/* ---- Helpers ---- */

static bool start(const char *extra)
{
    port = pick_port();
    char port_s[16], target[96], second[96];
    snprintf(port_s, sizeof port_s, "%u", port);
    snprintf(target, sizeof target, "http://localhost:%u", app_port);
    snprintf(second, sizeof second, "unix:%s", unix_path);
    setenv("PROXY_MODE", coroutines ? "coroutine" : "inline", 1);
    setenv("PROXY_TARGET", target, 1);
    setenv("PROXY_SECOND", second, 1);
    char *const args[] = { (char *)exe, (char *)"--bind", (char *)"127.0.0.1", (char *)"--port", port_s,
                           (char *)"--workers", (char *)"1", (char *)extra, NULL };
    return start_server_args(args, "proxy-server.log");
}

static bool has(const resp *r, const char *s)
{
    bool ok = body_has(r, s);
    if (!ok)
        fprintf(stderr, "  no \"%s\" in: %.600s\n", s, r->body ? r->body : "(nothing)");
    return ok;
}

static bool has_not(const resp *r, const char *s)
{
    bool ok = r->body && !strcasestr(r->body, s);
    if (!ok)
        fprintf(stderr, "  \"%s\" in: %.600s\n", s, r->body ? r->body : "(nothing)");
    return ok;
}

static int count_header(const resp *r, const char *name)
{
    char key[64];
    snprintf(key, sizeof key, "\r\n%s:", name);
    int n = 0;
    for (const char *p = r->head; p && (p = strcasestr(p, key)); p += 2)
        n++;
    return n;
}

/* A GET whose answer has this status. */
static bool gives(const char *path, int status, resp *r)
{
    bool ok = get(path, r) && r->status == status;
    if (!ok)
        fprintf(stderr, "  %s: wanted %d, got %d %.200s\n", path, status, r->status, r->body ? r->body : "");
    return ok;
}

static bool is_status(const char *path, int status)
{
    resp r;
    bool ok = gives(path, status, &r);
    resp_free(&r);
    return ok;
}

/* ---- What the app behind gets ---- */

static void test_request(void)
{
    resp r;
    CHECK(fetch("GET /echo/a%20b%2Fc;d?x=%26&y=/../ HTTP/1.1\r\nHost: shop.example.com:81\r\nAccept: */*\r\nX-Twice: 1\r\nX-Twice: 2\r\n"
                "User-Agent: test\r\nAccept-Encoding: gzip\r\n\r\n", &r) && r.status == 200);
    CHECK(has(&r, "GET /echo/a%20b%2Fc;d?x=%26&y=/../ HTTP/1.1\r\nHost: shop.example.com:81\r\n"));
    CHECK(has(&r, "Accept: */*\r\nX-Twice: 1\r\nX-Twice: 2\r\nUser-Agent: test\r\nAccept-Encoding: gzip\r\n"));
    CHECK(has(&r, "\r\nX-Forwarded-For: 127.0.0.1\r\n") && has(&r, "\r\nX-Forwarded-Proto: http\r\n"));
    CHECK(has(&r, "\r\nX-Forwarded-Host: shop.example.com:81\r\n") && has_not(&r, "Content-Length") && has_not(&r, "Connection"));
    resp_free(&r);

    /* What the visitor says about themselves, in any spelling, and what's for this connection only. */
    CHECK(fetch("GET /echo HTTP/1.1\r\nHost: t\r\nX-Forwarded-For: 6.6.6.6\r\nX_Forwarded_For: 6.6.6.6\r\nx-forwarded_proto: gopher\r\n"
                "X-Forwarded-Host: evil\r\nX-Forwarded-Port: 666\r\nForwarded: for=6.6.6.6\r\nX-Real-IP: 6.6.6.6\r\nX_Real_IP: 6.6.6.6\r\n"
                "X-Remote-User: root\r\nx_remote_user: root\r\nX-REMOTE_User: root\r\nProxy: http://evil\r\n"
                "Connection: keep-alive, X-Hop , TE\r\nX-Hop: 1\r\nTE: trailers\r\nKeep-Alive: 5\r\nProxy-Connection: x\r\n"
                "Upgrade: h2c\r\nProxy-Authorization: x\r\nTrailer: x\r\nX-Kept: yes\r\n\r\n", &r) && r.status == 200);
    CHECK(has(&r, "X-Kept: yes\r\n") && has(&r, "\r\nX-Forwarded-For: 127.0.0.1\r\n"));
    static const char *const gone[] = { "6.6.6.6", "gopher", "evil", "666", "root", "remote", "x-hop", "te:", "keep-alive",
                                        "proxy-", "proxy:", "upgrade", "trailer", "connection", "real" };
    for (size_t i = 0; i < sizeof gone / sizeof gone[0]; i++)
        CHECK(has_not(&r, gone[i]));
    resp_free(&r);

    /* ezweb's own cookies stay behind; the others don't change. */
    CHECK(fetch("GET /echo HTTP/1.1\r\nHost: t\r\nCookie: a=1; ez_session=secret;b=\"2 3\"; ez_csrf=secret\r\nCookie: c=4\r\n\r\n", &r));
    CHECK(has(&r, "\r\nCookie: a=1; b=\"2 3\"; c=4\r\n") && has_not(&r, "secret"));
    resp_free(&r);
    CHECK(fetch("GET /echo HTTP/1.1\r\nHost: t\r\nCookie: ez_csrf=secret\r\n\r\n", &r) && has_not(&r, "cookie"));
    resp_free(&r);

    /* Bodies: with their length, however they came. */
    CHECK(fetch("POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nContent-Type: a/b\r\n\r\n3\r\nabc\r\n2;x=y\r\nde\r\n0\r\nT: x\r\n\r\n", &r));
    CHECK(has(&r, "\r\nContent-Length: 5\r\n\r\nabcde") && has(&r, "Content-Type: a/b") && has_not(&r, "chunked"));
    resp_free(&r);
    CHECK(fetch("POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\n\r\n", &r) && has(&r, "\r\nContent-Length: 0\r\n\r\n"));
    resp_free(&r);
    CHECK(fetch("PROPFIND /echo HTTP/1.1\r\nHost: t\r\nDepth: 1\r\n\r\n", &r) && has(&r, "PROPFIND /echo HTTP/1.1\r\n") && has(&r, "Depth: 1"));
    resp_free(&r);
    CHECK(fetch("TRACE /echo HTTP/1.1\r\nHost: t\r\nX: secret\r\n\r\n", &r) && r.status == 405 && has_not(&r, "secret"));
    resp_free(&r);
    /* No Host: the app's own. */
    CHECK(fetch("GET /echo HTTP/1.0\r\n\r\n", &r) && has(&r, " HTTP/1.1\r\nHost: localhost:") && has_not(&r, "forwarded-host"));
    resp_free(&r);
}

static void test_moved(void)
{
    resp r;
    CHECK(gives("/moved", 200, &r) && has(&r, "ezweb's own page") && hdr_is(&r, "X-Content-Type-Options", "nosniff"));
    resp_free(&r);
    int before = app->requests;
    CHECK(status_of("HEAD /moved HTTP/1.1\r\nHost: t\r\n\r\n") == 200 && app->requests == before);
    /* Only GET has moved. And no token: what the app behind makes of a form is its own business... */
    CHECK(fetch("POST /moved HTTP/1.1\r\nHost: t\r\nOrigin: http://t\r\nContent-Length: 3\r\n\r\na=1", &r) && r.status == 200);
    CHECK(has(&r, "POST /moved HTTP/1.1\r\n") && has(&r, "\r\n\r\na=1"));
    resp_free(&r);
    /* ...but ezweb's own are still protected. */
    CHECK(status_of("POST /form HTTP/1.1\r\nHost: t\r\nContent-Length: 3\r\n\r\na=1") == 403);
    CHECK(fetch("OPTIONS /moved HTTP/1.1\r\nHost: t\r\n\r\n", &r) && has(&r, "OPTIONS /moved"));
    resp_free(&r);
    /* The longer prefix, over a Unix socket, and a route under it. */
    CHECK(gives("/second/x", 200, &r) && has(&r, "GET /second/x HTTP/1.1\r\n"));
    resp_free(&r);
    CHECK(gives("/second/moved", 200, &r) && has(&r, "ezweb's own second page"));
    resp_free(&r);
    CHECK(gives("/secondary", 200, &r) && has(&r, "GET /secondary"));
    resp_free(&r);
}

static void test_user(void)
{
    resp r;
    char req[512], cookie[128] = "";
    CHECK(gives("/sign-in?user=ann%20b", 200, &r));
    const char *v = hdr(&r, "Set-Cookie");
    if (v)
        snprintf(cookie, sizeof cookie, "%.*s", (int)strcspn(v, ";"), v);
    resp_free(&r);
    snprintf(req, sizeof req, "GET /admin/x HTTP/1.1\r\nHost: t\r\nCookie: %s\r\nX-Remote-User: root\r\nX_Remote_User: root\r\n\r\n", cookie);
    CHECK(fetch(req, &r) && r.status == 200);
    CHECK(has(&r, "\r\nX-Remote-User: ann b\r\n") && has_not(&r, "root") && has_not(&r, "ez_session"));
    resp_free(&r);
    CHECK(is_status("/admin/x", 303) && is_status("/admin", 303));
    CHECK(gives("/echo", 200, &r) && has_not(&r, "remote-user"));
    resp_free(&r);
}

/* Ways to say /admin that only the app behind might see through. */
static void test_paths(void)
{
    static const char *const refused[] = {
        "/x/../admin", "/../admin", "/x/%2e%2e/admin", "/x/.%2E/admin", "//admin", "/x//admin", "/./admin", "/%2e/admin",
        "/x/..;/admin", "/x/..;a=b/admin", "/;/admin", "/x%2F..%2Fadmin", "/x%5c..%5cadmin", "/..%2fadmin", "/%2Fadmin",
        "/x/..", "/x/.", "/x%2F..", "/a%00b", "/a%0d%0ab", "/x%2F", "/x%2f%2fadmin",
    };
    int before = app->requests;
    for (size_t i = 0; i < sizeof refused / sizeof refused[0]; i++)
        CHECK(is_status(refused[i], 400));
    CHECK(app->requests == before);
    static const char *const fine[] = { "/", "/x/", "/a%2Fb", "/a;b=c", "/...", "/.well-known/x", "/..a", "/a..", "/%20", "/caf%C3%A9",
                                        "/a%5Cb", "/x?../../admin", "/x;" };
    for (size_t i = 0; i < sizeof fine / sizeof fine[0]; i++)
        CHECK(is_status(fine[i], 200));
    CHECK(app->requests == before + (int)(sizeof fine / sizeof fine[0]));
}

/* Behind another proxy: that one's word counts, from there. */
static void test_trusted(void)
{
    resp r;
    CHECK(fetch("GET /echo HTTP/1.1\r\nHost: inner\r\nX-Forwarded-For: 6.6.6.6, 192.0.2.7\r\nX-Forwarded-Proto: https\r\n"
                "X-Forwarded-Host: shop.example.com\r\n\r\n", &r) && r.status == 200);
    CHECK(has(&r, "\r\nX-Forwarded-For: 192.0.2.7\r\n") && has(&r, "\r\nX-Forwarded-Proto: https\r\n"));
    CHECK(has(&r, "\r\nX-Forwarded-Host: shop.example.com\r\n") && has(&r, "\r\nHost: inner\r\n") && has_not(&r, "6.6.6.6"));
    resp_free(&r);
}

/* ---- What comes back ---- */

static void test_answer(void)
{
    resp r;
    CHECK(gives("/headers", 418, &r) && r.body_len == 3 && hdr_is(&r, "Content-Type", "application/x-tea"));
    CHECK(count_header(&r, "Set-Cookie") == 2 && count_header(&r, "X-Many") == 2 && hdr_is(&r, "Server", "old"));
    CHECK(hdr_is(&r, "X-Frame-Options", "SAMEORIGIN") && count_header(&r, "X-Frame-Options") == 1);
    CHECK(!hdr(&r, "X-Content-Type-Options") && !hdr(&r, "Referrer-Policy") && hdr_is(&r, "Location", "/elsewhere"));
    CHECK(!hdr(&r, "X-Hop") && !hdr(&r, "Keep-Alive") && !hdr(&r, "Connection") && !hdr(&r, "Proxy-Authenticate"));
    CHECK(hdr_is(&r, "X-Front", "ezweb") && count_header(&r, "Date") == 1);
    resp_free(&r);

    client c;
    CHECK(client_open(&c)); /* everything over one connection, to see that it stays in step */
    static const char *const heads[] = { "/big?n=1234", "/chunked?n=1234", "/not-modified", "/no-content", "/headers" };
    static const int statuses[] = { 200, 200, 304, 204, 418 };
    for (int i = 0; i < 5; i++) {
        char req[128];
        snprintf(req, sizeof req, "HEAD %s HTTP/1.1\r\nHost: t\r\n\r\n", heads[i]);
        CHECK(client_send(&c, req) && client_read(&c, &r, true) && r.status == statuses[i]);
        CHECK(i != 0 || hdr_is(&r, "Content-Length", "1234"));
        CHECK(i != 1 || hdr_is(&r, "Transfer-Encoding", "chunked"));
        resp_free(&r);
    }
    CHECK(client_send(&c, "GET /not-modified HTTP/1.1\r\nHost: t\r\n\r\n") && client_read(&c, &r, true));
    CHECK(r.status == 304 && hdr_is(&r, "ETag", "\"x\""));
    resp_free(&r);
    CHECK(client_send(&c, "GET /no-content HTTP/1.1\r\nHost: t\r\n\r\n") && client_read(&c, &r, true));
    CHECK(r.status == 204 && hdr_is(&r, "X-Done", "yes"));
    resp_free(&r);
    /* Every way to frame a body, and every size. */
    static const long long sizes[] = { 0, 1, 1000, 70000, 30 * MB };
    for (int i = 0; i < 15; i++) {
        static const char *const kinds[] = { "/big", "/chunked", "/to-close" };
        char req[128];
        snprintf(req, sizeof req, "GET %s?n=%lld HTTP/1.1\r\nHost: t\r\n\r\n", kinds[i % 3], sizes[i / 3]);
        CHECK(client_send(&c, req) && (i % 3 == 0 ? client_read(&c, &r, false) : client_read_chunked(&c, &r)));
        CHECK(r.status == 200 && (long long)r.body_len == sizes[i / 3] && right(r.body, r.body_len));
        CHECK(hdr_is(&r, "Content-Type", "text/x-test"));
        resp_free(&r);
    }
    for (int i = RAW_GOOD; i < RAW_ALL; i++) {
        char req[64];
        snprintf(req, sizeof req, "GET /raw?n=%d HTTP/1.1\r\nHost: t\r\n\r\n", i);
        CHECK(client_send(&c, req) && (i == RAW_GOOD + 1 || i == RAW_GOOD + 3 ? client_read_chunked(&c, &r) : client_read(&c, &r, false)));
        CHECK(r.status == 200 && r.body_len == 2 && memcmp(r.body, "ok", 2) == 0 && !hdr(&r, "X-Trailer") && !hdr(&r, "Link"));
        resp_free(&r);
    }
    CHECK(client_send(&c, "GET /moved HTTP/1.1\r\nHost: t\r\n\r\n") && client_read(&c, &r, false) && has(&r, "ezweb's own"));
    resp_free(&r);
    client_close(&c);
    CHECK(gives("/many-headers?n=60", 200, &r) && hdr_is(&r, "X-H59", "59"));
    resp_free(&r);
    CHECK(is_status("/many-headers?n=100", 502));
}

static void test_broken_answers(void)
{
    client c;
    resp r;
    CHECK(client_open(&c));
    for (int i = RAW_BAD; i < RAW_BAD_BODY; i++) {
        char req[64];
        snprintf(req, sizeof req, "GET /raw?n=%d HTTP/1.1\r\nHost: t\r\n\r\n", i);
        bool ok = client_send(&c, req) && client_read(&c, &r, false) && r.status == 502 && has(&r, "our own page for 502") &&
                  hdr_is(&r, "X-Frame-Options", "DENY") && hdr_is(&r, "X-Front", "ezweb");
        if (!ok)
            fprintf(stderr, "  raw answer %d: got %d\n", i, r.status);
        CHECK(ok);
        resp_free(&r);
    }
    /* Nor when it's what follows the headers, if that comes along with them. */
    for (int i = RAW_BAD_BODY; i < RAW_BAD_BODY + 4; i++) {
        char req[64];
        snprintf(req, sizeof req, "GET /raw?n=%d HTTP/1.1\r\nHost: t\r\n\r\n", i);
        CHECK(client_send(&c, req) && client_read(&c, &r, false) && r.status == 502 && has(&r, "our own page for 502"));
        resp_free(&r);
    }
    client_close(&c);
    /* Once the status has gone, all there is left is to cut it short. */
    for (int i = RAW_BAD_BODY; i < RAW_GOOD; i++) {
        char req[64];
        snprintf(req, sizeof req, "GET /raw?split=1&n=%d HTTP/1.1\r\nHost: t\r\n\r\n", i);
        CHECK(client_open(&c) && client_send(&c, req));
        CHECK(!(i == RAW_GOOD - 1 ? client_read(&c, &r, false) : client_read_chunked(&c, &r)) && r.status == 200);
        CHECK(wait_closed(&c, 2000) >= 0);
        resp_free(&r);
        client_close(&c);
    }
}

/* ---- Connections to it ---- */

static int conn_of(const char *req, int *nth)
{
    resp r;
    int conn = fetch(req, &r) && r.status == 200 && hdr(&r, "X-Conn") ? atoi(hdr(&r, "X-Conn")) : -1;
    *nth = conn > 0 && hdr(&r, "X-Nth") ? atoi(hdr(&r, "X-Nth")) : -1;
    resp_free(&r);
    return conn;
}

static void test_reuse(void)
{
    static const char get_echo[] = "GET /echo HTTP/1.1\r\nHost: t\r\n\r\n";
    int nth, again;
    int conn = conn_of(get_echo, &nth);
    CHECK(conn > 0 && conn_of(get_echo, &again) == conn && again == nth + 1);
    /* A form gets a connection of its own... */
    int post = conn_of("POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 1\r\n\r\nx", &nth);
    CHECK(post > conn && nth == 1);
    /* ...which is as good as any afterwards. */
    CHECK(conn_of(get_echo, &nth) == post && nth == 2);
    int closing = conn_of("GET /closing HTTP/1.1\r\nHost: t\r\n\r\n", &nth);
    CHECK(closing > 0 && conn_of(get_echo, &nth) != closing);

    /* One that's closed just as it's used again: nobody notices, for what can be sent twice. */
    for (int i = 0; i < 5; i++)
        CHECK(is_status("/drop-second", 200));
    /* A form never is. */
    int before = app->requests;
    CHECK(status_of("POST /drop HTTP/1.1\r\nHost: t\r\nContent-Length: 1\r\n\r\nx") == 502);
    CHECK(app->requests == before + 1);
    CHECK(is_status("/drop", 502));

    /* An answer too many, along with the one that was asked for or while the connection isn't used: it's
     * not for the next visitor. */
    for (int i = 0; i < 6; i++) {
        resp r;
        CHECK(gives(i % 2 ? "/late-extra" : "/extra", 200, &r) && r.body_len == 2);
        resp_free(&r);
        if (i % 2)
            sleep_ms(100);
        CHECK(gives("/echo", 200, &r) && has(&r, "GET /echo") && has_not(&r, "POISON"));
        resp_free(&r);
    }
    /* Nor is that connection used again: there's no telling what else is on its way. */
    int odd = conn_of("GET /extra HTTP/1.1\r\nHost: t\r\n\r\n", &nth);
    CHECK(odd > 0 && conn_of(get_echo, &nth) != odd);
}

static void test_down(void)
{
    resp r;
    stop_old_app();
    CHECK(gives("/echo", 502, &r) && has(&r, "our own page for 502"));
    resp_free(&r);
    CHECK(is_status("/moved", 200)); /* ezweb's own pages don't mind */
    CHECK(start_old_app(AF_INET));
    CHECK(is_status("/echo", 200));
}

static void test_slow(void)
{
    client a[3];
    resp r;
    for (int i = 0; i < 3; i++)
        CHECK(client_open(&a[i]) && client_send(&a[i], "GET /slow?ms=500 HTTP/1.1\r\nHost: t\r\n\r\n"));
    sleep_ms(50);
    uint64_t t0 = now_ms();
    CHECK(is_status("/moved", 200) && is_status("/echo", 200) && now_ms() - t0 < 300); /* in both modes */
    for (int i = 0; i < 3; i++) {
        CHECK(client_read(&a[i], &r, false) && r.status == 200 && has(&r, "GET /slow"));
        resp_free(&r);
        client_close(&a[i]);
    }
    CHECK(now_ms() - t0 < 900); /* side by side */

    t0 = now_ms();
    CHECK(gives("/never", 504, &r) && has(&r, "our own page for 504"));
    resp_free(&r);
    CHECK(now_ms() - t0 >= 650 && now_ms() - t0 < 2000);
    /* Quiet part way through. */
    CHECK(client_open(&a[0]) && client_send(&a[0], "GET /quiet HTTP/1.1\r\nHost: t\r\n\r\n"));
    CHECK(!client_read(&a[0], &r, false) && r.status == 200 && wait_closed(&a[0], 100) >= 0);
    resp_free(&r);
    client_close(&a[0]);
}

/* Live updates: each as it comes, and with longer between them than the app may otherwise be quiet. */
static void test_live(void)
{
    client c;
    resp r;
    uint64_t t0 = now_ms();
    CHECK(client_open(&c) && client_send(&c, "GET /live?n=3&ms=900 HTTP/1.1\r\nHost: t\r\n\r\n"));
    while (!(c.len && memmem(c.buf, c.len, "data: 0", 7)) && client_fill(&c) > 0) {
    }
    CHECK(now_ms() - t0 < 500);
    CHECK(client_read_chunked(&c, &r) && has(&r, "data: 0\n\ndata: 1\n\ndata: 2\n\n") && now_ms() - t0 >= 2500);
    resp_free(&r);
    client_close(&c);
}

/* ---- Visitors ---- */

static void test_visitor_leaves(void)
{
    static const char *const paths[] = { "/big?n=100000000000", "/chunked?n=100000000000", "/live?n=1000&ms=50" };
    for (int i = 0; i < 3; i++) {
        int before = app->left;
        client c;
        char req[96];
        snprintf(req, sizeof req, "GET %s HTTP/1.1\r\nHost: t\r\n\r\n", paths[i]);
        CHECK(client_open(&c) && client_send(&c, req) && client_fill(&c) > 0);
        sleep_ms(50);
        client_close(&c);
        uint64_t t0 = now_ms();
        while (app->left == before && now_ms() - t0 < 3000)
            sleep_ms(10);
        CHECK(app->left == before + 1); /* the app hears about it */
    }
    CHECK(is_status("/echo", 200));
}

static void test_slow_visitor(void)
{
    client c;
    resp r;
    CHECK(client_open(&c) && client_send(&c, "GET /big?n=67108864 HTTP/1.1\r\nHost: t\r\n\r\n"));
    sleep_ms(1000); /* (longer than the app may be quiet: but it's not the app that is) */
    long long stalled = app->written;
    sleep_ms(200);
    CHECK(stalled < 40 * MB && app->written == stalled);
    CHECK(is_status("/echo", 200));
    CHECK(client_read(&c, &r, false) && (long long)r.body_len == 64 * MB && right(r.body, r.body_len));
    resp_free(&r);
    client_close(&c);
}

static void test_upload(void)
{
    size_t n = 1000000;
    char *req = malloc(n + 200);
    resp r;
    for (int i = 0; i < 2; i++) {
        int h = sprintf(req, "%s /%s HTTP/1.1\r\nHost: t\r\nContent-Length: %zu\r\n\r\n", i ? "PUT" : "POST", i ? "slow?ms=10" : "echo", n);
        fill(req + h, n, 0);
        req[h + (int)n] = '\0';
        CHECK(fetch(req, &r) && r.status == 200 && r.body_len > n && right(r.body + r.body_len - n, n));
        resp_free(&r);
    }
    /* The app has heard enough before it has it all. */
    int h = sprintf(req, "POST /early HTTP/1.1\r\nHost: t\r\nContent-Length: %zu\r\n\r\n", n);
    fill(req + h, n, 0);
    CHECK(fetch(req, &r) && r.status == 413 && has(&r, "enough"));
    resp_free(&r);
    free(req);
    CHECK(status_of("POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 2000000\r\n\r\n") == 413); /* ezweb's own limit */
}

static void test_many(void)
{
    enum { N = 80 };
    client cs[N];
    for (int i = 0; i < N; i++) {
        char req[96];
        snprintf(req, sizeof req, "GET /%s&i=%d HTTP/1.1\r\nHost: t\r\n\r\n", i % 2 ? "slow?ms=100" : "big?n=300000", i);
        CHECK(client_open(&cs[i]) && client_send(&cs[i], req));
    }
    for (int i = 0; i < N; i++) {
        resp r;
        char own[32];
        snprintf(own, sizeof own, "&i=%d HTTP", i);
        CHECK(client_read(&cs[i], &r, false) && r.status == 200);
        CHECK(i % 2 ? has(&r, own) : r.body_len == 300000 && right(r.body, r.body_len)); /* each their own */
        resp_free(&r);
        client_close(&cs[i]);
    }
}

/* ---- WebSockets ---- */

#define ASK_WITH(path, connection, more)                                                                          \
    "GET " path " HTTP/1.1\r\nHost: t\r\nConnection: " connection "\r\nUpgrade: websocket\r\n"                     \
    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n" more "\r\n"
#define ASK(path) ASK_WITH(path, "Upgrade", "")

/* Reads until want has come, and takes it all out of the buffer. */
static bool hears(client *c, const char *want)
{
    size_t n = strlen(want);
    while (c->len < n)
        if (client_fill(c) <= 0)
            break;
    bool ok = c->len == n && memcmp(c->buf, want, n) == 0;
    if (!ok)
        fprintf(stderr, "  wanted \"%s\", got \"%.*s\"\n", want, (int)(c->len < 200 ? c->len : 200), c->len ? c->buf : "");
    c->len = 0;
    return ok;
}

static bool ws_open(client *c, const char *ask)
{
    resp r;
    bool ok = client_open(c) && client_send(c, ask) && client_read(c, &r, false) && r.status == 101;
    if (!ok)
        fprintf(stderr, "  no WebSocket: %.300s\n", ask);
    resp_free(&r);
    return ok;
}

static bool app_heard_leave(int before)
{
    uint64_t t0 = now_ms();
    while (app->left == before && now_ms() - t0 < 3000)
        sleep_ms(10);
    return app->left == before + 1;
}

/* How many open connections from or to this port the kernel checks on while they're quiet. */
static int probed(bool to, unsigned wanted)
{
    FILE *f = fopen("/proc/net/tcp", "r");
    char line[512];
    int n = 0;
    while (f && fgets(line, sizeof line, f)) {
        unsigned from_port, to_port, state, timer;
        if (sscanf(line, " %*d: %*x:%x %*x:%x %x %*x:%*x %x:", &from_port, &to_port, &state, &timer) == 4)
            n += (to ? to_port : from_port) == wanted && state == 1 && timer == 2;
    }
    if (f)
        fclose(f);
    return n;
}

static void test_ws(void)
{
    client c;
    resp r;
    CHECK(client_open(&c) && client_send(&c, ASK_WITH("/ws", "keep-alive, Upgrade", "Sec-WebSocket-Protocol: chat\r\n")));
    CHECK(client_read(&c, &r, false) && r.status == 101 && hdr_is(&r, "Connection", "Upgrade") &&
          hdr_is(&r, "Upgrade", "websocket") && count_header(&r, "Upgrade") == 1 && count_header(&r, "Connection") == 1 &&
          hdr_is(&r, "Sec-WebSocket-Accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") && hdr_is(&r, "Sec-WebSocket-Protocol", "chat") &&
          hdr_is(&r, "Sec-WebSocket-Extensions", "permessage-deflate") && hdr_is(&r, "X-Front", "ezweb") &&
          hdr_is(&r, "Set-Cookie", "a=1") && hdr_is(&r, "X-Frame-Options", "DENY") && !hdr(&r, "Content-Length"));
    resp_free(&r);
    CHECK(hears(&c, "first words|")); /* which came along with the headers */
    /* Any bytes go, and both may be quiet for longer than an app may take to answer. */
    for (int i = 0; i < 3; i++) {
        CHECK(send_all(c.fd, "a\0\xff\r\n\r\n|", 8) && client_fill(&c) > 0);
        while (c.len < 8 && client_fill(&c) > 0) {
        }
        CHECK(c.len == 8 && memcmp(c.buf, "a\0\xff\r\n\r\n|", 8) == 0);
        c.len = 0;
        sleep_ms(i == 0 ? 900 : 0);
    }
    CHECK(is_status("/moved", 200));
    sleep_ms(200); /* (until all of that has been acknowledged) */
    CHECK(probed(false, port) >= 1 && probed(true, app_port) >= 1); /* in case either loses its network */
    int before = app->left;
    client_close(&c);
    CHECK(app_heard_leave(before));

    /* What the visitor says before the app has agreed waits for it. */
    CHECK(client_open(&c) && client_send(&c, ASK("/ws?late=200") "early|") && client_read(&c, &r, false) && r.status == 101);
    resp_free(&r);
    while (c.len < 18 && client_fill(&c) > 0) {
    }
    CHECK(hears(&c, "first words|early|"));
    client_close(&c);

    /* The app's last words, with the visitor in the middle of something. */
    for (int i = 0; i < 20; i++) {
        CHECK(ws_open(&c, ASK("/ws/bye")));
        (void)client_send(&c, "are you there?");
        CHECK(hears(&c, "first words|") && client_fill(&c) == 0);
        client_close(&c);
    }
}

/* What the app gets to see, and when there's no WebSocket to be had. */
static void test_ws_asked(void)
{
    client c;
    resp r;
    /* (/echo answers 200, as an app does that has no WebSocket there.) */
    CHECK(client_open(&c) && client_send(&c, ASK_WITH("/echo", "x, Upgrade", "X: 1\r\nX-Remote-User: root\r\nOrigin: http://elsewhere\r\n")
                                                 "GET /admin HTTP/1.1\r\nHost: t\r\n\r\n"));
    CHECK(client_read(&c, &r, false) && r.status == 200 && has(&r, "\r\nConnection: Upgrade\r\n") && has(&r, "\r\nUpgrade: websocket\r\n") &&
          has(&r, "\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n") && has(&r, "\r\nOrigin: http://elsewhere\r\n") &&
          has(&r, "\r\nX-Forwarded-For: 127.0.0.1\r\n") && has_not(&r, "\r\nX: 1") && has_not(&r, "Remote-User") &&
          hdr_is(&r, "Connection", "close"));
    resp_free(&r);
    CHECK(c.len == 0 && client_fill(&c) == 0); /* and what came behind it isn't a request */
    client_close(&c);

    static const char *const ordinary[] = {
        "GET /echo HTTP/1.1\r\nHost: t\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n",
        "GET /echo HTTP/1.1\r\nHost: t\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\r\n",
        "GET /echo HTTP/1.1\r\nHost: t\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: short\r\n\r\n",
        "GET /echo HTTP/1.1\r\nHost: t\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        "GET /echo HTTP/1.0\r\nHost: t\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        "POST /echo HTTP/1.1\r\nHost: t\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nContent-Length: 0\r\n\r\n",
    };
    for (size_t i = 0; i < sizeof ordinary / sizeof ordinary[0]; i++) {
        CHECK(fetch(ordinary[i], &r) && r.status == 200 && has_not(&r, "\r\nUpgrade:") && has_not(&r, "\r\nConnection:") &&
              has_not(&r, "HTTP2-Settings"));
        resp_free(&r);
    }

    /* A 101 that isn't an agreement: the visitor gets no line to the app. */
    for (int i = 0; i < NO_WS; i++) {
        char ask[400];
        snprintf(ask, sizeof ask, ASK("/ws/no?i=%d") "GET /echo HTTP/1.1\r\nHost: t\r\n\r\n", i);
        app->written = -5;
        CHECK(client_open(&c) && client_send(&c, ask) && client_read(&c, &r, false) && r.status == 502 && has(&r, "our own page for 502"));
        resp_free(&r);
        CHECK(c.len == 0 && client_fill(&c) == 0);
        client_close(&c);
        sleep_ms(20);
        CHECK(app->written <= 0 && app->written != -5);
    }

    /* Who's signed in goes along, but not for another site's page. */
    CHECK(fetch("GET /sign-in?user=ann HTTP/1.1\r\nHost: t\r\n\r\n", &r) && r.status == 200);
    char cookie[600] = "", ask[1200];
    snprintf(cookie, sizeof cookie, "%.*s", (int)sizeof cookie - 1, hdr(&r, "Set-Cookie") ? hdr(&r, "Set-Cookie") : "");
    cookie[strcspn(cookie, ";")] = '\0';
    resp_free(&r);
    snprintf(ask, sizeof ask, ASK_WITH("/echo", "Upgrade", "Cookie: %s\r\nOrigin: http://%s\r\n"), cookie, "t");
    CHECK(fetch(ask, &r) && r.status == 200 && has(&r, "\r\nX-Remote-User: ann\r\n") && has_not(&r, "Cookie:"));
    resp_free(&r);
    int conns = app->conns;
    snprintf(ask, sizeof ask, ASK_WITH("/echo", "Upgrade", "Cookie: %s\r\nOrigin: http://%s\r\n"), cookie, "evil.example");
    CHECK(fetch(ask, &r) && r.status == 403 && app->conns == conns);
    resp_free(&r);
    /* ez_protect() is for these too. */
    CHECK(status_of(ASK("/admin/ws")) == 303 && app->conns == conns);
}

static void test_ws_pace(void)
{
    client c, d;
    /* A visitor who doesn't keep up holds the app up, and nobody else, and gets it all. */
    CHECK(ws_open(&c, ASK("/ws/flood?n=50331648")));
    sleep_ms(900);
    long long stalled = app->written;
    sleep_ms(200);
    CHECK(stalled > 0 && stalled < 40 * MB && app->written == stalled);
    CHECK(ws_open(&d, ASK("/ws")) && hears(&d, "first words|"));
    while (client_fill(&c) > 0) {
    }
    CHECK(c.len == 48 * MB + 12 && memcmp(c.buf, "first words|", 12) == 0 && right(c.buf + 12, c.len - 12));
    client_close(&c);

    /* The same the other way round. */
    size_t n = 24 * MB;
    char *all = malloc(n);
    fill(all, n, 0);
    CHECK(ws_open(&c, ASK("/ws/sink?n=25165824&ms=400")) && hears(&c, "first words|"));
    CHECK(send_all(c.fd, all, n) && hears(&c, "all there") && client_fill(&c) == 0);
    client_close(&c);
    /* An app that has stopped reading altogether is given up on. */
    CHECK(ws_open(&c, ASK("/ws/sink?n=25165824&ms=4000")));
    uint64_t t0 = now_ms();
    (void)send_all(c.fd, all, n); /* (which may all go: it's thrown away after that) */
    while (client_fill(&c) > 0) {
    }
    CHECK(c.len == 12 && now_ms() - t0 > 650 && now_ms() - t0 < 3000);
    client_close(&c);
    free(all);
    CHECK(client_send(&d, "still here") && hears(&d, "still here"));

    /* Gone in the middle of it all. */
    int before = app->left;
    CHECK(ws_open(&c, ASK("/ws/flood?n=100000000000")) && client_fill(&c) > 0);
    client_close(&c);
    CHECK(app_heard_leave(before));
    client_close(&d);

    enum { N = 60 };
    client cs[N];
    for (int i = 0; i < N; i++)
        CHECK(ws_open(&cs[i], ASK("/ws")));
    for (int round = 0; round < 3; round++) {
        char own[40];
        for (int i = 0; i < N; i++) {
            snprintf(own, sizeof own, "%d's %d", i, round);
            CHECK(client_send(&cs[i], own));
        }
        for (int i = 0; i < N; i++) { /* each their own */
            snprintf(own, sizeof own, "%s%d's %d", round ? "" : "first words|", i, round);
            while (cs[i].len < strlen(own) && client_fill(&cs[i]) > 0) {
            }
            CHECK(hears(&cs[i], own));
        }
    }
    for (int i = 0; i < N; i++)
        client_close(&cs[i]);
}

/* With --write-timeout 1000: for visitors who don't take what's sent, and only for those. */
static void test_ws_write_timeout(void)
{
    client slow, gone;
    int before = app->left;
    CHECK(ws_open(&slow, ASK("/ws")) && ws_open(&gone, ASK("/ws/flood?n=100000000000")));
    /* A while behind, and then quiet for longer than that: nothing wrong with it. */
    size_t n = 12 * MB;
    char *all = malloc(n);
    fill(all, n, 0);
    pid_t sender = fork();
    if (sender == 0)
        _exit(send_all(slow.fd, all, n) ? 0 : 1);
    sleep_ms(500);
    while (slow.len < n + 12 && client_fill(&slow) > 0) {
    }
    int st = -1;
    CHECK(waitpid(sender, &st, 0) == sender && st == 0);
    CHECK(slow.len == n + 12 && right(slow.buf + 12, slow.len - 12));
    slow.len = 0;
    sleep_ms(1600);
    CHECK(client_send(&slow, "still here") && hears(&slow, "still here"));
    client_close(&slow);
    free(all);
    /* By now it has heard nothing from the other one for long enough. */
    uint64_t t0 = now_ms();
    while (app->left < before + 2 && now_ms() - t0 < 1500)
        sleep_ms(10);
    CHECK(app->left == before + 2);
    client_close(&gone);
}

static void test_ws_stop(void)
{
    client c;
    int before = app->left;
    CHECK(ws_open(&c, ASK("/ws")) && hears(&c, "first words|"));
    uint64_t t0 = now_ms();
    kill(server_pid, SIGTERM);
    CHECK(client_fill(&c) == 0 && now_ms() - t0 < 1000 && app_heard_leave(before));
    client_close(&c);
    CHECK(stop_server(5000) == 0 && now_ms() - t0 < 4000); /* they don't hold it up */
}

static void test_stop(void)
{
    client c[2];
    resp r;
    CHECK(client_open(&c[0]) && client_send(&c[0], "GET /slow?ms=500 HTTP/1.1\r\nHost: t\r\n\r\n"));
    CHECK(client_open(&c[1]) && client_send(&c[1], "GET /live?n=3&ms=200 HTTP/1.1\r\nHost: t\r\n\r\n"));
    sleep_ms(100);
    kill(server_pid, SIGTERM);
    CHECK(client_read(&c[0], &r, false) && r.status == 200 && has(&r, "GET /slow"));
    resp_free(&r);
    CHECK(client_read_chunked(&c[1], &r) && has(&r, "data: 2"));
    resp_free(&r);
    client_close(&c[0]);
    client_close(&c[1]);
    CHECK(stop_server(5000) == 0);
}

static bool log_has(const char *s)
{
    FILE *f = fopen("proxy-server.log", "r");
    char line[1024];
    bool found = false;
    while (f && fgets(line, sizeof line, f))
        found = found || strstr(line, s);
    if (f)
        fclose(f);
    return found;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s path/to/ez_proxy_app\n", argv[0]);
        return 2;
    }
    exe = argv[1];
    signal(SIGPIPE, SIG_IGN);
    app = mmap(NULL, sizeof *app, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    snprintf(unix_path, sizeof unix_path, "/tmp/ez-proxy-%d.sock", (int)getpid());
    if (app == MAP_FAILED || !start_old_app(AF_UNIX))
        return 1;
    pid_t second = app_pid;
    app_port = pick_port();
    for (int mode = 0; mode < 2; mode++) {
        coroutines = mode == 1;
        printf("%s mode\n", coroutines ? "coroutine" : "inline");
        if (!start(NULL) || !start_old_app(AF_INET)) {
            fprintf(stderr, "the server didn't start; see proxy-server.log\n");
            return 1;
        }
        RUN(test_request);
        RUN(test_moved);
        RUN(test_user);
        RUN(test_paths);
        RUN(test_answer);
        RUN(test_broken_answers);
        RUN(test_reuse);
        RUN(test_down);
        RUN(test_slow);
        RUN(test_live);
        RUN(test_visitor_leaves);
        RUN(test_slow_visitor);
        RUN(test_upload);
        RUN(test_many);
        RUN(test_ws);
        RUN(test_ws_asked);
        RUN(test_ws_pace);
        CHECK(log_has("its answer has both Content-Length and Transfer-Encoding") && log_has("it didn't answer in time"));
        CHECK(server_pid > 0 && waitpid(server_pid, NULL, WNOHANG) == 0);
        RUN(test_stop);
        CHECK(!log_has("Sanitizer") && !log_has("runtime error"));
        CHECK(start("--trust-proxy"));
        RUN(test_trusted);
        CHECK(stop_server(5000) == 0);
        CHECK(start("--write-timeout=1000"));
        RUN(test_ws_write_timeout);
        RUN(test_ws_stop);
        CHECK(!log_has("Sanitizer") && !log_has("runtime error"));
        stop_old_app();
    }
    kill(-second, SIGKILL);
    waitpid(second, NULL, 0);
    unlink(unix_path);
    printf("%d checks, %d failed\n", checks, failures);
    return failures ? 1 : 0;
}
