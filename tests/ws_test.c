/* WebSockets against a real server (ws_app.c): the handshake, framing, fragmentation, control
 * frames, protocol errors, closing, publishing across workers, coroutine callbacks that wait,
 * and closing on shutdown. The client side is written out by hand here.
 *
 * Usage: ez_ws_test path/to/ez_ws_app [path/to/ez_proxy_app]
 *
 * With the second, all of it goes through ezweb's reverse proxy, and shouldn't be able to tell. */
#include "testlib.h"

static const char *app_exe, *proxy_exe;
static pid_t proxy_pid = -1;

static bool start_proxy(void)
{
    if (proxy_pid > 0) { /* the last one's */
        pid_t app = server_pid;
        server_pid = proxy_pid;
        CHECK(stop_server(5000) == 0);
        server_pid = app;
    }
    char target[64], port_s[16];
    snprintf(target, sizeof target, "http://127.0.0.1:%u", port);
    setenv("PROXY_TARGET", target, 1);
    pid_t app = server_pid;
    port = pick_port();
    snprintf(port_s, sizeof port_s, "%u", port);
    char *const args[] = { (char *)proxy_exe, (char *)"--bind", (char *)"127.0.0.1", (char *)"--port", port_s,
                           (char *)"--workers", (char *)"1", (char *)"--quiet", NULL };
    bool ok = start_server_args(args, "ws-proxy.log");
    proxy_pid = server_pid;
    server_pid = app;
    return ok;
}

static bool start(const char *workers, const char *mode)
{
    setenv("PROXY_MODE", mode, 1);
    port = pick_port();
    char port_s[16];
    snprintf(port_s, sizeof port_s, "%u", port);
    setenv("WS_MODE", mode, 1);
    char *const args[] = { (char *)app_exe, (char *)"--bind", (char *)"127.0.0.1", (char *)"--port", port_s,
                           (char *)"--workers", (char *)workers, (char *)"--max-body-bytes", (char *)"256k",
                           (char *)"--quiet", NULL };
    return start_server_args(args, "ws-server.log") && (!proxy_exe || start_proxy());
}

/* ---- A small WebSocket client ---- */

/* Opens path and does the handshake (with the key from RFC 6455's example). extra: more header
 * lines, each ending in \r\n. Returns the HTTP status. */
static int ws_open(client *c, const char *path, const char *extra)
{
    char req[1024];
    snprintf(req, sizeof req,
             "GET %s HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\n"
             "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n%s\r\n",
             path, extra ? extra : "");
    resp r;
    if (!client_open(c) || !client_send(c, req) || !client_read(c, &r, false))
        return -1;
    int st = r.status;
    if (st == 101 && !(hdr_is(&r, "Sec-WebSocket-Accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") &&
                       hdr_is(&r, "Upgrade", "websocket") && hdr_is(&r, "Connection", "Upgrade")))
        st = -2;
    resp_free(&r);
    return st;
}

/* Sends one frame. first: FIN and opcode (0x81 a whole text frame). mask: as a client must. */
static bool ws_frame(client *c, uint8_t first, const void *data, size_t len, bool mask)
{
    static const uint8_t key[4] = { 0x37, 0xfa, 0x21, 0x3d };
    uint8_t *f = malloc(len + 14);
    if (!f)
        return false;
    size_t n = 0;
    f[n++] = first;
    uint8_t m = mask ? 0x80 : 0;
    if (len < 126) {
        f[n++] = (uint8_t)(m | len);
    } else if (len <= 0xFFFF) {
        f[n++] = m | 126;
        f[n++] = (uint8_t)(len >> 8);
        f[n++] = (uint8_t)len;
    } else {
        f[n++] = m | 127;
        for (int i = 7; i >= 0; i--)
            f[n++] = (uint8_t)((uint64_t)len >> (8 * i));
    }
    if (mask) {
        memcpy(f + n, key, 4);
        n += 4;
    }
    for (size_t i = 0; i < len; i++)
        f[n + i] = ((const uint8_t *)data)[i] ^ (mask ? key[i & 3] : 0);
    bool ok = send_all(c->fd, f, n + len);
    free(f);
    return ok;
}

static bool ws_text(client *c, const char *s)
{
    return ws_frame(c, 0x81, s, strlen(s), true);
}

/* One frame from the server. Returns its first byte (FIN and opcode), or -1 on end of stream or
 * timeout. *data is malloc'd and NUL-terminated. */
static int ws_read(client *c, char **data, size_t *len)
{
    *data = NULL;
    *len = 0;
    for (;;) {
        if (c->len >= 2) {
            uint8_t *b = (uint8_t *)c->buf;
            if (b[1] & 0x80)
                return -2; /* servers must not mask */
            size_t hl = 2;
            uint64_t n = b[1] & 0x7F;
            if (n == 126)
                hl = 4;
            else if (n == 127)
                hl = 10;
            if (c->len >= hl) {
                if (n == 126)
                    n = ((uint64_t)b[2] << 8) | b[3];
                else if (n == 127)
                    for (int i = 0, k = 2; i < 8; i++, k++)
                        n = (i == 0 ? 0 : n << 8) | b[k];
                if (c->len >= hl + n) {
                    int first = b[0];
                    *data = malloc(n + 1);
                    memcpy(*data, c->buf + hl, n);
                    (*data)[n] = '\0';
                    *len = n;
                    memmove(c->buf, c->buf + hl + n, c->len - hl - n);
                    c->len -= hl + n;
                    return first;
                }
            }
        }
        if (client_fill(c) <= 0)
            return -1;
    }
}

/* Reads a frame and checks it's a text frame holding want (or starting with it, with prefix). */
static bool got_text(client *c, const char *want, bool prefix)
{
    char *d;
    size_t n;
    int f = ws_read(c, &d, &n);
    bool ok = f == 0x81 && (prefix ? strncmp(d, want, strlen(want)) == 0 : strcmp(d, want) == 0);
    if (!ok)
        fprintf(stderr, "  wanted text \"%s\", got frame 0x%x \"%s\"\n", want, (unsigned)f, d ? d : "");
    free(d);
    return ok;
}

/* Reads a close frame and returns its code (1005 for none), or -1. */
static int got_close(client *c)
{
    char *d;
    size_t n;
    int f = ws_read(c, &d, &n);
    int code = f == 0x88 ? (n >= 2 ? ((uint8_t)d[0] << 8) | (uint8_t)d[1] : 1005) : -1;
    free(d);
    return code;
}

static bool closed_by_server(client *c)
{
    return wait_closed(c, 3000) >= 0;
}

static bool ws_close_frame(client *c, int code)
{
    uint8_t p[2] = { (uint8_t)(code >> 8), (uint8_t)code };
    return ws_frame(c, 0x88, p, 2, true);
}

/* ---- Tests ---- */

static void test_handshake(void)
{
    client c;
    CHECK(ws_open(&c, "/echo", NULL) == 101);
    CHECK(got_text(&c, "hello ", true));
    client_close(&c);

    CHECK(ws_open(&c, "/proto", "Sec-WebSocket-Protocol: foo, chat.v1\r\n") == 101);
    CHECK(got_text(&c, "hello", true));
    client_close(&c);

    /* Not a handshake, or not one we take. */
    CHECK(status_of("GET /echo HTTP/1.1\r\nHost: localhost\r\n\r\n") == 400);
    resp r;
    CHECK(fetch("GET /echo HTTP/1.1\r\nHost: l\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 8\r\n\r\n", &r) &&
          r.status == 426 && hdr_is(&r, "Sec-WebSocket-Version", "13"));
    resp_free(&r);
    CHECK(status_of("GET /echo HTTP/1.1\r\nHost: l\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                    "Sec-WebSocket-Key: short\r\nSec-WebSocket-Version: 13\r\n\r\n") == 400);
    CHECK(ws_open(&c, "/echo", "Origin: http://evil.example\r\n") == 403);
    client_close(&c);
    CHECK(ws_open(&c, "/echo", "Origin: http://localhost\r\n") == 101);
    client_close(&c);
    CHECK(ws_open(&c, "/any", "Origin: http://evil.example\r\n") == 101);
    client_close(&c);
}

static void test_messages(void)
{
    client c;
    char *d;
    size_t n;
    CHECK(ws_open(&c, "/echo", NULL) == 101 && got_text(&c, "hello", true));

    CHECK(ws_text(&c, "ping me") && got_text(&c, "ping me", false));
    CHECK(ws_text(&c, "") && got_text(&c, "", false));
    CHECK(ws_text(&c, "h\xc3\xa9llo \xf0\x9f\x98\x80") && got_text(&c, "h\xc3\xa9llo \xf0\x9f\x98\x80", false));
    uint8_t bin[5] = { 0, 1, 2, 0xff, 0x80 };
    CHECK(ws_frame(&c, 0x82, bin, sizeof bin, true));
    CHECK(ws_read(&c, &d, &n) == 0x82 && n == 5 && memcmp(d, bin, 5) == 0);
    free(d);

    /* Sizes that need the 16- and 64-bit length forms. */
    size_t sizes[] = { 125, 126, 65535, 65536, 200000 };
    for (size_t i = 0; i < sizeof sizes / sizeof sizes[0]; i++) {
        char *big = malloc(sizes[i]);
        for (size_t k = 0; k < sizes[i]; k++)
            big[k] = (char)('a' + k % 26);
        CHECK(ws_frame(&c, 0x81, big, sizes[i], true));
        CHECK(ws_read(&c, &d, &n) == 0x81 && n == sizes[i] && memcmp(d, big, n) == 0);
        free(d);
        free(big);
    }

    /* A message in three frames, with a ping in the middle. */
    CHECK(ws_frame(&c, 0x01, "frag", 4, true));
    CHECK(ws_frame(&c, 0x89, "are you there", 13, true));
    CHECK(ws_frame(&c, 0x00, "men", 3, true));
    CHECK(ws_frame(&c, 0x80, "ted", 3, true));
    CHECK(ws_read(&c, &d, &n) == 0x8A && strcmp(d, "are you there") == 0); /* the pong */
    free(d);
    CHECK(got_text(&c, "fragmented", false));
    /* A UTF-8 character split across frames is fine. */
    CHECK(ws_frame(&c, 0x01, "\xc3", 1, true) && ws_frame(&c, 0x80, "\xa9", 1, true));
    CHECK(got_text(&c, "\xc3\xa9", false));
    /* Unsolicited pongs are ignored. */
    CHECK(ws_frame(&c, 0x8A, "x", 1, true) && ws_text(&c, "after") && got_text(&c, "after", false));

    /* A normal close: the server answers with the same code and hangs up. */
    CHECK(ws_close_frame(&c, 1000));
    CHECK(got_close(&c) == 1000);
    CHECK(closed_by_server(&c));
    client_close(&c);

    /* The server closing: "bye" makes /echo close with 4000. */
    CHECK(ws_open(&c, "/echo", NULL) == 101 && got_text(&c, "hello", true));
    CHECK(ws_text(&c, "bye"));
    CHECK(got_close(&c) == 4000);
    CHECK(ws_close_frame(&c, 4000));
    CHECK(closed_by_server(&c));
    client_close(&c);
}

/* Sends something broken and checks the server closes with code. */
static void expect_protocol_error(const char *what, uint8_t first, const void *data, size_t len, bool mask, int code)
{
    client c;
    CHECK(ws_open(&c, "/echo", NULL) == 101 && got_text(&c, "hello", true));
    CHECK(ws_frame(&c, first, data, len, mask));
    int got = got_close(&c);
    if (got != code)
        fprintf(stderr, "  %s: wanted close %d, got %d\n", what, code, got);
    CHECK(got == code);
    CHECK(closed_by_server(&c));
    client_close(&c);
}

static void test_protocol_errors(void)
{
    char big[200];
    memset(big, 'x', sizeof big);
    expect_protocol_error("unmasked", 0x81, "hi", 2, false, 1002);
    expect_protocol_error("reserved bit", 0xC1, "hi", 2, true, 1002);
    expect_protocol_error("unknown opcode", 0x83, "hi", 2, true, 1002);
    expect_protocol_error("bad UTF-8", 0x81, "\xc3\x28", 2, true, 1007);
    expect_protocol_error("surrogate", 0x81, "\xed\xa0\x80", 3, true, 1007);
    expect_protocol_error("overlong", 0x81, "\xc0\xaf", 2, true, 1007);
    expect_protocol_error("stray continuation", 0x80, "hi", 2, true, 1002);
    expect_protocol_error("long ping", 0x89, big, sizeof big, true, 1002);
    expect_protocol_error("fragmented ping", 0x09, "hi", 2, true, 1002);
    expect_protocol_error("bad close code", 0x88, "\x03\xe7", 2, true, 1002); /* 999 */
    expect_protocol_error("one-byte close", 0x88, "\x03", 1, true, 1002);

    /* Over --max-body-bytes (256k). */
    client c;
    CHECK(ws_open(&c, "/echo", NULL) == 101 && got_text(&c, "hello", true));
    char *huge = calloc(1, 300 * 1024);
    CHECK(ws_frame(&c, 0x82, huge, 300 * 1024, true));
    CHECK(got_close(&c) == 1009);
    free(huge);
    client_close(&c);

    /* A new message started inside a fragmented one. */
    CHECK(ws_open(&c, "/echo", NULL) == 101 && got_text(&c, "hello", true));
    CHECK(ws_frame(&c, 0x01, "a", 1, true) && ws_frame(&c, 0x81, "b", 1, true));
    CHECK(got_close(&c) == 1002);
    client_close(&c);
}

static void test_close_codes_and_each(void)
{
    client mon, c;
    CHECK(ws_open(&mon, "/monitor", NULL) == 101 && got_text(&mon, "watching", false));

    CHECK(ws_open(&c, "/echo", NULL) == 101 && got_text(&c, "hello", true));
    CHECK(ws_close_frame(&c, 1000) && got_close(&c) == 1000);
    client_close(&c);
    CHECK(got_text(&mon, "closed 1000", false));

    CHECK(ws_open(&c, "/echo", NULL) == 101 && got_text(&c, "hello", true));
    client_close(&c); /* gone without a word */
    CHECK(got_text(&mon, "closed 1006", false));

    CHECK(ws_open(&c, "/echo", NULL) == 101 && got_text(&c, "hello", true));
    CHECK(ws_frame(&c, 0x81, "x", 1, false) && got_close(&c) == 1002);
    client_close(&c);
    CHECK(got_text(&mon, "closed 1002", false));

    /* ez_ws_each sees this worker's connections (this server has one worker). */
    client more[3];
    for (int i = 0; i < 3; i++)
        CHECK(ws_open(&more[i], "/echo", NULL) == 101 && got_text(&more[i], "hello", true));
    resp r;
    CHECK(get("/count", &r) && strcmp(r.body, "4\n") == 0); /* the monitor too */
    resp_free(&r);
    client_close(&more[0]);
    CHECK(got_text(&mon, "closed 1006", false));
    CHECK(get("/count", &r) && strcmp(r.body, "3\n") == 0);
    resp_free(&r);
    client_close(&more[1]);
    client_close(&more[2]);
    client_close(&mon);
}

static int hello_pid(client *c)
{
    char *d;
    size_t n;
    int pid = ws_read(c, &d, &n) == 0x81 && strncmp(d, "hello ", 6) == 0 ? atoi(d + 6) : -1;
    free(d);
    return pid;
}

static void test_publish_across_workers(void)
{
    /* Get chat connections on two different workers. The kernel tends to hand new connections to
     * the same idle worker, so connect plainly on even tries (that reaches the favoured worker)
     * and while a slow request blocks it on odd ones (that reaches the other). Each after a pause: a
     * worker that's still busy with the last connection doesn't get the next. */
    client chat[8], hold;
    int pids[8], n = 0;
    CHECK(ws_open(&chat[0], "/chat", NULL) == 101);
    pids[n++] = hello_pid(&chat[0]);
    bool two = false;
    for (int tries = 0; tries < 6 && !two && n < 8; tries++) {
        bool held = tries % 2 == 1;
        sleep_ms(50);
        if (held) {
            CHECK(client_open(&hold) && client_send(&hold, "GET /hold?ms=400 HTTP/1.1\r\nHost: l\r\n\r\n"));
            sleep_ms(50);
        }
        CHECK(ws_open(&chat[n], "/chat", NULL) == 101);
        pids[n] = hello_pid(&chat[n]);
        two = pids[n] != pids[0];
        n++;
        if (held) {
            resp r;
            client_read(&hold, &r, false);
            resp_free(&r);
            client_close(&hold);
        }
    }
    CHECK(two);

    /* One client speaks; everyone hears it, on both workers. */
    CHECK(ws_text(&chat[0], "hi all"));
    for (int i = 0; i < n; i++)
        CHECK(got_text(&chat[i], "hi all", false));
    CHECK(ws_text(&chat[n - 1], "and back"));
    for (int i = 0; i < n; i++)
        CHECK(got_text(&chat[i], "and back", false));
    /* Publishing from an ordinary HTTP request. */
    resp r;
    CHECK(get("/announce?text=from+http", &r) && body_has(&r, "sent"));
    resp_free(&r);
    for (int i = 0; i < n; i++)
        CHECK(got_text(&chat[i], "from http", false));
    /* Order is kept. */
    for (int k = 0; k < 20; k++) {
        char m[16];
        snprintf(m, sizeof m, "m%d", k);
        CHECK(ws_text(&chat[k % n], m));
        for (int i = 0; i < n; i++)
            CHECK(got_text(&chat[i], m, false));
    }
    for (int i = 0; i < n; i++)
        client_close(&chat[i]);
}

static void test_waiting_callbacks(void)
{
    /* Coroutine mode: a callback that waits holds up only its own connection. */
    client slow, quick;
    CHECK(ws_open(&slow, "/slow", NULL) == 101);
    CHECK(ws_open(&quick, "/echo", NULL) == 101 && got_text(&quick, "hello", true));
    uint64_t t0 = now_ms();
    CHECK(ws_text(&slow, "one") && ws_text(&slow, "two"));
    sleep_ms(20);
    CHECK(ws_text(&quick, "quick") && got_text(&quick, "quick", false));
    resp r;
    CHECK(get("/fast", &r) && r.status == 200);
    resp_free(&r);
    uint64_t quick_ms = now_ms() - t0;
    CHECK(got_text(&slow, "slow one", false));
    CHECK(got_text(&slow, "slow two", false)); /* one at a time, in order */
    uint64_t slow_ms = now_ms() - t0;
    printf("     (others answered within %llu ms; the two slow messages took %llu ms)\n",
           (unsigned long long)quick_ms, (unsigned long long)slow_ms);
    CHECK(quick_ms < 200 && slow_ms >= 550);
    client_close(&slow);
    client_close(&quick);
}

static void test_gone_while_waiting(void)
{
    /* The client resets the connection while its callback waits, with output still queued: the callback
     * finishes, and then it's closed. */
    client c, monitor;
    CHECK(ws_open(&monitor, "/monitor", NULL) == 101 && got_text(&monitor, "watching", false));
    CHECK(ws_open(&c, "/flood", NULL) == 101);
    CHECK(ws_text(&c, "go"));
    sleep_ms(100);
    struct linger now = { 1, 0 };
    setsockopt(c.fd, SOL_SOCKET, SO_LINGER, &now, sizeof now);
    client_close(&c);
    CHECK(got_text(&monitor, "closed 1006", false));
    /* And the worker it was on is still there, with the others' connections: the monitor hears the next. */
    sleep_ms(400);
    CHECK(ws_open(&c, "/flood", NULL) == 101);
    client_close(&c);
    CHECK(got_text(&monitor, "closed 1006", false));
    client_close(&monitor);
}

static void test_shutdown_closes(void)
{
    client c;
    CHECK(ws_open(&c, "/echo", NULL) == 101 && got_text(&c, "hello", true));
    kill(server_pid, SIGTERM);
    CHECK(got_close(&c) == 1001);
    CHECK(ws_close_frame(&c, 1001));
    CHECK(closed_by_server(&c));
    client_close(&c);
    int st = stop_server(5000);
    CHECK(st == 0);
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s path/to/ez_ws_app\n", argv[0]);
        return 2;
    }
    app_exe = argv[1];
    proxy_exe = argc > 2 ? argv[2] : NULL;
    signal(SIGPIPE, SIG_IGN);

    if (start("1", "inline")) {
        RUN(test_handshake);
        RUN(test_messages);
        RUN(test_protocol_errors);
        RUN(test_close_codes_and_each);
        RUN(test_shutdown_closes);
    } else {
        CHECK(!"the server didn't start; see ws-server.log");
    }
    if (start("2", "inline")) {
        RUN(test_publish_across_workers);
        CHECK(stop_server(5000) == 0);
    } else {
        CHECK(!"the two-worker server didn't start");
    }
    if (start("1", "coroutine")) {
        RUN(test_messages);
        RUN(test_waiting_callbacks);
        RUN(test_gone_while_waiting);
        RUN(test_shutdown_closes);
    } else {
        CHECK(!"the coroutine-mode server didn't start");
    }
    if (proxy_pid > 0) {
        server_pid = proxy_pid;
        CHECK(stop_server(5000) == 0);
    }
    printf("%d checks, %d failed\n", checks, failures);
    return failures ? 1 : 0;
}
