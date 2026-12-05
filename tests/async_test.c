/* Integration tests for the run modes: runs async_app with one worker, first inline and then in
 * coroutine mode, and checks which requests wait for which.
 *
 *   ez_async_test path/to/ez_async_app
 *
 * The server's log goes to async-server.log in the current directory. */
#include "testlib.h"

static const char *exe;

static bool start(const char *mode)
{
    port = pick_port();
    if (port == 0)
        return false;
    char port_s[16];
    snprintf(port_s, sizeof port_s, "%u", port);
    setenv("ASYNC_MODE", mode, 1);
    char *const args[] = { (char *)exe, (char *)"--bind", (char *)"127.0.0.1", (char *)"--port", port_s,
                           (char *)"--workers", (char *)"1", (char *)"--drain-timeout", (char *)"3000",
                           NULL };
    return start_server_args(args, "async-server.log");
}

/* Sends a GET on a new connection without reading the answer. */
static bool send_get(client *c, const char *path)
{
    char req[512];
    snprintf(req, sizeof req, "GET %s HTTP/1.1\r\nHost: test\r\n\r\n", path);
    return client_open(c) && client_send(c, req);
}

static bool read_body(client *c, int status, const char *want)
{
    resp r;
    bool ok = client_read(c, &r, false) && r.status == status && (!want || body_has(&r, want));
    if (!ok)
        fprintf(stderr, "  got status %d, body: %s\n", r.status, r.body ? r.body : "(none)");
    resp_free(&r);
    return ok;
}

/* ---- Both modes ---- */

/* A deferred response doesn't hold up the worker, in either mode. */
static void test_defer(void)
{
    client a;
    uint64_t t0 = now_ms();
    CHECK(send_get(&a, "/defer?ms=500"));
    sleep_ms(50);
    uint64_t t1 = now_ms();
    resp r;
    CHECK(get("/fast", &r) && r.status == 200 && body_has(&r, "fast"));
    resp_free(&r);
    CHECK(now_ms() - t1 < 300);

    CHECK(client_read(&a, &r, false) && r.status == 200 && body_has(&r, "later 500"));
    /* Middleware ran before and after the handler, on the same response. */
    CHECK(hdr_is(&r, "X-Before", "1") && hdr_is(&r, "X-After", "1"));
    resp_free(&r);
    CHECK(now_ms() - t0 >= 450);
    client_close(&a);
}

static void test_defer_outcomes(void)
{
    resp r;
    CHECK(get("/defer-now", &r) && r.status == 200 && body_has(&r, "now"));
    resp_free(&r);
    CHECK(get_status("/defer-now-fail") == 500);
    CHECK(get_status("/defer-fail?ms=20") == 500);
    /* And the worker is fine afterwards. */
    CHECK(get_status("/fast") == 200);
}

/* Two deferred requests on one connection, pipelined, answered in order. */
static void test_defer_pipelined(void)
{
    client c;
    CHECK(client_open(&c));
    CHECK(client_send(&c, "GET /defer?ms=200 HTTP/1.1\r\nHost: t\r\n\r\n"
                          "GET /defer?ms=10 HTTP/1.1\r\nHost: t\r\n\r\n"
                          "GET /fast HTTP/1.1\r\nHost: t\r\n\r\n"));
    CHECK(read_body(&c, 200, "later 200"));
    CHECK(read_body(&c, 200, "later 10"));
    CHECK(read_body(&c, 200, "fast"));
    client_close(&c);
}

/* ---- Inline mode ---- */

/* Inline, a handler that waits holds up everything else on its worker. */
static void test_inline_blocks(void)
{
    client a;
    CHECK(send_get(&a, "/sleep?ms=500"));
    sleep_ms(50);
    uint64_t t1 = now_ms();
    CHECK(get_status("/fast") == 200);
    CHECK(now_ms() - t1 >= 350);
    CHECK(read_body(&a, 200, "slept 500 1"));
    client_close(&a);
}

static void test_inline_timeout(void)
{
    uint64_t t0 = now_ms();
    resp r;
    CHECK(get("/timeout?ms=100", &r) && r.status == 200 && body_has(&r, "waited 0"));
    resp_free(&r);
    uint64_t spent = now_ms() - t0;
    CHECK(spent >= 90 && spent < 2000);
}

/* ---- Coroutine mode ---- */

/* A waiting request doesn't hold up the others. */
static void test_coroutine_concurrent(void)
{
    client a;
    uint64_t t0 = now_ms();
    CHECK(send_get(&a, "/sleep?ms=600"));
    sleep_ms(50);
    uint64_t t1 = now_ms();
    resp r;
    CHECK(get("/fast", &r) && r.status == 200 && body_has(&r, "fast"));
    resp_free(&r);
    CHECK(now_ms() - t1 < 300);
    CHECK(read_body(&a, 200, "slept 600 1"));
    CHECK(now_ms() - t0 >= 550);
    client_close(&a);
}

/* Forty requests waiting at once on one worker take about as long as one. */
static void test_coroutine_many(void)
{
    enum { N = 40 };
    client cs[N];
    uint64_t t0 = now_ms();
    int sent = 0;
    for (int i = 0; i < N; i++)
        sent += send_get(&cs[i], "/sleep?ms=400");
    CHECK(sent == N);
    int ok = 0;
    for (int i = 0; i < N; i++) {
        ok += read_body(&cs[i], 200, "slept 400 1");
        client_close(&cs[i]);
    }
    CHECK(ok == N);
    uint64_t spent = now_ms() - t0;
    CHECK(spent >= 380 && spent < 3000);
}

/* Requests pipelined behind a waiting one are answered after it, in order. */
static void test_coroutine_pipelined(void)
{
    client c;
    CHECK(client_open(&c));
    CHECK(client_send(&c, "GET /sleep?ms=200 HTTP/1.1\r\nHost: t\r\n\r\n"
                          "GET /fast HTTP/1.1\r\nHost: t\r\n\r\n"
                          "GET /sleep?ms=50 HTTP/1.1\r\nHost: t\r\n\r\n"));
    CHECK(read_body(&c, 200, "slept 200 1"));
    CHECK(read_body(&c, 200, "fast"));
    CHECK(read_body(&c, 200, "slept 50 1"));
    client_close(&c);
}

static void test_coroutine_timeout(void)
{
    /* Several timeouts at once, each ending on time. */
    client a, b;
    uint64_t t0 = now_ms();
    CHECK(send_get(&a, "/timeout?ms=300"));
    CHECK(send_get(&b, "/timeout?ms=100"));
    CHECK(read_body(&b, 200, "waited 0"));
    uint64_t tb = now_ms() - t0;
    CHECK(read_body(&a, 200, "waited 0"));
    uint64_t ta = now_ms() - t0;
    CHECK(tb >= 90 && tb < 280);
    CHECK(ta >= 290 && ta < 2000);
    client_close(&a);
    client_close(&b);
}

static void test_coroutine_stack(void)
{
    resp r;
    CHECK(get("/deep", &r) && r.status == 200 && body_has(&r, "deep 201"));
    resp_free(&r);
    /* Three requests interleaving their waits, each with values in floating-point registers. */
    client cs[3];
    for (int i = 0; i < 3; i++)
        CHECK(send_get(&cs[i], "/float?ms=30"));
    for (int i = 0; i < 3; i++) {
        CHECK(read_body(&cs[i], 200, "float 12.125000"));
        client_close(&cs[i]);
    }
}

/* Stopping the server lets a waiting request finish. */
static void test_coroutine_stop_while_waiting(void)
{
    client a;
    CHECK(send_get(&a, "/sleep?ms=700"));
    sleep_ms(100);
    kill(server_pid, SIGTERM);
    CHECK(read_body(&a, 200, "slept 700 1"));
    client_close(&a);
    uint64_t t0 = now_ms();
    int st = -1;
    while (now_ms() - t0 < 5000) {
        if (waitpid(server_pid, &st, WNOHANG) == server_pid) {
            server_pid = -1;
            break;
        }
        sleep_ms(20);
    }
    CHECK(server_pid == -1 && WIFEXITED(st) && WEXITSTATUS(st) == 0);
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s path/to/ez_async_app\n", argv[0]);
        return 2;
    }
    exe = argv[1];
    signal(SIGPIPE, SIG_IGN);

    if (!start("inline")) {
        fprintf(stderr, "the server didn't start; see async-server.log\n");
        return 1;
    }
    printf("inline mode\n");
    RUN(test_inline_blocks);
    RUN(test_inline_timeout);
    RUN(test_defer);
    RUN(test_defer_outcomes);
    RUN(test_defer_pipelined);
    CHECK(stop_server(5000) == 0);

    if (!start("coroutine")) {
        fprintf(stderr, "the server didn't start in coroutine mode; see async-server.log\n");
        return 1;
    }
    printf("coroutine mode\n");
    RUN(test_coroutine_concurrent);
    RUN(test_coroutine_many);
    RUN(test_coroutine_pipelined);
    RUN(test_coroutine_timeout);
    RUN(test_coroutine_stack);
    RUN(test_defer);
    RUN(test_defer_outcomes);
    RUN(test_defer_pipelined);
    RUN(test_coroutine_stop_while_waiting);
    if (server_pid > 0)
        stop_server(5000);

    printf("%d checks, %d failed\n", checks, failures);
    return failures ? 1 : 0;
}
