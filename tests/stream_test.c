/* Responses sent in pieces, through a real server with one worker, in inline and coroutine mode: what
 * goes over the wire, clients that read slowly or go away, producers that wait or fail, and stopping.
 *
 *   ez_stream_test path/to/ez_stream_app
 *
 * The server's log goes to stream-server.log in the current directory. */
#include "testlib.h"

#define MB (1024LL * 1024)

static const char *exe;
static bool coroutines;

static bool start(const char *drain_ms)
{
    port = pick_port();
    char port_s[16];
    snprintf(port_s, sizeof port_s, "%u", port);
    setenv("STREAM_MODE", coroutines ? "coroutine" : "inline", 1);
    char *const args[] = { (char *)exe, (char *)"--bind", (char *)"127.0.0.1", (char *)"--port", port_s,
                           (char *)"--workers", (char *)"1", (char *)"--drain-timeout", (char *)drain_ms, NULL };
    return start_server_args(args, "stream-server.log");
}

static bool ask(client *c, const char *method, const char *path, int minor)
{
    char req[256];
    snprintf(req, sizeof req, "%s %s HTTP/1.%d\r\nHost: t\r\n\r\n", method, path, minor);
    return client_send(c, req);
}

static bool open_and_ask(client *c, const char *path)
{
    return client_open(c) && ask(c, "GET", path, 1);
}

static void drop(client *c, size_t n)
{
    memmove(c->buf, c->buf + n, c->len - n);
    c->len -= n;
}

/* The status line and headers only. */
static bool read_head(client *c, resp *r)
{
    memset(r, 0, sizeof *r);
    char *e;
    while (!(e = c->len ? memmem(c->buf, c->len, "\r\n\r\n", 4) : NULL))
        if (client_fill(c) <= 0)
            return false;
    size_t n = (size_t)(e - c->buf) + 4;
    r->head = strndup(c->buf, n);
    drop(c, n);
    return r->head && sscanf(r->head, "HTTP/1.%*d %d", &r->status) == 1;
}

/* Whether these are the bytes a stream has from at on: see fill() in stream_app.c. */
static bool right(const char *p, size_t n, long long at)
{
    for (size_t i = 0; i < n; i++)
        if (p[i] != (char)('a' + (at + (long long)i) / 7 % 26))
            return false;
    return true;
}

typedef struct body {
    long long n;  /* how long it was */
    bool good;    /* and every byte what it should be */
    bool whole;   /* chunked: the last chunk came */
    int end;      /* otherwise, how it ended: 0 the connection closed, or an errno */
} body;

static bool more(client *c, body *b)
{
    ssize_t got = client_fill(c);
    if (got <= 0)
        b->end = got == 0 ? 0 : errno;
    return got > 0;
}

/* Reads a chunked body, strictly, up to its end or to at least limit bytes. */
static body read_chunks(client *c, long long limit)
{
    body b = { 0, true, false, -1 };
    while (b.n < limit) {
        char *eol;
        while (!(eol = c->len ? memmem(c->buf, c->len, "\r\n", 2) : NULL))
            if (!more(c, &b))
                return b;
        char *end;
        size_t size = strtoul(c->buf, &end, 16), head = (size_t)(eol - c->buf) + 2;
        if (end != eol || end == c->buf) {
            b.good = false;
            return b;
        }
        drop(c, head);
        while (c->len < size + 2)
            if (!more(c, &b))
                return b;
        b.good = b.good && right(c->buf, size, b.n) && memcmp(c->buf + size, "\r\n", 2) == 0;
        b.n += (long long)size;
        drop(c, size + 2);
        if (size == 0) {
            b.whole = true;
            return b;
        }
    }
    return b;
}

/* Reads until the connection ends. */
static body read_rest(client *c)
{
    body b = { 0, true, false, -1 };
    do {
        b.good = b.good && right(c->buf, c->len, b.n);
        b.n += (long long)c->len;
        c->len = 0;
    } while (more(c, &b));
    return b;
}

typedef struct counts {
    int open, complete, cut, refused;
    long long written;
    long rss;
} counts;

static counts count(void)
{
    counts k;
    memset(&k, 0, sizeof k);
    resp r;
    if (!get("/count", &r) || sscanf(r.body, "open %d complete %d cut %d written %lld refused %d rss %ld", &k.open,
                                     &k.complete, &k.cut, &k.written, &k.refused, &k.rss) != 6)
        k.open = -1;
    resp_free(&r);
    return k;
}

/* Waits for the streams there are to end; then whether whole and cut have gone up by this much. */
static bool ended(counts before, int whole, int cut, unsigned within_ms)
{
    uint64_t t0 = now_ms();
    counts k = count();
    while (k.open != 0 && now_ms() - t0 < within_ms) {
        sleep_ms(10);
        k = count();
    }
    bool ok = k.open == 0 && k.complete - before.complete == whole && k.cut - before.cut == cut;
    if (!ok)
        fprintf(stderr, "  wanted %d whole and %d cut, got %d and %d, with %d open\n", whole, cut,
                k.complete - before.complete, k.cut - before.cut, k.open);
    return ok;
}

static bool is_fast(unsigned limit_ms)
{
    uint64_t t0 = now_ms();
    resp r;
    bool ok = get("/fast", &r) && r.status == 200 && body_has(&r, "fast") && now_ms() - t0 < limit_ms;
    resp_free(&r);
    return ok;
}

/* ---- On the wire ---- */

static void test_framing(void)
{
    static const struct {
        const char *path;
        long long n;
    } all[] = {
        { "/gen?n=1000&piece=100", 1000 }, { "/gen?n=1000000&piece=70000", 1000000 }, { "/gen?n=1&piece=5", 1 },
        { "/gen?n=0", 0 }, { "/slow?n=30&piece=10&ms=5", 30 }, { "/slow?n=0&ms=5", 0 }, { "/now?n=1000&piece=300", 1000 },
        { "/now?n=0", 0 }, { "/ticks?n=50&piece=10&ms=5", 50 }, { "/later?n=5000&piece=1000", 5000 },
    };
    counts before = count();
    client c;
    CHECK(client_open(&c));
    for (size_t i = 0; i < sizeof all / sizeof all[0]; i++) { /* all on one connection */
        resp r;
        CHECK(ask(&c, "GET", all[i].path, 1) && read_head(&c, &r) && r.status == 200);
        CHECK(hdr_is(&r, "Transfer-Encoding", "chunked") && !hdr(&r, "Content-Length") && !hdr(&r, "Connection"));
        CHECK(hdr_is(&r, "Content-Type", "text/plain") && hdr_is(&r, "X-Content-Type-Options", "nosniff"));
        resp_free(&r);
        body b = read_chunks(&c, 1000 * MB);
        CHECK(b.n == all[i].n && b.good && b.whole && c.len == 0);
        /* The same with its length given: nothing to unwrap. */
        char path[96];
        snprintf(path, sizeof path, "%s%sknown=1", all[i].path, "&");
        CHECK(ask(&c, "GET", path, 1) && client_read(&c, &r, false));
        CHECK(!hdr(&r, "Transfer-Encoding") && (long long)r.body_len == all[i].n && right(r.body, r.body_len, 0));
        resp_free(&r);
    }
    client_close(&c);
    CHECK(ended(before, 20, 0, 1000));
}

static void test_http10(void)
{
    client c;
    resp r;
    CHECK(client_open(&c) && ask(&c, "GET", "/gen?n=100000&piece=999", 0) && read_head(&c, &r));
    CHECK(r.status == 200 && !hdr(&r, "Transfer-Encoding") && !hdr(&r, "Content-Length") && hdr_is(&r, "Connection", "close"));
    resp_free(&r);
    body b = read_rest(&c);
    CHECK(b.n == 100000 && b.good && b.end == 0);
    client_close(&c);
    /* With a length, the connection can stay. */
    CHECK(client_open(&c) && client_send(&c, "GET /gen?n=10&known=1 HTTP/1.0\r\nConnection: keep-alive\r\n\r\n"));
    CHECK(client_read(&c, &r, false) && r.body_len == 10 && hdr_is(&r, "Connection", "keep-alive"));
    resp_free(&r);
    CHECK(ask(&c, "GET", "/fast", 1) && client_read(&c, &r, false) && body_has(&r, "fast"));
    resp_free(&r);
    client_close(&c);
}

static void test_no_body(void)
{
    counts before = count();
    client c;
    resp r;
    CHECK(client_open(&c));
    static const char *const paths[] = { "/gen?n=1000", "/now?n=1000", "/later?n=1000" };
    for (int i = 0; i < 3; i++) {
        CHECK(ask(&c, "HEAD", paths[i], 1) && read_head(&c, &r) && r.status == 200);
        CHECK(hdr_is(&r, "Transfer-Encoding", "chunked"));
        resp_free(&r);
    }
    CHECK(ask(&c, "HEAD", "/gen?n=1000&known=1", 1) && read_head(&c, &r) && hdr_is(&r, "Content-Length", "1000"));
    resp_free(&r);
    CHECK(ask(&c, "HEAD", "/odd?what=8&known=1", 1) && read_head(&c, &r) && r.status == 200);
    CHECK(hdr_is(&r, "Content-Length", "12345"));
    resp_free(&r);
    CHECK(ask(&c, "GET", "/odd?what=7", 1) && read_head(&c, &r) && r.status == 204);
    CHECK(!hdr(&r, "Transfer-Encoding") && !hdr(&r, "Content-Length"));
    resp_free(&r);
    CHECK(ask(&c, "GET", "/fast", 1) && client_read(&c, &r, false) && body_has(&r, "fast") && c.len == 0);
    resp_free(&r);
    client_close(&c);
    CHECK(ended(before, 6, 0, 1000));
}

static void test_pipelined(void)
{
    client c;
    resp r;
    CHECK(client_open(&c));
    CHECK(client_send(&c, "GET /gen?n=300000&piece=5000 HTTP/1.1\r\nHost: t\r\n\r\nGET /slow?n=20&piece=10&ms=20 HTTP/1.1\r\nHost: t\r\n\r\n"
                          "GET /ticks?n=20&piece=10&ms=20 HTTP/1.1\r\nHost: t\r\n\r\nGET /now?n=9 HTTP/1.1\r\nHost: t\r\n\r\n"
                          "GET /fast HTTP/1.1\r\nHost: t\r\n\r\n"));
    const long long sizes[] = { 300000, 20, 20, 9 };
    for (int i = 0; i < 4; i++) {
        CHECK(read_head(&c, &r) && r.status == 200);
        resp_free(&r);
        body b = read_chunks(&c, 1000 * MB);
        CHECK(b.n == sizes[i] && b.good && b.whole);
    }
    CHECK(client_read(&c, &r, false) && body_has(&r, "fast"));
    resp_free(&r);
    client_close(&c);
}

/* ---- Size and speed ---- */

/* Four times what a response may be, in a worker that doesn't grow by it. */
static void test_big(void)
{
    counts before = count();
    client c;
    resp r;
    CHECK(open_and_ask(&c, "/gen?n=67108864&piece=50000") && read_head(&c, &r));
    resp_free(&r);
    body b = read_chunks(&c, 1000 * MB);
    CHECK(b.n == 64 * MB && b.good && b.whole);
    client_close(&c);
    counts after = count();
    CHECK(after.rss - before.rss < 24 * 1024);
}

/* A client that doesn't read: the producer stops too, and carries on when it does. */
static void test_slow_reader(void)
{
    client c;
    resp r;
    CHECK(open_and_ask(&c, "/gen?n=67108864&piece=50000") && read_head(&c, &r));
    resp_free(&r);
    sleep_ms(300);
    counts stalled = count();
    sleep_ms(200);
    CHECK(stalled.open == 1 && stalled.written < 32 * MB && count().written == stalled.written);
    CHECK(is_fast(300));
    body b = read_chunks(&c, 1000 * MB);
    CHECK(b.n == 64 * MB && b.good && b.whole);
    client_close(&c);
}

/* Pieces that come whether or not the last ones have gone, faster than the client reads: the queue
 * grows while it's being sent, is full at times, and nothing gets lost or mixed up. */
static void test_pushed(void)
{
    client c;
    resp r;
    CHECK(open_and_ask(&c, "/ticks?n=40000000&piece=99991&ms=1") && read_head(&c, &r));
    resp_free(&r);
    body b = { 0, true, false, -1 };
    sleep_ms(300);
    char *eol;
    while (!b.whole && b.good && (eol = c.len ? memmem(c.buf, c.len, "\r\n", 2) : NULL, eol || more(&c, &b))) {
        if (!eol)
            continue;
        size_t size = strtoul(c.buf, NULL, 16);
        drop(&c, (size_t)(eol - c.buf) + 2);
        while (c.len < size + 2 && more(&c, &b)) {
        }
        b.good = c.len >= size + 2 && right(c.buf, size, b.n);
        if (!b.good)
            break;
        drop(&c, size + 2);
        b.n += (long long)size;
        b.whole = size == 0;
        if (b.n % 7 == 0)
            sleep_ms(5); /* now and then, fall behind */
    }
    CHECK(b.n == 40000000 && b.good && b.whole);
    client_close(&c);
}

/* A client that reads as fast as it can doesn't keep the worker from the others. */
static void test_fair(void)
{
    pid_t greedy[2];
    for (int i = 0; i < 2; i++) {
        greedy[i] = fork();
        if (greedy[i] == 0) {
            static char sink[1 << 20];
            client c;
            if (!open_and_ask(&c, "/gen?n=100000000000&piece=60000"))
                _exit(1);
            while (recv(c.fd, sink, sizeof sink, 0) > 0) {
            }
            _exit(0);
        }
    }
    sleep_ms(200);
    bool quick = true;
    for (int i = 0; i < 50; i++)
        quick = is_fast(250) && quick;
    CHECK(quick);
    counts k = count();
    CHECK(k.open == 2);
    for (int i = 0; i < 2; i++) {
        kill(greedy[i], SIGKILL);
        waitpid(greedy[i], NULL, 0);
    }
    CHECK(ended(k, 0, 2, 2000));
}

static void test_many(void)
{
    enum { N = 60 };
    counts before = count();
    client cs[N];
    for (int i = 0; i < N; i++)
        CHECK(open_and_ask(&cs[i], i % 2 ? "/ticks?n=300&piece=10&ms=10" : "/gen?n=200000&piece=777"));
    for (int i = 0; i < N; i++) {
        resp r;
        CHECK(read_head(&cs[i], &r));
        resp_free(&r);
        body b = read_chunks(&cs[i], 1000 * MB);
        CHECK(b.n == (i % 2 ? 300 : 200000) && b.good && b.whole);
        client_close(&cs[i]);
    }
    CHECK(ended(before, N, 0, 1000));
}

/* Pieces go as they come, not when there's enough of them. */
static void test_live(void)
{
    client c;
    resp r;
    CHECK(open_and_ask(&c, "/ticks?n=1000000&piece=10&ms=100") && read_head(&c, &r)); /* (before any piece) */
    resp_free(&r);
    uint64_t t0 = now_ms();
    body b = read_chunks(&c, 10);
    CHECK(b.n == 10 && now_ms() - t0 < 400);
    b = read_chunks(&c, 10);
    CHECK(now_ms() - t0 >= 150 && now_ms() - t0 < 600);
    client_close(&c);
}

/* A producer that waits: in coroutine mode, alone. */
static void test_waiting(void)
{
    client c;
    resp r;
    CHECK(open_and_ask(&c, "/slow?n=20&piece=10&ms=300") && read_head(&c, &r));
    resp_free(&r);
    if (coroutines)
        for (int i = 0; i < 3; i++)
            CHECK(is_fast(150));
    body b = read_chunks(&c, 1000 * MB);
    CHECK(b.n == 20 && b.good && b.whole);
    client_close(&c);
}

/* ---- Ending early ---- */

static void test_client_goes(void)
{
    static const char *const paths[] = {
        "/ticks?n=1000000&piece=10&ms=10",   /* while pieces come */
        "/ticks?n=1000000&piece=10&ms=9000", /* while there's nothing to send */
        "/gen?n=100000000000&piece=60000",   /* while the socket is full */
        /* Coroutine mode only: inline, a producer that waits holds up everyone. */
        "/slow?n=1000000&piece=10&ms=300",   /* while the producer waits */
        "/slow?n=100000000000&piece=99999&ms=5", /* and with the socket full as well, in a while */
    };
    for (size_t i = 0; i < (coroutines ? 5 : 3); i++) {
        for (int reset = 0; reset < 2; reset++) {
            counts before = count();
            client c;
            resp r;
            CHECK(open_and_ask(&c, paths[i]) && read_head(&c, &r));
            resp_free(&r);
            sleep_ms(100);
            if (reset) {
                struct linger l = { 1, 0 };
                setsockopt(c.fd, SOL_SOCKET, SO_LINGER, &l, sizeof l);
            }
            client_close(&c);
            CHECK(ended(before, 0, 1, 2000));
            CHECK(is_fast(500));
        }
    }
}

static void test_abort(void)
{
    counts before = count();
    client c;
    resp r;
    /* Chunked: everything up to there, and no last chunk. */
    CHECK(open_and_ask(&c, "/gen?n=150000&piece=1000&abort=1") && read_head(&c, &r));
    resp_free(&r);
    body b = read_chunks(&c, 1000 * MB);
    CHECK(b.n == 150000 && b.good && !b.whole && b.end == 0);
    client_close(&c);
    /* With a length: short of it, whether it was given up on or ended too soon. */
    for (int i = 0; i < 2; i++) {
        CHECK(open_and_ask(&c, i ? "/gen?n=500&length=1000&abort=1" : "/gen?n=500&length=1000") && read_head(&c, &r));
        CHECK(hdr_is(&r, "Content-Length", "1000"));
        resp_free(&r);
        b = read_rest(&c);
        CHECK(b.n == 500 && b.good && b.end == 0);
        client_close(&c);
    }
    /* HTTP/1.0: the connection closing would mean the end, so it's reset. */
    CHECK(client_open(&c) && ask(&c, "GET", "/ticks?n=30&piece=10&ms=50&abort=1", 0) && read_head(&c, &r));
    resp_free(&r);
    b = read_rest(&c);
    CHECK(b.good && b.end == ECONNRESET);
    client_close(&c);
    CHECK(ended(before, 0, 4, 1000));
}

static void test_odd(void)
{
    client c;
    resp r;
    CHECK(client_open(&c));
    static const int statuses[] = { 0, 500, 404, 303 };
    for (int what = 1; what <= 3; what++) { /* something else took the stream's place */
        counts before = count();
        char path[64];
        snprintf(path, sizeof path, "/odd?what=%d", what);
        CHECK(ask(&c, "GET", path, 1) && client_read(&c, &r, false) && r.status == statuses[what]);
        CHECK(!hdr(&r, "Transfer-Encoding"));
        resp_free(&r);
        CHECK(ended(before, 0, 1, 1000));
    }
    CHECK(ask(&c, "GET", "/odd?what=4&length=10", 1) && client_read(&c, &r, false));
    CHECK(r.status == 200 && r.body_len == 10 && memcmp(r.body, "1234567890", 10) == 0);
    resp_free(&r);
    CHECK(count().refused == 7); /* the six, and one in close() */
    counts before = count();
    CHECK(ask(&c, "GET", "/odd?what=5", 1) && client_read(&c, &r, false) && r.status == 500);
    resp_free(&r);
    CHECK(count().written == 15); /* and a sixteenth, with its framing, is over 16 MiB */
    CHECK(ended(before, 0, 1, 1000));
    CHECK(ask(&c, "GET", "/odd?what=6", 1) && read_head(&c, &r));
    resp_free(&r);
    body b = read_chunks(&c, MB);
    CHECK(b.n == 0 && b.whole);
    /* A request's ez_req_on_end() waits for its stream. */
    CHECK(ask(&c, "GET", "/end-hook?n=20&piece=10&ms=100", 1) && read_head(&c, &r));
    resp_free(&r);
    CHECK(count().refused == 0);
    b = read_chunks(&c, MB);
    CHECK(b.whole && ended(before, 2, 1, 1000) && count().refused == 101);
    client_close(&c);
}

/* ---- Stopping ---- */

static void test_stop(void)
{
    /* One that's nearly done gets to finish... */
    client c;
    resp r;
    CHECK(open_and_ask(&c, "/ticks?n=100&piece=10&ms=50") && read_head(&c, &r));
    resp_free(&r);
    kill(server_pid, SIGTERM);
    body b = read_chunks(&c, MB);
    CHECK(b.n == 100 && b.good && b.whole);
    CHECK(wait_closed(&c, 3000) >= 0);
    client_close(&c);
    CHECK(stop_server(5000) == 0);
    /* ...and one without end, or whose producer is waiting, is cut when the time is up. */
    static const char *const endless[] = { "/ticks?n=1000000&piece=10&ms=50", "/slow?n=1000000&piece=10&ms=9000" };
    for (int i = 0; i < 1 + coroutines; i++) {
        CHECK(start("700"));
        CHECK(open_and_ask(&c, endless[i]) && read_head(&c, &r));
        resp_free(&r);
        sleep_ms(100);
        uint64_t t0 = now_ms();
        CHECK(stop_server(6000) == 0);
        CHECK(now_ms() - t0 >= 400 && now_ms() - t0 < 4000);
        b = read_chunks(&c, 1000 * MB);
        CHECK(!b.whole);
        client_close(&c);
    }
}

static bool log_has(const char *s)
{
    FILE *f = fopen("stream-server.log", "r");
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
        fprintf(stderr, "usage: %s path/to/ez_stream_app\n", argv[0]);
        return 2;
    }
    exe = argv[1];
    signal(SIGPIPE, SIG_IGN);
    for (int mode = 0; mode < 2; mode++) {
        coroutines = mode == 1;
        printf("%s mode\n", coroutines ? "coroutine" : "inline");
        if (!start("5000")) {
            fprintf(stderr, "the server didn't start; see stream-server.log\n");
            return 1;
        }
        RUN(test_framing);
        RUN(test_http10);
        RUN(test_no_body);
        RUN(test_pipelined);
        RUN(test_big);
        RUN(test_slow_reader);
        RUN(test_pushed);
        RUN(test_fair);
        RUN(test_many);
        RUN(test_live);
        RUN(test_waiting);
        RUN(test_client_goes);
        RUN(test_abort);
        RUN(test_odd);
        /* One line for each in the access log, with what was sent. */
        CHECK(log_has("\"GET /gen?\" 200 ") && log_has("\"HEAD /gen?\" 200 ") && log_has("promised"));
        CHECK(server_pid > 0 && waitpid(server_pid, NULL, WNOHANG) == 0);
        RUN(test_stop);
        CHECK(!log_has("Sanitizer") && !log_has("runtime error"));
    }
    printf("%d checks, %d failed\n", checks, failures);
    return failures ? 1 : 0;
}
