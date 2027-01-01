/* Integration tests for the database layer: runs db_app with SQLite and one worker, inline and in
 * coroutine mode, with queries made inline, from coroutines and with callbacks.
 *
 *   ez_db_test path/to/ez_db_app
 *
 * The server's log goes to db-server.log in the current directory. */
#include "testlib.h"

#include <dirent.h>

static const char *exe;
static char dir[64], dbpath[128], migdir[128];
static uint64_t slow_ms;   /* how long /slow?n=slow_n takes */
static long long slow_n;

static bool start(const char *mode)
{
    port = pick_port();
    if (port == 0)
        return false;
    char port_s[16];
    snprintf(port_s, sizeof port_s, "%u", port);
    setenv("DB_MODE", mode, 1);
    setenv("DB_PATH", dbpath, 1);
    setenv("DB_MIGRATIONS", migdir, 1);
    char *const args[] = { (char *)exe, (char *)"--bind", (char *)"127.0.0.1", (char *)"--port", port_s,
                           (char *)"--workers", (char *)"1", (char *)"--request-memory", (char *)"256k",
                           (char *)"--drain-timeout", (char *)"5000", NULL };
    return start_server_args(args, "db-server.log");
}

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
        fprintf(stderr, "  wanted %d \"%s\", got status %d, body: %s\n", status, want ? want : "",
                r.status, r.body ? r.body : "(none)");
    resp_free(&r);
    return ok;
}

static bool page_has(const char *path, int status, const char *want)
{
    client c;
    bool ok = send_get(&c, path) && read_body(&c, status, want);
    client_close(&c);
    return ok;
}

static void slow_path(char *out, size_t n, const char *route)
{
    snprintf(out, n, "%s?n=%lld", route, slow_n);
}

/* Finds a count that keeps a connection busy for a quarter of a second or more. */
static void calibrate(void)
{
    for (slow_n = 200000; slow_n < 400000000; slow_n *= 2) {
        char path[64], want[64];
        slow_path(path, sizeof path, "/slow");
        snprintf(want, sizeof want, "counted %lld", slow_n);
        uint64_t t0 = now_ms();
        if (!page_has(path, 200, want)) {
            CHECK(!"calibration query failed");
            return;
        }
        slow_ms = now_ms() - t0;
        if (slow_ms >= 250)
            break;
    }
    printf("  /slow?n=%lld takes %llu ms\n", slow_n, (unsigned long long)slow_ms);
}

/* Reads the answers to n slow queries sent together at t0, in that order, to a pool of one, and
 * checks that they took turns: each then comes about as long after the last as the first took, where
 * two that ran side by side come almost together. They're measured against each other, not slow_ms,
 * as the machine may be faster now than it was for calibrate(). */
static void check_turns(client *cs, int n, const char *want, uint64_t t0)
{
    uint64_t first = 0, last = t0;
    for (int i = 0; i < n; i++) {
        CHECK(read_body(&cs[i], 200, want));
        uint64_t t = now_ms(), took = t - last;
        last = t;
        if (i == 0)
            first = took;
        else if (took < first / 3)
            fprintf(stderr, "  answer %d came %llu ms after the one before; the first took %llu\n", i + 1,
                    (unsigned long long)took, (unsigned long long)first);
        CHECK(took >= first / 3);
        client_close(&cs[i]);
    }
}

/* An answer, or the start of one, has come. */
static bool answered(const client *c)
{
    struct pollfd p = { .fd = c->fd, .events = POLLIN };
    return c->len > 0 || poll(&p, 1, 0) == 1;
}

/* ---- Both modes ---- */

static void test_basics(void)
{
    CHECK(page_has("/jobs", 200, "Hem trousers"));
    CHECK(page_has("/add?title=Zip%20fix", 200, "added "));
    CHECK(page_has("/jobs", 200, "Zip fix"));
    /* Values from the request go in as values, and come out escaped. */
    CHECK(page_has("/add?title=%3Cb%3E'%20OR%20'1'='1", 200, "added "));
    CHECK(page_has("/jobs", 200, "&lt;b&gt;&#39; OR &#39;1&#39;=&#39;1"));
    CHECK(page_has("/fast", 200, "fast"));
}

static void test_transactions(const char *mode)
{
    char path[128], title[64];
    snprintf(title, sizeof title, "commit-%s", mode);
    snprintf(path, sizeof path, "/tx?mode=commit&title=%s", title);
    CHECK(page_has(path, 200, "tx commit"));
    CHECK(page_has("/jobs", 200, title));

    snprintf(title, sizeof title, "rollback-%s", mode);
    snprintf(path, sizeof path, "/tx?mode=rollback&title=%s", title);
    CHECK(page_has(path, 200, "tx rollback"));
    snprintf(title, sizeof title, "leak-%s", mode);
    snprintf(path, sizeof path, "/tx?mode=leak&title=%s", title);
    CHECK(page_has(path, 200, "tx leak"));
    snprintf(title, sizeof title, "fail-%s", mode);
    snprintf(path, sizeof path, "/tx?mode=fail&title=%s", title);
    CHECK(get_status(path) == 500);

    resp r;
    CHECK(get("/jobs", &r) && r.status == 200);
    CHECK(!body_has(&r, "rollback-") && !body_has(&r, "leak-") && !body_has(&r, "fail-"));
    resp_free(&r);
    /* Every connection went back to the pool: four transactions at once still work. */
    client cs[4];
    for (int i = 0; i < 4; i++) {
        snprintf(path, sizeof path, "/tx?mode=commit&title=again-%s-%d", mode, i);
        CHECK(send_get(&cs[i], path));
    }
    for (int i = 0; i < 4; i++) {
        CHECK(read_body(&cs[i], 200, "tx commit"));
        client_close(&cs[i]);
    }
}

static void test_transactions_inline(void) { test_transactions("inline"); }
static void test_transactions_coroutine(void) { test_transactions("coroutine"); }

static void test_limits(void)
{
    /* 3000 rows: three batches from the driver's thread when not inline. */
    CHECK(page_has("/many?n=3000", 200, "3000 rows sum 4501500"));
    /* Over --request-memory: an error, and the worker carries on. */
    CHECK(page_has("/many?n=100000", 503, "too big"));
    CHECK(page_has("/many?n=10", 200, "10 rows sum 55"));
    /* Over the timeout: abandoned, its connection closed, and a new one opened next time. */
    uint64_t t0 = now_ms();
    CHECK(page_has("/forever", 503, "longer than 150 ms"));
    CHECK(now_ms() - t0 < 3000);
    CHECK(page_has("/forever", 503, "longer than 150 ms"));
    CHECK(page_has("/slow?n=10", 200, "counted 10"));
}

static void test_callbacks(void)
{
    CHECK(page_has("/cb?n=1000", 200, "cb counted 1000"));
    CHECK(page_has("/cb-many?n=3000", 200, "cb 3000 rows sum 4501500"));
    CHECK(page_has("/cb-many?n=100000", 503, "too big"));
    CHECK(page_has("/cb-err", 503, "syntax error"));
    CHECK(page_has("/cb?n=5", 200, "cb counted 5"));
}

/* A callback query doesn't hold up the worker, in either mode. */
static void test_callback_concurrent(void)
{
    char path[64], want[64];
    slow_path(path, sizeof path, "/cb");
    snprintf(want, sizeof want, "cb counted %lld", slow_n);
    client a;
    CHECK(send_get(&a, path));
    sleep_ms(30);
    uint64_t t0 = now_ms();
    CHECK(page_has("/fast", 200, "fast"));
    CHECK(now_ms() - t0 < slow_ms / 2);
    CHECK(read_body(&a, 200, want));
    client_close(&a);
}

/* Two callback queries for a pool of one: the second waits its turn. */
static void test_callback_queue(void)
{
    char path[64], want[64];
    slow_path(path, sizeof path, "/cb-pool");
    snprintf(want, sizeof want, "cb counted %lld", slow_n);
    client cs[2];
    uint64_t t0 = now_ms();
    CHECK(send_get(&cs[0], path) && send_get(&cs[1], path));
    check_turns(cs, 2, want, t0);
}

/* ---- Inline ---- */

static void test_inline_blocks(void)
{
    char path[64], want[64];
    slow_path(path, sizeof path, "/slow");
    snprintf(want, sizeof want, "counted %lld", slow_n);
    client a;
    CHECK(send_get(&a, path));
    sleep_ms(30);
    CHECK(page_has("/fast", 200, "fast"));
    CHECK(answered(&a)); /* the worker finished the slow one first */
    CHECK(read_body(&a, 200, want));
    client_close(&a);
}

/* ---- Coroutines ---- */

static void test_coroutine_concurrent(void)
{
    char path[64], want[64];
    slow_path(path, sizeof path, "/slow");
    snprintf(want, sizeof want, "counted %lld", slow_n);
    client a;
    CHECK(send_get(&a, path));
    sleep_ms(30);
    uint64_t t0 = now_ms();
    CHECK(page_has("/fast", 200, "fast"));
    CHECK(page_has("/jobs", 200, "Hem trousers")); /* another connection from the pool */
    CHECK(now_ms() - t0 < slow_ms / 2);
    CHECK(read_body(&a, 200, want));
    client_close(&a);
}

/* Three requests for a pool of one: they take turns, and the worker stays free. */
static void test_coroutine_pool_wait(void)
{
    char path[64], want[64];
    slow_path(path, sizeof path, "/pool");
    snprintf(want, sizeof want, "counted %lld", slow_n);
    client cs[3];
    uint64_t t0 = now_ms();
    for (int i = 0; i < 3; i++)
        CHECK(send_get(&cs[i], path));
    sleep_ms(30);
    uint64_t t1 = now_ms();
    CHECK(page_has("/fast", 200, "fast"));
    CHECK(now_ms() - t1 < slow_ms / 2);
    check_turns(cs, 3, want, t0);
}

/* Coroutines and callbacks waiting for the same connection both get it. */
static void test_coroutine_and_callback_share(void)
{
    char p1[64], p2[64], w1[64], w2[64];
    slow_path(p1, sizeof p1, "/pool");
    slow_path(p2, sizeof p2, "/cb-pool");
    snprintf(w1, sizeof w1, "counted %lld", slow_n);
    snprintf(w2, sizeof w2, "cb counted %lld", slow_n);
    client a, b, c;
    CHECK(send_get(&a, p1) && send_get(&b, p2) && send_get(&c, p1));
    CHECK(read_body(&a, 200, w1));
    CHECK(read_body(&b, 200, w2));
    CHECK(read_body(&c, 200, w1));
    client_close(&a);
    client_close(&b);
    client_close(&c);
}

/* Six requests for a pool of four. */
static void test_coroutine_many(void)
{
    char path[64], want[64];
    slow_path(path, sizeof path, "/slow");
    snprintf(want, sizeof want, "counted %lld", slow_n);
    client cs[6];
    for (int i = 0; i < 6; i++)
        CHECK(send_get(&cs[i], path));
    int ok = 0;
    for (int i = 0; i < 6; i++) {
        ok += read_body(&cs[i], 200, want);
        client_close(&cs[i]);
    }
    CHECK(ok == 6);
}

/* Stopping the server lets a running query finish. */
static void test_coroutine_stop_while_querying(void)
{
    char path[64], want[64];
    slow_path(path, sizeof path, "/slow");
    snprintf(want, sizeof want, "counted %lld", slow_n);
    client a;
    CHECK(send_get(&a, path));
    sleep_ms(50);
    kill(server_pid, SIGTERM);
    CHECK(read_body(&a, 200, want));
    client_close(&a);
    uint64_t t0 = now_ms();
    int st = -1;
    while (now_ms() - t0 < 8000) {
        if (waitpid(server_pid, &st, WNOHANG) == server_pid) {
            server_pid = -1;
            break;
        }
        sleep_ms(20);
    }
    CHECK(server_pid == -1 && WIFEXITED(st) && WEXITSTATUS(st) == 0);
}

static void remove_tree(const char *path)
{
    DIR *d = opendir(path);
    if (!d)
        return;
    struct dirent *e;
    while ((e = readdir(d))) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
            continue;
        char p[512];
        snprintf(p, sizeof p, "%s/%s", path, e->d_name);
        if (e->d_type == DT_DIR)
            remove_tree(p);
        else
            unlink(p);
    }
    closedir(d);
    rmdir(path);
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s path/to/ez_db_app\n", argv[0]);
        return 2;
    }
    exe = argv[1];
    signal(SIGPIPE, SIG_IGN);

    snprintf(dir, sizeof dir, "/tmp/ez-db-test-XXXXXX");
    if (!mkdtemp(dir)) {
        perror("mkdtemp");
        return 1;
    }
    snprintf(dbpath, sizeof dbpath, "%s/shop.db", dir);
    snprintf(migdir, sizeof migdir, "%s/migrations", dir);
    mkdir(migdir, 0700);
    char path[256];
    snprintf(path, sizeof path, "%s/001_jobs.sql", migdir);
    FILE *f = fopen(path, "w");
    if (!f)
        return 1;
    fputs("CREATE TABLE jobs (id INTEGER PRIMARY KEY, title TEXT NOT NULL);\n"
          "INSERT INTO jobs (title) VALUES ('Hem trousers');\n",
          f);
    fclose(f);

    if (!start("inline")) {
        fprintf(stderr, "the server didn't start; see db-server.log\n");
        remove_tree(dir);
        return 1;
    }
    printf("inline mode\n");
    calibrate();
    RUN(test_basics);
    RUN(test_transactions_inline);
    RUN(test_limits);
    RUN(test_callbacks);
    RUN(test_inline_blocks);
    RUN(test_callback_concurrent);
    RUN(test_callback_queue);
    CHECK(stop_server(8000) == 0);

    if (!start("coroutine")) {
        fprintf(stderr, "the server didn't start in coroutine mode; see db-server.log\n");
        remove_tree(dir);
        return 1;
    }
    printf("coroutine mode\n");
    calibrate();
    RUN(test_basics);
    RUN(test_transactions_coroutine);
    RUN(test_limits);
    RUN(test_callbacks);
    RUN(test_coroutine_concurrent);
    RUN(test_coroutine_pool_wait);
    RUN(test_coroutine_and_callback_share);
    RUN(test_coroutine_many);
    RUN(test_callback_concurrent);
    RUN(test_callback_queue);
    RUN(test_coroutine_stop_while_querying);
    if (server_pid > 0)
        stop_server(8000);

    remove_tree(dir);
    printf("%d checks, %d failed\n", checks, failures);
    return failures ? 1 : 0;
}
