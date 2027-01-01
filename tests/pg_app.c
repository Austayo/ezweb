/* A test app for the Postgres driver, run against pg_fake by pg_test.c and against a real server by
 * pg_real_test.c and pg_tls_test.c.
 *
 * Environment: PG_CONNINFO, PG_MODE=coroutine for coroutine mode, PG_REAL=1 for real SQL instead of
 * pg_fake's commands, and PG_TLS=1 for the driver with TLS, in a sandbox. */
#include <ez/db.h>
#include <ez/pg.h>
#include <ez/sandbox.h>
#ifdef EZ_TEST_PG_TLS
#include <ez/pg_tls.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static ez_db *db; /* 2 connections */
static bool real;

static void sleep_sql(char *out, size_t n, ez_str ms)
{
    snprintf(out, n, real ? "SELECT 'slept' FROM pg_sleep(%.*s / 1000.0)" : "SLEEP %.*s", (int)ms.len, ms.ptr);
}

static int fast_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)req;
    (void)ctx;
    return ez_res_puts(res, "fast\n");
}

static int sleep_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    ez_str ms;
    if (!ez_req_query(req, "ms", &ms) || ms.len > 6)
        return ez_res_error(res, 400);
    char sql[64];
    sleep_sql(sql, sizeof sql, ms);
    ez_rows *rows = ez_db_query(req, db, sql, NULL, 0);
    if (!rows) {
        ez_res_status(res, 503);
        return ez_res_printf(res, "db error: %s\n", ez_db_error(req));
    }
    return ez_res_printf(res, "%s\n", ez_rows_text(rows, 0, 0).ptr);
}

static int echo_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    ez_str v;
    if (!ez_req_query(req, "v", &v))
        return ez_res_error(res, 400);
    ez_rows *rows = ez_db_query(req, db, real ? "SELECT $1::text, $2" : "ECHO", (ez_db_value[]){ ez_db_str(v), ez_db_int(42) }, 2);
    if (!rows)
        return -1;
    ez_res_puts(res, "echo ");
    ez_res_out_str(res, ez_rows_text(rows, 0, 0));
    return ez_res_printf(res, " %lld\n", ez_rows_int(rows, 0, 1));
}

/* A transaction whose connection the server drops half way, in a handler that doesn't notice. */
static int lost_tx_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    static const char *const fake_sql[] = { "INSERT one", "FATAL", "INSERT two", "INSERT three" };
    static const char *const real_sql[] = { "INSERT INTO notes (body) VALUES ('one')",
                                            "SELECT pg_terminate_backend(pg_backend_pid())",
                                            "INSERT INTO notes (body) VALUES ('two')",
                                            "INSERT INTO notes (body) VALUES ('three')" };
    const char *const *sql = real ? real_sql : fake_sql;
    int begun = ez_db_begin(req, db);
    long long one = ez_db_exec(req, db, sql[0], NULL, 0), gone = ez_db_exec(req, db, sql[1], NULL, 0),
              two = ez_db_exec(req, db, sql[2], NULL, 0);
    int done = ez_db_commit(req, db);
    /* Once it's been told so, the request can start again. */
    int again = ez_db_begin(req, db);
    long long three = ez_db_exec(req, db, sql[3], NULL, 0);
    return ez_res_printf(res, "%d %lld %lld %lld %d, %d %lld %d\n", begun, one, gone, two, done, again, three,
                         ez_db_commit(req, db));
}

typedef struct later {
    ez_defer *defer;
    ez_res *res;
} later;

static void slept(ez_req *req, ez_rows *rows, const char *err, void *ctx)
{
    (void)req;
    later *l = ctx;
    if (rows)
        ez_res_printf(l->res, "cb %s\n", ez_rows_text(rows, 0, 0).ptr);
    else {
        ez_res_status(l->res, 503);
        ez_res_printf(l->res, "cb error: %s\n", err);
    }
    ez_defer_done(l->defer, 0);
}

static int cb_sleep_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    ez_str ms;
    if (!ez_req_query(req, "ms", &ms) || ms.len > 6)
        return ez_res_error(res, 400);
    later *l = ez_req_alloc(req, sizeof *l);
    char *sql = ez_req_alloc(req, 64);
    if (!l || !sql)
        return -1;
    sleep_sql(sql, 64, ms);
    l->res = res;
    l->defer = ez_res_defer(req);
    if (!l->defer || ez_db_query_cb(req, db, sql, NULL, 0, slept, l) != 0) {
        if (l->defer)
            ez_defer_done(l->defer, -1);
        return l->defer ? 0 : -1;
    }
    return 0;
}

static int setup(ez_app *app)
{
    const char *conninfo = getenv("PG_CONNINFO");
    const char *mode = getenv("PG_MODE");
    if (!conninfo)
        return -1;
    bool coro = mode && strcmp(mode, "coroutine") == 0;
    real = getenv("PG_REAL") != NULL;
    if (ez_set_run_mode(app, coro ? EZ_RUN_COROUTINE : EZ_RUN_INLINE, 0) != 0)
        return -1;
    const ez_db_driver *drv = ez_pg_driver();
    if (getenv("PG_TLS")) {
#ifdef EZ_TEST_PG_TLS
        drv = ez_pg_tls_driver();
#endif
        if (ez_sandbox(app) != 0)
            return -1;
    }
    db = ez_db_add(app, drv, conninfo, 2);
    if (!db)
        return -1;
    if (ez_route(app, EZ_GET, "/fast", fast_page, NULL) != 0 ||
        ez_route(app, EZ_GET, "/sleep", sleep_page, NULL) != 0 ||
        ez_route(app, EZ_GET, "/cb-sleep", cb_sleep_page, NULL) != 0 ||
        ez_route(app, EZ_GET, "/lost-tx", lost_tx_page, NULL) != 0 ||
        ez_route(app, EZ_GET, "/echo", echo_page, NULL) != 0)
        return -1;
    return 0;
}

int main(int argc, char **argv)
{
    return ez_main(argc, argv, setup);
}
