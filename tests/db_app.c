/* A test app for the database layer, with SQLite. Used by db_test.c.
 *
 * Environment:
 *   DB_PATH        the database file
 *   DB_MIGRATIONS  the migrations directory
 *   DB_MODE        "coroutine" for coroutine mode; inline otherwise */
#include <ez/db.h>
#include <ez/sqlite.h>

#include <stdlib.h>
#include <string.h>

static ez_db *db;  /* 4 connections */
static ez_db *db1; /* 1 connection, for waiting on the pool */
static ez_db *dbt; /* 1 connection, gives up after 150 ms */

static long long num_param(ez_req *req, const char *name, long long def)
{
    ez_str v;
    if (!ez_req_query(req, name, &v) || v.len == 0 || v.len > 12)
        return def;
    long long n = 0;
    for (size_t i = 0; i < v.len; i++) {
        if (v.ptr[i] < '0' || v.ptr[i] > '9')
            return def;
        n = n * 10 + (v.ptr[i] - '0');
    }
    return n;
}

/* Says why a query failed, with a status the test can tell from a crash. */
static int db_failed(ez_req *req, ez_res *res)
{
    ez_res_status(res, 503);
    return ez_res_printf(res, "db error: %s\n", ez_db_error(req));
}

#define COUNT_TO "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < $1) "

static int fast_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)req;
    (void)ctx;
    return ez_res_puts(res, "fast\n");
}

static int jobs_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    ez_rows *rows = ez_db_query(req, db, "SELECT title FROM jobs ORDER BY id", NULL, 0);
    if (!rows)
        return db_failed(req, res);
    ez_res_printf(res, "%zu jobs:", ez_rows_count(rows));
    for (size_t i = 0; i < ez_rows_count(rows); i++) {
        ez_res_puts(res, i ? "," : " ");
        ez_res_out_str(res, ez_rows_text(rows, i, 0));
    }
    return ez_res_puts(res, "\n");
}

static int add_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    ez_str title;
    if (!ez_req_query(req, "title", &title))
        return ez_res_error(res, 400);
    ez_rows *rows = ez_db_query(req, db, "INSERT INTO jobs (title) VALUES ($1)",
                                (ez_db_value[]){ ez_db_str(title) }, 1);
    if (!rows)
        return db_failed(req, res);
    return ez_res_printf(res, "added %lld\n", ez_rows_last_id(rows));
}

/* Counting with a recursive query keeps a connection busy for as long as the test wants. */
static int slow_page(ez_req *req, ez_res *res, void *ctx)
{
    ez_db *which = ctx ? *(ez_db **)ctx : db;
    long long n = num_param(req, "n", 1000);
    ez_rows *rows = ez_db_query(req, which, COUNT_TO "SELECT count(*) FROM c",
                                (ez_db_value[]){ ez_db_int(n) }, 1);
    if (!rows)
        return db_failed(req, res);
    return ez_res_printf(res, "counted %lld\n", ez_rows_int(rows, 0, 0));
}

static int forever_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    ez_rows *rows = ez_db_query(req, dbt,
                                "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) "
                                "SELECT count(*) FROM c",
                                NULL, 0);
    if (!rows)
        return db_failed(req, res);
    return ez_res_puts(res, "finished?\n");
}

/* Many rows: more than one batch from the driver's thread. */
static int many_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    long long n = num_param(req, "n", 10);
    ez_rows *rows = ez_db_query(req, db, COUNT_TO "SELECT x FROM c", (ez_db_value[]){ ez_db_int(n) }, 1);
    if (!rows)
        return db_failed(req, res);
    long long sum = 0;
    for (size_t i = 0; i < ez_rows_count(rows); i++)
        sum += ez_rows_int(rows, i, 0);
    return ez_res_printf(res, "%zu rows sum %lld\n", ez_rows_count(rows), sum);
}

static int tx_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    ez_str mode, title;
    if (!ez_req_query(req, "mode", &mode) || !ez_req_query(req, "title", &title))
        return ez_res_error(res, 400);
    if (ez_db_begin(req, db) != 0)
        return db_failed(req, res);
    if (ez_db_exec(req, db, "INSERT INTO jobs (title) VALUES ($1)", (ez_db_value[]){ ez_db_str(title) }, 1) != 1)
        return db_failed(req, res);
    if (ez_str_eq(mode, "commit") && ez_db_commit(req, db) != 0)
        return db_failed(req, res);
    if (ez_str_eq(mode, "rollback") && ez_db_rollback(req, db) != 0)
        return db_failed(req, res);
    if (ez_str_eq(mode, "fail"))
        return -1; /* a 500, and the transaction is rolled back */
    /* "leak": returns with the transaction open; it's rolled back when the request ends. */
    return ez_res_printf(res, "tx %.*s\n", (int)mode.len, mode.ptr);
}

/* ---- Callbacks ---- */

typedef struct cb_job {
    ez_defer *defer;
    ez_res *res;
    int kind; /* 0: count, 1: rows */
} cb_job;

static void cb_done(ez_req *req, ez_rows *rows, const char *err, void *ctx)
{
    cb_job *j = ctx;
    if (!rows) {
        ez_res_status(j->res, 503);
        ez_res_printf(j->res, "cb error: %s / %s\n", err, ez_db_error(req));
    } else if (j->kind == 0) {
        ez_res_printf(j->res, "cb counted %lld\n", ez_rows_int(rows, 0, 0));
    } else {
        long long sum = 0;
        for (size_t i = 0; i < ez_rows_count(rows); i++)
            sum += ez_rows_int(rows, i, 0);
        ez_res_printf(j->res, "cb %zu rows sum %lld\n", ez_rows_count(rows), sum);
    }
    ez_defer_done(j->defer, 0);
}

static int cb_page(ez_req *req, ez_res *res, void *ctx)
{
    const char *which = ctx;
    cb_job *j = ez_req_alloc(req, sizeof *j);
    if (!j)
        return -1;
    j->res = res;
    j->kind = strcmp(which, "many") == 0;
    j->defer = ez_res_defer(req);
    if (!j->defer)
        return -1;
    long long n = num_param(req, "n", 1000);
    ez_db *d = strcmp(which, "pool") == 0 ? db1 : db;
    const char *sql = strcmp(which, "err") == 0  ? "SELEC nonsense"
                      : j->kind                  ? COUNT_TO "SELECT x FROM c"
                                                 : COUNT_TO "SELECT count(*) FROM c";
    size_t np = strcmp(which, "err") == 0 ? 0 : 1;
    if (ez_db_query_cb(req, d, sql, (ez_db_value[]){ ez_db_int(n) }, np, cb_done, j) != 0) {
        ez_res_status(res, 503);
        ez_res_printf(res, "cb not started: %s\n", ez_db_error(req));
        ez_defer_done(j->defer, 0);
    }
    return 0;
}

static int setup(ez_app *app)
{
    const char *mode = getenv("DB_MODE");
    const char *path = getenv("DB_PATH");
    const char *migrations = getenv("DB_MIGRATIONS");
    bool coro = mode && strcmp(mode, "coroutine") == 0;
    if (!path || !migrations)
        return -1;
    if (ez_set_run_mode(app, coro ? EZ_RUN_COROUTINE : EZ_RUN_INLINE, 0) != 0)
        return -1;
    db = ez_db_add(app, ez_sqlite_driver(), path, 4);
    db1 = ez_db_add(app, ez_sqlite_driver(), path, 1);
    dbt = ez_db_add(app, ez_sqlite_driver(), path, 1);
    if (!db || !db1 || !dbt || ez_db_migrate(db, migrations) != 0)
        return -1;
    ez_db_set_timeout(dbt, 150);
    /* A query in setup, outside any request; its connection is closed before the workers start. */
    ez_rows *rows = ez_db_query(NULL, db, "SELECT count(*) FROM jobs", NULL, 0);
    if (!rows || ez_rows_int(rows, 0, 0) < 1)
        return -1;
    ez_rows_free(rows);

    if (ez_route(app, EZ_GET, "/fast", fast_page, NULL) != 0 ||
        ez_route(app, EZ_GET, "/jobs", jobs_page, NULL) != 0 ||
        ez_route(app, EZ_GET, "/add", add_page, NULL) != 0 ||
        ez_route(app, EZ_GET, "/slow", slow_page, NULL) != 0 ||
        ez_route(app, EZ_GET, "/pool", slow_page, &db1) != 0 ||
        ez_route(app, EZ_GET, "/forever", forever_page, NULL) != 0 ||
        ez_route(app, EZ_GET, "/many", many_page, NULL) != 0 ||
        ez_route(app, EZ_GET, "/tx", tx_page, NULL) != 0 ||
        ez_route(app, EZ_GET, "/cb", cb_page, (void *)"count") != 0 ||
        ez_route(app, EZ_GET, "/cb-many", cb_page, (void *)"many") != 0 ||
        ez_route(app, EZ_GET, "/cb-pool", cb_page, (void *)"pool") != 0 ||
        ez_route(app, EZ_GET, "/cb-err", cb_page, (void *)"err") != 0)
        return -1;
    return 0;
}

int main(int argc, char **argv)
{
    return ez_main(argc, argv, setup);
}
