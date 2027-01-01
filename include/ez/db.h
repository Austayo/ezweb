/*
 * ezweb databases. The interface is part of ezweb; the drivers are add-on libraries, so an app
 * links only the ones it uses: ez_sqlite (<ez/sqlite.h>) and ez_pg (<ez/pg.h>).
 *
 *   static ez_db *db;
 *   static int setup(ez_app *app) {
 *       db = ez_db_add(app, ez_sqlite_driver(), "shop.db", 4);
 *       return db && ez_db_migrate(db, "migrations") == 0 ? 0 : -1;
 *   }
 *   static int job(ez_req *req, ez_res *res, void *ctx) {
 *       ez_str id;
 *       ez_req_param(req, "id", &id);
 *       ez_rows *rows = ez_db_query(req, db, "SELECT title FROM jobs WHERE id = $1",
 *                                   (ez_db_value[]){ ez_db_str(id) }, 1);
 *       if (!rows)
 *           return -1;                       // the error is in ez_db_error(req)
 *       if (ez_rows_count(rows) == 0)
 *           return ez_res_error(res, 404);
 *       return ez_res_out_str(res, ez_rows_text(rows, 0, 0));
 *   }
 *
 * Parameters are written $1, $2, ... in every driver, and are always sent separately from the SQL,
 * so a value from a request can never change what a statement does.
 *
 * Waiting follows the run mode (see ez_set_run_mode() in <ez/ez.h>): inline, a query blocks its
 * worker; in coroutine mode it pauses only its request. ez_db_query_cb() is the callback version.
 */
#ifndef EZ_DB_H
#define EZ_DB_H

#include "ez.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ez_db ez_db;
typedef struct ez_rows ez_rows;
typedef struct ez_db_driver ez_db_driver;

/* EZ_DB_BOOL is for parameters only: booleans in results are EZ_DB_INT, 1 or 0. */
typedef enum ez_db_type { EZ_DB_NULL = 0, EZ_DB_INT, EZ_DB_FLOAT, EZ_DB_TEXT, EZ_DB_BLOB, EZ_DB_BOOL } ez_db_type;

/* A parameter or a value in a result. */
typedef struct ez_db_value {
    ez_db_type type;
    union {
        long long i; /* EZ_DB_INT, and EZ_DB_BOOL as 1 or 0 */
        double f;    /* EZ_DB_FLOAT */
        ez_str s;    /* EZ_DB_TEXT and EZ_DB_BLOB */
    };
} ez_db_value;

static inline ez_db_value ez_db_null(void) { return (ez_db_value){ .type = EZ_DB_NULL, .i = 0 }; }
static inline ez_db_value ez_db_int(long long v) { return (ez_db_value){ .type = EZ_DB_INT, .i = v }; }
static inline ez_db_value ez_db_float(double v) { return (ez_db_value){ .type = EZ_DB_FLOAT, .f = v }; }
static inline ez_db_value ez_db_str(ez_str v) { return (ez_db_value){ .type = EZ_DB_TEXT, .s = v }; }
static inline ez_db_value ez_db_bool(bool v) { return (ez_db_value){ .type = EZ_DB_BOOL, .i = v ? 1 : 0 }; }
/* A NUL-terminated string; NULL gives SQL NULL. */
static inline ez_db_value ez_db_text(const char *v)
{
    if (!v)
        return ez_db_null();
    size_t n = 0;
    while (v[n])
        n++;
    return (ez_db_value){ .type = EZ_DB_TEXT, .s = { v, n } };
}
static inline ez_db_value ez_db_blob(const void *p, size_t n)
{
    return (ez_db_value){ .type = EZ_DB_BLOB, .s = { (const char *)p, n } };
}

/* ---- Setting up (in the setup function) ---- */

/* Adds a database for the app's handlers. driver comes from an add-on, for example
 * ez_sqlite_driver(); conninfo is the driver's ("shop.db", "host=/run/postgresql dbname=shop").
 * Each worker opens up to pool_size connections (1 to 64) as it needs them. A query that finds
 * them all busy waits for one in coroutine mode, and fails otherwise. NULL on failure. */
ez_db *ez_db_add(ez_app *app, const ez_db_driver *driver, const char *conninfo, unsigned pool_size);

/* How long a query may take before it's abandoned (and its connection closed). Default 30 s. */
void ez_db_set_timeout(ez_db *db, int timeout_ms);

/* Applies the .sql files in dir that haven't been applied yet, in name order ("001_jobs.sql",
 * "002_..."), each in its own transaction, and records each in a table named ez_migrations. A
 * file may hold several statements separated by semicolons. Call it from setup: it runs before the
 * workers start, so they always see the finished schema. Returns 0, or -1 with the error logged. */
int ez_db_migrate(ez_db *db, const char *dir);

/* ---- Queries ---- */

/* Runs one SQL statement and returns all its rows. The rows live as long as the request; with req
 * NULL (in setup, or outside any request) they're the caller's to free with ez_rows_free().
 * Returns NULL on failure, with the reason in ez_db_error(req). */
ez_rows *ez_db_query(ez_req *req, ez_db *db, const char *sql, const ez_db_value *params, size_t nparams);

/* For statements that change rows: returns how many rows changed, or -1 on failure. */
long long ez_db_exec(ez_req *req, ez_db *db, const char *sql, const ez_db_value *params, size_t nparams);

/* Why the last query made with req failed (req NULL: the last one made without a request in this
 * process). "" when it didn't. */
const char *ez_db_error(const ez_req *req);

/* Callback version: starts the statement and returns straight away; cb runs later from the event
 * loop with the rows, or with rows NULL and err saying why. The parameters are copied. With a
 * request, call ez_res_defer() first and ez_defer_done() in cb: the request must still be going
 * when cb runs, and the rows last until it ends. With req NULL the rows are freed after cb
 * returns. Only in a worker. Returns 0, or -1 if the query couldn't be started (cb isn't called). */
typedef void (*ez_db_cb)(ez_req *req, ez_rows *rows, const char *err, void *ctx);
int ez_db_query_cb(ez_req *req, ez_db *db, const char *sql, const ez_db_value *params, size_t nparams,
                   ez_db_cb cb, void *ctx);

/* Transactions: after ez_db_begin(), every query this request makes on db uses one connection,
 * inside a transaction, until ez_db_commit() or ez_db_rollback(). A request that ends with the
 * transaction still open has it rolled back. Each returns 0 or -1. */
int ez_db_begin(ez_req *req, ez_db *db);
int ez_db_commit(ez_req *req, ez_db *db);
int ez_db_rollback(ez_req *req, ez_db *db);

/* ---- Results ----
 * Rows and columns count from 0. Asking for a row or column that doesn't exist gives NULL, 0, an
 * empty string or false, never a crash. */
size_t ez_rows_count(const ez_rows *rows);
size_t ez_rows_columns(const ez_rows *rows);
const char *ez_rows_name(const ez_rows *rows, size_t col);
/* The column with this name, or -1. */
int ez_rows_col(const ez_rows *rows, const char *name);
/* Rows changed by an INSERT, UPDATE or DELETE. */
long long ez_rows_changes(const ez_rows *rows);
/* The rowid of the last INSERT in SQLite; 0 in drivers without one (use RETURNING id there). */
long long ez_rows_last_id(const ez_rows *rows);

const ez_db_value *ez_rows_value(const ez_rows *rows, size_t row, size_t col);
bool ez_rows_is_null(const ez_rows *rows, size_t row, size_t col);
/* Integers and floats as numbers; text that holds a number is read as one; anything else is 0. */
long long ez_rows_int(const ez_rows *rows, size_t row, size_t col);
double ez_rows_float(const ez_rows *rows, size_t row, size_t col);
/* Text and blobs as they are; numbers written out as text; NULL as an empty string. The result is
 * NUL-terminated (for blobs, after the last byte). */
ez_str ez_rows_text(const ez_rows *rows, size_t row, size_t col);
/* For rows from a query made with req NULL. */
void ez_rows_free(ez_rows *rows);

#ifdef __cplusplus
}
#endif
#endif
