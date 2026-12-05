/* Tests for the database layer and the SQLite driver, in one process without a server: results,
 * parameters, errors, migrations, transactions, the pool, memory limits and timeouts. The
 * coroutine and callback paths need a worker, so db_test.c covers those with a real server.
 *
 * Works in a new temporary directory, removed at the end. */
#include "ez_internal.h"
#include "testlib.h"

#include <dirent.h>
#include <ez/db.h>
#include <ez/sqlite.h>

static char dir[64];
static char dbpath[128];
static char migdir[128];
static ez_app app;

/* A request as far as the database layer needs one: an arena and its on-end list. */
typedef struct fake {
    ez_req req;
    ez_arena arena;
} fake;

static void fake_init(fake *f, size_t limit)
{
    memset(f, 0, sizeof *f);
    ez_arena_init(&f->arena, limit);
    f->req.arena = &f->arena;
}

static void fake_end(fake *f)
{
    ez_req_run_on_end(&f->req);
    ez_arena_free(&f->arena);
}

static void write_file(const char *path, const char *text)
{
    FILE *f = fopen(path, "w");
    if (!f) {
        perror(path);
        exit(1);
    }
    fputs(text, f);
    fclose(f);
}

static void write_migration(const char *name, const char *text)
{
    char path[256];
    snprintf(path, sizeof path, "%s/%s", migdir, name);
    write_file(path, text);
}

static long long count_of(ez_db *db, const char *sql)
{
    ez_rows *rows = ez_db_query(NULL, db, sql, NULL, 0);
    long long n = rows ? ez_rows_int(rows, 0, 0) : -1;
    ez_rows_free(rows);
    return n;
}

static bool error_has(const ez_req *req, const char *s)
{
    const char *e = ez_db_error(req);
    bool ok = strstr(e, s) != NULL;
    if (!ok)
        fprintf(stderr, "  error was: %s\n", e);
    return ok;
}

static ez_db *db;  /* pool of 2 */
static ez_db *db1; /* pool of 1 */

static void test_setup(void)
{
    CHECK(ez_db_add(&app, NULL, dbpath, 1) == NULL);
    CHECK(ez_db_add(&app, ez_sqlite_driver(), dbpath, 0) == NULL);
    CHECK(ez_db_add(&app, ez_sqlite_driver(), dbpath, 65) == NULL);
    db = ez_db_add(&app, ez_sqlite_driver(), dbpath, 2);
    db1 = ez_db_add(&app, ez_sqlite_driver(), dbpath, 1);
    CHECK(db && db1);
    /* A database that can't be opened fails at the first query, with SQLite's reason. */
    ez_db *bad = ez_db_add(&app, ez_sqlite_driver(), "/nonexistent/dir/x.db", 1);
    CHECK(bad && ez_db_query(NULL, bad, "SELECT 1", NULL, 0) == NULL);
    CHECK(error_has(NULL, "unable to open"));
}

static void test_migrations(void)
{
    write_migration("001_jobs.sql",
                    "CREATE TABLE jobs (id INTEGER PRIMARY KEY, title TEXT NOT NULL, price REAL,\n"
                    "                   photo BLOB);\n"
                    "-- a comment; with a semicolon in it\n"
                    "INSERT INTO jobs (title, price) VALUES ('Hem trousers', 12.5);\n");
    write_migration("002_done.sql", "ALTER TABLE jobs ADD COLUMN done INTEGER NOT NULL DEFAULT 0;\n"
                                    "CREATE INDEX jobs_done ON jobs (done);");
    write_migration("README", "not a migration");
    write_migration(".hidden.sql", "THIS IS NOT SQL");
    CHECK(ez_db_migrate(db, migdir) == 0);
    CHECK(count_of(db, "SELECT count(*) FROM ez_migrations") == 2);
    CHECK(count_of(db, "SELECT count(*) FROM jobs") == 1);
    CHECK(count_of(db, "SELECT done FROM jobs") == 0);

    /* Again: nothing new to apply. */
    CHECK(ez_db_migrate(db, migdir) == 0);
    CHECK(count_of(db, "SELECT count(*) FROM jobs") == 1);

    /* A failing migration leaves nothing behind, and isn't recorded. */
    write_migration("003_bad.sql", "CREATE TABLE half (x);\nINSERT INTO nowhere VALUES (1);\n");
    CHECK(ez_db_migrate(db, migdir) == -1);
    CHECK(count_of(db, "SELECT count(*) FROM sqlite_master WHERE name = 'half'") == 0);
    CHECK(count_of(db, "SELECT count(*) FROM ez_migrations") == 2);
    char path[256];
    snprintf(path, sizeof path, "%s/003_bad.sql", migdir);
    unlink(path);

    CHECK(ez_db_migrate(db, "/nonexistent/migrations") == -1);
}

static void test_values(void)
{
    ez_db_value ps[] = { ez_db_int(-42), ez_db_float(2.5), ez_db_text("h\xc3\xa9llo"),
                         ez_db_blob("a\0b", 3), ez_db_null(), ez_db_bool(true) };
    ez_rows *rows = ez_db_query(NULL, db,
                                "SELECT $1 AS i, $2 AS f, $3 AS t, $4 AS b, $5 AS n, $6 AS yes, $1 + 1",
                                ps, 6);
    CHECK(rows != NULL);
    CHECK(strcmp(ez_db_error(NULL), "") == 0);
    CHECK(ez_rows_count(rows) == 1 && ez_rows_columns(rows) == 7);
    CHECK(strcmp(ez_rows_name(rows, 0), "i") == 0 && strcmp(ez_rows_name(rows, 6), "$1 + 1") == 0);
    CHECK(ez_rows_col(rows, "t") == 2 && ez_rows_col(rows, "nope") == -1);
    CHECK(ez_rows_value(rows, 0, 0)->type == EZ_DB_INT && ez_rows_int(rows, 0, 0) == -42);
    CHECK(ez_rows_value(rows, 0, 1)->type == EZ_DB_FLOAT && ez_rows_float(rows, 0, 1) == 2.5);
    ez_str t = ez_rows_text(rows, 0, 2);
    CHECK(ez_rows_value(rows, 0, 2)->type == EZ_DB_TEXT && t.len == 6 && strcmp(t.ptr, "h\xc3\xa9llo") == 0);
    ez_str b = ez_rows_text(rows, 0, 3);
    CHECK(ez_rows_value(rows, 0, 3)->type == EZ_DB_BLOB && b.len == 3 && memcmp(b.ptr, "a\0b", 4) == 0);
    CHECK(ez_rows_is_null(rows, 0, 4) && !ez_rows_is_null(rows, 0, 0));
    CHECK(ez_rows_int(rows, 0, 5) == 1 && ez_rows_int(rows, 0, 6) == -41);
    /* Numbers as text, NULL as empty text. */
    CHECK(strcmp(ez_rows_text(rows, 0, 0).ptr, "-42") == 0);
    CHECK(strcmp(ez_rows_text(rows, 0, 1).ptr, "2.5") == 0);
    CHECK(ez_rows_text(rows, 0, 4).len == 0);
    /* Out of range is safe. */
    CHECK(ez_rows_value(rows, 1, 0) == NULL && ez_rows_value(rows, 0, 7) == NULL);
    CHECK(ez_rows_int(rows, 9, 9) == 0 && ez_rows_float(rows, 9, 9) == 0 && ez_rows_text(rows, 9, 9).len == 0);
    CHECK(ez_rows_is_null(rows, 9, 9) && ez_rows_name(rows, 99) == NULL);
    CHECK(ez_rows_count(NULL) == 0 && ez_rows_columns(NULL) == 0 && ez_rows_col(NULL, "i") == -1);
    ez_rows_free(rows);

    /* Text holding a number reads as one; anything else as 0. */
    rows = ez_db_query(NULL, db, "SELECT '12', '12abc', '2.5', 'x', 3.9", NULL, 0);
    CHECK(rows && ez_rows_int(rows, 0, 0) == 12 && ez_rows_int(rows, 0, 1) == 0);
    CHECK(ez_rows_float(rows, 0, 2) == 2.5 && ez_rows_float(rows, 0, 3) == 0 && ez_rows_int(rows, 0, 4) == 3);
    ez_rows_free(rows);

    /* ? in order, and ?N. */
    rows = ez_db_query(NULL, db, "SELECT ?, ?", (ez_db_value[]){ ez_db_int(1), ez_db_int(2) }, 2);
    CHECK(rows && ez_rows_int(rows, 0, 0) == 1 && ez_rows_int(rows, 0, 1) == 2);
    ez_rows_free(rows);
    rows = ez_db_query(NULL, db, "SELECT ?2, ?1", (ez_db_value[]){ ez_db_int(1), ez_db_int(2) }, 2);
    CHECK(rows && ez_rows_int(rows, 0, 0) == 2 && ez_rows_int(rows, 0, 1) == 1);
    ez_rows_free(rows);
    /* The same parameter twice. */
    rows = ez_db_query(NULL, db, "SELECT $1 || $1", (ez_db_value[]){ ez_db_text("ab") }, 1);
    CHECK(rows && strcmp(ez_rows_text(rows, 0, 0).ptr, "abab") == 0);
    ez_rows_free(rows);

    /* A value from a request can't change what the statement does. */
    rows = ez_db_query(NULL, db, "SELECT count(*) FROM jobs WHERE title = $1",
                       (ez_db_value[]){ ez_db_text("x' OR '1'='1") }, 1);
    CHECK(rows && ez_rows_int(rows, 0, 0) == 0);
    ez_rows_free(rows);

    /* No statement at all: no rows, no columns. */
    rows = ez_db_query(NULL, db, "  ; ", NULL, 0);
    CHECK(rows && ez_rows_count(rows) == 0 && ez_rows_columns(rows) == 0);
    ez_rows_free(rows);
    rows = ez_db_query(NULL, db, "SELECT 1 WHERE 0", NULL, 0);
    CHECK(rows && ez_rows_count(rows) == 0 && ez_rows_columns(rows) == 1);
    ez_rows_free(rows);
}

static void test_errors(void)
{
    CHECK(ez_db_query(NULL, db, "SELEC 1", NULL, 0) == NULL);
    CHECK(error_has(NULL, "syntax error"));
    CHECK(ez_db_query(NULL, db, "SELECT 1; SELECT 2", NULL, 0) == NULL);
    CHECK(error_has(NULL, "more than one"));
    CHECK(ez_db_query(NULL, db, "SELECT $3", (ez_db_value[]){ ez_db_int(1), ez_db_int(2) }, 2) == NULL);
    CHECK(error_has(NULL, "parameter 3"));
    CHECK(ez_db_query(NULL, db, "SELECT :name", (ez_db_value[]){ ez_db_int(1) }, 1) == NULL);
    CHECK(error_has(NULL, "$1, $2"));
    CHECK(ez_db_query(NULL, db, "SELECT $x", (ez_db_value[]){ ez_db_int(1) }, 1) == NULL);
    CHECK(ez_db_query(NULL, db, "SELECT * FROM nowhere", NULL, 0) == NULL);
    CHECK(error_has(NULL, "no such table"));
    CHECK(ez_db_query(NULL, NULL, "SELECT 1", NULL, 0) == NULL);
    CHECK(ez_db_query(NULL, db, "SELECT $1", NULL, 1) == NULL);
    CHECK(ez_db_exec(NULL, db, "INSERT INTO jobs (title) VALUES (NULL)", NULL, 0) == -1);
    CHECK(error_has(NULL, "NOT NULL"));
    /* And it all works afterwards. */
    CHECK(count_of(db, "SELECT 7") == 7);
    CHECK(strcmp(ez_db_error(NULL), "") == 0);
    /* Callbacks need a worker. */
    CHECK(ez_db_query_cb(NULL, db, "SELECT 1", NULL, 0, NULL, NULL) == -1);

    /* With a request, the error is the request's. */
    fake f;
    fake_init(&f, 64 * 1024);
    CHECK(ez_db_query(&f.req, db, "SELEC", NULL, 0) == NULL);
    CHECK(error_has(&f.req, "syntax error"));
    CHECK(ez_db_query(&f.req, db, "SELECT 1", NULL, 0) != NULL);
    CHECK(strcmp(ez_db_error(&f.req), "") == 0);
    fake_end(&f);
}

static void test_exec(void)
{
    ez_rows *rows = ez_db_query(NULL, db, "INSERT INTO jobs (title, price, photo) VALUES ($1, $2, $3)",
                                (ez_db_value[]){ ez_db_text("Take in waist"), ez_db_float(20),
                                                 ez_db_blob("\x89PNG", 4) },
                                3);
    CHECK(rows && ez_rows_changes(rows) == 1 && ez_rows_last_id(rows) == 2);
    ez_rows_free(rows);
    CHECK(ez_db_exec(NULL, db, "INSERT INTO jobs (title) VALUES ('Patch'), ('Zip')", NULL, 0) == 2);
    CHECK(ez_db_exec(NULL, db, "UPDATE jobs SET done = 1 WHERE price IS NULL", NULL, 0) == 2);
    /* Reading changes nothing. */
    rows = ez_db_query(NULL, db, "SELECT * FROM jobs", NULL, 0);
    CHECK(rows && ez_rows_count(rows) == 4 && ez_rows_changes(rows) == 0 && ez_rows_last_id(rows) == 0);
    ez_rows_free(rows);
    /* RETURNING */
    rows = ez_db_query(NULL, db, "INSERT INTO jobs (title) VALUES ('Button') RETURNING id, title", NULL, 0);
    CHECK(rows && ez_rows_count(rows) == 1 && ez_rows_int(rows, 0, 0) == 5 &&
          strcmp(ez_rows_text(rows, 0, 1).ptr, "Button") == 0);
    ez_rows_free(rows);
    CHECK(ez_db_exec(NULL, db, "DELETE FROM jobs WHERE id = $1", (ez_db_value[]){ ez_db_int(5) }, 1) == 1);
}

/* Many statements, more than the statement cache holds, again and again. */
static void test_statement_cache(void)
{
    int ok = 0;
    for (int round = 0; round < 3; round++) {
        for (int i = 0; i < 50; i++) {
            char sql[64];
            snprintf(sql, sizeof sql, "SELECT %d + $1", i);
            ez_rows *rows = ez_db_query(NULL, db, sql, (ez_db_value[]){ ez_db_int(round) }, 1);
            ok += rows && ez_rows_int(rows, 0, 0) == i + round;
            ez_rows_free(rows);
        }
    }
    CHECK(ok == 150);
}

static void test_request_rows(void)
{
    fake f;
    fake_init(&f, 256 * 1024);
    /* Rows live in the request's memory: no ez_rows_free(). */
    ez_rows *rows = ez_db_query(&f.req, db, "SELECT id, title FROM jobs ORDER BY id", NULL, 0);
    CHECK(rows && ez_rows_count(rows) == 4 && strcmp(ez_rows_text(rows, 0, 1).ptr, "Hem trousers") == 0);
    ez_rows_free(rows); /* does nothing for a request's rows */
    CHECK(ez_db_exec(&f.req, db, "UPDATE jobs SET done = done", NULL, 0) == 4);

    /* Over the request's memory: an error, not a crash, and the connection still works. */
    rows = ez_db_query(&f.req, db,
                       "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 100000) "
                       "SELECT x, 'some text to fill the memory up' FROM c",
                       NULL, 0);
    CHECK(rows == NULL);
    CHECK(error_has(&f.req, "too big"));
    CHECK(ez_db_query(&f.req, db, "SELECT 1", NULL, 0) != NULL);
    fake_end(&f);
}

static bool sees_title(ez_db *d, const char *title)
{
    ez_rows *rows = ez_db_query(NULL, d, "SELECT count(*) FROM jobs WHERE title = $1",
                                (ez_db_value[]){ ez_db_text(title) }, 1);
    bool seen = rows && ez_rows_int(rows, 0, 0) == 1;
    ez_rows_free(rows);
    return seen;
}

static void test_transactions(void)
{
    fake f;
    fake_init(&f, 64 * 1024);
    CHECK(ez_db_begin(NULL, db) == -1);
    CHECK(ez_db_commit(&f.req, db) == -1);
    CHECK(error_has(&f.req, "no transaction"));

    /* Rolled back: gone. Inside, the transaction sees its own change; outside, nobody does. */
    CHECK(ez_db_begin(&f.req, db) == 0);
    CHECK(ez_db_begin(&f.req, db) == -1);
    CHECK(error_has(&f.req, "already open"));
    CHECK(ez_db_exec(&f.req, db, "INSERT INTO jobs (title) VALUES ('tx1')", NULL, 0) == 1);
    ez_rows *rows = ez_db_query(&f.req, db, "SELECT count(*) FROM jobs WHERE title = 'tx1'", NULL, 0);
    CHECK(rows && ez_rows_int(rows, 0, 0) == 1);
    CHECK(!sees_title(db, "tx1"));
    CHECK(ez_db_rollback(&f.req, db) == 0);
    CHECK(!sees_title(db, "tx1"));

    /* Committed: there for everyone. */
    CHECK(ez_db_begin(&f.req, db) == 0);
    CHECK(ez_db_exec(&f.req, db, "INSERT INTO jobs (title) VALUES ('tx2')", NULL, 0) == 1);
    CHECK(ez_db_commit(&f.req, db) == 0);
    CHECK(sees_title(db, "tx2"));
    fake_end(&f);

    /* A request that ends with its transaction open has it rolled back. */
    fake_init(&f, 64 * 1024);
    CHECK(ez_db_begin(&f.req, db) == 0);
    CHECK(ez_db_exec(&f.req, db, "INSERT INTO jobs (title) VALUES ('tx3')", NULL, 0) == 1);
    fake_end(&f);
    CHECK(!sees_title(db, "tx3"));

    /* A statement that fails inside a transaction leaves it open, for the app to decide. */
    fake_init(&f, 64 * 1024);
    CHECK(ez_db_begin(&f.req, db) == 0);
    CHECK(ez_db_exec(&f.req, db, "INSERT INTO jobs (title) VALUES ('tx4')", NULL, 0) == 1);
    CHECK(ez_db_exec(&f.req, db, "INSERT INTO jobs (title) VALUES (NULL)", NULL, 0) == -1);
    CHECK(ez_db_commit(&f.req, db) == 0);
    CHECK(sees_title(db, "tx4"));
    fake_end(&f);
}

static void test_pool(void)
{
    /* Inline, outside a coroutine, a query that finds the pool full fails at once. */
    fake a;
    fake_init(&a, 64 * 1024);
    CHECK(ez_db_begin(&a.req, db1) == 0);
    CHECK(ez_db_query(NULL, db1, "SELECT 1", NULL, 0) == NULL);
    CHECK(error_has(NULL, "all 1 database connections are busy"));
    CHECK(ez_db_commit(&a.req, db1) == 0);
    CHECK(count_of(db1, "SELECT 1") == 1);
    fake_end(&a);

    /* Closing every connection (as the master does before starting workers) and carrying on. */
    ez_db_close_all(&app);
    CHECK(count_of(db, "SELECT count(*) FROM jobs") == 6);
}

static void test_timeouts(void)
{
    ez_db *slow = ez_db_add(&app, ez_sqlite_driver(), dbpath, 1);
    CHECK(slow != NULL);
    ez_db_set_timeout(slow, 150);
    uint64_t t0 = now_ms();
    CHECK(ez_db_query(NULL, slow,
                      "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) "
                      "SELECT count(*) FROM c",
                      NULL, 0) == NULL);
    uint64_t spent = now_ms() - t0;
    CHECK(error_has(NULL, "longer than 150 ms"));
    CHECK(spent >= 140 && spent < 2000);
    CHECK(count_of(slow, "SELECT 5") == 5);

    /* Waiting for another writer's lock stops at the timeout too. */
    fake f;
    fake_init(&f, 64 * 1024);
    CHECK(ez_db_begin(&f.req, db) == 0); /* BEGIN IMMEDIATE: holds the write lock */
    t0 = now_ms();
    CHECK(ez_db_exec(NULL, slow, "INSERT INTO jobs (title) VALUES ('blocked')", NULL, 0) == -1);
    spent = now_ms() - t0;
    CHECK(error_has(NULL, "longer than 150 ms"));
    CHECK(spent >= 140 && spent < 2000);
    /* Readers aren't held up (WAL). */
    CHECK(count_of(slow, "SELECT count(*) FROM jobs") == 6);
    CHECK(ez_db_rollback(&f.req, db) == 0);
    fake_end(&f);
    CHECK(ez_db_exec(NULL, slow, "INSERT INTO jobs (title) VALUES ('not blocked')", NULL, 0) == 1);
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

int main(void)
{
    snprintf(dir, sizeof dir, "/tmp/ez-db-unit-XXXXXX");
    if (!mkdtemp(dir)) {
        perror("mkdtemp");
        return 1;
    }
    snprintf(dbpath, sizeof dbpath, "%s/test.db", dir);
    snprintf(migdir, sizeof migdir, "%s/migrations", dir);
    mkdir(migdir, 0700);

    RUN(test_setup);
    RUN(test_migrations);
    RUN(test_values);
    RUN(test_errors);
    RUN(test_exec);
    RUN(test_statement_cache);
    RUN(test_request_rows);
    RUN(test_transactions);
    RUN(test_pool);
    RUN(test_timeouts);

    ez_db_free_all(&app);
    remove_tree(dir);
    printf("%d checks, %d failed\n", checks, failures);
    return failures ? 1 : 0;
}
