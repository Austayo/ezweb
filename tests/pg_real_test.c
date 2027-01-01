/* Tests for the Postgres driver against a real PostgreSQL, which this starts for itself in a
 * temporary folder: logins, types, results, errors, transactions, cancelling, migrations, a restart
 * of the server, and then an app in inline and coroutine mode. pg_test.c covers what a real server
 * can't be made to do, such as misbehaving.
 *
 *   ez_pg_real_test path/to/postgresql/bin path/to/ez_pg_app
 *
 * PostgreSQL won't run as root, so as root it's run as the user postgres, or else nobody. */
#include "ez_internal.h"
#include "testlib.h"

#include <dirent.h>
#include <ez/pg.h>
#include <grp.h>
#include <math.h>
#include <pwd.h>
#include <sys/prctl.h>

#define PASSWORD "s3cret pa\\'ss"  /* in a conninfo: s3cret pa'ss */
#define BAD_LOGIN "password authentication failed"

static const char *bin, *app_exe;
static char dir[64], conninfo[512];
static int pg_port;
static pid_t pg_pid = -1;
static uid_t pg_uid;
static gid_t pg_gid;
static ez_app app;
static ez_db *db, *db1; /* two connections, and one */

/* ---- The server ---- */

/* Starts a program from PostgreSQL's bin folder as the right user, its output going to log. It looks
 * for the rest of PostgreSQL beside args[0], which becomes its full path. */
static pid_t spawn(const char *args[], const char *log)
{
    char exe[512], out[128];
    snprintf(exe, sizeof exe, "%s/%s", bin, args[0]);
    snprintf(out, sizeof out, "%s/%s", dir, log);
    pid_t pid = fork();
    if (pid != 0)
        return pid;
    if (geteuid() == 0 && (setgroups(0, NULL) != 0 || setgid(pg_gid) != 0 || setuid(pg_uid) != 0))
        _exit(126);
    prctl(PR_SET_PDEATHSIG, SIGINT); /* not left running if the test dies */
    int fd = open(out, O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (fd >= 0) {
        dup2(fd, STDOUT_FILENO);
        dup2(fd, STDERR_FILENO);
    }
    if (chdir(dir) != 0)
        _exit(126);
    args[0] = exe;
    execv(exe, (char *const *)args);
    _exit(127);
}

static void show_log(const char *log)
{
    char path[128], line[512];
    snprintf(path, sizeof path, "%s/%s", dir, log);
    FILE *f = fopen(path, "r");
    while (f && fgets(line, sizeof line, f))
        fprintf(stderr, "  %s: %s", log, line);
    if (f)
        fclose(f);
}

static bool make_cluster(void)
{
    char data[96], hba[128], me[64];
    snprintf(data, sizeof data, "%s/data", dir);
    const char *args[] = { "initdb", "-D", data, "-U", "ezadmin", "-A", "trust", "-E", "UTF8",
                                 "--locale=C", "-N", NULL };
    int st = -1;
    pid_t pid = spawn(args, "initdb.log");
    if (pid < 0 || waitpid(pid, &st, 0) != pid || st != 0) {
        show_log("initdb.log");
        return false;
    }
    /* Each way of logging in has a user of its own. */
    struct passwd *pw = getpwuid(geteuid());
    snprintf(me, sizeof me, "%s", pw ? pw->pw_name : "root");
    snprintf(hba, sizeof hba, "%s/pg_hba.conf", data);
    FILE *f = fopen(hba, "w");
    if (!f)
        return false;
    static const char *const ways[][2] = {
        { "ez_scram", "scram-sha-256" }, { "ez_md5", "md5" }, { "ez_plain", "password" }, { "all", "trust" }
    };
    fprintf(f, "local all \"%s\" peer\n", me);
    for (int i = 0; i < 4; i++)
        fprintf(f, "local all %s %s\nhost all %s 127.0.0.1/32 %s\n", ways[i][0], ways[i][1], ways[i][0], ways[i][1]);
    return fclose(f) == 0;
}

static ez_db *add_db(const char *extra, unsigned pool)
{
    snprintf(conninfo, sizeof conninfo, "host=%s port=%d %s", dir, pg_port, extra);
    return ez_db_add(&app, ez_pg_driver(), conninfo, pool);
}

/* A query's first value as a number, or -1 when it fails. */
static long long one(ez_db *d, const char *sql)
{
    ez_rows *rows = ez_db_query(NULL, d, sql, NULL, 0);
    long long v = rows ? ez_rows_int(rows, 0, 0) : -1;
    ez_rows_free(rows);
    return v;
}

static bool start_pg(void)
{
    char data[96], port_s[16];
    snprintf(data, sizeof data, "%s/data", dir);
    snprintf(port_s, sizeof port_s, "%d", pg_port);
    const char *args[] = { "postgres", "-D", data, "-k", dir, "-p", port_s, "-c", "listen_addresses=127.0.0.1",
                                 "-c", "fsync=off", NULL };
    pg_pid = spawn(args, "postgres.log");
    ez_db *d = add_db("user=ezadmin dbname=postgres", 1);
    for (int i = 0; i < 300; i++) {
        if (one(d, "SELECT 1") == 1)
            return true;
        if (waitpid(pg_pid, NULL, WNOHANG) == pg_pid)
            break;
        sleep_ms(100);
    }
    pg_pid = -1;
    show_log("postgres.log");
    return false;
}

static void stop_pg(void)
{
    if (pg_pid > 0) {
        kill(pg_pid, SIGINT); /* "fast": ends its connections rather than waiting for them */
        waitpid(pg_pid, NULL, 0);
        pg_pid = -1;
    }
}

/* ---- Checks ---- */

static bool error_has(const ez_req *req, const char *s)
{
    bool ok = strstr(ez_db_error(req), s) != NULL;
    if (!ok)
        fprintf(stderr, "  wanted \"%s\" in the error, got: %s\n", s, ez_db_error(req));
    return ok;
}

static bool runs(ez_db *d, const char *sql, const ez_db_value *ps, size_t n)
{
    ez_rows *rows = ez_db_query(NULL, d, sql, ps, n);
    if (!rows)
        fprintf(stderr, "  %s: %s\n", sql, ez_db_error(NULL));
    ez_rows_free(rows);
    return rows != NULL;
}

static bool fails(ez_db *d, const char *sql, const char *why)
{
    ez_rows *rows = ez_db_query(NULL, d, sql, NULL, 0);
    ez_rows_free(rows);
    return !rows && error_has(NULL, why);
}

/* The query's only value, as text, is want. */
static bool gives(ez_db *d, const char *sql, const ez_db_value *ps, size_t n, const char *want)
{
    ez_rows *rows = ez_db_query(NULL, d, sql, ps, n);
    bool ok = rows && ez_rows_count(rows) == 1 && strcmp(ez_rows_text(rows, 0, 0).ptr, want) == 0;
    if (!ok)
        fprintf(stderr, "  %s: wanted %s, got %s\n", sql, want,
                rows ? ez_rows_text(rows, 0, 0).ptr : ez_db_error(NULL));
    ez_rows_free(rows);
    return ok;
}

static bool type_is(const ez_rows *rows, size_t row, size_t col, ez_db_type type)
{
    const ez_db_value *v = ez_rows_value(rows, row, col);
    return v && v->type == type;
}

static void test_logins(void)
{
    ez_db *admin = add_db("user=ezadmin dbname=postgres", 1);
    CHECK(runs(admin, "CREATE DATABASE shop", NULL, 0));
    db = add_db("user=ezadmin dbname=shop", 2);
    db1 = add_db("user=ezadmin dbname=shop", 1);
    static const char *const users[] = { "ez_scram", "ez_md5", "ez_plain" };
    for (int i = 0; i < 3; i++) {
        char sql[128], who[128];
        snprintf(sql, sizeof sql, "SET password_encryption = '%s'", i == 1 ? "md5" : "scram-sha-256");
        CHECK(runs(db1, sql, NULL, 0));
        snprintf(sql, sizeof sql, "CREATE ROLE %s LOGIN PASSWORD 's3cret pa''ss'", users[i]);
        CHECK(runs(db1, sql, NULL, 0));
        snprintf(who, sizeof who, "user=%s dbname=shop password='" PASSWORD "'", users[i]);
        CHECK(gives(add_db(who, 1), "SELECT current_user", NULL, 0, users[i]));
        snprintf(conninfo, sizeof conninfo, "host=127.0.0.1 port=%d %s", pg_port, who);
        CHECK(gives(ez_db_add(&app, ez_pg_driver(), conninfo, 1), "SELECT current_user", NULL, 0, users[i]));
        snprintf(who, sizeof who, "user=%s dbname=shop password=nope", users[i]);
        CHECK(fails(add_db(who, 1), "SELECT 1", BAD_LOGIN));
        snprintf(who, sizeof who, "user=%s dbname=shop password=''", users[i]);
        CHECK(fails(add_db(who, 1), "SELECT 1", "wants a password"));
    }
    /* Peer: nothing but who's running this. */
    struct passwd *pw = getpwuid(geteuid());
    if (pw) {
        char sql[128];
        snprintf(sql, sizeof sql, "CREATE ROLE \"%s\" LOGIN", pw->pw_name);
        CHECK(runs(db1, sql, NULL, 0));
        CHECK(gives(add_db("dbname=shop", 1), "SELECT current_user", NULL, 0, pw->pw_name));
    }
    CHECK(fails(add_db("user=stranger dbname=shop", 1), "SELECT 1", "role \"stranger\" does not exist (28000)"));
    CHECK(fails(add_db("user=ezadmin dbname=nowhere", 1), "SELECT 1", "database \"nowhere\" does not exist (3D000)"));
    CHECK(gives(add_db("user=ezadmin dbname=shop application_name='the till'", 1),
                "SELECT application_name FROM pg_stat_activity WHERE pid = pg_backend_pid()", NULL, 0, "the till"));
}

static void test_bools(void)
{
    ez_db_value yes = ez_db_bool(true), no = ez_db_bool(false);
    CHECK(runs(db, "CREATE TABLE flags (id int PRIMARY KEY, is_on boolean, n int)", NULL, 0));
    CHECK(runs(db, "INSERT INTO flags (id, is_on) VALUES (1, $1)", &yes, 1));
    CHECK(runs(db, "INSERT INTO flags (id, is_on) VALUES (2, $1)", &no, 1));
    CHECK(gives(db, "SELECT id FROM flags WHERE is_on = $1", &yes, 1, "1"));
    CHECK(gives(db, "SELECT id FROM flags WHERE is_on = $1", &no, 1, "2"));
    CHECK(gives(db, "SELECT CASE WHEN $1 THEN 'y' ELSE 'n' END", &yes, 1, "y"));
    CHECK(gives(db, "SELECT CASE WHEN $1 THEN 'y' ELSE 'n' END", &no, 1, "n"));
    /* A column of numbers takes them as 1 and 0. */
    CHECK(runs(db, "UPDATE flags SET n = $1 WHERE id = 1", &yes, 1));
    CHECK(gives(db, "SELECT n FROM flags WHERE id = 1", NULL, 0, "1"));
    /* They come back as numbers. */
    ez_rows *rows = ez_db_query(NULL, db, "SELECT is_on FROM flags ORDER BY id", NULL, 0);
    CHECK(type_is(rows, 0, 0, EZ_DB_INT) && ez_rows_int(rows, 0, 0) == 1);
    CHECK(type_is(rows, 1, 0, EZ_DB_INT) && ez_rows_int(rows, 1, 0) == 0);
    ez_rows_free(rows);
}

static void test_types(void)
{
    CHECK(runs(db, "CREATE TABLE kinds (i2 smallint, i4 int, i8 bigint, f4 real, f8 double precision, "
                   "num numeric(30,2), t text, v varchar(20), b bytea, day date, at timestamptz, u uuid, j jsonb, "
                   "tags text[], nothing text)", NULL, 0));
    ez_db_value ps[] = {
        ez_db_int(-7), ez_db_int(2147483647), ez_db_int(-9223372036854775807LL - 1), ez_db_float(1.5),
        ez_db_float(0.1), ez_db_text("12345678901234567890.12"), ez_db_text("h\xc3\xa9llo"), ez_db_text("it's"),
        ez_db_blob("\0\xff" "A", 3), ez_db_text("2026-12-05"), ez_db_text("2026-12-05 10:30:00+02"),
        ez_db_text("a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11"), ez_db_text("{\"a\": [1, 2]}"), ez_db_text("{x,y}"),
        ez_db_null()
    };
    ez_rows *rows = ez_db_query(NULL, db, "INSERT INTO kinds VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, "
                                          "$12, $13, $14, $15) RETURNING *", ps, 15);
    CHECK(rows && ez_rows_count(rows) == 1 && ez_rows_columns(rows) == 15 && ez_rows_changes(rows) == 1);
    CHECK(rows && strcmp(ez_rows_name(rows, 5), "num") == 0 && ez_rows_col(rows, "tags") == 13);
    CHECK(ez_rows_int(rows, 0, 0) == -7 && ez_rows_int(rows, 0, 1) == 2147483647);
    CHECK(ez_rows_int(rows, 0, 2) == -9223372036854775807LL - 1);
    CHECK(ez_rows_float(rows, 0, 3) == 1.5 && ez_rows_float(rows, 0, 4) == 0.1);
    CHECK(type_is(rows, 0, 2, EZ_DB_INT) && type_is(rows, 0, 4, EZ_DB_FLOAT));
    static const char *const texts[] = { "12345678901234567890.12", "h\xc3\xa9llo", "it's" };
    for (size_t i = 0; rows && i < 3; i++)
        CHECK(type_is(rows, 0, 5 + i, EZ_DB_TEXT) && strcmp(ez_rows_text(rows, 0, 5 + i).ptr, texts[i]) == 0);
    ez_str b = ez_rows_text(rows, 0, 8);
    CHECK(type_is(rows, 0, 8, EZ_DB_BLOB) && b.len == 3 && memcmp(b.ptr, "\0\xff" "A", 3) == 0);
    CHECK(rows && strcmp(ez_rows_text(rows, 0, 9).ptr, "2026-12-05") == 0);
    CHECK(rows && strncmp(ez_rows_text(rows, 0, 10).ptr, "2026-12-05 ", 11) == 0);
    CHECK(rows && strcmp(ez_rows_text(rows, 0, 11).ptr, "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11") == 0);
    CHECK(rows && strcmp(ez_rows_text(rows, 0, 12).ptr, "{\"a\": [1, 2]}") == 0);
    CHECK(rows && strcmp(ez_rows_text(rows, 0, 13).ptr, "{x,y}") == 0 && ez_rows_is_null(rows, 0, 14));
    ez_rows_free(rows);

    /* Floats keep every bit, and the values that aren't numbers get there and back. */
    const double fs[] = { 1.0 / 3, 5e-324, 1.7976931348623157e308, -0.0, NAN, INFINITY, -INFINITY };
    for (size_t i = 0; i < sizeof fs / sizeof fs[0]; i++) {
        ez_db_value f = ez_db_float(fs[i]);
        rows = ez_db_query(NULL, db, "SELECT $1::float8", &f, 1);
        double got = ez_rows_float(rows, 0, 0);
        CHECK(rows && (isnan(fs[i]) ? isnan(got) : got == fs[i] && signbit(got) == signbit(fs[i])));
        ez_rows_free(rows);
    }
    /* Parameters where a statement has other uses for them. */
    ez_db_value n = ez_db_int(2), when = ez_db_text("2026-01-01"), id = ez_db_text("42");
    CHECK(gives(db, "SELECT count(*) FROM (SELECT 1 FROM generate_series(1, 9) LIMIT $1) s", &n, 1, "2"));
    CHECK(gives(db, "SELECT count(*) FROM kinds WHERE at > $1", &when, 1, "1"));
    CHECK(gives(db, "SELECT count(*) FROM generate_series(1, 50) g WHERE g = $1", &id, 1, "1"));
}

static void test_results(void)
{
    ez_rows *rows = ez_db_query(NULL, db, "SELECT g, 'row ' || g FROM generate_series(1, 5000) g", NULL, 0);
    long long sum = 0;
    for (size_t i = 0; rows && i < ez_rows_count(rows); i++)
        sum += ez_rows_int(rows, i, 0);
    CHECK(rows && ez_rows_count(rows) == 5000 && sum == 12502500LL && ez_rows_changes(rows) == 0);
    CHECK(rows && strcmp(ez_rows_text(rows, 4999, 1).ptr, "row 5000") == 0);
    ez_rows_free(rows);

    /* More than a socket holds, both ways. */
    char *big = malloc(3000001);
    memset(big, 'x', 3000000);
    big[3000000] = '\0';
    ez_db_value v = ez_db_text(big);
    rows = ez_db_query(NULL, db, "SELECT $1::text", &v, 1);
    CHECK(rows && ez_rows_text(rows, 0, 0).len == 3000000 && memcmp(ez_rows_text(rows, 0, 0).ptr, big, 3000000) == 0);
    ez_rows_free(rows);
    free(big);

    /* Too big for a request: an error, and the same connection carries on in step. */
    long long pid = one(db1, "SELECT pg_backend_pid()");
    ez_req req;
    ez_arena arena;
    memset(&req, 0, sizeof req);
    ez_arena_init(&arena, 1024 * 1024);
    req.arena = &arena;
    CHECK(ez_db_query(&req, db1, "SELECT repeat('x', 3000000)", NULL, 0) == NULL);
    CHECK(error_has(&req, "too big"));
    rows = ez_db_query(&req, db1, "SELECT pg_backend_pid()", NULL, 0);
    CHECK(rows && ez_rows_int(rows, 0, 0) == pid);
    ez_req_run_on_end(&req);
    ez_arena_free(&arena);

    CHECK(runs(db, "CREATE TABLE jobs (id serial PRIMARY KEY, title text UNIQUE)", NULL, 0));
    CHECK(ez_db_exec(NULL, db, "INSERT INTO jobs (title) SELECT 'job ' || g FROM generate_series(1, 5) g", NULL, 0) == 5);
    CHECK(ez_db_exec(NULL, db, "UPDATE jobs SET title = upper(title) WHERE id <= 3", NULL, 0) == 3);
    CHECK(ez_db_exec(NULL, db, "DELETE FROM jobs WHERE id > 3", NULL, 0) == 2);
    CHECK(ez_db_exec(NULL, db, "DELETE FROM jobs WHERE id > 3", NULL, 0) == 0);
    CHECK(runs(db, "", NULL, 0) && runs(db, "-- nothing", NULL, 0));
    CHECK(runs(db, "DO $$ BEGIN RAISE NOTICE 'hello'; END $$", NULL, 0));
}

static void test_errors(void)
{
    long long pid = one(db1, "SELECT pg_backend_pid()");
    CHECK(fails(db1, "SELECT * FROM nowhere", "relation \"nowhere\" does not exist (42P01)"));
    CHECK(fails(db1, "SELEC 1", "syntax error at or near \"SELEC\" (42601)"));
    CHECK(fails(db1, "INSERT INTO jobs (id, title) VALUES (1, 'again')",
                "violates unique constraint \"jobs_pkey\" (23505): Key (id)=(1) already exists."));
    CHECK(fails(db1, "SELECT 1; SELECT 2", "multiple commands"));
    CHECK(fails(db1, "SELECT 1 / (g - 3) FROM generate_series(1, 5) g", "division by zero")); /* after two rows */
    CHECK(one(db1, "SELECT pg_backend_pid()") == pid); /* none of them cost the connection */
    /* Copying through the connection isn't something a query can do. */
    CHECK(fails(db1, "COPY jobs TO STDOUT", "COPY"));
    CHECK(fails(db1, "COPY jobs FROM STDIN", "COPY"));
    CHECK(one(db1, "SELECT count(*) FROM jobs") == 3);
    CHECK(fails(db1, "SELECT pg_terminate_backend(pg_backend_pid())", "terminating connection"));
    CHECK(one(db1, "SELECT count(*) FROM jobs") == 3);
}

static void test_transactions(void)
{
    ez_req req;
    ez_arena arena;
    memset(&req, 0, sizeof req);
    ez_arena_init(&arena, 64 * 1024);
    req.arena = &arena;
    CHECK(ez_db_begin(&req, db1) == 0);
    CHECK(ez_db_exec(&req, db1, "INSERT INTO jobs (title) VALUES ('kept')", NULL, 0) == 1);
    CHECK(one(db, "SELECT count(*) FROM jobs WHERE title = 'kept'") == 0);
    CHECK(ez_db_commit(&req, db1) == 0);
    CHECK(one(db, "SELECT count(*) FROM jobs WHERE title = 'kept'") == 1);
    /* An error inside: the server turns COMMIT into a rollback, and it fails here. */
    CHECK(ez_db_begin(&req, db1) == 0);
    CHECK(ez_db_exec(&req, db1, "INSERT INTO jobs (title) VALUES ('lost')", NULL, 0) == 1);
    CHECK(ez_db_query(&req, db1, "SELECT * FROM nowhere", NULL, 0) == NULL);
    CHECK(ez_db_query(&req, db1, "SELECT 1", NULL, 0) == NULL && error_has(&req, "(25P02)"));
    CHECK(ez_db_commit(&req, db1) == -1 && error_has(&req, "rolled back"));
    CHECK(ez_db_begin(&req, db1) == 0);
    CHECK(ez_db_exec(&req, db1, "INSERT INTO jobs (title) VALUES ('lost')", NULL, 0) == 1);
    CHECK(ez_db_rollback(&req, db1) == 0);
    /* Left open when the request ends. */
    CHECK(ez_db_begin(&req, db1) == 0);
    CHECK(ez_db_exec(&req, db1, "INSERT INTO jobs (title) VALUES ('lost')", NULL, 0) == 1);
    ez_req_run_on_end(&req);
    ez_arena_free(&arena);
    CHECK(one(db1, "SELECT count(*) FROM jobs WHERE title = 'lost'") == 0);
}

static void test_cancel(void)
{
    ez_db *slow = add_db("user=ezadmin dbname=shop", 1);
    ez_db_set_timeout(slow, 300);
    uint64_t t0 = now_ms();
    CHECK(fails(slow, "SELECT pg_sleep(60)", "longer than 300 ms"));
    uint64_t spent = now_ms() - t0;
    CHECK(spent >= 290 && spent < 5000);
    /* The server stopped too. */
    long long left = -1;
    for (int i = 0; i < 100 && left != 0; i++) {
        left = one(db, "SELECT count(*) FROM pg_stat_activity WHERE state = 'active' AND query = 'SELECT pg_sleep(60)'");
        if (left)
            sleep_ms(50);
    }
    CHECK(left == 0);
    CHECK(one(slow, "SELECT 1") == 1);
}

static void write_migration(const char *name, const char *sql)
{
    char path[256];
    snprintf(path, sizeof path, "%s/migrations/%s", dir, name);
    FILE *f = fopen(path, "w");
    CHECK(f && fputs(sql, f) >= 0 && fclose(f) == 0);
}

static void drop_migration(const char *name)
{
    char path[256];
    snprintf(path, sizeof path, "%s/migrations/%s", dir, name);
    unlink(path);
}

static void test_migrations(void)
{
    char mdir[128];
    snprintf(mdir, sizeof mdir, "%s/migrations", dir);
    CHECK(mkdir(mdir, 0700) == 0);
    write_migration("001_notes.sql",
                    "CREATE TABLE notes (body text NOT NULL, made timestamptz NOT NULL DEFAULT now());\n"
                    "-- a semicolon; in a comment, and some in a function's body\n"
                    "CREATE FUNCTION shout(t text) RETURNS text LANGUAGE plpgsql AS $$\n"
                    "BEGIN\n  RETURN upper(t) || ';';\nEND;\n$$;\n"
                    "INSERT INTO notes (body) VALUES ('first;'), (shout('second'));\n");
    CHECK(ez_db_migrate(db, mdir) == 0);
    CHECK(one(db, "SELECT count(*) FROM notes WHERE body IN ('first;', 'SECOND;')") == 2);
    CHECK(ez_db_migrate(db, mdir) == 0); /* not again */
    CHECK(one(db, "SELECT count(*) FROM notes") == 2);
    CHECK(one(db, "SELECT count(*) FROM ez_migrations WHERE name = '001_notes.sql'") == 1);
    /* One that fails leaves nothing behind. */
    write_migration("002_bad.sql", "CREATE TABLE half (a int);\nINSERT INTO notes (body) VALUES (NULL);\n");
    CHECK(ez_db_migrate(db, mdir) == -1);
    CHECK(one(db, "SELECT count(*) FROM pg_class WHERE relname = 'half'") == 0);
    CHECK(one(db, "SELECT count(*) FROM ez_migrations") == 1);
    drop_migration("002_bad.sql");
    /* One that wants data from the client fails; it doesn't wait for it. */
    write_migration("002_copy.sql", "CREATE TABLE half (a int);\nCOPY half FROM STDIN;\n");
    CHECK(ez_db_migrate(db, mdir) == -1);
    CHECK(one(db, "SELECT count(*) FROM pg_class WHERE relname = 'half'") == 0);
    drop_migration("002_copy.sql");
    write_migration("002_more.sql", "ALTER TABLE notes ADD COLUMN done boolean NOT NULL DEFAULT false;\n");
    CHECK(ez_db_migrate(db, mdir) == 0);
    CHECK(one(db, "SELECT count(*) FROM notes WHERE NOT done") == 2);
}

/* The server restarts under a pool of connections: each fails at most once, then there's a new one. */
static void test_restart(void)
{
    CHECK(one(db, "SELECT 1") == 1 && one(db1, "SELECT 1") == 1);
    stop_pg();
    CHECK(one(db, "SELECT 1") == -1);
    CHECK(start_pg());
    int failed = 0;
    while (failed < 5 && one(db, "SELECT count(*) FROM notes") != 2)
        failed++;
    CHECK(failed <= 2);
    failed = 0;
    while (failed < 5 && one(db1, "SELECT count(*) FROM notes") != 2)
        failed++;
    CHECK(failed <= 1);
}

/* ---- Through a server ---- */

static bool start_app(const char *mode)
{
    port = pick_port();
    char port_s[16];
    snprintf(port_s, sizeof port_s, "%u", port);
    snprintf(conninfo, sizeof conninfo, "host=127.0.0.1 port=%d user=ez_scram dbname=shop password='" PASSWORD "'", pg_port);
    setenv("PG_CONNINFO", conninfo, 1);
    setenv("PG_MODE", mode, 1);
    setenv("PG_REAL", "1", 1);
    char *const args[] = { (char *)app_exe, (char *)"--bind", (char *)"127.0.0.1", (char *)"--port", port_s,
                           (char *)"--workers", (char *)"1", NULL };
    return start_server_args(args, "pg-real-server.log");
}

static bool page_has(const char *path, int status, const char *want)
{
    resp r;
    bool ok = get(path, &r) && r.status == status && body_has(&r, want);
    if (!ok)
        fprintf(stderr, "  %s: got %d %s\n", path, r.status, r.body ? r.body : "");
    resp_free(&r);
    return ok;
}

static bool send_get(client *c, const char *path)
{
    char req[256];
    snprintf(req, sizeof req, "GET %s HTTP/1.1\r\nHost: t\r\n\r\n", path);
    return client_open(c) && client_send(c, req);
}

static bool read_has(client *c, const char *want)
{
    resp r;
    bool ok = client_read(c, &r, false) && r.status == 200 && body_has(&r, want);
    if (!ok)
        fprintf(stderr, "  got %d %s\n", r.status, r.body ? r.body : "");
    resp_free(&r);
    client_close(c);
    return ok;
}

/* While a query waits on the server, in the way path asks, the worker answers someone else. */
static void check_waits_alone(const char *path, const char *want)
{
    client a;
    CHECK(send_get(&a, path));
    sleep_ms(50);
    uint64_t t0 = now_ms();
    CHECK(page_has("/fast", 200, "fast"));
    CHECK(now_ms() - t0 < 500);
    CHECK(read_has(&a, want));
}

/* Only what was done after the lost transaction is there. */
static void check_lost_tx(void)
{
    CHECK(runs(db, "DELETE FROM notes", NULL, 0));
    CHECK(page_has("/lost-tx", 200, "0 1 -1 -1 -1, 0 1 0"));
    CHECK(gives(db, "SELECT string_agg(body, ',') FROM notes", NULL, 0, "three"));
}

static void test_server_inline(void)
{
    CHECK(runs(db, "GRANT ALL ON notes TO ez_scram", NULL, 0));
    CHECK(start_app("inline"));
    CHECK(page_has("/echo?v=%3Ctag%3E", 200, "echo &lt;tag&gt; 42"));
    CHECK(page_has("/sleep?ms=10", 200, "slept"));
    check_waits_alone("/cb-sleep?ms=1000", "cb slept");
    check_lost_tx();
    CHECK(stop_server(5000) == 0);
}

static void test_server_coroutine(void)
{
    CHECK(start_app("coroutine"));
    CHECK(page_has("/echo?v=it's%20%241", 200, "echo it&#39;s $1 42"));
    check_waits_alone("/sleep?ms=1000", "slept");
    check_waits_alone("/cb-sleep?ms=1000", "cb slept");
    check_lost_tx();
    /* Ten requests for two connections. */
    client cs[10];
    for (int i = 0; i < 10; i++)
        CHECK(send_get(&cs[i], "/sleep?ms=20"));
    for (int i = 0; i < 10; i++)
        CHECK(read_has(&cs[i], "slept"));
    CHECK(one(db, "SELECT count(*) FROM pg_stat_activity WHERE usename = 'ez_scram'") <= 2);
    CHECK(stop_server(5000) == 0);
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
    if (argc < 3) {
        fprintf(stderr, "usage: %s path/to/postgresql/bin path/to/ez_pg_app\n", argv[0]);
        return 2;
    }
    bin = argv[1];
    app_exe = argv[2];
    signal(SIGPIPE, SIG_IGN);
    unsetenv("PGUSER");
    unsetenv("PGPASSWORD");
    snprintf(dir, sizeof dir, "/tmp/ez-pg-real-XXXXXX");
    if (!mkdtemp(dir))
        return 1;
    if (geteuid() == 0) {
        struct passwd *pw = getpwnam("postgres");
        if (!pw)
            pw = getpwnam("nobody");
        if (!pw || chown(dir, pw->pw_uid, pw->pw_gid) != 0) {
            fprintf(stderr, "no user to run PostgreSQL as\n");
            return 1;
        }
        pg_uid = pw->pw_uid;
        pg_gid = pw->pw_gid;
    }
    pg_port = pick_port();
    if (!make_cluster() || !start_pg()) {
        fprintf(stderr, "can't start PostgreSQL from %s\n", bin);
        remove_tree(dir);
        return 1;
    }

    RUN(test_logins);
    RUN(test_bools);
    RUN(test_types);
    RUN(test_results);
    RUN(test_errors);
    RUN(test_transactions);
    RUN(test_cancel);
    RUN(test_migrations);
    RUN(test_restart);
    RUN(test_server_inline);
    RUN(test_server_coroutine);

    ez_db_free_all(&app);
    stop_pg();
    remove_tree(dir);
    printf("%d checks, %d failed\n", checks, failures);
    return failures ? 1 : 0;
}
