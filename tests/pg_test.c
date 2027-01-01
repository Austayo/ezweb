/* Tests for the Postgres driver against pg_fake: login methods, parameter and result types, errors,
 * broken connections, cancelling, migrations, and then a server in inline and coroutine mode.
 *
 *   ez_pg_test path/to/ez_pg_fake path/to/ez_pg_app */
#include "ez_internal.h"
#include "pg_internal.h"
#include "testlib.h"

#include <dirent.h>
#include <ez/crypto.h>
#include <ez/pg.h>
#include <math.h>

static const char *fake_exe, *app_exe;
static char dir[64];
static int fake_port;
static pid_t fake_pid = -1;
static ez_app app;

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

static void stop_fake(void)
{
    if (fake_pid > 0) {
        kill(fake_pid, SIGTERM);
        waitpid(fake_pid, NULL, 0);
        fake_pid = -1;
    }
}

static bool start_fake(const char *auth)
{
    stop_fake();
    fake_port = pick_port();
    char port_s[16];
    snprintf(port_s, sizeof port_s, "%d", fake_port);
    char log[128];
    snprintf(log, sizeof log, "%s/fake.log", dir);
    unlink(log);
    fake_pid = fork();
    if (fake_pid == 0) {
        execl(fake_exe, fake_exe, dir, port_s, auth, "ezu", "s3cret pass", (char *)NULL);
        _exit(127);
    }
    char sock[128];
    snprintf(sock, sizeof sock, "%s/.s.PGSQL.%d", dir, fake_port);
    for (int i = 0; i < 100; i++) {
        if (access(sock, F_OK) == 0)
            return true;
        sleep_ms(20);
    }
    return false;
}

static bool log_has(const char *s, unsigned wait_ms)
{
    char path[128];
    snprintf(path, sizeof path, "%s/fake.log", dir);
    uint64_t t0 = now_ms();
    do {
        FILE *f = fopen(path, "r");
        char line[2048];
        bool found = false;
        while (f && fgets(line, sizeof line, f))
            found = found || strstr(line, s) != NULL;
        if (f)
            fclose(f);
        if (found)
            return true;
        if (wait_ms)
            sleep_ms(20);
    } while (now_ms() - t0 < wait_ms);
    return false;
}

static int log_count(const char *s)
{
    char path[128], line[2048];
    snprintf(path, sizeof path, "%s/fake.log", dir);
    FILE *f = fopen(path, "r");
    int n = 0;
    while (f && fgets(line, sizeof line, f))
        n += strstr(line, s) != NULL;
    if (f)
        fclose(f);
    return n;
}

static char conninfo[512];

static ez_db *add_db(const char *extra, unsigned pool)
{
    snprintf(conninfo, sizeof conninfo, "host=%s port=%d user=ezu dbname=shop %s", dir, fake_port, extra);
    return ez_db_add(&app, ez_pg_driver(), conninfo, pool);
}

static bool error_has(const ez_req *req, const char *s)
{
    bool ok = strstr(ez_db_error(req), s) != NULL;
    if (!ok)
        fprintf(stderr, "  wanted \"%s\" in the error, got: %s\n", s, ez_db_error(req));
    return ok;
}

static long long one(ez_db *d, const char *sql)
{
    ez_rows *rows = ez_db_query(NULL, d, sql, NULL, 0);
    long long v = rows ? ez_rows_int(rows, 0, 0) : -1;
    ez_rows_free(rows);
    return v;
}

/* ---- Pieces ---- */

static void test_conninfo(void)
{
    ez_pg_params p;
    char err[256];
    CHECK(ez_pg_parse_conninfo("host=/tmp port=6543 user=ann dbname='my db' password='it''s' "
                               "application_name=shop connect_timeout=3",
                               &p, err, sizeof err) == -1); /* '' isn't an escape; \' is */
    CHECK(ez_pg_parse_conninfo("host=/tmp port=6543 user=ann dbname='my db' password='it\\'s \\\\ ok' "
                               "application_name=shop connect_timeout=3",
                               &p, err, sizeof err) == 0);
    CHECK(strcmp(p.host, "/tmp") == 0 && strcmp(p.port, "6543") == 0 && strcmp(p.user, "ann") == 0);
    CHECK(strcmp(p.dbname, "my db") == 0 && strcmp(p.password, "it's \\ ok") == 0);
    CHECK(strcmp(p.application_name, "shop") == 0 && p.connect_timeout == 3);
    CHECK(ez_pg_parse_conninfo("user=bob", &p, err, sizeof err) == 0 && strcmp(p.dbname, "bob") == 0);
    CHECK(ez_pg_parse_conninfo("user=bob sslmode=disable", &p, err, sizeof err) == 0);
    CHECK(ez_pg_parse_conninfo("user=bob sslmode=verify-full sslrootcert=/etc/ca.pem channel_binding=require", &p, err,
                               sizeof err) == 0);
    CHECK(p.sslmode == EZ_PG_SSL_VERIFY_FULL && strcmp(p.sslrootcert, "/etc/ca.pem") == 0);
    CHECK(p.channel_binding == EZ_PG_BINDING_REQUIRE);
    CHECK(ez_pg_parse_conninfo("user=bob channel_binding=maybe", &p, err, sizeof err) == -1);
    CHECK(ez_pg_parse_conninfo("user=bob sslmode=sometimes", &p, err, sizeof err) == -1);
    CHECK(ez_pg_parse_conninfo("user=bob colour=blue", &p, err, sizeof err) == -1 && strstr(err, "colour"));
    CHECK(ez_pg_parse_conninfo("user=bob port=70000", &p, err, sizeof err) == -1);
    CHECK(ez_pg_parse_conninfo("user=bob connect_timeout=0", &p, err, sizeof err) == -1);
    CHECK(ez_pg_parse_conninfo("user='bob", &p, err, sizeof err) == -1 && strstr(err, "quote"));
    CHECK(ez_pg_parse_conninfo("user", &p, err, sizeof err) == -1);
}

/* postgres:// addresses, which libpq reads the same way. */
static void test_addresses(void)
{
    static const struct {
        const char *url, *host, *port, *user, *password, *dbname; /* NULL: the default */
    } good[] = {
        { "postgres://ann:pw@db.example.com:6543/shop", "db.example.com", "6543", "ann", "pw", "shop" },
        { "postgresql://ann@localhost", "localhost", NULL, "ann", NULL, "ann" },
        { "postgres://", NULL, NULL, NULL, NULL, NULL },
        { "postgres:///shop", NULL, NULL, NULL, NULL, "shop" },
        { "postgres://localhost:/", "localhost", NULL, NULL, NULL, NULL },
        { "postgres://ann:@localhost/shop", "localhost", NULL, "ann", NULL, "shop" },
        { "postgres://a%40b:p%40s%2Fs%3A%25%20%27x@h/my%20db", "h", NULL, "a@b", "p@s/s:% 'x", "my db" },
        { "postgres://ann:a:b?c#d@h/shop", "h", NULL, "ann", "a:b?c#d", "shop" },
        { "postgres://ann:pw@[2001:db8::1]:7/shop", "2001:db8::1", "7", "ann", "pw", "shop" },
        { "postgres://[::1]?user=ann", "::1", NULL, "ann", NULL, "ann" },
        { "postgres://ann@%2Fvar%2Frun%2Fpg/shop", "/var/run/pg", NULL, "ann", NULL, "shop" },
        { "postgres:///shop?host=/tmp&port=7&user=ann&password=b%26c", "/tmp", "7", "ann", "b&c", "shop" },
        { "postgres://ann@h/a/b?dbname=c", "h", NULL, "ann", NULL, "c" },
    };
    ez_pg_params p, d;
    char err[256];
    CHECK(ez_pg_parse_conninfo("", &d, err, sizeof err) == 0);
    for (size_t i = 0; i < sizeof good / sizeof good[0]; i++) {
        err[0] = '\0';
        bool ok = ez_pg_parse_conninfo(good[i].url, &p, err, sizeof err) == 0 &&
                  strcmp(p.host, good[i].host ? good[i].host : d.host) == 0 &&
                  strcmp(p.port, good[i].port ? good[i].port : d.port) == 0 &&
                  strcmp(p.user, good[i].user ? good[i].user : d.user) == 0 &&
                  strcmp(p.password, good[i].password ? good[i].password : d.password) == 0 &&
                  strcmp(p.dbname, good[i].dbname ? good[i].dbname : d.dbname) == 0;
        if (!ok)
            fprintf(stderr, "  %s: %s\n", good[i].url, *err ? err : "read wrongly");
        CHECK(ok);
    }
    CHECK(ez_pg_parse_conninfo("postgres://h/db?sslmode=verify-full&sslrootcert=%2Fetc%2Fca.pem&channel_binding=require"
                               "&connect_timeout=3&application_name=the%20till", &p, err, sizeof err) == 0);
    CHECK(p.sslmode == EZ_PG_SSL_VERIFY_FULL && p.channel_binding == EZ_PG_BINDING_REQUIRE && p.connect_timeout == 3);
    CHECK(strcmp(p.sslrootcert, "/etc/ca.pem") == 0 && strcmp(p.application_name, "the till") == 0);
    CHECK(ez_pg_parse_conninfo("postgres://h/db?ssl=true", &p, err, sizeof err) == 0 && p.sslmode == EZ_PG_SSL_REQUIRE);

    /* Refused, with a reason that never shows any of the password. In the first few it wasn't encoded:
     * read on regardless, part of it would be the host, and be looked up and logged. */
    static const char *const bad[][2] = {
        { "postgres://ann:s3c@ret@h/shop", "write @ as %40" },
        { "postgres://ann:s3c/ret@h/shop", "/ as %2F" },
        { "postgres://ann:123/s3cret@h/shop", "write @ as %40" },
        { "postgres://ann:12/a?s3cret@h/shop=1", "part of a password" },
        { "postgres://ann:s3cret%zz@h/shop", "the password in the postgres:// address has a %" },
        { "postgres://ann:s3cret%00@h/shop", "the password in the postgres:// address has a %" },
        { "postgres://ann:s3cret%4@h/shop", "the password in the postgres:// address has a %" },
        { "postgres://ann:s3c ret@h/shop", "the password in the postgres:// address has a space" },
        { "postgres://ann:s3cret@h/shop\n", "the dbname in the postgres:// address has a space or line break" },
        { "postgres://ann:s3cret@h1,h2/shop", "several hosts" },
        { "postgres://ann:s3cret@h:5432,h2/shop", "several hosts" },
        { "postgres://ann:s3cret@h:0/shop", "port should be" },
        { "postgres://ann:s3cret@h:70000/shop", "port should be" },
        { "postgres://ann:s3cret@h:54x/shop", "port should be" },
        { "postgres://ann:s3cret@[::1/shop", "isn't complete" },
        { "postgres://ann:s3cret@[::1]x/shop", "isn't complete" },
        { "postgres://ann:s3cret@[]/shop", "isn't complete" },
        { "postgres://ann:s3cret@h/shop?sslmode", "should be key=value" },
        { "postgres://ann:s3cret@h/shop?=1", "should be key=value" },
        { "postgres://ann:s3cret@h/shop?port=1&&user=a", "should be key=value" },
        { "postgres://ann:s3cret@h/shop?user=", "is empty" },
        { "postgres://ann:s3cret@h/shop?colour=blue", "unknown key \"colour\"" },
        { "postgres://ann:s3cret@h/shop?sslmode=sometimes", "isn't a known mode" },
        { "mysql://ann:s3cret@h/shop", "starts with postgres://" },
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        err[0] = '\0';
        bool ok = ez_pg_parse_conninfo(bad[i][0], &p, err, sizeof err) == -1 && strstr(err, bad[i][1]) &&
                  !strstr(err, "s3c") && !strstr(err, "cret");
        if (!ok)
            fprintf(stderr, "  %s: %s\n", bad[i][0], *err ? err : "accepted");
        CHECK(ok);
    }
    /* As long as it may be, and one more. */
    char url[400], long_pw[257];
    memset(long_pw, 'x', 256);
    long_pw[256] = '\0';
    snprintf(url, sizeof url, "postgres://ann:%s@h", long_pw + 1);
    CHECK(ez_pg_parse_conninfo(url, &p, err, sizeof err) == 0 && strlen(p.password) == 255);
    snprintf(url, sizeof url, "postgres://ann:%s@h", long_pw);
    CHECK(ez_pg_parse_conninfo(url, &p, err, sizeof err) == -1 && strstr(err, "too long"));
}

static void test_md5_and_scram(void)
{
    char hex[33];
    ez_pg_md5_hex("", 0, hex);
    CHECK(strcmp(hex, "d41d8cd98f00b204e9800998ecf8427e") == 0);
    ez_pg_md5_hex("abc", 3, hex);
    CHECK(strcmp(hex, "900150983cd24fb0d6963f7d28e17f72") == 0);
    ez_pg_md5_hex("12345678901234567890123456789012345678901234567890123456789012345678901234567890", 80, hex);
    CHECK(strcmp(hex, "57edf4a22be3c955ac49da2e2107b67a") == 0);

    /* RFC 7677 section 3: user "user", password "pencil". */
    char final[512], err[128];
    uint8_t sig[32];
    CHECK(ez_pg_scram_final("pencil", "rOprNGfwEbeRWgbNEkqO", "n=user,r=rOprNGfwEbeRWgbNEkqO", "n,,", 3,
                            "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",
                            final, sizeof final, sig, err, sizeof err) == 0);
    CHECK(strcmp(final, "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,"
                        "p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=") == 0);
    char sig64[EZ_BASE64_LEN(32)];
    ez_base64_encode(sig, 32, sig64, false);
    CHECK(strcmp(sig64, "6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=") == 0);
    /* A server nonce that doesn't extend ours, and silly iteration counts, are refused. */
    CHECK(ez_pg_scram_final("pencil", "abc", "n=,r=abc", "n,,", 3, "r=xyz123,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096", final,
                            sizeof final, sig, err, sizeof err) == -1);
    CHECK(ez_pg_scram_final("pencil", "abc", "n=,r=abc", "n,,", 3, "r=abc123,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=0", final,
                            sizeof final, sig, err, sizeof err) == -1);
    CHECK(ez_pg_scram_final("pencil", "abc", "n=,r=abc", "n,,", 3, "r=abc123,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=999999999", final,
                            sizeof final, sig, err, sizeof err) == -1);
    CHECK(ez_pg_scram_final("pencil", "abc", "n=,r=abc", "n,,", 3, "r=abc123,s=!!!,i=4096", final, sizeof final, sig, err,
                            sizeof err) == -1);
}

/* ---- Logging in ---- */

static void test_logins(void)
{
    static const char *const methods[] = { "trust", "password", "md5", "scram" };
    for (int m = 0; m < 4; m++) {
        CHECK(start_fake(methods[m]));
        ez_db *good = add_db("password='s3cret pass'", 1);
        CHECK(one(good, "SELECT 1") == 1);
        if (strcmp(methods[m], "trust") == 0)
            continue;
        ez_db *wrong = add_db("password=nope", 1);
        CHECK(ez_db_query(NULL, wrong, "SELECT 1", NULL, 0) == NULL);
        CHECK(error_has(NULL, "password authentication failed"));
        ez_db *none = add_db("password=''", 1);
        unsetenv("PGPASSWORD");
        CHECK(ez_db_query(NULL, none, "SELECT 1", NULL, 0) == NULL);
        CHECK(error_has(NULL, "wants a password"));
    }
    /* A server that can't prove it knows the password isn't trusted, though it let us in. */
    CHECK(start_fake("scram-badsig"));
    ez_db *d = add_db("password='s3cret pass'", 1);
    CHECK(ez_db_query(NULL, d, "SELECT 1", NULL, 0) == NULL);
    CHECK(error_has(NULL, "couldn't prove"));

    CHECK(start_fake("trust"));
    snprintf(conninfo, sizeof conninfo, "host=127.0.0.1 port=%d user=ezu", fake_port);
    d = ez_db_add(&app, ez_pg_driver(), conninfo, 1);
    CHECK(one(d, "SELECT 1") == 1); /* over TCP */
    CHECK(log_has("login user=ezu database=ezu", 0));
    snprintf(conninfo, sizeof conninfo, "host=%s port=%d user=nobody", dir, fake_port);
    d = ez_db_add(&app, ez_pg_driver(), conninfo, 1);
    CHECK(ez_db_query(NULL, d, "SELECT 1", NULL, 0) == NULL);
    CHECK(error_has(NULL, "role \"nobody\" does not exist"));
    snprintf(conninfo, sizeof conninfo, "host=%s port=%d user=ezu", dir, fake_port + 1);
    d = ez_db_add(&app, ez_pg_driver(), conninfo, 1);
    CHECK(ez_db_query(NULL, d, "SELECT 1", NULL, 0) == NULL);
    CHECK(error_has(NULL, "can't connect"));
}

/* ---- Queries (the trust server from test_logins is still running) ---- */

static ez_db *db, *db1;

static void test_types(void)
{
    db = add_db("", 2);
    db1 = add_db("", 1);
    ez_db_value ps[] = { ez_db_int(-5), ez_db_float(2.5), ez_db_text("h\xc3\xa9llo"), ez_db_blob("\0\xff" "A", 3),
                         ez_db_null(), ez_db_bool(true) };
    ez_rows *rows = ez_db_query(NULL, db, "ECHO", ps, 6);
    CHECK(rows && ez_rows_columns(rows) == 6 && strcmp(ez_rows_name(rows, 0), "p1") == 0);
    CHECK(ez_rows_value(rows, 0, 0)->type == EZ_DB_INT && ez_rows_int(rows, 0, 0) == -5);
    CHECK(ez_rows_value(rows, 0, 1)->type == EZ_DB_FLOAT && ez_rows_float(rows, 0, 1) == 2.5);
    CHECK(ez_rows_value(rows, 0, 2)->type == EZ_DB_TEXT && strcmp(ez_rows_text(rows, 0, 2).ptr, "h\xc3\xa9llo") == 0);
    ez_str b = ez_rows_text(rows, 0, 3);
    CHECK(ez_rows_value(rows, 0, 3)->type == EZ_DB_BLOB && b.len == 3 && memcmp(b.ptr, "\0\xff" "A", 3) == 0);
    CHECK(ez_rows_is_null(rows, 0, 4) && ez_rows_int(rows, 0, 5) == 1);
    ez_rows_free(rows);

    rows = ez_db_query(NULL, db, "TYPES", NULL, 0);
    CHECK(rows && ez_rows_columns(rows) == 13);
    int c = 0;
    CHECK(ez_rows_value(rows, 0, c)->type == EZ_DB_INT && ez_rows_int(rows, 0, c) == 1);
    c++;
    CHECK(ez_rows_int(rows, 0, c++) == 7 && ez_rows_int(rows, 0, c++) == -3 && ez_rows_int(rows, 0, c++) == 9000000000LL);
    CHECK(ez_rows_float(rows, 0, c++) == 1.5 && ez_rows_float(rows, 0, c++) == 2.25);
    CHECK(ez_rows_value(rows, 0, c)->type == EZ_DB_TEXT &&
          strcmp(ez_rows_text(rows, 0, c).ptr, "12345678901234567890.12") == 0);
    c++;
    CHECK(strcmp(ez_rows_text(rows, 0, c++).ptr, "h\xc3\xa9llo") == 0);
    b = ez_rows_text(rows, 0, c);
    CHECK(ez_rows_value(rows, 0, c)->type == EZ_DB_BLOB && b.len == 3 && memcmp(b.ptr, "\0\xff" "A", 3) == 0);
    c++;
    CHECK(ez_rows_is_null(rows, 0, c++));
    CHECK(strcmp(ez_rows_text(rows, 0, c++).ptr, "2026-12-05") == 0);
    CHECK(isnan(ez_rows_float(rows, 0, c++)) && isinf(ez_rows_float(rows, 0, c)) && ez_rows_float(rows, 0, c) < 0);
    ez_rows_free(rows);
}

static void test_results(void)
{
    ez_rows *rows = ez_db_query(NULL, db, "ROWS 5000", NULL, 0);
    long long sum = 0;
    for (size_t i = 0; rows && i < ez_rows_count(rows); i++)
        sum += ez_rows_int(rows, i, 0);
    CHECK(rows && ez_rows_count(rows) == 5000 && sum == 12502500LL);
    CHECK(rows && strcmp(ez_rows_text(rows, 4999, 1).ptr, "row 5000") == 0 && ez_rows_changes(rows) == 0);
    ez_rows_free(rows);
    rows = ez_db_query(NULL, db, "BIG 3000000", NULL, 0);
    CHECK(rows && ez_rows_text(rows, 0, 0).len == 3000000);
    ez_rows_free(rows);

    /* Too big for a request: an error, and the same connection carries on in step. */
    fake f;
    fake_init(&f, 1024 * 1024);
    CHECK(ez_db_query(&f.req, db1, "BIG 3000000", NULL, 0) == NULL);
    CHECK(error_has(&f.req, "too big"));
    CHECK(ez_db_query(&f.req, db1, "ROWS 3", NULL, 0) != NULL);
    fake_end(&f);

    CHECK(ez_db_exec(NULL, db, "INSERT INTO jobs", NULL, 0) == 1);
    CHECK(ez_db_exec(NULL, db, "UPDATE jobs", NULL, 0) == 3);
    CHECK(ez_db_exec(NULL, db, "DELETE FROM jobs", NULL, 0) == 2);
    rows = ez_db_query(NULL, db, "NOTICE", NULL, 0);
    CHECK(rows && strcmp(ez_rows_text(rows, 0, 0).ptr, "notice") == 0);
    ez_rows_free(rows);
    rows = ez_db_query(NULL, db, "", NULL, 0);
    CHECK(rows && ez_rows_count(rows) == 0);
    ez_rows_free(rows);
}

static void test_errors(void)
{
    int logins = log_count("login user=ezu");
    CHECK(ez_db_query(NULL, db1, "FAIL", NULL, 0) == NULL);
    CHECK(error_has(NULL, "relation \"nowhere\" does not exist (42P01)"));
    CHECK(one(db1, "SELECT 1") == 1);
    CHECK(ez_db_query(NULL, db1, "DUP", NULL, 0) == NULL);
    CHECK(error_has(NULL, "(23505): Key (id)=(1) already exists."));
    CHECK(ez_db_query(NULL, db1, "nonsense", NULL, 0) == NULL);
    CHECK(error_has(NULL, "syntax error"));
    CHECK(one(db1, "SELECT 1") == 1);
    /* Errors that keep the connection: still one login. */
    CHECK(log_count("login user=ezu") == logins);

    /* An error that ends the connection, and one that drops mid-row: a new connection next time. */
    CHECK(ez_db_query(NULL, db1, "FATAL", NULL, 0) == NULL);
    CHECK(error_has(NULL, "terminating connection"));
    CHECK(one(db1, "SELECT 1") == 1);
    CHECK(ez_db_query(NULL, db1, "CLOSE", NULL, 0) == NULL);
    CHECK(error_has(NULL, "closed the connection"));
    CHECK(one(db1, "SELECT 1") == 1);
    CHECK(log_count("login user=ezu") == logins + 2);
}

static void test_transactions(void)
{
    fake f;
    fake_init(&f, 64 * 1024);
    CHECK(ez_db_begin(&f.req, db1) == 0);
    CHECK(ez_db_exec(&f.req, db1, "INSERT INTO jobs", NULL, 0) == 1);
    CHECK(ez_db_commit(&f.req, db1) == 0);
    CHECK(log_has("commit", 2000));
    /* An error inside: COMMIT turns into a rollback on the server, and fails here. */
    CHECK(ez_db_begin(&f.req, db1) == 0);
    CHECK(ez_db_query(&f.req, db1, "FAIL", NULL, 0) == NULL);
    CHECK(ez_db_commit(&f.req, db1) == -1);
    CHECK(error_has(&f.req, "rolled back"));
    CHECK(ez_db_begin(&f.req, db1) == 0);
    CHECK(ez_db_rollback(&f.req, db1) == 0);
    CHECK(log_has("rollback", 2000));
    /* Left open: the connection is closed, so the server rolls it back. */
    int logins = log_count("login user=ezu");
    CHECK(ez_db_begin(&f.req, db1) == 0);
    fake_end(&f);
    CHECK(one(db1, "SELECT 1") == 1);
    CHECK(log_count("login user=ezu") == logins + 1);
}

static void test_cancel(void)
{
    ez_db *slow = add_db("", 1);
    ez_db_set_timeout(slow, 300);
    uint64_t t0 = now_ms();
    CHECK(ez_db_query(NULL, slow, "SLEEP 5000", NULL, 0) == NULL);
    uint64_t spent = now_ms() - t0;
    CHECK(error_has(NULL, "longer than 300 ms"));
    CHECK(spent >= 290 && spent < 2500);
    /* The server was told to stop, not just left to run. */
    CHECK(log_has("cancel request", 2000));
    CHECK(log_has("cancelled", 2000));
    CHECK(one(slow, "SELECT 1") == 1);
}

static void test_migrations(void)
{
    char mdir[128], path[256];
    snprintf(mdir, sizeof mdir, "%s/migrations", dir);
    mkdir(mdir, 0700);
    snprintf(path, sizeof path, "%s/001_jobs.sql", mdir);
    FILE *f = fopen(path, "w");
    fputs("CREATE TABLE jobs (id serial PRIMARY KEY);\nINSERT INTO jobs DEFAULT VALUES;\n", f);
    fclose(f);
    CHECK(ez_db_migrate(db, mdir) == 0);
    CHECK(log_has("script: CREATE TABLE jobs (id serial PRIMARY KEY)", 0));
    CHECK(log_has("migration recorded: 001_jobs.sql", 0));
    CHECK(ez_db_migrate(db, mdir) == 0);
    CHECK(log_count("migration recorded: 001_jobs.sql") == 1);
    snprintf(path, sizeof path, "%s/002_bad.sql", mdir);
    f = fopen(path, "w");
    fputs("CREATE TABLE x (a int);\nFAIL HERE;\n", f);
    fclose(f);
    CHECK(ez_db_migrate(db, mdir) == -1);
    CHECK(log_has("script: ROLLBACK", 0));
    CHECK(log_count("migration recorded: 002_bad.sql") == 0);
    unlink(path);
}

/* ---- Through a server ---- */

static bool start_app_at(const char *where, const char *mode)
{
    port = pick_port();
    char port_s[16];
    snprintf(port_s, sizeof port_s, "%u", port);
    setenv("PG_CONNINFO", where, 1);
    setenv("PG_MODE", mode, 1);
    char *const args[] = { (char *)app_exe, (char *)"--bind", (char *)"127.0.0.1", (char *)"--port", port_s,
                           (char *)"--workers", (char *)"1", NULL };
    return start_server_args(args, "pg-server.log");
}

static bool start_app(const char *mode)
{
    snprintf(conninfo, sizeof conninfo, "host=%s port=%d user=ezu", dir, fake_port);
    return start_app_at(conninfo, mode);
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
    return ok;
}

static void test_server_inline(void)
{
    CHECK(start_app("inline"));
    CHECK(page_has("/echo?v=%3Ctag%3E", 200, "echo &lt;tag&gt; 42"));
    client a;
    /* Inline, a waiting query holds up the worker... */
    CHECK(send_get(&a, "/sleep?ms=400"));
    sleep_ms(50);
    uint64_t t0 = now_ms();
    CHECK(page_has("/fast", 200, "fast"));
    CHECK(now_ms() - t0 >= 250);
    CHECK(read_has(&a, "slept"));
    client_close(&a);
    /* ...but a callback query doesn't. */
    CHECK(send_get(&a, "/cb-sleep?ms=400"));
    sleep_ms(50);
    t0 = now_ms();
    CHECK(page_has("/fast", 200, "fast"));
    CHECK(now_ms() - t0 < 200);
    CHECK(read_has(&a, "cb slept"));
    client_close(&a);
    CHECK(page_has("/lost-tx", 200, "0 1 -1 -1 -1, 0 1 0"));
    CHECK(stop_server(5000) == 0);
}

static void test_server_coroutine(void)
{
    CHECK(start_app("coroutine"));
    CHECK(page_has("/echo?v=hi", 200, "echo hi 42"));
    CHECK(page_has("/lost-tx", 200, "0 1 -1 -1 -1, 0 1 0"));
    client cs[3];
    uint64_t t0 = now_ms();
    for (int i = 0; i < 3; i++)
        CHECK(send_get(&cs[i], "/sleep?ms=300"));
    sleep_ms(50);
    uint64_t t1 = now_ms();
    CHECK(page_has("/fast", 200, "fast"));
    CHECK(now_ms() - t1 < 200);
    for (int i = 0; i < 3; i++) {
        CHECK(read_has(&cs[i], "slept"));
        client_close(&cs[i]);
    }
    uint64_t spent = now_ms() - t0;
    CHECK(spent >= 550 && spent < 3000); /* two connections: the third waited for one */
    CHECK(send_get(&cs[0], "/cb-sleep?ms=200"));
    CHECK(read_has(&cs[0], "cb slept"));
    client_close(&cs[0]);
    CHECK(stop_server(5000) == 0);
}

/* A server that takes the connection and then says nothing: only the requests that need the database
 * wait for it, and those that find the pool full of such connections get their turn and their answer. */
static void test_silent_server(void)
{
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_in sa = { .sin_family = AF_INET };
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t n = sizeof sa;
    CHECK(fd >= 0 && bind(fd, (struct sockaddr *)&sa, sizeof sa) == 0 && listen(fd, 16) == 0 &&
          getsockname(fd, (struct sockaddr *)&sa, &n) == 0);
    char where[96];
    snprintf(where, sizeof where, "host=127.0.0.1 port=%d user=ezu connect_timeout=1", ntohs(sa.sin_port));
    CHECK(start_app_at(where, "coroutine"));
    client cs[3]; /* two connections: the third waits for a place */
    for (int i = 0; i < 3; i++)
        CHECK(send_get(&cs[i], "/echo?v=hi"));
    sleep_ms(100);
    uint64_t t0 = now_ms();
    CHECK(page_has("/fast", 200, "fast"));
    CHECK(now_ms() - t0 < 300);
    for (int i = 0; i < 3; i++) {
        resp r;
        CHECK(client_read(&cs[i], &r, false) && r.status == 500);
        resp_free(&r);
        client_close(&cs[i]);
    }
    CHECK(now_ms() - t0 < 4000);
    CHECK(stop_server(5000) == 0);
    close(fd);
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
        fprintf(stderr, "usage: %s path/to/ez_pg_fake path/to/ez_pg_app\n", argv[0]);
        return 2;
    }
    fake_exe = argv[1];
    app_exe = argv[2];
    signal(SIGPIPE, SIG_IGN);
    snprintf(dir, sizeof dir, "/tmp/ez-pg-test-XXXXXX");
    if (!mkdtemp(dir))
        return 1;

    RUN(test_conninfo);
    RUN(test_addresses);
    RUN(test_md5_and_scram);
    RUN(test_logins);
    RUN(test_types);
    RUN(test_results);
    RUN(test_errors);
    RUN(test_transactions);
    RUN(test_cancel);
    RUN(test_migrations);
    ez_db_free_all(&app);
    RUN(test_server_inline);
    RUN(test_server_coroutine);
    RUN(test_silent_server);

    stop_fake();
    remove_tree(dir);
    printf("%d checks, %d failed\n", checks, failures);
    return failures ? 1 : 0;
}
