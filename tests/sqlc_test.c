/* Runs ez_sqlc on broken query files and checks that each fails with a useful message that points
 * at the right line, and that good files go through.
 *
 *   ez_sqlc_test path/to/ez_sqlc */
#include "testlib.h"

static const char *sqlc;
static char dir[64];

static const char schema[] = "CREATE TABLE jobs (id INTEGER PRIMARY KEY, title TEXT NOT NULL, price REAL);\n";

static void put(const char *name, const char *text)
{
    char path[256];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    FILE *f = fopen(path, "w");
    if (f) {
        fputs(text, f);
        fclose(f);
    }
}

/* Runs ez_sqlc on text; returns its exit status, with its error output in out. */
static int run(const char *text, bool check, char *out, size_t outlen)
{
    put("q.sql", text);
    char cmd[1024];
    snprintf(cmd, sizeof cmd, "'%s' %s%s%s --out-c '%s/q.c' --out-h '%s/q.h' '%s/q.sql' 2>'%s/err.txt'", sqlc,
             check ? "--schema '" : "--no-check", check ? dir : "", check ? "/schema'" : "", dir, dir, dir,
             dir);
    int st = system(cmd);
    char path[256];
    snprintf(path, sizeof path, "%s/err.txt", dir);
    out[0] = '\0';
    FILE *f = fopen(path, "r");
    if (f) {
        size_t n = fread(out, 1, outlen - 1, f);
        out[n] = '\0';
        fclose(f);
    }
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static bool fails_with(const char *text, const char *want1, const char *want2)
{
    char err[4096];
    int st = run(text, true, err, sizeof err);
    bool ok = st == 1 && strstr(err, want1) && (!want2 || strstr(err, want2));
    if (!ok)
        fprintf(stderr, "  exit %d, wanted \"%s\"%s%s, got: %s\n", st, want1, want2 ? " and " : "",
                want2 ? want2 : "", err);
    return ok;
}

static void test_good(void)
{
    char err[4096];
    CHECK(run("-- name: one_job :one (id int)\nSELECT id, title FROM jobs WHERE id = $1;\n", true, err,
              sizeof err) == 0);
    CHECK(err[0] == '\0');
    char path[256];
    snprintf(path, sizeof path, "%s/q.h", dir);
    CHECK(access(path, R_OK) == 0);
    /* Without a schema, the columns come from "-- returns:". */
    CHECK(run("-- name: one_job :one (id int)\n-- returns: id int, title text\nSELECT id, title FROM jobs "
              "WHERE id = $1;\n",
              false, err, sizeof err) == 0);
    CHECK(run("-- name: one_job :one (id int)\nSELECT id FROM jobs WHERE id = $1;\n", false, err, sizeof err) == 1);
    CHECK(strstr(err, "list its columns") != NULL);
}

static void test_errors(void)
{
    /* SQL errors point at the line, counted from the top of the file. */
    CHECK(fails_with("-- name: a :one\n-- comment\nSELECT id,\n  FROM FROM jobs;\n", "q.sql:4:", "syntax error"));
    CHECK(fails_with("-- name: a :one\nSELECT nope FROM jobs;\n", "q.sql:2:", "no such column: nope"));
    CHECK(fails_with("-- name: a :one (id int)\nSELECT id FROM jobs WHERE id = $2;\n", "q.sql:1:",
                     "uses $2 but declares 1 parameter"));
    CHECK(fails_with("-- name: a :one (id int, x text)\nSELECT id FROM jobs WHERE id = $1;\n",
                     "parameter x ($2) isn't used", NULL));
    CHECK(fails_with("-- name: a :one\nSELECT count(*) AS n FROM jobs;\n", "can't tell the type of column n",
                     "-- returns: n"));
    CHECK(fails_with("-- name: a :all\nSELECT id FROM jobs;\n", "expected :one, :many or :exec", NULL));
    CHECK(fails_with("-- name: a :one\nSELECT id FROM jobs;\n\n-- name: a :many\nSELECT id FROM jobs;\n",
                     "q.sql:4:", "also defined at"));
    CHECK(fails_with("-- name: a :exec\nSELECT id FROM jobs;\n", "returns rows: use :one or :many", NULL));
    CHECK(fails_with("-- name: a :one\nUPDATE jobs SET price = 1;\n", "returns no rows: use :exec", NULL));
    CHECK(fails_with("-- name: a :one\nSELECT id + 1 FROM jobs;\n", "needs a name usable in C", NULL));
    CHECK(fails_with("-- name: a :one\nSELECT id AS int FROM jobs;\n", "needs a name usable in C", NULL));
    CHECK(fails_with("SELECT 1;\n-- name: a :one\nSELECT id FROM jobs;\n", "q.sql:1:", "before the first"));
    CHECK(fails_with("-- name: a :one\n-- returns: zz int\nSELECT id FROM jobs;\n", "isn't one of its columns",
                     NULL));
    CHECK(fails_with("-- name: a :one (n int)\nSELECT id FROM jobs WHERE id = $1;\n", "is taken", NULL));
    CHECK(fails_with("-- name: a :one (id integer)\nSELECT id FROM jobs WHERE id = $1;\n", "unknown type", NULL));
    CHECK(fails_with("-- name: a :one\nSELECT id FROM jobs; SELECT title FROM jobs;\n", "one statement per query",
                     NULL));
    CHECK(fails_with("-- name: a :one (id int)\nSELECT id FROM jobs WHERE id = :id;\n", "$1, $2", NULL));
    CHECK(fails_with("-- name: 1a :one\nSELECT id FROM jobs;\n", "isn't usable as a C name", NULL));
    CHECK(fails_with("-- name: a :one\n\n", "has no SQL", NULL));
    CHECK(fails_with("-- just a comment\n", "no queries", NULL));
    CHECK(fails_with("-- name: a :one (id int\nSELECT 1 AS x;\n", "expected", NULL));
    /* A broken schema is reported too. */
    put("schema/002_bad.sql", "CREATE TABLE oops (;\n");
    CHECK(fails_with("-- name: a :one\nSELECT id FROM jobs;\n", "002_bad.sql", "syntax error"));
    char path[256];
    snprintf(path, sizeof path, "%s/schema/002_bad.sql", dir);
    unlink(path);
}

static void test_usage(void)
{
    char cmd[512];
    snprintf(cmd, sizeof cmd, "'%s' --out-c x.c 2>/dev/null", sqlc);
    int st = system(cmd);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 2);
    snprintf(cmd, sizeof cmd, "'%s' --help >/dev/null", sqlc);
    st = system(cmd);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s path/to/ez_sqlc\n", argv[0]);
        return 2;
    }
    sqlc = argv[1];
    snprintf(dir, sizeof dir, "/tmp/ez-sqlc-test-XXXXXX");
    if (!mkdtemp(dir))
        return 1;
    char path[256];
    snprintf(path, sizeof path, "%s/schema", dir);
    mkdir(path, 0700);
    put("schema/001.sql", schema);

    RUN(test_good);
    RUN(test_errors);
    RUN(test_usage);

    const char *files[] = { "q.sql", "q.c", "q.h", "err.txt", "schema/001.sql" };
    for (int i = 0; i < 5; i++) {
        snprintf(path, sizeof path, "%s/%s", dir, files[i]);
        unlink(path);
    }
    snprintf(path, sizeof path, "%s/schema", dir);
    rmdir(path);
    rmdir(dir);
    printf("%d checks, %d failed\n", checks, failures);
    return failures ? 1 : 0;
}
