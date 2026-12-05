/*
 * ez_sqlc: turns named SQL queries into typed C functions, checking each query against the
 * schema at build time.
 *
 *   ez_sqlc --schema migrations --out-c queries.c --out-h queries.h queries/shop.sql
 *   ez_sqlc --no-check --out-c queries.c --out-h queries.h queries/shop.sql
 *
 * A query file holds queries like this:
 *
 *   -- name: job_by_id :one (id int)
 *   -- The job with this id.
 *   SELECT id, title, price FROM jobs WHERE id = $1;
 *
 *   -- name: add_job :one (title text, price float?)
 *   INSERT INTO jobs (title, price) VALUES ($1, $2) RETURNING id;
 *
 *   -- name: count_open :one
 *   -- returns: n int
 *   SELECT count(*) AS n FROM jobs WHERE done = 0;
 *
 * :one fills a row struct and returns 1, or 0 when there's no row; :many returns an array of rows
 * and its length; :exec returns how many rows changed. All return -1 on failure. Parameter types
 * are int, float, text, blob and bool; a "?" after the type allows NULL. Result column types come
 * from the schema: --schema applies the migrations in that directory to an empty SQLite database
 * and prepares every query against it, so a misspelt column fails the build. Columns that are
 * expressions say their type with "-- returns:". With --no-check (for databases other than
 * SQLite) nothing is checked and every column needs a "-- returns:" entry.
 */
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <sqlite3.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_PARAMS  32
#define MAX_COLS    64
#define NAME_MAX_   63

enum type { T_INT, T_FLOAT, T_TEXT, T_BLOB, T_BOOL };
enum kind { K_ONE, K_MANY, K_EXEC };

static const char *type_names[] = { "int", "float", "text", "blob", "bool" };

typedef struct field {
    char name[NAME_MAX_ + 1];
    enum type type;
    bool nullable;
} field;

typedef struct query {
    char name[NAME_MAX_ + 1];
    enum kind kind;
    const char *file;
    int line;     /* of the -- name: line */
    int sql_line; /* where the SQL starts */
    field params[MAX_PARAMS];
    int nparams;
    field returns[MAX_COLS]; /* from -- returns: */
    int nreturns;
    field cols[MAX_COLS];
    int ncols;
    char *doc;
    char *sql;
} query;

static query *queries;
static int nqueries, cap_queries;
static int errors;

static void fail_at(const char *file, int line, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
static void fail_at(const char *file, int line, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    if (file)
        fprintf(stderr, "%s:%d: ", file, line);
    else
        fprintf(stderr, "ez_sqlc: ");
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
    errors++;
}

static void *xmalloc(size_t n)
{
    void *p = malloc(n ? n : 1);
    if (!p) {
        fprintf(stderr, "ez_sqlc: out of memory\n");
        exit(1);
    }
    return p;
}

static char *xstrndup(const char *s, size_t n)
{
    char *p = xmalloc(n + 1);
    memcpy(p, s, n);
    p[n] = '\0';
    return p;
}

static char *read_file(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) {
        fail_at(NULL, 0, "can't read %s: %s", path, strerror(errno));
        return NULL;
    }
    size_t cap = 4096, len = 0;
    char *buf = xmalloc(cap);
    size_t n;
    while ((n = fread(buf + len, 1, cap - len - 1, f)) > 0) {
        len += n;
        if (cap - len - 1 == 0) {
            cap *= 2;
            char *p = realloc(buf, cap);
            if (!p) {
                fprintf(stderr, "ez_sqlc: out of memory\n");
                exit(1);
            }
            buf = p;
        }
    }
    fclose(f);
    buf[len] = '\0';
    return buf;
}

/* ---- Parsing query files ---- */

static const char *const c_keywords[] = {
    "auto", "break", "case", "char", "const", "continue", "default", "do", "double", "else", "enum",
    "extern", "float", "for", "goto", "if", "inline", "int", "long", "register", "restrict", "return",
    "short", "signed", "sizeof", "static", "struct", "switch", "typedef", "union", "unsigned", "void",
    "volatile", "while", "bool", "true", "false", "alignas", "alignof", "atomic", "noreturn",
    "static_assert", "thread_local", "NULL", NULL
};

static bool is_ident(const char *s)
{
    if (!s[0] || !(isalpha((unsigned char)s[0]) || s[0] == '_') || strlen(s) > NAME_MAX_)
        return false;
    for (const char *p = s; *p; p++)
        if (!(isalnum((unsigned char)*p) || *p == '_'))
            return false;
    for (int i = 0; c_keywords[i]; i++)
        if (strcmp(s, c_keywords[i]) == 0)
            return false;
    return strncmp(s, "_", 1) != 0 || !isupper((unsigned char)s[1]); /* _X is reserved */
}

static const char *skip_ws(const char *p)
{
    while (*p == ' ' || *p == '\t')
        p++;
    return p;
}

/* Reads an identifier into out; returns the position after it, or NULL. */
static const char *read_ident(const char *p, char *out)
{
    p = skip_ws(p);
    size_t n = 0;
    while (isalnum((unsigned char)p[n]) || p[n] == '_')
        n++;
    if (n == 0 || n > NAME_MAX_)
        return NULL;
    memcpy(out, p, n);
    out[n] = '\0';
    return p + n;
}

/* "name type" or "name type?" */
static const char *read_field(const char *p, field *f, const char *file, int line, const char *what)
{
    char type[NAME_MAX_ + 1];
    const char *q = read_ident(p, f->name);
    if (!q) {
        fail_at(file, line, "expected a %s name", what);
        return NULL;
    }
    if (!is_ident(f->name)) {
        fail_at(file, line, "%s name \"%s\" isn't usable as a C name", what, f->name);
        return NULL;
    }
    q = read_ident(q, type);
    if (!q) {
        fail_at(file, line, "%s %s needs a type: int, float, text, blob or bool", what, f->name);
        return NULL;
    }
    f->nullable = false;
    if (*q == '?') {
        f->nullable = true;
        q++;
    }
    for (int t = 0; t < 5; t++) {
        if (strcmp(type, type_names[t]) == 0) {
            f->type = (enum type)t;
            return q;
        }
    }
    fail_at(file, line, "%s %s: unknown type \"%s\" (int, float, text, blob or bool)", what, f->name, type);
    return NULL;
}

static bool starts_with(const char *line, size_t len, const char *prefix)
{
    size_t n = strlen(prefix);
    return len >= n && strncmp(line, prefix, n) == 0;
}

static void parse_name_line(query *q, const char *p, const char *file, int line)
{
    p = read_ident(p, q->name);
    if (!p) {
        fail_at(file, line, "expected a query name after \"-- name:\"");
        return;
    }
    if (!is_ident(q->name))
        fail_at(file, line, "query name \"%s\" isn't usable as a C name", q->name);
    p = skip_ws(p);
    char kind[16] = "";
    if (*p == ':' && read_ident(p + 1, kind))
        p = skip_ws(p + 1 + strlen(kind));
    if (strcmp(kind, "one") == 0)
        q->kind = K_ONE;
    else if (strcmp(kind, "many") == 0)
        q->kind = K_MANY;
    else if (strcmp(kind, "exec") == 0)
        q->kind = K_EXEC;
    else {
        fail_at(file, line, "query %s: expected :one, :many or :exec after the name", q->name);
        return;
    }
    if (*p == '(') {
        p = skip_ws(p + 1);
        while (*p != ')') {
            if (q->nparams == MAX_PARAMS) {
                fail_at(file, line, "query %s: more than %d parameters", q->name, MAX_PARAMS);
                return;
            }
            field *f = &q->params[q->nparams];
            p = read_field(p, f, file, line, "parameter");
            if (!p)
                return;
            static const char *const taken[] = { "req", "db", "out", "rows", "params", "sql", "n", "all", "i", NULL };
            bool clash = false;
            for (int t = 0; taken[t]; t++)
                clash = clash || strcmp(f->name, taken[t]) == 0;
            if (clash) {
                fail_at(file, line, "query %s: \"%s\" is taken; name the parameter something else", q->name,
                        f->name);
                return;
            }
            for (int i = 0; i < q->nparams; i++)
                if (strcmp(q->params[i].name, f->name) == 0)
                    fail_at(file, line, "query %s: parameter %s is declared twice", q->name, f->name);
            q->nparams++;
            p = skip_ws(p);
            if (*p == ',')
                p = skip_ws(p + 1);
            else if (*p != ')') {
                fail_at(file, line, "query %s: expected \",\" or \")\" in the parameters", q->name);
                return;
            }
        }
        p = skip_ws(p + 1);
    }
    if (*p && *p != '\r' && *p != '\n')
        fail_at(file, line, "query %s: unexpected text after the name line: %s", q->name, p);
}

static void parse_returns(query *q, const char *p, const char *file, int line)
{
    for (;;) {
        p = skip_ws(p);
        if (!*p || *p == '\r' || *p == '\n')
            return;
        if (q->nreturns == MAX_COLS) {
            fail_at(file, line, "query %s: too many columns", q->name);
            return;
        }
        p = read_field(p, &q->returns[q->nreturns], file, line, "column");
        if (!p)
            return;
        q->nreturns++;
        p = skip_ws(p);
        if (*p == ',')
            p++;
    }
}

static void append(char **dst, const char *s, size_t n)
{
    size_t old = *dst ? strlen(*dst) : 0;
    char *p = realloc(*dst, old + n + 1);
    if (!p) {
        fprintf(stderr, "ez_sqlc: out of memory\n");
        exit(1);
    }
    memcpy(p + old, s, n);
    p[old + n] = '\0';
    *dst = p;
}

static void finish_query(query *q)
{
    if (!q)
        return;
    /* Trim, and drop one trailing semicolon. */
    char *s = q->sql ? q->sql : (char *)"";
    size_t n = strlen(s);
    while (n && isspace((unsigned char)s[n - 1]))
        n--;
    if (n && s[n - 1] == ';')
        n--;
    while (n && isspace((unsigned char)s[n - 1]))
        n--;
    size_t start = 0;
    while (start < n && isspace((unsigned char)s[start])) {
        if (s[start] == '\n')
            q->sql_line++;
        start++;
    }
    char *trimmed = xstrndup(s + start, n - start);
    free(q->sql);
    q->sql = trimmed;
    if (!*q->sql)
        fail_at(q->file, q->line, "query %s has no SQL", q->name);
}

static query *new_query(const char *file, int line)
{
    if (nqueries == cap_queries) {
        cap_queries = cap_queries ? cap_queries * 2 : 16;
        query *p = realloc(queries, (size_t)cap_queries * sizeof *p);
        if (!p) {
            fprintf(stderr, "ez_sqlc: out of memory\n");
            exit(1);
        }
        queries = p;
    }
    query *q = &queries[nqueries++];
    memset(q, 0, sizeof *q);
    q->file = file;
    q->line = line;
    return q;
}

static void parse_file(const char *path)
{
    char *text = read_file(path);
    if (!text)
        return;
    int first = nqueries;
    query *q = NULL;
    bool in_sql = false;
    int line = 0;
    for (char *p = text; *p;) {
        line++;
        char *end = strchr(p, '\n');
        size_t len = end ? (size_t)(end - p) : strlen(p);
        const char *t = skip_ws(p);
        size_t tlen = len - (size_t)(t - p);
        bool blank = true;
        for (size_t k = 0; k < tlen && blank; k++)
            blank = isspace((unsigned char)t[k]);
        if (starts_with(t, tlen, "-- name:")) {
            if (q)
                finish_query(&queries[nqueries - 1]);
            char *l = xstrndup(t + 8, tlen - 8);
            q = new_query(path, line);
            q->sql_line = line + 1;
            parse_name_line(q, l, path, line);
            free(l);
            in_sql = false;
        } else if (!q) {
            if (!blank && !starts_with(t, tlen, "--"))
                fail_at(path, line, "SQL before the first \"-- name:\" line");
        } else if (!in_sql && starts_with(t, tlen, "-- returns:")) {
            char *l = xstrndup(t + 11, tlen - 11);
            parse_returns(q, l, path, line);
            free(l);
            q->sql_line = line + 1;
        } else if (!in_sql && starts_with(t, tlen, "--")) {
            const char *d = skip_ws(t + 2);
            size_t dl = tlen - (size_t)(d - t);
            while (dl && (d[dl - 1] == '\r' || d[dl - 1] == ' '))
                dl--;
            append(&q->doc, d, dl);
            append(&q->doc, "\n", 1);
            q->sql_line = line + 1;
        } else if (!in_sql && blank) {
            q->sql_line = line + 1;
        } else {
            in_sql = true;
            append(&q->sql, p, len);
            append(&q->sql, "\n", 1);
        }
        p = end ? end + 1 : p + len;
    }
    if (q)
        finish_query(&queries[nqueries - 1]);
    if (nqueries == first)
        fail_at(path, 1, "no queries (each starts with a \"-- name:\" line)");
    free(text);
}

/* ---- Checking against the schema ---- */

static int sql_file(const struct dirent *e)
{
    size_t n = strlen(e->d_name);
    return e->d_name[0] != '.' && n > 4 && strcmp(e->d_name + n - 4, ".sql") == 0;
}

static sqlite3 *load_schema(const char *dir)
{
    sqlite3 *db = NULL;
    if (sqlite3_open(":memory:", &db) != SQLITE_OK) {
        fail_at(NULL, 0, "can't open SQLite");
        return NULL;
    }
    struct dirent **names;
    int n = scandir(dir, &names, sql_file, alphasort);
    if (n < 0) {
        fail_at(NULL, 0, "can't read the schema directory %s: %s", dir, strerror(errno));
        sqlite3_close(db);
        return NULL;
    }
    for (int i = 0; i < n; i++) {
        char path[4096];
        snprintf(path, sizeof path, "%s/%s", dir, names[i]->d_name);
        char *text = read_file(path);
        char *msg = NULL;
        if (text && sqlite3_exec(db, text, NULL, NULL, &msg) != SQLITE_OK) {
            fail_at(path, 1, "%s", msg ? msg : sqlite3_errmsg(db));
            sqlite3_free(msg);
        }
        free(text);
        free(names[i]);
    }
    free(names);
    if (errors) {
        sqlite3_close(db);
        return NULL;
    }
    return db;
}

/* A column type from its declared type, by SQLite's own affinity rules (plus BOOL). */
static bool type_from_decl(const char *decl, enum type *out)
{
    if (!decl)
        return false;
    char up[64];
    size_t n = 0;
    for (; decl[n] && n < sizeof up - 1; n++)
        up[n] = (char)toupper((unsigned char)decl[n]);
    up[n] = '\0';
    if (strstr(up, "BOOL"))
        *out = T_BOOL;
    else if (strstr(up, "INT"))
        *out = T_INT;
    else if (strstr(up, "CHAR") || strstr(up, "CLOB") || strstr(up, "TEXT"))
        *out = T_TEXT;
    else if (strstr(up, "BLOB") || !up[0])
        *out = T_BLOB;
    else
        *out = T_FLOAT; /* REAL, FLOAT, DOUBLE, NUMERIC, DECIMAL */
    return true;
}

static const field *find_return(const query *q, const char *name)
{
    for (int i = 0; i < q->nreturns; i++)
        if (strcmp(q->returns[i].name, name) == 0)
            return &q->returns[i];
    return NULL;
}

static int sql_error_line(const query *q, sqlite3 *db)
{
    int off = sqlite3_error_offset(db);
    int line = q->sql_line;
    for (int i = 0; off > 0 && i < off && q->sql[i]; i++)
        if (q->sql[i] == '\n')
            line++;
    return line;
}

static void check_query(query *q, sqlite3 *db)
{
    sqlite3_stmt *st = NULL;
    const char *tail = NULL;
    if (sqlite3_prepare_v2(db, q->sql, -1, &st, &tail) != SQLITE_OK) {
        fail_at(q->file, sql_error_line(q, db), "query %s: %s", q->name, sqlite3_errmsg(db));
        return;
    }
    while (tail && (isspace((unsigned char)*tail) || *tail == ';'))
        tail++;
    if (tail && *tail)
        fail_at(q->file, q->line, "query %s: one statement per query", q->name);
    if (!st) {
        fail_at(q->file, q->line, "query %s has no statement", q->name);
        return;
    }

    /* Parameters: $N or ?N for the Nth declared one, or ? in order. */
    bool used[MAX_PARAMS + 1] = { false };
    int count = sqlite3_bind_parameter_count(st);
    for (int i = 1; i <= count; i++) {
        const char *name = sqlite3_bind_parameter_name(st, i);
        long k = i;
        if (name) {
            char *end;
            k = (name[0] == '$' || name[0] == '?') ? strtol(name + 1, &end, 10) : 0;
            if (k < 1 || (name[0] != '$' && name[0] != '?') || *end) {
                fail_at(q->file, q->line, "query %s: parameter %s: write parameters as $1, $2, ...", q->name,
                        name);
                continue;
            }
        }
        if (k > q->nparams) {
            fail_at(q->file, q->line, "query %s uses $%ld but declares %d parameter%s", q->name, k,
                    q->nparams, q->nparams == 1 ? "" : "s");
            continue;
        }
        used[k] = true;
    }
    for (int i = 1; i <= q->nparams; i++)
        if (!used[i])
            fail_at(q->file, q->line, "query %s: parameter %s ($%d) isn't used", q->name, q->params[i - 1].name, i);

    /* Columns. */
    int ncols = sqlite3_column_count(st);
    if (q->kind == K_EXEC && ncols > 0)
        fail_at(q->file, q->line, "query %s returns rows: use :one or :many", q->name);
    if (q->kind != K_EXEC && ncols == 0)
        fail_at(q->file, q->line, "query %s returns no rows: use :exec", q->name);
    if (ncols > MAX_COLS) {
        fail_at(q->file, q->line, "query %s: more than %d columns", q->name, MAX_COLS);
        ncols = MAX_COLS;
    }
    for (int i = 0; i < ncols; i++) {
        field *c = &q->cols[i];
        const char *name = sqlite3_column_name(st, i);
        if (!name || !is_ident(name)) {
            fail_at(q->file, q->line, "query %s: column \"%s\" needs a name usable in C (use AS)", q->name,
                    name ? name : "");
            continue;
        }
        snprintf(c->name, sizeof c->name, "%s", name);
        for (int j = 0; j < i; j++)
            if (strcmp(q->cols[j].name, c->name) == 0)
                fail_at(q->file, q->line, "query %s: two columns named %s (use AS)", q->name, c->name);
        const field *r = find_return(q, name);
        if (r) {
            c->type = r->type;
            c->nullable = r->nullable;
            continue;
        }
        if (!type_from_decl(sqlite3_column_decltype(st, i), &c->type)) {
            fail_at(q->file, q->line, "query %s: can't tell the type of column %s; add \"-- returns: %s <type>\"",
                    q->name, name, name);
            continue;
        }
        c->nullable = true;
        const char *table = sqlite3_column_table_name(st, i);
        const char *origin = sqlite3_column_origin_name(st, i);
        const char *dbname = sqlite3_column_database_name(st, i);
        int notnull = 0, pk = 0;
        if (table && origin &&
            sqlite3_table_column_metadata(db, dbname, table, origin, NULL, NULL, &notnull, &pk, NULL) == SQLITE_OK)
            c->nullable = !notnull && !pk;
    }
    q->ncols = ncols;
    for (int i = 0; i < q->nreturns; i++) {
        bool found = false;
        for (int j = 0; j < ncols; j++)
            found = found || strcmp(q->cols[j].name, q->returns[i].name) == 0;
        if (!found)
            fail_at(q->file, q->line, "query %s: \"-- returns:\" names %s, which isn't one of its columns",
                    q->name, q->returns[i].name);
    }
    sqlite3_finalize(st);
}

/* Without a schema, the columns are exactly what "-- returns:" says. */
static void take_returns(query *q)
{
    if (q->kind == K_EXEC && q->nreturns)
        fail_at(q->file, q->line, "query %s: :exec queries don't return columns", q->name);
    if (q->kind != K_EXEC && !q->nreturns)
        fail_at(q->file, q->line, "query %s: with --no-check, list its columns with \"-- returns:\"", q->name);
    memcpy(q->cols, q->returns, sizeof q->cols);
    q->ncols = q->nreturns;
}

static void check_names(void)
{
    for (int i = 0; i < nqueries; i++) {
        for (int j = 0; j < i; j++)
            if (strcmp(queries[i].name, queries[j].name) == 0)
                fail_at(queries[i].file, queries[i].line, "query %s is also defined at %s:%d", queries[i].name,
                        queries[j].file, queries[j].line);
        const query *q = &queries[i];
        /* Generated field names must be distinct: "x" nullable makes "x_is_null". */
        for (int a = 0; a < q->ncols; a++) {
            if (!q->cols[a].nullable)
                continue;
            char flag[NAME_MAX_ + 16];
            snprintf(flag, sizeof flag, "%s_is_null", q->cols[a].name);
            for (int b = 0; b < q->ncols; b++)
                if (strcmp(q->cols[b].name, flag) == 0)
                    fail_at(q->file, q->line, "query %s: column %s clashes with %s's null flag", q->name, flag,
                            q->cols[a].name);
        }
    }
}

/* ---- Writing C ---- */

static const char *c_param_type(const field *f)
{
    switch (f->type) {
    case T_INT: return f->nullable ? "const long long *" : "long long ";
    case T_FLOAT: return f->nullable ? "const double *" : "double ";
    case T_BOOL: return f->nullable ? "const bool *" : "bool ";
    default: return f->nullable ? "const ez_str *" : "ez_str ";
    }
}

static const char *c_field_type(enum type t)
{
    switch (t) {
    case T_INT: return "long long";
    case T_FLOAT: return "double";
    case T_BOOL: return "bool";
    default: return "ez_str";
    }
}

static void write_params_decl(FILE *f, const query *q)
{
    fprintf(f, "ez_req *req, ez_db *db");
    for (int i = 0; i < q->nparams; i++)
        fprintf(f, ", %s%s", c_param_type(&q->params[i]), q->params[i].name);
    if (q->kind == K_ONE)
        fprintf(f, ", %s_row *out", q->name);
    else if (q->kind == K_MANY)
        fprintf(f, ", %s_row **out", q->name);
}

/* Writes text into a comment, keeping it from closing the comment. */
static void comment_text(FILE *f, const char *s, const char *prefix)
{
    fputs(prefix, f);
    for (; *s; s++) {
        if (*s == '\n') {
            if (s[1]) {
                fputc('\n', f);
                fputs(prefix, f);
            }
        } else if (*s == '*' && s[1] == '/') {
            fputs("* ", f);
        } else if (*s != '\r') {
            fputc(*s, f);
        }
    }
    fputc('\n', f);
}

static void write_header(FILE *f, const char *guard)
{
    fprintf(f, "/* Generated by ez_sqlc. Don't edit: change the .sql files and rebuild. */\n");
    fprintf(f, "#ifndef %s\n#define %s\n\n#include <ez/db.h>\n\n", guard, guard);
    fprintf(f, "#ifdef __cplusplus\nextern \"C\" {\n#endif\n");
    for (int i = 0; i < nqueries; i++) {
        const query *q = &queries[i];
        fprintf(f, "\n");
        if (q->kind != K_EXEC) {
            fprintf(f, "typedef struct %s_row {\n", q->name);
            for (int c = 0; c < q->ncols; c++) {
                fprintf(f, "    %s %s;\n", c_field_type(q->cols[c].type), q->cols[c].name);
                if (q->cols[c].nullable)
                    fprintf(f, "    bool %s_is_null;\n", q->cols[c].name);
            }
            fprintf(f, "} %s_row;\n\n", q->name);
        }
        fprintf(f, "/*\n");
        if (q->doc)
            comment_text(f, q->doc, " * ");
        comment_text(f, q->sql, " *     ");
        switch (q->kind) {
        case K_ONE:
            fprintf(f, " * Returns 1 and fills *out, 0 when there's no row, or -1 (see ez_db_error(req)).\n");
            fprintf(f, " * Text in *out lasts as long as the request. req can't be NULL.\n");
            break;
        case K_MANY:
            fprintf(f, " * Returns how many rows there are, with *out pointing at them (NULL for none), or -1\n");
            fprintf(f, " * (see ez_db_error(req)). The rows last as long as the request. req can't be NULL.\n");
            break;
        case K_EXEC: fprintf(f, " * Returns how many rows changed, or -1 (see ez_db_error(req)).\n"); break;
        }
        fprintf(f, " */\n%s %s(", q->kind == K_ONE ? "int" : "long long", q->name);
        write_params_decl(f, q);
        fprintf(f, ");\n");
    }
    fprintf(f, "\n#ifdef __cplusplus\n}\n#endif\n#endif\n");
}

static void c_string(FILE *f, const char *s)
{
    fputs("    \"", f);
    for (; *s; s++) {
        switch (*s) {
        case '\\': fputs("\\\\", f); break;
        case '"': fputs("\\\"", f); break;
        case '\r': break;
        case '\t': fputs("\\t", f); break;
        case '\n': fputs(s[1] ? "\\n\"\n    \"" : "\\n", f); break;
        case '?':
            /* Keeps "??x" from being read as a trigraph by old compilers. */
            fputs(s[1] == '?' ? "?\" \"" : "?", f);
            break;
        default: fputc(*s, f); break;
        }
    }
    fputs("\"", f);
}

static void write_value(FILE *f, const field *p)
{
    const char *n = p->name;
    switch (p->type) {
    case T_INT:
        if (p->nullable)
            fprintf(f, "%s ? ez_db_int(*%s) : ez_db_null()", n, n);
        else
            fprintf(f, "ez_db_int(%s)", n);
        break;
    case T_FLOAT:
        if (p->nullable)
            fprintf(f, "%s ? ez_db_float(*%s) : ez_db_null()", n, n);
        else
            fprintf(f, "ez_db_float(%s)", n);
        break;
    case T_BOOL:
        if (p->nullable)
            fprintf(f, "%s ? ez_db_bool(*%s) : ez_db_null()", n, n);
        else
            fprintf(f, "ez_db_bool(%s)", n);
        break;
    case T_TEXT:
        if (p->nullable)
            fprintf(f, "%s ? ez_db_str(*%s) : ez_db_null()", n, n);
        else
            fprintf(f, "ez_db_str(%s)", n);
        break;
    case T_BLOB:
        if (p->nullable)
            fprintf(f, "%s ? ez_db_blob(%s->ptr, %s->len) : ez_db_null()", n, n, n);
        else
            fprintf(f, "ez_db_blob(%s.ptr, %s.len)", n, n);
        break;
    }
}

static void write_fill(FILE *f, const query *q, const char *dst, const char *row)
{
    for (int c = 0; c < q->ncols; c++) {
        const field *col = &q->cols[c];
        const char *get = col->type == T_INT || col->type == T_BOOL ? "ez_rows_int"
                          : col->type == T_FLOAT                     ? "ez_rows_float"
                                                                     : "ez_rows_text";
        fprintf(f, "        %s%s = %s(rows, %s, %d)%s;\n", dst, col->name, get, row, c,
                col->type == T_BOOL ? " != 0" : "");
        if (col->nullable)
            fprintf(f, "        %s%s_is_null = ez_rows_is_null(rows, %s, %d);\n", dst, col->name, row, c);
    }
}

static void write_source(FILE *f, const char *header_name)
{
    fprintf(f, "/* Generated by ez_sqlc. Don't edit: change the .sql files and rebuild. */\n");
    fprintf(f, "#include \"%s\"\n", header_name);
    for (int i = 0; i < nqueries; i++) {
        const query *q = &queries[i];
        const char *file = strrchr(q->file, '/');
        fprintf(f, "\n/* %s:%d */\n", file ? file + 1 : q->file, q->line);
        fprintf(f, "%s %s(", q->kind == K_ONE ? "int" : "long long", q->name);
        write_params_decl(f, q);
        fprintf(f, ")\n{\n    static const char sql[] =\n");
        c_string(f, q->sql);
        fprintf(f, ";\n");
        if (q->nparams) {
            fprintf(f, "    const ez_db_value params[%d] = {\n", q->nparams);
            for (int p = 0; p < q->nparams; p++) {
                fprintf(f, "        ");
                write_value(f, &q->params[p]);
                fprintf(f, ",\n");
            }
            fprintf(f, "    };\n");
        }
        const char *pargs = q->nparams ? "params" : "NULL";
        if (q->kind == K_EXEC) {
            fprintf(f, "    return ez_db_exec(req, db, sql, %s, %d);\n}\n", pargs, q->nparams);
            continue;
        }
        if (q->kind == K_MANY)
            fprintf(f, "    *out = NULL;\n");
        fprintf(f, "    if (!req)\n        return -1;\n");
        fprintf(f, "    ez_rows *rows = ez_db_query(req, db, sql, %s, %d);\n", pargs, q->nparams);
        fprintf(f, "    if (!rows)\n        return -1;\n");
        if (q->kind == K_ONE) {
            fprintf(f, "    if (ez_rows_count(rows) == 0)\n        return 0;\n    {\n");
            write_fill(f, q, "out->", "0");
            fprintf(f, "    }\n    return 1;\n}\n");
        } else {
            fprintf(f, "    size_t n = ez_rows_count(rows);\n");
            fprintf(f, "    if (n == 0)\n        return 0;\n");
            fprintf(f, "    %s_row *all = ez_req_alloc(req, n * sizeof *all);\n", q->name);
            fprintf(f, "    if (!all)\n        return -1;\n");
            fprintf(f, "    for (size_t i = 0; i < n; i++) {\n");
            write_fill(f, q, "all[i].", "i");
            fprintf(f, "    }\n    *out = all;\n    return (long long)n;\n}\n");
        }
    }
}

static int write_out(const char *path, const char *header_name, const char *guard, bool header)
{
    char tmp[4096];
    snprintf(tmp, sizeof tmp, "%s.tmp", path);
    FILE *f = fopen(tmp, "w");
    if (!f) {
        fail_at(NULL, 0, "can't write %s: %s", tmp, strerror(errno));
        return -1;
    }
    if (header)
        write_header(f, guard);
    else
        write_source(f, header_name);
    if (fclose(f) != 0 || rename(tmp, path) != 0) {
        fail_at(NULL, 0, "can't write %s: %s", path, strerror(errno));
        remove(tmp);
        return -1;
    }
    return 0;
}

static void usage(FILE *f)
{
    fprintf(f, "usage: ez_sqlc (--schema DIR | --no-check) --out-c FILE.c --out-h FILE.h QUERIES.sql...\n");
}

int main(int argc, char **argv)
{
    const char *schema = NULL, *out_c = NULL, *out_h = NULL;
    bool no_check = false;
    int first = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--schema") == 0 && i + 1 < argc)
            schema = argv[++i];
        else if (strcmp(argv[i], "--out-c") == 0 && i + 1 < argc)
            out_c = argv[++i];
        else if (strcmp(argv[i], "--out-h") == 0 && i + 1 < argc)
            out_h = argv[++i];
        else if (strcmp(argv[i], "--no-check") == 0)
            no_check = true;
        else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            usage(stdout);
            return 0;
        } else if (argv[i][0] == '-') {
            usage(stderr);
            return 2;
        } else {
            first = i;
            break;
        }
    }
    if (!out_c || !out_h || !first || (!schema && !no_check) || (schema && no_check)) {
        usage(stderr);
        return 2;
    }

    for (int i = first; i < argc; i++)
        parse_file(argv[i]);
    if (errors)
        return 1;

    if (no_check) {
        for (int i = 0; i < nqueries; i++)
            take_returns(&queries[i]);
    } else {
        sqlite3 *db = load_schema(schema);
        if (!db)
            return 1;
        for (int i = 0; i < nqueries; i++)
            check_query(&queries[i], db);
        sqlite3_close(db);
    }
    check_names();
    if (errors)
        return 1;

    /* The header's own name goes in the .c file's #include; the guard comes from it too. */
    const char *base = strrchr(out_h, '/');
    base = base ? base + 1 : out_h;
    char guard[256];
    size_t g = 0;
    for (const char *p = base; *p && g < sizeof guard - 1; p++)
        guard[g++] = isalnum((unsigned char)*p) ? (char)toupper((unsigned char)*p) : '_';
    guard[g] = '\0';
    if (write_out(out_h, base, guard, true) != 0 || write_out(out_c, base, guard, false) != 0)
        return 1;
    for (int i = 0; i < nqueries; i++) {
        free(queries[i].sql);
        free(queries[i].doc);
    }
    free(queries);
    return 0;
}
