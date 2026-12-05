/* A pretend Postgres server, so ez_pg can be tested where Postgres isn't installed. It speaks
 * protocol 3 for real (logins, the extended and simple protocols, errors, cancel requests) but
 * runs a few canned commands instead of SQL:
 *
 *   SELECT 1          one row
 *   ECHO ...          the parameters back, as columns p1, p2, ...
 *   TYPES             one value of each kind the driver converts
 *   ROWS n / BIG n    n rows / one value of n bytes
 *   SLEEP ms          waits, unless a cancel request arrives
 *   FAIL / DUP        an error / an error with a detail
 *   FATAL / CLOSE     an error that ends the connection / the connection dropping mid-row
 *   NOTICE            a notice, then a row
 *   INSERT / UPDATE / DELETE, BEGIN / COMMIT / ROLLBACK
 *   and the two statements ez_db_migrate() uses on ez_migrations.
 *
 *   ez_pg_fake DIR PORT AUTH USER PASSWORD
 *
 * Listens on DIR/.s.PGSQL.PORT and on 127.0.0.1:PORT, one process per connection. AUTH is trust,
 * password, md5, scram or scram-badsig (a server that can't prove it knows the password). Writes
 * what happened to DIR/fake.log. Stops on SIGTERM. */
#include "ez/crypto.h"
#include "pg_internal.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static const char *dir, *auth, *want_user, *want_password;
static int conn_fd = -1;
static volatile sig_atomic_t cancelled, stopping;
static char tx = 'I';
static bool errored; /* an ErrorResponse was sent for the current statement */

static void logf_(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void logf_(const char *fmt, ...)
{
    char path[512], line[2048];
    snprintf(path, sizeof path, "%s/fake.log", dir);
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(line, sizeof line - 1, fmt, ap);
    va_end(ap);
    if (n < 0)
        return;
    if ((size_t)n > sizeof line - 2)
        n = (int)sizeof line - 2;
    line[n++] = '\n';
    int fd = open(path, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0644);
    if (fd >= 0) {
        ssize_t w = write(fd, line, (size_t)n);
        (void)w;
        close(fd);
    }
}

/* ---- Output ---- */

static uint8_t out[1 << 22];
static size_t outlen;

static void flush_out(void)
{
    size_t off = 0;
    while (off < outlen) {
        ssize_t n = write(conn_fd, out + off, outlen - off);
        if (n <= 0) {
            if (n < 0 && errno == EINTR)
                continue;
            _exit(0);
        }
        off += (size_t)n;
    }
    outlen = 0;
}

static void put(const void *p, size_t n)
{
    if (outlen + n > sizeof out)
        flush_out();
    if (n > sizeof out) { /* very big values go straight out */
        size_t off = 0;
        while (off < n) {
            ssize_t w = write(conn_fd, (const uint8_t *)p + off, n - off);
            if (w <= 0)
                _exit(0);
            off += (size_t)w;
        }
        return;
    }
    memcpy(out + outlen, p, n);
    outlen += n;
}

static void put_i16(int v)
{
    uint8_t b[2] = { (uint8_t)(v >> 8), (uint8_t)v };
    put(b, 2);
}

static void put_i32(int32_t v)
{
    uint32_t u = (uint32_t)v;
    uint8_t b[4] = { (uint8_t)(u >> 24), (uint8_t)(u >> 16), (uint8_t)(u >> 8), (uint8_t)u };
    put(b, 4);
}


/* Messages are built whole in msg, then copied out with their length. */
static uint8_t msg[1 << 16];
static size_t msglen;
static char msgtype;

static void begin(char type)
{
    msgtype = type;
    msglen = 0;
}

static void m_bytes(const void *p, size_t n)
{
    memcpy(msg + msglen, p, n);
    msglen += n;
}

static void m_i16(int v)
{
    uint8_t b[2] = { (uint8_t)(v >> 8), (uint8_t)v };
    m_bytes(b, 2);
}

static void m_i32(int32_t v)
{
    uint32_t u = (uint32_t)v;
    uint8_t b[4] = { (uint8_t)(u >> 24), (uint8_t)(u >> 16), (uint8_t)(u >> 8), (uint8_t)u };
    m_bytes(b, 4);
}

static void m_str(const char *s) { m_bytes(s, strlen(s) + 1); }

static void end(void)
{
    put(&msgtype, 1);
    put_i32((int32_t)msglen + 4);
    put(msg, msglen);
}

static void auth_msg(int32_t code, const void *data, size_t n)
{
    begin('R');
    m_i32(code);
    if (n)
        m_bytes(data, n);
    end();
}

static void error_msg(const char *severity, const char *code, const char *text, const char *detail)
{
    begin('E');
    m_bytes("S", 1);
    m_str(severity);
    m_bytes("V", 1);
    m_str(severity);
    m_bytes("C", 1);
    m_str(code);
    m_bytes("M", 1);
    m_str(text);
    if (detail) {
        m_bytes("D", 1);
        m_str(detail);
    }
    m_bytes("", 1);
    end();
    errored = true;
    if (tx == 'T')
        tx = 'E';
}

static void row_desc(int n, const char *const names[], const int32_t types[])
{
    begin('T');
    m_i16(n);
    for (int i = 0; i < n; i++) {
        m_str(names[i]);
        m_i32(0);
        m_i16(0);
        m_i32(types[i]);
        m_i16(-1);
        m_i32(-1);
        m_i16(0);
    }
    end();
}

/* A row of text values; NULL for SQL NULL. */
static void data_row(int n, const char *const vals[], const int32_t lens[])
{
    size_t total = 2;
    for (int i = 0; i < n; i++)
        total += 4 + (vals[i] ? (size_t)lens[i] : 0);
    put("D", 1);
    put_i32((int32_t)total + 4);
    put_i16(n);
    for (int i = 0; i < n; i++) {
        put_i32(vals[i] ? lens[i] : -1);
        if (vals[i])
            put(vals[i], (size_t)lens[i]);
    }
}

static void complete(const char *tag)
{
    begin('C');
    m_str(tag);
    end();
}

static void no_data(void)
{
    begin('n');
    end();
}

static void ready(void)
{
    begin('Z');
    m_bytes(&tx, 1);
    end();
    flush_out();
}

/* ---- Input ---- */

static void read_exact(void *p, size_t n)
{
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(conn_fd, (uint8_t *)p + got, n - got);
        if (r <= 0) {
            if (r < 0 && errno == EINTR)
                continue;
            _exit(0);
        }
        got += (size_t)r;
    }
}

static uint32_t be32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

/* Reads a typed message into a malloc'd buffer. */
static uint8_t *read_message(char *type, size_t *len)
{
    uint8_t h[5];
    read_exact(h, 5);
    *type = (char)h[0];
    uint32_t n = be32(h + 1);
    if (n < 4 || n > (64u << 20))
        _exit(1);
    *len = n - 4;
    uint8_t *p = malloc(*len + 1);
    if (!p)
        _exit(1);
    read_exact(p, *len);
    p[*len] = 0;
    return p;
}

/* ---- Logging in ---- */

static void fail_login(void)
{
    char m[256];
    snprintf(m, sizeof m, "password authentication failed for user \"%s\"", want_user);
    error_msg("FATAL", "28P01", m, NULL);
    flush_out();
    _exit(0);
}

static void scram_login(bool bad_signature)
{
    auth_msg(10, "SCRAM-SHA-256\0", 15);
    flush_out();
    char type;
    size_t len;
    uint8_t *m = read_message(&type, &len);
    const char *mech = (const char *)m;
    size_t ml = strlen(mech) + 1;
    if (type != 'p' || strcmp(mech, "SCRAM-SHA-256") != 0 || len < ml + 4)
        fail_login();
    uint32_t n = be32(m + ml);
    char first[256];
    if (n >= sizeof first || ml + 4 + n > len)
        fail_login();
    memcpy(first, m + ml + 4, n);
    first[n] = 0;
    free(m);
    if (strncmp(first, "n,,", 3) != 0)
        fail_login();
    const char *bare = first + 3;
    const char *cnonce = strstr(bare, "r=");
    if (!cnonce)
        fail_login();
    cnonce += 2;

    static const uint8_t salt[16] = "fake-salt-16byte";
    char salt64[EZ_BASE64_LEN(16)], server_first[512];
    ez_base64_encode(salt, sizeof salt, salt64, false);
    snprintf(server_first, sizeof server_first, "r=%sFAKEserverNONCE,s=%s,i=4096", cnonce, salt64);
    auth_msg(11, server_first, strlen(server_first));
    flush_out();

    m = read_message(&type, &len);
    if (type != 'p')
        fail_login();
    char *final = (char *)m;
    char *proof = strstr(final, ",p=");
    if (!proof)
        fail_login();
    *proof = 0;
    proof += 3;
    uint8_t salted[32], client_key[32], stored[32], sig[32], given[64], server_key[32], server_sig[32];
    ez_pbkdf2_sha256(want_password, strlen(want_password), salt, sizeof salt, 4096, salted, 32);
    ez_hmac_sha256(salted, 32, "Client Key", 10, client_key);
    ez_sha256(client_key, 32, stored);
    char authm[1024];
    snprintf(authm, sizeof authm, "%s,%s,%s", bare, server_first, final);
    ez_hmac_sha256(stored, 32, authm, strlen(authm), sig);
    long pl = ez_base64_decode(proof, strlen(proof), given, sizeof given, false);
    uint8_t recovered[32], check[32];
    for (int i = 0; i < 32 && pl == 32; i++)
        recovered[i] = given[i] ^ sig[i];
    if (pl == 32)
        ez_sha256(recovered, 32, check);
    if (pl != 32 || memcmp(check, stored, 32) != 0)
        fail_login();
    free(m);
    ez_hmac_sha256(salted, 32, "Server Key", 10, server_key);
    ez_hmac_sha256(server_key, 32, authm, strlen(authm), server_sig);
    if (bad_signature)
        server_sig[0] ^= 1;
    char v[64] = "v=";
    ez_base64_encode(server_sig, 32, v + 2, false);
    auth_msg(12, v, strlen(v));
}

static void login(void)
{
    uint8_t h[8];
    for (;;) {
        read_exact(h, 4);
        uint32_t n = be32(h);
        if (n < 8 || n > 10000)
            _exit(1);
        uint8_t *body = malloc(n - 4);
        if (!body)
            _exit(1);
        read_exact(body, n - 4);
        uint32_t code = be32(body);
        if (code == 80877103) { /* SSLRequest: no */
            ssize_t w = write(conn_fd, "N", 1);
            (void)w;
            free(body);
            continue;
        }
        if (code == 80877102 && n == 16) { /* CancelRequest */
            pid_t pid = (pid_t)be32(body + 4);
            uint32_t key = be32(body + 8);
            if (pid > 0 && key == ((uint32_t)pid ^ 0x5eed5eedu)) {
                logf_("cancel request for %d", (int)pid);
                kill(pid, SIGUSR1);
            }
            _exit(0);
        }
        if (code != 196608)
            _exit(1);
        const char *user = "", *db = "";
        for (size_t off = 4; off < n - 4 && body[off];) {
            const char *k = (const char *)body + off;
            off += strlen(k) + 1;
            const char *v = (const char *)body + off;
            off += strlen(v) + 1;
            if (strcmp(k, "user") == 0)
                user = v;
            else if (strcmp(k, "database") == 0)
                db = v;
        }
        logf_("login user=%s database=%s", user, db);
        if (strcmp(user, want_user) != 0) {
            char m[256];
            snprintf(m, sizeof m, "role \"%s\" does not exist", user);
            error_msg("FATAL", "28000", m, NULL);
            flush_out();
            _exit(0);
        }
        free(body);
        break;
    }

    if (strcmp(auth, "password") == 0) {
        auth_msg(3, NULL, 0);
        flush_out();
        char type;
        size_t len;
        uint8_t *m = read_message(&type, &len);
        if (type != 'p' || strcmp((char *)m, want_password) != 0)
            fail_login();
        free(m);
    } else if (strcmp(auth, "md5") == 0) {
        static const uint8_t salt[4] = { 0x01, 0x02, 0x03, 0x04 };
        auth_msg(5, salt, 4);
        flush_out();
        char inner[33], expect[36] = "md5", pu[512];
        snprintf(pu, sizeof pu, "%s%s", want_password, want_user);
        ez_pg_md5_hex(pu, strlen(pu), inner);
        uint8_t s[36];
        memcpy(s, inner, 32);
        memcpy(s + 32, salt, 4);
        ez_pg_md5_hex(s, 36, expect + 3);
        char type;
        size_t len;
        uint8_t *m = read_message(&type, &len);
        if (type != 'p' || strcmp((char *)m, expect) != 0)
            fail_login();
        free(m);
    } else if (strncmp(auth, "scram", 5) == 0) {
        scram_login(strcmp(auth, "scram-badsig") == 0);
    }
    auth_msg(0, NULL, 0);
    begin('S');
    m_str("server_version");
    m_str("16.0 (fake)");
    end();
    begin('K');
    m_i32((int32_t)getpid());
    m_i32((int32_t)((uint32_t)getpid() ^ 0x5eed5eedu));
    end();
    ready();
}

/* ---- Running commands ---- */

typedef struct stmt {
    char *sql;
    int nparams;
    int32_t oids[64];
    char *vals[64];
    int32_t lens[64];
    int formats[64];
} stmt;

static bool has_prefix(const char *s, const char *p) { return strncasecmp(s, p, strlen(p)) == 0; }

static bool migration_known(const char *name, size_t len)
{
    char path[512], line[512];
    snprintf(path, sizeof path, "%s/migrations.txt", dir);
    FILE *f = fopen(path, "r");
    bool found = false;
    while (f && fgets(line, sizeof line, f)) {
        line[strcspn(line, "\n")] = 0;
        found = found || (strlen(line) == len && memcmp(line, name, len) == 0);
    }
    if (f)
        fclose(f);
    return found;
}

static void one_text_row(const char *name, const char *value)
{
    const char *names[1] = { name };
    const int32_t types[1] = { 25 };
    row_desc(1, names, types);
    const char *vals[1] = { value };
    const int32_t lens[1] = { (int32_t)strlen(value) };
    data_row(1, vals, lens);
}

static void sleep_ms(long ms)
{
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR && !cancelled) {
    }
}

static void run(stmt *s)
{
    const char *q = s->sql;
    while (*q == ' ' || *q == '\n')
        q++;
    if (has_prefix(q, "SELECT 1 FROM ez_migrations")) {
        static const char *const names[1] = { "?column?" };
        static const int32_t types[1] = { 23 };
        row_desc(1, names, types);
        bool known = s->nparams > 0 && s->vals[0] && migration_known(s->vals[0], (size_t)s->lens[0]);
        if (known) {
            const char *vals[1] = { "1" };
            const int32_t lens[1] = { 1 };
            data_row(1, vals, lens);
        }
        complete(known ? "SELECT 1" : "SELECT 0");
    } else if (has_prefix(q, "INSERT INTO ez_migrations")) {
        char path[512];
        snprintf(path, sizeof path, "%s/migrations.txt", dir);
        FILE *f = fopen(path, "a");
        if (f && s->nparams > 0 && s->vals[0]) {
            fprintf(f, "%.*s\n", (int)s->lens[0], s->vals[0]);
            logf_("migration recorded: %.*s", (int)s->lens[0], s->vals[0]);
        }
        if (f)
            fclose(f);
        no_data();
        complete("INSERT 0 1");
    } else if (has_prefix(q, "SELECT 1")) {
        static const char *const names[1] = { "?column?" };
        static const int32_t types[1] = { 23 };
        row_desc(1, names, types);
        const char *vals[1] = { "1" };
        const int32_t lens[1] = { 1 };
        data_row(1, vals, lens);
        complete("SELECT 1");
    } else if (has_prefix(q, "ECHO")) {
        char names_buf[64][16];
        const char *names[64];
        int32_t types[64];
        const char *vals[64];
        int32_t lens[64];
        char *hex[64] = { 0 };
        for (int i = 0; i < s->nparams; i++) {
            snprintf(names_buf[i], sizeof names_buf[i], "p%d", i + 1);
            names[i] = names_buf[i];
            types[i] = s->oids[i] ? s->oids[i] : 25;
            vals[i] = s->vals[i];
            lens[i] = s->lens[i];
            if (s->vals[i] && s->formats[i] == 1) { /* binary bytea: send back as hex text */
                hex[i] = malloc((size_t)s->lens[i] * 2 + 3);
                strcpy(hex[i], "\\x");
                for (int k = 0; k < s->lens[i]; k++)
                    snprintf(hex[i] + 2 + 2 * k, 3, "%02x", (uint8_t)s->vals[i][k]);
                vals[i] = hex[i];
                lens[i] = (int32_t)strlen(hex[i]);
            }
        }
        row_desc(s->nparams, names, types);
        data_row(s->nparams, vals, lens);
        for (int i = 0; i < s->nparams; i++)
            free(hex[i]);
        complete("SELECT 1");
    } else if (has_prefix(q, "TYPES")) {
        static const char *const names[] = { "b", "i2", "i4", "i8", "f4", "f8", "num", "t", "bytes", "nothing", "day", "nan", "inf" };
        static const int32_t types[] = { 16, 21, 23, 20, 700, 701, 1700, 25, 17, 25, 1082, 701, 701 };
        static const char *const vals[] = { "t", "7", "-3", "9000000000", "1.5", "2.25", "12345678901234567890.12",
                                            "h\xc3\xa9llo", "\\x00ff41", NULL, "2026-12-05", "NaN", "-Infinity" };
        int32_t lens[13];
        for (int i = 0; i < 13; i++)
            lens[i] = vals[i] ? (int32_t)strlen(vals[i]) : -1;
        row_desc(13, names, types);
        data_row(13, vals, lens);
        complete("SELECT 1");
    } else if (has_prefix(q, "ROWS ")) {
        long n = strtol(q + 5, NULL, 10);
        static const char *const names[2] = { "i", "label" };
        static const int32_t types[2] = { 23, 25 };
        row_desc(2, names, types);
        for (long i = 1; i <= n; i++) {
            char a[24], b[32];
            snprintf(a, sizeof a, "%ld", i);
            snprintf(b, sizeof b, "row %ld", i);
            const char *vals[2] = { a, b };
            const int32_t lens[2] = { (int32_t)strlen(a), (int32_t)strlen(b) };
            data_row(2, vals, lens);
        }
        char tag[32];
        snprintf(tag, sizeof tag, "SELECT %ld", n);
        complete(tag);
    } else if (has_prefix(q, "BIG ")) {
        long n = strtol(q + 4, NULL, 10);
        char *big = malloc((size_t)n + 1);
        memset(big, 'x', (size_t)n);
        static const char *const names[1] = { "big" };
        static const int32_t types[1] = { 25 };
        row_desc(1, names, types);
        const char *vals[1] = { big };
        const int32_t lens[1] = { (int32_t)n };
        data_row(1, vals, lens);
        free(big);
        complete("SELECT 1");
    } else if (has_prefix(q, "SLEEP ")) {
        cancelled = 0;
        flush_out();
        sleep_ms(strtol(q + 6, NULL, 10));
        if (cancelled) {
            logf_("cancelled");
            error_msg("ERROR", "57014", "canceling statement due to user request", NULL);
        } else {
            one_text_row("slept", "slept");
            complete("SELECT 1");
        }
    } else if (has_prefix(q, "FAIL")) {
        error_msg("ERROR", "42P01", "relation \"nowhere\" does not exist", NULL);
    } else if (has_prefix(q, "DUP")) {
        error_msg("ERROR", "23505", "duplicate key value violates unique constraint \"jobs_pkey\"",
                  "Key (id)=(1) already exists.");
    } else if (has_prefix(q, "FATAL")) {
        error_msg("FATAL", "57P01", "terminating connection due to administrator command", NULL);
        flush_out();
        _exit(0);
    } else if (has_prefix(q, "CLOSE")) {
        static const char *const names[1] = { "x" };
        static const int32_t types[1] = { 25 };
        row_desc(1, names, types);
        put("D\0\0\0\x20\0\x01", 7); /* half a row */
        flush_out();
        _exit(0);
    } else if (has_prefix(q, "NOTICE")) {
        begin('N');
        m_bytes("S", 1);
        m_str("NOTICE");
        m_bytes("M", 1);
        m_str("just so you know");
        m_bytes("", 1);
        end();
        one_text_row("after", "notice");
        complete("SELECT 1");
    } else if (has_prefix(q, "INSERT")) {
        no_data();
        complete("INSERT 0 1");
    } else if (has_prefix(q, "UPDATE")) {
        no_data();
        complete("UPDATE 3");
    } else if (has_prefix(q, "DELETE")) {
        no_data();
        complete("DELETE 2");
    } else if (has_prefix(q, "BEGIN")) {
        no_data();
        complete("BEGIN");
        tx = 'T';
    } else if (has_prefix(q, "COMMIT") || has_prefix(q, "ROLLBACK")) {
        no_data();
        complete(tx == 'E' || has_prefix(q, "ROLLBACK") ? "ROLLBACK" : "COMMIT");
        logf_("%s", has_prefix(q, "COMMIT") ? "commit" : "rollback");
        tx = 'I';
    } else if (!*q) {
        begin('I');
        end();
    } else {
        error_msg("ERROR", "42601", "syntax error at or near \"nonsense\"", NULL);
    }
}

/* The simple protocol, for scripts: statements split at semicolons. */
static void simple_query(char *sql)
{
    bool failed = false;
    for (char *p = strtok(sql, ";"); p && !failed; p = strtok(NULL, ";")) {
        while (*p == ' ' || *p == '\n' || *p == '\r' || *p == '\t')
            p++;
        if (!*p)
            continue;
        size_t n = strlen(p);
        while (n && (p[n - 1] == ' ' || p[n - 1] == '\n' || p[n - 1] == '\r'))
            p[--n] = 0;
        logf_("script: %s", p);
        if (strstr(p, "FAIL")) {
            error_msg("ERROR", "42601", "syntax error at or near \"FAIL\"", NULL);
            failed = true;
        } else if (has_prefix(p, "BEGIN")) {
            complete("BEGIN");
            tx = 'T';
        } else if (has_prefix(p, "COMMIT") || has_prefix(p, "ROLLBACK")) {
            complete(has_prefix(p, "COMMIT") ? "COMMIT" : "ROLLBACK");
            tx = 'I';
        } else {
            complete("OK");
        }
    }
    ready();
}

static void serve(void)
{
    login();
    stmt s = { 0 };
    bool skipping = false;
    for (;;) {
        char type;
        size_t len;
        uint8_t *m = read_message(&type, &len);
        if (type == 'X')
            _exit(0);
        if (type == 'Q') {
            simple_query((char *)m);
        } else if (type == 'S') {
            skipping = false;
            ready();
        } else if (skipping) {
            /* after an error, everything up to the Sync is ignored */
        } else if (type == 'P') {
            free(s.sql);
            const char *name = (const char *)m;
            const char *sql = name + strlen(name) + 1;
            s.sql = strdup(sql);
            const uint8_t *p = (const uint8_t *)sql + strlen(sql) + 1;
            s.nparams = (int)((p[0] << 8) | p[1]);
            for (int i = 0; i < s.nparams && i < 64; i++)
                s.oids[i] = (int32_t)be32(p + 2 + 4 * i);
            put("1\0\0\0\4", 5);
        } else if (type == 'B') {
            const uint8_t *p = m;
            p += strlen((const char *)p) + 1; /* portal */
            p += strlen((const char *)p) + 1; /* statement */
            int nf = (p[0] << 8) | p[1];
            p += 2;
            for (int i = 0; i < nf && i < 64; i++)
                s.formats[i] = (p[2 * i] << 8) | p[2 * i + 1];
            p += 2 * nf;
            int nv = (p[0] << 8) | p[1];
            p += 2;
            for (int i = 0; i < nv && i < 64; i++) {
                free(s.vals[i]);
                int32_t l = (int32_t)be32(p);
                p += 4;
                s.lens[i] = l;
                s.vals[i] = NULL;
                if (l >= 0) {
                    s.vals[i] = malloc((size_t)l + 1);
                    memcpy(s.vals[i], p, (size_t)l);
                    s.vals[i][l] = 0;
                    p += l;
                }
            }
            put("2\0\0\0\4", 5);
        } else if (type == 'E') {
            errored = false;
            run(&s);
            skipping = errored; /* an error makes the server skip to the Sync */
        }
        free(m);
    }
}

static void on_usr1(int sig)
{
    (void)sig;
    cancelled = 1;
}

static void on_term(int sig)
{
    (void)sig;
    stopping = 1;
}

int main(int argc, char **argv)
{
    if (argc != 6) {
        fprintf(stderr, "usage: %s DIR PORT AUTH USER PASSWORD\n", argv[0]);
        return 2;
    }
    dir = argv[1];
    auth = argv[3];
    want_user = argv[4];
    want_password = argv[5];
    int port = atoi(argv[2]);

    struct sockaddr_un su = { .sun_family = AF_UNIX };
    snprintf(su.sun_path, sizeof su.sun_path, "%s/.s.PGSQL.%d", dir, port);
    unlink(su.sun_path);
    int ufd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    int tfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    int one = 1;
    setsockopt(tfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in si = { .sin_family = AF_INET, .sin_port = htons((uint16_t)port) };
    si.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(ufd, (struct sockaddr *)&su, sizeof su) != 0 || listen(ufd, 64) != 0 ||
        bind(tfd, (struct sockaddr *)&si, sizeof si) != 0 || listen(tfd, 64) != 0) {
        perror("ez_pg_fake: listen");
        return 1;
    }
    signal(SIGCHLD, SIG_IGN); /* children are reaped automatically */
    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa = { .sa_handler = on_term };
    sigaction(SIGTERM, &sa, NULL);
    while (!stopping) {
        struct pollfd pfd[2] = { { .fd = ufd, .events = POLLIN }, { .fd = tfd, .events = POLLIN } };
        if (poll(pfd, 2, 200) <= 0)
            continue;
        for (int i = 0; i < 2; i++) {
            if (!(pfd[i].revents & POLLIN))
                continue;
            int c = accept4(pfd[i].fd, NULL, NULL, SOCK_CLOEXEC);
            if (c < 0)
                continue;
            pid_t pid = fork();
            if (pid == 0) {
                close(ufd);
                close(tfd);
                signal(SIGTERM, SIG_DFL);
                struct sigaction su1 = { .sa_handler = on_usr1 }; /* no SA_RESTART: wakes nanosleep */
                sigaction(SIGUSR1, &su1, NULL);
                conn_fd = c;
                serve();
                _exit(0);
            }
            close(c);
        }
    }
    unlink(su.sun_path);
    return 0;
}
