/* The Postgres driver: protocol version 3 over a Unix socket or TCP. See <ez/pg.h>. TLS comes from
 * the ez_pg_tls add-on, through ez_pg_tls_ops.
 *
 * Connecting and logging in block (with connect_timeout). A statement goes as one batch of
 * extended-protocol messages (Parse, Bind, Describe, Execute, Sync) and its replies are read as
 * they come, so step() never blocks; after an error the server skips to the Sync, and step()
 * reads up to the ReadyForQuery that follows before reporting it, so the connection stays in step
 * for the next statement. Scripts (migrations) use the simple protocol, which allows several
 * statements at once. */
#include "ez/pg.h"
#include "ez/crypto.h"
#include "ez/db_driver.h"
#include "ez/sandbox.h"
#include "pg_internal.h"

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define MAX_MESSAGE      (256u * 1024 * 1024)
#define MAX_SCRAM_ROUNDS 1000000u
#define PROTOCOL_3_0     196608
#define CANCEL_CODE      80877102
#define TLS_CODE         80877103

#define OID_BOOL   16
#define OID_BYTEA  17
#define OID_INT8   20
#define OID_INT2   21
#define OID_INT4   23
#define OID_OID    26
#define OID_FLOAT4 700
#define OID_FLOAT8 701

/* ---- Byte buffers ---- */

typedef struct pbuf {
    uint8_t *p;
    size_t len, cap, off;
    bool oom;
} pbuf;

static bool pb_reserve(pbuf *b, size_t n)
{
    if (b->oom)
        return false;
    if (b->len + n <= b->cap)
        return true;
    size_t cap = b->cap ? b->cap : 1024;
    while (cap < b->len + n)
        cap *= 2;
    uint8_t *p = realloc(b->p, cap);
    if (!p) {
        b->oom = true;
        return false;
    }
    b->p = p;
    b->cap = cap;
    return true;
}

static void pb_bytes(pbuf *b, const void *p, size_t n)
{
    if (n && pb_reserve(b, n)) {
        memcpy(b->p + b->len, p, n);
        b->len += n;
    }
}

static void pb_u8(pbuf *b, uint8_t v) { pb_bytes(b, &v, 1); }

static void pb_i16(pbuf *b, int v)
{
    uint8_t x[2] = { (uint8_t)(v >> 8), (uint8_t)v };
    pb_bytes(b, x, 2);
}

static void pb_i32(pbuf *b, int32_t v)
{
    uint32_t u = (uint32_t)v;
    uint8_t x[4] = { (uint8_t)(u >> 24), (uint8_t)(u >> 16), (uint8_t)(u >> 8), (uint8_t)u };
    pb_bytes(b, x, 4);
}

static void pb_str(pbuf *b, const char *s) { pb_bytes(b, s, strlen(s) + 1); }

/* Starts a message; type 0 for the startup and cancel messages, which have none. */
static size_t pb_begin(pbuf *b, char type)
{
    if (type)
        pb_u8(b, (uint8_t)type);
    size_t at = b->len;
    pb_i32(b, 0);
    return at;
}

static void pb_end(pbuf *b, size_t at)
{
    if (b->oom)
        return;
    uint32_t n = (uint32_t)(b->len - at);
    b->p[at] = (uint8_t)(n >> 24);
    b->p[at + 1] = (uint8_t)(n >> 16);
    b->p[at + 2] = (uint8_t)(n >> 8);
    b->p[at + 3] = (uint8_t)n;
}

static void pb_free(pbuf *b)
{
    free(b->p);
    memset(b, 0, sizeof *b);
}

/* Reads a message's fields. Any read past the end sets bad and returns zeros. */
typedef struct rd {
    const uint8_t *p;
    size_t len, off;
    bool bad;
} rd;

static const uint8_t *rd_bytes(rd *r, size_t n)
{
    if (r->bad || r->len - r->off < n) {
        r->bad = true;
        return NULL;
    }
    const uint8_t *p = r->p + r->off;
    r->off += n;
    return p;
}

static uint8_t rd_u8(rd *r)
{
    const uint8_t *p = rd_bytes(r, 1);
    return p ? p[0] : 0;
}

static int rd_i16(rd *r)
{
    const uint8_t *p = rd_bytes(r, 2);
    return p ? (int16_t)((uint16_t)p[0] << 8 | p[1]) : 0;
}

static int32_t rd_i32(rd *r)
{
    const uint8_t *p = rd_bytes(r, 4);
    return p ? (int32_t)((uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]) : 0;
}

static const char *rd_str(rd *r)
{
    if (r->bad)
        return "";
    const uint8_t *end = memchr(r->p + r->off, 0, r->len - r->off);
    if (!end) {
        r->bad = true;
        return "";
    }
    const char *s = (const char *)(r->p + r->off);
    r->off = (size_t)(end - r->p) + 1;
    return s;
}

/* ---- MD5 (RFC 1321), for md5 logins only ---- */

typedef struct md5_ctx {
    uint32_t a, b, c, d;
    uint64_t total;
    uint8_t buf[64];
    size_t used;
} md5_ctx;

static const uint32_t md5_k[64] = {
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
};
static const int md5_s[64] = { 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
                               5, 9,  14, 20, 5, 9,  14, 20, 5, 9,  14, 20, 5, 9,  14, 20,
                               4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
                               6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21 };

static void md5_block(md5_ctx *c, const uint8_t *p)
{
    uint32_t m[16];
    for (int i = 0; i < 16; i++)
        m[i] = (uint32_t)p[4 * i] | (uint32_t)p[4 * i + 1] << 8 | (uint32_t)p[4 * i + 2] << 16 |
               (uint32_t)p[4 * i + 3] << 24;
    uint32_t a = c->a, b = c->b, cc = c->c, d = c->d;
    for (int i = 0; i < 64; i++) {
        uint32_t f;
        int g;
        if (i < 16) {
            f = (b & cc) | (~b & d);
            g = i;
        } else if (i < 32) {
            f = (d & b) | (~d & cc);
            g = (5 * i + 1) % 16;
        } else if (i < 48) {
            f = b ^ cc ^ d;
            g = (3 * i + 5) % 16;
        } else {
            f = cc ^ (b | ~d);
            g = (7 * i) % 16;
        }
        uint32_t t = d;
        d = cc;
        cc = b;
        uint32_t x = a + f + md5_k[i] + m[g];
        b = b + ((x << md5_s[i]) | (x >> (32 - md5_s[i])));
        a = t;
    }
    c->a += a;
    c->b += b;
    c->c += cc;
    c->d += d;
}

static void md5_update(md5_ctx *c, const void *data, size_t len)
{
    const uint8_t *p = data;
    c->total += len;
    while (len) {
        size_t take = 64 - c->used < len ? 64 - c->used : len;
        memcpy(c->buf + c->used, p, take);
        c->used += take;
        p += take;
        len -= take;
        if (c->used == 64) {
            md5_block(c, c->buf);
            c->used = 0;
        }
    }
}

void ez_pg_md5_hex(const void *data, size_t len, char out[33])
{
    md5_ctx c = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0, { 0 }, 0 };
    md5_update(&c, data, len);
    uint64_t bits = c.total * 8;
    uint8_t pad[72] = { 0x80 };
    size_t n = c.used < 56 ? 56 - c.used : 120 - c.used;
    for (int i = 0; i < 8; i++)
        pad[n + (size_t)i] = (uint8_t)(bits >> (8 * i));
    md5_update(&c, pad, n + 8);
    uint32_t h[4] = { c.a, c.b, c.c, c.d };
    for (int i = 0; i < 16; i++)
        snprintf(out + 2 * i, 3, "%02x", (h[i / 4] >> (8 * (i % 4))) & 0xff);
}

/* ---- SCRAM-SHA-256 ---- */

static const char *scram_attr(const char *msg, char name, size_t *len)
{
    for (const char *p = msg; *p;) {
        const char *end = strchr(p, ',');
        size_t n = end ? (size_t)(end - p) : strlen(p);
        if (n >= 2 && p[0] == name && p[1] == '=') {
            *len = n - 2;
            return p + 2;
        }
        p += n + (end ? 1 : 0);
    }
    return NULL;
}

int ez_pg_scram_final(const char *password, const char *client_nonce, const char *client_first_bare,
                      const void *binding, size_t binding_len, const char *server_first, char *final,
                      size_t final_len, uint8_t server_sig[32], char *err, size_t errlen)
{
    size_t rlen, slen, ilen;
    const char *r = scram_attr(server_first, 'r', &rlen);
    const char *s = scram_attr(server_first, 's', &slen);
    const char *i = scram_attr(server_first, 'i', &ilen);
    size_t cn = strlen(client_nonce);
    if (server_first[0] == 'm' || !r || !s || !i || rlen <= cn || strncmp(r, client_nonce, cn) != 0 ||
        ilen == 0 || ilen > 9 || rlen > 512 || binding_len > 96) {
        snprintf(err, errlen, "the server's SCRAM reply isn't valid");
        return -1;
    }
    uint8_t salt[256];
    long saltn = ez_base64_decode(s, slen, salt, sizeof salt, false);
    unsigned long rounds = 0;
    for (size_t k = 0; k < ilen; k++) {
        if (i[k] < '0' || i[k] > '9') {
            saltn = -1;
            break;
        }
        rounds = rounds * 10 + (unsigned long)(i[k] - '0');
    }
    if (saltn <= 0 || rounds == 0 || rounds > MAX_SCRAM_ROUNDS) {
        snprintf(err, errlen, "the server's SCRAM salt or iteration count isn't acceptable");
        return -1;
    }
    uint8_t salted[32], client_key[32], stored[32], client_sig[32], server_key[32], proof[32];
    ez_pbkdf2_sha256(password, strlen(password), salt, (size_t)saltn, (unsigned)rounds, salted, 32);
    ez_hmac_sha256(salted, 32, "Client Key", 10, client_key);
    ez_sha256(client_key, 32, stored);

    char without_proof[700], binding64[EZ_BASE64_LEN(96)];
    ez_base64_encode(binding, binding_len, binding64, false);
    snprintf(without_proof, sizeof without_proof, "c=%s,r=%.*s", binding64, (int)rlen, r);
    size_t auth_len = strlen(client_first_bare) + strlen(server_first) + strlen(without_proof) + 3;
    char *auth = malloc(auth_len);
    if (!auth) {
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    snprintf(auth, auth_len, "%s,%s,%s", client_first_bare, server_first, without_proof);
    ez_hmac_sha256(stored, 32, auth, strlen(auth), client_sig);
    for (int k = 0; k < 32; k++)
        proof[k] = client_key[k] ^ client_sig[k];
    ez_hmac_sha256(salted, 32, "Server Key", 10, server_key);
    ez_hmac_sha256(server_key, 32, auth, strlen(auth), server_sig);
    free(auth);

    char proof64[EZ_BASE64_LEN(32)];
    ez_base64_encode(proof, 32, proof64, false);
    int n = snprintf(final, final_len, "%s,p=%s", without_proof, proof64);
    memset(salted, 0, sizeof salted);
    memset(client_key, 0, sizeof client_key);
    if (n < 0 || (size_t)n >= final_len) {
        snprintf(err, errlen, "the SCRAM reply is too long");
        return -1;
    }
    return 0;
}

/* ---- conninfo ---- */

static int set_field(char *dst, size_t cap, const char *v, size_t n, const char *key, char *err, size_t errlen)
{
    if (n >= cap) {
        snprintf(err, errlen, "the %s in the connection string is too long", key);
        return -1;
    }
    memcpy(dst, v, n);
    dst[n] = '\0';
    return 0;
}

static int set_sslmode(ez_pg_params *p, const char *v, char *err, size_t errlen)
{
    static const char *const modes[] = { "disable", "allow", "prefer", "require", "verify-ca", "verify-full" };
    for (int i = 0; i < 6; i++) {
        if (strcmp(v, modes[i]) == 0) {
            p->sslmode = (ez_pg_sslmode)(EZ_PG_SSL_DISABLE + i);
            return 0;
        }
    }
    snprintf(err, errlen, "sslmode=%s isn't a known mode", v);
    return -1;
}

static int set_binding(ez_pg_params *p, const char *v, char *err, size_t errlen)
{
    if (strcmp(v, "prefer") == 0) {
        p->channel_binding = EZ_PG_BINDING_PREFER;
    } else if (strcmp(v, "disable") == 0) {
        p->channel_binding = EZ_PG_BINDING_DISABLE;
    } else if (strcmp(v, "require") == 0) {
        p->channel_binding = EZ_PG_BINDING_REQUIRE;
    } else {
        snprintf(err, errlen, "channel_binding should be disable, prefer or require");
        return -1;
    }
    return 0;
}

static int hexval(uint8_t ch)
{
    if (ch >= '0' && ch <= '9')
        return ch - '0';
    if (ch >= 'a' && ch <= 'f')
        return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F')
        return ch - 'A' + 10;
    return -1;
}

#define KEY_CHARS "abcdefghijklmnopqrstuvwxyz_"

static bool known_key(const char *key)
{
    static const char *const keys[] = { "host", "port", "dbname", "user", "password", "application_name",
                                        "connect_timeout", "sslmode", "sslrootcert", "channel_binding" };
    for (size_t i = 0; i < sizeof keys / sizeof keys[0]; i++)
        if (strcmp(key, keys[i]) == 0)
            return true;
    return false;
}

static int set_key(ez_pg_params *p, const char *key, const char *value, size_t n, char *err, size_t errlen)
{
    if (n == 0 && (strcmp(key, "host") == 0 || strcmp(key, "port") == 0 || strcmp(key, "user") == 0))
        return 0; /* the default */
    if (strcmp(key, "host") == 0)
        return set_field(p->host, sizeof p->host, value, n, key, err, errlen);
    if (strcmp(key, "port") == 0)
        return set_field(p->port, sizeof p->port, value, n, key, err, errlen);
    if (strcmp(key, "dbname") == 0)
        return set_field(p->dbname, sizeof p->dbname, value, n, key, err, errlen);
    if (strcmp(key, "user") == 0)
        return set_field(p->user, sizeof p->user, value, n, key, err, errlen);
    if (strcmp(key, "password") == 0)
        return set_field(p->password, sizeof p->password, value, n, key, err, errlen);
    if (strcmp(key, "application_name") == 0)
        return set_field(p->application_name, sizeof p->application_name, value, n, key, err, errlen);
    if (strcmp(key, "connect_timeout") == 0) {
        char *end;
        long t = strtol(value, &end, 10);
        if (n == 0 || *end || t < 1 || t > 3600) {
            snprintf(err, errlen, "connect_timeout should be a number of seconds, 1 to 3600");
            return -1;
        }
        p->connect_timeout = (int)t;
        return 0;
    }
    if (strcmp(key, "sslmode") == 0)
        return set_sslmode(p, value, err, errlen);
    if (strcmp(key, "sslrootcert") == 0)
        return set_field(p->sslrootcert, sizeof p->sslrootcert, value, n, key, err, errlen);
    if (strcmp(key, "channel_binding") == 0)
        return set_binding(p, value, err, errlen);
    snprintf(err, errlen, "unknown key \"%s\" in the connection string", key);
    return -1;
}

/* What holds where the connection string says nothing. */
static int set_defaults(ez_pg_params *p, char *err, size_t errlen)
{
    memset(p, 0, sizeof *p);
    const char *env;
    snprintf(p->host, sizeof p->host, "%s", (env = getenv("PGHOST")) && *env ? env : "/run/postgresql");
    snprintf(p->port, sizeof p->port, "%s", (env = getenv("PGPORT")) && *env ? env : "5432");
    if ((env = getenv("PGDATABASE")))
        snprintf(p->dbname, sizeof p->dbname, "%s", env);
    if ((env = getenv("PGUSER")) && *env) {
        snprintf(p->user, sizeof p->user, "%s", env);
    } else {
        struct passwd *pw = getpwuid(geteuid());
        if (pw)
            snprintf(p->user, sizeof p->user, "%s", pw->pw_name);
    }
    if ((env = getenv("PGPASSWORD")))
        snprintf(p->password, sizeof p->password, "%s", env);
    if ((env = getenv("PGSSLMODE")) && *env && set_sslmode(p, env, err, errlen) != 0)
        return -1;
    if ((env = getenv("PGSSLROOTCERT")))
        snprintf(p->sslrootcert, sizeof p->sslrootcert, "%s", env);
    if ((env = getenv("PGCHANNELBINDING")) && *env && set_binding(p, env, err, errlen) != 0)
        return -1;
    snprintf(p->application_name, sizeof p->application_name, "ezweb");
    p->connect_timeout = 10;
    return 0;
}

static int parse_pairs(const char *s, ez_pg_params *p, char *err, size_t errlen)
{
    char value[512];
    while (s && *s) {
        while (*s == ' ' || *s == '\t' || *s == '\n')
            s++;
        if (!*s)
            break;
        char key[32];
        size_t k = 0;
        while ((s[k] >= 'a' && s[k] <= 'z') || s[k] == '_') {
            if (k == sizeof key - 1) {
                snprintf(err, errlen, "a key in the connection string is too long");
                return -1;
            }
            key[k] = s[k];
            k++;
        }
        key[k] = '\0';
        s += k;
        while (*s == ' ')
            s++;
        if (k == 0 || *s != '=') {
            snprintf(err, errlen, "the connection string should be key=value pairs, or an address that starts with postgres://");
            return -1;
        }
        s++;
        while (*s == ' ')
            s++;
        size_t n = 0;
        if (*s == '\'') {
            s++;
            while (*s && *s != '\'') {
                if (*s == '\\' && s[1])
                    s++;
                if (n == sizeof value - 1) {
                    snprintf(err, errlen, "the %s in the connection string is too long", key);
                    return -1;
                }
                value[n++] = *s++;
            }
            if (*s != '\'') {
                snprintf(err, errlen, "a quote in the connection string isn't closed");
                return -1;
            }
            s++;
        } else {
            while (*s && *s != ' ' && *s != '\t' && *s != '\n') {
                if (*s == '\\' && s[1])
                    s++;
                if (n == sizeof value - 1) {
                    snprintf(err, errlen, "the %s in the connection string is too long", key);
                    return -1;
                }
                value[n++] = *s++;
            }
        }
        value[n] = '\0';
        if (set_key(p, key, value, n, err, errlen) != 0)
            return -1;
    }
    return 0;
}

/* A piece of an address, with its %XX decoded, into out. what names it in errors, which don't show any
 * of the address: the password is in it. Returns its length, or -1. */
static long url_piece(const char *s, size_t len, char *out, size_t cap, const char *what, char *err, size_t errlen)
{
    size_t n = 0;
    for (size_t i = 0; i < len; i++) {
        uint8_t ch = (uint8_t)s[i];
        if (ch == '%') {
            int hi = i + 2 < len ? hexval((uint8_t)s[i + 1]) : -1, lo = hi >= 0 ? hexval((uint8_t)s[i + 2]) : -1;
            if (hi < 0 || lo < 0 || (hi == 0 && lo == 0)) {
                snprintf(err, errlen, "the %s in the postgres:// address has a %% that isn't followed by two hex "
                                      "digits (or is %%00): write %% itself as %%25", what);
                return -1;
            }
            ch = (uint8_t)(hi << 4 | lo);
            i += 2;
        } else if (ch <= ' ' || ch == 0x7f) {
            snprintf(err, errlen, "the %s in the postgres:// address has a space or line break: write a space as %%20",
                     what);
            return -1;
        }
        if (n == cap - 1) {
            snprintf(err, errlen, "the %s in the postgres:// address is too long", what);
            return -1;
        }
        out[n++] = (char)ch;
    }
    out[n] = '\0';
    return (long)n;
}

/* One part of the address as the key it stands for. An empty one leaves the default. */
static int url_key(ez_pg_params *p, const char *key, const char *s, size_t len, char *err, size_t errlen)
{
    char value[512];
    if (len == 0)
        return 0;
    long n = url_piece(s, len, value, sizeof value, key, err, errlen);
    return n < 0 ? -1 : set_key(p, key, value, (size_t)n, err, errlen);
}

/* What follows postgres://, read as libpq does: user:password@host:port/dbname?key=value&key=value,
 * each part optional. Stricter where a password that should have been encoded would end up in the
 * host, and from there in a DNS lookup and the log. */
static int parse_url(const char *s, ez_pg_params *p, char *err, size_t errlen)
{
    size_t n = strcspn(s, "@/");
    if (s[n] == '@') {
        size_t u = strcspn(s, ":@");
        if (url_key(p, "user", s, u, err, errlen) != 0 ||
            (u < n && url_key(p, "password", s + u + 1, n - u - 1, err, errlen) != 0))
            return -1;
        s += n + 1;
    }
    if (strcspn(s, "@") < strcspn(s, "?")) {
        snprintf(err, errlen, "there's an @ after the host in the postgres:// address: in a password, write @ as "
                              "%%40, / as %%2F, : as %%3A and %% as %%25");
        return -1;
    }
    if (*s == '[') { /* an IPv6 address */
        n = strcspn(s, "]/?");
        if (n < 2 || s[n] != ']' || !strchr(":/?", s[n + 1])) {
            snprintf(err, errlen, "the [address] in the postgres:// address isn't complete");
            return -1;
        }
        if (url_key(p, "host", s + 1, n - 1, err, errlen) != 0)
            return -1;
        s += n + 1;
    } else {
        n = strcspn(s, ":/?");
        if (strcspn(s, ",") < strcspn(s, "/?")) {
            snprintf(err, errlen, "the postgres:// address has several hosts: give one");
            return -1;
        }
        if (url_key(p, "host", s, n, err, errlen) != 0)
            return -1;
        s += n;
    }
    if (*s == ':') {
        n = strcspn(++s, "/?");
        if (strspn(s, "0123456789") != n) {
            snprintf(err, errlen, "port should be a number from 1 to 65535");
            return -1;
        }
        if (url_key(p, "port", s, n, err, errlen) != 0)
            return -1;
        s += n;
    }
    if (*s == '/') {
        n = strcspn(++s, "?");
        if (url_key(p, "dbname", s, n, err, errlen) != 0)
            return -1;
        s += n;
    }
    if (*s == '?')
        s++;
    /* With an @ in here, this may well be the rest of a password, and not for showing. */
    const bool show = !strchr(s, '@');
    while (*s) {
        char key[32], value[512];
        n = strcspn(s, "&");
        size_t k = strcspn(s, "=&");
        if (k == 0 || s[k] != '=' || memchr(s + k + 1, '=', n - k - 1)) {
            snprintf(err, errlen, "what follows the ? in the postgres:// address should be key=value&key=value");
            return -1;
        }
        long v = -1;
        if (url_piece(s, k, key, sizeof key, "name of a key", err, errlen) < 0 ||
            (v = url_piece(s + k + 1, n - k - 1, value, sizeof value, known_key(key) ? key : "value of a key", err,
                           errlen)) < 0)
            return -1;
        if (v == 0 && (strcmp(key, "host") == 0 || strcmp(key, "port") == 0 || strcmp(key, "user") == 0)) {
            /* To libpq it takes back what came before the ?. */
            snprintf(err, errlen, "the %s after the ? in the postgres:// address is empty", key);
            return -1;
        }
        if (!known_key(key) && strcmp(key, "ssl") != 0 && (!show || strspn(key, KEY_CHARS) != strlen(key))) {
            snprintf(err, errlen, "a key after the ? in the postgres:// address isn't one ez_pg knows; if that's part "
                                  "of a password, write @ as %%40, / as %%2F, ? as %%3F and %% as %%25");
            return -1;
        }
        const bool ssl = strcmp(key, "ssl") == 0 && strcmp(value, "true") == 0; /* JDBC's, which libpq takes too */
        if ((ssl ? set_sslmode(p, "require", err, errlen) : set_key(p, key, value, (size_t)v, err, errlen)) != 0)
            return -1;
        s += n + (s[n] == '&');
    }
    return 0;
}

int ez_pg_parse_conninfo(const char *s, ez_pg_params *p, char *err, size_t errlen)
{
    if (set_defaults(p, err, errlen) != 0)
        return -1;
    static const char *const schemes[] = { "postgres://", "postgresql://" };
    size_t scheme = 0;
    for (int i = 0; s && i < 2; i++)
        if (strncmp(s, schemes[i], strlen(schemes[i])) == 0)
            scheme = strlen(schemes[i]);
    if ((scheme ? parse_url(s + scheme, p, err, errlen) : parse_pairs(s, p, err, errlen)) != 0)
        return -1;
    if (!p->user[0]) {
        snprintf(err, errlen, "no user name: give user= in the connection string");
        return -1;
    }
    if (!p->dbname[0])
        snprintf(p->dbname, sizeof p->dbname, "%s", p->user);
    char *end;
    long port = strtol(p->port, &end, 10);
    if (*end || port < 1 || port > 65535) {
        snprintf(err, errlen, "port should be a number from 1 to 65535");
        return -1;
    }
    return 0;
}

/* ---- Connections ---- */

typedef struct pg_conn {
    int fd;
    void *tls; /* NULL: not encrypted */
    int want;  /* what the last read or write that couldn't go on is waiting for */
    bool broken;
    bool busy;
    pbuf out, in;
    int32_t pid, key;
    /* For cancelling, which takes another connection like this one. */
    struct sockaddr_storage addr;
    socklen_t addrlen;
    ez_pg_params params; /* without the password */
    /* The running statement. */
    bool failed, too_big;
    bool commit; /* the statement is COMMIT */
    char err[512];
    uint32_t *types;
    size_t ntypes, cap_types;
    long long changes;
} pg_conn;

static const ez_pg_tls_ops *tls_ops; /* NULL until ez_pg_driver_with_tls() */

static uint64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

/* Waits for fd (EZ_IO_READ, EZ_IO_WRITE) until the deadline (0: no deadline). 1 when ready, 0 on
 * timeout, -1 on error. A request in coroutine mode waits alone: a server that says nothing holds
 * nobody else up. */
static int wait_for(int fd, int events, uint64_t deadline)
{
    for (;;) {
        int left = -1;
        if (deadline) {
            uint64_t now = now_ms();
            if (now >= deadline)
                return 0;
            left = (int)(deadline - now);
        }
        int n = ez_wait_fd(fd, events, left);
        if (n < 0 && errno == EINTR)
            continue;
        return n < 0 ? -1 : n > 0;
    }
}

/* send() and recv(), through TLS when it's on. With errno EAGAIN, c->want says what to wait for. */
static ssize_t conn_send(pg_conn *c, const void *p, size_t n)
{
    c->want = EZ_IO_WRITE;
    return c->tls ? tls_ops->write(c->tls, p, n, &c->want) : send(c->fd, p, n, MSG_NOSIGNAL);
}

static ssize_t conn_recv(pg_conn *c, void *p, size_t n)
{
    c->want = EZ_IO_READ;
    return c->tls ? tls_ops->read(c->tls, p, n, &c->want) : recv(c->fd, p, n, 0);
}

/* 0 when everything is sent, 1 when the rest has to wait, -1 on error. */
static int flush_out(pg_conn *c)
{
    while (c->out.off < c->out.len) {
        ssize_t n = conn_send(c, c->out.p + c->out.off, c->out.len - c->out.off);
        if (n > 0) {
            c->out.off += (size_t)n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            return 1;
        } else {
            return -1;
        }
    }
    c->out.len = c->out.off = 0;
    return 0;
}

/* Reads what's there. >0 bytes read, 0 at end of stream, -1 on error, -2 when nothing is there. */
static ssize_t fill_in(pg_conn *c)
{
    pbuf *b = &c->in;
    if (b->off) {
        memmove(b->p, b->p + b->off, b->len - b->off);
        b->len -= b->off;
        b->off = 0;
    }
    if (!pb_reserve(b, 16384))
        return -1;
    for (;;) {
        ssize_t n = conn_recv(c, b->p + b->len, b->cap - b->len);
        if (n > 0) {
            b->len += (size_t)n;
            return n;
        }
        if (n == 0 || (n < 0 && errno == ECONNRESET)) /* a reset is the server going away too */
            return 0;
        if (errno == EINTR)
            continue;
        return errno == EAGAIN || errno == EWOULDBLOCK ? -2 : -1;
    }
}

/* The next whole message, if one has arrived: 1 with type and r set, 0 if not yet, -1 if it's
 * malformed. */
static int next_message(pg_conn *c, char *type, rd *r)
{
    pbuf *b = &c->in;
    size_t avail = b->len - b->off;
    if (avail < 5)
        return 0;
    const uint8_t *p = b->p + b->off;
    uint32_t len = (uint32_t)p[1] << 24 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 8 | p[4];
    if (len < 4 || len > MAX_MESSAGE)
        return -1;
    if (avail < (size_t)len + 1)
        return 0;
    *type = (char)p[0];
    r->p = p + 5;
    r->len = len - 4;
    r->off = 0;
    r->bad = false;
    b->off += (size_t)len + 1;
    return 1;
}

static int send_all(pg_conn *c, uint64_t deadline, char *err, size_t errlen)
{
    if (c->out.oom) {
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    for (;;) {
        int r = flush_out(c);
        if (r == 0)
            return 0;
        if (r < 0 || wait_for(c->fd, c->want, deadline) <= 0) {
            snprintf(err, errlen, r < 0 ? "can't send to the server: %s" : "timed out sending to the server%s",
                     r < 0 ? strerror(errno) : "");
            return -1;
        }
    }
}

static int read_message(pg_conn *c, uint64_t deadline, char *type, rd *r, char *err, size_t errlen)
{
    for (;;) {
        int m = next_message(c, type, r);
        if (m > 0)
            return 0;
        if (m < 0) {
            snprintf(err, errlen, "the server sent something that isn't Postgres protocol");
            return -1;
        }
        ssize_t got = fill_in(c);
        if (got > 0)
            continue;
        if (got == 0) {
            snprintf(err, errlen, "the server closed the connection");
            return -1;
        }
        if (got == -1) {
            snprintf(err, errlen, "reading from the server failed: %s", strerror(errno));
            return -1;
        }
        int w = wait_for(c->fd, c->want, deadline);
        if (w <= 0) {
            snprintf(err, errlen, w == 0 ? "timed out waiting for the server" : "waiting for the server failed");
            return -1;
        }
    }
}

/* "message (SQLSTATE)", with the detail if there is one. Sets *fatal for FATAL and PANIC. */
static void error_text(rd *r, char *out, size_t outlen, bool *fatal)
{
    const char *msg = "", *code = "", *detail = "", *severity = "";
    for (;;) {
        uint8_t f = rd_u8(r);
        if (f == 0 || r->bad)
            break;
        const char *v = rd_str(r);
        if (f == 'M')
            msg = v;
        else if (f == 'C')
            code = v;
        else if (f == 'D')
            detail = v;
        else if (f == 'V' || (f == 'S' && !*severity))
            severity = v;
    }
    if (fatal)
        *fatal = strcmp(severity, "FATAL") == 0 || strcmp(severity, "PANIC") == 0;
    snprintf(out, outlen, "%s%s%s%s%s%s", msg, *code ? " (" : "", code, *code ? ")" : "", *detail ? ": " : "",
             detail);
}

/* Connects a new socket to addr, giving up at the deadline. */
static int connect_addr(const struct sockaddr *addr, socklen_t len, uint64_t deadline, char *err, size_t errlen)
{
    int fd = socket(addr->sa_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        snprintf(err, errlen, "socket: %s", strerror(errno));
        return -1;
    }
    if (connect(fd, addr, len) != 0) {
        if (errno != EINPROGRESS && errno != EAGAIN) {
            snprintf(err, errlen, "can't connect to the server: %s", strerror(errno));
            close(fd);
            return -1;
        }
        int w = wait_for(fd, EZ_IO_WRITE, deadline);
        int soerr = 0;
        socklen_t sl = sizeof soerr;
        if (w <= 0 || getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &sl) != 0 || soerr) {
            snprintf(err, errlen, "can't connect to the server: %s",
                     w == 0 ? "timed out" : strerror(soerr ? soerr : errno));
            close(fd);
            return -1;
        }
    }
    if (addr->sa_family != AF_UNIX) {
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof one);
    }
    return fd;
}

static int connect_server(pg_conn *c, const ez_pg_params *p, uint64_t deadline, char *err, size_t errlen)
{
    if (p->host[0] == '/') {
        struct sockaddr_un sa = { .sun_family = AF_UNIX };
        int n = snprintf(sa.sun_path, sizeof sa.sun_path, "%s/.s.PGSQL.%s", p->host, p->port);
        if (n < 0 || (size_t)n >= sizeof sa.sun_path) {
            snprintf(err, errlen, "the socket path is too long");
            return -1;
        }
        memcpy(&c->addr, &sa, sizeof sa);
        c->addrlen = sizeof sa;
        c->fd = connect_addr((struct sockaddr *)&sa, sizeof sa, deadline, err, errlen);
        return c->fd < 0 ? -1 : 0;
    }
    struct addrinfo hints = { .ai_socktype = SOCK_STREAM }, *res = NULL;
    int gai = getaddrinfo(p->host, p->port, &hints, &res);
    if (gai != 0) {
        snprintf(err, errlen, "can't find %s: %s", p->host, gai_strerror(gai));
        return -1;
    }
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        c->fd = connect_addr(ai->ai_addr, ai->ai_addrlen, deadline, err, errlen);
        if (c->fd >= 0) {
            memcpy(&c->addr, ai->ai_addr, ai->ai_addrlen);
            c->addrlen = ai->ai_addrlen;
            break;
        }
    }
    freeaddrinfo(res);
    return c->fd < 0 ? -1 : 0;
}

/* Asks the server for TLS and starts it, as sslmode says. Nothing else has been said yet. */
static int start_tls(pg_conn *c, const ez_pg_params *p, uint64_t deadline, char *err, size_t errlen)
{
    if (!tls_ops || p->sslmode <= EZ_PG_SSL_DISABLE || c->addr.ss_family == AF_UNIX)
        return 0;
    size_t at = pb_begin(&c->out, 0);
    pb_i32(&c->out, TLS_CODE);
    pb_end(&c->out, at);
    if (send_all(c, deadline, err, errlen) != 0)
        return -1;
    /* One byte, and no more: anything that came with it wasn't encrypted, and mustn't be taken for
     * something that was. */
    char answer = 0;
    for (;;) {
        ssize_t n = conn_recv(c, &answer, 1);
        if (n > 0)
            break;
        if (n < 0 && errno == EINTR)
            continue;
        if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) {
            snprintf(err, errlen, "the server closed the connection when asked for TLS");
            return -1;
        }
        int w = wait_for(c->fd, c->want, deadline);
        if (w <= 0) {
            snprintf(err, errlen, w == 0 ? "timed out waiting for the server" : "waiting for the server failed");
            return -1;
        }
    }
    if (answer == 'N') {
        if (p->sslmode < EZ_PG_SSL_REQUIRE)
            return 0;
        snprintf(err, errlen, "the server doesn't offer TLS, and sslmode asks for it");
        return -1;
    }
    if (answer != 'S') { /* an error, perhaps: nobody has vouched for what it says */
        snprintf(err, errlen, "the server didn't understand being asked for TLS");
        return -1;
    }
    c->tls = tls_ops->open(c->fd, p, err, errlen);
    if (!c->tls)
        return -1;
    for (;;) {
        int r = tls_ops->handshake(c->tls, &c->want, err, errlen);
        if (r != 0)
            return r > 0 ? 0 : -1;
        int w = wait_for(c->fd, c->want, deadline);
        if (w <= 0) {
            snprintf(err, errlen, w == 0 ? "timed out starting TLS" : "waiting for the server failed");
            return -1;
        }
    }
}

static void send_password_message(pg_conn *c, const void *data, size_t len)
{
    size_t at = pb_begin(&c->out, 'p');
    pb_bytes(&c->out, data, len);
    pb_end(&c->out, at);
}

/* The login conversation, up to the first ReadyForQuery. */
static int log_in(pg_conn *c, const ez_pg_params *p, uint64_t deadline, char *err, size_t errlen)
{
    size_t at = pb_begin(&c->out, 0);
    pb_i32(&c->out, PROTOCOL_3_0);
    const char *startup[][2] = {
        { "user", p->user },           { "database", p->dbname },     { "application_name", p->application_name },
        { "client_encoding", "UTF8" }, { "DateStyle", "ISO" },        { "bytea_output", "hex" },
        { "extra_float_digits", "3" },
    };
    for (size_t i = 0; i < sizeof startup / sizeof startup[0]; i++) {
        pb_str(&c->out, startup[i][0]);
        pb_str(&c->out, startup[i][1]);
    }
    pb_u8(&c->out, 0);
    pb_end(&c->out, at);
    if (send_all(c, deadline, err, errlen) != 0)
        return -1;

    char nonce[EZ_BASE64_LEN(18)] = "", first_bare[64] = "";
    uint8_t server_sig[32];
    bool scram_done = false, scram_started = false, bound = false;
    uint8_t binding[96]; /* SCRAM's channel binding: a header, and the certificate's hash */
    size_t binding_len = 0;
    const bool must_bind = p->channel_binding == EZ_PG_BINDING_REQUIRE;
    for (;;) {
        char type;
        rd r;
        if (read_message(c, deadline, &type, &r, err, errlen) != 0)
            return -1;
        if (type == 'E') {
            error_text(&r, err, errlen, NULL);
            return -1;
        }
        if (type == 'Z')
            return 0;
        if (type == 'K') {
            c->pid = rd_i32(&r);
            c->key = rd_i32(&r);
            continue;
        }
        if (type == 'S' || type == 'N' || type == 'v')
            continue;
        if (type != 'R') {
            snprintf(err, errlen, "unexpected message '%c' while logging in", type);
            return -1;
        }
        int32_t code = rd_i32(&r);
        if (code == 0) {
            if (scram_started && !scram_done) {
                snprintf(err, errlen, "the server skipped proving it knows the password");
                return -1;
            }
            if (must_bind && !(bound && scram_done)) {
                snprintf(err, errlen, "the server let us in without channel binding, and channel_binding=require");
                return -1;
            }
            continue;
        }
        if (must_bind && (code == 3 || code == 5)) { /* before the password goes anywhere */
            snprintf(err, errlen, "the server wants the password without channel binding, and channel_binding=require");
            return -1;
        }
        if ((code == 3 || code == 5 || code == 10) && !p->password[0]) {
            snprintf(err, errlen, "the server wants a password; give password= in the connection string");
            return -1;
        }
        if (code == 3) { /* cleartext */
            send_password_message(c, p->password, strlen(p->password) + 1);
        } else if (code == 5) { /* md5 */
            const uint8_t *salt = rd_bytes(&r, 4);
            if (!salt) {
                snprintf(err, errlen, "the server's md5 request is malformed");
                return -1;
            }
            char inner[33], outer[40];
            size_t ul = strlen(p->user), pl = strlen(p->password);
            char *pu = malloc(pl + ul + 1);
            if (!pu) {
                snprintf(err, errlen, "out of memory");
                return -1;
            }
            memcpy(pu, p->password, pl);
            memcpy(pu + pl, p->user, ul + 1);
            ez_pg_md5_hex(pu, pl + ul, inner);
            free(pu);
            uint8_t salted[36];
            memcpy(salted, inner, 32);
            memcpy(salted + 32, salt, 4);
            memcpy(outer, "md5", 3);
            ez_pg_md5_hex(salted, 36, outer + 3);
            send_password_message(c, outer, 36);
        } else if (code == 10) { /* SASL: the mechanisms on offer */
            bool scram = false, plus = false;
            for (;;) {
                const char *mech = rd_str(&r);
                if (!*mech || r.bad)
                    break;
                scram = scram || strcmp(mech, "SCRAM-SHA-256") == 0;
                plus = plus || strcmp(mech, "SCRAM-SHA-256-PLUS") == 0;
            }
            /* With the certificate's hash in what both sides sign, someone in between who shows us
             * a certificate of their own is found out, whether or not we checked it. */
            uint8_t hash[64];
            size_t hash_len = 0;
            if (c->tls && p->channel_binding != EZ_PG_BINDING_DISABLE)
                hash_len = tls_ops->binding(c->tls, hash);
            bound = plus && hash_len > 0;
            if (must_bind && !bound) {
                snprintf(err, errlen, "%s, and channel_binding=require",
                         !c->tls ? "the connection isn't encrypted"
                         : plus  ? "the server's certificate can't be used for channel binding"
                                 : "the server doesn't offer channel binding");
                return -1;
            }
            if (!scram && !bound) {
                snprintf(err, errlen, "the server doesn't offer SCRAM-SHA-256");
                return -1;
            }
            /* "y": we could have, but the server didn't offer. One that did, and never heard of it,
             * knows by that that its offer was taken out on the way. */
            const char *header = bound ? "p=tls-server-end-point,," : hash_len > 0 ? "y,," : "n,,";
            binding_len = strlen(header);
            memcpy(binding, header, binding_len);
            if (bound) {
                memcpy(binding + binding_len, hash, hash_len);
                binding_len += hash_len;
            }
            uint8_t raw[18];
            if (ez_random(raw, sizeof raw) != 0) {
                snprintf(err, errlen, "no random bytes for the login");
                return -1;
            }
            ez_base64_encode(raw, sizeof raw, nonce, false);
            snprintf(first_bare, sizeof first_bare, "n=,r=%s", nonce);
            char first[128];
            int n = snprintf(first, sizeof first, "%s%s", header, first_bare);
            size_t m = pb_begin(&c->out, 'p');
            pb_str(&c->out, bound ? "SCRAM-SHA-256-PLUS" : "SCRAM-SHA-256");
            pb_i32(&c->out, n);
            pb_bytes(&c->out, first, (size_t)n);
            pb_end(&c->out, m);
            scram_started = true;
        } else if (code == 11 && scram_started) { /* SASL continue: the server's first message */
            size_t n = r.len - r.off;
            char *server_first = malloc(n + 1);
            if (!server_first) {
                snprintf(err, errlen, "out of memory");
                return -1;
            }
            memcpy(server_first, r.p + r.off, n);
            server_first[n] = '\0';
            char final[800];
            int rc = ez_pg_scram_final(p->password, nonce, first_bare, binding, binding_len, server_first, final,
                                       sizeof final, server_sig, err, errlen);
            free(server_first);
            if (rc != 0)
                return -1;
            send_password_message(c, final, strlen(final));
        } else if (code == 12 && scram_started) { /* SASL final: the server's proof */
            size_t n = r.len - r.off;
            const char *v = (const char *)(r.p + r.off);
            uint8_t sig[64];
            long sl = n > 2 && v[0] == 'v' && v[1] == '=' ? ez_base64_decode(v + 2, n - 2, sig, sizeof sig, false) : -1;
            if (sl != 32 || !ez_equal_secret(sig, server_sig, 32)) {
                snprintf(err, errlen, "the server couldn't prove it knows the password: not trusting it");
                return -1;
            }
            scram_done = true;
            continue;
        } else {
            snprintf(err, errlen, "the server asked for a login method ez_pg doesn't support (%d)", (int)code);
            return -1;
        }
        if (send_all(c, deadline, err, errlen) != 0)
            return -1;
    }
}

static void pg_close(void *conn)
{
    pg_conn *c = conn;
    if (!c)
        return;
    if (c->fd >= 0) {
        const bool say = !c->broken && !c->busy;
        if (say) {
            static const uint8_t terminate[5] = { 'X', 0, 0, 0, 4 };
            ssize_t n = conn_send(c, terminate, sizeof terminate);
            (void)n;
        }
        if (c->tls)
            tls_ops->close(c->tls, say);
        close(c->fd);
    }
    pb_free(&c->out);
    pb_free(&c->in);
    free(c->types);
    free(c);
}

/* The conninfo for a connection that can have TLS, with what sslmode is when it isn't given. */
static int parse_for_tls(const char *conninfo, ez_pg_params *p, char *err, size_t errlen)
{
    if (ez_pg_parse_conninfo(conninfo, p, err, errlen) != 0)
        return -1;
    if (p->sslmode == EZ_PG_SSL_UNSET)
        p->sslmode = EZ_PG_SSL_VERIFY_FULL;
    if (p->sslmode == EZ_PG_SSL_VERIFY_CA && !p->sslrootcert[0]) {
        snprintf(err, errlen, "sslmode=verify-ca needs sslrootcert=, the file with the CA's certificate");
        return -1;
    }
    if (strcmp(p->sslrootcert, "system") == 0 && p->sslmode != EZ_PG_SSL_VERIFY_FULL) {
        /* Anyone can have a certificate from a public CA: it has to be for the right name. */
        snprintf(err, errlen, "sslrootcert=system needs sslmode=verify-full");
        return -1;
    }
    return 0;
}

static void *open_conn(const char *conninfo, bool tls, char *err, size_t errlen)
{
    ez_pg_params p;
    if ((tls ? parse_for_tls(conninfo, &p, err, errlen) : ez_pg_parse_conninfo(conninfo, &p, err, errlen)) != 0)
        return NULL;
    if (!tls) {
        if (p.sslmode >= EZ_PG_SSL_REQUIRE || (p.sslmode == EZ_PG_SSL_UNSET && p.sslrootcert[0]) ||
            p.channel_binding == EZ_PG_BINDING_REQUIRE) {
            snprintf(err, errlen, "the connection string asks for TLS: link ez_pg_tls and use ez_pg_tls_driver()");
            return NULL;
        }
        p.sslmode = EZ_PG_SSL_DISABLE;
    }
    pg_conn *c = calloc(1, sizeof *c);
    if (!c) {
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    c->fd = -1;
    uint64_t deadline = now_ms() + (uint64_t)p.connect_timeout * 1000;
    if (connect_server(c, &p, deadline, err, errlen) != 0 || start_tls(c, &p, deadline, err, errlen) != 0 ||
        log_in(c, &p, deadline, err, errlen) != 0) {
        c->broken = true;
        pg_close(c);
        memset(&p, 0, sizeof p);
        return NULL;
    }
    memset(p.password, 0, sizeof p.password);
    c->params = p;
    return c;
}

static void *pg_open(const char *conninfo, char *err, size_t errlen)
{
    return open_conn(conninfo, false, err, errlen);
}

static void *pg_open_tls(const char *conninfo, char *err, size_t errlen)
{
    return open_conn(conninfo, true, err, errlen);
}

/* Workers read the CA's certificate as they connect. */
static int pg_sandbox_tls(ez_app *app, const char *conninfo)
{
    ez_pg_params p;
    char err[256];
    int rc = 0;
    if (parse_for_tls(conninfo, &p, err, sizeof err) != 0) {
        ez_log(EZ_LOG_ERROR, "postgres: %s", err);
        rc = -1;
    } else if (p.sslrootcert[0] && strcmp(p.sslrootcert, "system") != 0) {
        rc = ez_sandbox_allow(app, p.sslrootcert, EZ_SANDBOX_READ);
    }
    memset(&p, 0, sizeof p);
    return rc;
}

/* ---- Statements ---- */

static int pg_start(void *conn, const char *sql, const ez_db_value *params, size_t n, char *err, size_t errlen)
{
    pg_conn *c = conn;
    if (c->broken || c->busy) {
        snprintf(err, errlen, c->broken ? "the connection is broken" : "the connection is busy");
        return -1;
    }
    if (n > 65535) {
        snprintf(err, errlen, "too many parameters");
        return -1;
    }
    c->failed = c->too_big = false;
    c->commit = strcasecmp(sql, "COMMIT") == 0 || strcasecmp(sql, "END") == 0;
    c->err[0] = '\0';
    c->ntypes = 0;
    c->changes = 0;
    c->out.len = c->out.off = 0;
    pbuf *b = &c->out;

    size_t at = pb_begin(b, 'P');
    pb_str(b, "");
    pb_str(b, sql);
    pb_i16(b, (int)n);
    for (size_t i = 0; i < n; i++) {
        /* Text, booleans and NULL: "unknown", for the server to work out. A boolean goes as 1 or 0,
         * which it reads as one where the statement wants one, and as a number where it wants that. */
        int32_t oid = 0;
        if (params[i].type == EZ_DB_INT)
            oid = OID_INT8;
        else if (params[i].type == EZ_DB_FLOAT)
            oid = OID_FLOAT8;
        else if (params[i].type == EZ_DB_BLOB)
            oid = OID_BYTEA;
        pb_i32(b, oid);
    }
    pb_end(b, at);

    at = pb_begin(b, 'B');
    pb_str(b, "");
    pb_str(b, "");
    pb_i16(b, (int)n);
    for (size_t i = 0; i < n; i++)
        pb_i16(b, params[i].type == EZ_DB_BLOB ? 1 : 0); /* blobs binary, the rest text */
    pb_i16(b, (int)n);
    for (size_t i = 0; i < n; i++) {
        const ez_db_value *v = &params[i];
        char num[64];
        int len;
        switch (v->type) {
        case EZ_DB_INT:
        case EZ_DB_BOOL:
            len = snprintf(num, sizeof num, "%lld", v->i);
            pb_i32(b, len);
            pb_bytes(b, num, (size_t)len);
            break;
        case EZ_DB_FLOAT:
            if (v->f != v->f)
                len = snprintf(num, sizeof num, "NaN");
            else if (v->f > 1.7976931348623157e308)
                len = snprintf(num, sizeof num, "Infinity");
            else if (v->f < -1.7976931348623157e308)
                len = snprintf(num, sizeof num, "-Infinity");
            else
                len = snprintf(num, sizeof num, "%.17g", v->f);
            pb_i32(b, len);
            pb_bytes(b, num, (size_t)len);
            break;
        case EZ_DB_TEXT:
        case EZ_DB_BLOB:
            if (v->s.len > 0x7fffffff) {
                snprintf(err, errlen, "parameter %zu is too big", i + 1);
                return -1;
            }
            pb_i32(b, (int32_t)v->s.len);
            pb_bytes(b, v->s.ptr, v->s.len);
            break;
        default: pb_i32(b, -1); break;
        }
    }
    pb_i16(b, 0); /* every result column as text */
    pb_end(b, at);

    at = pb_begin(b, 'D');
    pb_u8(b, 'P');
    pb_str(b, "");
    pb_end(b, at);
    at = pb_begin(b, 'E');
    pb_str(b, "");
    pb_i32(b, 0);
    pb_end(b, at);
    at = pb_begin(b, 'S');
    pb_end(b, at);
    if (b->oom) {
        b->oom = false;
        b->len = 0;
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    c->busy = true;
    if (flush_out(c) < 0) {
        c->broken = true;
        snprintf(err, errlen, "can't send to the server: %s", strerror(errno));
        return -1;
    }
    return 0;
}

/* One value of a row, from Postgres's text form. */
static int put_value(pg_conn *c, ez_db_result *out, size_t col, const uint8_t *p, int32_t len)
{
    if (len < 0) {
        ez_db_value v = ez_db_null();
        return ez_db_result_value(out, col, &v);
    }
    uint32_t type = col < c->ntypes ? c->types[col] : 0;
    char num[64];
    ez_db_value v = { .type = EZ_DB_TEXT, .s = { (const char *)p, (size_t)len } };
    switch (type) {
    case OID_BOOL: v = ez_db_int(len > 0 && p[0] == 't'); break;
    case OID_INT2:
    case OID_INT4:
    case OID_INT8:
    case OID_OID:
        if (len > 0 && len < (int32_t)sizeof num) {
            memcpy(num, p, (size_t)len);
            num[len] = '\0';
            char *end;
            errno = 0;
            long long x = strtoll(num, &end, 10);
            if (!errno && !*end)
                v = ez_db_int(x);
        }
        break;
    case OID_FLOAT4:
    case OID_FLOAT8:
        if (len > 0 && len < (int32_t)sizeof num) {
            memcpy(num, p, (size_t)len);
            num[len] = '\0';
            char *end;
            double x = strtod(num, &end);
            if (!*end)
                v = ez_db_float(x);
        }
        break;
    case OID_BYTEA:
        if (len >= 2 && p[0] == '\\' && p[1] == 'x' && len % 2 == 0) {
            size_t n = (size_t)(len - 2) / 2;
            uint8_t *bytes = malloc(n ? n : 1);
            if (!bytes)
                return -1;
            bool ok = true;
            for (size_t i = 0; i < n && ok; i++) {
                int hi = hexval(p[2 + 2 * i]), lo = hexval(p[3 + 2 * i]);
                ok = hi >= 0 && lo >= 0;
                bytes[i] = (uint8_t)(hi << 4 | lo);
            }
            int rc = -1;
            if (ok) {
                v = ez_db_blob(bytes, n);
                rc = ez_db_result_value(out, col, &v);
            }
            free(bytes);
            if (ok)
                return rc;
            v = (ez_db_value){ .type = EZ_DB_TEXT, .s = { (const char *)p, (size_t)len } };
        }
        break;
    default: break;
    }
    return ez_db_result_value(out, col, &v);
}

/* Handles one reply. 1 when the statement is over (ReadyForQuery), 0 to carry on, -1 when the
 * connection can't be trusted any more (c->err says why). */
static int handle(pg_conn *c, char type, rd *r, ez_db_result *out)
{
    switch (type) {
    case '1': /* ParseComplete */
    case '2': /* BindComplete */
    case '3': /* CloseComplete */
    case 's': /* PortalSuspended */
    case 'N': /* NoticeResponse */
    case 'S': /* ParameterStatus */
    case 'A': /* NotificationResponse */
        return 0;
    case 'n': /* NoData */
    case 'I': /* EmptyQueryResponse */
        if (!c->failed && !c->too_big && ez_db_result_columns(out, 0) != 0)
            c->too_big = true;
        return 0;
    case 'T': { /* RowDescription */
        int n = rd_i16(r);
        if (n < 0 || r->bad)
            break;
        if ((size_t)n > c->cap_types) {
            uint32_t *t = realloc(c->types, (size_t)n * sizeof *t);
            if (!t) {
                snprintf(c->err, sizeof c->err, "out of memory");
                return -1;
            }
            c->types = t;
            c->cap_types = (size_t)n;
        }
        c->ntypes = (size_t)n;
        bool ok = !c->failed && !c->too_big && ez_db_result_columns(out, (size_t)n) == 0;
        for (int i = 0; i < n; i++) {
            const char *name = rd_str(r);
            rd_i32(r); /* table */
            rd_i16(r); /* column number */
            c->types[i] = (uint32_t)rd_i32(r);
            rd_i16(r); /* size */
            rd_i32(r); /* modifier */
            rd_i16(r); /* format */
            if (ok)
                ok = ez_db_result_name(out, (size_t)i, name, strlen(name)) == 0;
        }
        if (r->bad)
            break;
        if (!ok && !c->failed)
            c->too_big = true;
        return 0;
    }
    case 'D': { /* DataRow */
        int n = rd_i16(r);
        if (n < 0 || r->bad || (size_t)n != c->ntypes)
            break;
        bool ok = !c->failed && !c->too_big && ez_db_result_add_row(out) == 0;
        for (int i = 0; i < n; i++) {
            int32_t len = rd_i32(r);
            const uint8_t *p = len > 0 ? rd_bytes(r, (size_t)len) : (const uint8_t *)"";
            if (r->bad)
                break;
            if (ok)
                ok = put_value(c, out, (size_t)i, p, len) == 0;
        }
        if (r->bad)
            break;
        if (!ok && !c->failed)
            c->too_big = true;
        return 0;
    }
    case 'C': { /* CommandComplete: "INSERT 0 3", "UPDATE 2", "SELECT 5"... */
        const char *tag = rd_str(r);
        if (c->commit && strcmp(tag, "ROLLBACK") == 0 && !c->failed) {
            /* COMMIT of a transaction that had already failed: Postgres rolls it back and says so
             * only in this tag. The app has to hear that its changes weren't saved. */
            c->failed = true;
            snprintf(c->err, sizeof c->err, "the transaction was rolled back, because a statement in it failed");
        }
        const char *last = strrchr(tag, ' ');
        if (last && (strncmp(tag, "INSERT ", 7) == 0 || strncmp(tag, "UPDATE ", 7) == 0 ||
                     strncmp(tag, "DELETE ", 7) == 0 || strncmp(tag, "MERGE ", 6) == 0))
            c->changes = strtoll(last + 1, NULL, 10);
        return 0;
    }
    case 'E': { /* ErrorResponse; the server now skips to our Sync */
        bool fatal = false;
        if (!c->failed)
            error_text(r, c->err, sizeof c->err, &fatal);
        c->failed = true;
        if (fatal) {
            c->broken = true;
            return -1;
        }
        return 0;
    }
    case 'Z': /* ReadyForQuery */
        return 1;
    case 'G': /* CopyInResponse */
    case 'H': /* CopyOutResponse */
    case 'W': /* CopyBothResponse */
        snprintf(c->err, sizeof c->err, "COPY to or from the client isn't supported");
        return -1;
    default:
        snprintf(c->err, sizeof c->err, "unexpected message '%c' from the server", type);
        return -1;
    }
    snprintf(c->err, sizeof c->err, "a malformed '%c' message from the server", type);
    return -1;
}

static int finish(pg_conn *c, ez_db_result *out, char *err, size_t errlen)
{
    c->busy = false;
    if (c->failed) {
        snprintf(err, errlen, "%s", c->err);
        return EZ_DB_FAIL;
    }
    if (c->too_big) {
        const char *why = ez_db_result_error(out);
        snprintf(err, errlen, "%s", why ? why : "the result is too big");
        return EZ_DB_FAIL;
    }
    ez_db_result_changes(out, c->changes, 0);
    return EZ_DB_DONE;
}

static int broken(pg_conn *c, char *err, size_t errlen, const char *why)
{
    c->broken = true;
    c->busy = false;
    snprintf(err, errlen, "%s", why && *why ? why : (c->err[0] ? c->err : "the connection failed"));
    return EZ_DB_FAIL;
}

static int pg_step(void *conn, ez_db_result *out, char *err, size_t errlen)
{
    pg_conn *c = conn;
    if (!c->busy)
        return broken(c, err, errlen, "no statement is running");
    if (c->out.off < c->out.len) {
        int r = flush_out(c);
        if (r < 0)
            return broken(c, err, errlen, "can't send to the server");
        if (r > 0)
            return EZ_DB_WAIT;
    }
    for (;;) {
        char type;
        rd r;
        int m;
        while ((m = next_message(c, &type, &r)) > 0) {
            int h = handle(c, type, &r, out);
            if (h > 0)
                return finish(c, out, err, errlen);
            if (h < 0)
                return broken(c, err, errlen, NULL);
        }
        if (m < 0)
            return broken(c, err, errlen, "the server sent something that isn't Postgres protocol");
        ssize_t got = fill_in(c);
        if (got == -2)
            return EZ_DB_WAIT;
        if (got == 0)
            return broken(c, err, errlen, c->failed && c->err[0] ? c->err : "the server closed the connection");
        if (got < 0)
            return broken(c, err, errlen, "reading from the server failed");
    }
}

static int pg_fd(void *conn)
{
    return ((pg_conn *)conn)->fd;
}

static int pg_events(void *conn)
{
    pg_conn *c = conn;
    return EZ_IO_READ | c->want;
}

static bool pg_broken(void *conn)
{
    return ((pg_conn *)conn)->broken;
}

/* Asks the server to stop the running statement: a separate connection carrying the key the server
 * gave us at login, encrypted if this one is. */
static void pg_cancel(void *conn)
{
    pg_conn *c = conn;
    if (!c->addrlen || (!c->pid && !c->key))
        return;
    char err[128];
    const uint64_t deadline = now_ms() + 2000;
    pg_conn k = { .addr = c->addr, .addrlen = c->addrlen };
    k.fd = connect_addr((struct sockaddr *)&c->addr, c->addrlen, deadline, err, sizeof err);
    if (k.fd < 0)
        return;
    if (!c->tls || (start_tls(&k, &c->params, deadline, err, sizeof err) == 0 && k.tls)) {
        size_t at = pb_begin(&k.out, 0);
        pb_i32(&k.out, CANCEL_CODE);
        pb_i32(&k.out, c->pid);
        pb_i32(&k.out, c->key);
        pb_end(&k.out, at);
        if (send_all(&k, deadline, err, sizeof err) == 0) {
            /* The server closes the connection once it has read the request. */
            char type;
            rd r;
            (void)read_message(&k, deadline, &type, &r, err, sizeof err);
        }
    }
    if (k.tls)
        tls_ops->close(k.tls, false);
    close(k.fd);
    pb_free(&k.out);
    pb_free(&k.in);
}

/* Runs SQL with several statements, for migrations: the simple protocol, blocking. */
static int pg_script(void *conn, const char *sql, char *err, size_t errlen)
{
    pg_conn *c = conn;
    if (c->broken || c->busy) {
        snprintf(err, errlen, "the connection can't be used");
        return -1;
    }
    c->out.len = c->out.off = 0;
    size_t at = pb_begin(&c->out, 'Q');
    pb_str(&c->out, sql);
    pb_end(&c->out, at);
    if (send_all(c, 0, err, errlen) != 0) {
        c->broken = true;
        return -1;
    }
    bool failed = false;
    for (;;) {
        char type;
        rd r;
        if (read_message(c, 0, &type, &r, err, errlen) != 0) {
            c->broken = true;
            return -1;
        }
        if (type == 'Z')
            return failed ? -1 : 0;
        if (type == 'G') { /* COPY FROM STDIN: without an answer, the server would wait for ever */
            at = pb_begin(&c->out, 'f');
            pb_str(&c->out, "a script has no data to send");
            pb_end(&c->out, at);
            if (send_all(c, 0, err, errlen) != 0) {
                c->broken = true;
                return -1;
            }
        }
        if (type == 'E' && !failed) {
            bool fatal = false;
            error_text(&r, err, errlen, &fatal);
            failed = true;
            if (fatal) {
                c->broken = true;
                return -1;
            }
        }
    }
}

#define PG_DRIVER(open_fn, sandbox_fn)                                                             \
    {                                                                                              \
        .name = "postgres", .open = (open_fn), .close = pg_close, .start = pg_start,               \
        .step = pg_step, .fd = pg_fd, .events = pg_events, .cancel = pg_cancel,                    \
        .broken = pg_broken, .script = pg_script, .sandbox = (sandbox_fn)                          \
    }

static const ez_db_driver pg_driver = PG_DRIVER(pg_open, NULL);
static const ez_db_driver pg_driver_tls = PG_DRIVER(pg_open_tls, pg_sandbox_tls);

const ez_db_driver *ez_pg_driver(void)
{
    return &pg_driver;
}

const ez_db_driver *ez_pg_driver_with_tls(const ez_pg_tls_ops *ops)
{
    tls_ops = ops;
    return &pg_driver_tls;
}
