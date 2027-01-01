/* Tests for Postgres over TLS (the ez_pg_tls add-on) against a real PostgreSQL, which this starts for
 * itself: what each sslmode accepts and refuses, certificates that shouldn't be trusted, channel
 * binding, and then an app in inline and coroutine mode, sandboxed. In between goes a relay that
 * listens in, or plays the server with a certificate of its own, or answers wrongly. The certificates
 * are made fresh for each run.
 *
 *   ez_pg_tls_test path/to/postgresql/bin path/to/ez_pg_app */
#include "ez_internal.h"
#include "testlib.h"

#include "certlib.h"
#include "pg_server.h"

#include <ez/pg_tls.h>
#include <openssl/ssl.h>

#define MARKER "zebra crossing" /* in a query: must never be seen on the wire */

static const char *app_exe;
static ez_app app;

/* ---- Certificates ---- */

static char ca_file[128], other_ca_file[128], ed_ca_file[128];

static const char *in_dir(const char *name, const char *ext)
{
    static char path[4][128];
    static int turn;
    char *p = path[turn++ % 4];
    snprintf(p, sizeof path[0], "%s/%s%s", dir, name, ext);
    return p;
}

/* A file for the server: PostgreSQL wants its key to be its own, and nobody else's. */
static bool give(const char *path)
{
    return chmod(path, 0600) == 0 && (geteuid() != 0 || chown(path, pg_uid, pg_gid) == 0);
}

static bool make_server_cert(const char *name, const char *san, long days, X509 *ca, EVP_PKEY *ca_key,
                             const char *kind, const EVP_MD *md)
{
    EVP_PKEY *key = strcmp(kind, "RSA") == 0 ? EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048)
                                             : EVP_PKEY_Q_keygen(NULL, NULL, "EC", kind);
    X509 *x = key ? issue_cert(key, name, 7, san, days, ca, ca_key, md) : NULL;
    bool ok = x && write_pem(in_dir(name, ".pem"), x, NULL, NULL) && write_pem(in_dir(name, ".key"), NULL, NULL, key) &&
              give(in_dir(name, ".pem")) && give(in_dir(name, ".key"));
    X509_free(x);
    EVP_PKEY_free(key);
    return ok;
}

static bool make_certs(void)
{
    snprintf(ca_file, sizeof ca_file, "%s/ca.pem", dir);
    snprintf(other_ca_file, sizeof other_ca_file, "%s/other-ca.pem", dir);
    snprintf(ed_ca_file, sizeof ed_ca_file, "%s/ed-ca.pem", dir);
    EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256"), *ok = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256"),
             *ek = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
    X509 *ca = k ? issue_cert(k, "ezweb test CA", 1, NULL, 30, NULL, k, EVP_sha256()) : NULL;
    X509 *other = ok ? issue_cert(ok, "another CA", 1, NULL, 30, NULL, ok, EVP_sha256()) : NULL;
    X509 *ed = ek ? issue_cert(ek, "an Ed25519 CA", 1, NULL, 30, NULL, ek, NULL) : NULL;
    const char *here = "DNS:localhost,IP:127.0.0.1";
    bool made = ca && other && ed && write_pem(ca_file, ca, NULL, NULL) && write_pem(other_ca_file, other, NULL, NULL) &&
                write_pem(ed_ca_file, ed, NULL, NULL) &&
                make_server_cert("good", here, 30, ca, k, "P-256", EVP_sha256()) &&
                make_server_cert("sha384", here, 30, ca, k, "RSA", EVP_sha384()) &&
                make_server_cert("elsewhere", "DNS:db.example.com,IP:192.0.2.1", 30, ca, k, "P-256", EVP_sha256()) &&
                make_server_cert("over", here, -5, ca, k, "P-256", EVP_sha256()) &&
                make_server_cert("ed", here, 30, ed, ek, "P-256", NULL) &&
                make_server_cert("rogue", here, 30, other, ok, "P-256", EVP_sha256());
    X509_free(ca);
    X509_free(other);
    X509_free(ed);
    EVP_PKEY_free(k);
    EVP_PKEY_free(ok);
    EVP_PKEY_free(ek);
    return made;
}

/* Starts the server again with this certificate, or with TLS off. */
static bool serve(const char *cert)
{
    pg_stop_server();
    char c[160], k[160];
    snprintf(c, sizeof c, "ssl_cert_file=%s", in_dir(cert ? cert : "", ".pem"));
    snprintf(k, sizeof k, "ssl_key_file=%s", in_dir(cert ? cert : "", ".key"));
    const char *const on[] = { "-c", "ssl=on", "-c", c, "-c", k, NULL };
    return pg_start_server(cert ? on : NULL);
}

/* ---- Something in between ---- */

typedef enum relay_kind {
    RELAY_TAP,      /* passes everything on, and keeps what the client sent */
    RELAY_MITM,     /* plays the server to the client, and the client to the server */
    RELAY_STRIP,    /* the same, and takes channel binding out of what the server offers */
    RELAY_NO_TLS,   /* says the server has no TLS, then passes everything on */
    RELAY_ERROR,    /* answers the request for TLS with an error message */
    RELAY_INJECT,   /* agrees to TLS, with something unencrypted right behind */
    RELAY_HANG_UP,  /* closes the connection when asked for TLS */
    RELAY_SILENT,   /* says nothing at all */
    RELAY_STALL,    /* agrees to TLS, then says nothing */
} relay_kind;

static pid_t relay_pid = -1;
static int relay_port;

static int connect_to(int to)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons((uint16_t)to) };
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return connect(fd, (struct sockaddr *)&sa, sizeof sa) == 0 ? fd : -1;
}

typedef struct side {
    int fd;
    SSL *ssl;
} side;

/* >0 bytes, 0 when there's nothing for the other side just now, -1 at the end. */
static int side_read(side *s, char *buf, int n)
{
    if (!s->ssl) {
        ssize_t got = read(s->fd, buf, (size_t)n);
        return got > 0 ? (int)got : -1;
    }
    int got = SSL_read(s->ssl, buf, n);
    return got > 0 ? got : SSL_get_error(s->ssl, got) == SSL_ERROR_WANT_READ ? 0 : -1;
}

static bool side_write(side *s, const char *buf, int n)
{
    while (n > 0) {
        int put = s->ssl ? SSL_write(s->ssl, buf, n) : (int)write(s->fd, buf, (size_t)n);
        if (put <= 0)
            return false;
        buf += put;
        n -= put;
    }
    return true;
}

/* Passes bytes both ways until either side is done. */
static void pump(side *app_side, side *pg_side, FILE *tap, bool strip)
{
    char buf[16384];
    side *sides[2] = { app_side, pg_side };
    for (;;) {
        struct pollfd p[2] = { { .fd = app_side->fd, .events = POLLIN }, { .fd = pg_side->fd, .events = POLLIN } };
        bool waiting[2] = { app_side->ssl && SSL_pending(app_side->ssl), pg_side->ssl && SSL_pending(pg_side->ssl) };
        if (!waiting[0] && !waiting[1] && poll(p, 2, -1) < 0)
            return;
        for (int i = 0; i < 2; i++) {
            if (!waiting[i] && !p[i].revents)
                continue;
            int n = side_read(sides[i], buf, sizeof buf);
            if (n < 0)
                return;
            if (i == 0 && tap && n > 0) {
                fwrite(buf, 1, (size_t)n, tap);
                fflush(tap);
            }
            static const char plus[] = "SCRAM-SHA-256-PLUS";
            char *at = i == 1 && strip && n > 9 && buf[0] == 'R' ? memmem(buf, (size_t)n, plus, sizeof plus) : NULL;
            if (at) { /* 'R', a length, 10, then the names one after another */
                memmove(at, at + sizeof plus, (size_t)(buf + n - at) - sizeof plus);
                n -= (int)sizeof plus;
                buf[4] = (char)(buf[4] - (char)sizeof plus);
                strip = false;
            }
            if (!side_write(sides[1 - i], buf, n))
                return;
        }
    }
}

static void relay_one(relay_kind kind, int fd, const char *tap_path)
{
    static const char ask[8] = { 0, 0, 0, 8, 4, (char)0xd2, 0x16, 0x2f };
    char got[8];
    side app_side = { fd, NULL }, pg_side = { -1, NULL };
    if (kind == RELAY_TAP) {
        pg_side.fd = connect_to(pg_port);
        FILE *tap = fopen(tap_path, "w");
        if (pg_side.fd >= 0 && tap)
            pump(&app_side, &pg_side, tap, false);
        return;
    }
    if (recv(fd, got, 8, MSG_WAITALL) != 8 || memcmp(got, ask, 8) != 0)
        return;
    switch (kind) {
    case RELAY_NO_TLS:
        pg_side.fd = connect_to(pg_port);
        if (pg_side.fd >= 0 && write(fd, "N", 1) == 1)
            pump(&app_side, &pg_side, NULL, false);
        return;
    case RELAY_ERROR: (void)!write(fd, "E\0\0\0\x1eSFATAL\0C28000\0Mcall 555-0100\0", 34); return;
    case RELAY_INJECT:
        /* As if the server had let us in and answered: a client that reads on regardless believes it. */
        (void)!write(fd, "SR\0\0\0\x08\0\0\0\0Z\0\0\0\x05I", 16);
        break;
    case RELAY_SILENT: break;
    case RELAY_STALL: (void)!write(fd, "S", 1); break;
    case RELAY_MITM:
    case RELAY_STRIP: {
        SSL_CTX *sc = SSL_CTX_new(TLS_server_method()), *cc = SSL_CTX_new(TLS_client_method());
        SSL_CTX_use_certificate_file(sc, in_dir("rogue", ".pem"), SSL_FILETYPE_PEM);
        SSL_CTX_use_PrivateKey_file(sc, in_dir("rogue", ".key"), SSL_FILETYPE_PEM);
        SSL_CTX_clear_mode(sc, SSL_MODE_AUTO_RETRY);
        SSL_CTX_clear_mode(cc, SSL_MODE_AUTO_RETRY);
        pg_side.fd = connect_to(pg_port);
        app_side.ssl = SSL_new(sc);
        pg_side.ssl = SSL_new(cc);
        SSL_set_fd(app_side.ssl, fd);
        SSL_set_fd(pg_side.ssl, pg_side.fd);
        if (write(pg_side.fd, ask, 8) == 8 && read(pg_side.fd, got, 1) == 1 && got[0] == 'S' &&
            SSL_connect(pg_side.ssl) == 1 && write(fd, "S", 1) == 1 && SSL_accept(app_side.ssl) == 1)
            pump(&app_side, &pg_side, NULL, kind == RELAY_STRIP);
        return;
    }
    default: return;
    }
    while (read(fd, got, sizeof got) > 0) { /* until the client gives up */
    }
}

static void stop_relay(void)
{
    if (relay_pid > 0) {
        kill(-relay_pid, SIGKILL);
        waitpid(relay_pid, NULL, 0);
        relay_pid = -1;
    }
}

static bool start_relay(relay_kind kind)
{
    stop_relay();
    for (int i = 0; i < 16; i++) {
        char n[8];
        snprintf(n, sizeof n, "%d", i);
        unlink(in_dir("tap", n));
    }
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_in sa = { .sin_family = AF_INET };
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t sl = sizeof sa;
    if (fd < 0 || bind(fd, (struct sockaddr *)&sa, sizeof sa) != 0 || listen(fd, 16) != 0 ||
        getsockname(fd, (struct sockaddr *)&sa, &sl) != 0)
        return false;
    relay_port = ntohs(sa.sin_port);
    relay_pid = fork();
    if (relay_pid == 0) {
        setpgid(0, 0);
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        signal(SIGCHLD, SIG_IGN);
        for (int i = 0;; i++) {
            int c = accept(fd, NULL, NULL);
            char n[16];
            snprintf(n, sizeof n, "%d", i);
            if (c >= 0 && fork() == 0) {
                prctl(PR_SET_PDEATHSIG, SIGKILL);
                relay_one(kind, c, in_dir("tap", n));
                _exit(0);
            }
            close(c);
        }
    }
    setpgid(relay_pid, relay_pid);
    close(fd);
    return relay_pid > 0;
}

/* How many of the connections the relay took carried these bytes from the client. */
static int tapped(const void *what, size_t len, int *conns)
{
    int found = 0;
    *conns = 0;
    for (int i = 0; i < 16; i++) {
        char n[8], *buf = malloc(1 << 20);
        snprintf(n, sizeof n, "%d", i);
        FILE *f = fopen(in_dir("tap", n), "r");
        size_t got = f ? fread(buf, 1, 1 << 20, f) : 0;
        *conns += got > 0;
        found += got > 0 && memmem(buf, got, what, len) != NULL;
        if (f)
            fclose(f);
        free(buf);
    }
    return found;
}

/* ---- Checks ---- */

static char conninfo[1024];

static ez_db *db_at(const ez_db_driver *drv, int at_port, const char *extra)
{
    snprintf(conninfo, sizeof conninfo, "port=%d dbname=postgres connect_timeout=5 %s", at_port, extra);
    return ez_db_add(&app, drv, conninfo, 1);
}

/* 1 when a connection made with this is encrypted, 0 when it isn't, -1 when there's none. */
static int encrypted_at(int at_port, const char *extra)
{
    ez_db *d = db_at(ez_pg_tls_driver(), at_port, extra);
    ez_rows *rows = ez_db_query(NULL, d, "SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()", NULL, 0);
    int v = rows ? (int)ez_rows_int(rows, 0, 0) : -1;
    ez_rows_free(rows);
    return v;
}

static int encrypted(const char *extra)
{
    return encrypted_at(pg_port, extra);
}

static bool refused_at(int at_port, const char *extra, const char *why)
{
    bool in = encrypted_at(at_port, extra) >= 0;
    bool ok = !in && strstr(ez_db_error(NULL), why);
    if (!ok)
        fprintf(stderr, "  %s: wanted \"%s\", got: %s\n", extra, why, in ? "a connection" : ez_db_error(NULL));
    return ok;
}

static bool refused(const char *extra, const char *why)
{
    return refused_at(pg_port, extra, why);
}

static bool runs(ez_db *d, const char *sql)
{
    ez_rows *rows = ez_db_query(NULL, d, sql, NULL, 0);
    if (!rows)
        fprintf(stderr, "  %s: %s\n", sql, ez_db_error(NULL));
    ez_rows_free(rows);
    return rows != NULL;
}

/* conninfo for localhost as ez_scram, with the right password and more. */
static const char *scram(const char *more)
{
    static char s[2][512];
    static int turn;
    char *p = s[turn++ % 2];
    snprintf(p, sizeof s[0], "host=localhost user=ez_scram password=s3cret %s", more);
    return p;
}

/* With the test's CA to trust. */
static const char *trusting(const char *ca, const char *more)
{
    static char s[2][384];
    static int turn;
    char *p = s[turn++ % 2];
    snprintf(p, sizeof s[0], "sslrootcert=%s %s", ca, more);
    return p;
}

static void test_users(void)
{
    char where[128];
    snprintf(where, sizeof where, "host=%s user=ezadmin", dir);
    /* The same driver through the Unix socket: not encrypted, whatever's asked for. */
    CHECK(encrypted(where) == 0);
    ez_db *d = db_at(ez_pg_tls_driver(), pg_port, where);
    CHECK(runs(d, "CREATE ROLE ez_scram LOGIN PASSWORD 's3cret'") && runs(d, "CREATE ROLE ez_plain LOGIN PASSWORD 's3cret'"));
    CHECK(runs(d, "SET password_encryption = 'md5'") && runs(d, "CREATE ROLE ez_md5 LOGIN PASSWORD 's3cret'"));
    CHECK(runs(d, "CREATE ROLE ez_trust LOGIN"));
}

/* ---- What each mode takes ---- */

static void test_modes(void)
{
    /* Nothing said: encrypted, and the certificate has to be right. */
    CHECK(encrypted(scram(trusting(ca_file, ""))) == 1);
    CHECK(refused(scram(""), "isn't trusted: unable to get local issuer certificate"));
    CHECK(refused(scram(trusting(other_ca_file, "")), "isn't trusted"));
    CHECK(encrypted(scram(trusting(ca_file, "sslmode=verify-full"))) == 1);
    CHECK(encrypted(scram(trusting(ca_file, "sslmode=verify-ca"))) == 1);
    CHECK(refused(scram("sslmode=verify-ca"), "needs sslrootcert="));
    CHECK(encrypted(scram("sslmode=require")) == 1);
    CHECK(encrypted(scram(trusting(ca_file, "sslmode=require"))) == 1);
    CHECK(refused(scram(trusting(other_ca_file, "sslmode=require")), "isn't trusted"));
    CHECK(encrypted(scram("sslmode=prefer")) == 1 && encrypted(scram("sslmode=allow")) == 1);
    CHECK(refused(scram("sslmode=disable"), "no encryption")); /* this user may only come over TLS */
    CHECK(encrypted("host=localhost user=ezadmin sslmode=disable") == 0);
    CHECK(refused(scram("sslrootcert=/nowhere/ca.pem"), "can't read the CA certificates in /nowhere/ca.pem"));
    /* An address instead of a name has to be in the certificate as well. */
    char by_ip[512];
    snprintf(by_ip, sizeof by_ip, "host=127.0.0.1 user=ez_scram password=s3cret sslrootcert=%s", ca_file);
    CHECK(encrypted(by_ip) == 1);
    /* TLS 1.3, and the other logins go through it. */
    ez_db *d = db_at(ez_pg_tls_driver(), pg_port, scram(trusting(ca_file, "")));
    ez_rows *rows = ez_db_query(NULL, d, "SELECT version FROM pg_stat_ssl WHERE pid = pg_backend_pid()", NULL, 0);
    CHECK(rows && strcmp(ez_rows_text(rows, 0, 0).ptr, "TLSv1.3") == 0);
    ez_rows_free(rows);
    CHECK(encrypted("host=localhost user=ez_md5 password=s3cret sslmode=require") == 1);
    CHECK(encrypted("host=localhost user=ez_plain password=s3cret sslmode=require") == 1);
    CHECK(refused("host=localhost user=ez_scram password=nope sslmode=require", "password authentication failed"));
    /* An address, as hosted databases give them. */
    static const char *const asks[] = { "sslmode=require&channel_binding=require", "sslmode=require", "ssl=true" };
    for (int i = 0; i < 3; i++) {
        char url[512];
        snprintf(url, sizeof url, "postgresql://ez_scram:s3cret@localhost:%d/postgres?%s", pg_port, asks[i]);
        CHECK(runs(ez_db_add(&app, ez_pg_tls_driver(), url, 1), "SELECT 1"));
        snprintf(url, sizeof url, "postgresql://ez_scram:s3cret@localhost:%d/postgres?sslrootcert=%s", pg_port,
                 i ? ca_file : other_ca_file);
        d = ez_db_add(&app, ez_pg_tls_driver(), url, 1);
        rows = ez_db_query(NULL, d, "SELECT 1", NULL, 0);
        CHECK(i ? rows != NULL : !rows && strstr(ez_db_error(NULL), "isn't trusted"));
        ez_rows_free(rows);
    }
    /* From the environment, where conninfo doesn't say. */
    setenv("PGSSLROOTCERT", ca_file, 1);
    CHECK(encrypted(scram("")) == 1);
    setenv("PGSSLMODE", "disable", 1);
    CHECK(refused(scram(""), "no encryption"));
    CHECK(encrypted(scram("sslmode=verify-full")) == 1);
    unsetenv("PGSSLMODE");
    unsetenv("PGSSLROOTCERT");
}

/* The CAs the machine trusts, which SSL_CERT_FILE can stand in for. */
static void test_system_cas(void)
{
    CHECK(refused(scram("sslrootcert=system"), "isn't trusted"));
    CHECK(refused(scram("sslrootcert=system sslmode=verify-ca"), "sslrootcert=system needs sslmode=verify-full"));
    CHECK(refused(scram("sslrootcert=system sslmode=require"), "sslrootcert=system needs sslmode=verify-full"));
    setenv("SSL_CERT_FILE", ca_file, 1);
    CHECK(encrypted(scram("sslrootcert=system")) == 1 && encrypted(scram("")) == 1);
    unsetenv("SSL_CERT_FILE");
}

/* ez_pg_driver() on its own doesn't connect without what was asked for. */
static void test_plain_driver(void)
{
    static const char *const asks[] = { "sslmode=require", "sslmode=verify-full", "channel_binding=require",
                                        "sslrootcert=/etc/ca.pem" };
    for (int i = 0; i < 4; i++) {
        char extra[128];
        snprintf(extra, sizeof extra, "host=localhost user=ezadmin %s", asks[i]);
        ez_db *d = db_at(ez_pg_driver(), pg_port, extra);
        CHECK(ez_db_query(NULL, d, "SELECT 1", NULL, 0) == NULL && strstr(ez_db_error(NULL), "ez_pg_tls_driver()"));
    }
    CHECK(runs(db_at(ez_pg_driver(), pg_port, "host=localhost user=ezadmin sslmode=prefer"), "SELECT 1"));
}

static void test_wrong_certificates(void)
{
    CHECK(serve("elsewhere"));
    CHECK(refused(scram(trusting(ca_file, "")), "isn't trusted: hostname mismatch"));
    char by_ip[512];
    snprintf(by_ip, sizeof by_ip, "host=127.0.0.1 user=ez_scram password=s3cret sslrootcert=%s", ca_file);
    CHECK(refused(by_ip, "isn't trusted: IP address mismatch"));
    CHECK(encrypted(scram(trusting(ca_file, "sslmode=verify-ca"))) == 1);
    CHECK(serve("over"));
    CHECK(refused(scram(trusting(ca_file, "")), "isn't trusted: certificate has expired"));
    CHECK(encrypted(scram("sslmode=require")) == 1);
}

static void test_no_tls(void)
{
    CHECK(serve(NULL));
    CHECK(refused(scram(trusting(ca_file, "")), "doesn't offer TLS"));
    CHECK(refused(scram("sslmode=require"), "doesn't offer TLS"));
    CHECK(encrypted("host=localhost user=ezadmin sslmode=prefer") == 0);
    CHECK(refused("host=localhost user=ezadmin sslmode=prefer channel_binding=require", "channel_binding=require"));
}

/* ---- Channel binding ---- */

static void test_channel_binding(void)
{
    /* The hash is the one the certificate's signature uses. */
    static const char *const certs[] = { "sha384", "good" };
    for (int i = 0; i < 2; i++) {
        CHECK(serve(certs[i]));
        CHECK(encrypted(scram("sslmode=require channel_binding=require")) == 1);
        CHECK(encrypted(scram("sslmode=require channel_binding=disable")) == 1);
    }
    /* Only a scram-sha-256 login can be bound; the password isn't sent for the others. */
    CHECK(refused("host=localhost user=ez_plain password=s3cret sslmode=require channel_binding=require",
                  "wants the password without channel binding"));
    CHECK(refused("host=localhost user=ez_md5 password=s3cret sslmode=require channel_binding=require",
                  "wants the password without channel binding"));
    CHECK(refused("host=localhost user=ez_trust sslmode=require channel_binding=require",
                  "let us in without channel binding"));
    /* A certificate with no hash to use: still a login, unless binding was asked for. */
    CHECK(serve("ed"));
    CHECK(encrypted(scram(trusting(ed_ca_file, ""))) == 1);
    CHECK(refused(scram("sslmode=require channel_binding=require"), "can't be used for channel binding"));
    CHECK(serve("good"));
}

/* ---- Someone in between ---- */

static void test_in_the_middle(void)
{
    CHECK(start_relay(RELAY_MITM));
    /* Encrypted, to the wrong one: without binding there's no telling. */
    CHECK(encrypted_at(relay_port, scram("sslmode=require channel_binding=disable")) == 1);
    /* With it, the server is told whose certificate we saw. */
    CHECK(refused_at(relay_port, scram("sslmode=require"), "channel binding"));
    CHECK(refused_at(relay_port, scram("sslmode=prefer"), "channel binding"));
    CHECK(refused_at(relay_port, scram(trusting(ca_file, "channel_binding=disable")), "isn't trusted"));
    /* Taking the offer away is noticed too. */
    CHECK(start_relay(RELAY_STRIP));
    CHECK(encrypted_at(relay_port, scram("sslmode=require channel_binding=disable")) == 1);
    CHECK(refused_at(relay_port, scram("sslmode=require"), "channel binding"));
    CHECK(refused_at(relay_port, scram("sslmode=require channel_binding=require"), "doesn't offer channel binding"));

    CHECK(start_relay(RELAY_NO_TLS));
    CHECK(refused_at(relay_port, scram("sslmode=require"), "doesn't offer TLS"));
    CHECK(refused_at(relay_port, scram(trusting(ca_file, "")), "doesn't offer TLS"));
    CHECK(encrypted_at(relay_port, "host=localhost user=ezadmin sslmode=prefer") == 0);
    stop_relay();
}

static void test_wrong_answers(void)
{
    /* What comes before TLS is anyone's word: an error isn't passed on, and nothing that was sent
     * ahead is taken for the server's. */
    CHECK(start_relay(RELAY_ERROR));
    CHECK(refused_at(relay_port, scram("sslmode=require"), "didn't understand being asked for TLS"));
    CHECK(!strstr(ez_db_error(NULL), "555-0100"));
    CHECK(start_relay(RELAY_INJECT));
    CHECK(refused_at(relay_port, scram("sslmode=require"), "TLS with the server failed"));
    CHECK(start_relay(RELAY_HANG_UP));
    CHECK(refused_at(relay_port, scram("sslmode=require"), "closed the connection when asked for TLS"));
    const relay_kind quiet[] = { RELAY_SILENT, RELAY_STALL };
    for (int i = 0; i < 2; i++) {
        CHECK(start_relay(quiet[i]));
        uint64_t t0 = now_ms();
        CHECK(refused_at(relay_port, scram("sslmode=require connect_timeout=1"), "timed out"));
        CHECK(now_ms() - t0 >= 900 && now_ms() - t0 < 4000);
    }
    stop_relay();
}

/* Listening in: the password, the queries and a cancelled query's key all stay private. */
static void test_listening_in(void)
{
    static const char cancel_code[] = { 0x04, (char)0xd2, 0x16, 0x2e };
    for (int tls = 0; tls < 2; tls++) {
        CHECK(start_relay(RELAY_TAP));
        ez_db *d = db_at(ez_pg_tls_driver(), relay_port,
                         tls ? scram(trusting(ca_file, "")) : "host=localhost user=ezadmin sslmode=disable");
        ez_db_set_timeout(d, 300);
        CHECK(runs(d, "SELECT '" MARKER "'"));
        ez_rows *rows = ez_db_query(NULL, d, "SELECT pg_sleep(60), '" MARKER "'", NULL, 0);
        CHECK(!rows && strstr(ez_db_error(NULL), "longer than 300 ms"));
        ez_rows_free(rows);
        /* The server was told, and stopped. */
        ez_db *look = db_at(ez_pg_tls_driver(), pg_port, "host=localhost user=ezadmin sslmode=disable");
        int left = -1;
        for (int i = 0; i < 100 && left != 0; i++) {
            rows = ez_db_query(NULL, look, "SELECT count(*) FROM pg_stat_activity WHERE state = 'active' "
                                           "AND query LIKE 'SELECT pg_sleep(60)%'", NULL, 0);
            left = rows ? (int)ez_rows_int(rows, 0, 0) : -1;
            ez_rows_free(rows);
            if (left)
                sleep_ms(50);
        }
        CHECK(left == 0);
        int conns;
        CHECK(tapped(MARKER, strlen(MARKER), &conns) == (tls ? 0 : 1) && conns == 2);
        CHECK(tapped(cancel_code, sizeof cancel_code, &conns) == (tls ? 0 : 1));
        CHECK(tapped(tls ? "ez_scram" : "ezadmin", 7, &conns) == (tls ? 0 : 1));
    }
    stop_relay();
}

/* ---- Everything else, over TLS ---- */

static void test_queries(void)
{
    ez_db *d = db_at(ez_pg_tls_driver(), pg_port, scram(trusting(ca_file, "")));
    ez_rows *rows = ez_db_query(NULL, d, "SELECT g, 'row ' || g FROM generate_series(1, 20000) g", NULL, 0);
    long long sum = 0;
    for (size_t i = 0; rows && i < ez_rows_count(rows); i++)
        sum += ez_rows_int(rows, i, 0);
    CHECK(rows && ez_rows_count(rows) == 20000 && sum == 200010000LL);
    ez_rows_free(rows);
    /* More than a socket holds, and than a TLS record does, both ways. */
    char *big = malloc(3000001);
    for (int i = 0; i < 3000000; i++)
        big[i] = (char)('a' + (i * 7 + i / 16384) % 26);
    big[3000000] = '\0';
    ez_db_value v = ez_db_text(big);
    for (int i = 0; i < 3; i++) {
        rows = ez_db_query(NULL, d, "SELECT $1::text", &v, 1);
        CHECK(rows && ez_rows_text(rows, 0, 0).len == 3000000 && memcmp(ez_rows_text(rows, 0, 0).ptr, big, 3000000) == 0);
        ez_rows_free(rows);
    }
    free(big);
    CHECK(ez_db_query(NULL, d, "SELECT * FROM nowhere", NULL, 0) == NULL && strstr(ez_db_error(NULL), "(42P01)"));
    CHECK(runs(d, "SELECT 1"));
    /* The server ends the connection, then restarts: an error each time, then a new one. */
    CHECK(ez_db_query(NULL, d, "SELECT pg_terminate_backend(pg_backend_pid())", NULL, 0) == NULL);
    CHECK(strstr(ez_db_error(NULL), "terminating connection") != NULL);
    CHECK(runs(d, "SELECT 1"));
    CHECK(serve("good"));
    CHECK(ez_db_query(NULL, d, "SELECT 1", NULL, 0) == NULL);
    CHECK(runs(d, "SELECT 1"));

    char path[160];
    CHECK(mkdir(in_dir("migrations", ""), 0700) == 0);
    snprintf(path, sizeof path, "%s/migrations/001_notes.sql", dir);
    FILE *f = fopen(path, "w");
    CHECK(f && fputs("CREATE TABLE notes (body text);\nGRANT ALL ON notes TO ez_scram;\n"
                     "INSERT INTO notes VALUES ('one');\n", f) >= 0 && fclose(f) == 0);
    char where[256];
    snprintf(where, sizeof where, "host=localhost user=ezadmin sslrootcert=%s", ca_file);
    CHECK(ez_db_migrate(db_at(ez_pg_tls_driver(), pg_port, where), in_dir("migrations", "")) == 0);
    CHECK(runs(d, "SELECT 1 FROM notes"));
}

/* ---- Through a server ---- */

static bool start_app(int at_port, const char *mode, const char *extra)
{
    port = pick_port();
    char port_s[16];
    snprintf(port_s, sizeof port_s, "%u", port);
    snprintf(conninfo, sizeof conninfo, "port=%d dbname=postgres %s", at_port, extra);
    setenv("PG_CONNINFO", conninfo, 1);
    setenv("PG_MODE", mode, 1);
    setenv("PG_REAL", "1", 1);
    setenv("PG_TLS", "1", 1); /* and sandboxed: the CA's file is outside what a worker may read */
    char *const args[] = { (char *)app_exe, (char *)"--bind", (char *)"127.0.0.1", (char *)"--port", port_s,
                           (char *)"--workers", (char *)"1", NULL };
    return start_server_args(args, "pg-tls-server.log");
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

/* While one request waits, the worker answers another. */
static void check_waits_alone(const char *path, int status, const char *want)
{
    client a;
    resp r;
    CHECK(send_get(&a, path));
    sleep_ms(50);
    uint64_t t0 = now_ms();
    CHECK(page_has("/fast", 200, "fast"));
    CHECK(now_ms() - t0 < 500);
    CHECK(client_read(&a, &r, false) && r.status == status && (!want || body_has(&r, want)));
    resp_free(&r);
    client_close(&a);
}

static void test_server(void)
{
    static const char *const modes[] = { "inline", "coroutine" };
    for (int i = 0; i < 2; i++) {
        CHECK(start_app(pg_port, modes[i], scram(trusting(ca_file, ""))));
        CHECK(page_has("/echo?v=%3Ctag%3E", 200, "echo &lt;tag&gt; 42"));
        CHECK(page_has("/lost-tx", 200, "0 1 -1 -1 -1, 0 1 0"));
        check_waits_alone("/cb-sleep?ms=1000", 200, "cb slept");
        if (i == 1)
            check_waits_alone("/sleep?ms=1000", 200, "slept");
        CHECK(stop_server(5000) == 0);
    }
    /* A server that stalls part way into TLS holds up only the request that wants it. */
    CHECK(start_relay(RELAY_STALL));
    CHECK(start_app(relay_port, "coroutine", scram("sslmode=require connect_timeout=1")));
    check_waits_alone("/echo?v=hi", 500, NULL);
    CHECK(stop_server(5000) == 0);
    stop_relay();
}

#define RUN_TEST(fn)           \
    do {                       \
        RUN(fn);               \
        ez_db_free_all(&app);  \
    } while (0)

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: %s path/to/postgresql/bin path/to/ez_pg_app\n", argv[0]);
        return 2;
    }
    app_exe = argv[2];
    signal(SIGPIPE, SIG_IGN);
    static const char *const env[] = { "PGUSER", "PGPASSWORD", "PGSSLMODE", "PGSSLROOTCERT", "PGCHANNELBINDING",
                                       "SSL_CERT_FILE", "SSL_CERT_DIR" };
    for (size_t i = 0; i < sizeof env / sizeof env[0]; i++)
        unsetenv(env[i]);
    if (!pg_make_cluster(argv[1], "local all all trust\n"
                                  "hostssl all ez_scram 127.0.0.1/32 scram-sha-256\n"
                                  "hostssl all ez_md5 127.0.0.1/32 md5\n"
                                  "hostssl all ez_plain 127.0.0.1/32 password\n"
                                  "host all ez_trust 127.0.0.1/32 trust\n"
                                  "host all ezadmin 127.0.0.1/32 trust\n") ||
        !make_certs() || !serve("good")) {
        fprintf(stderr, "can't start PostgreSQL from %s with TLS\n", argv[1]);
        pg_stop_server();
        remove_tree(dir);
        return 1;
    }

    RUN_TEST(test_users);
    RUN_TEST(test_modes);
    RUN_TEST(test_system_cas);
    RUN_TEST(test_plain_driver);
    RUN_TEST(test_wrong_certificates);
    RUN_TEST(test_no_tls);
    RUN_TEST(test_channel_binding);
    RUN_TEST(test_in_the_middle);
    RUN_TEST(test_wrong_answers);
    RUN_TEST(test_listening_in);
    RUN_TEST(test_queries);
    RUN_TEST(test_server);

    stop_relay();
    pg_stop_server();
    remove_tree(dir);
    printf("%d checks, %d failed\n", checks, failures);
    return failures ? 1 : 0;
}
