/* HTTPS against a real server (tls_app.c): TLS 1.2 and 1.3 with ECDSA and RSA keys, both cipher
 * orders, ALPN, keep-alive and pipelining, big bodies and files, WebSockets, plain HTTP on the
 * HTTPS port, the redirect listener and ACME challenges, session tickets across workers, reloading
 * the certificate, the private key staying out of the workers, and the key process dying. The
 * certificates are made fresh for each run, under a CA of the test's own.
 *
 * Usage: ez_tls_test path/to/ez_tls_app */
#include "testlib.h"

#include "certlib.h"

#include <ftw.h>
#include <pwd.h>
#include <sys/prctl.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

#define LOG "tls-server.log"

static const char *app_exe;
static unsigned short https_port, redirect_port;

static char dir[64];
static struct {
    char ca[128], ec[128], ec_key[128], rsa[128], rsa_key[128], ec2[128], ec2_key[128], both[128];
    char weak[128], weak_key[128], live[128], live_key[128], archive[128], garbage[128], www[128], acme[128];
    char priv[128], priv_cert[128], priv_key[128];
} P;

/* What must never turn up in a worker's memory: the ECDSA key's secret number, and a line of its
 * PEM file. */
static unsigned char ec_secret[32];
static char ec_pem_line[80];

/* ---- Certificates ---- */

static EVP_PKEY *ca_key;
static X509 *ca_cert;

/* A certificate for key: the CA's own (self-signed) when ca, else one for localhost from the CA. */
static X509 *make_cert(EVP_PKEY *key, const char *cn, long serial, bool ca)
{
    return ca ? issue_cert(key, cn, serial, NULL, 30, NULL, key, EVP_sha256())
              : issue_cert(key, cn, serial, "DNS:localhost", 30, ca_cert, ca_key, EVP_sha256());
}

/* A leaf certificate and key from the CA, as a chain file (leaf, then CA) and a key file. */
static EVP_PKEY *make_leaf(const char *chain, const char *keyfile, EVP_PKEY *key, long serial)
{
    X509 *x = key ? make_cert(key, "localhost", serial, false) : NULL;
    bool ok = x && write_pem(chain, x, ca_cert, NULL) && write_pem(keyfile, NULL, NULL, key);
    X509_free(x);
    if (!ok) {
        EVP_PKEY_free(key);
        return NULL;
    }
    return key;
}

static bool copy_file(const char *from, const char *to)
{
    char tmp[160];
    snprintf(tmp, sizeof tmp, "%s.new", to);
    FILE *in = fopen(from, "rb"), *out = fopen(tmp, "wb");
    bool ok = in && out;
    char buf[8192];
    size_t n;
    while (ok && (n = fread(buf, 1, sizeof buf, in)) > 0)
        ok = fwrite(buf, 1, n, out) == n;
    if (in)
        fclose(in);
    if (out && fclose(out) != 0)
        ok = false;
    return ok && rename(tmp, to) == 0; /* in one step, as certbot does */
}

static bool write_file(const char *path, const void *data, size_t len)
{
    FILE *f = fopen(path, "wb");
    if (!f)
        return false;
    bool ok = fwrite(data, 1, len, f) == len;
    return fclose(f) == 0 && ok;
}

static unsigned char *pattern(size_t n, unsigned seed)
{
    unsigned char *p = malloc(n);
    for (size_t i = 0; p && i < n; i++)
        p[i] = (unsigned char)((i * 131u + (i >> 9) + seed) & 0xff);
    return p;
}

static bool make_files(void)
{
    snprintf(dir, sizeof dir, "/tmp/ez-tls-XXXXXX");
    if (!mkdtemp(dir))
        return false;
    struct {
        char *dst;
        const char *name;
    } names[] = {
        { P.ca, "ca.pem" },       { P.ec, "ec.pem" },         { P.ec_key, "ec.key" },
        { P.rsa, "rsa.pem" },     { P.rsa_key, "rsa.key" },   { P.ec2, "ec2.pem" },
        { P.ec2_key, "ec2.key" }, { P.both, "both.pem" },     { P.weak, "weak.pem" },
        { P.weak_key, "weak.key" }, { P.www, "www" },         { P.acme, "acme" },
        { P.live, "le/live/site/fullchain.pem" },   { P.live_key, "le/live/site/privkey.pem" },
        { P.archive, "le/archive/site" },           { P.garbage, "garbage.pem" },
        { P.priv, "private" }, { P.priv_cert, "private/cert.pem" }, { P.priv_key, "private/key.pem" },
    };
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++)
        snprintf(names[i].dst, sizeof P.ca, "%s/%s", dir, names[i].name);

    ca_key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    ca_cert = ca_key ? make_cert(ca_key, "ezweb test CA", 1, true) : NULL;
    if (!ca_cert || !write_pem(P.ca, ca_cert, NULL, NULL))
        return false;

    EVP_PKEY *ec = make_leaf(P.ec, P.ec_key, EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256"), 10);
    EVP_PKEY *rsa = make_leaf(P.rsa, P.rsa_key, EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048), 20);
    EVP_PKEY *ec2 = make_leaf(P.ec2, P.ec2_key, EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-384"), 30);
    EVP_PKEY *weak = make_leaf(P.weak, P.weak_key, EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)1024), 40);
    bool ok = ec && rsa && ec2 && weak;

    /* The certificate chain and the key in one file, as some setups have it. */
    X509 *leaf = ok ? make_cert(ec, "localhost", 10, false) : NULL;
    ok = ok && leaf && write_pem(P.both, leaf, ca_cert, ec);
    X509_free(leaf);

    BIGNUM *d = NULL;
    ok = ok && EVP_PKEY_get_bn_param(ec, OSSL_PKEY_PARAM_PRIV_KEY, &d) && BN_bn2binpad(d, ec_secret, 32) == 32;
    BN_clear_free(d);
    BIO *m = ok ? BIO_new(BIO_s_mem()) : NULL;
    if (m && PEM_write_bio_PrivateKey(m, ec, NULL, NULL, 0, NULL, NULL)) {
        char *data;
        long n = BIO_get_mem_data(m, &data);
        char *l1 = memchr(data, '\n', (size_t)n);
        char *l2 = l1 ? memchr(l1 + 1, '\n', (size_t)(data + n - l1 - 1)) : NULL;
        char *end = l2 ? memchr(l2 + 1, '\n', (size_t)(data + n - l2 - 1)) : NULL;
        if (end && end - l2 - 1 < (long)sizeof ec_pem_line)
            memcpy(ec_pem_line, l2 + 1, (size_t)(end - l2 - 1));
    }
    BIO_free(m);
    ok = ok && strlen(ec_pem_line) >= 40;

    EVP_PKEY_free(ec);
    EVP_PKEY_free(rsa);
    EVP_PKEY_free(ec2);
    EVP_PKEY_free(weak);

    char path[192];
    unsigned char *big = pattern(3u << 20, 7);
    snprintf(path, sizeof path, "%s/big.bin", P.www);
    ok = ok && big && mkdir(P.www, 0755) == 0 && write_file(path, big, 3u << 20);
    free(big);
    snprintf(path, sizeof path, "%s/.well-known", P.acme);
    ok = ok && mkdir(P.acme, 0755) == 0 && mkdir(path, 0755) == 0;
    snprintf(path, sizeof path, "%s/.well-known/acme-challenge", P.acme);
    ok = ok && mkdir(path, 0755) == 0;
    snprintf(path, sizeof path, "%s/.well-known/acme-challenge/tok_EN-1", P.acme);
    ok = ok && write_file(path, "tok_EN-1.thumbprint", 19);

    /* certbot's layout: live/site/ holds links into archive/site/. */
    const char *le[] = { "le", "le/live", "le/live/site", "le/archive", "le/archive/site" };
    for (size_t i = 0; ok && i < sizeof le / sizeof le[0]; i++) {
        snprintf(path, sizeof path, "%s/%s", dir, le[i]);
        ok = mkdir(path, 0700) == 0;
    }
    return ok && write_file(P.garbage, "not a certificate\n", 18);
}

/* Renews as certbot does: the new files go into archive/ as fullchainN.pem and privkeyN.pem,
 * then the links in live/ are pointed at them. */
static bool renew(int n, const char *chain, const char *key)
{
    const char *src[2] = { chain, key }, *name[2] = { "fullchain", "privkey" }, *link[2] = { P.live, P.live_key };
    for (int i = 0; i < 2; i++) {
        char arch[192], target[64], tmp[192];
        snprintf(arch, sizeof arch, "%s/%s%d.pem", P.archive, name[i], n);
        snprintf(target, sizeof target, "../../archive/site/%s%d.pem", name[i], n);
        snprintf(tmp, sizeof tmp, "%s.new", link[i]);
        unlink(tmp);
        if (!copy_file(src[i], arch) || symlink(target, tmp) != 0 || rename(tmp, link[i]) != 0)
            return false;
    }
    return true;
}

static int remove_one(const char *path, const struct stat *st, int flag, struct FTW *ftw)
{
    (void)st;
    (void)flag;
    (void)ftw;
    remove(path);
    return 0;
}

/* ---- The server ---- */

static bool log_has(const char *text)
{
    FILE *f = fopen(LOG, "r");
    if (!f)
        return false;
    static char buf[1 << 18];
    size_t n = fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    buf[n] = '\0';
    return strstr(buf, text) != NULL;
}

static int key_pid(void)
{
    FILE *f = fopen(LOG, "r");
    char line[512];
    int pid = -1;
    while (f && fgets(line, sizeof line, f)) {
        const char *p = strstr(line, "the key is in process ");
        if (p)
            pid = atoi(p + strlen("the key is in process "));
    }
    if (f)
        fclose(f);
    return pid;
}

/* Fills args with the app and its options; cert and key may be NULL. Returns the count. */
static int base_args(const char *args[], const char *port_s, const char *workers, const char *cert,
                     const char *key)
{
    int n = 0;
    args[n++] = app_exe;
    args[n++] = "--bind";
    args[n++] = "127.0.0.1";
    args[n++] = "--port";
    args[n++] = port_s;
    args[n++] = "--workers";
    args[n++] = workers;
    args[n++] = "--max-body-bytes";
    args[n++] = "1m";
    if (cert) {
        args[n++] = "--tls-cert";
        args[n++] = cert;
    }
    if (key) {
        args[n++] = "--tls-key";
        args[n++] = key;
    }
    return n;
}

/* Starts the app; extra: more options, NULL-terminated, or NULL. */
static bool start(const char *cert, const char *key, const char *workers, const char *const extra[])
{
    static char port_s[16];
    https_port = port = pick_port();
    snprintf(port_s, sizeof port_s, "%u", port);
    const char *args[32];
    int n = base_args(args, port_s, workers, cert, key);
    for (int i = 0; extra && extra[i] && n < 31; i++)
        args[n++] = extra[i];
    args[n] = NULL;
    return start_server_args((char *const *)args, LOG);
}

/* Stops the server, expecting it to exit with status 0. If it doesn't, says how it ended and
 * shows the end of its log, which is all there is to go on when this fails in CI. */
static bool stopped(void)
{
    int st = stop_server(5000);
    if (st == 0)
        return true;
    if (st == -1)
        fprintf(stderr, "  the server didn't stop within 5 s\n");
    else if (WIFEXITED(st))
        fprintf(stderr, "  the server exited with status %d\n", WEXITSTATUS(st));
    else if (WIFSIGNALED(st))
        fprintf(stderr, "  the server was killed by signal %d\n", WTERMSIG(st));
    FILE *f = fopen(LOG, "r");
    static char buf[1 << 18];
    size_t n = f ? fread(buf, 1, sizeof buf - 1, f) : 0;
    if (f)
        fclose(f);
    buf[n] = '\0';
    const char *from = buf;
    int lines = 0;
    for (size_t i = n; i > 0 && lines <= 40; i--)
        if (buf[i - 1] == '\n' && ++lines > 40)
            from = buf + i;
    fprintf(stderr, "  the end of its log:\n%s", from);
    return false;
}

/* Runs the app expecting it not to start. Returns its wait status, or -1 if it was still running
 * after 10 s. */
static int run_to_exit(const char *const args[])
{
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        int fd = open(LOG, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (fd >= 0) {
            dup2(fd, STDOUT_FILENO);
            dup2(fd, STDERR_FILENO);
        }
        execv(args[0], (char *const *)args);
        _exit(127);
    }
    for (int i = 0; i < 500; i++) {
        int st;
        if (waitpid(pid, &st, WNOHANG) == pid)
            return st;
        sleep_ms(20);
    }
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
    return -1;
}

static bool failed_to_start(int st)
{
    return st != -1 && WIFEXITED(st) && WEXITSTATUS(st) != 0;
}

/* ---- A TLS client ---- */

typedef struct copts {
    int max_version; /* TLS1_2_VERSION, ...; 0 for any */
    const char *suites;  /* TLS 1.3 */
    const char *ciphers; /* TLS 1.2 */
    const char *sigalgs;
    const char *alpn; /* wire format; NULL for "h2" and "http/1.1" */
    bool no_alpn;
} copts;

static SSL_CTX *client_ctx(const copts *o)
{
    static const copts none;
    if (!o)
        o = &none;
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx)
        return NULL;
    const char *alpn = o->alpn ? o->alpn : "\x02h2\x08http/1.1";
    bool ok = SSL_CTX_load_verify_locations(ctx, P.ca, NULL) == 1 &&
              (!o->max_version || SSL_CTX_set_max_proto_version(ctx, o->max_version)) &&
              (!o->suites || SSL_CTX_set_ciphersuites(ctx, o->suites)) &&
              (!o->ciphers || SSL_CTX_set_cipher_list(ctx, o->ciphers)) &&
              (!o->sigalgs || SSL_CTX_set1_sigalgs_list(ctx, o->sigalgs)) &&
              (o->no_alpn || SSL_CTX_set_alpn_protos(ctx, (const unsigned char *)alpn, (unsigned)strlen(alpn)) == 0);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    if (!ok) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    return ctx;
}

typedef struct tconn {
    client c;
    SSL *ssl;
} tconn;

static ssize_t ssl_read_fn(void *ctx, void *buf, size_t n)
{
    size_t got = 0;
    errno = 0;
    if (SSL_read_ex(ctx, buf, n, &got))
        return (ssize_t)got;
    int e = SSL_get_error(ctx, 0);
    ERR_clear_error();
    if (e == SSL_ERROR_ZERO_RETURN || (e == SSL_ERROR_SYSCALL && errno == 0))
        return 0;
    if (errno == 0 || errno == EINTR)
        errno = EIO;
    return -1;
}

static bool tls_open(tconn *t, SSL_CTX *ctx, SSL_SESSION *sess)
{
    memset(t, 0, sizeof *t);
    t->c.fd = -1;
    if (!ctx || !client_open(&t->c))
        return false;
    t->c.read_fn = ssl_read_fn;
    t->ssl = SSL_new(ctx);
    if (!t->ssl)
        return false;
    t->c.read_ctx = t->ssl;
    SSL_set_fd(t->ssl, t->c.fd);
    SSL_set_tlsext_host_name(t->ssl, "localhost");
    SSL_set1_host(t->ssl, "localhost");
    if (sess)
        SSL_set_session(t->ssl, sess);
    ERR_clear_error();
    bool ok = SSL_connect(t->ssl) == 1;
    ERR_clear_error();
    return ok;
}

static void tls_close(tconn *t)
{
    if (t->ssl) {
        SSL_shutdown(t->ssl);
        SSL_free(t->ssl);
    }
    t->ssl = NULL;
    ERR_clear_error();
    client_close(&t->c);
}

static bool tls_send(tconn *t, const void *p, size_t n)
{
    const char *s = p;
    while (n) {
        size_t w = 0;
        if (!SSL_write_ex(t->ssl, s, n, &w)) {
            ERR_clear_error();
            return false;
        }
        s += w;
        n -= w;
    }
    return true;
}

static bool tls_send_str(tconn *t, const char *s)
{
    return tls_send(t, s, strlen(s));
}

static bool tls_get(tconn *t, const char *path, resp *r)
{
    char req[512];
    snprintf(req, sizeof req, "GET %s HTTP/1.1\r\nHost: localhost\r\n\r\n", path);
    memset(r, 0, sizeof *r);
    r->status = -1;
    return tls_send_str(t, req) && client_read(&t->c, r, false);
}

/* GET /hello on t: the worker's pid, or -1. */
static int hello_pid(tconn *t)
{
    resp r;
    int pid = tls_get(t, "/hello", &r) && r.status == 200 && body_has(&r, " https\n") ? atoi(r.body + 6) : -1;
    resp_free(&r);
    return pid;
}

/* A connection with o: handshake, GET /hello, close. Returns the worker's pid, or -1; the cipher
 * and the server's kind of signature go to cipher and sig_nid when not NULL. */
static int hello_with(const copts *o, char *cipher, size_t n, int *sig_nid)
{
    SSL_CTX *ctx = client_ctx(o);
    tconn t;
    int pid = tls_open(&t, ctx, NULL) ? hello_pid(&t) : -1;
    if (pid > 0 && cipher)
        snprintf(cipher, n, "%s", SSL_get_cipher_name(t.ssl));
    if (pid > 0 && sig_nid && !SSL_get_peer_signature_type_nid(t.ssl, sig_nid))
        *sig_nid = NID_undef;
    tls_close(&t);
    SSL_CTX_free(ctx);
    return pid;
}

static bool cipher_is(const copts *o, const char *want)
{
    char got[64] = "";
    if (hello_with(o, got, sizeof got, NULL) <= 0)
        return false;
    if (strcmp(got, want) != 0)
        fprintf(stderr, "  wanted %s, got %s\n", want, got);
    return strcmp(got, want) == 0;
}

static long peer_serial(tconn *t)
{
    X509 *x = SSL_get0_peer_certificate(t->ssl);
    return x ? ASN1_INTEGER_get(X509_get0_serialNumber(x)) : -1;
}

/* ---- With an ECDSA certificate ---- */

static void test_tls13(void)
{
    SSL_CTX *ctx = client_ctx(NULL);
    tconn t;
    CHECK(tls_open(&t, ctx, NULL));
    CHECK(SSL_version(t.ssl) == TLS1_3_VERSION);
    CHECK(SSL_get_verify_result(t.ssl) == X509_V_OK);
    CHECK(peer_serial(&t) == 10);
    STACK_OF(X509) *chain = SSL_get_peer_cert_chain(t.ssl);
    CHECK(chain && sk_X509_num(chain) == 2); /* the leaf and the CA from the chain file */
    const unsigned char *proto = NULL;
    unsigned plen = 0;
    SSL_get0_alpn_selected(t.ssl, &proto, &plen);
    CHECK(plen == 8 && memcmp(proto, "http/1.1", 8) == 0);
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
    const char *group = SSL_get0_group_name(t.ssl);
    CHECK(group && strcmp(group, "X25519MLKEM768") == 0); /* post-quantum key exchange, by default */
#endif
    CHECK(hello_pid(&t) > 0);

    resp r;
    CHECK(tls_get(&t, "/cookie", &r) && r.status == 200);
    const char *sc = hdr(&r, "Set-Cookie");
    CHECK(sc && strstr(sc, "; Secure")); /* every cookie in an HTTPS answer */
    CHECK(!hdr(&r, "Strict-Transport-Security"));
    resp_free(&r);
    tls_close(&t);
    SSL_CTX_free(ctx);
}

static void test_tls12_and_alpn(void)
{
    char cipher[64] = "";
    int nid = 0;
    copts o12 = { .max_version = TLS1_2_VERSION };
    CHECK(hello_with(&o12, cipher, sizeof cipher, &nid) > 0);
    CHECK(strncmp(cipher, "ECDHE-ECDSA-", 12) == 0);
    CHECK(nid == NID_X9_62_id_ecPublicKey);

    /* Without ALPN, or offering only what the server doesn't speak: HTTP/1.1 anyway. */
    copts none = { .no_alpn = true }, h2 = { .alpn = "\x02h2" };
    CHECK(hello_with(&none, NULL, 0, NULL) > 0);
    SSL_CTX *ctx = client_ctx(&h2);
    tconn t;
    CHECK(tls_open(&t, ctx, NULL));
    const unsigned char *proto = NULL;
    unsigned plen = 1;
    SSL_get0_alpn_selected(t.ssl, &proto, &plen);
    CHECK(plen == 0);
    CHECK(hello_pid(&t) > 0);
    tls_close(&t);
    SSL_CTX_free(ctx);

    /* What the server won't do. */
    copts tls11 = { .max_version = TLS1_1_VERSION };
    copts cbc = { .max_version = TLS1_2_VERSION, .ciphers = "ECDHE-ECDSA-AES128-SHA256:ECDHE-ECDSA-AES128-SHA" };
    CHECK(hello_with(&tls11, NULL, 0, NULL) < 0);
    CHECK(hello_with(&cbc, NULL, 0, NULL) < 0);
}

static void test_keepalive_and_pipelining(void)
{
    SSL_CTX *ctx = client_ctx(NULL);
    tconn t;
    CHECK(tls_open(&t, ctx, NULL));
    CHECK(tls_send_str(&t, "GET /hello HTTP/1.1\r\nHost: l\r\n\r\nGET /cookie HTTP/1.1\r\nHost: l\r\n\r\n"
                           "GET /hello HTTP/1.1\r\nHost: l\r\n\r\n"));
    const char *want[] = { "hello ", "cookie", "hello " };
    for (int i = 0; i < 3; i++) {
        resp r;
        CHECK(client_read(&t.c, &r, false) && r.status == 200 && body_has(&r, want[i]));
        resp_free(&r);
    }
    for (int i = 0; i < 5; i++)
        CHECK(hello_pid(&t) > 0);
    tls_close(&t);
    SSL_CTX_free(ctx);
}

static void test_bodies(void)
{
    SSL_CTX *ctx = client_ctx(NULL);
    tconn t;
    CHECK(tls_open(&t, ctx, NULL));
    size_t n = 600 * 1024;
    unsigned char *body = pattern(n, 3);
    char head[256];
    snprintf(head, sizeof head, "POST /echo HTTP/1.1\r\nHost: l\r\nContent-Length: %zu\r\n\r\n", n);
    resp r;
    CHECK(body && tls_send_str(&t, head) && tls_send(&t, body, n) && client_read(&t.c, &r, false));
    CHECK(r.status == 200 && r.body_len == n && memcmp(r.body, body, n) == 0);
    resp_free(&r);

    /* Expect: 100-continue: the interim answer comes through TLS too. */
    snprintf(head, sizeof head, "POST /echo HTTP/1.1\r\nHost: l\r\nContent-Length: 5000\r\nExpect: 100-continue\r\n\r\n");
    CHECK(tls_send_str(&t, head) && client_read(&t.c, &r, false) && r.status == 100);
    resp_free(&r);
    CHECK(tls_send(&t, body, 5000) && client_read(&t.c, &r, false));
    CHECK(r.status == 200 && r.body_len == 5000 && memcmp(r.body, body, 5000) == 0);
    resp_free(&r);
    free(body);

    /* A big static file, then the connection carries on. */
    unsigned char *big = pattern(3u << 20, 7);
    CHECK(tls_get(&t, "/files/big.bin", &r) && r.status == 200);
    CHECK(big && r.body_len == 3u << 20 && memcmp(r.body, big, 3u << 20) == 0);
    resp_free(&r);
    free(big);
    CHECK(tls_send_str(&t, "HEAD /files/big.bin HTTP/1.1\r\nHost: l\r\n\r\n") && client_read(&t.c, &r, true));
    CHECK(r.status == 200 && hdr_is(&r, "Content-Length", "3145728"));
    resp_free(&r);
    CHECK(hello_pid(&t) > 0);
    tls_close(&t);
    SSL_CTX_free(ctx);
}

/* Reads one unmasked frame from the server into out (up to cap bytes). Returns its first byte
 * (FIN and opcode), or -1. */
static int ws_read(tconn *t, unsigned char *out, size_t cap, size_t *len)
{
    while (t->c.len < 2)
        if (client_fill(&t->c) <= 0)
            return -1;
    const unsigned char *b = (const unsigned char *)t->c.buf;
    size_t hl = 2, n = b[1] & 0x7f;
    if (n == 126) {
        while (t->c.len < 4)
            if (client_fill(&t->c) <= 0)
                return -1;
        b = (const unsigned char *)t->c.buf;
        n = (size_t)b[2] << 8 | b[3];
        hl = 4;
    }
    if (n == 127 || n > cap)
        return -1;
    while (t->c.len < hl + n)
        if (client_fill(&t->c) <= 0)
            return -1;
    b = (const unsigned char *)t->c.buf;
    int first = b[0];
    memcpy(out, b + hl, n);
    *len = n;
    memmove(t->c.buf, t->c.buf + hl + n, t->c.len - hl - n);
    t->c.len -= hl + n;
    return first;
}

static bool ws_send(tconn *t, unsigned char op, const unsigned char *data, size_t n)
{
    static const unsigned char key[4] = { 0x12, 0x34, 0x56, 0x78 };
    unsigned char *f = malloc(n + 8);
    if (!f)
        return false;
    size_t h = 0;
    f[h++] = 0x80 | op;
    if (n < 126) {
        f[h++] = (unsigned char)(0x80 | n);
    } else {
        f[h++] = 0x80 | 126;
        f[h++] = (unsigned char)(n >> 8);
        f[h++] = (unsigned char)n;
    }
    memcpy(f + h, key, 4);
    h += 4;
    for (size_t i = 0; i < n; i++)
        f[h + i] = data[i] ^ key[i & 3];
    bool ok = tls_send(t, f, h + n);
    free(f);
    return ok;
}

/* Responses in pieces, in both versions: pieces don't line up with TLS records. */
static void test_streams(void)
{
    const copts kinds[] = { { 0 }, { .max_version = TLS1_2_VERSION } };
    for (int v = 0; v < 2; v++) {
        SSL_CTX *ctx = client_ctx(&kinds[v]);
        tconn t;
        resp r;
        CHECK(tls_open(&t, ctx, NULL));
        static const long sizes[] = { 0, 1, 16384, 3000000, 20000000 };
        for (int i = 0; i < 10; i++) {
            char req[128];
            snprintf(req, sizeof req, "GET /stream?n=%ld%s HTTP/1.1\r\nHost: localhost\r\n\r\n", sizes[i / 2],
                     i % 2 ? "&known=1" : "");
            CHECK(tls_send_str(&t, req) && (i % 2 ? client_read(&t.c, &r, false) : client_read_chunked(&t.c, &r)));
            bool good = r.status == 200 && r.body_len == (size_t)sizes[i / 2];
            for (size_t k = 0; good && k < r.body_len; k++)
                good = r.body[k] == (char)('a' + k / 7 % 26);
            CHECK(good);
            resp_free(&r);
        }
        CHECK(hello_pid(&t) > 0); /* still the same connection, and in step */
        /* One that's cut short isn't taken for whole. */
        CHECK(tls_send_str(&t, "GET /stream?n=50000&cut=1 HTTP/1.1\r\nHost: localhost\r\n\r\n"));
        CHECK(!client_read_chunked(&t.c, &r) && r.status == 200 && r.body_len == 50000);
        resp_free(&r);
        tls_close(&t);
        SSL_CTX_free(ctx);
    }
}

static void test_websocket(void)
{
    SSL_CTX *ctx = client_ctx(NULL);
    tconn t;
    resp r;
    CHECK(tls_open(&t, ctx, NULL));
    CHECK(tls_send_str(&t, "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                           "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"));
    CHECK(client_read(&t.c, &r, false) && r.status == 101);
    CHECK(hdr_is(&r, "Sec-WebSocket-Accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
    resp_free(&r);

    unsigned char got[65536];
    size_t n = 0;
    CHECK(ws_send(&t, 0x1, (const unsigned char *)"over tls", 8));
    CHECK(ws_read(&t, got, sizeof got, &n) == 0x81 && n == 8 && memcmp(got, "over tls", 8) == 0);
    unsigned char *blob = pattern(40000, 9);
    CHECK(blob && ws_send(&t, 0x2, blob, 40000));
    CHECK(ws_read(&t, got, sizeof got, &n) == 0x82 && n == 40000 && memcmp(got, blob, 40000) == 0);
    free(blob);
    /* Several frames in one go come back in order. */
    CHECK(ws_send(&t, 0x1, (const unsigned char *)"one", 3) && ws_send(&t, 0x1, (const unsigned char *)"two", 3));
    CHECK(ws_read(&t, got, sizeof got, &n) == 0x81 && n == 3 && memcmp(got, "one", 3) == 0);
    CHECK(ws_read(&t, got, sizeof got, &n) == 0x81 && n == 3 && memcmp(got, "two", 3) == 0);
    CHECK(ws_send(&t, 0x8, (const unsigned char *)"\x03\xe8", 2));
    CHECK(ws_read(&t, got, sizeof got, &n) == 0x88);
    tls_close(&t);
    SSL_CTX_free(ctx);
}

/* ---- WebSockets that are an app's behind this one (see also proxy_test.c) ---- */

static pid_t behind_pid = -1;

enum { FLOOD = 12 << 20, SINK = 6 << 20 };

static char letter(size_t i)
{
    return (char)('a' + i / 7 % 26);
}

/* Agrees to a WebSocket and, by its path, sends FLOOD bytes, takes SINK, or says everything back. */
static void behind_serve(int fd)
{
    static char buf[65536];
    client c = { .fd = fd };
    while (!(c.len && memmem(c.buf, c.len, "\r\n\r\n", 4)))
        if (client_fill(&c) <= 0)
            return;
    const bool https = memmem(c.buf, c.len, "X-Forwarded-Proto: https\r\n", 26) != NULL;
    (void)client_send(&c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                          "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n");
    (void)client_send(&c, https ? "https|" : "http|");
    if (strncmp(c.buf, "GET /behind/flood", 17) == 0) {
        for (size_t at = 0; at < FLOOD; at += sizeof buf) {
            for (size_t i = 0; i < sizeof buf; i++)
                buf[i] = letter(at + i);
            (void)send_all(fd, buf, sizeof buf);
        }
    } else if (strncmp(c.buf, "GET /behind/sink", 16) == 0) {
        bool good = true;
        sleep_ms(300);
        for (size_t at = 0; at < SINK;) {
            ssize_t n = recv(fd, buf, sizeof buf, 0);
            if (n <= 0)
                break;
            for (size_t i = 0; i < (size_t)n; i++)
                good = good && buf[i] == letter(at + i);
            at += (size_t)n;
        }
        (void)client_send(&c, good ? "all there" : "garbled");
    } else {
        for (ssize_t n; (n = recv(fd, buf, sizeof buf, 0)) > 0;)
            (void)send_all(fd, buf, (size_t)n);
    }
    free(c.buf);
}

static bool start_behind(void)
{
    unsigned short p = pick_port();
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0), one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(p) };
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)&sa, sizeof sa) != 0 || listen(fd, 16) != 0)
        return false;
    behind_pid = fork();
    if (behind_pid == 0) {
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        for (;;) {
            int c = accept(fd, NULL, NULL);
            if (c >= 0)
                behind_serve(c);
            close(c);
        }
    }
    close(fd);
    char url[64];
    snprintf(url, sizeof url, "http://127.0.0.1:%u", p);
    setenv("TLS_BEHIND", url, 1);
    return behind_pid > 0;
}

static void stop_behind(void)
{
    unsetenv("TLS_BEHIND");
    if (behind_pid > 0) {
        kill(behind_pid, SIGKILL);
        waitpid(behind_pid, NULL, 0);
    }
}

static bool open_behind(tconn *t, SSL_CTX *ctx, const char *path)
{
    char req[400];
    snprintf(req, sizeof req, "GET %s HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                              "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n", path);
    resp r = { 0 };
    bool ok = tls_open(t, ctx, NULL) && tls_send_str(t, req) && client_read(&t->c, &r, false) && r.status == 101;
    resp_free(&r);
    while (ok && t->c.len < 6)
        ok = client_fill(&t->c) > 0;
    return ok && memcmp(t->c.buf, "https|", 6) == 0;
}

/* After "https|" come n bytes, all of them right, and nothing else. */
static bool got_letters(const client *c, size_t n)
{
    bool good = c->len == n + 6;
    for (size_t i = 0; good && i < n; i++)
        good = c->buf[i + 6] == letter(i);
    return good;
}

static void test_websocket_behind(void)
{
    const copts kinds[] = { { 0 }, { .max_version = TLS1_2_VERSION } };
    char *all = malloc(SINK);
    for (size_t i = 0; i < SINK; i++)
        all[i] = letter(i);
    for (int v = 0; v < 2; v++) {
        SSL_CTX *ctx = client_ctx(&kinds[v]);
        tconn t;
        ssize_t n;
        CHECK(open_behind(&t, ctx, "/behind/echo"));
        for (size_t at = 0; at < 2000000; at += 100000) {
            CHECK(tls_send(&t, all + at, 100000));
            while (t.c.len < at + 100006 && client_fill(&t.c) > 0) {
            }
        }
        CHECK(got_letters(&t.c, 2000000));
        tls_close(&t);

        CHECK(open_behind(&t, ctx, "/behind/flood"));
        sleep_ms(300); /* falls behind, and gets it all the same, with a proper end */
        while ((n = client_fill(&t.c)) > 0) {
        }
        CHECK(n == 0 && got_letters(&t.c, FLOOD));
        tls_close(&t);

        CHECK(open_behind(&t, ctx, "/behind/sink")); /* where it's the app that falls behind */
        CHECK(tls_send(&t, all, SINK));
        while ((n = client_fill(&t.c)) > 0) {
        }
        CHECK(n == 0 && t.c.len == 15 && memcmp(t.c.buf, "https|all there", 15) == 0);
        tls_close(&t);
        SSL_CTX_free(ctx);
    }
    free(all);
}

static void test_not_tls(void)
{
    /* Plain HTTP on the HTTPS port gets a readable answer, then the connection closes. */
    client c;
    resp r;
    CHECK(client_open(&c) && client_send(&c, "GET /hello HTTP/1.1\r\nHost: localhost\r\n\r\n"));
    CHECK(client_read(&c, &r, false) && r.status == 400 && body_has(&r, "This port speaks HTTPS"));
    resp_free(&r);
    CHECK(wait_closed(&c, 3000) >= 0);
    client_close(&c);

    /* Anything else that isn't TLS is just closed. */
    static const char record[] = "\x16\x03\x01\x00\x05hello";
    CHECK(client_open(&c) && send_all(c.fd, record, sizeof record - 1));
    CHECK(wait_closed(&c, 3000) >= 0);
    client_close(&c);
    CHECK(client_open(&c) && send_all(c.fd, "\x00\x01\x02\x03\x04\x05\x06\x07", 8));
    CHECK(wait_closed(&c, 3000) >= 0);
    client_close(&c);

    /* A handshake that stalls, or never starts, is cut off by --header-timeout (1.5 s here). */
    client quiet;
    CHECK(client_open(&quiet));
    CHECK(client_open(&c) && send_all(c.fd, record, 3));
    long waited = wait_closed(&c, 5000);
    CHECK(waited >= 1000 && waited < 5000);
    CHECK(wait_closed(&quiet, 2000) >= 0);
    client_close(&c);
    client_close(&quiet);

    /* The server is fine afterwards. */
    CHECK(hello_with(NULL, NULL, 0, NULL) > 0);
}

/* ---- Cipher order, TLS 1.3 only, HSTS, RSA ---- */

static void test_order_chacha(void)
{
    CHECK(log_has("ChaCha20-Poly1305 first (as the app asked)"));
    copts o13 = { .suites = "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256" };
    copts o12 = { .max_version = TLS1_2_VERSION,
                  .ciphers = "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305" };
    CHECK(cipher_is(&o13, "TLS_CHACHA20_POLY1305_SHA256"));
    CHECK(cipher_is(&o12, "ECDHE-ECDSA-CHACHA20-POLY1305"));
    /* A client without ChaCha20 still gets in. */
    copts aes = { .suites = "TLS_AES_256_GCM_SHA384" };
    CHECK(cipher_is(&aes, "TLS_AES_256_GCM_SHA384"));
}

static void test_order_aes(void)
{
    CHECK(log_has("AES-GCM first (as the app asked)"));
    /* The server's order wins... */
    copts o13 = { .suites = "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256" };
    copts o12 = { .max_version = TLS1_2_VERSION,
                  .ciphers = "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256" };
    CHECK(cipher_is(&o13, "TLS_AES_128_GCM_SHA256"));
    CHECK(cipher_is(&o12, "ECDHE-ECDSA-AES128-GCM-SHA256"));
    /* ...except that a client putting ChaCha20 first (a phone without AES instructions) gets it. */
    copts phone = { .suites = "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256" };
    CHECK(cipher_is(&phone, "TLS_CHACHA20_POLY1305_SHA256"));
}

static void test_tls13_only_and_hsts(void)
{
    copts o12 = { .max_version = TLS1_2_VERSION };
    CHECK(hello_with(&o12, NULL, 0, NULL) < 0);
    SSL_CTX *ctx = client_ctx(NULL);
    tconn t;
    resp r;
    CHECK(tls_open(&t, ctx, NULL) && tls_get(&t, "/hello", &r) && r.status == 200);
    CHECK(hdr_is(&r, "Strict-Transport-Security", "max-age=600"));
    resp_free(&r);
    tls_close(&t);
    SSL_CTX_free(ctx);
}

static void test_rsa(void)
{
    CHECK(log_has("RSA 2048"));
    int nid = 0;
    char cipher[64];
    CHECK(hello_with(NULL, cipher, sizeof cipher, &nid) > 0 && nid == NID_rsassaPss);
    copts pkcs1 = { .max_version = TLS1_2_VERSION, .sigalgs = "RSA+SHA256" };
    CHECK(hello_with(&pkcs1, cipher, sizeof cipher, &nid) > 0 && nid == NID_rsaEncryption);
    CHECK(strncmp(cipher, "ECDHE-RSA-", 10) == 0);
    copts pkcs1_512 = { .max_version = TLS1_2_VERSION, .sigalgs = "RSA+SHA512" };
    CHECK(hello_with(&pkcs1_512, NULL, 0, &nid) > 0 && nid == NID_rsaEncryption);
    copts pss384 = { .sigalgs = "rsa_pss_rsae_sha384" };
    CHECK(hello_with(&pss384, NULL, 0, &nid) > 0 && nid == NID_rsassaPss);
    copts pss12 = { .max_version = TLS1_2_VERSION, .sigalgs = "rsa_pss_rsae_sha512",
                    .ciphers = "ECDHE-RSA-CHACHA20-POLY1305" };
    CHECK(hello_with(&pss12, cipher, sizeof cipher, &nid) > 0 && nid == NID_rsassaPss);
    CHECK(strcmp(cipher, "ECDHE-RSA-CHACHA20-POLY1305") == 0);
    /* Many handshakes at once, all signed by the one key process. */
    pid_t kids[8];
    for (int i = 0; i < 8; i++) {
        kids[i] = fork();
        if (kids[i] == 0) {
            bool ok = true;
            for (int j = 0; j < 10 && ok; j++)
                ok = hello_with(NULL, NULL, 0, NULL) > 0;
            _exit(ok ? 0 : 1);
        }
    }
    for (int i = 0; i < 8; i++) {
        int st = -1;
        CHECK(kids[i] > 0 && waitpid(kids[i], &st, 0) == kids[i] && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    }
}

/* ---- The redirect listener ---- */

static void test_redirect(void)
{
    char want[128];
    resp r;
    port = redirect_port;
    CHECK(fetch("GET /a/b?c=d HTTP/1.1\r\nHost: example.com:8080\r\n\r\n", &r) && r.status == 301);
    snprintf(want, sizeof want, "https://example.com:%u/a/b?c=d", https_port);
    CHECK(hdr_is(&r, "Location", want));
    resp_free(&r);
    CHECK(fetch("POST /form HTTP/1.1\r\nHost: example.com\r\nContent-Length: 3\r\n\r\nx=1", &r) && r.status == 308);
    snprintf(want, sizeof want, "https://example.com:%u/form", https_port);
    CHECK(hdr_is(&r, "Location", want));
    resp_free(&r);
    CHECK(fetch("HEAD / HTTP/1.1\r\nHost: [::1]:80\r\n\r\n", &r) && r.status == 301);
    snprintf(want, sizeof want, "https://[::1]:%u/", https_port);
    CHECK(hdr_is(&r, "Location", want));
    resp_free(&r);
    CHECK(status_of("GET / HTTP/1.1\r\nHost: bad_host.example\r\n\r\n") == 400);
    CHECK(status_of("GET / HTTP/1.1\r\nHost: [::1\r\n\r\n") == 400);
    CHECK(status_of("GET / HTTP/1.0\r\n\r\n") == 400);

    /* ACME HTTP-01 challenges are answered from --acme-dir; nothing else is. */
    CHECK(get("/.well-known/acme-challenge/tok_EN-1", &r) && r.status == 200);
    CHECK(r.body_len == 19 && memcmp(r.body, "tok_EN-1.thumbprint", 19) == 0);
    resp_free(&r);
    CHECK(get_status("/.well-known/acme-challenge/missing") == 404);
    CHECK(get_status("/.well-known/acme-challenge/tok_EN-1.x") == 404);
    CHECK(get_status("/.well-known/acme-challenge/..%2f..%2fca.pem") == 404);
    CHECK(status_of("POST /.well-known/acme-challenge/tok_EN-1 HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n") ==
          308);
    port = https_port;
    CHECK(hello_with(NULL, NULL, 0, NULL) > 0);
}

/* ---- Session tickets ---- */

static void resume_across_workers(const copts *o)
{
    SSL_CTX *ctx = client_ctx(o);
    tconn t;
    CHECK(tls_open(&t, ctx, NULL));
    int pid0 = hello_pid(&t);
    SSL_SESSION *sess = SSL_get1_session(t.ssl);
    CHECK(pid0 > 0 && sess && SSL_SESSION_is_resumable(sess));
    tls_close(&t);

    /* As in ws_test.c: alternate plain tries with ones where a slow request holds the worker the
     * kernel favours, until a different worker has taken the ticket. */
    bool two = false;
    int tries = 0, resumed = 0;
    for (; tries < 8 && !two; tries++) {
        bool held = tries % 2 == 1;
        tconn hold;
        if (held) {
            CHECK(tls_open(&hold, ctx, NULL) && tls_send_str(&hold, "GET /hold?ms=400 HTTP/1.1\r\nHost: l\r\n\r\n"));
            sleep_ms(50);
        }
        CHECK(tls_open(&t, ctx, sess));
        resumed += SSL_session_reused(t.ssl) == 1;
        int pid = hello_pid(&t);
        two = pid > 0 && pid != pid0;
        tls_close(&t);
        if (held) {
            resp r;
            client_read(&hold.c, &r, false);
            resp_free(&r);
            tls_close(&hold);
        }
    }
    CHECK(two);
    CHECK(resumed == tries);
    SSL_SESSION_free(sess);
    SSL_CTX_free(ctx);
}

static void test_resumption(void)
{
    copts o12 = { .max_version = TLS1_2_VERSION };
    resume_across_workers(NULL);
    resume_across_workers(&o12);

    /* A ticket that doesn't decrypt, or whose MAC is wrong, just means a full handshake. There's
     * no call to change a session's ticket, so change it in the session's DER encoding. */
    SSL_CTX *ctx = client_ctx(NULL);
    tconn t;
    CHECK(tls_open(&t, ctx, NULL) && hello_pid(&t) > 0);
    SSL_SESSION *sess = SSL_get1_session(t.ssl);
    tls_close(&t);
    const unsigned char *tick = NULL;
    size_t tlen = 0;
    if (sess)
        SSL_SESSION_get0_ticket(sess, &tick, &tlen);
    CHECK(tlen > 32);
    unsigned char *der = NULL;
    int dlen = sess && tlen ? i2d_SSL_SESSION(sess, &der) : 0;
    unsigned char *hit = dlen > 0 ? memmem(der, (size_t)dlen, tick, tlen) : NULL;
    CHECK(hit != NULL);
    for (int i = 0; hit && i < 2; i++) {
        unsigned char *flip = i == 0 ? hit : hit + tlen - 1; /* the key name, then the MAC */
        *flip ^= 0x5a;
        const unsigned char *p = der;
        SSL_SESSION *bad = d2i_SSL_SESSION(NULL, &p, dlen);
        CHECK(bad && tls_open(&t, ctx, bad) && SSL_session_reused(t.ssl) == 0 && hello_pid(&t) > 0);
        tls_close(&t);
        SSL_SESSION_free(bad);
        *flip ^= 0x5a;
    }
    OPENSSL_free(der);
    SSL_SESSION_free(sess);
    SSL_CTX_free(ctx);
}

/* ---- Reloading ---- */

static void test_reload(void)
{
    SSL_CTX *ctx = client_ctx(NULL);
    tconn t;
    CHECK(tls_open(&t, ctx, NULL) && peer_serial(&t) == 10 && hello_pid(&t) > 0);
    SSL_SESSION *sess = SSL_get1_session(t.ssl);
    tls_close(&t);

    /* certbot renews, then its deploy hook reloads. */
    CHECK(renew(2, P.ec2, P.ec2_key));
    kill(server_pid, SIGHUP);
    long serial = -1;
    for (int i = 0; i < 100 && serial != 30; i++) {
        sleep_ms(50);
        if (tls_open(&t, ctx, NULL))
            serial = peer_serial(&t);
        tls_close(&t);
    }
    CHECK(serial == 30);
    CHECK(log_has("HTTPS reloaded: certificate for localhost, ECDSA P-384"));
    CHECK(hello_with(NULL, NULL, 0, NULL) > 0);

    /* Tickets from before the reload still work. */
    CHECK(tls_open(&t, ctx, sess) && SSL_session_reused(t.ssl) == 1 && hello_pid(&t) > 0);
    tls_close(&t);
    SSL_SESSION_free(sess);

    /* A broken renewal: the server keeps the certificate it has. */
    CHECK(renew(3, P.garbage, P.ec2_key));
    kill(server_pid, SIGHUP);
    for (int i = 0; i < 100 && !log_has("keeping the certificate already loaded"); i++)
        sleep_ms(50);
    CHECK(log_has("keeping the certificate already loaded"));
    sleep_ms(300);
    CHECK(tls_open(&t, ctx, NULL) && peer_serial(&t) == 30 && hello_pid(&t) > 0);
    tls_close(&t);
    SSL_CTX_free(ctx);
}

/* ---- The key stays in its own process ---- */

static bool status_has(int pid, const char *text)
{
    char path[64], status[4096] = "";
    snprintf(path, sizeof path, "/proc/%d/status", pid);
    FILE *f = fopen(path, "r");
    size_t len = f ? fread(status, 1, sizeof status - 1, f) : 0;
    if (f)
        fclose(f);
    status[len] = '\0';
    return strstr(status, text) != NULL;
}

/* Scans pid's readable memory for the key. Returns the bytes scanned, or -1 if its memory can't
 * be read; *found says whether the key turned up. */
static long long scan_memory(int pid, bool *found)
{
    const void *needles[] = { ec_secret, ec_pem_line };
    size_t lens[] = { sizeof ec_secret, strlen(ec_pem_line) };
    char path[64];
    *found = false;
    snprintf(path, sizeof path, "/proc/%d/maps", pid);
    FILE *maps = fopen(path, "re");
    snprintf(path, sizeof path, "/proc/%d/mem", pid);
    int mem = open(path, O_RDONLY | O_CLOEXEC);
    size_t cap = 1u << 20, keep_max = 128;
    char *buf = malloc(cap + keep_max);
    long long total = -1;
    char line[512];
    if (maps && mem >= 0 && buf) {
        total = 0;
        while (fgets(line, sizeof line, maps)) {
            unsigned long lo, hi;
            char perms[8];
            if (sscanf(line, "%lx-%lx %7s", &lo, &hi, perms) != 3 || perms[0] != 'r' || strstr(line, "[vvar") ||
                strstr(line, "[vsyscall]") || hi - lo > (256ul << 20)) /* sanitizer shadow memory */
                continue;
            size_t keep = 0;
            for (unsigned long off = lo; off < hi;) {
                size_t want = hi - off < cap ? hi - off : cap;
                ssize_t got = pread(mem, buf + keep, want, (off_t)off);
                if (got <= 0)
                    break;
                total += got;
                size_t have = keep + (size_t)got;
                for (int i = 0; i < 2; i++)
                    if (memmem(buf, have, needles[i], lens[i]))
                        *found = true;
                keep = have < keep_max ? have : keep_max; /* so a key split across reads is seen */
                memmove(buf, buf + have - keep, keep);
                off += (unsigned long)got;
            }
        }
    }
    free(buf);
    if (maps)
        fclose(maps);
    if (mem >= 0)
        close(mem);
    return total;
}

static void test_key_isolation(void)
{
    /* The scan does find the key where it is: here. */
    bool found = false;
    CHECK(scan_memory(getpid(), &found) > 0 && found);

    /* Handshakes on both workers, so both have signed. */
    int pids[8], n = 0;
    for (int i = 0; i < 8; i++) {
        int pid = hello_with(NULL, NULL, 0, NULL);
        CHECK(pid > 0);
        bool seen = false;
        for (int j = 0; j < n; j++)
            seen = seen || pids[j] == pid;
        if (pid > 0 && !seen)
            pids[n++] = pid;
    }
    pids[n++] = server_pid; /* and the master */
    for (int i = 0; i < n; i++) {
        found = true;
        long long scanned = scan_memory(pids[i], &found);
        CHECK(scanned > (1 << 20));
        CHECK(!found);
        if (found)
            fprintf(stderr, "  the key is in the memory of process %d\n", pids[i]);
    }

    /* The key process itself can't be read, even by its own user, and is locked down: a seccomp
     * filter, no new privileges, and (not started as root) no capabilities. Root can read any
     * process's memory (CAP_SYS_PTRACE), so the first check means something only for others. */
    int kp = key_pid();
    CHECK(kp > 0);
    if (geteuid() != 0)
        CHECK(scan_memory(kp, &found) < 0);
    CHECK(status_has(kp, "Seccomp:\t2"));
    CHECK(status_has(kp, "NoNewPrivs:\t1"));
    if (geteuid() != 0)
        CHECK(status_has(kp, "CapEff:\t0000000000000000"));
}

/* Whether this process may use CAP_DAC_READ_SEARCH: root on a host may, root in a container
 * with Docker's default capabilities may not. */
static bool have_read_search(void)
{
    FILE *f = fopen("/proc/self/status", "r");
    char line[256];
    unsigned long long prm = 0;
    while (f && fgets(line, sizeof line, f))
        if (sscanf(line, "CapPrm:\t%llx", &prm) == 1)
            break;
    if (f)
        fclose(f);
    return prm & (1ull << 2); /* CAP_DAC_READ_SEARCH */
}

/* LeakSanitizer looks for leaks at exit by tracing its own process. After a switch of user the
 * kernel leaves a process non-dumpable, which forbids that; the sanitizer makes it dumpable again
 * when fs.suid_dumpable is 0, but not when it is 2 (dumpable by root only: Ubuntu's setting, and
 * so GitHub's runners'), and its check then fails with a fatal error. So where it is 2, the
 * server started with --user runs without the leak check. Every other server keeps it, and runs
 * the same code but for the switch. Returns ASAN_OPTIONS as it was, to hand to asan_restore(). */
static char *asan_no_leaks_after_switch(void)
{
    FILE *f = fopen("/proc/sys/fs/suid_dumpable", "r");
    int mode = 0;
    if (f) {
        if (fscanf(f, "%d", &mode) != 1)
            mode = 0;
        fclose(f);
    }
    const char *was = getenv("ASAN_OPTIONS");
    char *saved = strdup(was ? was : "");
    if (mode == 2) {
        printf("  (fs.suid_dumpable is 2: the server started with --user runs without LeakSanitizer)\n");
        char opts[1024];
        snprintf(opts, sizeof opts, "%s%sdetect_leaks=0", was ? was : "", was && *was ? ":" : "");
        setenv("ASAN_OPTIONS", opts, 1);
    }
    return saved;
}

static void asan_restore(char *saved)
{
    if (saved && *saved)
        setenv("ASAN_OPTIONS", saved, 1);
    else
        unsetenv("ASAN_OPTIONS");
    free(saved);
}

/* Started as root with --user: everything runs as that user, and the key process keeps only the
 * right to read files that only root may read, so it can read a renewed key. Without that right
 * to keep, it runs with no capabilities, says so, and a renewed key only root may read is refused
 * while the certificate it has stays in use. */
static void test_as_root(void)
{
    struct passwd *pw = getpwnam("nobody");
    CHECK(pw != NULL);
    if (!pw)
        return;
    bool cap = have_read_search();
    if (!cap)
        printf("  (without CAP_DAC_READ_SEARCH, as in a container: checking the key process does without)\n");
    char uid[64];
    snprintf(uid, sizeof uid, "Uid:\t%u\t%u\t%u\t%u", (unsigned)pw->pw_uid, (unsigned)pw->pw_uid,
             (unsigned)pw->pw_uid, (unsigned)pw->pw_uid);
    int kp = key_pid(), wp = hello_with(NULL, NULL, 0, NULL);
    CHECK(kp > 0 && status_has(kp, uid));
    if (cap) {
        CHECK(status_has(kp, "CapEff:\t0000000000000004")); /* CAP_DAC_READ_SEARCH alone */
        CHECK(status_has(kp, "CapPrm:\t0000000000000004"));
        CHECK(!log_has("doesn't have CAP_DAC_READ_SEARCH"));
    } else {
        CHECK(status_has(kp, "CapEff:\t0000000000000000"));
        CHECK(status_has(kp, "CapPrm:\t0000000000000000"));
        CHECK(log_has("doesn't have CAP_DAC_READ_SEARCH"));
    }
    CHECK(status_has(server_pid, uid) && status_has(server_pid, "CapEff:\t0000000000000000"));
    CHECK(wp > 0 && status_has(wp, uid) && status_has(wp, "CapEff:\t0000000000000000"));

    CHECK(copy_file(P.ec2, P.priv_cert) && copy_file(P.ec2_key, P.priv_key) && chmod(P.priv_key, 0600) == 0);
    kill(server_pid, SIGHUP);
    SSL_CTX *ctx = client_ctx(NULL);
    if (cap) {
        long serial = -1;
        for (int i = 0; i < 100 && serial != 30; i++) {
            sleep_ms(50);
            tconn t;
            if (tls_open(&t, ctx, NULL))
                serial = peer_serial(&t);
            tls_close(&t);
        }
        CHECK(serial == 30);
    } else {
        for (int i = 0; i < 100 && !log_has("keeping the certificate already loaded"); i++)
            sleep_ms(50);
        CHECK(log_has("keeping the certificate already loaded"));
        CHECK(log_has("so the file has to be readable by nobody"));
        sleep_ms(300);
        tconn t;
        CHECK(tls_open(&t, ctx, NULL) && peer_serial(&t) == 10 && hello_pid(&t) > 0);
        tls_close(&t);
    }
    SSL_CTX_free(ctx);
}

static bool kernel_tls_loaded(void)
{
    char buf[256] = "";
    FILE *f = fopen("/proc/sys/net/ipv4/tcp_available_ulp", "r");
    bool yes = f && fgets(buf, sizeof buf, f) && strstr(buf, "tls");
    if (f)
        fclose(f);
    return yes;
}

/* With the kernel's tls module: files go out through sendfile, encrypted by the kernel, and
 * bodies come in through it, with each cipher the kernel does. */
static void test_kernel_tls(void)
{
    CHECK(log_has("kernel TLS available"));
    copts variants[] = { { .suites = "TLS_AES_128_GCM_SHA256" },
                         { .suites = "TLS_AES_256_GCM_SHA384" },
                         { .suites = "TLS_CHACHA20_POLY1305_SHA256" },
                         { .max_version = TLS1_2_VERSION } };
    unsigned char *big = pattern(3u << 20, 7), *body = pattern(300 * 1024, 5);
    for (size_t i = 0; big && body && i < sizeof variants / sizeof variants[0]; i++) {
        SSL_CTX *ctx = client_ctx(&variants[i]);
        tconn t;
        resp r;
        CHECK(tls_open(&t, ctx, NULL) && tls_get(&t, "/files/big.bin", &r) && r.status == 200);
        CHECK(r.body_len == 3u << 20 && memcmp(r.body, big, 3u << 20) == 0);
        resp_free(&r);
        char head[128];
        snprintf(head, sizeof head, "POST /echo HTTP/1.1\r\nHost: l\r\nContent-Length: %d\r\n\r\n", 300 * 1024);
        CHECK(tls_send_str(&t, head) && tls_send(&t, body, 300 * 1024) && client_read(&t.c, &r, false));
        CHECK(r.status == 200 && r.body_len == 300 * 1024 && memcmp(r.body, body, 300 * 1024) == 0);
        resp_free(&r);
        tls_close(&t);
        SSL_CTX_free(ctx);
    }
    free(big);
    free(body);
    CHECK(log_has(", kernel TLS")); /* a connection said so, at debug level */
}

static void test_sandboxed(void)
{
    /* Sandboxed workers handshake through the key process, and resume, as before. */
    CHECK(hello_with(NULL, NULL, 0, NULL) > 0);
    copts o12 = { .max_version = TLS1_2_VERSION };
    CHECK(hello_with(&o12, NULL, 0, NULL) > 0);
    resume_across_workers(NULL);
    CHECK(!log_has("restarting it")); /* no worker died */
}

static void test_key_process_dies(void)
{
    int kp = key_pid();
    CHECK(kp > 0);
    if (kp <= 0)
        return;
    kill(kp, SIGKILL);
    int st = -1;
    for (int i = 0; i < 250; i++) {
        if (waitpid(server_pid, &st, WNOHANG) == server_pid) {
            server_pid = -1;
            break;
        }
        sleep_ms(20);
    }
    CHECK(server_pid == -1 && WIFEXITED(st) && WEXITSTATUS(st) == 1);
    CHECK(log_has("the key process"));
    if (server_pid > 0)
        stop_server(2000);
}

/* ---- Starting ---- */

static void test_startup_errors(void)
{
    char port_s[16];
    snprintf(port_s, sizeof port_s, "%u", pick_port());
    const char *args[24];
    int n;
    char missing[160];
    snprintf(missing, sizeof missing, "%s/missing.key", dir);

    n = base_args(args, port_s, "1", P.ec, P.rsa_key); /* the wrong key */
    args[n] = NULL;
    CHECK(failed_to_start(run_to_exit(args)));
    n = base_args(args, port_s, "1", P.weak, P.weak_key); /* RSA 1024 */
    args[n] = NULL;
    CHECK(failed_to_start(run_to_exit(args)));
    CHECK(log_has("1024"));
    n = base_args(args, port_s, "1", P.ec, missing);
    args[n] = NULL;
    CHECK(failed_to_start(run_to_exit(args)));
    n = base_args(args, port_s, "1", P.ec, NULL);
    args[n] = NULL;
    CHECK(failed_to_start(run_to_exit(args)));
    CHECK(log_has("needs both"));
    n = base_args(args, port_s, "1", NULL, NULL);
    args[n++] = "--http-port";
    args[n++] = "1";
    args[n] = NULL;
    CHECK(failed_to_start(run_to_exit(args)));
    n = base_args(args, port_s, "1", P.ec, P.ec_key);
    args[n++] = "--acme-dir";
    args[n++] = P.acme;
    args[n] = NULL;
    CHECK(failed_to_start(run_to_exit(args)));

    setenv("TLS_NO_ADDON", "1", 1);
    n = base_args(args, port_s, "1", P.ec, P.ec_key);
    args[n] = NULL;
    CHECK(failed_to_start(run_to_exit(args)));
    CHECK(log_has("need the TLS add-on"));
    unsetenv("TLS_NO_ADDON");
}

static void test_plain_without_cert(void)
{
    resp r;
    CHECK(get("/hello", &r) && r.status == 200 && body_has(&r, " http\n"));
    resp_free(&r);
    CHECK(get("/cookie", &r) && r.status == 200);
    const char *sc = hdr(&r, "Set-Cookie");
    CHECK(sc && !strstr(sc, "Secure"));
    resp_free(&r);
    CHECK(log_has("HTTPS is off"));
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s path/to/ez_tls_app\n", argv[0]);
        return 2;
    }
    app_exe = argv[1];
    signal(SIGPIPE, SIG_IGN);
    if (!make_files()) {
        fprintf(stderr, "can't make the test certificates in %s\n", dir);
        return 1;
    }

    setenv("TLS_STATIC", P.www, 1);
    CHECK(start_behind());
    const char *short_timeout[] = { "--header-timeout", "1500", NULL };
    if (start(P.ec, P.ec_key, "2", short_timeout)) {
        RUN(test_tls13);
        RUN(test_tls12_and_alpn);
        RUN(test_keepalive_and_pipelining);
        RUN(test_bodies);
        RUN(test_streams);
        RUN(test_websocket);
        RUN(test_websocket_behind);
        RUN(test_not_tls);
        CHECK(stopped());
    } else {
        CHECK(!"the server didn't start; see " LOG);
    }
    stop_behind();
    unsetenv("TLS_STATIC");

    setenv("TLS_ORDER", "chacha", 1);
    if (start(P.ec, P.ec_key, "1", NULL)) {
        RUN(test_order_chacha);
        CHECK(stopped());
    } else {
        CHECK(!"the ChaCha20-first server didn't start");
    }
    setenv("TLS_ORDER", "aes", 1);
    if (start(P.ec, P.ec_key, "1", NULL)) {
        RUN(test_order_aes);
        CHECK(stopped());
    } else {
        CHECK(!"the AES-first server didn't start");
    }
    unsetenv("TLS_ORDER");

    setenv("TLS_13", "1", 1);
    setenv("TLS_HSTS", "600", 1);
    if (start(P.ec, P.ec_key, "1", NULL)) {
        RUN(test_tls13_only_and_hsts);
        CHECK(stopped());
    } else {
        CHECK(!"the TLS 1.3 server didn't start");
    }
    unsetenv("TLS_13");
    unsetenv("TLS_HSTS");

    if (start(P.rsa, P.rsa_key, "2", NULL)) {
        RUN(test_rsa);
        CHECK(stopped());
    } else {
        CHECK(!"the RSA server didn't start");
    }

    char http_s[16];
    redirect_port = pick_port();
    snprintf(http_s, sizeof http_s, "%u", redirect_port);
    const char *redirect_args[] = { "--http-port", http_s, "--acme-dir", P.acme, NULL };
    if (start(P.ec, P.ec_key, "1", redirect_args)) {
        RUN(test_redirect);
        CHECK(stopped());
    } else {
        CHECK(!"the server with a redirect listener didn't start");
    }

    if (start(P.ec, P.ec_key, "4", NULL)) {
        RUN(test_resumption);
        CHECK(stopped());
    } else {
        CHECK(!"the four-worker server didn't start");
    }

    if (renew(1, P.ec, P.ec_key) && start(P.live, P.live_key, "2", NULL)) {
        RUN(test_reload);
        CHECK(stopped());
    } else {
        CHECK(!"the server for reloading didn't start");
    }

    if (start(P.both, P.both, "2", NULL)) {
        RUN(test_key_isolation);
        CHECK(stopped());
    } else {
        CHECK(!"the server with the key in the certificate file didn't start");
    }

    setenv("TLS_SANDBOX", "1", 1);
    if (start(P.ec, P.ec_key, "2", NULL)) {
        RUN(test_sandboxed);
        CHECK(stopped());
    } else {
        CHECK(!"the sandboxed server didn't start");
    }
    unsetenv("TLS_SANDBOX");

    if (start(P.ec, P.ec_key, "2", NULL))
        RUN(test_key_process_dies);
    else
        CHECK(!"the server didn't start");

    RUN(test_startup_errors);

    if (geteuid() == 0) {
        const char *as_nobody[] = { "--user", "nobody", NULL };
        char *asan = asan_no_leaks_after_switch();
        bool up = mkdir(P.priv, 0700) == 0 && copy_file(P.ec, P.priv_cert) && copy_file(P.ec_key, P.priv_key) &&
                  chmod(P.priv_key, 0600) == 0 && start(P.priv_cert, P.priv_key, "2", as_nobody);
        asan_restore(asan);
        if (up) {
            RUN(test_as_root);
            CHECK(stopped());
        } else {
            CHECK(!"the server started as root didn't start");
        }
    } else {
        printf("skip test_as_root (run the suite as root to try --user)\n");
    }

    if (kernel_tls_loaded()) {
        setenv("TLS_STATIC", P.www, 1);
        const char *debug[] = { "--log-level", "debug", NULL };
        if (start(P.ec, P.ec_key, "1", debug)) {
            RUN(test_kernel_tls);
            CHECK(stopped());
        } else {
            CHECK(!"the server for kernel TLS didn't start");
        }
        unsetenv("TLS_STATIC");
    } else {
        printf("skip test_kernel_tls (the tls module isn't loaded: modprobe tls)\n");
    }

    if (start(NULL, NULL, "1", NULL)) {
        RUN(test_plain_without_cert);
        CHECK(stopped());
    } else {
        CHECK(!"the server without a certificate didn't start");
    }

    nftw(dir, remove_one, 16, FTW_DEPTH | FTW_PHYS);
    X509_free(ca_cert);
    EVP_PKEY_free(ca_key);
    printf("%d checks, %d failed\n", checks, failures);
    return failures ? 1 : 0;
}
