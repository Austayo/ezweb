/* TLS for the Postgres driver, with OpenSSL. See <ez/pg_tls.h>, and ez_pg_tls_ops in pg_internal.h
 * for what each function here has to do. Connections are few and last, so each has an SSL_CTX of its
 * own, and reads the CA's certificates again: a new one is noticed without a restart. */
#include "ez/pg_tls.h"
#include "pg_internal.h"

#include <arpa/inet.h>
#include <errno.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct pg_tls {
    SSL *ssl;
    bool verify;
} pg_tls;

static const char *why(void)
{
    unsigned long e = ERR_peek_last_error();
    const char *s = e ? ERR_reason_error_string(e) : NULL;
    return s ? s : "unknown error";
}

static void tls_close(void *tls, bool say)
{
    pg_tls *t = tls;
    ERR_clear_error();
    if (say)
        (void)SSL_shutdown(t->ssl);
    SSL_free(t->ssl);
    free(t);
    ERR_clear_error();
}

/* Who the server has to be. A name also goes to the server, which may have several databases behind
 * one address. */
static bool set_host(SSL *ssl, const char *host, bool check)
{
    unsigned char ip[sizeof(struct in6_addr)];
    if (inet_pton(AF_INET, host, ip) == 1 || inet_pton(AF_INET6, host, ip) == 1)
        return !check || X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), host) == 1;
    if (check) {
        SSL_set_hostflags(ssl, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
        if (SSL_set1_host(ssl, host) != 1)
            return false;
    }
    return SSL_set_tlsext_host_name(ssl, host) == 1;
}

static void *tls_open(int fd, const ez_pg_params *p, char *err, size_t errlen)
{
    static const unsigned char alpn[] = "\x0apostgresql";
    ERR_clear_error();
    pg_tls *t = calloc(1, sizeof *t);
    SSL_CTX *ctx = t ? SSL_CTX_new(TLS_client_method()) : NULL;
    if (!ctx || SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1) {
        snprintf(err, errlen, "can't start TLS: %s", t ? why() : "out of memory");
        goto fail;
    }
    SSL_CTX_set_options(ctx, SSL_OP_NO_RENEGOTIATION);
    SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    t->verify = p->sslmode >= EZ_PG_SSL_VERIFY_CA || p->sslrootcert[0];
    if (t->verify) {
        const bool own = p->sslrootcert[0] && strcmp(p->sslrootcert, "system") != 0;
        if ((own ? SSL_CTX_load_verify_file(ctx, p->sslrootcert) : SSL_CTX_set_default_verify_paths(ctx)) != 1) {
            snprintf(err, errlen, "can't read the CA certificates in %s: %s", own ? p->sslrootcert : "the system's store",
                     why());
            goto fail;
        }
    }
    SSL_CTX_set_verify(ctx, t->verify ? SSL_VERIFY_PEER : SSL_VERIFY_NONE, NULL);
    t->ssl = SSL_new(ctx);
    if (!t->ssl || SSL_set_fd(t->ssl, fd) != 1 || SSL_set_alpn_protos(t->ssl, alpn, sizeof alpn - 1) != 0 ||
        !set_host(t->ssl, p->host, p->sslmode == EZ_PG_SSL_VERIFY_FULL)) {
        snprintf(err, errlen, "can't start TLS: %s", why());
        goto fail;
    }
    SSL_CTX_free(ctx); /* the connection has its own reference */
    return t;
fail:
    if (t)
        SSL_free(t->ssl);
    SSL_CTX_free(ctx);
    free(t);
    ERR_clear_error();
    return NULL;
}

static int tls_handshake(void *tls, int *wait, char *err, size_t errlen)
{
    pg_tls *t = tls;
    ERR_clear_error();
    errno = 0;
    int r = SSL_connect(t->ssl);
    if (r == 1)
        return 1;
    switch (SSL_get_error(t->ssl, r)) {
    case SSL_ERROR_WANT_READ: *wait = EZ_IO_READ; return 0;
    case SSL_ERROR_WANT_WRITE: *wait = EZ_IO_WRITE; return 0;
    default: break;
    }
    long v = t->verify ? SSL_get_verify_result(t->ssl) : X509_V_OK;
    if (v != X509_V_OK)
        snprintf(err, errlen, "the server's certificate isn't trusted: %s", X509_verify_cert_error_string(v));
    else
        snprintf(err, errlen, "TLS with the server failed: %s",
                 ERR_peek_last_error() ? why() : (errno ? strerror(errno) : "it closed the connection"));
    ERR_clear_error();
    return -1;
}

/* What came of a read or write that returned r <= 0, as recv() and send() would say it. */
static ssize_t no_bytes(pg_tls *t, int r, int *wait)
{
    int saved = errno;
    switch (SSL_get_error(t->ssl, r)) {
    case SSL_ERROR_WANT_READ:
        *wait = EZ_IO_READ;
        errno = EAGAIN;
        break;
    case SSL_ERROR_WANT_WRITE:
        *wait = EZ_IO_WRITE;
        errno = EAGAIN;
        break;
    case SSL_ERROR_ZERO_RETURN: return 0;
    case SSL_ERROR_SYSCALL: errno = saved ? saved : ECONNRESET; break;
    default:
        /* The server went without saying goodbye, as when it crashes. A result that's cut short isn't
         * taken for a whole one: that has an end of its own. */
        errno = ERR_GET_REASON(ERR_peek_last_error()) == SSL_R_UNEXPECTED_EOF_WHILE_READING ? ECONNRESET : EPROTO;
        break;
    }
    return -1;
}

static ssize_t tls_read(void *tls, void *buf, size_t n, int *wait)
{
    pg_tls *t = tls;
    size_t got = 0;
    ERR_clear_error();
    errno = 0;
    int r = SSL_read_ex(t->ssl, buf, n, &got);
    return r == 1 ? (ssize_t)got : no_bytes(t, r, wait);
}

static ssize_t tls_write(void *tls, const void *buf, size_t n, int *wait)
{
    pg_tls *t = tls;
    size_t put = 0;
    ERR_clear_error();
    errno = 0;
    int r = SSL_write_ex(t->ssl, buf, n, &put);
    if (r == 1)
        return (ssize_t)put;
    ssize_t rc = no_bytes(t, r, wait);
    if (rc == 0) { /* the server has closed its side */
        errno = EPIPE;
        rc = -1;
    }
    return rc;
}

/* RFC 5929 section 4.1: the certificate's hash, by the function its signature uses, or SHA-256 where
 * that's MD5 or SHA-1. Ed25519 and the like have none. */
static size_t tls_binding(void *tls, uint8_t out[64])
{
    pg_tls *t = tls;
    X509 *x = SSL_get0_peer_certificate(t->ssl);
    int md = NID_undef;
    unsigned n = 0;
    if (!x || X509_get_signature_info(x, &md, NULL, NULL, NULL) != 1 || md == NID_undef)
        return 0;
    const EVP_MD *h = md == NID_md5 || md == NID_sha1 ? EVP_sha256() : EVP_get_digestbynid(md);
    if (!h || EVP_MD_get_size(h) > 64 || X509_digest(x, h, out, &n) != 1)
        return 0;
    return n;
}

static const ez_pg_tls_ops ops = {
    .open = tls_open,
    .handshake = tls_handshake,
    .read = tls_read,
    .write = tls_write,
    .binding = tls_binding,
    .close = tls_close,
};

const ez_db_driver *ez_pg_tls_driver(void)
{
    return ez_pg_driver_with_tls(&ops);
}
