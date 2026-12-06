/* The TLS add-on: OpenSSL behind ezweb's TLS driver interface (<ez/tls_driver.h>).
 *
 * The master starts the key process (keyproc.c), gets the certificate chain from it, and builds
 * the SSL_CTX that every worker inherits when it forks. That SSL_CTX's "private key" is a key from
 * keyprov.c: the public half, which signs by asking the key process. Each worker gets a socket of
 * its own to the key process, handed over between fork_prepare() and fork_child().
 *
 * Session ticket keys live in memory shared by the master, which makes a new one every 6 hours,
 * and the workers, which use the newest to issue tickets and any of the last three to accept them.
 */
#include "ez/tls.h"
#include "tls_internal.h"

#include <ez/tls_driver.h>

#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include <errno.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define ROTATE_MS        (6ull * 3600 * 1000) /* a new session ticket key this often */
#define TICKET_LIFETIME  (12 * 3600)           /* seconds a session ticket is good for */
#define EXPIRY_WARN_DAYS 14
#define REPLY_TIMEOUT_MS 10000

typedef struct tkey {
    unsigned char name[16], aes[32], hmac[32];
    bool set;
} tkey;

/* In shared memory: written by the master, read by the workers. */
typedef struct tickets {
    unsigned seq; /* odd while the master is changing the keys */
    unsigned cur; /* the key new tickets use */
    tkey k[3];
} tickets;

static struct {
    bool used; /* ez_tls() was called */
    ez_tls_opts opts;
    char hsts[48];
    bool on; /* start() turned HTTPS on */
    OSSL_LIB_CTX *lc;
    SSL_CTX *ctx;
    EVP_CIPHER *ticket_cipher;
    pid_t key_pid;
    int ctl;        /* the master's control socket to the key process */
    int child_chan; /* the next worker's socket, between fork_prepare() and the fork */
    bool chacha_first;
    tickets *tk;
    uint64_t rotate_at, expiry_check_at;
    time_t not_after;
} T = { .ctl = -1, .child_chan = -1 };

static uint64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

/* OpenSSL's most recent error, as text, and an empty queue. */
static const char *ssl_error(char *buf, size_t n)
{
    unsigned long e = ERR_peek_last_error();
    if (e) {
        const char *reason = ERR_reason_error_string(e);
        snprintf(buf, n, "%s", reason ? reason : "unknown error");
    } else {
        snprintf(buf, n, "%s", errno ? strerror(errno) : "unknown error");
    }
    ERR_clear_error();
    return buf;
}

/* ---- The processor: is AES fast here? ---- */

static bool cpu_has_aes(void)
{
#if defined(__x86_64__) || defined(__i386__)
    __builtin_cpu_init();
    return __builtin_cpu_supports("aes") && __builtin_cpu_supports("pclmul");
#elif defined(__aarch64__) && defined(HWCAP_AES) && defined(HWCAP_PMULL)
    unsigned long hw = getauxval(AT_HWCAP);
    return (hw & HWCAP_AES) && (hw & HWCAP_PMULL);
#elif defined(__arm__) && defined(HWCAP2_AES) && defined(HWCAP2_PMULL)
    unsigned long hw = getauxval(AT_HWCAP2);
    return (hw & HWCAP2_AES) && (hw & HWCAP2_PMULL);
#else
    return false;
#endif
}

static bool kernel_tls_available(void)
{
    char buf[256] = "";
    FILE *f = fopen("/proc/sys/net/ipv4/tcp_available_ulp", "re");
    if (!f)
        return false;
    bool found = fgets(buf, sizeof buf, f) && strstr(buf, "tls");
    fclose(f);
    return found;
}

/* ---- Session tickets ---- */

static bool new_ticket_key(tkey *k)
{
    k->set = RAND_bytes_ex(T.lc, k->name, sizeof k->name, 0) > 0 &&
             RAND_bytes_ex(T.lc, k->aes, sizeof k->aes, 0) > 0 &&
             RAND_bytes_ex(T.lc, k->hmac, sizeof k->hmac, 0) > 0;
    return k->set;
}

static void rotate_ticket_keys(void)
{
    tickets *t = T.tk;
    unsigned seq = __atomic_load_n(&t->seq, __ATOMIC_RELAXED);
    __atomic_store_n(&t->seq, seq + 1, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    unsigned next = (t->cur + 1) % 3;
    if (new_ticket_key(&t->k[next]))
        t->cur = next;
    else
        ez_log(EZ_LOG_ERROR, "HTTPS: no random numbers for a session ticket key");
    __atomic_store_n(&t->seq, seq + 2, __ATOMIC_RELEASE);
}

/* A consistent copy of the keys, or false if the master never finished changing them. */
static bool read_ticket_keys(tkey out[3], unsigned *cur)
{
    const tickets *t = T.tk;
    for (int tries = 0; t && tries < 10000; tries++) {
        unsigned s1 = __atomic_load_n(&t->seq, __ATOMIC_ACQUIRE);
        if (s1 & 1) {
            sched_yield();
            continue;
        }
        memcpy(out, t->k, sizeof t->k);
        *cur = t->cur;
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__atomic_load_n(&t->seq, __ATOMIC_RELAXED) == s1)
            return out[*cur].set;
    }
    return false;
}

static int ticket_hmac(EVP_MAC_CTX *h, unsigned char *key)
{
    OSSL_PARAM p[] = {
        OSSL_PARAM_construct_octet_string(OSSL_MAC_PARAM_KEY, key, 32),
        OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, (char *)"SHA256", 0),
        OSSL_PARAM_construct_end(),
    };
    return EVP_MAC_CTX_set_params(h, p);
}

static int ticket_cb(SSL *s, unsigned char name[16], unsigned char *iv, EVP_CIPHER_CTX *cctx,
                     EVP_MAC_CTX *hctx, int enc)
{
    (void)s;
    tkey keys[3];
    unsigned cur = 0;
    int rc = 0; /* no ticket, or a full handshake: never a failed one */
    if (read_ticket_keys(keys, &cur)) {
        if (enc) {
            tkey *k = &keys[cur];
            memcpy(name, k->name, sizeof k->name);
            if (RAND_bytes_ex(T.lc, iv, 16, 0) > 0 &&
                EVP_EncryptInit_ex2(cctx, T.ticket_cipher, k->aes, iv, NULL) && ticket_hmac(hctx, k->hmac))
                rc = 1;
        } else {
            for (unsigned i = 0; i < 3; i++) {
                if (!keys[i].set || memcmp(keys[i].name, name, sizeof keys[i].name) != 0)
                    continue;
                if (EVP_DecryptInit_ex2(cctx, T.ticket_cipher, keys[i].aes, iv, NULL) &&
                    ticket_hmac(hctx, keys[i].hmac))
                    rc = i == cur ? 1 : 2; /* 2: good, but send a ticket under the newest key */
                break;
            }
        }
    }
    OPENSSL_cleanse(keys, sizeof keys);
    return rc;
}

/* ---- The SSL_CTX the workers inherit ---- */

static int alpn_cb(SSL *s, const unsigned char **out, unsigned char *outlen, const unsigned char *in,
                   unsigned int inlen, void *arg)
{
    (void)s;
    (void)arg;
    static const unsigned char ours[] = "\x08http/1.1";
    if (SSL_select_next_proto((unsigned char **)out, outlen, ours, sizeof ours - 1, in, inlen) ==
        OPENSSL_NPN_NEGOTIATED)
        return SSL_TLSEXT_ERR_OK;
    return SSL_TLSEXT_ERR_NOACK; /* carry on without ALPN: the client gets HTTP/1.1 */
}

static void describe_cert(X509 *leaf, char *out, size_t n)
{
    char name[128] = "";
    int names = 0;
    GENERAL_NAMES *sans = X509_get_ext_d2i(leaf, NID_subject_alt_name, NULL, NULL);
    for (int i = 0; sans && i < sk_GENERAL_NAME_num(sans); i++) {
        GENERAL_NAME *g = sk_GENERAL_NAME_value(sans, i);
        if (g->type != GEN_DNS)
            continue;
        if (names++ == 0)
            snprintf(name, sizeof name, "%.*s", ASN1_STRING_length(g->d.dNSName),
                     (const char *)ASN1_STRING_get0_data(g->d.dNSName));
    }
    GENERAL_NAMES_free(sans);
    if (!names)
        X509_NAME_get_text_by_NID(X509_get_subject_name(leaf), NID_commonName, name, sizeof name);
    for (char *p = name; *p; p++)
        if ((unsigned char)*p < 0x20 || (unsigned char)*p > 0x7e)
            *p = '?';

    char kind[80] = "a key";
    EVP_PKEY *pub = X509_get0_pubkey(leaf);
    if (pub && EVP_PKEY_is_a(pub, "RSA")) {
        snprintf(kind, sizeof kind, "RSA %d", EVP_PKEY_get_bits(pub));
    } else if (pub && EVP_PKEY_is_a(pub, "EC")) {
        char group[64] = "";
        EVP_PKEY_get_group_name(pub, group, sizeof group, NULL);
        const char *nist = EC_curve_nid2nist(OBJ_txt2nid(group));
        snprintf(kind, sizeof kind, "ECDSA %s", nist ? nist : group);
    }

    char until[32] = "?";
    struct tm tm;
    if (ASN1_TIME_to_tm(X509_get0_notAfter(leaf), &tm)) {
        T.not_after = timegm(&tm);
        strftime(until, sizeof until, "%Y-%m-%d", &tm);
    }
    char more[32] = "";
    if (names > 1)
        snprintf(more, sizeof more, " and %d more name%s", names - 1, names > 2 ? "s" : "");
    snprintf(out, n, "certificate for %s%s, %s, valid until %s", name[0] ? name : "(no name)", more, kind,
             until);
}

static SSL_CTX *build_ctx(const char *pem, size_t pem_len, unsigned gen, char *about, size_t about_n)
{
    char err[160];
    SSL_CTX *ctx = SSL_CTX_new_ex(T.lc, NULL, TLS_server_method());
    BIO *b = BIO_new_mem_buf(pem, (int)pem_len);
    STACK_OF(X509_INFO) *infos = b ? PEM_X509_INFO_read_bio_ex(b, NULL, NULL, NULL, T.lc, NULL) : NULL;
    EVP_PKEY *key = NULL;
    if (!ctx || !infos || sk_X509_INFO_num(infos) < 1 || !sk_X509_INFO_value(infos, 0)->x509) {
        ez_log(EZ_LOG_ERROR, "HTTPS: can't read the certificates: %s", ssl_error(err, sizeof err));
        goto fail;
    }
    bool chacha = T.chacha_first;
    SSL_CTX_set_min_proto_version(ctx, T.opts.tls13_only ? TLS1_3_VERSION : TLS1_2_VERSION);
    SSL_CTX_set_security_level(ctx, 2);
    SSL_CTX_set_options(ctx, SSL_OP_NO_RENEGOTIATION | SSL_OP_CIPHER_SERVER_PREFERENCE |
                                 SSL_OP_IGNORE_UNEXPECTED_EOF | SSL_OP_NO_COMPRESSION | SSL_OP_ENABLE_KTLS |
                                 (chacha ? 0 : SSL_OP_PRIORITIZE_CHACHA));
    SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER |
                              SSL_MODE_RELEASE_BUFFERS);
    static const char aes13[] = "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256";
    static const char chacha13[] = "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384";
    static const char aes12[] = "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
                                "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
                                "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305";
    static const char chacha12[] = "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:"
                                   "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
                                   "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384";
    if (!SSL_CTX_set_ciphersuites(ctx, chacha ? chacha13 : aes13) ||
        !SSL_CTX_set_cipher_list(ctx, chacha ? chacha12 : aes12)) {
        ez_log(EZ_LOG_ERROR, "HTTPS: can't set the ciphers: %s", ssl_error(err, sizeof err));
        goto fail;
    }
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF); /* tickets only: they work in any worker */
    SSL_CTX_set_timeout(ctx, TICKET_LIFETIME);
    SSL_CTX_set_tlsext_ticket_key_evp_cb(ctx, ticket_cb);
    SSL_CTX_set_alpn_select_cb(ctx, alpn_cb, NULL);

    X509 *leaf = sk_X509_INFO_value(infos, 0)->x509;
    if (!SSL_CTX_use_certificate(ctx, leaf)) {
        ez_log(EZ_LOG_ERROR, "HTTPS: can't use the certificate: %s", ssl_error(err, sizeof err));
        goto fail;
    }
    for (int i = 1; i < sk_X509_INFO_num(infos); i++) {
        X509 *x = sk_X509_INFO_value(infos, i)->x509;
        if (x && !SSL_CTX_add1_chain_cert(ctx, x)) {
            ez_log(EZ_LOG_ERROR, "HTTPS: can't add a chain certificate: %s", ssl_error(err, sizeof err));
            goto fail;
        }
    }
    key = ezk_remote_key(T.lc, X509_get0_pubkey(leaf), gen);
    if (!key || !SSL_CTX_use_PrivateKey(ctx, key) || !SSL_CTX_check_private_key(ctx)) {
        ez_log(EZ_LOG_ERROR, "HTTPS: can't use the key process's key: %s", ssl_error(err, sizeof err));
        goto fail;
    }
    describe_cert(leaf, about, about_n);
    EVP_PKEY_free(key);
    sk_X509_INFO_pop_free(infos, X509_INFO_free);
    BIO_free(b);
    return ctx;
fail:
    EVP_PKEY_free(key);
    if (infos)
        sk_X509_INFO_pop_free(infos, X509_INFO_free);
    BIO_free(b);
    SSL_CTX_free(ctx);
    return NULL;
}

/* ---- Talking to the key process ---- */

static int read_all(int fd, void *buf, size_t n, uint64_t deadline)
{
    char *p = buf;
    while (n) {
        uint64_t now = now_ms();
        if (now >= deadline) {
            errno = ETIMEDOUT;
            return -1;
        }
        struct pollfd pfd = { .fd = fd, .events = POLLIN };
        int r = poll(&pfd, 1, (int)(deadline - now));
        if (r < 0 && errno == EINTR)
            continue;
        if (r < 0)
            return -1;
        if (r == 0) {
            errno = ETIMEDOUT;
            return -1;
        }
        ssize_t got = read(fd, p, n);
        if (got < 0 && (errno == EINTR || errno == EAGAIN))
            continue;
        if (got < 0)
            return -1;
        if (got == 0) {
            errno = EPIPE;
            return -1;
        }
        p += got;
        n -= (size_t)got;
    }
    return 0;
}

static int read_reply(unsigned *gen, char **pem, size_t *pem_len)
{
    kp_reply rep;
    uint64_t deadline = now_ms() + REPLY_TIMEOUT_MS;
    if (read_all(T.ctl, &rep, sizeof rep, deadline) != 0) {
        ez_log(EZ_LOG_ERROR, "HTTPS: no answer from the key process: %s", strerror(errno));
        return -1;
    }
    rep.err[sizeof rep.err - 1] = '\0';
    if (rep.status != 0) {
        ez_log(EZ_LOG_ERROR, "HTTPS: %s", rep.err);
        return -1;
    }
    if (rep.pem_len == 0 || rep.pem_len > KP_MAX_PEM) {
        ez_log(EZ_LOG_ERROR, "HTTPS: a garbled answer from the key process");
        return -1;
    }
    char *buf = malloc(rep.pem_len + 1);
    if (!buf || read_all(T.ctl, buf, rep.pem_len, deadline) != 0) {
        ez_log(EZ_LOG_ERROR, "HTTPS: no certificates from the key process");
        free(buf);
        return -1;
    }
    buf[rep.pem_len] = '\0';
    *gen = rep.gen;
    *pem = buf;
    *pem_len = rep.pem_len;
    return 0;
}

static void stop_key_process(void)
{
    if (T.ctl >= 0) {
        close(T.ctl); /* it exits when its control socket closes */
        T.ctl = -1;
    }
    if (T.key_pid <= 0)
        return;
    for (int i = 0; i < 100; i++) {
        if (waitpid(T.key_pid, NULL, WNOHANG) != 0)
            goto done;
        struct timespec ts = { 0, 10 * 1000000L };
        nanosleep(&ts, NULL);
    }
    kill(T.key_pid, SIGKILL);
    waitpid(T.key_pid, NULL, 0);
done:
    T.key_pid = 0;
}

static int send_channel(int fd)
{
    kp_msg m = { .type = KP_ADD };
    struct iovec iov = { .iov_base = &m, .iov_len = sizeof m };
    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } u;
    memset(&u, 0, sizeof u);
    struct msghdr mh = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = u.buf, .msg_controllen = sizeof u.buf };
    struct cmsghdr *c = CMSG_FIRSTHDR(&mh);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &fd, sizeof fd);
    return sendmsg(T.ctl, &mh, MSG_NOSIGNAL) == (ssize_t)sizeof m ? 0 : -1;
}

/* ---- The driver: the master ---- */

static void log_ready(const char *what, const char *about)
{
    ez_log(EZ_LOG_INFO, "HTTPS%s: %s; the key is in process %d", what, about, (int)T.key_pid);
}

static int drv_start(void *ctx, const ez_tls_start *info)
{
    (void)ctx;
    const char *cert = info->cert ? info->cert : T.opts.cert;
    const char *key = info->key ? info->key : T.opts.key;
    if (!cert && !key) {
        ez_log(EZ_LOG_INFO, "HTTPS is off: no certificate given (--tls-cert and --tls-key)");
        return 0;
    }
    if (!cert || !key) {
        ez_log(EZ_LOG_ERROR, "HTTPS needs both a certificate (--tls-cert) and its key (--tls-key)");
        return -1;
    }
    char err[160];
    if (!T.lc) {
        T.lc = OSSL_LIB_CTX_new();
        if (!T.lc || ezk_provider_load(T.lc) != 0 ||
            !(T.ticket_cipher = EVP_CIPHER_fetch(T.lc, "AES-256-CBC", NULL))) {
            ez_log(EZ_LOG_ERROR, "HTTPS: can't set OpenSSL up: %s", ssl_error(err, sizeof err));
            return -1;
        }
    }
    bool aes = cpu_has_aes();
    T.chacha_first = T.opts.order == EZ_TLS_ORDER_CHACHA || (T.opts.order == EZ_TLS_ORDER_AUTO && !aes);

    T.key_pid = ezk_spawn(cert, key, info->user, &T.ctl);
    if (T.key_pid < 0) {
        T.key_pid = 0;
        return -1;
    }
    unsigned gen = 0;
    char *pem = NULL;
    size_t pem_len = 0;
    if (read_reply(&gen, &pem, &pem_len) != 0) {
        stop_key_process();
        return -1;
    }
    char about[256];
    T.ctx = build_ctx(pem, pem_len, gen, about, sizeof about);
    free(pem);
    if (!T.ctx) {
        stop_key_process();
        return -1;
    }
    if (!T.tk) {
        void *m = mmap(NULL, sizeof *T.tk, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        if (m == MAP_FAILED) {
            ez_log(EZ_LOG_ERROR, "HTTPS: no shared memory for session tickets: %s", strerror(errno));
            SSL_CTX_free(T.ctx);
            T.ctx = NULL;
            stop_key_process();
            return -1;
        }
        T.tk = m;
        rotate_ticket_keys();
    }
    uint64_t now = now_ms();
    T.rotate_at = now + ROTATE_MS;
    T.expiry_check_at = now;
    log_ready("", about);
    ez_log(EZ_LOG_INFO, "HTTPS: %s first%s; kernel TLS %s", T.chacha_first ? "ChaCha20-Poly1305" : "AES-GCM",
           T.opts.order != EZ_TLS_ORDER_AUTO ? " (as the app asked)"
           : aes                             ? " (this processor has AES instructions)"
                                             : " (this processor has no AES instructions)",
           kernel_tls_available() ? "available" : "off (load the tls module: modprobe tls)");
    T.on = true;
    return 1;
}

static int drv_fork_prepare(void *ctx, unsigned idx)
{
    (void)ctx;
    (void)idx;
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) != 0) {
        ez_log(EZ_LOG_ERROR, "HTTPS: socketpair: %s", strerror(errno));
        return -1;
    }
    int rc = send_channel(sv[1]);
    close(sv[1]);
    if (rc != 0) {
        ez_log(EZ_LOG_ERROR, "HTTPS: can't reach the key process: %s", strerror(errno));
        close(sv[0]);
        return -1;
    }
    T.child_chan = sv[0];
    return 0;
}

static void drv_fork_child(void *ctx, unsigned idx)
{
    (void)ctx;
    (void)idx;
    ezk_chan = T.child_chan;
    T.child_chan = -1;
    if (T.ctl >= 0) { /* only the master may add workers or ask for a reload */
        close(T.ctl);
        T.ctl = -1;
    }
    T.key_pid = 0;
}

static void drv_fork_parent(void *ctx, unsigned idx)
{
    (void)ctx;
    (void)idx;
    if (T.child_chan >= 0)
        close(T.child_chan);
    T.child_chan = -1;
}

static void check_expiry(uint64_t now)
{
    long days = (long)((T.not_after - time(NULL)) / 86400);
    if (T.not_after && T.not_after < time(NULL)) {
        ez_log(EZ_LOG_ERROR, "HTTPS: the certificate has expired; renew it, then reload (SIGHUP)");
        T.expiry_check_at = now + 24ull * 3600 * 1000;
    } else if (T.not_after && days < EXPIRY_WARN_DAYS) {
        ez_log(EZ_LOG_WARN, "HTTPS: the certificate expires in %ld day%s; renew it, then reload (SIGHUP)", days,
               days == 1 ? "" : "s");
        T.expiry_check_at = now + 24ull * 3600 * 1000;
    } else {
        T.expiry_check_at = now + 3600ull * 1000;
    }
}

static void drv_tick(void *ctx)
{
    (void)ctx;
    if (!T.on)
        return;
    uint64_t now = now_ms();
    if (now >= T.rotate_at) {
        rotate_ticket_keys();
        T.rotate_at = now + ROTATE_MS;
    }
    if (now >= T.expiry_check_at)
        check_expiry(now);
}

static int drv_reload(void *ctx)
{
    (void)ctx;
    if (!T.on)
        return 0;
    kp_msg m = { .type = KP_RELOAD };
    if (send(T.ctl, &m, sizeof m, MSG_NOSIGNAL) != (ssize_t)sizeof m) {
        ez_log(EZ_LOG_ERROR, "HTTPS: can't reach the key process: %s", strerror(errno));
        return -1;
    }
    unsigned gen = 0;
    char *pem = NULL;
    size_t pem_len = 0;
    if (read_reply(&gen, &pem, &pem_len) != 0)
        return -1;
    char about[256];
    SSL_CTX *c = build_ctx(pem, pem_len, gen, about, sizeof about);
    free(pem);
    if (!c)
        return -1;
    SSL_CTX_free(T.ctx);
    T.ctx = c;
    T.expiry_check_at = now_ms();
    log_ready(" reloaded", about);
    return 0;
}

static int drv_child_exited(void *ctx, pid_t pid, int status)
{
    (void)ctx;
    if (pid <= 0 || pid != T.key_pid)
        return 0;
    if (WIFSIGNALED(status))
        ez_log(EZ_LOG_ERROR, "HTTPS: the key process (pid %d) was killed by signal %d", (int)pid, WTERMSIG(status));
    else
        ez_log(EZ_LOG_ERROR, "HTTPS: the key process (pid %d) exited with status %d", (int)pid,
               WEXITSTATUS(status));
    T.key_pid = 0;
    if (T.ctl >= 0) {
        close(T.ctl);
        T.ctl = -1;
    }
    return -1; /* no new handshakes can be signed: better to stop and be restarted */
}

static void drv_stop(void *ctx)
{
    (void)ctx;
    stop_key_process();
    SSL_CTX_free(T.ctx);
    T.ctx = NULL;
    T.on = false;
}

/* ---- The driver: connections, in a worker ---- */

static void *drv_accept(void *ctx, int fd)
{
    (void)ctx;
    SSL *s = SSL_new(T.ctx);
    if (!s)
        return NULL;
    if (!SSL_set_fd(s, fd)) {
        SSL_free(s);
        ERR_clear_error();
        return NULL;
    }
    SSL_set_accept_state(s);
    return s;
}

static int drv_handshake(void *conn)
{
    SSL *s = conn;
    ERR_clear_error();
    int r = SSL_do_handshake(s);
    if (r == 1)
        return 0;
    switch (SSL_get_error(s, r)) {
    case SSL_ERROR_WANT_READ: return EZ_TLS_WANT_READ;
    case SSL_ERROR_WANT_WRITE: return EZ_TLS_WANT_WRITE;
    case SSL_ERROR_SSL:
        if (ERR_GET_REASON(ERR_peek_last_error()) == SSL_R_HTTP_REQUEST) {
            ERR_clear_error();
            return EZ_TLS_NOT_TLS;
        }
        break;
    default: break;
    }
    char err[160];
    ez_log(EZ_LOG_DEBUG, "TLS handshake failed: %s", ssl_error(err, sizeof err));
    return EZ_TLS_FAIL;
}

static ssize_t drv_read(void *conn, void *buf, size_t n)
{
    SSL *s = conn;
    size_t got = 0;
    ERR_clear_error();
    if (SSL_read_ex(s, buf, n, &got))
        return (ssize_t)got;
    switch (SSL_get_error(s, 0)) {
    case SSL_ERROR_WANT_READ: return EZ_TLS_WANT_READ;
    case SSL_ERROR_WANT_WRITE: return EZ_TLS_WANT_WRITE;
    case SSL_ERROR_ZERO_RETURN: return EZ_TLS_CLOSED;
    case SSL_ERROR_SYSCALL:
        ERR_clear_error();
        return errno == 0 ? EZ_TLS_CLOSED : EZ_TLS_FAIL;
    default: ERR_clear_error(); return EZ_TLS_FAIL;
    }
}

static ssize_t drv_write(void *conn, const void *buf, size_t n)
{
    SSL *s = conn;
    size_t done = 0;
    ERR_clear_error();
    if (SSL_write_ex(s, buf, n, &done))
        return (ssize_t)done;
    switch (SSL_get_error(s, 0)) {
    case SSL_ERROR_WANT_WRITE: return EZ_TLS_WANT_WRITE;
    case SSL_ERROR_WANT_READ: return EZ_TLS_WANT_READ;
    default: ERR_clear_error(); return EZ_TLS_FAIL;
    }
}

static ssize_t drv_sendfile(void *conn, int fd, off_t off, size_t n)
{
    SSL *s = conn;
    if (!BIO_get_ktls_send(SSL_get_wbio(s)))
        return EZ_TLS_NO_SENDFILE;
    ERR_clear_error();
    ossl_ssize_t r = SSL_sendfile(s, fd, off, n, 0);
    if (r > 0)
        return (ssize_t)r;
    int e = SSL_get_error(s, (int)r);
    ERR_clear_error();
    return e == SSL_ERROR_WANT_WRITE ? EZ_TLS_WANT_WRITE : EZ_TLS_FAIL;
}

static bool drv_pending(void *conn)
{
    return SSL_has_pending(conn) == 1;
}

static void drv_shutdown(void *conn)
{
    SSL *s = conn;
    ERR_clear_error();
    if (SSL_is_init_finished(s))
        SSL_shutdown(s);
    ERR_clear_error();
}

static void drv_free(void *conn)
{
    SSL_free(conn);
    ERR_clear_error();
}

static void drv_describe(void *conn, char *out, size_t n)
{
    SSL *s = conn;
    const char *group = NULL;
#if OPENSSL_VERSION_NUMBER >= 0x30200000L
    group = SSL_get0_group_name(s);
#endif
    snprintf(out, n, "%s %s%s%s%s", SSL_get_version(s), SSL_get_cipher_name(s), group ? " " : "",
             group ? group : "", BIO_get_ktls_send(SSL_get_wbio(s)) ? ", kernel TLS" : "");
}

static const ez_tls_driver driver = {
    .name = "openssl",
    .start = drv_start,
    .fork_prepare = drv_fork_prepare,
    .fork_child = drv_fork_child,
    .fork_parent = drv_fork_parent,
    .tick = drv_tick,
    .reload = drv_reload,
    .child_exited = drv_child_exited,
    .stop = drv_stop,
    .accept = drv_accept,
    .handshake = drv_handshake,
    .read = drv_read,
    .write = drv_write,
    .sendfile = drv_sendfile,
    .pending = drv_pending,
    .shutdown = drv_shutdown,
    .free = drv_free,
    .describe = drv_describe,
};

/* ---- The app's side ---- */

static int hsts(ez_req *req, ez_res *res, ez_next *next, void *ctx)
{
    (void)ctx;
    if (ez_req_is_https(req) && ez_res_header(res, "Strict-Transport-Security", T.hsts) != 0)
        return -1;
    return ez_call_next(next);
}

int ez_tls(ez_app *app, const ez_tls_opts *opts)
{
    if (!app || T.used)
        return -1;
    if (opts)
        T.opts = *opts;
    if (ez_tls_driver_set(app, &driver, NULL) != 0)
        return -1;
    if (T.opts.hsts_max_age > 0) {
        snprintf(T.hsts, sizeof T.hsts, "max-age=%ld", T.opts.hsts_max_age);
        if (ez_use(app, hsts, NULL) != 0)
            return -1;
    }
    T.used = true;
    return 0;
}
