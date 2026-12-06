/* An OpenSSL provider for keys that live in the key process.
 *
 * Its keys hold only a public half (a key from OpenSSL's default provider) and a generation
 * number. Its signature operations hash in the worker, then send the digest to the key process
 * and wait for the signature. Everything else about a key (size, curve, matching the certificate)
 * is answered from the public half.
 *
 * It lives in a library context of its own, next to the default provider, with "?provider=default"
 * as the default property query: ordinary lookups (key exchange, ciphers, digests, parsing
 * certificates) always land on the default provider, and only keys made here, asking for
 * "provider=ezkey", use it. A key made here refuses to be exported with its private half, so
 * OpenSSL never moves it to the default provider to sign there; it uses this provider's signing.
 */
#include "tls_internal.h"

#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <openssl/rsa.h>

#include <errno.h>
#include <poll.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

#define PARAM_GEN       "ezkey-gen"
#define SIGN_TIMEOUT_MS 5000

int ezk_chan = -1;

static OSSL_LIB_CTX *libctx;
enum { T_EC = 0, T_RSA = 1 };
static const char *const type_names[] = { "EC", "RSA" };
static EVP_KEYMGMT *inner[2]; /* the default provider's, for the lists of gettable parameters */

typedef struct key {
    int type;
    EVP_PKEY *pub;
    unsigned gen;
} key;

/* ---- Key management ---- */

static void *key_new(int type)
{
    key *k = calloc(1, sizeof *k);
    if (k)
        k->type = type;
    return k;
}

static void *ec_new(void *provctx)
{
    (void)provctx;
    return key_new(T_EC);
}

static void *rsa_new(void *provctx)
{
    (void)provctx;
    return key_new(T_RSA);
}

static void key_free(void *kd)
{
    key *k = kd;
    if (!k)
        return;
    EVP_PKEY_free(k->pub);
    free(k);
}

static int key_has(const void *kd, int selection)
{
    const key *k = kd;
    (void)selection;
    return k && k->pub;
}

static int key_match(const void *a, const void *b, int selection)
{
    const key *x = a, *y = b;
    (void)selection;
    return x && y && x->pub && y->pub && EVP_PKEY_eq(x->pub, y->pub) == 1;
}

static int key_import(void *kd, int selection, const OSSL_PARAM params[])
{
    key *k = kd;
    if (!k)
        return 0;
    const OSSL_PARAM *g = OSSL_PARAM_locate_const(params, PARAM_GEN);
    if (g && !OSSL_PARAM_get_uint(g, &k->gen))
        return 0;
    EVP_PKEY_CTX *pc = EVP_PKEY_CTX_new_from_name(libctx, type_names[k->type], "provider=default");
    EVP_PKEY *pub = NULL;
    int what = (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) ? EVP_PKEY_PUBLIC_KEY : EVP_PKEY_KEY_PARAMETERS;
    int ok = pc && EVP_PKEY_fromdata_init(pc) > 0 &&
             EVP_PKEY_fromdata(pc, &pub, what, (OSSL_PARAM *)params) > 0;
    EVP_PKEY_CTX_free(pc);
    if (!ok)
        return 0;
    EVP_PKEY_free(k->pub);
    k->pub = pub;
    return 1;
}

static const OSSL_PARAM ec_types[] = {
    OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_EC_ENCODING, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT, NULL, 0),
    OSSL_PARAM_uint(PARAM_GEN, NULL),
    OSSL_PARAM_END
};
static const OSSL_PARAM rsa_types[] = {
    OSSL_PARAM_BN(OSSL_PKEY_PARAM_RSA_N, NULL, 0),
    OSSL_PARAM_BN(OSSL_PKEY_PARAM_RSA_E, NULL, 0),
    OSSL_PARAM_uint(PARAM_GEN, NULL),
    OSSL_PARAM_END
};

static const OSSL_PARAM *ec_io_types(int selection)
{
    (void)selection;
    return ec_types;
}

static const OSSL_PARAM *rsa_io_types(int selection)
{
    (void)selection;
    return rsa_types;
}

static int key_export(void *kd, int selection, OSSL_CALLBACK *cb, void *arg)
{
    key *k = kd;
    /* The private half isn't here, and pretending otherwise would have OpenSSL sign elsewhere. */
    if (!k || !k->pub || (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY))
        return 0;
    return EVP_PKEY_export(k->pub, selection, cb, arg);
}

static int key_get_params(void *kd, OSSL_PARAM params[])
{
    key *k = kd;
    return k && k->pub && EVP_PKEY_get_params(k->pub, params);
}

static const OSSL_PARAM *ec_gettable(void *provctx)
{
    (void)provctx;
    return EVP_KEYMGMT_gettable_params(inner[T_EC]);
}

static const OSSL_PARAM *rsa_gettable(void *provctx)
{
    (void)provctx;
    return EVP_KEYMGMT_gettable_params(inner[T_RSA]);
}

static const char *ec_operation(int op)
{
    return op == OSSL_OP_SIGNATURE ? "ECDSA" : NULL;
}

static const char *rsa_operation(int op)
{
    return op == OSSL_OP_SIGNATURE ? "RSA" : NULL;
}

static void *key_dup(const void *kd, int selection)
{
    const key *k = kd;
    (void)selection;
    key *d = key_new(k->type);
    if (!d)
        return NULL;
    if (k->pub && !EVP_PKEY_up_ref(k->pub)) {
        free(d);
        return NULL;
    }
    d->pub = k->pub;
    d->gen = k->gen;
    return d;
}

#define FN(f) ((void (*)(void))(f))
#define KEYMGMT_COMMON                                              \
    { OSSL_FUNC_KEYMGMT_FREE, FN(key_free) },                       \
    { OSSL_FUNC_KEYMGMT_HAS, FN(key_has) },                         \
    { OSSL_FUNC_KEYMGMT_MATCH, FN(key_match) },                     \
    { OSSL_FUNC_KEYMGMT_IMPORT, FN(key_import) },                   \
    { OSSL_FUNC_KEYMGMT_EXPORT, FN(key_export) },                   \
    { OSSL_FUNC_KEYMGMT_GET_PARAMS, FN(key_get_params) },           \
    { OSSL_FUNC_KEYMGMT_DUP, FN(key_dup) }

static const OSSL_DISPATCH ec_keymgmt[] = {
    { OSSL_FUNC_KEYMGMT_NEW, FN(ec_new) },
    KEYMGMT_COMMON,
    { OSSL_FUNC_KEYMGMT_IMPORT_TYPES, FN(ec_io_types) },
    { OSSL_FUNC_KEYMGMT_EXPORT_TYPES, FN(ec_io_types) },
    { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, FN(ec_gettable) },
    { OSSL_FUNC_KEYMGMT_QUERY_OPERATION_NAME, FN(ec_operation) },
    { 0, NULL }
};
static const OSSL_DISPATCH rsa_keymgmt[] = {
    { OSSL_FUNC_KEYMGMT_NEW, FN(rsa_new) },
    KEYMGMT_COMMON,
    { OSSL_FUNC_KEYMGMT_IMPORT_TYPES, FN(rsa_io_types) },
    { OSSL_FUNC_KEYMGMT_EXPORT_TYPES, FN(rsa_io_types) },
    { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, FN(rsa_gettable) },
    { OSSL_FUNC_KEYMGMT_QUERY_OPERATION_NAME, FN(rsa_operation) },
    { 0, NULL }
};

/* ---- Signing ---- */

typedef struct sig {
    key *k;
    int pad;     /* RSA: RSA_PKCS1_PADDING or RSA_PKCS1_PSS_PADDING */
    int saltlen; /* RSA-PSS */
    char md[32], mgf1[32];
    EVP_MD_CTX *mdctx;
} sig;

static void *sig_new(void *provctx, const char *propq)
{
    (void)provctx;
    (void)propq;
    sig *s = calloc(1, sizeof *s);
    if (s) {
        s->pad = RSA_PKCS1_PADDING;
        s->saltlen = RSA_PSS_SALTLEN_DIGEST;
    }
    return s;
}

static void sig_free(void *c)
{
    sig *s = c;
    if (!s)
        return;
    EVP_MD_CTX_free(s->mdctx);
    free(s);
}

static void *sig_dup(void *c)
{
    const sig *s = c;
    sig *d = malloc(sizeof *d);
    if (!d)
        return NULL;
    *d = *s;
    d->mdctx = NULL;
    if (s->mdctx && (!(d->mdctx = EVP_MD_CTX_new()) || !EVP_MD_CTX_copy_ex(d->mdctx, s->mdctx))) {
        sig_free(d);
        return NULL;
    }
    return d;
}

static int set_md(char *out, size_t n, const char *name)
{
    EVP_MD *md = EVP_MD_fetch(libctx, name && *name ? name : "SHA256", "provider=default");
    if (!md)
        return 0;
    snprintf(out, n, "%s", EVP_MD_get0_name(md));
    EVP_MD_free(md);
    return 1;
}

static int param_str(const OSSL_PARAM *p, const char **v)
{
    return p->data_type == OSSL_PARAM_UTF8_STRING && OSSL_PARAM_get_utf8_string_ptr(p, v);
}

static int sig_set_params(void *c, const OSSL_PARAM params[])
{
    sig *s = c;
    const OSSL_PARAM *p;
    const char *v;
    if (!params)
        return 1;
    if ((p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_DIGEST)) &&
        (!param_str(p, &v) || !set_md(s->md, sizeof s->md, v)))
        return 0;
    if ((p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_MGF1_DIGEST)) &&
        (!param_str(p, &v) || !set_md(s->mgf1, sizeof s->mgf1, v)))
        return 0;
    if ((p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_PAD_MODE))) {
        int pad = -1;
        if (param_str(p, &v))
            pad = strcmp(v, OSSL_PKEY_RSA_PAD_MODE_PKCSV15) == 0 ? RSA_PKCS1_PADDING
                  : strcmp(v, OSSL_PKEY_RSA_PAD_MODE_PSS) == 0   ? RSA_PKCS1_PSS_PADDING
                                                                 : -1;
        else if (!OSSL_PARAM_get_int(p, &pad))
            return 0;
        if (pad != RSA_PKCS1_PADDING && pad != RSA_PKCS1_PSS_PADDING)
            return 0;
        s->pad = pad;
    }
    if ((p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_PSS_SALTLEN))) {
        int len;
        if (param_str(p, &v)) {
            char *end;
            if (strcmp(v, OSSL_PKEY_RSA_PSS_SALT_LEN_DIGEST) == 0)
                len = RSA_PSS_SALTLEN_DIGEST;
            else if (strcmp(v, OSSL_PKEY_RSA_PSS_SALT_LEN_MAX) == 0 || strcmp(v, OSSL_PKEY_RSA_PSS_SALT_LEN_AUTO) == 0)
                len = RSA_PSS_SALTLEN_MAX;
            else if ((len = (int)strtol(v, &end, 10)) < 0 || *end || end == v)
                return 0;
        } else if (!OSSL_PARAM_get_int(p, &len)) {
            return 0;
        }
        if (len < -4 || len > 1024)
            return 0;
        s->saltlen = len;
    }
    return 1;
}

static const OSSL_PARAM settable[] = {
    OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_PROPERTIES, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_PAD_MODE, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_PSS_SALTLEN, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_MGF1_DIGEST, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_MGF1_PROPERTIES, NULL, 0),
    OSSL_PARAM_END
};
static const OSSL_PARAM gettable[] = {
    OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST, NULL, 0),
    OSSL_PARAM_END
};

static const OSSL_PARAM *sig_settable(void *c, void *provctx)
{
    (void)c;
    (void)provctx;
    return settable;
}

static const OSSL_PARAM *sig_gettable(void *c, void *provctx)
{
    (void)c;
    (void)provctx;
    return gettable;
}

static int sig_get_params(void *c, OSSL_PARAM params[])
{
    sig *s = c;
    OSSL_PARAM *p = OSSL_PARAM_locate(params, OSSL_SIGNATURE_PARAM_DIGEST);
    return !p || OSSL_PARAM_set_utf8_string(p, s->md);
}

static int sig_sign_init(void *c, void *provkey, const OSSL_PARAM params[])
{
    sig *s = c;
    if (provkey)
        s->k = provkey;
    if (!s->k || (!s->md[0] && !set_md(s->md, sizeof s->md, NULL)))
        return 0;
    return sig_set_params(s, params);
}

static int sig_dsign_init(void *c, const char *mdname, void *provkey, const OSSL_PARAM params[])
{
    sig *s = c;
    if (!set_md(s->md, sizeof s->md, mdname) || !sig_sign_init(s, provkey, params))
        return 0;
    EVP_MD *md = EVP_MD_fetch(libctx, s->md, "provider=default");
    if (!s->mdctx)
        s->mdctx = EVP_MD_CTX_new();
    int ok = md && s->mdctx && EVP_DigestInit_ex2(s->mdctx, md, NULL);
    EVP_MD_free(md);
    return ok;
}

static uint64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

/* Sends the digest to the key process and waits for the signature. */
static int remote_sign(const sig *s, const unsigned char *dgst, size_t dlen, unsigned char *out,
                       size_t *outlen, size_t outsize)
{
    static uint32_t last_id;
    if (ezk_chan < 0 || dlen == 0 || dlen > sizeof ((kp_sign_req *)0)->digest)
        return 0;
    kp_sign_req rq;
    memset(&rq, 0, sizeof rq);
    rq.id = ++last_id;
    rq.gen = s->k->gen;
    rq.kind = s->k->type == T_EC ? KP_ECDSA : s->pad == RSA_PKCS1_PSS_PADDING ? KP_RSA_PSS : KP_RSA_PKCS1;
    rq.dlen = (uint8_t)dlen;
    rq.saltlen = (int16_t)s->saltlen;
    snprintf(rq.md, sizeof rq.md, "%s", s->md);
    snprintf(rq.mgf1, sizeof rq.mgf1, "%s", s->mgf1[0] ? s->mgf1 : s->md);
    memcpy(rq.digest, dgst, dlen);
    if (send(ezk_chan, &rq, sizeof rq, MSG_NOSIGNAL) != (ssize_t)sizeof rq)
        return 0;
    uint64_t deadline = now_ms() + SIGN_TIMEOUT_MS;
    for (;;) {
        uint64_t now = now_ms();
        if (now >= deadline)
            return 0;
        struct pollfd pfd = { .fd = ezk_chan, .events = POLLIN };
        int r = poll(&pfd, 1, (int)(deadline - now));
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            return 0;
        kp_sign_rep rp;
        ssize_t n = recv(ezk_chan, &rp, sizeof rp, MSG_DONTWAIT);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))
            continue;
        if (n < (ssize_t)offsetof(kp_sign_rep, sig))
            return 0;
        if (rp.id != rq.id)
            continue; /* a late answer to a request that timed out */
        if (rp.status != 0 || rp.siglen > (size_t)n - offsetof(kp_sign_rep, sig) || rp.siglen > outsize)
            return 0;
        memcpy(out, rp.sig, rp.siglen);
        *outlen = rp.siglen;
        return 1;
    }
}

static int sig_size(const sig *s, size_t *siglen)
{
    int n = EVP_PKEY_get_size(s->k->pub);
    if (n <= 0)
        return 0;
    *siglen = (size_t)n;
    return 1;
}

static int sig_sign(void *c, unsigned char *out, size_t *siglen, size_t sigsize, const unsigned char *tbs,
                    size_t tbslen)
{
    sig *s = c;
    if (!out)
        return sig_size(s, siglen);
    return remote_sign(s, tbs, tbslen, out, siglen, sigsize);
}

static int sig_dsign_update(void *c, const unsigned char *data, size_t len)
{
    sig *s = c;
    return s->mdctx && EVP_DigestUpdate(s->mdctx, data, len);
}

static int sig_dsign_final(void *c, unsigned char *out, size_t *siglen, size_t sigsize)
{
    sig *s = c;
    if (!out)
        return sig_size(s, siglen);
    unsigned char d[EVP_MAX_MD_SIZE];
    unsigned dl = 0;
    return s->mdctx && EVP_DigestFinal_ex(s->mdctx, d, &dl) && remote_sign(s, d, dl, out, siglen, sigsize);
}

static const OSSL_DISPATCH sig_fns[] = {
    { OSSL_FUNC_SIGNATURE_NEWCTX, FN(sig_new) },
    { OSSL_FUNC_SIGNATURE_FREECTX, FN(sig_free) },
    { OSSL_FUNC_SIGNATURE_DUPCTX, FN(sig_dup) },
    { OSSL_FUNC_SIGNATURE_SIGN_INIT, FN(sig_sign_init) },
    { OSSL_FUNC_SIGNATURE_SIGN, FN(sig_sign) },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT, FN(sig_dsign_init) },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_UPDATE, FN(sig_dsign_update) },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_FINAL, FN(sig_dsign_final) },
    { OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS, FN(sig_get_params) },
    { OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS, FN(sig_gettable) },
    { OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS, FN(sig_set_params) },
    { OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS, FN(sig_settable) },
    { 0, NULL }
};

/* ---- The provider ---- */

static const OSSL_ALGORITHM keymgmt_algs[] = {
    { "EC:id-ecPublicKey:1.2.840.10045.2.1", "provider=ezkey", ec_keymgmt, "EC key in the key process" },
    { "RSA:rsaEncryption:1.2.840.113549.1.1.1", "provider=ezkey", rsa_keymgmt, "RSA key in the key process" },
    { NULL, NULL, NULL, NULL }
};
static const OSSL_ALGORITHM signature_algs[] = {
    { "ECDSA", "provider=ezkey", sig_fns, "ECDSA by the key process" },
    { "RSA:rsaEncryption:1.2.840.113549.1.1.1", "provider=ezkey", sig_fns, "RSA by the key process" },
    { NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM *prov_query(void *provctx, int op, int *no_cache)
{
    (void)provctx;
    *no_cache = 0;
    return op == OSSL_OP_KEYMGMT ? keymgmt_algs : op == OSSL_OP_SIGNATURE ? signature_algs : NULL;
}

static const OSSL_DISPATCH prov_fns[] = {
    { OSSL_FUNC_PROVIDER_QUERY_OPERATION, FN(prov_query) },
    { 0, NULL }
};

static int prov_init(const OSSL_CORE_HANDLE *handle, const OSSL_DISPATCH *in, const OSSL_DISPATCH **out,
                     void **provctx)
{
    (void)in;
    *out = prov_fns;
    *provctx = (void *)handle;
    return 1;
}

int ezk_provider_load(OSSL_LIB_CTX *lc)
{
    libctx = lc;
    if (!OSSL_PROVIDER_load(lc, "default") || !OSSL_PROVIDER_add_builtin(lc, "ezkey", prov_init) ||
        !OSSL_PROVIDER_load(lc, "ezkey") || !EVP_set_default_properties(lc, "?provider=default"))
        return -1;
    inner[T_EC] = EVP_KEYMGMT_fetch(lc, "EC", "provider=default");
    inner[T_RSA] = EVP_KEYMGMT_fetch(lc, "RSA", "provider=default");
    return inner[T_EC] && inner[T_RSA] ? 0 : -1;
}

EVP_PKEY *ezk_remote_key(OSSL_LIB_CTX *lc, EVP_PKEY *pub, unsigned gen)
{
    const char *type = EVP_PKEY_is_a(pub, "EC") ? "EC" : EVP_PKEY_is_a(pub, "RSA") ? "RSA" : NULL;
    if (!type)
        return NULL;
    OSSL_PARAM *params = NULL, *all = NULL;
    OSSL_PARAM extra[] = { OSSL_PARAM_construct_uint(PARAM_GEN, &gen), OSSL_PARAM_construct_end() };
    EVP_PKEY_CTX *pc = NULL;
    EVP_PKEY *out = NULL;
    if (EVP_PKEY_todata(pub, EVP_PKEY_PUBLIC_KEY, &params) > 0 && (all = OSSL_PARAM_merge(params, extra)) &&
        (pc = EVP_PKEY_CTX_new_from_name(lc, type, "provider=ezkey")) && EVP_PKEY_fromdata_init(pc) > 0 &&
        EVP_PKEY_fromdata(pc, &out, EVP_PKEY_PUBLIC_KEY, all) <= 0)
        out = NULL;
    EVP_PKEY_CTX_free(pc);
    OSSL_PARAM_free(all);
    OSSL_PARAM_free(params);
    return out;
}
