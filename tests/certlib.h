/* Certificates for the tests that need them, made as they run. Header-only; everything is static. */
#ifndef EZ_CERTLIB_H
#define EZ_CERTLIB_H

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <stdbool.h>
#include <stdio.h>

static bool add_ext(X509 *x, X509 *issuer, int nid, const char *value)
{
    X509V3_CTX v3;
    X509V3_set_ctx_nodb(&v3);
    X509V3_set_ctx(&v3, issuer, x, NULL, NULL, 0);
    X509_EXTENSION *e = X509V3_EXT_nconf_nid(NULL, &v3, nid, value);
    bool ok = e && X509_add_ext(x, e, -1);
    X509_EXTENSION_free(e);
    return ok;
}

/* A certificate for key, good for some days (already over when negative), signed by issuer with
 * issuer_key, for the names in san ("DNS:localhost"). With issuer and san NULL, a CA's own. md is
 * NULL for the keys that have no choice of hash. */
static X509 *issue_cert(EVP_PKEY *key, const char *cn, long serial, const char *san, long days, X509 *issuer,
                        EVP_PKEY *issuer_key, const EVP_MD *md)
{
    X509 *x = X509_new();
    if (!x)
        return NULL;
    const bool ca = !issuer;
    if (ca)
        issuer = x;
    bool ok = X509_set_version(x, X509_VERSION_3) && ASN1_INTEGER_set(X509_get_serialNumber(x), serial) &&
              X509_gmtime_adj(X509_getm_notBefore(x), days < 0 ? 2 * days * 86400 : -3600) &&
              X509_gmtime_adj(X509_getm_notAfter(x), days * 86400) && X509_set_pubkey(x, key) &&
              X509_NAME_add_entry_by_txt(X509_get_subject_name(x), "CN", MBSTRING_ASC, (const unsigned char *)cn,
                                         -1, -1, 0) &&
              X509_set_issuer_name(x, X509_get_subject_name(issuer)) &&
              add_ext(x, issuer, NID_basic_constraints, ca ? "critical,CA:TRUE" : "CA:FALSE") &&
              add_ext(x, issuer, NID_subject_key_identifier, "hash");
    if (ok && ca)
        ok = add_ext(x, issuer, NID_key_usage, "critical,keyCertSign,cRLSign");
    else if (ok)
        ok = add_ext(x, issuer, NID_subject_alt_name, san) &&
             add_ext(x, issuer, NID_ext_key_usage, "serverAuth") &&
             add_ext(x, issuer, NID_authority_key_identifier, "keyid");
    if (!ok || X509_sign(x, issuer_key, md) <= 0) {
        X509_free(x);
        return NULL;
    }
    return x;
}

/* Writes whichever of these aren't NULL to path. */
static bool write_pem(const char *path, X509 *a, X509 *b, EVP_PKEY *key)
{
    FILE *f = fopen(path, "w");
    if (!f)
        return false;
    bool ok = (!a || PEM_write_X509(f, a)) && (!b || PEM_write_X509(f, b)) &&
              (!key || PEM_write_PrivateKey(f, key, NULL, NULL, 0, NULL, NULL));
    return fclose(f) == 0 && ok;
}

#endif
