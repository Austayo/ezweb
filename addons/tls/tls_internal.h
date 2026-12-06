/* Shared by the TLS add-on's sources. Not part of any public API. */
#ifndef EZ_TLS_INTERNAL_H
#define EZ_TLS_INTERNAL_H

#include <openssl/evp.h>

#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>

/* ---- The master and the key process, over a stream socket ---- */
enum { KP_ADD = 1, KP_RELOAD = 2 };
typedef struct kp_msg {
    uint32_t type; /* KP_ADD comes with a worker's socket attached (SCM_RIGHTS) */
} kp_msg;

/* The answer when it starts and to KP_RELOAD: the certificate chain (never the key). */
typedef struct kp_reply {
    int32_t status;   /* 0, or -1 with err */
    uint32_t gen;     /* which key this is: it goes back with each signing request */
    uint32_t pem_len; /* bytes of PEM certificates that follow */
    char err[300];
} kp_reply;
#define KP_MAX_PEM (256 * 1024)

/* ---- A worker and the key process, over a seqpacket socket ---- */
enum { KP_ECDSA = 1, KP_RSA_PKCS1, KP_RSA_PSS };
typedef struct kp_sign_req {
    uint32_t id, gen;
    uint8_t kind; /* KP_ECDSA, ... */
    uint8_t dlen;
    int16_t saltlen; /* RSA-PSS: a length, or RSA_PSS_SALTLEN_DIGEST and friends */
    char md[32], mgf1[32];
    uint8_t digest[64];
} kp_sign_req;
typedef struct kp_sign_rep {
    uint32_t id;
    int32_t status;
    uint32_t siglen;
    uint8_t sig[1024];
} kp_sign_rep;

/* keyproc.c: forks the key process, which reads cert and key, switches to user (when root) and
 * sandboxes itself. Returns its pid, with the master's end of the control socket in *ctl; -1 if it
 * couldn't fork. The first reply on *ctl says whether it got going. */
pid_t ezk_spawn(const char *cert, const char *key, const char *user, int *ctl);

/* keyprov.c: an OpenSSL provider whose keys are only public halves, and which signs by asking the
 * key process. */
int ezk_provider_load(OSSL_LIB_CTX *lc);
/* A key for SSL_CTX_use_PrivateKey(): pub's public half, signing through the key process. */
EVP_PKEY *ezk_remote_key(OSSL_LIB_CTX *lc, EVP_PKEY *pub, unsigned gen);
extern int ezk_chan; /* in a worker, its socket to the key process; -1 elsewhere */

#endif
