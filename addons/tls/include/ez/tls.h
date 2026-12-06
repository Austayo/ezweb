/*
 * HTTPS with OpenSSL. An add-on: link ez_tls, which is built when OpenSSL's headers are installed
 * (apt install libssl-dev).
 *
 *   static int setup(ez_app *app)
 *   {
 *       if (ez_tls(app, NULL) != 0)   // HTTPS when started with --tls-cert and --tls-key
 *           return -1;
 *       ...
 *   }
 *
 *   sudo ./myapp --port 443 --http-port 80 --user www-data \
 *       --tls-cert /etc/letsencrypt/live/example.com/fullchain.pem \
 *       --tls-key /etc/letsencrypt/live/example.com/privkey.pem
 *
 * Without a certificate the app serves plain HTTP, so the same build runs locally without one.
 *
 * The private key never enters a worker. A small process of its own reads it, then does nothing
 * but sign handshakes for the workers over a socket. It keeps root's right to read the key file
 * and nothing else, and is sandboxed far more tightly than a worker. A bug in a worker, or in
 * OpenSSL's handshake code running there, can't leak the key.
 *
 * Protocols and ciphers: TLS 1.2 and 1.3, AES-GCM and ChaCha20-Poly1305 only, forward secrecy
 * always, with OpenSSL's default key exchange groups (from OpenSSL 3.5, X25519MLKEM768, with
 * post-quantum ML-KEM, first). The server picks the order: AES first on processors with AES instructions, ChaCha20
 * first on those without (a Raspberry Pi 4, say), where it runs several times faster. Keys: RSA
 * (2048 bits and up) and ECDSA (P-256, P-384, P-521).
 *
 * Session tickets let returning browsers skip most of the handshake. Every worker shares their
 * keys, a fresh one every 6 hours, so tickets work whichever worker a connection lands on and
 * stop working within a day.
 *
 * Kernel TLS: where the kernel's tls module is loaded (modprobe tls), static files are encrypted
 * by the kernel and sent straight from the page cache, as without HTTPS.
 *
 * SIGHUP (systemctl reload) reads the certificate and key again, then replaces the workers;
 * connections already open finish on the old ones. Point certbot's --deploy-hook at it.
 */
#ifndef EZ_TLS_H
#define EZ_TLS_H

#include <ez/ez.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum ez_tls_order {
    EZ_TLS_ORDER_AUTO = 0, /* from the processor: AES with AES instructions, else ChaCha20 */
    EZ_TLS_ORDER_AES,
    EZ_TLS_ORDER_CHACHA
} ez_tls_order;

typedef struct ez_tls_opts {
    const char *cert;   /* the certificate chain (PEM) when --tls-cert isn't given */
    const char *key;    /* its private key (PEM) when --tls-key isn't given */
    bool tls13_only;    /* refuse TLS 1.2 */
    ez_tls_order order; /* which cipher the server prefers */
    long hsts_max_age;  /* when > 0, HTTPS answers carry Strict-Transport-Security with this
                         * max-age, in seconds: browsers then use HTTPS only, for that long */
} ez_tls_opts;

/* Lets the app serve HTTPS. Call it in setup; opts may be NULL. The strings in opts must stay
 * valid while the server runs. Returns 0, or -1 if it was already called. */
int ez_tls(ez_app *app, const ez_tls_opts *opts);

#ifdef __cplusplus
}
#endif
#endif
