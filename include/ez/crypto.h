/*
 * Small cryptographic building blocks, with no library behind them: hashes, HMAC, PBKDF2, base64,
 * random bytes and a constant-time comparison. ezweb uses them for the WebSocket handshake,
 * signed cookies and the Postgres login; apps can use them to sign tokens or check webhooks.
 *
 * Not for storing passwords: PBKDF2-SHA256 is here because Postgres's SCRAM login needs it. Hash
 * passwords with Argon2id (the ez_password add-on, <ez/password.h>).
 */
#ifndef EZ_CRYPTO_H
#define EZ_CRYPTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define EZ_SHA1_LEN   20
#define EZ_SHA256_LEN 32

void ez_sha1(const void *data, size_t len, uint8_t out[EZ_SHA1_LEN]);
void ez_sha256(const void *data, size_t len, uint8_t out[EZ_SHA256_LEN]);

/* SHA-256 in pieces: init, update as often as needed, final. */
typedef struct ez_sha256_ctx {
    uint32_t h[8];
    uint64_t total;
    uint8_t buf[64];
    size_t used;
} ez_sha256_ctx;
void ez_sha256_init(ez_sha256_ctx *c);
void ez_sha256_update(ez_sha256_ctx *c, const void *data, size_t len);
void ez_sha256_final(ez_sha256_ctx *c, uint8_t out[EZ_SHA256_LEN]);

void ez_hmac_sha256(const void *key, size_t key_len, const void *data, size_t len,
                    uint8_t out[EZ_SHA256_LEN]);
/* PBKDF2 with HMAC-SHA256 (RFC 8018), out_len bytes. */
void ez_pbkdf2_sha256(const void *password, size_t password_len, const void *salt, size_t salt_len,
                      unsigned iterations, uint8_t *out, size_t out_len);

/* Standard base64 with padding. ez_base64_encode writes ((len + 2) / 3) * 4 characters and a NUL;
 * returns the length without the NUL. ez_base64_decode returns the decoded length, or -1 when the
 * input isn't valid base64 or out (out_len bytes) is too small. url: the URL-safe alphabet
 * ("-_") without padding, for tokens in cookies and links. */
size_t ez_base64_encode(const void *data, size_t len, char *out, bool url);
long ez_base64_decode(const char *in, size_t len, uint8_t *out, size_t out_len, bool url);
#define EZ_BASE64_LEN(n) ((((n) + 2) / 3) * 4 + 1) /* buffer size for n bytes, NUL included */

/* SipHash-2-4: a fast keyed hash, for hash tables whose keys come from clients. Without the key
 * nobody can pick inputs that collide. */
uint64_t ez_siphash(const uint8_t key[16], const void *data, size_t len);

/* Fills out with random bytes from the kernel. 0, or -1 if it can't (it never returns weak bytes). */
int ez_random(void *out, size_t len);

/* True when the two buffers hold the same bytes; how long it takes doesn't depend on where they
 * differ, so comparing a secret with it doesn't leak the secret. */
bool ez_equal_secret(const void *a, const void *b, size_t len);

#ifdef __cplusplus
}
#endif
#endif
