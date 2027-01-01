/*
 * Password hashing with Argon2id, through libsodium. An add-on: link ez_password, which is built
 * when libsodium is installed (apt install libsodium-dev).
 *
 * Hashing is slow and memory-hungry on purpose, so stolen hashes are expensive to crack. By default
 * each hash makes 2 passes over 19 MiB, OWASP's recommendation, which takes a fraction of a second
 * on a Raspberry Pi 4. The work runs on a thread of its own: in coroutine mode only the calling
 * request waits, and the worker serves everything else meanwhile. Each process runs at most one
 * hash at a time by default, which caps the memory a burst of sign-ins can take.
 *
 *   char hash[EZ_PASSWORD_HASH_MAX];
 *   ez_password_hash(password, hash);            // store hash with the user
 *   ...
 *   if (ez_password_verify(stored_or_null, typed)) ez_sign_in(req, name, roles);
 */
#ifndef EZ_PASSWORD_H
#define EZ_PASSWORD_H

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Room for a hash: an "$argon2id$v=19$m=...,t=...,p=1$salt$hash" string and its NUL. */
#define EZ_PASSWORD_HASH_MAX 128

/* Hashes password with a fresh random salt. Returns 0, or -1 when out of memory or threads. */
int ez_password_hash(const char *password, char out[EZ_PASSWORD_HASH_MAX]);

/* True when password matches hash. hash may be NULL, for a user who doesn't exist: it then takes
 * as long as a real check and returns false, so response times don't reveal which names exist. */
bool ez_password_verify(const char *hash, const char *password);

/* The same, telling a wrong password from a check that couldn't be made: 1 when it matches, 0 when it
 * doesn't, -1 when there was no memory, or too many others were waiting for longer than 15 seconds.
 * Say "try again" for that, not "wrong password". */
int ez_password_check(const char *hash, const char *password);

/* True when hash was made with different settings than the current ones (or isn't a hash this add-on
 * can check). Rehash the password after a successful sign-in when it is. */
bool ez_password_needs_rehash(const char *hash);

/* Changes the cost: passes over memory_bytes of memory (at least 1 and 8 KiB), and how many hashes
 * one process may run at once (at least 1). Call it in setup. Returns 0, or -1 for bad values. */
int ez_password_set_cost(unsigned passes, size_t memory_bytes, unsigned concurrent);

#ifdef __cplusplus
}
#endif
#endif
