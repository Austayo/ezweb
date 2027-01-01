/* What the Postgres driver shares with its TLS add-on, and parts the tests check directly. Not
 * installed. */
#ifndef EZ_PG_INTERNAL_H
#define EZ_PG_INTERNAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "ez/db_driver.h"

void ez_pg_md5_hex(const void *data, size_t len, char out[33]);

/* SCRAM-SHA-256 (RFC 5802, RFC 7677), client side. client_first_bare is "n=,r=<nonce>" as sent;
 * binding is what came before it ("n,,"), and for channel binding the certificate's hash after that;
 * server_first is the server's reply. Writes the client's final message into final (NUL-terminated)
 * and the signature the server must answer with into server_sig. Returns 0, or -1 with err set. */
int ez_pg_scram_final(const char *password, const char *client_nonce, const char *client_first_bare,
                      const void *binding, size_t binding_len, const char *server_first, char *final,
                      size_t final_len, uint8_t server_sig[32], char *err, size_t errlen);

/* In order: each asks for more than the one before. */
typedef enum ez_pg_sslmode {
    EZ_PG_SSL_UNSET = 0,
    EZ_PG_SSL_DISABLE,
    EZ_PG_SSL_ALLOW,
    EZ_PG_SSL_PREFER,
    EZ_PG_SSL_REQUIRE,
    EZ_PG_SSL_VERIFY_CA,
    EZ_PG_SSL_VERIFY_FULL
} ez_pg_sslmode;

typedef enum ez_pg_binding { EZ_PG_BINDING_PREFER = 0, EZ_PG_BINDING_DISABLE, EZ_PG_BINDING_REQUIRE } ez_pg_binding;

/* Parses a conninfo string. Exposed so tests can check quoting and errors. */
typedef struct ez_pg_params {
    char host[256];
    char port[16];
    char dbname[128];
    char user[128];
    char password[256];
    char application_name[64];
    int connect_timeout; /* seconds */
    ez_pg_sslmode sslmode;
    char sslrootcert[256]; /* a file, "system", or "" */
    ez_pg_binding channel_binding;
} ez_pg_params;
int ez_pg_parse_conninfo(const char *conninfo, ez_pg_params *p, char *err, size_t errlen);

/* TLS for a connection, from the ez_pg_tls add-on. Nothing here waits: where it would have to, *wait
 * says what for, as EZ_IO_READ or EZ_IO_WRITE. */
typedef struct ez_pg_tls_ops {
    /* fd is connected and the server has agreed to TLS. NULL with err filled in on failure. */
    void *(*open)(int fd, const ez_pg_params *p, char *err, size_t errlen);
    /* 1 when done, 0 to wait, -1 with err filled in when it failed or the server isn't trusted. */
    int (*handshake)(void *tls, int *wait, char *err, size_t errlen);
    /* As recv() and send(): -1 with errno EAGAIN to wait. */
    ssize_t (*read)(void *tls, void *buf, size_t n, int *wait);
    ssize_t (*write)(void *tls, const void *buf, size_t n, int *wait);
    /* The server certificate's hash for channel binding (tls-server-end-point, RFC 5929), up to 64
     * bytes. Returns its length, 0 when the certificate has none. */
    size_t (*binding)(void *tls, uint8_t out[64]);
    /* say: tell the server too. */
    void (*close)(void *tls, bool say);
} ez_pg_tls_ops;

/* The driver, with TLS through ops. */
const ez_db_driver *ez_pg_driver_with_tls(const ez_pg_tls_ops *ops);

#endif
