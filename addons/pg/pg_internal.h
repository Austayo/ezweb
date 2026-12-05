/* Parts of the Postgres driver that the tests check directly. Not installed. */
#ifndef EZ_PG_INTERNAL_H
#define EZ_PG_INTERNAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

void ez_pg_md5_hex(const void *data, size_t len, char out[33]);

/* SCRAM-SHA-256 (RFC 5802, RFC 7677), client side. client_first_bare is "n=,r=<nonce>" as sent;
 * server_first is the server's reply. Writes the client's final message into final (NUL-terminated)
 * and the signature the server must answer with into server_sig. Returns 0, or -1 with err set. */
int ez_pg_scram_final(const char *password, const char *client_nonce, const char *client_first_bare,
                      const char *server_first, char *final, size_t final_len,
                      uint8_t server_sig[32], char *err, size_t errlen);

/* Parses a conninfo string. Exposed so tests can check quoting and errors. */
typedef struct ez_pg_params {
    char host[256];
    char port[16];
    char dbname[128];
    char user[128];
    char password[256];
    char application_name[64];
    int connect_timeout; /* seconds */
} ez_pg_params;
int ez_pg_parse_conninfo(const char *conninfo, ez_pg_params *p, char *err, size_t errlen);

#endif
