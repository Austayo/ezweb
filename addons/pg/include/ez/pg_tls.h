/*
 * PostgreSQL over TLS, for a database that isn't on this machine. An add-on: link ez_pg_tls, which
 * is built when OpenSSL's headers are installed (apt install libssl-dev), and use its driver in
 * place of ez_pg_driver():
 *
 *   #include <ez/pg_tls.h>
 *   db = ez_db_add(app, ez_pg_tls_driver(), "host=db.example.com dbname=shop user=shop", 4);
 *
 * Everything in <ez/pg.h> holds, with these in conninfo as well (after the ? in an address), named as
 * libpq names them:
 *
 *   sslmode          verify-full  encrypt, and check that the server's certificate comes from a CA we
 *                                 trust and is for this host. The default here; libpq's is prefer.
 *                    verify-ca    the same, for whatever host: with a CA of your own only
 *                    require      encrypt, without checking the certificate. With sslrootcert, the same
 *                                 as verify-ca, as in libpq.
 *                    prefer       encrypt if the server offers to, and carry on without if it doesn't.
 *                                 allow means the same.
 *                    disable      don't encrypt
 *   sslrootcert      a file with the certificates of the CAs to trust, in PEM. Without it, or as
 *                    "system", verify-full trusts the CAs this machine does.
 *   channel_binding  prefer (the default), require or disable. With a scram-sha-256 login, ties the
 *                    password to the server's certificate, so that someone in between with another
 *                    certificate is found out even with sslmode=require. "require" refuses any login
 *                    that isn't tied like that.
 *
 * The defaults are also taken from $PGSSLMODE, $PGSSLROOTCERT and $PGCHANNELBINDING.
 *
 * A connection through a Unix socket is never encrypted: it doesn't leave the machine. TLS 1.2 and
 * 1.3 only. Client certificates aren't supported.
 */
#ifndef EZ_PG_TLS_H
#define EZ_PG_TLS_H

#include <ez/pg.h>

#ifdef __cplusplus
extern "C" {
#endif

const ez_db_driver *ez_pg_tls_driver(void);

#ifdef __cplusplus
}
#endif
#endif
