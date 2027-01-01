/*
 * PostgreSQL for ezweb: an add-on library (ez_pg) that speaks Postgres's wire protocol itself, so
 * it needs no libpq. Link ez_pg and use it through <ez/db.h>:
 *
 *   #include <ez/pg.h>
 *   db = ez_db_add(app, ez_pg_driver(), "dbname=shop user=shop", 4);
 *
 * conninfo is libpq's key=value form; values with spaces go in single quotes:
 *   host             a directory holding the Unix socket (default /run/postgresql), or a host
 *                    name or address for TCP
 *   port             default 5432
 *   dbname           default: the user name
 *   user             default: $PGUSER, or the user the server runs as
 *   password         default: $PGPASSWORD; needed for password, md5 and scram-sha-256 logins
 *   connect_timeout  seconds, default 10
 *   application_name default "ezweb"
 *   sslmode          disable, allow or prefer. This driver doesn't encrypt: asked for more (here or
 *                    in $PGSSLMODE), it refuses rather than quietly connecting without. For a
 *                    database on another machine, use the ez_pg_tls add-on, <ez/pg_tls.h>.
 *
 * Logins: trust, peer (over the Unix socket), password, md5 and scram-sha-256. With SCRAM the
 * server has to prove it knows the password too, so a server pretending to be yours is caught.
 *
 * Queries run without blocking the worker in coroutine mode and with callbacks: the driver works
 * the socket directly, with no extra threads. Parameters are $1, $2, ...; integers go as int8,
 * floats as float8, blobs as bytea, and text and booleans as "unknown", so Postgres reads them as
 * whatever the statement needs ("WHERE id = $1" with ez_db_text("42") works). Results come back as
 * text and are converted: integers, floats and booleans become numbers, bytea becomes a blob,
 * everything else (numeric, dates, json, uuid...) stays text. ez_rows_last_id() is always 0: use
 * RETURNING.
 *
 * A query that times out is cancelled on the server too, not just abandoned.
 */
#ifndef EZ_PG_H
#define EZ_PG_H

#include <ez/db.h>

#ifdef __cplusplus
extern "C" {
#endif

const ez_db_driver *ez_pg_driver(void);

#ifdef __cplusplus
}
#endif
#endif
