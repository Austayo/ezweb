/*
 * SQLite for ezweb: an add-on library (ez_sqlite), built when SQLite is installed
 * (apt install libsqlite3-dev). Link ez_sqlite and use it through <ez/db.h>:
 *
 *   #include <ez/sqlite.h>
 *   db = ez_db_add(app, ez_sqlite_driver(), "data/shop.db", 4);
 *
 * conninfo is a file name, or a "file:" URI (https://sqlite.org/uri.html), for example
 * "file:data/shop.db?mode=ro" to open read-only. Each connection is opened with:
 *   journal_mode=WAL      readers don't wait for writers, and writers don't wait for readers
 *   synchronous=NORMAL    safe with WAL; a power cut can lose the last commits, never corrupt
 *   foreign_keys=ON
 *   busy timeout 5 s      a write waits up to 5 s for another writer before failing
 * ez_db_begin() runs BEGIN IMMEDIATE, so a transaction takes the write lock when it starts and
 * can't fail half-way through for want of it.
 *
 * Parameters are $1, $2, ... as in every ezweb driver (? also works, in order). One statement per
 * query; scripts with several statements are for ez_db_migrate().
 *
 * Inline, a query runs on the worker's own thread. In coroutine mode and for callbacks, each
 * connection gets a thread of its own that runs its statements, so the worker carries on; rows
 * come back in batches, and a result too big for the request's memory stops the statement early.
 *
 * In-memory databases (":memory:") belong to one connection, so each connection in a pool, and
 * the one migrations use, would see a different, empty database. Use a file.
 */
#ifndef EZ_SQLITE_H
#define EZ_SQLITE_H

#include <ez/db.h>

#ifdef __cplusplus
extern "C" {
#endif

const ez_db_driver *ez_sqlite_driver(void);

#ifdef __cplusplus
}
#endif
#endif
