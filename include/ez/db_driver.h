/*
 * For writing an ezweb database driver. Apps don't need this header; they use <ez/db.h>.
 *
 * A driver is written once, non-blocking, and ezweb runs it every way an app can wait:
 *
 *   start()  sends a statement without waiting.
 *   step()   moves it on as far as it can without waiting. It returns EZ_DB_WAIT when it needs
 *            fd() to be ready for events() first, EZ_DB_DONE when the whole result has been handed
 *            over through the ez_db_result functions below, or EZ_DB_FAIL with err filled in.
 *
 * In coroutine mode ezweb waits with ez_wait_fd(); for callbacks it watches the fd from the event
 * loop; inline it blocks in poll(). A driver may also provide run(), a plain blocking call, which
 * ezweb uses instead whenever the caller isn't in a coroutine (inline mode, setup, migrations).
 *
 * All calls for one connection come from one thread, one statement at a time.
 */
#ifndef EZ_DB_DRIVER_H
#define EZ_DB_DRIVER_H

#include "db.h"

#ifdef __cplusplus
extern "C" {
#endif

enum { EZ_DB_FAIL = -1, EZ_DB_WAIT = 0, EZ_DB_DONE = 1 };

/* Collects a result as the driver reads it. Values are copied; strings may be freed as soon as a
 * call returns. Each returns 0, or -1 when the result is too big for the request's memory, in
 * which case the driver should finish reading the result and fail with the message given by
 * ez_db_result_error(). */
typedef struct ez_db_result ez_db_result;
int ez_db_result_columns(ez_db_result *r, size_t ncols);
int ez_db_result_name(ez_db_result *r, size_t col, const char *name, size_t len);
int ez_db_result_add_row(ez_db_result *r); /* the next values go into a new row */
int ez_db_result_value(ez_db_result *r, size_t col, const ez_db_value *v);
void ez_db_result_changes(ez_db_result *r, long long changes, long long last_id);
const char *ez_db_result_error(const ez_db_result *r); /* NULL while all is well */

struct ez_db_driver {
    const char *name;
    /* Opens a connection, blocking. NULL with err filled in on failure. */
    void *(*open)(const char *conninfo, char *err, size_t errlen);
    void (*close)(void *conn);
    int (*start)(void *conn, const char *sql, const ez_db_value *params, size_t nparams, char *err,
                 size_t errlen);
    int (*step)(void *conn, ez_db_result *out, char *err, size_t errlen);
    int (*fd)(void *conn);
    int (*events)(void *conn); /* EZ_IO_READ and/or EZ_IO_WRITE */
    /* Optional: runs a statement to the end, blocking, giving up after timeout_ms. Returns
     * EZ_DB_DONE or EZ_DB_FAIL. */
    int (*run)(void *conn, const char *sql, const ez_db_value *params, size_t nparams, int timeout_ms,
               ez_db_result *out, char *err, size_t errlen);
    /* Optional: asks a running statement to stop, after a timeout. The connection is closed next. */
    void (*cancel)(void *conn);
    /* True when the connection can't be used again (lost, or out of step). */
    bool (*broken)(void *conn);
    /* Optional, needed by ez_db_migrate(): runs SQL that may hold several statements separated by
     * semicolons, blocking, ignoring any rows. Returns 0, or -1 with err filled in. */
    int (*script)(void *conn, const char *sql, char *err, size_t errlen);
    /* Optional: the statement ez_db_begin() runs. NULL means "BEGIN". */
    const char *begin;
    /* Optional: called by ez_db_add() to let the files connections need through the sandbox,
     * with ez_sandbox_allow() (<ez/sandbox.h>). Returns 0, or -1 after logging why. */
    int (*sandbox)(ez_app *app, const char *conninfo);
};

#ifdef __cplusplus
}
#endif
#endif
