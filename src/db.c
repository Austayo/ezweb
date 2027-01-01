/* Databases: connection pools, running statements in every run mode, transactions, migrations and
 * results. The drivers themselves are add-ons (see <ez/db_driver.h>). */
#include "ez_internal.h"
#include "ez/db_driver.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define MAX_POOL 64
#define ERR_LEN  512

typedef struct db_slot {
    void *conn;       /* NULL: not open (yet, or any more) */
    bool busy;        /* a statement is using it */
    bool close_after; /* timed out or out of step: close it when it's released */
    ez_req *pinned;   /* the request whose transaction holds it */
} db_slot;

typedef struct pool_waiter {
    ez_coro *coro;
    struct pool_waiter *next;
} pool_waiter;

typedef struct cb_op cb_op;

struct ez_db {
    const ez_db_driver *drv;
    char *conninfo;
    unsigned pool_size;
    int timeout_ms;
    ez_db *next; /* the app's list */
    /* The rest belongs to one process: each worker opens its own connections. */
    pid_t pid;
    db_slot slots[MAX_POOL];
    unsigned nslots;
    pool_waiter *waiters, *waiters_tail; /* coroutines waiting for a connection */
    cb_op *pending, *pending_tail;       /* callback queries waiting for a connection */
    cb_op *ops;                          /* every callback query not yet finished */
    int notify_fd;                       /* eventfd: a connection came free for them */
    ez_watch *notify_watch;
};

/* ---- Results ---- */

struct ez_rows {
    size_t nrows, ncols;
    char **names;
    ez_db_value *values; /* nrows * ncols, row by row */
    long long changes, last_id;
    ez_arena *arena;     /* where the values live, and where ez_rows_text() writes numbers */
    ez_arena own;        /* used when the caller owns the rows (no request) */
    bool owned;
};

struct ez_db_result {
    ez_rows *rows;
    ez_buf values; /* grows while reading; copied into the arena at the end */
    const char *error;
};

static void result_init(ez_db_result *r, ez_req *req)
{
    memset(r, 0, sizeof *r);
    if (req) {
        r->rows = ez_arena_alloc(req->arena, sizeof *r->rows);
        if (r->rows) {
            memset(r->rows, 0, sizeof *r->rows);
            r->rows->arena = req->arena;
        }
    } else {
        r->rows = calloc(1, sizeof *r->rows);
        if (r->rows) {
            ez_arena_init(&r->rows->own, (size_t)1 << 30);
            r->rows->arena = &r->rows->own;
            r->rows->owned = true;
        }
    }
    if (!r->rows)
        r->error = "out of memory";
    size_t limit = r->rows ? r->rows->arena->limit : 0;
    ez_buf_init(&r->values, limit ? limit : 1024 * 1024);
}

static void result_discard(ez_db_result *r)
{
    ez_buf_free(&r->values);
    if (r->rows && r->rows->owned) {
        ez_arena_free(&r->rows->own);
        free(r->rows);
    }
    r->rows = NULL;
}

static ez_rows *result_finish(ez_db_result *r)
{
    ez_rows *rows = r->rows;
    size_t n = rows->nrows * rows->ncols;
    if (n) {
        rows->values = ez_arena_alloc(rows->arena, n * sizeof *rows->values);
        if (!rows->values) {
            r->error = "the result is too big for the request's memory";
            return NULL;
        }
        memcpy(rows->values, r->values.data, n * sizeof *rows->values);
    }
    ez_buf_free(&r->values);
    return rows;
}

static int result_fail(ez_db_result *r, const char *why)
{
    if (!r->error)
        r->error = why;
    return -1;
}

int ez_db_result_columns(ez_db_result *r, size_t ncols)
{
    if (r->error)
        return -1;
    ez_rows *rows = r->rows;
    if (rows->ncols || rows->nrows)
        return ncols == rows->ncols ? 0 : result_fail(r, "the driver changed the column count");
    if (ncols > 4096)
        return result_fail(r, "too many columns");
    rows->ncols = ncols;
    if (!ncols)
        return 0;
    rows->names = ez_arena_alloc(rows->arena, ncols * sizeof *rows->names);
    if (!rows->names)
        return result_fail(r, "the result is too big for the request's memory");
    for (size_t i = 0; i < ncols; i++)
        rows->names[i] = (char *)"";
    return 0;
}

int ez_db_result_name(ez_db_result *r, size_t col, const char *name, size_t len)
{
    if (r->error)
        return -1;
    if (col >= r->rows->ncols)
        return result_fail(r, "the driver named a column that doesn't exist");
    char *copy = ez_arena_strndup(r->rows->arena, name ? name : "", name ? len : 0);
    if (!copy)
        return result_fail(r, "the result is too big for the request's memory");
    r->rows->names[col] = copy;
    return 0;
}

int ez_db_result_add_row(ez_db_result *r)
{
    if (r->error)
        return -1;
    ez_rows *rows = r->rows;
    size_t bytes = rows->ncols * sizeof(ez_db_value);
    if (ez_buf_reserve(&r->values, bytes) != 0)
        return result_fail(r, "the result is too big for the request's memory");
    memset(r->values.data + r->values.len, 0, bytes); /* all NULL */
    r->values.len += bytes;
    rows->nrows++;
    return 0;
}

int ez_db_result_value(ez_db_result *r, size_t col, const ez_db_value *v)
{
    if (r->error)
        return -1;
    ez_rows *rows = r->rows;
    if (!rows->nrows || col >= rows->ncols || !v)
        return result_fail(r, "the driver gave a value outside the result");
    ez_db_value copy = *v;
    if (v->type == EZ_DB_TEXT || v->type == EZ_DB_BLOB) {
        /* Always NUL-terminated, so text can be used as a C string. */
        char *p = ez_arena_alloc(rows->arena, v->s.len + 1);
        if (!p)
            return result_fail(r, "the result is too big for the request's memory");
        if (v->s.len)
            memcpy(p, v->s.ptr, v->s.len);
        p[v->s.len] = '\0';
        copy.s.ptr = p;
    } else if (v->type == EZ_DB_BOOL) {
        copy.type = EZ_DB_INT;
    } else if (v->type != EZ_DB_INT && v->type != EZ_DB_FLOAT) {
        copy.type = EZ_DB_NULL;
        copy.i = 0;
    }
    ez_db_value *vals = (ez_db_value *)r->values.data;
    vals[(rows->nrows - 1) * rows->ncols + col] = copy;
    return 0;
}

void ez_db_result_changes(ez_db_result *r, long long changes, long long last_id)
{
    if (r->rows) {
        r->rows->changes = changes;
        r->rows->last_id = last_id;
    }
}

const char *ez_db_result_error(const ez_db_result *r)
{
    return r->error;
}

/* ---- Rows ---- */

size_t ez_rows_count(const ez_rows *rows) { return rows ? rows->nrows : 0; }
size_t ez_rows_columns(const ez_rows *rows) { return rows ? rows->ncols : 0; }
long long ez_rows_changes(const ez_rows *rows) { return rows ? rows->changes : 0; }
long long ez_rows_last_id(const ez_rows *rows) { return rows ? rows->last_id : 0; }

const char *ez_rows_name(const ez_rows *rows, size_t col)
{
    return rows && col < rows->ncols ? rows->names[col] : NULL;
}

int ez_rows_col(const ez_rows *rows, const char *name)
{
    if (!rows || !name)
        return -1;
    for (size_t i = 0; i < rows->ncols && i < 4096; i++)
        if (strcmp(rows->names[i], name) == 0)
            return (int)i;
    return -1;
}

const ez_db_value *ez_rows_value(const ez_rows *rows, size_t row, size_t col)
{
    if (!rows || row >= rows->nrows || col >= rows->ncols)
        return NULL;
    return &rows->values[row * rows->ncols + col];
}

bool ez_rows_is_null(const ez_rows *rows, size_t row, size_t col)
{
    const ez_db_value *v = ez_rows_value(rows, row, col);
    return !v || v->type == EZ_DB_NULL;
}

long long ez_rows_int(const ez_rows *rows, size_t row, size_t col)
{
    const ez_db_value *v = ez_rows_value(rows, row, col);
    if (!v)
        return 0;
    switch (v->type) {
    case EZ_DB_INT: return v->i;
    case EZ_DB_FLOAT: return (v->f >= -9.2e18 && v->f <= 9.2e18) ? (long long)v->f : 0;
    case EZ_DB_TEXT: {
        errno = 0;
        char *end;
        long long n = strtoll(v->s.ptr, &end, 10);
        return (errno == 0 && end != v->s.ptr && *end == '\0') ? n : 0;
    }
    default: return 0;
    }
}

double ez_rows_float(const ez_rows *rows, size_t row, size_t col)
{
    const ez_db_value *v = ez_rows_value(rows, row, col);
    if (!v)
        return 0;
    switch (v->type) {
    case EZ_DB_INT: return (double)v->i;
    case EZ_DB_FLOAT: return v->f;
    case EZ_DB_TEXT: {
        char *end;
        double d = strtod(v->s.ptr, &end);
        return (end != v->s.ptr && *end == '\0') ? d : 0;
    }
    default: return 0;
    }
}

ez_str ez_rows_text(const ez_rows *rows, size_t row, size_t col)
{
    const ez_db_value *v = ez_rows_value(rows, row, col);
    if (!v || v->type == EZ_DB_NULL)
        return (ez_str){ "", 0 };
    if (v->type == EZ_DB_TEXT || v->type == EZ_DB_BLOB)
        return v->s;
    char tmp[64];
    int n;
    if (v->type == EZ_DB_INT) {
        n = snprintf(tmp, sizeof tmp, "%lld", v->i);
    } else {
        /* The shortest form that reads back as the same number: 0.1, not 0.10000000000000001. */
        n = snprintf(tmp, sizeof tmp, "%.15g", v->f);
        if (strtod(tmp, NULL) != v->f)
            n = snprintf(tmp, sizeof tmp, "%.17g", v->f);
    }
    char *p = ez_arena_strndup(rows->arena, tmp, (size_t)n);
    return p ? (ez_str){ p, (size_t)n } : (ez_str){ "", 0 };
}

void ez_rows_free(ez_rows *rows)
{
    if (!rows || !rows->owned)
        return;
    ez_arena_free(&rows->own);
    free(rows);
}

/* ---- Errors ---- */

static char last_error[ERR_LEN];

static void set_error(ez_req *req, const char *msg)
{
    if (!msg)
        msg = "";
    if (req) {
        req->db_error = ez_arena_strndup(req->arena, msg, strlen(msg));
        if (!req->db_error)
            req->db_error = "out of memory";
    } else {
        snprintf(last_error, sizeof last_error, "%s", msg);
    }
}

const char *ez_db_error(const ez_req *req)
{
    if (req)
        return req->db_error ? req->db_error : "";
    return last_error;
}

/* ---- Setting up ---- */

ez_db *ez_db_add(ez_app *app, const ez_db_driver *drv, const char *conninfo, unsigned pool_size)
{
    if (!app || !drv || !drv->open || !drv->close || !drv->start || !drv->step || !drv->fd ||
        !drv->events || pool_size < 1 || pool_size > MAX_POOL) {
        ez_log(EZ_LOG_ERROR, "ez_db_add: bad arguments");
        return NULL;
    }
    ez_db *db = calloc(1, sizeof *db);
    if (!db)
        return NULL;
    db->conninfo = strdup(conninfo ? conninfo : "");
    if (!db->conninfo) {
        free(db);
        return NULL;
    }
    db->drv = drv;
    db->pool_size = pool_size;
    db->timeout_ms = 30000;
    db->notify_fd = -1;
    db->pid = getpid();
    db->next = app->dbs;
    app->dbs = db;
    if (drv->sandbox)
        (void)drv->sandbox(app, db->conninfo);
    return db;
}

void ez_db_set_timeout(ez_db *db, int timeout_ms)
{
    if (db && timeout_ms > 0)
        db->timeout_ms = timeout_ms;
}

/* Connections belong to the process that opened them. A child that inherited the pool from its
 * parent starts afresh, without touching the parent's connections. */
static void own_pool(ez_db *db)
{
    pid_t me = getpid();
    if (db->pid == me)
        return;
    db->pid = me;
    memset(db->slots, 0, sizeof db->slots);
    db->nslots = 0;
    db->waiters = db->waiters_tail = NULL;
    db->pending = db->pending_tail = NULL;
    db->ops = NULL;
    db->notify_fd = -1;
    db->notify_watch = NULL;
}

static void drop_ops(ez_db *db);

static void close_slot(ez_db *db, db_slot *s)
{
    if (s->conn)
        db->drv->close(s->conn);
    s->conn = NULL;
    s->busy = false;
    s->close_after = false;
    s->pinned = NULL;
}

void ez_db_close_all(const ez_app *app)
{
    for (ez_db *db = app->dbs; db; db = db->next) {
        own_pool(db);
        drop_ops(db);
        db->waiters = db->waiters_tail = NULL;
        for (unsigned i = 0; i < db->nslots; i++)
            close_slot(db, &db->slots[i]);
        db->nslots = 0;
        if (db->notify_watch)
            ez_unwatch(db->notify_watch);
        db->notify_watch = NULL;
        if (db->notify_fd >= 0)
            close(db->notify_fd);
        db->notify_fd = -1;
    }
}

void ez_db_free_all(ez_app *app)
{
    ez_db_close_all(app);
    while (app->dbs) {
        ez_db *db = app->dbs;
        app->dbs = db->next;
        free(db->conninfo);
        free(db);
    }
}

/* ---- The pool ---- */

static db_slot *pinned_slot(ez_db *db, const ez_req *req)
{
    if (!req)
        return NULL;
    for (unsigned i = 0; i < db->nslots; i++)
        if (db->slots[i].pinned == req)
            return &db->slots[i];
    return NULL;
}

static void hand_over(ez_db *db);

/* A free connection, opening one if the pool has room. NULL when all are busy (would_wait set)
 * or opening failed (err filled in). */
static db_slot *try_acquire(ez_db *db, bool *would_wait, char *err, size_t errlen)
{
    *would_wait = false;
    for (unsigned i = 0; i < db->nslots; i++) {
        db_slot *s = &db->slots[i];
        if (s->conn && !s->busy && !s->pinned) {
            s->busy = true;
            return s;
        }
    }
    db_slot *s = NULL;
    for (unsigned i = 0; i < db->nslots && !s; i++)
        if (!db->slots[i].conn && !db->slots[i].busy && !db->slots[i].pinned)
            s = &db->slots[i];
    if (!s && db->nslots < db->pool_size)
        s = &db->slots[db->nslots++];
    if (!s) {
        *would_wait = true;
        return NULL;
    }
    /* (Its place is taken first: opening one can wait, and others come here meanwhile.) */
    s->busy = true;
    s->close_after = false;
    void *conn = db->drv->open(db->conninfo, err, errlen);
    if (!conn) {
        if (!*err)
            snprintf(err, errlen, "can't connect to the database");
        s->busy = false;
        hand_over(db); /* (whoever was waiting for a place tries for themselves) */
        return NULL;
    }
    s->conn = conn;
    return s;
}

static db_slot *acquire(ez_req *req, ez_db *db, char *err, size_t errlen)
{
    own_pool(db);
    if (req && req->tx_lost == db) {
        /* (On another connection it would be done by itself, and for good: half of what was meant.) */
        snprintf(err, errlen, "the transaction was lost with its connection");
        return NULL;
    }
    db_slot *p = pinned_slot(db, req);
    if (p) {
        if (p->busy) {
            snprintf(err, errlen, "this request's transaction is already running a statement");
            return NULL;
        }
        p->busy = true;
        return p;
    }
    for (;;) {
        bool would_wait;
        db_slot *s = try_acquire(db, &would_wait, err, errlen);
        if (s || !would_wait)
            return s;
        if (!ez_coro_self() || !ez_in_worker()) {
            snprintf(err, errlen, "all %u database connections are busy", db->pool_size);
            return NULL;
        }
        pool_waiter pw = { .coro = ez_coro_self(), .next = NULL };
        if (db->waiters_tail)
            db->waiters_tail->next = &pw;
        else
            db->waiters = &pw;
        db->waiters_tail = &pw;
        ez_coro_yield(); /* release() wakes the first waiter */
    }
}

static void start_pending(ez_db *db);

static void wake_one(ez_db *db)
{
    pool_waiter *pw = db->waiters;
    if (!pw)
        return;
    db->waiters = pw->next;
    if (!db->waiters)
        db->waiters_tail = NULL;
    ez_worker_resume_soon(pw->coro);
}

/* A connection came free: queued callback queries get it first, then waiting coroutines. */
static void hand_over(ez_db *db)
{
    if (db->pending)
        start_pending(db);
    else
        wake_one(db);
}

/* How many more statements could start now. */
static unsigned free_slots(const ez_db *db)
{
    unsigned n = db->pool_size - db->nslots;
    for (unsigned i = 0; i < db->nslots; i++)
        if (!db->slots[i].busy && !db->slots[i].pinned)
            n++;
    return n;
}

static void release(ez_db *db, db_slot *s)
{
    s->busy = false;
    if (s->close_after || (db->drv->broken && s->conn && db->drv->broken(s->conn))) {
        if (s->pinned)
            ez_log(EZ_LOG_WARN, "a database connection was lost in the middle of a transaction");
        close_slot(db, s);
    }
    if (!s->pinned)
        hand_over(db);
}

/* ---- Running a statement, waiting the caller's way ---- */

static int run_sync(ez_db *db, db_slot *s, const char *sql, const ez_db_value *params, size_t n,
                    ez_db_result *out, char *err, size_t errlen)
{
    const ez_db_driver *d = db->drv;
    if (d->run && !ez_coro_self())
        return d->run(s->conn, sql, params, n, db->timeout_ms, out, err, errlen);
    if (d->start(s->conn, sql, params, n, err, errlen) != 0)
        return EZ_DB_FAIL;
    uint64_t deadline = ez_now_ms() + (uint64_t)db->timeout_ms;
    for (;;) {
        int rc = d->step(s->conn, out, err, errlen);
        if (rc != EZ_DB_WAIT)
            return rc;
        uint64_t now = ez_now_ms();
        int left = deadline > now ? (int)(deadline - now) : 0;
        int ready = left > 0 ? ez_wait_fd(d->fd(s->conn), d->events(s->conn), left) : 0;
        if (ready == 0) {
            if (d->cancel)
                d->cancel(s->conn);
            s->close_after = true;
            snprintf(err, errlen, "the statement took longer than %d ms", db->timeout_ms);
            return EZ_DB_FAIL;
        }
        if (ready < 0) {
            s->close_after = true;
            snprintf(err, errlen, "waiting for the database failed: %s", strerror(errno));
            return EZ_DB_FAIL;
        }
    }
}

ez_rows *ez_db_query(ez_req *req, ez_db *db, const char *sql, const ez_db_value *params, size_t nparams)
{
    char err[ERR_LEN] = "";
    if (req)
        req->db_error = NULL;
    else
        last_error[0] = '\0';
    if (!db || !sql || (nparams && !params)) {
        set_error(req, "ez_db_query: bad arguments");
        return NULL;
    }
    ez_db_result out;
    result_init(&out, req);
    if (out.error) {
        set_error(req, out.error);
        result_discard(&out);
        return NULL;
    }
    db_slot *s = acquire(req, db, err, sizeof err);
    if (!s) {
        set_error(req, err);
        result_discard(&out);
        return NULL;
    }
    const bool in_tx = s->pinned != NULL;
    int rc = run_sync(db, s, sql, params, nparams, &out, err, sizeof err);
    release(db, s);
    if (in_tx && !pinned_slot(db, req))
        req->tx_lost = db;
    ez_rows *rows = NULL;
    if (rc == EZ_DB_DONE && !out.error)
        rows = result_finish(&out);
    if (!rows) {
        set_error(req, out.error ? out.error : (*err ? err : "the statement failed"));
        result_discard(&out);
    }
    return rows;
}

long long ez_db_exec(ez_req *req, ez_db *db, const char *sql, const ez_db_value *params, size_t nparams)
{
    ez_rows *rows = ez_db_query(req, db, sql, params, nparams);
    if (!rows)
        return -1;
    long long changes = rows->changes;
    if (!req)
        ez_rows_free(rows);
    return changes;
}

/* ---- Transactions ---- */

static void end_of_request(ez_req *req, void *ctx)
{
    ez_db *db = ctx;
    db_slot *s = pinned_slot(db, req);
    if (!s)
        return;
    /* Closing the connection rolls the transaction back without waiting for the database. */
    ez_log(EZ_LOG_WARN, "a request ended with its transaction still open; it was rolled back");
    s->pinned = NULL;
    if (s->busy) {
        /* A callback query is still running on it: it's closed when that finishes. */
        s->close_after = true;
        return;
    }
    close_slot(db, s);
    hand_over(db);
}

int ez_db_begin(ez_req *req, ez_db *db)
{
    if (!req || !db) {
        set_error(req, "ez_db_begin needs a request");
        return -1;
    }
    own_pool(db);
    if (pinned_slot(db, req)) {
        set_error(req, "a transaction is already open");
        return -1;
    }
    if (ez_req_on_end(req, end_of_request, db) != 0) {
        set_error(req, "too many ez_req_on_end() functions for this request");
        return -1;
    }
    char err[ERR_LEN] = "";
    db_slot *s = acquire(req, db, err, sizeof err);
    if (!s) {
        set_error(req, err);
        return -1;
    }
    /* Pinned first, so the statement's release() keeps the connection for this request. */
    s->pinned = req;
    ez_db_result out;
    result_init(&out, req);
    int rc = out.error ? EZ_DB_FAIL : run_sync(db, s, db->drv->begin ? db->drv->begin : "BEGIN", NULL, 0, &out, err, sizeof err);
    if (rc != EZ_DB_DONE) {
        set_error(req, out.error ? out.error : (*err ? err : "can't start a transaction"));
        result_discard(&out);
        s->pinned = NULL;
        s->close_after = true; /* don't trust its state */
        release(db, s);
        return -1;
    }
    result_discard(&out);
    release(db, s);
    return 0;
}

static int finish_tx(ez_req *req, ez_db *db, const char *sql)
{
    if (req && db && req->tx_lost == db) {
        /* It ended when its connection did, with nothing of it kept. */
        req->tx_lost = NULL;
        set_error(req, "the transaction was lost with its connection");
        return -1;
    }
    db_slot *s = db ? pinned_slot(db, req) : NULL;
    if (!s) {
        set_error(req, "no transaction is open");
        return -1;
    }
    ez_rows *rows = ez_db_query(req, db, sql, NULL, 0);
    if (s->pinned != req) {
        req->tx_lost = NULL;
        return rows ? 0 : -1; /* the connection was lost, and closed, which ended the transaction */
    }
    s->pinned = NULL;
    /* Back to the pool for everyone, unless it failed: then the transaction may still be open on
     * it (a COMMIT can fail and leave it so), and closing it is the sure way to end it. */
    if (!rows)
        s->close_after = true;
    s->busy = true;
    release(db, s);
    return rows ? 0 : -1;
}

int ez_db_commit(ez_req *req, ez_db *db) { return finish_tx(req, db, "COMMIT"); }
int ez_db_rollback(ez_req *req, ez_db *db) { return finish_tx(req, db, "ROLLBACK"); }

/* ---- Callbacks ---- */

struct cb_op {
    ez_db *db;
    ez_req *req;
    db_slot *slot;
    char *sql;
    ez_db_value *params;
    size_t nparams;
    ez_db_cb cb;
    void *ctx;
    ez_watch *watch;
    ez_db_result out;
    cb_op *next;            /* in db->pending */
    cb_op *all_prev, *all_next; /* in db->ops */
    char err[ERR_LEN];
};

static void op_free(cb_op *op)
{
    ez_db *db = op->db;
    if (op->all_prev)
        op->all_prev->all_next = op->all_next;
    else if (db->ops == op)
        db->ops = op->all_next;
    if (op->all_next)
        op->all_next->all_prev = op->all_prev;
    free(op);
}

/* The worker is stopping: forget queries still waiting or running, without calling back. */
static void drop_ops(ez_db *db)
{
    while (db->ops) {
        cb_op *op = db->ops;
        if (op->watch)
            ez_unwatch(op->watch);
        result_discard(&op->out);
        op_free(op);
    }
    db->pending = db->pending_tail = NULL;
}

static void op_finish(cb_op *op, int rc)
{
    ez_db *db = op->db;
    if (op->watch)
        ez_unwatch(op->watch);
    op->watch = NULL;
    db_slot *s = op->slot;
    op->slot = NULL;
    if (s)
        release(db, s);
    ez_rows *rows = NULL;
    if (rc == EZ_DB_DONE && !op->out.error)
        rows = result_finish(&op->out);
    const char *err = NULL;
    if (!rows) {
        err = op->out.error ? op->out.error : (op->err[0] ? op->err : "the statement failed");
        set_error(op->req, err);
    }
    op->cb(op->req, rows, err, op->ctx);
    if (!rows || !op->req)
        result_discard(&op->out); /* frees owned rows after the callback */
    op_free(op);
}

static void op_ready(ez_watch *w, int events, void *ctx)
{
    (void)w;
    (void)events;
    cb_op *op = ctx;
    const ez_db_driver *d = op->db->drv;
    int rc = d->step(op->slot->conn, &op->out, op->err, sizeof op->err);
    if (rc == EZ_DB_WAIT) {
        if (ez_watch_events(op->watch, d->events(op->slot->conn)) != 0) {
            op->slot->close_after = true;
            snprintf(op->err, sizeof op->err, "can't watch the database connection");
            op_finish(op, EZ_DB_FAIL);
        }
        return;
    }
    if (rc == EZ_DB_FAIL && d->broken && d->broken(op->slot->conn))
        op->slot->close_after = true;
    op_finish(op, rc);
}

/* Starts op on its slot. Returns 0, or -1 with op->err set (the slot is released). */
static int op_start(cb_op *op)
{
    const ez_db_driver *d = op->db->drv;
    void *conn = op->slot->conn;
    if (d->start(conn, op->sql, op->params, op->nparams, op->err, sizeof op->err) != 0) {
        release(op->db, op->slot);
        op->slot = NULL;
        return -1;
    }
    op->watch = ez_watch_fd(d->fd(conn), d->events(conn), op_ready, op);
    if (!op->watch) {
        op->slot->close_after = true; /* a statement is in flight on it */
        release(op->db, op->slot);
        op->slot = NULL;
        snprintf(op->err, sizeof op->err, "can't watch the database connection");
        return -1;
    }
    return 0;
}

/* From the event loop: connections came free for queued callback queries. */
static void notified(ez_watch *w, int events, void *ctx)
{
    (void)w;
    (void)events;
    ez_db *db = ctx;
    uint64_t n;
    ssize_t got = read(db->notify_fd, &n, sizeof n);
    (void)got;
    while (db->pending) {
        bool would_wait;
        cb_op *op = db->pending;
        op->slot = try_acquire(db, &would_wait, op->err, sizeof op->err);
        if (!op->slot && would_wait)
            return;
        db->pending = op->next;
        if (!db->pending)
            db->pending_tail = NULL;
        if (!op->slot || op_start(op) != 0)
            op_finish(op, EZ_DB_FAIL);
    }
    /* Connections left over once the queue is empty go to coroutines waiting for one. */
    for (unsigned k = free_slots(db); k > 0 && db->waiters; k--)
        wake_one(db);
}

/* Runs from release(), which may be inside a coroutine: the queued queries start from the loop. */
static void start_pending(ez_db *db)
{
    if (db->notify_fd >= 0) {
        uint64_t one = 1;
        ssize_t put = write(db->notify_fd, &one, sizeof one);
        (void)put;
    }
}

static int ensure_notify(ez_db *db)
{
    if (db->notify_watch)
        return 0;
    db->notify_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (db->notify_fd < 0)
        return -1;
    db->notify_watch = ez_watch_fd(db->notify_fd, EZ_IO_READ, notified, db);
    if (!db->notify_watch) {
        close(db->notify_fd);
        db->notify_fd = -1;
        return -1;
    }
    return 0;
}

int ez_db_query_cb(ez_req *req, ez_db *db, const char *sql, const ez_db_value *params, size_t nparams,
                   ez_db_cb cb, void *ctx)
{
    if (req)
        req->db_error = NULL;
    else
        last_error[0] = '\0';
    if (!db || !sql || !cb || (nparams && !params) || !ez_in_worker()) {
        set_error(req, "ez_db_query_cb: bad arguments, or not in a worker");
        return -1;
    }
    own_pool(db);
    /* One allocation holds the op, a copy of the SQL, the parameters and their text. */
    size_t sql_len = strlen(sql);
    size_t size = sizeof(cb_op) + nparams * sizeof(ez_db_value) + sql_len + 1;
    for (size_t i = 0; i < nparams; i++)
        if (params[i].type == EZ_DB_TEXT || params[i].type == EZ_DB_BLOB)
            size += params[i].s.len + 1;
    cb_op *op = calloc(1, size);
    if (!op) {
        set_error(req, "out of memory");
        return -1;
    }
    op->params = (ez_db_value *)(op + 1);
    char *p = (char *)(op->params + nparams);
    for (size_t i = 0; i < nparams; i++) {
        op->params[i] = params[i];
        if (params[i].type == EZ_DB_TEXT || params[i].type == EZ_DB_BLOB) {
            if (params[i].s.len)
                memcpy(p, params[i].s.ptr, params[i].s.len);
            p[params[i].s.len] = '\0';
            op->params[i].s.ptr = p;
            p += params[i].s.len + 1;
        }
    }
    memcpy(p, sql, sql_len + 1);
    op->sql = p;
    op->nparams = nparams;
    op->db = db;
    op->req = req;
    op->cb = cb;
    op->ctx = ctx;
    op->all_next = db->ops;
    if (db->ops)
        db->ops->all_prev = op;
    db->ops = op;
    result_init(&op->out, req);
    if (op->out.error) {
        set_error(req, op->out.error);
        result_discard(&op->out);
        op_free(op);
        return -1;
    }

    db_slot *pin = pinned_slot(db, req);
    if (pin) {
        if (pin->busy) {
            set_error(req, "this request's transaction is already running a statement");
            result_discard(&op->out);
            op_free(op);
            return -1;
        }
        pin->busy = true;
        op->slot = pin;
    } else {
        bool would_wait;
        op->slot = try_acquire(db, &would_wait, op->err, sizeof op->err);
        if (!op->slot && would_wait) {
            if (ensure_notify(db) != 0) {
                set_error(req, "can't queue the statement");
                result_discard(&op->out);
                op_free(op);
                return -1;
            }
            if (db->pending_tail)
                db->pending_tail->next = op;
            else
                db->pending = op;
            db->pending_tail = op;
            return 0;
        }
    }
    if (!op->slot || op_start(op) != 0) {
        set_error(req, op->err[0] ? op->err : "can't start the statement");
        result_discard(&op->out);
        op_free(op);
        return -1;
    }
    return 0;
}

/* ---- Migrations ---- */

static int run_blocking(ez_db *db, void *conn, const char *sql, const ez_db_value *params, size_t n,
                        ez_rows **rows_out, char *err, size_t errlen)
{
    ez_db_result out;
    result_init(&out, NULL);
    if (out.error) {
        snprintf(err, errlen, "%s", out.error);
        return -1;
    }
    db_slot tmp = { .conn = conn, .busy = true };
    int rc = run_sync(db, &tmp, sql, params, n, &out, err, errlen);
    ez_rows *rows = (rc == EZ_DB_DONE && !out.error) ? result_finish(&out) : NULL;
    if (!rows) {
        if (out.error)
            snprintf(err, errlen, "%s", out.error);
        result_discard(&out);
        return -1;
    }
    if (rows_out)
        *rows_out = rows;
    else
        ez_rows_free(rows);
    return 0;
}

static int sql_file(const struct dirent *e)
{
    size_t n = strlen(e->d_name);
    return e->d_name[0] != '.' && n > 4 && strcmp(e->d_name + n - 4, ".sql") == 0;
}

static char *read_file(int dirfd, const char *name, char *err, size_t errlen)
{
    int fd = openat(dirfd, name, O_RDONLY | O_CLOEXEC);
    struct stat st;
    if (fd < 0 || fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size > 16 * 1024 * 1024) {
        snprintf(err, errlen, "can't read %s", name);
        if (fd >= 0)
            close(fd);
        return NULL;
    }
    char *text = malloc((size_t)st.st_size + 1);
    size_t got = 0;
    while (text && got < (size_t)st.st_size) {
        ssize_t r = read(fd, text + got, (size_t)st.st_size - got);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            break;
        got += (size_t)r;
    }
    close(fd);
    if (!text || got != (size_t)st.st_size) {
        free(text);
        snprintf(err, errlen, "can't read %s", name);
        return NULL;
    }
    text[got] = '\0';
    return text;
}

int ez_db_migrate(ez_db *db, const char *dir)
{
    if (!db || !dir)
        return -1;
    if (!db->drv->script) {
        ez_log(EZ_LOG_ERROR, "migrations: the %s driver can't run scripts", db->drv->name);
        return -1;
    }
    char err[ERR_LEN] = "";
    int dirfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0) {
        ez_log(EZ_LOG_ERROR, "migrations: can't open %s: %s", dir, strerror(errno));
        return -1;
    }
    struct dirent **names = NULL;
    int count = scandir(dir, &names, sql_file, alphasort);
    if (count < 0) {
        ez_log(EZ_LOG_ERROR, "migrations: can't list %s: %s", dir, strerror(errno));
        close(dirfd);
        return -1;
    }
    void *conn = db->drv->open(db->conninfo, err, sizeof err);
    int rc = 0, applied = 0;
    if (!conn) {
        ez_log(EZ_LOG_ERROR, "migrations: %s", *err ? err : "can't connect to the database");
        rc = -1;
    } else if (db->drv->script(conn, "CREATE TABLE IF NOT EXISTS ez_migrations ("
                                     "name TEXT PRIMARY KEY, applied_at TEXT NOT NULL)",
                               err, sizeof err) != 0) {
        ez_log(EZ_LOG_ERROR, "migrations: can't create ez_migrations: %s", err);
        rc = -1;
    }
    for (int i = 0; rc == 0 && i < count; i++) {
        const char *name = names[i]->d_name;
        ez_rows *seen = NULL;
        ez_db_value pname = ez_db_text(name);
        if (run_blocking(db, conn, "SELECT 1 FROM ez_migrations WHERE name = $1", &pname, 1, &seen,
                         err, sizeof err) != 0) {
            ez_log(EZ_LOG_ERROR, "migrations: %s", err);
            rc = -1;
            break;
        }
        size_t already = ez_rows_count(seen);
        ez_rows_free(seen);
        if (already)
            continue;
        char *text = read_file(dirfd, name, err, sizeof err);
        if (!text) {
            ez_log(EZ_LOG_ERROR, "migrations: %s", err);
            rc = -1;
            break;
        }
        char when[32];
        time_t now = time(NULL);
        struct tm tm;
        gmtime_r(&now, &tm);
        strftime(when, sizeof when, "%Y-%m-%dT%H:%M:%SZ", &tm);
        ez_db_value rec[2] = { ez_db_text(name), ez_db_text(when) };
        bool ok = db->drv->script(conn, "BEGIN", err, sizeof err) == 0 &&
                  db->drv->script(conn, text, err, sizeof err) == 0 &&
                  run_blocking(db, conn, "INSERT INTO ez_migrations (name, applied_at) VALUES ($1, $2)",
                               rec, 2, NULL, err, sizeof err) == 0 &&
                  db->drv->script(conn, "COMMIT", err, sizeof err) == 0;
        free(text);
        if (!ok) {
            char why[ERR_LEN];
            snprintf(why, sizeof why, "%s", err);
            db->drv->script(conn, "ROLLBACK", err, sizeof err);
            ez_log(EZ_LOG_ERROR, "migration %s failed and was rolled back: %s", name, why);
            rc = -1;
            break;
        }
        ez_log(EZ_LOG_INFO, "applied migration %s", name);
        applied++;
    }
    if (conn)
        db->drv->close(conn);
    for (int i = 0; i < count; i++)
        free(names[i]);
    free(names);
    close(dirfd);
    if (rc == 0 && applied == 0)
        ez_log(EZ_LOG_DEBUG, "migrations: nothing to apply in %s", dir);
    return rc;
}
