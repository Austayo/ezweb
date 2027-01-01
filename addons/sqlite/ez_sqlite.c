/* The SQLite driver. See <ez/sqlite.h> for what it does; <ez/db_driver.h> for the interface.
 *
 * run() and script() use the caller's thread. start() hands the statement to the connection's
 * own thread (started the first time it's needed), which steps it and passes rows back in
 * batches; an eventfd says a batch is ready, and step() copies it into the result. Between
 * batches the thread waits, so at most one batch is held at a time. */
#include "ez/sqlite.h"
#include "ez/db_driver.h"
#include "ez/sandbox.h"

#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <sqlite3.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <time.h>
#include <unistd.h>

#define CACHE_SIZE    32
#define BUSY_MS       5000
#define BATCH_BYTES   (256 * 1024)
#define BATCH_ROWS    1024

typedef struct cell {
    int type; /* EZ_DB_* */
    long long i;
    double f;
    size_t off, len; /* text and blobs, in batch.bytes */
} cell;

typedef struct batch {
    cell *cells;
    size_t ncells, cap;
    char *bytes;
    size_t nbytes, bcap;
    size_t nrows;
    size_t ncols;      /* set in the first batch of a result */
    size_t *name_off;  /* column names, in bytes (first batch only) */
    size_t *name_len;
    bool has_names;
    bool last;         /* the statement has finished */
    int rc;            /* for the last batch: EZ_DB_DONE or EZ_DB_FAIL */
    long long changes, last_id;
    char err[256];
} batch;

enum job_state { J_IDLE, J_RUN, J_READY, J_CONTINUE };

typedef struct sq_conn {
    sqlite3 *db;
    struct {
        char *sql;
        sqlite3_stmt *st;
        uint64_t used;
    } cache[CACHE_SIZE];
    uint64_t tick;
    atomic_bool cancelled; /* checked by the busy and progress handlers */
    uint64_t deadline;     /* run(): monotonic ns to give up at; 0 for none */
    bool broken;

    /* The connection's thread, for start() and step(). */
    bool thread_started;
    pthread_t thread;
    pthread_mutex_t mu;
    pthread_cond_t cv;
    int efd;
    enum job_state state;
    bool quit;
    bool abort_job; /* the result is too big: stop the statement */
    void *job_mem; /* holds the job's parameters and SQL */
    const char *sql;
    const ez_db_value *params;
    size_t nparams;
    batch b;
} sq_conn;

static void copy_err(char *err, size_t errlen, const char *msg)
{
    if (err && errlen)
        snprintf(err, errlen, "%s", msg ? msg : "unknown SQLite error");
}

static uint64_t now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
}

static bool should_stop(sq_conn *c)
{
    return atomic_load(&c->cancelled) || (c->deadline && now_ns() >= c->deadline);
}

/* Runs every so many steps of a statement: a non-zero return interrupts it. */
static int progress_handler(void *arg)
{
    return should_stop(arg);
}

/* Waits for another writer, but not past a cancel or the deadline. */
static int busy_handler(void *arg, int count)
{
    sq_conn *c = arg;
    if (should_stop(c))
        return 0;
    int delay = count < 5 ? 1 << count : 20; /* 1, 2, 4, 8, 16, then 20 ms */
    long waited = count < 5 ? (1 << count) - 1 : 31 + (long)(count - 5) * 20;
    if (waited >= BUSY_MS)
        return 0;
    struct timespec ts = { 0, (long)delay * 1000000L };
    nanosleep(&ts, NULL);
    return 1;
}

static void *sq_open(const char *conninfo, char *err, size_t errlen)
{
    sq_conn *c = calloc(1, sizeof *c);
    if (!c) {
        copy_err(err, errlen, "out of memory");
        return NULL;
    }
    c->efd = -1;
    int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NOMUTEX | SQLITE_OPEN_URI;
    if (strncmp(conninfo, "file:", 5) == 0 && strstr(conninfo, "mode=ro"))
        flags = SQLITE_OPEN_READONLY | SQLITE_OPEN_NOMUTEX | SQLITE_OPEN_URI;
    int rc = sqlite3_open_v2(conninfo, &c->db, flags, NULL);
    if (rc != SQLITE_OK) {
        copy_err(err, errlen, c->db ? sqlite3_errmsg(c->db) : sqlite3_errstr(rc));
        sqlite3_close_v2(c->db);
        free(c);
        return NULL;
    }
    sqlite3_extended_result_codes(c->db, 1);
    sqlite3_busy_handler(c->db, busy_handler, c);
    sqlite3_progress_handler(c->db, 1000, progress_handler, c);
    /* WAL can't be turned on for some databases (read-only, in memory); that's fine. */
    sqlite3_exec(c->db, "PRAGMA journal_mode=WAL", NULL, NULL, NULL);
    if (sqlite3_exec(c->db, "PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON", NULL, NULL, NULL) !=
        SQLITE_OK) {
        copy_err(err, errlen, sqlite3_errmsg(c->db));
        sqlite3_close_v2(c->db);
        free(c);
        return NULL;
    }
    return c;
}

static void batch_free(batch *b)
{
    free(b->cells);
    free(b->bytes);
    free(b->name_off);
    free(b->name_len);
    memset(b, 0, sizeof *b);
}

static void free_job(sq_conn *c)
{
    free(c->job_mem);
    c->job_mem = NULL;
    c->sql = NULL;
    c->params = NULL;
    c->nparams = 0;
}

static void sq_close(void *conn)
{
    sq_conn *c = conn;
    if (!c)
        return;
    if (c->thread_started) {
        pthread_mutex_lock(&c->mu);
        c->quit = true;
        atomic_store(&c->cancelled, true);
        pthread_cond_signal(&c->cv);
        pthread_mutex_unlock(&c->mu);
        sqlite3_interrupt(c->db);
        pthread_join(c->thread, NULL);
        pthread_mutex_destroy(&c->mu);
        pthread_cond_destroy(&c->cv);
    }
    for (int i = 0; i < CACHE_SIZE; i++) {
        sqlite3_finalize(c->cache[i].st);
        free(c->cache[i].sql);
    }
    sqlite3_close_v2(c->db);
    if (c->efd >= 0)
        close(c->efd);
    batch_free(&c->b);
    free_job(c);
    free(c);
}

/* ---- Preparing and binding ---- */

/* A prepared statement for sql, from the cache or new. NULL with err set on failure; *empty set
 * when sql holds no statement at all. */
static sqlite3_stmt *prepare(sq_conn *c, const char *sql, bool *empty, char *err, size_t errlen)
{
    *empty = false;
    c->tick++;
    for (int i = 0; i < CACHE_SIZE; i++) {
        if (c->cache[i].sql && strcmp(c->cache[i].sql, sql) == 0) {
            c->cache[i].used = c->tick;
            return c->cache[i].st;
        }
    }
    sqlite3_stmt *st = NULL;
    const char *tail = NULL;
    if (sqlite3_prepare_v3(c->db, sql, -1, SQLITE_PREPARE_PERSISTENT, &st, &tail) != SQLITE_OK) {
        copy_err(err, errlen, sqlite3_errmsg(c->db));
        return NULL;
    }
    while (tail && (*tail == ' ' || *tail == '\t' || *tail == '\r' || *tail == '\n' || *tail == ';'))
        tail++;
    if (tail && *tail) {
        sqlite3_finalize(st);
        copy_err(err, errlen, "a query runs one statement; this SQL has more than one");
        return NULL;
    }
    if (!st) {
        *empty = true;
        return NULL;
    }
    int slot = 0;
    for (int i = 0; i < CACHE_SIZE; i++) {
        if (!c->cache[i].sql) {
            slot = i;
            break;
        }
        if (c->cache[i].used < c->cache[slot].used)
            slot = i;
    }
    char *copy = strdup(sql);
    if (!copy)
        return st; /* not cached; the caller finalizes it */
    sqlite3_finalize(c->cache[slot].st);
    free(c->cache[slot].sql);
    c->cache[slot].sql = copy;
    c->cache[slot].st = st;
    c->cache[slot].used = c->tick;
    return st;
}

static bool cached(const sq_conn *c, const sqlite3_stmt *st)
{
    for (int i = 0; i < CACHE_SIZE; i++)
        if (c->cache[i].st == st)
            return true;
    return false;
}

static void done_with(sq_conn *c, sqlite3_stmt *st)
{
    if (!st)
        return;
    if (cached(c, st)) {
        sqlite3_reset(st);
        sqlite3_clear_bindings(st);
    } else {
        sqlite3_finalize(st);
    }
}

/* $N and ?N go to parameter N; a plain ? to the next one. Names (:x, @x, $x) aren't supported. */
static int bind_params(sq_conn *c, sqlite3_stmt *st, const ez_db_value *params, size_t n, char *err,
                       size_t errlen)
{
    int count = sqlite3_bind_parameter_count(st);
    for (int idx = 1; idx <= count; idx++) {
        const char *name = sqlite3_bind_parameter_name(st, idx);
        long k = idx;
        if (name) {
            char *end;
            errno = 0;
            k = (name[0] == '$' || name[0] == '?') ? strtol(name + 1, &end, 10) : 0;
            if (name[0] != '$' && name[0] != '?')
                end = (char *)name;
            if (errno || end == name + 1 || *end || k < 1) {
                snprintf(err, errlen, "parameter %s: write parameters as $1, $2, ...", name);
                return -1;
            }
        }
        if ((size_t)k > n) {
            snprintf(err, errlen, "the statement uses parameter %ld, but %zu %s given", k, n,
                     n == 1 ? "was" : "were");
            return -1;
        }
        const ez_db_value *v = &params[k - 1];
        int rc;
        switch (v->type) {
        case EZ_DB_INT:
        case EZ_DB_BOOL: rc = sqlite3_bind_int64(st, idx, v->i); break;
        case EZ_DB_FLOAT: rc = sqlite3_bind_double(st, idx, v->f); break;
        case EZ_DB_TEXT:
            rc = sqlite3_bind_text64(st, idx, v->s.ptr ? v->s.ptr : "", v->s.len, SQLITE_TRANSIENT,
                                     SQLITE_UTF8);
            break;
        case EZ_DB_BLOB:
            rc = sqlite3_bind_blob64(st, idx, v->s.ptr ? v->s.ptr : "", v->s.len, SQLITE_TRANSIENT);
            break;
        default: rc = sqlite3_bind_null(st, idx); break;
        }
        if (rc != SQLITE_OK) {
            copy_err(err, errlen, sqlite3_errmsg(c->db));
            return -1;
        }
    }
    return 0;
}

static ez_db_value column_value(sqlite3_stmt *st, int col)
{
    switch (sqlite3_column_type(st, col)) {
    case SQLITE_INTEGER: return ez_db_int(sqlite3_column_int64(st, col));
    case SQLITE_FLOAT: return ez_db_float(sqlite3_column_double(st, col));
    case SQLITE_TEXT: {
        const char *p = (const char *)sqlite3_column_text(st, col);
        size_t n = (size_t)sqlite3_column_bytes(st, col);
        return (ez_db_value){ .type = EZ_DB_TEXT, .s = { p ? p : "", p ? n : 0 } };
    }
    case SQLITE_BLOB: {
        const void *p = sqlite3_column_blob(st, col);
        size_t n = (size_t)sqlite3_column_bytes(st, col);
        return ez_db_blob(p ? p : "", p ? n : 0);
    }
    default: return ez_db_null();
    }
}

static void changes_of(sq_conn *c, sqlite3_stmt *st, long long *changes, long long *last_id)
{
    if (st && sqlite3_stmt_readonly(st)) {
        *changes = 0;
        *last_id = 0;
    } else {
        *changes = (long long)sqlite3_changes64(c->db);
        *last_id = (long long)sqlite3_last_insert_rowid(c->db);
    }
}

/* ---- Blocking, on the caller's thread ---- */

static int run_inner(sq_conn *c, const char *sql, const ez_db_value *params, size_t nparams,
                     ez_db_result *out, char *err, size_t errlen);

static int sq_run(void *conn, const char *sql, const ez_db_value *params, size_t nparams, int timeout_ms,
                  ez_db_result *out, char *err, size_t errlen)
{
    sq_conn *c = conn;
    atomic_store(&c->cancelled, false);
    c->deadline = timeout_ms > 0 ? now_ns() + (uint64_t)timeout_ms * 1000000u : 0;
    int rc = run_inner(c, sql, params, nparams, out, err, errlen);
    if (rc == EZ_DB_FAIL && c->deadline && now_ns() >= c->deadline)
        snprintf(err, errlen, "the statement took longer than %d ms", timeout_ms);
    c->deadline = 0;
    return rc;
}

static int run_inner(sq_conn *c, const char *sql, const ez_db_value *params, size_t nparams,
                     ez_db_result *out, char *err, size_t errlen)
{
    bool empty;
    sqlite3_stmt *st = prepare(c, sql, &empty, err, errlen);
    if (!st) {
        if (!empty)
            return EZ_DB_FAIL;
        ez_db_result_columns(out, 0);
        return EZ_DB_DONE;
    }
    if (bind_params(c, st, params, nparams, err, errlen) != 0) {
        done_with(c, st);
        return EZ_DB_FAIL;
    }
    int ncols = sqlite3_column_count(st);
    bool ok = ez_db_result_columns(out, (size_t)ncols) == 0;
    for (int i = 0; ok && i < ncols; i++) {
        const char *name = sqlite3_column_name(st, i);
        ok = ez_db_result_name(out, (size_t)i, name, name ? strlen(name) : 0) == 0;
    }
    int rc = SQLITE_ROW;
    while (ok && (rc = sqlite3_step(st)) == SQLITE_ROW) {
        ok = ez_db_result_add_row(out) == 0;
        for (int i = 0; ok && i < ncols; i++) {
            ez_db_value v = column_value(st, i);
            ok = ez_db_result_value(out, (size_t)i, &v) == 0;
        }
    }
    if (!ok) {
        done_with(c, st);
        copy_err(err, errlen, ez_db_result_error(out));
        return EZ_DB_FAIL;
    }
    if (rc != SQLITE_DONE) {
        copy_err(err, errlen, sqlite3_errmsg(c->db));
        done_with(c, st);
        return EZ_DB_FAIL;
    }
    long long changes, last_id;
    changes_of(c, st, &changes, &last_id);
    ez_db_result_changes(out, changes, last_id);
    done_with(c, st);
    return EZ_DB_DONE;
}

static int sq_script(void *conn, const char *sql, char *err, size_t errlen)
{
    sq_conn *c = conn;
    char *msg = NULL;
    if (sqlite3_exec(c->db, sql, NULL, NULL, &msg) != SQLITE_OK) {
        copy_err(err, errlen, msg ? msg : sqlite3_errmsg(c->db));
        sqlite3_free(msg);
        return -1;
    }
    return 0;
}

/* ---- On the connection's thread ---- */

static int batch_grow(batch *b, size_t cells, size_t bytes)
{
    if (b->ncells + cells > b->cap) {
        size_t cap = b->cap ? b->cap * 2 : 256;
        while (cap < b->ncells + cells)
            cap *= 2;
        cell *p = realloc(b->cells, cap * sizeof *p);
        if (!p)
            return -1;
        b->cells = p;
        b->cap = cap;
    }
    if (b->nbytes + bytes > b->bcap) {
        size_t cap = b->bcap ? b->bcap * 2 : 4096;
        while (cap < b->nbytes + bytes)
            cap *= 2;
        char *p = realloc(b->bytes, cap);
        if (!p)
            return -1;
        b->bytes = p;
        b->bcap = cap;
    }
    return 0;
}

static size_t batch_bytes(batch *b, const char *p, size_t n)
{
    size_t off = b->nbytes;
    if (n)
        memcpy(b->bytes + off, p, n);
    b->nbytes += n;
    return off;
}

static void batch_clear(batch *b)
{
    b->ncells = b->nbytes = b->nrows = 0;
    b->has_names = b->last = false;
    b->rc = EZ_DB_DONE;
    b->err[0] = '\0';
}

/* Hands the batch over and waits until step() has taken it. False when told to stop. */
static bool post(sq_conn *c)
{
    pthread_mutex_lock(&c->mu);
    c->state = J_READY;
    uint64_t one = 1;
    ssize_t put = write(c->efd, &one, sizeof one);
    (void)put;
    while (c->state == J_READY && !c->quit)
        pthread_cond_wait(&c->cv, &c->mu);
    bool go_on = !c->quit && !c->abort_job;
    pthread_mutex_unlock(&c->mu);
    return go_on;
}

static void fail_batch(batch *b, const char *msg)
{
    b->ncells = b->nbytes = b->nrows = 0;
    b->last = true;
    b->rc = EZ_DB_FAIL;
    copy_err(b->err, sizeof b->err, msg);
}

static void run_job(sq_conn *c)
{
    batch *b = &c->b;
    batch_clear(b);
    bool empty;
    sqlite3_stmt *st = prepare(c, c->sql, &empty, b->err, sizeof b->err);
    if (!st) {
        b->last = true;
        b->rc = empty ? EZ_DB_DONE : EZ_DB_FAIL;
        b->has_names = empty;
        b->ncols = 0;
        post(c);
        return;
    }
    if (bind_params(c, st, c->params, c->nparams, b->err, sizeof b->err) != 0) {
        done_with(c, st);
        b->last = true;
        b->rc = EZ_DB_FAIL;
        post(c);
        return;
    }
    size_t ncols = (size_t)sqlite3_column_count(st);
    free(b->name_off);
    free(b->name_len);
    b->name_off = calloc(ncols ? ncols : 1, sizeof *b->name_off);
    b->name_len = calloc(ncols ? ncols : 1, sizeof *b->name_len);
    if (!b->name_off || !b->name_len) {
        done_with(c, st);
        fail_batch(b, "out of memory");
        post(c);
        return;
    }
    b->ncols = ncols;
    b->has_names = true;
    for (size_t i = 0; i < ncols; i++) {
        const char *name = sqlite3_column_name(st, (int)i);
        size_t n = name ? strlen(name) : 0;
        if (batch_grow(b, 0, n) != 0) {
            done_with(c, st);
            fail_batch(b, "out of memory");
            post(c);
            return;
        }
        b->name_off[i] = batch_bytes(b, name, n);
        b->name_len[i] = n;
    }
    for (;;) {
        int rc = sqlite3_step(st);
        if (rc == SQLITE_ROW) {
            size_t need = 0;
            for (size_t i = 0; i < ncols; i++) {
                int t = sqlite3_column_type(st, (int)i);
                if (t == SQLITE_TEXT || t == SQLITE_BLOB)
                    need += (size_t)sqlite3_column_bytes(st, (int)i);
            }
            if (batch_grow(b, ncols, need) != 0) {
                done_with(c, st);
                fail_batch(b, "out of memory");
                post(c);
                return;
            }
            for (size_t i = 0; i < ncols; i++) {
                ez_db_value v = column_value(st, (int)i);
                cell *x = &b->cells[b->ncells++];
                memset(x, 0, sizeof *x);
                x->type = (int)v.type;
                if (v.type == EZ_DB_INT)
                    x->i = v.i;
                else if (v.type == EZ_DB_FLOAT)
                    x->f = v.f;
                else if (v.type == EZ_DB_TEXT || v.type == EZ_DB_BLOB) {
                    x->off = batch_bytes(b, v.s.ptr, v.s.len);
                    x->len = v.s.len;
                }
            }
            b->nrows++;
            if (b->nrows >= BATCH_ROWS || b->nbytes >= BATCH_BYTES) {
                if (!post(c)) {
                    done_with(c, st);
                    if (!c->quit) {
                        batch_clear(b);
                        fail_batch(b, "stopped");
                        post(c);
                    }
                    return;
                }
                batch_clear(b);
            }
            continue;
        }
        if (rc == SQLITE_DONE) {
            changes_of(c, st, &b->changes, &b->last_id);
            b->last = true;
            b->rc = EZ_DB_DONE;
        } else {
            copy_err(b->err, sizeof b->err, sqlite3_errmsg(c->db));
            b->last = true;
            b->rc = EZ_DB_FAIL;
        }
        done_with(c, st);
        post(c);
        return;
    }
}

static void *thread_main(void *arg)
{
    sq_conn *c = arg;
    pthread_mutex_lock(&c->mu);
    for (;;) {
        while (c->state != J_RUN && !c->quit)
            pthread_cond_wait(&c->cv, &c->mu);
        if (c->quit)
            break;
        pthread_mutex_unlock(&c->mu);
        run_job(c);
        pthread_mutex_lock(&c->mu);
    }
    pthread_mutex_unlock(&c->mu);
    return NULL;
}

static int start_thread(sq_conn *c, char *err, size_t errlen)
{
    c->efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (c->efd < 0) {
        copy_err(err, errlen, strerror(errno));
        return -1;
    }
    pthread_mutex_init(&c->mu, NULL);
    pthread_cond_init(&c->cv, NULL);
    /* The thread takes no signals: the worker reads its own through a signalfd. */
    sigset_t all, old;
    sigfillset(&all);
    pthread_sigmask(SIG_BLOCK, &all, &old);
    int rc = pthread_create(&c->thread, NULL, thread_main, c);
    pthread_sigmask(SIG_SETMASK, &old, NULL);
    if (rc != 0) {
        pthread_mutex_destroy(&c->mu);
        pthread_cond_destroy(&c->cv);
        close(c->efd);
        c->efd = -1;
        copy_err(err, errlen, strerror(rc));
        return -1;
    }
    c->thread_started = true;
    return 0;
}

/* ---- Non-blocking, from the worker ---- */

static int sq_start(void *conn, const char *sql, const ez_db_value *params, size_t nparams, char *err,
                    size_t errlen)
{
    sq_conn *c = conn;
    if (!c->thread_started && start_thread(c, err, errlen) != 0) {
        c->broken = true;
        return -1;
    }
    /* One allocation: the parameters, then their text, then the SQL. */
    size_t sql_len = strlen(sql);
    size_t size = nparams * sizeof(ez_db_value) + sql_len + 1;
    for (size_t i = 0; i < nparams; i++)
        if (params[i].type == EZ_DB_TEXT || params[i].type == EZ_DB_BLOB)
            size += params[i].s.len;
    char *mem = malloc(size);
    if (!mem) {
        copy_err(err, errlen, "out of memory");
        return -1;
    }
    ez_db_value *copy = (ez_db_value *)(void *)mem;
    char *p = mem + nparams * sizeof(ez_db_value);
    for (size_t i = 0; i < nparams; i++) {
        copy[i] = params[i];
        if (params[i].type == EZ_DB_TEXT || params[i].type == EZ_DB_BLOB) {
            if (params[i].s.len)
                memcpy(p, params[i].s.ptr, params[i].s.len);
            copy[i].s.ptr = p;
            p += params[i].s.len;
        }
    }
    memcpy(p, sql, sql_len + 1);

    uint64_t stale;
    ssize_t got = read(c->efd, &stale, sizeof stale);
    (void)got;
    atomic_store(&c->cancelled, false);
    pthread_mutex_lock(&c->mu);
    free_job(c);
    c->job_mem = mem;
    c->params = copy;
    c->nparams = nparams;
    c->sql = p;
    c->abort_job = false;
    c->state = J_RUN;
    pthread_cond_signal(&c->cv);
    pthread_mutex_unlock(&c->mu);
    return 0;
}

static int sq_step(void *conn, ez_db_result *out, char *err, size_t errlen)
{
    sq_conn *c = conn;
    uint64_t n;
    ssize_t got = read(c->efd, &n, sizeof n);
    (void)got;
    pthread_mutex_lock(&c->mu);
    bool ready = c->state == J_READY;
    bool aborting = c->abort_job;
    pthread_mutex_unlock(&c->mu);
    if (!ready)
        return EZ_DB_WAIT;

    /* The thread waits while the batch is ours. */
    batch *b = &c->b;
    bool ok = true;
    if (b->has_names && !aborting) {
        ok = ez_db_result_columns(out, b->ncols) == 0;
        for (size_t i = 0; ok && i < b->ncols; i++)
            ok = ez_db_result_name(out, i, b->bytes + b->name_off[i], b->name_len[i]) == 0;
    }
    for (size_t r = 0; ok && !aborting && r < b->nrows; r++) {
        ok = ez_db_result_add_row(out) == 0;
        for (size_t i = 0; ok && i < b->ncols; i++) {
            const cell *x = &b->cells[r * b->ncols + i];
            ez_db_value v;
            switch (x->type) {
            case EZ_DB_INT: v = ez_db_int(x->i); break;
            case EZ_DB_FLOAT: v = ez_db_float(x->f); break;
            case EZ_DB_TEXT: v = (ez_db_value){ .type = EZ_DB_TEXT, .s = { b->bytes + x->off, x->len } }; break;
            case EZ_DB_BLOB: v = ez_db_blob(b->bytes + x->off, x->len); break;
            default: v = ez_db_null(); break;
            }
            ok = ez_db_result_value(out, i, &v) == 0;
        }
    }
    if (b->last) {
        int rc = b->rc;
        if (rc == EZ_DB_DONE && ok)
            ez_db_result_changes(out, b->changes, b->last_id);
        if (!ok || aborting) {
            rc = EZ_DB_FAIL;
            copy_err(err, errlen, ez_db_result_error(out));
        } else if (rc == EZ_DB_FAIL) {
            copy_err(err, errlen, b->err);
        }
        pthread_mutex_lock(&c->mu);
        c->state = J_IDLE;
        c->abort_job = false;
        free_job(c);
        pthread_mutex_unlock(&c->mu);
        return rc;
    }
    pthread_mutex_lock(&c->mu);
    if (!ok)
        c->abort_job = true; /* too big: the thread stops the statement and says so */
    c->state = J_CONTINUE;
    pthread_cond_signal(&c->cv);
    pthread_mutex_unlock(&c->mu);
    return EZ_DB_WAIT;
}

static int sq_fd(void *conn)
{
    return ((sq_conn *)conn)->efd;
}

static int sq_events(void *conn)
{
    (void)conn;
    return EZ_IO_READ;
}

static void sq_cancel(void *conn)
{
    sq_conn *c = conn;
    atomic_store(&c->cancelled, true);
    sqlite3_interrupt(c->db);
}

static bool sq_broken(void *conn)
{
    return ((sq_conn *)conn)->broken;
}

/* Lets the database's folder through the sandbox: SQLite keeps its journal, WAL and shared-memory
 * files next to the database. Read-only opens (file:...?mode=ro) get read access only. */
static int sq_sandbox(ez_app *app, const char *conninfo)
{
    const char *p = conninfo;
    size_t len = strlen(p);
    bool ro = false;
    if (strncmp(p, "file:", 5) == 0) {
        p += 5;
        const char *q = strchr(p, '?');
        len = q ? (size_t)(q - p) : strlen(p);
        if (q && strstr(q, "mode=memory"))
            return 0;
        ro = q && strstr(q, "mode=ro");
        if (len >= 2 && p[0] == '/' && p[1] == '/') { /* file://host/path */
            const char *slash = memchr(p + 2, '/', len - 2);
            if (!slash)
                return 0;
            len -= (size_t)(slash - p);
            p = slash;
        }
    }
    if (len == 0 || (len == 8 && memcmp(p, ":memory:", 8) == 0))
        return 0;
    char dir[4096];
    if (len >= sizeof dir)
        return -1;
    memcpy(dir, p, len);
    dir[len] = '\0';
    char *slash = strrchr(dir, '/');
    if (!slash)
        strcpy(dir, ".");
    else if (slash == dir)
        dir[1] = '\0';
    else
        *slash = '\0';
    return ez_sandbox_allow(app, dir, ro ? EZ_SANDBOX_READ : EZ_SANDBOX_WRITE);
}

static const ez_db_driver sqlite_driver = {
    .name = "sqlite",
    .open = sq_open,
    .close = sq_close,
    .start = sq_start,
    .step = sq_step,
    .fd = sq_fd,
    .events = sq_events,
    .run = sq_run,
    .cancel = sq_cancel,
    .broken = sq_broken,
    .script = sq_script,
    .begin = "BEGIN IMMEDIATE",
    .sandbox = sq_sandbox,
};

const ez_db_driver *ez_sqlite_driver(void)
{
    return &sqlite_driver;
}
