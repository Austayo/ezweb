/* Argon2id password hashing (libsodium), off the worker's thread.
 *
 * Each hash or check runs on a short-lived thread of its own; the caller waits on an eventfd with
 * ez_wait_fd(), so in coroutine mode only that request pauses. An eventfd in semaphore mode limits
 * how many run at once in each process. The thread releases its place itself, so the limit holds
 * even if the request that started it has gone. Job memory is freed by whichever of the thread and
 * the caller finishes with it last. */
#include "ez/password.h"

#include <ez/ez.h>

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sodium.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <time.h>
#include <unistd.h>

#define WAIT_MS 15000 /* for a place: past that, whoever asked has given up */

_Static_assert(EZ_PASSWORD_HASH_MAX >= crypto_pwhash_STRBYTES, "hash buffer too small");

/* Set in setup, before the workers fork, so every process has the same values. */
static unsigned long long cost_ops = 2;
static size_t cost_mem = 19u * 1024 * 1024;
static unsigned cost_concurrent = 1;

/* This process's semaphore; remade after a fork. */
static int sem_fd = -1;
static pid_t sem_pid;

typedef struct job {
    atomic_int refs;
    int done_fd;
    int sem; /* given back when the work is done */
    bool verify;
    char *password;
    size_t password_len;
    char hash[crypto_pwhash_STRBYTES]; /* in for a check, out for a hash */
    unsigned long long ops;
    size_t mem;
    int result; /* 0 on success (a match, for a check) */
} job;

int ez_password_set_cost(unsigned passes, size_t memory_bytes, unsigned concurrent)
{
    if (passes < crypto_pwhash_OPSLIMIT_MIN || passes > crypto_pwhash_OPSLIMIT_MAX ||
        memory_bytes < crypto_pwhash_MEMLIMIT_MIN || memory_bytes > crypto_pwhash_MEMLIMIT_MAX ||
        concurrent < 1 || concurrent > 64)
        return -1;
    cost_ops = passes;
    cost_mem = memory_bytes;
    cost_concurrent = concurrent;
    return 0;
}

static int semaphore(void)
{
    if (sem_fd >= 0 && sem_pid == getpid())
        return sem_fd;
    if (sem_fd >= 0)
        close(sem_fd); /* the parent's, inherited through fork() */
    sem_fd = eventfd(cost_concurrent, EFD_SEMAPHORE | EFD_NONBLOCK | EFD_CLOEXEC);
    sem_pid = getpid();
    return sem_fd;
}

static void job_release(job *j)
{
    if (atomic_fetch_sub(&j->refs, 1) != 1)
        return;
    if (j->done_fd >= 0)
        close(j->done_fd);
    if (j->password) {
        sodium_memzero(j->password, j->password_len);
        free(j->password);
    }
    sodium_memzero(j->hash, sizeof j->hash);
    free(j);
}

static void compute(job *j)
{
    if (j->verify)
        j->result = crypto_pwhash_str_verify(j->hash, j->password, j->password_len);
    else
        j->result = crypto_pwhash_str_alg(j->hash, j->password, j->password_len, j->ops, j->mem,
                                          crypto_pwhash_ALG_ARGON2ID13);
}

static void signal_fd(int fd)
{
    uint64_t one = 1;
    while (write(fd, &one, sizeof one) < 0 && errno == EINTR) {
    }
}

static void *work(void *arg)
{
    job *j = arg;
    compute(j);
    signal_fd(j->sem);
    signal_fd(j->done_fd);
    job_release(j);
    return NULL;
}

static long long now_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (long long)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* A place among those running: 0, or -1 when it's been too long or something's wrong. */
static int take_place(int sem)
{
    /* Each that waits does so on a descriptor of its own: epoll won't take one it's watching already,
     * so of several waiting at once only the first could. */
    int mine = -1, rc = -1;
    const long long until = now_ms() + WAIT_MS;
    for (;;) {
        uint64_t v;
        if (read(sem, &v, sizeof v) == (ssize_t)sizeof v) {
            rc = 0;
            break;
        }
        if (errno == EINTR)
            continue;
        const long long left = until - now_ms();
        if (errno != EAGAIN || left <= 0 || (mine < 0 && (mine = fcntl(sem, F_DUPFD_CLOEXEC, 0)) < 0) ||
            ez_wait_fd(mine, EZ_IO_READ, (int)left) < 0)
            break;
    }
    if (mine >= 0)
        close(mine);
    return rc;
}

/* Waits for a place, starts the thread and waits for it. Returns 0 with j->result set, or -1. */
static int run(job *j)
{
    int sem = semaphore();
    if (sem < 0 || take_place(sem) != 0)
        return -1;
    j->sem = sem;
    j->done_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    pthread_attr_t attr;
    pthread_t t;
    bool started = false;
    if (j->done_fd >= 0 && pthread_attr_init(&attr) == 0) {
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        atomic_fetch_add(&j->refs, 1);
        started = pthread_create(&t, &attr, work, j) == 0;
        if (!started)
            atomic_fetch_sub(&j->refs, 1);
        pthread_attr_destroy(&attr);
    }
    if (!started) {
        compute(j); /* no thread to spare: do it here */
        signal_fd(sem);
        return 0;
    }
    for (;;) {
        int ev = ez_wait_fd(j->done_fd, EZ_IO_READ, -1);
        if (ev < 0)
            return -1;
        uint64_t v;
        if (ev & EZ_IO_READ && read(j->done_fd, &v, sizeof v) == (ssize_t)sizeof v)
            return 0;
    }
}

static job *job_new(const char *password, bool verify)
{
    if (!password || sodium_init() < 0)
        return NULL;
    job *j = calloc(1, sizeof *j);
    if (!j)
        return NULL;
    atomic_init(&j->refs, 1);
    j->done_fd = -1;
    j->verify = verify;
    j->password_len = strlen(password);
    j->password = malloc(j->password_len + 1);
    if (!j->password) {
        free(j);
        return NULL;
    }
    memcpy(j->password, password, j->password_len + 1);
    j->ops = cost_ops;
    j->mem = cost_mem;
    return j;
}

int ez_password_hash(const char *password, char out[EZ_PASSWORD_HASH_MAX])
{
    job *j = job_new(password, false);
    if (!j)
        return -1;
    int rc = run(j) == 0 && j->result == 0 ? 0 : -1;
    if (rc == 0)
        memcpy(out, j->hash, sizeof j->hash);
    job_release(j);
    return rc;
}

int ez_password_check(const char *hash, const char *password)
{
    bool known = hash && strlen(hash) < crypto_pwhash_STRBYTES;
    /* No such user (or a hash we can't read): hash the password instead, which costs the same. */
    job *j = job_new(password ? password : "", known);
    if (!j)
        return -1;
    if (known)
        memcpy(j->hash, hash, strlen(hash) + 1);
    int r = run(j) != 0 ? -1 : known && j->result == 0;
    job_release(j);
    return r;
}

bool ez_password_verify(const char *hash, const char *password)
{
    return ez_password_check(hash, password) == 1;
}

bool ez_password_needs_rehash(const char *hash)
{
    if (!hash || strlen(hash) >= crypto_pwhash_STRBYTES || strncmp(hash, "$argon2id$", 10) != 0 ||
        sodium_init() < 0)
        return true;
    return crypto_pwhash_str_needs_rehash(hash, cost_ops, cost_mem) != 0;
}
