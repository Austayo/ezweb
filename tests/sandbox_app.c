/* A test app for the sandbox. Used by sandbox_test.c.
 *
 * Environment: SB_DIR, a folder holding ro/, rw/, denied/, static/ and data/; SB_ON=1 to call
 * ez_sandbox(). Each route tries one thing and answers "ok" or the errno's name. */
#include <ez/ez.h>
#include <ez/sandbox.h>
#ifdef EZ_TEST_SQLITE
#include <ez/db.h>
#include <ez/sqlite.h>
#endif

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *dir;
#ifdef EZ_TEST_SQLITE
static ez_db *db;
#endif

static const char *err_name(int e)
{
    switch (e) {
    case EPERM: return "EPERM";
    case EACCES: return "EACCES";
    case ENOENT: return "ENOENT";
    case ESRCH: return "ESRCH";
    case EINVAL: return "EINVAL";
    case EFAULT: return "EFAULT";
    case ENOSYS: return "ENOSYS";
    case EEXIST: return "EEXIST";
    default: return "other";
    }
}

static int answer(ez_res *res, int rc)
{
    return ez_res_printf(res, "%s\n", rc == 0 ? "ok" : err_name(errno));
}

/* The path in ?path=, under SB_DIR unless it starts with a slash. */
static bool path_arg(ez_req *req, char *out, size_t n)
{
    ez_str p;
    if (!ez_req_query(req, "path", &p) || p.len == 0 || p.len > 200)
        return false;
    if (p.ptr[0] == '/')
        snprintf(out, n, "%.*s", (int)p.len, p.ptr);
    else
        snprintf(out, n, "%s/%.*s", dir, (int)p.len, p.ptr);
    return true;
}

static int exec_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)req;
    (void)ctx;
    char *const argv[] = { (char *)"nothing", NULL };
    return answer(res, execve("/nonexistent-ezweb-program", argv, argv + 1));
}

static int fork_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)req;
    (void)ctx;
    pid_t pid = fork();
    if (pid == 0)
        _exit(0);
    if (pid > 0)
        waitpid(pid, NULL, 0);
    return answer(res, pid > 0 ? 0 : -1);
}

static void *thread_fn(void *arg)
{
    (void)arg;
    return (void *)42;
}

static int thread_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)req;
    (void)ctx;
    pthread_t t;
    void *ret = NULL;
    int rc = pthread_create(&t, NULL, thread_fn, NULL);
    if (rc != 0) {
        errno = rc;
        return answer(res, -1);
    }
    pthread_join(t, &ret);
    return ez_res_printf(res, "ok %d\n", (int)(long)ret);
}

static int ptrace_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)req;
    (void)ctx;
    return answer(res, (int)ptrace(PTRACE_ATTACH, 0, NULL, NULL)); /* no process 0: ESRCH unsandboxed */
}

static int unshare_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)req;
    (void)ctx;
    return answer(res, (int)syscall(SYS_unshare, 0)); /* no flags: does nothing when allowed */
}

static int uring_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)req;
    (void)ctx;
#ifdef SYS_io_uring_setup
    return answer(res, (int)syscall(SYS_io_uring_setup, 0, NULL));
#else
    return ez_res_puts(res, "EPERM\n");
#endif
}

static int read_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    char path[512];
    if (!path_arg(req, path, sizeof path))
        return ez_res_error(res, 400);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return answer(res, -1);
    char c;
    ssize_t n = read(fd, &c, 1);
    close(fd);
    return answer(res, n >= 0 ? 0 : -1);
}

static int write_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    char path[512];
    if (!path_arg(req, path, sizeof path))
        return ez_res_error(res, 400);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0)
        return answer(res, -1);
    ssize_t n = write(fd, "x", 1);
    close(fd);
    return answer(res, n == 1 ? 0 : -1);
}

static int mkdir_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    char path[512];
    if (!path_arg(req, path, sizeof path))
        return ez_res_error(res, 400);
    return answer(res, mkdir(path, 0755));
}

static int dns_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)req;
    (void)ctx;
    struct addrinfo hints = { .ai_socktype = SOCK_STREAM }, *ai;
    int rc = getaddrinfo("localhost", "80", &hints, &ai);
    if (rc != 0)
        return ez_res_printf(res, "%s\n", gai_strerror(rc));
    freeaddrinfo(ai);
    return ez_res_puts(res, "ok\n");
}

static int signal_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)req;
    (void)ctx;
    return answer(res, kill(getppid(), 0)); /* the master, outside the worker's sandbox */
}

/* "seccomp=N nnp=N dumpable=N" from /proc/self/status and prctl. */
static int status_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)req;
    (void)ctx;
    int seccomp = -1, nnp = -1;
    FILE *f = fopen("/proc/self/status", "r");
    if (f) {
        char line[256];
        while (fgets(line, sizeof line, f)) {
            if (strncmp(line, "Seccomp:", 8) == 0)
                seccomp = atoi(line + 8);
            else if (strncmp(line, "NoNewPrivs:", 11) == 0)
                nnp = atoi(line + 11);
        }
        fclose(f);
    }
    return ez_res_printf(res, "seccomp=%d nnp=%d dumpable=%d\n", seccomp, nnp, prctl(PR_GET_DUMPABLE, 0, 0, 0, 0));
}

static int db_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
#ifdef EZ_TEST_SQLITE
    if (ez_db_exec(req, db, "CREATE TABLE IF NOT EXISTS t (x INTEGER)", NULL, 0) < 0 ||
        ez_db_exec(req, db, "INSERT INTO t VALUES (1)", NULL, 0) < 0)
        return ez_res_printf(res, "db error: %s\n", ez_db_error(req));
    ez_rows *rows = ez_db_query(req, db, "SELECT count(*) FROM t", NULL, 0);
    if (!rows)
        return ez_res_printf(res, "db error: %s\n", ez_db_error(req));
    return ez_res_printf(res, "rows %lld\n", ez_rows_int(rows, 0, 0));
#else
    (void)req;
    return ez_res_puts(res, "no sqlite\n");
#endif
}

static int setup(ez_app *app)
{
    dir = getenv("SB_DIR");
    if (!dir)
        return -1;
    const char *on = getenv("SB_ON");
    if (on && strcmp(on, "1") == 0 && ez_sandbox(app) != 0)
        return -1;
    char ro[512], rw[512], st[512];
    snprintf(ro, sizeof ro, "%s/ro", dir);
    snprintf(rw, sizeof rw, "%s/rw", dir);
    snprintf(st, sizeof st, "%s/static", dir);
    if (ez_sandbox_allow(app, ro, EZ_SANDBOX_READ) != 0 || ez_sandbox_allow(app, rw, EZ_SANDBOX_WRITE) != 0 ||
        ez_static(app, "/files", st) != 0)
        return -1;
#ifdef EZ_TEST_SQLITE
    char path[512];
    snprintf(path, sizeof path, "%s/data/app.db", dir);
    db = ez_db_add(app, ez_sqlite_driver(), path, 2);
    if (!db)
        return -1;
#endif
    struct {
        const char *path;
        ez_handler fn;
    } routes[] = {
        { "/exec", exec_page },       { "/fork", fork_page },     { "/thread", thread_page },
        { "/ptrace", ptrace_page },   { "/unshare", unshare_page }, { "/uring", uring_page },
        { "/read", read_page },       { "/write", write_page },   { "/mkdir", mkdir_page },
        { "/dns", dns_page },         { "/signal", signal_page }, { "/status", status_page },
        { "/db", db_page },
    };
    for (size_t i = 0; i < sizeof routes / sizeof routes[0]; i++)
        if (ez_route(app, EZ_GET, routes[i].path, routes[i].fn, NULL) != 0)
            return -1;
    return 0;
}

int main(int argc, char **argv)
{
    return ez_main(argc, argv, setup);
}
