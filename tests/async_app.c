/* A test app for the run modes: handlers that wait on timers, defer their responses, and use a
 * lot of stack. Used by async_test.c.
 *
 * Environment: ASYNC_MODE=coroutine for coroutine mode; inline otherwise. */
#include <ez/ez.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/timerfd.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>

static int ms_param(ez_req *req, int def)
{
    ez_str v;
    if (!ez_req_query(req, "ms", &v) || v.len == 0 || v.len > 6)
        return def;
    int n = 0;
    for (size_t i = 0; i < v.len; i++) {
        if (v.ptr[i] < '0' || v.ptr[i] > '9')
            return def;
        n = n * 10 + (v.ptr[i] - '0');
    }
    return n;
}

/* A timer that becomes readable after ms milliseconds. */
static int timer_fd(int ms)
{
    int fd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    if (fd < 0)
        return -1;
    struct itimerspec its;
    memset(&its, 0, sizeof its);
    its.it_value.tv_sec = ms / 1000;
    its.it_value.tv_nsec = (long)(ms % 1000) * 1000000L;
    if (ms == 0)
        its.it_value.tv_nsec = 1;
    if (timerfd_settime(fd, 0, &its, NULL) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int sleep_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    int ms = ms_param(req, 100);
    int fd = timer_fd(ms);
    if (fd < 0)
        return -1;
    int r = ez_wait_fd(fd, EZ_IO_READ, 10000);
    close(fd);
    return ez_res_printf(res, "slept %d %d\n", ms, r);
}

static int fast_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)req;
    (void)ctx;
    return ez_res_puts(res, "fast\n");
}

/* Waits on a pipe nobody writes to, so the wait can only end by timing out. */
static int timeout_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    int p[2];
    if (pipe2(p, O_CLOEXEC | O_NONBLOCK) != 0)
        return -1;
    int r = ez_wait_fd(p[0], EZ_IO_READ, ms_param(req, 50));
    close(p[0]);
    close(p[1]);
    return ez_res_printf(res, "waited %d\n", r);
}

/* ---- Deferred responses, finished from a watch callback ---- */

typedef struct later {
    ez_defer *defer;
    ez_res *res;
    int fd, ms;
    bool fail;
} later;

static void later_fired(ez_watch *w, int events, void *ctx)
{
    (void)events;
    later *l = ctx;
    uint64_t n;
    ssize_t got = read(l->fd, &n, sizeof n);
    (void)got;
    ez_unwatch(w);
    close(l->fd);
    if (l->fail) {
        ez_defer_done(l->defer, -1);
        return;
    }
    ez_res_printf(l->res, "later %d\n", l->ms);
    ez_defer_done(l->defer, 0);
}

static int defer_page(ez_req *req, ez_res *res, void *ctx)
{
    later *l = ez_req_alloc(req, sizeof *l);
    if (!l)
        return -1;
    l->ms = ms_param(req, 100);
    l->res = res;
    l->fail = ctx != NULL;
    l->defer = ez_res_defer(req);
    if (!l->defer || ez_res_defer(req) != NULL) /* a second call must fail */
        return -1;
    l->fd = timer_fd(l->ms);
    if (l->fd < 0 || !ez_watch_fd(l->fd, EZ_IO_READ, later_fired, l)) {
        if (l->fd >= 0)
            close(l->fd);
        ez_defer_done(l->defer, -1);
    }
    return 0;
}

/* Deferred and finished before the handler returns. */
static int defer_now_page(ez_req *req, ez_res *res, void *ctx)
{
    ez_defer *d = ez_res_defer(req);
    if (!d)
        return -1;
    ez_res_puts(res, "now\n");
    ez_defer_done(d, ctx ? -1 : 0);
    return 0;
}

/* ---- Stack ---- */

static int burn(int depth)
{
    volatile char buf[1024];
    buf[0] = (char)depth;
    buf[sizeof buf - 1] = (char)(depth + 1);
    if (depth == 0)
        return 1;
    /* Counts the frames whose buffers kept their values: depth + 1 when the stack is sound. */
    return burn(depth - 1) + (buf[0] == (char)depth && buf[sizeof buf - 1] == (char)(depth + 1));
}

static int deep_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)req;
    (void)ctx;
    return ez_res_printf(res, "deep %d\n", burn(200)); /* about 200 KB of stack */
}

/* Floating-point values in registers have to survive a wait. */
static int float_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    volatile double a = 1.5, b = 2.25;
    double acc = 0;
    for (int i = 0; i < 3; i++) {
        int fd = timer_fd(ms_param(req, 10));
        if (fd < 0)
            return -1;
        double before = a * b + acc;
        ez_wait_fd(fd, EZ_IO_READ, 5000);
        close(fd);
        acc = before + a / b;
    }
    return ez_res_printf(res, "float %.6f\n", acc);
}

static int mark(ez_req *req, ez_res *res, ez_next *next, void *ctx)
{
    (void)req;
    (void)ctx;
    ez_res_header(res, "X-Before", "1");
    int rc = ez_call_next(next);
    ez_res_header(res, "X-After", "1");
    return rc;
}

static int setup(ez_app *app)
{
    const char *mode = getenv("ASYNC_MODE");
    bool coro = mode && strcmp(mode, "coroutine") == 0;
    static int fail = 1;
    if (ez_set_run_mode(app, coro ? EZ_RUN_COROUTINE : EZ_RUN_INLINE, 1024 * 1024) != 0 ||
        ez_set_run_mode(app, (ez_run_mode)7, 0) != -1 ||
        ez_set_run_mode(app, coro ? EZ_RUN_COROUTINE : EZ_RUN_INLINE, 1024 * 1024) != 0)
        return -1;
    if (ez_use(app, mark, NULL) != 0 ||
        ez_route(app, EZ_GET, "/sleep", sleep_page, NULL) != 0 ||
        ez_route(app, EZ_GET, "/fast", fast_page, NULL) != 0 ||
        ez_route(app, EZ_GET, "/timeout", timeout_page, NULL) != 0 ||
        ez_route(app, EZ_GET, "/defer", defer_page, NULL) != 0 ||
        ez_route(app, EZ_GET, "/defer-fail", defer_page, &fail) != 0 ||
        ez_route(app, EZ_GET, "/defer-now", defer_now_page, NULL) != 0 ||
        ez_route(app, EZ_GET, "/defer-now-fail", defer_now_page, &fail) != 0 ||
        ez_route(app, EZ_GET, "/deep", deep_page, NULL) != 0 ||
        ez_route(app, EZ_GET, "/float", float_page, NULL) != 0)
        return -1;
    /* No worker yet: watching isn't possible, and waiting blocks. */
    int p[2];
    if (pipe2(p, O_CLOEXEC | O_NONBLOCK) != 0)
        return -1;
    bool ok = ez_watch_fd(p[0], EZ_IO_READ, later_fired, NULL) == NULL &&
              ez_wait_fd(p[0], EZ_IO_READ, 10) == 0 && ez_wait_fd(p[1], EZ_IO_WRITE, 10) == EZ_IO_WRITE &&
              ez_wait_fd(-1, EZ_IO_READ, 10) == -1;
    close(p[0]);
    close(p[1]);
    return ok ? 0 : -1;
}

int main(int argc, char **argv)
{
    return ez_main(argc, argv, setup);
}
