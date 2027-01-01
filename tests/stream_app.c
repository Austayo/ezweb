/* A test app for responses sent in pieces. Used by stream_test.c.
 *
 * Environment: STREAM_MODE=coroutine for coroutine mode; inline otherwise. */
#include <ez/ez.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/timerfd.h>
#include <unistd.h>

static struct {
    int open, complete, cut; /* streams now, and how the others ended */
    long long written;       /* by the last one */
    int refused;             /* what ez_res_stream() and the writers should have refused, and did */
} seen;

static long long num(ez_req *req, const char *name, long long def)
{
    ez_str v;
    char s[24];
    if (!ez_req_query(req, name, &v) || v.len == 0 || v.len >= sizeof s)
        return def;
    memcpy(s, v.ptr, v.len);
    s[v.len] = '\0';
    return atoll(s);
}

/* What byte i of every stream here is, for the test to check. */
static void fill(char *p, size_t n, long long at)
{
    for (size_t i = 0; i < n; i++)
        p[i] = (char)('a' + (at + (long long)i) / 7 % 26);
}

typedef struct job {
    long long n, at;
    size_t piece;
    int ms;
    ez_watch *timer;
    int timer_fd;
    ez_stream *out;
    ez_defer *defer;
    bool abort;
    char *buf;
} job;

static job *new_job(ez_req *req)
{
    job *j = ez_req_alloc(req, sizeof *j);
    if (!j)
        return NULL;
    memset(j, 0, sizeof *j);
    j->n = num(req, "n", 1000);
    j->piece = (size_t)num(req, "piece", 1000);
    j->ms = (int)num(req, "ms", 20);
    j->timer_fd = -1;
    j->abort = num(req, "abort", 0) != 0;
    j->buf = ez_req_alloc(req, j->piece + 1);
    return j->buf ? j : NULL;
}

/* One more piece. What ez_stream_write() said, or -1 at the end. */
static int next_piece(job *j, ez_stream *out)
{
    size_t k = j->n - j->at < (long long)j->piece ? (size_t)(j->n - j->at) : j->piece;
    if (k == 0) {
        if (j->abort)
            ez_stream_abort(out);
        else
            ez_stream_end(out);
        return -1;
    }
    fill(j->buf, k, j->at);
    int rc = ez_stream_write(out, j->buf, k);
    if (rc >= 0)
        seen.written = j->at += (long long)k;
    return rc;
}

static int wait_ms(int ms)
{
    int fd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    struct itimerspec its = { .it_value = { ms / 1000, (long)(ms % 1000) * 1000000L + 1 } };
    timerfd_settime(fd, 0, &its, NULL);
    int r = ez_wait_fd(fd, EZ_IO_READ, 10000);
    close(fd);
    return r;
}

static void closed(ez_stream *out, bool complete, void *ctx)
{
    job *j = ctx;
    seen.open--;
    if (complete)
        seen.complete++;
    else
        seen.cut++;
    if (ez_stream_write(out, "x", 1) == -1) /* it's over */
        seen.refused++;
    if (j && j->timer)
        ez_unwatch(j->timer);
    if (j && j->timer_fd >= 0)
        close(j->timer_fd);
}

/* /gen: as much as there's room for, each time. */
static void generate(ez_stream *out, void *ctx)
{
    job *j = ctx;
    while (next_piece(j, out) == 0) {
    }
}

/* /slow: waits before each piece, as for a database. */
static void generate_slowly(ez_stream *out, void *ctx)
{
    job *j = ctx;
    do {
        wait_ms(j->ms);
    } while (next_piece(j, out) == 0);
}

static const ez_stream_events generated = { .ready = generate, .close = closed };
static const ez_stream_events slowly = { .ready = generate_slowly, .close = closed };
static const ez_stream_events pushed = { .close = closed };

static ez_stream *start(ez_req *req, ez_res *res, const ez_stream_events *ev, job *j)
{
    long long length = num(req, "length", -1);
    if (num(req, "known", 0))
        length = j->n;
    (void)ez_res_header(res, "Content-Type", "text/plain");
    ez_stream *s = ez_res_stream(req, res, length, ev, j);
    if (s)
        seen.open++;
    return s;
}

static int gen_page(ez_req *req, ez_res *res, void *ctx)
{
    job *j = new_job(req);
    return j && start(req, res, ctx, j) ? 0 : -1;
}

/* /ticks: a piece every ms milliseconds, from outside: as live updates are. */
static void tick(ez_watch *watch, int events, void *ctx)
{
    (void)watch;
    (void)events;
    job *j = ctx;
    unsigned long long times;
    if (read(j->timer_fd, &times, sizeof times) < 0)
        return;
    (void)next_piece(j, j->out);
}

static int start_ticking(job *j, ez_watch_fn fn)
{
    j->timer_fd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    struct timespec every = { j->ms / 1000, (long)(j->ms % 1000) * 1000000L };
    struct itimerspec its = { .it_interval = every, .it_value = every };
    if (j->timer_fd < 0 || timerfd_settime(j->timer_fd, 0, &its, NULL) != 0)
        return -1;
    j->timer = ez_watch_fd(j->timer_fd, EZ_IO_READ, fn, j);
    return j->timer ? 0 : -1;
}

static int ticks_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    job *j = new_job(req);
    if (!j || !(j->out = start(req, res, &pushed, j)))
        return -1;
    return start_ticking(j, tick);
}

/* /later: the handler defers, and the stream starts from a callback, with the first piece in it. */
static void begin_later(ez_watch *watch, int events, void *ctx)
{
    (void)events;
    job *j = ctx;
    ez_unwatch(watch);
    j->timer = NULL;
    (void)next_piece(j, j->out);
    ez_defer_done(j->defer, 0);
}

static int later_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    job *j = new_job(req);
    if (!j || !(j->defer = ez_res_defer(req)) || !(j->out = start(req, res, &generated, j)))
        return -1;
    return start_ticking(j, begin_later);
}

/* /now: all of it in the handler. */
static int now_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    job *j = new_job(req);
    ez_stream *out = j ? start(req, res, &pushed, j) : NULL;
    if (!out)
        return -1;
    while (next_piece(j, out) >= 0) {
    }
    return 0;
}

/* /odd: what should be refused, and streams that come to nothing. */
static int odd_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    job *j = new_job(req);
    if (!j)
        return -1;
    switch (num(req, "what", 0)) {
    case 1: /* the handler fails after starting one */
        return start(req, res, &generated, j) ? -1 : 0;
    case 2: /* or sends an error page instead */
        (void)start(req, res, &generated, j);
        return ez_res_error(res, 404);
    case 3: /* or a redirect */
        (void)start(req, res, &generated, j);
        return ez_res_redirect(res, 303, "/count");
    case 4: { /* too much for its length, a second stream, and the body's own writers */
        ez_stream *out = start(req, res, &pushed, j);
        seen.refused = 0;
        seen.refused += ez_stream_write(out, "12345678901", 11) == -1;
        seen.refused += ez_res_stream(req, res, -1, &pushed, NULL) == NULL;
        seen.refused += ez_res_puts(res, "no") == -1 && ez_res_printf(res, "no") == -1 && ez_res_html(res, "no", 2) == -1;
        seen.refused += ez_stream_write(out, "1234567890", 10) == 0;
        seen.refused += ez_stream_write(out, "1", 1) == -1;
        ez_stream_end(out);
        seen.refused += ez_stream_write(out, "", 0) == -1;
        return 0;
    }
    case 5: /* a queue that's full */ {
        ez_stream *out = start(req, res, &pushed, j);
        static char big[1 << 20];
        int took = 0;
        while (took < 100 && ez_stream_write(out, big, sizeof big) == 1)
            took++;
        seen.written = took;
        ez_stream_abort(out);
        return 0;
    }
    case 6: /* written before the stream: replaced by it */
        (void)ez_res_puts(res, "draft");
        ez_stream_end(start(req, res, &pushed, j));
        return 0;
    case 7: /* an answer without a body */
        ez_res_status(res, 204);
        return start(req, res, &generated, j) ? 0 : -1;
    case 8: { /* a length for HEAD, and no pieces: there's nothing to send them for */
        job *none = j;
        none->n = 12345;
        ez_stream_end(start(req, res, &pushed, none));
        return 0;
    }
    default: return -1;
    }
}

static int count_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)req;
    (void)ctx;
    struct rusage ru;
    getrusage(RUSAGE_SELF, &ru);
    return ez_res_printf(res, "open %d complete %d cut %d written %lld refused %d rss %ld\n", seen.open, seen.complete,
                         seen.cut, seen.written, seen.refused, ru.ru_maxrss);
}

static int fast_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)req;
    (void)ctx;
    return ez_res_puts(res, "fast\n");
}

static void at_end(ez_req *req, void *ctx)
{
    (void)req;
    (void)ctx;
    seen.refused += 100;
}

/* /end-hook: ez_req_on_end() functions run once the stream is over, not before. */
static int end_hook_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    seen.refused = 0;
    job *j = new_job(req);
    if (!j || ez_req_on_end(req, at_end, NULL) != 0 || !(j->out = start(req, res, &pushed, j)))
        return -1;
    return start_ticking(j, tick);
}

static int setup(ez_app *app)
{
    const char *mode = getenv("STREAM_MODE");
    bool coroutines = mode && strcmp(mode, "coroutine") == 0;
    if (ez_set_run_mode(app, coroutines ? EZ_RUN_COROUTINE : EZ_RUN_INLINE, 0) != 0)
        return -1;
    return ez_route(app, EZ_GET, "/gen", gen_page, (void *)&generated) != 0 ||
                   ez_route(app, EZ_GET, "/slow", gen_page, (void *)&slowly) != 0 ||
                   ez_route(app, EZ_GET, "/ticks", ticks_page, NULL) != 0 ||
                   ez_route(app, EZ_GET, "/later", later_page, NULL) != 0 ||
                   ez_route(app, EZ_GET, "/now", now_page, NULL) != 0 ||
                   ez_route(app, EZ_GET, "/odd", odd_page, NULL) != 0 ||
                   ez_route(app, EZ_GET, "/end-hook", end_hook_page, NULL) != 0 ||
                   ez_route(app, EZ_GET, "/count", count_page, NULL) != 0 ||
                   ez_route(app, EZ_GET, "/fast", fast_page, NULL) != 0
               ? -1
               : 0;
}

int main(int argc, char **argv)
{
    return ez_main(argc, argv, setup);
}
