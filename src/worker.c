/* A worker process: one single-threaded epoll loop that accepts connections, parses requests,
 * runs handlers and writes responses. Several workers share one listening socket. */
#include "ez_internal.h"

#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/prctl.h>
#include <sys/sendfile.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#define READ_BUF_SIZE   8192
#define MAX_EVENTS      128
#define TICK_MS         250
#define LINGER_MS       2000
#define OUT_HEAD_MAX    (64 * 1024)
#define BODY_KEEP_BYTES (64 * 1024)
#define SENDFILE_CHUNK  (1 << 20)
#define WS_PING_MS       30000 /* ping a WebSocket client that has been quiet this long */
#define WS_IDLE_MS       75000 /* and give up on it after this long */
#define WS_CLOSE_WAIT_MS 5000  /* how long to wait for the client's half of a closing handshake */
#define TLS_STAGE       16384  /* one TLS record's worth of response, copied in to be encrypted */
#define AGAIN_PASSES    64     /* connections with decrypted input waiting, read per pass */
#define NO_DEADLINE     UINT64_MAX
#define STREAM_ENOUGH   (64 * 1024) /* queued for a stream: ez_stream_write() says to wait */

/* C_HANDSHAKE: TLS is being set up. C_HANDLING: a handler is waiting (coroutine mode) or has
 * deferred its response. C_STREAM: sending a response in pieces, or waiting for the next one. */
enum conn_state { C_HANDSHAKE, C_READING, C_HANDLING, C_WRITING, C_STREAM, C_LINGER, C_WS, C_CLOSED };

/* What an epoll event belongs to. Every structure used as an epoll tag starts with its kind. */
enum src_kind { SRC_LISTEN = 1, SRC_REDIRECT, SRC_SIGNAL, SRC_CONN, SRC_WAITER, SRC_WATCH, SRC_PUBSUB };

/* What a WebSocket callback running in a task's coroutine is for. */
enum { WS_EV_OPEN = 1, WS_EV_MESSAGE };

struct conn;

/* A response sent in pieces (ez_res_stream). What's queued is in the connection's body buffer, with
 * its chunk framing, and goes out the way a whole response does. */
struct ez_stream {
    struct conn *conn;       /* NULL when there's no stream, and once it's over */
    const ez_stream_events *ev;
    void *ctx;
    long long length, taken; /* what was promised (or -1), and what has been written of it */
    long long queued;        /* the same with framing, for the log */
    bool chunked;
    bool discard;            /* the client gets no body: an answer to HEAD, say */
    bool begun;              /* the headers are on their way */
    bool ended, aborted;     /* ez_stream_end(), ez_stream_abort() */
    bool want_ready;
    bool busy;               /* ready() is running, or waiting on a stack of its own */
    bool lost;               /* the client has gone */
    bool dirty;              /* on the worker's list of streams with something to do */
    struct ez_stream *dirty_next;
};

/* The request a connection is handling. It lives in the connection, because in coroutine mode
 * and with deferred responses the handler outlives the call that started it. */
typedef struct task {
    ez_req req;
    ez_res res;
    ez_pipeline p;
    char allow[96];
    uint64_t t0;
    bool force_close;
    ez_coro *coro;           /* coroutine mode: the request's stack, until the handler returns */
    struct conn *conn;
    struct task *ready_next; /* finished deferred responses, waiting to be sent */
    bool queued;
    struct task *resume_next; /* coroutines woken by ez_worker_resume_soon() */
    bool resume_queued;
    int ws_event; /* WS_EV_*: the WebSocket callback its coroutine runs */
    ez_stream stream;
} task;

/* A coroutine waiting in ez_wait_fd(). It lives on that coroutine's stack. */
typedef struct waiter {
    int kind;
    int fd;
    int ready;         /* the result: EZ_IO_* bits, or 0 for a timeout */
    uint64_t deadline; /* monotonic ms; 0 for none */
    ez_coro *coro;
    struct waiter *prev, *next;
} waiter;

struct ez_watch {
    int kind;
    int fd;
    ez_watch_fn fn;
    void *ctx;
    bool dead;
    struct ez_watch *dead_next;
};

typedef struct conn {
    int kind;
    int fd;
    bool registered;          /* in the epoll set (not while a handler waits) */
    enum conn_state state;
    uint32_t events;          /* what epoll is watching for */
    struct conn *prev, *next; /* live connections, for the timeout scan */
    struct conn *dead_next;   /* closed connections, freed after the current batch of events */
    uint64_t deadline;        /* monotonic ms */
    bool keep_alive;          /* keep the connection open after the current response */
    unsigned served;          /* requests answered on this connection */
    char peer[64];
    ez_http_parser parser;
    ez_arena arena;
    ez_buf out; /* status line and headers */
    size_t out_off;
    ez_buf body;
    size_t body_off;
    bool body_pending;
    int file_fd;
    off_t file_off, file_end;
    task t;
    ez_ws *ws; /* after ez_ws_accept(); the connection is a WebSocket once its 101 has gone */
    void *tls;          /* the TLS driver's connection, on the HTTPS port */
    bool redirect;      /* from the --http-port listener: everything redirects to HTTPS */
    bool tls_want_write; /* a TLS read needs the socket to be writable first */
    bool again;         /* on the worker's list of connections with decrypted input waiting */
    struct conn *again_next;
    char *stage;        /* TLS: response bytes copied in to be encrypted */
    size_t stage_len, stage_off;
    size_t in_len;
    char in[READ_BUF_SIZE]; /* bytes read but not yet parsed (pipelined requests) */
} conn;

typedef struct worker {
    const ez_config *cfg;
    const ez_app *app;
    const ez_tls_driver *tls; /* when HTTPS is on */
    void *tls_ctx;
    int ep, lfd, rfd, sfd;
    bool accepting;
    uint64_t accept_resume_at;
    bool draining;
    uint64_t drain_deadline;
    size_t nconns;
    conn *conns;
    conn *dead;
    char date[64];
    time_t date_sec;
    waiter *waiters;          /* coroutines in ez_wait_fd() */
    task *ready_head, *ready_tail;
    task *resume_head, *resume_tail;
    struct ez_watch *dead_watches;
    ez_ws *ws_dirty; /* WebSockets with output to flush */
    ez_stream *stream_dirty;
    conn *again;     /* TLS connections whose decrypted input the socket won't announce */
} worker;

/* Epoll tags for the listening sockets and the signalfd. */
static int listen_tag = SRC_LISTEN, redirect_tag = SRC_REDIRECT, signal_tag = SRC_SIGNAL,
           pubsub_tag = SRC_PUBSUB;

/* The worker running in this process, for ez_wait_fd() and ez_watch_fd(). */
static worker *the_worker;

bool ez_in_worker(void)
{
    return the_worker != NULL;
}

static void process_input(worker *w, conn *c);
static void on_readable(worker *w, conn *c);
static void ws_begin(worker *w, conn *c);
static void ws_unlink_dirty(worker *w, ez_ws *ws);
static void stream_over(worker *w, conn *c, bool complete);
static void stream_lost(worker *w, conn *c);
static void stream_drained(worker *w, conn *c);

static const char *http_date(worker *w)
{
    time_t now = time(NULL);
    if (now != w->date_sec) {
        struct tm tm;
        gmtime_r(&now, &tm);
        strftime(w->date, sizeof w->date, "%a, %d %b %Y %H:%M:%S GMT", &tm);
        w->date_sec = now;
    }
    return w->date;
}

/* ---- Accepting ---- */

static void pause_accept(worker *w)
{
    if (!w->accepting)
        return;
    epoll_ctl(w->ep, EPOLL_CTL_DEL, w->lfd, NULL);
    if (w->rfd >= 0)
        epoll_ctl(w->ep, EPOLL_CTL_DEL, w->rfd, NULL);
    w->accepting = false;
}

static void resume_accept(worker *w)
{
    if (w->accepting || w->draining || w->lfd < 0 || w->nconns >= w->cfg->max_conns)
        return;
    if (ez_now_ms() < w->accept_resume_at)
        return;
    /* EPOLLEXCLUSIVE: a new connection wakes one worker, not all of them. */
    struct epoll_event e = { .events = EPOLLIN | EPOLLEXCLUSIVE, .data.ptr = &listen_tag };
    if (epoll_ctl(w->ep, EPOLL_CTL_ADD, w->lfd, &e) != 0) {
        ez_log(EZ_LOG_ERROR, "can't watch the listening socket: %s", strerror(errno));
        return;
    }
    struct epoll_event r = { .events = EPOLLIN | EPOLLEXCLUSIVE, .data.ptr = &redirect_tag };
    if (w->rfd >= 0 && epoll_ctl(w->ep, EPOLL_CTL_ADD, w->rfd, &r) != 0)
        ez_log(EZ_LOG_ERROR, "can't watch the --http-port socket: %s", strerror(errno));
    w->accepting = true;
}

/* ---- Connection lifetime ---- */

static void conn_list_add(worker *w, conn *c)
{
    c->prev = NULL;
    c->next = w->conns;
    if (w->conns)
        w->conns->prev = c;
    w->conns = c;
}

static void conn_list_remove(worker *w, conn *c)
{
    if (c->prev)
        c->prev->next = c->next;
    else
        w->conns = c->next;
    if (c->next)
        c->next->prev = c->prev;
    c->prev = c->next = NULL;
}

static void conn_close(worker *w, conn *c)
{
    if (c->state == C_CLOSED)
        return;
    if (c->state == C_HANDLING || c->t.stream.conn) {
        /* (C_HANDLING: only when stopping with a handler still waiting.) */
        stream_over(w, c, false);
        ez_req_run_on_end(&c->t.req);
    }
    c->state = C_CLOSED;
    if (c->registered)
        epoll_ctl(w->ep, EPOLL_CTL_DEL, c->fd, NULL);
    c->registered = false;
    if (c->again) {
        for (conn **pp = &w->again; *pp; pp = &(*pp)->again_next) {
            if (*pp == c) {
                *pp = c->again_next;
                break;
            }
        }
        c->again = false;
    }
    if (c->tls) {
        w->tls->free(c->tls);
        c->tls = NULL;
    }
    close(c->fd);
    c->fd = -1;
    if (c->file_fd >= 0) {
        close(c->file_fd);
        c->file_fd = -1;
    }
    if (c->ws) {
        ez_ws *ws = c->ws;
        c->ws = NULL;
        ws_unlink_dirty(w, ws);
        ws->conn = NULL;
        if (ws->opened) {
            ez_ws_unlink(ws);
            if (ws->ev.close)
                ws->ev.close(ws, ws->close_received || ws->close_sent ? ws->close_code : 1006);
        }
        ez_ws_free(ws);
    }
    conn_list_remove(w, c);
    w->nconns--;
    /* Freed later: events for it may still be waiting in the current batch. */
    c->dead_next = w->dead;
    w->dead = c;
    resume_accept(w);
}

static void free_dead(worker *w)
{
    while (w->dead) {
        conn *c = w->dead;
        w->dead = c->dead_next;
        if (c->t.coro) /* only when stopping with a handler still waiting */
            ez_coro_free(c->t.coro);
        ez_http_parser_free(&c->parser);
        ez_arena_free(&c->arena);
        ez_buf_free(&c->out);
        ez_buf_free(&c->body);
        free(c->stage);
        free(c);
    }
    while (w->dead_watches) {
        struct ez_watch *x = w->dead_watches;
        w->dead_watches = x->dead_next;
        free(x);
    }
}

static void set_events(worker *w, conn *c, uint32_t events)
{
    if (c->registered && c->events == events)
        return;
    struct epoll_event e = { .events = events, .data.ptr = c };
    if (epoll_ctl(w->ep, c->registered ? EPOLL_CTL_MOD : EPOLL_CTL_ADD, c->fd, &e) == 0) {
        c->events = events;
        c->registered = true;
    } else {
        conn_close(w, c);
    }
}

/* While a handler waits, the connection is out of the epoll set: its input stays in the kernel
 * until the response is on its way, and a hang-up can't wake the loop over and over. */
static void unregister_conn(worker *w, conn *c)
{
    if (!c->registered)
        return;
    epoll_ctl(w->ep, EPOLL_CTL_DEL, c->fd, NULL);
    c->registered = false;
}

static void format_peer(const struct sockaddr_storage *ss, char *out, size_t n)
{
    char addr[INET6_ADDRSTRLEN] = "?";
    if (ss->ss_family == AF_INET) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)ss;
        inet_ntop(AF_INET, &a->sin_addr, addr, sizeof addr);
    } else if (ss->ss_family == AF_INET6) {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)ss;
        if (IN6_IS_ADDR_V4MAPPED(&a->sin6_addr)) /* an IPv4 client on a dual-stack socket */
            inet_ntop(AF_INET, &a->sin6_addr.s6_addr[12], addr, sizeof addr);
        else
            inet_ntop(AF_INET6, &a->sin6_addr, addr, sizeof addr);
    }
    snprintf(out, n, "%s", addr);
}

static conn *conn_new(worker *w, int fd, const struct sockaddr_storage *ss, bool redirect)
{
    conn *c = malloc(sizeof *c);
    if (!c)
        return NULL;
    memset(c, 0, offsetof(conn, in));
    c->kind = SRC_CONN;
    c->fd = fd;
    c->t.conn = c;
    c->file_fd = -1;
    c->state = C_READING;
    c->redirect = redirect;
    if (!redirect && w->tls) {
        c->tls = w->tls->accept(w->tls_ctx, fd);
        if (!c->tls) {
            free(c);
            return NULL;
        }
        c->state = C_HANDSHAKE;
    }
    ez_http_parser_init(&c->parser, &w->cfg->limits);
    ez_arena_init(&c->arena, w->cfg->request_memory);
    ez_buf_init(&c->out, OUT_HEAD_MAX);
    ez_buf_init(&c->body, w->cfg->max_response_bytes);
    format_peer(ss, c->peer, sizeof c->peer);

    struct epoll_event e = { .events = EPOLLIN, .data.ptr = c };
    if (epoll_ctl(w->ep, EPOLL_CTL_ADD, fd, &e) != 0) {
        ez_http_parser_free(&c->parser);
        ez_arena_free(&c->arena);
        if (c->tls)
            w->tls->free(c->tls);
        free(c);
        return NULL;
    }
    c->events = EPOLLIN;
    c->registered = true;
    c->deadline = ez_now_ms() + w->cfg->header_timeout_ms;
    conn_list_add(w, c);
    w->nconns++;
    return c;
}

static void accept_ready(worker *w, bool redirect)
{
    for (int i = 0; i < 64; i++) {
        if (w->nconns >= w->cfg->max_conns) {
            pause_accept(w);
            return;
        }
        int lfd = redirect ? w->rfd : w->lfd;
        if (lfd < 0)
            return;
        struct sockaddr_storage ss;
        socklen_t sl = sizeof ss;
        int fd = accept4(lfd, (struct sockaddr *)&ss, &sl, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (fd < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                return;
            if (errno == EINTR || errno == ECONNABORTED || errno == EPROTO)
                continue;
            if (errno == EMFILE || errno == ENFILE || errno == ENOBUFS || errno == ENOMEM) {
                ez_log(EZ_LOG_WARN, "accept: %s; pausing new connections for a second", strerror(errno));
                pause_accept(w);
                w->accept_resume_at = ez_now_ms() + 1000;
                return;
            }
            ez_log(EZ_LOG_ERROR, "accept: %s", strerror(errno));
            return;
        }
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        if (!conn_new(w, fd, &ss, redirect))
            close(fd);
    }
}

/* ---- Reading and writing, plain or through TLS ---- */

/* Like read(): a byte count, 0 at the end of input, or -1 with errno (EAGAIN: nothing yet). */
static ssize_t conn_read(worker *w, conn *c, void *buf, size_t n)
{
    if (!c->tls)
        return read(c->fd, buf, n);
    c->tls_want_write = false;
    ssize_t r = w->tls->read(c->tls, buf, n);
    if (r > 0)
        return r;
    switch (r) {
    case EZ_TLS_WANT_READ: errno = EAGAIN; return -1;
    case EZ_TLS_WANT_WRITE:
        c->tls_want_write = true;
        errno = EAGAIN;
        return -1;
    case 0:
    case EZ_TLS_CLOSED: return 0;
    default: errno = EIO; return -1;
    }
}

/* What to wait for while reading: TLS sometimes has to write first (a key update, say). */
static uint32_t read_events(const conn *c)
{
    return c->tls_want_write ? EPOLLIN | EPOLLOUT : EPOLLIN;
}

/* TLS keeps decrypted input that epoll can't see. Such connections are read again from the loop. */
static void queue_again(worker *w, conn *c)
{
    if (c->again || !c->tls || !w->tls->pending(c->tls))
        return;
    c->again = true;
    c->again_next = w->again;
    w->again = c;
}

/* TLS: copies up to n bytes into the stage, returning how many fit. */
static size_t stage_fill(conn *c, const char *p, size_t n)
{
    size_t room = TLS_STAGE - c->stage_len;
    if (n > room)
        n = room;
    memcpy(c->stage + c->stage_len, p, n);
    c->stage_len += n;
    return n;
}

/* TLS: encrypts and sends what's staged. 1 when it has all gone, 0 when the socket is full, -1 when
 * the connection is broken. */
static int stage_drain(worker *w, conn *c)
{
    while (c->stage_off < c->stage_len) {
        ssize_t n = w->tls->write(c->tls, c->stage + c->stage_off, c->stage_len - c->stage_off);
        if (n > 0) {
            c->stage_off += (size_t)n;
            continue;
        }
        if (n == EZ_TLS_WANT_WRITE || n == EZ_TLS_WANT_READ)
            return 0;
        return -1;
    }
    c->stage_off = c->stage_len = 0;
    return 1;
}

static bool stage_ready(conn *c)
{
    return c->stage || (c->stage = malloc(TLS_STAGE)) != NULL;
}

/* ---- Writing ---- */

/* After the final response on a connection: stop sending, then keep reading (and discarding) for a
 * moment before closing. Closing with unread input makes the kernel send a reset, which can destroy
 * the response before the client has read it, which matters most for 413 and 431 errors. */
static void start_linger(worker *w, conn *c)
{
    if (c->tls)
        w->tls->shutdown(c->tls);
    shutdown(c->fd, SHUT_WR);
    c->in_len = 0;
    c->state = C_LINGER;
    c->deadline = ez_now_ms() + LINGER_MS;
    set_events(w, c, EPOLLIN);
}

static void linger_read(worker *w, conn *c)
{
    char sink[4096];
    for (int i = 0; i < 16; i++) {
        ssize_t n = read(c->fd, sink, sizeof sink);
        if (n > 0)
            continue;
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            return;
        conn_close(w, c); /* end of input or an error */
        return;
    }
}

/* The connection broke while sending. */
static void sending_failed(worker *w, conn *c)
{
    if (c->state == C_STREAM)
        stream_lost(w, c);
    else
        conn_close(w, c);
}

static void response_finished(worker *w, conn *c)
{
    if (c->state == C_STREAM) {
        stream_drained(w, c);
        return;
    }
    if (c->file_fd >= 0) {
        close(c->file_fd);
        c->file_fd = -1;
    }
    ez_buf_reset(&c->out);
    ez_buf_trim(&c->body, BODY_KEEP_BYTES);
    c->out_off = c->body_off = 0;
    c->body_pending = false;

    if (c->ws) {
        ws_begin(w, c);
        return;
    }
    if (!c->keep_alive || w->draining) {
        start_linger(w, c);
        return;
    }
    ez_http_parser_next(&c->parser);
    c->state = C_READING;
    c->deadline = ez_now_ms() + w->cfg->keepalive_timeout_ms;
    set_events(w, c, EPOLLIN);
    queue_again(w, c);
}

/* The socket is full: carry on when it drains. A stream that isn't all there yet also wants to know
 * when the client hangs up; one that is goes out like any response, also to a client that has closed
 * its side for sending. */
static void wait_to_send(worker *w, conn *c)
{
    bool more = c->state == C_STREAM && !c->t.stream.ended;
    set_events(w, c, more ? EPOLLOUT | EPOLLRDHUP : EPOLLOUT);
}

/* TLS: the same as flush() below, through the stage: headers and body are copied in a record's
 * worth at a time, and files go by kernel TLS where the driver has it, or are read in. */
static void flush_tls(worker *w, conn *c)
{
    if (!stage_ready(c)) {
        sending_failed(w, c);
        return;
    }
    for (;;) {
        if (c->stage_len) {
            int r = stage_drain(w, c);
            if (r < 0) {
                sending_failed(w, c);
                return;
            }
            if (r == 0)
                break;
            c->deadline = ez_now_ms() + w->cfg->write_timeout_ms;
        }
        size_t out_left = c->out.len - c->out_off;
        size_t body_left = c->body_pending ? c->body.len - c->body_off : 0;
        if (out_left || body_left) {
            size_t k = stage_fill(c, c->out.data + c->out_off, out_left);
            c->out_off += k;
            if (k == out_left && body_left)
                c->body_off += stage_fill(c, c->body.data + c->body_off, body_left);
            continue;
        }
        if (c->file_fd >= 0 && c->file_off < c->file_end) {
            off_t rem = c->file_end - c->file_off;
            if (w->tls->sendfile) {
                size_t chunk = rem > (off_t)SENDFILE_CHUNK ? (size_t)SENDFILE_CHUNK : (size_t)rem;
                ssize_t n = w->tls->sendfile(c->tls, c->file_fd, c->file_off, chunk);
                if (n > 0) {
                    c->file_off += n;
                    c->deadline = ez_now_ms() + w->cfg->write_timeout_ms;
                    continue;
                }
                if (n == EZ_TLS_WANT_WRITE)
                    break;
                if (n != EZ_TLS_NO_SENDFILE) { /* broken, or the file got shorter */
                    sending_failed(w, c);
                    return;
                }
            }
            size_t chunk = rem > (off_t)TLS_STAGE ? (size_t)TLS_STAGE : (size_t)rem;
            ssize_t n = pread(c->file_fd, c->stage, chunk, c->file_off);
            if (n < 0 && errno == EINTR)
                continue;
            if (n <= 0) {
                sending_failed(w, c);
                return;
            }
            c->stage_len = (size_t)n;
            c->file_off += n;
            continue;
        }
        response_finished(w, c);
        return;
    }
    wait_to_send(w, c);
}

/* Writes as much of the response as the socket takes. */
static void flush(worker *w, conn *c)
{
    if (c->tls) {
        flush_tls(w, c);
        return;
    }
    for (;;) {
        size_t out_left = c->out.len - c->out_off;
        size_t body_left = c->body_pending ? c->body.len - c->body_off : 0;
        if (out_left || body_left) {
            struct iovec iov[2];
            int cnt = 0;
            if (out_left)
                iov[cnt++] = (struct iovec){ c->out.data + c->out_off, out_left };
            if (body_left)
                iov[cnt++] = (struct iovec){ c->body.data + c->body_off, body_left };
            ssize_t n = writev(c->fd, iov, cnt);
            if (n < 0) {
                if (errno == EINTR)
                    continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK)
                    break;
                sending_failed(w, c);
                return;
            }
            size_t sent = (size_t)n;
            size_t from_out = sent < out_left ? sent : out_left;
            c->out_off += from_out;
            c->body_off += sent - from_out;
            c->deadline = ez_now_ms() + w->cfg->write_timeout_ms;
            continue;
        }
        if (c->file_fd >= 0 && c->file_off < c->file_end) {
            off_t rem = c->file_end - c->file_off;
            size_t chunk = rem > (off_t)SENDFILE_CHUNK ? (size_t)SENDFILE_CHUNK : (size_t)rem;
            ssize_t n = sendfile(c->fd, c->file_fd, &c->file_off, chunk);
            if (n < 0) {
                if (errno == EINTR)
                    continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK)
                    break;
                sending_failed(w, c);
                return;
            }
            if (n == 0) { /* the file got shorter while we were sending it */
                sending_failed(w, c);
                return;
            }
            c->deadline = ez_now_ms() + w->cfg->write_timeout_ms;
            continue;
        }
        response_finished(w, c);
        return;
    }
    wait_to_send(w, c);
}

static void begin_response(worker *w, conn *c)
{
    c->state = c->t.stream.begun ? C_STREAM : C_WRITING;
    c->deadline = ez_now_ms() + w->cfg->write_timeout_ms;
    flush(w, c);
}

/* Answers a request that couldn't be parsed, then closes the connection. */
static void send_error(worker *w, conn *c, int status)
{
    ez_res res;
    ez_res_init(&res, &c->body, &c->arena);
    ez_res_reset_for_error(&res, status);
    ez_buf_reset(&c->out);
    c->out_off = c->body_off = 0;
    c->in_len = 0;
    c->keep_alive = false;
    c->body_pending = true;
    if (ez_res_serialize_head(&res, &c->out, false, 1, http_date(w)) != 0) {
        conn_close(w, c);
        return;
    }
    if (w->cfg->access_log)
        ez_log(EZ_LOG_INFO, "%s \"-\" %d %s", c->peer, status, ez_status_reason(status));
    begin_response(w, c);
}

/* ---- Handling a request ---- */

static void log_access(const conn *c, const ez_req *req, const ez_res *res, long long bytes, uint64_t t0)
{
    char target[256];
    /* (Up to the query: what people type, and keys and codes in links, aren't the log's business.) */
    const char *q = req->target.ptr ? memchr(req->target.ptr, '?', req->target.len) : NULL;
    ez_log_sanitize(target, sizeof target, req->target.ptr ? req->target.ptr : "",
                    q ? (size_t)(q - req->target.ptr) + 1 : req->target.ptr ? req->target.len : 0);
    double ms = (double)(ez_now_us() - t0) / 1000.0;
    ez_log(EZ_LOG_INFO, "%s \"%.*s %s\" %d %lld %.2fms", c->peer, (int)req->method_name.len,
           req->method_name.ptr ? req->method_name.ptr : "", target, res->status, bytes, ms);
}

/* Sends the response a finished handler built. async: the handler finished after the call that
 * started it returned, so pipelined requests behind it have to be picked up here. */
static void complete_request(worker *w, conn *c, bool async)
{
    task *t = &c->t;
    ez_req *req = &t->req;
    ez_res *res = &t->res;

    if (c->ws && !(res->upgrade && res->status == 101)) {
        ez_ws_free(c->ws); /* the handler failed after accepting: it never opened */
        c->ws = NULL;
    }
    ez_stream *st = &t->stream;
    if (st->conn && res->stream && st->aborted) /* given up on before anything was sent */
        ez_res_reset_for_error(res, 500);
    if (st->conn && !res->stream)
        stream_over(w, c, false); /* an error or a redirect took its place */
    c->served++;
    bool keep = req->keep_alive && !t->force_close && !res->close && !w->draining &&
                c->served < w->cfg->max_requests_per_conn && !ez_http_parser_is_upgrade(&c->parser);
    bool head_only = req->method == EZ_HEAD;
    bool has_body = ez_status_has_body(res->status) && !head_only;
    if (st->conn) {
        st->discard = !has_body;
        if (st->discard)
            st->queued = 0;
        if (has_body && st->length < 0 && !st->chunked)
            keep = false; /* only closing the connection says where it ends */
    }

    ez_buf_reset(&c->out);
    c->out_off = c->body_off = 0;
    if (ez_res_serialize_head(res, &c->out, keep, req->http_minor, http_date(w)) != 0) {
        ez_buf_reset(&c->out);
        ez_res_reset_for_error(res, 500);
        stream_over(w, c, false);
        has_body = !head_only;
        if (ez_res_serialize_head(res, &c->out, keep, req->http_minor, http_date(w)) != 0) {
            conn_close(w, c);
            return;
        }
    }

    long long bytes = (long long)c->out.len;
    c->body_pending = has_body && res->file_fd < 0;
    if (c->body_pending)
        bytes += (long long)c->body.len;
    if (res->file_fd >= 0) {
        if (has_body) {
            c->file_fd = res->file_fd;
            c->file_off = 0;
            c->file_end = res->file_size;
            bytes += (long long)res->file_size;
        } else {
            close(res->file_fd);
        }
        res->file_fd = -1;
    }
    c->keep_alive = keep;

    if (st->conn) { /* the request goes on until the stream is over */
        st->begun = true;
        st->queued += bytes - (c->body_pending ? (long long)c->body.len : 0);
        begin_response(w, c);
        if (async && c->state == C_READING)
            process_input(w, c);
        return;
    }
    if (w->cfg->access_log)
        log_access(c, req, res, bytes, t->t0);
    ez_req_run_on_end(req);
    ez_arena_reset(&c->arena);
    begin_response(w, c);
    if (async && c->state == C_READING)
        process_input(w, c);
}

static void run_pipeline(void *arg)
{
    task *t = arg;
    ez_pipeline_run(&t->p);
}

/* ez_defer_done() finished a response after its handler had returned: send it from the loop. */
static void pipeline_done(ez_pipeline *p)
{
    task *t = p->owner;
    worker *w = the_worker;
    if (!t || !w || t->queued)
        return;
    t->queued = true;
    t->ready_next = NULL;
    if (w->ready_tail)
        w->ready_tail->ready_next = t;
    else
        w->ready_head = t;
    w->ready_tail = t;
}

static void resume_task(worker *w, task *t);
static void ws_flush(worker *w, conn *c);
static void ws_read(worker *w, conn *c);
static void ws_lost(worker *w, conn *c);
static void ws_event_done(conn *c, int kind);
static void ws_process(worker *w, conn *c);
static void stream_ready_done(worker *w, conn *c);

void ez_worker_resume_soon(ez_coro *coro)
{
    worker *w = the_worker;
    task *t = coro ? ez_coro_arg(coro) : NULL;
    if (!w || !t || t->coro != coro || t->resume_queued)
        return;
    t->resume_queued = true;
    t->resume_next = NULL;
    if (w->resume_tail)
        w->resume_tail->resume_next = t;
    else
        w->resume_head = t;
    w->resume_tail = t;
}

static void run_ready(worker *w)
{
    while (w->resume_head) {
        task *t = w->resume_head;
        w->resume_head = t->resume_next;
        if (!w->resume_head)
            w->resume_tail = NULL;
        t->resume_queued = false;
        if (t->coro && (t->conn->state == C_HANDLING || t->conn->state == C_WS || t->conn->state == C_STREAM))
            resume_task(w, t);
    }
    while (w->ready_head) {
        task *t = w->ready_head;
        w->ready_head = t->ready_next;
        if (!w->ready_head)
            w->ready_tail = NULL;
        t->queued = false;
        if (t->coro || t->conn->state != C_HANDLING)
            continue; /* its coroutine is still unwinding; resume_task() sends it */
        complete_request(w, t->conn, true);
    }
    while (w->ws_dirty) {
        ez_ws *ws = w->ws_dirty;
        w->ws_dirty = ws->dirty_next;
        ws->dirty = false;
        conn *c = ws->conn;
        if (c && c->state == C_WS)
            ws_flush(w, c);
        if (c && c->state == C_WS && c->ws->raw && c->in_len && !c->ws->held)
            ws_process(w, c);
    }
    /* Each stream once: one whose client keeps up could otherwise go on for as long as it has more,
     * with everyone else waiting. What's left is for the next time round the loop. */
    ez_stream *streams = w->stream_dirty;
    w->stream_dirty = NULL;
    while (streams) {
        ez_stream *st = streams;
        streams = st->dirty_next;
        st->dirty = false;
        conn *c = st->conn;
        if (!c || c->state != C_STREAM)
            continue;
        if (c->deadline == NO_DEADLINE)
            c->deadline = ez_now_ms() + w->cfg->write_timeout_ms;
        flush(w, c);
        if (c->state == C_READING) /* a pipelined request may be waiting behind it */
            process_input(w, c);
    }
    for (int i = 0; i < AGAIN_PASSES && w->again; i++) {
        conn *c = w->again;
        w->again = c->again_next;
        c->again = false;
        if (c->state == C_READING)
            on_readable(w, c);
        else if (c->state == C_WS && !c->ws->busy && !c->ws->read_done && !c->ws->held)
            ws_read(w, c);
    }
}

/* Carries on with a request whose coroutine was waiting. */
static void resume_task(worker *w, task *t)
{
    if (!ez_coro_resume(t->coro))
        return; /* waiting again */
    ez_coro_free(t->coro);
    t->coro = NULL;
    if (t->conn->state == C_WS) { /* a WebSocket callback finished */
        ws_event_done(t->conn, t->ws_event);
        ws_process(w, t->conn);
        return;
    }
    if (t->conn->state == C_STREAM) { /* a stream's ready() finished */
        stream_ready_done(w, t->conn);
        return;
    }
    if (t->p.done)
        complete_request(w, t->conn, true);
    /* else the handler deferred its response: ez_defer_done() sends it */
}

/* ---- Responses in pieces ---- */

static void stream_wake(ez_stream *st)
{
    worker *w = the_worker;
    if (!w || st->dirty || !st->begun)
        return; /* (before the headers go, complete_request() sends what's queued along with them) */
    st->dirty = true;
    st->dirty_next = w->stream_dirty;
    w->stream_dirty = st;
}

ez_stream *ez_res_stream(ez_req *req, ez_res *res, long long length, const ez_stream_events *events, void *ctx)
{
    task *t = req && req->pipeline ? req->pipeline->owner : NULL;
    if (!the_worker || !t || !t->conn || res != &t->res || !events || length < -1)
        return NULL;
    ez_stream *st = &t->stream;
    if (st->conn || t->conn->ws || res->file_fd >= 0)
        return NULL;
    ez_buf_reset(res->body);
    *st = (ez_stream){ .conn = t->conn, .ev = events, .ctx = ctx, .length = length,
                       .chunked = length < 0 && req->http_minor >= 1, .discard = req->method == EZ_HEAD,
                       .want_ready = true };
    res->stream = true;
    res->stream_length = length;
    res->failed = false;
    return st;
}

int ez_stream_write(ez_stream *st, const void *data, size_t len)
{
    conn *c = st ? st->conn : NULL;
    if (!c || st->ended || st->aborted || st->lost || len > LLONG_MAX / 2 ||
        (st->length >= 0 && (long long)len > st->length - st->taken))
        return -1;
    if (st->discard || len == 0) {
        st->taken += (long long)len;
        return 0;
    }
    /* What has gone makes room, once it's worth moving the rest. */
    ez_buf *b = &c->body;
    if (c->body_off && (c->body_off == b->len || c->body_off >= STREAM_ENOUGH)) {
        memmove(b->data, b->data + c->body_off, b->len - c->body_off);
        b->len -= c->body_off;
        c->body_off = 0;
    }
    char size[24];
    int k = st->chunked ? snprintf(size, sizeof size, "%zx\r\n", len) : 0;
    size_t framed = len + (size_t)k + (st->chunked ? 2 : 0);
    if (framed < len || ez_buf_reserve(b, framed) != 0)
        return -1;
    (void)ez_buf_append(b, size, (size_t)k);
    (void)ez_buf_append(b, data, len);
    if (st->chunked)
        (void)ez_buf_append(b, "\r\n", 2);
    st->taken += (long long)len;
    st->queued += (long long)framed;
    stream_wake(st);
    if (b->len - c->body_off < STREAM_ENOUGH)
        return 0;
    st->want_ready = true;
    return 1;
}

void ez_stream_end(ez_stream *st)
{
    if (!st || !st->conn || st->ended || st->aborted)
        return;
    if (st->length >= 0 && st->taken < st->length && !st->discard) { /* (HEAD gets no body anyway) */
        ez_log(EZ_LOG_WARN, "a stream ended after %lld of the %lld bytes it promised", st->taken, st->length);
        ez_stream_abort(st);
        return;
    }
    if (st->chunked && !st->discard && !st->lost) {
        if (ez_buf_append(&st->conn->body, "0\r\n\r\n", 5) != 0) {
            ez_stream_abort(st);
            return;
        }
        st->queued += 5;
    }
    st->ended = true;
    stream_wake(st);
}

void ez_stream_abort(ez_stream *st)
{
    if (!st || !st->conn || st->ended || st->aborted)
        return;
    st->aborted = true;
    stream_wake(st);
}

/* Calls close(), for a stream that was started, whether or not any of it was sent. */
static void stream_over(worker *w, conn *c, bool complete)
{
    ez_stream *st = &c->t.stream;
    if (!st->conn)
        return;
    if (st->dirty) {
        for (ez_stream **pp = &w->stream_dirty; *pp; pp = &(*pp)->dirty_next) {
            if (*pp == st) {
                *pp = st->dirty_next;
                break;
            }
        }
        st->dirty = false;
    }
    if (st->begun && w->cfg->access_log)
        log_access(c, &c->t.req, &c->t.res, st->queued, c->t.t0);
    st->conn = NULL; /* close() can't write any more */
    c->t.res.stream = false;
    if (st->ev->close)
        st->ev->close(st, complete, st->ctx);
}

/* The client has gone. While ready() waits, its stack holds on to the connection, so that stays until
 * it has finished. */
static void stream_lost(worker *w, conn *c)
{
    ez_stream *st = &c->t.stream;
    if (!st->busy) {
        conn_close(w, c);
        return;
    }
    st->lost = true;
    ez_buf_reset(&c->out);
    ez_buf_reset(&c->body);
    c->out_off = c->body_off = 0;
    c->stage_len = c->stage_off = 0;
    c->deadline = NO_DEADLINE;
    unregister_conn(w, c);
}

static void stream_ready_done(worker *w, conn *c)
{
    ez_stream *st = &c->t.stream;
    st->busy = false;
    if (st->lost)
        conn_close(w, c);
    else
        stream_wake(st); /* it may have ended while everything before had already gone */
}

static void run_stream_ready(void *arg)
{
    ez_stream *st = &((task *)arg)->stream;
    st->ev->ready(st, st->ctx);
}

static void stream_ready(worker *w, conn *c)
{
    task *t = &c->t;
    t->stream.want_ready = false;
    if (!t->stream.ev->ready)
        return;
    t->stream.busy = true;
    if (w->app->run_mode == EZ_RUN_COROUTINE) {
        t->coro = ez_coro_new(w->app->stack_size, run_stream_ready, t);
        if (t->coro) {
            if (!ez_coro_resume(t->coro))
                return; /* waiting: resume_task() carries on */
            ez_coro_free(t->coro);
            t->coro = NULL;
            t->stream.busy = false;
            return;
        }
        ez_log(EZ_LOG_WARN, "no memory for a stack; running a stream's callback inline");
    }
    run_stream_ready(t);
    t->stream.busy = false;
}

/* Everything queued has gone: on to what comes after the stream, or to the next piece. */
static void stream_drained(worker *w, conn *c)
{
    ez_stream *st = &c->t.stream;
    ez_buf_reset(&c->out);
    ez_buf_reset(&c->body);
    c->out_off = c->body_off = 0;
    if (st->discard && !st->ended) { /* nobody is waiting for the pieces */
        st->ended = true;
        st->aborted = false;
    }
    if ((st->ended || st->aborted) && !st->busy) {
        if (st->aborted) {
            /* A chunked body without its last chunk, or one that's too short, speaks for itself.
             * Where closing the connection would mean the end, it's reset instead. */
            struct linger reset = { .l_onoff = 1, .l_linger = 0 };
            if (st->length < 0 && !st->chunked && !c->tls)
                setsockopt(c->fd, SOL_SOCKET, SO_LINGER, &reset, sizeof reset);
            conn_close(w, c);
            return;
        }
        stream_over(w, c, true);
        ez_req_run_on_end(&c->t.req);
        ez_arena_reset(&c->arena);
        c->state = C_WRITING;
        response_finished(w, c);
        return;
    }
    c->deadline = NO_DEADLINE;
    set_events(w, c, EPOLLRDHUP);
    if (c->state == C_STREAM && st->want_ready && !st->busy)
        stream_ready(w, c);
}

/* ---- The --http-port listener ---- */

/* --http-port: an ACME challenge file from --acme-dir, or a redirect to the same URL over HTTPS. */
static bool acme_token_ok(ez_str t)
{
    if (t.len == 0 || t.len > 200)
        return false;
    for (size_t i = 0; i < t.len; i++) {
        char ch = t.ptr[i];
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
              ch == '-' || ch == '_'))
            return false;
    }
    return true;
}

/* The host part of a Host header, without its port: a name, an IPv4 address or [an IPv6 one]. */
static bool redirect_host(ez_str h, ez_str *host)
{
    size_t end = h.len;
    if (h.len && h.ptr[0] == '[') {
        const char *close = memchr(h.ptr, ']', h.len);
        if (!close)
            return false;
        end = (size_t)(close - h.ptr) + 1;
        for (size_t i = 1; i + 1 < end; i++) {
            char ch = h.ptr[i];
            if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F') ||
                  ch == ':' || ch == '.'))
                return false;
        }
    } else {
        const char *colon = memchr(h.ptr, ':', h.len);
        if (colon)
            end = (size_t)(colon - h.ptr);
        for (size_t i = 0; i < end; i++) {
            char ch = h.ptr[i];
            if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
                  ch == '-' || ch == '.'))
                return false;
        }
    }
    if (end < 1 || end > 255 || (end < h.len && h.ptr[end] != ':'))
        return false;
    *host = (ez_str){ h.ptr, end };
    return true;
}

static void answer_redirect(worker *w, conn *c)
{
    task *t = &c->t;
    ez_req *req = &t->req;
    ez_res *res = &t->res;
    bool get = req->method == EZ_GET || req->method == EZ_HEAD;
    if (w->app->acme_fd >= 0 && get && req->nseg == 3 && ez_str_eq(req->seg[0], ".well-known") &&
        ez_str_eq(req->seg[1], "acme-challenge")) {
        char rel[256];
        struct stat st;
        int fd = -1;
        if (acme_token_ok(req->seg[2])) {
            snprintf(rel, sizeof rel, ".well-known/acme-challenge/%.*s", (int)req->seg[2].len,
                     req->seg[2].ptr);
            fd = ez_open_beneath(w->app->acme_fd, rel);
        }
        if (fd >= 0 && (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode))) {
            close(fd);
            fd = -1;
        }
        if (fd < 0) {
            ez_res_reset_for_error(res, 404);
            return;
        }
        ez_res_file(res, fd, st.st_size);
        return;
    }
    ez_str h, host;
    if (!ez_req_header(req, "Host", &h) || !redirect_host(h, &host)) {
        ez_res_reset_for_error(res, 400);
        t->force_close = true;
        return;
    }
    const char *port = w->cfg->port;
    bool default_port = strcmp(port, "443") == 0;
    size_t n = 8 + host.len + 1 + strlen(port) + req->target.len + 1;
    char *loc = ez_req_alloc(req, n);
    if (!loc) {
        ez_res_reset_for_error(res, 500);
        return;
    }
    snprintf(loc, n, "https://%.*s%s%s%.*s", (int)host.len, host.ptr, default_port ? "" : ":",
             default_port ? "" : port, (int)req->target.len, req->target.ptr);
    if (ez_res_redirect(res, get ? 301 : 308, loc) != 0)
        ez_res_reset_for_error(res, 400);
}

static void handle_request(worker *w, conn *c)
{
    task *t = &c->t;
    ez_req *req = &t->req;
    memset(req, 0, sizeof *req);
    req->arena = &c->arena;
    req->peer = c->peer;
    req->trust_proxy = w->cfg->trust_proxy;
    req->https = c->tls != NULL;
    ez_res_init(&t->res, &c->body, &c->arena);
    t->t0 = ez_now_us();
    t->force_close = false;
    t->coro = NULL;
    memset(&t->stream, 0, sizeof t->stream);

    int err = 0;
    if (!ez_http_parser_request(&c->parser, req))
        err = 400;
    else if (req->http_major == 1 && req->http_minor >= 1 && !ez_req_header(req, "Host", NULL))
        err = 400; /* HTTP/1.1 requires Host */
    else
        err = ez_req_split_path(req);

    if (err) {
        ez_res_reset_for_error(&t->res, err);
        t->force_close = true;
        complete_request(w, c, false);
        return;
    }
    if (c->redirect) {
        answer_redirect(w, c);
        complete_request(w, c, false);
        return;
    }
    t->res.https = ez_req_is_https(req);

    /* Routing picks the handler; middleware and the handler then run in ez_pipeline_run. */
    t->p = (ez_pipeline){ .app = w->app, .req = req, .res = &t->res, .allow = t->allow,
                          .on_done = pipeline_done, .owner = t };
    t->p.route = ez_router_match(&w->app->router, req, &t->p.fn, &t->p.ctx, t->allow, sizeof t->allow);
    if (t->p.route != EZ_ROUTE_FOUND && (t->p.ctx = ez_proxy_match(w->app, req)) != NULL) {
        t->p.route = EZ_ROUTE_FOUND;
        t->p.fn = ez_proxy_handle;
        req->proxied = true;
    }
    if (w->app->run_mode == EZ_RUN_COROUTINE) {
        t->coro = ez_coro_new(w->app->stack_size, run_pipeline, t);
        if (!t->coro) {
            ez_log(EZ_LOG_WARN, "no memory for a request stack; running the request inline");
            ez_pipeline_run(&t->p);
        } else if (ez_coro_resume(t->coro)) {
            ez_coro_free(t->coro);
            t->coro = NULL;
        }
    } else {
        ez_pipeline_run(&t->p);
    }
    if (t->coro || !t->p.done) {
        c->state = C_HANDLING;
        unregister_conn(w, c);
        return;
    }
    complete_request(w, c, false);
}

/* Parses whatever input is buffered and answers each complete request in turn. */
static void process_input(worker *w, conn *c)
{
    while (c->state == C_READING && c->in_len > 0) {
        bool was_idle = !c->parser.in_message;
        bool had_headers = c->parser.headers_done;
        size_t used = 0;
        ez_parse_status st = ez_http_parser_feed(&c->parser, c->in, c->in_len, &used);
        if (used > 0) {
            memmove(c->in, c->in + used, c->in_len - used);
            c->in_len -= used;
        }
        /* The header timeout runs from a request's first byte; the body gets its own. */
        if (was_idle && c->parser.in_message)
            c->deadline = ez_now_ms() + w->cfg->header_timeout_ms;
        if (!had_headers && c->parser.headers_done && st == EZ_PARSE_NEED_MORE)
            c->deadline = ez_now_ms() + w->cfg->body_timeout_ms;

        switch (st) {
        case EZ_PARSE_NEED_MORE:
            if (c->parser.expect_continue) {
                static const char cont[] = "HTTP/1.1 100 Continue\r\n\r\n";
                c->parser.expect_continue = false;
                /* Best effort: the client sends the body anyway after a short wait. Through TLS,
                 * what doesn't go now stays staged and goes ahead of the response. */
                if (!c->tls) {
                    ssize_t n = send(c->fd, cont, sizeof cont - 1, MSG_NOSIGNAL);
                    (void)n;
                } else if (stage_ready(c) && stage_fill(c, cont, sizeof cont - 1) == sizeof cont - 1) {
                    (void)stage_drain(w, c);
                }
            }
            if (used == 0)
                return;
            break;
        case EZ_PARSE_DONE:
            handle_request(w, c);
            break;
        case EZ_PARSE_BAD_REQUEST:
            send_error(w, c, 400);
            return;
        case EZ_PARSE_HEADERS_TOO_LARGE:
            send_error(w, c, 431);
            return;
        case EZ_PARSE_BODY_TOO_LARGE:
            send_error(w, c, 413);
            return;
        }
    }
}

static void read_input(worker *w, conn *c)
{
    for (int i = 0; i < 8 && c->state == C_READING; i++) {
        if (c->in_len == sizeof c->in) {
            process_input(w, c);
            continue;
        }
        ssize_t n = conn_read(w, c, c->in + c->in_len, sizeof c->in - c->in_len);
        if (n > 0) {
            c->in_len += (size_t)n;
            process_input(w, c);
            continue;
        }
        if (n == 0) {
            conn_close(w, c); /* the client went away */
            return;
        }
        if (errno == EINTR)
            continue;
        if (errno != EAGAIN && errno != EWOULDBLOCK)
            conn_close(w, c);
        else if (c->tls)
            set_events(w, c, read_events(c));
        return;
    }
}

static void on_readable(worker *w, conn *c)
{
    read_input(w, c);
    if (c->state == C_READING)
        queue_again(w, c);
}

/* ---- TLS handshakes ---- */

/* A plain HTTP request on the HTTPS port: say so in plain HTTP, then close. */
static void not_tls(worker *w, conn *c)
{
    static const char text[] = "This port speaks HTTPS: use an https:// address.\n";
    char msg[256];
    int n = snprintf(msg, sizeof msg,
                     "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\n"
                     "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
                     sizeof text - 1, text);
    w->tls->free(c->tls);
    c->tls = NULL;
    if (n > 0 && (size_t)n < sizeof msg) {
        ssize_t sent = send(c->fd, msg, (size_t)n, MSG_NOSIGNAL);
        (void)sent;
    }
    if (w->cfg->access_log)
        ez_log(EZ_LOG_INFO, "%s \"-\" 400 plain HTTP on the HTTPS port", c->peer);
    start_linger(w, c);
}

static void handshake_step(worker *w, conn *c)
{
    int r = w->tls->handshake(c->tls);
    switch (r) {
    case 0:
        if (ez_log_level >= EZ_LOG_DEBUG && w->tls->describe) {
            char d[128] = "";
            w->tls->describe(c->tls, d, sizeof d);
            ez_log(EZ_LOG_DEBUG, "%s: %s", c->peer, d);
        }
        c->state = C_READING;
        c->deadline = ez_now_ms() + w->cfg->header_timeout_ms;
        set_events(w, c, EPOLLIN);
        on_readable(w, c); /* the request may have come with the handshake */
        break;
    case EZ_TLS_WANT_READ: set_events(w, c, EPOLLIN); break;
    case EZ_TLS_WANT_WRITE: set_events(w, c, EPOLLOUT); break;
    case EZ_TLS_NOT_TLS: not_tls(w, c); break;
    default: conn_close(w, c); break; /* the driver logs why, at debug level */
    }
}

static void conn_event(worker *w, conn *c, uint32_t events)
{
    if (c->state == C_CLOSED)
        return;
    if (events & EPOLLERR) {
        if (c->state == C_WS)
            ws_lost(w, c);
        else
            sending_failed(w, c);
        return;
    }
    switch (c->state) {
    case C_HANDSHAKE:
        if (events & (EPOLLIN | EPOLLOUT | EPOLLHUP))
            handshake_step(w, c);
        break;
    case C_WRITING:
        if (events & (EPOLLOUT | EPOLLHUP)) {
            flush(w, c);
            /* A pipelined request may already be waiting in the buffer. */
            if (c->state == C_READING)
                process_input(w, c);
        }
        break;
    case C_STREAM:
        if ((events & EPOLLHUP) || ((events & EPOLLRDHUP) && !c->t.stream.ended)) { /* nobody's there */
            stream_lost(w, c);
        } else if (events & EPOLLOUT) {
            flush(w, c);
            if (c->state == C_READING)
                process_input(w, c);
        }
        break;
    case C_READING:
        if (events & (EPOLLIN | EPOLLHUP | EPOLLOUT))
            on_readable(w, c);
        break;
    case C_LINGER:
        if (events & (EPOLLIN | EPOLLHUP))
            linger_read(w, c);
        break;
    case C_WS:
        if (events & EPOLLOUT)
            ws_flush(w, c);
        if (c->state == C_WS && !c->ws->busy &&
            ((events & (EPOLLIN | EPOLLHUP)) || ((events & EPOLLOUT) && c->tls_want_write)))
            ws_read(w, c);
        break;
    case C_HANDLING:
    case C_CLOSED:
        break;
    }
}

/* ---- WebSockets ---- */

int ez_worker_ws_attach(ez_req *req, ez_ws *ws)
{
    worker *w = the_worker;
    task *t = req && req->pipeline ? req->pipeline->owner : NULL;
    if (!w || !t || !t->conn || t->conn->ws || t->stream.conn)
        return -1;
    ws->max_message = w->cfg->limits.max_body_bytes > 125 ? w->cfg->limits.max_body_bytes : 125;
    ez_buf_init(&ws->msg, ws->max_message);
    ez_buf_init(&ws->out, ws->raw ? 4 * STREAM_ENOUGH : w->cfg->max_response_bytes);
    ws->conn = t->conn;
    t->conn->ws = ws;
    return 0;
}

void ez_worker_ws_wake(ez_ws *ws)
{
    worker *w = the_worker;
    if (!w || !ws || ws->dirty || !ws->conn)
        return;
    ws->dirty = true;
    ws->dirty_next = w->ws_dirty;
    w->ws_dirty = ws;
}

void ez_worker_ws_more(ez_ws *ws)
{
    ws->held = false;
    ez_worker_ws_wake(ws);
}

void ez_worker_ws_end(ez_ws *ws)
{
    if (ws->read_done)
        return;
    ws->read_done = ws->close_sent = true;
    ws->raw->over(ws);
    ez_worker_ws_wake(ws);
}

static void ws_unlink_dirty(worker *w, ez_ws *ws)
{
    if (!ws->dirty)
        return;
    for (ez_ws **pp = &w->ws_dirty; *pp; pp = &(*pp)->dirty_next) {
        if (*pp == ws) {
            *pp = ws->dirty_next;
            break;
        }
    }
    ws->dirty = false;
}

/* Picks what to wait for, and closes the connection once both closing frames have gone (or ours
 * has, after a protocol error): the server closes the TCP connection first. */
static void ws_update(worker *w, conn *c)
{
    if (c->state != C_WS)
        return;
    ez_ws *ws = c->ws;
    bool pending = ws->out_off < ws->out.len || c->stage_len > 0;
    /* (Not while a callback waits: its stack holds on to both. resume_task() comes back here after it.) */
    if (ws->close_sent && ws->read_done && !pending && !ws->busy) {
        if (ws->raw)
            start_linger(w, c); /* the client may still be sending, which mustn't cost it the end */
        else
            conn_close(w, c);
        return;
    }
    uint64_t now = ez_now_ms();
    if (ws->close_sent && !ws->read_done && c->deadline > now + WS_CLOSE_WAIT_MS)
        c->deadline = now + WS_CLOSE_WAIT_MS;
    bool reading = !ws->busy && !ws->read_done && !ws->held;
    uint32_t ev = (reading ? read_events(c) : 0u) | (pending ? EPOLLOUT : 0u);
    if (ev == 0)
        unregister_conn(w, c);
    else
        set_events(w, c, ev);
    if (reading)
        queue_again(w, c);
}

/* The client has gone. If a callback is waiting, the connection and the WebSocket stay until it has
 * finished, as its stack holds on to them: until then nothing more is sent or read. */
static void ws_lost(worker *w, conn *c)
{
    ez_ws *ws = c->ws;
    if (!ws->busy) {
        conn_close(w, c);
        return;
    }
    if (!ws->close_sent && !ws->close_received)
        ws->close_code = 1006;
    ws->close_sent = ws->close_received = ws->read_done = true;
    ez_buf_reset(&ws->out);
    ws->out_off = 0;
    c->stage_len = c->stage_off = 0;
    unregister_conn(w, c);
}

static void ws_flush(worker *w, conn *c)
{
    ez_ws *ws = c->ws;
    bool sent = false;
    if (c->tls) {
        if (!stage_ready(c)) {
            ws_lost(w, c);
            return;
        }
        for (;;) {
            if (c->stage_len) {
                size_t off = c->stage_off;
                int r = stage_drain(w, c);
                if (r < 0) {
                    ws_lost(w, c);
                    return;
                }
                sent = sent || r == 1 || c->stage_off != off;
                if (r == 0)
                    break;
            }
            if (ws->out_off == ws->out.len)
                break;
            ws->out_off += stage_fill(c, ws->out.data + ws->out_off, ws->out.len - ws->out_off);
        }
    }
    while (!c->tls && ws->out_off < ws->out.len) {
        ssize_t n = write(c->fd, ws->out.data + ws->out_off, ws->out.len - ws->out_off);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                break;
            ws_lost(w, c);
            return;
        }
        ws->out_off += (size_t)n;
        sent = true;
    }
    if (ws->out_off == ws->out.len) {
        ez_buf_trim(&ws->out, BODY_KEEP_BYTES);
        ws->out_off = 0;
    }
    if (ws->raw) { /* nobody pings these: what counts is that what's sent is taken */
        if (ws->out.len == 0 && c->stage_len == 0) {
            c->deadline = NO_DEADLINE;
            if (!ws->read_done)
                ws->raw->drained(ws);
        } else if (sent || c->deadline == NO_DEADLINE) {
            c->deadline = ez_now_ms() + w->cfg->write_timeout_ms;
        }
    }
    ws_update(w, c);
}

static void ws_call(conn *c, int kind)
{
    ez_ws *ws = c->ws;
    if (kind == WS_EV_OPEN) {
        if (ws->ev.open)
            ws->ev.open(ws);
    } else {
        ws->ev.message(ws, ws->msg.data, ws->msg.len, ws->msg_op == 1);
    }
}

static void run_ws_event(void *arg)
{
    task *t = arg;
    ws_call(t->conn, t->ws_event);
}

static void ws_event_done(conn *c, int kind)
{
    c->ws->busy = false;
    if (kind == WS_EV_MESSAGE)
        ez_ws_message_done(c->ws);
}

/* Runs the open or message callback; in coroutine mode on a stack of its own, so it may wait.
 * Returns false while it's waiting: resume_task() finishes it. */
static bool ws_dispatch(worker *w, conn *c, int kind)
{
    task *t = &c->t;
    if (w->app->run_mode == EZ_RUN_COROUTINE) {
        t->ws_event = kind;
        t->coro = ez_coro_new(w->app->stack_size, run_ws_event, t);
        if (t->coro) {
            c->ws->busy = true;
            if (!ez_coro_resume(t->coro))
                return false;
            ez_coro_free(t->coro);
            t->coro = NULL;
            ws_event_done(c, kind);
            return true;
        }
        ez_log(EZ_LOG_WARN, "no memory for a stack; running a WebSocket callback inline");
    }
    ws_call(c, kind);
    ws_event_done(c, kind);
    return true;
}

/* Hands buffered input to the frame reader, one message at a time. */
static void ws_process(worker *w, conn *c)
{
    if (c->ws->raw) {
        ez_ws *ws = c->ws;
        size_t used = c->in_len && !ws->read_done ? ws->raw->bytes(ws, c->in, c->in_len) : 0;
        memmove(c->in, c->in + used, c->in_len - used);
        c->in_len -= used;
        ws->held = c->in_len > 0;
        ws_update(w, c);
        return;
    }
    while (c->state == C_WS && !c->ws->busy) {
        size_t used = 0;
        int r = ez_ws_parse(c->ws, (const uint8_t *)c->in, c->in_len, &used);
        if (used) {
            memmove(c->in, c->in + used, c->in_len - used);
            c->in_len -= used;
        }
        if (r != EZ_WS_MESSAGE || !ws_dispatch(w, c, WS_EV_MESSAGE))
            break;
    }
    ws_update(w, c);
}

static void ws_read(worker *w, conn *c)
{
    for (int i = 0; i < 8 && c->state == C_WS && !c->ws->busy && !c->ws->read_done && !c->ws->held; i++) {
        if (c->in_len == sizeof c->in)
            break; /* can't happen: frames are consumed as they arrive */
        ssize_t n = conn_read(w, c, c->in + c->in_len, sizeof c->in - c->in_len);
        if (n > 0) {
            uint64_t now = ez_now_ms();
            c->in_len += (size_t)n;
            if (!c->ws->raw)
                c->deadline = now + WS_IDLE_MS;
            c->ws->ping_at = now + WS_PING_MS;
            ws_process(w, c);
            continue;
        }
        if (n == 0) {
            conn_close(w, c); /* gone without a closing handshake */
            return;
        }
        if (errno == EINTR)
            continue;
        if (errno != EAGAIN && errno != EWOULDBLOCK)
            conn_close(w, c);
        else
            ws_update(w, c);
        return;
    }
    ws_update(w, c);
}

/* The 101 has gone: from here on the connection speaks WebSocket. */
static void ws_begin(worker *w, conn *c)
{
    ez_ws *ws = c->ws;
    uint64_t now = ez_now_ms();
    c->state = C_WS;
    if (ws->raw) {
        c->deadline = NO_DEADLINE;
        if (w->draining)
            ez_worker_ws_end(ws);
        else
            ws->raw->open(ws);
        ez_worker_ws_wake(ws); /* run_ready() goes on: with what came right behind the app's 101, and the client's request */
        return;
    }
    c->deadline = now + WS_IDLE_MS;
    ws->ping_at = now + WS_PING_MS;
    ws->opened = true;
    ez_ws_link(ws);
    if (ws_dispatch(w, c, WS_EV_OPEN))
        ws_process(w, c); /* frames that came right behind the handshake */
    else
        ws_update(w, c);
}

/* ---- Waiting on file descriptors ---- */

static uint32_t to_epoll(int events)
{
    return ((events & EZ_IO_READ) ? EPOLLIN : 0u) | ((events & EZ_IO_WRITE) ? EPOLLOUT : 0u);
}

static int from_epoll(uint32_t ev)
{
    return ((ev & EPOLLIN) ? EZ_IO_READ : 0) | ((ev & EPOLLOUT) ? EZ_IO_WRITE : 0) |
           ((ev & (EPOLLERR | EPOLLHUP)) ? EZ_IO_ERROR : 0);
}

static void waiter_remove(worker *w, waiter *wt)
{
    if (wt->prev)
        wt->prev->next = wt->next;
    else
        w->waiters = wt->next;
    if (wt->next)
        wt->next->prev = wt->prev;
    wt->prev = wt->next = NULL;
}

static void wake_waiter(worker *w, waiter *wt, int ready)
{
    epoll_ctl(w->ep, EPOLL_CTL_DEL, wt->fd, NULL);
    waiter_remove(w, wt);
    wt->ready = ready;
    /* wt is on the coroutine's stack: don't touch it after this. */
    resume_task(w, ez_coro_arg(wt->coro));
}

static void check_waiters(worker *w, uint64_t now)
{
    waiter *wt = w->waiters;
    while (wt) {
        waiter *next = wt->next;
        if (wt->deadline && now >= wt->deadline)
            wake_waiter(w, wt, 0);
        wt = next;
    }
}

/* How long epoll_wait may sleep before the next waiter's deadline or the next tick. */
static int wait_timeout(const worker *w, uint64_t now, uint64_t next_tick)
{
    if (w->again || w->stream_dirty)
        return 0;
    uint64_t until = next_tick;
    for (const waiter *wt = w->waiters; wt; wt = wt->next)
        if (wt->deadline && wt->deadline < until)
            until = wt->deadline;
    return until > now ? (int)(until - now) : 0;
}

int ez_wait_fd(int fd, int events, int timeout_ms)
{
    if (fd < 0 || !(events & (EZ_IO_READ | EZ_IO_WRITE))) {
        errno = EINVAL;
        return -1;
    }
    worker *w = the_worker;
    ez_coro *self = ez_coro_self();
    if (w && self) {
        waiter wt = { .kind = SRC_WAITER, .fd = fd, .coro = self };
        struct epoll_event e = { .events = to_epoll(events), .data.ptr = &wt };
        if (epoll_ctl(w->ep, EPOLL_CTL_ADD, fd, &e) != 0)
            return -1;
        wt.deadline = timeout_ms >= 0 ? ez_now_ms() + (uint64_t)timeout_ms : 0;
        if (timeout_ms == 0)
            wt.deadline = 1; /* already passed: the next look at the deadlines wakes it */
        wt.next = w->waiters;
        if (w->waiters)
            w->waiters->prev = &wt;
        w->waiters = &wt;
        ez_coro_yield();
        return wt.ready;
    }

    struct pollfd pfd = { .fd = fd, .events = (short)(((events & EZ_IO_READ) ? POLLIN : 0) |
                                                      ((events & EZ_IO_WRITE) ? POLLOUT : 0)) };
    uint64_t deadline = timeout_ms >= 0 ? ez_now_ms() + (uint64_t)timeout_ms : 0;
    for (;;) {
        int left = -1;
        if (timeout_ms >= 0) {
            uint64_t now = ez_now_ms();
            left = deadline > now ? (int)(deadline - now) : 0;
        }
        int n = poll(&pfd, 1, left);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            return -1;
        if (n == 0)
            return 0;
        return ((pfd.revents & POLLIN) ? EZ_IO_READ : 0) | ((pfd.revents & POLLOUT) ? EZ_IO_WRITE : 0) |
               ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) ? EZ_IO_ERROR : 0);
    }
}

ez_watch *ez_watch_fd(int fd, int events, ez_watch_fn fn, void *ctx)
{
    worker *w = the_worker;
    if (!w || fd < 0 || !fn)
        return NULL;
    ez_watch *x = calloc(1, sizeof *x);
    if (!x)
        return NULL;
    x->kind = SRC_WATCH;
    x->fd = fd;
    x->fn = fn;
    x->ctx = ctx;
    struct epoll_event e = { .events = to_epoll(events), .data.ptr = x };
    if (epoll_ctl(w->ep, EPOLL_CTL_ADD, fd, &e) != 0) {
        free(x);
        return NULL;
    }
    return x;
}

int ez_watch_events(ez_watch *x, int events)
{
    worker *w = the_worker;
    if (!w || !x || x->dead)
        return -1;
    struct epoll_event e = { .events = to_epoll(events), .data.ptr = x };
    return epoll_ctl(w->ep, EPOLL_CTL_MOD, x->fd, &e) == 0 ? 0 : -1;
}

void ez_unwatch(ez_watch *x)
{
    worker *w = the_worker;
    if (!w || !x || x->dead)
        return;
    epoll_ctl(w->ep, EPOLL_CTL_DEL, x->fd, NULL);
    x->dead = true;
    /* Freed after the current batch of events, which may still mention it. */
    x->dead_next = w->dead_watches;
    w->dead_watches = x;
}

static void check_timeouts(worker *w, uint64_t now)
{
    conn *c = w->conns;
    while (c) {
        conn *next = c->next;
        if (c->state == C_WS) {
            if (!c->ws->busy) {
                if (now >= c->deadline) {
                    conn_close(w, c);
                } else if (!c->ws->raw && !c->ws->close_sent && now >= c->ws->ping_at) {
                    ez_ws_ping(c->ws);
                    c->ws->ping_at = now + WS_PING_MS;
                }
            }
            c = next;
            continue;
        }
        if (now >= c->deadline && c->state != C_HANDLING) {
            if (c->state == C_READING && c->parser.in_message)
                ez_log(EZ_LOG_DEBUG, "%s: request timed out", c->peer);
            sending_failed(w, c);
        }
        c = next;
    }
}

/* ---- Graceful stop ---- */

static void begin_drain(worker *w)
{
    if (w->draining)
        return;
    w->draining = true;
    w->drain_deadline = ez_now_ms() + w->cfg->drain_timeout_ms;
    pause_accept(w);
    /* Our copies only: the master and the other workers keep the sockets open. */
    close(w->lfd);
    w->lfd = -1;
    if (w->rfd >= 0) {
        close(w->rfd);
        w->rfd = -1;
    }
    ez_log(EZ_LOG_INFO, "draining %zu connection(s)", w->nconns);

    /* Close keep-alive connections that are between requests, after picking up anything already
     * sent. New connections that haven't sent a request yet get to send it (and get
     * "Connection: close" back). */
    conn *c = w->conns;
    while (c) {
        conn *next = c->next;
        if (c->state == C_READING && c->served > 0 && !c->parser.in_message && c->in_len == 0) {
            on_readable(w, c);
            if (c->state == C_READING && !c->parser.in_message)
                conn_close(w, c);
        } else if (c->state == C_WS && c->ws->raw) {
            ez_worker_ws_end(c->ws);
        } else if (c->state == C_WS && !c->ws->close_sent) {
            ez_ws_close(c->ws, 1001, "the server is restarting");
        }
        c = next;
    }
}

static void handle_signals(worker *w)
{
    struct signalfd_siginfo si;
    while (read(w->sfd, &si, sizeof si) == (ssize_t)sizeof si) {
        if (si.ssi_signo == SIGTERM)
            begin_drain(w);
    }
}

int ez_worker_run(const ez_config *cfg, const ez_app *app, int listen_fd, int redirect_fd, unsigned idx)
{
    worker w;
    memset(&w, 0, sizeof w);
    w.cfg = cfg;
    w.app = app;
    w.lfd = listen_fd;
    w.rfd = redirect_fd;
    if (cfg->https) {
        w.tls = app->tls;
        w.tls_ctx = app->tls_ctx;
    }
    snprintf(ez_log_who, sizeof ez_log_who, "w%u", idx);
    the_worker = &w;

    /* Stop if the master goes away, including if it already went before prctl() ran. */
    prctl(PR_SET_PDEATHSIG, SIGTERM);
    if (getppid() != ez_master_pid)
        return 0;

    w.ep = epoll_create1(EPOLL_CLOEXEC);
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGTERM);
    w.sfd = signalfd(-1, &set, SFD_NONBLOCK | SFD_CLOEXEC);
    if (w.ep < 0 || w.sfd < 0) {
        ez_log(EZ_LOG_ERROR, "epoll/signalfd setup failed: %s", strerror(errno));
        return 1;
    }
    struct epoll_event se = { .events = EPOLLIN, .data.ptr = &signal_tag };
    epoll_ctl(w.ep, EPOLL_CTL_ADD, w.sfd, &se);
    ez_pubsub_start(idx);
    int pfd = ez_pubsub_fd(idx);
    if (pfd >= 0) {
        struct epoll_event pe = { .events = EPOLLIN, .data.ptr = &pubsub_tag };
        epoll_ctl(w.ep, EPOLL_CTL_ADD, pfd, &pe);
    }
    if (!cfg->no_sandbox && ez_sandbox_apply(app) != 0) {
        ez_log(EZ_LOG_ERROR, "can't sandbox this worker; not starting it");
        return 1;
    }
    resume_accept(&w);
    ez_log(EZ_LOG_INFO, "started (pid %d)", (int)getpid());

    struct epoll_event events[MAX_EVENTS];
    uint64_t next_tick = ez_now_ms() + TICK_MS;
    for (;;) {
        uint64_t now = ez_now_ms();
        int n = epoll_wait(w.ep, events, MAX_EVENTS, wait_timeout(&w, now, next_tick));
        if (n < 0) {
            if (errno == EINTR)
                continue;
            ez_log(EZ_LOG_ERROR, "epoll_wait: %s", strerror(errno));
            break;
        }
        for (int i = 0; i < n; i++) {
            void *tag = events[i].data.ptr;
            switch (*(const int *)tag) {
            case SRC_LISTEN: accept_ready(&w, false); break;
            case SRC_REDIRECT: accept_ready(&w, true); break;
            case SRC_SIGNAL: handle_signals(&w); break;
            case SRC_PUBSUB: ez_pubsub_poll(); break;
            case SRC_CONN: conn_event(&w, (conn *)tag, events[i].events); break;
            case SRC_WAITER: wake_waiter(&w, (waiter *)tag, from_epoll(events[i].events)); break;
            case SRC_WATCH: {
                ez_watch *x = tag;
                if (!x->dead)
                    x->fn(x, from_epoll(events[i].events), x->ctx);
                break;
            }
            }
            run_ready(&w);
        }
        now = ez_now_ms();
        if (w.waiters)
            check_waiters(&w, now);
        run_ready(&w); /* (also for what the last round left over, when there were no events) */
        free_dead(&w);

        if (now >= next_tick) {
            check_timeouts(&w, now);
            ez_proxy_tick(app, now);
            ez_pubsub_poll(); /* in case another process took this slot's wake-up */
            run_ready(&w);
            resume_accept(&w);
            free_dead(&w);
            next_tick = now + TICK_MS;
        }
        if (w.draining && (w.nconns == 0 || now >= w.drain_deadline))
            break;
    }

    while (w.conns)
        conn_close(&w, w.conns);
    free_dead(&w);
    ez_db_close_all(app);
    free_dead(&w);
    ez_coro_pool_clear();
    close(w.sfd);
    close(w.ep);
    the_worker = NULL;
    ez_log(EZ_LOG_INFO, "stopped");
    return 0;
}
