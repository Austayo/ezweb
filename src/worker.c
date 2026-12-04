/* A worker process: one single-threaded epoll loop that accepts connections, parses requests,
 * runs handlers and writes responses. Several workers share one listening socket. */
#include "ez_internal.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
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

enum conn_state { C_READING, C_WRITING, C_LINGER, C_CLOSED };

typedef struct conn {
    int fd;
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
    size_t in_len;
    char in[READ_BUF_SIZE]; /* bytes read but not yet parsed (pipelined requests) */
} conn;

typedef struct worker {
    const ez_config *cfg;
    const ez_app *app;
    int ep, lfd, sfd;
    bool accepting;
    uint64_t accept_resume_at;
    bool draining;
    uint64_t drain_deadline;
    size_t nconns;
    conn *conns;
    conn *dead;
    char date[64];
    time_t date_sec;
} worker;

/* Distinct addresses used as epoll tags for the two non-connection file descriptors. */
static char listen_tag, signal_tag;

static void process_input(worker *w, conn *c);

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
    if (epoll_ctl(w->ep, EPOLL_CTL_ADD, w->lfd, &e) == 0)
        w->accepting = true;
    else
        ez_log(EZ_LOG_ERROR, "can't watch the listening socket: %s", strerror(errno));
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
    c->state = C_CLOSED;
    epoll_ctl(w->ep, EPOLL_CTL_DEL, c->fd, NULL);
    close(c->fd);
    c->fd = -1;
    if (c->file_fd >= 0) {
        close(c->file_fd);
        c->file_fd = -1;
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
        ez_http_parser_free(&c->parser);
        ez_arena_free(&c->arena);
        ez_buf_free(&c->out);
        ez_buf_free(&c->body);
        free(c);
    }
}

static void set_events(worker *w, conn *c, uint32_t events)
{
    if (c->events == events)
        return;
    struct epoll_event e = { .events = events, .data.ptr = c };
    if (epoll_ctl(w->ep, EPOLL_CTL_MOD, c->fd, &e) == 0)
        c->events = events;
    else
        conn_close(w, c);
}

static void format_peer(const struct sockaddr_storage *ss, char *out, size_t n)
{
    char addr[INET6_ADDRSTRLEN] = "?";
    if (ss->ss_family == AF_INET) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)ss;
        inet_ntop(AF_INET, &a->sin_addr, addr, sizeof addr);
    } else if (ss->ss_family == AF_INET6) {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)ss;
        inet_ntop(AF_INET6, &a->sin6_addr, addr, sizeof addr);
    }
    snprintf(out, n, "%s", addr);
}

static conn *conn_new(worker *w, int fd, const struct sockaddr_storage *ss)
{
    conn *c = malloc(sizeof *c);
    if (!c)
        return NULL;
    memset(c, 0, offsetof(conn, in));
    c->fd = fd;
    c->file_fd = -1;
    c->state = C_READING;
    ez_http_parser_init(&c->parser, &w->cfg->limits);
    ez_arena_init(&c->arena, w->cfg->request_memory);
    ez_buf_init(&c->out, OUT_HEAD_MAX);
    ez_buf_init(&c->body, w->cfg->max_response_bytes);
    format_peer(ss, c->peer, sizeof c->peer);

    struct epoll_event e = { .events = EPOLLIN, .data.ptr = c };
    if (epoll_ctl(w->ep, EPOLL_CTL_ADD, fd, &e) != 0) {
        ez_http_parser_free(&c->parser);
        free(c);
        return NULL;
    }
    c->events = EPOLLIN;
    c->deadline = ez_now_ms() + w->cfg->header_timeout_ms;
    conn_list_add(w, c);
    w->nconns++;
    return c;
}

static void accept_ready(worker *w)
{
    for (int i = 0; i < 64; i++) {
        if (w->nconns >= w->cfg->max_conns) {
            pause_accept(w);
            return;
        }
        struct sockaddr_storage ss;
        socklen_t sl = sizeof ss;
        int fd = accept4(w->lfd, (struct sockaddr *)&ss, &sl, SOCK_NONBLOCK | SOCK_CLOEXEC);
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
        if (!conn_new(w, fd, &ss))
            close(fd);
    }
}

/* ---- Writing ---- */

/* After the final response on a connection: stop sending, then keep reading (and discarding) for a
 * moment before closing. Closing with unread input makes the kernel send a reset, which can destroy
 * the response before the client has read it, which matters most for 413 and 431 errors. */
static void start_linger(worker *w, conn *c)
{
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

static void response_finished(worker *w, conn *c)
{
    if (c->file_fd >= 0) {
        close(c->file_fd);
        c->file_fd = -1;
    }
    ez_buf_reset(&c->out);
    ez_buf_trim(&c->body, BODY_KEEP_BYTES);
    c->out_off = c->body_off = 0;
    c->body_pending = false;

    if (!c->keep_alive || w->draining) {
        start_linger(w, c);
        return;
    }
    ez_http_parser_next(&c->parser);
    c->state = C_READING;
    c->deadline = ez_now_ms() + w->cfg->keepalive_timeout_ms;
    set_events(w, c, EPOLLIN);
}

/* Writes as much of the response as the socket takes. */
static void flush(worker *w, conn *c)
{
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
                conn_close(w, c);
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
                conn_close(w, c);
                return;
            }
            if (n == 0) { /* the file got shorter while we were sending it */
                conn_close(w, c);
                return;
            }
            c->deadline = ez_now_ms() + w->cfg->write_timeout_ms;
            continue;
        }
        response_finished(w, c);
        return;
    }
    set_events(w, c, EPOLLOUT); /* the socket is full: carry on when it drains */
}

static void begin_response(worker *w, conn *c)
{
    c->state = C_WRITING;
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
    ez_log_sanitize(target, sizeof target, req->target.ptr ? req->target.ptr : "",
                    req->target.ptr ? req->target.len : 0);
    double ms = (double)(ez_now_us() - t0) / 1000.0;
    ez_log(EZ_LOG_INFO, "%s \"%.*s %s\" %d %lld %.2fms", c->peer, (int)req->method_name.len,
           req->method_name.ptr ? req->method_name.ptr : "", target, res->status, bytes, ms);
}

static void handle_request(worker *w, conn *c)
{
    uint64_t t0 = ez_now_us();
    ez_req req;
    memset(&req, 0, sizeof req);
    req.arena = &c->arena;
    ez_res res;
    ez_res_init(&res, &c->body, &c->arena);
    bool force_close = false;

    int err = 0;
    if (!ez_http_parser_request(&c->parser, &req))
        err = 400;
    else if (req.http_major == 1 && req.http_minor >= 1 && !ez_req_header(&req, "Host", NULL))
        err = 400; /* HTTP/1.1 requires Host */
    else
        err = ez_req_split_path(&req);

    if (err) {
        ez_res_reset_for_error(&res, err);
        force_close = true;
    } else {
        /* Routing picks the handler; middleware and the handler then run in ez_pipeline_run. */
        char allow[96];
        ez_pipeline p = { .app = w->app, .req = &req, .res = &res, .allow = allow };
        p.route = ez_router_match(&w->app->router, &req, &p.fn, &p.ctx, allow, sizeof allow);
        ez_pipeline_run(&p);
    }

    c->served++;
    bool keep = req.keep_alive && !force_close && !res.close && !w->draining &&
                c->served < w->cfg->max_requests_per_conn && !ez_http_parser_is_upgrade(&c->parser);
    bool head_only = req.method == EZ_HEAD;
    bool has_body = ez_status_has_body(res.status) && !head_only;

    ez_buf_reset(&c->out);
    c->out_off = c->body_off = 0;
    if (ez_res_serialize_head(&res, &c->out, keep, req.http_minor, http_date(w)) != 0) {
        ez_buf_reset(&c->out);
        ez_res_reset_for_error(&res, 500);
        has_body = !head_only;
        if (ez_res_serialize_head(&res, &c->out, keep, req.http_minor, http_date(w)) != 0) {
            conn_close(w, c);
            return;
        }
    }

    long long bytes = (long long)c->out.len;
    c->body_pending = has_body && res.file_fd < 0;
    if (c->body_pending)
        bytes += (long long)c->body.len;
    if (res.file_fd >= 0) {
        if (has_body) {
            c->file_fd = res.file_fd;
            c->file_off = 0;
            c->file_end = res.file_size;
            bytes += (long long)res.file_size;
        } else {
            close(res.file_fd);
        }
        res.file_fd = -1;
    }
    c->keep_alive = keep;

    if (w->cfg->access_log)
        log_access(c, &req, &res, bytes, t0);
    ez_arena_reset(&c->arena);
    begin_response(w, c);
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
                ssize_t n = send(c->fd, cont, sizeof cont - 1, MSG_NOSIGNAL);
                (void)n; /* best effort: the client sends the body anyway after a short wait */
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

static void on_readable(worker *w, conn *c)
{
    for (int i = 0; i < 8 && c->state == C_READING; i++) {
        if (c->in_len == sizeof c->in) {
            process_input(w, c);
            continue;
        }
        ssize_t n = read(c->fd, c->in + c->in_len, sizeof c->in - c->in_len);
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
        return;
    }
}

static void conn_event(worker *w, conn *c, uint32_t events)
{
    if (c->state == C_CLOSED)
        return;
    if (events & EPOLLERR) {
        conn_close(w, c);
        return;
    }
    switch (c->state) {
    case C_WRITING:
        if (events & (EPOLLOUT | EPOLLHUP)) {
            flush(w, c);
            /* A pipelined request may already be waiting in the buffer. */
            if (c->state == C_READING)
                process_input(w, c);
        }
        break;
    case C_READING:
        if (events & (EPOLLIN | EPOLLHUP))
            on_readable(w, c);
        break;
    case C_LINGER:
        if (events & (EPOLLIN | EPOLLHUP))
            linger_read(w, c);
        break;
    case C_CLOSED:
        break;
    }
}

static void check_timeouts(worker *w, uint64_t now)
{
    conn *c = w->conns;
    while (c) {
        conn *next = c->next;
        if (now >= c->deadline) {
            if (c->state == C_READING && c->parser.in_message)
                ez_log(EZ_LOG_DEBUG, "%s: request timed out", c->peer);
            conn_close(w, c);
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
    /* Our copy only: the master and the other workers keep the socket open. */
    close(w->lfd);
    w->lfd = -1;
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

int ez_worker_run(const ez_config *cfg, const ez_app *app, int listen_fd, unsigned idx)
{
    worker w;
    memset(&w, 0, sizeof w);
    w.cfg = cfg;
    w.app = app;
    w.lfd = listen_fd;
    snprintf(ez_log_who, sizeof ez_log_who, "w%u", idx);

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
    resume_accept(&w);
    ez_log(EZ_LOG_INFO, "started (pid %d)", (int)getpid());

    struct epoll_event events[MAX_EVENTS];
    uint64_t next_tick = ez_now_ms() + TICK_MS;
    for (;;) {
        uint64_t now = ez_now_ms();
        int timeout = next_tick > now ? (int)(next_tick - now) : 0;
        int n = epoll_wait(w.ep, events, MAX_EVENTS, timeout);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            ez_log(EZ_LOG_ERROR, "epoll_wait: %s", strerror(errno));
            break;
        }
        for (int i = 0; i < n; i++) {
            void *tag = events[i].data.ptr;
            if (tag == &listen_tag)
                accept_ready(&w);
            else if (tag == &signal_tag)
                handle_signals(&w);
            else
                conn_event(&w, (conn *)tag, events[i].events);
        }
        free_dead(&w);

        now = ez_now_ms();
        if (now >= next_tick) {
            check_timeouts(&w, now);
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
    close(w.sfd);
    close(w.ep);
    ez_log(EZ_LOG_INFO, "stopped");
    return 0;
}
