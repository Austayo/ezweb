/* Internal declarations shared by the ezweb sources and tests. Not part of the public API. */
#ifndef EZ_INTERNAL_H
#define EZ_INTERNAL_H

#include "ez/ez.h"
#include "ez/tls_driver.h"
#include "ez/websocket.h"

#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <sys/types.h>

#define EZ_MAX_HEADERS     64
#define EZ_MAX_RES_HEADERS 96 /* as many as the app behind a proxy may send, and some of our own */
#define EZ_MAX_PARAMS      16
#define EZ_MAX_SEGMENTS    32
#define EZ_MAX_MOUNTS      16
#define EZ_MAX_MIDDLEWARE  16
#define EZ_MAX_ITEMS       8

/* ---- Per-request memory: everything is freed at once when the request ends ---- */
typedef struct ez_arena_chunk ez_arena_chunk;
typedef struct ez_arena {
    ez_arena_chunk *head;
    size_t total; /* bytes held in chunks */
    size_t limit;
} ez_arena;

void ez_arena_init(ez_arena *a, size_t limit);
void *ez_arena_alloc(ez_arena *a, size_t n);
char *ez_arena_strndup(ez_arena *a, const char *s, size_t n);
void ez_arena_reset(ez_arena *a); /* frees everything but keeps one small chunk for reuse */
void ez_arena_free(ez_arena *a);

/* ---- Growable byte buffer with a hard size limit ---- */
typedef struct ez_buf {
    char *data;
    size_t len, cap, max;
} ez_buf;

void ez_buf_init(ez_buf *b, size_t max);
int ez_buf_reserve(ez_buf *b, size_t extra);
int ez_buf_append(ez_buf *b, const void *p, size_t n);
int ez_buf_puts(ez_buf *b, const char *s);
int ez_buf_printf(ez_buf *b, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
int ez_buf_vprintf(ez_buf *b, const char *fmt, va_list ap) __attribute__((format(printf, 2, 0)));
void ez_buf_reset(ez_buf *b);
void ez_buf_trim(ez_buf *b, size_t keep_cap); /* empties it, and frees the storage if over keep_cap */
void ez_buf_free(ez_buf *b);

/* ---- Text ---- */
bool ez_str_eq_cstr(ez_str a, const char *b);
bool ez_str_ieq_cstr(ez_str a, const char *b);
/* Decodes %XX escapes from src into dst, which must hold len bytes. With plus_is_space, '+' becomes
 * ' ' (query strings). Returns the decoded length, or -1 for a malformed escape. */
ssize_t ez_percent_decode(const char *src, size_t len, char *dst, bool plus_is_space);
int ez_html_escape(ez_buf *out, const char *s, size_t len);
bool ez_is_token(const char *s, size_t len);       /* a valid header name */
bool ez_is_field_value(const char *s, size_t len); /* no control characters except tab */

/* ---- Logging (ez_log() and the levels are in ez.h) ---- */
extern int ez_log_level;
void ez_probe_quiet(int fd);
extern char ez_log_who[16]; /* "master", "w0", "w1", ... */
/* Copies s into out for a log line, replacing control characters, quotes and backslashes. */
void ez_log_sanitize(char *out, size_t n, const char *s, size_t len);

/* ---- Time ---- */
uint64_t ez_now_ms(void); /* monotonic */
uint64_t ez_now_us(void);

/* ---- Configuration ---- */
typedef struct ez_limits {
    size_t max_header_bytes; /* request target plus header names and values */
    size_t max_body_bytes;
    size_t max_headers;      /* at most EZ_MAX_HEADERS */
} ez_limits;

typedef struct ez_config {
    const char *bind;
    const char *port;
    unsigned workers;
    const char *user;
    unsigned max_conns; /* per worker */
    ez_limits limits;
    size_t max_response_bytes;
    size_t request_memory; /* per-request arena limit */
    unsigned header_timeout_ms;
    unsigned body_timeout_ms;
    unsigned keepalive_timeout_ms;
    unsigned write_timeout_ms;
    unsigned drain_timeout_ms;
    unsigned max_requests_per_conn;
    bool access_log;
    bool trust_proxy; /* take the client address from X-Forwarded-For on loopback connections */
    bool no_sandbox;  /* --no-sandbox */
    bool dev;         /* --dev */
    const char *tls_cert, *tls_key; /* --tls-cert, --tls-key */
    const char *http_port;          /* --http-port: plain HTTP that redirects to HTTPS */
    const char *acme_dir;           /* --acme-dir */
    bool https;                     /* the TLS driver's start() turned HTTPS on */
} ez_config;

/* ---- Byte scanning (scan.c): AVX2 or SSE2 on x86-64, NEON on aarch64, plain C elsewhere ---- */
/* How many bytes at the start of p may appear in a request target (visible ASCII, 0x21-0x7E). */
size_t ez_scan_target(const unsigned char *p, size_t n);
/* How many bytes at the start of p may appear in a header value: tab, space, visible ASCII and
 * bytes from 0x80 up. It stops at CR, LF, NUL, DEL and every other control character. */
size_t ez_scan_value(const unsigned char *p, size_t n);
/* What header names and methods are made of: 1 for each byte that's allowed. */
extern const unsigned char ez_tchar[256];
/* How many bytes at the start of p are. */
size_t ez_scan_token(const unsigned char *p, size_t n);
/* How many bytes at the start of p HTML escaping leaves alone: all but & < > " and '. */
size_t ez_scan_html(const unsigned char *p, size_t n);
/* The same in plain C, always built, so tests can check the vector versions against them. */
size_t ez_scan_target_scalar(const unsigned char *p, size_t n);
size_t ez_scan_value_scalar(const unsigned char *p, size_t n);
size_t ez_scan_html_scalar(const unsigned char *p, size_t n);
/* Where a header's name and value are, and a request's parts. Offsets are from the start of the head. */
typedef struct ez_field {
    uint32_t name_off, name_len, value_off, value_len;
} ez_field;
typedef struct ez_head {
    uint32_t method_len, target_off, target_len;
    unsigned minor; /* of the version, HTTP/1.x */
    size_t nfields, max_fields; /* max_fields: how many there's room for in fields */
    ez_field *fields; /* values with any whitespace around them, but for one space in front */
} ez_head;
/* How long the head at the start of p is, up to and including the first empty line; 0 when that isn't there. */
size_t ez_scan_head_end(const unsigned char *p, size_t n);
/* Splits the head at the start of s, and returns how long it is, or 0 when there's anything wrong with it: the
 * parser knows what. s has to end in an empty line, though not necessarily this head's, and after that there
 * have to be EZ_HEAD_PAD bytes that may be read, whatever they are. */
enum { EZ_HEAD_PAD = 32 };
size_t ez_scan_head(const unsigned char *s, ez_head *h);
/* Which version ez_scan_* use: "avx2", "sse2", "neon" or "none" (plain C). */
const char *ez_scan_simd(void);
/* Switches to a version by name, for tests and benchmarks. Returns false, changing nothing, if
 * this build or processor doesn't have it. */
bool ez_scan_use(const char *name);

/* ---- HTTP/1.1 request parsing (http_parser.c) ---- */
typedef struct ez_header {
    ez_str name, value;
} ez_header;

typedef enum ez_parse_status {
    EZ_PARSE_NEED_MORE = 0,
    EZ_PARSE_DONE,              /* one complete request is ready */
    EZ_PARSE_BAD_REQUEST,       /* 400 */
    EZ_PARSE_HEADERS_TOO_LARGE, /* 431 */
    EZ_PARSE_BODY_TOO_LARGE     /* 413 */
} ez_parse_status;

typedef struct ez_http_parser {
    ez_limits limits;
    ez_buf head; /* request target, header names and values, in arrival order; or all of the head as it came */
    ez_buf body;
    /* From url_off up to fields is the state of one request, cleared by ez_http_parser_next(). */
    size_t url_off, url_len;
    size_t nheaders;
    int state;                /* where in the request the next byte belongs */
    char tok[20];             /* the method, version or trailer name being read */
    size_t ntok;
    int method;               /* index into the method table, -1 until known */
    unsigned http_minor;      /* 0 or 1: only HTTP/1.0 and HTTP/1.1 are accepted */
    uint64_t content_length;
    uint64_t remaining;       /* body bytes still to come: of the Content-Length, or of this chunk */
    uint64_t discarded;       /* chunk extension and trailer bytes: thrown away, but counted */
    unsigned chunk_digits;
    bool has_content_length, chunked, has_host;
    bool expect_seen;         /* "Expect: 100-continue" was sent */
    bool conn_close, conn_keep_alive, conn_upgrade, has_upgrade;
    bool in_message;          /* bytes of a request have arrived */
    bool headers_done;        /* all headers of the current request have arrived */
    bool expect_continue;     /* the client is waiting for "100 Continue" before sending the body */
    bool done;                /* a complete request is waiting */
    ez_parse_status fail;     /* sticky once the request is refused; NEED_MORE means not refused */
    const char *why;          /* why it was refused, for tests and logs; NULL if it wasn't */
    /* Where each header's name and value are in head. Only the first nheaders are set. */
    ez_field fields[EZ_MAX_HEADERS];
} ez_http_parser;

void ez_http_parser_init(ez_http_parser *hp, const ez_limits *limits);
void ez_http_parser_free(ez_http_parser *hp);
/* Feeds bytes. *consumed says how many were used: on DONE the rest belong to the next request. */
ez_parse_status ez_http_parser_feed(ez_http_parser *hp, const char *data, size_t len, size_t *consumed);
/* Fills req from the completed request; valid until ez_http_parser_next(). Returns false when the
 * request target isn't a path ("http://host/...", "*", ...). */
bool ez_http_parser_request(ez_http_parser *hp, ez_req *req);
/* Gets ready for the next request on the same connection. */
void ez_http_parser_next(ez_http_parser *hp);
bool ez_http_parser_is_upgrade(const ez_http_parser *hp);

/* ---- HTTP/1.x response parsing, for the reverse proxy (http_response.c) ---- */
typedef enum ez_response_event {
    EZ_RESPONSE_MORE = 0, /* took everything; needs more */
    EZ_RESPONSE_INTERIM,  /* a 1xx came and went: the real one follows */
    EZ_RESPONSE_HEAD,     /* the status and headers are there */
    EZ_RESPONSE_BODY,     /* a piece of the body */
    EZ_RESPONSE_DONE,     /* the whole response has been read */
    EZ_RESPONSE_BAD       /* why says what's wrong with it */
} ez_response_event;

typedef struct ez_response_parser {
    ez_buf head;        /* the status line and headers, when they come in pieces */
    const char *why;    /* why it was refused */
    bool head_request;  /* it answers HEAD: no body, whatever its headers say */
    bool started;       /* something has arrived */
    unsigned interim;   /* 1xx responses so far */
    /* From state up to headers is about one response, and is cleared for the next. */
    int state;
    int status;
    unsigned minor;
    bool has_length, chunked, no_body;
    bool close, keep_alive; /* said in Connection */
    bool cr, colon;
    unsigned digits;
    int ext;            /* where in a chunk's extensions */
    long long length;   /* its Content-Length */
    long long left;     /* to come, of that or of this chunk */
    size_t extra, line;
    size_t nheaders;
    char tok[20];       /* the name of the trailer being read */
    ez_header headers[EZ_MAX_HEADERS]; /* until the next call: they may be in the caller's buffer */
} ez_response_parser;

void ez_response_init(ez_response_parser *rp, size_t max_head);
void ez_response_free(ez_response_parser *rp);
/* Gets ready for the next response on a connection, or the first. */
void ez_response_next(ez_response_parser *rp, bool head_request);
ez_response_event ez_response_feed(ez_response_parser *rp, const char *p, size_t n, size_t *used, ez_str *piece);
bool ez_response_closed(ez_response_parser *rp);
/* Another request can go over the same connection. */
bool ez_response_reusable(const ez_response_parser *rp);

/* ---- Coroutines (coro.c) ---- */
typedef struct ez_coro ez_coro;
typedef void (*ez_coro_fn)(void *arg);
/* A coroutine that will run fn(arg) on a stack of its own once resumed. NULL when out of memory. */
ez_coro *ez_coro_new(size_t stack_size, ez_coro_fn fn, void *arg);
/* Runs c until it yields or fn returns; only from the main stack. True once fn has returned. */
bool ez_coro_resume(ez_coro *c);
/* From inside a coroutine: goes back to the ez_coro_resume() that started this run. */
void ez_coro_yield(void);
ez_coro *ez_coro_self(void); /* the running coroutine, NULL on the main stack */
void *ez_coro_arg(const ez_coro *c);
/* Frees c, or keeps it for reuse if it finished. */
void ez_coro_free(ez_coro *c);
void ez_coro_pool_clear(void);
/* "assembly" or "swapcontext": how this process switches stacks. */
const char *ez_coro_switch_kind(void);
/* Switches to "assembly" or "swapcontext", for tests. False, changing nothing, if this build or
 * processor can't, or a coroutine is running. Coroutines made before must be finished and freed. */
bool ez_coro_use(const char *kind);

/* ---- Request and response ---- */
typedef struct ez_pipeline ez_pipeline;
struct ez_req {
    ez_method method;
    ez_str method_name;
    ez_str target, path, query, body;
    ez_header headers[EZ_MAX_HEADERS];
    size_t nheaders;
    ez_str seg[EZ_MAX_SEGMENTS]; /* decoded path segments */
    size_t nseg;
    ez_header params[EZ_MAX_PARAMS];
    size_t nparams;
    size_t wild_start; /* first segment captured by a "*" route segment */
    unsigned http_major, http_minor;
    bool keep_alive;
    ez_arena *arena;
    struct {
        const char *key;
        void *value;
    } items[EZ_MAX_ITEMS];
    size_t nitems;
    ez_pipeline *pipeline; /* the pipeline running this request, for ez_res_defer() */
    const char *db_error;  /* why its last database query failed */
    const void *tx_lost;   /* the ez_db whose transaction lost its connection, until it's ended */
    struct {
        void (*fn)(ez_req *req, void *ctx);
        void *ctx;
    } on_end[EZ_MAX_ITEMS];
    size_t non_end;
    const char *peer;         /* the client's address, as text */
    bool trust_proxy;         /* --trust-proxy */
    bool proxied;             /* no route matched: it goes to the app behind (proxy.c) */
    bool https;               /* it came over TLS */
    struct ez_sec_req *sec;   /* session and CSRF state (security.c), made when first needed */
};

/* True when origin (an Origin header: "scheme://host[:port]") names the host the request was sent
 * to: its Host header, or X-Forwarded-Host from a trusted proxy (--trust-proxy). */
bool ez_req_same_origin(const ez_req *req, ez_str origin);

/* The host the visitor asked for: Host, or X-Forwarded-Host from a trusted proxy. */
ez_str ez_req_outer_host(const ez_req *req);
/* True when the request's path is prefix or under it, comparing decoded segments as routing does. */
bool ez_req_under(const ez_req *req, const char *prefix);

/* Runs and forgets the request's ez_req_on_end() functions, newest first. */
void ez_req_run_on_end(ez_req *req);

/* Splits req->path into decoded segments. Returns 0, 400 for a malformed escape, or 414 for too
 * many segments. */
int ez_req_split_path(ez_req *req);

struct ez_res {
    int status;
    ez_header headers[EZ_MAX_RES_HEADERS];
    size_t nheaders;
    bool has_content_type;
    ez_buf *body;
    int file_fd; /* when >= 0 the body is this file */
    off_t file_size;
    bool close;      /* close the connection after this response */
    bool failed;     /* a write went over the response size limit */
    bool finished;   /* a redirect or error replaced the response; layouts are skipped */
    bool error_page; /* the body is a standard error page the status page handler may replace */
    size_t nkeep;    /* headers set by middleware before the handler ran; errors keep these */
    bool upgrade;    /* a 101 switching the connection to WebSocket (ez_ws_accept) */
    bool stream;     /* the body follows in pieces (ez_res_stream) */
    long long stream_length; /* how long it will be, or -1 */
    bool as_is;      /* from the app behind a proxy: without the headers ezweb adds to its own */
    bool https;      /* answering a request that came over HTTPS: cookies get Secure */
    ez_arena *arena;
};

void ez_res_init(ez_res *res, ez_buf *body, ez_arena *arena);
/* Throws away the response so far (except the first nkeep headers) and replaces it with a
 * plain-text error page. */
void ez_res_reset_for_error(ez_res *res, int status);
/* Sends an open file as the body. Takes ownership of fd. */
void ez_res_file(ez_res *res, int fd, off_t size);
/* Writes the status line and headers. http_minor decides how keep-alive is announced. */
int ez_res_serialize_head(const ez_res *res, ez_buf *out, bool keep_alive, unsigned http_minor,
                          const char *date);
bool ez_status_has_body(int status);
const char *ez_status_reason(int status);

/* ---- Routing ---- */
typedef struct ez_route_entry ez_route_entry;
typedef struct ez_router {
    ez_route_entry *routes;
    size_t n, cap;
} ez_router;

typedef enum { EZ_ROUTE_FOUND, EZ_ROUTE_NOT_FOUND, EZ_ROUTE_METHOD_NOT_ALLOWED } ez_route_result;

void ez_router_init(ez_router *r);
void ez_router_free(ez_router *r);
int ez_router_add(ez_router *r, ez_method m, const char *pattern, ez_handler fn, void *ctx);
/* Matches a request (after ez_req_split_path). On FOUND sets *fn and *ctx and fills req->params.
 * On METHOD_NOT_ALLOWED writes the Allow header value into allow. */
ez_route_result ez_router_match(const ez_router *r, ez_req *req, ez_handler *fn, void **ctx,
                                char *allow, size_t allow_n);

/* ---- Static files ---- */
/* Joins decoded segments into a path relative to the mount, refusing ".", "..", names starting
 * with '.', empty segments in the middle, and segments containing '/', '\\' or NUL. A final empty
 * segment (trailing slash) is allowed. Returns the length, or -1 when refused or too long. */
ssize_t ez_static_rel_path(const ez_str *segs, size_t nseg, char *out, size_t n);
const char *ez_mime_type(const char *path);
/* Opens rel (relative, no "..") under dirfd for reading, refusing anything that resolves outside
 * it. Returns the fd, or -1. */
int ez_open_beneath(int dirfd, const char *rel);

typedef struct ez_static_mount {
    int dirfd;
} ez_static_mount;

/* ---- Reverse proxy (proxy.c) ---- */
typedef struct ez_proxy_mount ez_proxy_mount;
/* Where a request no route matches goes, or NULL. */
ez_proxy_mount *ez_proxy_match(const ez_app *app, const ez_req *req);
/* The handler for those; ctx is the mount. */
int ez_proxy_handle(ez_req *req, ez_res *res, void *ctx);
void ez_proxy_tick(const ez_app *app, uint64_t now); /* timeouts */
void ez_proxy_free(ez_app *app);
/* Whether a visitor's header stays behind: 0 no, 1 because ezweb vouches for it, 2 because it's about
 * their connection. */
int ez_proxy_drops_header(ez_str name, const char *user_header);

/* ---- Application ---- */
struct ez_app {
    ez_router router;
    ez_static_mount *mounts[EZ_MAX_MOUNTS];
    size_t nmounts;
    struct {
        ez_middleware fn;
        void *ctx;
    } middleware[EZ_MAX_MIDDLEWARE];
    size_t nmiddleware;
    ez_handler status_page;
    void *status_page_ctx;
    ez_run_mode run_mode;
    size_t stack_size; /* per request, in coroutine mode */
    struct ez_db *dbs; /* from ez_db_add() */
    ez_proxy_mount *proxies; /* from ez_proxy() */
    struct ez_security *sec; /* sessions, CSRF, rate limits (security.c) */
    struct ez_sandbox *sandbox; /* ez_sandbox() and ez_sandbox_allow() (sandbox.c) */
    const ez_tls_driver *tls; /* from ez_tls_driver_set() */
    void *tls_ctx;
    int acme_fd; /* --acme-dir, opened by the master; -1 when not given */
};

void ez_app_free(ez_app *app);
/* Frees what ez_sessions(), ez_csrf() and ez_rate_new() set up, shared memory included. */
void ez_security_free(ez_app *app);
/* Whether a cookie is one of ezweb's own: the session's or the CSRF one. */
bool ez_security_cookie(const ez_app *app, ez_str name);
/* Sandbox (sandbox.c). Apply runs in each worker before it serves anything: 0 when applied (or
 * not asked for), -1 when it couldn't be and the worker must not start. Report logs, in the
 * master, what workers will get. */
int ez_sandbox_apply(const ez_app *app);
void ez_sandbox_report(const ez_app *app, bool disabled);
void ez_sandbox_free(ez_app *app);

/* ---- Dev mode (dev.c) ---- */
#define EZ_DEV_MAX_WATCHES 1024
enum { EZ_DEV_IDLE, EZ_DEV_RESTART, EZ_DEV_RELOAD };
typedef struct ez_dev_watch {
    int fd;     /* inotify */
    int exe_wd; /* the program's folder */
    char exe_path[4096];
    const char *exe_name; /* in exe_path */
    uint64_t restart_at, reload_at; /* when quiet enough to act; 0 when nothing's pending */
    struct ez_dev_watch_dir {
        int wd;
        char *path;
    } *watches; /* static folders */
    size_t nwatches;
} ez_dev_watch;
/* Adds /_ez/dev and the middleware that puts the reload script into HTML pages. */
int ez_dev_setup(ez_app *app);
int ez_dev_watch_start(ez_dev_watch *w, const ez_app *app);
void ez_dev_watch_stop(ez_dev_watch *w);
/* Reads what changed: EZ_DEV_RESTART when the program was rebuilt, EZ_DEV_RELOAD when static
 * files changed, EZ_DEV_IDLE otherwise. */
int ez_dev_poll(ez_dev_watch *w, uint64_t now);
int ez_dev_reload_pages(void);
/* Runs the new build in this process, handing over the listening sockets (redirect_fd may be -1).
 * Returns only on failure. */
void ez_dev_exec(const ez_dev_watch *w, char **argv, int listen_fd, int redirect_fd);
/* The listening socket a restart handed over, or -1; *redirect_fd gets the --http-port one, or -1. */
int ez_dev_inherited_listener(int *redirect_fd);
/* Memory shared by the master and every worker (mapped before they fork), and robust
 * process-shared locks for it: when a process dies holding one, the next to lock it gets it. */
void *ez_shm_new(size_t size);
int ez_shm_lock_init(pthread_mutex_t *m);
void ez_shm_lock(pthread_mutex_t *m);
void ez_shm_unlock(pthread_mutex_t *m);

/* ---- Databases (db.c) ---- */
/* Closes this process's database connections: in the master before forking, and in a worker
 * when it stops. */
void ez_db_close_all(const ez_app *app);
void ez_db_free_all(ez_app *app);

/* ---- The request pipeline: middleware, then the handler ---- */
struct ez_pipeline {
    const ez_app *app;
    ez_req *req;
    ez_res *res;
    ez_route_result route;
    ez_handler fn; /* when route is EZ_ROUTE_FOUND */
    void *ctx;
    const char *allow; /* when route is EZ_ROUTE_METHOD_NOT_ALLOWED */
    bool handler_ran;
    int rc;          /* what the middleware chain returned */
    bool returned;   /* the middleware chain and handler have returned */
    bool deferred;   /* ez_res_defer() was called and ez_defer_done() hasn't been yet */
    bool defer_failed; /* the deferred work, or the handler that deferred it, failed */
    bool done;       /* the response is complete */
    /* Called when a deferred response completes after the pipeline returned. */
    void (*on_done)(ez_pipeline *p);
    void *owner;
};

struct ez_next {
    ez_pipeline *p;
    size_t index; /* the middleware this step runs; nmiddleware means the handler */
};

/* Runs the middleware and handler for a routed request, turning failures into a 500 and letting
 * the status page handler write error bodies. When the handler deferred its response, p->done
 * stays false until ez_defer_done(), which then finishes the response and calls p->on_done. */
void ez_pipeline_run(ez_pipeline *p);

/* ---- WebSockets: the protocol is in websocket.c, the connection side in worker.c ---- */

/* For a WebSocket that's an app's behind this one (proxy.c): instead of messages it has bytes, which are
 * passed on as they are. */
typedef struct ez_ws_raw {
    void (*open)(ez_ws *ws);    /* the 101 has gone */
    size_t (*bytes)(ez_ws *ws, const char *p, size_t n); /* takes what it can: the rest waits for ez_worker_ws_more() */
    void (*drained)(ez_ws *ws); /* all of ez_ws_queue_raw() has gone */
    void (*over)(ez_ws *ws);    /* once, however it ended, and whether or not it ever opened */
} ez_ws_raw;

#define EZ_WS_MAX_TOPICS 8
struct ez_ws {
    ez_ws_events ev;
    const ez_ws_raw *raw; /* NULL for ezweb's own */
    bool held;            /* raw: some of what was read hasn't been taken yet */
    void *ctx;
    void *conn; /* the worker's connection; NULL once it has gone */
    char client_ip[64];
    char protocol[64];
    size_t max_message;
    /* Reading frames */
    bool in_frame, frame_fin;
    uint8_t frame_op;
    uint64_t frame_left;
    uint8_t mask[4];
    unsigned mask_pos;
    uint8_t msg_op; /* 1 text, 2 binary: a message is being put together */
    ez_buf msg;
    uint8_t ctl[125];
    size_t ctl_len;
    /* Writing: whole frames, queued */
    ez_buf out;
    size_t out_off;
    /* State */
    bool opened;         /* the open callback has run, so the close callback will */
    bool close_sent;     /* our close frame is queued */
    bool close_received; /* the client's close frame arrived */
    bool read_done;      /* nothing more will be read: closed, or a protocol error */
    int close_code;      /* for the close callback */
    bool busy;           /* a callback is running in a coroutine */
    uint64_t ping_at;    /* when to ping a quiet client */
    bool dirty;          /* has output to flush; on the worker's list */
    struct ez_ws *dirty_next;
    struct ez_ws *prev, *next; /* this process's open WebSockets */
    char topics[EZ_WS_MAX_TOPICS][64];
    size_t ntopics;
};

enum { EZ_WS_MORE = 0, EZ_WS_MESSAGE, EZ_WS_STOP };
/* Reads frames from p. Answers pings and closes itself. Returns EZ_WS_MESSAGE when ws->msg holds a
 * whole message (deliver it, then call ez_ws_message_done), EZ_WS_STOP when there's nothing more to
 * read, or EZ_WS_MORE when it needs more input. *used says how much of p it took. */
int ez_ws_parse(ez_ws *ws, const uint8_t *p, size_t n, size_t *used);
void ez_ws_message_done(ez_ws *ws);
int ez_ws_ping(ez_ws *ws);
int ez_ws_queue_raw(ez_ws *ws, const void *data, size_t len);
/* What Sec-WebSocket-Accept has to say for this Sec-WebSocket-Key; -1 when that isn't one. */
#define EZ_WS_ACCEPT_LEN 29
int ez_ws_accept_for(ez_str key, char accept[EZ_WS_ACCEPT_LEN]);
/* Whether one of the headers called name, which hold lists, has token in it. */
bool ez_headers_list(const ez_header *hs, size_t n, const char *name, ez_str token);
void ez_ws_link(ez_ws *ws);   /* onto the list ez_ws_each() and topics use */
void ez_ws_unlink(ez_ws *ws);
void ez_ws_free(ez_ws *ws);
bool ez_utf8_valid(const uint8_t *s, size_t n);
/* worker.c: ties ws to the connection the request came on, to switch over after the 101. */
int ez_worker_ws_attach(ez_req *req, ez_ws *ws);
/* worker.c: ws has output; flush it from the event loop. */
void ez_worker_ws_wake(ez_ws *ws);
void ez_worker_ws_more(ez_ws *ws); /* raw: there's room for bytes again */
void ez_worker_ws_end(ez_ws *ws);  /* raw: calls over(), sends what's still queued, and closes */

/* Publishing between workers: a ring in shared memory and an eventfd per worker slot, made by the
 * master before it forks. */
int ez_pubsub_setup(unsigned workers);
void ez_pubsub_free(void);
int ez_pubsub_fd(unsigned idx); /* the eventfd that wakes worker idx; -1 if none */
void ez_pubsub_start(unsigned idx);
void ez_pubsub_poll(void); /* delivers what's been published since the last call */

/* ---- Processes ---- */
extern pid_t ez_master_pid;
/* True in a worker process, where ez_watch_fd() and coroutine waits are available. */
bool ez_in_worker(void);
/* redirect_fd: the --http-port socket, or -1. */
int ez_worker_run(const ez_config *cfg, const ez_app *app, int listen_fd, int redirect_fd, unsigned idx);
/* Resumes a request's coroutine from the event loop, soon: for waking a coroutine that paused
 * itself with ez_coro_yield() while waiting for something other than a file descriptor. */
void ez_worker_resume_soon(ez_coro *coro);

#endif
