/*
 * ezweb: a small, fast web framework for embedded Linux.
 * Public API. Everything an application needs is in this header.
 */
#ifndef EZ_EZ_H
#define EZ_EZ_H

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* A string slice. Not NUL-terminated unless stated. */
typedef struct ez_str {
    const char *ptr;
    size_t len;
} ez_str;

/* An ez_str for a string literal. */
#define EZ_LIT(s) ((ez_str){ "" s, sizeof(s) - 1 })

/* True when a holds exactly the text b; ez_str_ieq ignores ASCII case. */
bool ez_str_eq(ez_str a, const char *b);
bool ez_str_ieq(ez_str a, const char *b);

typedef enum ez_method {
    EZ_METHOD_OTHER = 0,
    EZ_GET,
    EZ_HEAD,
    EZ_POST,
    EZ_PUT,
    EZ_PATCH,
    EZ_DELETE,
    EZ_OPTIONS
} ez_method;

typedef struct ez_app ez_app;
typedef struct ez_req ez_req;
typedef struct ez_res ez_res;
typedef struct ez_next ez_next;

/* A request handler. Return 0 once the response is ready, or -1 for an internal error: the server
 * then throws away whatever the handler wrote and sends 500. */
typedef int (*ez_handler)(ez_req *req, ez_res *res, void *ctx);

/* Called once in the master process before the workers start. Register routes here.
 * Return 0, or -1 to stop the server from starting. */
typedef int (*ez_setup_fn)(ez_app *app);

/* Runs the server: reads the command-line options, calls setup, starts one worker per CPU and
 * supervises them until SIGTERM or SIGINT. Returns the process exit code. Run with --help to see
 * the options. */
int ez_main(int argc, char **argv, ez_setup_fn setup);

// ---- Routes ----
// Patterns are matched segment by segment, in the order they were registered:
//   "/jobs"           literal
//   "/jobs/:id"       ":name" captures one non-empty segment, percent-decoded
//   "/files/*rest"    "*name" captures the rest of the path (zero or more segments, still
//                     percent-encoded). Only allowed as the last segment.
// A GET route also answers HEAD. Returns 0, or -1 for a bad pattern or out of memory.
int ez_route(ez_app *app, ez_method method, const char *pattern, ez_handler fn, void *ctx);

/* Serves the files under dir at url_prefix, for example ez_static(app, "/static", "www").
 * The directory is opened straight away, so a relative path is relative to the directory the
 * server was started in. Files whose names start with "." are never served, and nothing outside
 * dir can be reached, including through symlinks. */
int ez_static(ez_app *app, const char *url_prefix, const char *dir);

/* ---- Middleware ----
 * Middleware runs around every routed request, in the order it was added: the first one added
 * is the outermost. It runs for 404 and 405 answers too, but not for requests the server rejects
 * before routing (malformed requests, oversized headers and bodies).
 *
 *   static int timing(ez_req *req, ez_res *res, ez_next *next, void *ctx)
 *   {
 *       ez_res_header(res, "X-Frame-Options", "DENY");   // before the handler
 *       int rc = ez_call_next(next);                      // the rest of the pipeline
 *       ...                                               // after the handler
 *       return rc;
 *   }
 *
 * Not calling ez_call_next() ends the request there (for example a redirect to a sign-in page).
 * Return what ez_call_next() returned, 0, or -1 for an internal error (500). At most 16. */
typedef int (*ez_middleware)(ez_req *req, ez_res *res, ez_next *next, void *ctx);
int ez_use(ez_app *app, ez_middleware fn, void *ctx);
/* Runs the next middleware, or the handler after the last one. Call it at most once. */
int ez_call_next(ez_next *next);

/* Sets the handler that writes the body of error responses: 404 and 405 from routing, 500 when a
 * handler fails, and anything sent with ez_res_error(). The status and headers are already set
 * when it runs; ez_res_get_status() says which error it is. If it fails, the plain-text error
 * page is sent instead. A .csp page marked @status_page registers itself with this. */
int ez_status_pages(ez_app *app, ez_handler fn, void *ctx);

/* ---- Request ---- */
ez_method ez_req_method(const ez_req *req);
ez_str ez_req_method_name(const ez_req *req);
ez_str ez_req_path(const ez_req *req);          /* as sent, still percent-encoded */
ez_str ez_req_query_string(const ez_req *req);  /* the part after '?', or empty */
ez_str ez_req_body(const ez_req *req);
/* Header lookup, ignoring case. Returns false when the header is absent. out may be NULL. */
bool ez_req_header(const ez_req *req, const char *name, ez_str *out);
/* A ":name" or "*name" route parameter. */
bool ez_req_param(const ez_req *req, const char *name, ez_str *out);
/* The first query-string value for name, percent-decoded with '+' read as a space. */
bool ez_req_query(const ez_req *req, const char *name, ez_str *out);
/* The first value for name in an HTML form post (Content-Type
 * application/x-www-form-urlencoded), decoded like ez_req_query. False for any other body. */
bool ez_req_form(const ez_req *req, const char *name, ez_str *out);
/* A cookie the browser sent, by exact name. The value is returned as sent, without quotes. */
bool ez_req_cookie(const ez_req *req, const char *name, ez_str *out);
/* The client's IP address as text, such as "192.0.2.7" or "2001:db8::1". When the server runs
 * with --trust-proxy, a request that comes from a loopback address (a reverse proxy on the same
 * machine) gives the last address in its X-Forwarded-For header instead. */
const char *ez_req_client_ip(ez_req *req);
/* True when the request came over HTTPS: to this server, or (with --trust-proxy) to a reverse
 * proxy on this machine that says so in X-Forwarded-Proto. */
bool ez_req_is_https(const ez_req *req);
/* Memory that lasts until the response has been built. NULL past the per-request limit. */
void *ez_req_alloc(ez_req *req, size_t size);
/* A NUL-terminated copy of s in the same memory, for functions that take a C string (a form
 * field for ez_sign_in(), say). NULL past the per-request limit. */
char *ez_req_strdup(ez_req *req, ez_str s);
/* A small per-request store for passing data from middleware to handlers and pages. Keys are
 * compared as strings; the key and value must stay valid for the whole request (string literals,
 * or memory from ez_req_alloc). At most 8 keys. ez_req_set_item returns 0, or -1 when full. */
int ez_req_set_item(ez_req *req, const char *key, void *value);
void *ez_req_item(const ez_req *req, const char *key);
/* Runs fn(req, ctx) when the request ends: after its response has been built, or if the worker
 * stops first. For releasing what a request holds (a transaction, a lock). Registering the same
 * fn and ctx twice runs it once. At most 8 per request; returns 0, or -1 when full. */
int ez_req_on_end(ez_req *req, void (*fn)(ez_req *req, void *ctx), void *ctx);

/* ---- Response ----
 * The status defaults to 200 and Content-Type to "text/plain; charset=utf-8". */
void ez_res_status(ez_res *res, int status);
int ez_res_get_status(const ez_res *res);
/* Adds a header. Refuses names that aren't valid header names, values containing control
 * characters (so no CR/LF injection), and the headers the server manages itself:
 * Content-Length, Transfer-Encoding, Connection, Keep-Alive, Date, Upgrade. Content-Type and
 * Location replace an earlier value; other headers can repeat. Returns 0 or -1. */
int ez_res_header(ez_res *res, const char *name, const char *value);
/* Body writers. They return -1 once the response passes the size limit; the server then sends 500. */
int ez_res_write(ez_res *res, const void *data, size_t len);
int ez_res_puts(ez_res *res, const char *s);
/* Writes text HTML-escaped (& < > " '). Use this for anything that came from a user. */
int ez_res_html(ez_res *res, const char *s, size_t len);
int ez_res_printf(ez_res *res, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

/* Redirects with status 301, 302, 303, 307 or 308 and an empty body. Headers already set, such as
 * cookies, are kept. location must not contain control characters. Returns 0 or -1, so a handler
 * can end with `return ez_res_redirect(res, 303, "/done");`. Only redirect to a URL you built or
 * checked yourself: a location taken straight from the request is an open redirect. */
int ez_res_redirect(ez_res *res, int status, const char *location);
/* Throws away the response so far and sends an error page for status (400 to 599), through the
 * status page handler if there is one. Headers added by middleware before it called
 * ez_call_next() are kept; headers the handler added are dropped. Returns 0, so a handler can end
 * with `return ez_res_error(res, 404);`. */
int ez_res_error(ez_res *res, int status);

typedef struct ez_cookie_opts {
    const char *path;      /* default "/" */
    const char *domain;    /* default: none, so only this host gets it */
    long max_age;          /* seconds; 0 means until the browser closes, -1 deletes the cookie */
    bool secure;           /* only send over HTTPS (always on in answers to HTTPS requests) */
    bool allow_script;     /* let page scripts read it (off by default: HttpOnly) */
    const char *same_site; /* "Lax" (default), "Strict" or "None" (needs secure or HTTPS) */
} ez_cookie_opts;
/* Adds a Set-Cookie header. opts may be NULL for the defaults. Refuses names that aren't tokens,
 * values with characters cookies can't carry (space, quote, comma, semicolon, backslash, control
 * characters), and SameSite=None without secure on a plain HTTP request. Returns 0 or -1. */
int ez_res_cookie(ez_res *res, const char *name, const char *value, const ez_cookie_opts *opts);

/* Typed writers, used by ez_res_out() and ez_res_raw() below and by .csp pages. A NULL string
 * writes nothing. Doubles are written with "%g". */
int ez_res_out_cstr(ez_res *res, const char *s);   /* escaped */
int ez_res_out_str(ez_res *res, ez_str s);         /* escaped */
int ez_res_raw_cstr(ez_res *res, const char *s);   /* as is */
int ez_res_raw_str(ez_res *res, ez_str s);         /* as is */
int ez_res_out_char(ez_res *res, char c);          /* escaped */
int ez_res_out_ll(ez_res *res, long long v);
int ez_res_out_ull(ez_res *res, unsigned long long v);
int ez_res_out_double(ez_res *res, double v);
int ez_res_out_bool(ez_res *res, bool v);          /* "true" or "false" */

#ifndef __cplusplus
/* Writes any string, ez_str, character, integer, bool or floating-point value, picking the writer
 * from the type. ez_res_out() HTML-escapes strings; ez_res_raw() writes them as they are. */
#define EZ_NUMERIC_WRITERS_                                                                       \
    _Bool: ez_res_out_bool, signed char: ez_res_out_ll, short: ez_res_out_ll, int: ez_res_out_ll,  \
    long: ez_res_out_ll, long long: ez_res_out_ll, unsigned char: ez_res_out_ull,                  \
    unsigned short: ez_res_out_ull, unsigned: ez_res_out_ull, unsigned long: ez_res_out_ull,       \
    unsigned long long: ez_res_out_ull, float: ez_res_out_double, double: ez_res_out_double,       \
    char: ez_res_out_char
#define ez_res_out(res, x)                                                                        \
    _Generic((x), char *: ez_res_out_cstr, const char *: ez_res_out_cstr,                         \
             ez_str: ez_res_out_str, EZ_NUMERIC_WRITERS_)((res), (x))
#define ez_res_raw(res, x)                                                                        \
    _Generic((x), char *: ez_res_raw_cstr, const char *: ez_res_raw_cstr,                         \
             ez_str: ez_res_raw_str, EZ_NUMERIC_WRITERS_)((res), (x))
#endif

/* ---- How requests run, and waiting ----
 * Handlers and pages are ordinary functions that return when the response is ready. When one has
 * to wait, for a database or another server, there are three ways to do it:
 *
 *   EZ_RUN_INLINE (the default): handlers run on the worker's own stack, and a call that waits
 *     (ez_wait_fd(), a database query) blocks the whole worker until it's done. The other workers
 *     carry on. Simple, and fine when waits are short, like queries on a local SQLite file.
 *   EZ_RUN_COROUTINE: each request runs on a small stack of its own. A call that waits pauses
 *     only that request; the worker serves other connections and picks it up again when the wait
 *     is over. Handlers are written exactly as for EZ_RUN_INLINE.
 *   Callbacks, in either mode: a handler calls ez_res_defer(), starts something, and returns; a
 *     callback finishes the response later and calls ez_defer_done().
 *
 * stack_size is the size of each request's stack in coroutine mode; 0 means 256 KB. Only touched
 * pages use memory. Running off the end of it crashes the worker (the master restarts it), so keep
 * big arrays off the stack. Returns 0, or -1 for an unknown mode. */
typedef enum ez_run_mode { EZ_RUN_INLINE = 0, EZ_RUN_COROUTINE } ez_run_mode;
int ez_set_run_mode(ez_app *app, ez_run_mode mode, size_t stack_size);

/* Events for ez_wait_fd() and ez_watch_fd(). */
enum { EZ_IO_READ = 1, EZ_IO_WRITE = 2, EZ_IO_ERROR = 4 };

/* Waits until fd is ready for events (EZ_IO_READ, EZ_IO_WRITE or both), or timeout_ms passes
 * (-1: no limit). In coroutine mode only the calling request waits; otherwise the calling process
 * blocks. Returns the events that are ready, possibly with EZ_IO_ERROR for a hang-up or error;
 * 0 when the time ran out; -1 on failure. Database drivers use this, so they work in every mode. */
int ez_wait_fd(int fd, int events, int timeout_ms);

/* Calls fn from the worker's event loop whenever fd is ready for events, until ez_unwatch().
 * For callback-style code; works in every run mode. Only in a worker: NULL during setup.
 * The callback runs on the worker's own stack, so it must not wait. */
typedef struct ez_watch ez_watch;
typedef void (*ez_watch_fn)(ez_watch *watch, int events, void *ctx);
ez_watch *ez_watch_fd(int fd, int events, ez_watch_fn fn, void *ctx);
int ez_watch_events(ez_watch *watch, int events); /* changes what it waits for; 0 or -1 */
void ez_unwatch(ez_watch *watch);                 /* safe from inside its own callback */

/* Lets a handler finish its response later, from a callback. Call it in the handler, start the
 * work, and return 0; the request and response stay valid until ez_defer_done(), which sends the
 * response (rc < 0 sends 500 instead). Once deferred, the request ends only with ez_defer_done(),
 * which must be called exactly once, and the handler's return value is ignored. Middleware code
 * after ez_call_next() runs when the handler returns, before the response is finished. NULL if the
 * request is already deferred or the handler has returned. */
typedef struct ez_defer ez_defer;
ez_defer *ez_res_defer(ez_req *req);
void ez_defer_done(ez_defer *defer, int rc);

/* ---- Sending a response in pieces ----
 * For a response that's too big to hold in memory, or that isn't all there yet: an export, a download
 * from somewhere else, live updates (text/event-stream). A handler sets the status and headers, calls
 * ez_res_stream(), and returns; the pieces follow.
 *
 *   static void more(ez_stream *out, void *ctx)
 *   {
 *       counter *c = ctx;
 *       while (c->i < c->n) {
 *           char line[32];
 *           int len = snprintf(line, sizeof line, "%ld\n", c->i++);
 *           if (ez_stream_write(out, line, (size_t)len) != 0)
 *               return;                   // enough for now: called again when it has gone
 *       }
 *       ez_stream_end(out);
 *   }
 *   static const ez_stream_events counting = { .ready = more };
 *   ...
 *       return ez_res_stream(req, res, -1, &counting, c) ? 0 : -1;
 *
 * Pieces can be written from anywhere in the same worker, not only from ready(): an ez_watch_fd()
 * callback, say. Writing only queues them, so it never waits. */
typedef struct ez_stream ez_stream;
typedef struct ez_stream_events {
    /* There's room for more: once the headers have gone, and then each time everything queued has
     * gone after an ez_stream_write() that returned 1. Runs like a handler: in coroutine mode it may
     * wait (for a database, say). May be NULL. */
    void (*ready)(ez_stream *stream, void *ctx);
    /* The stream is over, and can't be used after this. complete: all of it was sent; otherwise the
     * client went away, it was given up on, or the handler failed after starting it. Runs exactly once
     * for every stream, on the worker's own stack, so it must not wait. May be NULL. */
    void (*close)(ez_stream *stream, bool complete, void *ctx);
} ez_stream_events;

/* Makes the response a stream of length bytes, or of any length when it's -1. Replaces what was
 * written to the body before; ez_res_write() and the like fail afterwards. events must stay valid
 * while it lasts (a static struct is usual). The request, and memory from ez_req_alloc(), last until
 * close() has run. NULL outside a worker, or when the response already is a stream, a file or a
 * WebSocket. */
ez_stream *ez_res_stream(ez_req *req, ez_res *res, long long length, const ez_stream_events *events, void *ctx);
/* Queues a piece. Returns 0; or 1 when it took it, but that's enough until ready() is called; or -1,
 * taking nothing, when the stream is over, the piece goes past the length given, or the client has
 * fallen so far behind that the queue is full (16 MiB, the same limit as a response). */
int ez_stream_write(ez_stream *stream, const void *data, size_t len);
/* That was all of it. Short of the length given, it counts as ez_stream_abort(). */
void ez_stream_end(ez_stream *stream);
/* Something went wrong part way: sends what's queued, then closes the connection in a way that tells
 * the client it didn't get everything. */
void ez_stream_abort(ez_stream *stream);

/* ---- Logging ----
 * Writes a line to the server's log (standard error) with the time and the process it came from,
 * when level is no more detailed than --log-level. */
enum { EZ_LOG_ERROR = 0, EZ_LOG_WARN, EZ_LOG_INFO, EZ_LOG_DEBUG };
void ez_log(int level, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
/* Names this process in log lines (the master is "master", workers "w0", "w1", ...), for helper
 * processes an add-on starts. At most 15 characters are kept. */
void ez_log_process_name(const char *name);

/* ---- Views (used by .csp pages) ----
 * A view carries what a page hands to its layout: the rendered body, named sections and a few
 * string values such as the title. The fields are private; use the functions. */
#define EZ_VIEW_MAX_SECTIONS 8
#define EZ_VIEW_MAX_VARS     8
typedef struct ez_view {
    void *ctx; /* the ctx given to the pages' register function */
    ez_str body;
    struct {
        const char *name;
        ez_str html;
    } sections[EZ_VIEW_MAX_SECTIONS];
    size_t nsections;
    struct {
        const char *key, *value;
    } vars[EZ_VIEW_MAX_VARS];
    size_t nvars;
} ez_view;

typedef int (*ez_render_fn)(ez_req *req, ez_res *res, ez_view *view);

void ez_view_init(ez_view *view, void *ctx);
/* String values for the layout, such as "title". The value must stay valid for the request.
 * Setting a key again replaces it. Returns 0, or -1 when all EZ_VIEW_MAX_VARS are used. */
int ez_view_set(ez_view *view, const char *key, const char *value);
const char *ez_view_get(const ez_view *view, const char *key); /* NULL when not set */
/* Sets Content-Type to HTML, renders body, then renders layout (if not NULL) around it. When the
 * body redirects or calls ez_res_error(), the layout is skipped. */
int ez_view_render(ez_req *req, ez_res *res, ez_view *view, ez_render_fn body, ez_render_fn layout);
int ez_view_write_body(ez_res *res, const ez_view *view);
int ez_view_write_section(ez_res *res, const ez_view *view, const char *name);
bool ez_view_has_section(const ez_view *view, const char *name);
/* Capturing a section: everything written between begin and end is moved into the view. */
size_t ez_view_section_begin(ez_res *res);
int ez_view_section_end(ez_res *res, ez_view *view, const char *name, size_t mark);

#ifdef __cplusplus
}
#endif
#endif
