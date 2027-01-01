/* A test app for HTTPS. Used by tls_test.c.
 *
 * Environment: TLS_ORDER=aes|chacha picks the cipher order; TLS_13=1 refuses TLS 1.2; TLS_HSTS=n
 * sends Strict-Transport-Security; TLS_STATIC=dir serves dir at /files; TLS_SANDBOX=1 sandboxes
 * the workers; TLS_NO_ADDON=1 leaves the add-on out, so --tls-cert must fail; TLS_BEHIND=http://...
 * has an app behind this one for /behind. */
#include <ez/ez.h>
#include <ez/proxy.h>
#include <ez/sandbox.h>
#include <ez/tls.h>
#include <ez/websocket.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int hello_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    return ez_res_printf(res, "hello %d %s\n", (int)getpid(), ez_req_is_https(req) ? "https" : "http");
}

static int echo_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    ez_str body = ez_req_body(req);
    return ez_res_write(res, body.ptr, body.len);
}

static int cookie_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)req;
    (void)ctx;
    if (ez_res_cookie(res, "sid", "abc", NULL) != 0)
        return -1;
    return ez_res_puts(res, "cookie\n");
}

static int hold_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    ez_str ms;
    char num[16] = "0";
    if (ez_req_query(req, "ms", &ms) && ms.len < sizeof num)
        snprintf(num, sizeof num, "%.*s", (int)ms.len, ms.ptr);
    usleep((useconds_t)atol(num) * 1000);
    return ez_res_printf(res, "%d\n", (int)getpid());
}

static void ws_message(ez_ws *ws, const char *data, size_t len, bool text)
{
    ez_ws_send(ws, data, len, text);
}

/* /stream?n=...: n bytes in pieces, with their number in Content-Length when known=1; cut=1 gives up
 * at the end. */
typedef struct gen {
    long n, at;
    bool cut;
} gen;

static void generate(ez_stream *out, void *ctx)
{
    gen *g = ctx;
    char piece[7001];
    for (;;) {
        size_t k = g->n - g->at < (long)sizeof piece ? (size_t)(g->n - g->at) : sizeof piece;
        if (k == 0) {
            if (g->cut)
                ez_stream_abort(out);
            else
                ez_stream_end(out);
            return;
        }
        for (size_t i = 0; i < k; i++)
            piece[i] = (char)('a' + (g->at + (long)i) / 7 % 26);
        int rc = ez_stream_write(out, piece, k);
        g->at += rc >= 0 ? (long)k : 0;
        if (rc != 0)
            return;
    }
}

static int stream_page(ez_req *req, ez_res *res, void *ctx)
{
    static const ez_stream_events ev = { .ready = generate };
    (void)ctx;
    gen *g = ez_req_alloc(req, sizeof *g);
    ez_str n;
    if (!g || !ez_req_query(req, "n", &n))
        return -1;
    *g = (gen){ .n = atol(ez_req_strdup(req, n)), .cut = ez_req_query(req, "cut", &n) };
    return ez_res_stream(req, res, ez_req_query(req, "known", &n) ? g->n : -1, &ev, g) ? 0 : -1;
}

static const ez_ws_events ws_events = { .message = ws_message, .any_origin = true };

static int ws_route(ez_req *req, ez_res *res, void *ctx)
{
    return ez_ws_accept(req, res, ctx, NULL);
}

static int setup(ez_app *app)
{
    const char *order = getenv("TLS_ORDER");
    const char *hsts = getenv("TLS_HSTS");
    const char *tls13 = getenv("TLS_13");
    const char *dir = getenv("TLS_STATIC");
    const char *sandbox = getenv("TLS_SANDBOX");
    const char *no_addon = getenv("TLS_NO_ADDON");
    const char *behind = getenv("TLS_BEHIND");
    ez_tls_opts opts = {
        .order = !order                     ? EZ_TLS_ORDER_AUTO
                 : strcmp(order, "aes") == 0 ? EZ_TLS_ORDER_AES
                                             : EZ_TLS_ORDER_CHACHA,
        .tls13_only = tls13 && strcmp(tls13, "1") == 0,
        .hsts_max_age = hsts ? atol(hsts) : 0,
    };
    if (!(no_addon && strcmp(no_addon, "1") == 0) && ez_tls(app, &opts) != 0)
        return -1;
    if (ez_route(app, EZ_GET, "/hello", hello_page, NULL) != 0 ||
        ez_route(app, EZ_POST, "/echo", echo_page, NULL) != 0 ||
        ez_route(app, EZ_GET, "/cookie", cookie_page, NULL) != 0 ||
        ez_route(app, EZ_GET, "/hold", hold_page, NULL) != 0 ||
        ez_route(app, EZ_GET, "/stream", stream_page, NULL) != 0 ||
        ez_route(app, EZ_GET, "/ws", ws_route, (void *)&ws_events) != 0)
        return -1;
    if (dir && ez_static(app, "/files", dir) != 0)
        return -1;
    if (behind && ez_proxy(app, "/behind", behind, NULL) != 0)
        return -1;
    if (sandbox && strcmp(sandbox, "1") == 0 && ez_sandbox(app) != 0)
        return -1;
    return 0;
}

int main(int argc, char **argv)
{
    return ez_main(argc, argv, setup);
}
