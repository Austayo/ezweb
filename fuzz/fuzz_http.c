/* libFuzzer harness: arbitrary bytes into the request parser, then through everything that runs on
 * a parsed request before a handler does (path splitting, routing, static path checks, query and
 * header lookups, response headers and log sanitising).
 *
 * The first input byte decides how the rest is split into reads, so the fuzzer also explores
 * requests arriving in pieces.
 *
 *   cmake --preset fuzz && cmake --build --preset fuzz
 *   build/fuzz/fuzz_http -max_total_time=60 fuzz/corpus-run fuzz/corpus */
#include "ez_internal.h"

#include <stdint.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

#define REQUIRE(cond)              \
    do {                           \
        if (!(cond))               \
            __builtin_trap();      \
    } while (0)

static int noop(ez_req *req, ez_res *res, void *ctx)
{
    (void)req;
    (void)res;
    (void)ctx;
    return 0;
}

static ez_router router;
static bool router_ready;

static void setup_router(void)
{
    ez_router_init(&router);
    REQUIRE(ez_router_add(&router, EZ_GET, "/", noop, NULL) == 0);
    REQUIRE(ez_router_add(&router, EZ_GET, "/hello/:name", noop, NULL) == 0);
    REQUIRE(ez_router_add(&router, EZ_POST, "/jobs/:id/notes", noop, NULL) == 0);
    REQUIRE(ez_router_add(&router, EZ_PUT, "/a/:b/:c/d", noop, NULL) == 0);
    REQUIRE(ez_router_add(&router, EZ_GET, "/static/*path", noop, NULL) == 0);
    REQUIRE(ez_router_add(&router, EZ_DELETE, "/*all", noop, NULL) == 0);
    router_ready = true;
}

/* A response may only contain CRLF line ends: a lone CR or LF would mean a header got through
 * with a line break in it. */
static void check_line_ends(const ez_buf *b)
{
    for (size_t i = 0; i < b->len; i++) {
        if (b->data[i] == '\r')
            REQUIRE(i + 1 < b->len && b->data[i + 1] == '\n');
        if (b->data[i] == '\n')
            REQUIRE(i > 0 && b->data[i - 1] == '\r');
    }
}

static void check_static_path(const ez_req *req)
{
    REQUIRE(req->wild_start <= req->nseg);
    char rel[256];
    ssize_t n = ez_static_rel_path(req->seg + req->wild_start, req->nseg - req->wild_start, rel, sizeof rel);
    if (n < 0)
        return;
    REQUIRE((size_t)n < sizeof rel && strlen(rel) == (size_t)n);
    /* Never absolute, never a dot segment or dotfile, never a backslash. */
    REQUIRE(n == 0 || rel[0] != '/');
    REQUIRE(rel[0] != '.');
    REQUIRE(strstr(rel, "/.") == NULL);
    REQUIRE(strstr(rel, "//") == NULL);
    REQUIRE(strchr(rel, '\\') == NULL);
    (void)ez_mime_type(rel);
}

static void check_response(ez_req *req, ez_arena *arena)
{
    ez_buf body, out;
    ez_buf_init(&body, 4096);
    ez_buf_init(&out, 32768);
    ez_res res;
    ez_res_init(&res, &body, arena);
    ez_res_html(&res, req->path.ptr, req->path.len);

    /* Echo request headers back as response headers: the bad ones must be refused. */
    for (size_t i = 0; i < req->nheaders && i < 8; i++) {
        char *name = ez_arena_strndup(arena, req->headers[i].name.ptr, req->headers[i].name.len);
        char *value = ez_arena_strndup(arena, req->headers[i].value.ptr, req->headers[i].value.len);
        if (name && value)
            (void)ez_res_header(&res, name, value);
    }
    char *raw = ez_arena_strndup(arena, req->target.ptr, req->target.len);
    if (raw)
        (void)ez_res_header(&res, "X-Target", raw); /* refused if it holds control characters */
    if (ez_res_serialize_head(&res, &out, req->keep_alive, req->http_minor, "Thu, 01 Jan 2026 00:00:00 GMT") == 0)
        check_line_ends(&out);
    ez_buf_free(&out);
    ez_buf_free(&body);
}

static void exercise_request(ez_http_parser *hp, ez_arena *arena)
{
    ez_req req;
    memset(&req, 0, sizeof req);
    req.arena = arena;
    bool ok = ez_http_parser_request(hp, &req);

    char logline[128];
    ez_log_sanitize(logline, sizeof logline, req.target.ptr, req.target.len);
    for (const char *p = logline; *p; p++)
        REQUIRE((unsigned char)*p >= 0x20 && *p != 0x7f && *p != '"' && *p != '\\');
    if (!ok)
        return;
    REQUIRE(req.path.len > 0 && req.path.ptr[0] == '/');
    REQUIRE(req.nheaders <= EZ_MAX_HEADERS);

    ez_str v;
    (void)ez_req_header(&req, "host", &v);
    (void)ez_req_header(&req, "content-type", NULL);
    (void)ez_req_query(&req, "q", &v);
    (void)ez_req_query(&req, "", &v);
    (void)ez_req_cookie(&req, "sid", &v);
    (void)ez_req_cookie(&req, "", &v);
    if (ez_req_form(&req, "name", &v))
        REQUIRE(v.ptr != NULL);

    if (ez_req_split_path(&req) == 0) {
        REQUIRE(req.nseg <= EZ_MAX_SEGMENTS);
        ez_handler fn;
        void *ctx;
        char allow[128];
        ez_route_result rr = ez_router_match(&router, &req, &fn, &ctx, allow, sizeof allow);
        if (rr == EZ_ROUTE_FOUND) {
            REQUIRE(fn == noop && req.nparams <= EZ_MAX_PARAMS);
            for (size_t i = 0; i < req.nparams; i++)
                REQUIRE(req.params[i].name.len > 0);
            if (ez_req_param(&req, "path", &v) || ez_req_param(&req, "all", &v))
                check_static_path(&req);
        } else if (rr == EZ_ROUTE_METHOD_NOT_ALLOWED) {
            REQUIRE(strlen(allow) > 0 && strlen(allow) < sizeof allow);
        }
    }
    check_response(&req, arena);
}

static bool same(ez_str a, ez_str b)
{
    return a.len == b.len && (a.len == 0 || memcmp(a.ptr, b.ptr, a.len) == 0);
}

/* A head that comes whole takes a shorter way through the parser. Whatever it is, that has to come to the same
 * as the long way: here in pieces that are too small to have a whole head in them. */
static void check_both_ways(const char *in, size_t size, size_t step, const ez_limits *limits)
{
    static ez_req a, b;
    ez_http_parser whole, pieces;
    ez_http_parser_init(&whole, limits);
    ez_http_parser_init(&pieces, limits);
    for (size_t off = 0; off < size;) {
        size_t used = 0, at = off;
        ez_parse_status st = ez_http_parser_feed(&whole, in + off, size - off, &used), st2 = EZ_PARSE_NEED_MORE;
        while (at < size && st2 == EZ_PARSE_NEED_MORE) {
            size_t k = 0;
            st2 = ez_http_parser_feed(&pieces, in + at, size - at < step ? size - at : step, &k);
            at += k;
        }
        REQUIRE(st == st2);
        REQUIRE(whole.why ? pieces.why && strcmp(whole.why, pieces.why) == 0 : !pieces.why);
        if (st != EZ_PARSE_DONE)
            break;
        off += used;
        REQUIRE(off == at);
        bool ok = ez_http_parser_request(&whole, &a);
        REQUIRE(ok == ez_http_parser_request(&pieces, &b));
        REQUIRE(a.method == b.method && same(a.method_name, b.method_name) && a.http_minor == b.http_minor);
        REQUIRE(a.keep_alive == b.keep_alive && a.nheaders == b.nheaders && same(a.body, b.body));
        REQUIRE(!ok || (same(a.target, b.target) && same(a.path, b.path) && same(a.query, b.query)));
        REQUIRE(ez_http_parser_is_upgrade(&whole) == ez_http_parser_is_upgrade(&pieces));
        REQUIRE(whole.expect_continue == pieces.expect_continue);
        for (size_t i = 0; i < a.nheaders; i++)
            REQUIRE(same(a.headers[i].name, b.headers[i].name) && same(a.headers[i].value, b.headers[i].value));
        ez_http_parser_next(&whole);
        ez_http_parser_next(&pieces);
    }
    ez_http_parser_free(&whole);
    ez_http_parser_free(&pieces);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!router_ready)
        setup_router();
    if (size < 1)
        return 0;
    static const char *const simd[] = { "none", "sse2", "avx2", "neon" };
    (void)ez_scan_use(simd[data[0] >> 6]); /* where there's no such thing, it stays as it was */
    size_t step = (size_t)data[0] % 64 + 1;
    const char *in = (const char *)data + 1;
    size--;

    ez_limits limits = { .max_header_bytes = 2048, .max_body_bytes = 2048, .max_headers = 16 };
    check_both_ways(in, size, step % 16 + 1, &limits);
    ez_http_parser hp;
    ez_http_parser_init(&hp, &limits);
    ez_arena arena;
    ez_arena_init(&arena, 1 << 16);

    size_t off = 0;
    int requests = 0;
    while (off < size && requests < 32) {
        size_t n = size - off < step ? size - off : step;
        size_t used = 0;
        ez_parse_status st = ez_http_parser_feed(&hp, in + off, n, &used);
        REQUIRE(used <= n);
        off += used;
        if (st == EZ_PARSE_NEED_MORE) {
            REQUIRE(used == n);
            continue;
        }
        if (st != EZ_PARSE_DONE)
            break; /* the connection would be closed */
        requests++;
        REQUIRE(hp.body.len <= limits.max_body_bytes);
        exercise_request(&hp, &arena);
        ez_arena_reset(&arena);
        ez_http_parser_next(&hp);
    }
    ez_http_parser_free(&hp);
    ez_arena_free(&arena);
    return 0;
}
