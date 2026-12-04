/* Unit tests for the pieces that don't need a socket: memory, text helpers, request parsing,
 * routing, static path checks and response building. */
#include "ez_internal.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond)                                                                    \
    do {                                                                               \
        checks++;                                                                      \
        if (!(cond)) {                                                                 \
            failures++;                                                                \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #cond);   \
        }                                                                              \
    } while (0)

#define CHECK_STR(s, lit) CHECK(ez_str_eq_cstr((s), (lit)))

#define RUN(fn)                               \
    do {                                      \
        int before = failures;                \
        fn();                                 \
        printf("%s %s\n", failures == before ? "ok  " : "FAIL", #fn); \
    } while (0)

/* ---- memory ---- */

static void test_arena(void)
{
    ez_arena a;
    ez_arena_init(&a, 1 << 20);
    for (int i = 0; i < 2000; i++) {
        size_t n = (size_t)(i * 37 % 700) + 1;
        unsigned char *p = ez_arena_alloc(&a, n);
        CHECK(p != NULL);
        if (!p)
            break;
        CHECK(((uintptr_t)p % 16) == 0);
        memset(p, 0xab, n);
    }
    ez_arena_reset(&a);
    CHECK(a.total <= 4096);
    CHECK(ez_arena_alloc(&a, 100) != NULL);
    char *s = ez_arena_strndup(&a, "hello world", 5);
    CHECK(s && strcmp(s, "hello") == 0);
    ez_arena_free(&a);

    ez_arena small;
    ez_arena_init(&small, 8192);
    CHECK(ez_arena_alloc(&small, 10000) == NULL); /* over the limit */
    CHECK(ez_arena_alloc(&small, 1000) != NULL);
    CHECK(ez_arena_alloc(&small, SIZE_MAX) == NULL);
    ez_arena_free(&small);
}

static void test_buf(void)
{
    ez_buf b;
    ez_buf_init(&b, 10);
    CHECK(ez_buf_append(&b, "12345678", 8) == 0);
    CHECK(ez_buf_append(&b, "abc", 3) == -1); /* would pass the limit */
    CHECK(b.len == 8);
    CHECK(ez_buf_append(&b, "ab", 2) == 0);
    CHECK(b.len == 10 && memcmp(b.data, "12345678ab", 10) == 0);
    ez_buf_free(&b);

    ez_buf big;
    ez_buf_init(&big, 4096);
    CHECK(ez_buf_printf(&big, "%0600d", 7) == 0); /* longer than the 256-byte fast path */
    CHECK(big.len == 600 && big.data[599] == '7');
    ez_buf_trim(&big, 16);
    CHECK(big.data == NULL && big.len == 0);
    ez_buf_free(&big);
}

/* ---- text ---- */

static void test_percent_decode(void)
{
    char out[64];
    CHECK(ez_percent_decode("%41b%2fc", 8, out, false) == 4 && memcmp(out, "Ab/c", 4) == 0);
    CHECK(ez_percent_decode("a+b", 3, out, false) == 3 && memcmp(out, "a+b", 3) == 0);
    CHECK(ez_percent_decode("a+b", 3, out, true) == 3 && memcmp(out, "a b", 3) == 0);
    CHECK(ez_percent_decode("%4", 2, out, false) == -1);
    CHECK(ez_percent_decode("%zz", 3, out, false) == -1);
    CHECK(ez_percent_decode("abc%", 4, out, false) == -1);
}

static void test_html_escape(void)
{
    ez_buf b;
    ez_buf_init(&b, 1024);
    const char *in = "<a href=\"x\">'&'</a>";
    CHECK(ez_html_escape(&b, in, strlen(in)) == 0);
    const char *want = "&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;";
    CHECK(b.len == strlen(want) && memcmp(b.data, want, b.len) == 0);
    ez_buf_free(&b);
}

static void test_header_validation(void)
{
    CHECK(ez_is_token("X-Request-Id", 12));
    CHECK(!ez_is_token("Bad Name", 8));
    CHECK(!ez_is_token("Bad:Name", 8));
    CHECK(!ez_is_token("", 0));
    CHECK(ez_is_field_value("text/html; charset=utf-8\tok", 27));
    CHECK(!ez_is_field_value("a\r\nb", 4));
    CHECK(!ez_is_field_value("a\0b", 3));
}

/* ---- request parsing ---- */

static ez_limits test_limits(void)
{
    return (ez_limits){ .max_header_bytes = 4096, .max_body_bytes = 1024, .max_headers = 16 };
}

/* Feeds len bytes in pieces of `step`, like a slow network would deliver them. */
static ez_parse_status feed_in_steps(ez_http_parser *hp, const char *s, size_t len, size_t step,
                                     size_t *consumed)
{
    size_t off = 0;
    ez_parse_status st = EZ_PARSE_NEED_MORE;
    while (off < len) {
        size_t n = len - off < step ? len - off : step;
        size_t used = 0;
        st = ez_http_parser_feed(hp, s + off, n, &used);
        off += used;
        if (st != EZ_PARSE_NEED_MORE || used != n)
            break;
    }
    if (consumed)
        *consumed = off;
    return st;
}

static ez_parse_status parse_one(const char *s, ez_http_parser *hp, ez_req *req, ez_arena *arena)
{
    ez_limits l = test_limits();
    ez_http_parser_init(hp, &l);
    ez_arena_init(arena, 1 << 16);
    memset(req, 0, sizeof *req);
    req->arena = arena;
    size_t used;
    return feed_in_steps(hp, s, strlen(s), strlen(s), &used);
}

static void test_parse_get_any_split(void)
{
    const char *r = "GET /jobs/42?x=1&y=2 HTTP/1.1\r\nHost: shop\r\nX-Pad:   spaced value  \r\n"
                    "X-Empty:\r\n\r\n";
    size_t len = strlen(r);
    for (size_t step = 1; step <= len; step++) {
        ez_http_parser hp;
        ez_limits l = test_limits();
        ez_http_parser_init(&hp, &l);
        size_t used;
        ez_parse_status st = feed_in_steps(&hp, r, len, step, &used);
        CHECK(st == EZ_PARSE_DONE);
        CHECK(used == len);
        ez_arena a;
        ez_arena_init(&a, 1 << 16);
        ez_req req;
        memset(&req, 0, sizeof req);
        req.arena = &a;
        CHECK(ez_http_parser_request(&hp, &req));
        CHECK(req.method == EZ_GET);
        CHECK_STR(req.path, "/jobs/42");
        CHECK_STR(req.query, "x=1&y=2");
        ez_str v;
        CHECK(ez_req_header(&req, "host", &v) && ez_str_eq_cstr(v, "shop"));
        CHECK(ez_req_header(&req, "X-PAD", &v) && ez_str_eq_cstr(v, "spaced value"));
        CHECK(ez_req_header(&req, "x-empty", &v) && v.len == 0);
        CHECK(!ez_req_header(&req, "missing", NULL));
        CHECK(req.keep_alive);
        ez_arena_free(&a);
        ez_http_parser_free(&hp);
    }
}

static void test_parse_pipelined(void)
{
    const char *r = "GET /a HTTP/1.1\r\nHost: x\r\n\r\nGET /b HTTP/1.1\r\nHost: x\r\n\r\n";
    size_t len = strlen(r);
    ez_http_parser hp;
    ez_limits l = test_limits();
    ez_http_parser_init(&hp, &l);
    ez_arena a;
    ez_arena_init(&a, 1 << 16);
    ez_req req;
    memset(&req, 0, sizeof req);
    req.arena = &a;

    size_t used = 0;
    CHECK(ez_http_parser_feed(&hp, r, len, &used) == EZ_PARSE_DONE);
    CHECK(used == len / 2);
    CHECK(ez_http_parser_request(&hp, &req));
    CHECK_STR(req.path, "/a");
    ez_http_parser_next(&hp);

    size_t used2 = 0;
    CHECK(ez_http_parser_feed(&hp, r + used, len - used, &used2) == EZ_PARSE_DONE);
    CHECK(used2 == len - used);
    CHECK(ez_http_parser_request(&hp, &req));
    CHECK_STR(req.path, "/b");
    ez_arena_free(&a);
    ez_http_parser_free(&hp);
}

static void test_parse_bodies(void)
{
    ez_http_parser hp;
    ez_req req;
    ez_arena a;

    CHECK(parse_one("POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello", &hp, &req, &a) ==
          EZ_PARSE_DONE);
    CHECK(ez_http_parser_request(&hp, &req));
    CHECK(req.method == EZ_POST);
    CHECK_STR(req.body, "hello");
    ez_arena_free(&a);
    ez_http_parser_free(&hp);

    CHECK(parse_one("POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"
                    "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
                    &hp, &req, &a) == EZ_PARSE_DONE);
    CHECK(ez_http_parser_request(&hp, &req));
    CHECK_STR(req.body, "hello world");
    ez_arena_free(&a);
    ez_http_parser_free(&hp);

    /* Refused as soon as the headers say it's too big, before any of the body arrives. */
    CHECK(parse_one("POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 5000\r\n\r\n", &hp, &req, &a) ==
          EZ_PARSE_BODY_TOO_LARGE);
    ez_arena_free(&a);
    ez_http_parser_free(&hp);

    /* Chunked bodies are counted as they arrive. */
    char big[2048];
    int n = snprintf(big, sizeof big, "POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n500\r\n");
    memset(big + n, 'z', sizeof big - (size_t)n - 1);
    big[sizeof big - 1] = '\0';
    CHECK(parse_one(big, &hp, &req, &a) == EZ_PARSE_BODY_TOO_LARGE);
    ez_arena_free(&a);
    ez_http_parser_free(&hp);
}

static void test_parse_limits_and_attacks(void)
{
    ez_http_parser hp;
    ez_req req;
    ez_arena a;
    char big[8192];

    int n = snprintf(big, sizeof big, "GET / HTTP/1.1\r\nHost: x\r\nX-Big: ");
    memset(big + n, 'a', 5000);
    memcpy(big + n + 5000, "\r\n\r\n", 5);
    CHECK(parse_one(big, &hp, &req, &a) == EZ_PARSE_HEADERS_TOO_LARGE);
    ez_arena_free(&a);
    ez_http_parser_free(&hp);

    size_t o = (size_t)snprintf(big, sizeof big, "GET / HTTP/1.1\r\n");
    for (int i = 0; i < 20; i++)
        o += (size_t)snprintf(big + o, sizeof big - o, "X-H%d: v\r\n", i);
    snprintf(big + o, sizeof big - o, "\r\n");
    CHECK(parse_one(big, &hp, &req, &a) == EZ_PARSE_HEADERS_TOO_LARGE); /* more than 16 headers */
    ez_arena_free(&a);
    ez_http_parser_free(&hp);

    /* Request smuggling: both Content-Length and Transfer-Encoding. */
    CHECK(parse_one("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n"
                    "0\r\n\r\n",
                    &hp, &req, &a) == EZ_PARSE_BAD_REQUEST);
    ez_arena_free(&a);
    ez_http_parser_free(&hp);

    /* Two different Content-Lengths. */
    CHECK(parse_one("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\nabcde",
                    &hp, &req, &a) == EZ_PARSE_BAD_REQUEST);
    ez_arena_free(&a);
    ez_http_parser_free(&hp);

    CHECK(parse_one("HELLO THERE\r\n\r\n", &hp, &req, &a) == EZ_PARSE_BAD_REQUEST);
    ez_arena_free(&a);
    ez_http_parser_free(&hp);

    /* Header injection through a bare LF inside a header value. */
    CHECK(parse_one("GET / HTTP/1.1\r\nHost: x\r\nX-A: 1\nX-B: 2\r\n\r\n", &hp, &req, &a) != EZ_PARSE_DONE ||
          !ez_req_header(&req, "x-b", NULL));
    ez_arena_free(&a);
    ez_http_parser_free(&hp);

    /* Absolute-form targets are parsed, then refused as not being a path. */
    CHECK(parse_one("GET http://example.com/ HTTP/1.1\r\nHost: x\r\n\r\n", &hp, &req, &a) == EZ_PARSE_DONE);
    CHECK(!ez_http_parser_request(&hp, &req));
    ez_arena_free(&a);
    ez_http_parser_free(&hp);

    CHECK(parse_one("GET / HTTP/1.0\r\n\r\n", &hp, &req, &a) == EZ_PARSE_DONE);
    CHECK(ez_http_parser_request(&hp, &req));
    CHECK(!req.keep_alive);
    ez_arena_free(&a);
    ez_http_parser_free(&hp);
}

static void test_query(void)
{
    ez_arena a;
    ez_arena_init(&a, 1 << 16);
    ez_req req;
    memset(&req, 0, sizeof req);
    req.arena = &a;
    req.query = (ez_str){ "a=1&q=caf%C3%A9+au+lait&empty&bad=%zz&k%20x=y", 47 };
    req.query.len = strlen(req.query.ptr);
    ez_str v;
    CHECK(ez_req_query(&req, "q", &v) && ez_str_eq_cstr(v, "caf\xc3\xa9 au lait"));
    CHECK(ez_req_query(&req, "a", &v) && ez_str_eq_cstr(v, "1"));
    CHECK(ez_req_query(&req, "empty", &v) && v.len == 0);
    CHECK(!ez_req_query(&req, "bad", &v));
    CHECK(ez_req_query(&req, "k x", &v) && ez_str_eq_cstr(v, "y"));
    CHECK(!ez_req_query(&req, "missing", &v));
    ez_arena_free(&a);
}

/* ---- routing ---- */

static int dummy_handler(ez_req *req, ez_res *res, void *ctx)
{
    (void)req;
    (void)res;
    (void)ctx;
    return 0;
}

static int r_root, r_jobs, r_job, r_jobs_post, r_files, r_slash;

static int make_req(ez_req *req, ez_arena *a, ez_method m, const char *path)
{
    memset(req, 0, sizeof *req);
    req->arena = a;
    req->method = m;
    req->path = (ez_str){ path, strlen(path) };
    return ez_req_split_path(req);
}

static ez_route_result route(const ez_router *r, ez_method m, const char *path, void **ctx, ez_req *req,
                             ez_arena *a, char *allow)
{
    if (make_req(req, a, m, path) != 0)
        return (ez_route_result)-1;
    ez_handler fn;
    *ctx = NULL;
    return ez_router_match(r, req, &fn, ctx, allow, 96);
}

static void test_router(void)
{
    ez_router r;
    ez_router_init(&r);
    CHECK(ez_router_add(&r, EZ_GET, "/", dummy_handler, &r_root) == 0);
    CHECK(ez_router_add(&r, EZ_GET, "/jobs", dummy_handler, &r_jobs) == 0);
    CHECK(ez_router_add(&r, EZ_GET, "/jobs/:id", dummy_handler, &r_job) == 0);
    CHECK(ez_router_add(&r, EZ_POST, "/jobs", dummy_handler, &r_jobs_post) == 0);
    CHECK(ez_router_add(&r, EZ_GET, "/files/*rest", dummy_handler, &r_files) == 0);
    CHECK(ez_router_add(&r, EZ_GET, "/dir/", dummy_handler, &r_slash) == 0);
    CHECK(ez_router_add(&r, EZ_GET, "jobs", dummy_handler, NULL) == -1);
    CHECK(ez_router_add(&r, EZ_GET, "/a/*rest/b", dummy_handler, NULL) == -1);
    CHECK(ez_router_add(&r, EZ_GET, "/a/:", dummy_handler, NULL) == -1);
    CHECK(ez_router_add(&r, EZ_METHOD_OTHER, "/x", dummy_handler, NULL) == -1);

    ez_arena a;
    ez_arena_init(&a, 1 << 16);
    ez_req req;
    void *ctx;
    char allow[96];
    ez_str v;

    CHECK(route(&r, EZ_GET, "/", &ctx, &req, &a, allow) == EZ_ROUTE_FOUND && ctx == &r_root);
    CHECK(route(&r, EZ_GET, "/jobs", &ctx, &req, &a, allow) == EZ_ROUTE_FOUND && ctx == &r_jobs);
    CHECK(route(&r, EZ_POST, "/jobs", &ctx, &req, &a, allow) == EZ_ROUTE_FOUND && ctx == &r_jobs_post);
    CHECK(route(&r, EZ_HEAD, "/jobs", &ctx, &req, &a, allow) == EZ_ROUTE_FOUND && ctx == &r_jobs);
    CHECK(route(&r, EZ_DELETE, "/jobs", &ctx, &req, &a, allow) == EZ_ROUTE_METHOD_NOT_ALLOWED);
    CHECK(strcmp(allow, "GET, HEAD, POST") == 0);

    CHECK(route(&r, EZ_GET, "/jobs/a%20b", &ctx, &req, &a, allow) == EZ_ROUTE_FOUND && ctx == &r_job);
    CHECK(ez_req_param(&req, "id", &v) && ez_str_eq_cstr(v, "a b"));
    CHECK(route(&r, EZ_GET, "/jobs/", &ctx, &req, &a, allow) == EZ_ROUTE_NOT_FOUND); /* empty :id */
    CHECK(route(&r, EZ_GET, "/jobs/1/2", &ctx, &req, &a, allow) == EZ_ROUTE_NOT_FOUND);

    CHECK(route(&r, EZ_GET, "/files", &ctx, &req, &a, allow) == EZ_ROUTE_FOUND && ctx == &r_files);
    CHECK(ez_req_param(&req, "rest", &v) && v.len == 0 && req.wild_start == 1 && req.nseg == 1);
    CHECK(route(&r, EZ_GET, "/files/a/b%2Fc", &ctx, &req, &a, allow) == EZ_ROUTE_FOUND && ctx == &r_files);
    CHECK(ez_req_param(&req, "rest", &v) && ez_str_eq_cstr(v, "a/b%2Fc"));
    CHECK(req.wild_start == 1 && req.nseg == 3);

    CHECK(route(&r, EZ_GET, "/dir/", &ctx, &req, &a, allow) == EZ_ROUTE_FOUND && ctx == &r_slash);
    CHECK(route(&r, EZ_GET, "/dir", &ctx, &req, &a, allow) == EZ_ROUTE_NOT_FOUND);
    CHECK(route(&r, EZ_GET, "/nope", &ctx, &req, &a, allow) == EZ_ROUTE_NOT_FOUND);

    CHECK(make_req(&req, &a, EZ_GET, "/a%zz") == 400);
    char deep[200];
    size_t o = 0;
    for (int i = 0; i < 40; i++)
        o += (size_t)snprintf(deep + o, sizeof deep - o, "/x");
    CHECK(make_req(&req, &a, EZ_GET, deep) == 414);

    ez_arena_free(&a);
    ez_router_free(&r);
}

/* ---- static files ---- */

static ssize_t rel_path(const char *const *parts, size_t n, char *out, size_t cap)
{
    ez_str segs[16];
    for (size_t i = 0; i < n; i++)
        segs[i] = (ez_str){ parts[i], strlen(parts[i]) };
    return ez_static_rel_path(segs, n, out, cap);
}

static void test_static_paths(void)
{
    char out[64];
    const char *ok[] = { "css", "site.css" };
    CHECK(rel_path(ok, 2, out, sizeof out) == 12 && strcmp(out, "css/site.css") == 0);
    CHECK(rel_path(NULL, 0, out, sizeof out) == 0 && out[0] == '\0');
    const char *trailing[] = { "docs", "" };
    CHECK(rel_path(trailing, 2, out, sizeof out) == 4 && strcmp(out, "docs") == 0);

    const char *dotdot[] = { "a", "..", "etc" };
    CHECK(rel_path(dotdot, 3, out, sizeof out) == -1);
    const char *dot[] = { "." };
    CHECK(rel_path(dot, 1, out, sizeof out) == -1);
    const char *dotfile[] = { ".env" };
    CHECK(rel_path(dotfile, 1, out, sizeof out) == -1);
    const char *empty_mid[] = { "a", "", "b" };
    CHECK(rel_path(empty_mid, 3, out, sizeof out) == -1);
    const char *backslash[] = { "a\\b" };
    CHECK(rel_path(backslash, 1, out, sizeof out) == -1);
    const char *decoded_slash[] = { "a/b" };
    CHECK(rel_path(decoded_slash, 1, out, sizeof out) == -1);
    ez_str nul = { "a\0b", 3 };
    CHECK(ez_static_rel_path(&nul, 1, out, sizeof out) == -1);
    const char *too_long[] = { "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" };
    CHECK(rel_path(too_long, 1, out, sizeof out) == -1);

    CHECK(strcmp(ez_mime_type("css/site.CSS"), "text/css; charset=utf-8") == 0);
    CHECK(strcmp(ez_mime_type("a.tar.gz"), "application/octet-stream") == 0);
    CHECK(strcmp(ez_mime_type("dir.d/file"), "application/octet-stream") == 0);
}

/* ---- responses ---- */

static void test_response(void)
{
    ez_arena a;
    ez_arena_init(&a, 1 << 16);
    ez_buf body, out;
    ez_buf_init(&body, 64);
    ez_buf_init(&out, 4096);
    ez_res res;
    ez_res_init(&res, &body, &a);

    CHECK(ez_res_header(&res, "X-Ok", "fine") == 0);
    CHECK(ez_res_header(&res, "X-Bad", "a\r\nSet-Cookie: stolen=1") == -1);
    CHECK(ez_res_header(&res, "Bad Name", "v") == -1);
    CHECK(ez_res_header(&res, "content-length", "5") == -1);
    CHECK(ez_res_header(&res, "Connection", "keep-alive") == -1);
    CHECK(ez_res_puts(&res, "hi <b>") == 0);
    CHECK(ez_res_html(&res, "<b>", 3) == 0);
    CHECK(body.len == 15 && memcmp(body.data, "hi <b>&lt;b&gt;", 15) == 0);

    CHECK(ez_res_serialize_head(&res, &out, true, 1, "Thu, 01 Jan 2026 00:00:00 GMT") == 0);
    out.data[out.len - 1] = '\0'; /* overwrite the final '\n' to use string functions */
    CHECK(strncmp(out.data, "HTTP/1.1 200 OK\r\n", 17) == 0);
    CHECK(strstr(out.data, "\r\nContent-Length: 15\r\n") != NULL);
    CHECK(strstr(out.data, "\r\nContent-Type: text/plain; charset=utf-8\r\n") != NULL);
    CHECK(strstr(out.data, "\r\nX-Ok: fine\r\n") != NULL);
    CHECK(strstr(out.data, "Connection") == NULL);

    /* Going over the body limit marks the response failed. */
    char big[100];
    memset(big, 'x', sizeof big);
    CHECK(ez_res_write(&res, big, sizeof big) == -1);
    CHECK(res.failed);

    ez_res_reset_for_error(&res, 404);
    CHECK(res.status == 404 && res.nheaders == 0 && !res.failed);
    ez_buf_reset(&out);
    CHECK(ez_res_serialize_head(&res, &out, false, 1, "date") == 0);
    CHECK(memmem(out.data, out.len, "Connection: close\r\n", 19) != NULL);

    ez_res_reset_for_error(&res, 304);
    ez_buf_reset(&out);
    CHECK(ez_res_serialize_head(&res, &out, true, 1, "date") == 0);
    CHECK(memmem(out.data, out.len, "Content-Length", 14) == NULL);

    ez_buf_free(&body);
    ez_buf_free(&out);
    ez_arena_free(&a);
}

int main(void)
{
    RUN(test_arena);
    RUN(test_buf);
    RUN(test_percent_decode);
    RUN(test_html_escape);
    RUN(test_header_validation);
    RUN(test_parse_get_any_split);
    RUN(test_parse_pipelined);
    RUN(test_parse_bodies);
    RUN(test_parse_limits_and_attacks);
    RUN(test_query);
    RUN(test_router);
    RUN(test_static_paths);
    RUN(test_response);
    printf("%d checks, %d failed\n", checks, failures);
    return failures ? 1 : 0;
}
