/* Unit tests for the pieces that don't need a socket: memory, text helpers, request parsing,
 * routing, static path checks and response building. */
#include "ez_internal.h"
#include "ez/proxy.h"
#include "ez/crypto.h"
#include "ez/security.h"

#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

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

/* The status a request gets when fed in pieces of `step` bytes. Every refusal must say why. */
static int parse_status(const char *s, size_t len, size_t step)
{
    ez_limits l = test_limits();
    ez_http_parser hp;
    ez_http_parser_init(&hp, &l);
    int st = (int)feed_in_steps(&hp, s, len, step, NULL);
    if (st != EZ_PARSE_NEED_MORE && st != EZ_PARSE_DONE && hp.why == NULL)
        st = -1;
    ez_http_parser_free(&hp);
    return st;
}

/* Fed whole or one byte at a time, a request must get the same status (-2 if it doesn't). */
static int status_of_n(const char *s, size_t len)
{
    int whole = parse_status(s, len, len), bytes = parse_status(s, len, 1);
    return whole == bytes ? whole : -2;
}

static int status_of(const char *s)
{
    return status_of_n(s, strlen(s));
}

#define OK(s)  CHECK(status_of(s) == EZ_PARSE_DONE)
#define BAD(s) CHECK(status_of(s) == EZ_PARSE_BAD_REQUEST)
#define POST_HEAD "POST / HTTP/1.1\r\nHost: x\r\n"
#define CHUNKED POST_HEAD "Transfer-Encoding: chunked\r\n\r\n"

/* RFC 9112, read strictly: anything a proxy might read differently is refused. */
static void test_parse_strict(void)
{
    /* Lines end in CR LF, never CR or LF alone. */
    OK("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    BAD("GET / HTTP/1.1\nHost: x\r\n\r\n");
    BAD("GET / HTTP/1.1\r\nHost: x\n\r\n");
    BAD("GET / HTTP/1.1\r\nHost: x\r\n\n");
    BAD("GET / HTTP/1.1\r\nHost: x\rX-A: 1\r\n\r\n");
    BAD("GET / HTTP/1.1\r\nHost: x\r\r\n\r\n");
    /* Empty lines before a request are skipped (RFC 9112 section 2.2), as CR LF only. */
    OK("\r\n\r\nGET / HTTP/1.1\r\nHost: x\r\n\r\n");
    BAD("\nGET / HTTP/1.1\r\nHost: x\r\n\r\n");

    /* The request line: one space between parts, registered methods, HTTP/1.0 or 1.1 only. */
    BAD("get / HTTP/1.1\r\nHost: x\r\n\r\n");
    BAD("BREW / HTTP/1.1\r\nHost: x\r\n\r\n");
    BAD("GETGETGETGETGETGETGET / HTTP/1.1\r\nHost: x\r\n\r\n");
    BAD(" GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    BAD("GET  / HTTP/1.1\r\nHost: x\r\n\r\n");
    BAD("GET\t/ HTTP/1.1\r\nHost: x\r\n\r\n");
    BAD("GET / HTTP/1.1 \r\nHost: x\r\n\r\n");
    BAD("GET /a b HTTP/1.1\r\nHost: x\r\n\r\n");
    BAD("GET / HTTP/1.2\r\nHost: x\r\n\r\n");
    BAD("GET / HTTP/2.0\r\nHost: x\r\n\r\n");
    BAD("GET / HTTP/1.10\r\nHost: x\r\n\r\n");
    BAD("GET / http/1.1\r\nHost: x\r\n\r\n");
    BAD("GET /\r\n\r\n"); /* HTTP/0.9 */
    BAD("GET /caf\xc3\xa9 HTTP/1.1\r\nHost: x\r\n\r\n"); /* raw UTF-8 must be percent-encoded */
    BAD("GET /\x7f HTTP/1.1\r\nHost: x\r\n\r\n");
    OK("PROPFIND / HTTP/1.1\r\nHost: x\r\n\r\n");
    OK("MKCALENDAR / HTTP/1.1\r\nHost: x\r\n\r\n");

    /* Header lines. */
    BAD("GET / HTTP/1.1\r\nHost : x\r\n\r\n");
    BAD("GET / HTTP/1.1\r\nHost\t: x\r\n\r\n");
    BAD("GET / HTTP/1.1\r\nHost: x\r\nX-A: 1\r\n  2\r\n\r\n"); /* folded */
    BAD("GET / HTTP/1.1\r\n Host: x\r\n\r\n");
    BAD("GET / HTTP/1.1\r\n: x\r\n\r\n");
    BAD("GET / HTTP/1.1\r\nX(y): z\r\n\r\n");
    BAD("GET / HTTP/1.1\r\nHost: x\r\nNoColon\r\n\r\n");
    BAD("GET / HTTP/1.1\r\nHost: x\r\nX-A: a\x01" "b\r\n\r\n");
    BAD("GET / HTTP/1.1\r\nHost: x\r\nX-A: a\x7f\r\n\r\n");
    static const char nul[] = "GET / HTTP/1.1\r\nHost: x\r\nX-A: a\0b\r\n\r\n";
    CHECK(status_of_n(nul, sizeof nul - 1) == EZ_PARSE_BAD_REQUEST);
    OK("GET / HTTP/1.1\r\nHost: x\r\nX-A: caf\xc3\xa9\tok\r\n\r\n"); /* tabs and bytes over 0x7F are fine */
    BAD("GET / HTTP/1.1\r\nHost: x\r\nHost: y\r\n\r\n");

    /* Content-Length: plain digits, once. */
    BAD(POST_HEAD "Content-Length: +5\r\n\r\nhello");
    BAD(POST_HEAD "Content-Length: -1\r\n\r\n");
    BAD(POST_HEAD "Content-Length: 0x5\r\n\r\nhello");
    BAD(POST_HEAD "Content-Length: 5, 5\r\n\r\nhello");
    BAD(POST_HEAD "Content-Length: 5 5\r\n\r\nhello");
    BAD(POST_HEAD "Content-Length:\r\n\r\n");
    BAD(POST_HEAD "Content-Length: 5\r\nContent-Length: 5\r\n\r\nhello");
    OK(POST_HEAD "Content-Length: \t5\r\n\r\nhello");
    BAD(POST_HEAD "Content-Length: 5 \r\n\r\nhello"); /* no whitespace after framing headers */
    BAD(POST_HEAD "Content-Length: 5\t\r\n\r\nhello");
    BAD(POST_HEAD "Transfer-Encoding: chunked\t\r\n\r\n0\r\n\r\n");
    OK(POST_HEAD "Transfer-Encoding:\tchunked\r\n\r\n0\r\n\r\n");
    OK(POST_HEAD "content-LENGTH: 005\r\n\r\nhello");
    CHECK(status_of(POST_HEAD "Content-Length: 99999999999999999999999\r\n\r\n") == EZ_PARSE_BODY_TOO_LARGE);

    /* Transfer-Encoding: exactly "chunked", once, never with Content-Length or in HTTP/1.0. */
    OK(POST_HEAD "Transfer-Encoding: Chunked\r\n\r\n0\r\n\r\n");
    BAD(POST_HEAD "Transfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n");
    BAD(POST_HEAD "Transfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n");
    BAD(POST_HEAD "Transfer-Encoding: identity\r\n\r\n");
    BAD(POST_HEAD "Transfer-Encoding: xchunked\r\n\r\n0\r\n\r\n");
    BAD(POST_HEAD "Transfer-Encoding: chunked\x0b\r\n\r\n0\r\n\r\n");
    BAD(POST_HEAD "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n");
    BAD(POST_HEAD "Transfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n");
    BAD("POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n");

    /* Chunked framing. */
    OK(CHUNKED "5;name=value;q=\"a b\"\r\nhello\r\n0\r\n\r\n");
    OK(CHUNKED "5;a;b=c\r\nhello\r\n0;last\r\n\r\n");
    OK(CHUNKED "5;a=\"x\\\"y\\\\\"\r\nhello\r\n0\r\n\r\n");
    BAD(CHUNKED "5;\r\nhello\r\n0\r\n\r\n");
    BAD(CHUNKED "5;=b\r\nhello\r\n0\r\n\r\n");
    BAD(CHUNKED "5;a=\r\nhello\r\n0\r\n\r\n");
    BAD(CHUNKED "5;a b\r\nhello\r\n0\r\n\r\n");
    BAD(CHUNKED "5; a\r\nhello\r\n0\r\n\r\n");
    BAD(CHUNKED "5 ;a\r\nhello\r\n0\r\n\r\n");
    BAD(CHUNKED "5;a =b\r\nhello\r\n0\r\n\r\n");
    BAD(CHUNKED "5;a=b<\r\nhello\r\n0\r\n\r\n");
    BAD(CHUNKED "5;a=\"x\r\nhello\r\n0\r\n\r\n");
    BAD(CHUNKED "5;a=\"x\"y\r\nhello\r\n0\r\n\r\n");
    OK(CHUNKED "5\r\nhello\r\n0\r\nX-Trailer: 1\r\nY: 2\r\n\r\n");
    OK(CHUNKED "0000000000000005\r\nhello\r\n0\r\n\r\n");
    BAD(CHUNKED "00000000000000005\r\nhello\r\n0\r\n\r\n"); /* 17 digits */
    BAD(CHUNKED "\r\nhello\r\n0\r\n\r\n");
    BAD(CHUNKED "5 \r\nhello\r\n0\r\n\r\n");
    BAD(CHUNKED " 5\r\nhello\r\n0\r\n\r\n");
    BAD(CHUNKED "0x5\r\nhello\r\n0\r\n\r\n");
    BAD(CHUNKED "-5\r\nhello\r\n0\r\n\r\n");
    BAD(CHUNKED "5\nhello\r\n0\r\n\r\n");
    BAD(CHUNKED "5;ext\nhello\r\n0\r\n\r\n");
    BAD(CHUNKED "5\r\nhelloX\r\n0\r\n\r\n");
    BAD(CHUNKED "5\r\nhello\n0\r\n\r\n");
    BAD(CHUNKED "5\r\nhello0\r\n\r\n");
    BAD(CHUNKED "5\r\nhello\r\n0\r\nX-T: 1\n\r\n");
    BAD(CHUNKED "5\r\nhello\r\n0\r\nX-T: 1\r\n folded\r\n\r\n");
    BAD(CHUNKED "5\r\nhello\r\n0\r\nX-T : 1\r\n\r\n");
    BAD(CHUNKED "5\r\nhello\r\n0\r\nContent-Length: 5\r\n\r\n");
    BAD(CHUNKED "5\r\nhello\r\n0\r\ntransfer-encoding: chunked\r\n\r\n");
    BAD(CHUNKED "5\r\nhello\r\n0\r\nHost: elsewhere\r\n\r\n");
    OK(CHUNKED "5\r\nhello\r\n0\r\nX-Content-Length-Was: 5\r\n\r\n");
    BAD(CHUNKED "5\r\nhello\r\n0\r\n\n");

    /* Incomplete requests wait for more. */
    CHECK(status_of("GET / HTTP/1.1\r\nHost: x\r\n") == EZ_PARSE_NEED_MORE);
    CHECK(status_of(CHUNKED "5\r\nhello\r\n0\r\n") == EZ_PARSE_NEED_MORE);
}

static void test_parse_semantics(void)
{
    ez_http_parser hp;
    ez_req req;
    ez_arena a;
    ez_str v;

    /* Chunk extensions are skipped and trailers dropped. */
    CHECK(parse_one(CHUNKED "5;x=y\r\nhello\r\n0\r\nX-Trailer: 1\r\n\r\n", &hp, &req, &a) == EZ_PARSE_DONE);
    CHECK(ez_http_parser_request(&hp, &req));
    CHECK_STR(req.body, "hello");
    CHECK(!ez_req_header(&req, "x-trailer", NULL));
    ez_arena_free(&a);
    ez_http_parser_free(&hp);

    /* Keep-alive: HTTP/1.1 unless "close"; HTTP/1.0 only with "keep-alive". */
    CHECK(parse_one("GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n", &hp, &req, &a) == EZ_PARSE_DONE);
    CHECK(ez_http_parser_request(&hp, &req) && req.keep_alive && req.http_minor == 0);
    ez_arena_free(&a);
    ez_http_parser_free(&hp);
    CHECK(parse_one("GET / HTTP/1.1\r\nHost: x\r\nConnection: Keep-Alive, close\r\n\r\n", &hp, &req, &a) ==
          EZ_PARSE_DONE);
    CHECK(ez_http_parser_request(&hp, &req) && !req.keep_alive);
    ez_arena_free(&a);
    ez_http_parser_free(&hp);
    /* When in doubt, close: "close" counts next to a tab, "keep-alive" doesn't. */
    CHECK(parse_one("GET / HTTP/1.1\r\nHost: x\r\nConnection: x,\tclose\t\r\n\r\n", &hp, &req, &a) ==
          EZ_PARSE_DONE);
    CHECK(ez_http_parser_request(&hp, &req) && !req.keep_alive);
    ez_arena_free(&a);
    ez_http_parser_free(&hp);
    CHECK(parse_one("GET / HTTP/1.0\r\nConnection: keep-alive\t,x\r\n\r\n", &hp, &req, &a) == EZ_PARSE_DONE);
    CHECK(ez_http_parser_request(&hp, &req) && !req.keep_alive);
    ez_arena_free(&a);
    ez_http_parser_free(&hp);
    CHECK(parse_one("GET / HTTP/1.0\r\nConnection: x,  keep-alive \r\n\r\n", &hp, &req, &a) == EZ_PARSE_DONE);
    CHECK(ez_http_parser_request(&hp, &req) && req.keep_alive);
    ez_arena_free(&a);
    ez_http_parser_free(&hp);
    BAD("CONNECT /x HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\nhi");
    OK("CONNECT /x HTTP/1.1\r\nHost: x\r\n\r\n");

    /* Upgrade needs both the Upgrade header and the "upgrade" connection option. */
    CHECK(parse_one("GET / HTTP/1.1\r\nHost: x\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n", &hp,
                    &req, &a) == EZ_PARSE_DONE);
    CHECK(ez_http_parser_is_upgrade(&hp));
    ez_arena_free(&a);
    ez_http_parser_free(&hp);
    CHECK(parse_one("GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n\r\n", &hp, &req, &a) == EZ_PARSE_DONE);
    CHECK(!ez_http_parser_is_upgrade(&hp));
    ez_arena_free(&a);
    ez_http_parser_free(&hp);
    CHECK(parse_one("GET / HTTP/1.1\r\nHost: x\r\nConnection: upgrade\r\nUpgrade: \r\n\r\n", &hp, &req, &a) ==
          EZ_PARSE_DONE);
    CHECK(!ez_http_parser_is_upgrade(&hp));
    ez_arena_free(&a);
    ez_http_parser_free(&hp);

    /* Method names. */
    CHECK(parse_one("PROPFIND /f HTTP/1.1\r\nHost: x\r\n\r\n", &hp, &req, &a) == EZ_PARSE_DONE);
    CHECK(ez_http_parser_request(&hp, &req) && req.method == EZ_METHOD_OTHER);
    CHECK_STR(req.method_name, "PROPFIND");
    ez_arena_free(&a);
    ez_http_parser_free(&hp);
    CHECK(parse_one("HEAD /f HTTP/1.1\r\nHost: x\r\n\r\n", &hp, &req, &a) == EZ_PARSE_DONE);
    CHECK(ez_http_parser_request(&hp, &req) && req.method == EZ_HEAD);
    CHECK_STR(req.method_name, "HEAD");
    CHECK(ez_req_header(&req, "host", &v) && ez_str_eq_cstr(v, "x"));
    ez_arena_free(&a);
    ez_http_parser_free(&hp);

    /* "100 Continue" is only owed when a body is coming over HTTP/1.1. */
    CHECK(parse_one(POST_HEAD "Expect: 100-continue\r\nContent-Length: 5\r\n\r\n", &hp, &req, &a) ==
          EZ_PARSE_NEED_MORE);
    CHECK(hp.headers_done && hp.expect_continue);
    ez_arena_free(&a);
    ez_http_parser_free(&hp);
    CHECK(parse_one("GET / HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\n\r\n", &hp, &req, &a) == EZ_PARSE_DONE);
    CHECK(!hp.expect_continue);
    ez_arena_free(&a);
    ez_http_parser_free(&hp);
    CHECK(parse_one("POST / HTTP/1.0\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n", &hp, &req, &a) ==
          EZ_PARSE_NEED_MORE);
    CHECK(!hp.expect_continue);
    ez_arena_free(&a);
    ez_http_parser_free(&hp);

    /* A request ends where its body ends; feeding more returns DONE, using nothing, until next(). */
    const char *two = POST_HEAD "Content-Length: 2\r\n\r\nhi\x01junk";
    ez_limits l = test_limits();
    ez_http_parser_init(&hp, &l);
    size_t used = 0;
    CHECK(ez_http_parser_feed(&hp, two, strlen(two), &used) == EZ_PARSE_DONE);
    CHECK(used == strlen(two) - 5);
    size_t again = 99;
    CHECK(ez_http_parser_feed(&hp, two + used, strlen(two) - used, &again) == EZ_PARSE_DONE && again == 0);
    ez_http_parser_next(&hp);
    CHECK(ez_http_parser_feed(&hp, two + used, strlen(two) - used, &again) == EZ_PARSE_BAD_REQUEST);
    CHECK(hp.why != NULL);
    ez_http_parser_free(&hp);

    /* Exactly at the limits is fine. */
    char big[4096];
    size_t o = (size_t)snprintf(big, sizeof big, "GET / HTTP/1.1\r\n");
    for (int i = 0; i < 16; i++)
        o += (size_t)snprintf(big + o, sizeof big - o, "X-H%d: v\r\n", i);
    snprintf(big + o, sizeof big - o, "\r\n");
    OK(big);
    o = (size_t)snprintf(big, sizeof big, POST_HEAD "Content-Length: 1024\r\n\r\n");
    memset(big + o, 'b', 1024);
    big[o + 1024] = '\0';
    OK(big);
    o = (size_t)snprintf(big, sizeof big, POST_HEAD "Content-Length: 1025\r\n\r\n");
    CHECK(status_of(big) == EZ_PARSE_BODY_TOO_LARGE);
}

/* Exactly the token characters of RFC 9110 5.6.2 may appear in a header name. */
static void test_parse_header_name_bytes(void)
{
    static const char tchars[] = "!#$%&'*+-.^_`|~0123456789"
                                 "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    int bad = 0;
    for (unsigned b = 0; b < 256; b++) {
        if (b == ':')
            continue; /* "X:Y: v" is a valid header named X */
        char req[64];
        int n = snprintf(req, sizeof req, "GET / HTTP/1.1\r\nHost: x\r\nX%cY: v\r\n\r\n", (char)b);
        bool want = b != 0 && memchr(tchars, (int)b, sizeof tchars - 1) != NULL;
        int st = parse_status(req, (size_t)n, (size_t)n);
        bad += want ? st != EZ_PARSE_DONE : st != EZ_PARSE_BAD_REQUEST;
    }
    CHECK(bad == 0);
}

/* Nothing from one request leaks into the next on the same connection. */
static void test_parse_next_resets(void)
{
    const char *r = "POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\nExpect: 100-continue\r\n"
                    "Connection: upgrade, close\r\nUpgrade: websocket\r\n\r\nhi"
                    "POST /b HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"
                    "GET /c HTTP/1.1\r\nHost: x\r\n\r\n";
    size_t len = strlen(r);
    ez_http_parser hp;
    ez_limits l = test_limits();
    ez_http_parser_init(&hp, &l);
    ez_arena a;
    ez_arena_init(&a, 1 << 16);
    static ez_req req;
    const char *paths[] = { "/a", "/b", "/c" }, *bodies[] = { "hi", "abc", "" };
    size_t off = 0;
    for (int i = 0; i < 3; i++) {
        size_t used = 0;
        CHECK(ez_http_parser_feed(&hp, r + off, len - off, &used) == EZ_PARSE_DONE);
        off += used;
        memset(&req, 0, sizeof req);
        req.arena = &a;
        CHECK(ez_http_parser_request(&hp, &req));
        CHECK_STR(req.path, paths[i]);
        CHECK_STR(req.body, bodies[i]);
        CHECK(req.nheaders == (i == 0 ? 5u : i == 1 ? 2u : 1u));
        CHECK(req.keep_alive == (i != 0));
        CHECK(ez_http_parser_is_upgrade(&hp) == (i == 0));
        CHECK(!hp.expect_continue || i == 0);
        ez_http_parser_next(&hp);
    }
    CHECK(off == len);
    ez_arena_free(&a);
    ez_http_parser_free(&hp);
}

/* A chunked request with extensions and trailers, then a pipelined one, split at every size. */
static void test_parse_chunked_any_split(void)
{
    const char *r = "POST /up HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"
                    "4;a=1\r\nWiki\r\n5\r\npedia\r\nE\r\n in\r\n\r\nchunks.\r\n0\r\nX-Sum: 1\r\n\r\n"
                    "GET /next HTTP/1.1\r\nHost: x\r\n\r\n";
    size_t len = strlen(r);
    size_t first = (size_t)(strstr(r, "GET /next") - r);
    for (size_t step = 1; step <= len; step++) {
        ez_http_parser hp;
        ez_limits l = test_limits();
        ez_http_parser_init(&hp, &l);
        size_t used;
        CHECK(feed_in_steps(&hp, r, len, step, &used) == EZ_PARSE_DONE);
        CHECK(used == first);
        ez_arena a;
        ez_arena_init(&a, 1 << 16);
        ez_req req;
        memset(&req, 0, sizeof req);
        req.arena = &a;
        CHECK(ez_http_parser_request(&hp, &req));
        CHECK_STR(req.body, "Wikipedia in\r\n\r\nchunks.");
        CHECK(req.nheaders == 2);
        ez_arena_free(&a);
        ez_http_parser_free(&hp);
    }
}

/* ---- SIMD scanning ---- */

static const char *const scan_versions[] = { "none", "sse2", "avx2", "neon" };

static uint32_t rng_state = 12345;
static uint32_t rng(void)
{
    rng_state = rng_state * 1103515245u + 12345u;
    return rng_state >> 8;
}

/* How many scan results differ from plain C for this buffer, over every length up to n. */
static int scan_mismatches(const unsigned char *buf, size_t from, size_t n)
{
    int bad = 0;
    for (size_t len = from; len <= n; len++) {
        bad += ez_scan_target(buf, len) != ez_scan_target_scalar(buf, len);
        bad += ez_scan_value(buf, len) != ez_scan_value_scalar(buf, len);
        bad += ez_scan_html(buf, len) != ez_scan_html_scalar(buf, len);
    }
    return bad;
}

/* Every vector version agrees with plain C for every byte value at every position, at every
 * length (so in whole blocks and in the plain C tail), and on random mixed input. */
static void test_scan_matches_plain_c(void)
{
    const char *start = ez_scan_simd();
    unsigned char buf[96];
    for (size_t k = 0; k < sizeof scan_versions / sizeof scan_versions[0]; k++) {
        if (!ez_scan_use(scan_versions[k]))
            continue;
        printf("     scan version %s\n", scan_versions[k]);
        int bad = 0;
        memset(buf, 'a', sizeof buf);
        bad += scan_mismatches(buf, 0, 80);
        for (unsigned b = 0; b < 256; b++) {
            for (size_t pos = 0; pos < 72; pos++) {
                memset(buf, 'a', sizeof buf);
                buf[pos] = (unsigned char)b;
                bad += scan_mismatches(buf, pos, 80);
            }
        }
        static const unsigned char mix[] = "aZ09 \t~!\"&'<>/?=%\x7f\x80\xff\r\n\x01";
        for (int round = 0; round < 3000; round++) {
            size_t n = rng() % sizeof buf;
            for (size_t i = 0; i < n; i++)
                buf[i] = rng() % 8 ? mix[rng() % 4] : mix[rng() % (sizeof mix - 1)];
            bad += scan_mismatches(buf, n, n);
        }
        CHECK(bad == 0);
    }
    CHECK(ez_scan_use(start));
    CHECK(strcmp(ez_scan_simd(), start) == 0);
}

/* ---- A whole head at once, and in pieces ---- */

/* What the parser makes of in, all at once or a byte at a time, which never has a whole head to go by. In
 * memory of exactly its size, so that the sanitizers see it when anything reads past the end. */
static ez_parse_status parse_as(ez_http_parser *hp, const ez_limits *l, const char *in, size_t n, bool whole, size_t *used)
{
    char *exact = malloc(n ? n : 1);
    memcpy(exact, in, n);
    ez_http_parser_init(hp, l);
    *used = 0;
    ez_parse_status st = feed_in_steps(hp, exact, n, whole ? n : 1, used);
    free(exact);
    return st;
}

static bool str_same(ez_str a, ez_str b)
{
    return a.len == b.len && (a.len == 0 || memcmp(a.ptr, b.ptr, a.len) == 0);
}

/* Whether both ways come to the same, down to the reason when it's refused. */
static bool same_both_ways(const ez_limits *l, const char *in, size_t n)
{
    static ez_http_parser a, b;
    static ez_req ra, rb;
    size_t used_a, used_b;
    ez_parse_status st = parse_as(&a, l, in, n, true, &used_a);
    bool same = st == parse_as(&b, l, in, n, false, &used_b) && a.fail == b.fail &&
                (a.why ? b.why && strcmp(a.why, b.why) == 0 : !b.why) && a.in_message == b.in_message;
    if (same && st == EZ_PARSE_DONE) {
        bool ok = ez_http_parser_request(&a, &ra);
        same = used_a == used_b && ok == ez_http_parser_request(&b, &rb) && ra.method == rb.method &&
               str_same(ra.method_name, rb.method_name) && ra.http_minor == rb.http_minor &&
               ra.keep_alive == rb.keep_alive && ra.nheaders == rb.nheaders && str_same(ra.body, rb.body) &&
               ez_http_parser_is_upgrade(&a) == ez_http_parser_is_upgrade(&b) &&
               a.expect_continue == b.expect_continue && a.chunked == b.chunked &&
               (!ok || (str_same(ra.target, rb.target) && str_same(ra.path, rb.path) && str_same(ra.query, rb.query)));
        for (size_t i = 0; same && i < ra.nheaders; i++)
            same = str_same(ra.headers[i].name, rb.headers[i].name) && str_same(ra.headers[i].value, rb.headers[i].value);
    }
    ez_http_parser_free(&a);
    ez_http_parser_free(&b);
    return same;
}

/* A head that comes whole takes a shorter way through the parser (whole_head()). It has to come to the same as
 * the long way for anything at all, or requests could be smuggled past one of them: so here are some requests
 * with each of their bytes replaced, left out, or with another one before it. */
static void test_whole_head(void)
{
    static const char *const requests[] = {
        "GET /jobs/42?x=1 HTTP/1.1\r\nHost: shop\r\nX-Pad:   spaced  \r\nX-Empty:\r\nA_b.c~!: \t1\t\r\n\r\n",
        "POST /a HTTP/1.1\r\nHost:b\r\nContent-Length: 11\r\nConnection: keep-alive, Upgrade\r\nExpect: 100-continue\r\n\r\nhello\r\n\r\nyou",
        "PUT /a HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0A;a=b\r\n0123456789\r\n0\r\nT: v\r\n\r\nGET / HTTP/1.0\r\n\r\n",
        "GET / HTTP/1.0\r\n\r\n",
        "OPTIONS * HTTP/1.1\r\nhost: a-name-that-is-longer-than-one-block-of-32-bytes.example.com\r\n"
        "A-Header-Name-That-Is-Longer-Than-A-Block: and a value that is longer than one, and than two of them as well\r\n"
        "Upgrade: h2c\r\nCONNECTION: close\r\n\r\n",
    };
    static const unsigned char others[] = "\0\t\n\r !\"/09:;<=AZ[_`az{~\x7f\x80\xff-,?";
    const size_t nothers = sizeof others - 1;
    const char *start = ez_scan_simd();
    const ez_limits l = test_limits();
    char buf[512];
    for (size_t k = 0; k < sizeof scan_versions / sizeof scan_versions[0]; k++) {
        if (!ez_scan_use(scan_versions[k]))
            continue;
        int bad = 0;
        for (size_t r = 0; r < sizeof requests / sizeof requests[0]; r++) {
            const char *in = requests[r];
            const size_t n = strlen(in);
            size_t used;
            static ez_http_parser hp;
            CHECK(parse_as(&hp, &l, in, n, true, &used) == EZ_PARSE_DONE);
            CHECK(hp.head.len >= (size_t)(strstr(in, "\r\n\r\n") - in) + 4); /* it did go the short way, which keeps all of it */
            ez_http_parser_free(&hp);
            bad += !same_both_ways(&l, in, n);
            for (size_t at = 0; at < n; at++) {
                bad += !same_both_ways(&l, in, at); /* cut short */
                memcpy(buf, in, at);
                memcpy(buf + at, in + at + 1, n - at - 1);
                bad += !same_both_ways(&l, buf, n - 1);
                for (size_t o = 0; o < nothers; o++) {
                    memcpy(buf, in, n);
                    buf[at] = (char)others[o];
                    bad += !same_both_ways(&l, buf, n);
                    memcpy(buf + at + 1, in + at, n - at);
                    bad += !same_both_ways(&l, buf, n + 1);
                }
            }
            /* Values that are empty, or nothing but whitespace. */
            static const char *const names[] = { "Content-Length", "Transfer-Encoding", "Connection", "Host", "Expect", "Upgrade", "X" };
            static const char *const values[] = { "", " ", "\t", "  ", " \t ", " 0", "0 ", " 0\t", " close\t", "\tkeep-alive" };
            for (size_t i = 0; r == 0 && i < sizeof names / sizeof names[0]; i++) {
                for (size_t v = 0; v < sizeof values / sizeof values[0]; v++) {
                    int m = snprintf(buf, sizeof buf, "POST / HTTP/1.1\r\n%s:%s\r\n\r\n", names[i], values[v]);
                    bad += !same_both_ways(&l, buf, (size_t)m);
                }
            }
            /* Around every limit. */
            for (size_t max = 0; max < n + 2 * EZ_HEAD_PAD; max++) {
                ez_limits tight = { .max_header_bytes = max, .max_body_bytes = 1024, .max_headers = 16 };
                bad += !same_both_ways(&tight, in, n);
                tight = (ez_limits){ .max_header_bytes = 4096, .max_body_bytes = max, .max_headers = max % 7 };
                bad += !same_both_ways(&tight, in, n);
            }
        }
        CHECK(bad == 0);

        /* Where a head ends: for every length, in input that's mostly line ends. */
        bad = 0;
        for (int round = 0; round < 20000; round++) {
            size_t n = rng() % 120;
            unsigned char *p = malloc(n ? n : 1);
            for (size_t i = 0; i < n; i++)
                p[i] = (unsigned char)(rng() % 7 == 0 ? 'x' : i % 2 ? '\n' : '\r');
            if (round % 2)
                for (size_t i = 0; i < n; i++)
                    p[i] = rng() % 3 ? p[i] : 'x';
            const unsigned char *e = n ? memmem(p, n, "\r\n\r\n", 4) : NULL;
            bad += ez_scan_head_end(p, n) != (e ? (size_t)(e - p) + 4 : 0);
            free(p);
        }
        CHECK(bad == 0);
    }
    CHECK(ez_scan_use(start));
}

static void naive_escape(ez_buf *b, const char *s, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        switch (s[i]) {
        case '&': ez_buf_puts(b, "&amp;"); break;
        case '<': ez_buf_puts(b, "&lt;"); break;
        case '>': ez_buf_puts(b, "&gt;"); break;
        case '"': ez_buf_puts(b, "&quot;"); break;
        case '\'': ez_buf_puts(b, "&#39;"); break;
        default: ez_buf_append(b, s + i, 1); break;
        }
    }
}

/* The parser and HTML escaping give the same results whichever scan version is in use. */
static void test_each_scan_version(void)
{
    const char *start = ez_scan_simd();
    for (size_t k = 0; k < sizeof scan_versions / sizeof scan_versions[0]; k++) {
        if (!ez_scan_use(scan_versions[k]))
            continue;
        test_parse_get_any_split();
        test_parse_chunked_any_split();
        test_parse_strict();

        static const char pick[] = "abcdefgh <>&\"'xyz";
        char s[200];
        int bad = 0;
        for (int round = 0; round < 2000; round++) {
            size_t n = rng() % sizeof s;
            for (size_t i = 0; i < n; i++)
                s[i] = rng() % 6 ? 'x' : pick[rng() % (sizeof pick - 1)];
            ez_buf got, want;
            ez_buf_init(&got, 4096);
            ez_buf_init(&want, 4096);
            CHECK(ez_html_escape(&got, s, n) == 0);
            naive_escape(&want, s, n);
            bad += got.len != want.len || (got.len && memcmp(got.data, want.data, got.len) != 0);
            ez_buf_free(&got);
            ez_buf_free(&want);
        }
        CHECK(bad == 0);
    }
    CHECK(ez_scan_use(start));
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

/* ---- Coroutines ---- */

static int coro_seq[16], coro_n;

static void coro_steps(void *arg)
{
    int id = (int)(intptr_t)arg;
    for (int i = 0; i < 3; i++) {
        if (coro_n < 16)
            coro_seq[coro_n++] = id * 10 + i;
        ez_coro_yield();
    }
}

static int coro_depth(int d)
{
    volatile char buf[512];
    buf[0] = (char)d;
    if (d == 0)
        return 1;
    int r = coro_depth(d - 1);
    return r + (buf[0] == (char)d);
}

static void coro_deep(void *arg)
{
    int *out = arg;
    *out = coro_depth(100);
    ez_coro_yield();
    *out += coro_depth(100);
}

static void coro_float(void *arg)
{
    double *out = arg;
    double x = 1.0;
    for (int i = 0; i < 10; i++) {
        x = x * 1.5 + 0.25;
        ez_coro_yield();
    }
    *out = x;
}

static void coro_self(void *arg)
{
    bool *ok = arg;
    ez_coro *me = ez_coro_self();
    *ok = me != NULL && ez_coro_arg(me) == arg && !ez_coro_resume(me); /* no resuming from inside */
    ez_coro_yield();
}

static int coro_count;

static void coro_counter(void *arg)
{
    (void)arg;
    for (int i = 0; i < 3; i++) {
        coro_count++;
        ez_coro_yield();
    }
}

static void test_coroutines_with(const char *kind)
{
    if (!ez_coro_use(kind)) {
        printf("  (no %s switch in this build or on this processor)\n", kind);
        return;
    }
    CHECK(strcmp(ez_coro_switch_kind(), kind) == 0);

    /* Two coroutines taking turns. */
    coro_n = 0;
    ez_coro *a = ez_coro_new(64 * 1024, coro_steps, (void *)(intptr_t)1);
    ez_coro *b = ez_coro_new(64 * 1024, coro_steps, (void *)(intptr_t)2);
    CHECK(a && b && ez_coro_self() == NULL);
    for (int round = 0; round < 3 && a && b; round++) {
        CHECK(!ez_coro_resume(a));
        CHECK(!ez_coro_resume(b));
    }
    CHECK(ez_coro_resume(a) && ez_coro_resume(b));
    CHECK(ez_coro_resume(a)); /* already finished: says so and does nothing */
    static const int want[] = { 10, 20, 11, 21, 12, 22 };
    CHECK(coro_n == 6 && memcmp(coro_seq, want, sizeof want) == 0);
    ez_coro_free(a);
    ez_coro_free(b);

    /* Deep recursion on a coroutine's stack, across a switch. */
    int depth = 0;
    ez_coro *d = ez_coro_new(512 * 1024, coro_deep, &depth);
    CHECK(d && !ez_coro_resume(d) && depth == 101);
    CHECK(d && ez_coro_resume(d) && depth == 202);
    ez_coro_free(d);

    /* Floating-point work on both stacks at once. */
    double fr = 0, mainx = 1.0, expect = 1.0;
    for (int i = 0; i < 10; i++)
        expect = expect * 1.5 + 0.25;
    ez_coro *f = ez_coro_new(64 * 1024, coro_float, &fr);
    while (f && !ez_coro_resume(f))
        mainx = mainx * 1.5 + 0.25;
    CHECK(f && fr == expect && mainx == expect);
    ez_coro_free(f);

    bool ok = false;
    ez_coro *s = ez_coro_new(64 * 1024, coro_self, &ok);
    CHECK(s && !ez_coro_resume(s) && ok);
    CHECK(s && ez_coro_resume(s));
    ez_coro_free(s);

    /* Five hundred at once, round robin; then again, reusing the pooled stacks. */
    enum { M = 500 };
    static ez_coro *many[M];
    for (int pass = 0; pass < 2; pass++) {
        coro_count = 0;
        int made = 0;
        for (int i = 0; i < M; i++)
            made += (many[i] = ez_coro_new(64 * 1024, coro_counter, NULL)) != NULL;
        CHECK(made == M);
        int finished = 0;
        for (int round = 0; round < 4; round++)
            for (int i = 0; i < M; i++)
                if (many[i] && ez_coro_resume(many[i]) && round == 3)
                    finished++;
        CHECK(coro_count == 3 * M && finished == M);
        for (int i = 0; i < M; i++)
            ez_coro_free(many[i]);
    }

    /* One that never finishes can still be freed. */
    coro_n = 0;
    ez_coro *u = ez_coro_new(64 * 1024, coro_steps, (void *)(intptr_t)3);
    CHECK(u && !ez_coro_resume(u) && coro_n == 1);
    ez_coro_free(u);
    ez_coro_pool_clear();
}

static void test_coroutines(void)
{
    test_coroutines_with("assembly");
    test_coroutines_with("swapcontext");
    CHECK(!ez_coro_use("nonsense"));
}

/* ---- Crypto, against published test vectors ---- */

static bool hex_is(const uint8_t *p, size_t n, const char *hex)
{
    char buf[256];
    for (size_t i = 0; i < n && i < 127; i++)
        snprintf(buf + 2 * i, 3, "%02x", p[i]);
    buf[2 * (n < 127 ? n : 127)] = '\0';
    bool ok = strcmp(buf, hex) == 0;
    if (!ok)
        fprintf(stderr, "  got  %s\n  want %s\n", buf, hex);
    return ok;
}

static void test_crypto(void)
{
    static const char abc448[] = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    char *million = malloc(1000000);
    CHECK(million != NULL);
    if (!million)
        return;
    memset(million, 'a', 1000000);

    /* SHA-1, FIPS 180 examples. */
    uint8_t s1[EZ_SHA1_LEN];
    ez_sha1("abc", 3, s1);
    CHECK(hex_is(s1, sizeof s1, "a9993e364706816aba3e25717850c26c9cd0d89d"));
    ez_sha1("", 0, s1);
    CHECK(hex_is(s1, sizeof s1, "da39a3ee5e6b4b0d3255bfef95601890afd80709"));
    ez_sha1(abc448, strlen(abc448), s1);
    CHECK(hex_is(s1, sizeof s1, "84983e441c3bd26ebaae4aa1f95129e5e54670f1"));
    ez_sha1(million, 1000000, s1);
    CHECK(hex_is(s1, sizeof s1, "34aa973cd4c4daa4f61eeb2bdbad27316534016f"));
    /* RFC 6455's handshake example: key plus GUID, whose base64 is s3pPLMBiTxaQ9kYGzzhZRbK+xOo=. */
    static const char ws_key[] = "dGhlIHNhbXBsZSBub25jZQ==258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    ez_sha1(ws_key, strlen(ws_key), s1);
    CHECK(hex_is(s1, sizeof s1, "b37a4f2cc0624f1690f64606cf385945b2bec4ea"));

    /* SHA-256, the same examples, then in uneven pieces. */
    uint8_t s2[EZ_SHA256_LEN];
    ez_sha256("abc", 3, s2);
    CHECK(hex_is(s2, sizeof s2, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    ez_sha256("", 0, s2);
    CHECK(hex_is(s2, sizeof s2, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    ez_sha256(abc448, strlen(abc448), s2);
    CHECK(hex_is(s2, sizeof s2, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"));
    ez_sha256(million, 1000000, s2);
    CHECK(hex_is(s2, sizeof s2, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"));
    ez_sha256_ctx c;
    ez_sha256_init(&c);
    for (size_t off = 0, step = 1; off < 1000000; off += step, step = step * 7 % 997 + 1)
        ez_sha256_update(&c, million + off, off + step > 1000000 ? 1000000 - off : step);
    ez_sha256_final(&c, s2);
    CHECK(hex_is(s2, sizeof s2, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"));
    /* Every length around the padding boundaries agrees between one call and byte by byte. */
    int agree = 0;
    for (size_t n = 0; n < 200; n++) {
        uint8_t one[EZ_SHA256_LEN], pieces[EZ_SHA256_LEN];
        ez_sha256(abc448, n < strlen(abc448) ? n : strlen(abc448), one);
        ez_sha256_init(&c);
        for (size_t i = 0; i < n && i < strlen(abc448); i++)
            ez_sha256_update(&c, abc448 + i, 1);
        ez_sha256_final(&c, pieces);
        agree += memcmp(one, pieces, sizeof one) == 0;
    }
    CHECK(agree == 200);

    /* HMAC-SHA256, RFC 4231 cases 1, 2 and 6 (a key longer than a block). */
    uint8_t key[131];
    memset(key, 0x0b, 20);
    ez_hmac_sha256(key, 20, "Hi There", 8, s2);
    CHECK(hex_is(s2, sizeof s2, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"));
    ez_hmac_sha256("Jefe", 4, "what do ya want for nothing?", 28, s2);
    CHECK(hex_is(s2, sizeof s2, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));
    memset(key, 0xaa, sizeof key);
    ez_hmac_sha256(key, sizeof key, "Test Using Larger Than Block-Size Key - Hash Key First", 54, s2);
    CHECK(hex_is(s2, sizeof s2, "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"));

    /* PBKDF2-HMAC-SHA256: RFC 7914 section 11, and the widely used "password"/"salt" ones. */
    uint8_t dk[64];
    ez_pbkdf2_sha256("passwd", 6, "salt", 4, 1, dk, 64);
    CHECK(hex_is(dk, 64, "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"
                         "49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"));
    ez_pbkdf2_sha256("Password", 8, "NaCl", 4, 80000, dk, 64);
    CHECK(hex_is(dk, 64, "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56"
                         "a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d"));
    ez_pbkdf2_sha256("password", 8, "salt", 4, 4096, dk, 32);
    CHECK(hex_is(dk, 32, "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"));

    /* base64, RFC 4648 section 10, and the URL-safe form. */
    static const char *const plain[] = { "", "f", "fo", "foo", "foob", "fooba", "foobar" };
    static const char *const enc[] = { "", "Zg==", "Zm8=", "Zm9v", "Zm9vYg==", "Zm9vYmE=", "Zm9vYmFy" };
    static const char *const enc_url[] = { "", "Zg", "Zm8", "Zm9v", "Zm9vYg", "Zm9vYmE", "Zm9vYmFy" };
    for (int i = 0; i < 7; i++) {
        char out[16];
        uint8_t back[16];
        size_t n = strlen(plain[i]);
        CHECK(ez_base64_encode(plain[i], n, out, false) == strlen(enc[i]) && strcmp(out, enc[i]) == 0);
        CHECK(ez_base64_decode(enc[i], strlen(enc[i]), back, sizeof back, false) == (long)n &&
              memcmp(back, plain[i], n) == 0);
        CHECK(ez_base64_encode(plain[i], n, out, true) == strlen(enc_url[i]) && strcmp(out, enc_url[i]) == 0);
        CHECK(ez_base64_decode(enc_url[i], strlen(enc_url[i]), back, sizeof back, true) == (long)n &&
              memcmp(back, plain[i], n) == 0);
    }
    char out[8];
    uint8_t back[8];
    CHECK(ez_base64_encode("\xfb\xff", 2, out, false) == 4 && strcmp(out, "+/8=") == 0);
    CHECK(ez_base64_encode("\xfb\xff", 2, out, true) == 3 && strcmp(out, "-_8") == 0);
    CHECK(ez_base64_decode("Zm9", 3, back, sizeof back, false) == -1);   /* not a multiple of 4 */
    CHECK(ez_base64_decode("Zm=v", 4, back, sizeof back, false) == -1);  /* padding inside */
    CHECK(ez_base64_decode("Zh==", 4, back, sizeof back, false) == -1);  /* stray bits */
    CHECK(ez_base64_decode("Zm9v", 4, back, 2, false) == -1);            /* too small */
    CHECK(ez_base64_decode("-_8", 3, back, sizeof back, false) == -1);   /* wrong alphabet */
    CHECK(ez_base64_decode("+/8", 3, back, sizeof back, true) == -1);
    CHECK(ez_base64_decode("Z", 1, back, sizeof back, true) == -1);

    /* Random bytes, and comparing secrets. */
    uint8_t r1[32], r2[32];
    CHECK(ez_random(r1, sizeof r1) == 0 && ez_random(r2, sizeof r2) == 0 && memcmp(r1, r2, 32) != 0);
    CHECK(ez_equal_secret("abc", "abc", 3) && !ez_equal_secret("abc", "abd", 3) && ez_equal_secret("", "", 0));

    /* SipHash-2-4, from the paper's test vectors: key 00..0f, messages 00..(n-1). */
    uint8_t sk[16], sm[16];
    for (int i = 0; i < 16; i++)
        sk[i] = sm[i] = (uint8_t)i;
    CHECK(ez_siphash(sk, sm, 0) == 0x726fdb47dd0e0e31ull);
    CHECK(ez_siphash(sk, sm, 15) == 0xa129ca6149be45e5ull);
    free(million);
}

/* A process that dies holding a shared lock mustn't leave the others waiting forever. */
static void test_shared_lock(void)
{
    pthread_mutex_t *m = ez_shm_new(4096);
    CHECK(m && ez_shm_lock_init(m) == 0);
    if (!m)
        return;
    int *counter = (int *)(void *)((char *)m + 1024);
    pid_t pid = fork();
    if (pid == 0) {
        ez_shm_lock(m);
        *counter = 1;
        _exit(0); /* still holding it */
    }
    int st = 0;
    CHECK(pid > 0 && waitpid(pid, &st, 0) == pid && WIFEXITED(st) && *counter == 1);
    int level = ez_log_level;
    ez_log_level = EZ_LOG_ERROR; /* the recovery warning is expected */
    ez_shm_lock(m);
    ez_log_level = level;
    *counter = 2;
    ez_shm_unlock(m);
    ez_shm_lock(m);
    CHECK(*counter == 2);
    ez_shm_unlock(m);
    munmap(m, 4096);
}

/* Several processes at one limiter, as fast as they can go: no more than the burst gets through, however
 * they fall over each other. */
static void test_shared_rate(void)
{
    enum { PROCS = 4, BURST = 5 };
    ez_app app;
    memset(&app, 0, sizeof app);
    ez_rate *rate = ez_rate_new(&app, 0.01, BURST);
    _Atomic unsigned *passed = ez_shm_new(4096);
    CHECK(rate && passed);
    if (!rate || !passed)
        return;
    fflush(NULL);
    pid_t pid[PROCS];
    for (int i = 0; i < PROCS; i++) {
        pid[i] = fork();
        if (pid[i] == 0) {
            for (int k = 0; k < 200000; k++)
                if (ez_rate_take_key(rate, "someone", 7) == 0)
                    atomic_fetch_add(passed, 1);
            _exit(0);
        }
    }
    for (int i = 0; i < PROCS; i++) {
        int st = 0;
        CHECK(pid[i] > 0 && waitpid(pid[i], &st, 0) == pid[i] && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    }
    if (*passed != BURST)
        fprintf(stderr, "  %u got through a burst of %d\n", *passed, BURST);
    CHECK(*passed == BURST);
    munmap(passed, 4096);
    ez_security_free(&app);
}

/* ---- The reverse proxy ---- */

/* Reads in as one response, in pieces of step: 1 when it's whole, 0 when it's cut short, -1 when it's
 * refused. What was left over counts as cut short. The body goes to out. */
static int read_response(const char *in, size_t n, size_t step, bool head, ez_response_parser *rp, ez_buf *out)
{
    ez_response_next(rp, head);
    ez_buf_reset(out);
    for (size_t pos = 0; pos < n;) {
        size_t k = n - pos < step ? n - pos : step;
        ez_response_event ev;
        do {
            size_t used = 0;
            ez_str piece = { NULL, 0 };
            ev = ez_response_feed(rp, in + pos, k, &used, &piece);
            pos += used;
            k -= used;
            if (ev == EZ_RESPONSE_BODY)
                CHECK(ez_buf_append(out, piece.ptr, piece.len) == 0);
            if (ev == EZ_RESPONSE_BAD)
                return -1;
            if (ev == EZ_RESPONSE_DONE)
                return pos == n ? 1 : 0;
        } while (ev != EZ_RESPONSE_MORE || k > 0);
    }
    return ez_response_closed(rp) ? 1 : 0;
}

static void test_response_parser(void)
{
#define OK11 "HTTP/1.1 200 OK\r\n"
#define PIECES OK11 "Transfer-Encoding: chunked\r\n\r\n"
    static const struct {
        const char *in;
        int whole; /* 1, 0 or -1, as above */
        const char *body;
        bool keep;
    } all[] = {
        { OK11 "Content-Length: 5\r\n\r\nhello", 1, "hello", true },
        { OK11 "content-length:5\r\nX:\r\nY: \t a b \t\r\n\r\nhello", 1, "hello", true },
        { OK11 "Content-Length: 0\r\n\r\n", 1, "", true },
        { OK11 "\r\nto the end", 1, "to the end", false },
        { "HTTP/1.1 200\r\nContent-Length: 1\r\n\r\nx", 1, "x", true },
        { "HTTP/1.1 200 \r\nContent-Length: 1\r\n\r\nx", 1, "x", true },
        { "HTTP/1.0 200 OK\r\nContent-Length: 1\r\n\r\nx", 1, "x", false },
        { "HTTP/1.0 200 OK\r\nConnection: keep-alive\r\nContent-Length: 1\r\n\r\nx", 1, "x", true },
        { OK11 "Connection: x, Close\r\nContent-Length: 1\r\n\r\nx", 1, "x", false },
        { "HTTP/1.1 204 No Content\r\n\r\n", 1, "", true },
        { "HTTP/1.1 304 Not Modified\r\nContent-Length: 9\r\n\r\n", 1, "", true },
        { PIECES "3\r\nabc\r\n0A\r\n0123456789\r\n0\r\n\r\n", 1, "abc0123456789", true },
        { PIECES "1;a;b=c;d=\"e\\\"f\"\r\nx\r\n0;z\r\nT: v\r\nU:\r\n\r\n", 1, "x", true },
        { "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: x\r\n\r\n" OK11 "Content-Length: 1\r\n\r\nx", 1, "x", true },
        /* Cut short, or with something behind. */
        { OK11 "Content-Length: 5\r\n\r\nhell", 0, NULL, false },
        { OK11 "Content-Length: 5\r\n\r\nhello!", 0, NULL, false },
        { OK11 "Content-Le", 0, NULL, false },
        { PIECES "3\r\nabc\r\n", 0, NULL, false },
        { PIECES "3\r\nabc\r\n0\r\n", 0, NULL, false },
        { "HTTP/1.1 100 Continue\r\n\r\n", 0, NULL, false },
        /* Refused. */
        { "HTTP/1.1 200 OK\nContent-Length: 1\n\nx\r\n\r\n", -1, NULL, false },
        { "HTTP/1.2 200 OK\r\n\r\n", -1, NULL, false },
        { "HTTP/1.1 2000 OK\r\n\r\n", -1, NULL, false },
        { "HTTP/1.1 099 OK\r\n\r\n", -1, NULL, false },
        { "HTTP/1.1 200 O\001K\r\n\r\n", -1, NULL, false },
        { OK11 "Content-Length: 1\r\nContent-Length: 1\r\n\r\nx", -1, NULL, false },
        { OK11 "Content-Length: 1,1\r\n\r\nx", -1, NULL, false },
        { OK11 "Content-Length:\r\n\r\nx", -1, NULL, false },
        { OK11 "Content-Length: 1 \r\n\r\nx", -1, NULL, false },
        { OK11 "Content-Length: 0x1\r\n\r\nx", -1, NULL, false },
        { OK11 "Content-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", -1, NULL, false },
        { OK11 "Transfer-Encoding: chunked\t\r\n\r\n0\r\n\r\n", -1, NULL, false },
        { OK11 "Transfer-Encoding: identity\r\n\r\n", -1, NULL, false },
        { "HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", -1, NULL, false },
        { OK11 " folded: x\r\n\r\n", -1, NULL, false },
        { OK11 "Name : x\r\n\r\n", -1, NULL, false },
        { OK11 "X: a\rb\r\n\r\n", -1, NULL, false },
        { PIECES "\r\n", -1, NULL, false },
        { PIECES "g\r\n", -1, NULL, false },
        { PIECES "1 \r\nx\r\n0\r\n\r\n", -1, NULL, false },
        { PIECES "1\nx\r\n0\r\n\r\n", -1, NULL, false },
        { PIECES "1\r\nxy\r\n0\r\n\r\n", -1, NULL, false },
        { PIECES "1;\r\nx\r\n0\r\n\r\n", -1, NULL, false },
        { PIECES "1;a=\"b\"c\r\nx\r\n0\r\n\r\n", -1, NULL, false },
        { PIECES "10000000000000000\r\n", -1, NULL, false },
        { PIECES "0\r\nContent-Length: 5\r\n\r\n", -1, NULL, false },
        { PIECES "0\r\nno colon\r\n\r\n", -1, NULL, false },
        { "HTTP/1.1 100 Continue\r\nConnection: close\r\n\r\n" OK11 "\r\n", -1, NULL, false },
        { "HTTP/1.0 100 Continue\r\n\r\n" OK11 "\r\n", -1, NULL, false },
    };
#undef OK11
#undef PIECES
    ez_response_parser rp;
    ez_buf body;
    ez_response_init(&rp, 300);
    ez_buf_init(&body, 4096);
    for (size_t i = 0; i < sizeof all / sizeof all[0]; i++) {
        size_t n = strlen(all[i].in);
        for (size_t step = 1; step <= n; step++) { /* however it's split */
            int got = read_response(all[i].in, n, step, false, &rp, &body);
            bool ok = got == all[i].whole;
            if (ok && got == 1)
                ok = body.len == strlen(all[i].body) && (!body.len || memcmp(body.data, all[i].body, body.len) == 0) &&
                     ez_response_reusable(&rp) == all[i].keep;
            if (!ok)
                fprintf(stderr, "  response %zu, %zu bytes at a time: %d %s\n", i, step, got, rp.why ? rp.why : "");
            CHECK(ok);
        }
    }
    /* An answer to HEAD ends with its headers. */
    static const char head[] = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n";
    CHECK(read_response(head, sizeof head - 1, 7, true, &rp, &body) == 1 && rp.length == 5 && ez_response_reusable(&rp));
    /* Headers over the limit. */
    char big[400];
    int k = snprintf(big, sizeof big, "HTTP/1.1 200 OK\r\nX: %0300d\r\n\r\n", 1);
    CHECK(read_response(big, (size_t)k, 50, false, &rp, &body) == -1);
    ez_response_free(&rp);
    ez_buf_free(&body);
}

static void test_proxy_setup(void)
{
    static const char *const good[] = { "http://127.0.0.1:5000", "http://app.internal", "http://app/", "http://[::1]:80",
                                        "http://[::1]", "unix:/run/app.sock" };
    static const char *const bad[] = { "https://app", "app:5000", "http://", "http://:80", "http://app:0", "http://app:70000",
                                       "http://app:x", "http://app:", "http://app/path", "http://[::1", "http://[::1]x",
                                       "http://a b", "http://u:p@app", "unix:app.sock", "unix:", "ftp://app", "" };
    ez_app app = { .acme_fd = -1 };
    ez_log_level = -1; /* each of these would say why */
    for (size_t i = 0; i < sizeof good / sizeof good[0]; i++)
        CHECK(ez_proxy(&app, "/", good[i], NULL) == 0);
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++)
        CHECK(ez_proxy(&app, "/", bad[i], NULL) == -1);
    CHECK(ez_proxy(&app, "x", good[0], NULL) == -1 && ez_proxy(&app, "/", NULL, NULL) == -1);
    static const char *const headers[] = { "X-Forwarded-For", "x_forwarded_proto", "Host", "Connection", "Cookie", "a b", "" };
    for (size_t i = 0; i < sizeof headers / sizeof headers[0]; i++)
        CHECK(ez_proxy(&app, "/", good[0], &(ez_proxy_opts){ .user_header = headers[i] }) == -1);
    CHECK(ez_proxy(&app, "/", good[0], &(ez_proxy_opts){ .timeout_ms = -1 }) == -1);
    for (int i = 6; i < 16; i++)
        CHECK(ez_proxy(&app, "/x", good[0], &(ez_proxy_opts){ .user_header = "X-Forwarded-User" }) == 0);
    CHECK(ez_proxy(&app, "/x", good[0], NULL) == -1); /* one too many */
    ez_log_level = EZ_LOG_INFO;
    ez_app_free(&app);
}

int main(void)
{
    printf("scanning with %s\n", ez_scan_simd());
    RUN(test_arena);
    RUN(test_buf);
    RUN(test_percent_decode);
    RUN(test_html_escape);
    RUN(test_header_validation);
    RUN(test_parse_get_any_split);
    RUN(test_parse_pipelined);
    RUN(test_parse_bodies);
    RUN(test_parse_limits_and_attacks);
    RUN(test_parse_strict);
    RUN(test_parse_semantics);
    RUN(test_parse_chunked_any_split);
    RUN(test_parse_next_resets);
    RUN(test_parse_header_name_bytes);
    RUN(test_scan_matches_plain_c);
    RUN(test_each_scan_version);
    RUN(test_whole_head);
    RUN(test_response_parser);
    RUN(test_proxy_setup);
    RUN(test_query);
    RUN(test_router);
    RUN(test_static_paths);
    RUN(test_response);
    RUN(test_coroutines);
    RUN(test_crypto);
    RUN(test_shared_lock);
    RUN(test_shared_rate);
    printf("%d checks, %d failed\n", checks, failures);
    return failures ? 1 : 0;
}
