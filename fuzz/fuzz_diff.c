/* Differential fuzzing: ezweb's request parser against llhttp, Node.js's parser.
 *
 * Request smuggling needs two parsers to read the same bytes differently, so the property checked
 * is: every request ezweb accepts, llhttp also accepts, ending at the same byte, with the same
 * method, version, target, headers and body. ezweb is allowed to refuse what llhttp accepts (it
 * is stricter on purpose), and to close a connection llhttp would keep open; it is never allowed
 * to accept something llhttp refuses, to read it differently, or to keep reading a connection
 * llhttp would close.
 *
 * As in fuzz_http.c, the first byte decides how the rest is split into reads, and both parsers get
 * the same pieces. Up to 8 pipelined requests are compared per input.
 *
 *   apt install libllhttp-dev   (only this fuzzer and the benchmark need it)
 *   cmake --preset fuzz && cmake --build --preset fuzz
 *   build/fuzz/fuzz_diff -max_total_time=600 fuzz/corpus-diff fuzz/corpus */
#include "ref_llhttp.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static void differ(const char *what)
{
    fprintf(stderr, "fuzz_diff: ezweb and llhttp differ: %s\n", what);
    abort();
}

static bool same(ez_str a, ez_str b)
{
    return a.len == b.len && (a.len == 0 || memcmp(a.ptr, b.ptr, a.len) == 0);
}

/* Feeds from `pos` in pieces of `step` until a request completes, the parser refuses, or the
 * input runs out. *end is where the parser stopped. */
#define RUN_PARSER(feed, parser, in, pos, size, step, end, st)              \
    do {                                                                     \
        size_t off_ = (pos);                                                 \
        (st) = EZ_PARSE_NEED_MORE;                                           \
        while (off_ < (size)) {                                              \
            size_t n_ = (size) - off_ < (step) ? (size) - off_ : (step);     \
            size_t used_ = 0;                                                \
            (st) = feed((parser), (in) + off_, n_, &used_);                  \
            off_ += used_;                                                   \
            if ((st) != EZ_PARSE_NEED_MORE || used_ != n_)                   \
                break;                                                       \
        }                                                                    \
        (end) = off_;                                                        \
    } while (0)

static void compare(ez_http_parser *ours, ref_parser *ref)
{
    static ez_req a, b; /* big: keep them off the stack */
    memset(&a, 0, sizeof a);
    memset(&b, 0, sizeof b);
    bool ok_a = ez_http_parser_request(ours, &a);
    bool ok_b = ref_request(ref, &b);
    if (ok_a != ok_b)
        differ("whether the target is a path");
    if (a.method != b.method || !same(a.method_name, b.method_name))
        differ("method");
    if (a.http_major != b.http_major || a.http_minor != b.http_minor)
        differ("version");
    /* Closing a connection llhttp would keep open is safe; keeping one open that llhttp would
     * close, or that it would hand to another protocol, is not. */
    if (a.keep_alive && !b.keep_alive)
        differ("ezweb keeps open a connection llhttp would close");
    if (a.keep_alive && ref_is_upgrade(ref) && !ez_http_parser_is_upgrade(ours))
        differ("llhttp sees an upgrade ezweb doesn't");
    if (ok_a && !same(a.target, b.target))
        differ("target");
    if (a.nheaders != b.nheaders)
        differ("number of headers");
    for (size_t i = 0; i < a.nheaders; i++) {
        if (!same(a.headers[i].name, b.headers[i].name))
            differ("header name");
        if (!same(a.headers[i].value, b.headers[i].value))
            differ("header value");
    }
    if (!same(a.body, b.body))
        differ("body");
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return 0;
    size_t step = data[0] < 128 ? (size_t)data[0] % 64 + 1 : size; /* or all at once, as most requests come */
    const char *in = (const char *)data + 1;
    size--;

    ez_limits limits = { .max_header_bytes = 2048, .max_body_bytes = 2048, .max_headers = 16 };
    static ez_http_parser ours;
    static ref_parser ref;
    ez_http_parser_init(&ours, &limits);
    ref_init(&ref, &limits);

    size_t pos = 0;
    for (int i = 0; i < 8 && pos < size; i++) {
        size_t end_a, end_b;
        ez_parse_status st_a, st_b;
        RUN_PARSER(ez_http_parser_feed, &ours, in, pos, size, step, end_a, st_a);
        if (st_a != EZ_PARSE_DONE)
            break; /* refused or incomplete: nothing was accepted */
        /* A target that isn't a path ("*", "http://...") gets 400 and the connection is closed, so
         * ezweb hasn't accepted it either. */
        static ez_req probe;
        memset(&probe, 0, sizeof probe);
        if (!ez_http_parser_request(&ours, &probe))
            break;
        RUN_PARSER(ref_feed, &ref, in, pos, size, step, end_b, st_b);
        if (st_b != EZ_PARSE_DONE) {
            if (st_b == EZ_PARSE_NEED_MORE)
                differ("ezweb finished a request where llhttp wants more");
            differ("ezweb accepted a request llhttp refuses");
        }
        if (end_a != end_b)
            differ("where the request ends");
        compare(&ours, &ref);
        /* ezweb closes the connection after these, so nothing behind them is ever parsed. */
        if (!probe.keep_alive || ez_http_parser_is_upgrade(&ours))
            break;
        ez_http_parser_next(&ours);
        ref_next(&ref);
        pos = end_a;
    }
    ez_http_parser_free(&ours);
    ref_free(&ref);
    return 0;
}
