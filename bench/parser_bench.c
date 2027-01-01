/* Benchmark: ezweb's request parser, with each scan version this processor has, against llhttp;
 * and HTML escaping with each scan version.
 *
 * Each figure is the best of five runs of at least 0.2 seconds. A request is timed from its bytes
 * to a filled-in ez_req, including getting ready for the next one. Run it on a quiet machine:
 *
 *   apt install libllhttp-dev
 *   cmake --preset release && cmake --build --preset release && build/release/ez_bench */
#include "../fuzz/ref_llhttp.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static const ez_limits limits = { .max_header_bytes = 16384, .max_body_bytes = 65536, .max_headers = 64 };

static double now_s(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

typedef struct job {
    const char *data;
    size_t len;
    ez_http_parser *ours;
    ref_parser *ref;
    ez_buf *out;
} job;

static ez_req req; /* big: keep it off the stack */

static void run_ours(job *j)
{
    size_t used;
    if (ez_http_parser_feed(j->ours, j->data, j->len, &used) != EZ_PARSE_DONE || used != j->len) {
        fprintf(stderr, "ezweb refused a benchmark request: %s\n", j->ours->why ? j->ours->why : "?");
        exit(1);
    }
    (void)ez_http_parser_request(j->ours, &req);
    ez_http_parser_next(j->ours);
}

static void run_ref(job *j)
{
    size_t used;
    if (ref_feed(j->ref, j->data, j->len, &used) != EZ_PARSE_DONE) {
        fprintf(stderr, "llhttp refused a benchmark request\n");
        exit(1);
    }
    (void)ref_request(j->ref, &req);
    ref_next(j->ref);
}

static void run_escape(job *j)
{
    ez_buf_reset(j->out);
    if (ez_html_escape(j->out, j->data, j->len) != 0)
        exit(1);
}

/* Nanoseconds per call: the best of five runs. */
static double time_ns(void (*fn)(job *), job *j)
{
    double best = 1e30;
    for (int run = 0; run < 5; run++) {
        long n = 0;
        double t0 = now_s(), t;
        do {
            for (int i = 0; i < 1000; i++)
                fn(j);
            n += 1000;
            t = now_s() - t0;
        } while (t < 0.2);
        if (t / (double)n < best)
            best = t / (double)n;
    }
    return best * 1e9;
}

static const char *const versions[] = { "none", "sse2", "avx2", "neon" };
enum { NVERSIONS = sizeof versions / sizeof versions[0] };

static void bench_request(const char *label, const char *data, size_t len)
{
    static ez_http_parser ours;
    static ref_parser ref;
    ez_http_parser_init(&ours, &limits);
    ref_init(&ref, &limits);
    job j = { .data = data, .len = len, .ours = &ours, .ref = &ref };

    printf("%-22s %6zu %9.0f", label, len, time_ns(run_ref, &j));
    const char *start = ez_scan_simd();
    for (size_t v = 0; v < NVERSIONS; v++) {
        if (ez_scan_use(versions[v]))
            printf(" %9.0f", time_ns(run_ours, &j));
    }
    ez_scan_use(start);
    printf("\n");
    ez_http_parser_free(&ours);
    ref_free(&ref);
}

static void bench_escape(const char *label, const char *data, size_t len)
{
    ez_buf out;
    ez_buf_init(&out, 1 << 20);
    job j = { .data = data, .len = len, .out = &out };
    printf("%-22s %6zu %9s", label, len, "");
    const char *start = ez_scan_simd();
    for (size_t v = 0; v < NVERSIONS; v++) {
        if (ez_scan_use(versions[v]))
            printf(" %9.0f", time_ns(run_escape, &j));
    }
    ez_scan_use(start);
    printf("\n");
    ez_buf_free(&out);
}

/* Responses, as the reverse proxy reads them. llhttp does no more here than count. */
typedef struct response_job {
    job j; /* first, for time_ns() */
    ez_response_parser ours;
    llhttp_t ref;
    llhttp_settings_t settings;
    size_t seen;
} response_job;

static void run_response(job *j)
{
    response_job *r = (response_job *)(void *)j;
    ez_response_next(&r->ours, false);
    for (size_t pos = 0;;) {
        size_t used = 0;
        ez_str piece = { NULL, 0 };
        ez_response_event ev = ez_response_feed(&r->ours, j->data + pos, j->len - pos, &used, &piece);
        pos += used;
        r->seen += piece.len;
        if (ev == EZ_RESPONSE_DONE)
            return;
        if (ev == EZ_RESPONSE_BAD || ev == EZ_RESPONSE_MORE) {
            fprintf(stderr, "ezweb didn't accept a test response\n");
            exit(1);
        }
    }
}

static int count_bytes(llhttp_t *p, const char *at, size_t n)
{
    (void)at;
    ((response_job *)p->data)->seen += n;
    return 0;
}

static void run_ref_response(job *j)
{
    if (llhttp_execute(&((response_job *)(void *)j)->ref, j->data, j->len) != HPE_OK) {
        fprintf(stderr, "llhttp didn't accept a test response\n");
        exit(1);
    }
}

static void bench_response(const char *label, const char *data, size_t len)
{
    static response_job r;
    memset(&r, 0, sizeof r);
    r.j.data = data;
    r.j.len = len;
    ez_response_init(&r.ours, 64 * 1024);
    llhttp_settings_init(&r.settings);
    r.settings.on_header_field = r.settings.on_header_value = r.settings.on_body = count_bytes;
    llhttp_init(&r.ref, HTTP_RESPONSE, &r.settings);
    r.ref.data = &r;
    printf("%-22s %6zu %9.0f", label, len, time_ns(run_ref_response, &r.j));
    const char *start = ez_scan_simd();
    for (size_t v = 0; v < NVERSIONS; v++) {
        if (ez_scan_use(versions[v]))
            printf(" %9.0f", time_ns(run_response, &r.j));
    }
    ez_scan_use(start);
    printf("\n");
    ez_response_free(&r.ours);
}

static const char json_answer[] =
    "HTTP/1.1 200 OK\r\n"
    "Content-Type: application/json; charset=utf-8\r\n"
    "Content-Length: 27\r\n"
    "Date: Fri, 01 Jan 2027 06:30:06 GMT\r\n"
    "Server: Kestrel\r\n\r\n"
    "{\"id\":1,\"name\":\"something\"}";

static const char page_head[] =
    "HTTP/1.1 200 OK\r\n"
    "Date: Fri, 01 Jan 2027 06:30:06 GMT\r\n"
    "Server: nginx\r\n"
    "Content-Type: text/html; charset=utf-8\r\n"
    "Content-Length: 20000\r\n"
    "Cache-Control: private, no-cache, no-store, must-revalidate\r\n"
    "Set-Cookie: session=7f3a9c2e5b8d4f1a6c0e9b3d2a7f5c8e; Path=/; HttpOnly; Secure; SameSite=Lax\r\n"
    "Vary: Accept-Encoding, Cookie\r\n"
    "Content-Security-Policy: default-src 'self'; img-src 'self' data: https://cdn.example.com; "
    "script-src 'self'; style-src 'self' 'unsafe-inline'\r\n"
    "Strict-Transport-Security: max-age=31536000; includeSubDomains\r\n"
    "X-Frame-Options: SAMEORIGIN\r\n"
    "X-Content-Type-Options: nosniff\r\n"
    "Referrer-Policy: strict-origin-when-cross-origin\r\n\r\n";

static const char curl_get[] = "GET / HTTP/1.1\r\nHost: localhost:8080\r\nUser-Agent: curl/8.11.1\r\nAccept: */*\r\n\r\n";

static const char browser_get[] =
    "GET /products/garden-hose-30m?ref=home&utm_source=newsletter HTTP/1.1\r\n"
    "Host: shop.example.com\r\n"
    "Connection: keep-alive\r\n"
    "sec-ch-ua: \"Chromium\";v=\"131\", \"Not_A Brand\";v=\"24\"\r\n"
    "sec-ch-ua-mobile: ?0\r\n"
    "sec-ch-ua-platform: \"Windows\"\r\n"
    "Upgrade-Insecure-Requests: 1\r\n"
    "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36\r\n"
    "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,"
    "*/*;q=0.8\r\n"
    "Sec-Fetch-Site: same-origin\r\n"
    "Sec-Fetch-Mode: navigate\r\n"
    "Sec-Fetch-User: ?1\r\n"
    "Sec-Fetch-Dest: document\r\n"
    "Referer: https://shop.example.com/\r\n"
    "Accept-Encoding: gzip, deflate, br, zstd\r\n"
    "Accept-Language: en-AU,en;q=0.9\r\n"
    "Cookie: session=7f3a9c2e5b8d4f1a6c0e9b3d2a7f5c8e; theme=dark; cart=3\r\n\r\n";

static const char form_head[] =
    "POST /quote HTTP/1.1\r\n"
    "Host: shop.example.com\r\n"
    "Content-Type: application/x-www-form-urlencoded\r\n"
    "Content-Length: %zu\r\n"
    "Origin: https://shop.example.com\r\n"
    "Cookie: session=7f3a9c2e5b8d4f1a6c0e9b3d2a7f5c8e\r\n\r\n%s";
static const char form_body[] =
    "name=Sam+Citizen&email=sam%40example.com&phone=0400000000&item=garden-hose-30m&qty=2"
    "&notes=Please+deliver+after+3pm+thanks";

static const char chunked_post[] =
    "POST /upload HTTP/1.1\r\n"
    "Host: shop.example.com\r\n"
    "Transfer-Encoding: chunked\r\n\r\n"
    "1a\r\nabcdefghijklmnopqrstuvwxyz\r\n"
    "1a\r\nABCDEFGHIJKLMNOPQRSTUVWXYZ\r\n"
    "a\r\n0123456789\r\n"
    "0\r\n\r\n";

int main(void)
{
    printf("Scan versions on this machine:");
    const char *start = ez_scan_simd();
    for (size_t v = 0; v < NVERSIONS; v++)
        if (ez_scan_use(versions[v]))
            printf(" %s", versions[v]);
    ez_scan_use(start);
    printf(" (default %s)\n\n", start);

    printf("Nanoseconds per request (lower is better)\n");
    printf("%-22s %6s %9s", "request", "bytes", "llhttp");
    for (size_t v = 0; v < NVERSIONS; v++)
        if (ez_scan_use(versions[v]))
            printf(" %9s", versions[v]);
    ez_scan_use(start);
    printf("\n");

    bench_request("curl GET", curl_get, sizeof curl_get - 1);
    bench_request("browser GET", browser_get, sizeof browser_get - 1);
    static char form_post[1024];
    int flen = snprintf(form_post, sizeof form_post, form_head, sizeof form_body - 1, form_body);
    bench_request("form POST", form_post, (size_t)flen);
    bench_request("chunked POST", chunked_post, sizeof chunked_post - 1);

    /* A request carrying 4 KB of cookies, where wide vectors have the most to do. */
    static char big[8192];
    int n = snprintf(big, sizeof big, "GET /account HTTP/1.1\r\nHost: shop.example.com\r\nCookie: ");
    for (int i = 0; n < 4200; i++)
        n += snprintf(big + n, sizeof big - (size_t)n, "pref_%d=%08x%08x; ", i, i * 2654435761u, i * 40503u);
    n += snprintf(big + n, sizeof big - (size_t)n, "end=1\r\n\r\n");
    bench_request("4 KB of cookies", big, (size_t)n);

    printf("\nNanoseconds per response, for the proxy (lower is better)\n");
    bench_response("JSON", json_answer, sizeof json_answer - 1);
    static char page[sizeof page_head + 20000], pieces[20000];
    memcpy(page, page_head, sizeof page_head - 1);
    memset(page + sizeof page_head - 1, 'x', 20000);
    bench_response("page of 20 KB", page, sizeof page_head - 1 + 20000);
    n = snprintf(pieces, sizeof pieces, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
    for (int i = 0; i < 30; i++)
        n += snprintf(pieces + n, sizeof pieces - (size_t)n, "200\r\n%0512d\r\n", i);
    n += snprintf(pieces + n, sizeof pieces - (size_t)n, "0\r\n\r\n");
    bench_response("30 chunks of 512", pieces, (size_t)n);

    printf("\nNanoseconds per HTML escape (lower is better)\n");
    static char text[4096];
    for (size_t i = 0; i < sizeof text; i++)
        text[i] = "The quick brown fox jumps over the lazy dog. "[i % 45];
    for (size_t i = 300; i < sizeof text; i += 700)
        text[i] = '&';
    bench_escape("4 KB, few to escape", text, sizeof text);
    bench_escape("product name", "Garden hose 30 m (green)", 24);
    bench_escape("text with markup", "<b>Tom & Jerry's</b> \"best\" <i>deal</i>", 40);
    return 0;
}
