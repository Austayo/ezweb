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
