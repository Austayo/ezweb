#include "web.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

/* Each worker process has its own copy of this, which the request inspector page shows. */
static long served;

/* ---- Middleware ---- */

int demo_security_headers(ez_req *req, ez_res *res, ez_next *next, void *ctx)
{
    (void)req;
    (void)ctx;
    /* No scripts and no inline styles anywhere in the demo, so the policy can be this strict. */
    if (ez_res_header(res, "Content-Security-Policy",
                      "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'none'; "
                      "form-action 'self'; frame-ancestors 'none'; base-uri 'none'") != 0)
        return -1;
    return ez_call_next(next);
}

int demo_request_context(ez_req *req, ez_res *res, ez_next *next, void *ctx)
{
    (void)ctx;
    struct timespec *start = ez_req_alloc(req, sizeof *start);
    if (!start)
        return -1;
    clock_gettime(CLOCK_MONOTONIC, start);
    served++;
    if (ez_req_set_item(req, "start", start) != 0)
        return -1;

    int rc = ez_call_next(next);

    /* After the page: browsers show this in their developer tools, next to the request. */
    char v[48];
    snprintf(v, sizeof v, "app;dur=%.3f", demo_elapsed_ms(req));
    (void)ez_res_header(res, "Server-Timing", v);
    return rc;
}

static const char *flash_message(ez_str code)
{
    /* Only known codes become messages, so a cookie can't put arbitrary text on the page. */
    if (ez_str_eq(code, DEMO_FLASH_SAVED))
        return "Your settings were saved.";
    if (ez_str_eq(code, DEMO_FLASH_CLEARED))
        return "Your settings were cleared.";
    return NULL;
}

int demo_preferences(ez_req *req, ez_res *res, ez_next *next, void *ctx)
{
    (void)ctx;
    demo_prefs *prefs = ez_req_alloc(req, sizeof *prefs);
    if (!prefs)
        return -1;
    prefs->name = "";
    prefs->gst_inclusive = false;

    ez_str v;
    if (ez_req_cookie(req, "name", &v) && v.len) {
        char *name = demo_url_decode(req, v);
        if (name && demo_valid_name(name))
            prefs->name = name;
    }
    if (ez_req_cookie(req, "gst", &v) && ez_str_eq(v, "inc"))
        prefs->gst_inclusive = true;
    if (ez_req_set_item(req, "prefs", prefs) != 0)
        return -1;

    if (ez_req_cookie(req, "flash", &v)) {
        const char *msg = flash_message(v);
        if (msg && ez_req_set_item(req, "flash", (void *)msg) != 0)
            return -1;
        /* Shown once: delete it with this response. Set before ez_call_next, so the deletion
         * survives even if the page ends in an error. */
        ez_cookie_opts gone = { .max_age = -1 };
        if (ez_res_cookie(res, "flash", "", &gone) != 0)
            return -1;
    }
    return ez_call_next(next);
}

/* ---- What pages read ---- */

const demo_prefs *demo_prefs_get(const ez_req *req)
{
    static const demo_prefs none = { "", false };
    const demo_prefs *p = ez_req_item(req, "prefs");
    return p ? p : &none;
}

const char *demo_flash(const ez_req *req)
{
    return ez_req_item(req, "flash");
}

double demo_elapsed_ms(const ez_req *req)
{
    const struct timespec *start = ez_req_item(req, "start");
    if (!start)
        return 0;
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (double)(now.tv_sec - start->tv_sec) * 1e3 + (double)(now.tv_nsec - start->tv_nsec) / 1e6;
}

long demo_served(void)
{
    return served;
}

int demo_set_flash(ez_res *res, const char *code)
{
    ez_cookie_opts opts = { .max_age = 60 };
    return ez_res_cookie(res, "flash", code, &opts);
}

/* ---- Helpers ---- */

static bool unreserved(unsigned char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' ||
           c == '.' || c == '_' || c == '~';
}

char *demo_url_encode(ez_req *req, ez_str s)
{
    static const char hex[] = "0123456789ABCDEF";
    char *out = ez_req_alloc(req, s.len * 3 + 1);
    if (!out)
        return NULL;
    size_t o = 0;
    for (size_t i = 0; i < s.len; i++) {
        unsigned char c = (unsigned char)s.ptr[i];
        if (unreserved(c)) {
            out[o++] = (char)c;
        } else {
            out[o++] = '%';
            out[o++] = hex[c >> 4];
            out[o++] = hex[c & 15];
        }
    }
    out[o] = '\0';
    return out;
}

char *demo_url_encode_cstr(ez_req *req, const char *s)
{
    return demo_url_encode(req, (ez_str){ s, strlen(s) });
}

static int hexval(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

char *demo_url_decode(ez_req *req, ez_str s)
{
    char *out = ez_req_alloc(req, s.len + 1);
    if (!out)
        return NULL;
    size_t o = 0;
    for (size_t i = 0; i < s.len; i++) {
        char c = s.ptr[i];
        if (c == '%') {
            int hi = i + 2 < s.len ? hexval(s.ptr[i + 1]) : -1;
            int lo = i + 2 < s.len ? hexval(s.ptr[i + 2]) : -1;
            if (hi < 0 || lo < 0)
                return NULL;
            c = (char)(hi * 16 + lo);
            i += 2;
        }
        if (c == '\0')
            return NULL;
        out[o++] = c;
    }
    out[o] = '\0';
    return out;
}

bool demo_parse_uint(ez_str s, long max, long *out)
{
    if (s.len == 0 || s.len > 9)
        return false;
    long v = 0;
    for (size_t i = 0; i < s.len; i++) {
        if (s.ptr[i] < '0' || s.ptr[i] > '9')
            return false;
        v = v * 10 + (s.ptr[i] - '0');
    }
    if (v > max)
        return false;
    *out = v;
    return true;
}

size_t demo_utf8_len(const char *s)
{
    size_t n = 0;
    for (; *s; s++)
        if (((unsigned char)*s & 0xC0) != 0x80)
            n++;
    return n;
}

bool demo_valid_name(const char *s)
{
    for (const char *p = s; *p; p++)
        if ((unsigned char)*p < 0x20 || (unsigned char)*p == 0x7f)
            return false;
    size_t n = demo_utf8_len(s);
    return n >= 1 && n <= 40;
}

/* Appends "key=value" to the link being built, with '?' before the first pair and '&' after. */
static void add_pair(char *out, size_t cap, size_t *o, const char *key, const char *value)
{
    int w = snprintf(out + *o, cap - *o, "%s%s=%s", strchr(out, '?') ? "&" : "?", key, value);
    if (w > 0 && (size_t)w < cap - *o)
        *o += (size_t)w;
}

const char *demo_products_link(ez_req *req, ez_str q, ez_str category, ez_str sort, long page)
{
    char *eq = demo_url_encode(req, q), *ec = demo_url_encode(req, category), *es = demo_url_encode(req, sort);
    if (!eq || !ec || !es)
        return "/products";
    size_t cap = strlen(eq) + strlen(ec) + strlen(es) + 64;
    char *out = ez_req_alloc(req, cap);
    if (!out)
        return "/products";
    size_t o = (size_t)snprintf(out, cap, "/products");
    if (*eq)
        add_pair(out, cap, &o, "q", eq);
    if (*ec)
        add_pair(out, cap, &o, "category", ec);
    if (*es)
        add_pair(out, cap, &o, "sort", es);
    if (page > 1) {
        char num[24];
        snprintf(num, sizeof num, "%ld", page);
        add_pair(out, cap, &o, "page", num);
    }
    return out;
}
