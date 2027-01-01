/* The ez_req_* accessors: headers, parameters, query strings, forms, cookies, items, and path
 * splitting. */
#include "ez_internal.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <string.h>
#include <strings.h>

ez_method ez_req_method(const ez_req *req)
{
    return req->method;
}

ez_str ez_req_method_name(const ez_req *req)
{
    return req->method_name;
}

ez_str ez_req_path(const ez_req *req)
{
    return req->path;
}

ez_str ez_req_query_string(const ez_req *req)
{
    return req->query;
}

ez_str ez_req_body(const ez_req *req)
{
    return req->body;
}

bool ez_req_header(const ez_req *req, const char *name, ez_str *out)
{
    for (size_t i = 0; i < req->nheaders; i++) {
        if (ez_str_ieq_cstr(req->headers[i].name, name)) {
            if (out)
                *out = req->headers[i].value;
            return true;
        }
    }
    return false;
}

bool ez_req_param(const ez_req *req, const char *name, ez_str *out)
{
    for (size_t i = 0; i < req->nparams; i++) {
        if (ez_str_eq_cstr(req->params[i].name, name)) {
            if (out)
                *out = req->params[i].value;
            return true;
        }
    }
    return false;
}

/* Decodes a query-string key or value into the request arena. (The arena pointer is not const
 * even when the request is.) */
static bool decode_part(const ez_req *req, const char *s, size_t len, ez_str *out)
{
    char *d = ez_arena_alloc(req->arena, len + 1);
    if (!d)
        return false;
    ssize_t n = ez_percent_decode(s, len, d, true);
    if (n < 0)
        return false;
    d[n] = '\0';
    *out = (ez_str){ d, (size_t)n };
    return true;
}

/* Finds name in "a=1&b=2" data, decoding keys and values. */
static bool find_pair(const ez_req *req, ez_str data, const char *name, ez_str *out)
{
    const char *p = data.ptr;
    const char *end = p ? p + data.len : p;
    while (p < end) {
        const char *amp = memchr(p, '&', (size_t)(end - p));
        if (!amp)
            amp = end;
        const char *eq = memchr(p, '=', (size_t)(amp - p));
        const char *key_end = eq ? eq : amp;
        ez_str key;
        if (decode_part(req, p, (size_t)(key_end - p), &key) && ez_str_eq_cstr(key, name)) {
            ez_str value = { "", 0 };
            if (eq && !decode_part(req, eq + 1, (size_t)(amp - eq - 1), &value))
                return false;
            if (out)
                *out = value;
            return true;
        }
        if (amp == end)
            break;
        p = amp + 1;
    }
    return false;
}

bool ez_req_query(const ez_req *req, const char *name, ez_str *out)
{
    return find_pair(req, req->query, name, out);
}

/* True when the media type in a Content-Type value is `type`, ignoring case and parameters. */
static bool media_type_is(ez_str v, const char *type)
{
    size_t n = 0;
    while (n < v.len && v.ptr[n] != ';' && v.ptr[n] != ' ' && v.ptr[n] != '\t')
        n++;
    return ez_str_ieq_cstr((ez_str){ v.ptr, n }, type);
}

bool ez_req_form(const ez_req *req, const char *name, ez_str *out)
{
    ez_str ct;
    if (!ez_req_header(req, "Content-Type", &ct) || !media_type_is(ct, "application/x-www-form-urlencoded"))
        return false;
    return find_pair(req, req->body, name, out);
}

bool ez_req_cookie(const ez_req *req, const char *name, ez_str *out)
{
    size_t nl = strlen(name);
    for (size_t h = 0; h < req->nheaders; h++) {
        if (!ez_str_ieq_cstr(req->headers[h].name, "cookie"))
            continue;
        const char *p = req->headers[h].value.ptr;
        const char *end = p + req->headers[h].value.len;
        while (p < end) {
            while (p < end && (*p == ' ' || *p == '\t'))
                p++;
            const char *semi = memchr(p, ';', (size_t)(end - p));
            const char *pair_end = semi ? semi : end;
            const char *eq = memchr(p, '=', (size_t)(pair_end - p));
            if (eq) {
                const char *key_end = eq;
                while (key_end > p && (key_end[-1] == ' ' || key_end[-1] == '\t'))
                    key_end--;
                if ((size_t)(key_end - p) == nl && memcmp(p, name, nl) == 0) {
                    const char *v = eq + 1, *v_end = pair_end;
                    while (v < v_end && (*v == ' ' || *v == '\t'))
                        v++;
                    while (v_end > v && (v_end[-1] == ' ' || v_end[-1] == '\t'))
                        v_end--;
                    if (v_end - v >= 2 && *v == '"' && v_end[-1] == '"') {
                        v++;
                        v_end--;
                    }
                    if (out)
                        *out = (ez_str){ v, (size_t)(v_end - v) };
                    return true;
                }
            }
            if (!semi)
                break;
            p = semi + 1;
        }
    }
    return false;
}

/* The last address in the last X-Forwarded-For header (the one the proxy itself added), as a
 * normalised address in the request's memory, or NULL when there's none or it isn't an address. */
static const char *forwarded_for(ez_req *req)
{
    const ez_str *v = NULL;
    for (size_t h = 0; h < req->nheaders; h++)
        if (ez_str_ieq_cstr(req->headers[h].name, "x-forwarded-for"))
            v = &req->headers[h].value;
    if (!v)
        return NULL;
    const char *start = v->ptr, *end = v->ptr + v->len;
    for (const char *p = start; p < end; p++)
        if (*p == ',')
            start = p + 1;
    while (start < end && (*start == ' ' || *start == '\t'))
        start++;
    while (end > start && (end[-1] == ' ' || end[-1] == '\t'))
        end--;
    char text[INET6_ADDRSTRLEN];
    size_t n = (size_t)(end - start);
    if (n == 0 || n >= sizeof text)
        return NULL;
    memcpy(text, start, n);
    text[n] = '\0';
    unsigned char bin[16];
    char *out = ez_arena_alloc(req->arena, INET6_ADDRSTRLEN);
    if (!out)
        return NULL;
    if (inet_pton(AF_INET, text, bin) == 1)
        return inet_ntop(AF_INET, bin, out, INET6_ADDRSTRLEN);
    if (inet_pton(AF_INET6, text, bin) == 1) {
        if (IN6_IS_ADDR_V4MAPPED((struct in6_addr *)bin))
            return inet_ntop(AF_INET, bin + 12, out, INET6_ADDRSTRLEN);
        return inet_ntop(AF_INET6, bin, out, INET6_ADDRSTRLEN);
    }
    return NULL;
}

/* --trust-proxy is on and the request came from this machine, so its X-Forwarded-* headers count. */
static bool from_trusted_proxy(const ez_req *req)
{
    const char *peer = req->peer ? req->peer : "";
    return req->trust_proxy && (strncmp(peer, "127.", 4) == 0 || strcmp(peer, "::1") == 0);
}

bool ez_req_is_https(const ez_req *req)
{
    if (req->https)
        return true;
    ez_str proto;
    return from_trusted_proxy(req) && ez_req_header(req, "X-Forwarded-Proto", &proto) &&
           ez_str_ieq_cstr(proto, "https");
}

bool ez_req_under(const ez_req *req, const char *prefix)
{
    const char *p = prefix + 1;
    size_t i = 0;
    while (*p) {
        const char *slash = strchr(p, '/');
        size_t n = slash ? (size_t)(slash - p) : strlen(p);
        if (n > 0) {
            if (i >= req->nseg || req->seg[i].len != n || memcmp(req->seg[i].ptr, p, n) != 0)
                return false;
            i++;
        }
        if (!slash)
            break;
        p = slash + 1;
    }
    return true;
}

const char *ez_req_client_ip(ez_req *req)
{
    const char *peer = req->peer ? req->peer : "";
    if (from_trusted_proxy(req)) {
        const char *fwd = forwarded_for(req);
        if (fwd)
            return fwd;
    }
    return peer;
}

int ez_req_set_item(ez_req *req, const char *key, void *value)
{
    if (!key)
        return -1;
    for (size_t i = 0; i < req->nitems; i++) {
        if (strcmp(req->items[i].key, key) == 0) {
            req->items[i].value = value;
            return 0;
        }
    }
    if (req->nitems >= EZ_MAX_ITEMS)
        return -1;
    req->items[req->nitems].key = key;
    req->items[req->nitems].value = value;
    req->nitems++;
    return 0;
}

int ez_req_on_end(ez_req *req, void (*fn)(ez_req *req, void *ctx), void *ctx)
{
    if (!req || !fn)
        return -1;
    for (size_t i = 0; i < req->non_end; i++)
        if (req->on_end[i].fn == fn && req->on_end[i].ctx == ctx)
            return 0;
    if (req->non_end >= EZ_MAX_ITEMS)
        return -1;
    req->on_end[req->non_end].fn = fn;
    req->on_end[req->non_end].ctx = ctx;
    req->non_end++;
    return 0;
}

void ez_req_run_on_end(ez_req *req)
{
    while (req->non_end > 0) {
        req->non_end--;
        req->on_end[req->non_end].fn(req, req->on_end[req->non_end].ctx);
    }
}

void *ez_req_item(const ez_req *req, const char *key)
{
    for (size_t i = 0; key && i < req->nitems; i++)
        if (strcmp(req->items[i].key, key) == 0)
            return req->items[i].value;
    return NULL;
}

void *ez_req_alloc(ez_req *req, size_t size)
{
    return ez_arena_alloc(req->arena, size);
}

char *ez_req_strdup(ez_req *req, ez_str s)
{
    return ez_arena_strndup(req->arena, s.len ? s.ptr : "", s.len);
}

int ez_req_split_path(ez_req *req)
{
    req->nseg = 0;
    if (req->path.len == 0 || req->path.ptr[0] != '/')
        return 400;
    const char *p = req->path.ptr + 1;
    const char *end = req->path.ptr + req->path.len;
    if (p == end)
        return 0; /* "/" has no segments */
    for (;;) {
        const char *slash = memchr(p, '/', (size_t)(end - p));
        const char *seg_end = slash ? slash : end;
        if (req->nseg >= EZ_MAX_SEGMENTS)
            return 414;
        size_t raw = (size_t)(seg_end - p);
        char *d = ez_arena_alloc(req->arena, raw + 1);
        if (!d)
            return 414;
        ssize_t n = ez_percent_decode(p, raw, d, false);
        if (n < 0)
            return 400;
        d[n] = '\0';
        req->seg[req->nseg++] = (ez_str){ d, (size_t)n };
        if (!slash)
            break;
        p = slash + 1; /* a trailing slash gives a final empty segment */
    }
    return 0;
}

/* True when origin ("scheme://host[:port]") names the host the request was sent to. */
ez_str ez_req_outer_host(const ez_req *req)
{
    ez_str h = { "", 0 };
    if (!(from_trusted_proxy(req) && ez_req_header(req, "X-Forwarded-Host", &h) && h.len))
        (void)ez_req_header(req, "Host", &h);
    return h;
}

bool ez_req_same_origin(const ez_req *req, ez_str origin)
{
    const char *sep = NULL;
    for (size_t i = 0; i + 2 < origin.len; i++) {
        if (origin.ptr[i] == ':' && origin.ptr[i + 1] == '/' && origin.ptr[i + 2] == '/') {
            sep = origin.ptr + i + 3;
            break;
        }
    }
    if (!sep)
        return false; /* "null", from a sandboxed frame or a privacy-preserving redirect */
    ez_str host = { sep, (size_t)(origin.ptr + origin.len - sep) };
    ez_str h;
    if (ez_req_header(req, "Host", &h) && h.len == host.len && strncasecmp(h.ptr, host.ptr, h.len) == 0)
        return true;
    /* Behind a trusted proxy that rewrites Host, the original host comes in X-Forwarded-Host. */
    if (from_trusted_proxy(req) &&
        ez_req_header(req, "X-Forwarded-Host", &h) && h.len == host.len &&
        strncasecmp(h.ptr, host.ptr, h.len) == 0)
        return true;
    return false;
}
