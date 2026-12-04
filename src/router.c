/* Segment-by-segment router. Routes are tried in registration order, which keeps the rules
 * predictable: register specific routes before catch-alls. */
#include "ez_internal.h"

#include <stdlib.h>
#include <string.h>

enum { SEG_LIT, SEG_PARAM, SEG_WILD };

typedef struct route_seg {
    int kind;
    const char *text; /* literal text, or the parameter name */
    size_t len;
} route_seg;

struct ez_route_entry {
    ez_method method;
    route_seg seg[EZ_MAX_SEGMENTS];
    size_t nseg;
    ez_handler fn;
    void *ctx;
    char *pattern; /* owns the text the segments point into */
};

void ez_router_init(ez_router *r)
{
    r->routes = NULL;
    r->n = 0;
    r->cap = 0;
}

void ez_router_free(ez_router *r)
{
    for (size_t i = 0; i < r->n; i++)
        free(r->routes[i].pattern);
    free(r->routes);
    ez_router_init(r);
}

int ez_router_add(ez_router *r, ez_method m, const char *pattern, ez_handler fn, void *ctx)
{
    if (!pattern || pattern[0] != '/' || !fn || m == EZ_METHOD_OTHER)
        return -1;
    if (r->n == r->cap) {
        size_t cap = r->cap ? r->cap * 2 : 16;
        ez_route_entry *grown = realloc(r->routes, cap * sizeof *grown);
        if (!grown)
            return -1;
        r->routes = grown;
        r->cap = cap;
    }
    ez_route_entry *e = &r->routes[r->n];
    memset(e, 0, sizeof *e);
    e->pattern = strdup(pattern);
    if (!e->pattern)
        return -1;

    size_t nparams = 0;
    const char *p = e->pattern + 1;
    const char *end = e->pattern + strlen(e->pattern);
    while (p < end) {
        const char *slash = memchr(p, '/', (size_t)(end - p));
        const char *seg_end = slash ? slash : end;
        size_t len = (size_t)(seg_end - p);
        if (e->nseg >= EZ_MAX_SEGMENTS)
            goto bad;
        route_seg *s = &e->seg[e->nseg++];
        if (len > 0 && (p[0] == ':' || p[0] == '*')) {
            s->kind = p[0] == ':' ? SEG_PARAM : SEG_WILD;
            s->text = p + 1;
            s->len = len - 1;
            if (s->len == 0 || ++nparams > EZ_MAX_PARAMS)
                goto bad;
            if (s->kind == SEG_WILD && slash)
                goto bad; /* "*name" must be the last segment */
        } else {
            s->kind = SEG_LIT;
            s->text = p;
            s->len = len;
        }
        if (!slash)
            break;
        p = slash + 1;
        if (p == end) {
            /* trailing slash: a final empty literal segment */
            if (e->nseg >= EZ_MAX_SEGMENTS)
                goto bad;
            e->seg[e->nseg++] = (route_seg){ SEG_LIT, p, 0 };
        }
    }
    e->method = m;
    e->fn = fn;
    e->ctx = ctx;
    r->n++;
    return 0;
bad:
    free(e->pattern);
    e->pattern = NULL;
    return -1;
}

static bool match_entry(const ez_route_entry *e, const ez_req *req, size_t *wild_at)
{
    size_t i = 0;
    for (; i < e->nseg; i++) {
        const route_seg *s = &e->seg[i];
        if (s->kind == SEG_WILD) {
            *wild_at = i;
            return true;
        }
        if (i >= req->nseg)
            return false;
        const ez_str *seg = &req->seg[i];
        if (s->kind == SEG_LIT && !(seg->len == s->len && memcmp(seg->ptr, s->text, s->len) == 0))
            return false;
        if (s->kind == SEG_PARAM && seg->len == 0)
            return false;
    }
    *wild_at = SIZE_MAX;
    return i == req->nseg;
}

/* The still-encoded rest of the path after the first `skip` segments. */
static ez_str raw_rest(const ez_req *req, size_t skip)
{
    const char *p = req->path.ptr + 1;
    const char *end = req->path.ptr + req->path.len;
    for (size_t j = 0; j < skip && p < end; j++) {
        const char *slash = memchr(p, '/', (size_t)(end - p));
        p = slash ? slash + 1 : end;
    }
    if (p > end)
        p = end;
    return (ez_str){ p, (size_t)(end - p) };
}

static void bind_params(const ez_route_entry *e, ez_req *req)
{
    req->nparams = 0;
    req->wild_start = req->nseg;
    for (size_t i = 0; i < e->nseg; i++) {
        const route_seg *s = &e->seg[i];
        if (s->kind == SEG_PARAM) {
            req->params[req->nparams++] = (ez_header){ { s->text, s->len }, req->seg[i] };
        } else if (s->kind == SEG_WILD) {
            req->wild_start = i;
            req->params[req->nparams++] = (ez_header){ { s->text, s->len }, raw_rest(req, i) };
        }
    }
}

ez_route_result ez_router_match(const ez_router *r, ez_req *req, ez_handler *fn, void **ctx,
                                char *allow, size_t allow_n)
{
    bool path_matched = false;
    bool allowed[EZ_OPTIONS + 1] = { false };
    const ez_route_entry *get_for_head = NULL;

    for (size_t k = 0; k < r->n; k++) {
        const ez_route_entry *e = &r->routes[k];
        size_t wild;
        if (!match_entry(e, req, &wild))
            continue;
        path_matched = true;
        allowed[e->method] = true;
        if (e->method == req->method) {
            bind_params(e, req);
            *fn = e->fn;
            *ctx = e->ctx;
            return EZ_ROUTE_FOUND;
        }
        if (req->method == EZ_HEAD && e->method == EZ_GET && !get_for_head)
            get_for_head = e;
    }
    if (get_for_head) {
        bind_params(get_for_head, req);
        *fn = get_for_head->fn;
        *ctx = get_for_head->ctx;
        return EZ_ROUTE_FOUND;
    }
    if (!path_matched)
        return EZ_ROUTE_NOT_FOUND;

    if (allowed[EZ_GET])
        allowed[EZ_HEAD] = true;
    static const char *const names[] = { "", "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS" };
    size_t o = 0;
    if (allow_n)
        allow[0] = '\0';
    for (int m = EZ_GET; m <= EZ_OPTIONS; m++) {
        if (!allowed[m])
            continue;
        size_t need = strlen(names[m]) + (o ? 2 : 0);
        if (o + need + 1 > allow_n)
            break;
        if (o) {
            memcpy(allow + o, ", ", 2);
            o += 2;
        }
        memcpy(allow + o, names[m], strlen(names[m]));
        o += strlen(names[m]);
        allow[o] = '\0';
    }
    return EZ_ROUTE_METHOD_NOT_ALLOWED;
}
