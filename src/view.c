/* Views: what a .csp page hands to its layout (rendered body, sections, string values), and
 * rendering a page inside its layout. */
#include "ez_internal.h"

#include <string.h>

bool ez_str_eq(ez_str a, const char *b)
{
    return b && ez_str_eq_cstr(a, b);
}

bool ez_str_ieq(ez_str a, const char *b)
{
    return b && ez_str_ieq_cstr(a, b);
}

void ez_view_init(ez_view *view, void *ctx)
{
    memset(view, 0, sizeof *view);
    view->ctx = ctx;
}

int ez_view_set(ez_view *view, const char *key, const char *value)
{
    if (!key)
        return -1;
    for (size_t i = 0; i < view->nvars; i++) {
        if (strcmp(view->vars[i].key, key) == 0) {
            view->vars[i].value = value;
            return 0;
        }
    }
    if (view->nvars >= EZ_VIEW_MAX_VARS)
        return -1;
    view->vars[view->nvars].key = key;
    view->vars[view->nvars].value = value;
    view->nvars++;
    return 0;
}

const char *ez_view_get(const ez_view *view, const char *key)
{
    for (size_t i = 0; key && i < view->nvars; i++)
        if (strcmp(view->vars[i].key, key) == 0)
            return view->vars[i].value;
    return NULL;
}

/* Moves body bytes from mark to the end into the request arena. */
static int take_from(ez_res *res, size_t mark, ez_str *out)
{
    ez_buf *b = res->body;
    if (mark > b->len)
        return -1;
    size_t n = b->len - mark;
    char *copy = ez_arena_alloc(res->arena, n + 1);
    if (!copy) {
        res->failed = true;
        return -1;
    }
    memcpy(copy, b->data ? b->data + mark : "", n);
    copy[n] = '\0';
    b->len = mark;
    *out = (ez_str){ copy, n };
    return 0;
}

int ez_view_render(ez_req *req, ez_res *res, ez_view *view, ez_render_fn body, ez_render_fn layout)
{
    if (!res->has_content_type && ez_res_header(res, "Content-Type", "text/html; charset=utf-8") != 0)
        return -1;
    if (!layout)
        return body(req, res, view);
    size_t mark = res->body->len;
    int rc = body(req, res, view);
    if (rc < 0 || res->finished || res->failed)
        return rc;
    if (take_from(res, mark, &view->body) != 0)
        return -1;
    return layout(req, res, view);
}

int ez_view_write_body(ez_res *res, const ez_view *view)
{
    return ez_res_raw_str(res, view->body);
}

static const ez_str *find_section(const ez_view *view, const char *name)
{
    for (size_t i = 0; name && i < view->nsections; i++)
        if (strcmp(view->sections[i].name, name) == 0)
            return &view->sections[i].html;
    return NULL;
}

int ez_view_write_section(ez_res *res, const ez_view *view, const char *name)
{
    const ez_str *s = find_section(view, name);
    return s ? ez_res_raw_str(res, *s) : 0;
}

bool ez_view_has_section(const ez_view *view, const char *name)
{
    return find_section(view, name) != NULL;
}

size_t ez_view_section_begin(ez_res *res)
{
    return res->body->len;
}

int ez_view_section_end(ez_res *res, ez_view *view, const char *name, size_t mark)
{
    ez_str html;
    if (!name || take_from(res, mark, &html) != 0)
        return -1;
    for (size_t i = 0; i < view->nsections; i++) {
        if (strcmp(view->sections[i].name, name) == 0) {
            view->sections[i].html = html;
            return 0;
        }
    }
    if (view->nsections >= EZ_VIEW_MAX_SECTIONS)
        return -1;
    view->sections[view->nsections].name = name;
    view->sections[view->nsections].html = html;
    view->nsections++;
    return 0;
}
