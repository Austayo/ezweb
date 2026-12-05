/* See ref_llhttp.h. This is ezweb's old src/http_parser.c, with trailers dropped. */
#include "ref_llhttp.h"

#include <string.h>

enum { LAST_NONE, LAST_URL, LAST_FIELD, LAST_VALUE };

static ref_parser *rp_of(llhttp_t *p)
{
    return (ref_parser *)p->data;
}

static int head_append(ref_parser *rp, const char *at, size_t len)
{
    if (ez_buf_append(&rp->head, at, len) != 0) {
        rp->fail = EZ_PARSE_HEADERS_TOO_LARGE;
        return -1;
    }
    return 0;
}

static int on_url(llhttp_t *p, const char *at, size_t len)
{
    ref_parser *rp = rp_of(p);
    if (rp->last != LAST_URL) {
        rp->url_off = rp->head.len;
        rp->url_len = 0;
        rp->last = LAST_URL;
    }
    if (head_append(rp, at, len) != 0)
        return -1;
    rp->url_len += len;
    return 0;
}

static int on_header_field(llhttp_t *p, const char *at, size_t len)
{
    ref_parser *rp = rp_of(p);
    if (rp->headers_done)
        return 0; /* a trailer */
    if (rp->last != LAST_FIELD) {
        if (rp->nheaders >= rp->limits.max_headers) {
            rp->fail = EZ_PARSE_HEADERS_TOO_LARGE;
            return -1;
        }
        size_t i = rp->nheaders++;
        rp->name_off[i] = rp->head.len;
        rp->name_len[i] = 0;
        rp->value_off[i] = 0;
        rp->value_len[i] = 0;
        rp->last = LAST_FIELD;
    }
    if (head_append(rp, at, len) != 0)
        return -1;
    rp->name_len[rp->nheaders - 1] += len;
    return 0;
}

static int on_header_value(llhttp_t *p, const char *at, size_t len)
{
    ref_parser *rp = rp_of(p);
    if (rp->headers_done)
        return 0;
    if (rp->nheaders == 0)
        return -1;
    size_t i = rp->nheaders - 1;
    if (rp->last != LAST_VALUE) {
        rp->value_off[i] = rp->head.len;
        rp->value_len[i] = 0;
        rp->last = LAST_VALUE;
    }
    if (head_append(rp, at, len) != 0)
        return -1;
    rp->value_len[i] += len;
    return 0;
}

static ez_str trim_ows(const char *s, size_t len)
{
    while (len && (s[len - 1] == ' ' || s[len - 1] == '\t'))
        len--;
    while (len && (s[0] == ' ' || s[0] == '\t')) {
        s++;
        len--;
    }
    return (ez_str){ s, len };
}

static ez_str header_value(const ref_parser *rp, size_t i)
{
    if (rp->value_len[i] == 0)
        return (ez_str){ "", 0 };
    ez_str v = trim_ows(rp->head.data + rp->value_off[i], rp->value_len[i]);
    return v.len ? v : (ez_str){ "", 0 };
}

static int on_headers_complete(llhttp_t *p)
{
    ref_parser *rp = rp_of(p);
    rp->last = LAST_NONE;
    rp->headers_done = true;
    if ((p->flags & F_CONTENT_LENGTH) && p->content_length > rp->limits.max_body_bytes) {
        rp->fail = EZ_PARSE_BODY_TOO_LARGE;
        return -1;
    }
    return 0;
}

static int on_body(llhttp_t *p, const char *at, size_t len)
{
    ref_parser *rp = rp_of(p);
    if (ez_buf_append(&rp->body, at, len) != 0) {
        rp->fail = EZ_PARSE_BODY_TOO_LARGE;
        return -1;
    }
    return 0;
}

static int on_message_complete(llhttp_t *p)
{
    rp_of(p)->done = true;
    return HPE_PAUSED;
}

static const llhttp_settings_t *settings(void)
{
    static llhttp_settings_t s;
    static bool ready;
    if (!ready) {
        llhttp_settings_init(&s);
        s.on_url = on_url;
        s.on_header_field = on_header_field;
        s.on_header_value = on_header_value;
        s.on_headers_complete = on_headers_complete;
        s.on_body = on_body;
        s.on_message_complete = on_message_complete;
        ready = true;
    }
    return &s;
}

void ref_init(ref_parser *rp, const ez_limits *limits)
{
    memset(rp, 0, sizeof *rp);
    rp->limits = *limits;
    if (rp->limits.max_headers > EZ_MAX_HEADERS)
        rp->limits.max_headers = EZ_MAX_HEADERS;
    ez_buf_init(&rp->head, limits->max_header_bytes);
    ez_buf_init(&rp->body, limits->max_body_bytes);
    llhttp_init(&rp->p, HTTP_REQUEST, settings());
    rp->p.data = rp;
}

void ref_free(ref_parser *rp)
{
    ez_buf_free(&rp->head);
    ez_buf_free(&rp->body);
}

ez_parse_status ref_feed(ref_parser *rp, const char *data, size_t len, size_t *consumed)
{
    *consumed = 0;
    if (rp->done)
        return EZ_PARSE_DONE;
    if (rp->fail != EZ_PARSE_NEED_MORE)
        return rp->fail;
    if (len == 0)
        return EZ_PARSE_NEED_MORE;
    llhttp_errno_t err = llhttp_execute(&rp->p, data, len);
    if (err == HPE_OK) {
        *consumed = len;
        return EZ_PARSE_NEED_MORE;
    }
    if ((err == HPE_PAUSED || err == HPE_PAUSED_UPGRADE) && rp->done) {
        const char *pos = llhttp_get_error_pos(&rp->p);
        *consumed = (pos && pos >= data && pos <= data + len) ? (size_t)(pos - data) : len;
        return EZ_PARSE_DONE;
    }
    if (rp->fail == EZ_PARSE_NEED_MORE)
        rp->fail = EZ_PARSE_BAD_REQUEST;
    return rp->fail;
}

static ez_method map_method(uint8_t m)
{
    switch (m) {
    case HTTP_GET: return EZ_GET;
    case HTTP_HEAD: return EZ_HEAD;
    case HTTP_POST: return EZ_POST;
    case HTTP_PUT: return EZ_PUT;
    case HTTP_PATCH: return EZ_PATCH;
    case HTTP_DELETE: return EZ_DELETE;
    case HTTP_OPTIONS: return EZ_OPTIONS;
    default: return EZ_METHOD_OTHER;
    }
}

bool ref_request(ref_parser *rp, ez_req *req)
{
    uint8_t m = llhttp_get_method(&rp->p);
    const char *name = llhttp_method_name((llhttp_method_t)m);
    req->method = map_method(m);
    req->method_name = (ez_str){ name, strlen(name) };
    req->http_major = llhttp_get_http_major(&rp->p);
    req->http_minor = llhttp_get_http_minor(&rp->p);
    req->keep_alive = llhttp_should_keep_alive(&rp->p) != 0;

    req->nheaders = rp->nheaders;
    for (size_t i = 0; i < rp->nheaders; i++) {
        req->headers[i].name = (ez_str){ rp->head.data + rp->name_off[i], rp->name_len[i] };
        req->headers[i].value = header_value(rp, i);
    }
    req->body = rp->body.len ? (ez_str){ rp->body.data, rp->body.len } : (ez_str){ "", 0 };

    if (rp->url_len == 0 || rp->head.data[rp->url_off] != '/')
        return false;
    req->target = (ez_str){ rp->head.data + rp->url_off, rp->url_len };
    return true;
}

void ref_next(ref_parser *rp)
{
    rp->done = false;
    rp->headers_done = false;
    rp->nheaders = 0;
    rp->last = LAST_NONE;
    rp->url_off = 0;
    rp->url_len = 0;
    rp->fail = EZ_PARSE_NEED_MORE;
    ez_buf_reset(&rp->head);
    ez_buf_reset(&rp->body);
    llhttp_resume(&rp->p);
}

bool ref_is_upgrade(const ref_parser *rp)
{
    return rp->p.upgrade != 0;
}
