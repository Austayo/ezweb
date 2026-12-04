/* Request parsing on top of llhttp. llhttp does the HTTP grammar (and rejects request-smuggling
 * tricks such as Content-Length together with Transfer-Encoding); this file collects what it finds
 * into bounded buffers and enforces the size limits. */
#include "ez_internal.h"

#include <string.h>

enum { LAST_NONE, LAST_URL, LAST_FIELD, LAST_VALUE };

static ez_http_parser *hp_of(llhttp_t *p)
{
    return (ez_http_parser *)p->data;
}

static int head_append(ez_http_parser *hp, const char *at, size_t len)
{
    if (ez_buf_append(&hp->head, at, len) != 0) {
        hp->fail = EZ_PARSE_HEADERS_TOO_LARGE;
        return -1;
    }
    return 0;
}

static int on_message_begin(llhttp_t *p)
{
    hp_of(p)->in_message = true;
    return 0;
}

static int on_url(llhttp_t *p, const char *at, size_t len)
{
    ez_http_parser *hp = hp_of(p);
    if (hp->last != LAST_URL) {
        hp->url_off = hp->head.len;
        hp->url_len = 0;
        hp->last = LAST_URL;
    }
    if (head_append(hp, at, len) != 0)
        return -1;
    hp->url_len += len;
    return 0;
}

static int on_header_field(llhttp_t *p, const char *at, size_t len)
{
    ez_http_parser *hp = hp_of(p);
    if (hp->last != LAST_FIELD) {
        if (hp->nheaders >= hp->limits.max_headers) {
            hp->fail = EZ_PARSE_HEADERS_TOO_LARGE;
            return -1;
        }
        size_t i = hp->nheaders++;
        hp->name_off[i] = hp->head.len;
        hp->name_len[i] = 0;
        hp->value_off[i] = 0;
        hp->value_len[i] = 0;
        hp->last = LAST_FIELD;
    }
    if (head_append(hp, at, len) != 0)
        return -1;
    hp->name_len[hp->nheaders - 1] += len;
    return 0;
}

static int on_header_value(llhttp_t *p, const char *at, size_t len)
{
    ez_http_parser *hp = hp_of(p);
    if (hp->nheaders == 0)
        return -1;
    size_t i = hp->nheaders - 1;
    if (hp->last != LAST_VALUE) {
        hp->value_off[i] = hp->head.len;
        hp->value_len[i] = 0;
        hp->last = LAST_VALUE;
    }
    if (head_append(hp, at, len) != 0)
        return -1;
    hp->value_len[i] += len;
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

static ez_str header_value(const ez_http_parser *hp, size_t i)
{
    if (hp->value_len[i] == 0)
        return (ez_str){ "", 0 };
    return trim_ows(hp->head.data + hp->value_off[i], hp->value_len[i]);
}

static int on_headers_complete(llhttp_t *p)
{
    ez_http_parser *hp = hp_of(p);
    hp->last = LAST_NONE;
    hp->headers_done = true;
    /* Refuse an oversized body before any of it is read. */
    if ((p->flags & F_CONTENT_LENGTH) && p->content_length > hp->limits.max_body_bytes) {
        hp->fail = EZ_PARSE_BODY_TOO_LARGE;
        return -1;
    }
    bool has_body = (p->flags & F_CHUNKED) || ((p->flags & F_CONTENT_LENGTH) && p->content_length > 0);
    if (has_body && p->http_major == 1 && p->http_minor >= 1) {
        for (size_t i = 0; i < hp->nheaders; i++) {
            ez_str name = { hp->head.data + hp->name_off[i], hp->name_len[i] };
            if (ez_str_ieq_cstr(name, "expect") && ez_str_ieq_cstr(header_value(hp, i), "100-continue"))
                hp->expect_continue = true;
        }
    }
    return 0;
}

static int on_body(llhttp_t *p, const char *at, size_t len)
{
    ez_http_parser *hp = hp_of(p);
    if (ez_buf_append(&hp->body, at, len) != 0) {
        hp->fail = EZ_PARSE_BODY_TOO_LARGE;
        return -1;
    }
    return 0;
}

static int on_message_complete(llhttp_t *p)
{
    /* Stop here: the request is handled before any pipelined request behind it is parsed. */
    hp_of(p)->done = true;
    return HPE_PAUSED;
}

static const llhttp_settings_t *parser_settings(void)
{
    static llhttp_settings_t s;
    static bool ready;
    if (!ready) {
        llhttp_settings_init(&s);
        s.on_message_begin = on_message_begin;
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

void ez_http_parser_init(ez_http_parser *hp, const ez_limits *limits)
{
    memset(hp, 0, sizeof *hp);
    hp->limits = *limits;
    if (hp->limits.max_headers > EZ_MAX_HEADERS)
        hp->limits.max_headers = EZ_MAX_HEADERS;
    ez_buf_init(&hp->head, limits->max_header_bytes);
    ez_buf_init(&hp->body, limits->max_body_bytes);
    llhttp_init(&hp->p, HTTP_REQUEST, parser_settings());
    hp->p.data = hp;
}

void ez_http_parser_free(ez_http_parser *hp)
{
    ez_buf_free(&hp->head);
    ez_buf_free(&hp->body);
}

ez_parse_status ez_http_parser_feed(ez_http_parser *hp, const char *data, size_t len, size_t *consumed)
{
    *consumed = 0;
    if (hp->done)
        return EZ_PARSE_DONE;
    if (hp->fail != EZ_PARSE_NEED_MORE)
        return hp->fail;
    if (len == 0)
        return EZ_PARSE_NEED_MORE;

    llhttp_errno_t err = llhttp_execute(&hp->p, data, len);
    if (err == HPE_OK) {
        *consumed = len;
        return EZ_PARSE_NEED_MORE;
    }
    if ((err == HPE_PAUSED || err == HPE_PAUSED_UPGRADE) && hp->done) {
        const char *pos = llhttp_get_error_pos(&hp->p);
        *consumed = (pos && pos >= data && pos <= data + len) ? (size_t)(pos - data) : len;
        return EZ_PARSE_DONE;
    }
    if (hp->fail == EZ_PARSE_NEED_MORE)
        hp->fail = EZ_PARSE_BAD_REQUEST;
    return hp->fail;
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

bool ez_http_parser_request(ez_http_parser *hp, ez_req *req)
{
    uint8_t m = llhttp_get_method(&hp->p);
    const char *name = llhttp_method_name((llhttp_method_t)m);
    req->method = map_method(m);
    req->method_name = (ez_str){ name, strlen(name) };
    req->http_major = llhttp_get_http_major(&hp->p);
    req->http_minor = llhttp_get_http_minor(&hp->p);
    req->keep_alive = llhttp_should_keep_alive(&hp->p) != 0;

    req->nheaders = hp->nheaders;
    for (size_t i = 0; i < hp->nheaders; i++) {
        req->headers[i].name = (ez_str){ hp->head.data + hp->name_off[i], hp->name_len[i] };
        req->headers[i].value = header_value(hp, i);
    }
    req->body = hp->body.len ? (ez_str){ hp->body.data, hp->body.len } : (ez_str){ "", 0 };

    if (hp->url_len == 0 || hp->head.data[hp->url_off] != '/')
        return false;
    req->target = (ez_str){ hp->head.data + hp->url_off, hp->url_len };
    const char *q = memchr(req->target.ptr, '?', req->target.len);
    if (q) {
        size_t plen = (size_t)(q - req->target.ptr);
        req->path = (ez_str){ req->target.ptr, plen };
        req->query = (ez_str){ q + 1, req->target.len - plen - 1 };
    } else {
        req->path = req->target;
        req->query = (ez_str){ "", 0 };
    }
    return true;
}

void ez_http_parser_next(ez_http_parser *hp)
{
    hp->done = false;
    hp->in_message = false;
    hp->headers_done = false;
    hp->expect_continue = false;
    hp->nheaders = 0;
    hp->last = LAST_NONE;
    hp->url_off = 0;
    hp->url_len = 0;
    hp->fail = EZ_PARSE_NEED_MORE;
    /* Keep modest buffers around for the next request; give big ones back. */
    ez_buf_trim(&hp->head, 16 * 1024);
    ez_buf_trim(&hp->body, 64 * 1024);
    llhttp_resume(&hp->p);
}

bool ez_http_parser_is_upgrade(const ez_http_parser *hp)
{
    return hp->p.upgrade != 0;
}
