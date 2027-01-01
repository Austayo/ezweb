/* Building responses: status, headers, body, cookies, redirects, error pages, and serialising
 * the head. */
#include "ez_internal.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>

void ez_res_init(ez_res *res, ez_buf *body, ez_arena *arena)
{
    memset(res, 0, sizeof *res);
    res->status = 200;
    res->body = body;
    res->arena = arena;
    res->file_fd = -1;
    ez_buf_reset(body);
}

void ez_res_status(ez_res *res, int status)
{
    if (status >= 100 && status <= 999)
        res->status = status;
}

int ez_res_get_status(const ez_res *res)
{
    return res->status;
}

static bool server_managed(ez_str name)
{
    static const char *const managed[] = { "content-length", "transfer-encoding", "connection",
                                           "keep-alive", "date", "upgrade" };
    for (size_t i = 0; i < sizeof managed / sizeof managed[0]; i++)
        if (ez_str_ieq_cstr(name, managed[i]))
            return true;
    return false;
}

int ez_res_header(ez_res *res, const char *name, const char *value)
{
    if (!name || !value)
        return -1;
    size_t nl = strlen(name), vl = strlen(value);
    ez_str n = { name, nl };
    if (!ez_is_token(name, nl) || !ez_is_field_value(value, vl) || server_managed(n))
        return -1;
    /* These can only appear once, so a second one replaces the first. */
    bool single = ez_str_ieq_cstr(n, "content-type") || ez_str_ieq_cstr(n, "location");
    size_t slot = res->nheaders;
    if (single)
        for (size_t i = 0; i < res->nheaders && slot == res->nheaders; i++)
            if (ez_str_ieq_cstr(res->headers[i].name, name))
                slot = i;
    if (slot >= EZ_MAX_RES_HEADERS)
        return -1;
    char *nc = ez_arena_strndup(res->arena, name, nl);
    char *vc = ez_arena_strndup(res->arena, value, vl);
    if (!nc || !vc)
        return -1;
    res->headers[slot] = (ez_header){ { nc, nl }, { vc, vl } };
    if (slot == res->nheaders)
        res->nheaders++;
    if (ez_str_ieq_cstr(n, "content-type"))
        res->has_content_type = true;
    return 0;
}

int ez_res_write(ez_res *res, const void *data, size_t len)
{
    if (res->failed || res->stream)
        return -1;
    if (ez_buf_append(res->body, data, len) != 0) {
        res->failed = true;
        return -1;
    }
    return 0;
}

int ez_res_puts(ez_res *res, const char *s)
{
    return ez_res_write(res, s, strlen(s));
}

int ez_res_html(ez_res *res, const char *s, size_t len)
{
    if (res->failed || res->stream)
        return -1;
    if (ez_html_escape(res->body, s, len) != 0) {
        res->failed = true;
        return -1;
    }
    return 0;
}

int ez_res_printf(ez_res *res, const char *fmt, ...)
{
    if (res->failed || res->stream)
        return -1;
    va_list ap;
    va_start(ap, fmt);
    int rc = ez_buf_vprintf(res->body, fmt, ap);
    va_end(ap);
    if (rc != 0)
        res->failed = true;
    return rc;
}

void ez_res_file(ez_res *res, int fd, off_t size)
{
    if (res->file_fd >= 0)
        close(res->file_fd);
    res->file_fd = fd;
    res->file_size = size;
}

void ez_res_reset_for_error(ez_res *res, int status)
{
    if (res->file_fd >= 0) {
        close(res->file_fd);
        res->file_fd = -1;
    }
    if (res->nkeep < res->nheaders)
        res->nheaders = res->nkeep;
    res->has_content_type = false;
    for (size_t i = 0; i < res->nheaders; i++)
        if (ez_str_ieq_cstr(res->headers[i].name, "content-type"))
            res->has_content_type = true;
    res->failed = false;
    res->upgrade = false;
    res->stream = false;
    res->as_is = false;
    res->status = status;
    res->error_page = status >= 400;
    ez_buf_reset(res->body);
    if (ez_status_has_body(status))
        (void)ez_buf_printf(res->body, "%d %s\n", status, ez_status_reason(status));
}

int ez_res_error(ez_res *res, int status)
{
    if (status < 400 || status > 599)
        status = 500;
    ez_res_reset_for_error(res, status);
    res->finished = true;
    return 0;
}

int ez_res_redirect(ez_res *res, int status, const char *location)
{
    if (status != 301 && status != 302 && status != 303 && status != 307 && status != 308)
        return -1;
    if (!location || !*location || ez_res_header(res, "Location", location) != 0)
        return -1;
    if (res->file_fd >= 0) {
        close(res->file_fd);
        res->file_fd = -1;
    }
    res->status = status;
    res->failed = false;
    res->upgrade = false;
    res->stream = false;
    res->error_page = false;
    res->finished = true;
    ez_buf_reset(res->body);
    return 0;
}

/* Characters a cookie value may hold (RFC 6265 cookie-octet). */
static bool cookie_value_ok(const char *v)
{
    for (const unsigned char *p = (const unsigned char *)v; *p; p++) {
        unsigned char c = *p;
        if (c < 0x21 || c > 0x7e || c == '"' || c == ',' || c == ';' || c == '\\')
            return false;
    }
    return true;
}

/* Path and Domain attribute values: printable, no semicolon. */
static bool cookie_attr_ok(const char *v)
{
    for (const unsigned char *p = (const unsigned char *)v; *p; p++)
        if (*p < 0x20 || *p > 0x7e || *p == ';')
            return false;
    return true;
}

int ez_res_cookie(ez_res *res, const char *name, const char *value, const ez_cookie_opts *opts)
{
    static const ez_cookie_opts defaults = { 0 };
    if (!opts)
        opts = &defaults;
    if (!name || !value || !ez_is_token(name, strlen(name)) || !cookie_value_ok(value))
        return -1;
    const char *path = opts->path ? opts->path : "/";
    if (path[0] != '/' || !cookie_attr_ok(path))
        return -1;
    if (opts->domain && (!*opts->domain || !cookie_attr_ok(opts->domain)))
        return -1;
    if (opts->max_age < -1)
        return -1;
    const char *same_site = "Lax";
    if (opts->same_site) {
        ez_str ss = { opts->same_site, strlen(opts->same_site) };
        if (ez_str_ieq_cstr(ss, "lax"))
            same_site = "Lax";
        else if (ez_str_ieq_cstr(ss, "strict"))
            same_site = "Strict";
        else if (ez_str_ieq_cstr(ss, "none") && (opts->secure || res->https))
            same_site = "None";
        else
            return -1;
    }

    ez_buf b;
    ez_buf_init(&b, 4096);
    int rc = ez_buf_printf(&b, "%s=%s; Path=%s", name, value, path);
    if (opts->domain)
        rc |= ez_buf_printf(&b, "; Domain=%s", opts->domain);
    if (opts->max_age != 0)
        rc |= ez_buf_printf(&b, "; Max-Age=%ld", opts->max_age < 0 ? 0L : opts->max_age);
    if (opts->secure || res->https)
        rc |= ez_buf_puts(&b, "; Secure");
    if (!opts->allow_script)
        rc |= ez_buf_puts(&b, "; HttpOnly");
    rc |= ez_buf_printf(&b, "; SameSite=%s", same_site);
    rc |= ez_buf_append(&b, "", 1);
    if (rc == 0)
        rc = ez_res_header(res, "Set-Cookie", b.data);
    ez_buf_free(&b);
    return rc ? -1 : 0;
}

int ez_res_out_cstr(ez_res *res, const char *s)
{
    return s ? ez_res_html(res, s, strlen(s)) : 0;
}

int ez_res_out_str(ez_res *res, ez_str s)
{
    return s.len ? ez_res_html(res, s.ptr, s.len) : 0;
}

int ez_res_raw_cstr(ez_res *res, const char *s)
{
    return s ? ez_res_write(res, s, strlen(s)) : 0;
}

int ez_res_raw_str(ez_res *res, ez_str s)
{
    return s.len ? ez_res_write(res, s.ptr, s.len) : 0;
}

int ez_res_out_char(ez_res *res, char c)
{
    return ez_res_html(res, &c, 1);
}

int ez_res_out_ll(ez_res *res, long long v)
{
    return ez_res_printf(res, "%lld", v);
}

int ez_res_out_ull(ez_res *res, unsigned long long v)
{
    return ez_res_printf(res, "%llu", v);
}

int ez_res_out_double(ez_res *res, double v)
{
    return ez_res_printf(res, "%g", v);
}

int ez_res_out_bool(ez_res *res, bool v)
{
    return ez_res_puts(res, v ? "true" : "false");
}

bool ez_status_has_body(int status)
{
    return status >= 200 && status != 204 && status != 304;
}

int ez_res_serialize_head(const ez_res *res, ez_buf *out, bool keep_alive, unsigned http_minor,
                          const char *date)
{
    int rc = 0;
    rc |= ez_buf_printf(out, "HTTP/1.1 %d %s\r\nDate: %s\r\n", res->status,
                        ez_status_reason(res->status), date);
    if (ez_status_has_body(res->status)) {
        long long body_len = res->stream        ? res->stream_length
                             : res->file_fd >= 0 ? (long long)res->file_size
                                                 : (long long)res->body->len;
        if (body_len >= 0)
            rc |= ez_buf_printf(out, "Content-Length: %lld\r\n", body_len);
        else if (http_minor >= 1) /* an HTTP/1.0 client reads until the connection closes */
            rc |= ez_buf_puts(out, "Transfer-Encoding: chunked\r\n");
        if (!res->has_content_type && !res->as_is)
            rc |= ez_buf_puts(out, "Content-Type: text/plain; charset=utf-8\r\n");
    }
    if (res->upgrade && res->status == 101)
        rc |= ez_buf_puts(out, "Connection: Upgrade\r\nUpgrade: websocket\r\n");
    else if (!keep_alive)
        rc |= ez_buf_puts(out, "Connection: close\r\n");
    else if (http_minor == 0)
        rc |= ez_buf_puts(out, "Connection: keep-alive\r\n");
    if (!res->as_is)
        rc |= ez_buf_puts(out, "X-Content-Type-Options: nosniff\r\n"
                           "X-Frame-Options: DENY\r\n"
                           "Referrer-Policy: same-origin\r\n");
    for (size_t i = 0; i < res->nheaders; i++) {
        rc |= ez_buf_append(out, res->headers[i].name.ptr, res->headers[i].name.len);
        rc |= ez_buf_append(out, ": ", 2);
        rc |= ez_buf_append(out, res->headers[i].value.ptr, res->headers[i].value.len);
        rc |= ez_buf_append(out, "\r\n", 2);
    }
    rc |= ez_buf_append(out, "\r\n", 2);
    return rc ? -1 : 0;
}

const char *ez_status_reason(int status)
{
    switch (status) {
    case 100: return "Continue";
    case 101: return "Switching Protocols";
    case 200: return "OK";
    case 201: return "Created";
    case 202: return "Accepted";
    case 204: return "No Content";
    case 301: return "Moved Permanently";
    case 302: return "Found";
    case 303: return "See Other";
    case 304: return "Not Modified";
    case 307: return "Temporary Redirect";
    case 308: return "Permanent Redirect";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 408: return "Request Timeout";
    case 409: return "Conflict";
    case 410: return "Gone";
    case 411: return "Length Required";
    case 413: return "Content Too Large";
    case 414: return "URI Too Long";
    case 415: return "Unsupported Media Type";
    case 422: return "Unprocessable Content";
    case 429: return "Too Many Requests";
    case 431: return "Request Header Fields Too Large";
    case 500: return "Internal Server Error";
    case 501: return "Not Implemented";
    case 502: return "Bad Gateway";
    case 503: return "Service Unavailable";
    case 504: return "Gateway Timeout";
    default: return "Unknown";
    }
}
