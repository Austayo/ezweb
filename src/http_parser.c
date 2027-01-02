/* ezweb's HTTP/1.1 request parser.
 *
 * It follows RFC 9112 strictly. Request smuggling works by getting two programs (a proxy and a
 * server, say) to read the same bytes as different requests, so anything that could be read more
 * than one way is refused instead of guessed at:
 *   - every line ends in CR LF; a CR or LF on its own anywhere is refused
 *   - no whitespace between a header name and its colon, and no folded (continued) header lines
 *   - Content-Length is plain digits and appears once
 *   - Transfer-Encoding appears once, says exactly "chunked", and never comes with Content-Length
 *     or in an HTTP/1.0 request
 *   - one Host header at most
 *   - only HTTP/1.0 and HTTP/1.1, and only the methods in the table below
 *
 * Bytes may arrive split anywhere, even one at a time: `state` records where the next byte
 * belongs. But nearly always a request's whole head comes in one read, and then whole_head() takes
 * it at once, several times as fast. It only ever takes what's right: a head with anything wrong or
 * unusual about it goes through the states below like one that comes in pieces, and they alone say
 * what's refused, and why. The tests and the fuzzer check that the two agree.
 *
 * Both use SIMD where the processor has it (scan.c). Parsing stops at the end of each request, so a
 * pipelined request behind it waits until this one has been answered. */
#include "ez_internal.h"

#include <stddef.h>
#include <string.h>

enum {
    S_START = 0,     /* before the request line; empty lines here are skipped */
    S_START_LF,
    S_METHOD,
    S_TARGET,
    S_VERSION,
    S_LINE_LF,       /* the LF ending the request line */
    S_FIELD_START,   /* the start of a header line, or of the empty line that ends the headers */
    S_NAME,
    S_VALUE,
    S_VALUE_LF,
    S_HEAD_LF,       /* the LF of the empty line */
    S_BODY,          /* Content-Length bytes */
    S_CHUNK_SIZE,
    S_EXT_NAME_START, /* chunk extensions: ;name  ;name=token  ;name="quoted string" */
    S_EXT_NAME,
    S_EXT_VALUE_START,
    S_EXT_TOKEN,
    S_EXT_QUOTED,
    S_EXT_QUOTED_PAIR, /* the byte after a backslash in a quoted string */
    S_EXT_AFTER_QUOTED,
    S_CHUNK_SIZE_LF,
    S_CHUNK_DATA,
    S_CHUNK_DATA_CR,
    S_CHUNK_DATA_LF,
    S_TRAILER_START,
    S_TRAILER_NAME,
    S_TRAILER_VALUE,
    S_TRAILER_LF,
    S_END_LF,        /* the LF of the empty line after the trailers */
    S_DONE,
};

/* Methods registered with IANA. One no route uses gets 405 Method Not Allowed; anything else is
 * refused while parsing. The common ones come first, since the table is searched in order. */
#define M(name, method) { name, sizeof name - 1, method }
static const struct {
    const char *name;
    size_t len;
    ez_method method;
} methods[] = {
    M("GET", EZ_GET),          M("POST", EZ_POST),            M("HEAD", EZ_HEAD),
    M("PUT", EZ_PUT),          M("DELETE", EZ_DELETE),        M("PATCH", EZ_PATCH),
    M("OPTIONS", EZ_OPTIONS),  M("CONNECT", EZ_METHOD_OTHER), M("TRACE", EZ_METHOD_OTHER),
    /* WebDAV and its extensions */
    M("ACL", EZ_METHOD_OTHER),        M("BIND", EZ_METHOD_OTHER),       M("CHECKOUT", EZ_METHOD_OTHER),
    M("COPY", EZ_METHOD_OTHER),       M("LINK", EZ_METHOD_OTHER),       M("LOCK", EZ_METHOD_OTHER),
    M("MERGE", EZ_METHOD_OTHER),      M("MKACTIVITY", EZ_METHOD_OTHER), M("MKCALENDAR", EZ_METHOD_OTHER),
    M("MKCOL", EZ_METHOD_OTHER),      M("MOVE", EZ_METHOD_OTHER),       M("PROPFIND", EZ_METHOD_OTHER),
    M("PROPPATCH", EZ_METHOD_OTHER),  M("REBIND", EZ_METHOD_OTHER),     M("REPORT", EZ_METHOD_OTHER),
    M("SEARCH", EZ_METHOD_OTHER),     M("UNBIND", EZ_METHOD_OTHER),     M("UNLINK", EZ_METHOD_OTHER),
    M("UNLOCK", EZ_METHOD_OTHER),
};
#undef M
enum { M_CONNECT = 7 };

static inline int hex_digit(unsigned char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    unsigned char lower = c | 0x20;
    if (lower >= 'a' && lower <= 'f')
        return lower - 'a' + 10;
    return -1;
}

static inline bool is_ows(char c)
{
    return c == ' ' || c == '\t';
}

static ez_str trim_ows(const char *s, size_t len)
{
    while (len && is_ows(s[len - 1]))
        len--;
    while (len && is_ows(s[0])) {
        s++;
        len--;
    }
    return (ez_str){ s, len };
}

static ez_parse_status fail(ez_http_parser *hp, ez_parse_status st, const char *why)
{
    hp->fail = st;
    hp->why = why;
    return st;
}

static bool keep(ez_http_parser *hp, const unsigned char *p, size_t n)
{
    if (ez_buf_append(&hp->head, p, n) == 0)
        return true;
    fail(hp, EZ_PARSE_HEADERS_TOO_LARGE, "request target and headers over the limit");
    return false;
}

/* Chunk extensions and trailers are read and thrown away, but they count against the body limit
 * so that a client can't keep a connection busy with them forever. */
static bool discard(ez_http_parser *hp, size_t n)
{
    hp->discarded += n;
    if (hp->discarded <= hp->limits.max_body_bytes - hp->body.len)
        return true;
    fail(hp, EZ_PARSE_BODY_TOO_LARGE, "chunk extensions or trailers over the body limit");
    return false;
}

static bool take_body(ez_http_parser *hp, const unsigned char *p, size_t n)
{
    if (ez_buf_append(&hp->body, p, n) == 0)
        return true;
    fail(hp, EZ_PARSE_BODY_TOO_LARGE, "body over the limit");
    return false;
}

static ez_parse_status content_length(ez_http_parser *hp, ez_str v)
{
    if (hp->has_content_length)
        return fail(hp, EZ_PARSE_BAD_REQUEST, "more than one Content-Length");
    if (v.len == 0)
        return fail(hp, EZ_PARSE_BAD_REQUEST, "empty Content-Length");
    uint64_t n = 0;
    for (size_t i = 0; i < v.len; i++) {
        unsigned char c = (unsigned char)v.ptr[i];
        if (c < '0' || c > '9')
            return fail(hp, EZ_PARSE_BAD_REQUEST, "Content-Length is not a plain number");
        if (n > (UINT64_MAX - 9) / 10)
            return fail(hp, EZ_PARSE_BODY_TOO_LARGE, "Content-Length too big");
        n = n * 10 + (uint64_t)(c - '0');
    }
    hp->has_content_length = true;
    hp->content_length = n;
    return EZ_PARSE_NEED_MORE;
}

static ez_parse_status transfer_encoding(ez_http_parser *hp, ez_str v)
{
    if (hp->chunked)
        return fail(hp, EZ_PARSE_BAD_REQUEST, "more than one Transfer-Encoding");
    if (hp->http_minor == 0)
        return fail(hp, EZ_PARSE_BAD_REQUEST, "Transfer-Encoding in an HTTP/1.0 request");
    if (!ez_str_ieq_cstr(v, "chunked"))
        return fail(hp, EZ_PARSE_BAD_REQUEST, "Transfer-Encoding other than chunked");
    hp->chunked = true;
    return EZ_PARSE_NEED_MORE;
}

/* The Connection options. When parsers disagree about these, the safe outcome is a closed
 * connection, so "close" and "upgrade" (after which ezweb also closes) are recognised with any
 * whitespace around them, and "keep-alive" only with spaces: llhttp doesn't recognise it next to
 * a tab. `raw` is the value before trimming. */
static void connection_options(ez_http_parser *hp, ez_str raw)
{
    size_t i = 0;
    while (i < raw.len) {
        size_t j = i;
        while (j < raw.len && raw.ptr[j] != ',')
            j++;
        ez_str opt = trim_ows(raw.ptr + i, j - i);
        if (ez_str_ieq_cstr(opt, "close")) {
            hp->conn_close = true;
        } else if (ez_str_ieq_cstr(opt, "upgrade")) {
            hp->conn_upgrade = true;
        } else if (ez_str_ieq_cstr(opt, "keep-alive")) {
            size_t a = i, b = j;
            while (a < b && raw.ptr[a] == ' ')
                a++;
            while (b > a && raw.ptr[b - 1] == ' ')
                b--;
            if (b - a == opt.len) /* nothing but spaces around it */
                hp->conn_keep_alive = true;
        }
        i = j + 1;
    }
}

/* A header line has ended: trim the value and act on the headers that affect parsing. */
static ez_parse_status field_done(ez_http_parser *hp, ez_field *f)
{
    /* The first letters of the names below, by their length: few others get past this. */
    static const char first[18] = { [4] = 'h', [6] = 'e', [7] = 'u', [10] = 'c', [14] = 'c', [17] = 't' };
    const ez_str raw = { hp->head.data + f->value_off, f->value_len };
    ez_str v = raw;
    /* The headers that frame the body may not end in whitespace (llhttp refuses a trailing tab
     * there, and no real client sends either). One that's nothing else is empty, which they may not be either. */
    bool trailing_ws = raw.len && is_ows(raw.ptr[raw.len - 1]);
    if (raw.len && (trailing_ws || is_ows(raw.ptr[0]))) {
        v = trim_ows(raw.ptr, raw.len);
        trailing_ws = trailing_ws && v.len > 0;
        f->value_off = (uint32_t)(v.ptr - hp->head.data);
        f->value_len = (uint32_t)v.len;
    }
    const ez_str name = { hp->head.data + f->name_off, f->name_len };
    if (name.len >= sizeof first || first[name.len] != (name.ptr[0] | 0x20))
        return EZ_PARSE_NEED_MORE;

    switch (name.len) {
    case 4:
        if (ez_str_ieq_cstr(name, "host")) {
            if (hp->has_host)
                return fail(hp, EZ_PARSE_BAD_REQUEST, "more than one Host");
            hp->has_host = true;
        }
        break;
    case 6:
        if (ez_str_ieq_cstr(name, "expect") && ez_str_ieq_cstr(v, "100-continue"))
            hp->expect_seen = true;
        break;
    case 7:
        if (ez_str_ieq_cstr(name, "upgrade") && v.len > 0) /* an empty one names no protocol */
            hp->has_upgrade = true;
        break;
    case 10:
        if (ez_str_ieq_cstr(name, "connection"))
            connection_options(hp, raw);
        break;
    case 14:
        if (ez_str_ieq_cstr(name, "content-length")) {
            if (trailing_ws)
                return fail(hp, EZ_PARSE_BAD_REQUEST, "whitespace after Content-Length");
            return content_length(hp, v);
        }
        break;
    case 17:
        if (ez_str_ieq_cstr(name, "transfer-encoding")) {
            if (trailing_ws)
                return fail(hp, EZ_PARSE_BAD_REQUEST, "whitespace after Transfer-Encoding");
            return transfer_encoding(hp, v);
        }
        break;
    default:
        break;
    }
    return EZ_PARSE_NEED_MORE;
}

static int find_method(const char *name, size_t n)
{
    for (size_t i = 0; i < sizeof methods / sizeof methods[0]; i++)
        if (methods[i].len == n && memcmp(methods[i].name, name, n) == 0)
            return (int)i;
    return -1;
}

/* Trailers arrive after the body, too late to frame or route the request (RFC 9110 6.5.1); one
 * claiming to is refused. The name being read is in tok. */
static bool framing_trailer(const ez_http_parser *hp)
{
    if (hp->ntok > sizeof hp->tok)
        return false;
    ez_str name = { hp->tok, hp->ntok };
    return ez_str_ieq_cstr(name, "content-length") || ez_str_ieq_cstr(name, "transfer-encoding") ||
           ez_str_ieq_cstr(name, "host");
}

/* The empty line after the headers: decide how the body is framed. */
static ez_parse_status head_done(ez_http_parser *hp)
{
    hp->headers_done = true;
    if (hp->chunked && hp->has_content_length)
        return fail(hp, EZ_PARSE_BAD_REQUEST, "both Content-Length and Transfer-Encoding");
    /* Refuse an oversized body before any of it is read. */
    if (hp->content_length > hp->limits.max_body_bytes)
        return fail(hp, EZ_PARSE_BODY_TOO_LARGE, "Content-Length over the body limit");

    bool has_body = hp->chunked || hp->content_length > 0;
    /* CONNECT has no content (RFC 9110 9.3.6); other parsers end it at the headers. */
    if (has_body && hp->method == M_CONNECT)
        return fail(hp, EZ_PARSE_BAD_REQUEST, "CONNECT with a body");
    hp->expect_continue = has_body && hp->expect_seen && hp->http_minor >= 1;
    if (hp->chunked) {
        hp->state = S_CHUNK_SIZE;
    } else if (hp->content_length > 0) {
        hp->remaining = hp->content_length;
        hp->state = S_BODY;
    } else {
        hp->state = S_DONE;
        hp->done = true;
    }
    return EZ_PARSE_NEED_MORE;
}

void ez_http_parser_init(ez_http_parser *hp, const ez_limits *limits)
{
    memset(hp, 0, sizeof *hp);
    hp->limits = *limits;
    if (hp->limits.max_header_bytes > INT32_MAX) /* places in the head are 32 bits */
        hp->limits.max_header_bytes = INT32_MAX;
    if (hp->limits.max_headers > EZ_MAX_HEADERS)
        hp->limits.max_headers = EZ_MAX_HEADERS;
    ez_buf_init(&hp->head, hp->limits.max_header_bytes);
    ez_buf_init(&hp->body, limits->max_body_bytes);
    hp->method = -1;
}

void ez_http_parser_free(ez_http_parser *hp)
{
    ez_buf_free(&hp->head);
    ez_buf_free(&hp->body);
}

static inline bool is_crlf(const unsigned char *p, const unsigned char *end)
{
    return end - p >= 2 && p[0] == '\r' && p[1] == '\n';
}

/* The line with a chunk's size has ended: on to its data, or to the trailers after the last one. */
static bool chunk_begins(ez_http_parser *hp)
{
    if (hp->remaining == 0) {
        hp->state = S_TRAILER_START;
        return true;
    }
    /* Refuse a chunk that can't fit before reading it. */
    if (hp->remaining > hp->limits.max_body_bytes - hp->body.len) {
        fail(hp, EZ_PARSE_BODY_TOO_LARGE, "body over the limit");
        return false;
    }
    hp->state = S_CHUNK_DATA;
    return true;
}

/* When all of a head is there, and there's nothing wrong with how it's written, reads it at once. Returns how
 * long it was, or 0: then nothing has changed, and it goes the long way. What its headers say together can
 * still be refused here, by the same functions in the same order. */
static size_t whole_head(ez_http_parser *hp, const unsigned char *p, size_t avail)
{
    /* Most requests have no body, and then what's there ends with the head. Otherwise look for where it does. */
    size_t n = avail;
    if (n < 4 || memcmp(p + n - 4, "\r\n\r\n", 4) != 0)
        n = ez_scan_head_end(p, avail);
    /* (The limit is on the target, names and values. This counts all of it, and what it doesn't like may be fine.) */
    if (n == 0 || ez_buf_reserve(&hp->head, n + EZ_HEAD_PAD) != 0)
        return 0;
    char *const s = hp->head.data;
    memcpy(s, p, n);
    memset(s + n, 0, EZ_HEAD_PAD);
    ez_head h = { .max_fields = hp->limits.max_headers, .fields = hp->fields };
    n = ez_scan_head((const unsigned char *)s, &h);
    if (n == 0)
        return 0;
    const int method = find_method(s, h.method_len);
    if (method < 0)
        return 0;
    hp->head.len = n;
    hp->in_message = true;
    hp->method = method;
    hp->http_minor = h.minor;
    hp->url_off = h.target_off;
    hp->url_len = h.target_len;
    hp->nheaders = h.nfields;
    for (size_t i = 0; i < h.nfields; i++)
        if (field_done(hp, &hp->fields[i]) != EZ_PARSE_NEED_MORE)
            return n;
    (void)head_done(hp);
    return n;
}

ez_parse_status ez_http_parser_feed(ez_http_parser *hp, const char *data, size_t len, size_t *consumed)
{
    *consumed = 0;
    if (hp->done)
        return EZ_PARSE_DONE;
    if (hp->fail != EZ_PARSE_NEED_MORE)
        return hp->fail;

    const unsigned char *const start = (const unsigned char *)data;
    const unsigned char *p = start, *const end = start + len;
    if (hp->state == S_START) {
        p += whole_head(hp, p, len);
        if (hp->fail != EZ_PARSE_NEED_MORE)
            return hp->fail;
    }
    while (p < end && !hp->done) {
        const unsigned char c = *p;
        const size_t avail = (size_t)(end - p);
        size_t n;
        switch (hp->state) {
        case S_START:
            if (c == '\r') {
                hp->state = S_START_LF;
                p++;
                break;
            }
            if (!ez_tchar[c])
                return fail(hp, EZ_PARSE_BAD_REQUEST, "the request line doesn't start with a method");
            hp->in_message = true;
            hp->state = S_METHOD;
            break;

        case S_START_LF:
            if (c != '\n')
                return fail(hp, EZ_PARSE_BAD_REQUEST, "CR without LF");
            hp->state = S_START;
            p++;
            break;

        case S_METHOD:
            if (c == ' ') {
                hp->method = find_method(hp->tok, hp->ntok);
                if (hp->method < 0)
                    return fail(hp, EZ_PARSE_BAD_REQUEST, "unknown method");
                hp->url_off = hp->head.len;
                hp->state = S_TARGET;
                p++;
                break;
            }
            if (!ez_tchar[c])
                return fail(hp, EZ_PARSE_BAD_REQUEST, "bad byte in the request line");
            if (hp->ntok == sizeof hp->tok - 1)
                return fail(hp, EZ_PARSE_BAD_REQUEST, "unknown method");
            hp->tok[hp->ntok++] = (char)c;
            p++;
            break;

        case S_TARGET:
            n = ez_scan_target(p, avail);
            if (n) {
                if (!keep(hp, p, n))
                    return hp->fail;
                hp->url_len += n;
                p += n;
                break;
            }
            if (c != ' ')
                return fail(hp, EZ_PARSE_BAD_REQUEST, "bad byte in the request target");
            if (hp->url_len == 0)
                return fail(hp, EZ_PARSE_BAD_REQUEST, "empty request target");
            hp->ntok = 0;
            hp->state = S_VERSION;
            p++;
            break;

        case S_VERSION:
            if (c == '\r') {
                if (hp->ntok != 8 || memcmp(hp->tok, "HTTP/1.", 7) != 0 ||
                    (hp->tok[7] != '0' && hp->tok[7] != '1'))
                    return fail(hp, EZ_PARSE_BAD_REQUEST, "not HTTP/1.0 or HTTP/1.1");
                hp->http_minor = (unsigned)(hp->tok[7] - '0');
                hp->state = S_LINE_LF;
                p++;
                break;
            }
            if (hp->ntok == 8)
                return fail(hp, EZ_PARSE_BAD_REQUEST, "not HTTP/1.0 or HTTP/1.1");
            hp->tok[hp->ntok++] = (char)c;
            p++;
            break;

        case S_LINE_LF:
            if (c != '\n')
                return fail(hp, EZ_PARSE_BAD_REQUEST, "CR without LF");
            hp->state = S_FIELD_START;
            p++;
            break;

        case S_FIELD_START:
            if (c == '\r') {
                hp->state = S_HEAD_LF;
                p++;
                break;
            }
            if (c == ' ' || c == '\t')
                return fail(hp, EZ_PARSE_BAD_REQUEST, "folded header line");
            if (!ez_tchar[c])
                return fail(hp, EZ_PARSE_BAD_REQUEST, "bad byte at the start of a header line");
            if (hp->nheaders >= hp->limits.max_headers)
                return fail(hp, EZ_PARSE_HEADERS_TOO_LARGE, "too many headers");
            hp->fields[hp->nheaders++] = (ez_field){ .name_off = (uint32_t)hp->head.len };
            hp->state = S_NAME;
            break;

        case S_NAME:
            n = ez_scan_token(p, avail);
            if (n) {
                if (!keep(hp, p, n))
                    return hp->fail;
                hp->fields[hp->nheaders - 1].name_len += (uint32_t)n;
                p += n;
                break;
            }
            if (c == ':') {
                hp->fields[hp->nheaders - 1].value_off = (uint32_t)hp->head.len;
                hp->state = S_VALUE;
                p++;
                break;
            }
            if (c == ' ' || c == '\t')
                return fail(hp, EZ_PARSE_BAD_REQUEST, "whitespace between a header name and its colon");
            return fail(hp, EZ_PARSE_BAD_REQUEST, "bad byte in a header name");

        case S_VALUE:
            n = ez_scan_value(p, avail);
            if (n) {
                if (!keep(hp, p, n))
                    return hp->fail;
                hp->fields[hp->nheaders - 1].value_len += (uint32_t)n;
                p += n;
                break;
            }
            if (c != '\r')
                return fail(hp, EZ_PARSE_BAD_REQUEST,
                            c == '\n' ? "LF without CR" : "bad byte in a header value");
            hp->state = S_VALUE_LF;
            p++;
            break;

        case S_VALUE_LF:
            if (c != '\n')
                return fail(hp, EZ_PARSE_BAD_REQUEST, "CR without LF");
            p++;
            if (field_done(hp, &hp->fields[hp->nheaders - 1]) != EZ_PARSE_NEED_MORE)
                return hp->fail;
            hp->state = S_FIELD_START;
            break;

        case S_HEAD_LF:
            if (c != '\n')
                return fail(hp, EZ_PARSE_BAD_REQUEST, "CR without LF");
            p++;
            if (head_done(hp) != EZ_PARSE_NEED_MORE)
                return hp->fail;
            break;

        case S_BODY:
            n = avail < hp->remaining ? avail : (size_t)hp->remaining;
            if (!take_body(hp, p, n))
                return hp->fail;
            hp->remaining -= n;
            p += n;
            if (hp->remaining == 0) {
                hp->state = S_DONE;
                hp->done = true;
            }
            break;

        case S_CHUNK_SIZE: {
            int d = hex_digit(c);
            if (d >= 0) {
                do {
                    /* Sixteen hex digits fill 64 bits; more can only be padding or an overflow. */
                    if (hp->chunk_digits == 16)
                        return fail(hp, EZ_PARSE_BAD_REQUEST, "chunk size too long");
                    hp->remaining = hp->remaining << 4 | (uint64_t)d;
                    hp->chunk_digits++;
                } while (++p < end && (d = hex_digit(*p)) >= 0);
                if (is_crlf(p, end)) { /* as the next two states would */
                    p += 2;
                    if (!chunk_begins(hp))
                        return hp->fail;
                }
                break;
            }
            if (hp->chunk_digits == 0)
                return fail(hp, EZ_PARSE_BAD_REQUEST, "missing chunk size");
            if (c == '\r')
                hp->state = S_CHUNK_SIZE_LF;
            else if (c == ';')
                hp->state = S_EXT_NAME_START;
            else
                return fail(hp, EZ_PARSE_BAD_REQUEST, "bad byte after a chunk size");
            p++;
            break;
        }

        /* Chunk extensions follow RFC 9112 section 7.1.1 exactly, except that the optional
         * whitespace it tolerates from old senders around ';' and '=' is refused. They are read
         * and thrown away. */
        case S_EXT_NAME_START:
            if (!ez_tchar[c])
                return fail(hp, EZ_PARSE_BAD_REQUEST, "bad chunk extension name");
            hp->state = S_EXT_NAME;
            break;

        case S_EXT_NAME:
        case S_EXT_TOKEN:
            n = ez_scan_token(p, avail);
            if (n) {
                if (!discard(hp, n))
                    return hp->fail;
                p += n;
                break;
            }
            if (c == '=' && hp->state == S_EXT_NAME)
                hp->state = S_EXT_VALUE_START;
            else if (c == ';')
                hp->state = S_EXT_NAME_START;
            else if (c == '\r')
                hp->state = S_CHUNK_SIZE_LF;
            else
                return fail(hp, EZ_PARSE_BAD_REQUEST, "bad byte in a chunk extension");
            if (!discard(hp, 1))
                return hp->fail;
            p++;
            break;

        case S_EXT_VALUE_START:
            if (c == '"') {
                hp->state = S_EXT_QUOTED;
                p++;
                break;
            }
            if (!ez_tchar[c])
                return fail(hp, EZ_PARSE_BAD_REQUEST, "bad chunk extension value");
            hp->state = S_EXT_TOKEN;
            break;

        case S_EXT_QUOTED:
            /* qdtext: tab, space and visible ASCII except '"' and '\', and bytes from 0x80 up. */
            n = 0;
            while (n < avail && p[n] != '"' && p[n] != '\\' && (p[n] == '\t' || (p[n] >= 0x20 && p[n] != 0x7f)))
                n++;
            if (n) {
                if (!discard(hp, n))
                    return hp->fail;
                p += n;
                break;
            }
            if (c == '"')
                hp->state = S_EXT_AFTER_QUOTED;
            else if (c == '\\')
                hp->state = S_EXT_QUOTED_PAIR;
            else
                return fail(hp, EZ_PARSE_BAD_REQUEST, "bad byte in a quoted chunk extension");
            if (!discard(hp, 1))
                return hp->fail;
            p++;
            break;

        case S_EXT_QUOTED_PAIR:
            if (!(c == '\t' || (c >= 0x20 && c != 0x7f)))
                return fail(hp, EZ_PARSE_BAD_REQUEST, "bad escaped byte in a chunk extension");
            if (!discard(hp, 1))
                return hp->fail;
            hp->state = S_EXT_QUOTED;
            p++;
            break;

        case S_EXT_AFTER_QUOTED:
            if (c == ';')
                hp->state = S_EXT_NAME_START;
            else if (c == '\r')
                hp->state = S_CHUNK_SIZE_LF;
            else
                return fail(hp, EZ_PARSE_BAD_REQUEST, "bad byte after a quoted chunk extension");
            p++;
            break;

        case S_CHUNK_SIZE_LF:
            if (c != '\n')
                return fail(hp, EZ_PARSE_BAD_REQUEST, "CR without LF");
            p++;
            if (!chunk_begins(hp))
                return hp->fail;
            break;

        case S_CHUNK_DATA:
            n = avail < hp->remaining ? avail : (size_t)hp->remaining;
            if (!take_body(hp, p, n))
                return hp->fail;
            hp->remaining -= n;
            p += n;
            if (hp->remaining > 0)
                break;
            hp->state = S_CHUNK_DATA_CR;
            if (is_crlf(p, end)) { /* as the next two states would */
                p += 2;
                hp->chunk_digits = 0;
                hp->state = S_CHUNK_SIZE;
            }
            break;

        case S_CHUNK_DATA_CR:
            if (c != '\r')
                return fail(hp, EZ_PARSE_BAD_REQUEST, "chunk longer than its size");
            hp->state = S_CHUNK_DATA_LF;
            p++;
            break;

        case S_CHUNK_DATA_LF:
            if (c != '\n')
                return fail(hp, EZ_PARSE_BAD_REQUEST, "CR without LF");
            hp->chunk_digits = 0;
            hp->state = S_CHUNK_SIZE;
            p++;
            break;

        case S_TRAILER_START:
            if (c == '\r') {
                hp->state = S_END_LF;
                p++;
                break;
            }
            if (c == ' ' || c == '\t')
                return fail(hp, EZ_PARSE_BAD_REQUEST, "folded trailer line");
            if (!ez_tchar[c])
                return fail(hp, EZ_PARSE_BAD_REQUEST, "bad byte at the start of a trailer line");
            hp->ntok = 0;
            hp->state = S_TRAILER_NAME;
            break;

        case S_TRAILER_NAME:
            n = ez_scan_token(p, avail);
            if (n) {
                if (!discard(hp, n))
                    return hp->fail;
                for (size_t i = 0; i < n && hp->ntok + i < sizeof hp->tok; i++)
                    hp->tok[hp->ntok + i] = (char)p[i];
                hp->ntok += n;
                p += n;
                break;
            }
            if (c == ':') {
                if (framing_trailer(hp))
                    return fail(hp, EZ_PARSE_BAD_REQUEST, "Content-Length, Transfer-Encoding or Host as a trailer");
                hp->state = S_TRAILER_VALUE;
                p++;
                break;
            }
            if (c == ' ' || c == '\t')
                return fail(hp, EZ_PARSE_BAD_REQUEST, "whitespace between a trailer name and its colon");
            return fail(hp, EZ_PARSE_BAD_REQUEST, "bad byte in a trailer name");

        case S_TRAILER_VALUE:
            n = ez_scan_value(p, avail);
            if (n) {
                if (!discard(hp, n))
                    return hp->fail;
                p += n;
                break;
            }
            if (c != '\r')
                return fail(hp, EZ_PARSE_BAD_REQUEST,
                            c == '\n' ? "LF without CR" : "bad byte in a trailer value");
            hp->state = S_TRAILER_LF;
            p++;
            break;

        case S_TRAILER_LF:
            if (c != '\n')
                return fail(hp, EZ_PARSE_BAD_REQUEST, "CR without LF");
            hp->state = S_TRAILER_START;
            p++;
            break;

        case S_END_LF:
            if (c != '\n')
                return fail(hp, EZ_PARSE_BAD_REQUEST, "CR without LF");
            hp->state = S_DONE;
            hp->done = true;
            p++;
            break;

        default:
            return fail(hp, EZ_PARSE_BAD_REQUEST, "parser in an unknown state");
        }
    }
    *consumed = (size_t)(p - start);
    return hp->done ? EZ_PARSE_DONE : EZ_PARSE_NEED_MORE;
}

bool ez_http_parser_request(ez_http_parser *hp, ez_req *req)
{
    if (!hp->done || hp->method < 0)
        return false;
    req->method = methods[hp->method].method;
    req->method_name = (ez_str){ methods[hp->method].name, methods[hp->method].len };
    req->http_major = 1;
    req->http_minor = hp->http_minor;
    req->keep_alive = !hp->conn_close && (hp->http_minor >= 1 || hp->conn_keep_alive);

    req->nheaders = hp->nheaders;
    for (size_t i = 0; i < hp->nheaders; i++) {
        const ez_field *f = &hp->fields[i];
        req->headers[i].name = (ez_str){ hp->head.data + f->name_off, f->name_len };
        req->headers[i].value = (ez_str){ hp->head.data + f->value_off, f->value_len };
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
    /* Clears one request's state, but not the 2 KB of header positions after it: those are
     * always written before they are read. */
    memset((char *)hp + offsetof(ez_http_parser, url_off), 0,
           offsetof(ez_http_parser, fields) - offsetof(ez_http_parser, url_off));
    hp->method = -1;
    /* Keep modest buffers around for the next request; give big ones back. */
    ez_buf_trim(&hp->head, 16 * 1024);
    ez_buf_trim(&hp->body, 64 * 1024);
}

bool ez_http_parser_is_upgrade(const ez_http_parser *hp)
{
    return (hp->conn_upgrade && hp->has_upgrade) || hp->method == M_CONNECT;
}
