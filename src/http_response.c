/* Reads HTTP/1.x responses, from the app behind a reverse proxy (proxy.c).
 *
 * As strict as the request parser (http_parser.c), and for the same reason: if the app behind and
 * ezweb read the same bytes differently, one visitor's request could get another's answer. So a
 * response that could be read two ways is refused, and the proxy answers 502 and closes that
 * connection:
 *   - every line ends in CR LF, with no folded header lines and no space before a colon
 *   - Content-Length is plain digits and appears once
 *   - Transfer-Encoding says exactly "chunked", and never comes with Content-Length or in HTTP/1.0
 *
 * The status line and headers are read in one pass once they're all there, which they nearly always are
 * in the first read: then it's done where they lie, without copying them, and with the same SIMD
 * scanning as for requests. The body is handed on as it comes. Both point into the caller's buffer. */
#include "ez_internal.h"

#include <stddef.h>
#include <string.h>

#define MAX_LINE_EXTRA (16 * 1024) /* chunk extensions and trailers: read and thrown away */

enum { R_HEAD, R_LENGTH, R_TO_CLOSE, R_SIZE, R_EXT, R_SIZE_LF, R_DATA, R_DATA_CR, R_DATA_LF, R_TRAILER, R_DONE };
/* Within R_EXT, chunk extensions: ;name  ;name=token  ;name="quoted string" */
enum { X_NAME_START, X_NAME, X_VALUE_START, X_TOKEN, X_QUOTED, X_QUOTED_PAIR, X_AFTER_QUOTED };

void ez_response_init(ez_response_parser *rp, size_t max_head)
{
    memset(rp, 0, sizeof *rp);
    ez_buf_init(&rp->head, max_head);
    rp->state = R_HEAD;
}

void ez_response_free(ez_response_parser *rp)
{
    ez_buf_free(&rp->head);
}

/* Forgets the response so far, but for what's known about the connection. The headers themselves can
 * stay: only the first nheaders count. */
static void forget(ez_response_parser *rp)
{
    memset(&rp->state, 0, offsetof(ez_response_parser, headers) - offsetof(ez_response_parser, state));
    rp->state = R_HEAD;
}

void ez_response_next(ez_response_parser *rp, bool head_request)
{
    forget(rp);
    ez_buf_reset(&rp->head);
    rp->why = NULL;
    rp->head_request = head_request;
    rp->started = false;
    rp->interim = 0;
}

static ez_response_event bad(ez_response_parser *rp, const char *why)
{
    rp->why = why;
    return EZ_RESPONSE_BAD;
}

static ez_str trim(const char *s, size_t n)
{
    while (n && (s[n - 1] == ' ' || s[n - 1] == '\t'))
        n--;
    while (n && (s[0] == ' ' || s[0] == '\t')) {
        s++;
        n--;
    }
    return (ez_str){ n ? s : "", n };
}

/* Connection: close and keep-alive. Anything else there names headers that are for this connection
 * only, which the proxy looks for itself. (As for requests, keep-alive next to a tab doesn't count: when
 * in doubt, the connection closes.) */
static void connection(ez_response_parser *rp, ez_str v)
{
    for (size_t i = 0; i < v.len;) {
        size_t j = i;
        while (j < v.len && v.ptr[j] != ',')
            j++;
        ez_str opt = trim(v.ptr + i, j - i);
        if (ez_str_ieq_cstr(opt, "close"))
            rp->close = true;
        else if (ez_str_ieq_cstr(opt, "keep-alive") && !memchr(v.ptr + i, '\t', j - i))
            rp->keep_alive = true;
        i = j + 1;
    }
}

static const char *content_length(ez_response_parser *rp, ez_str v)
{
    if (rp->has_length)
        return "more than one Content-Length";
    if (v.len == 0 || v.len > 18)
        return "a Content-Length that isn't a number";
    for (size_t i = 0; i < v.len; i++) {
        if (v.ptr[i] < '0' || v.ptr[i] > '9')
            return "a Content-Length that isn't a number";
        rp->length = rp->length * 10 + (v.ptr[i] - '0');
    }
    rp->has_length = true;
    return NULL;
}

/* A header that says how the body is framed, or what becomes of the connection. raw: with whatever space
 * there was around the value, which the first two may not end in (see http_parser.c). */
static const char *special(ez_response_parser *rp, const ez_header *h, ez_str raw)
{
    const bool space_after = raw.len && (raw.ptr[raw.len - 1] == ' ' || raw.ptr[raw.len - 1] == '\t');
    switch (h->name.len) {
    case 10:
        if (ez_str_ieq_cstr(h->name, "connection"))
            connection(rp, h->value);
        return NULL;
    case 14:
        if (!ez_str_ieq_cstr(h->name, "content-length"))
            return NULL;
        return space_after ? "whitespace after Content-Length" : content_length(rp, h->value);
    case 17:
        if (!ez_str_ieq_cstr(h->name, "transfer-encoding"))
            return NULL;
        if (rp->chunked || space_after || !ez_str_ieq_cstr(h->value, "chunked"))
            return "a Transfer-Encoding other than chunked";
        rp->chunked = true;
        return NULL;
    default: return NULL;
    }
}

static int refuse(ez_response_parser *rp, const char *why)
{
    rp->why = why;
    return -1;
}

/* Reads the status line and headers from s, with the empty line after them, and sets *len to how long they
 * are. 1 when they're all there, 0 when they aren't yet, -1 when they're refused. */
static int read_head(ez_response_parser *rp, const char *s, size_t n, size_t *len)
{
    const unsigned char *const u = (const unsigned char *)s;
    /* "HTTP/1.1 200", then a space and a reason, or not. What's there so far has to fit. */
    static const char start[] = "HTTP/1.";
    if (memcmp(s, start, n < 7 ? n : 7) != 0 || (n > 7 && s[7] != '0' && s[7] != '1') || (n > 8 && s[8] != ' ') ||
        (n > 12 && s[12] != ' ' && s[12] != '\r'))
        return refuse(rp, "a status line that isn't HTTP/1.0 or HTTP/1.1");
    for (size_t i = 9; i < 12 && i < n; i++) {
        if (s[i] < '0' || s[i] > '9')
            return refuse(rp, "a status that isn't a number");
        rp->status = rp->status * 10 + (s[i] - '0');
    }
    if (n < 13)
        return 0;
    rp->minor = (unsigned)(s[7] - '0');
    if (rp->status < 100 || rp->status > 599)
        return refuse(rp, "a status outside 100 to 599");

    size_t at = 12 + ez_scan_value(u + 12, n - 12);
    for (;;) { /* at the end of a line */
        if (at < n && s[at] != '\r')
            return refuse(rp, s[at] == '\n' ? "LF without CR" : "a control character in its headers");
        if (at + 1 < n && s[at + 1] != '\n')
            return refuse(rp, "CR without LF");
        at += 2;
        if (at >= n)
            return 0;
        if (s[at] == '\r') { /* the empty line */
            if (at + 1 >= n)
                return 0;
            if (s[at + 1] != '\n')
                return refuse(rp, "CR without LF");
            *len = at + 2;
            break;
        }
        if (rp->nheaders == EZ_MAX_HEADERS)
            return refuse(rp, "too many headers");
        const size_t name = at;
        at += ez_scan_token(u + at, n - at);
        if (at == n)
            return 0;
        if (at == name || s[at] != ':')
            return refuse(rp, s[name] == ' ' || s[name] == '\t' ? "a folded header line" : "a header name that isn't one");
        const size_t value = at + 1;
        at = value + ez_scan_value(u + value, n - value);
        if (at == n)
            return 0;
        ez_header *h = &rp->headers[rp->nheaders++];
        h->name = (ez_str){ s + name, value - 1 - name };
        h->value = trim(s + value, at - value);
        const char *why = special(rp, h, (ez_str){ s + value, at - value });
        if (why)
            return refuse(rp, why);
    }
    if (rp->chunked && rp->has_length)
        return refuse(rp, "both Content-Length and Transfer-Encoding");
    if (rp->chunked && rp->minor == 0)
        return refuse(rp, "Transfer-Encoding in HTTP/1.0");
    return 1;
}

/* Trailers come after the body: too late to say how long it is, or what becomes of the connection. The
 * name just read is in tok. */
static bool framing_trailer(const ez_response_parser *rp)
{
    static const char *const names[] = { "content-length", "transfer-encoding", "connection", "upgrade",
                                         "proxy-connection" };
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++)
        if (rp->line <= sizeof rp->tok && ez_str_ieq_cstr((ez_str){ rp->tok, rp->line }, names[i]))
            return true;
    return false;
}

/* One more byte of a chunk's extensions, which are read and thrown away. */
static bool extension(ez_response_parser *rp, char c)
{
    const bool token = ez_is_token(&c, 1), ends = rp->ext == X_NAME || rp->ext == X_TOKEN || rp->ext == X_AFTER_QUOTED;
    if (ends && c == '\r') {
        rp->state = R_SIZE_LF;
        return true;
    }
    if (ends && c == ';') {
        rp->ext = X_NAME_START;
        return true;
    }
    switch (rp->ext) {
    case X_NAME_START: rp->ext = X_NAME; return token;
    case X_NAME:
        if (c == '=')
            rp->ext = X_VALUE_START;
        return c == '=' || token;
    case X_VALUE_START: rp->ext = c == '"' ? X_QUOTED : X_TOKEN; return c == '"' || token;
    case X_TOKEN: return token;
    case X_QUOTED:
        rp->ext = c == '"' ? X_AFTER_QUOTED : c == '\\' ? X_QUOTED_PAIR : X_QUOTED;
        return ez_is_field_value(&c, 1);
    case X_QUOTED_PAIR: rp->ext = X_QUOTED; return ez_is_field_value(&c, 1);
    default: return false;
    }
}

/* The next thing in the response. *used says how much of p was taken, and *piece is what there was of
 * the body. Call it again with the rest until it says it needs more, or is done. */
ez_response_event ez_response_feed(ez_response_parser *rp, const char *p, size_t n, size_t *used, ez_str *piece)
{
    *used = 0;
    if (rp->why)
        return EZ_RESPONSE_BAD;
    if (rp->state == R_DONE)
        return EZ_RESPONSE_DONE;
    if (rp->state == R_HEAD) {
        if (n == 0)
            return EZ_RESPONSE_MORE;
        rp->started = true;
        const size_t had = rp->head.len, room = rp->head.max - had, take = n < room ? n : room;
        size_t len = 0;
        int whole = 0;
        if (had == 0) {
            whole = read_head(rp, p, take, &len);
            *used = len;
        }
        if (whole == 0) { /* it comes in pieces after all: put them together first */
            if (take == 0 || ez_buf_append(&rp->head, p, take) != 0)
                return bad(rp, "headers over the limit");
            const size_t from = had > 3 ? had - 3 : 0;
            forget(rp);
            if ((had == 0 && take == n) || !memmem(rp->head.data + from, rp->head.len - from, "\r\n\r\n", 4)) {
                *used = take;
                return EZ_RESPONSE_MORE;
            }
            whole = read_head(rp, rp->head.data, rp->head.len, &len);
            *used = len > had ? len - had : 0;
        }
        if (whole < 0)
            return EZ_RESPONSE_BAD;
        if (whole == 0) /* (the empty line was there, so it can't be) */
            return bad(rp, "headers that don't end");
        if (rp->status < 200 && rp->status != 101) { /* 100 Continue, 103 Early Hints: the real one follows */
            if (rp->close || rp->has_length || rp->chunked || rp->minor == 0)
                return bad(rp, "an interim response with a body, in HTTP/1.0, or that closes the connection");
            if (++rp->interim > 16)
                return bad(rp, "too many interim responses");
            forget(rp);
            ez_buf_reset(&rp->head);
            return EZ_RESPONSE_INTERIM;
        }
        rp->no_body = rp->head_request || rp->status == 204 || rp->status == 304 || rp->status == 101;
        rp->left = rp->length;
        rp->state = rp->no_body                            ? R_DONE
                    : rp->chunked                          ? R_SIZE
                    : rp->has_length ? (rp->length ? R_LENGTH : R_DONE)
                                                           : R_TO_CLOSE;
        return EZ_RESPONSE_HEAD;
    }

    size_t i = 0;
    while (i < n) {
        const char c = p[i];
        switch (rp->state) {
        case R_LENGTH:
        case R_TO_CLOSE:
        case R_DATA: {
            size_t k = n - i;
            if (rp->state != R_TO_CLOSE && (long long)k > rp->left)
                k = (size_t)rp->left;
            *piece = (ez_str){ p + i, k };
            *used = i + k;
            if (rp->state != R_TO_CLOSE) {
                rp->left -= (long long)k;
                if (rp->left == 0)
                    rp->state = rp->state == R_DATA ? R_DATA_CR : R_DONE;
            }
            return EZ_RESPONSE_BODY;
        }
        case R_SIZE: {
            int d = c >= '0' && c <= '9' ? c - '0' : (c | 0x20) >= 'a' && (c | 0x20) <= 'f' ? (c | 0x20) - 'a' + 10 : -1;
            if (d >= 0) {
                if (++rp->digits > 15)
                    return bad(rp, "a chunk size that's too long");
                rp->left = rp->left * 16 + d;
            } else if (rp->digits == 0) {
                return bad(rp, "a chunk without a size");
            } else if (c == '\r') {
                rp->state = R_SIZE_LF;
            } else if (c == ';') {
                rp->state = R_EXT;
                rp->ext = X_NAME_START;
            } else {
                return bad(rp, "a bad chunk size");
            }
            break;
        }
        case R_EXT:
            if (!extension(rp, c) || ++rp->extra > MAX_LINE_EXTRA)
                return bad(rp, "a bad chunk extension");
            break;
        case R_SIZE_LF:
            if (c != '\n')
                return bad(rp, "CR without LF");
            rp->state = rp->left ? R_DATA : R_TRAILER;
            rp->line = 0;
            break;
        case R_DATA_CR:
            if (c != '\r')
                return bad(rp, "a chunk longer than its size");
            rp->state = R_DATA_LF;
            break;
        case R_DATA_LF:
            if (c != '\n')
                return bad(rp, "CR without LF");
            rp->state = R_SIZE;
            rp->digits = 0;
            rp->left = 0;
            break;
        case R_TRAILER: /* line: bytes of this line so far; a CR only counts as its end */
            if (rp->cr) {
                if (c != '\n')
                    return bad(rp, "CR without LF");
                rp->cr = false;
                if (rp->line == 0) {
                    rp->state = R_DONE;
                    *used = i + 1;
                    return EZ_RESPONSE_DONE;
                }
                if (!rp->colon)
                    return bad(rp, "a trailer that isn't a header");
                rp->line = 0;
                rp->colon = false;
            } else if (c == '\r') {
                rp->cr = true;
            } else {
                if (++rp->extra > MAX_LINE_EXTRA)
                    return bad(rp, "trailers over the limit");
                if (c == ':' && rp->line > 0 && !rp->colon) {
                    if (framing_trailer(rp))
                        return bad(rp, "a trailer that should have been a header");
                    rp->colon = true;
                } else if (!rp->colon ? !ez_is_token(&c, 1) : !ez_is_field_value(&c, 1)) {
                    return bad(rp, "a trailer that isn't a header");
                }
                if (!rp->colon && rp->line < sizeof rp->tok)
                    rp->tok[rp->line] = c;
                rp->line++;
            }
            break;
        default:
            return bad(rp, "the parser in an unknown state");
        }
        i++;
    }
    *used = n;
    return rp->state == R_DONE ? EZ_RESPONSE_DONE : EZ_RESPONSE_MORE;
}

/* The connection closed. Whether that was the end of the response, rather than of half of one. */
bool ez_response_closed(ez_response_parser *rp)
{
    if (rp->state == R_TO_CLOSE)
        rp->state = R_DONE;
    return !rp->why && rp->state == R_DONE;
}

bool ez_response_reusable(const ez_response_parser *rp)
{
    return rp->state == R_DONE && !rp->why && !rp->close && (rp->minor >= 1 || rp->keep_alive) &&
           (rp->no_body || rp->chunked || rp->has_length) && rp->status != 101;
}
