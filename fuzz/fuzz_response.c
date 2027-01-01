/* Fuzzes the response parser the reverse proxy reads the app behind it with (http_response.c).
 *
 * How the bytes are split into reads must not matter. And built with llhttp, Node.js's parser, as
 * fuzz_diff.c is for requests: every response ezweb accepts, llhttp accepts too, ending at the same
 * byte, with the same status, headers and body, and ezweb only keeps a connection llhttp would keep.
 * If the two could disagree, so could ezweb and some app, and one visitor's answer could end up with
 * another.
 *
 * The first byte decides the split and whether the responses answer HEAD; the rest is up to four
 * responses on one connection, which then closes.
 *
 *   cmake --preset fuzz && cmake --build --preset fuzz
 *   build/fuzz/fuzz_response -max_total_time=600 fuzz/corpus-response-run fuzz/corpus-response */
#include "ez_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef EZ_HAVE_LLHTTP
#include <llhttp.h>
#endif

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

#define MAX_HEAD 2048

static void differ(const char *what)
{
    fprintf(stderr, "fuzz_response: %s\n", what);
    abort();
}

/* What a parser made of one response. */
typedef struct result {
    bool ok, keep;
    int status;
    size_t end, nheaders;
    ez_buf text; /* names and values, each with a newline, then the body */
    size_t body_at;
} result;

static void begin(result *r)
{
    ez_buf text = r->text;
    memset(r, 0, sizeof *r);
    r->text = text;
    r->text.max = 1 << 22;
    ez_buf_reset(&r->text);
}

static void add(result *r, const char *p, size_t n)
{
    if (ez_buf_append(&r->text, p, n) != 0)
        abort();
}

static void same(const result *a, const result *b)
{
    if (a->ok != b->ok)
        differ("accepted by one, refused by the other");
    if (!a->ok)
        return;
    if (a->status != b->status)
        differ("status");
    if (a->end != b->end)
        differ("where it ends");
    if (a->nheaders != b->nheaders || a->body_at != b->body_at || (a->body_at && memcmp(a->text.data, b->text.data, a->body_at) != 0))
        differ("headers");
    if (a->text.len != b->text.len || (a->text.len && memcmp(a->text.data, b->text.data, a->text.len) != 0))
        differ("body");
}

static void ours(ez_response_parser *rp, const char *in, size_t size, size_t step, bool head, result *r)
{
    begin(r);
    ez_response_next(rp, head);
    size_t pos = 0;
    while (pos < size) {
        size_t n = size - pos < step ? size - pos : step;
        for (;;) {
            size_t used = 0;
            ez_str piece = { NULL, 0 };
            ez_response_event ev = ez_response_feed(rp, in + pos, n, &used, &piece);
            if (used > n)
                differ("took more than there was");
            if (ev == EZ_RESPONSE_BODY && (piece.len == 0 || piece.ptr < in + pos || piece.ptr + piece.len > in + pos + used))
                differ("a piece that isn't in what was read");
            pos += used;
            n -= used;
            if (ev == EZ_RESPONSE_HEAD) {
                r->status = rp->status;
                r->nheaders = rp->nheaders;
                for (size_t i = 0; i < rp->nheaders; i++) {
                    add(r, rp->headers[i].name.ptr, rp->headers[i].name.len);
                    add(r, "\n", 1);
                    add(r, rp->headers[i].value.ptr, rp->headers[i].value.len);
                    add(r, "\n", 1);
                }
                r->body_at = r->text.len;
            } else if (ev == EZ_RESPONSE_BODY) {
                add(r, piece.ptr, piece.len);
            } else if (ev == EZ_RESPONSE_DONE) {
                r->ok = true;
                r->end = pos;
                r->keep = ez_response_reusable(rp);
                return;
            } else if (ev == EZ_RESPONSE_BAD) {
                if (!rp->why)
                    differ("refused without a reason");
                return;
            } else if (ev == EZ_RESPONSE_MORE) {
                if (n == 0)
                    break;
                if (used == 0)
                    differ("stuck");
            }
        }
    }
    if (ez_response_closed(rp)) { /* the connection closing was its end */
        r->ok = true;
        r->end = pos;
        if (ez_response_reusable(rp))
            differ("keeps a connection that has closed");
    }
}

#ifdef EZ_HAVE_LLHTTP
typedef struct ref {
    llhttp_t p;
    result *r;
    bool head, in_value, done;
} ref;

static int on_field(llhttp_t *p, const char *at, size_t n)
{
    ref *f = p->data;
    if (f->r->body_at) /* a trailer */
        return 0;
    if (f->in_value || f->r->nheaders == 0) {
        if (f->in_value)
            add(f->r, "\n", 1);
        f->r->nheaders++;
        f->in_value = false;
    }
    add(f->r, at, n);
    return 0;
}

static int on_value(llhttp_t *p, const char *at, size_t n)
{
    ref *f = p->data;
    if (f->r->body_at)
        return 0;
    if (!f->in_value)
        add(f->r, "\n", 1);
    f->in_value = true;
    add(f->r, at, n);
    return 0;
}

/* llhttp keeps spaces at the end of a value, which aren't part of it (RFC 9110 5.5). */
static int on_value_done(llhttp_t *p)
{
    ref *f = p->data;
    if (f->r->body_at)
        return 0;
    if (!f->in_value)
        add(f->r, "\n", 1);
    f->in_value = true;
    ez_buf *t = &f->r->text;
    while (t->len && (t->data[t->len - 1] == ' ' || t->data[t->len - 1] == '\t'))
        t->len--;
    return 0;
}

static int on_headers(llhttp_t *p)
{
    ref *f = p->data;
    if (f->in_value)
        add(f->r, "\n", 1);
    f->r->status = p->status_code;
    f->r->body_at = f->r->text.len ? f->r->text.len : 0;
    return f->head && p->status_code >= 200 ? 1 : 0;
}

static int on_body(llhttp_t *p, const char *at, size_t n)
{
    add(((ref *)p->data)->r, at, n);
    return 0;
}

static int on_done(llhttp_t *p)
{
    ref *f = p->data;
    if (p->status_code < 200) { /* the real one follows */
        begin(f->r);
        f->in_value = false;
        return 0;
    }
    f->r->keep = llhttp_should_keep_alive(p);
    f->done = true;
    return HPE_PAUSED;
}

static void theirs(const char *in, size_t size, size_t step, bool head, result *r)
{
    static llhttp_settings_t s;
    llhttp_settings_init(&s);
    s.on_header_field = on_field;
    s.on_header_value = on_value;
    s.on_header_value_complete = on_value_done;
    s.on_headers_complete = on_headers;
    s.on_body = on_body;
    s.on_message_complete = on_done;
    ref f = { .r = r, .head = head };
    llhttp_init(&f.p, HTTP_RESPONSE, &s);
    f.p.data = &f;
    begin(r);
    for (size_t pos = 0; pos < size; pos += step) {
        size_t n = size - pos < step ? size - pos : step;
        llhttp_errno_t e = llhttp_execute(&f.p, in + pos, n);
        if (f.done) {
            r->ok = true;
            r->end = (size_t)(llhttp_get_error_pos(&f.p) - in);
            return;
        }
        if (e != HPE_OK)
            return;
    }
    if (llhttp_finish(&f.p) == HPE_OK || f.done) {
        r->ok = f.done;
        r->end = size;
    }
}
#endif

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return 0;
    bool head = data[0] & 0x80;
    size_t step = (size_t)(data[0] & 0x7f) + 1;
    const char *in = (const char *)data + 1;
    size--;
    static result a, b;
    ez_response_parser rp;
    ez_response_init(&rp, MAX_HEAD);
    for (int i = 0; i < 4 && size > 0; i++) {
        ours(&rp, in, size, step, head, &a);
        ours(&rp, in, size, size, head, &b);
        same(&a, &b);
        if (a.ok && a.keep != b.keep)
            differ("keeps the connection or not, by how it was split");
        if (!a.ok || a.status == 101)
            break;
#ifdef EZ_HAVE_LLHTTP
        theirs(in, size, step, head, &b);
        if (!b.ok)
            differ("ezweb accepted a response llhttp refuses, or wants more of");
        same(&a, &b);
        if (a.keep && !b.keep)
            differ("ezweb keeps a connection llhttp would close");
#endif
        if (!a.keep)
            break;
        in += a.end;
        size -= a.end;
    }
    ez_response_free(&rp);
    return 0;
}
