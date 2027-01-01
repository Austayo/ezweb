/* WebSockets (RFC 6455): the handshake, reading and writing frames, topics, and publishing across
 * workers. The connection itself (reading the socket, flushing, timeouts, running callbacks) is
 * in worker.c.
 *
 * Publishing goes through a ring buffer in shared memory, mapped by the master before it forks,
 * plus an eventfd per worker slot. A publisher appends under a robust lock and pokes every
 * worker's eventfd; each worker reads what it hasn't seen yet and hands it to its subscribers. A
 * worker that falls more than a ring behind skips what was overwritten, with a warning. */
#include "ez_internal.h"

#include "ez/crypto.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <unistd.h>

#define WS_GUID        "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
#define PS_RING_BYTES  (1u << 20)
#define PS_MAX_MESSAGE (64u * 1024)
#define PS_MAX_FDS     64

/* ---- UTF-8 ---- */

bool ez_utf8_valid(const uint8_t *s, size_t n)
{
    size_t i = 0;
    while (i < n) {
        /* Runs of ASCII, eight bytes at a time. */
        while (i + 8 <= n) {
            uint64_t v;
            memcpy(&v, s + i, 8);
            if (v & 0x8080808080808080ull)
                break;
            i += 8;
        }
        if (i >= n)
            break;
        uint8_t c = s[i];
        if (c < 0x80) {
            i++;
            continue;
        }
        size_t len;
        uint32_t cp;
        if (c >= 0xC2 && c <= 0xDF) {
            len = 2;
            cp = c & 0x1F;
        } else if (c >= 0xE0 && c <= 0xEF) {
            len = 3;
            cp = c & 0x0F;
        } else if (c >= 0xF0 && c <= 0xF4) {
            len = 4;
            cp = c & 0x07;
        } else {
            return false;
        }
        if (n - i < len)
            return false;
        for (size_t k = 1; k < len; k++) {
            if ((s[i + k] & 0xC0) != 0x80)
                return false;
            cp = (cp << 6) | (s[i + k] & 0x3F);
        }
        if ((len == 3 && (cp < 0x800 || (cp >= 0xD800 && cp <= 0xDFFF))) ||
            (len == 4 && (cp < 0x10000 || cp > 0x10FFFF)))
            return false; /* overlong, a surrogate, or past U+10FFFF */
        i += len;
    }
    return true;
}

/* ---- This process's WebSockets ---- */

static ez_ws *all_ws;

void ez_ws_link(ez_ws *ws)
{
    ws->prev = NULL;
    ws->next = all_ws;
    if (all_ws)
        all_ws->prev = ws;
    all_ws = ws;
}

void ez_ws_unlink(ez_ws *ws)
{
    if (ws->prev)
        ws->prev->next = ws->next;
    else if (all_ws == ws)
        all_ws = ws->next;
    if (ws->next)
        ws->next->prev = ws->prev;
    ws->prev = ws->next = NULL;
}

void ez_ws_free(ez_ws *ws)
{
    if (!ws)
        return;
    if (ws->raw && !ws->read_done)
        ws->raw->over(ws);
    ez_buf_free(&ws->msg);
    ez_buf_free(&ws->out);
    free(ws);
}

void ez_ws_each(void (*fn)(ez_ws *ws, void *arg), void *arg)
{
    if (!fn)
        return;
    for (ez_ws *ws = all_ws, *next; ws; ws = next) {
        next = ws->next;
        fn(ws, arg);
    }
}

void *ez_ws_ctx(const ez_ws *ws)
{
    return ws ? ws->ctx : NULL;
}

void ez_ws_set_ctx(ez_ws *ws, void *ctx)
{
    if (ws)
        ws->ctx = ctx;
}

const char *ez_ws_client_ip(const ez_ws *ws)
{
    return ws ? ws->client_ip : "";
}

const char *ez_ws_protocol(const ez_ws *ws)
{
    return ws && ws->protocol[0] ? ws->protocol : NULL;
}

/* ---- Writing frames ---- */

/* Drops what's been sent, so that the limit counts what's still queued. */
static void drop_sent(ez_ws *ws)
{
    if (ws->out_off > 0 && ws->out_off == ws->out.len) {
        ez_buf_reset(&ws->out);
        ws->out_off = 0;
    } else if (ws->out_off > 65536 && ws->out_off * 2 > ws->out.len) {
        memmove(ws->out.data, ws->out.data + ws->out_off, ws->out.len - ws->out_off);
        ws->out.len -= ws->out_off;
        ws->out_off = 0;
    }
}

int ez_ws_queue_raw(ez_ws *ws, const void *data, size_t len)
{
    drop_sent(ws);
    if (ez_buf_append(&ws->out, data, len) != 0)
        return -1;
    ez_worker_ws_wake(ws);
    return 0;
}

static int queue_frame(ez_ws *ws, uint8_t first, const void *data, size_t len)
{
    uint8_t h[10];
    size_t hl = 2;
    h[0] = first;
    if (len < 126) {
        h[1] = (uint8_t)len;
    } else if (len <= 0xFFFF) {
        h[1] = 126;
        h[2] = (uint8_t)(len >> 8);
        h[3] = (uint8_t)len;
        hl = 4;
    } else {
        h[1] = 127;
        for (int i = 0; i < 8; i++)
            h[2 + i] = (uint8_t)((uint64_t)len >> (56 - 8 * i));
        hl = 10;
    }
    drop_sent(ws);
    size_t before = ws->out.len; /* whole frames only */
    if (ez_buf_append(&ws->out, h, hl) != 0 || (len && ez_buf_append(&ws->out, data, len) != 0)) {
        ws->out.len = before;
        return -1;
    }
    ez_worker_ws_wake(ws);
    return 0;
}

int ez_ws_send(ez_ws *ws, const void *data, size_t len, bool text)
{
    if (!ws || !ws->conn || ws->close_sent || ws->close_received || (!data && len))
        return -1;
    if (text && !ez_utf8_valid(data, len))
        return -1;
    return queue_frame(ws, text ? 0x81 : 0x82, data, len);
}

int ez_ws_send_text(ez_ws *ws, const char *text)
{
    return text ? ez_ws_send(ws, text, strlen(text), true) : -1;
}

int ez_ws_ping(ez_ws *ws)
{
    if (!ws || !ws->conn || ws->close_sent)
        return -1;
    return queue_frame(ws, 0x89, NULL, 0);
}

static int queue_close(ez_ws *ws, int code, const char *reason)
{
    uint8_t p[125];
    size_t n = 0;
    if (code) {
        p[0] = (uint8_t)(code >> 8);
        p[1] = (uint8_t)code;
        n = 2;
        size_t rl = reason ? strlen(reason) : 0;
        if (rl > sizeof p - 2)
            rl = sizeof p - 2;
        while (rl > 0 && !ez_utf8_valid((const uint8_t *)reason, rl))
            rl--; /* cut at a character boundary */
        if (rl)
            memcpy(p + 2, reason, rl);
        n += rl;
    }
    ws->close_sent = true;
    if (!ws->close_code)
        ws->close_code = code ? code : 1005;
    return queue_frame(ws, 0x88, p, n);
}

static bool close_code_ok(int code)
{
    return (code >= 1000 && code <= 1003) || (code >= 1007 && code <= 1014) || (code >= 3000 && code <= 4999);
}

int ez_ws_close(ez_ws *ws, int code, const char *reason)
{
    if (!ws || !ws->conn || ws->close_sent || !close_code_ok(code))
        return -1;
    return queue_close(ws, code, reason);
}

/* ---- Reading frames ---- */

/* A protocol error: say why in a close frame and stop reading. */
static int fail(ez_ws *ws, int code, const char *why)
{
    ez_log(EZ_LOG_DEBUG, "%s: closing WebSocket: %s", ws->client_ip, why);
    ws->read_done = true;
    ws->close_code = code;
    if (!ws->close_sent)
        queue_close(ws, code, NULL);
    return EZ_WS_STOP;
}

static int control_frame(ez_ws *ws)
{
    switch (ws->frame_op) {
    case 0x9: /* ping */
        if (!ws->close_sent)
            queue_frame(ws, 0x8A, ws->ctl, ws->ctl_len);
        return EZ_WS_MORE;
    case 0xA: /* pong: hearing anything at all is what counts */
        return EZ_WS_MORE;
    default: { /* close */
        int code = 1005;
        if (ws->ctl_len == 1)
            return fail(ws, 1002, "a one-byte close frame");
        if (ws->ctl_len >= 2) {
            code = (ws->ctl[0] << 8) | ws->ctl[1];
            if (!close_code_ok(code))
                return fail(ws, 1002, "an invalid close code");
            if (!ez_utf8_valid(ws->ctl + 2, ws->ctl_len - 2))
                return fail(ws, 1007, "a close reason that isn't UTF-8");
        }
        ws->close_received = true;
        ws->read_done = true;
        if (!ws->close_sent) {
            ws->close_code = code;
            queue_close(ws, code == 1005 ? 0 : code, NULL); /* echo it */
        }
        return EZ_WS_STOP;
    }
    }
}

int ez_ws_parse(ez_ws *ws, const uint8_t *p, size_t n, size_t *used)
{
    size_t i = 0;
    int rc = EZ_WS_MORE;
    while (!ws->read_done) {
        if (!ws->in_frame) {
            if (n - i < 2)
                break;
            uint8_t b0 = p[i], b1 = p[i + 1];
            uint64_t len = b1 & 0x7F;
            /* These two are known from the first two bytes: don't wait for a header that may never come. */
            if (b0 & 0x70) {
                rc = fail(ws, 1002, "reserved bits set");
                break;
            }
            if (!(b1 & 0x80)) {
                rc = fail(ws, 1002, "an unmasked frame");
                break;
            }
            size_t hl = 2 + (len == 126 ? 2 : len == 127 ? 8 : 0) + 4;
            if (n - i < hl)
                break;
            uint8_t op = b0 & 0x0F;
            bool fin = (b0 & 0x80) != 0, control = (op & 0x8) != 0;
            const uint8_t *q = p + i + 2;
            if (len == 126) {
                len = ((uint64_t)q[0] << 8) | q[1];
                q += 2;
            } else if (len == 127) {
                len = 0;
                for (int k = 0; k < 8; k++)
                    len = (len << 8) | q[k];
                q += 8;
                if (len >> 63) {
                    rc = fail(ws, 1002, "a frame length over 2^63");
                    break;
                }
            }
            memcpy(ws->mask, q, 4);
            const char *bad = NULL;
            if (control) {
                if (op != 0x8 && op != 0x9 && op != 0xA)
                    bad = "an unknown control opcode";
                else if (!fin || len > 125)
                    bad = "a fragmented or long control frame";
            } else if (op == 0) {
                if (!ws->msg_op)
                    bad = "a continuation frame with nothing to continue";
            } else if (op == 1 || op == 2) {
                if (ws->msg_op)
                    bad = "a new message inside a fragmented one";
                else
                    ws->msg_op = op;
            } else {
                bad = "an unknown opcode";
            }
            if (bad) {
                rc = fail(ws, 1002, bad);
                break;
            }
            if (!control && len > ws->max_message - ws->msg.len) {
                rc = fail(ws, 1009, "a message over the size limit");
                break;
            }
            ws->in_frame = true;
            ws->frame_op = op;
            ws->frame_fin = fin;
            ws->frame_left = len;
            ws->mask_pos = 0;
            ws->ctl_len = 0;
            i += hl;
        }

        size_t take = n - i < ws->frame_left ? n - i : (size_t)ws->frame_left;
        if (take > 0) {
            uint8_t *dst;
            if (ws->frame_op & 0x8) {
                dst = ws->ctl + ws->ctl_len;
                ws->ctl_len += take;
            } else {
                if (ez_buf_reserve(&ws->msg, take) != 0) {
                    rc = fail(ws, 1009, "out of memory for a message");
                    break;
                }
                dst = (uint8_t *)ws->msg.data + ws->msg.len;
                ws->msg.len += take;
            }
            for (size_t k = 0; k < take; k++)
                dst[k] = p[i + k] ^ ws->mask[(ws->mask_pos + k) & 3];
            ws->mask_pos = (unsigned)((ws->mask_pos + take) & 3);
            i += take;
            ws->frame_left -= take;
        }
        if (ws->frame_left > 0)
            break;
        ws->in_frame = false;
        if (ws->frame_op & 0x8) {
            rc = control_frame(ws);
            if (rc != EZ_WS_MORE)
                break;
            continue;
        }
        if (ws->frame_fin) {
            if (ws->msg_op == 1 && !ez_utf8_valid((const uint8_t *)ws->msg.data, ws->msg.len))
                rc = fail(ws, 1007, "a text message that isn't UTF-8");
            else
                rc = EZ_WS_MESSAGE;
            break;
        }
    }
    *used = i;
    if (rc == EZ_WS_MORE && ws->read_done)
        rc = EZ_WS_STOP;
    return rc;
}

void ez_ws_message_done(ez_ws *ws)
{
    ws->msg_op = 0;
    ez_buf_trim(&ws->msg, 64 * 1024);
}

/* ---- The handshake ---- */

/* True when a header called name lists token (comma-separated, any case). */
bool ez_headers_list(const ez_header *hs, size_t n, const char *name, ez_str token)
{
    for (size_t h = 0; h < n; h++) {
        if (!ez_str_ieq_cstr(hs[h].name, name))
            continue;
        const char *p = hs[h].value.ptr, *end = p + hs[h].value.len;
        while (p < end) {
            while (p < end && (*p == ' ' || *p == '\t' || *p == ','))
                p++;
            const char *q = p;
            while (q < end && *q != ',')
                q++;
            const char *e = q;
            while (e > p && (e[-1] == ' ' || e[-1] == '\t'))
                e--;
            if ((size_t)(e - p) == token.len && strncasecmp(p, token.ptr, token.len) == 0)
                return true;
            p = q;
        }
    }
    return false;
}

static bool header_has_token(const ez_req *req, const char *name, const char *token)
{
    return ez_headers_list(req->headers, req->nheaders, name, (ez_str){ token, strlen(token) });
}

_Static_assert(EZ_WS_ACCEPT_LEN == EZ_BASE64_LEN(EZ_SHA1_LEN), "a hash in base64");

int ez_ws_accept_for(ez_str key, char accept[EZ_WS_ACCEPT_LEN])
{
    uint8_t raw[18], digest[EZ_SHA1_LEN];
    char text[24 + sizeof WS_GUID];
    if (key.len != 24 || ez_base64_decode(key.ptr, key.len, raw, sizeof raw, false) != 16)
        return -1;
    memcpy(text, key.ptr, key.len);
    memcpy(text + key.len, WS_GUID, sizeof WS_GUID - 1);
    ez_sha1(text, key.len + sizeof WS_GUID - 1, digest);
    ez_base64_encode(digest, sizeof digest, accept, false);
    return 0;
}

int ez_ws_accept(ez_req *req, ez_res *res, const ez_ws_events *events, void *ctx)
{
    if (!req || !res || !events || !events->message)
        return -1;
    ez_str key, v;
    char accept[EZ_WS_ACCEPT_LEN];
    if (req->method != EZ_GET || req->http_major != 1 || req->http_minor < 1 ||
        !header_has_token(req, "Connection", "upgrade") || !header_has_token(req, "Upgrade", "websocket"))
        return ez_res_error(res, 400);
    if (!ez_req_header(req, "Sec-WebSocket-Version", &v) || !ez_str_eq(v, "13")) {
        ez_res_error(res, 426);
        ez_res_header(res, "Sec-WebSocket-Version", "13");
        return 0;
    }
    if (!ez_req_header(req, "Sec-WebSocket-Key", &key) || ez_ws_accept_for(key, accept) != 0)
        return ez_res_error(res, 400);
    if (!events->any_origin && ez_req_header(req, "Origin", &v) && !ez_req_same_origin(req, v)) {
        ez_log(EZ_LOG_DEBUG, "refused a WebSocket from another site's page");
        return ez_res_error(res, 403);
    }

    ez_ws *ws = calloc(1, sizeof *ws);
    if (!ws)
        return -1;
    ws->ev = *events;
    ws->ctx = ctx;
    snprintf(ws->client_ip, sizeof ws->client_ip, "%s", ez_req_client_ip(req));
    if (events->protocol && strlen(events->protocol) < sizeof ws->protocol &&
        header_has_token(req, "Sec-WebSocket-Protocol", events->protocol))
        memcpy(ws->protocol, events->protocol, strlen(events->protocol) + 1);
    if (ez_worker_ws_attach(req, ws) != 0) {
        ez_ws_free(ws);
        return -1;
    }

    res->status = 101;
    res->upgrade = true;
    if (ez_res_header(res, "Sec-WebSocket-Accept", accept) != 0 ||
        (ws->protocol[0] && ez_res_header(res, "Sec-WebSocket-Protocol", ws->protocol) != 0))
        return -1; /* the worker drops ws when the response isn't a 101 */
    return 0;
}

/* ---- Topics ---- */

int ez_ws_subscribe(ez_ws *ws, const char *topic)
{
    if (!ws || !topic || !*topic || strlen(topic) >= sizeof ws->topics[0])
        return -1;
    for (size_t i = 0; i < ws->ntopics; i++)
        if (strcmp(ws->topics[i], topic) == 0)
            return 0;
    if (ws->ntopics >= EZ_WS_MAX_TOPICS)
        return -1;
    memcpy(ws->topics[ws->ntopics++], topic, strlen(topic) + 1);
    return 0;
}

int ez_ws_unsubscribe(ez_ws *ws, const char *topic)
{
    if (!ws || !topic)
        return -1;
    for (size_t i = 0; i < ws->ntopics; i++) {
        if (strcmp(ws->topics[i], topic) == 0) {
            memmove(ws->topics[i], ws->topics[i + 1], (ws->ntopics - i - 1) * sizeof ws->topics[0]);
            ws->ntopics--;
            return 0;
        }
    }
    return 0;
}

static void deliver_local(const char *topic, size_t tl, const void *data, size_t len, bool text)
{
    for (ez_ws *ws = all_ws; ws; ws = ws->next) {
        for (size_t i = 0; i < ws->ntopics; i++) {
            if (strlen(ws->topics[i]) == tl && memcmp(ws->topics[i], topic, tl) == 0) {
                ez_ws_send(ws, data, len, text);
                break;
            }
        }
    }
}

/* ---- Publishing across workers ---- */

typedef struct ps_entry {
    uint32_t size; /* the whole entry, header included, a multiple of 8 */
    uint32_t data_len;
    uint16_t topic_len;
    uint8_t text;
    uint8_t pad[5];
} ps_entry;

typedef struct ps_ring {
    pthread_mutex_t lock;
    uint64_t write_pos;  /* bytes ever written */
    uint64_t oldest_pos; /* where the oldest entry still in the ring starts */
    unsigned char data[PS_RING_BYTES];
} ps_ring;

static ps_ring *ring;
static int ps_fds[PS_MAX_FDS];
static unsigned ps_nfds;
static uint64_t ps_cursor; /* how far this worker has read */
static int ps_my_fd = -1;

static void ring_put(uint64_t pos, const void *src, size_t n)
{
    size_t off = (size_t)(pos % PS_RING_BYTES), first = n < PS_RING_BYTES - off ? n : PS_RING_BYTES - off;
    memcpy(ring->data + off, src, first);
    memcpy(ring->data, (const char *)src + first, n - first);
}

static void ring_get(uint64_t pos, void *dst, size_t n)
{
    size_t off = (size_t)(pos % PS_RING_BYTES), first = n < PS_RING_BYTES - off ? n : PS_RING_BYTES - off;
    memcpy(dst, ring->data + off, first);
    memcpy((char *)dst + first, ring->data, n - first);
}

static bool entry_ok(const ps_entry *e, uint64_t room)
{
    return e->size >= sizeof *e && e->size % 8 == 0 && e->size <= room &&
           sizeof *e + (uint64_t)e->topic_len + e->data_len <= e->size;
}

int ez_pubsub_setup(unsigned workers)
{
    if (ring || workers == 0 || workers > PS_MAX_FDS)
        return -1;
    ps_ring *r = ez_shm_new(sizeof *r);
    if (!r)
        return -1;
    if (ez_shm_lock_init(&r->lock) != 0) {
        munmap(r, sizeof *r);
        return -1;
    }
    for (unsigned i = 0; i < workers; i++) {
        ps_fds[i] = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (ps_fds[i] < 0) {
            while (i > 0)
                close(ps_fds[--i]);
            munmap(r, sizeof *r);
            return -1;
        }
    }
    ps_nfds = workers;
    ring = r;
    return 0;
}

void ez_pubsub_free(void)
{
    for (unsigned i = 0; i < ps_nfds; i++)
        close(ps_fds[i]);
    ps_nfds = 0;
    if (ring)
        munmap(ring, sizeof *ring);
    ring = NULL;
}

int ez_pubsub_fd(unsigned idx)
{
    return idx < ps_nfds ? ps_fds[idx] : -1;
}

void ez_pubsub_start(unsigned idx)
{
    ps_my_fd = ez_pubsub_fd(idx);
    if (!ring)
        return;
    ez_shm_lock(&ring->lock);
    ps_cursor = ring->write_pos; /* a new worker doesn't replay old messages */
    ez_shm_unlock(&ring->lock);
}

int ez_ws_publish(const char *topic, const void *data, size_t len, bool text)
{
    size_t tl = topic ? strlen(topic) : 0;
    if (tl == 0 || tl > 63 || (!data && len) || len > PS_MAX_MESSAGE || (text && !ez_utf8_valid(data, len)))
        return -1;
    if (!ring) {
        if (!ez_in_worker())
            return -1;
        deliver_local(topic, tl, data, len, text); /* no ring: this worker is all there is */
        return 0;
    }
    ps_entry e = { 0 };
    e.size = (uint32_t)((sizeof e + tl + len + 7) & ~(size_t)7);
    e.data_len = (uint32_t)len;
    e.topic_len = (uint16_t)tl;
    e.text = text;
    ez_shm_lock(&ring->lock);
    while (ring->write_pos + e.size - ring->oldest_pos > PS_RING_BYTES) {
        ps_entry old;
        ring_get(ring->oldest_pos, &old, sizeof old);
        if (!entry_ok(&old, ring->write_pos - ring->oldest_pos)) {
            ring->oldest_pos = ring->write_pos; /* damaged by a crash mid-write: start afresh */
            break;
        }
        ring->oldest_pos += old.size;
    }
    ring_put(ring->write_pos, &e, sizeof e);
    ring_put(ring->write_pos + sizeof e, topic, tl);
    if (len)
        ring_put(ring->write_pos + sizeof e + tl, data, len);
    ring->write_pos += e.size;
    ez_shm_unlock(&ring->lock);
    uint64_t one = 1;
    for (unsigned i = 0; i < ps_nfds; i++) {
        ssize_t w = write(ps_fds[i], &one, sizeof one);
        (void)w; /* a full counter still wakes the worker */
    }
    return 0;
}

void ez_pubsub_poll(void)
{
    if (!ring)
        return;
    if (ps_my_fd >= 0) {
        uint64_t v;
        ssize_t r = read(ps_my_fd, &v, sizeof v);
        (void)r;
    }
    ez_shm_lock(&ring->lock);
    if (ps_cursor < ring->oldest_pos) {
        ez_log(EZ_LOG_WARN, "fell behind on published messages; skipped %llu bytes",
               (unsigned long long)(ring->oldest_pos - ps_cursor));
        ps_cursor = ring->oldest_pos;
    }
    size_t n = (size_t)(ring->write_pos - ps_cursor);
    if (n == 0 || !all_ws) {
        ps_cursor = ring->write_pos; /* nobody here to give them to */
        ez_shm_unlock(&ring->lock);
        return;
    }
    unsigned char *buf = malloc(n);
    if (!buf) {
        ps_cursor = ring->write_pos;
        ez_shm_unlock(&ring->lock);
        ez_log(EZ_LOG_WARN, "out of memory; dropped published messages");
        return;
    }
    ring_get(ps_cursor, buf, n);
    ps_cursor = ring->write_pos;
    ez_shm_unlock(&ring->lock);

    for (size_t off = 0; off + sizeof(ps_entry) <= n;) {
        ps_entry e;
        memcpy(&e, buf + off, sizeof e);
        if (!entry_ok(&e, n - off))
            break;
        const char *topic = (const char *)buf + off + sizeof e;
        deliver_local(topic, e.topic_len, topic + e.topic_len, e.data_len, e.text);
        off += e.size;
    }
    free(buf);
}
