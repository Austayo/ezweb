/* libFuzzer harness: arbitrary bytes into the WebSocket frame reader, the way worker.c feeds it,
 * then checks on what it hands back and on the frames it queued in reply (pongs and a close).
 * Also checks ez_utf8_valid against a plain reference decoder.
 *
 * The first input byte decides how the rest is split into reads.
 *
 *   cmake --preset fuzz && cmake --build --preset fuzz
 *   build/fuzz/fuzz_ws -max_total_time=60 fuzz/corpus-ws */
#include "ez_internal.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

#define REQUIRE(cond)              \
    do {                           \
        if (!(cond))               \
            __builtin_trap();      \
    } while (0)

#define MAX_MESSAGE 4096

/* UTF-8 the slow, obvious way (RFC 3629): decode each sequence, then reject overlongs,
 * surrogates and anything past U+10FFFF. */
static bool utf8_reference(const uint8_t *s, size_t n)
{
    for (size_t i = 0; i < n;) {
        uint8_t c = s[i];
        size_t len = c < 0x80 ? 1 : (c & 0xE0) == 0xC0 ? 2 : (c & 0xF0) == 0xE0 ? 3 : (c & 0xF8) == 0xF0 ? 4 : 0;
        if (len == 0 || n - i < len)
            return false;
        uint32_t cp = len == 1 ? c : len == 2 ? (c & 0x1Fu) : len == 3 ? (c & 0x0Fu) : (c & 0x07u);
        for (size_t k = 1; k < len; k++) {
            if ((s[i + k] & 0xC0) != 0x80)
                return false;
            cp = (cp << 6) | (s[i + k] & 0x3Fu);
        }
        static const uint32_t min[5] = { 0, 0, 0x80, 0x800, 0x10000 };
        if (cp < min[len] || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF))
            return false;
        i += len;
    }
    return true;
}

/* What the server queued must be whole, unmasked, final frames: pongs, and at most one close,
 * which comes last and carries a code a server may send. */
static void check_output(const ez_ws *ws)
{
    const uint8_t *p = (const uint8_t *)ws->out.data;
    size_t n = ws->out.len, i = 0;
    bool closed = false;
    while (i < n) {
        REQUIRE(!closed);
        REQUIRE(n - i >= 2);
        uint8_t b0 = p[i], b1 = p[i + 1];
        REQUIRE(b0 == 0x8A || b0 == 0x88);
        REQUIRE(!(b1 & 0x80));
        size_t len = b1 & 0x7F;
        REQUIRE(len <= 125);
        REQUIRE(n - i - 2 >= len);
        if (b0 == 0x88) {
            closed = true;
            REQUIRE(len == 0 || len >= 2);
            if (len >= 2) {
                int code = (p[i + 2] << 8) | p[i + 3];
                REQUIRE((code >= 1000 && code <= 1003) || (code >= 1007 && code <= 1014) ||
                        (code >= 3000 && code <= 4999));
                REQUIRE(ez_utf8_valid(p + i + 4, len - 2));
            }
        }
        i += 2 + len;
    }
    REQUIRE(closed == ws->close_sent);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    REQUIRE(ez_utf8_valid(data, size) == utf8_reference(data, size));
    if (size < 1)
        return 0;
    size_t step = (size_t)data[0] % 64 + 1;
    const uint8_t *src = data + 1;
    size--;

    ez_ws *ws = calloc(1, sizeof *ws);
    REQUIRE(ws != NULL);
    ws->max_message = MAX_MESSAGE;
    ez_buf_init(&ws->msg, MAX_MESSAGE);
    ez_buf_init(&ws->out, 1 << 20);

    uint8_t in[4096];
    size_t in_len = 0, off = 0;
    bool stopped = false;
    while (off < size && !stopped) {
        size_t n = size - off < step ? size - off : step;
        REQUIRE(in_len + n <= sizeof in);
        memcpy(in + in_len, src + off, n);
        in_len += n;
        off += n;
        for (;;) {
            size_t used = 0;
            int r = ez_ws_parse(ws, in, in_len, &used);
            REQUIRE(used <= in_len);
            memmove(in, in + used, in_len - used);
            in_len -= used;
            if (r == EZ_WS_MESSAGE) {
                REQUIRE(ws->msg.len <= MAX_MESSAGE);
                REQUIRE(ws->msg_op == 1 || ws->msg_op == 2);
                if (ws->msg_op == 1)
                    REQUIRE(ez_utf8_valid((const uint8_t *)ws->msg.data, ws->msg.len));
                ez_ws_message_done(ws);
                continue;
            }
            if (r == EZ_WS_STOP) {
                REQUIRE(ws->read_done && ws->close_sent);
                stopped = true;
            } else {
                /* Payload is taken as it arrives, so all that can be left is part of a header. */
                REQUIRE(r == EZ_WS_MORE && in_len < 14);
            }
            break;
        }
    }
    check_output(ws);
    ez_ws_free(ws);
    return 0;
}
