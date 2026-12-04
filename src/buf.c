/* Growable byte buffer. Every append checks the buffer's hard limit, so input can never make it
 * grow without bound. */
#include "ez_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void ez_buf_init(ez_buf *b, size_t max)
{
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
    b->max = max;
}

int ez_buf_reserve(ez_buf *b, size_t extra)
{
    if (extra > b->max || b->len > b->max - extra)
        return -1;
    size_t need = b->len + extra;
    if (need <= b->cap)
        return 0;
    size_t cap = b->cap ? b->cap : 256;
    while (cap < need) {
        if (cap > SIZE_MAX / 2) {
            cap = need;
            break;
        }
        cap *= 2;
    }
    if (cap > b->max)
        cap = b->max;
    char *p = realloc(b->data, cap);
    if (!p)
        return -1;
    b->data = p;
    b->cap = cap;
    return 0;
}

int ez_buf_append(ez_buf *b, const void *p, size_t n)
{
    if (n == 0)
        return 0;
    if (ez_buf_reserve(b, n) != 0)
        return -1;
    memcpy(b->data + b->len, p, n);
    b->len += n;
    return 0;
}

int ez_buf_puts(ez_buf *b, const char *s)
{
    return ez_buf_append(b, s, strlen(s));
}

int ez_buf_vprintf(ez_buf *b, const char *fmt, va_list ap)
{
    char small[256];
    va_list ap2;
    va_copy(ap2, ap);
    int n = vsnprintf(small, sizeof small, fmt, ap2);
    va_end(ap2);
    if (n < 0)
        return -1;
    if ((size_t)n < sizeof small)
        return ez_buf_append(b, small, (size_t)n);
    if (ez_buf_reserve(b, (size_t)n + 1) != 0)
        return -1;
    int m = vsnprintf(b->data + b->len, (size_t)n + 1, fmt, ap);
    if (m != n)
        return -1;
    b->len += (size_t)n;
    return 0;
}

int ez_buf_printf(ez_buf *b, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int rc = ez_buf_vprintf(b, fmt, ap);
    va_end(ap);
    return rc;
}

void ez_buf_reset(ez_buf *b)
{
    b->len = 0;
}

void ez_buf_trim(ez_buf *b, size_t keep_cap)
{
    b->len = 0;
    if (b->cap > keep_cap) {
        free(b->data);
        b->data = NULL;
        b->cap = 0;
    }
}

void ez_buf_free(ez_buf *b)
{
    free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}
