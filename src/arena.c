/* Per-request arena: a list of chunks handed out with a bump pointer and freed together. */
#include "ez_internal.h"

#include <stdlib.h>
#include <string.h>

#define EZ_ALIGN     16u
#define EZ_CHUNK_MIN 4096u

struct ez_arena_chunk {
    ez_arena_chunk *next;
    size_t cap;
    size_t used;
    unsigned char data[];
};

void ez_arena_init(ez_arena *a, size_t limit)
{
    a->head = NULL;
    a->total = 0;
    a->limit = limit;
}

/* Offset of the first suitably aligned byte at or after c->data + from. */
static size_t aligned_offset(const ez_arena_chunk *c, size_t from)
{
    uintptr_t base = (uintptr_t)c->data;
    uintptr_t p = (base + from + (EZ_ALIGN - 1)) & ~(uintptr_t)(EZ_ALIGN - 1);
    return (size_t)(p - base);
}

static ez_arena_chunk *new_chunk(ez_arena *a, size_t need)
{
    size_t cap = EZ_CHUNK_MIN;
    while (cap < need + EZ_ALIGN) {
        if (cap > SIZE_MAX / 2)
            return NULL;
        cap *= 2;
    }
    if (cap > a->limit || a->total > a->limit - cap)
        return NULL;
    ez_arena_chunk *c = malloc(sizeof *c + cap);
    if (!c)
        return NULL;
    c->cap = cap;
    c->used = 0;
    c->next = a->head;
    a->head = c;
    a->total += cap;
    return c;
}

void *ez_arena_alloc(ez_arena *a, size_t n)
{
    if (n == 0)
        n = 1;
    if (n > SIZE_MAX - 2 * EZ_ALIGN)
        return NULL;
    ez_arena_chunk *c = a->head;
    if (c) {
        size_t off = aligned_offset(c, c->used);
        if (off <= c->cap && n <= c->cap - off) {
            c->used = off + n;
            return c->data + off;
        }
    }
    c = new_chunk(a, n);
    if (!c)
        return NULL;
    size_t off = aligned_offset(c, 0);
    c->used = off + n;
    return c->data + off;
}

char *ez_arena_strndup(ez_arena *a, const char *s, size_t n)
{
    if (n == SIZE_MAX)
        return NULL;
    char *d = ez_arena_alloc(a, n + 1);
    if (!d)
        return NULL;
    if (n)
        memcpy(d, s, n);
    d[n] = '\0';
    return d;
}

void ez_arena_reset(ez_arena *a)
{
    ez_arena_chunk *keep = NULL;
    ez_arena_chunk *c = a->head;
    while (c) {
        ez_arena_chunk *next = c->next;
        if (!keep && c->cap == EZ_CHUNK_MIN)
            keep = c;
        else
            free(c);
        c = next;
    }
    if (keep) {
        keep->next = NULL;
        keep->used = 0;
        a->head = keep;
        a->total = keep->cap;
    } else {
        a->head = NULL;
        a->total = 0;
    }
}

void ez_arena_free(ez_arena *a)
{
    ez_arena_chunk *c = a->head;
    while (c) {
        ez_arena_chunk *next = c->next;
        free(c);
        c = next;
    }
    a->head = NULL;
    a->total = 0;
}
