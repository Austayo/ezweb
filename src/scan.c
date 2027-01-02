/* Finding where a run of allowed bytes ends, many bytes at a time.
 *
 * Three scans: bytes allowed in a request target and in a header value (http_parser.c), and bytes
 * that HTML escaping leaves alone (util.c). And two steps that take a whole head at once: finding
 * where it ends, and splitting it (scan_head.h). Each has a plain C version and vector versions:
 *   x86-64   SSE2, 16 bytes a step, which every x86-64 processor has; and AVX2, 32 bytes a step,
 *            which most made since about 2015 have. AVX2 is chosen at startup when the processor
 *            and the operating system both support it.
 *   aarch64  NEON (Advanced SIMD), 16 bytes a step, which every 64-bit Arm processor has, the
 *            Raspberry Pi 4's Cortex-A72 included.
 * Other processors use plain C, and so does every processor in a build with EZ_NO_SIMD
 * (cmake -DEZ_SIMD=OFF).
 *
 * The vector loops only read a whole block while that many bytes remain, so they never read past
 * the end of the input; plain C finishes the last few bytes. ez_scan_use() switches between
 * versions so the tests can check each against plain C, for every byte value at every position,
 * and the benchmark can time them. */
#include "ez_internal.h"

#include <string.h>

#if !defined(EZ_NO_SIMD) && defined(__x86_64__) && defined(__SSE2__)
#define EZ_SCAN_X86 1
#include <immintrin.h>
#elif !defined(EZ_NO_SIMD) && defined(__aarch64__) && defined(__ARM_NEON)
#define EZ_SCAN_NEON 1
#include <arm_neon.h>
#endif

typedef size_t (*scan_fn)(const unsigned char *p, size_t n);
typedef size_t (*head_fn)(const unsigned char *s, ez_head *h);

/* Token characters (RFC 9110 5.6.2), what methods and header names are made of: letters,
 * digits and !#$%&'*+-.^_`|~. A unit test checks this table against that list. */
const unsigned char ez_tchar[256] = {
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, /* 0x00 */
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, /* 0x10 */
    0, 1, 0, 1, 1, 1, 1, 1, 0, 0, 1, 1, 0, 1, 1, 0, /* 0x20  !"#$%&'()*+,-./ */
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, /* 0x30 0-9 :;<=>? */
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, /* 0x40 @A-O */
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 1, 1, /* 0x50 P-Z [\]^_ */
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, /* 0x60 `a-o */
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 0, 1, 0, /* 0x70 p-z {|}~ DEL */
    /* 0x80-0xFF: none */
};

/* The same for 16 or 32 bytes at once, by looking up both halves of each: a byte is allowed when what its
 * low half gives has the bit that its high half stands for. */
#if defined(EZ_SCAN_X86) || defined(EZ_SCAN_NEON)
static const uint8_t tchar_low[16] = { 0xe8, 0xfc, 0xf8, 0xfc, 0xfc, 0xfc, 0xfc, 0xfc, 0xf8, 0xf8, 0xf4, 0x54, 0xd0, 0x54, 0xf4, 0x70 };
static const uint8_t tchar_high[16] = { 0, 0, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0, 0, 0, 0, 0, 0, 0, 0 };
#endif

/* ---- Plain C ---- */

static inline bool target_ok(unsigned char c)
{
    return c > 0x20 && c < 0x7f;
}

static inline bool value_ok(unsigned char c)
{
    return c >= 0x20 ? c != 0x7f : c == '\t';
}

static inline bool html_ok(unsigned char c)
{
    return c != '&' && c != '<' && c != '>' && c != '"' && c != '\'';
}

size_t ez_scan_target_scalar(const unsigned char *p, size_t n)
{
    size_t i = 0;
    while (i < n && target_ok(p[i]))
        i++;
    return i;
}

size_t ez_scan_value_scalar(const unsigned char *p, size_t n)
{
    size_t i = 0;
    while (i < n && value_ok(p[i]))
        i++;
    return i;
}

size_t ez_scan_html_scalar(const unsigned char *p, size_t n)
{
    size_t i = 0;
    while (i < n && html_ok(p[i]))
        i++;
    return i;
}

size_t ez_scan_token(const unsigned char *p, size_t n)
{
    size_t i = 0;
    while (i < n && ez_tchar[p[i]])
        i++;
    return i;
}

/* (For a head: these stop by themselves. See scan_head.h.) */
static inline size_t token_run(const unsigned char *p)
{
    size_t i = 0;
    while (ez_tchar[p[i]])
        i++;
    return i;
}

static inline size_t target_run(const unsigned char *p)
{
    size_t i = 0;
    while (target_ok(p[i]))
        i++;
    return i;
}

static inline size_t value_run(const unsigned char *p)
{
    size_t i = 0;
    while (value_ok(p[i]))
        i++;
    return i;
}

#define HEAD_FN   head_scalar
#define HEAD_ATTR
#define TOKEN     token_run
#define TARGET    target_run
#define VALUE     value_run
#include "scan_head.h"

static size_t head_end_scalar(const unsigned char *p, size_t n)
{
    const unsigned char *at = n ? memmem(p, n, "\r\n\r\n", 4) : NULL;
    return at ? (size_t)(at - p) + 4 : 0;
}

#if defined(EZ_SCAN_X86) || defined(EZ_SCAN_NEON)
static inline bool ends_head(const unsigned char *p)
{
    return memcmp(p, "\r\n\r\n", 4) == 0;
}

/* Looks for a CR with another two bytes on, 16 or 32 places at a time, and then whether it's the real
 * thing. The last block overlaps the one before. */
#define HEAD_END(name, attr, step, cr_pairs)                       \
    attr static size_t name(const unsigned char *p, size_t n)      \
    {                                                              \
        if (n < (step) + 3)                                        \
            return head_end_scalar(p, n);                          \
        for (size_t i = 0;; i += (step)) {                         \
            if (i > n - (step) - 3)                                \
                i = n - (step) - 3;                                \
            for (uint64_t m = cr_pairs(p + i); m; m &= m - 1) {    \
                size_t at = i + CR_PAIR_AT(m);                     \
                if (ends_head(p + at))                             \
                    return at + 4;                                 \
            }                                                      \
            if (i == n - (step) - 3)                               \
                return 0;                                          \
        }                                                          \
    }
#endif

#if defined(EZ_SCAN_X86)

/* ---- SSE2 ----
 * Each *_bad16 returns a bit mask with bit i set when byte i must stop the scan. SSE2 has no
 * unsigned byte comparison, so "v <= k" is written as max(v, k) == k. */

static inline __m128i le16(__m128i v, __m128i k)
{
    return _mm_cmpeq_epi8(_mm_max_epu8(v, k), k);
}

static inline unsigned target_bad16(__m128i v)
{
    unsigned low = (unsigned)_mm_movemask_epi8(le16(v, _mm_set1_epi8(0x20)));  /* <= space */
    unsigned ok = (unsigned)_mm_movemask_epi8(le16(v, _mm_set1_epi8(0x7e)));   /* <= '~' */
    return low | (~ok & 0xffffu);
}

static inline unsigned value_bad16(__m128i v)
{
    __m128i ctl = le16(v, _mm_set1_epi8(0x1f));
    __m128i tab = _mm_cmpeq_epi8(v, _mm_set1_epi8('\t'));
    __m128i del = _mm_cmpeq_epi8(v, _mm_set1_epi8(0x7f));
    return (unsigned)_mm_movemask_epi8(_mm_or_si128(_mm_andnot_si128(tab, ctl), del));
}

static inline unsigned html_bad16(__m128i v)
{
    __m128i a = _mm_or_si128(_mm_cmpeq_epi8(v, _mm_set1_epi8('&')), _mm_cmpeq_epi8(v, _mm_set1_epi8('<')));
    __m128i b = _mm_or_si128(_mm_cmpeq_epi8(v, _mm_set1_epi8('>')), _mm_cmpeq_epi8(v, _mm_set1_epi8('"')));
    __m128i c = _mm_cmpeq_epi8(v, _mm_set1_epi8('\''));
    return (unsigned)_mm_movemask_epi8(_mm_or_si128(_mm_or_si128(a, b), c));
}

#define SCAN_SSE2(name, bad16, scalar)                                                   \
    static size_t name(const unsigned char *p, size_t n)                                 \
    {                                                                                    \
        size_t i = 0;                                                                    \
        for (; i + 16 <= n; i += 16) {                                                   \
            unsigned bad = bad16(_mm_loadu_si128((const __m128i *)(const void *)(p + i))); \
            if (bad)                                                                     \
                return i + (size_t)__builtin_ctz(bad);                                   \
        }                                                                                \
        return i + scalar(p + i, n - i);                                                 \
    }

SCAN_SSE2(target_sse2, target_bad16, ez_scan_target_scalar)
SCAN_SSE2(value_sse2, value_bad16, ez_scan_value_scalar)
SCAN_SSE2(html_sse2, html_bad16, ez_scan_html_scalar)

#define CR_PAIR_AT(m) (size_t)__builtin_ctzll(m)

static inline unsigned cr_pairs16(const unsigned char *p)
{
    const __m128i cr = _mm_set1_epi8('\r');
    __m128i a = _mm_loadu_si128((const __m128i *)(const void *)p);
    __m128i b = _mm_loadu_si128((const __m128i *)(const void *)(p + 2));
    return (unsigned)_mm_movemask_epi8(_mm_and_si128(_mm_cmpeq_epi8(a, cr), _mm_cmpeq_epi8(b, cr)));
}

HEAD_END(head_end_sse2, , 16, cr_pairs16)

/* SSE2 can't look things up, so this only knows letters, digits, '-' and '_', which nearly all names are
 * made of. Where that stops at something else that's allowed, the table carries on. */
static inline size_t token_run16(const unsigned char *p)
{
    __m128i v = _mm_loadu_si128((const __m128i *)(const void *)p);
    __m128i letter = _mm_sub_epi8(_mm_or_si128(v, _mm_set1_epi8(0x20)), _mm_set1_epi8('a'));
    __m128i digit = _mm_sub_epi8(v, _mm_set1_epi8('0'));
    __m128i ok = _mm_or_si128(_mm_or_si128(le16(letter, _mm_set1_epi8(25)), le16(digit, _mm_set1_epi8(9))),
                              _mm_or_si128(_mm_cmpeq_epi8(v, _mm_set1_epi8('-')), _mm_cmpeq_epi8(v, _mm_set1_epi8('_'))));
    unsigned bad = ~(unsigned)_mm_movemask_epi8(ok) & 0xffffu;
    size_t i = bad ? (size_t)__builtin_ctz(bad) : 16;
    return ez_tchar[p[i]] ? i + token_run(p + i) : i;
}

#define RUN16(name, bad16)                                                               \
    static inline size_t name(const unsigned char *p)                                    \
    {                                                                                    \
        for (size_t i = 0;; i += 16) {                                                   \
            unsigned bad = bad16(_mm_loadu_si128((const __m128i *)(const void *)(p + i))); \
            if (bad)                                                                     \
                return i + (size_t)__builtin_ctz(bad);                                   \
        }                                                                                \
    }

RUN16(target_run16, target_bad16)
RUN16(value_run16, value_bad16)

#define HEAD_FN   head_sse2
#define HEAD_ATTR
#define TOKEN     token_run16
#define TARGET    target_run16
#define VALUE     value_run16
#include "scan_head.h"

/* ---- AVX2 ----
 * The same tests 32 bytes at a time. These functions are compiled for AVX2 whatever the build's
 * target, and only ever called once the processor is known to have it. */

#define AVX2 __attribute__((target("avx2")))

AVX2 static inline __m256i le32(__m256i v, __m256i k)
{
    return _mm256_cmpeq_epi8(_mm256_max_epu8(v, k), k);
}

AVX2 static inline uint32_t target_bad32(__m256i v)
{
    uint32_t low = (uint32_t)_mm256_movemask_epi8(le32(v, _mm256_set1_epi8(0x20)));
    uint32_t ok = (uint32_t)_mm256_movemask_epi8(le32(v, _mm256_set1_epi8(0x7e)));
    return low | ~ok;
}

AVX2 static inline uint32_t value_bad32(__m256i v)
{
    __m256i ctl = le32(v, _mm256_set1_epi8(0x1f));
    __m256i tab = _mm256_cmpeq_epi8(v, _mm256_set1_epi8('\t'));
    __m256i del = _mm256_cmpeq_epi8(v, _mm256_set1_epi8(0x7f));
    return (uint32_t)_mm256_movemask_epi8(_mm256_or_si256(_mm256_andnot_si256(tab, ctl), del));
}

AVX2 static inline uint32_t html_bad32(__m256i v)
{
    __m256i a = _mm256_or_si256(_mm256_cmpeq_epi8(v, _mm256_set1_epi8('&')),
                                _mm256_cmpeq_epi8(v, _mm256_set1_epi8('<')));
    __m256i b = _mm256_or_si256(_mm256_cmpeq_epi8(v, _mm256_set1_epi8('>')),
                                _mm256_cmpeq_epi8(v, _mm256_set1_epi8('"')));
    __m256i c = _mm256_cmpeq_epi8(v, _mm256_set1_epi8('\''));
    return (uint32_t)_mm256_movemask_epi8(_mm256_or_si256(_mm256_or_si256(a, b), c));
}

/* The last 16 to 31 bytes go to the SSE2 version, and its last few to plain C. */
#define SCAN_AVX2(name, bad32, tail)                                                          \
    AVX2 static size_t name(const unsigned char *p, size_t n)                                 \
    {                                                                                         \
        size_t i = 0;                                                                         \
        for (; i + 32 <= n; i += 32) {                                                        \
            uint32_t bad = bad32(_mm256_loadu_si256((const __m256i *)(const void *)(p + i))); \
            if (bad)                                                                          \
                return i + (size_t)__builtin_ctz(bad);                                        \
        }                                                                                     \
        return i + tail(p + i, n - i);                                                        \
    }

SCAN_AVX2(target_avx2, target_bad32, target_sse2)
SCAN_AVX2(value_avx2, value_bad32, value_sse2)
SCAN_AVX2(html_avx2, html_bad32, html_sse2)

AVX2 static inline uint32_t cr_pairs32(const unsigned char *p)
{
    const __m256i cr = _mm256_set1_epi8('\r');
    __m256i a = _mm256_loadu_si256((const __m256i *)(const void *)p);
    __m256i b = _mm256_loadu_si256((const __m256i *)(const void *)(p + 2));
    return (uint32_t)_mm256_movemask_epi8(_mm256_and_si256(_mm256_cmpeq_epi8(a, cr), _mm256_cmpeq_epi8(b, cr)));
}

HEAD_END(head_end_avx2, AVX2, 32, cr_pairs32)

AVX2 static inline uint32_t token_bad32(__m256i v)
{
    const __m256i low = _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i *)(const void *)tchar_low));
    const __m256i high = _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i *)(const void *)tchar_high));
    __m256i hi = _mm256_and_si256(_mm256_srli_epi16(v, 4), _mm256_set1_epi8(0x0f));
    /* (For bytes from 0x80 up the first gives 0.) */
    __m256i both = _mm256_and_si256(_mm256_shuffle_epi8(low, v), _mm256_shuffle_epi8(high, hi));
    return (uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(both, _mm256_setzero_si256()));
}

#define RUN32(name, bad32)                                                                    \
    AVX2 static inline size_t name(const unsigned char *p)                                    \
    {                                                                                         \
        for (size_t i = 0;; i += 32) {                                                        \
            uint32_t bad = bad32(_mm256_loadu_si256((const __m256i *)(const void *)(p + i))); \
            if (bad)                                                                          \
                return i + (size_t)__builtin_ctz(bad);                                        \
        }                                                                                     \
    }

RUN32(token_run32, token_bad32)
RUN32(target_run32, target_bad32)
RUN32(value_run32, value_bad32)

#define HEAD_FN   head_avx2
#define HEAD_ATTR AVX2
#define TOKEN     token_run32
#define TARGET    target_run32
#define VALUE     value_run32
#include "scan_head.h"

#elif defined(EZ_SCAN_NEON)

/* ---- NEON ---- */

/* The index of the first 0xff byte in a comparison result, or 16 if there is none. Narrowing each
 * 16-bit lane by 4 bits leaves one nibble per byte, in order, in a 64-bit value. */
static inline size_t first_set(uint8x16_t bad)
{
    uint8x8_t nibbles = vshrn_n_u16(vreinterpretq_u16_u8(bad), 4);
    uint64_t m = vget_lane_u64(vreinterpret_u64_u8(nibbles), 0);
    return m ? (size_t)(__builtin_ctzll(m) >> 2) : 16;
}

static inline uint8x16_t target_bad16(uint8x16_t v)
{
    return vorrq_u8(vcleq_u8(v, vdupq_n_u8(0x20)), vcgtq_u8(v, vdupq_n_u8(0x7e)));
}

static inline uint8x16_t value_bad16(uint8x16_t v)
{
    uint8x16_t ctl = vcleq_u8(v, vdupq_n_u8(0x1f));
    return vorrq_u8(vbicq_u8(ctl, vceqq_u8(v, vdupq_n_u8('\t'))), vceqq_u8(v, vdupq_n_u8(0x7f)));
}

static inline uint8x16_t html_bad16(uint8x16_t v)
{
    uint8x16_t a = vorrq_u8(vceqq_u8(v, vdupq_n_u8('&')), vceqq_u8(v, vdupq_n_u8('<')));
    uint8x16_t b = vorrq_u8(vceqq_u8(v, vdupq_n_u8('>')), vceqq_u8(v, vdupq_n_u8('"')));
    return vorrq_u8(vorrq_u8(a, b), vceqq_u8(v, vdupq_n_u8('\'')));
}

#define SCAN_NEON(name, bad16, scalar)                          \
    static size_t name(const unsigned char *p, size_t n)        \
    {                                                           \
        size_t i = 0;                                           \
        for (; i + 16 <= n; i += 16) {                          \
            size_t at = first_set(bad16(vld1q_u8(p + i)));      \
            if (at < 16)                                        \
                return i + at;                                  \
        }                                                       \
        return i + scalar(p + i, n - i);                        \
    }

SCAN_NEON(target_neon, target_bad16, ez_scan_target_scalar)
SCAN_NEON(value_neon, value_bad16, ez_scan_value_scalar)
SCAN_NEON(html_neon, html_bad16, ez_scan_html_scalar)

/* One nibble per byte, as above, so the place is the bit's number over 4. */
#define CR_PAIR_AT(m) ((size_t)__builtin_ctzll(m) >> 2)

static inline uint64_t cr_pairs16(const unsigned char *p)
{
    const uint8x16_t cr = vdupq_n_u8('\r');
    uint8x16_t both = vandq_u8(vceqq_u8(vld1q_u8(p), cr), vceqq_u8(vld1q_u8(p + 2), cr));
    uint8x8_t nibbles = vshrn_n_u16(vreinterpretq_u16_u8(both), 4);
    return vget_lane_u64(vreinterpret_u64_u8(nibbles), 0) & 0x1111111111111111u;
}

HEAD_END(head_end_neon, , 16, cr_pairs16)

static inline uint8x16_t token_bad16(uint8x16_t v)
{
    uint8x16_t a = vqtbl1q_u8(vld1q_u8(tchar_low), vandq_u8(v, vdupq_n_u8(0x0f)));
    uint8x16_t b = vqtbl1q_u8(vld1q_u8(tchar_high), vshrq_n_u8(v, 4));
    return vceqzq_u8(vandq_u8(a, b));
}

#define RUN16(name, bad16)                                     \
    static inline size_t name(const unsigned char *p)          \
    {                                                          \
        for (size_t i = 0;; i += 16) {                         \
            size_t at = first_set(bad16(vld1q_u8(p + i)));     \
            if (at < 16)                                       \
                return i + at;                                 \
        }                                                      \
    }

RUN16(token_run16, token_bad16)
RUN16(target_run16, target_bad16)
RUN16(value_run16, value_bad16)

#define HEAD_FN   head_neon
#define HEAD_ATTR
#define TOKEN     token_run16
#define TARGET    target_run16
#define VALUE     value_run16
#include "scan_head.h"

#endif

/* ---- Choosing a version ---- */

typedef struct scan_impl {
    const char *name;
    scan_fn target, value, html, head_end;
    head_fn head;
} scan_impl;

static const scan_impl impls[] = {
    { "none", ez_scan_target_scalar, ez_scan_value_scalar, ez_scan_html_scalar, head_end_scalar, head_scalar },
#if defined(EZ_SCAN_X86)
    { "sse2", target_sse2, value_sse2, html_sse2, head_end_sse2, head_sse2 },
    { "avx2", target_avx2, value_avx2, html_avx2, head_end_avx2, head_avx2 },
#elif defined(EZ_SCAN_NEON)
    { "neon", target_neon, value_neon, html_neon, head_end_neon, head_neon },
#endif
};

/* What every processor of this kind has; the constructor below may move up to AVX2. */
#if defined(EZ_SCAN_X86) || defined(EZ_SCAN_NEON)
static const scan_impl *active = &impls[1];
#else
static const scan_impl *active = &impls[0];
#endif

static bool supported(const scan_impl *im)
{
#if defined(EZ_SCAN_X86)
    if (strcmp(im->name, "avx2") == 0) {
        __builtin_cpu_init();
        return __builtin_cpu_supports("avx2"); /* also checks that the OS saves the AVX registers */
    }
#endif
    (void)im;
    return true;
}

bool ez_scan_use(const char *name)
{
    for (size_t i = 0; i < sizeof impls / sizeof impls[0]; i++) {
        if (strcmp(impls[i].name, name) == 0 && supported(&impls[i])) {
            active = &impls[i];
            return true;
        }
    }
    return false;
}

__attribute__((constructor)) static void pick_fastest(void)
{
    (void)ez_scan_use("avx2"); /* stays on the baseline where AVX2 isn't available */
}

const char *ez_scan_simd(void)
{
    return active->name;
}

size_t ez_scan_target(const unsigned char *p, size_t n)
{
    return active->target(p, n);
}

size_t ez_scan_value(const unsigned char *p, size_t n)
{
    return active->value(p, n);
}

size_t ez_scan_html(const unsigned char *p, size_t n)
{
    return active->html(p, n);
}

size_t ez_scan_head_end(const unsigned char *p, size_t n)
{
    return active->head_end(p, n);
}

size_t ez_scan_head(const unsigned char *s, ez_head *h)
{
    return active->head(s, h);
}
