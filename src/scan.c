/* Finding where a run of allowed bytes ends, many bytes at a time.
 *
 * Three scans: bytes allowed in a request target and in a header value (http_parser.c), and bytes
 * that HTML escaping leaves alone (util.c). Each has a plain C version and vector versions:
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

#endif

/* ---- Choosing a version ---- */

typedef struct scan_impl {
    const char *name;
    scan_fn target, value, html;
} scan_impl;

static const scan_impl impls[] = {
    { "none", ez_scan_target_scalar, ez_scan_value_scalar, ez_scan_html_scalar },
#if defined(EZ_SCAN_X86)
    { "sse2", target_sse2, value_sse2, html_sse2 },
    { "avx2", target_avx2, value_avx2, html_avx2 },
#elif defined(EZ_SCAN_NEON)
    { "neon", target_neon, value_neon, html_neon },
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
