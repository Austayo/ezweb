/* The demo's web helpers: its three middleware functions, and what they hand to pages through
 * request items. */
#ifndef DEMO_WEB_H
#define DEMO_WEB_H

#include <ez/ez.h>

#include <stdbool.h>

/* ---- Middleware, in the order setup adds them ---- */

/* Adds a strict Content-Security-Policy to every response, error pages included. */
int demo_security_headers(ez_req *req, ez_res *res, ez_next *next, void *ctx);
/* Notes when the request started, counts it, and adds a Server-Timing header afterwards. */
int demo_request_context(ez_req *req, ez_res *res, ez_next *next, void *ctx);
/* Reads the preference cookies, and the one-time "flash" message cookie (clearing it). */
int demo_preferences(ez_req *req, ez_res *res, ez_next *next, void *ctx);

/* ---- What pages read ---- */

typedef struct demo_prefs {
    const char *name;   /* "" when not set */
    bool gst_inclusive; /* show prices including GST */
} demo_prefs;

/* The visitor's preferences. Never NULL. */
const demo_prefs *demo_prefs_get(const ez_req *req);
/* The flash message set by the previous response (like TempData in ASP.NET), or NULL. */
const char *demo_flash(const ez_req *req);
/* Milliseconds since the request reached the middleware. */
double demo_elapsed_ms(const ez_req *req);
/* Requests this worker process has served. Each worker counts separately. */
long demo_served(void);

/* ---- Small helpers ---- */

/* Flash message codes for demo_set_flash; anything else shows no message. */
#define DEMO_FLASH_SAVED   "saved"
#define DEMO_FLASH_CLEARED "cleared"
/* Sets the flash cookie, for the next page to show once. */
int demo_set_flash(ez_res *res, const char *code);

/* Percent-encodes everything but A-Z a-z 0-9 - . _ ~, for a URL query value or a cookie value.
 * The result lives until the request ends. NULL when out of memory. */
char *demo_url_encode(ez_req *req, ez_str s);
char *demo_url_encode_cstr(ez_req *req, const char *s);
/* Reverses demo_url_encode. NULL for a broken %-escape, a NUL byte, or out of memory. */
char *demo_url_decode(ez_req *req, ez_str s);

/* Parses digits only (no sign, no spaces) into *out, refusing values above max. */
bool demo_parse_uint(ez_str s, long max, long *out);

/* The number of characters in UTF-8 text (counting code points, not bytes). */
size_t demo_utf8_len(const char *s);
/* True for a name worth keeping: 1 to 40 characters, no control characters. */
bool demo_valid_name(const char *s);

/* A link to the product list with these filters, leaving out empty ones and page 1. */
const char *demo_products_link(ez_req *req, ez_str q, ez_str category, ez_str sort, long page);

#endif
