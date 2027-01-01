/*
 * Sessions, signing in, roles, CSRF protection and rate limits.
 *
 * All of it is in the core library and needs nothing beyond libc. Turn things on in the setup
 * function. Session and rate-limit state lives in memory shared by every worker, so a session
 * started by one worker is seen by the others, and it survives a worker restart (but not a
 * restart of the whole server). Password hashing (Argon2id) is in the ez_password add-on.
 *
 *   static int setup(ez_app *app)
 *   {
 *       ez_sessions(app, NULL);
 *       ez_csrf(app);
 *       ez_protect(app, "/admin", "admin", "/sign-in");
 *       sign_in_limit = ez_rate_new(app, 0.1, 5);   // 5 tries, then one every 10 seconds
 *       ...
 *   }
 */
#ifndef EZ_SECURITY_H
#define EZ_SECURITY_H

#include <ez/ez.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- Sessions ---- */

typedef struct ez_session_opts {
    const char *cookie_name; /* default "ez_session" */
    unsigned idle_timeout;   /* seconds without a request before a session ends; default 1800 */
    unsigned max_lifetime;   /* seconds from when it started or was last renewed; default 43200 */
    unsigned max_sessions;   /* default 1024; when full, the least recently used one nearby goes */
    unsigned data_size;      /* bytes for each session's keys and values; default 1024 */
    bool secure;             /* send the session and CSRF cookies over HTTPS only */
    const char *same_site;   /* "Lax" (default) or "Strict" */
} ez_session_opts;

/* Turns sessions on. opts may be NULL for the defaults. Call it once, in setup. It adds a
 * middleware (which also enforces ez_protect()), so its place in the middleware order matters.
 * Returns 0, or -1 on a bad option or if it's called twice. */
int ez_sessions(ez_app *app, const ez_session_opts *opts);

/* A value from the request's session; out is NUL-terminated and valid for the request. False when
 * there's no session or no such key. */
bool ez_session_get(ez_req *req, const char *key, ez_str *out);
/* Stores a value, starting a session (and setting its cookie) when the request has none. Other
 * requests see it straight away. Returns 0, or -1 when sessions are off or the session's data_size
 * would be exceeded. */
int ez_session_set(ez_req *req, const char *key, const char *value);
/* Removes a value. Returns 0, also when there was no such value. */
int ez_session_remove(ez_req *req, const char *key);
/* True when the request has a live session. */
bool ez_session_active(ez_req *req);
/* Gives the session a new id and cookie, keeping its values, and restarts its max_lifetime. Do it
 * whenever the user's privileges change, so an id someone else planted or saw beforehand is
 * useless afterwards; ez_sign_in() does it for you. Starts a session if there is none. 0 or -1. */
int ez_session_renew(ez_req *req);
/* Deletes the session and tells the browser to forget its cookie. Returns 0. */
int ez_session_end(ez_req *req);

/* ---- Signing in, and roles ---- */

/* Records that user signed in, with roles: names separated by spaces or commas, or NULL. Renews the
 * session first (starting one if needed). Check the password before calling it. 0 or -1. */
int ez_sign_in(ez_req *req, const char *user, const char *roles);
/* Signs the user out by ending the session. Returns 0. */
int ez_sign_out(ez_req *req);
/* The signed-in user, or NULL. */
const char *ez_user(ez_req *req);
/* True when a user is signed in and has role. */
bool ez_has_role(ez_req *req, const char *role);

/* Requests for prefix or anything under it need a signed-in user, with role unless role is NULL.
 * Paths are compared after percent-decoding, segment by segment, the way routes are matched, so
 * "/admin" covers "/admin" and "/admin/users" but not "/administrator". When nobody is signed in,
 * GET and HEAD requests are redirected (303) to sign_in_url with ?next= set to the page they
 * wanted, if sign_in_url isn't NULL; anything else gets 401. Signed in without the role: 403.
 * Every matching rule applies. Needs ez_sessions(). At most 16. Returns 0 or -1. */
int ez_protect(ez_app *app, const char *prefix, const char *role, const char *sign_in_url);

/* The request's "next" value (from the query string or a form) when it's a path on this site, or
 * "/" when it's missing or points anywhere else. Redirect there after signing in. */
const char *ez_sign_in_next(ez_req *req);

/* ---- CSRF protection ---- */

/* Turns on CSRF protection. Every POST, PUT, PATCH and DELETE must carry a token from
 * ez_csrf_token(), in a form field named "_csrf" or an X-CSRF-Token header, and must not come from
 * another site (judged by the Origin and Sec-Fetch-Site headers browsers send); anything else gets
 * 403. Tokens are tied to a cookie (ez_csrf, set with the first token) and, when there is one, to the
 * session, so they stop working when the user signs in or out. Call it once, in setup. 0 or -1. */
int ez_csrf(ez_app *app);
/* Leaves out prefix and the paths under it, for requests that prove themselves another way, such
 * as signed webhooks. At most 16. Returns 0 or -1. */
int ez_csrf_skip(ez_app *app, const char *prefix);
/* A token for the request's forms. Each call gives a different one; all of them are valid. NULL
 * when CSRF protection is off. */
const char *ez_csrf_token(ez_req *req);
/* Writes <input type="hidden" name="_csrf" value="..."> for a form. Returns 0 or -1. */
int ez_csrf_field(ez_req *req, ez_res *res);

/* ---- Rate limits ---- */

/* A token bucket per client, shared by every worker: a client may make burst requests at once,
 * and the allowance refills at per_second (0.1 is one every ten seconds). Tracks up to 4096
 * clients; when more turn up, the ones with the most allowance left are forgotten first. Create
 * limiters in setup. NULL on a bad argument or out of memory. */
typedef struct ez_rate ez_rate;
ez_rate *ez_rate_new(ez_app *app, double per_second, unsigned burst);
/* Takes one request from the client's allowance. Clients are told apart by IP address
 * (ez_req_client_ip), IPv6 ones by their /64 network. Returns 0 when the request may go ahead,
 * otherwise how many seconds until it may (at least 1). */
unsigned ez_rate_take(ez_rate *rate, ez_req *req);
/* The same, keyed by anything, such as the user name typed into a sign-in form. */
unsigned ez_rate_take_key(ez_rate *rate, const void *key, size_t len);
/* Middleware that limits every request: ez_use(app, ez_rate_limit, rate). */
int ez_rate_limit(ez_req *req, ez_res *res, ez_next *next, void *rate);
/* Answers 429 Too Many Requests with a Retry-After header. Returns 0, so a handler can end with
 *   unsigned wait = ez_rate_take(limit, req);
 *   if (wait) return ez_res_too_many(res, wait);  */
int ez_res_too_many(ez_res *res, unsigned retry_after);

#ifdef __cplusplus
}
#endif
#endif
