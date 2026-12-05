/* Sessions, signing in, roles, CSRF protection and rate limits (<ez/security.h>).
 *
 * Session and rate-limit tables live in anonymous shared memory that the master maps during setup,
 * so every worker forked from it sees the same tables, and they outlive worker restarts. Each
 * table has one process-shared, robust mutex: a worker that dies holding it doesn't wedge the
 * others. The locked sections copy a few hundred bytes and never wait or allocate. */
#include "ez/security.h"

#include "ez/crypto.h"
#include "ez_internal.h"

#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>

#define MAX_RULES    16
#define MAX_RATES    16
#define SID_LEN      32 /* random bytes in a session id */
#define TOKEN_LEN    43 /* base64url of 32 bytes: session ids, CSRF secrets and tokens */
#define PROBE        32 /* slots a session id may live in, starting at its home slot */
#define CSRF_COOKIE  "ez_csrf"
#define USER_KEY     "ez.user"
#define ROLES_KEY    "ez.roles"
#define RATE_WAYS    8
#define RATE_CLIENTS 4096
#define ONE_REQUEST  1000000 /* rate allowances count millionths of a request */

/* ---- Shared memory and its locks ---- */

void *ez_shm_new(size_t size)
{
    void *p = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    return p == MAP_FAILED ? NULL : p;
}

int ez_shm_lock_init(pthread_mutex_t *m)
{
    pthread_mutexattr_t a;
    if (pthread_mutexattr_init(&a) != 0)
        return -1;
    int rc = pthread_mutexattr_setpshared(&a, PTHREAD_PROCESS_SHARED);
    if (rc == 0)
        rc = pthread_mutexattr_setrobust(&a, PTHREAD_MUTEX_ROBUST);
    if (rc == 0)
        rc = pthread_mutex_init(m, &a);
    pthread_mutexattr_destroy(&a);
    return rc == 0 ? 0 : -1;
}

void ez_shm_lock(pthread_mutex_t *m)
{
    if (pthread_mutex_lock(m) == EOWNERDEAD) {
        /* Whatever it was copying may be half done; every reader checks bounds, so carry on. */
        ez_log(EZ_LOG_WARN, "a worker died holding a shared lock; recovered it");
        pthread_mutex_consistent(m);
    }
}

void ez_shm_unlock(pthread_mutex_t *m)
{
    pthread_mutex_unlock(m);
}

/* ---- State ---- */

typedef struct rule {
    char *prefix;
    char *role;    /* NULL: any signed-in user */
    char *sign_in; /* NULL: answer 401 */
} rule;

typedef struct sess_slot {
    uint8_t id[SID_LEN];
    uint64_t start_ms, seen_ms;
    uint32_t len;  /* bytes of data in use */
    uint32_t used; /* holds a session */
    /* data_size bytes of "key\0value\0" pairs follow */
} sess_slot;

typedef struct sess_store {
    pthread_mutex_t lock;
    uint32_t nslots; /* a power of two */
    uint32_t data_size;
    size_t slot_size;
    size_t map_size;
} sess_store;

#define STORE_HEAD ((sizeof(sess_store) + 63) & ~(size_t)63)

typedef struct rate_entry {
    uint64_t key; /* 0: empty */
    int64_t allowance;
    uint64_t last_us;
} rate_entry;

struct ez_rate {
    pthread_mutex_t lock;
    uint8_t key_ip[16], key_any[16];
    double per_second;
    int64_t cap; /* burst, in millionths */
    uint32_t nsets;
    size_t map_size;
    rate_entry e[]; /* nsets * RATE_WAYS */
};

struct ez_security {
    uint8_t key[32]; /* signs CSRF tokens; random, made in setup and inherited by the workers */
    sess_store *store;
    char cookie[64];
    uint64_t idle_ms, life_ms;
    bool secure;
    const char *same_site;
    rule protect[MAX_RULES];
    size_t nprotect;
    bool csrf;
    char *skip[MAX_RULES];
    size_t nskip;
    ez_rate *rates[MAX_RATES];
    size_t nrates;
};

/* Per request, in the request's memory. */
struct ez_sec_req {
    bool loaded; /* the session cookie has been looked up */
    bool active;
    bool had_cookie;
    uint8_t sid[SID_LEN];
    char *data; /* the request's copy of the session's values, NUL after the last */
    size_t len;
    bool csrf_ready;
    uint8_t csrf_secret[32];
};

static struct ez_security *sec_for_setup(ez_app *app)
{
    if (!app || ez_in_worker())
        return NULL;
    if (app->sec)
        return app->sec;
    struct ez_security *s = calloc(1, sizeof *s);
    if (!s || ez_random(s->key, sizeof s->key) != 0) {
        free(s);
        return NULL;
    }
    s->same_site = "Lax";
    app->sec = s;
    return s;
}

static const struct ez_security *req_sec(const ez_req *req)
{
    return req && req->pipeline && req->pipeline->app ? req->pipeline->app->sec : NULL;
}

static struct ez_sec_req *req_state(ez_req *req)
{
    if (!req->sec) {
        req->sec = ez_arena_alloc(req->arena, sizeof *req->sec);
        if (req->sec)
            memset(req->sec, 0, sizeof *req->sec);
    }
    return req->sec;
}

static bool decode_token(ez_str s, uint8_t out[32])
{
    uint8_t buf[34];
    if (s.len != TOKEN_LEN || ez_base64_decode(s.ptr, s.len, buf, sizeof buf, true) != 32)
        return false;
    memcpy(out, buf, 32);
    return true;
}

/* True when the request's path is prefix or under it, comparing decoded segments as routing does. */
static bool under(const ez_req *req, const char *prefix)
{
    const char *p = prefix + 1;
    size_t i = 0;
    while (*p) {
        const char *slash = strchr(p, '/');
        size_t n = slash ? (size_t)(slash - p) : strlen(p);
        if (n > 0) {
            if (i >= req->nseg || req->seg[i].len != n || memcmp(req->seg[i].ptr, p, n) != 0)
                return false;
            i++;
        }
        if (!slash)
            break;
        p = slash + 1;
    }
    return true;
}

static char *dup_or_null(const char *s, bool *failed)
{
    if (!s)
        return NULL;
    char *d = strdup(s);
    if (!d)
        *failed = true;
    return d;
}

void ez_security_free(ez_app *app)
{
    struct ez_security *sec = app->sec;
    if (!sec)
        return;
    if (sec->store) {
        size_t size = sec->store->map_size;
        munmap(sec->store, size);
    }
    for (size_t i = 0; i < sec->nrates; i++) {
        size_t size = sec->rates[i]->map_size;
        munmap(sec->rates[i], size);
    }
    for (size_t i = 0; i < sec->nprotect; i++) {
        free(sec->protect[i].prefix);
        free(sec->protect[i].role);
        free(sec->protect[i].sign_in);
    }
    for (size_t i = 0; i < sec->nskip; i++)
        free(sec->skip[i]);
    free(sec);
    app->sec = NULL;
}

static int session_middleware(ez_req *req, ez_res *res, ez_next *next, void *ctx);

/* ---- The session table ---- */

static sess_slot *slot_at(const sess_store *st, uint32_t i)
{
    return (sess_slot *)((char *)st + STORE_HEAD + (size_t)i * st->slot_size);
}

static char *slot_data(sess_slot *s)
{
    return (char *)(s + 1);
}

static uint32_t window_of(const sess_store *st)
{
    return st->nslots < PROBE ? st->nslots : PROBE;
}

static uint32_t home_of(const sess_store *st, const uint8_t *id)
{
    uint32_t h;
    memcpy(&h, id, sizeof h); /* ids are random, so their bytes are already a good hash */
    return h & (st->nslots - 1);
}

static bool expired(const struct ez_security *sec, const sess_slot *s, uint64_t now)
{
    return now - s->seen_ms >= sec->idle_ms || now - s->start_ms >= sec->life_ms ||
           s->len > sec->store->data_size;
}

/* Under the lock. Expired sessions met on the way are cleared. */
static sess_slot *find_slot(const struct ez_security *sec, const uint8_t *id, uint64_t now)
{
    sess_store *st = sec->store;
    uint32_t h = home_of(st, id), w = window_of(st);
    for (uint32_t k = 0; k < w; k++) {
        sess_slot *s = slot_at(st, (h + k) & (st->nslots - 1));
        if (!s->used)
            continue;
        if (expired(sec, s, now)) {
            s->used = 0;
            continue;
        }
        if (ez_equal_secret(s->id, id, SID_LEN))
            return s;
    }
    return NULL;
}

/* Under the lock: a slot for a new session, taking the least recently used one nearby if none is
 * free. */
static sess_slot *claim_slot(const struct ez_security *sec, const uint8_t *id, uint64_t now)
{
    sess_store *st = sec->store;
    uint32_t h = home_of(st, id), w = window_of(st);
    sess_slot *pick = NULL;
    for (uint32_t k = 0; k < w; k++) {
        sess_slot *s = slot_at(st, (h + k) & (st->nslots - 1));
        if (!s->used || expired(sec, s, now)) {
            pick = s;
            break;
        }
        if (!pick || s->seen_ms < pick->seen_ms)
            pick = s;
    }
    if (pick->used)
        ez_log(EZ_LOG_DEBUG, "session table crowded; dropped the least recently used session");
    memcpy(pick->id, id, SID_LEN);
    pick->start_ms = pick->seen_ms = now;
    pick->len = 0;
    pick->used = 1;
    return pick;
}

/* Walks "key\0value\0" pairs. Returns true with the value and the pair's place when key is found. */
static bool data_find(const char *d, size_t len, const char *key, ez_str *value, size_t *off,
                      size_t *pair_len)
{
    size_t i = 0;
    while (i < len) {
        const char *k = d + i;
        size_t kl = strnlen(k, len - i);
        if (i + kl + 1 >= len)
            return false;
        const char *v = k + kl + 1;
        size_t vl = strnlen(v, len - (i + kl + 1));
        if (i + kl + 1 + vl + 1 > len)
            return false;
        if (strcmp(k, key) == 0) {
            if (value)
                *value = (ez_str){ v, vl };
            if (off)
                *off = i;
            if (pair_len)
                *pair_len = kl + vl + 2;
            return true;
        }
        i += kl + vl + 2;
    }
    return false;
}

static int set_session_cookie(ez_req *req, const struct ez_security *sec, const uint8_t *id)
{
    ez_res *res = req->pipeline ? req->pipeline->res : NULL;
    if (!res)
        return -1;
    char v[EZ_BASE64_LEN(SID_LEN)] = "";
    if (id)
        ez_base64_encode(id, SID_LEN, v, true);
    ez_cookie_opts o = { .secure = sec->secure, .same_site = sec->same_site, .max_age = id ? 0 : -1 };
    return ez_res_cookie(res, sec->cookie, v, &o);
}

/* Looks the request's session up, once. */
static struct ez_sec_req *load(ez_req *req)
{
    struct ez_sec_req *r = req_state(req);
    if (!r || r->loaded)
        return r;
    r->loaded = true;
    const struct ez_security *sec = req_sec(req);
    ez_str c;
    uint8_t id[SID_LEN];
    if (!sec || !sec->store || !ez_req_cookie(req, sec->cookie, &c))
        return r;
    r->had_cookie = true;
    if (!decode_token(c, id))
        return r;
    char *buf = ez_arena_alloc(req->arena, sec->store->data_size + 1);
    if (!buf)
        return r;
    uint64_t now = ez_now_ms();
    ez_shm_lock(&sec->store->lock);
    sess_slot *s = find_slot(sec, id, now);
    if (s) {
        s->seen_ms = now;
        memcpy(buf, slot_data(s), s->len);
        buf[s->len] = '\0';
        r->data = buf;
        r->len = s->len;
        r->active = true;
        memcpy(r->sid, id, SID_LEN);
    }
    ez_shm_unlock(&sec->store->lock);
    return r;
}

/* Removes key from the session, then adds key=value unless value is NULL. Starts a session (with a
 * new id) when there is none and there's something to store. */
static int write_value(ez_req *req, const char *key, const char *value)
{
    const struct ez_security *sec = req_sec(req);
    if (!sec || !sec->store || !key || !*key)
        return -1;
    struct ez_sec_req *r = load(req);
    if (!r)
        return -1;
    if (!r->active && !value)
        return 0;
    size_t cap = sec->store->data_size;
    size_t kl = strlen(key), vl = value ? strlen(value) : 0;
    if (value && kl + vl + 2 > cap)
        return -1;
    char *buf = ez_arena_alloc(req->arena, cap + 1);
    uint8_t fresh_id[SID_LEN];
    if (!buf || (!r->active && ez_random(fresh_id, SID_LEN) != 0))
        return -1;

    uint64_t now = ez_now_ms();
    bool fresh = false;
    int rc = 0;
    ez_shm_lock(&sec->store->lock);
    sess_slot *s = r->active ? find_slot(sec, r->sid, now) : NULL;
    if (!s && value) {
        /* None yet, or it expired since this request began: a new one, with a new id. */
        if (r->active && ez_random(fresh_id, SID_LEN) != 0) {
            ez_shm_unlock(&sec->store->lock);
            return -1;
        }
        s = claim_slot(sec, fresh_id, now);
        fresh = true;
    }
    if (!s) {
        ez_shm_unlock(&sec->store->lock);
        r->active = false;
        r->data = NULL;
        r->len = 0;
        return 0;
    }
    size_t n = s->len <= cap ? s->len : 0, off, pair;
    memcpy(buf, slot_data(s), n);
    if (data_find(buf, n, key, NULL, &off, &pair)) {
        memmove(buf + off, buf + off + pair, n - off - pair);
        n -= pair;
    }
    if (value) {
        if (n + kl + vl + 2 > cap) {
            rc = -1;
        } else {
            memcpy(buf + n, key, kl + 1);
            memcpy(buf + n + kl + 1, value, vl + 1);
            n += kl + vl + 2;
        }
    }
    if (rc == 0) {
        memcpy(slot_data(s), buf, n);
        s->len = (uint32_t)n;
    }
    s->seen_ms = now;
    ez_shm_unlock(&sec->store->lock);

    if (rc == 0) {
        buf[n] = '\0';
        r->data = buf;
        r->len = n;
    }
    if (fresh) {
        memcpy(r->sid, fresh_id, SID_LEN);
        r->active = true;
        if (set_session_cookie(req, sec, fresh_id) != 0)
            return -1;
    }
    return rc;
}

int ez_sessions(ez_app *app, const ez_session_opts *opts)
{
    struct ez_security *sec = sec_for_setup(app);
    if (!sec || sec->store)
        return -1;
    ez_session_opts o = opts ? *opts : (ez_session_opts){ 0 };
    const char *name = o.cookie_name ? o.cookie_name : "ez_session";
    const char *same_site = o.same_site ? o.same_site : "Lax";
    unsigned idle = o.idle_timeout ? o.idle_timeout : 1800;
    unsigned life = o.max_lifetime ? o.max_lifetime : 43200;
    unsigned max = o.max_sessions ? o.max_sessions : 1024;
    unsigned data = o.data_size ? o.data_size : 1024;
    if (!ez_is_token(name, strlen(name)) || strlen(name) >= sizeof sec->cookie ||
        strcmp(name, CSRF_COOKIE) == 0 || (strcmp(same_site, "Lax") != 0 && strcmp(same_site, "Strict") != 0) ||
        max > (1u << 20) || data < 64 || data > 65536)
        return -1;
    uint32_t n = 1;
    while (n < max)
        n <<= 1;
    size_t slot_size = (sizeof(sess_slot) + data + 7) & ~(size_t)7;
    size_t size = STORE_HEAD + (size_t)n * slot_size;
    sess_store *st = ez_shm_new(size);
    if (!st)
        return -1;
    if (ez_shm_lock_init(&st->lock) != 0 || ez_use(app, session_middleware, sec) != 0) {
        munmap(st, size);
        return -1;
    }
    st->nslots = n;
    st->data_size = data;
    st->slot_size = slot_size;
    st->map_size = size;
    sec->store = st;
    memcpy(sec->cookie, name, strlen(name) + 1);
    sec->idle_ms = (uint64_t)idle * 1000;
    sec->life_ms = (uint64_t)life * 1000;
    sec->secure = o.secure;
    sec->same_site = strcmp(same_site, "Strict") == 0 ? "Strict" : "Lax";
    return 0;
}

bool ez_session_get(ez_req *req, const char *key, ez_str *out)
{
    struct ez_sec_req *r = req && key ? load(req) : NULL;
    if (!r || !r->active || !r->data)
        return false;
    return data_find(r->data, r->len, key, out, NULL, NULL);
}

int ez_session_set(ez_req *req, const char *key, const char *value)
{
    return value ? write_value(req, key, value) : -1;
}

int ez_session_remove(ez_req *req, const char *key)
{
    return write_value(req, key, NULL) < 0 ? -1 : 0;
}

bool ez_session_active(ez_req *req)
{
    struct ez_sec_req *r = req ? load(req) : NULL;
    return r && r->active;
}

int ez_session_renew(ez_req *req)
{
    const struct ez_security *sec = req_sec(req);
    struct ez_sec_req *r = sec && sec->store ? load(req) : NULL;
    if (!r)
        return -1;
    char *buf = ez_arena_alloc(req->arena, sec->store->data_size + 1);
    uint8_t id[SID_LEN];
    if (!buf || ez_random(id, SID_LEN) != 0)
        return -1;
    uint64_t now = ez_now_ms();
    ez_shm_lock(&sec->store->lock);
    sess_slot *old = r->active ? find_slot(sec, r->sid, now) : NULL;
    size_t n = 0;
    if (old) {
        n = old->len;
        memcpy(buf, slot_data(old), n);
        old->used = 0;
    }
    sess_slot *s = claim_slot(sec, id, now);
    memcpy(slot_data(s), buf, n);
    s->len = (uint32_t)n;
    ez_shm_unlock(&sec->store->lock);
    buf[n] = '\0';
    r->data = buf;
    r->len = n;
    r->active = true;
    memcpy(r->sid, id, SID_LEN);
    return set_session_cookie(req, sec, id);
}

int ez_session_end(ez_req *req)
{
    const struct ez_security *sec = req_sec(req);
    struct ez_sec_req *r = sec && sec->store ? load(req) : NULL;
    if (!r)
        return 0;
    bool had = r->active || r->had_cookie;
    if (r->active) {
        ez_shm_lock(&sec->store->lock);
        sess_slot *s = find_slot(sec, r->sid, ez_now_ms());
        if (s)
            s->used = 0;
        ez_shm_unlock(&sec->store->lock);
    }
    r->active = false;
    r->data = NULL;
    r->len = 0;
    if (had)
        set_session_cookie(req, sec, NULL);
    return 0;
}

/* ---- Signing in and roles ---- */

int ez_sign_in(ez_req *req, const char *user, const char *roles)
{
    if (!user || !*user || ez_session_renew(req) != 0 || ez_session_set(req, USER_KEY, user) != 0)
        return -1;
    if (roles && *roles)
        return ez_session_set(req, ROLES_KEY, roles);
    return ez_session_remove(req, ROLES_KEY);
}

int ez_sign_out(ez_req *req)
{
    return ez_session_end(req);
}

const char *ez_user(ez_req *req)
{
    ez_str v;
    return ez_session_get(req, USER_KEY, &v) && v.len > 0 ? v.ptr : NULL;
}

bool ez_has_role(ez_req *req, const char *role)
{
    ez_str v;
    if (!role || !*role || !ez_user(req) || !ez_session_get(req, ROLES_KEY, &v))
        return false;
    size_t rl = strlen(role);
    const char *p = v.ptr, *end = v.ptr + v.len;
    while (p < end) {
        while (p < end && (*p == ' ' || *p == ',' || *p == '\t'))
            p++;
        const char *q = p;
        while (q < end && *q != ' ' && *q != ',' && *q != '\t')
            q++;
        if ((size_t)(q - p) == rl && memcmp(p, role, rl) == 0)
            return true;
        p = q;
    }
    return false;
}

static bool unreserved(unsigned char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' ||
           c == '.' || c == '_' || c == '~' || c == '/';
}

static int redirect_to_sign_in(ez_req *req, ez_res *res, const char *url)
{
    static const char hex[] = "0123456789ABCDEF";
    size_t ul = strlen(url), tl = req->target.len;
    char *loc = ez_arena_alloc(req->arena, ul + 6 + tl * 3 + 1);
    if (!loc)
        return -1;
    memcpy(loc, url, ul);
    char *o = loc + ul;
    memcpy(o, strchr(url, '?') ? "&next=" : "?next=", 6);
    o += 6;
    for (size_t i = 0; i < tl; i++) {
        unsigned char c = (unsigned char)req->target.ptr[i];
        if (unreserved(c)) {
            *o++ = (char)c;
        } else {
            *o++ = '%';
            *o++ = hex[c >> 4];
            *o++ = hex[c & 15];
        }
    }
    *o = '\0';
    return ez_res_redirect(res, 303, loc);
}

static int session_middleware(ez_req *req, ez_res *res, ez_next *next, void *ctx)
{
    const struct ez_security *sec = ctx;
    for (size_t i = 0; i < sec->nprotect; i++) {
        const rule *ru = &sec->protect[i];
        if (!under(req, ru->prefix))
            continue;
        if (!ez_user(req)) {
            if ((req->method == EZ_GET || req->method == EZ_HEAD) && ru->sign_in)
                return redirect_to_sign_in(req, res, ru->sign_in);
            return ez_res_error(res, 401);
        }
        if (ru->role && !ez_has_role(req, ru->role))
            return ez_res_error(res, 403);
    }
    return ez_call_next(next);
}

int ez_protect(ez_app *app, const char *prefix, const char *role, const char *sign_in_url)
{
    struct ez_security *sec = app && !ez_in_worker() ? app->sec : NULL;
    if (!sec || !sec->store || !prefix || prefix[0] != '/' || sec->nprotect >= MAX_RULES ||
        (role && !*role) || (sign_in_url && (!*sign_in_url || !ez_is_field_value(sign_in_url, strlen(sign_in_url)))))
        return -1;
    bool failed = false;
    rule r = { dup_or_null(prefix, &failed), dup_or_null(role, &failed), dup_or_null(sign_in_url, &failed) };
    if (failed) {
        free(r.prefix);
        free(r.role);
        free(r.sign_in);
        return -1;
    }
    sec->protect[sec->nprotect++] = r;
    return 0;
}

const char *ez_sign_in_next(ez_req *req)
{
    ez_str v;
    if (!ez_req_query(req, "next", &v) && !ez_req_form(req, "next", &v))
        return "/";
    /* A path on this site: "/" then anything but a second "/" or "\" (both mean another host). */
    if (v.len == 0 || v.ptr[0] != '/' || (v.len > 1 && (v.ptr[1] == '/' || v.ptr[1] == '\\')))
        return "/";
    for (size_t i = 0; i < v.len; i++) {
        unsigned char c = (unsigned char)v.ptr[i];
        if (c < 0x21 || c == 0x7f || c == '\\')
            return "/";
    }
    char *copy = ez_arena_strndup(req->arena, v.ptr, v.len);
    return copy ? copy : "/";
}

/* ---- CSRF ---- */

static void csrf_mac(const struct ez_security *sec, const uint8_t secret[32], const uint8_t *sid,
                     const uint8_t nonce[16], uint8_t out[EZ_SHA256_LEN])
{
    uint8_t msg[8 + 32 + 1 + SID_LEN + 16];
    size_t n = 0;
    memcpy(msg, "ez-csrf", 8);
    n += 8;
    memcpy(msg + n, secret, 32);
    n += 32;
    msg[n++] = sid ? 1 : 0;
    if (sid) {
        memcpy(msg + n, sid, SID_LEN);
        n += SID_LEN;
    }
    memcpy(msg + n, nonce, 16);
    n += 16;
    ez_hmac_sha256(sec->key, sizeof sec->key, msg, n, out);
}

static const uint8_t *csrf_sid(ez_req *req)
{
    struct ez_sec_req *r = load(req);
    return r && r->active ? r->sid : NULL;
}

/* True when origin ("scheme://host[:port]") names the host the request was sent to. */
static bool origin_matches(const ez_req *req, ez_str origin)
{
    const char *sep = NULL;
    for (size_t i = 0; i + 2 < origin.len; i++) {
        if (origin.ptr[i] == ':' && origin.ptr[i + 1] == '/' && origin.ptr[i + 2] == '/') {
            sep = origin.ptr + i + 3;
            break;
        }
    }
    if (!sep)
        return false; /* "null", from a sandboxed frame or a privacy-preserving redirect */
    ez_str host = { sep, (size_t)(origin.ptr + origin.len - sep) };
    ez_str h;
    if (ez_req_header(req, "Host", &h) && h.len == host.len && strncasecmp(h.ptr, host.ptr, h.len) == 0)
        return true;
    /* Behind a trusted proxy that rewrites Host, the original host comes in X-Forwarded-Host. */
    const char *peer = req->peer ? req->peer : "";
    if (req->trust_proxy && (strncmp(peer, "127.", 4) == 0 || strcmp(peer, "::1") == 0) &&
        ez_req_header(req, "X-Forwarded-Host", &h) && h.len == host.len &&
        strncasecmp(h.ptr, host.ptr, h.len) == 0)
        return true;
    return false;
}

static const char *csrf_problem(ez_req *req, const struct ez_security *sec, struct ez_sec_req *r,
                                bool had_cookie)
{
    ez_str v;
    if (ez_req_header(req, "Sec-Fetch-Site", &v) && ez_str_ieq(v, "cross-site"))
        return "the browser says it came from another site";
    if (ez_req_header(req, "Origin", &v) && !origin_matches(req, v))
        return "its Origin is another site";
    if (!had_cookie)
        return "no CSRF cookie";
    if (!ez_req_header(req, "X-CSRF-Token", &v) && !ez_req_form(req, "_csrf", &v))
        return "no token";
    uint8_t raw[32], mac[EZ_SHA256_LEN];
    if (!decode_token(v, raw))
        return "a malformed token";
    csrf_mac(sec, r->csrf_secret, csrf_sid(req), raw, mac);
    if (!ez_equal_secret(mac, raw + 16, 16))
        return "a wrong token";
    return NULL;
}

static int csrf_middleware(ez_req *req, ez_res *res, ez_next *next, void *ctx)
{
    const struct ez_security *sec = ctx;
    struct ez_sec_req *r = req_state(req);
    if (!r)
        return -1;
    ez_str c;
    bool had = ez_req_cookie(req, CSRF_COOKIE, &c) && decode_token(c, r->csrf_secret);
    if (!had) {
        char v[EZ_BASE64_LEN(32)];
        if (ez_random(r->csrf_secret, sizeof r->csrf_secret) != 0)
            return -1;
        ez_base64_encode(r->csrf_secret, sizeof r->csrf_secret, v, true);
        ez_cookie_opts o = { .secure = sec->secure, .same_site = sec->same_site };
        if (ez_res_cookie(res, CSRF_COOKIE, v, &o) != 0)
            return -1;
    }
    r->csrf_ready = true;
    bool unsafe = req->method != EZ_GET && req->method != EZ_HEAD && req->method != EZ_OPTIONS;
    if (unsafe) {
        bool skipped = false;
        for (size_t i = 0; i < sec->nskip && !skipped; i++)
            skipped = under(req, sec->skip[i]);
        const char *why = skipped ? NULL : csrf_problem(req, sec, r, had);
        if (why) {
            ez_log(EZ_LOG_DEBUG, "refused %.*s: %s", (int)req->method_name.len, req->method_name.ptr, why);
            return ez_res_error(res, 403);
        }
    }
    return ez_call_next(next);
}

int ez_csrf(ez_app *app)
{
    struct ez_security *sec = sec_for_setup(app);
    if (!sec || sec->csrf || ez_use(app, csrf_middleware, sec) != 0)
        return -1;
    sec->csrf = true;
    return 0;
}

int ez_csrf_skip(ez_app *app, const char *prefix)
{
    struct ez_security *sec = sec_for_setup(app);
    if (!sec || !prefix || prefix[0] != '/' || sec->nskip >= MAX_RULES)
        return -1;
    char *p = strdup(prefix);
    if (!p)
        return -1;
    sec->skip[sec->nskip++] = p;
    return 0;
}

const char *ez_csrf_token(ez_req *req)
{
    const struct ez_security *sec = req_sec(req);
    struct ez_sec_req *r = req ? req->sec : NULL;
    uint8_t raw[32], mac[EZ_SHA256_LEN];
    if (!sec || !sec->csrf || !r || !r->csrf_ready || ez_random(raw, 16) != 0)
        return NULL;
    csrf_mac(sec, r->csrf_secret, csrf_sid(req), raw, mac);
    memcpy(raw + 16, mac, 16);
    char *out = ez_arena_alloc(req->arena, EZ_BASE64_LEN(32));
    if (!out)
        return NULL;
    ez_base64_encode(raw, sizeof raw, out, true);
    return out;
}

int ez_csrf_field(ez_req *req, ez_res *res)
{
    const char *t = ez_csrf_token(req);
    if (!t)
        return -1;
    return ez_res_printf(res, "<input type=\"hidden\" name=\"_csrf\" value=\"%s\">", t);
}

/* ---- Rate limits ---- */

ez_rate *ez_rate_new(ez_app *app, double per_second, unsigned burst)
{
    if (!(per_second > 0) || per_second > 1e6 || burst < 1 || burst > 1000000)
        return NULL;
    struct ez_security *sec = sec_for_setup(app);
    if (!sec || sec->nrates >= MAX_RATES)
        return NULL;
    uint32_t nsets = RATE_CLIENTS / RATE_WAYS;
    size_t size = sizeof(ez_rate) + (size_t)nsets * RATE_WAYS * sizeof(rate_entry);
    ez_rate *r = ez_shm_new(size);
    if (!r)
        return NULL;
    if (ez_shm_lock_init(&r->lock) != 0 || ez_random(r->key_ip, sizeof r->key_ip) != 0 ||
        ez_random(r->key_any, sizeof r->key_any) != 0) {
        munmap(r, size);
        return NULL;
    }
    r->per_second = per_second;
    r->cap = (int64_t)burst * ONE_REQUEST;
    r->nsets = nsets;
    r->map_size = size;
    sec->rates[sec->nrates++] = r;
    return r;
}

static int64_t refilled(const ez_rate *r, const rate_entry *e, uint64_t now)
{
    double a = (double)e->allowance + (double)(now - e->last_us) * r->per_second;
    return a >= (double)r->cap ? r->cap : (int64_t)a;
}

static unsigned take(ez_rate *r, uint64_t key, uint64_t now)
{
    if (key == 0)
        key = 1;
    rate_entry *set = &r->e[(size_t)(key & (r->nsets - 1)) * RATE_WAYS];
    ez_shm_lock(&r->lock);
    rate_entry *e = NULL, *victim = &set[0];
    int64_t most = -1;
    for (int i = 0; i < RATE_WAYS; i++) {
        if (set[i].key == key) {
            e = &set[i];
            break;
        }
        /* Forget whoever has the most allowance left: they lose the least by it. */
        int64_t a = set[i].key ? refilled(r, &set[i], now) : INT64_MAX;
        if (a > most) {
            most = a;
            victim = &set[i];
        }
    }
    if (!e) {
        e = victim;
        e->key = key;
        e->allowance = r->cap;
        e->last_us = now;
    }
    int64_t a = refilled(r, e, now);
    e->last_us = now;
    unsigned wait = 0;
    if (a >= ONE_REQUEST) {
        e->allowance = a - ONE_REQUEST;
    } else {
        e->allowance = a;
        double secs = (double)(ONE_REQUEST - a) / (r->per_second * ONE_REQUEST);
        wait = secs >= 86400.0 * 365 ? 86400u * 365 : (unsigned)secs;
        if ((double)wait < secs)
            wait++;
        if (wait == 0)
            wait = 1;
    }
    ez_shm_unlock(&r->lock);
    return wait;
}

unsigned ez_rate_take(ez_rate *rate, ez_req *req)
{
    uint8_t buf[17];
    size_t n = 1;
    const char *ip = ez_req_client_ip(req);
    if (inet_pton(AF_INET, ip, buf + 1) == 1) {
        buf[0] = 4;
        n = 5;
    } else if (inet_pton(AF_INET6, ip, buf + 1) == 1) {
        buf[0] = 6;
        n = 9; /* the /64: one subscriber usually has a whole one */
    } else {
        buf[0] = 0;
    }
    return take(rate, ez_siphash(rate->key_ip, buf, n), ez_now_us());
}

unsigned ez_rate_take_key(ez_rate *rate, const void *key, size_t len)
{
    return take(rate, ez_siphash(rate->key_any, key, len), ez_now_us());
}

int ez_res_too_many(ez_res *res, unsigned retry_after)
{
    char v[16];
    ez_res_error(res, 429);
    snprintf(v, sizeof v, "%u", retry_after ? retry_after : 1);
    ez_res_header(res, "Retry-After", v);
    return 0;
}

int ez_rate_limit(ez_req *req, ez_res *res, ez_next *next, void *rate)
{
    unsigned wait = ez_rate_take(rate, req);
    if (wait)
        return ez_res_too_many(res, wait);
    return ez_call_next(next);
}
