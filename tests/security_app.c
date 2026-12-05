/* A test app for sessions, signing in, CSRF and rate limits. Used by security_test.c.
 *
 * Environment: SEC_IDLE (session idle timeout in seconds) and SEC_MAX (most sessions). */
#include <ez/ez.h>
#include <ez/security.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static ez_rate *route_limit, *key_limit, *mw_limit;

static int text(ez_res *res, const char *s)
{
    return ez_res_printf(res, "%s\n", s);
}

static const char *query(ez_req *req, const char *name)
{
    ez_str v;
    if (!ez_req_query(req, name, &v) && !ez_req_form(req, name, &v))
        return NULL;
    char *s = ez_req_alloc(req, v.len + 1);
    if (s) {
        memcpy(s, v.ptr, v.len);
        s[v.len] = '\0';
    }
    return s;
}

static int set_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    const char *k = query(req, "k"), *v = query(req, "v");
    if (!k || !v)
        return ez_res_error(res, 400);
    return text(res, ez_session_set(req, k, v) == 0 ? "ok" : "failed");
}

static int get_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    const char *k = query(req, "k");
    ez_str v;
    if (!k)
        return ez_res_error(res, 400);
    return text(res, ez_session_get(req, k, &v) ? v.ptr : "(none)");
}

static int remove_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    const char *k = query(req, "k");
    if (!k)
        return ez_res_error(res, 400);
    ez_session_remove(req, k);
    return text(res, ez_session_active(req) ? "removed" : "no session");
}

static int big_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    char big[2048];
    memset(big, 'x', sizeof big - 1);
    big[sizeof big - 1] = '\0';
    return text(res, ez_session_set(req, "big", big) == 0 ? "stored" : "too big");
}

static int renew_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    return text(res, ez_session_renew(req) == 0 ? "renewed" : "failed");
}

static int end_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    ez_session_end(req);
    return text(res, "ended");
}

static int whoami_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    const char *u = ez_user(req);
    return ez_res_printf(res, "%s admin=%s staff=%s\n", u ? u : "(nobody)", ez_has_role(req, "admin") ? "yes" : "no",
                         ez_has_role(req, "staff") ? "yes" : "no");
}

static int sign_in_form(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    ez_res_puts(res, "<form method=post>");
    ez_csrf_field(req, res);
    return ez_res_printf(res, "</form>\nnext=%s\n", ez_sign_in_next(req));
}

static int sign_in_post(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    const char *user = query(req, "user"), *roles = query(req, "roles");
    if (!user || ez_sign_in(req, user, roles) != 0)
        return ez_res_error(res, 400);
    return ez_res_redirect(res, 303, ez_sign_in_next(req));
}

static int sign_out_post(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    ez_sign_out(req);
    return text(res, "signed out");
}

static int plain(ez_req *req, ez_res *res, void *ctx)
{
    (void)req;
    return text(res, ctx);
}

static int token_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    const char *t = ez_csrf_token(req);
    return text(res, t ? t : "(none)");
}

static int limited_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    unsigned wait = ez_rate_take(route_limit, req);
    if (wait)
        return ez_res_too_many(res, wait);
    return text(res, "allowed");
}

static int key_limited_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    const char *u = query(req, "u");
    if (!u)
        return ez_res_error(res, 400);
    unsigned wait = ez_rate_take_key(key_limit, u, strlen(u));
    if (wait)
        return ez_res_too_many(res, wait);
    return text(res, "allowed");
}

static int ip_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    return text(res, ez_req_client_ip(req));
}

static int pid_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)req;
    (void)ctx;
    return ez_res_printf(res, "%d\n", (int)getpid());
}

/* Blocks the whole worker (inline mode) for ms, then says which worker it was. */
static int hold_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    const char *ms = query(req, "ms");
    long v = ms ? atol(ms) : 0;
    struct timespec ts = { v / 1000, (v % 1000) * 1000000L };
    while (nanosleep(&ts, &ts) != 0) {
    }
    return ez_res_printf(res, "%d\n", (int)getpid());
}

/* /set and /get, saying which worker answered. */
static int set_pid_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    const char *k = query(req, "k"), *v = query(req, "v");
    if (!k || !v || ez_session_set(req, k, v) != 0)
        return ez_res_error(res, 400);
    return ez_res_printf(res, "%d\n", (int)getpid());
}

static int get_pid_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    const char *k = query(req, "k");
    ez_str v;
    if (!k)
        return ez_res_error(res, 400);
    return ez_res_printf(res, "%d %s\n", (int)getpid(), ez_session_get(req, k, &v) ? v.ptr : "(none)");
}

/* Rate-limits only /mw/..., to try ez_rate_limit as middleware without limiting everything. */
static int mw_only(ez_req *req, ez_res *res, ez_next *next, void *ctx)
{
    (void)ctx;
    ez_str path = ez_req_path(req);
    if (path.len >= 4 && memcmp(path.ptr, "/mw/", 4) == 0)
        return ez_rate_limit(req, res, next, mw_limit);
    return ez_call_next(next);
}

static int setup(ez_app *app)
{
    const char *idle = getenv("SEC_IDLE"), *max = getenv("SEC_MAX");
    ez_session_opts o = { .idle_timeout = idle ? (unsigned)atoi(idle) : 0,
                          .max_sessions = max ? (unsigned)atoi(max) : 0,
                          .data_size = 512 };
    route_limit = ez_rate_new(app, 1, 3);
    key_limit = ez_rate_new(app, 1, 3);
    mw_limit = ez_rate_new(app, 0.5, 2);
    if (ez_sessions(app, &o) != 0 || ez_csrf(app) != 0 || ez_csrf_skip(app, "/hooks") != 0 ||
        ez_protect(app, "/admin", "admin", "/sign-in") != 0 || ez_protect(app, "/members", NULL, NULL) != 0 ||
        !route_limit || !key_limit || !mw_limit || ez_use(app, mw_only, NULL) != 0)
        return -1;
    /* Things that must be refused. */
    if (ez_sessions(app, NULL) == 0 || ez_protect(app, "admin", NULL, NULL) == 0 ||
        ez_rate_new(app, 0, 1) != NULL || ez_rate_new(app, 1, 0) != NULL || ez_csrf(app) == 0)
        return -1;
    struct {
        ez_method m;
        const char *path;
        ez_handler fn;
        const char *ctx; /* the text plain() answers with */
    } routes[] = {
        { EZ_GET, "/set", set_page, NULL },
        { EZ_GET, "/get", get_page, NULL },
        { EZ_GET, "/remove", remove_page, NULL },
        { EZ_GET, "/big", big_page, NULL },
        { EZ_GET, "/renew", renew_page, NULL },
        { EZ_GET, "/end", end_page, NULL },
        { EZ_GET, "/whoami", whoami_page, NULL },
        { EZ_GET, "/sign-in", sign_in_form, NULL },
        { EZ_POST, "/sign-in", sign_in_post, NULL },
        { EZ_POST, "/sign-out", sign_out_post, NULL },
        { EZ_GET, "/admin/x", plain, "admin area" },
        { EZ_GET, "/administrator", plain, "not the admin area" },
        { EZ_GET, "/members", plain, "members" },
        { EZ_POST, "/members", plain, "members post" },
        { EZ_POST, "/form", plain, "posted" },
        { EZ_POST, "/hooks/x", plain, "hooked" },
        { EZ_GET, "/token", token_page, NULL },
        { EZ_GET, "/limited", limited_page, NULL },
        { EZ_GET, "/key-limited", key_limited_page, NULL },
        { EZ_GET, "/ip", ip_page, NULL },
        { EZ_GET, "/pid", pid_page, NULL },
        { EZ_GET, "/hold", hold_page, NULL },
        { EZ_GET, "/set-pid", set_pid_page, NULL },
        { EZ_GET, "/get-pid", get_pid_page, NULL },
        { EZ_GET, "/mw/x", plain, "through" },
    };
    for (size_t i = 0; i < sizeof routes / sizeof routes[0]; i++)
        if (ez_route(app, routes[i].m, routes[i].path, routes[i].fn, (void *)routes[i].ctx) != 0)
            return -1;
    return 0;
}

int main(int argc, char **argv)
{
    return ez_main(argc, argv, setup);
}
