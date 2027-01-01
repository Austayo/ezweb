/* A test app with another app behind it. Used by proxy_test.c.
 *
 * Environment: PROXY_MODE=coroutine for coroutine mode; PROXY_TARGET, the app behind; PROXY_SECOND,
 * another for everything under /second. */
#include <ez/ez.h>
#include <ez/proxy.h>
#include <ez/sandbox.h>
#include <ez/security.h>

#include <stdlib.h>
#include <string.h>

static int page(ez_req *req, ez_res *res, void *ctx)
{
    (void)req;
    return ez_res_printf(res, "ezweb's own %s\n", (const char *)ctx);
}

static int sign_in(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    ez_str user;
    if (!ez_req_query(req, "user", &user))
        return ez_sign_out(req) | ez_res_puts(res, "out\n");
    return ez_sign_in(req, ez_req_strdup(req, user), NULL) | ez_res_puts(res, "in\n");
}

static int status_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)req;
    (void)ctx;
    return ez_res_printf(res, "our own page for %d\n", ez_res_get_status(res));
}

/* So that a header of ours can be told from the app's. */
static int stamp(ez_req *req, ez_res *res, ez_next *next, void *ctx)
{
    (void)req;
    (void)ctx;
    return ez_res_header(res, "X-Front", "ezweb") != 0 ? -1 : ez_call_next(next);
}

static int setup(ez_app *app)
{
    const char *mode = getenv("PROXY_MODE"), *second = getenv("PROXY_SECOND");
    bool coro = mode && strcmp(mode, "coroutine") == 0;
    const ez_proxy_opts opts = { .user_header = "X-Remote-User", .connect_timeout_ms = 500, .timeout_ms = 700 };
    if (ez_set_run_mode(app, coro ? EZ_RUN_COROUTINE : EZ_RUN_INLINE, 0) != 0 || ez_use(app, stamp, NULL) != 0 ||
        ez_sessions(app, NULL) != 0 || ez_csrf(app) != 0 || ez_protect(app, "/admin", NULL, "/sign-in") != 0 ||
        ez_status_pages(app, status_page, NULL) != 0 || ez_sandbox(app) != 0)
        return -1;
    /* (Before the routes: they come first all the same.) */
    if (ez_proxy(app, "/", getenv("PROXY_TARGET"), &opts) != 0 || (second && ez_proxy(app, "/second", second, NULL) != 0))
        return -1;
    return ez_route(app, EZ_GET, "/moved", page, (void *)"page") != 0 ||
                   ez_route(app, EZ_POST, "/form", page, (void *)"form") != 0 ||
                   ez_route(app, EZ_GET, "/sign-in", sign_in, NULL) != 0 ||
                   ez_route(app, EZ_GET, "/second/moved", page, (void *)"second page") != 0
               ? -1
               : 0;
}

int main(int argc, char **argv)
{
    return ez_main(argc, argv, setup);
}
