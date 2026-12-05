/* A test app for --dev. Built twice, as ez_dev_app (version 1) and ez_dev_app2 (version 2), so
 * dev_test.c can swap one for the other under a running server.
 *
 * Environment: DEV_DIR, a folder holding static/. */
#include <ez/ez.h>

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#ifndef DEV_VERSION
#define DEV_VERSION 1
#endif

static int version_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)req;
    (void)ctx;
    return ez_res_printf(res, "%d\n", DEV_VERSION);
}

static int html_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)req;
    (void)ctx;
    ez_res_header(res, "Content-Type", "text/html; charset=utf-8");
    return ez_res_puts(res, "<!doctype html><html><body><h1>Hello</h1></BODY></html>\n");
}

static int plain_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)req;
    (void)ctx;
    return ez_res_puts(res, "plain text, </body> and all\n");
}

static int setup(ez_app *app)
{
    const char *dir = getenv("DEV_DIR");
    if (!dir)
        return -1;
    char st[512];
    snprintf(st, sizeof st, "%s/static", dir);
    if (ez_static(app, "/files", st) != 0 || ez_route(app, EZ_GET, "/version", version_page, NULL) != 0 ||
        ez_route(app, EZ_GET, "/page", html_page, NULL) != 0 || ez_route(app, EZ_GET, "/plain", plain_page, NULL) != 0)
        return -1;
    return 0;
}

int main(int argc, char **argv)
{
    return ez_main(argc, argv, setup);
}
