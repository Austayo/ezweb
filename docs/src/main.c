/* The ezweb documentation site, itself an ezweb app.
 *
 *   ezweb-docs --port 8080
 *
 * Environment:
 *   DOCS_WWW   the static file directory (default "www", relative to where it's started)
 *
 * The pages are .csp files in pages/, compiled into this program at build time. This file adds
 * the two pieces of middleware, the theme switcher and the static files, and sandboxes the
 * workers. */
#include "site.h"

#include <ez/sandbox.h>
#include <stdlib.h>
#include <string.h>

int docs_pages_register(ez_app *app, void *ctx);

/* The site uses no scripts and no inline styles, so the policy can be strict. */
static int security_headers(ez_req *req, ez_res *res, ez_next *next, void *ctx)
{
    (void)req;
    (void)ctx;
    if (ez_res_header(res, "Content-Security-Policy",
                      "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'none'; "
                      "form-action 'self'; frame-ancestors 'none'; base-uri 'none'") != 0)
        return -1;
    return ez_call_next(next);
}

/* Reads the theme cookie once, for the layout. */
static int theme(ez_req *req, ez_res *res, ez_next *next, void *ctx)
{
    (void)res;
    (void)ctx;
    static const char light[] = "light", dark[] = "dark", automatic[] = "auto";
    const char *t = automatic;
    ez_str v;
    if (ez_req_cookie(req, "theme", &v))
        t = ez_str_eq(v, light) ? light : ez_str_eq(v, dark) ? dark : automatic;
    if (ez_req_set_item(req, "theme", (void *)t) != 0)
        return -1;
    return ez_call_next(next);
}

/* Only same-site paths are allowed back: "/x" yes, "//evil.example" or "https://..." no. */
static bool safe_back(ez_str s)
{
    if (s.len == 0 || s.len > 512 || s.ptr[0] != '/')
        return false;
    if (s.len > 1 && (s.ptr[1] == '/' || s.ptr[1] == '\\'))
        return false;
    for (size_t i = 0; i < s.len; i++)
        if ((unsigned char)s.ptr[i] < 0x21 || (unsigned char)s.ptr[i] > 0x7e)
            return false;
    return true;
}

/* POST /theme: theme=light|dark|auto, back=/the/page */
static int set_theme(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    ez_str t = EZ_LIT(""), back = EZ_LIT("");
    ez_req_form(req, "theme", &t);
    const char *value = ez_str_eq(t, "light") ? "light" : ez_str_eq(t, "dark") ? "dark" : NULL;
    ez_cookie_opts opts = { .max_age = value ? 365L * 24 * 3600 : -1 };
    if (ez_res_cookie(res, "theme", value ? value : "", &opts) != 0)
        return -1;

    const char *to = "/";
    if (ez_req_form(req, "back", &back) && safe_back(back) && !(to = ez_req_strdup(req, back)))
        return -1;
    return ez_res_redirect(res, 303, to);
}

static int setup(ez_app *app)
{
    const char *www = getenv("DOCS_WWW");
    if (!www)
        www = "www";
    if (ez_use(app, security_headers, NULL) != 0 || ez_use(app, theme, NULL) != 0 ||
        ez_route(app, EZ_POST, "/theme", set_theme, NULL) != 0 || docs_pages_register(app, NULL) != 0)
        return -1;
    /* The site only reads its static folder, which the sandbox allows by itself. */
    return ez_static(app, "/static", www) != 0 || ez_sandbox(app) != 0 ? -1 : 0;
}

int main(int argc, char **argv)
{
    return ez_main(argc, argv, setup);
}
