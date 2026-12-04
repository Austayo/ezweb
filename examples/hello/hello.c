/* A small ezweb app: a few pages, a JSON health check, a form echo and static files.
 *
 *   ./hello --port 8080
 *
 * Environment:
 *   HELLO_WWW          static file directory (default "www", relative to where it's started)
 *   HELLO_CRASH_ROUTE  when set, adds GET /crash, which kills the worker (used by the tests)
 */
#include <ez/ez.h>

#include <stdlib.h>

static int home(ez_req *req, ez_res *res, void *ctx)
{
    (void)req;
    (void)ctx;
    ez_res_header(res, "Content-Type", "text/html; charset=utf-8");
    return ez_res_puts(res,
                       "<!doctype html>\n"
                       "<html lang=\"en\"><head><meta charset=\"utf-8\"><title>ezweb</title>"
                       "<link rel=\"stylesheet\" href=\"/static/site.css\"></head>\n"
                       "<body><h1>ezweb is running</h1>\n"
                       "<p>Try <a href=\"/hello/world\">/hello/world</a> or "
                       "<a href=\"/search?q=fish+%26+chips\">/search</a>.</p></body></html>\n");
}

static int hello(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    ez_str name = EZ_LIT("stranger");
    ez_req_param(req, "name", &name);
    ez_res_header(res, "Content-Type", "text/html; charset=utf-8");
    ez_res_puts(res, "<!doctype html>\n<p>Hello, ");
    ez_res_html(res, name.ptr, name.len); /* the name came from the URL: always escape it */
    return ez_res_puts(res, "!</p>\n");
}

static int search(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    ez_str q = EZ_LIT("");
    ez_req_query(req, "q", &q);
    ez_res_header(res, "Content-Type", "text/html; charset=utf-8");
    ez_res_puts(res, "<!doctype html>\n<p>You searched for: ");
    ez_res_html(res, q.ptr, q.len);
    return ez_res_puts(res, "</p>\n");
}

static int health(ez_req *req, ez_res *res, void *ctx)
{
    (void)req;
    (void)ctx;
    ez_res_header(res, "Content-Type", "application/json");
    ez_res_header(res, "Cache-Control", "no-store");
    return ez_res_puts(res, "{\"status\":\"ok\"}\n");
}

static int echo(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    return ez_res_printf(res, "received %zu bytes\n", ez_req_body(req).len);
}

static int crash(ez_req *req, ez_res *res, void *ctx)
{
    (void)req;
    (void)res;
    (void)ctx;
    abort();
}

static int setup(ez_app *app)
{
    const char *www = getenv("HELLO_WWW");
    if (!www)
        www = "www";
    if (ez_route(app, EZ_GET, "/", home, NULL) != 0 ||
        ez_route(app, EZ_GET, "/hello/:name", hello, NULL) != 0 ||
        ez_route(app, EZ_GET, "/search", search, NULL) != 0 ||
        ez_route(app, EZ_GET, "/health", health, NULL) != 0 ||
        ez_route(app, EZ_POST, "/echo", echo, NULL) != 0)
        return -1;
    if (getenv("HELLO_CRASH_ROUTE") && ez_route(app, EZ_GET, "/crash", crash, NULL) != 0)
        return -1;
    return ez_static(app, "/static", www);
}

int main(int argc, char **argv)
{
    return ez_main(argc, argv, setup);
}
