/* ezweb demo: Bluegum Hardware, a made-up shop.
 *
 *   ezweb-demo --port 8080
 *
 * Environment:
 *   DEMO_WWW   the static file directory (default "www", relative to where it's started)
 *
 * The pages are .csp files in pages/, compiled into this program at build time. This file adds the
 * middleware, two handlers written in plain C (a JSON API and a health check), a route that fails
 * on purpose to show the error page, and the static files. */
#include "store.h"
#include "web.h"

#include <stdlib.h>

int demo_pages_register(ez_app *app, void *ctx);

/* Writes s as a JSON string. JSON needs its own escaping; HTML escaping would be wrong here. */
static int json_str(ez_res *res, const char *s)
{
    int rc = ez_res_puts(res, "\"");
    for (; *s && rc == 0; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\')
            rc = ez_res_printf(res, "\\%c", c);
        else if (c < 0x20)
            rc = ez_res_printf(res, "\\u%04x", c);
        else
            rc = ez_res_write(res, s, 1);
    }
    return rc ? rc : ez_res_puts(res, "\"");
}

/* GET /api/products?q=...&category=...: the catalogue as JSON, from a handler without a page. */
static int api_products(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    ez_str q = EZ_LIT(""), category = EZ_LIT("");
    ez_req_query(req, "q", &q);
    ez_req_query(req, "category", &category);
    if (ez_res_header(res, "Content-Type", "application/json") != 0)
        return -1;

    int rc = ez_res_puts(res, "[");
    const char *sep = "\n";
    for (size_t i = 0; i < store_nproducts && rc == 0; i++) {
        const product *p = &store_products[i];
        if (!store_matches(p, q, category))
            continue;
        rc |= ez_res_printf(res, "%s  {\"id\": %d, \"name\": ", sep, p->id);
        rc |= json_str(res, p->name);
        rc |= ez_res_puts(res, ", \"category\": ");
        rc |= json_str(res, p->category);
        rc |= ez_res_puts(res, ", \"unit\": ");
        rc |= json_str(res, p->unit);
        rc |= ez_res_printf(res, ", \"price_cents\": %lld, \"gst_cents\": %lld, \"stock\": %d}", p->price_cents,
                            store_gst(p->price_cents), p->stock);
        sep = ",\n";
    }
    return rc ? -1 : ez_res_puts(res, "\n]\n");
}

static int health(ez_req *req, ez_res *res, void *ctx)
{
    (void)req;
    (void)ctx;
    ez_res_header(res, "Content-Type", "application/json");
    ez_res_header(res, "Cache-Control", "no-store");
    return ez_res_puts(res, "{\"status\": \"ok\"}\n");
}

/* GET /boom: a handler that fails. The server throws away its output and sends 500 through the
 * status page (pages/error.csp). */
static int boom(ez_req *req, ez_res *res, void *ctx)
{
    (void)req;
    (void)ctx;
    ez_res_puts(res, "this never reaches the browser");
    return -1;
}

static int setup(ez_app *app)
{
    const char *www = getenv("DEMO_WWW");
    if (!www)
        www = "www";
    /* Middleware runs in the order it is added: security headers outermost. */
    if (ez_use(app, demo_security_headers, NULL) != 0 || ez_use(app, demo_request_context, NULL) != 0 ||
        ez_use(app, demo_preferences, NULL) != 0)
        return -1;
    if (ez_route(app, EZ_GET, "/api/products", api_products, NULL) != 0 ||
        ez_route(app, EZ_GET, "/health", health, NULL) != 0 || ez_route(app, EZ_GET, "/boom", boom, NULL) != 0)
        return -1;
    if (demo_pages_register(app, NULL) != 0)
        return -1;
    return ez_static(app, "/static", www);
}

int main(int argc, char **argv)
{
    return ez_main(argc, argv, setup);
}
