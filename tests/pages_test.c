/* Tests for .csp pages, views, middleware, status pages, forms, cookies and redirects, plus
 * ez_cspc's error messages. Requests go through the real parser, router and pipeline, just not
 * over a socket.
 *
 *   ez_pages_test path/to/ez_cspc */
#include "ez_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int test_pages_register(ez_app *app, void *ctx);

static int failures, checks;

#define CHECK(cond)                                                                \
    do {                                                                           \
        checks++;                                                                  \
        if (!(cond)) {                                                             \
            failures++;                                                            \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #cond); \
        }                                                                          \
    } while (0)

#define CHECK_STR(got, want)                                                                   \
    do {                                                                                       \
        checks++;                                                                              \
        const char *g_ = (got), *w_ = (want);                                                  \
        if (strcmp(g_, w_) != 0) {                                                             \
            failures++;                                                                        \
            fprintf(stderr, "%s:%d: got:\n----\n%s----\nwant:\n----\n%s----\n", __FILE__,       \
                    __LINE__, g_, w_);                                                         \
        }                                                                                      \
    } while (0)

static ez_app app;

typedef struct result {
    int status;
    char head[4096];
    char body[16384];
} result;

static void request(const char *raw, result *r)
{
    memset(r, 0, sizeof *r);
    ez_limits limits = { .max_header_bytes = 16384, .max_body_bytes = 65536, .max_headers = 64 };
    ez_http_parser hp;
    ez_http_parser_init(&hp, &limits);
    size_t used = 0;
    if (ez_http_parser_feed(&hp, raw, strlen(raw), &used) != EZ_PARSE_DONE) {
        fprintf(stderr, "request didn't parse: %s\n", raw);
        failures++;
        ez_http_parser_free(&hp);
        return;
    }
    ez_arena arena;
    ez_arena_init(&arena, 1 << 20);
    ez_req req;
    memset(&req, 0, sizeof req);
    req.arena = &arena;
    ez_buf body, head;
    ez_buf_init(&body, 1 << 20);
    ez_buf_init(&head, 1 << 16);
    ez_res res;
    ez_res_init(&res, &body, &arena);
    if (!ez_http_parser_request(&hp, &req) || ez_req_split_path(&req) != 0) {
        failures++;
    } else {
        char allow[96];
        ez_pipeline p = { .app = &app, .req = &req, .res = &res, .allow = allow };
        p.route = ez_router_match(&app.router, &req, &p.fn, &p.ctx, allow, sizeof allow);
        ez_pipeline_run(&p);
    }
    ez_res_serialize_head(&res, &head, true, 1, "Thu, 01 Jan 2026 00:00:00 GMT");
    r->status = res.status;
    snprintf(r->head, sizeof r->head, "%.*s", (int)head.len, head.data ? head.data : "");
    snprintf(r->body, sizeof r->body, "%.*s", (int)body.len, body.data ? body.data : "");
    ez_buf_free(&head);
    ez_buf_free(&body);
    ez_arena_free(&arena);
    ez_http_parser_free(&hp);
}

static void get(const char *path, result *r)
{
    char raw[1024];
    snprintf(raw, sizeof raw, "GET %s HTTP/1.1\r\nHost: t\r\n\r\n", path);
    request(raw, r);
}

/* ---- Middleware used by the tests ---- */

static int outer(ez_req *req, ez_res *res, ez_next *next, void *ctx)
{
    (void)ctx;
    ez_res_header(res, "X-Outer", "before");
    if (ez_str_eq_cstr(ez_req_path(req), "/hello/member"))
        ez_req_set_item(req, "user", (void *)"member-42");
    int rc = ez_call_next(next);
    ez_res_header(res, "X-After", "yes");
    return rc;
}

static int inner(ez_req *req, ez_res *res, ez_next *next, void *ctx)
{
    (void)ctx;
    ez_res_header(res, "X-Inner", "dropped-on-error");
    if (ez_str_eq_cstr(ez_req_path(req), "/blocked"))
        return ez_res_error(res, 403);
    if (ez_str_eq_cstr(ez_req_path(req), "/broken"))
        return -1;
    return ez_call_next(next);
}

static int json_handler(ez_req *req, ez_res *res, void *ctx)
{
    (void)req;
    (void)ctx;
    ez_res_header(res, "Content-Type", "text/plain");
    ez_res_header(res, "Content-Type", "application/json"); /* replaces, doesn't repeat */
    return ez_res_puts(res, "{}");
}

static int cookie_echo(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    ez_str a = EZ_LIT("-"), b = EZ_LIT("-"), c = EZ_LIT("-");
    ez_req_cookie(req, "a", &a);
    ez_req_cookie(req, "b", &b);
    ez_req_cookie(req, "c", &c);
    return ez_res_printf(res, "a=%.*s b=%.*s c=%.*s", (int)a.len, a.ptr, (int)b.len, b.ptr, (int)c.len, c.ptr);
}

/* ---- Tests ---- */

static void test_layout_sections_and_items(void)
{
    result r;
    get("/hello/Bob", &r);
    CHECK(r.status == 200);
    CHECK(strstr(r.head, "Content-Type: text/html; charset=utf-8\r\n") != NULL);
    CHECK(strstr(r.head, "X-Outer: before\r\n") && strstr(r.head, "X-Inner: dropped-on-error\r\n"));
    CHECK(strstr(r.head, "X-After: yes\r\n") != NULL);
    CHECK_STR(r.body, "<!doctype html>\n<title>Greeting</title>\n<meta name=\"x\" content=\"Bob\">\n\n"
                      "<main>\n<p>Hello, Bob!</p>\n\n</main>\n");

    get("/hello/%3Cb%3E%26%22'", &r);
    CHECK(strstr(r.body, "<p>Hello, &lt;b&gt;&amp;&quot;&#39;!</p>") != NULL);
    CHECK(strstr(r.body, "content=\"&lt;b&gt;&amp;&quot;&#39;\"") != NULL);

    get("/hello/member", &r);
    CHECK(strstr(r.body, "<p>Signed in as member-42.</p>\n") != NULL);

    /* A layout with its own layout: the page, inside admin, inside layout. */
    get("/admin", &r);
    CHECK(r.status == 200);
    CHECK_STR(r.body, "<!doctype html>\n<title>Admin</title>\n"
                      "<main>\n<div class=\"admin\">\n<p>dashboard</p>\n\n</div>\n\n</main>\n");
}

static void test_control_flow_and_values(void)
{
    result r;
    get("/list", &r);
    CHECK(r.status == 200);
    CHECK_STR(r.body, "<ul>\n"
                      "    <li>apple</li>\n"
                      "    <li class=\"odd\">1=&lt;pear&gt;</li>\n"
                      "    <li>last: fig</li>\n"
                      "</ul>\n"
                      "<p><i>raw</i> 3.5 -7 true x a&amp;b 4000000000 [] mail: me@example.com @home</p>\n"
                      "<p>got done</p>\n"
                      "<b id=\"n_2\">x@y.z</b>\n"
                      "<style>p { color: red; }</style>\n"
                      "<span class=\"badge\">4</span>\n\n");
    request("POST /list HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\n\r\n", &r);
    CHECK(strstr(r.body, "<p>posted done</p>") != NULL);
    request("HEAD /list HTTP/1.1\r\nHost: t\r\n\r\n", &r);
    CHECK(r.status == 200);
    request("DELETE /list HTTP/1.1\r\nHost: t\r\n\r\n", &r);
    CHECK(r.status == 405 && strstr(r.head, "Allow: GET, HEAD, POST\r\n") != NULL);
    CHECK(strstr(r.body, "<h1>Error 405</h1>") != NULL);
}

static void test_status_pages(void)
{
    result r;
    get("/nowhere", &r);
    CHECK(r.status == 404);
    CHECK(strstr(r.head, "Content-Type: text/html; charset=utf-8\r\n") != NULL);
    CHECK_STR(r.body, "<!doctype html>\n<title>Oops</title>\n<main>\n<h1>Error 404</h1>\n\n</main>\n");

    /* Middleware that ends the request with an error: its own header goes, the outer one stays. */
    get("/blocked", &r);
    CHECK(r.status == 403);
    CHECK(strstr(r.body, "<h1>Error 403</h1>") != NULL);
    CHECK(strstr(r.head, "X-Outer: before\r\n") != NULL);
    CHECK(strstr(r.head, "X-Inner") == NULL);
    CHECK(strstr(r.head, "X-After: yes\r\n") != NULL);

    get("/broken", &r);
    CHECK(r.status == 500 && strstr(r.body, "<h1>Error 500</h1>") != NULL);
}

static void test_forms_redirects_and_cookies(void)
{
    result r;
    get("/form", &r);
    CHECK(r.status == 200 && strstr(r.body, "<title>Form</title>") && strstr(r.body, "<form method=\"post\">"));

    request("POST /form HTTP/1.1\r\nHost: t\r\nContent-Type: application/x-www-form-urlencoded; charset=UTF-8\r\n"
            "Content-Length: 13\r\n\r\nwho=Ann+Lee&x", &r);
    CHECK(r.status == 303);
    CHECK(strstr(r.head, "Location: /form?done=1\r\n") != NULL);
    CHECK(strstr(r.head, "Set-Cookie: who=set; Path=/; HttpOnly; SameSite=Lax\r\n") != NULL);
    CHECK(strstr(r.head, "Content-Length: 0\r\n") != NULL);
    CHECK(r.body[0] == '\0');

    /* Empty field: the page answers 422 through the status page, inside the layout. */
    request("POST /form HTTP/1.1\r\nHost: t\r\nContent-Type: application/x-www-form-urlencoded\r\n"
            "Content-Length: 4\r\n\r\nwho=", &r);
    CHECK(r.status == 422 && strstr(r.body, "<h1>Error 422</h1>") != NULL);
    CHECK(strstr(r.head, "Set-Cookie") == NULL);

    /* A body that isn't a form isn't read as one. */
    request("POST /form HTTP/1.1\r\nHost: t\r\nContent-Type: text/plain\r\nContent-Length: 7\r\n\r\nwho=Ann", &r);
    CHECK(r.status == 422);

    request("GET /cookies HTTP/1.1\r\nHost: t\r\nCookie: a=1; b=\"two\" ;c = 3\r\nCookie: x=9\r\n\r\n", &r);
    CHECK_STR(r.body, "a=1 b=two c=3");
    request("GET /cookies HTTP/1.1\r\nHost: t\r\nCookie: aa=1; ba=2\r\n\r\n", &r);
    CHECK_STR(r.body, "a=- b=- c=-");

    get("/json", &r);
    CHECK(strstr(r.head, "Content-Type: application/json\r\n") != NULL);
    CHECK(strstr(r.head, "text/plain") == NULL);
}

static void test_cookie_rules(void)
{
    ez_arena arena;
    ez_arena_init(&arena, 1 << 16);
    ez_buf body;
    ez_buf_init(&body, 1024);
    ez_res res;
    ez_res_init(&res, &body, &arena);
    ez_cookie_opts o = { .path = "/app", .max_age = 3600, .secure = true, .same_site = "strict" };
    CHECK(ez_res_cookie(&res, "sid", "abc123", &o) == 0);
    CHECK_STR(res.headers[0].value.ptr, "sid=abc123; Path=/app; Max-Age=3600; Secure; HttpOnly; SameSite=Strict");
    ez_cookie_opts del = { .max_age = -1, .allow_script = true };
    CHECK(ez_res_cookie(&res, "theme", "", &del) == 0);
    CHECK_STR(res.headers[1].value.ptr, "theme=; Path=/; Max-Age=0; SameSite=Lax");
    CHECK(ez_res_cookie(&res, "bad name", "x", NULL) == -1);
    CHECK(ez_res_cookie(&res, "x", "a;b", NULL) == -1);
    CHECK(ez_res_cookie(&res, "x", "a b", NULL) == -1);
    CHECK(ez_res_cookie(&res, "x", "a\r\nSet-Cookie: y=1", NULL) == -1);
    ez_cookie_opts none = { .same_site = "None" };
    CHECK(ez_res_cookie(&res, "x", "1", &none) == -1); /* None needs Secure */
    ez_cookie_opts badpath = { .path = "/a;Domain=evil" };
    CHECK(ez_res_cookie(&res, "x", "1", &badpath) == -1);
    CHECK(res.nheaders == 2);

    CHECK(ez_res_redirect(&res, 200, "/x") == -1);
    CHECK(ez_res_redirect(&res, 302, "/x\r\nX: y") == -1);
    CHECK(ez_res_redirect(&res, 302, "/ok") == 0 && res.status == 302 && res.finished);
    ez_buf_free(&body);
    ez_arena_free(&arena);
}

static void test_view_and_items(void)
{
    ez_view v;
    ez_view_init(&v, NULL);
    for (int i = 0; i < EZ_VIEW_MAX_VARS; i++) {
        static const char *keys[] = { "k0", "k1", "k2", "k3", "k4", "k5", "k6", "k7" };
        CHECK(ez_view_set(&v, keys[i], "v") == 0);
    }
    CHECK(ez_view_set(&v, "one-too-many", "v") == -1);
    CHECK(ez_view_set(&v, "k3", "replaced") == 0);
    CHECK_STR(ez_view_get(&v, "k3"), "replaced");
    CHECK(ez_view_get(&v, "missing") == NULL);

    ez_req req;
    memset(&req, 0, sizeof req);
    int n = 0;
    CHECK(ez_req_set_item(&req, "a", &n) == 0);
    CHECK(ez_req_item(&req, "a") == &n);
    CHECK(ez_req_item(&req, "b") == NULL);
    CHECK(ez_req_set_item(&req, "a", NULL) == 0 && req.nitems == 1);

    /* C strings from slices, in request memory. */
    ez_arena arena;
    ez_arena_init(&arena, 4096);
    req.arena = &arena;
    char *s = ez_req_strdup(&req, (ez_str){ "hello world", 5 });
    CHECK(s && strcmp(s, "hello") == 0);
    s = ez_req_strdup(&req, (ez_str){ NULL, 0 });
    CHECK(s && s[0] == '\0');
    char big[5000];
    memset(big, 'x', sizeof big);
    CHECK(ez_req_strdup(&req, (ez_str){ big, sizeof big }) == NULL); /* past the limit */
    ez_arena_free(&arena);
}

/* ---- ez_cspc errors ---- */

static const char *cspc;
static char tmpdir[64];

/* Compiles one page and returns ez_cspc's exit status; stderr is left in err. */
static int compile(const char *source, char *err, size_t errn)
{
    char path[128], cmd[512];
    snprintf(path, sizeof path, "%s/bad.csp", tmpdir);
    FILE *f = fopen(path, "w");
    fputs(source, f);
    fclose(f);
    snprintf(cmd, sizeof cmd, "%s -o %s/out.c --base %s %s 2> %s/err.txt", cspc, tmpdir, tmpdir, path, tmpdir);
    int rc = system(cmd);
    snprintf(path, sizeof path, "%s/err.txt", tmpdir);
    f = fopen(path, "r");
    size_t got = f ? fread(err, 1, errn - 1, f) : 0;
    err[got] = '\0';
    if (f)
        fclose(f);
    return rc;
}

static void expect_error(const char *source, const char *where, const char *message)
{
    char err[1024], want[128];
    CHECK(compile(source, err, sizeof err) != 0);
    snprintf(want, sizeof want, "bad.csp:%s: error: ", where);
    if (!strstr(err, want) || !strstr(err, message)) {
        failures++;
        fprintf(stderr, "for %s\nwanted \"%s...%s\", got: %s\n", source, want, message, err);
    }
    checks++;
}

static void test_cspc_errors(void)
{
    expect_error("<p>\n@if (x) {\n<b>\n", "2:1", "this block has no closing '}'");
    expect_error("<p>@</p>\n", "1:4", "write @@ for a literal @");
    expect_error("@{ int x = 1;\n", "1:2", "no '}' to match this '{'");
    expect_error("@layout nothere\n", "1:9", "no page file called 'nothere'");
    expect_error("@else {\n}\n", "1:1", "else without a matching @if");
    expect_error("@page \"/x\" FETCH\n", "1:12", "unknown method 'FETCH'");
    expect_error("@page \"x\"\n", "1:7", "a route pattern starts with '/'");
    expect_error("@page \"/x\"\n@params(int n)\n", "1:1", "only partials take parameters");
    expect_error("@for (;;) {\n@page \"/x\"\n}\n", "2:1", "@page can't be used inside a block");
    expect_error("@switch (x) {\n}\n", "1:1", "@switch isn't supported");
    expect_error("<p>@(\"unterminated)</p>\n", "1:6", "unterminated string");
    expect_error("@* never closed\n", "1:1", "unterminated @* comment *@");
    expect_error("@partial(\"x\")\n", "1:10", "first argument is the name of a .csp file");

    /* A file that uses itself as a layout without @render_body. */
    expect_error("@layout bad\n<p>x</p>\n", "1:9", "never calls @render_body()");
    /* A layout that uses itself as its layout would recurse forever. */
    expect_error("@layout bad\n<p>@render_body()</p>\n", "1:9", "leads back to 'bad'");

    /* Good input: #line directives point back at the .csp file. */
    char err[1024];
    CHECK(compile("<p>\n@(1 + 1)\n</p>\n", err, sizeof err) == 0);
    char path[128], line[256], want[160];
    snprintf(path, sizeof path, "%s/out.c", tmpdir);
    snprintf(want, sizeof want, "#line 2 \"%s/bad.csp\"", tmpdir);
    FILE *f = fopen(path, "r");
    bool found = false;
    while (f && fgets(line, sizeof line, f))
        found = found || strncmp(line, want, strlen(want)) == 0;
    if (f)
        fclose(f);
    CHECK(found);
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s path/to/ez_cspc\n", argv[0]);
        return 2;
    }
    cspc = argv[1];
    snprintf(tmpdir, sizeof tmpdir, "/tmp/ez-pages-XXXXXX");
    if (!mkdtemp(tmpdir)) {
        perror("mkdtemp");
        return 1;
    }

    ez_router_init(&app.router);
    if (test_pages_register(&app, NULL) != 0 || ez_use(&app, outer, NULL) != 0 ||
        ez_use(&app, inner, NULL) != 0 || ez_route(&app, EZ_GET, "/json", json_handler, NULL) != 0 ||
        ez_route(&app, EZ_GET, "/cookies", cookie_echo, NULL) != 0 ||
        ez_route(&app, EZ_GET, "/broken", json_handler, NULL) != 0) {
        fprintf(stderr, "setup failed\n");
        return 1;
    }

    test_layout_sections_and_items();
    test_control_flow_and_values();
    test_status_pages();
    test_forms_redirects_and_cookies();
    test_cookie_rules();
    test_view_and_items();
    test_cspc_errors();

    char cmd[128];
    snprintf(cmd, sizeof cmd, "rm -rf %s", tmpdir);
    if (system(cmd) != 0)
        fprintf(stderr, "couldn't remove %s\n", tmpdir);
    ez_app_free(&app);
    printf("%d checks, %d failed\n", checks, failures);
    return failures ? 1 : 0;
}
