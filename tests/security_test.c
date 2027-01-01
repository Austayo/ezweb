/* Sessions across workers, signing in and roles, CSRF, rate limits and client addresses, against
 * a real server (security_app.c).
 *
 * Usage: ez_security_test path/to/ez_security_app */
#include "testlib.h"

static const char *app_exe;

static bool start(const char *workers, bool trust_proxy)
{
    port = pick_port();
    char port_s[16];
    snprintf(port_s, sizeof port_s, "%u", port);
    char *args[12] = { (char *)app_exe, (char *)"--bind", (char *)"127.0.0.1", (char *)"--port", port_s,
                       (char *)"--workers", (char *)workers, (char *)"--quiet", NULL };
    if (trust_proxy)
        args[8] = (char *)"--trust-proxy";
    return start_server_args(args, "security-server.log");
}

/* Sends method path with optional cookies, extra header lines (each ending in \r\n) and a form body. */
static bool send_req(const char *method, const char *path, const char *cookies, const char *extra,
                     const char *body, resp *r)
{
    char req[8192];
    int n = snprintf(req, sizeof req, "%s %s HTTP/1.1\r\nHost: localhost\r\n", method, path);
    if (cookies && *cookies)
        n += snprintf(req + n, sizeof req - (size_t)n, "Cookie: %s\r\n", cookies);
    if (extra)
        n += snprintf(req + n, sizeof req - (size_t)n, "%s", extra);
    if (body)
        n += snprintf(req + n, sizeof req - (size_t)n,
                      "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: %zu\r\n", strlen(body));
    snprintf(req + n, sizeof req - (size_t)n, "\r\n%s", body ? body : "");
    return fetch(req, r);
}

/* The value a Set-Cookie header gives name ("" when it deletes it), or NULL. Valid until the next
 * call. */
static const char *set_cookie(const resp *r, const char *name)
{
    static char val[256];
    char want[96];
    snprintf(want, sizeof want, "\r\nSet-Cookie: %s=", name);
    const char *p = r->head ? strstr(r->head, want) : NULL;
    if (!p)
        return NULL;
    p += strlen(want);
    size_t n = strcspn(p, ";\r");
    if (n >= sizeof val)
        n = sizeof val - 1;
    memcpy(val, p, n);
    val[n] = '\0';
    return val;
}

/* The body's first line, without the newline. Valid until the next call. */
static const char *line(const resp *r)
{
    static char val[512];
    size_t n = r->body ? strcspn(r->body, "\n") : 0;
    if (n >= sizeof val)
        n = sizeof val - 1;
    memcpy(val, r->body ? r->body : "", n);
    val[n] = '\0';
    return val;
}

/* A browser's cookie jar, just big enough for two cookies. */
typedef struct jar {
    char session[64], csrf[64];
    char header[160];
} jar;

static void jar_take(jar *j, const resp *r)
{
    const char *v = set_cookie(r, "ez_session");
    if (v)
        snprintf(j->session, sizeof j->session, "%s", v);
    v = set_cookie(r, "ez_csrf");
    if (v)
        snprintf(j->csrf, sizeof j->csrf, "%s", v);
}

static const char *jar_cookies(jar *j)
{
    j->header[0] = '\0';
    if (j->session[0])
        snprintf(j->header, sizeof j->header, "ez_session=%s", j->session);
    if (j->csrf[0])
        snprintf(j->header + strlen(j->header), sizeof j->header - strlen(j->header), "%sez_csrf=%s",
                 j->session[0] ? "; " : "", j->csrf);
    return j->header;
}

/* A request as that browser: sends its cookies and keeps the ones it gets back. */
static bool browse(jar *j, const char *method, const char *path, const char *extra, const char *body, resp *r)
{
    bool ok = send_req(method, path, jar_cookies(j), extra, body, r);
    jar_take(j, r);
    return ok;
}

static const char *body_line(jar *j, const char *path)
{
    resp r;
    browse(j, "GET", path, NULL, NULL, &r);
    const char *l = line(&r);
    resp_free(&r);
    return l;
}

static bool fresh_token(jar *j, char *out, size_t n)
{
    resp r;
    bool ok = browse(j, "GET", "/token", NULL, NULL, &r) && r.status == 200;
    snprintf(out, n, "%s", line(&r));
    resp_free(&r);
    return ok && strlen(out) == 43;
}

static void test_sessions(void)
{
    jar j = { 0 };
    resp r;
    CHECK(strcmp(body_line(&j, "/get?k=colour"), "(none)") == 0);
    CHECK(j.session[0] == '\0'); /* reading starts no session */

    CHECK(browse(&j, "GET", "/set?k=colour&v=teal", NULL, NULL, &r) && strcmp(line(&r), "ok") == 0);
    const char *c = set_cookie(&r, "ez_session");
    CHECK(c && strlen(c) == 43);
    CHECK(r.head && strstr(r.head, "HttpOnly") && strstr(r.head, "SameSite=Lax"));
    resp_free(&r);

    int seen = 0;
    for (int i = 0; i < 8; i++)
        seen += strcmp(body_line(&j, "/get?k=colour"), "teal") == 0;
    CHECK(seen == 8);

    CHECK(strcmp(body_line(&j, "/set?k=size&v=9"), "ok") == 0);
    CHECK(strcmp(body_line(&j, "/set?k=colour&v=red"), "ok") == 0); /* replaces */
    CHECK(strcmp(body_line(&j, "/get?k=colour"), "red") == 0);
    CHECK(strcmp(body_line(&j, "/get?k=size"), "9") == 0);
    CHECK(strcmp(body_line(&j, "/remove?k=size"), "removed") == 0);
    CHECK(strcmp(body_line(&j, "/get?k=size"), "(none)") == 0);
    CHECK(strcmp(body_line(&j, "/big"), "too big") == 0); /* over data_size */
    CHECK(strcmp(body_line(&j, "/get?k=colour"), "red") == 0); /* and nothing lost */

    /* A made-up or mangled id finds nothing and starts nothing. */
    jar fake = { 0 };
    strcpy(fake.session, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    CHECK(strcmp(body_line(&fake, "/get?k=colour"), "(none)") == 0);
    strcpy(fake.session, "not-a-token");
    CHECK(strcmp(body_line(&fake, "/get?k=colour"), "(none)") == 0);

    /* Renewing changes the id and keeps the values; the old id stops working. */
    jar old = j;
    CHECK(strcmp(body_line(&j, "/renew"), "renewed") == 0);
    CHECK(strcmp(j.session, old.session) != 0);
    CHECK(strcmp(body_line(&j, "/get?k=colour"), "red") == 0);
    CHECK(strcmp(body_line(&old, "/get?k=colour"), "(none)") == 0);

    /* Ending it deletes it and the cookie. */
    jar ended = j;
    CHECK(browse(&j, "GET", "/end", NULL, NULL, &r) && r.status == 200);
    CHECK(set_cookie(&r, "ez_session") && strcmp(set_cookie(&r, "ez_session"), "") == 0 &&
          strstr(r.head, "Max-Age=0"));
    resp_free(&r);
    CHECK(strcmp(body_line(&ended, "/get?k=colour"), "(none)") == 0);
    CHECK(strcmp(body_line(&ended, "/remove?k=colour"), "no session") == 0);
}

/* Sends GET path on a connection of its own and leaves it open; finish_pid() reads the answer. */
static bool begin_get(client *c, const char *path)
{
    char req[512];
    snprintf(req, sizeof req, "GET %s HTTP/1.1\r\nHost: localhost\r\n\r\n", path);
    return client_open(c) && client_send(c, req);
}

static int finish_pid(client *c)
{
    resp r;
    int pid = client_read(c, &r, false) && r.status == 200 ? atoi(r.body) : -1;
    resp_free(&r);
    client_close(c);
    return pid;
}

static void test_across_workers(void)
{
    /* Block three of the four workers, so the fourth has to write the session. Then block that one
     * as well and free the first, so the first has to read it. */
    jar j = { 0 };
    client hold[4];
    CHECK(begin_get(&hold[0], "/hold?ms=700"));
    sleep_ms(60);
    CHECK(begin_get(&hold[1], "/hold?ms=1500"));
    sleep_ms(60);
    CHECK(begin_get(&hold[2], "/hold?ms=1500"));
    sleep_ms(60);
    resp r;
    CHECK(browse(&j, "GET", "/set-pid?k=w&v=shared", NULL, NULL, &r) && r.status == 200);
    int writer = r.body ? atoi(r.body) : 0;
    resp_free(&r);
    CHECK(begin_get(&hold[3], "/hold?ms=1500")); /* only the writer is free to take it */
    sleep_ms(60);
    int first = finish_pid(&hold[0]);
    CHECK(browse(&j, "GET", "/get-pid?k=w", NULL, NULL, &r) && r.status == 200 && body_has(&r, " shared\n"));
    int reader = r.body ? atoi(r.body) : 0;
    resp_free(&r);
    CHECK(reader == first && reader != writer && writer > 0);
    int others[3] = { finish_pid(&hold[1]), finish_pid(&hold[2]), finish_pid(&hold[3]) };
    CHECK(others[2] == writer);
    CHECK(others[0] != others[1] && others[0] != writer && others[1] != writer && others[0] != first &&
          others[1] != first);

    /* Sessions live in the master's shared memory, so they outlive a worker that dies. */
    CHECK(kill(writer, SIGKILL) == 0);
    sleep_ms(200);
    int seen = 0;
    for (int i = 0; i < 6; i++)
        seen += strcmp(body_line(&j, "/get?k=w"), "shared") == 0;
    CHECK(seen == 6);
}

static void test_sign_in(void)
{
    jar j = { 0 };
    resp r;
    char token[64], body[256];

    /* Protected pages: GET goes to the sign-in page, other methods and pages without one get 401. */
    CHECK(browse(&j, "GET", "/admin/x?tab=2", NULL, NULL, &r) && r.status == 303);
    CHECK(hdr_is(&r, "Location", "/sign-in?next=/admin/x%3Ftab%3D2"));
    resp_free(&r);
    CHECK(browse(&j, "GET", "/%61dmin/x", NULL, NULL, &r) && r.status == 303); /* decoded, as routing does */
    resp_free(&r);
    CHECK(browse(&j, "GET", "/administrator", NULL, NULL, &r) && r.status == 200); /* not under /admin */
    resp_free(&r);
    CHECK(browse(&j, "GET", "/members", NULL, NULL, &r) && r.status == 401);
    resp_free(&r);

    /* The sign-in page, which reads next back safely. */
    CHECK(browse(&j, "GET", "/sign-in?next=/admin/x%3Ftab%3D2", NULL, NULL, &r) && r.status == 200);
    CHECK(body_has(&r, "name=\"_csrf\" value=\"") && body_has(&r, "next=/admin/x?tab=2"));
    resp_free(&r);
    const char *bad[] = { "//evil.example", "https://evil.example", "/%5Cevil.example", "evil", "/a%0Ab" };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        char path[128];
        snprintf(path, sizeof path, "/sign-in?next=%s", bad[i]);
        CHECK(browse(&j, "GET", path, NULL, NULL, &r) && body_has(&r, "\nnext=/\n"));
        resp_free(&r);
    }

    /* An anonymous session first, to check that signing in renews it. */
    CHECK(strcmp(body_line(&j, "/set?k=cart&v=3"), "ok") == 0);
    char before[64];
    snprintf(before, sizeof before, "%s", j.session);

    CHECK(fresh_token(&j, token, sizeof token));
    snprintf(body, sizeof body, "user=alice&roles=staff&next=%%2Fmembers&_csrf=%s", token);
    CHECK(browse(&j, "POST", "/sign-in", NULL, body, &r) && r.status == 303);
    CHECK(hdr_is(&r, "Location", "/members"));
    resp_free(&r);
    CHECK(strcmp(j.session, before) != 0);
    CHECK(strcmp(body_line(&j, "/whoami"), "alice admin=no staff=yes") == 0);
    CHECK(strcmp(body_line(&j, "/get?k=cart"), "3") == 0); /* values carried over */
    CHECK(strcmp(body_line(&j, "/members"), "members") == 0);
    CHECK(browse(&j, "GET", "/admin/x", NULL, NULL, &r) && r.status == 403); /* no admin role */
    resp_free(&r);
    jar planted = j;
    snprintf(planted.session, sizeof planted.session, "%s", before);
    CHECK(strcmp(body_line(&planted, "/whoami"), "(nobody) admin=no staff=no") == 0);

    /* A token from before signing in no longer works: tokens follow the session. */
    snprintf(body, sizeof body, "_csrf=%s", token);
    CHECK(browse(&j, "POST", "/form", NULL, body, &r) && r.status == 403);
    resp_free(&r);

    /* Someone with the role. */
    jar b = { 0 };
    CHECK(fresh_token(&b, token, sizeof token));
    snprintf(body, sizeof body, "user=bob&roles=staff,admin&_csrf=%s", token);
    CHECK(browse(&b, "POST", "/sign-in", NULL, body, &r) && r.status == 303 && hdr_is(&r, "Location", "/"));
    resp_free(&r);
    CHECK(strcmp(body_line(&b, "/admin/x"), "admin area") == 0);
    CHECK(strcmp(body_line(&b, "/whoami"), "bob admin=yes staff=yes") == 0);

    /* Signing out. */
    char out_session[64];
    snprintf(out_session, sizeof out_session, "%s", b.session);
    CHECK(fresh_token(&b, token, sizeof token));
    snprintf(body, sizeof body, "_csrf=%s", token);
    CHECK(browse(&b, "POST", "/sign-out", NULL, body, &r) && r.status == 200);
    resp_free(&r);
    jar stale = b;
    snprintf(stale.session, sizeof stale.session, "%s", out_session);
    CHECK(strcmp(body_line(&stale, "/whoami"), "(nobody) admin=no staff=no") == 0);
    CHECK(browse(&stale, "GET", "/admin/x", NULL, NULL, &r) && r.status == 303);
    resp_free(&r);
}

static void test_csrf(void)
{
    jar j = { 0 };
    resp r;
    char token[64], body[160], extra[256];
    /* No token, no cookie. */
    CHECK(browse(&j, "GET", "/whoami", NULL, NULL, &r) && r.status == 200 && !set_cookie(&r, "ez_csrf"));
    resp_free(&r);
    CHECK(fresh_token(&j, token, sizeof token));
    CHECK(strlen(j.csrf) == 43);

    snprintf(body, sizeof body, "_csrf=%s", token);
    CHECK(browse(&j, "POST", "/form", NULL, body, &r) && r.status == 200 && strcmp(line(&r), "posted") == 0);
    resp_free(&r);
    /* Tokens are different each time, and all good. */
    char token2[64];
    CHECK(fresh_token(&j, token2, sizeof token2) && strcmp(token, token2) != 0);
    snprintf(extra, sizeof extra, "X-CSRF-Token: %s\r\n", token2);
    CHECK(browse(&j, "POST", "/form", extra, "a=1", &r) && r.status == 200);
    resp_free(&r);

    /* Refusals. */
    CHECK(browse(&j, "POST", "/form", NULL, "a=1", &r) && r.status == 403); /* no token */
    resp_free(&r);
    char wrong[64];
    snprintf(wrong, sizeof wrong, "%s", token);
    wrong[40] = wrong[40] == 'A' ? 'B' : 'A';
    snprintf(body, sizeof body, "_csrf=%s", wrong);
    CHECK(browse(&j, "POST", "/form", NULL, body, &r) && r.status == 403);
    resp_free(&r);
    snprintf(body, sizeof body, "_csrf=%s", token);
    CHECK(send_req("POST", "/form", NULL, NULL, body, &r) && r.status == 403); /* no cookie */
    resp_free(&r);
    jar other = { 0 };
    CHECK(fresh_token(&other, token2, sizeof token2));
    CHECK(browse(&other, "POST", "/form", NULL, body, &r) && r.status == 403); /* someone else's token */
    resp_free(&r);
    CHECK(browse(&j, "POST", "/form", "Origin: http://evil.example\r\n", body, &r) && r.status == 403);
    resp_free(&r);
    CHECK(browse(&j, "POST", "/form", "Origin: null\r\n", body, &r) && r.status == 403);
    resp_free(&r);
    CHECK(browse(&j, "POST", "/form", "Sec-Fetch-Site: cross-site\r\n", body, &r) && r.status == 403);
    resp_free(&r);
    CHECK(browse(&j, "POST", "/form", "Origin: http://localhost\r\nSec-Fetch-Site: same-origin\r\n", body, &r) &&
          r.status == 200);
    resp_free(&r);
    /* X-Forwarded-Host counts only with --trust-proxy (see test_proxy). */
    CHECK(browse(&j, "POST", "/form", "Origin: https://shop.example\r\nX-Forwarded-Host: shop.example\r\n", body,
                 &r) && r.status == 403);
    resp_free(&r);

    /* Skipped paths, and safe methods, need nothing. */
    CHECK(send_req("POST", "/hooks/x", NULL, NULL, "a=1", &r) && r.status == 200);
    resp_free(&r);
    CHECK(send_req("GET", "/get?k=x", NULL, NULL, NULL, &r) && r.status == 200);
    resp_free(&r);
}

static void test_rate_limits(void)
{
    resp r;
    for (int i = 0; i < 3; i++)
        CHECK(get_status("/limited") == 200);
    CHECK(get("/limited", &r) && r.status == 429 && hdr_is(&r, "Retry-After", "1"));
    resp_free(&r);
    sleep_ms(1100);
    CHECK(get_status("/limited") == 200);
    CHECK(get_status("/limited") == 429);

    for (int i = 0; i < 3; i++)
        CHECK(get_status("/key-limited?u=alice") == 200);
    CHECK(get_status("/key-limited?u=alice") == 429);
    CHECK(get_status("/key-limited?u=bob") == 200);

    CHECK(get_status("/mw/x") == 200);
    CHECK(get_status("/mw/x") == 200);
    CHECK(get("/mw/x", &r) && r.status == 429 && hdr_is(&r, "Retry-After", "2"));
    resp_free(&r);
    CHECK(get_status("/get?k=x") == 200); /* other paths aren't limited */
}

static void test_client_ip(void)
{
    resp r;
    CHECK(get("/ip", &r) && strcmp(line(&r), "127.0.0.1") == 0);
    resp_free(&r);
    /* Without --trust-proxy the header is ignored. */
    CHECK(send_req("GET", "/ip", NULL, "X-Forwarded-For: 203.0.113.9\r\n", NULL, &r) &&
          strcmp(line(&r), "127.0.0.1") == 0);
    resp_free(&r);
}

static const char *ip_with(const char *xff)
{
    resp r;
    char extra[256];
    snprintf(extra, sizeof extra, "X-Forwarded-For: %s\r\n", xff);
    send_req("GET", "/ip", NULL, extra, NULL, &r);
    const char *l = line(&r);
    resp_free(&r);
    return l;
}

static int limited_as(const char *ip)
{
    resp r;
    char extra[256];
    snprintf(extra, sizeof extra, "X-Forwarded-For: %s\r\n", ip);
    send_req("GET", "/limited", NULL, extra, NULL, &r);
    int st = r.status;
    resp_free(&r);
    return st;
}

static void test_proxy(void)
{
    CHECK(strcmp(ip_with("203.0.113.9"), "203.0.113.9") == 0);
    CHECK(strcmp(ip_with("10.0.0.1, 198.51.100.7"), "198.51.100.7") == 0); /* the proxy's own entry */
    CHECK(strcmp(ip_with(" 2001:DB8::1 "), "2001:db8::1") == 0);
    CHECK(strcmp(ip_with("::ffff:192.0.2.1"), "192.0.2.1") == 0);
    CHECK(strcmp(ip_with("not-an-address"), "127.0.0.1") == 0);
    resp r;
    CHECK(get("/ip", &r) && strcmp(line(&r), "127.0.0.1") == 0);
    resp_free(&r);

    /* Clients are limited one by one; IPv6 ones by /64. */
    for (int i = 0; i < 3; i++)
        CHECK(limited_as("192.0.2.10") == 200);
    CHECK(limited_as("192.0.2.10") == 429);
    CHECK(limited_as("192.0.2.11") == 200);
    for (int i = 0; i < 3; i++)
        CHECK(limited_as(i % 2 ? "2001:db8:1:2::1" : "2001:db8:1:2:ffff::9") == 200);
    CHECK(limited_as("2001:db8:1:2::77") == 429);
    CHECK(limited_as("2001:db8:1:3::1") == 200);

    /* A proxy that rewrites Host: the original comes in X-Forwarded-Host. */
    jar j = { 0 };
    char token[64], body[160];
    CHECK(fresh_token(&j, token, sizeof token));
    snprintf(body, sizeof body, "_csrf=%s", token);
    CHECK(browse(&j, "POST", "/form", "Origin: https://shop.example\r\nX-Forwarded-Host: shop.example\r\n", body,
                 &r) && r.status == 200);
    resp_free(&r);
    CHECK(browse(&j, "POST", "/form", "Origin: https://evil.example\r\nX-Forwarded-Host: shop.example\r\n", body,
                 &r) && r.status == 403);
    resp_free(&r);
}

static void test_expiry_and_crowding(void)
{
    /* This server: sessions end after 1 idle second, and only 4 fit. */
    jar j = { 0 };
    CHECK(strcmp(body_line(&j, "/set?k=a&v=1"), "ok") == 0);
    sleep_ms(600);
    CHECK(strcmp(body_line(&j, "/get?k=a"), "1") == 0); /* using it keeps it alive */
    sleep_ms(600);
    CHECK(strcmp(body_line(&j, "/get?k=a"), "1") == 0);
    sleep_ms(1200);
    CHECK(strcmp(body_line(&j, "/get?k=a"), "(none)") == 0);

    jar many[5];
    memset(many, 0, sizeof many);
    for (int i = 0; i < 5; i++) {
        CHECK(strcmp(body_line(&many[i], "/set?k=n&v=x"), "ok") == 0);
        sleep_ms(5);
    }
    /* The fifth pushed out the least recently used: the first. */
    CHECK(strcmp(body_line(&many[0], "/get?k=n"), "(none)") == 0);
    for (int i = 1; i < 5; i++)
        CHECK(strcmp(body_line(&many[i], "/get?k=n"), "x") == 0);
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s path/to/ez_security_app\n", argv[0]);
        return 2;
    }
    app_exe = argv[1];
    signal(SIGPIPE, SIG_IGN);

    if (!start("4", false)) {
        fprintf(stderr, "the server didn't start; see security-server.log\n");
        return 1;
    }
    RUN(test_sessions);
    RUN(test_across_workers);
    RUN(test_sign_in);
    RUN(test_csrf);
    RUN(test_rate_limits);
    RUN(test_client_ip);
    CHECK(stop_server(5000) == 0);

    if (start("2", true)) {
        RUN(test_proxy);
        CHECK(stop_server(5000) == 0);
    } else {
        CHECK(!"the --trust-proxy server didn't start");
    }

    setenv("SEC_IDLE", "1", 1);
    setenv("SEC_MAX", "4", 1);
    if (start("2", false)) {
        RUN(test_expiry_and_crowding);
        CHECK(stop_server(5000) == 0);
    } else {
        CHECK(!"the small-table server didn't start");
    }

    printf("%d checks, %d failed\n", checks, failures);
    return failures ? 1 : 0;
}
