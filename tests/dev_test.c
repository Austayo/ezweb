/* --dev against a real server (dev_app.c): the reload script in HTML pages (handlers and static
 * files) and not elsewhere, pages told to reload when a static file changes, and a restart when
 * the program is replaced, with the port open throughout. A file that isn't a program is
 * ignored.
 *
 * Usage: ez_dev_test path/to/ez_dev_app path/to/ez_dev_app2 */
#include "testlib.h"

#include <ez/crypto.h>
#include <sys/stat.h>

static const char *build1, *build2;
static char dir[64], app_path[128];
static client ws;       /* a page's live-reload socket */
static char boot[128]; /* the build it heard first */

static bool copy_file(const char *from, const char *to)
{
    int in = open(from, O_RDONLY | O_CLOEXEC);
    int out = open(to, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0755);
    bool ok = in >= 0 && out >= 0;
    char buf[65536];
    ssize_t n;
    while (ok && (n = read(in, buf, sizeof buf)) > 0)
        ok = write(out, buf, (size_t)n) == n;
    if (in >= 0)
        close(in);
    if (out >= 0)
        close(out);
    return ok;
}

/* What a build does: write the new program next to the old one, then rename it over. */
static bool install(const char *from)
{
    char tmp[160];
    snprintf(tmp, sizeof tmp, "%s.new", app_path);
    return copy_file(from, tmp) && rename(tmp, app_path) == 0;
}

static void put_file(const char *rel, const char *text)
{
    char path[256];
    snprintf(path, sizeof path, "%s/%s", dir, rel);
    FILE *f = fopen(path, "w");
    if (f) {
        fputs(text, f);
        fclose(f);
    }
}

static bool log_has(const char *text)
{
    FILE *f = fopen("dev-server.log", "r");
    if (!f)
        return false;
    char line[1024];
    bool found = false;
    while (!found && fgets(line, sizeof line, f))
        found = strstr(line, text) != NULL;
    fclose(f);
    return found;
}

/* ---- Just enough WebSocket client ---- */

static bool ws_open(client *c)
{
    resp r;
    bool ok = client_open(c) &&
              client_send(c, "GET /_ez/dev HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n"
                             "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                             "Sec-WebSocket-Version: 13\r\n\r\n") &&
              client_read(c, &r, false) && r.status == 101;
    resp_free(&r);
    return ok;
}

/* One frame: its first byte, or -1. Text goes into out. */
static int ws_read(client *c, char *out, size_t n)
{
    out[0] = '\0';
    for (;;) {
        if (c->len >= 2 && (size_t)(c->buf[1] & 0x7F) < 126 && c->len >= 2u + (size_t)(c->buf[1] & 0x7F)) {
            size_t len = (size_t)(c->buf[1] & 0x7F);
            int first = (unsigned char)c->buf[0];
            snprintf(out, n, "%.*s", (int)len, c->buf + 2);
            memmove(c->buf, c->buf + 2 + len, c->len - 2 - len);
            c->len -= 2 + len;
            return first;
        }
        if (client_fill(c) <= 0)
            return -1;
    }
}

/* ---- Tests ---- */

static bool start(void)
{
    port = pick_port();
    char port_s[16];
    snprintf(port_s, sizeof port_s, "%u", port);
    setenv("DEV_DIR", dir, 1);
    char *const args[] = { app_path, (char *)"--dev", (char *)"--port", port_s, (char *)"--workers", (char *)"2",
                           (char *)"--quiet", NULL };
    return start_server_args(args, "dev-server.log");
}

static bool says(const char *path, const char *want)
{
    resp r;
    bool ok = get(path, &r) && r.status == 200 && r.body && strcmp(r.body, want) == 0;
    resp_free(&r);
    return ok;
}

static void test_script(void)
{
    resp r;
    CHECK(get("/page", &r) && r.status == 200);
    const char *script = r.body ? strstr(r.body, "<script>") : NULL;
    const char *end = r.body ? strstr(r.body, "</BODY>") : NULL;
    CHECK(script && end && script < end && body_has(&r, "/_ez/dev") && body_has(&r, "<h1>Hello</h1>"));
    resp_free(&r);

    CHECK(get("/plain", &r) && r.status == 200 && !body_has(&r, "<script"));
    resp_free(&r);

    /* Static HTML is read in so the script can go in; other static files are left alone. */
    CHECK(get("/files/", &r) && r.status == 200 && body_has(&r, "static page") && body_has(&r, "/_ez/dev"));
    resp_free(&r);
    CHECK(get("/files/style.css", &r) && r.status == 200 && !body_has(&r, "<script"));
    resp_free(&r);
}

/* A strict Content-Security-Policy gets the script's hash, and 'self' for its socket, and nothing
 * else changes. */
static bool policy_is(const char *query, const char *want)
{
    char path[64], hash[64], expect[512];
    snprintf(path, sizeof path, "/csp?p=%s", query);
    resp r;
    bool ok = get(path, &r) && r.status == 200 && body_has(&r, "<p>strict</p>");
    const char *s = ok ? strstr(r.body, "<script>") : NULL;
    const char *e = s ? strstr(s, "</script>") : NULL;
    if (!s || !e) {
        resp_free(&r);
        return false;
    }
    s += strlen("<script>");
    uint8_t h[EZ_SHA256_LEN];
    ez_sha256(s, (size_t)(e - s), h);
    char b64[EZ_BASE64_LEN(EZ_SHA256_LEN)];
    ez_base64_encode(h, sizeof h, b64, false);
    snprintf(hash, sizeof hash, "'sha256-%s'", b64);

    /* "#" in want stands for the hash. */
    size_t n = 0;
    for (const char *p = want; *p && n + 64 < sizeof expect; p++)
        n += (size_t)(*p == '#' ? snprintf(expect + n, sizeof expect - n, "%s", hash)
                                : snprintf(expect + n, sizeof expect - n, "%c", *p));
    const char *got = hdr(&r, "Content-Security-Policy");
    ok = got && strcmp(got, expect) == 0;
    if (!ok)
        fprintf(stderr, "  policy %s: got \"%s\", wanted \"%s\"\n", query, got ? got : "(none)", expect);
    snprintf(expect, sizeof expect, "script-src %s", hash); /* the report-only policy, every time */
    got = hdr(&r, "Content-Security-Policy-Report-Only");
    ok = ok && got && strcmp(got, expect) == 0;
    resp_free(&r);
    return ok;
}

static void test_csp(void)
{
    CHECK(policy_is("0", "default-src 'self'; script-src #; connect-src 'self'"));
    CHECK(policy_is("1", "default-src 'none'; img-src 'self'; script-src #; connect-src 'self'"));
    CHECK(policy_is("2", "script-src 'self' 'unsafe-inline'")); /* inline scripts run already */
    CHECK(policy_is("3", "Script-Src-Elem 'nonce-abc' 'unsafe-inline' #; CONNECT-SRC https://api.example *"));
    CHECK(policy_is("4", "img-src *"));
}

static void test_reload_on_static_change(void)
{
    put_file("static/style.css", "body { color: red }\n");
    char msg[128];
    int f = ws_read(&ws, msg, sizeof msg);
    CHECK(f == 0x81 && strcmp(msg, "reload") == 0);
    if (f != 0x81)
        fprintf(stderr, "  wanted \"reload\", got frame %d \"%s\"\n", f, msg);
}

static void test_restart_on_rebuild(void)
{
    CHECK(install(build2));
    /* The page's socket is closed as the old workers stop (1001, going away); answer the way a
     * browser does, so they needn't wait for it. */
    char msg[128];
    int f;
    while ((f = ws_read(&ws, msg, sizeof msg)) >= 0 && f != 0x88) {
    }
    CHECK(f == 0x88);
    static const unsigned char close_1001[] = { 0x88, 0x82, 0, 0, 0, 0, 0x03, 0xE9 }; /* zero mask */
    CHECK(send_all(ws.fd, close_1001, sizeof close_1001));
    client_close(&ws);

    /* Ask continuously while it restarts: every request must be answered. */
    int answered = 0, failed = 0;
    bool new_build = false;
    uint64_t t0 = now_ms();
    while (now_ms() - t0 < 4000 && !new_build) {
        resp r;
        if (get("/version", &r) && r.status == 200) {
            answered++;
            new_build = strcmp(r.body, "2\n") == 0;
        } else {
            failed++;
        }
        resp_free(&r);
        sleep_ms(20);
    }
    printf("     (%d requests answered during the restart, %d failed, new build after %llu ms)\n", answered,
           failed, (unsigned long long)(now_ms() - t0));
    CHECK(new_build && failed == 0);
    CHECK(kill(server_pid, 0) == 0); /* the same master process, running the new program */
    CHECK(log_has("restarting with the new build") && log_has("(kept across the restart)"));

    /* When the page reconnects it hears a different build, and reloads. */
    CHECK(ws_open(&ws) && ws_read(&ws, msg, sizeof msg) == 0x81 && msg[0] && strcmp(msg, boot) != 0);
}

static void test_ignores_non_programs(void)
{
    char tmp[160];
    snprintf(tmp, sizeof tmp, "%s.new", app_path);
    FILE *f = fopen(tmp, "w");
    if (f) {
        fputs("#!/bin/sh\necho not this\n", f);
        fclose(f);
    }
    chmod(tmp, 0755);
    CHECK(rename(tmp, app_path) == 0);
    sleep_ms(800);
    CHECK(says("/version", "2\n"));
    CHECK(log_has("isn't a complete program; not restarting"));
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: %s path/to/ez_dev_app path/to/ez_dev_app2\n", argv[0]);
        return 2;
    }
    build1 = argv[1];
    build2 = argv[2];
    snprintf(dir, sizeof dir, "/tmp/ez-dev-XXXXXX");
    if (!mkdtemp(dir)) {
        perror("mkdtemp");
        return 1;
    }
    char sub[128];
    snprintf(sub, sizeof sub, "%s/static", dir);
    mkdir(sub, 0755);
    put_file("static/index.html", "<html><body>static page</body></html>\n");
    put_file("static/style.css", "body { color: black }\n");
    snprintf(app_path, sizeof app_path, "%s/app", dir);
    if (!copy_file(build1, app_path)) {
        perror("copying the app");
        return 1;
    }

    CHECK(start());
    CHECK(log_has("listening on 127.0.0.1")); /* --dev keeps to this machine unless told otherwise */
    CHECK(says("/version", "1\n"));
    RUN(test_script);
    RUN(test_csp);
    CHECK(ws_open(&ws) && ws_read(&ws, boot, sizeof boot) == 0x81 && boot[0]);
    RUN(test_reload_on_static_change);
    RUN(test_restart_on_rebuild);
    client_close(&ws);
    RUN(test_ignores_non_programs);
    CHECK(stop_server(5000) == 0);

    char cmd[128];
    snprintf(cmd, sizeof cmd, "rm -rf '%s'", dir);
    if (system(cmd) != 0)
        fprintf(stderr, "couldn't remove %s\n", dir);
    printf("%d checks, %d failed\n", checks, failures);
    return failures ? 1 : 0;
}
