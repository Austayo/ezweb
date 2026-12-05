/* The sandbox against a real server (sandbox_app.c): system calls refused and allowed, files
 * inside and outside the allowed paths, static files, SQLite's folder, DNS, and --no-sandbox.
 *
 * Usage: ez_sandbox_test path/to/ez_sandbox_app */
#include "testlib.h"

#include <sys/stat.h>
#include <sys/syscall.h>

static const char *app_exe;
static char dir[64];
static int landlock; /* the kernel's Landlock ABI, 0 without */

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

static void make_dirs(void)
{
    static const char *const subs[] = { "ro", "rw", "denied", "static", "data" };
    for (size_t i = 0; i < sizeof subs / sizeof subs[0]; i++) {
        char path[256];
        snprintf(path, sizeof path, "%s/%s", dir, subs[i]);
        mkdir(path, 0755);
    }
    put_file("ro/file.txt", "readable\n");
    put_file("denied/secret.txt", "secret\n");
    put_file("static/hello.txt", "hello from static\n");
}

static bool start(bool sandbox, bool no_sandbox)
{
    port = pick_port();
    char port_s[16];
    snprintf(port_s, sizeof port_s, "%u", port);
    setenv("SB_DIR", dir, 1);
    setenv("SB_ON", sandbox ? "1" : "0", 1);
    char *args[16];
    int n = 0;
    args[n++] = (char *)app_exe;
    args[n++] = (char *)"--bind";
    args[n++] = (char *)"127.0.0.1";
    args[n++] = (char *)"--port";
    args[n++] = port_s;
    args[n++] = (char *)"--workers";
    args[n++] = (char *)"2";
    args[n++] = (char *)"--quiet";
    if (no_sandbox)
        args[n++] = (char *)"--no-sandbox";
    args[n] = NULL;
    return start_server_args(args, "sandbox-server.log");
}

/* GET path; true when the body is want followed by a newline. */
static bool says(const char *path, const char *want)
{
    resp r;
    bool ok = get(path, &r) && r.status == 200 && r.body && strncmp(r.body, want, strlen(want)) == 0 &&
              r.body[strlen(want)] == '\n';
    if (!ok)
        fprintf(stderr, "  %s: wanted \"%s\", got %d \"%s\"\n", path, want, r.status, r.body ? r.body : "");
    resp_free(&r);
    return ok;
}

static bool log_has(const char *text)
{
    FILE *f = fopen("sandbox-server.log", "r");
    if (!f)
        return false;
    char line[512];
    bool found = false;
    while (!found && fgets(line, sizeof line, f))
        found = strstr(line, text) != NULL;
    fclose(f);
    return found;
}

static void test_sandboxed(void)
{
    CHECK(start(true, false));
    CHECK(log_has(landlock ? "sandboxing workers: a seccomp filter and Landlock" : "this kernel has no Landlock"));

    /* System calls. */
    CHECK(says("/exec", "EPERM"));
    CHECK(says("/fork", "EPERM"));
    CHECK(says("/thread", "ok 42")); /* threads are still fine */
    CHECK(says("/ptrace", "EPERM"));
    CHECK(says("/unshare", "EPERM"));
    CHECK(says("/uring", "EPERM"));
    CHECK(says("/status", "seccomp=2 nnp=1 dumpable=0"));
    CHECK(says("/dns", "ok"));

    if (landlock) {
        /* Files: read-only, read-write, and everything else. */
        CHECK(says("/read?path=ro/file.txt", "ok"));
        CHECK(says("/read?path=denied/secret.txt", "EACCES"));
        CHECK(says("/read?path=/etc/hosts", "ok"));
        CHECK(says("/read?path=/proc/self/status", "ok"));
        CHECK(says("/write?path=rw/new.txt", "ok"));
        CHECK(says("/read?path=rw/new.txt", "ok"));
        CHECK(says("/mkdir?path=rw/sub", "ok"));
        CHECK(says("/write?path=rw/sub/deeper.txt", "ok"));
        CHECK(says("/write?path=ro/new.txt", "EACCES"));
        CHECK(says("/write?path=denied/x.txt", "EACCES"));
        CHECK(says("/write?path=top.txt", "EACCES"));
        CHECK(says("/mkdir?path=denied/sub", "EACCES"));
        CHECK(says("/write?path=/tmp/ezweb-sandbox-escape.txt", "EACCES"));
        CHECK(says("/write?path=/dev/null", "ok"));
        if (landlock >= 6)
            CHECK(says("/signal", "EPERM")); /* can't signal the master */
    } else {
        printf("     (no Landlock in this kernel: file checks skipped)\n");
    }

    /* Static files and SQLite's folder get through on their own. */
    resp r;
    CHECK(get("/files/hello.txt", &r) && r.status == 200 && body_has(&r, "hello from static"));
    resp_free(&r);
    CHECK(get("/db", &r) && r.status == 200 && (body_has(&r, "rows 1") || body_has(&r, "no sqlite")));
    resp_free(&r);

    int st = stop_server(5000);
    CHECK(st == 0);
}

static void test_no_sandbox_flag(void)
{
    CHECK(start(true, true));
    CHECK(log_has("--no-sandbox: workers run without their sandbox"));
    CHECK(says("/exec", "ENOENT"));
    CHECK(says("/fork", "ok"));
    CHECK(says("/ptrace", "ESRCH"));
    CHECK(says("/unshare", "ok"));
    CHECK(says("/status", "seccomp=0 nnp=0 dumpable=1"));
    CHECK(says("/read?path=denied/secret.txt", "ok"));
    CHECK(says("/signal", "ok"));
    int st = stop_server(5000);
    CHECK(st == 0);
}

static void test_not_asked_for(void)
{
    CHECK(start(false, false));
    CHECK(!log_has("sandbox"));
    CHECK(says("/exec", "ENOENT"));
    CHECK(says("/status", "seccomp=0 nnp=0 dumpable=1"));
    CHECK(says("/write?path=top.txt", "ok"));
    int st = stop_server(5000);
    CHECK(st == 0);
}

static void remove_tree(void)
{
    char cmd[128];
    snprintf(cmd, sizeof cmd, "rm -rf '%s'", dir);
    if (system(cmd) != 0)
        fprintf(stderr, "couldn't remove %s\n", dir);
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s path/to/ez_sandbox_app\n", argv[0]);
        return 2;
    }
    app_exe = argv[1];
    long abi = syscall(444, NULL, 0, 1u); /* landlock_create_ruleset(NULL, 0, VERSION) */
    landlock = abi > 0 ? (int)abi : 0;
    snprintf(dir, sizeof dir, "/tmp/ez-sandbox-XXXXXX");
    if (!mkdtemp(dir)) {
        perror("mkdtemp");
        return 1;
    }
    make_dirs();
    RUN(test_sandboxed);
    RUN(test_no_sandbox_flag);
    RUN(test_not_asked_for);
    remove_tree();
    printf("%d checks, %d failed\n", checks, failures);
    return failures ? 1 : 0;
}
