/* Dev mode (--dev).
 *
 * Restarting on a rebuild: the master watches the program's own file with inotify. When it has
 * changed and been quiet for 300 ms, and is a complete ELF file, the master stops its workers
 * and execs the new build in place, handing over the listening socket (EZ_LISTEN_FD), so the
 * port never closes: requests that arrive meanwhile wait in the backlog for the new workers.
 *
 * Reloading pages: HTML responses get a small script that keeps a WebSocket open to /_ez/dev.
 * The socket says which build is running when it opens; when the server comes back with a
 * different one the page reloads. A change under a static mount reloads pages straight away,
 * without a restart: the master publishes "reload" to every worker. */
#include "ez_internal.h"

#include "ez/crypto.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/inotify.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#define DEV_TOPIC        "_ez/dev"
#define RESTART_QUIET_MS 300
#define RELOAD_QUIET_MS  100
#define MAX_INJECT_FILE  (4u * 1024 * 1024)
#define MAX_DEPTH        16

static char boot_id[32];

/* Single quotes only, so it needs no escaping here. */
static const char reload_script[] =
    "<script>/* ezweb --dev: reloads the page after a rebuild or a static file change */"
    "(function(){var id=null;function go(){"
    "var s=new WebSocket((location.protocol==='https:'?'wss://':'ws://')+location.host+'/_ez/dev');"
    "s.onmessage=function(e){if(e.data==='reload'||(id!==null&&id!==e.data)){location.reload();return;}"
    "id=e.data;};s.onclose=function(){setTimeout(go,300);};}go();})();</script>\n";

/* ---- In the workers: the WebSocket and the script ---- */

static void dev_open(ez_ws *ws)
{
    ez_ws_subscribe(ws, DEV_TOPIC);
    ez_ws_send_text(ws, boot_id);
}

static void dev_message(ez_ws *ws, const char *data, size_t len, bool text)
{
    (void)ws;
    (void)data;
    (void)len;
    (void)text;
}

static const ez_ws_events dev_events = { .open = dev_open, .message = dev_message };

static int dev_route(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    return ez_ws_accept(req, res, &dev_events, NULL);
}

static bool is_html(const ez_res *res)
{
    for (size_t i = 0; i < res->nheaders; i++)
        if (ez_str_ieq_cstr(res->headers[i].name, "content-type"))
            return res->headers[i].value.len >= 9 && strncasecmp(res->headers[i].value.ptr, "text/html", 9) == 0;
    return false;
}

/* A static HTML file is sent straight from disk; read it in so the script can go in. */
static int file_into_body(ez_res *res)
{
    if (res->file_size < 0 || (unsigned long long)res->file_size > MAX_INJECT_FILE || res->body->len != 0)
        return -1;
    size_t want = (size_t)res->file_size;
    if (want && ez_buf_reserve(res->body, want) != 0)
        return -1;
    size_t got = 0;
    while (got < want) {
        ssize_t n = pread(res->file_fd, res->body->data + got, want - got, (off_t)got);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return -1;
        got += (size_t)n;
    }
    res->body->len = got;
    close(res->file_fd);
    res->file_fd = -1;
    return 0;
}

/* Puts the script before the last </body>, or at the end when there isn't one. False when the
 * body is too big to add to: the page just won't reload itself. */
static bool inject(ez_res *res)
{
    ez_buf *b = res->body;
    size_t sl = sizeof reload_script - 1, at = b->len;
    for (size_t i = b->len >= 6 ? b->len - 6 + 1 : 0; i-- > 0;) {
        if (strncasecmp(b->data + i, "</body", 6) == 0) {
            at = i;
            break;
        }
    }
    if (ez_buf_reserve(b, sl) != 0)
        return false;
    memmove(b->data + at + sl, b->data + at, b->len - at);
    memcpy(b->data + at, reload_script, sl);
    b->len += sl;
    return true;
}

/* ---- Letting the script past the page's Content-Security-Policy ----
 *
 * A strict policy (script-src 'none' or 'self') would block the inline script, and the page would
 * never reload. So in dev mode the policy gets the script's hash added where scripts are decided,
 * and 'self' where the socket's connection is, and nothing else changes: the page's own scripts
 * are judged exactly as before. */

#define MAX_DIRECTIVES 32

static char script_hash[64]; /* 'sha256-...' */

typedef struct directive {
    ez_str name, sources;
} directive;

static bool csp_space(char c)
{
    return c == ' ' || c == '\t';
}

static ez_str csp_trim(const char *p, size_t n)
{
    while (n && csp_space(*p)) {
        p++;
        n--;
    }
    while (n && csp_space(p[n - 1]))
        n--;
    return (ez_str){ p, n };
}

/* The policy's directives, or -1 when there are too many to rewrite safely. */
static int csp_split(ez_str v, directive *d)
{
    int nd = 0;
    for (size_t i = 0; i <= v.len;) {
        size_t j = i;
        while (j < v.len && v.ptr[j] != ';')
            j++;
        ez_str part = csp_trim(v.ptr + i, j - i);
        if (part.len) {
            if (nd == MAX_DIRECTIVES)
                return -1;
            size_t k = 0;
            while (k < part.len && !csp_space(part.ptr[k]))
                k++;
            d[nd].name = (ez_str){ part.ptr, k };
            d[nd].sources = csp_trim(part.ptr + k, part.len - k);
            nd++;
        }
        i = j + 1;
    }
    return nd;
}

static int csp_find(const directive *d, int nd, const char *name)
{
    for (int i = 0; i < nd; i++)
        if (ez_str_ieq_cstr(d[i].name, name))
            return i;
    return -1;
}

/* Whether the source list has a source equal to s, or (prefix) starting with it. */
static bool csp_has(ez_str list, const char *s, bool prefix)
{
    size_t sl = strlen(s);
    for (size_t i = 0; i < list.len;) {
        while (i < list.len && csp_space(list.ptr[i]))
            i++;
        size_t j = i;
        while (j < list.len && !csp_space(list.ptr[j]))
            j++;
        if ((prefix ? j - i >= sl : j - i == sl) && strncasecmp(list.ptr + i, s, sl) == 0)
            return true;
        i = j;
    }
    return false;
}

/* True when inline scripts already run: 'unsafe-inline' counts only without nonces or hashes. */
static bool csp_inline_ok(ez_str list)
{
    return csp_has(list, "'unsafe-inline'", false) && !csp_has(list, "'nonce-", true) &&
           !csp_has(list, "'sha", true) && !csp_has(list, "'strict-dynamic'", false);
}

static void csp_put(char *out, size_t *n, const char *p, size_t len)
{
    memcpy(out + *n, p, len);
    *n += len;
}

/* Writes "name sources", or "name sources extra" without 'none', which can't sit beside other
 * sources. */
static void csp_put_directive(char *out, size_t *n, ez_str name, ez_str list, const char *extra)
{
    csp_put(out, n, name.ptr, name.len);
    for (size_t i = 0; i < list.len;) {
        while (i < list.len && csp_space(list.ptr[i]))
            i++;
        size_t j = i;
        while (j < list.len && !csp_space(list.ptr[j]))
            j++;
        if (j > i && !(extra && j - i == 6 && strncasecmp(list.ptr + i, "'none'", 6) == 0)) {
            csp_put(out, n, " ", 1);
            csp_put(out, n, list.ptr + i, j - i);
        }
        i = j;
    }
    if (extra) {
        csp_put(out, n, " ", 1);
        csp_put(out, n, extra, strlen(extra));
    }
}

/* The policy with the reload script allowed, or v itself when it already is. */
static ez_str csp_allow(ez_arena *a, ez_str v)
{
    directive d[MAX_DIRECTIVES];
    int nd = csp_split(v, d);
    if (nd <= 0)
        return v;
    int def = csp_find(d, nd, "default-src");
    int script = csp_find(d, nd, "script-src-elem"); /* decides <script> elements when present */
    if (script < 0)
        script = csp_find(d, nd, "script-src");
    int conn = csp_find(d, nd, "connect-src");
    int script_from = script >= 0 ? script : def, conn_from = conn >= 0 ? conn : def;
    bool fix_script = script_from >= 0 && !csp_inline_ok(d[script_from].sources);
    bool fix_conn = conn_from >= 0 && !csp_has(d[conn_from].sources, "'self'", false) &&
                    !csp_has(d[conn_from].sources, "*", false);
    if (!fix_script && !fix_conn)
        return v;

    /* Rewritten directives take at most v.len + 1 plus "; " between them; the two that may be
     * added copy default-src (under v.len each) plus a name, the hash and 'self'. */
    char *out = ez_arena_alloc(a, 3 * v.len + 2 * MAX_DIRECTIVES + 256);
    if (!out)
        return v;
    size_t n = 0;
    for (int i = 0; i < nd; i++) {
        if (n)
            csp_put(out, &n, "; ", 2);
        if (i == script && fix_script)
            csp_put_directive(out, &n, d[i].name, d[i].sources, script_hash);
        else if (i == conn && fix_conn)
            csp_put_directive(out, &n, d[i].name, d[i].sources, "'self'");
        else
            csp_put_directive(out, &n, d[i].name, d[i].sources, NULL);
    }
    if (script < 0 && fix_script) {
        csp_put(out, &n, "; ", 2);
        csp_put_directive(out, &n, EZ_LIT("script-src"), d[def].sources, script_hash);
    }
    if (conn < 0 && fix_conn) {
        csp_put(out, &n, "; ", 2);
        csp_put_directive(out, &n, EZ_LIT("connect-src"), d[def].sources, "'self'");
    }
    return (ez_str){ out, n };
}

static void allow_script(ez_res *res)
{
    for (size_t i = 0; i < res->nheaders; i++)
        if (ez_str_ieq_cstr(res->headers[i].name, "content-security-policy") ||
            ez_str_ieq_cstr(res->headers[i].name, "content-security-policy-report-only"))
            res->headers[i].value = csp_allow(res->arena, res->headers[i].value);
}

static void hash_script(void)
{
    const char *start = reload_script + strlen("<script>");
    const char *end = strstr(start, "</script>");
    uint8_t h[EZ_SHA256_LEN];
    ez_sha256(start, (size_t)(end - start), h);
    char b64[EZ_BASE64_LEN(EZ_SHA256_LEN)];
    ez_base64_encode(h, sizeof h, b64, false);
    snprintf(script_hash, sizeof script_hash, "'sha256-%s'", b64);
}

static int dev_middleware(ez_req *req, ez_res *res, ez_next *next, void *ctx)
{
    (void)ctx;
    int rc = ez_call_next(next);
    if (rc < 0 || res->failed || req->pipeline->deferred || res->stream || !ez_status_has_body(res->status) || !is_html(res))
        return rc;
    if (res->file_fd >= 0 && file_into_body(res) != 0)
        return rc;
    if (inject(res))
        allow_script(res);
    return rc;
}

int ez_dev_setup(ez_app *app)
{
    snprintf(boot_id, sizeof boot_id, "%llu-%d", (unsigned long long)ez_now_ms(), (int)getpid());
    hash_script();
    if (ez_route(app, EZ_GET, "/_ez/dev", dev_route, NULL) != 0 || app->nmiddleware >= EZ_MAX_MIDDLEWARE) {
        ez_log(EZ_LOG_ERROR, "--dev: can't add /_ez/dev (is it taken, or are there 16 middleware?)");
        return -1;
    }
    /* First, so it sees the page as the other middleware leave it. */
    memmove(&app->middleware[1], &app->middleware[0], app->nmiddleware * sizeof app->middleware[0]);
    app->middleware[0].fn = dev_middleware;
    app->middleware[0].ctx = NULL;
    app->nmiddleware++;
    return 0;
}

/* ---- In the master: watching for changes ---- */

static void forget_watches(ez_dev_watch *w)
{
    for (size_t i = 0; i < w->nwatches; i++)
        free(w->watches[i].path);
    free(w->watches);
    w->watches = NULL;
    w->nwatches = 0;
}

static void watch_dir(ez_dev_watch *w, const char *path, int depth)
{
    if (depth > MAX_DEPTH || w->nwatches >= EZ_DEV_MAX_WATCHES)
        return;
    int wd = inotify_add_watch(w->fd, path,
                               IN_CLOSE_WRITE | IN_MOVED_TO | IN_MOVED_FROM | IN_CREATE | IN_DELETE | IN_ONLYDIR);
    if (wd < 0) {
        ez_log(EZ_LOG_DEBUG, "--dev: can't watch %s: %s", path, strerror(errno));
        return;
    }
    if (!w->watches) {
        w->watches = calloc(EZ_DEV_MAX_WATCHES, sizeof *w->watches);
        if (!w->watches)
            return;
    }
    char *copy = strdup(path);
    if (!copy)
        return;
    w->watches[w->nwatches].wd = wd;
    w->watches[w->nwatches].path = copy;
    w->nwatches++;

    DIR *d = opendir(path);
    if (!d)
        return;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] == '.')
            continue; /* ., .., and hidden folders such as .git */
        char sub[PATH_MAX];
        if (snprintf(sub, sizeof sub, "%s/%s", path, e->d_name) >= (int)sizeof sub)
            continue;
        struct stat st;
        if (lstat(sub, &st) == 0 && S_ISDIR(st.st_mode))
            watch_dir(w, sub, depth + 1);
    }
    closedir(d);
}

static const char *watch_path(const ez_dev_watch *w, int wd)
{
    for (size_t i = 0; i < w->nwatches; i++)
        if (w->watches[i].wd == wd)
            return w->watches[i].path;
    return NULL;
}

int ez_dev_watch_start(ez_dev_watch *w, const ez_app *app)
{
    memset(w, 0, sizeof *w);
    w->exe_wd = -1;
    ssize_t n = readlink("/proc/self/exe", w->exe_path, sizeof w->exe_path - 1);
    if (n <= 0) {
        ez_log(EZ_LOG_ERROR, "--dev: can't find this program's file: %s", strerror(errno));
        return -1;
    }
    w->exe_path[n] = '\0';
    char *slash = strrchr(w->exe_path, '/');
    if (!slash) {
        ez_log(EZ_LOG_ERROR, "--dev: odd program path %s", w->exe_path);
        return -1;
    }
    w->fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (w->fd < 0) {
        ez_log(EZ_LOG_ERROR, "--dev: inotify: %s", strerror(errno));
        return -1;
    }
    /* The folder, not the file: builds replace the file (unlink and create, or rename over it). */
    *slash = '\0';
    w->exe_wd = inotify_add_watch(w->fd, w->exe_path[0] ? w->exe_path : "/",
                                  IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE | IN_ATTRIB | IN_ONLYDIR);
    *slash = '/';
    w->exe_name = slash + 1;
    if (w->exe_wd < 0) {
        ez_log(EZ_LOG_ERROR, "--dev: can't watch %s: %s", w->exe_path, strerror(errno));
        close(w->fd);
        return -1;
    }
    for (size_t i = 0; i < app->nmounts; i++) {
        char link[64], path[PATH_MAX];
        snprintf(link, sizeof link, "/proc/self/fd/%d", app->mounts[i]->dirfd);
        ssize_t pl = readlink(link, path, sizeof path - 1);
        if (pl <= 0)
            continue;
        path[pl] = '\0';
        watch_dir(w, path, 0);
    }
    ez_log(EZ_LOG_INFO, "--dev: restarting when %s is rebuilt%s", w->exe_path,
           w->nwatches ? "; reloading pages when static files change" : "");
    return 0;
}

void ez_dev_watch_stop(ez_dev_watch *w)
{
    if (w->fd > 0)
        close(w->fd);
    w->fd = -1;
    forget_watches(w);
}

/* Editors' scratch files: dotfiles (.x.swp), backups (x~) and vim's 4913 probe. */
static bool scratch_name(const char *name)
{
    size_t n = strlen(name);
    return name[0] == '.' || (n > 0 && name[n - 1] == '~') || strcmp(name, "4913") == 0;
}

static bool looks_runnable(const char *path)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    unsigned char m[4];
    bool elf = read(fd, m, sizeof m) == (ssize_t)sizeof m && memcmp(m, "\x7f" "ELF", 4) == 0;
    close(fd);
    return elf && access(path, X_OK) == 0;
}

int ez_dev_poll(ez_dev_watch *w, uint64_t now)
{
    _Alignas(struct inotify_event) char buf[8192];
    for (;;) {
        ssize_t n = read(w->fd, buf, sizeof buf);
        if (n <= 0)
            break;
        for (char *p = buf; p < buf + n;) {
            const struct inotify_event *ev = (const struct inotify_event *)p;
            p += sizeof *ev + ev->len;
            if (ev->wd == w->exe_wd) {
                if (ev->len && strcmp(ev->name, w->exe_name) == 0)
                    w->restart_at = now + RESTART_QUIET_MS;
                continue;
            }
            if (ev->mask & (IN_IGNORED | IN_Q_OVERFLOW)) {
                if (ev->mask & IN_Q_OVERFLOW)
                    w->reload_at = now + RELOAD_QUIET_MS;
                continue;
            }
            if (!ev->len || scratch_name(ev->name))
                continue;
            if ((ev->mask & IN_CREATE) && (ev->mask & IN_ISDIR)) {
                const char *parent = watch_path(w, ev->wd);
                char sub[PATH_MAX];
                if (parent && snprintf(sub, sizeof sub, "%s/%s", parent, ev->name) < (int)sizeof sub)
                    watch_dir(w, sub, 1);
            }
            w->reload_at = now + RELOAD_QUIET_MS;
        }
    }
    if (w->restart_at && now >= w->restart_at) {
        w->restart_at = 0;
        if (looks_runnable(w->exe_path)) {
            w->reload_at = 0; /* the restart reloads pages anyway */
            return EZ_DEV_RESTART;
        }
        ez_log(EZ_LOG_WARN, "--dev: %s changed but isn't a complete program; not restarting", w->exe_path);
    }
    if (w->reload_at && now >= w->reload_at) {
        w->reload_at = 0;
        return EZ_DEV_RELOAD;
    }
    return EZ_DEV_IDLE;
}

int ez_dev_reload_pages(void)
{
    return ez_ws_publish(DEV_TOPIC, "reload", 6, true);
}

static bool keep_open(int fd, int *saved)
{
    *saved = fcntl(fd, F_GETFD);
    return *saved >= 0 && fcntl(fd, F_SETFD, *saved & ~FD_CLOEXEC) == 0;
}

void ez_dev_exec(const ez_dev_watch *w, char **argv, int listen_fd, int redirect_fd)
{
    char num[32];
    if (redirect_fd >= 0)
        snprintf(num, sizeof num, "%d,%d", listen_fd, redirect_fd);
    else
        snprintf(num, sizeof num, "%d", listen_fd);
    int flags = -1, rflags = -1;
    if (!keep_open(listen_fd, &flags) || (redirect_fd >= 0 && !keep_open(redirect_fd, &rflags)) ||
        setenv("EZ_LISTEN_FD", num, 1) != 0) {
        ez_log(EZ_LOG_ERROR, "--dev: can't hand over the listening socket: %s", strerror(errno));
        if (flags >= 0)
            fcntl(listen_fd, F_SETFD, flags);
        return;
    }
    ez_log(EZ_LOG_INFO, "--dev: restarting with the new build");
    execv(w->exe_path, argv);
    int e = errno;
    unsetenv("EZ_LISTEN_FD");
    fcntl(listen_fd, F_SETFD, flags);
    if (redirect_fd >= 0)
        fcntl(redirect_fd, F_SETFD, rflags);
    ez_log(EZ_LOG_ERROR, "--dev: can't run %s: %s", w->exe_path, strerror(e));
}

/* One number from EZ_LISTEN_FD, which must be a listening socket. */
static int listening_fd(const char *s, const char **rest)
{
    char *end;
    errno = 0;
    long fd = strtol(s, &end, 10);
    *rest = end;
    int listening = 0;
    socklen_t len = sizeof listening;
    if (errno || end == s || fd < 3 || fd > INT_MAX ||
        getsockopt((int)fd, SOL_SOCKET, SO_ACCEPTCONN, &listening, &len) != 0 || !listening)
        return -1;
    return (int)fd;
}

int ez_dev_inherited_listener(int *redirect_fd)
{
    *redirect_fd = -1;
    const char *s = getenv("EZ_LISTEN_FD");
    if (!s)
        return -1;
    char copy[32];
    snprintf(copy, sizeof copy, "%s", s);
    unsetenv("EZ_LISTEN_FD"); /* not for whatever the app starts */
    const char *rest;
    int fd = listening_fd(copy, &rest), rfd = -1;
    if (fd >= 0 && *rest == ',')
        rfd = listening_fd(rest + 1, &rest);
    if (fd < 0 || *rest || (strchr(copy, ',') && rfd < 0)) {
        ez_log(EZ_LOG_WARN, "--dev: ignoring EZ_LISTEN_FD=%s: not a listening socket", copy);
        return -1;
    }
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    if (rfd >= 0)
        fcntl(rfd, F_SETFD, FD_CLOEXEC);
    *redirect_fd = rfd;
    return fd;
}
