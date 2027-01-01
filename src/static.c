/* Static files. Paths are built from already-decoded segments that may not contain "..", "/" or
 * dotfiles, and the file is opened with openat2(RESOLVE_BENEATH), so the kernel also refuses
 * anything (a symlink, say) that would lead outside the mounted directory. */
#include "ez_internal.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/openat2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

ssize_t ez_static_rel_path(const ez_str *segs, size_t nseg, char *out, size_t n)
{
    if (n == 0)
        return -1;
    size_t o = 0;
    for (size_t i = 0; i < nseg; i++) {
        ez_str s = segs[i];
        if (s.len == 0) {
            if (i + 1 == nseg)
                break; /* trailing slash */
            return -1;
        }
        if (s.ptr[0] == '.')
            return -1; /* ".", "..", and dotfiles such as .env */
        if (memchr(s.ptr, '/', s.len) || memchr(s.ptr, '\\', s.len) || memchr(s.ptr, '\0', s.len))
            return -1;
        size_t sep = o ? 1 : 0;
        if (s.len + sep >= n - o)
            return -1;
        if (sep)
            out[o++] = '/';
        memcpy(out + o, s.ptr, s.len);
        o += s.len;
    }
    out[o] = '\0';
    return (ssize_t)o;
}

const char *ez_mime_type(const char *path)
{
    static const struct {
        const char *ext, *type;
    } types[] = {
        { "html", "text/html; charset=utf-8" },
        { "htm", "text/html; charset=utf-8" },
        { "css", "text/css; charset=utf-8" },
        { "js", "text/javascript; charset=utf-8" },
        { "mjs", "text/javascript; charset=utf-8" },
        { "json", "application/json" },
        { "map", "application/json" },
        { "txt", "text/plain; charset=utf-8" },
        { "csv", "text/csv; charset=utf-8" },
        { "xml", "application/xml" },
        { "svg", "image/svg+xml" },
        { "png", "image/png" },
        { "jpg", "image/jpeg" },
        { "jpeg", "image/jpeg" },
        { "gif", "image/gif" },
        { "webp", "image/webp" },
        { "ico", "image/x-icon" },
        { "woff", "font/woff" },
        { "woff2", "font/woff2" },
        { "pdf", "application/pdf" },
        { "wasm", "application/wasm" },
    };
    const char *dot = strrchr(path, '.');
    const char *slash = strrchr(path, '/');
    if (dot && (!slash || dot > slash)) {
        for (size_t i = 0; i < sizeof types / sizeof types[0]; i++)
            if (strcasecmp(dot + 1, types[i].ext) == 0)
                return types[i].type;
    }
    return "application/octet-stream";
}

int ez_open_beneath(int dirfd, const char *rel)
{
    /* O_NONBLOCK so a FIFO in the directory can't block the worker. */
    struct open_how how = {
        .flags = O_RDONLY | O_CLOEXEC | O_NOCTTY | O_NONBLOCK,
        .resolve = RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS,
    };
    long fd = syscall(SYS_openat2, dirfd, rel, &how, sizeof how);
    if (fd >= 0 || errno != ENOSYS)
        return (int)fd;
    /* Kernels before 5.6: the segment checks above still rule out "..". */
    return openat(dirfd, rel, O_RDONLY | O_CLOEXEC | O_NOCTTY | O_NONBLOCK | O_NOFOLLOW);
}

static int not_found(ez_res *res)
{
    ez_res_reset_for_error(res, 404);
    return 0;
}

/* Redirects ".../dir" to ".../dir/" so relative links in its index page work. */
static int redirect_to_slash(ez_req *req, ez_res *res)
{
    size_t n = req->path.len + 2 + req->query.len;
    char *loc = ez_req_alloc(req, n + 1);
    if (!loc)
        return -1;
    memcpy(loc, req->path.ptr, req->path.len);
    size_t o = req->path.len;
    loc[o++] = '/';
    if (req->query.len) {
        loc[o++] = '?';
        memcpy(loc + o, req->query.ptr, req->query.len);
        o += req->query.len;
    }
    loc[o] = '\0';
    ez_res_reset_for_error(res, 301);
    return ez_res_header(res, "Location", loc);
}

static bool etag_matches(ez_str if_none_match, const char *etag)
{
    if (ez_str_eq_cstr(if_none_match, "*"))
        return true;
    return memmem(if_none_match.ptr, if_none_match.len, etag, strlen(etag)) != NULL;
}

static int static_handler(ez_req *req, ez_res *res, void *ctx)
{
    const ez_static_mount *m = ctx;
    const ez_str *segs = req->seg + req->wild_start;
    size_t nseg = req->nseg - req->wild_start;

    /* The mount itself without a trailing slash, e.g. "/static". */
    if (nseg == 0 && req->path.ptr[req->path.len - 1] != '/')
        return redirect_to_slash(req, res);

    char rel[1024];
    static const char index_name[] = "index.html";
    ssize_t n = ez_static_rel_path(segs, nseg, rel, sizeof rel - sizeof index_name - 1);
    if (n < 0)
        return not_found(res);
    if (nseg == 0 || segs[nseg - 1].len == 0) {
        if (n > 0)
            rel[n++] = '/';
        memcpy(rel + n, index_name, sizeof index_name);
    }

    int fd = ez_open_beneath(m->dirfd, rel);
    if (fd < 0)
        return not_found(res);
    struct stat st;
    if (fstat(fd, &st) != 0) {
        close(fd);
        return not_found(res);
    }
    if (S_ISDIR(st.st_mode)) {
        close(fd);
        return redirect_to_slash(req, res);
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        return not_found(res);
    }

    char etag[64];
    unsigned long long mtime_ns = (unsigned long long)st.st_mtim.tv_sec * 1000000000ull +
                                  (unsigned long long)st.st_mtim.tv_nsec;
    snprintf(etag, sizeof etag, "\"%llx-%llx\"", (unsigned long long)st.st_size, mtime_ns);
    /* A link with ?v= in it changes when the file does, so what it brought can be kept. */
    bool kept = req->query.len > 2 && memcmp(req->query.ptr, "v=", 2) == 0;
    if (ez_res_header(res, "ETag", etag) != 0 ||
        ez_res_header(res, "Cache-Control", kept ? "public, max-age=31536000, immutable" : "no-cache") != 0) {
        close(fd);
        return -1;
    }
    ez_str inm;
    if (ez_req_header(req, "If-None-Match", &inm) && etag_matches(inm, etag)) {
        close(fd);
        ez_res_status(res, 304);
        return 0;
    }
    if (ez_res_header(res, "Content-Type", ez_mime_type(rel)) != 0) {
        close(fd);
        return -1;
    }
    ez_res_file(res, fd, st.st_size);
    return 0;
}

int ez_static(ez_app *app, const char *url_prefix, const char *dir)
{
    if (!app || !url_prefix || url_prefix[0] != '/' || !dir || app->nmounts >= EZ_MAX_MOUNTS)
        return -1;
    size_t plen = strlen(url_prefix);
    while (plen > 1 && url_prefix[plen - 1] == '/')
        plen--;
    char pattern[512];
    int w = plen == 1 ? snprintf(pattern, sizeof pattern, "/*path")
                      : snprintf(pattern, sizeof pattern, "%.*s/*path", (int)plen, url_prefix);
    if (w < 0 || (size_t)w >= sizeof pattern)
        return -1;

    int fd = open(dir, O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) {
        ez_log(EZ_LOG_ERROR, "static: can't open directory %s: %s", dir, strerror(errno));
        return -1;
    }
    ez_static_mount *m = malloc(sizeof *m);
    if (!m) {
        close(fd);
        return -1;
    }
    m->dirfd = fd;
    if (ez_route(app, EZ_GET, pattern, static_handler, m) != 0) {
        close(fd);
        free(m);
        return -1;
    }
    app->mounts[app->nmounts++] = m;
    return 0;
}
