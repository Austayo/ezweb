/* The table of contents. The order here is the order of the sidebar and of the Previous / Next
 * links. Every path must have a matching @page in pages/. */
#include "site.h"

#include <string.h>

const site_page site_pages[] = {
    { "Start", "/", "Introduction to ezweb",
      "A web framework in C for Linux, shaped like ASP.NET Core with Razor Pages.",
      "home ezweb framework ASP.NET Razor C introduction overview", SITE_NONE },
    { "Start", "/start", "Getting started",
      "Install the tools, build ezweb, write a first app, and run the demo app.",
      "install build cmake WSL Debian quick start tutorial hello clone demo example shop Bluegum", SITE_BUILT },

    { "Guide", "/lifecycle", "Processes and requests",
      "The master and worker processes, and every step a request goes through.",
      "master worker epoll fork restart SIGHUP lifecycle pipeline arena memory", SITE_BUILT },
    { "Guide", "/routing", "Routing",
      "Route patterns, parameters, methods, and how a request finds its handler.",
      "route pattern parameter wildcard 404 405 Allow HEAD", SITE_BUILT },
    { "Guide", "/requests", "Requests",
      "Reading the method, path, query string, headers, body, form fields and cookies.",
      "request query form cookie header body param items model binding", SITE_BUILT },
    { "Guide", "/responses", "Responses",
      "Status, headers, writing the body, sending it in pieces, escaping, redirects, error pages and cookies.",
      "response header status redirect error cookie escape write json stream chunked download export event-stream SSE", SITE_BUILT },
    { "Guide", "/pages", "Pages (.csp)",
      "HTML with C in it, compiled to native code at build time. The full syntax.",
      "csp razor template syntax @page @if @for code view compiler ez_cspc", SITE_BUILT },
    { "Guide", "/layouts", "Layouts, sections and partials",
      "Sharing page structure: layouts around pages, sections the layout places, and reusable partials.",
      "layout section partial render_body status page view title nested", SITE_BUILT },
    { "Guide", "/middleware", "Middleware",
      "Code that runs around every request: security headers, sign-in checks, timing.",
      "middleware pipeline next ez_use short-circuit items", SITE_BUILT },
    { "Guide", "/static", "Static files",
      "Serving CSS, images and downloads safely and efficiently.",
      "static files sendfile ETag 304 index.html mime openat2", SITE_BUILT },
    { "Guide", "/run-modes", "Inline, coroutines and callbacks",
      "Three ways for a request to wait for something, and how to choose between them.",
      "async await coroutine callback defer inline blocking wait fd timer run mode", SITE_BUILT },
    { "Guide", "/databases", "Databases",
      "Queries, transactions and migrations, typed queries with ez_sqlc, and the SQLite and PostgreSQL add-ons.",
      "database SQL SQLite PostgreSQL Postgres query transaction migration sqlc pool driver TLS sslmode", SITE_BUILT },
    { "Guide", "/security", "Sessions, sign-in and security",
      "Sessions, signing in, roles, CSRF protection, rate limits and password hashing.",
      "session cookie sign in login logout user role protect CSRF rate limit 429 password Argon2 hash proxy", SITE_BUILT },
    { "Guide", "/https", "HTTPS",
      "Certificates, the key's own process, ciphers, session tickets, redirects and renewing with certbot.",
      "HTTPS TLS SSL certificate key OpenSSL certbot Let's Encrypt ACME redirect HSTS ChaCha20 AES kTLS ticket", SITE_BUILT },
    { "Guide", "/websockets", "WebSockets",
      "Live connections to the browser, and publishing messages to clients on every worker.",
      "WebSocket realtime live push publish subscribe topic pubsub SignalR", SITE_BUILT },
    { "Guide", "/proxy", "Reverse proxy",
      "Putting ezweb in front of an existing app, and moving it across one page at a time.",
      "proxy reverse upstream backend migrate move existing app ez_proxy forwarded 502 504 YARP nginx", SITE_BUILT },
    { "Guide", "/config", "Configuration and limits",
      "Every command-line option, the limits that protect the server, and the headers it adds.",
      "options command line limits timeouts workers port bind headers", SITE_BUILT },
    { "Guide", "/sandbox", "Sandboxing workers",
      "Locking each worker down with seccomp and Landlock, so a bug can't take over the machine.",
      "sandbox seccomp Landlock security syscall execve ptrace no-sandbox", SITE_BUILT },
    { "Guide", "/dev", "Dev mode",
      "Restart on rebuild and reload the browser automatically while you work.",
      "dev development watch reload hot restart inotify live browser", SITE_BUILT },
    { "Guide", "/deploy", "Deployment",
      "Running ezweb as a service, restarting it without downtime, and building for Arm.",
      "systemd deploy service cross-compile aarch64 Yocto restart logs", SITE_BUILT },
    { "Guide", "/testing", "Testing and fuzzing",
      "The test suites, the sanitizers, the fuzzer, and testing your own pages.",
      "tests ctest sanitizer ASan UBSan fuzz libFuzzer", SITE_BUILT },

    { "Reference", "/api", "API reference",
      "Every public type, function and macro in ez/ez.h, and where the other headers are covered.",
      "API reference functions ez.h types macros", SITE_BUILT },

    { "Project", "/roadmap", "Roadmap and status",
      "What is built, what comes next, and what has been tested where.",
      "milestones plan status done todo progress database security TLS WebSockets", SITE_NONE },
    { "Project", "/licence", "Licence",
      "Apache License 2.0 with the Commons Clause: what you may do with ezweb, what you may not, and selling apps you build with it.",
      "licence license Apache Commons Clause sell selling resale commercial apps copyright source-available llhttp", SITE_NONE },
};

const size_t site_npages = sizeof site_pages / sizeof site_pages[0];

int site_index(ez_str path)
{
    /* "/x/" finds "/x" too. */
    if (path.len > 1 && path.ptr[path.len - 1] == '/')
        path.len--;
    for (size_t i = 0; i < site_npages; i++)
        if (ez_str_eq(path, site_pages[i].path))
            return (int)i;
    return -1;
}

static char lower(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
}

/* Case-insensitive search for word in s. */
static bool contains(const char *s, const char *word, size_t n)
{
    if (!s)
        return false;
    for (; *s; s++) {
        size_t i = 0;
        while (i < n && s[i] && lower(s[i]) == lower(word[i]))
            i++;
        if (i == n)
            return true;
    }
    return false;
}

bool site_matches(const site_page *p, ez_str q)
{
    bool any = false;
    size_t i = 0;
    while (i < q.len) {
        while (i < q.len && q.ptr[i] == ' ')
            i++;
        size_t start = i;
        while (i < q.len && q.ptr[i] != ' ')
            i++;
        size_t n = i - start;
        if (n == 0)
            continue;
        const char *w = q.ptr + start;
        if (!contains(p->title, w, n) && !contains(p->summary, w, n) && !contains(p->section, w, n) &&
            !contains(p->keywords, w, n) && !contains(p->path, w, n))
            return false;
        any = true;
    }
    return any;
}

const char *site_status_class(site_status s)
{
    switch (s) {
    case SITE_BUILT: return "built";
    case SITE_PARTIAL: return "partial";
    case SITE_DESIGN: return "design";
    case SITE_PROPOSED: return "proposed";
    default: return NULL;
    }
}

const char *site_status_label(site_status s)
{
    switch (s) {
    case SITE_BUILT: return "Built";
    case SITE_PARTIAL: return "Partly built";
    case SITE_DESIGN: return "Design";
    case SITE_PROPOSED: return "Proposed";
    default: return NULL;
    }
}

const char *site_status_text(site_status s)
{
    switch (s) {
    case SITE_BUILT:
        return "This exists, and its tests pass on x86-64 and 64-bit Arm Linux.";
    case SITE_PARTIAL:
        return "Some of this exists. Each section says whether it is built or planned.";
    case SITE_DESIGN:
        return "This page describes the plan. Unless a section says otherwise, none of it is built yet, "
               "and details may change.";
    case SITE_PROPOSED:
        return "These are suggestions, not decisions. They need the owner's decision and, for anything "
               "legal, professional advice.";
    default:
        return NULL;
    }
}
