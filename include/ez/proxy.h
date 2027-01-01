/*
 * A reverse proxy: requests ezweb has no route for go to another web app, and its answers go back to
 * the visitor. So an existing app can sit behind ezweb, and move across one page at a time.
 *
 *   static int setup(ez_app *app)
 *   {
 *       ez_route(app, EZ_GET, "/jobs", jobs_page, NULL);             // moved already
 *       return ez_proxy(app, "/", "http://127.0.0.1:5000", NULL);    // the rest: the app behind
 *   }
 *
 * Routes always come first, wherever they're added, and method by method: with the one above, POST
 * /jobs still goes to the app behind. Middleware runs for these requests as for any other, so
 * sessions, ez_protect() and rate limits work; only ez_csrf() leaves them alone, as the app behind
 * has its own way.
 *
 * What the app behind sees: the request as it was sent, Host and path included, with the visitor's
 * address in X-Forwarded-For, and X-Forwarded-Proto and X-Forwarded-Host. ezweb sets those itself,
 * and takes out any the visitor sent. It also takes out its own session and CSRF cookies. What the
 * visitor sees is the app's answer with the app's headers, without the ones ezweb adds to its own.
 *
 * Nothing waits for a slow app but the request that needs it, in every run mode. Answers of any size
 * go through at the visitor's pace; request bodies are read whole first, up to --max-body-bytes.
 *
 * ez_protect() is no substitute for the app's own checks. ezweb refuses paths with "..", "//" and the
 * like in them, encoded or not, but the app may read others in its own way: an app that takes /Admin
 * for /admin serves it to anyone who asks for /Admin.
 *
 * The connection to the app isn't encrypted, so keep it on this machine or a private network.
 *
 * WebSockets go through too, as they are, for as long as both sides like and however quiet they are.
 * When the server stops or restarts they're cut off, and pages have to open new ones.
 */
#ifndef EZ_PROXY_H
#define EZ_PROXY_H

#include <ez/ez.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ez_proxy_opts {
    /* A header that tells the app behind who is signed in here (ez_user()), such as
     * "X-Forwarded-User"; it's left out when nobody is. The visitor's own is always taken out, also
     * when it's spelt with underscores, which many apps can't tell from dashes. The app must only
     * be reachable through ezweb, or anyone can claim to be anyone. NULL: no such header. */
    const char *user_header;
    int connect_timeout_ms; /* default 5000 */
    /* How long the app may say nothing: before it answers (504 after that), and between two pieces
     * of its answer, except in a text/event-stream. Default 60000. */
    int timeout_ms;
} ez_proxy_opts;

/* Sends requests for prefix and everything under it to target, if no route matches: "/" for all of
 * them. target is "http://host", "http://host:port" or "unix:/path/to/socket". Of several prefixes,
 * the longest that matches counts. The path isn't changed: the app behind has to serve it at the same
 * place. While the app can't be reached visitors get 502, through the status page.
 *
 * Call it in setup; opts may be NULL. At most 16. Returns 0, or -1 after logging why. */
int ez_proxy(ez_app *app, const char *prefix, const char *target, const ez_proxy_opts *opts);

#ifdef __cplusplus
}
#endif
#endif
