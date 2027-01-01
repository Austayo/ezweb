/* The master process: reads options, sets up the app, opens the listening socket, drops root,
 * then starts and supervises the workers.
 *
 *   SIGTERM / SIGINT  graceful stop: workers finish what they're doing, then exit
 *   SIGHUP            rolling restart: new workers start, old ones drain and exit; with HTTPS
 *                     the certificate and key are read again first
 *   a worker crashes  it is restarted (after a second if it keeps crashing straight away)
 */
#include "ez_internal.h"

#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <grp.h>
#include <netdb.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define MAX_WORKERS  64
#define MAX_RETIRING (MAX_WORKERS * 4)
#define RESPAWN_MS   1000

pid_t ez_master_pid;

/* ---- App ---- */

int ez_route(ez_app *app, ez_method method, const char *pattern, ez_handler fn, void *ctx)
{
    if (!app)
        return -1;
    int rc = ez_router_add(&app->router, method, pattern, fn, ctx);
    if (rc != 0)
        ez_log(EZ_LOG_ERROR, "bad route pattern: %s", pattern ? pattern : "(null)");
    return rc;
}

int ez_set_run_mode(ez_app *app, ez_run_mode mode, size_t stack_size)
{
    if (!app || (mode != EZ_RUN_INLINE && mode != EZ_RUN_COROUTINE))
        return -1;
    if (stack_size > 64u * 1024 * 1024)
        return -1;
    app->run_mode = mode;
    app->stack_size = stack_size ? stack_size : 256 * 1024;
    return 0;
}

int ez_tls_driver_set(ez_app *app, const ez_tls_driver *drv, void *ctx)
{
    if (!app || !drv || (app->tls && app->tls != drv))
        return -1;
    app->tls = drv;
    app->tls_ctx = ctx;
    return 0;
}

void ez_app_free(ez_app *app)
{
    ez_db_free_all(app);
    ez_proxy_free(app);
    ez_security_free(app);
    ez_sandbox_free(app);
    ez_router_free(&app->router);
    for (size_t i = 0; i < app->nmounts; i++) {
        close(app->mounts[i]->dirfd);
        free(app->mounts[i]);
    }
    app->nmounts = 0;
    if (app->acme_fd >= 0)
        close(app->acme_fd);
    app->acme_fd = -1;
}

/* ---- Options ---- */

static void config_defaults(ez_config *c)
{
    memset(c, 0, sizeof *c);
    c->bind = "0.0.0.0";
    c->port = "8080";
    long cpus = sysconf(_SC_NPROCESSORS_ONLN);
    c->workers = cpus < 1 ? 1u : cpus > MAX_WORKERS ? MAX_WORKERS : (unsigned)cpus;
    c->max_conns = 1024;
    c->limits.max_header_bytes = 16 * 1024;
    c->limits.max_body_bytes = 1024 * 1024;
    c->limits.max_headers = EZ_MAX_HEADERS;
    c->max_response_bytes = 16 * 1024 * 1024;
    c->request_memory = 1024 * 1024;
    c->header_timeout_ms = 10000;
    c->body_timeout_ms = 30000;
    c->keepalive_timeout_ms = 5000;
    c->write_timeout_ms = 30000;
    c->drain_timeout_ms = 10000;
    c->max_requests_per_conn = 1000;
    c->access_log = true;
}

static void usage(FILE *f, const char *prog)
{
    fprintf(f,
            "Usage: %s [options]\n"
            "  -b, --bind ADDR             address to listen on (default 0.0.0.0)\n"
            "  -p, --port PORT             port to listen on (default 8080)\n"
            "  -w, --workers N             worker processes (default: one per CPU)\n"
            "  -u, --user NAME             user to switch to after binding (when started as root)\n"
            "      --max-conns N           open connections per worker (default 1024)\n"
            "      --max-header-bytes N    request target plus headers (default 16k)\n"
            "      --max-body-bytes N      request body (default 1m)\n"
            "      --request-memory N      memory one request may use, query results included\n"
            "                              (default 1m)\n"
            "      --header-timeout MS     time allowed to send a request's headers (default 10000)\n"
            "      --keepalive-timeout MS  idle time before a keep-alive connection closes (default 5000)\n"
            "      --write-timeout MS      time a client may take nothing of what's being sent to it\n"
            "                              (default 30000)\n"
            "      --drain-timeout MS      time workers get to finish when stopping (default 10000)\n"
            "      --trust-proxy           behind a reverse proxy on this machine: take the client's\n"
            "                              address from X-Forwarded-For on loopback connections\n"
            "      --tls-cert FILE         serve HTTPS with this certificate chain (PEM); the app\n"
            "                              must use the TLS add-on (ez_tls)\n"
            "      --tls-key FILE          the certificate's private key (PEM)\n"
            "      --http-port PORT        also listen for plain HTTP on PORT, redirecting to HTTPS\n"
            "      --acme-dir DIR          on that port, serve /.well-known/acme-challenge/ from DIR\n"
            "                              (for certbot certonly --webroot -w DIR)\n"
            "      --dev                   development: restart when the program is rebuilt, reload\n"
            "                              pages in the browser, debug logging, bind 127.0.0.1\n"
            "      --no-sandbox            run workers without the sandbox the app asked for (to\n"
            "                              debug with gdb or strace)\n"
            "      --log-level LEVEL       error, warn, info or debug (default info)\n"
            "  -q, --quiet                 no access log\n"
            "  -h, --help                  this help\n"
            "Sizes take a k or m suffix.\n",
            prog);
}

static int parse_number(const char *s, unsigned long long min, unsigned long long max,
                        unsigned long long *out)
{
    if (!s || !*s || *s == '-')
        return -1;
    char *end;
    errno = 0;
    unsigned long long v = strtoull(s, &end, 10);
    if (errno || end == s)
        return -1;
    unsigned long long mult = 1;
    if (*end == 'k' || *end == 'K')
        mult = 1024;
    else if (*end == 'm' || *end == 'M')
        mult = 1024 * 1024;
    if (mult != 1)
        end++;
    if (*end != '\0' || v > max / mult)
        return -1;
    v *= mult;
    if (v < min || v > max)
        return -1;
    *out = v;
    return 0;
}

enum {
    OPT_MAX_CONNS = 256,
    OPT_MAX_HEADER_BYTES,
    OPT_MAX_BODY_BYTES,
    OPT_HEADER_TIMEOUT,
    OPT_KEEPALIVE_TIMEOUT,
    OPT_WRITE_TIMEOUT,
    OPT_DRAIN_TIMEOUT,
    OPT_LOG_LEVEL,
    OPT_REQUEST_MEMORY,
    OPT_TRUST_PROXY,
    OPT_NO_SANDBOX,
    OPT_DEV,
    OPT_TLS_CERT,
    OPT_TLS_KEY,
    OPT_HTTP_PORT,
    OPT_ACME_DIR
};

/* Returns 0 to run, 1 to exit successfully (--help), 2 for a usage error. */
static int parse_args(int argc, char **argv, ez_config *cfg)
{
    static const struct option opts[] = {
        { "bind", required_argument, NULL, 'b' },
        { "port", required_argument, NULL, 'p' },
        { "workers", required_argument, NULL, 'w' },
        { "user", required_argument, NULL, 'u' },
        { "max-conns", required_argument, NULL, OPT_MAX_CONNS },
        { "max-header-bytes", required_argument, NULL, OPT_MAX_HEADER_BYTES },
        { "max-body-bytes", required_argument, NULL, OPT_MAX_BODY_BYTES },
        { "header-timeout", required_argument, NULL, OPT_HEADER_TIMEOUT },
        { "keepalive-timeout", required_argument, NULL, OPT_KEEPALIVE_TIMEOUT },
        { "write-timeout", required_argument, NULL, OPT_WRITE_TIMEOUT },
        { "drain-timeout", required_argument, NULL, OPT_DRAIN_TIMEOUT },
        { "log-level", required_argument, NULL, OPT_LOG_LEVEL },
        { "request-memory", required_argument, NULL, OPT_REQUEST_MEMORY },
        { "trust-proxy", no_argument, NULL, OPT_TRUST_PROXY },
        { "no-sandbox", no_argument, NULL, OPT_NO_SANDBOX },
        { "dev", no_argument, NULL, OPT_DEV },
        { "tls-cert", required_argument, NULL, OPT_TLS_CERT },
        { "tls-key", required_argument, NULL, OPT_TLS_KEY },
        { "http-port", required_argument, NULL, OPT_HTTP_PORT },
        { "acme-dir", required_argument, NULL, OPT_ACME_DIR },
        { "quiet", no_argument, NULL, 'q' },
        { "help", no_argument, NULL, 'h' },
        { NULL, 0, NULL, 0 },
    };
    const char *prog = argc > 0 ? argv[0] : "ezweb";
    int opt;
    unsigned long long v;
    bool bind_set = false, level_set = false;
    while ((opt = getopt_long(argc, argv, "b:p:w:u:qh", opts, NULL)) != -1) {
        switch (opt) {
        case 'b':
            cfg->bind = optarg;
            bind_set = true;
            break;
        case 'p':
            if (parse_number(optarg, 0, 65535, &v) != 0)
                goto bad;
            cfg->port = optarg;
            break;
        case 'w':
            if (parse_number(optarg, 1, MAX_WORKERS, &v) != 0)
                goto bad;
            cfg->workers = (unsigned)v;
            break;
        case 'u': cfg->user = optarg; break;
        case OPT_MAX_CONNS:
            if (parse_number(optarg, 1, 65536, &v) != 0)
                goto bad;
            cfg->max_conns = (unsigned)v;
            break;
        case OPT_MAX_HEADER_BYTES:
            if (parse_number(optarg, 1024, 1024 * 1024, &v) != 0)
                goto bad;
            cfg->limits.max_header_bytes = (size_t)v;
            break;
        case OPT_MAX_BODY_BYTES:
            if (parse_number(optarg, 0, 1024ull * 1024 * 1024, &v) != 0)
                goto bad;
            cfg->limits.max_body_bytes = (size_t)v;
            break;
        case OPT_REQUEST_MEMORY:
            if (parse_number(optarg, 16 * 1024, 1024ull * 1024 * 1024, &v) != 0)
                goto bad;
            cfg->request_memory = (size_t)v;
            break;
        case OPT_HEADER_TIMEOUT:
            if (parse_number(optarg, 100, 600000, &v) != 0)
                goto bad;
            cfg->header_timeout_ms = (unsigned)v;
            break;
        case OPT_KEEPALIVE_TIMEOUT:
            if (parse_number(optarg, 100, 600000, &v) != 0)
                goto bad;
            cfg->keepalive_timeout_ms = (unsigned)v;
            break;
        case OPT_WRITE_TIMEOUT:
            if (parse_number(optarg, 100, 600000, &v) != 0)
                goto bad;
            cfg->write_timeout_ms = (unsigned)v;
            break;
        case OPT_DRAIN_TIMEOUT:
            if (parse_number(optarg, 100, 600000, &v) != 0)
                goto bad;
            cfg->drain_timeout_ms = (unsigned)v;
            break;
        case OPT_LOG_LEVEL:
            level_set = true;
            if (strcmp(optarg, "error") == 0)
                ez_log_level = EZ_LOG_ERROR;
            else if (strcmp(optarg, "warn") == 0)
                ez_log_level = EZ_LOG_WARN;
            else if (strcmp(optarg, "info") == 0)
                ez_log_level = EZ_LOG_INFO;
            else if (strcmp(optarg, "debug") == 0)
                ez_log_level = EZ_LOG_DEBUG;
            else
                goto bad;
            break;
        case OPT_TRUST_PROXY: cfg->trust_proxy = true; break;
        case OPT_NO_SANDBOX: cfg->no_sandbox = true; break;
        case OPT_DEV: cfg->dev = true; break;
        case OPT_TLS_CERT: cfg->tls_cert = optarg; break;
        case OPT_TLS_KEY: cfg->tls_key = optarg; break;
        case OPT_HTTP_PORT:
            if (parse_number(optarg, 0, 65535, &v) != 0)
                goto bad;
            cfg->http_port = optarg;
            break;
        case OPT_ACME_DIR: cfg->acme_dir = optarg; break;
        case 'q': cfg->access_log = false; break;
        case 'h': usage(stdout, prog); return 1;
        default: usage(stderr, prog); return 2;
        }
    }
    if (cfg->dev) {
        if (!bind_set)
            cfg->bind = "127.0.0.1"; /* /_ez/dev stays on this machine unless asked otherwise */
        if (!level_set)
            ez_log_level = EZ_LOG_DEBUG;
    }
    if (optind < argc) {
        fprintf(stderr, "%s: unexpected argument '%s'\n", prog, argv[optind]);
        return 2;
    }
    return 0;
bad:
    fprintf(stderr, "%s: bad value '%s' for an option (see --help)\n", prog, optarg);
    return 2;
}

/* ---- Socket and privileges ---- */

static void log_listener(int fd, const char *note);

static int open_listener(const char *bind_addr, const char *port, const char *note)
{
    struct addrinfo hints = { 0 };
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE | AI_NUMERICSERV;
    struct addrinfo *res;
    int rc = getaddrinfo(bind_addr, port, &hints, &res);
    if (rc != 0) {
        ez_log(EZ_LOG_ERROR, "can't resolve %s:%s: %s", bind_addr, port, gai_strerror(rc));
        return -1;
    }
    int fd = -1, last_errno = 0;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC, ai->ai_protocol);
        if (fd < 0) {
            last_errno = errno;
            continue;
        }
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        ez_probe_quiet(fd); /* the connections it accepts inherit this */
        if (bind(fd, ai->ai_addr, ai->ai_addrlen) == 0 && listen(fd, 1024) == 0)
            break;
        last_errno = errno;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) {
        ez_log(EZ_LOG_ERROR, "can't listen on %s:%s: %s", bind_addr, port, strerror(last_errno));
        return -1;
    }
    log_listener(fd, note);
    return fd;
}

static void log_listener(int fd, const char *note)
{
    struct sockaddr_storage ss;
    socklen_t sl = sizeof ss;
    char host[NI_MAXHOST], serv[NI_MAXSERV];
    if (getsockname(fd, (struct sockaddr *)&ss, &sl) == 0 &&
        getnameinfo((struct sockaddr *)&ss, sl, host, sizeof host, serv, sizeof serv,
                    NI_NUMERICHOST | NI_NUMERICSERV) == 0)
        ez_log(EZ_LOG_INFO, "listening on %s port %s%s", host, serv, note);
}

static int drop_privileges(const char *user)
{
    struct passwd *pw = getpwnam(user);
    if (!pw) {
        ez_log(EZ_LOG_ERROR, "no such user: %s", user);
        return -1;
    }
    if (setgroups(0, NULL) != 0 || setgid(pw->pw_gid) != 0 || setuid(pw->pw_uid) != 0) {
        ez_log(EZ_LOG_ERROR, "can't switch to user %s: %s", user, strerror(errno));
        return -1;
    }
    if (pw->pw_uid != 0 && setuid(0) == 0) {
        ez_log(EZ_LOG_ERROR, "still able to regain root after switching to %s", user);
        return -1;
    }
    ez_log(EZ_LOG_INFO, "running as %s", user);
    return 0;
}

/* ---- Workers ---- */

typedef struct slot {
    pid_t pid;
    uint64_t started_ms;
    uint64_t respawn_at;
} slot;

static void noop_handler(int sig)
{
    (void)sig;
}

static pid_t spawn_worker(const ez_config *cfg, const ez_app *app, int lfd, int rfd, unsigned idx)
{
    /* Connections opened during setup (and any threads behind them) stay out of the workers. */
    ez_db_close_all(app);
    const ez_tls_driver *tls = cfg->https ? app->tls : NULL;
    if (tls && tls->fork_prepare && tls->fork_prepare(app->tls_ctx, idx) != 0)
        return -1;
    pid_t pid = fork();
    if (pid != 0 && tls && tls->fork_parent)
        tls->fork_parent(app->tls_ctx, idx);
    if (pid < 0) {
        ez_log(EZ_LOG_ERROR, "fork: %s", strerror(errno));
        return -1;
    }
    if (pid == 0) {
        if (tls && tls->fork_child)
            tls->fork_child(app->tls_ctx, idx);
        /* The terminal's Ctrl+C and SIGHUP are for the master; SIGTERM is read via signalfd. */
        signal(SIGINT, SIG_IGN);
        signal(SIGHUP, SIG_IGN);
        signal(SIGCHLD, SIG_DFL);
        sigset_t mask;
        sigemptyset(&mask);
        sigaddset(&mask, SIGTERM);
        sigprocmask(SIG_SETMASK, &mask, NULL);
        _exit(ez_worker_run(cfg, app, lfd, rfd, idx));
    }
    return pid;
}

/* --dev: stops every worker before the new build takes over, giving them two seconds. */
static void stop_workers_now(slot *slots, unsigned n, pid_t *retiring, size_t *nretiring)
{
    for (unsigned i = 0; i < n; i++)
        if (slots[i].pid > 0)
            kill(slots[i].pid, SIGTERM);
    for (size_t i = 0; i < *nretiring; i++)
        kill(retiring[i], SIGTERM);
    uint64_t give_up = ez_now_ms() + 2000;
    bool killed = false;
    for (;;) {
        bool any = false;
        for (unsigned i = 0; i < n; i++) {
            if (slots[i].pid > 0 && waitpid(slots[i].pid, NULL, WNOHANG) != 0)
                slots[i].pid = 0;
            any |= slots[i].pid > 0;
        }
        for (size_t i = 0; i < *nretiring;) {
            if (waitpid(retiring[i], NULL, WNOHANG) != 0)
                retiring[i] = retiring[--*nretiring];
            else
                i++;
        }
        if (!any && *nretiring == 0)
            return;
        if (!killed && ez_now_ms() >= give_up) {
            for (unsigned i = 0; i < n; i++)
                if (slots[i].pid > 0)
                    kill(slots[i].pid, SIGKILL);
            for (size_t i = 0; i < *nretiring; i++)
                kill(retiring[i], SIGKILL);
            killed = true;
        }
        struct timespec ts = { 0, 10 * 1000000L };
        nanosleep(&ts, NULL);
    }
}

static void describe_exit(int status, char *out, size_t n)
{
    if (WIFSIGNALED(status))
        snprintf(out, n, "killed by signal %d (%s)", WTERMSIG(status), strsignal(WTERMSIG(status)));
    else
        snprintf(out, n, "exited with status %d", WEXITSTATUS(status));
}

int ez_main(int argc, char **argv, ez_setup_fn setup)
{
    ez_config cfg;
    config_defaults(&cfg);
    int rc = parse_args(argc, argv, &cfg);
    if (rc != 0)
        return rc == 1 ? 0 : rc;

    signal(SIGPIPE, SIG_IGN);
    ez_app app;
    memset(&app, 0, sizeof app);
    ez_router_init(&app.router);
    app.stack_size = 256 * 1024;
    app.acme_fd = -1;
    if (setup && setup(&app) != 0) {
        ez_log(EZ_LOG_ERROR, "application setup failed");
        ez_app_free(&app);
        return 1;
    }

    if (cfg.dev && ez_dev_setup(&app) != 0) {
        ez_app_free(&app);
        return 1;
    }

    /* HTTPS, while still root if started as root: the driver may need to read the key. */
    const ez_tls_driver *tls = app.tls;
    if ((cfg.tls_cert || cfg.tls_key) && !tls) {
        ez_log(EZ_LOG_ERROR, "--tls-cert and --tls-key need the TLS add-on: link ez_tls and call "
                             "ez_tls() in setup");
        ez_app_free(&app);
        return 1;
    }
    if (tls) {
        ez_tls_start info = { .cert = cfg.tls_cert, .key = cfg.tls_key, .user = cfg.user,
                              .workers = cfg.workers, .dev = cfg.dev };
        int on = tls->start(app.tls_ctx, &info);
        if (on < 0) {
            ez_log(EZ_LOG_ERROR, "can't set up HTTPS");
            ez_app_free(&app);
            return 1;
        }
        cfg.https = on > 0;
    }
    if (cfg.http_port && !cfg.https) {
        ez_log(EZ_LOG_ERROR, "--http-port redirects to HTTPS, which needs --tls-cert and --tls-key");
        goto fail_tls;
    }
    if (cfg.acme_dir && !cfg.http_port) {
        ez_log(EZ_LOG_ERROR, "--acme-dir needs --http-port");
        goto fail_tls;
    }
    if (cfg.acme_dir && (app.acme_fd = open(cfg.acme_dir, O_PATH | O_DIRECTORY | O_CLOEXEC)) < 0) {
        ez_log(EZ_LOG_ERROR, "--acme-dir: can't open %s: %s", cfg.acme_dir, strerror(errno));
        goto fail_tls;
    }

    int rfd = -1;
    int lfd = cfg.dev ? ez_dev_inherited_listener(&rfd) : -1;
    bool inherited = lfd >= 0; /* a --dev restart: already listening, already the right user */
    if (inherited) {
        log_listener(lfd, cfg.https ? " for HTTPS (kept across the restart)" : " (kept across the restart)");
        if (rfd >= 0 && !cfg.http_port) {
            close(rfd);
            rfd = -1;
        }
        if (rfd >= 0)
            log_listener(rfd, " to redirect to HTTPS (kept across the restart)");
    } else {
        lfd = open_listener(cfg.bind, cfg.port, cfg.https ? " for HTTPS" : "");
    }
    if (lfd >= 0 && cfg.http_port && rfd < 0) {
        rfd = open_listener(cfg.bind, cfg.http_port, " to redirect to HTTPS");
        if (rfd < 0) {
            close(lfd);
            lfd = -1;
        }
    }
    if (lfd < 0)
        goto fail_tls;
    if (geteuid() == 0) {
        if (cfg.user) {
            if (drop_privileges(cfg.user) != 0)
                goto fail_listen;
        } else {
            ez_log(EZ_LOG_WARN, "running as root; use --user to switch to an unprivileged account");
        }
    } else if (cfg.user && !inherited) {
        ez_log(EZ_LOG_ERROR, "--user needs the server to be started as root");
        goto fail_listen;
    }

    /* Signals are handled synchronously with sigtimedwait(). */
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = noop_handler;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGCHLD, &sa, NULL);
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGCHLD);
    sigaddset(&set, SIGTERM);
    sigaddset(&set, SIGINT);
    sigaddset(&set, SIGHUP);
    sigprocmask(SIG_BLOCK, &set, NULL);

    ez_master_pid = getpid();
    slot slots[MAX_WORKERS];
    memset(slots, 0, sizeof slots);
    pid_t retiring[MAX_RETIRING];
    size_t nretiring = 0;

    ez_sandbox_report(&app, cfg.no_sandbox);
    if (ez_pubsub_setup(cfg.workers) != 0)
        ez_log(EZ_LOG_WARN, "can't set up publishing between workers; ez_ws_publish() reaches one worker only");

    ez_dev_watch dev;
    bool dev_on = cfg.dev && ez_dev_watch_start(&dev, &app) == 0;

    tls = cfg.https ? app.tls : NULL;
    int exit_code = 0;
    uint64_t now = ez_now_ms();
    for (unsigned i = 0; i < cfg.workers; i++) {
        slots[i].pid = spawn_worker(&cfg, &app, lfd, rfd, i);
        slots[i].started_ms = now;
        if (slots[i].pid < 0)
            slots[i].pid = 0;
    }
    ez_log(EZ_LOG_INFO, "started %u worker(s)", cfg.workers);

    bool stopping = false;
    uint64_t kill_at = 0;
    for (;;) {
        struct timespec ts = { 0, (dev_on ? 100 : 200) * 1000000L };
        siginfo_t si;
        int sig = sigtimedwait(&set, &si, &ts);
        now = ez_now_ms();

        if (tls && tls->tick && !stopping)
            tls->tick(app.tls_ctx);
        if (dev_on && !stopping && sig < 0) {
            int what = ez_dev_poll(&dev, now);
            if (what == EZ_DEV_RELOAD) {
                ez_log(EZ_LOG_INFO, "--dev: static files changed; reloading pages");
                (void)ez_dev_reload_pages();
            } else if (what == EZ_DEV_RESTART) {
                stop_workers_now(slots, cfg.workers, retiring, &nretiring);
                if (tls && tls->stop)
                    tls->stop(app.tls_ctx);
                ez_dev_exec(&dev, argv, lfd, rfd);
                /* Still here: the new build didn't start. Carry on with this one. */
                if (tls) {
                    ez_tls_start info = { .cert = cfg.tls_cert, .key = cfg.tls_key, .user = NULL,
                                          .workers = cfg.workers, .dev = cfg.dev };
                    if (tls->start(app.tls_ctx, &info) <= 0) {
                        ez_log(EZ_LOG_ERROR, "can't set HTTPS up again; stopping");
                        exit_code = 1;
                        break;
                    }
                }
                now = ez_now_ms();
                for (unsigned i = 0; i < cfg.workers; i++)
                    slots[i].respawn_at = now;
            }
        }

        if ((sig == SIGTERM || sig == SIGINT) && !stopping) {
            stopping = true;
            kill_at = now + cfg.drain_timeout_ms + 2000;
            ez_log(EZ_LOG_INFO, "stopping");
            for (unsigned i = 0; i < cfg.workers; i++)
                if (slots[i].pid > 0)
                    kill(slots[i].pid, SIGTERM);
            for (size_t i = 0; i < nretiring; i++)
                kill(retiring[i], SIGTERM);
        } else if (sig == SIGHUP && !stopping) {
            if (tls && tls->reload && tls->reload(app.tls_ctx) != 0)
                ez_log(EZ_LOG_ERROR, "keeping the certificate already loaded");
            ez_log(EZ_LOG_INFO, "restarting workers");
            for (unsigned i = 0; i < cfg.workers; i++) {
                pid_t fresh = spawn_worker(&cfg, &app, lfd, rfd, i);
                if (fresh <= 0)
                    continue;
                pid_t old = slots[i].pid;
                slots[i].pid = fresh;
                slots[i].started_ms = now;
                if (old > 0) {
                    kill(old, SIGTERM);
                    if (nretiring < MAX_RETIRING)
                        retiring[nretiring++] = old;
                }
            }
        }

        pid_t pid;
        int status;
        while ((pid = waitpid(-1, &status, WNOHANG)) > 0) {
            bool was_retiring = false;
            for (size_t i = 0; i < nretiring; i++) {
                if (retiring[i] == pid) {
                    retiring[i] = retiring[--nretiring];
                    was_retiring = true;
                    break;
                }
            }
            if (was_retiring)
                continue;
            bool was_worker = false;
            for (unsigned i = 0; i < cfg.workers; i++) {
                if (slots[i].pid != pid)
                    continue;
                was_worker = true;
                slots[i].pid = 0;
                if (!stopping) {
                    char why[96];
                    describe_exit(status, why, sizeof why);
                    ez_log(EZ_LOG_WARN, "worker %u (pid %d) %s; restarting it", i, (int)pid, why);
                    bool crash_loop = now - slots[i].started_ms < RESPAWN_MS;
                    slots[i].respawn_at = crash_loop ? now + RESPAWN_MS : now;
                }
                break;
            }
            if (!was_worker && tls && tls->child_exited &&
                tls->child_exited(app.tls_ctx, pid, status) < 0 && !stopping) {
                ez_log(EZ_LOG_ERROR, "HTTPS can't carry on; stopping");
                exit_code = 1;
                stopping = true;
                kill_at = now + cfg.drain_timeout_ms + 2000;
                for (unsigned i = 0; i < cfg.workers; i++)
                    if (slots[i].pid > 0)
                        kill(slots[i].pid, SIGTERM);
                for (size_t i = 0; i < nretiring; i++)
                    kill(retiring[i], SIGTERM);
            }
        }

        if (!stopping) {
            for (unsigned i = 0; i < cfg.workers; i++) {
                if (slots[i].pid == 0 && now >= slots[i].respawn_at) {
                    pid_t fresh = spawn_worker(&cfg, &app, lfd, rfd, i);
                    if (fresh > 0) {
                        slots[i].pid = fresh;
                        slots[i].started_ms = now;
                    } else {
                        slots[i].respawn_at = now + RESPAWN_MS;
                    }
                }
            }
            continue;
        }

        bool any = nretiring > 0;
        for (unsigned i = 0; i < cfg.workers && !any; i++)
            any = slots[i].pid > 0;
        if (!any)
            break;
        if (now >= kill_at) {
            ez_log(EZ_LOG_WARN, "workers didn't stop in time; killing them");
            for (unsigned i = 0; i < cfg.workers; i++)
                if (slots[i].pid > 0)
                    kill(slots[i].pid, SIGKILL);
            for (size_t i = 0; i < nretiring; i++)
                kill(retiring[i], SIGKILL);
            kill_at = now + 1000;
        }
    }

    if (dev_on)
        ez_dev_watch_stop(&dev);
    if (tls && tls->stop)
        tls->stop(app.tls_ctx);
    close(lfd);
    if (rfd >= 0)
        close(rfd);
    ez_pubsub_free();
    ez_app_free(&app);
    ez_log(EZ_LOG_INFO, "stopped");
    return exit_code;

fail_listen:
    close(lfd);
    if (rfd >= 0)
        close(rfd);
fail_tls:
    if (cfg.https && app.tls->stop)
        app.tls->stop(app.tls_ctx);
    ez_app_free(&app);
    return 1;
}
