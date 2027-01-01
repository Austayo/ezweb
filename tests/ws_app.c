/* A test app for WebSockets. Used by ws_test.c.
 *
 * Environment: WS_MODE=coroutine for coroutine mode. */
#include <ez/ez.h>
#include <ez/websocket.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/timerfd.h>
#include <unistd.h>

/* Every close is announced on the "events" topic, so the test can see the codes from any worker. */
static void announce_close(ez_ws *ws, int code)
{
    (void)ws;
    char msg[32];
    snprintf(msg, sizeof msg, "closed %d", code);
    ez_ws_publish("events", msg, strlen(msg), true);
}

/* /echo: says hello with its worker's pid, then echoes. */
static void echo_open(ez_ws *ws)
{
    char msg[64];
    snprintf(msg, sizeof msg, "hello %d %s", (int)getpid(), ez_ws_protocol(ws) ? ez_ws_protocol(ws) : "-");
    ez_ws_send_text(ws, msg);
}

static void echo_message(ez_ws *ws, const char *data, size_t len, bool text)
{
    if (text && len == 3 && memcmp(data, "bye", 3) == 0) {
        ez_ws_close(ws, 4000, "bye now");
        return;
    }
    ez_ws_send(ws, data, len, text);
}

static const ez_ws_events echo_events = { .open = echo_open, .message = echo_message, .close = announce_close };
static const ez_ws_events proto_events = { .open = echo_open, .message = echo_message, .close = announce_close,
                                           .protocol = "chat.v1" };
static const ez_ws_events any_events = { .open = echo_open, .message = echo_message, .close = announce_close,
                                         .any_origin = true };

/* /chat: whatever one client says goes to every client, on every worker. */
static void chat_open(ez_ws *ws)
{
    ez_ws_subscribe(ws, "room");
    echo_open(ws);
}

static void chat_message(ez_ws *ws, const char *data, size_t len, bool text)
{
    (void)ws;
    ez_ws_publish("room", data, len, text);
}

static const ez_ws_events chat_events = { .open = chat_open, .message = chat_message };

/* /monitor: hears the "events" topic. */
static void monitor_open(ez_ws *ws)
{
    ez_ws_subscribe(ws, "events");
    ez_ws_send_text(ws, "watching");
}

static void ignore(ez_ws *ws, const char *data, size_t len, bool text)
{
    (void)ws;
    (void)data;
    (void)len;
    (void)text;
}

static const ez_ws_events monitor_events = { .open = monitor_open, .message = ignore };

/* /slow: each message waits 300 ms (coroutine mode only), then answers. */
static void slow_message(ez_ws *ws, const char *data, size_t len, bool text)
{
    (void)text;
    int fd = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC | TFD_NONBLOCK);
    struct itimerspec its = { .it_value = { 0, 300 * 1000000L } };
    timerfd_settime(fd, 0, &its, NULL);
    ez_wait_fd(fd, EZ_IO_READ, 5000);
    close(fd);
    char msg[128];
    snprintf(msg, sizeof msg, "slow %.*s", (int)(len < 100 ? len : 100), data);
    ez_ws_send_text(ws, msg);
}

static const ez_ws_events slow_events = { .message = slow_message };

/* /flood: more than the socket takes at once, a wait of 300 ms, and a little more (coroutine mode only). */
static void flood_message(ez_ws *ws, const char *data, size_t len, bool text)
{
    size_t n = 8u << 20;
    char *big = malloc(n);
    if (!big)
        return;
    memset(big, 'x', n);
    ez_ws_send(ws, big, n, true);
    free(big);
    slow_message(ws, data, len, text);
}

static const ez_ws_events flood_events = { .message = flood_message, .close = announce_close };

static int ws_route(ez_req *req, ez_res *res, void *ctx)
{
    return ez_ws_accept(req, res, ctx, NULL);
}

static void count_one(ez_ws *ws, void *arg)
{
    (void)ws;
    (*(int *)arg)++;
}

static int count_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)req;
    (void)ctx;
    int n = 0;
    ez_ws_each(count_one, &n);
    return ez_res_printf(res, "%d\n", n);
}

static int announce_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    ez_str text;
    if (!ez_req_query(req, "text", &text))
        return ez_res_error(res, 400);
    return ez_res_puts(res, ez_ws_publish("room", text.ptr, text.len, true) == 0 ? "sent\n" : "failed\n");
}

static int fast_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)req;
    (void)ctx;
    return ez_res_puts(res, "fast\n");
}

static int hold_page(ez_req *req, ez_res *res, void *ctx)
{
    (void)ctx;
    ez_str ms;
    char num[16] = "0";
    if (ez_req_query(req, "ms", &ms) && ms.len < sizeof num)
        snprintf(num, sizeof num, "%.*s", (int)ms.len, ms.ptr);
    long v = atol(num);
    usleep((useconds_t)v * 1000);
    return ez_res_printf(res, "%d\n", (int)getpid());
}

static int setup(ez_app *app)
{
    const char *mode = getenv("WS_MODE");
    if (mode && strcmp(mode, "coroutine") == 0 && ez_set_run_mode(app, EZ_RUN_COROUTINE, 0) != 0)
        return -1;
    struct {
        const char *path;
        ez_handler fn;
        const void *ctx;
    } routes[] = {
        { "/echo", ws_route, &echo_events },       { "/proto", ws_route, &proto_events },
        { "/any", ws_route, &any_events },         { "/chat", ws_route, &chat_events },
        { "/monitor", ws_route, &monitor_events }, { "/slow", ws_route, &slow_events },
        { "/flood", ws_route, &flood_events },
        { "/count", count_page, NULL },            { "/announce", announce_page, NULL },
        { "/fast", fast_page, NULL },              { "/hold", hold_page, NULL },
    };
    for (size_t i = 0; i < sizeof routes / sizeof routes[0]; i++)
        if (ez_route(app, EZ_GET, routes[i].path, routes[i].fn, (void *)routes[i].ctx) != 0)
            return -1;
    return 0;
}

int main(int argc, char **argv)
{
    return ez_main(argc, argv, setup);
}
