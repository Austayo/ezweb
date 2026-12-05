/*
 * WebSockets (RFC 6455), and publishing messages to them from any worker.
 *
 * A route handler turns its request into a WebSocket with ez_ws_accept(); from then on the
 * connection belongs to the callbacks:
 *
 *   static void on_message(ez_ws *ws, const char *data, size_t len, bool text)
 *   {
 *       ez_ws_send(ws, data, len, text);                 // echo it back
 *   }
 *   static const ez_ws_events echo = { .message = on_message };
 *
 *   static int chat(ez_req *req, ez_res *res, void *ctx)
 *   {
 *       return ez_ws_accept(req, res, &echo, NULL);
 *   }
 *
 * Callbacks run like handlers: in coroutine mode each runs on a stack of its own and may wait
 * (database queries, ez_wait_fd()); messages from one client are delivered one at a time, in
 * order. Sending only queues the message, so it never waits and is safe from anywhere in the
 * worker, including other connections' callbacks and ordinary HTTP handlers.
 *
 * Every worker is a separate process with its own connections. To reach clients on all of them,
 * subscribe connections to topics and publish to a topic from anywhere: ez_ws_publish() hands the
 * message to every worker through shared memory.
 */
#ifndef EZ_WEBSOCKET_H
#define EZ_WEBSOCKET_H

#include <ez/ez.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ez_ws ez_ws;

typedef struct ez_ws_events {
    /* Once the connection is open. May be NULL. */
    void (*open)(ez_ws *ws);
    /* A complete message: text (checked to be UTF-8) or binary. data is valid during the call.
     * Messages may be up to --max-body-bytes long; a bigger one closes the connection (1009). */
    void (*message)(ez_ws *ws, const char *data, size_t len, bool text);
    /* When the connection has gone, with the close code (1000 normal, 1001 going away, 1006 lost
     * without a closing handshake, ...). ws is freed afterwards. Runs on the worker's own stack, so
     * it must not wait. May be NULL. */
    void (*close)(ez_ws *ws, int code);
    /* A subprotocol to agree on, when the client offers it in Sec-WebSocket-Protocol. May be NULL. */
    const char *protocol;
    /* Accept pages from other sites. Off by default, because browsers send cookies along with a
     * WebSocket handshake from any site: without this check, another site's page could talk to the
     * server as the signed-in user. */
    bool any_origin;
} ez_ws_events;

/* In a GET handler: takes the WebSocket handshake and answers 101. events must stay valid while
 * the connection lasts (a static struct is usual). A request that isn't a valid handshake gets 400
 * (or 426 for a protocol version other than 13), and one from another site's page 403. Returns 0
 * either way, so a handler can end with `return ez_ws_accept(...)`; -1 only for a bad argument or
 * out of memory. */
int ez_ws_accept(ez_req *req, ez_res *res, const ez_ws_events *events, void *ctx);

void *ez_ws_ctx(const ez_ws *ws);
void ez_ws_set_ctx(ez_ws *ws, void *ctx);
/* The client's address, as ez_req_client_ip() gave it during the handshake. */
const char *ez_ws_client_ip(const ez_ws *ws);
/* The subprotocol agreed on, or NULL. */
const char *ez_ws_protocol(const ez_ws *ws);

/* Queues a message. Returns 0, or -1 when the connection is closing or the client has fallen so far
 * behind that its queue is full (16 MiB, the same limit as a response). */
int ez_ws_send(ez_ws *ws, const void *data, size_t len, bool text);
int ez_ws_send_text(ez_ws *ws, const char *text);
/* Starts the closing handshake with code (1000 for a normal close) and a short reason (may be
 * NULL). The close callback runs once the connection is gone. Returns 0, or -1 if already closing. */
int ez_ws_close(ez_ws *ws, int code, const char *reason);

/* Calls fn for each open WebSocket in this worker process. */
void ez_ws_each(void (*fn)(ez_ws *ws, void *arg), void *arg);

/* Topics: names of up to 63 bytes. A connection can be in up to 8. 0, or -1 when full or too long. */
int ez_ws_subscribe(ez_ws *ws, const char *topic);
int ez_ws_unsubscribe(ez_ws *ws, const char *topic);
/* Sends a message to every WebSocket subscribed to topic, in every worker. Works from any handler
 * or callback. Messages are delivered in the order they were published. Returns 0, or -1 when the
 * message is too big (over 64 KB) or called outside a running server. */
int ez_ws_publish(const char *topic, const void *data, size_t len, bool text);

#ifdef __cplusplus
}
#endif
#endif
