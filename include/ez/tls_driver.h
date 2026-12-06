/*
 * For writing an ezweb TLS driver. Apps don't need this header; they use the add-on's own (the
 * OpenSSL add-on's is <ez/tls.h>).
 *
 * The server has no TLS code of its own. A driver hands itself over with ez_tls_driver_set()
 * during setup, and the server calls it at fixed points:
 *
 *   In the master, before it switches to --user (so still as root if started as root):
 *     start()         with the certificate and key paths from the command line. Returns 1 when
 *                     HTTPS is on, 0 to serve plain HTTP, or -1 to stop the server.
 *   In the master, around each worker it forks: fork_prepare(), then fork_child() in the new
 *   worker (before its sandbox) and fork_parent() in the master, even when the fork failed.
 *   In the master's loop: tick() a few times a second; reload() on SIGHUP, before new workers
 *   replace the old ones; child_exited() for a child process the server didn't start; stop() as
 *   the server stops, and before a --dev restart (start() runs again if the restart fails).
 *
 *   In a worker, for each connection on the HTTPS port: accept(), then handshake() until it's
 *   done, then read(), write() and, if the driver has it, sendfile(); shutdown() before the server
 *   stops sending, and free() at the end.
 *
 * Connection calls never block. They return a byte count, or one of the EZ_TLS_ codes below.
 */
#ifndef EZ_TLS_DRIVER_H
#define EZ_TLS_DRIVER_H

#include "ez.h"

#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    EZ_TLS_FAIL = -1,       /* the connection is broken: close it */
    EZ_TLS_WANT_READ = -2,  /* call again when the socket is readable */
    EZ_TLS_WANT_WRITE = -3, /* call again when the socket is writable */
    EZ_TLS_CLOSED = -4,     /* read(): the client closed the connection */
    EZ_TLS_NOT_TLS = -5,    /* handshake(): the client sent a plain HTTP request */
    EZ_TLS_NO_SENDFILE = -6 /* sendfile(): not on this connection; use write() */
};

typedef struct ez_tls_start {
    const char *cert; /* --tls-cert, or NULL */
    const char *key;  /* --tls-key, or NULL */
    const char *user; /* --user (the master switches to it after start()), or NULL */
    unsigned workers;
    bool dev; /* --dev */
} ez_tls_start;

typedef struct ez_tls_driver {
    const char *name;

    /* The master. ctx is what was given to ez_tls_driver_set(). */
    int (*start)(void *ctx, const ez_tls_start *info);
    int (*fork_prepare)(void *ctx, unsigned idx); /* 0, or -1 to skip starting this worker */
    void (*fork_child)(void *ctx, unsigned idx);
    void (*fork_parent)(void *ctx, unsigned idx);
    void (*tick)(void *ctx);
    int (*reload)(void *ctx); /* 0, or -1 after logging why (the old certificate stays) */
    /* 0 when pid isn't the driver's, 1 when it was and the driver has dealt with it, or -1 when
     * it was and the server can't carry on: it stops, with exit status 1. */
    int (*child_exited)(void *ctx, pid_t pid, int status);
    void (*stop)(void *ctx);

    /* A worker. accept() takes a connected, non-blocking socket and returns the connection's
     * state, or NULL on failure; it doesn't take ownership of fd. */
    void *(*accept)(void *ctx, int fd);
    int (*handshake)(void *conn); /* 0 when done */
    ssize_t (*read)(void *conn, void *buf, size_t n);
    ssize_t (*write)(void *conn, const void *buf, size_t n);
    /* Optional: sends n bytes of fd from off, encrypted by the kernel (kernel TLS). */
    ssize_t (*sendfile)(void *conn, int fd, off_t off, size_t n);
    bool (*pending)(void *conn); /* decrypted input is waiting that the socket won't announce */
    void (*shutdown)(void *conn); /* sends close_notify, if it can without waiting */
    void (*free)(void *conn);
    /* Optional: the protocol and cipher, such as "TLSv1.3 TLS_AES_128_GCM_SHA256", for logs. */
    void (*describe)(void *conn, char *out, size_t n);
} ez_tls_driver;

/* Hands the app's HTTPS over to drv. Returns 0, or -1 when another driver already has it. */
int ez_tls_driver_set(ez_app *app, const ez_tls_driver *drv, void *ctx);

#ifdef __cplusplus
}
#endif
#endif
