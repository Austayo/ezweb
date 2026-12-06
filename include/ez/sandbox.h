/* ezweb - sandboxing the workers.
 *
 * Call ez_sandbox(app) in the setup function and each worker locks itself down as it starts,
 * before it serves anything:
 *
 *   - A seccomp filter refuses (EPERM) what a web worker never needs and an attacker would love:
 *     running programs (execve), starting processes (threads are fine), ptrace and reading other
 *     processes' memory, mounting, namespaces, loading kernel modules, BPF, perf, keyrings,
 *     io_uring, kexec, reboot, swap and setting the clock. Calls for another architecture (32-bit
 *     calls from a 64-bit process) kill the process.
 *   - Landlock (Linux 5.13 and up) limits files to what you allow, plus what the C library needs:
 *     reading /etc, /usr, /lib, /proc/self and /sys/devices/system/cpu, and /dev/null,
 *     /dev/zero, /dev/random and /dev/urandom. Static file mounts are readable automatically, and
 *     database add-ons allow their own files (SQLite: the database's folder).
 *   - The worker can't gain privileges (no_new_privs), and other processes of the same user can't
 *     attach a debugger to it or read its memory (it isn't "dumpable"; this also means no core
 *     dumps).
 *
 * Files opened before the sandbox starts (in setup) stay usable. Anything else a handler opens
 * must be inside a path given to ez_sandbox_allow().
 *
 * When the kernel has no Landlock, workers get the seccomp filter alone and the master says so
 * in the log. --no-sandbox turns the whole thing off for a run, for debugging (gdb and strace
 * need ptrace).
 *
 * Linux only, on x86-64, aarch64 and 32-bit ARM. */
#ifndef EZ_SANDBOX_H
#define EZ_SANDBOX_H

#include "ez.h"

#ifdef __cplusplus
extern "C" {
#endif

enum {
    EZ_SANDBOX_READ = 1,  /* read files, list folders */
    EZ_SANDBOX_WRITE = 2, /* also create, write, truncate, rename and delete; implies READ */
};

/* Sandboxes the workers from now on. Returns 0, or -1 on bad arguments. */
int ez_sandbox(ez_app *app);

/* Lets workers use path (a folder and everything under it, or a single file) when sandboxed.
 * Relative paths are taken from the current directory now. Can be called before or after
 * ez_sandbox(). Returns 0, or -1 if the path can't be opened or there are already 32 of them. */
int ez_sandbox_allow(ez_app *app, const char *path, int access);

/* For add-ons that run a helper process (the TLS add-on's key process): locks the calling process
 * down much further than a worker. Afterwards it can read and write descriptors it already has,
 * poll, use memory, time and random numbers, and exit; it can open files only for reading, and
 * (with Landlock) only under read_paths, a NULL-terminated list that may be empty. Everything else
 * is refused. It can't gain privileges, and isn't dumpable. Returns 0, or -1 after logging why. */
int ez_sandbox_helper(const char *const *read_paths);

#ifdef __cplusplus
}
#endif
#endif
