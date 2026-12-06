/* Sandboxing workers: Landlock for files, a seccomp filter for system calls, no_new_privs and
 * not dumpable. See include/ez/sandbox.h for what it allows.
 *
 * Paths given to ez_sandbox_allow() are opened (O_PATH) in the master during setup, so a typo
 * fails at startup and workers inherit the descriptors. Each worker applies the sandbox to itself
 * as it starts, before it has any threads: Landlock restricts only the calling thread. */
#include "ez_internal.h"

#include "ez/sandbox.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#define MAX_RULES 32

#ifndef CLONE_THREAD
#define CLONE_THREAD 0x00010000
#endif

/* ---- Landlock, spelled out so building doesn't depend on how new the kernel headers are ---- */

#define LL_CREATE_RULESET 444 /* the same number on every architecture */
#define LL_ADD_RULE       445
#define LL_RESTRICT_SELF  446
#define LL_RULESET_VERSION 1u
#define LL_RULE_PATH_BENEATH 1

#define LL_EXECUTE     (1ull << 0)
#define LL_WRITE_FILE  (1ull << 1)
#define LL_READ_FILE   (1ull << 2)
#define LL_READ_DIR    (1ull << 3)
#define LL_REMOVE_DIR  (1ull << 4)
#define LL_REMOVE_FILE (1ull << 5)
#define LL_MAKE_CHAR   (1ull << 6)
#define LL_MAKE_DIR    (1ull << 7)
#define LL_MAKE_REG    (1ull << 8)
#define LL_MAKE_SOCK   (1ull << 9)
#define LL_MAKE_FIFO   (1ull << 10)
#define LL_MAKE_BLOCK  (1ull << 11)
#define LL_MAKE_SYM    (1ull << 12)
#define LL_REFER       (1ull << 13) /* ABI 2 */
#define LL_TRUNCATE    (1ull << 14) /* ABI 3 */
#define LL_IOCTL_DEV   (1ull << 15) /* ABI 5 */
#define LL_SCOPE_ABSTRACT_UNIX (1ull << 0) /* ABI 6 */
#define LL_SCOPE_SIGNAL        (1ull << 1) /* ABI 6 */

struct ll_ruleset_attr {
    uint64_t handled_access_fs;
    uint64_t handled_access_net;
    uint64_t scoped;
};

struct ll_path_beneath {
    uint64_t allowed_access;
    int32_t parent_fd;
} __attribute__((packed));

/* What a rule on a single file (not a folder) may hold. */
#define LL_FILE_RIGHTS (LL_EXECUTE | LL_WRITE_FILE | LL_READ_FILE | LL_TRUNCATE | LL_IOCTL_DEV)
#define LL_READ        (LL_READ_FILE | LL_READ_DIR)
#define LL_WRITE                                                                                \
    (LL_READ | LL_WRITE_FILE | LL_REMOVE_DIR | LL_REMOVE_FILE | LL_MAKE_DIR | LL_MAKE_REG |     \
     LL_MAKE_SOCK | LL_MAKE_FIFO | LL_MAKE_SYM | LL_REFER | LL_TRUNCATE)

/* ---- Recording what's allowed ---- */

struct ez_sandbox {
    bool on;
    size_t nrules;
    struct {
        int fd;
        int access;
    } rules[MAX_RULES];
};

static struct ez_sandbox *sandbox_of(ez_app *app)
{
    if (!app->sandbox)
        app->sandbox = calloc(1, sizeof *app->sandbox);
    return app->sandbox;
}

int ez_sandbox(ez_app *app)
{
    struct ez_sandbox *sb = app ? sandbox_of(app) : NULL;
    if (!sb)
        return -1;
    sb->on = true;
    return 0;
}

int ez_sandbox_allow(ez_app *app, const char *path, int access)
{
    if (!app || !path || !*path || (access & ~(EZ_SANDBOX_READ | EZ_SANDBOX_WRITE)) || !access)
        return -1;
    struct ez_sandbox *sb = sandbox_of(app);
    if (!sb)
        return -1;
    if (sb->nrules == MAX_RULES) {
        ez_log(EZ_LOG_ERROR, "ez_sandbox_allow: no room for %s (at most %d paths)", path, MAX_RULES);
        return -1;
    }
    int fd = open(path, O_PATH | O_CLOEXEC);
    if (fd < 0) {
        ez_log(EZ_LOG_ERROR, "ez_sandbox_allow: can't open %s: %s", path, strerror(errno));
        return -1;
    }
    sb->rules[sb->nrules].fd = fd;
    sb->rules[sb->nrules].access = access;
    sb->nrules++;
    return 0;
}

void ez_sandbox_free(ez_app *app)
{
    if (!app->sandbox)
        return;
    for (size_t i = 0; i < app->sandbox->nrules; i++)
        close(app->sandbox->rules[i].fd);
    free(app->sandbox);
    app->sandbox = NULL;
}

/* ---- Landlock ---- */

static int landlock_abi(void)
{
    long abi = syscall(LL_CREATE_RULESET, NULL, 0, LL_RULESET_VERSION);
    return abi < 0 ? 0 : (int)abi;
}

static uint64_t handled_for(int abi)
{
    uint64_t a = (1ull << 13) - 1; /* ABI 1: execute through make_sym */
    if (abi >= 2)
        a |= LL_REFER;
    if (abi >= 3)
        a |= LL_TRUNCATE;
    if (abi >= 5)
        a |= LL_IOCTL_DEV;
    return a;
}

static int add_rule(int ruleset, int fd, uint64_t access, uint64_t handled)
{
    struct stat st;
    if (fstat(fd, &st) != 0)
        return -1;
    if (!S_ISDIR(st.st_mode))
        access &= LL_FILE_RIGHTS;
    access &= handled;
    if (!access)
        return 0;
    struct ll_path_beneath pb = { .allowed_access = access, .parent_fd = fd };
    return syscall(LL_ADD_RULE, ruleset, LL_RULE_PATH_BENEATH, &pb, 0) == 0 ? 0 : -1;
}

/* What the C library, DNS lookups and TLS libraries read. Missing ones are skipped. */
static const struct {
    const char *path;
    uint64_t access;
} system_paths[] = {
    { "/etc", LL_READ },
    { "/usr", LL_READ },
    { "/lib", LL_READ },
    { "/lib64", LL_READ },
    { "/lib32", LL_READ },
    { "/run/systemd/resolve", LL_READ }, /* where /etc/resolv.conf points under systemd-resolved */
    { "/proc/self", LL_READ },          /* opened in the worker, so it's that worker's own */
    { "/sys/devices/system/cpu", LL_READ },
    { "/dev/null", LL_READ_FILE | LL_WRITE_FILE | LL_TRUNCATE },
    { "/dev/zero", LL_READ_FILE | LL_WRITE_FILE | LL_TRUNCATE },
    { "/dev/random", LL_READ_FILE },
    { "/dev/urandom", LL_READ_FILE },
};

/* Returns 0 when applied, 1 when this kernel has no Landlock, -1 on failure. */
static int apply_landlock(const ez_app *app)
{
    int abi = landlock_abi();
    if (abi <= 0)
        return 1;
    struct ll_ruleset_attr attr = { .handled_access_fs = handled_for(abi) };
    if (abi >= 6)
        attr.scoped = LL_SCOPE_ABSTRACT_UNIX | LL_SCOPE_SIGNAL;
    int rs = (int)syscall(LL_CREATE_RULESET, &attr, sizeof attr, 0);
    if (rs < 0) {
        ez_log(EZ_LOG_ERROR, "sandbox: landlock_create_ruleset: %s", strerror(errno));
        return -1;
    }
    for (size_t i = 0; i < sizeof system_paths / sizeof system_paths[0]; i++) {
        int fd = open(system_paths[i].path, O_PATH | O_CLOEXEC);
        if (fd < 0)
            continue;
        if (add_rule(rs, fd, system_paths[i].access, attr.handled_access_fs) != 0)
            ez_log(EZ_LOG_DEBUG, "sandbox: no rule for %s: %s", system_paths[i].path, strerror(errno));
        close(fd);
    }
    for (size_t i = 0; i < app->nmounts; i++) {
        if (add_rule(rs, app->mounts[i]->dirfd, LL_READ, attr.handled_access_fs) != 0) {
            ez_log(EZ_LOG_ERROR, "sandbox: can't allow a static folder: %s", strerror(errno));
            close(rs);
            return -1;
        }
    }
    if (app->acme_fd >= 0 && add_rule(rs, app->acme_fd, LL_READ, attr.handled_access_fs) != 0) {
        ez_log(EZ_LOG_ERROR, "sandbox: can't allow --acme-dir: %s", strerror(errno));
        close(rs);
        return -1;
    }
    const struct ez_sandbox *sb = app->sandbox;
    for (size_t i = 0; i < sb->nrules; i++) {
        uint64_t access = (sb->rules[i].access & EZ_SANDBOX_WRITE) ? LL_WRITE : LL_READ;
        if (add_rule(rs, sb->rules[i].fd, access, attr.handled_access_fs) != 0) {
            ez_log(EZ_LOG_ERROR, "sandbox: can't allow a path given to ez_sandbox_allow(): %s",
                   strerror(errno));
            close(rs);
            return -1;
        }
    }
    int rc = (int)syscall(LL_RESTRICT_SELF, rs, 0);
    int saved = errno;
    close(rs);
    if (rc != 0) {
        ez_log(EZ_LOG_ERROR, "sandbox: landlock_restrict_self: %s", strerror(saved));
        return -1;
    }
    return 0;
}

/* ---- seccomp ---- */

#if defined(__x86_64__)
#define SB_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define SB_ARCH AUDIT_ARCH_AARCH64
#elif defined(__arm__) && !defined(__ARMEB__)
#define SB_ARCH AUDIT_ARCH_ARM
#endif

#ifdef SB_ARCH
/* Refused with EPERM. Each is guarded: older headers and other architectures lack some. */
static const int denied[] = {
    /* Running programs and starting processes (threads go through clone, checked below). */
#ifdef __NR_execve
    __NR_execve,
#endif
#ifdef __NR_execveat
    __NR_execveat,
#endif
#ifdef __NR_fork
    __NR_fork,
#endif
#ifdef __NR_vfork
    __NR_vfork,
#endif
    /* Other processes' memory. */
#ifdef __NR_ptrace
    __NR_ptrace,
#endif
#ifdef __NR_process_vm_readv
    __NR_process_vm_readv,
#endif
#ifdef __NR_process_vm_writev
    __NR_process_vm_writev,
#endif
#ifdef __NR_kcmp
    __NR_kcmp,
#endif
    /* Mounts, namespaces and changing root. */
#ifdef __NR_mount
    __NR_mount,
#endif
#ifdef __NR_umount2
    __NR_umount2,
#endif
#ifdef __NR_umount
    __NR_umount,
#endif
#ifdef __NR_pivot_root
    __NR_pivot_root,
#endif
#ifdef __NR_chroot
    __NR_chroot,
#endif
#ifdef __NR_fsopen
    __NR_fsopen,
#endif
#ifdef __NR_fsconfig
    __NR_fsconfig,
#endif
#ifdef __NR_fsmount
    __NR_fsmount,
#endif
#ifdef __NR_fspick
    __NR_fspick,
#endif
#ifdef __NR_move_mount
    __NR_move_mount,
#endif
#ifdef __NR_open_tree
    __NR_open_tree,
#endif
#ifdef __NR_mount_setattr
    __NR_mount_setattr,
#endif
#ifdef __NR_setns
    __NR_setns,
#endif
#ifdef __NR_unshare
    __NR_unshare,
#endif
#ifdef __NR_open_by_handle_at
    __NR_open_by_handle_at,
#endif
#ifdef __NR_name_to_handle_at
    __NR_name_to_handle_at,
#endif
    /* The kernel itself. */
#ifdef __NR_init_module
    __NR_init_module,
#endif
#ifdef __NR_finit_module
    __NR_finit_module,
#endif
#ifdef __NR_delete_module
    __NR_delete_module,
#endif
#ifdef __NR_create_module
    __NR_create_module,
#endif
#ifdef __NR_kexec_load
    __NR_kexec_load,
#endif
#ifdef __NR_kexec_file_load
    __NR_kexec_file_load,
#endif
#ifdef __NR_bpf
    __NR_bpf,
#endif
#ifdef __NR_perf_event_open
    __NR_perf_event_open,
#endif
#ifdef __NR_userfaultfd
    __NR_userfaultfd,
#endif
#ifdef __NR_io_uring_setup
    __NR_io_uring_setup, /* its operations would get past this filter */
#endif
#ifdef __NR_io_uring_enter
    __NR_io_uring_enter,
#endif
#ifdef __NR_io_uring_register
    __NR_io_uring_register,
#endif
#ifdef __NR_add_key
    __NR_add_key,
#endif
#ifdef __NR_request_key
    __NR_request_key,
#endif
#ifdef __NR_keyctl
    __NR_keyctl,
#endif
#ifdef __NR_syslog
    __NR_syslog,
#endif
#ifdef __NR_uselib
    __NR_uselib,
#endif
#ifdef __NR_iopl
    __NR_iopl,
#endif
#ifdef __NR_ioperm
    __NR_ioperm,
#endif
    /* The machine. */
#ifdef __NR_reboot
    __NR_reboot,
#endif
#ifdef __NR_swapon
    __NR_swapon,
#endif
#ifdef __NR_swapoff
    __NR_swapoff,
#endif
#ifdef __NR_acct
    __NR_acct,
#endif
#ifdef __NR_quotactl
    __NR_quotactl,
#endif
#ifdef __NR_quotactl_fd
    __NR_quotactl_fd,
#endif
#ifdef __NR_vhangup
    __NR_vhangup,
#endif
#ifdef __NR_settimeofday
    __NR_settimeofday,
#endif
#ifdef __NR_clock_settime
    __NR_clock_settime,
#endif
#ifdef __NR_clock_adjtime
    __NR_clock_adjtime,
#endif
#ifdef __NR_adjtimex
    __NR_adjtimex,
#endif
};

#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define ARG0_LOW (offsetof(struct seccomp_data, args[0]) + 4)
#else
#define ARG0_LOW offsetof(struct seccomp_data, args[0])
#endif

#define EMIT(...) (prog[n++] = (struct sock_filter)__VA_ARGS__)

static int apply_seccomp(void)
{
    struct sock_filter prog[2 * (sizeof denied / sizeof denied[0]) + 16];
    unsigned short n = 0;
    /* Another architecture's calls (32-bit ones from a 64-bit process) would get round the
     * numbers below, so they end the process. */
    EMIT(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)));
    EMIT(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SB_ARCH, 1, 0));
    EMIT(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
    EMIT(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)));
#ifdef __x86_64__
    /* x32 calls: the same architecture, numbers with bit 30 set. */
    EMIT(BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000u, 0, 1));
    EMIT(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM));
#endif
    for (size_t i = 0; i < sizeof denied / sizeof denied[0]; i++) {
        EMIT(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)denied[i], 0, 1));
        EMIT(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM));
    }
    /* clone: threads yes, processes no. */
    EMIT(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_clone, 0, 4));
    EMIT(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, ARG0_LOW));
    EMIT(BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, CLONE_THREAD, 0, 1));
    EMIT(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    EMIT(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM));
#ifdef __NR_clone3
    /* clone3 passes its flags in memory, out of a filter's reach. "Not implemented" makes the C
     * library fall back to clone. */
    EMIT(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_clone3, 0, 1));
    EMIT(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS));
#endif
    EMIT(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));

    struct sock_fprog fprog = { .len = n, .filter = prog };
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &fprog) == 0)
        return 0;
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &fprog, 0, 0) == 0) /* kernels before 3.17 */
        return 0;
    ez_log(EZ_LOG_ERROR, "sandbox: can't install the seccomp filter: %s", strerror(errno));
    return -1;
}

/* Helper processes (ez_sandbox_helper): only these calls are allowed, everything else is refused. */
static const int helper_allowed[] = {
    __NR_read, __NR_write, __NR_readv, __NR_writev, __NR_pread64, __NR_close, __NR_lseek,
    __NR_fstat, __NR_recvmsg, __NR_sendmsg, __NR_recvfrom, __NR_sendto, __NR_ppoll,
    __NR_epoll_pwait, __NR_epoll_ctl, __NR_epoll_create1, __NR_fcntl, __NR_mmap, __NR_munmap,
    __NR_mremap, __NR_mprotect, __NR_madvise, __NR_brk, __NR_futex, __NR_getrandom,
    __NR_clock_gettime, __NR_clock_nanosleep, __NR_nanosleep, __NR_gettimeofday, __NR_getpid,
    __NR_gettid, __NR_getppid, __NR_getuid, __NR_geteuid, __NR_getgid, __NR_getegid,
    __NR_rt_sigreturn, __NR_rt_sigprocmask, __NR_rt_sigaction, __NR_sigaltstack,
    __NR_restart_syscall, __NR_exit, __NR_exit_group, __NR_tgkill, __NR_sched_yield,
    __NR_prlimit64,
#ifdef __NR_newfstatat
    __NR_newfstatat,
#endif
#ifdef __NR_fstatat64
    __NR_fstatat64,
#endif
#ifdef __NR_fstat64
    __NR_fstat64,
#endif
#ifdef __NR_statx
    __NR_statx,
#endif
#ifdef __NR_poll
    __NR_poll,
#endif
#ifdef __NR_epoll_wait
    __NR_epoll_wait,
#endif
#ifdef __NR_epoll_pwait2
    __NR_epoll_pwait2,
#endif
#ifdef __NR_fcntl64
    __NR_fcntl64,
#endif
#ifdef __NR_mmap2
    __NR_mmap2,
#endif
#ifdef __NR__llseek
    __NR__llseek,
#endif
#ifdef __NR_sigreturn
    __NR_sigreturn,
#endif
#ifdef __NR_futex_time64
    __NR_futex_time64,
#endif
#ifdef __NR_clock_gettime64
    __NR_clock_gettime64,
#endif
#ifdef __NR_clock_nanosleep_time64
    __NR_clock_nanosleep_time64,
#endif
#ifdef __NR_ppoll_time64
    __NR_ppoll_time64,
#endif
#ifdef __NR_getuid32
    __NR_getuid32, __NR_geteuid32, __NR_getgid32, __NR_getegid32,
#endif
#ifdef __NR_ugetrlimit
    __NR_ugetrlimit,
#endif
};

#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define ARG2_LOW (offsetof(struct seccomp_data, args[2]) + 4)
#else
#define ARG2_LOW offsetof(struct seccomp_data, args[2])
#endif

static int apply_helper_seccomp(void)
{
    struct sock_filter prog[2 * (sizeof helper_allowed / sizeof helper_allowed[0]) + 16];
    unsigned short n = 0;
    EMIT(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)));
    EMIT(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SB_ARCH, 1, 0));
    EMIT(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
    EMIT(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)));
#ifdef __x86_64__
    EMIT(BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000u, 0, 1));
    EMIT(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM));
#endif
    /* openat: for reading only. */
    EMIT(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_openat, 0, 4));
    EMIT(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, ARG2_LOW));
    EMIT(BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND, 0, 1));
    EMIT(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM));
    EMIT(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    for (size_t i = 0; i < sizeof helper_allowed / sizeof helper_allowed[0]; i++) {
        EMIT(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)helper_allowed[i], 0, 1));
        EMIT(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    }
    EMIT(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM));

    struct sock_fprog fprog = { .len = n, .filter = prog };
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &fprog) == 0 ||
        prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &fprog, 0, 0) == 0)
        return 0;
    ez_log(EZ_LOG_ERROR, "sandbox: can't install the seccomp filter: %s", strerror(errno));
    return -1;
}
#endif

/* ---- Putting it together ---- */

int ez_sandbox_apply(const ez_app *app)
{
    if (!app->sandbox || !app->sandbox->on)
        return 0;
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        ez_log(EZ_LOG_ERROR, "sandbox: PR_SET_NO_NEW_PRIVS: %s", strerror(errno));
        return -1;
    }
    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    if (apply_landlock(app) < 0)
        return -1;
#ifdef SB_ARCH
    if (apply_seccomp() != 0)
        return -1;
#endif
    return 0;
}

int ez_sandbox_helper(const char *const *read_paths)
{
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        ez_log(EZ_LOG_ERROR, "sandbox: PR_SET_NO_NEW_PRIVS: %s", strerror(errno));
        return -1;
    }
    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    int abi = landlock_abi();
    if (abi > 0) {
        struct ll_ruleset_attr attr = { .handled_access_fs = handled_for(abi) };
        if (abi >= 6)
            attr.scoped = LL_SCOPE_ABSTRACT_UNIX | LL_SCOPE_SIGNAL;
        int rs = (int)syscall(LL_CREATE_RULESET, &attr, sizeof attr, 0);
        if (rs < 0) {
            ez_log(EZ_LOG_ERROR, "sandbox: landlock_create_ruleset: %s", strerror(errno));
            return -1;
        }
        for (size_t i = 0; read_paths && read_paths[i]; i++) {
            int fd = open(read_paths[i], O_PATH | O_CLOEXEC);
            if (fd < 0 || add_rule(rs, fd, LL_READ, attr.handled_access_fs) != 0) {
                ez_log(EZ_LOG_ERROR, "sandbox: can't allow %s: %s", read_paths[i], strerror(errno));
                if (fd >= 0)
                    close(fd);
                close(rs);
                return -1;
            }
            close(fd);
        }
        int rc = (int)syscall(LL_RESTRICT_SELF, rs, 0);
        int saved = errno;
        close(rs);
        if (rc != 0) {
            ez_log(EZ_LOG_ERROR, "sandbox: landlock_restrict_self: %s", strerror(saved));
            return -1;
        }
    }
#ifdef SB_ARCH
    if (apply_helper_seccomp() != 0)
        return -1;
#endif
    return 0;
}

void ez_sandbox_report(const ez_app *app, bool disabled)
{
    if (!app->sandbox || !app->sandbox->on)
        return;
    if (disabled) {
        ez_log(EZ_LOG_WARN, "--no-sandbox: workers run without their sandbox");
        return;
    }
    int abi = landlock_abi();
#ifdef SB_ARCH
    const char *filter = "a seccomp filter";
#else
    const char *filter = NULL;
    ez_log(EZ_LOG_WARN, "sandbox: no seccomp filter for this architecture");
#endif
    if (abi > 0)
        ez_log(EZ_LOG_INFO, "sandboxing workers: %s%sLandlock (ABI %d)", filter ? filter : "",
               filter ? " and " : "", abi);
    else
        ez_log(EZ_LOG_WARN, "sandbox: this kernel has no Landlock (Linux 5.13+, enabled with lsm=landlock); "
                            "files aren't restricted%s", filter ? ", only system calls" : "");
}
