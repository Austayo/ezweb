/* Coroutines: each request can run on a stack of its own, so a call that has to wait (a database
 * query, a socket) pauses only that request while the worker's event loop serves the others.
 *
 * Switching stacks is a few instructions of assembly on x86-64 and aarch64: save the registers a
 * function must preserve, swap the stack pointer, restore. Elsewhere, and on x86-64 when the
 * kernel has turned on shadow stacks (which a plain stack swap would trip), glibc's swapcontext()
 * does it instead; it's slower, because it also saves the signal mask with a system call.
 *
 * AddressSanitizer has to be told about every switch, or it reports the new stack as an overflow
 * of the old one; that's what the asan_* calls are for. */
#include "ez_internal.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <ucontext.h>
#include <unistd.h>

#if defined(__x86_64__)
#include <sys/syscall.h>
#endif

#if defined(__SANITIZE_ADDRESS__)
#define EZ_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define EZ_ASAN 1
#endif
#endif
#ifndef EZ_ASAN
#define EZ_ASAN 0
#endif

#if EZ_ASAN
#include <sanitizer/asan_interface.h>
#include <sanitizer/common_interface_defs.h>
#define asan_start(save, bottom, size) __sanitizer_start_switch_fiber((save), (bottom), (size))
#define asan_finish(save, bottom, size) __sanitizer_finish_switch_fiber((save), (bottom), (size))
/* A stack given back while frames on it were still live keeps their poison marks; clear them, or
 * the next mapping at that address would see false errors. */
#define asan_forget(p, n) __asan_unpoison_memory_region((p), (n))
#else
#define asan_start(save, bottom, size) ((void)(save), (void)(bottom), (void)(size))
#define asan_finish(save, bottom, size) ((void)(save), (void)(bottom), (void)(size))
#define asan_forget(p, n) ((void)(p), (void)(n))
#endif

#if defined(__x86_64__) || defined(__aarch64__)
#define EZ_CORO_ASM 1
/* Saves the callee-saved registers on the current stack, stores the stack pointer in *save, then
 * loads load as the stack pointer and restores the registers saved there. "Returns" into whatever
 * context load belongs to. */
void ez_ctx_switch(void **save, void *load);
#else
#define EZ_CORO_ASM 0
#endif

#if defined(__x86_64__)
__asm__(".text\n"
        ".globl ez_ctx_switch\n"
        ".hidden ez_ctx_switch\n"
        ".type ez_ctx_switch, @function\n"
        "ez_ctx_switch:\n"
        "    endbr64\n"
        "    pushq %rbp\n"
        "    pushq %rbx\n"
        "    pushq %r12\n"
        "    pushq %r13\n"
        "    pushq %r14\n"
        "    pushq %r15\n"
        "    subq $8, %rsp\n"
        "    stmxcsr (%rsp)\n"  /* SSE rounding mode and exception masks */
        "    fnstcw 4(%rsp)\n"  /* x87 control word */
        "    movq %rsp, (%rdi)\n"
        "    movq %rsi, %rsp\n"
        "    ldmxcsr (%rsp)\n"
        "    fldcw 4(%rsp)\n"
        "    addq $8, %rsp\n"
        "    popq %r15\n"
        "    popq %r14\n"
        "    popq %r13\n"
        "    popq %r12\n"
        "    popq %rbx\n"
        "    popq %rbp\n"
        "    ret\n"
        ".size ez_ctx_switch, .-ez_ctx_switch\n");
#define FRAME_BYTES 72 /* control words, six registers, return address */
#elif defined(__aarch64__)
__asm__(".text\n"
        ".globl ez_ctx_switch\n"
        ".hidden ez_ctx_switch\n"
        ".type ez_ctx_switch, %function\n"
        "ez_ctx_switch:\n"
        "    sub sp, sp, #176\n"
        "    stp x19, x20, [sp, #0]\n"
        "    stp x21, x22, [sp, #16]\n"
        "    stp x23, x24, [sp, #32]\n"
        "    stp x25, x26, [sp, #48]\n"
        "    stp x27, x28, [sp, #64]\n"
        "    stp x29, x30, [sp, #80]\n"
        "    stp d8, d9, [sp, #96]\n"
        "    stp d10, d11, [sp, #112]\n"
        "    stp d12, d13, [sp, #128]\n"
        "    stp d14, d15, [sp, #144]\n"
        "    mrs x9, fpcr\n"
        "    str x9, [sp, #160]\n"
        "    mov x9, sp\n"
        "    str x9, [x0]\n"
        "    mov sp, x1\n"
        "    ldr x9, [sp, #160]\n"
        "    msr fpcr, x9\n"
        "    ldp x19, x20, [sp, #0]\n"
        "    ldp x21, x22, [sp, #16]\n"
        "    ldp x23, x24, [sp, #32]\n"
        "    ldp x25, x26, [sp, #48]\n"
        "    ldp x27, x28, [sp, #64]\n"
        "    ldp x29, x30, [sp, #80]\n"
        "    ldp d8, d9, [sp, #96]\n"
        "    ldp d10, d11, [sp, #112]\n"
        "    ldp d12, d13, [sp, #128]\n"
        "    ldp d14, d15, [sp, #144]\n"
        "    add sp, sp, #176\n"
        "    ret\n"
        ".size ez_ctx_switch, .-ez_ctx_switch\n");
#define FRAME_BYTES 176
#endif

struct ez_coro {
    void *sp;        /* saved stack pointer while suspended (assembly switch) */
    void *caller_sp; /* where ez_coro_yield() goes back to */
    ucontext_t uc, caller_uc; /* the same, for the swapcontext() switch */
    char *map;       /* the mapping: a guard page, then the stack */
    size_t map_size;
    char *stack;     /* lowest usable address */
    size_t stack_size;
    ez_coro_fn fn;
    void *arg;
    bool finished;
    /* AddressSanitizer bookkeeping */
    void *asan_fake;
    const void *caller_bottom;
    size_t caller_size;
    ez_coro *pool_next;
};

static ez_coro *running;   /* the coroutine on the CPU, NULL on the main stack */
static ez_coro *pool;      /* finished coroutines kept for their stacks */
static size_t pool_len;
#define POOL_MAX 64

/* 0 = not decided yet, 1 = assembly, 2 = swapcontext */
static int switch_kind;

static bool shadow_stack_on(void)
{
#if defined(__x86_64__)
#ifndef ARCH_SHSTK_STATUS
#define ARCH_SHSTK_STATUS 0x5005
#endif
    unsigned long features = 0;
    if (syscall(SYS_arch_prctl, ARCH_SHSTK_STATUS, &features) == 0 && (features & 1))
        return true;
#endif
    return false;
}

static bool use_asm(void)
{
    if (switch_kind == 0)
        switch_kind = (EZ_CORO_ASM && !shadow_stack_on()) ? 1 : 2;
    return switch_kind == 1;
}

const char *ez_coro_switch_kind(void)
{
    return use_asm() ? "assembly" : "swapcontext";
}

bool ez_coro_use(const char *kind)
{
    if (running || !kind)
        return false;
    int want;
    if (strcmp(kind, "assembly") == 0) {
        if (!EZ_CORO_ASM || shadow_stack_on())
            return false;
        want = 1;
    } else if (strcmp(kind, "swapcontext") == 0) {
        want = 2;
    } else {
        return false;
    }
    if (want != switch_kind) {
        ez_coro_pool_clear(); /* pooled stacks are laid out for the other kind */
        switch_kind = want;
    }
    return true;
}

__attribute__((noreturn)) static void coro_main(void)
{
    ez_coro *c = running;
    asan_finish(NULL, &c->caller_bottom, &c->caller_size);
    c->fn(c->arg);
    c->finished = true;
    /* NULL: this stack is finished with, so AddressSanitizer can forget its fake frames. */
    asan_start(NULL, c->caller_bottom, c->caller_size);
#if EZ_CORO_ASM
    if (use_asm())
        ez_ctx_switch(&c->sp, c->caller_sp);
    else
#endif
        swapcontext(&c->uc, &c->caller_uc);
    abort(); /* a finished coroutine is never resumed */
}

/* Lays out the stack so that the first switch to it lands in coro_main(). */
static int prepare(ez_coro *c)
{
    c->finished = false;
#if EZ_CORO_ASM
    if (use_asm()) {
        uintptr_t top = ((uintptr_t)(c->stack + c->stack_size)) & ~(uintptr_t)15;
        char *sp = (char *)(top - FRAME_BYTES);
        memset(sp, 0, FRAME_BYTES);
#if defined(__x86_64__)
        uint32_t mxcsr = 0x1F80;   /* round to nearest, all exceptions masked */
        uint16_t fpucw = 0x037F;
        memcpy(sp, &mxcsr, 4);
        memcpy(sp + 4, &fpucw, 2);
        void (*entry)(void) = coro_main;
        memcpy(sp + 56, &entry, sizeof entry); /* the return address, at top - 16 */
#else
        void (*entry)(void) = coro_main;
        memcpy(sp + 88, &entry, sizeof entry); /* x30, the link register */
#endif
        c->sp = sp;
        return 0;
    }
#endif
    if (getcontext(&c->uc) != 0)
        return -1;
    c->uc.uc_stack.ss_sp = c->stack;
    c->uc.uc_stack.ss_size = c->stack_size;
    c->uc.uc_link = NULL;
    makecontext(&c->uc, coro_main, 0);
    return 0;
}

ez_coro *ez_coro_new(size_t stack_size, ez_coro_fn fn, void *arg)
{
    long page = sysconf(_SC_PAGESIZE);
    if (page <= 0)
        page = 4096;
    size_t ps = (size_t)page;
    if (stack_size < 16 * 1024)
        stack_size = 16 * 1024;
    stack_size = (stack_size + ps - 1) / ps * ps;

    ez_coro *c = NULL;
    for (ez_coro **pp = &pool; *pp; pp = &(*pp)->pool_next) {
        if ((*pp)->stack_size == stack_size) {
            c = *pp;
            *pp = c->pool_next;
            pool_len--;
            break;
        }
    }
    if (!c) {
        c = calloc(1, sizeof *c);
        if (!c)
            return NULL;
        c->map_size = stack_size + ps;
        /* MAP_NORESERVE: untouched pages of a stack cost nothing. */
        c->map = mmap(NULL, c->map_size, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK | MAP_NORESERVE, -1, 0);
        if (c->map == MAP_FAILED) {
            free(c);
            return NULL;
        }
        /* The guard page: running off the end of the stack is a crash, not silent corruption. */
        if (mprotect(c->map, ps, PROT_NONE) != 0) {
            munmap(c->map, c->map_size);
            free(c);
            return NULL;
        }
        c->stack = c->map + ps;
        c->stack_size = stack_size;
    }
    c->fn = fn;
    c->arg = arg;
    c->pool_next = NULL;
    if (prepare(c) != 0) {
        munmap(c->map, c->map_size);
        free(c);
        return NULL;
    }
    return c;
}

bool ez_coro_resume(ez_coro *c)
{
    if (!c || c->finished || running)
        return c ? c->finished : true;
    running = c;
    void *fake = NULL;
    asan_start(&fake, c->stack, c->stack_size);
#if EZ_CORO_ASM
    if (use_asm())
        ez_ctx_switch(&c->caller_sp, c->sp);
    else
#endif
        swapcontext(&c->caller_uc, &c->uc);
    asan_finish(fake, NULL, NULL);
    running = NULL;
    return c->finished;
}

void ez_coro_yield(void)
{
    ez_coro *c = running;
    if (!c)
        return;
    asan_start(&c->asan_fake, c->caller_bottom, c->caller_size);
#if EZ_CORO_ASM
    if (use_asm())
        ez_ctx_switch(&c->sp, c->caller_sp);
    else
#endif
        swapcontext(&c->uc, &c->caller_uc);
    asan_finish(c->asan_fake, &c->caller_bottom, &c->caller_size);
}

ez_coro *ez_coro_self(void)
{
    return running;
}

void *ez_coro_arg(const ez_coro *c)
{
    return c ? c->arg : NULL;
}

void ez_coro_free(ez_coro *c)
{
    if (!c)
        return;
    /* A coroutine that never finished may have left AddressSanitizer marks on its stack. */
    if (c->finished && pool_len < POOL_MAX) {
        c->pool_next = pool;
        pool = c;
        pool_len++;
        return;
    }
    asan_forget(c->stack, c->stack_size);
    munmap(c->map, c->map_size);
    free(c);
}

void ez_coro_pool_clear(void)
{
    while (pool) {
        ez_coro *c = pool;
        pool = c->pool_next;
        munmap(c->map, c->map_size);
        free(c);
    }
    pool_len = 0;
}
