/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Static Linux thread probe. Pass a second argument "direct" only when
 * running outside the proxy to check the harness against native Linux. */
#include <asm/unistd.h>
#include <linux/sched.h>
#include "raw.h"

/* The child has no copy of the caller's stack frame. Enter child() before
 * returning to C. The parent keeps its original stack and return address. */
extern long spawn(long nr, long a, long b, long c, long d, long e);
#ifdef __aarch64__
asm(".global _start\n_start: mov x0, sp\nb entry\n"
    "spawn: mov x8, x0\nmov x0, x1\nmov x1, x2\nmov x2, x3\n"
    "mov x3, x4\nmov x4, x5\nsvc 0\ncbz x0, child\nret");
#else
asm(".global _start\n_start: mov %rsp, %rdi\ncall entry\n"
    "spawn: mov %rdi,%rax\nmov %rsi,%rdi\nmov %rdx,%rsi\nmov %rcx,%rdx\n"
    "mov %r8,%r10\nmov %r9,%r8\nsyscall\ntest %rax,%rax\njnz 1f\ncall child\n1: ret");
#endif

enum { WAIT = 0, WAKE = 1, WAIT_BITSET = 9, WAKE_BITSET = 10 };
enum role { QUICK, LEFT, RIGHT, READER, WRITER, GROUP, SIGNAL, LAST, BLOCK };
enum failure { VALID, BAD_STACK, AT_LIMIT };
struct thread {
    struct thread *self;
    int parent_tid, child_tid, observed_tid, ready;
    enum role role;
    char stack[32768] __attribute__((aligned(16)));
};
static struct thread threads[2];
static int release;
static long pid;

static __attribute__((noreturn)) void finish(int code)
{
    sys(exit, code, 0, 0);
    __builtin_unreachable();
}

static __attribute__((noreturn)) void fail(int line)
{
    char msg[] = "threads.c:000\n";
    for (int i = 12; i >= 10; --i, line /= 10)
        msg[i] += line % 10;
    sys(write, 2, msg, sizeof(msg) - 1);
    sys(exit_group, 99, 0, 0);
    __builtin_unreachable();
}

#undef check
#define check(expr) do { if (!(expr)) fail(__LINE__); } while (0)

static struct thread *tls(void)
{
    struct thread *p;
#ifdef __aarch64__
    asm volatile("mrs %0, tpidr_el0" : "=r"(p));
#else
    asm volatile("mov %%fs:0, %0" : "=r"(p));
#endif
    return p;
}

static void wait_for(int *word, int value, int bit)
{
    for (;;) {
        int old = __atomic_load_n(word, __ATOMIC_ACQUIRE);
        if (old == value)
            return;
        long rc = call(__NR_futex, (long)word, bit ? WAIT_BITSET : WAIT, old, 0, 0, bit);
        check(!rc || rc == -11 || rc == -4);
    }
}

static void notify(int *word, int bit)
{
    __atomic_store_n(word, 1, __ATOMIC_RELEASE);
    check(call(__NR_futex, (long)word, bit ? WAKE_BITSET : WAKE, 2, 0, 0, bit) >= 0);
}

/* Allow the reader to enter its blocking syscall, or the leader to exit.
 * The harness withholds input until the writer has actually made progress. */
static void delay(void)
{
    int word = 0;
    long timeout[] = {0, 30000000};
    check(call(__NR_futex, (long)&word, WAIT, 0, (long)timeout, 0, 0) == -110);
}

void child(void)
{
    struct thread *t = tls();
    check(t == &threads[0] || t == &threads[1]);
    char buf[8];
    check((long)buf >= (long)t->stack && (long)(buf + sizeof(buf)) <= (long)(t->stack + sizeof(t->stack)));
    int tid = sys(gettid, 0, 0, 0);
    check(tid > 0 && t->child_tid == tid);
    __atomic_store_n(&t->observed_tid, tid, __ATOMIC_RELEASE);
    if (t->role == QUICK)
        finish(0);
    if (t->role == BLOCK) {
        sys(read, 0, buf, 1);
        fail(__LINE__);
    }
    check(sys(getpid, 0, 0, 0) == pid);
    if (t->role == LAST) {
        delay();
        check(sys(write, 1, "last", 4) == 4);
        finish(47);
    }
    notify(&t->ready, 0);
    if (t->role == LEFT || t->role == RIGHT) {
        wait_for(&release, 1, 1);
        check(tls() == t && t->child_tid == sys(gettid, 0, 0, 0));
        if (t->role == LEFT) {
            check(sys(write, 2, "shared", 6) == 6);
            check(!sys(close, 2, 0, 0));
        }
        finish(23);
    }
    if (t->role == READER) {
        check(sys(read, 0, buf, sizeof(buf)) == sizeof(buf));
        check(sys(write, 1, buf, sizeof(buf)) == sizeof(buf));
        finish(0);
    }
    /* Do not kill the parent before it has received both clone results. */
    wait_for(&release, 1, 1);
    delay();
    check(sys(write, 1, "waiting\n", 8) == 8);
    if (t->role == GROUP)
        sys(exit_group, 45, 0, 0);
    if (t->role == SIGNAL) {
        long page = call(__NR_mmap, 0, 4096, 0, 0x22, -1, 0);
        check(page > 0);
        *(volatile char *)page = 1;
    }
    check(t->role == WRITER);
    finish(0);
}

static void start(int index, enum role role, int use_clone3, enum failure failure)
{
    struct thread *t = &threads[index];
    t->self = t;
    t->role = role;
    t->ready = t->observed_tid = 0;
    t->parent_tid = t->child_tid = -1;
    long flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD |
                 CLONE_SYSVSEM | CLONE_SETTLS | CLONE_PARENT_SETTID |
                 CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID;
    long ret;
    if (use_clone3) {
        struct clone_args args = {
            .flags = flags, .stack = (long)t->stack,
            .stack_size = failure == BAD_STACK ? 0 : sizeof(t->stack),
            .tls = (long)t, .parent_tid = (long)&t->parent_tid, .child_tid = (long)&t->child_tid,
        };
        ret = spawn(__NR_clone3, (long)&args, sizeof(args), 0, 0, 0);
    } else {
        long top = (long)(t->stack + sizeof(t->stack));
        /* Linux permits the obsolete DETACHED bit only with legacy clone. */
#ifdef __aarch64__
        ret = spawn(__NR_clone, flags | CLONE_DETACHED, top, (long)&t->parent_tid, (long)t, (long)&t->child_tid);
#else
        ret = spawn(__NR_clone, flags | CLONE_DETACHED, top, (long)&t->parent_tid, (long)&t->child_tid, (long)t);
#endif
    }
    if (failure != VALID) {
        check(ret == (failure == BAD_STACK ? -22 : -11));
        check(t->parent_tid == -1 && t->child_tid == -1);
        return;
    }
    check(ret > 0 && ret == t->parent_tid && ret != sys(gettid, 0, 0, 0));
}

static void join(int index)
{
    struct thread *t = &threads[index];
    /* The kernel wakes a shared futex on CLONE_CHILD_CLEARTID. The child
     * can have exited before the parent even receives the clone result. */
    wait_for(&t->child_tid, 0, 0);
    check(__atomic_load_n(&t->observed_tid, __ATOMIC_ACQUIRE) == t->parent_tid);
}

void entry(long *stack)
{
    char **argv = (char **)(stack + 1);
    if (*stack == 1) {
#ifdef EARLY_EXIT
        /* The harness holds the parent's reply until it observes child exit. */
        start(0, QUICK, 0, VALID);
        check(__atomic_load_n(&threads[0].child_tid, __ATOMIC_ACQUIRE) == 0);
        join(0);
        finish(48);
#else
        /* Explicit launcher cancellation probe. Both reads remain in flight. */
        char byte;
        start(0, BLOCK, 0, VALID);
        sys(read, 0, &byte, 1);
        fail(__LINE__);
#endif
    }
    check(*stack == 2 || *stack == 3);
    pid = sys(getpid, 0, 0, 0);
    check(pid > 0 && pid == sys(gettid, 0, 0, 0));
    char mode = argv[1][0];
    if (mode == 'b') {
        start(0, LEFT, 0, VALID);
        start(1, RIGHT, 1, VALID);
        wait_for(&threads[0].ready, 1, 0);
        wait_for(&threads[1].ready, 1, 0);
        check(threads[0].parent_tid != threads[1].parent_tid);
        notify(&release, 1);
        join(0);
        join(1);
        check(sys(write, 2, "closed", 6) == -9);
        check(sys(write, 1, "joined", 6) == 6);
        finish(42);
    }
    if (mode == 'q') {
        for (int i = 0; i < 24; ++i) {
            start(0, QUICK, 1, BAD_STACK);
            start(0, QUICK, i & 1, VALID);
            join(0);
        }
        check(sys(write, 1, "retried", 7) == 7);
        finish(43);
    }
    if (mode == 'r') {
        for (int i = 0; i < 24; ++i)
            start(0, QUICK, i & 1, AT_LIMIT);
        check(sys(write, 1, "rollback", 8) == 8);
        finish(49);
    }
    if (mode == 'l') {
        start(0, LAST, 1, VALID);
        finish(46);
    }
    check(mode == 'i' || mode == 'g' || mode == 's');
    start(0, READER, 0, VALID);
    wait_for(&threads[0].ready, 1, 0);
    start(1, mode == 'g' ? GROUP : mode == 's' ? SIGNAL : WRITER, 1, VALID);
    notify(&release, 1);
    join(1);
    join(0);
    check(mode == 'i');
    finish(44);
}
