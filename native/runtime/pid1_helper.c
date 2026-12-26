/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/*
 * Freestanding, no-libc static ELF64 PID 1 anchor ("uk-pid1") embedded inside
 * libunkernel.so on Linux (x86_64 and AArch64).
 *
 * Responsibilities:
 *   1. Occupy PID 1 in a flat Level-1 Host PID namespace with strictly 1 thread.
 *   2. Promptly reap orphaned descendants via signalfd(SIGCHLD) + wait4(-1, WNOHANG).
 *   3. Listen on control socket FD 3 for an optional UKN_PID1_TAKEOVER message
 *      (SCM_RIGHTS carrying exe_fd, report_fd, session_fd + packed argv/envp)
 *      when Guest PID 1 itself executes a Native binary. If anything fails before
 *      execveat succeeds, report errno on report_fd, roll back, and stay alive
 *      as PID 1 so sibling Native processes in the pidns are never disrupted.
 */
#include <stddef.h>
#include <stdint.h>

#ifdef __x86_64__
#define SYS_read        0
#define SYS_write       1
#define SYS_close       3
#define SYS_mmap        9
#define SYS_munmap      11
#define SYS_rt_sigaction   13
#define SYS_rt_sigprocmask 14
#define SYS_ioctl       16
#define SYS_recvmsg     47
#define SYS_wait4       61
#define SYS_fcntl       72
#define SYS_prctl       157
#define SYS_exit_group  231
#define SYS_ppoll       271
#define SYS_signalfd4   289
#define SYS_execveat    322

static inline long raw_sc6(long nr, long a0, long a1, long a2, long a3, long a4, long a5)
{
    long ret;
    register long r10 __asm__("r10") = a3;
    register long r8  __asm__("r8")  = a4;
    register long r9  __asm__("r9")  = a5;
    __asm__ volatile("syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory");
    return ret;
}
#elif defined(__aarch64__)
#define SYS_fcntl       25
#define SYS_ioctl       29
#define SYS_close       57
#define SYS_read        63
#define SYS_write       64
#define SYS_ppoll       73
#define SYS_signalfd4   74
#define SYS_exit_group  94
#define SYS_rt_sigaction   134
#define SYS_rt_sigprocmask 135
#define SYS_prctl       167
#define SYS_recvmsg     212
#define SYS_munmap      215
#define SYS_mmap        222
#define SYS_wait4       260
#define SYS_execveat    281

static inline long raw_sc6(long nr, long a0, long a1, long a2, long a3, long a4, long a5)
{
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0"
        : "+r"(x0)
        : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
        : "memory");
    return x0;
}
#else
#error Unsupported architecture for uk-pid1
#endif

#define CTRL_FD            3
#define UKN_PID1_MAGIC     0x554B5031U /* "UKP1" */
#define UKN_ARG_MAX_BYTES  (2U * 1024U * 1024U)
/* Matches _IOW('U', 0xa0, __u64) in include/uk_native.h */
#define UKN_SPAWN_SETUP_CMD 0x400855a0UL

#define WNOHANG            1
#define POLLIN             0x0001
#define SOL_SOCKET         1
#define SCM_RIGHTS         1
#define MSG_CMSG_CLOEXEC   0x40000000
#define AT_EMPTY_PATH      0x1000
#define EINTR              4
#define EIO                5
#define ENOMEM             12
#define EINVAL             22
#define F_SETFD            2
#define F_DUPFD_CLOEXEC    1030
#define FD_CLOEXEC         1
#define SIG_BLOCK          0
#define SIG_SETMASK        2
#define SIGKILL            9
#define SIGCHLD            17
#define SIGSTOP            19
#define SFD_NONBLOCK       04000
#define SFD_CLOEXEC        02000000
#define PROT_READ          1
#define PROT_WRITE         2
#define MAP_PRIVATE        0x02
#define MAP_ANONYMOUS      0x20
#define PR_SET_NO_NEW_PRIVS 38
#define PR_SET_SECCOMP     22
#define SECCOMP_MODE_FILTER 2

struct pfd { int fd; short events; short revents; };
struct iov { void *base; size_t len; };
struct msgh {
    void *name;
    uint32_t namelen;
    struct iov *iov;
    size_t iovlen;
    void *ctrl;
    size_t ctrllen;
    int flags;
};
struct cmsgh {
    size_t len;
    int level;
    int type;
};
struct sigact {
    uint64_t handler;
    unsigned long flags, restorer;
    uint64_t mask;
};

struct sock_flt {
    uint16_t code;
    uint8_t jt, jf;
    uint32_t k;
};
struct sock_fpg {
    uint16_t len;
    struct sock_flt *filter;
};

struct pid1_takeover_hdr {
    uint32_t magic;
    uint32_t argc;
    uint32_t envc;
    uint32_t bytes;
    uint64_t work_id;
    uint64_t blocked;
    uint64_t ignored;
};

static void zero_mem(void *p, size_t n)
{
    unsigned char *b = (unsigned char *)p;
    for (size_t i = 0; i < n; i++)
        b[i] = 0;
}

static void reap_all(void)
{
    while (raw_sc6(SYS_wait4, -1, 0, WNOHANG, 0, 0, 0) > 0)
        ;
}

static void drain_sfd(int sfd)
{
    unsigned char buf[128];
    while (raw_sc6(SYS_read, sfd, (long)buf, sizeof(buf), 0, 0, 0) > 0)
        ;
}

static int read_full(int fd, char *dst, size_t len)
{
    size_t off = 0;
    while (off < len) {
        long n = raw_sc6(SYS_read, fd, (long)(dst + off), (long)(len - off), 0, 0, 0);
        if (n < 0) {
            if (n == -EINTR)
                continue;
            return (int)(-n);
        }
        if (n == 0)
            return EIO;
        off += (size_t)n;
    }
    return 0;
}

static void write_err(int fd, int err)
{
    if (fd < 0)
        return;
    long rc;
    do {
        rc = raw_sc6(SYS_write, fd, (long)&err, sizeof(err), 0, 0, 0);
    } while (rc == -EINTR);
}

static void restore_anchor_signals(void)
{
    struct sigact act;
    zero_mem(&act, sizeof(act));
    for (int sig = 1; sig <= 64; sig++) {
        if (sig == SIGKILL || sig == SIGSTOP)
            continue;
        raw_sc6(SYS_rt_sigaction, sig, (long)&act, 0, sizeof(act.mask), 0, 0);
    }
    uint64_t mask = 1ULL << (SIGCHLD - 1);
    raw_sc6(SYS_rt_sigprocmask, SIG_SETMASK, (long)&mask, 0, sizeof(mask), 0, 0);
}

static int apply_guest_signals(uint64_t blocked, uint64_t ignored)
{
    struct sigact act;
    zero_mem(&act, sizeof(act));
    uint64_t all = ~0ULL;
    if (raw_sc6(SYS_rt_sigprocmask, SIG_SETMASK, (long)&all, 0, sizeof(all), 0, 0) < 0)
        return EINVAL;
    for (int sig = 1; sig <= 64; sig++) {
        if (sig == SIGKILL || sig == SIGSTOP)
            continue;
        act.handler = (ignored & (1ULL << (sig - 1))) ? 1ULL : 0ULL; /* SIG_IGN : SIG_DFL */
        if (raw_sc6(SYS_rt_sigaction, sig, (long)&act, 0, sizeof(act.mask), 0, 0) < 0)
            return EINVAL;
    }
    if (raw_sc6(SYS_rt_sigprocmask, SIG_SETMASK, (long)&blocked, 0, sizeof(blocked), 0, 0) < 0)
        return EINVAL;
    return 0;
}

static int seccomp_installed = 0;

static int move_fd_above(int fd, int min_fd)
{
    if (fd < 0 || fd >= min_fd)
        return fd;
    long nfd = raw_sc6(SYS_fcntl, fd, F_DUPFD_CLOEXEC, min_fd, 0, 0, 0);
    raw_sc6(SYS_close, fd, 0, 0, 0, 0, 0);
    return nfd < 0 ? -1 : (int)nfd;
}

static int install_arch_seccomp(void)
{
    if (seccomp_installed)
        return 0;
    /* Exact canonical 64-bit architecture-lock BPF matching native_spawn.c */
#ifdef __x86_64__
    struct sock_flt flt[6] = {
        { 0x20, 0, 0, 4 },          /* LD W [4] (arch) */
        { 0x15, 1, 0, 0xc000003eU },/* JEQ AUDIT_ARCH_X86_64, +1, +0 */
        { 0x06, 0, 0, 0x80000000U },/* RET SECCOMP_RET_KILL_PROCESS */
        { 0x20, 0, 0, 0 },          /* LD W [0] (nr) */
        { 0x45, 0, 1, 0x40000000U },/* JSET __X32_SYSCALL_BIT, +0, +1 */
        { 0x06, 0, 0, 0x80000000U },/* RET SECCOMP_RET_KILL_PROCESS -> patched below */
    };
    struct sock_flt full[7] = {
        flt[0], flt[1], flt[2], flt[3], flt[4],
        { 0x06, 0, 0, 0x80000000U },
        { 0x06, 0, 0, 0x7fff0000U },/* RET SECCOMP_RET_ALLOW */
    };
    struct sock_fpg prog = { 7, full };
#else
    struct sock_flt full[4] = {
        { 0x20, 0, 0, 4 },          /* LD W [4] (arch) */
        { 0x15, 1, 0, 0xc00000b7U },/* JEQ AUDIT_ARCH_AARCH64, +1, +0 */
        { 0x06, 0, 0, 0x80000000U },/* RET SECCOMP_RET_KILL_PROCESS */
        { 0x06, 0, 0, 0x7fff0000U },/* RET SECCOMP_RET_ALLOW */
    };
    struct sock_fpg prog = { 4, full };
#endif
    long rc = raw_sc6(SYS_prctl, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0);
    if (rc < 0)
        return (int)(-rc);
    rc = raw_sc6(SYS_prctl, PR_SET_SECCOMP, SECCOMP_MODE_FILTER, (long)&prog, 0, 0, 0);
    if (rc < 0)
        return (int)(-rc);
    seccomp_installed = 1;
    return 0;
}

static void handle_takeover(void)
{
    struct pid1_takeover_hdr hdr;
    zero_mem(&hdr, sizeof(hdr));
    struct iov iov = { &hdr, sizeof(hdr) };
    union {
        struct cmsgh hdr;
        unsigned char buf[64];
    } cbuf;
    zero_mem(&cbuf, sizeof(cbuf));
    struct msgh msg;
    zero_mem(&msg, sizeof(msg));
    msg.iov = &iov;
    msg.iovlen = 1;
    msg.ctrl = cbuf.buf;
    msg.ctrllen = sizeof(cbuf.buf);

    long n;
    do {
        n = raw_sc6(SYS_recvmsg, CTRL_FD, (long)&msg, MSG_CMSG_CLOEXEC, 0, 0, 0);
    } while (n == -EINTR);
    if (n <= 0)
        return;

    int exe_fd = -1, rep_fd = -1, sess_fd = -1;
    if (msg.ctrllen >= sizeof(struct cmsgh) + sizeof(int) &&
        cbuf.hdr.level == SOL_SOCKET && cbuf.hdr.type == SCM_RIGHTS) {
        size_t payload = cbuf.hdr.len - sizeof(struct cmsgh);
        int *fds = (int *)(cbuf.buf + sizeof(struct cmsgh));
        if (payload >= 1 * sizeof(int))
            exe_fd = fds[0];
        if (payload >= 2 * sizeof(int))
            rep_fd = fds[1];
        if (payload >= 3 * sizeof(int))
            sess_fd = fds[2];
    }

    /* Move received FDs above stdio (0..2), CTRL_FD (3), and sfd (4) so
     * UKN_SPAWN_SETUP can install Guest placeholders on 0..2 without clobbering them. */
    exe_fd = move_fd_above(exe_fd, 5);
    rep_fd = move_fd_above(rep_fd, 5);
    sess_fd = move_fd_above(sess_fd, 5);

    int err = EINVAL;
    void *map = (void *)0;
    size_t map_len = 0;
    int setup_done = 0;

    if ((size_t)n != sizeof(hdr) || hdr.magic != UKN_PID1_MAGIC ||
        exe_fd < 0 || rep_fd < 0 || sess_fd < 0 ||
        !hdr.argc || !hdr.bytes || hdr.bytes > UKN_ARG_MAX_BYTES)
        goto fail;

    uint64_t total_ptrs = (uint64_t)hdr.argc + (uint64_t)hdr.envc;
    if (total_ptrs > hdr.bytes || total_ptrs > UKN_ARG_MAX_BYTES / sizeof(char *))
        goto fail;

    size_t ptr_bytes = (size_t)(total_ptrs + 2) * sizeof(char *);
    map_len = (ptr_bytes + hdr.bytes + 4095U) & ~(size_t)4095U;
    long m = raw_sc6(SYS_mmap, 0, (long)map_len, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m < 0 && m >= -4095) {
        err = (int)(-m);
        goto fail;
    }
    map = (void *)m;

    char **argv = (char **)map;
    char *str = (char *)map + ptr_bytes;
    err = read_full(CTRL_FD, str, hdr.bytes);
    if (err)
        goto fail;

    char *p = str;
    char *end = str + hdr.bytes;
    for (uint64_t i = 0; i < total_ptrs; i++) {
        argv[i + (i >= hdr.argc)] = p;
        while (p < end && *p)
            p++;
        if (p == end) {
            err = EINVAL;
            goto fail;
        }
        p++;
    }
    if (p != end) {
        err = EINVAL;
        goto fail;
    }
    argv[hdr.argc] = (char *)0;
    argv[total_ptrs + 1] = (char *)0;

    err = install_arch_seccomp();
    if (err)
        goto fail;

    /* Close stdio 0..2 so UKN_SPAWN_SETUP can install Guest placeholders cleanly. */
    raw_sc6(SYS_close, 0, 0, 0, 0, 0, 0);
    raw_sc6(SYS_close, 1, 0, 0, 0, 0, 0);
    raw_sc6(SYS_close, 2, 0, 0, 0, 0, 0);

    uint64_t wid = hdr.work_id;
    long rc = raw_sc6(SYS_ioctl, sess_fd, (long)UKN_SPAWN_SETUP_CMD, (long)&wid, 0, 0, 0);
    if (rc < 0) {
        err = (int)(-rc);
        goto fail;
    }
    setup_done = 1;

    err = apply_guest_signals(hdr.blocked, hdr.ignored);
    if (err)
        goto fail;

    /* Mark CTRL_FD CLOEXEC so it closes atomically on execveat, but can be
     * kept alive if execveat fails! */
    raw_sc6(SYS_fcntl, CTRL_FD, F_SETFD, FD_CLOEXEC, 0, 0, 0);
    rc = raw_sc6(SYS_execveat, exe_fd, (long)"", (long)argv,
                 (long)(argv + hdr.argc + 1), AT_EMPTY_PATH, 0);
    err = rc < 0 ? (int)(-rc) : EIO;
    raw_sc6(SYS_fcntl, CTRL_FD, F_SETFD, 0, 0, 0, 0);

fail:
    if (setup_done) {
        uint64_t zero = 0;
        raw_sc6(SYS_ioctl, sess_fd, (long)UKN_SPAWN_SETUP_CMD, (long)&zero, 0, 0, 0);
        raw_sc6(SYS_close, 0, 0, 0, 0, 0, 0);
        raw_sc6(SYS_close, 1, 0, 0, 0, 0, 0);
        raw_sc6(SYS_close, 2, 0, 0, 0, 0, 0);
    }
    restore_anchor_signals();
    if (map)
        raw_sc6(SYS_munmap, (long)map, (long)map_len, 0, 0, 0, 0);
    write_err(rep_fd, err);
    if (exe_fd >= 0)
        raw_sc6(SYS_close, exe_fd, 0, 0, 0, 0, 0);
    if (rep_fd >= 0)
        raw_sc6(SYS_close, rep_fd, 0, 0, 0, 0, 0);
    if (sess_fd >= 0)
        raw_sc6(SYS_close, sess_fd, 0, 0, 0, 0, 0);
}

__attribute__((used)) void pid1_main(void)
{
    uint64_t mask = 1ULL << (SIGCHLD - 1);
    raw_sc6(SYS_rt_sigprocmask, SIG_BLOCK, (long)&mask, 0, sizeof(mask), 0, 0);
    int sfd = (int)raw_sc6(SYS_signalfd4, -1, (long)&mask, sizeof(mask),
                           SFD_NONBLOCK | SFD_CLOEXEC, 0, 0);
    if (sfd >= 0)
        sfd = move_fd_above(sfd, 4);

    struct pfd pf[2];
    pf[0].fd = CTRL_FD;
    pf[0].events = POLLIN;
    pf[1].fd = sfd;
    pf[1].events = POLLIN;
    int nfds = sfd >= 0 ? 2 : 1;

    for (;;) {
        reap_all();
        pf[0].revents = 0;
        pf[1].revents = 0;
        long r = raw_sc6(SYS_ppoll, (long)pf, nfds, 0, 0, 8, 0);
        if (r > 0) {
            if (nfds == 2 && (pf[1].revents & POLLIN)) {
                drain_sfd(sfd);
                reap_all();
            }
            if (pf[0].revents & POLLIN)
                handle_takeover();
        }
        reap_all();
    }
}

#ifdef __x86_64__
__asm__(
    ".globl _start\n"
    ".type _start, @function\n"
    "_start:\n"
    "xor %rbp, %rbp\n"
    "and $-16, %rsp\n"
    "call pid1_main\n"
    "mov $231, %eax\n"
    "mov $127, %edi\n"
    "syscall\n"
);
#elif defined(__aarch64__)
__asm__(
    ".globl _start\n"
    ".type _start, @function\n"
    "_start:\n"
    "mov x29, #0\n"
    "mov x30, #0\n"
    "bl pid1_main\n"
    "mov x8, #94\n"
    "mov x0, #127\n"
    "svc #0\n"
);
#endif
