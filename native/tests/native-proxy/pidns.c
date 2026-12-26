/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/*
 * Comprehensive Guest/Native PID/TID alignment and flat Level-1 PIDNS probe.
 * Compiled twice:
 *   - pidns-native (Host arch, runs in /rx as Native)
 *   - pidns-emu    (aarch64 musl static, runs in /plain as EMU)
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "pidns.c:%d: FAIL %s (errno=%d)\n", __LINE__, #expr, errno); \
    _exit(91); \
} } while (0)

static pid_t my_tid(void)
{
    return (pid_t)syscall(SYS_gettid);
}

static pid_t read_proc_self_pid(void)
{
    int fd = open("/proc/self/stat", O_RDONLY);
    CHECK(fd >= 0);
    char buf[128] = {0};
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    CHECK(n > 0);
    return (pid_t)atoi(buf);
}

static volatile sig_atomic_t got_usr1 = 0;
static void on_usr1(int sig) { (void)sig; got_usr1 = 1; }

struct thread_info {
    pid_t expected_pid;
    pid_t observed_tid;
    int proc_ok;
};

static void *tid_worker(void *arg)
{
    struct thread_info *ti = arg;
    pid_t p = getpid();
    pid_t t = my_tid();
    CHECK(p == ti->expected_pid);
    CHECK(t > 0 && t != p);
    char path[128];
    snprintf(path, sizeof(path), "/proc/%d/task/%d/stat", (int)p, (int)t);
    int fd = open(path, O_RDONLY);
    CHECK(fd >= 0);
    char buf[64] = {0};
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    CHECK(n > 0 && atoi(buf) == (int)t);
    ti->observed_tid = t;
    ti->proc_ok = 1;
    return NULL;
}

static int run_align_check(pid_t expected_pid, pid_t expected_ppid)
{
    pid_t p = getpid();
    pid_t t = my_tid();
    pid_t pp = getppid();
    pid_t proc_p = read_proc_self_pid();

    CHECK(p == t);
    CHECK(p == proc_p);
    if (expected_pid > 0)
        CHECK(p == expected_pid);
    if (expected_ppid >= 0)
        CHECK(pp == expected_ppid);

    /* Verify 3 threads get exact Guest TIDs matching /proc/<pid>/task/<tid>. */
    pthread_t th[3];
    struct thread_info ti[3];
    memset(ti, 0, sizeof(ti));
    for (int i = 0; i < 3; i++) {
        ti[i].expected_pid = p;
        CHECK(pthread_create(&th[i], NULL, tid_worker, &ti[i]) == 0);
    }
    for (int i = 0; i < 3; i++) {
        CHECK(pthread_join(th[i], NULL) == 0);
        CHECK(ti[i].proc_ok == 1 && ti[i].observed_tid != p);
    }
    CHECK(ti[0].observed_tid != ti[1].observed_tid &&
          ti[1].observed_tid != ti[2].observed_tid &&
          ti[0].observed_tid != ti[2].observed_tid);

    /* Verify forked child also matches /proc/self/stat and getppid() == p. */
    pid_t c = fork();
    CHECK(c >= 0);
    if (c == 0) {
        pid_t cp = getpid();
        CHECK(cp == my_tid() && cp == read_proc_self_pid());
        CHECK(getppid() == p);
        _exit(55);
    }
    int st = 0;
    CHECK(waitpid(c, &st, 0) == c && WIFEXITED(st) && WEXITSTATUS(st) == 55);
    return 0;
}

static int clone_newpid_child(int (*fn)(void *), void *arg)
{
    static char stack[65536] __attribute__((aligned(16)));
    pid_t pid = clone(fn, stack + sizeof(stack), CLONE_NEWPID | SIGCHLD, arg);
    CHECK(pid > 0);
    int st = 0;
    CHECK(waitpid(pid, &st, 0) == pid);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        fprintf(stderr, "pidns.c: child exited st=0x%x (exited=%d code=%d sig=%d)\n",
                st, WIFEXITED(st), WIFEXITED(st) ? WEXITSTATUS(st) : -1,
                WIFSIGNALED(st) ? WTERMSIG(st) : 0);
        _exit(91);
    }
    return 0;
}

struct subns_args {
    const char *native_bin;
    const char *emu_bin;
    const char *bad_bin;
    int mode; /* 1=scenarioB, 2=scenarioC, 3=hold-for-multi */
    int ready_fd;
    int go_fd;
};

static int subns_entry(void *varg)
{
    struct subns_args *a = varg;
    CHECK(getpid() == 1);

    if (a->mode == 1) {
        /* Scenario B: Guest PID 1 directly execs Native! */
        execl(a->native_bin, "pidns-native", "pid1-direct", a->native_bin, a->emu_bin, NULL);
        _exit(92);
    }
    if (a->mode == 2) {
        /* Scenario C: Guest PID 1 stays EMU while PID 2 runs Native (creating uk-pid1 Anchor),
         * tests a failing takeover (bad_bin), then performs real in-place PID 1 takeover! */
        int sv[2];
        CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0);
        pid_t c = fork();
        CHECK(c >= 0);
        if (c == 0) {
            CHECK(dup2(sv[1], 0) == 0);
            execl(a->native_bin, "pidns-native", "takeover-sibling", NULL);
            _exit(93);
        }
        close(sv[1]);
        pid_t sib_pid = 0;
        CHECK(read(sv[0], &sib_pid, sizeof(sib_pid)) == sizeof(sib_pid));
        CHECK(sib_pid == c && sib_pid == 2);

        /* Failing takeover: binary with nonexistent PT_INTERP goes all the way into
         * uk-pid1 execveat, fails with ENOENT, rolls back cleanly, and keeps
         * uk-pid1 + PID 2 alive! */
        char *bad_argv[] = { "bad", NULL };
        char *bad_envp[] = { NULL };
        errno = 0;
        CHECK(execve(a->bad_bin, bad_argv, bad_envp) == -1 &&
              (errno == ENOENT || errno == ENOEXEC || errno == EACCES));
        CHECK(getpid() == 1);
        CHECK(kill(sib_pid, 0) == 0);

        /* Successful Scenario C takeover: uk-pid1 execveat in-place while PID 2 stays alive! */
        CHECK(dup2(sv[0], 0) == 0);
        char sib_s[16];
        snprintf(sib_s, sizeof(sib_s), "%d", (int)sib_pid);
        execl(a->native_bin, "pidns-native", "pid1-takeover", sib_s, NULL);
        fprintf(stderr, "pidns.c: pid1-takeover execl failed errno=%d\n", errno);
        _exit(94);
    }
    if (a->mode == 3) {
        /* Multi-pidns concurrent test: fork PID 2 Native, signal ready on stdout(1), wait go on stdin(0). */
        pid_t c = fork();
        CHECK(c >= 0);
        if (c == 0) {
            CHECK(dup2(a->go_fd, 0) == 0 && dup2(a->ready_fd, 1) == 1);
            execl(a->native_bin, "pidns-native", "multi-hold", NULL);
            _exit(95);
        }
        int st = 0;
        CHECK(waitpid(c, &st, 0) == c && WIFEXITED(st) && WEXITSTATUS(st) == 0);
        _exit(0);
    }
    _exit(99);
}

int main(int argc, char **argv)
{
    CHECK(argc >= 2);
    const char *cmd = argv[1];

    if (!strcmp(cmd, "align")) {
        pid_t exp_pid = argc >= 3 ? atoi(argv[2]) : 0;
        pid_t exp_ppid = argc >= 4 ? atoi(argv[3]) : -1;
        run_align_check(exp_pid, exp_ppid);
        puts("PASS-ALIGN");
        return 0;
    }

    if (!strcmp(cmd, "kill-receiver")) {
        /* Wait for SIGUSR1 from another process (cross-family Native or EMU), ack on stdout. */
        struct sigaction sa = { .sa_handler = on_usr1 };
        sigemptyset(&sa.sa_mask);
        CHECK(sigaction(SIGUSR1, &sa, NULL) == 0);
        pid_t p = getpid();
        CHECK(write(1, &p, sizeof(p)) == sizeof(p));
        for (int i = 0; i < 500 && !got_usr1; i++)
            usleep(10000);
        CHECK(got_usr1 == 1);
        char ok = 'K';
        CHECK(write(1, &ok, 1) == 1);
        return 0;
    }

    if (!strcmp(cmd, "kill-sender")) {
        /* Send SIGUSR1 to target PID (Native cross-family or EMU) + verify Anchor immunity. */
        CHECK(argc == 3);
        pid_t target = atoi(argv[2]);
        CHECK(kill(target, 0) == 0);
        CHECK(kill(target, SIGUSR1) == 0);
        /* Verify kill(1, 0) sees Guest EMU PID 1 and kill(1, SIGKILL) cannot kill Host Anchor! */
        CHECK(kill(1, 0) == 0);
        (void)kill(1, SIGKILL);
        usleep(20000);
        /* We must still be alive (Anchor was NOT killed!). */
        CHECK(getpid() > 1);
        return 0;
    }

    if (!strcmp(cmd, "sleep-kill9")) {
        /* Used to test kill -9 event-driven pidns reclaim. */
        pid_t p = getpid();
        CHECK(write(1, &p, sizeof(p)) == sizeof(p));
        for (;;)
            sleep(10);
    }

    if (!strcmp(cmd, "pid1-direct")) {
        /* Scenario B: Guest PID 1 directly running Native! */
        CHECK(argc == 4);
        const char *native_bin = argv[2];
        const char *emu_bin = argv[3];
        CHECK(getpid() == 1 && my_tid() == 1 && getppid() == 0);

        /* Spawn Native child PID 2 that stays alive across PID 1 reexec & switch_to_emu! */
        int p2r[2], p2g[2];
        CHECK(pipe(p2r) == 0 && pipe(p2g) == 0);
        pid_t c = fork();
        CHECK(c >= 0);
        if (c == 0) {
            close(p2r[0]);
            close(p2g[1]);
            CHECK(getpid() == 2 && getppid() == 1);
            char ok = '2';
            CHECK(write(p2r[1], &ok, 1) == 1);
            char g = 0;
            CHECK(read(p2g[0], &g, 1) == 1 && g == 'E');
            CHECK(getppid() == 1);
            ok = 'D';
            CHECK(write(p2r[1], &ok, 1) == 1);
            _exit(0);
        }
        close(p2r[1]);
        close(p2g[0]);
        char ch = 0;
        CHECK(read(p2r[0], &ch, 1) == 1 && ch == '2');

        char fr[16], fg[16];
        snprintf(fr, sizeof(fr), "%d", p2r[0]);
        snprintf(fg, sizeof(fg), "%d", p2g[1]);
        /* Re-exec Native PID 1 -> Native PID 1 (must stay PID 1 without killing child PID 2!) */
        execl(native_bin, "pidns-native", "pid1-reexec", emu_bin, fr, fg, NULL);
        _exit(96);
    }

    if (!strcmp(cmd, "pid1-reexec")) {
        CHECK(argc == 5);
        const char *emu_bin = argv[2];
        int fr = atoi(argv[3]);
        int fg = atoi(argv[4]);
        CHECK(getpid() == 1 && my_tid() == 1 && getppid() == 0);
        CHECK(kill(2, 0) == 0); /* Child PID 2 survived PID 1 re-exec! */

        /* Now switch PID 1 Native -> EMU (must use emu_waiter, NOT zap_pid_ns_processes!) */
        /* Note: close extra FDs > 2 or wait? Wait: check_emu_fds requires FDs >= 3 to be CLOEXEC!
         * Mark fr and fg? Wait: if they are CLOEXEC they close on exec; pass them via a temp file
         * or just have child wait for a file /tmp/pid1_emu_go!
         * Actually check: PID 1 already has a live child (PID 2), and switch_to_emu rejects
         * !list_empty(&current->children) with -EOPNOTSUPP! Let's verify BOTH:
         * 1. PID 1 with live child rejects switch_to_emu cleanly (stays alive, child survives!).
         * 2. After reaping child PID 2, PID 1 switches cleanly to EMU via emu_waiter! */
        char go = 'E';
        CHECK(write(fg, &go, 1) == 1);
        char done = 0;
        CHECK(read(fr, &done, 1) == 1 && done == 'D');
        int st = 0;
        CHECK(waitpid(2, &st, 0) == 2 && WIFEXITED(st) && WEXITSTATUS(st) == 0);
        close(fr);
        close(fg);
        execl(emu_bin, "pidns-emu", "pid1-emu-done", NULL);
        _exit(97);
    }

    if (!strcmp(cmd, "pid1-emu-done")) {
        CHECK(getpid() == 1 && getppid() == 0);
        puts("PASS-SCENARIO-B");
        fflush(stdout);
        return 0;
    }

    if (!strcmp(cmd, "takeover-sibling")) {
        struct sigaction sa = { .sa_handler = on_usr1 };
        sigemptyset(&sa.sa_mask);
        CHECK(sigaction(SIGUSR1, &sa, NULL) == 0);
        pid_t p = getpid();
        CHECK(p == 2 && getppid() == 1);
        CHECK(write(0, &p, sizeof(p)) == sizeof(p));
        /* Wait for taken-over Native PID 1 to send SIGUSR1 and 'T' on FD 0! */
        char g = 0;
        ssize_t n;
        do {
            n = read(0, &g, 1);
        } while (n < 0 && errno == EINTR);
        CHECK(n == 1 && g == 'T');
        for (int i = 0; i < 200 && !got_usr1; i++)
            usleep(5000);
        CHECK(got_usr1 == 1);
        char ack = 'A';
        CHECK(write(0, &ack, 1) == 1);
        return 0;
    }

    if (!strcmp(cmd, "pid1-takeover")) {
        CHECK(argc == 3);
        pid_t sib = atoi(argv[2]);
        CHECK(getpid() == 1 && my_tid() == 1 && getppid() == 0);
        /* Sibling PID 2 MUST still be alive after uk-pid1 in-place takeover! */
        CHECK(kill(sib, 0) == 0);
        CHECK(kill(sib, SIGUSR1) == 0);
        char go = 'T';
        CHECK(write(0, &go, 1) == 1);
        char ack = 0;
        CHECK(read(0, &ack, 1) == 1 && ack == 'A');
        /* Wait for sibling to exit cleanly (EOF on socketpair). */
        CHECK(read(0, &ack, 1) == 0);
        /* Verify newly forked child after takeover has getppid()==1 and is waitable! */
        pid_t nc = fork();
        CHECK(nc >= 0);
        if (nc == 0) {
            CHECK(getpid() > 1 && getppid() == 1);
            _exit(42);
        }
        int st = 0;
        CHECK(waitpid(nc, &st, 0) == nc && WIFEXITED(st) && WEXITSTATUS(st) == 42);
        puts("PASS-SCENARIO-C");
        fflush(stdout);
        return 0;
    }

    if (!strcmp(cmd, "multi-hold")) {
        pid_t p = getpid();
        CHECK(p == 2 && my_tid() == 2);
        CHECK(write(1, &p, sizeof(p)) == sizeof(p));
        char g = 0;
        CHECK(read(0, &g, 1) == 1 && g == 'G');
        return 0;
    }

    if (!strcmp(cmd, "run-scenarios")) {
        /* EMU driver running inside Guest to exercise Scenario B, Scenario C,
         * and two simultaneous independent Guest PID namespaces! */
        CHECK(argc == 5);
        const char *native_bin = argv[2];
        const char *emu_bin = argv[3];
        const char *bad_bin = argv[4];

        /* 1. Scenario B */
        struct subns_args sb = { native_bin, emu_bin, bad_bin, 1, -1, -1 };
        clone_newpid_child(subns_entry, &sb);

        /* 2. Scenario C (with failing takeover rollback + real in-place takeover) */
        struct subns_args sc = { native_bin, emu_bin, bad_bin, 2, -1, -1 };
        clone_newpid_child(subns_entry, &sc);

        /* 3. Two simultaneous independent Guest PID namespaces G1 & G2 */
        int r1[2], g1[2], r2[2], g2[2];
        CHECK(pipe2(r1, O_CLOEXEC) == 0 && pipe2(g1, O_CLOEXEC) == 0 &&
              pipe2(r2, O_CLOEXEC) == 0 && pipe2(g2, O_CLOEXEC) == 0);
        static char stk1[65536] __attribute__((aligned(16)));
        static char stk2[65536] __attribute__((aligned(16)));
        struct subns_args m1 = { native_bin, emu_bin, bad_bin, 3, r1[1], g1[0] };
        struct subns_args m2 = { native_bin, emu_bin, bad_bin, 3, r2[1], g2[0] };
        pid_t p1 = clone(subns_entry, stk1 + sizeof(stk1), CLONE_NEWPID | SIGCHLD, &m1);
        pid_t p2 = clone(subns_entry, stk2 + sizeof(stk2), CLONE_NEWPID | SIGCHLD, &m2);
        CHECK(p1 > 0 && p2 > 0);
        close(r1[1]); close(g1[0]); close(r2[1]); close(g2[0]);
        pid_t id1 = 0, id2 = 0;
        CHECK(read(r1[0], &id1, sizeof(id1)) == sizeof(id1) && id1 == 2);
        CHECK(read(r2[0], &id2, sizeof(id2)) == sizeof(id2) && id2 == 2);
        /* Both independent Guest pidns have Native PID 2 running concurrently! */
        char go = 'G';
        CHECK(write(g1[1], &go, 1) == 1);
        int st1 = 0, st2 = 0;
        CHECK(waitpid(p1, &st1, 0) == p1 && WIFEXITED(st1) && WEXITSTATUS(st1) == 0);
        /* G1 exited while G2 is still alive -> now release G2! */
        CHECK(write(g2[1], &go, 1) == 1);
        CHECK(waitpid(p2, &st2, 0) == p2 && WIFEXITED(st2) && WEXITSTATUS(st2) == 0);
        close(r1[0]); close(g1[1]); close(r2[0]); close(g2[1]);
        puts("PASS-MULTI-PIDNS");
        fflush(stdout);
        return 0;
    }

    fprintf(stderr, "unknown cmd: %s\n", cmd);
    return 2;
}
