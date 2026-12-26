/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifdef __x86_64__
#define LIBM "/lib/x86_64-linux-gnu/libm.so.6"
#else
#define LIBM "/lib/aarch64-linux-gnu/libm.so.6"
#endif

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "process.c:%d: %s (errno %d)\n", __LINE__, #expr, errno); _Exit(90); \
} } while (0)
#define FAILS(expr, err) CHECK((expr) == -1 && errno == (err))

static int guest;

static void identity(pid_t parent)
{
    pid_t self = getpid();
    CHECK(self > 0 && self == syscall(SYS_gettid) && !kill(self, 0));
    if (parent)
        CHECK(self != parent && getppid() == parent);
}

static void expect_byte(int fd, char expected)
{
    char byte;
    CHECK(read(fd, &byte, 1) == 1 && byte == expected);
}

static void expect_eof(int fd)
{
    char byte;
    CHECK(read(fd, &byte, 1) == 0 && !close(fd));
}

static void reap(pid_t pid, int code)
{
    int status;
    CHECK(pid > 0 && waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == code);
}

static volatile sig_atomic_t received;

static void record(int sig)
{
    if (received)
        _exit(91);
    received = sig;
}

/* Only signal groups created here. At 128 tasks the large group alone
 * exceeds 64 targets and the other group straddles the same boundary. */
static void capacity(int limit)
{
    struct sigaction action = {.sa_handler = record, .sa_flags = SA_RESTART};
    CHECK(!sigemptyset(&action.sa_mask));
    CHECK(!sigaction(SIGUSR1, &action, NULL) && !sigaction(SIGUSR2, &action, NULL));
    sigset_t mask;
    CHECK(!sigemptyset(&mask) && !sigprocmask(SIG_SETMASK, &mask, NULL));
    int gate[2], ready[2];
    pid_t children[limit - 1], parent = getpid();
    CHECK(!pipe(gate) && !pipe(ready));
    for (int i = 0; i < limit - 1; ++i) {
        children[i] = fork();
        CHECK(children[i] >= 0);
        if (!children[i]) {
            identity(parent);
            int group = i == 1 || i == limit - 2;
            CHECK(!setpgid(0, i <= 1 ? 0 : children[group]));
            CHECK(!close(gate[1]) && !close(ready[0]));
            CHECK(write(ready[1], "R", 1) == 1);
            for (int j = 0; !received && j < 3000; ++j)
                usleep(10000);
            CHECK(received == (group ? SIGUSR2 : SIGUSR1));
            CHECK(write(ready[1], "S", 1) == 1 && !close(ready[1]));
            expect_eof(gate[0]);
            _exit(100 + i);
        }
        if (i <= 1)
            expect_byte(ready[0], 'R');
    }
    CHECK(!close(ready[1]) && !close(gate[0]));
    for (int i = 2; i < limit - 1; ++i)
        expect_byte(ready[0], 'R');
    pid_t extra = fork();
    if (!extra)
        _exit(42);
    if (guest)
        CHECK(extra == -1 && errno == EAGAIN);
    else
        reap(extra, 42);
    for (int i = 0; i < 2; ++i) {
        CHECK(children[i] > 1 && getpgid(children[i]) == children[i]);
        CHECK(!kill(-children[i], i ? SIGUSR2 : SIGUSR1));
    }
    for (int i = 0; i < limit - 1; ++i)
        expect_byte(ready[0], 'S');
    expect_eof(ready[0]);
    CHECK(!received && !close(gate[1]));
    for (int i = 0; i < limit - 1; ++i)
        reap(children[i], 100 + i);
    pid_t recovered = fork();
    if (!recovered) {
        identity(parent);
        _exit(43);
    }
    reap(recovered, 43);
}

static void wait_child(int terminate)
{
    int ready[2], go[2], status;
    CHECK(!pipe(ready) && !pipe(go));
    pid_t parent = getpid(), pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        identity(parent);
        pid_t self = getpid();
        CHECK(!close(ready[0]) && !close(go[1]));
        CHECK(write(ready[1], &self, sizeof(self)) == sizeof(self));
        expect_byte(go[0], 'G');
        _exit(44);
    }
    CHECK(!close(ready[1]) && !close(go[0]));
    pid_t reported;
    CHECK(read(ready[0], &reported, sizeof(reported)) == sizeof(reported) && reported == pid);
    CHECK(!kill(pid, 0) && waitpid(pid, &status, WNOHANG) == 0);
    CHECK(waitpid(-1, &status, WNOHANG) == 0);
    siginfo_t info = {.si_pid = -1};
    CHECK(!waitid(P_PID, pid, &info, WEXITED | WNOHANG) && !info.si_pid);
    if (terminate)
        CHECK(!kill(pid, SIGKILL));
    else
        CHECK(write(go[1], "G", 1) == 1);
    CHECK(!waitid(P_PID, pid, &info, WEXITED | WNOWAIT));
    CHECK(info.si_pid == pid && info.si_signo == SIGCHLD);
    CHECK(info.si_code == (terminate ? CLD_KILLED : CLD_EXITED));
    CHECK(info.si_status == (terminate ? SIGKILL : 44));
    if (terminate) {
        struct rusage usage;
        CHECK(wait4(pid, &status, 0, &usage) == pid);
        CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
    } else {
        CHECK(waitpid(-1, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 44);
    }
    FAILS(waitpid(pid, &status, WNOHANG), ECHILD);
    FAILS(waitid(P_ALL, 0, &info, WNOHANG | WEXITED), ECHILD);
    expect_eof(ready[0]);
    CHECK(!close(go[1]));
}

enum method { LEGACY, MODERN, RAW_FORK };

static pid_t create(enum method method, unsigned flags)
{
#ifdef SYS_fork
    if (method == RAW_FORK)
        return syscall(SYS_fork);
#endif
    if (method == MODERN) {
        struct clone_args args = {.flags = flags, .exit_signal = SIGCHLD};
        return syscall(SYS_clone3, &args, sizeof(args));
    }
    return syscall(SYS_clone, flags | SIGCHLD, NULL, NULL, NULL, NULL);
}

static void check_library(int fd)
{
    char buf[4];
    CHECK(pread(fd, buf, 4, 0) == 4 && !memcmp(buf, "\177ELF", 4));
}

static void inheritance(enum method method, unsigned flags)
{
    char cwd[PATH_MAX], here[PATH_MAX], sub[PATH_MAX];
    CHECK(getcwd(cwd, sizeof(cwd)));
    CHECK(snprintf(sub, sizeof(sub), "%s/sub", cwd) < (int)sizeof(sub));
    int lib = open(LIBM, O_RDONLY | O_CLOEXEC), data = open("data", O_RDONLY);
    int copy = dup(lib), other = dup(data);
    CHECK(lib == 3 && data == 4 && copy == 5 && other == 6);
    pid_t parent = getpid(), pid = create(method, flags);
    CHECK(pid >= 0);
    if (!pid) {
        identity(parent);
        CHECK(getcwd(here, sizeof(here)) && !strcmp(here, cwd));
        CHECK(!chdir("sub") && getcwd(here, sizeof(here)));
        CHECK(!strcmp(here, sub));
        CHECK(fcntl(lib, F_GETFD) == FD_CLOEXEC && !fcntl(data, F_GETFD));
        CHECK(!fcntl(lib, F_SETFD, 0) && !fcntl(data, F_SETFD, FD_CLOEXEC));
        expect_byte(copy, '\177');
        expect_byte(other, 'a');
        /* Reuse an inherited library number for a Guest file and the
         * inherited Guest number for a new runtime file. */
        CHECK(!close(copy) && open("../data", O_RDONLY) == copy);
        CHECK(!close(other) && open(LIBM, O_RDONLY | O_CLOEXEC) == other);
        expect_byte(copy, 'a');
        check_library(other);
        _exit(45);
    }
    reap(pid, 45);
    CHECK(getcwd(here, sizeof(here)));
    if (flags & CLONE_FS) {
        CHECK(!strcmp(here, sub) && !chdir(".."));
        CHECK(getcwd(here, sizeof(here)) && !strcmp(here, cwd));
    } else {
        CHECK(!strcmp(here, cwd));
    }
    /* File positions belong to the open description, even with separate
     * descriptor tables. CLOEXEC and number reuse follow CLONE_FILES. */
    expect_byte(lib, 'E');
    expect_byte(data, 'b');
    if (flags & CLONE_FILES) {
        CHECK(!fcntl(lib, F_GETFD) && fcntl(data, F_GETFD) == FD_CLOEXEC);
        expect_byte(copy, 'b');
        CHECK(fcntl(other, F_GETFD) == FD_CLOEXEC);
        check_library(other);
    } else {
        CHECK(fcntl(lib, F_GETFD) == FD_CLOEXEC && !fcntl(data, F_GETFD));
        expect_byte(copy, 'L');
        expect_byte(other, 'c');
    }
    CHECK(!close(other) && !close(copy) && !close(data) && !close(lib));
}

#ifdef SYS_vfork
/* A raw vfork child must not reuse its parent's stack or return through
 * libc's syscall wrapper. The parent alone executes ret. */
#define STR_VALUE(n) #n
#define STR(n) STR_VALUE(n)
extern long raw_vfork(int fd);
asm(".text\nraw_vfork:\n"
    "mov $" STR(SYS_vfork) ",%eax\nsyscall\ntest %rax,%rax\njnz 1f\n"
    "lea 2f(%rip),%rsi\nmov $1,%edx\nmov $" STR(SYS_write) ",%eax\nsyscall\n"
    "mov $46,%edi\ncmp $1,%rax\nje 3f\nmov $90,%edi\n"
    "3: mov $" STR(SYS_exit) ",%eax\nsyscall\nud2\n1: ret\n2: .byte 86\n");
#endif

static void suspended(void)
{
    int ends[2];
    CHECK(!pipe(ends));
    pid_t child = vfork();
    if (!child)
        _exit(write(ends[1], "v", 1) == 1 ? 46 : 90);
    reap(child, 46);
    expect_byte(ends[0], 'v');
#ifdef SYS_vfork
    reap(raw_vfork(ends[1]), 46);
    expect_byte(ends[0], 'V');
#endif
    CHECK(!close(ends[1]));
    expect_eof(ends[0]);
}

static void mapping(void)
{
    enum { PAGE = 4096, LENGTH = 3 * PAGE };
    int fd = open("pages", O_CREAT | O_EXCL | O_RDWR, 0600);
    CHECK(fd == 3 && !ftruncate(fd, LENGTH));
    CHECK(pwrite(fd, "A", 1, 0) == 1 && pwrite(fd, "B", 1, 2 * PAGE) == 1);
    void *base = mmap(NULL, LENGTH, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    volatile char *p = base;
    CHECK(base != MAP_FAILED && p[0] == 'A');
    p[0] = 'P';
    int ready[2], go[2];
    CHECK(!pipe(ready) && !pipe(go));
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        CHECK(!close(fd) && !close(ready[0]) && !close(go[1]));
        CHECK(p[0] == 'P');
        p[0] = 'C';
        CHECK(write(ready[1], "R", 1) == 1 && !close(ready[1]));
        expect_byte(go[0], 'G');
        /* The child alone still holds the mapping. Its last page was
         * never touched in either process before the parent's unmap. */
        CHECK(p[0] == 'C' && p[2 * PAGE] == 'B' && !p[PAGE]);
        CHECK(!munmap(base, LENGTH) && !close(go[0]));
        _exit(47);
    }
    CHECK(!close(ready[1]) && !close(go[0]));
    expect_byte(ready[0], 'R');
    expect_eof(ready[0]);
    CHECK(p[0] == 'P' && !munmap(base, LENGTH));
    expect_byte(fd, 'A');
    CHECK(!close(fd) && !unlink("pages"));
    CHECK(open("data", O_RDONLY) == fd && write(go[1], "G", 1) == 1);
    reap(child, 47);
    CHECK(!close(fd) && !close(go[1]));
}

static void nested(void)
{
    int fd = open("nested", O_CREAT | O_EXCL | O_RDWR, 0600);
    CHECK(fd >= 0);
    pid_t root = getpid(), child = fork();
    CHECK(child >= 0);
    if (!child) {
        identity(root);
        CHECK(write(fd, "A", 1) == 1);
        pid_t parent = getpid(), grandchild = fork();
        CHECK(grandchild >= 0);
        if (!grandchild) {
            identity(parent);
            CHECK(write(fd, "B", 1) == 1);
            _exit(48);
        }
        reap(grandchild, 48);
        CHECK(write(fd, "C", 1) == 1);
        _exit(49);
    }
    reap(child, 49);
    char buf[3];
    CHECK(lseek(fd, 0, SEEK_CUR) == 3 && pread(fd, buf, 3, 0) == 3);
    CHECK(!memcmp(buf, "ABC", 3) && !close(fd));
}

int main(int argc, char **argv)
{
    CHECK(argc == 3 && (!strcmp(argv[1], "direct") || !strcmp(argv[1], "guest")));
    guest = !strcmp(argv[1], "guest");
    identity(0);
    if (guest) {
        /* With unified PIDNS, Guest PID 1 (EMU init) is visible via kill(1, 0),
         * while kill(-1, 0) only targets other Native tasks in this pidns (none). */
        CHECK(!kill(1, 0));
        FAILS(kill(-1, 0), ESRCH);
    }
    int limit = atoi(argv[2]);
    CHECK(limit == 16 || limit == 128);
    capacity(limit);
    wait_child(0);
    wait_child(1);
    CHECK(!mkdir("sub", 0700));
    int fd = open("data", O_CREAT | O_EXCL | O_WRONLY, 0600);
    CHECK(fd == 3 && write(fd, "abc", 3) == 3 && !close(fd));
    inheritance(LEGACY, 0);
    if (guest) {
        FAILS(create(LEGACY, CLONE_FILES), EOPNOTSUPP);
        FAILS(create(LEGACY, CLONE_FS), EOPNOTSUPP);
        FAILS(create(LEGACY, CLONE_FILES | CLONE_FS), EOPNOTSUPP);
        FAILS(create(LEGACY, CLONE_VM), EOPNOTSUPP);
        FAILS(create(LEGACY, CLONE_SIGHAND | CLONE_VM), EOPNOTSUPP);
    } else {
        inheritance(LEGACY, CLONE_FILES);
        inheritance(LEGACY, CLONE_FS);
        inheritance(LEGACY, CLONE_FILES | CLONE_FS);
    }
    inheritance(MODERN, 0);
#ifdef SYS_fork
    inheritance(RAW_FORK, 0);
#endif
    suspended();
    mapping();
    nested();
    FAILS(waitpid(-1, NULL, WNOHANG), ECHILD);
    puts("PASS-PROCESS");
    return 0;
}
