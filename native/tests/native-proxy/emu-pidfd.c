/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "emu-pidfd.c:%d: %s (errno %d)\n", __LINE__, #expr, errno); _exit(91); \
} } while (0)
#define FAILS(expr, err) CHECK((expr) == -1 && errno == (err))
#define SEND(fd, sig, info, flags) syscall(SYS_pidfd_send_signal, fd, sig, info, flags)
enum { GATE = 0, EVENTS = 1, THREAD = 1, TGID = 2, GROUP = 4 };

static void marker(int fd, char want)
{
    char c;
    struct pollfd p = {.fd = fd, .events = POLLIN};
    CHECK(poll(&p, 1, 5000) == 1 && read(fd, &c, 1) == 1 && c == want);
}

struct report {
    int sig, code, sender, value;
};

static void handler(int sig, siginfo_t *info, void *unused)
{
    int saved = errno;
    (void)unused;
    struct report r = {sig, info->si_code, info->si_pid,
                       info->si_code == SI_QUEUE ? info->si_value.sival_int : 0};
    if (write(EVENTS, &r, sizeof(r)) != sizeof(r))
        _exit(92);
    errno = saved;
}

static void receiver(const char *next)
{
    struct sigaction act = {.sa_flags = SA_SIGINFO | SA_RESTART, .sa_sigaction = handler};
    sigset_t mask;
    CHECK(!sigemptyset(&mask) && !sigprocmask(SIG_SETMASK, &mask, NULL));
    CHECK(!sigemptyset(&act.sa_mask) && !sigaction(SIGUSR1, &act, NULL));
    CHECK(!sigaction(SIGUSR2, &act, NULL));
    CHECK(write(EVENTS, "R", 1) == 1);
    char c;
    CHECK(read(GATE, &c, 1) == 1);
    if (c == 'X' && next) {
        execl(next, "receiver", "receive", NULL);
        CHECK(0);
    }
    CHECK(c == 'Q');
    _exit(54);
}

struct child {
    pid_t pid;
    int fd, events, gate;
};

static struct child launch(const char *app, const char *next, pid_t group)
{
    int events[2], gate[2];
    CHECK(!pipe2(events, O_CLOEXEC) && !pipe2(gate, O_CLOEXEC));
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        CHECK(!setpgid(0, group));
        CHECK(dup2(events[1], EVENTS) == EVENTS && dup2(gate[0], GATE) == GATE);
        marker(GATE, 'G');
        execl(app, "receiver", "receive", next, NULL);
        CHECK(0);
    }
    CHECK(!close(events[1]) && !close(gate[0]));
    /* Pin the task before it crosses the first exec boundary. */
    int fd = syscall(SYS_pidfd_open, pid, O_NONBLOCK);
    CHECK(fd >= 0 && fcntl(fd, F_GETFD) == FD_CLOEXEC);
    CHECK(write(gate[1], "G", 1) == 1);
    marker(events[0], 'R');
    CHECK(getpgid(pid) == (group ? group : pid));
    struct pollfd watch = {.fd = fd, .events = POLLIN};
    CHECK(!poll(&watch, 1, 0));
    siginfo_t info;
    FAILS(waitid(P_PIDFD, fd, &info, WEXITED), EAGAIN);
    return (struct child){pid, fd, events[0], gate[1]};
}

static void expect(struct child c, int sig, int code, int sender, int value)
{
    struct pollfd p = {.fd = c.events, .events = POLLIN};
    struct report r;
    CHECK(poll(&p, 1, 5000) == 1 && read(c.events, &r, sizeof(r)) == sizeof(r));
    CHECK(r.sig == sig && r.code == code && r.sender == sender && r.value == value);
}

static void finish(struct child c, int fatal)
{
    if (fatal)
        CHECK(!SEND(c.fd, SIGKILL, NULL, 0));
    else
        CHECK(write(c.gate, "Q", 1) == 1);
    struct pollfd watch = {.fd = c.fd, .events = POLLIN};
    CHECK(poll(&watch, 1, 5000) == 1 && (watch.revents & POLLIN));
    siginfo_t info;
    CHECK(!waitid(P_PIDFD, c.fd, &info, WEXITED | WNOWAIT));
    CHECK(info.si_pid == c.pid && info.si_code == (fatal ? CLD_KILLED : CLD_EXITED));
    CHECK(info.si_status == (fatal ? SIGKILL : 54));
    int status;
    CHECK(waitpid(c.pid, &status, 0) == c.pid && status == (fatal ? SIGKILL : 54 << 8));
    FAILS(waitid(P_PIDFD, c.fd, &info, WEXITED), ECHILD);
    FAILS(SEND(c.fd, 0, NULL, 0), ESRCH);
    char extra;
    CHECK(!read(c.events, &extra, 1) && !close(c.events) && !close(c.gate));
}

static void denied(int fd)
{
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        CHECK(!setgroups(0, NULL) && !setgid(65533) && !setuid(65533));
        FAILS(SEND(fd, 0, NULL, 0), EPERM);
        FAILS(SEND(fd, SIGUSR1, NULL, 0), EPERM);
        _exit(0);
    }
    int status;
    CHECK(waitpid(pid, &status, 0) == pid && !status);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && !strcmp(argv[1], "receive"))
        receiver(argv[2]);
    CHECK(argc == 4);
    int guest = !strcmp(argv[3], "guest");
    pid_t sender = guest ? 0 : getpid();
    struct child first = launch(argv[1], argv[2], 0);
    struct child sibling = launch(argv[2], NULL, first.pid);
    CHECK(first.pid > 1 && first.pid != getpgrp());
    int fd = first.fd;
    CHECK(!SEND(fd, 0, NULL, 0));
    FAILS(SEND(first.events, SIGUSR1, NULL, 0), EBADF);
    FAILS(SEND(fd, 65, NULL, 0), EINVAL);
    FAILS(SEND(fd, SIGUSR1, NULL, THREAD | GROUP), EINVAL);
    FAILS(SEND(fd, SIGUSR1, (void *)1, 0), EFAULT);
    siginfo_t queued = {.si_signo = SIGUSR1, .si_code = SI_QUEUE, .si_pid = getpid()};
    queued.si_value.sival_int = 0x1234;
    FAILS(SEND(fd, SIGUSR2, &queued, 0), EINVAL);
    if (!geteuid())
        denied(fd);
    if (guest) {
        FAILS(SEND(fd, SIGUSR1, &queued, 0), EOPNOTSUPP);
        FAILS(SEND(fd, SIGUSR1, NULL, THREAD), EOPNOTSUPP);
        CHECK(!SEND(fd, 0, NULL, GROUP));
    }
    CHECK(!SEND(fd, SIGUSR1, NULL, guest ? TGID : 0));
    expect(first, SIGUSR1, SI_USER, sender, 0);
    /* The WSL2 host predates the process-group flag. Use the isolated
     * group created above as the direct Linux delivery reference. */
    if (guest)
        CHECK(!SEND(fd, SIGUSR2, NULL, GROUP));
    else
        CHECK(!kill(-first.pid, SIGUSR2));
    expect(first, SIGUSR2, SI_USER, sender, 0);
    expect(sibling, SIGUSR2, SI_USER, getpid(), 0);
    CHECK(write(first.gate, "X", 1) == 1);
    marker(first.events, 'R');
    CHECK(!SEND(fd, SIGUSR1, &queued, 0));
    expect(first, SIGUSR1, SI_QUEUE, getpid(), 0x1234);
    finish(first, 0);
    /* The process is gone, but the group still owns the old leader's
     * PID object until its last remaining member exits. */
    if (guest)
        CHECK(!SEND(fd, SIGUSR1, NULL, GROUP));
    else
        CHECK(!kill(-first.pid, SIGUSR1));
    expect(sibling, SIGUSR1, SI_USER, getpid(), 0);
    finish(sibling, 0);
    if (guest)
        FAILS(SEND(fd, 0, NULL, GROUP), ESRCH);
    /* The next Native process can reuse the old binding's slot. */
    struct child last = launch(argv[1], NULL, 0);
    FAILS(SEND(first.fd, SIGUSR1, NULL, 0), ESRCH);
    CHECK(!SEND(last.fd, SIGUSR1, NULL, 0));
    expect(last, SIGUSR1, SI_USER, sender, 0);
    finish(last, 1);
    CHECK(!close(first.fd) && !close(sibling.fd) && !close(last.fd));
    puts("PASS-PIDFD");
    return 0;
}
