/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "emu-signals.c:%d: %s (errno %d)\n", __LINE__, #expr, errno); _Exit(90); \
} } while (0)
#define FAILS(expr, err) CHECK((expr) == -1 && errno == (err))

enum { GATE = 0, EVENTS = 1 };

#ifdef EMU_SENDER
static void marker(int fd, char want)
{
    struct pollfd p = {.fd = fd, .events = POLLIN};
    char value;
    CHECK(poll(&p, 1, 5000) == 1 && read(fd, &value, 1) == 1 && value == want);
}

static void denied(pid_t target)
{
    pid_t sibling = fork();
    CHECK(sibling >= 0);
    if (!sibling) {
        CHECK(!setgroups(0, NULL) && !setgid(65533) && !setuid(65533));
        CHECK(getuid() == 65533 && geteuid() == 65533);
        FAILS(kill(target, 0), EPERM);
        FAILS(kill(target, SIGUSR1), EPERM);
        _exit(0);
    }
    int status;
    CHECK(waitpid(sibling, &status, 0) == sibling && !status);
    puts("PASS-permission");
}

static void reap(pid_t child, int fatal)
{
    siginfo_t info;
    CHECK(!waitid(P_PID, child, &info, WEXITED | WNOWAIT));
    CHECK(info.si_signo == SIGCHLD && info.si_pid == child);
    CHECK(info.si_code == (fatal ? CLD_KILLED : CLD_EXITED));
    CHECK(info.si_status == (fatal ? fatal : 57));
    int status;
    CHECK(waitpid(child, &status, 0) == child);
    if (fatal)
        CHECK(WIFSIGNALED(status) && WTERMSIG(status) == fatal);
    else
        CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 57);
    FAILS(waitpid(child, &status, WNOHANG), ECHILD);
    FAILS(kill(child, 0), ESRCH);
}

static void run_case(char *target, char *mode, char *sender)
{
    int events[2], gate[2];
    CHECK(!pipe2(events, O_CLOEXEC) && !pipe2(gate, O_CLOEXEC));
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        CHECK(dup2(events[1], EVENTS) == EVENTS && dup2(gate[0], GATE) == GATE);
        execl(target, "receiver", mode, sender, (char *)NULL);
        CHECK(0);
    }
    CHECK(!close(events[1]) && !close(gate[0]));
    marker(events[0], 'R');
    CHECK(!kill(child, 0));
    FAILS(kill(child, 65), EINVAL);
    FAILS(kill(INT_MAX, 0), ESRCH);
    if (!strcmp(mode, "blocked") && !geteuid())
        denied(child);
    /* The receiver is about to read the empty pipe. Do not supply its
     * input until it has acknowledged delivery from inside the handler. */
    CHECK(!usleep(60000));
    int fatal = !strcmp(mode, "term") ? SIGTERM : !strcmp(mode, "kill") ? SIGKILL : 0;
    CHECK(!kill(child, fatal ? fatal : SIGUSR1));
    if (!fatal) {
        if (!strcmp(mode, "blocked")) {
            CHECK(write(gate[1], "B", 1) == 1);
            marker(events[0], 'P');
        }
        if (strcmp(mode, "ignore"))
            marker(events[0], 'H');
        if (!strcmp(mode, "interrupt"))
            marker(events[0], 'I');
        CHECK(!waitpid(child, NULL, WNOHANG) && !kill(child, 0));
        CHECK(write(gate[1], "G", 1) == 1);
    }
    reap(child, fatal);
    char byte;
    CHECK(!read(events[0], &byte, 1));
    CHECK(!close(events[0]) && !close(gate[1]));
    printf("PASS-%s\n", mode);
    CHECK(!fflush(stdout));
}

int main(int argc, char **argv)
{
    char sender[32];
    CHECK(argc == 2 || (argc == 3 && !strcmp(argv[2], "forwarded")));
    snprintf(sender, sizeof(sender), "%d", getpid());
    char *modes[] = {"interrupt", "restart", "blocked", "ignore", "term", "kill", "leader"};
    for (size_t i = 0; i < sizeof(modes) / sizeof(*modes); ++i)
        run_case(argv[1], modes[i], argc == 3 ? "forwarded" : sender);
    return 0;
}

#else

static _Thread_local volatile sig_atomic_t received, sender_pid = -1, sender_code;
static pid_t expected_pid;
static pthread_t leader;

static void handler(int sig, siginfo_t *info, void *context)
{
    int saved = errno;
    (void)context;
    sender_pid = info->si_pid;
    sender_code = info->si_code;
    received = !received && info->si_signo == sig && write(EVENTS, "H", 1) == 1 ? sig : -1;
    errno = saved;
}

static void receive_signal(const char *mode)
{
    int blocked = !strcmp(mode, "blocked"), ignore = !strcmp(mode, "ignore");
    int restart = !strcmp(mode, "restart") || !strcmp(mode, "leader");
    struct sigaction act = {.sa_sigaction = handler, .sa_flags = SA_SIGINFO};
    if (restart)
        act.sa_flags |= SA_RESTART;
    if (ignore) {
        act.sa_flags = 0;
        act.sa_handler = SIG_IGN;
    }
    CHECK(!sigemptyset(&act.sa_mask) && !sigaction(SIGUSR1, &act, NULL));
    struct sigaction terminate = {.sa_handler = SIG_DFL};
    CHECK(!sigemptyset(&terminate.sa_mask) && !sigaction(SIGTERM, &terminate, NULL));
    sigset_t mask, pending;
    CHECK(!sigemptyset(&mask));
    if (blocked)
        CHECK(!sigaddset(&mask, SIGUSR1));
    CHECK(!sigprocmask(SIG_SETMASK, &mask, NULL));
    CHECK(write(EVENTS, "R", 1) == 1);
    char c;
    ssize_t n = read(GATE, &c, 1);
    if (blocked) {
        CHECK(n == 1 && c == 'B' && !received);
        CHECK(!sigpending(&pending) && sigismember(&pending, SIGUSR1) == 1);
        CHECK(write(EVENTS, "P", 1) == 1);
        CHECK(!sigprocmask(SIG_UNBLOCK, &mask, NULL) && received == SIGUSR1);
        n = read(GATE, &c, 1);
    } else if (!strcmp(mode, "interrupt")) {
        CHECK(n == -1 && errno == EINTR && received == SIGUSR1);
        CHECK(write(EVENTS, "I", 1) == 1);
        n = read(GATE, &c, 1);
    }
    CHECK(n == 1 && c == 'G' && received == (ignore ? 0 : SIGUSR1));
    if (!ignore) {
        CHECK(sender_code == SI_USER);
        CHECK(sender_pid == expected_pid);
    }
    CHECK(!sigpending(&pending) && !sigismember(&pending, SIGUSR1));
}

static void *survivor(void *unused)
{
    (void)unused;
    /* Wait for the leader's TID to be cleared before the parent probes
     * the process ID or signals the remaining member of the group. */
    CHECK(!pthread_join(leader, NULL));
    CHECK(getpid() != syscall(SYS_gettid));
    receive_signal("leader");
    _exit(57);
}

int main(int argc, char **argv)
{
    CHECK(argc == 3 && getpid() == syscall(SYS_gettid));
    int forwarded = !strcmp(argv[2], "forwarded");
    expected_pid = forwarded ? 0 : atoi(argv[2]);
    if (forwarded)
        CHECK(getppid() > 1);
    else
        CHECK(getppid() == expected_pid);
    if (!strcmp(argv[1], "leader")) {
        pthread_t thread;
        leader = pthread_self();
        CHECK(!pthread_create(&thread, NULL, survivor, NULL));
        pthread_exit(NULL);
    }
    receive_signal(argv[1]);
    return 57;
}
#endif
