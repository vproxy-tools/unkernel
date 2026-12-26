/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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
    fprintf(stderr, "exec-emu.c:%d: %s (errno %d)\n", __LINE__, #expr, errno); _Exit(90); \
} } while (0)
#define FAILS(expr, err) CHECK((expr) == -1 && errno == (err))

enum { GATE = 0, EVENTS = 1, DATA = 2, CLOSE_DATA = 20, CLOSE_LIB = 21 };

static void path(char *out, const char *dir, const char *leaf)
{
    int n = snprintf(out, PATH_MAX, "%s/%s", dir, leaf);
    CHECK(n > 0 && n < PATH_MAX);
}

static void expect(int fd, char want)
{
    char value;
    CHECK(read(fd, &value, 1) == 1 && value == want);
}

/* Alternate which signal is blocked and which is ignored on every
 * transition. A stale mask from an earlier image must not pass. */
static void prepare_signals(int blocked, int ignored)
{
    sigset_t set;
    struct sigaction action = {.sa_handler = SIG_DFL};
    CHECK(!sigemptyset(&action.sa_mask) && !sigaction(blocked, &action, NULL));
    action.sa_handler = SIG_IGN;
    CHECK(!sigaction(ignored, &action, NULL));
    CHECK(!sigemptyset(&set) && !sigaddset(&set, blocked));
    CHECK(!sigprocmask(SIG_SETMASK, &set, NULL));
}

static void check_signals(int blocked, int ignored)
{
    sigset_t set;
    struct sigaction action;
    CHECK(!sigprocmask(SIG_SETMASK, NULL, &set));
    CHECK(sigismember(&set, blocked) == 1 && !sigismember(&set, ignored));
    CHECK(!sigaction(blocked, NULL, &action) && action.sa_handler == SIG_DFL);
    CHECK(!sigaction(ignored, NULL, &action) && action.sa_handler == SIG_IGN);
    CHECK(!kill(getpid(), ignored));
}

static void inherited(char **args, const char *stage)
{
    CHECK(!strcmp(args[8], "two words") && !args[9][0]);
    CHECK(getenv("STAGE") && !strcmp(getenv("STAGE"), stage));
    CHECK(getenv("VALUE") && !strcmp(getenv("VALUE"), "two words=ok"));
    CHECK(getenv("EMPTY") && !*getenv("EMPTY"));
    CHECK(!fcntl(DATA, F_GETFD) && !fcntl(EVENTS, F_GETFD) && !fcntl(GATE, F_GETFD));
    FAILS(fcntl(CLOSE_DATA, F_GETFD), EBADF);
    FAILS(fcntl(CLOSE_LIB, F_GETFD), EBADF);
}

#ifdef EMU_HELPER
static int rounds(const char *mode)
{
    return !strcmp(mode, "repeat") ? 3 : 1;
}

static void enter_native(char **args, int round)
{
    char target[PATH_MAX], index[16];
    int links = !strcmp(args[1], "links") || !strcmp(args[1], "repeat");
    path(target, links ? args[6] : args[5], links ? "enter" : "native");
    snprintf(index, sizeof(index), "%d", round);
    args[0] = "native zero";
    args[7] = index;
    char *env[] = {"STAGE=to native", "VALUE=two words=ok", "EMPTY=", NULL};
    CHECK(dup3(DATA, CLOSE_DATA, O_CLOEXEC) == CLOSE_DATA);
    prepare_signals(SIGUSR1, SIGUSR2);
    execve(target, args, env);
    CHECK(0);
}

static void run_case(char *mode, char *rx, char *plain)
{
    int data = open("data", O_RDONLY | O_CLOEXEC), events[2], gate[2];
    CHECK(data >= 0 && !pipe2(events, O_CLOEXEC) && !pipe2(gate, O_CLOEXEC));
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        char pid[24], parent[24], cwd[PATH_MAX];
        snprintf(pid, sizeof(pid), "%d", getpid());
        snprintf(parent, sizeof(parent), "%d", getppid());
        CHECK(getcwd(cwd, sizeof(cwd)));
        CHECK(dup2(data, DATA) == DATA && dup2(events[1], EVENTS) == EVENTS);
        CHECK(dup2(gate[0], GATE) == GATE);
        char *args[] = {"", mode, pid, parent, cwd, rx, plain, "", "two words", "", NULL};
        enter_native(args, 0);
    }
    CHECK(!close(events[1]) && !close(gate[0]));
    int status;
    for (int i = 0; i < rounds(mode); ++i) {
        expect(events[0], 'N');
        expect(events[0], 'E');
        pid_t reported;
        CHECK(read(events[0], &reported, sizeof(reported)) == sizeof(reported));
        CHECK(reported == child);
        /* An exiting Host binding is not a waitable Guest child. */
        CHECK(!waitpid(child, &status, WNOHANG));
        CHECK(lseek(data, 0, SEEK_CUR) == 2 * (i + 1));
        CHECK(write(gate[1], "G", 1) == 1);
    }
    CHECK(waitpid(child, &status, 0) == child);
    if (!strcmp(mode, "signal"))
        CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM);
    else
        CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 70 + rounds(mode));
    FAILS(waitpid(child, NULL, WNOHANG), ECHILD);
    FAILS(waitpid(-1, NULL, WNOHANG), ECHILD);
    char byte;
    CHECK(!read(events[0], &byte, 1));
    CHECK(!close(events[0]) && !close(gate[1]) && !close(data));
    printf("PASS-%s\n", mode);
}

static int controller(char *rx, char *plain)
{
    int data = open("data", O_CREAT | O_EXCL | O_WRONLY, 0600);
    CHECK(data >= 0 && write(data, "012345", 6) == 6 && !close(data));
    CHECK(!mkdir("work", 0700));
    int extra = open("work/extra", O_CREAT | O_EXCL | O_WRONLY, 0600);
    CHECK(extra >= 0 && write(extra, "abc", 3) == 3 && !close(extra));
    char *modes[] = {"plain", "links", "script", "shell", "empty", "repeat", "signal"};
    for (size_t i = 0; i < sizeof(modes) / sizeof(*modes); ++i)
        run_case(modes[i], rx, plain);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 4 && !strcmp(argv[1], "parent"))
        return controller(argv[2], argv[3]);
    char expected[PATH_MAX], cwd[PATH_MAX];
    if (argc == 12) {
        path(expected, argv[8], "controller");
        CHECK(!strcmp(argv[0], expected) && !strcmp(argv[1], "script option"));
        path(expected, argv[7], "script");
        CHECK(!strcmp(argv[2], expected) && !strcmp(argv[3], "script"));
        argv += 2;
    } else {
        CHECK(argc == 10 && strcmp(argv[1], "script"));
        if (!strcmp(argv[1], "shell")) {
            path(expected, argv[6], "controller");
            CHECK(!strcmp(argv[0], expected) && getenv("SHELL_RAN"));
        } else {
            CHECK(!strcmp(argv[0], "emu zero"));
        }
    }
    CHECK(getpid() == atoi(argv[2]) && getppid() == atoi(argv[3]));
    path(expected, argv[4], "work");
    CHECK(getcwd(cwd, sizeof(cwd)) && !strcmp(cwd, expected));
    inherited(argv, "to emu");
    /* The intervening shell sets its own signal dispositions. */
    if (strcmp(argv[1], "shell"))
        check_signals(SIGUSR2, SIGUSR1);
    int round = atoi(argv[7]);
    CHECK(round >= 0 && round < rounds(argv[1]));
    expect(DATA, '1' + round * 2);
    int extra = open("extra", O_RDONLY | O_CLOEXEC);
    char ch;
    CHECK(extra >= 0 && pread(extra, &ch, 1, round) == 1 && ch == 'a' + round && !close(extra));
    pid_t reported = getpid();
    CHECK(write(EVENTS, "E", 1) == 1);
    CHECK(write(EVENTS, &reported, sizeof(reported)) == sizeof(reported));
    expect(GATE, 'G');
    if (round + 1 < rounds(argv[1])) {
        CHECK(!chdir(".."));
        enter_native(argv, round + 1);
    }
    if (!strcmp(argv[1], "signal")) {
        CHECK(!kill(getpid(), SIGTERM));
        CHECK(0);
    }
    return 71 + round;
}

#else

/* The same exec must succeed after the last child has been reaped.
 * Keep the library CLOEXEC so it cannot cause the first rejection. */
static void parent_rollback(const char *target, char **args, char **env)
{
    int gate[2], status;
    pid_t parent = getpid();
    CHECK(!pipe2(gate, O_CLOEXEC));
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        CHECK(!close(gate[1]));
        expect(gate[0], 'G');
        CHECK(getppid() == parent && lseek(DATA, 0, SEEK_CUR) == 1);
        _exit(74);
    }
    CHECK(!close(gate[0]));
    FAILS(execve(target, args, env), EOPNOTSUPP);
    CHECK(getpid() == parent && getppid() > 0);
    check_signals(SIGUSR2, SIGUSR1);
    CHECK(!fcntl(DATA, F_GETFD) && lseek(DATA, 0, SEEK_CUR) == 1);
    CHECK(fcntl(CLOSE_DATA, F_GETFD) == FD_CLOEXEC);
    CHECK(fcntl(CLOSE_LIB, F_GETFD) == FD_CLOEXEC);
    expect(CLOSE_LIB, '\177');
    CHECK(!waitpid(child, &status, WNOHANG));
    CHECK(write(gate[1], "G", 1) == 1 && !close(gate[1]));
    siginfo_t info = {0};
    CHECK(!waitid(P_PID, child, &info, WEXITED | WNOWAIT));
    CHECK(info.si_pid == child && info.si_code == CLD_EXITED && info.si_status == 74);
    /* A zombie still belongs to this parent even if all guest FDs are gone. */
    FAILS(execve(target, args, env), EOPNOTSUPP);
    check_signals(SIGUSR2, SIGUSR1);
    CHECK(fcntl(CLOSE_LIB, F_GETFD) == FD_CLOEXEC && lseek(CLOSE_LIB, 0, SEEK_CUR) == 1);
    CHECK(waitpid(child, &status, 0) == child);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 74);
    FAILS(waitpid(child, NULL, WNOHANG), ECHILD);
}

int main(int argc, char **argv)
{
    CHECK(argc == 10 && !strcmp(argv[0], "native zero"));
    char target[PATH_MAX], cwd[PATH_MAX];
    CHECK(getcwd(cwd, sizeof(cwd)) && !strcmp(cwd, argv[4]));
    inherited(argv, "to native");
    check_signals(SIGUSR1, SIGUSR2);
    int round = atoi(argv[7]);
    expect(DATA, '0' + round * 2);
    CHECK(!chdir("work"));
    int lib = open(LIBM, O_RDONLY | O_CLOEXEC);
    CHECK(lib >= 0 && dup3(lib, CLOSE_LIB, O_CLOEXEC) == CLOSE_LIB && !close(lib));
    CHECK(dup3(DATA, CLOSE_DATA, O_CLOEXEC) == CLOSE_DATA);
    CHECK(write(EVENTS, "N", 1) == 1);
    prepare_signals(SIGUSR2, SIGUSR1);
    char *env[] = {"STAGE=to emu", "VALUE=two words=ok", "EMPTY=", NULL};
    argv[0] = "emu zero";
    if (!strcmp(argv[1], "links") || !strcmp(argv[1], "repeat"))
        path(target, argv[5], "leave");
    else if (!strcmp(argv[1], "script") || !strcmp(argv[1], "shell"))
        path(target, argv[5], argv[1]);
    else
        path(target, argv[6], "controller");
    /* The direct Linux reference has no execution-mode boundary. */
    if (!strcmp(argv[1], "plain") && access("/proc/kw_native_stats", F_OK) == 0)
        parent_rollback(target, argv, env);
    if (!strcmp(argv[1], "empty")) {
        int fd = open(target, O_RDONLY | O_CLOEXEC);
        CHECK(fd >= 0);
        syscall(SYS_execveat, fd, "", argv, env, AT_EMPTY_PATH);
    } else {
        execve(target, argv, env);
    }
    CHECK(0);
}
#endif
