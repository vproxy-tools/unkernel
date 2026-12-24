/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

#ifdef __x86_64__
#define LIBM "/lib/x86_64-linux-gnu/libm.so.6"
#else
#define LIBM "/lib/aarch64-linux-gnu/libm.so.6"
#endif

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "child-emu.c:%d: %s (errno %d)\n", __LINE__, #expr, errno); _Exit(90); \
} } while (0)
#define FAILS(expr, err) CHECK((expr) == -1 && errno == (err))

enum { GATE = 0, EVENTS = 1, DATA = 2 };
enum { LARGE = 80 * 1024 + 19 };

static char pattern(int i)
{
    return 'A' + (i * 7 + i / 4096) % 26;
}

static void path(char *out, const char *base, const char *leaf)
{
    int n = snprintf(out, PATH_MAX, "%s/%s", base, leaf);
    CHECK(n > 0 && n < PATH_MAX);
}

static void expect(int fd, char expected)
{
    char byte;
    CHECK(read(fd, &byte, 1) == 1 && byte == expected);
}

static void inherited(char **args)
{
    char cwd[PATH_MAX];
    CHECK(getcwd(cwd, sizeof(cwd)) && !strcmp(cwd, args[4]));
    CHECK(!strcmp(args[5], "two words") && !args[6][0]);
    CHECK(getenv("BRIDGE") && !strcmp(getenv("BRIDGE"), "child side"));
    if (!strcmp(args[1], "vfork")) {
        CHECK(strlen(args[8]) == LARGE);
        for (int i = 0; i < LARGE; i++)
            CHECK(args[8][i] == pattern(i));
    } else {
        CHECK(!args[8][0]);
    }
    CHECK(!fcntl(DATA, F_GETFD) && !fcntl(EVENTS, F_GETFD) && !fcntl(GATE, F_GETFD));
    /* Both original files and both ends of both original pipes were
     * CLOEXEC. Only the duplicates in the child should have survived. */
    for (int fd = 3; fd <= 8; ++fd)
        FAILS(fcntl(fd, F_GETFD), EBADF);
}

#ifdef EMU_CHILD
static volatile sig_atomic_t caught;

static void handler(int sig)
{
    int saved = errno;
    caught = write(EVENTS, "H", 1) == 1 ? sig : -1;
    errno = saved;
}

int main(int argc, char **argv)
{
    char target[PATH_MAX];
    if (argc == 11) {
        path(target, argv[5], "helper");
        CHECK(!strcmp(argv[0], target) && !strcmp(argv[1], "script option"));
        path(target, argv[4], "script");
        CHECK(!strcmp(argv[2], target) && !strcmp(argv[3], "vfork"));
        argv += 2;
    } else {
        CHECK(argc == 9 && !strcmp(argv[0], "child zero") && strcmp(argv[1], "vfork"));
    }
    inherited(argv);
    char *mode = argv[1];
    int again = !strcmp(argv[7], "again");
    CHECK(again ? !strcmp(mode, "round") : !strcmp(argv[7], "first"));
    expect(DATA, again ? 'd' : 'b');
    sigset_t signals;
    CHECK(!sigemptyset(&signals) && !sigprocmask(SIG_SETMASK, &signals, NULL));
    struct sigaction act = {.sa_handler = SIG_DFL, .sa_flags = SA_RESTART};
    if (!strcmp(mode, "handler"))
        act.sa_handler = handler;
    if (!strcmp(mode, "ignore"))
        act.sa_handler = SIG_IGN;
    CHECK(!sigemptyset(&act.sa_mask) && !sigaction(SIGTERM, &act, NULL));
    pid_t pid = getpid();
    CHECK(write(EVENTS, &pid, sizeof(pid)) == sizeof(pid));
    expect(GATE, 'G');
    if (!strcmp(mode, "round") && !again) {
        path(target, argv[3], "back");
        argv[7] = "native";
        execve(target, argv, environ);
        CHECK(0);
    }
    if (!strcmp(mode, "self")) {
        act.sa_handler = SIG_DFL;
        CHECK(!sigaction(SIGUSR2, &act, NULL) && !kill(pid, SIGUSR2));
        CHECK(0);
    }
    CHECK(caught == (!strcmp(mode, "handler") ? SIGTERM : 0));
    return again ? 63 : 61;
}

#else

static volatile sig_atomic_t relayed, relay_pid = -1, relay_code;

static void relay_signal(int sig, siginfo_t *info, void *context)
{
    int saved = errno;
    (void)context;
    relay_pid = info->si_pid;
    relay_code = info->si_code;
    relayed = write(EVENTS, "U", 1) == 1 ? sig : -1;
    errno = saved;
}

static void relay(char **args)
{
    CHECK(!strcmp(args[1], "round") && !strcmp(args[7], "native"));
    inherited(args);
    expect(DATA, 'c');
    struct sigaction action = {.sa_sigaction = relay_signal, .sa_flags = SA_RESTART | SA_SIGINFO};
    CHECK(!sigemptyset(&action.sa_mask) && !sigaction(SIGUSR1, &action, NULL));
    CHECK(write(EVENTS, "N", 1) == 1);
    expect(GATE, 'G');
    /* A round trip through EMU starts a separate native PID domain. */
    CHECK(relayed == SIGUSR1 && relay_code == SI_USER && relay_pid == getppid());
    char target[PATH_MAX];
    path(target, args[2], "leave");
    args[7] = "again";
    execve(target, args, environ);
    CHECK(0);
}

static pid_t launch(char **args, int data, int tx, int rx)
{
    char target[PATH_MAX];
    char *env[] = {"BRIDGE=child side", NULL};
    pid_t child;
    if (!strcmp(args[1], "spawn")) {
        posix_spawn_file_actions_t actions;
        CHECK(!posix_spawn_file_actions_init(&actions));
        CHECK(!posix_spawn_file_actions_adddup2(&actions, rx, 0));
        CHECK(!posix_spawn_file_actions_adddup2(&actions, tx, 1));
        CHECK(!posix_spawn_file_actions_adddup2(&actions, data, 2));
        path(target, args[2], "job");
        char *shell[] = {"sh", target, args[4], NULL};
        int err = posix_spawn(&child, "/bin/sh", &actions, NULL, shell, env);
        CHECK(!err);
        CHECK(!posix_spawn_file_actions_destroy(&actions));
        return child;
    }
    int suspend = !strcmp(args[1], "vfork");
    if (suspend)
        path(target, args[2], "script");
    else if (!strcmp(args[1], "fork"))
        path(target, args[2], "leave");
    else
        path(target, args[3], "helper");
    child = suspend ? vfork() : fork();
    if (!child) {
        if (dup2(data, DATA) != DATA || dup2(tx, EVENTS) != EVENTS || dup2(rx, GATE) != GATE)
            _exit(91);
        execve(target, args, env);
        _exit(92);
    }
    return child;
}

static void alive(pid_t child)
{
    int status;
    CHECK(!kill(child, 0) && !waitpid(child, &status, WNOHANG));
    siginfo_t info = {.si_pid = -1};
    CHECK(!waitid(P_PID, child, &info, WEXITED | WNOHANG | WNOWAIT) && !info.si_pid);
}

static void reap(pid_t child, int code, int sig)
{
    siginfo_t info;
    CHECK(!waitid(P_PID, child, &info, WEXITED | WNOWAIT));
    CHECK(info.si_pid == child && info.si_signo == SIGCHLD);
    CHECK(info.si_code == (sig ? CLD_KILLED : CLD_EXITED));
    CHECK(info.si_status == (sig ? sig : code));
    struct rusage usage;
    int status;
    CHECK(wait4(child, &status, 0, &usage) == child);
    if (sig)
        CHECK(WIFSIGNALED(status) && WTERMSIG(status) == sig);
    else
        CHECK(WIFEXITED(status) && WEXITSTATUS(status) == code);
    FAILS(waitpid(child, &status, WNOHANG), ECHILD);
    FAILS(waitpid(-1, &status, WNOHANG), ECHILD);
}

static void run_case(char *mode, char *rx, char *plain)
{
    int data = open("data", O_RDONLY | O_CLOEXEC), lib = open(LIBM, O_RDONLY | O_CLOEXEC);
    int events[2], gate[2];
    CHECK(data == 3 && lib == 4 && !pipe2(events, O_CLOEXEC) && !pipe2(gate, O_CLOEXEC));
    CHECK(gate[1] == 8);
    expect(data, 'a');
    char cwd[PATH_MAX];
    CHECK(getcwd(cwd, sizeof(cwd)));
    static char payload[LARGE + 1];
    char *args[] = {"child zero", mode, rx, plain, cwd, "two words", "", "first", "", NULL};
    if (!strcmp(mode, "vfork")) {
        for (int i = 0; i < LARGE; i++)
            payload[i] = pattern(i);
        args[8] = payload;
    }
    pid_t child = launch(args, data, events[1], gate[0]);
    CHECK(child > 0 && !close(events[1]) && !close(gate[0]));
    int code = 61, sig = 0;
    if (!strcmp(mode, "spawn")) {
        expect(events[0], 'S');
        alive(child);
        CHECK(lseek(data, 0, SEEK_CUR) == 6 && write(gate[1], "go\n", 3) == 3);
        code = 62;
    } else {
        pid_t first;
        CHECK(read(events[0], &first, sizeof(first)) == sizeof(first) && first > 0);
        /* Reaching this handshake proves that the waiting vfork parent
         * resumed before its child's emulated image could exit. */
        alive(child);
        CHECK(lseek(data, 0, SEEK_CUR) == 2);
        if (!strcmp(mode, "round")) {
            CHECK(write(gate[1], "G", 1) == 1);
            expect(events[0], 'N');
            alive(child);
            /* Address the child by its original PID even though it has
             * entered a new Native image through an intervening EMU exec. */
            CHECK(!kill(child, SIGUSR1));
            expect(events[0], 'U');
            CHECK(lseek(data, 0, SEEK_CUR) == 3 && write(gate[1], "G", 1) == 1);
            pid_t second;
            CHECK(read(events[0], &second, sizeof(second)) == sizeof(second) && second == first);
            alive(child);
            CHECK(lseek(data, 0, SEEK_CUR) == 4);
            code = 63;
        }
        if (!strcmp(mode, "term")) {
            CHECK(!kill(child, SIGTERM));
            sig = SIGTERM;
        } else {
            if (!strcmp(mode, "handler") || !strcmp(mode, "ignore")) {
                CHECK(!kill(child, SIGTERM));
                if (!strcmp(mode, "handler"))
                    expect(events[0], 'H');
                alive(child);
            }
            if (!strcmp(mode, "self"))
                sig = SIGUSR2;
            CHECK(write(gate[1], "G", 1) == 1);
        }
    }
    reap(child, code, sig);
    char c;
    CHECK(!read(events[0], &c, 1));
    CHECK(fcntl(data, F_GETFD) == FD_CLOEXEC && fcntl(lib, F_GETFD) == FD_CLOEXEC);
    expect(lib, '\177');
    CHECK(!close(events[0]) && !close(gate[1]) && !close(data) && !close(lib));
    printf("PASS-%s\n", mode);
    CHECK(!fflush(stdout));
}

int main(int argc, char **argv)
{
    if (argc == 9) {
        relay(argv);
        CHECK(0);
    }
    CHECK(argc == 3);
    int fd = open("data", O_CREAT | O_EXCL | O_WRONLY, 0600);
    CHECK(fd >= 0 && write(fd, "abcde\n", 6) == 6 && !close(fd));
    char *modes[] = {"fork", "vfork", "spawn", "term", "self", "ignore", "handler", "round"};
    for (size_t i = 0; i < sizeof(modes) / sizeof(*modes); ++i)
        run_case(modes[i], argv[1], argv[2]);
    /* Exceed the count of binding slots without concurrent children. */
    for (int i = 0; i < 10; ++i)
        run_case("reuse", argv[1], argv[2]);
    return 0;
}
#endif
