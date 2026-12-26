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
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifdef __x86_64__
#define LIBM "/lib/x86_64-linux-gnu/libm.so.6"
#else
#define LIBM "/lib/aarch64-linux-gnu/libm.so.6"
#endif

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "reexec.c:%d: %s (errno %d)\n", __LINE__, #expr, errno); _Exit(90); \
} } while (0)
#define FAILS(expr, err) CHECK((expr) == -1 && errno == (err))

enum { ARG_BYTES = 80 * 1024 + 17, ENV_BYTES = 72 * 1024 + 29 };
enum { HOLD_FD = 12 };
static char large[ARG_BYTES + 1], variable[ENV_BYTES + 5];

static void strings(void)
{
    for (int i = 0; i < ARG_BYTES; ++i)
        large[i] = 'a' + (i * 3 + i / 4096) % 26;
    memcpy(variable, "BIG=", 4);
    for (int i = 0; i < ENV_BYTES; ++i)
        variable[4 + i] = 'A' + (i * 5 + i / 4096) % 26;
}

static void path(char *out, const char *root, const char *leaf)
{
    int n = snprintf(out, PATH_MAX, "%s/%s", root, leaf);
    CHECK(n > 0 && n < PATH_MAX);
}

#ifndef REEXEC_STEP
static int holders(void)
{
    const char *value = getenv("UK_NATIVE_TASK_LIMIT");
    CHECK(value);
    int limit = atoi(value);
    CHECK(limit == 16 || limit == 128);
    return limit - 1;
}

static void expect(int fd, char value)
{
    char c;
    CHECK(read(fd, &c, 1) == 1 && c == value);
}
#endif

static void inherited(void)
{
    CHECK(!fcntl(3, F_GETFD) && !fcntl(4, F_GETFD));
    CHECK(lseek(3, 0, SEEK_CUR) == 1 && lseek(4, 0, SEEK_CUR) == 1);
    char buf[4];
    CHECK(pread(3, buf, 2, 0) == 2 && !memcmp(buf, "ab", 2));
    CHECK(pread(4, buf, 4, 0) == 4 && !memcmp(buf, "\177ELF", 4));
}

#ifdef REEXEC_TARGET

#ifdef DENIED_INTERP
/* Never run directly. Even the constructor must remain unreachable. */
__attribute__((constructor)) static void forbidden(void)
{
    int fd = open("unauthorized", O_CREAT | O_EXCL | O_WRONLY, 0600);
    if (fd >= 0)
        close(fd);
    _Exit(97);
}
#endif

int main(int argc, char **argv)
{
    char cwd[PATH_MAX], name[PATH_MAX];
    if (argc <= 1) {
        CHECK(!argc || (argv[0] && !argv[0][0]));
        return 73;
    }
    if (argc == 10) {
        path(name, argv[6], "start");
        CHECK(!strcmp(argv[0], name) && !strcmp(argv[1], "script option"));
        path(name, argv[6], "script");
        CHECK(!strcmp(argv[2], name) && !strcmp(argv[3], "script"));
        argv += 2;
    } else {
        CHECK(argc == 8 && !strcmp(argv[0], "synthetic zero") && strcmp(argv[1], "script"));
    }
    int child = !strcmp(argv[1], "spawn") || !strcmp(argv[1], "vfork");
    pid_t before = atoi(argv[2]), now = getpid();
    CHECK(before > 0 && now == syscall(SYS_gettid));
    CHECK(child ? (now != before && getppid() == before) : now == before);
    CHECK(getcwd(cwd, sizeof(cwd)) && !strcmp(cwd, argv[3]));
    strings();
    CHECK(!strcmp(argv[5], "two words") && !argv[6][0] && !strcmp(argv[7], large));
    CHECK(!getenv("OLD") && getenv("EMPTY") && !*getenv("EMPTY"));
    CHECK(getenv("VALUE") && !strcmp(getenv("VALUE"), "new value=ok"));
    CHECK(getenv("BIG") && !strcmp(getenv("BIG"), variable + 4));
    struct sigaction act;
    CHECK(!sigaction(SIGUSR1, NULL, &act) && act.sa_handler == SIG_DFL);
    inherited();
    for (int fd = 5; fd <= 10; ++fd)
        FAILS(fcntl(fd, F_GETFD), EBADF);
    CHECK(dup(3) == 5 && open(LIBM, O_RDONLY | O_CLOEXEC) == 6);
    CHECK(!close(5) && !close(6));
#ifdef REEXEC_STEP
    /* The second exec resolves a relative link in the Guest cwd, then
     * follows two more links in the executable export. */
    CHECK(!strcmp(argv[1], "chain") && !fcntl(HOLD_FD, F_GETFD));
    argv[1] = "second";
    execve("./next", argv, environ);
    CHECK(0);
#else
    CHECK(strcmp(argv[1], "chain"));
    if (!strcmp(argv[1], "second")) {
        CHECK(!close(HOLD_FD));
        for (int i = 0; i < holders(); i++) {
            int status;
            CHECK(waitpid(-1, &status, 0) > 0 && WIFEXITED(status) && WEXITSTATUS(status) == 72);
        }
        FAILS(waitpid(-1, NULL, WNOHANG), ECHILD);
    }
    expect(0, 'I');
    expect(3, 'b');
    expect(4, 'E');
    CHECK(write(3, &now, sizeof(now)) == sizeof(now));
    CHECK(write(1, "ran\n", 4) == 4);
    CHECK(write(2, "target\n", 7) == 7);
    return child ? 71 : 0;
#endif
}

#else

/* Occupy all other slots for both replacements. Only the launcher and
 * its successor images keep a writer, so any failure also releases the
 * children. Keep the synchronization FDs above the inheritance probes. */
static void hold_slots(void)
{
    int gate[2], ready[2];
    CHECK(!pipe(gate) && gate[1] == HOLD_FD && !pipe(ready));
    for (int i = 0; i < holders(); ++i) {
        pid_t child = fork();
        CHECK(child >= 0);
        if (!child) {
            char byte;
            CHECK(!close(gate[1]) && !close(ready[0]));
            CHECK(write(ready[1], "R", 1) == 1 && !close(ready[1]));
            CHECK(!read(gate[0], &byte, 1));
            _exit(72);
        }
    }
    CHECK(!close(gate[0]) && !close(ready[1]));
    for (int i = 0; i < holders(); ++i)
        expect(ready[0], 'R');
    CHECK(!close(ready[0]));
}

static void signal_handler(int sig)
{
    (void)sig;
}

static void preserved(const char *cwd, pid_t pid)
{
    char here[PATH_MAX];
    CHECK(getpid() == pid && getcwd(here, sizeof(here)) && !strcmp(here, cwd));
    CHECK(getenv("OLD") && !strcmp(getenv("OLD"), "original"));
    struct sigaction act;
    CHECK(!sigaction(SIGUSR1, NULL, &act) && act.sa_handler == signal_handler);
    inherited();
    for (int fd = 5; fd <= 10; ++fd)
        CHECK(fcntl(fd, F_GETFD) == FD_CLOEXEC);
    CHECK(dup(3) == 11 && !close(11));
    CHECK(!lseek(9, 0, SEEK_CUR) && !lseek(10, 0, SEEK_CUR));
}

static void rollback(int guest, char *target, char **args, char **env)
{
    char *bad[] = {"valid", (char *)1, NULL};
    char *oversize[] = {"too big", NULL, NULL};
    static char huge[128 * 1024 + 1];
    memset(huge, 'x', sizeof(huge) - 1);
    oversize[1] = huge;
    pid_t pid = getpid();
    const char *cwd = args[3];
    char *map = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, 3, 0);
    CHECK(map != MAP_FAILED);
#define REJECT(expr, err) do { FAILS(expr, err); preserved(cwd, pid); } while (0)
    REJECT(syscall(SYS_execve, (void *)1, args, env), EFAULT);
    REJECT(syscall(SYS_execve, target, (void *)1, env), EFAULT);
    REJECT(syscall(SYS_execve, target, bad, env), EFAULT);
    REJECT(syscall(SYS_execve, target, args, bad), EFAULT);
    REJECT(syscall(SYS_execve, target, oversize, env), E2BIG);
    REJECT(syscall(SYS_execveat, 7, "start", args, env, AT_SYMLINK_NOFOLLOW), ELOOP);
    REJECT(syscall(SYS_execveat, 7, "missing", args, env, 0), ENOENT);
    REJECT(syscall(SYS_execveat, 7, "start", args, env, 1U << 31), EINVAL);
    REJECT(syscall(SYS_execveat, -1, "start", args, env, 0), EBADF);
    REJECT(syscall(SYS_execveat, 7, "broken", args, env, 0), ENOEXEC);
    if (guest) {
        REJECT(syscall(SYS_execveat, 7, "denied", args, env, 0), EACCES);
        char *shell[] = {"sh", "-c", "exit 96", NULL};
        REJECT(execve("/bin/sh", shell, env), EOPNOTSUPP);
    }
#undef REJECT
    CHECK(!memcmp(map, "ab", 2) && !munmap(map, 4096));
    CHECK(pwrite(5, "ab", 2, 0) == 2);
    char c;
    CHECK(pread(6, &c, 1, 1) == 1 && c == 'E');
    preserved(cwd, pid);
}

static void spawn_child(const char *target, char **args, char **env, int spawn)
{
    pid_t child;
    if (spawn) {
        posix_spawn_file_actions_t actions;
        CHECK(!posix_spawn_file_actions_init(&actions));
        CHECK(!posix_spawn_file_actions_adddup2(&actions, 9, 0));
        CHECK(!posix_spawn_file_actions_adddup2(&actions, 10, 1));
        CHECK(!posix_spawn_file_actions_addclose(&actions, 7));
        int rc = posix_spawn(&child, target, &actions, NULL, args, env);
        CHECK(!rc);
        CHECK(!posix_spawn_file_actions_destroy(&actions));
    } else {
        child = vfork();
        if (!child) {
            if (dup2(9, 0) != 0 || dup2(10, 1) != 1)
                _exit(92);
            execve(target, args, env);
            _exit(93);
        }
    }
    int status;
    CHECK(child > 0 && waitpid(child, &status, 0) == child);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 71);
    pid_t reported;
    CHECK(pread(3, &reported, sizeof(reported), 2) == sizeof(reported) && reported == child);
    CHECK(lseek(4, 0, SEEK_CUR) == 2 && lseek(9, 0, SEEK_CUR) == 1);
    CHECK(lseek(10, 0, SEEK_CUR) == 4);
    for (int fd = 5; fd <= 10; ++fd)
        CHECK(fcntl(fd, F_GETFD) == FD_CLOEXEC);
}

static void empty_exec(const char *target)
{
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        char *args[] = {NULL};
        char *env[] = {"EMPTY_EXEC=1", NULL};
        execve(target, args, env);
        _exit(94);
    }
    int status;
    CHECK(waitpid(child, &status, 0) == child);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 73);
}

int main(int argc, char **argv)
{
    if (argc <= 1) {
        CHECK(!argc || (argv[0] && !argv[0][0]));
        return 73;
    }
    CHECK(argc == 4 && (!strcmp(argv[1], "guest") || !strcmp(argv[1], "direct")));
    char *root = argv[2], *mode = argv[3];
    char pid[32], cwd[PATH_MAX], target[PATH_MAX];
    CHECK(getcwd(cwd, sizeof(cwd)) && !setenv("OLD", "original", 1));
    snprintf(pid, sizeof(pid), "%d", getpid());
    path(target, root, "start");
    empty_exec(target);
    strings();
    char *args[] = {"synthetic zero", mode, pid, cwd, root, "two words", "", large, NULL};
    char limit[32];
    snprintf(limit, sizeof(limit), "UK_NATIVE_TASK_LIMIT=%d", holders() + 1);
    char *env[] = {"VALUE=new value=ok", variable, "EMPTY=", limit, NULL};
    struct sigaction act = {.sa_handler = signal_handler};
    CHECK(!sigemptyset(&act.sa_mask) && !sigaction(SIGUSR1, &act, NULL));
    CHECK(open("data", O_RDWR | O_CREAT | O_EXCL, 0600) == 3);
    CHECK(write(3, "ab", 2) == 2 && !lseek(3, 0, SEEK_SET));
    CHECK(open(LIBM, O_RDONLY) == 4);
    expect(3, 'a');
    expect(4, '\177');
    CHECK(dup3(3, 5, O_CLOEXEC) == 5 && dup3(4, 6, O_CLOEXEC) == 6);
    CHECK(open(root, O_RDONLY | O_DIRECTORY | O_CLOEXEC) == 7);
    CHECK(open(target, O_RDONLY | O_CLOEXEC) == 8);
    CHECK(open("input", O_RDONLY | O_CLOEXEC) == 9);
    CHECK(open("report", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600) == 10);
    preserved(cwd, getpid());
    if (!strcmp(mode, "spawn") || !strcmp(mode, "vfork")) {
        spawn_child(target, args, env, !strcmp(mode, "spawn"));
        return 0;
    }
    if (!strcmp(mode, "rollback"))
        rollback(!strcmp(argv[1], "guest"), target, args, env);
    CHECK(dup2(9, 0) == 0 && dup2(10, 1) == 1);
    if (!strcmp(mode, "dir"))
        syscall(SYS_execveat, 7, "start", args, env, 0);
    else if (!strcmp(mode, "empty"))
        syscall(SYS_execveat, 8, "", args, env, AT_EMPTY_PATH);
    else {
        if (!strcmp(mode, "script"))
            path(target, root, "script");
        if (!strcmp(mode, "chain")) {
            CHECK(!symlink(target, "next"));
            path(target, root, "step");
            hold_slots();
        }
        execve(target, args, env);
    }
    CHECK(0);
}
#endif
