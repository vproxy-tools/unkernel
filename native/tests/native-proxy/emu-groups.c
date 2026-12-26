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
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "emu-groups.c:%d: %s (errno %d)\n", __LINE__, #expr, errno); _Exit(90); \
} } while (0)
#define FAILS(expr, err) CHECK((expr) == -1 && errno == (err))

enum { GATE = 0, EVENTS = 1 };
enum receiver_kind { SINGLE, THREADED, SURVIVOR, ROUND_TRIP };
struct report {
    int sig, code;
    pid_t sender, parent;
};

static atomic_int deliveries;
_Static_assert(ATOMIC_INT_LOCK_FREE == 2, "signal handler requires lock-free counter");

static void handler(int sig, siginfo_t *info, void *context)
{
    int saved = errno;
    (void)context;
    struct report report = {sig, info->si_code, info->si_pid, getppid()};
    atomic_fetch_add(&deliveries, 1);
    if (info->si_signo != sig || write(EVENTS, &report, sizeof(report)) != sizeof(report))
        _exit(91);
    errno = saved;
}

#ifndef EMU_SENDER
static pthread_barrier_t barrier;

static void synchronize(void)
{
    int rc = pthread_barrier_wait(&barrier);
    CHECK(!rc || rc == PTHREAD_BARRIER_SERIAL_THREAD);
}

static void *sibling(void *unused)
{
    (void)unused;
    synchronize();
    synchronize();
    return NULL;
}
#endif

static void receiver(int threaded)
{
    struct sigaction act = {.sa_sigaction = handler, .sa_flags = SA_SIGINFO | SA_RESTART};
    CHECK(!sigemptyset(&act.sa_mask));
    CHECK(!sigaction(SIGUSR1, &act, NULL) && !sigaction(SIGUSR2, &act, NULL));
    act.sa_flags = 0;
    act.sa_handler = SIG_DFL;
    CHECK(!sigaction(SIGTERM, &act, NULL));
    sigset_t empty;
    CHECK(!sigemptyset(&empty) && !sigprocmask(SIG_SETMASK, &empty, NULL));
#ifndef EMU_SENDER
    pthread_t thread;
    if (threaded) {
        CHECK(!pthread_barrier_init(&barrier, NULL, 2));
        CHECK(!pthread_create(&thread, NULL, sibling, NULL));
        synchronize();
    }
#else
    CHECK(!threaded);
#endif
    CHECK(write(EVENTS, "R", 1) == 1);
    char end;
    CHECK(read(GATE, &end, 1) == 1 && end == 'Q');
#ifndef EMU_SENDER
    if (threaded) {
        synchronize();
        CHECK(!pthread_join(thread, NULL) && !pthread_barrier_destroy(&barrier));
    }
#endif
    _exit(60 + atomic_load(&deliveries));
}

#ifdef EMU_SENDER

struct member {
    pid_t pid, group;
    int events, gate, native, count;
    enum receiver_kind kind;
};

static pid_t session;
static int forwarded;
static const char *emu;

/* A separate host session must preserve the guest's terminal FDs.
 * The direct reference starts its own session just like the launcher. */
static void terminal(const char *native)
{
    struct winsize size = {.ws_row = 37, .ws_col = 109};
    struct termios mode;
    int master = posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC);
    CHECK(master >= 0 && !grantpt(master) && !unlockpt(master));
    char *path = ptsname(master);
    CHECK(path);
    int slave = open(path, O_RDWR | O_NOCTTY | O_CLOEXEC);
    CHECK(slave >= 0 && !tcgetattr(slave, &mode));
    cfmakeraw(&mode);
    CHECK(!tcsetattr(slave, TCSANOW, &mode) && !ioctl(slave, TIOCSWINSZ, &size));
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        if (!forwarded)
            CHECK(setsid() == getpid());
        CHECK(dup2(slave, 0) == 0 && dup2(slave, 1) == 1);
        execl(native, "receiver", "tty", (char *)NULL);
        CHECK(0);
    }
    CHECK(!close(slave) && write(master, "T", 1) == 1);
    int status;
    CHECK(waitpid(child, &status, 0) == child && !status);
    char byte;
    CHECK(read(master, &byte, 1) == 1 && byte == 'Y' && !close(master));
}

static void drop_identity(void)
{
    CHECK(!setgroups(0, NULL) && !setgid(65533) && !setuid(65533));
    CHECK(getuid() == 65533 && geteuid() == 65533);
}

static void receive(int fd, void *buf, size_t size)
{
    struct pollfd p = {.fd = fd, .events = POLLIN};
    CHECK(poll(&p, 1, 5000) == 1 && read(fd, buf, size) == (ssize_t)size);
}

static void verify_member(const struct member *m)
{
    CHECK(m->pid > 1 && m->group > 1);
    CHECK(getsid(m->pid) == session && getpgid(m->pid) == m->group);
}

static struct member start(const char *native, pid_t group, int drop, enum receiver_kind kind)
{
    int events[2], gate[2];
    CHECK(!pipe2(events, O_CLOEXEC) && !pipe2(gate, O_CLOEXEC));
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        if (group != session)
            CHECK(!setpgid(0, group));
        if (drop)
            drop_identity();
        CHECK(dup2(events[1], EVENTS) == EVENTS && dup2(gate[0], GATE) == GATE);
        if (kind == ROUND_TRIP) {
            execl(emu, "receiver", "back", native, (char *)NULL);
            CHECK(0);
        }
        if (native) {
            const char *mode = kind == SURVIVOR ? "survivor" :
                               kind == THREADED ? "threaded" : "single";
            execl(native, "receiver", mode, (char *)NULL);
            CHECK(0);
        }
        if (emu) {
            execl(emu, "receiver", "receive", (char *)NULL);
            CHECK(0);
        }
        /* An EMU receiver has no exec to close its inherited pipe ends. */
        for (int fd = 3; fd < 64; ++fd)
            close(fd);
        receiver(0);
    }
    CHECK(!close(events[1]) && !close(gate[0]));
    char ready;
    receive(events[0], &ready, 1);
    CHECK(ready == 'R');
    struct member m = {pid, group ? group : pid, events[0], gate[1], !!native, 0, kind};
    verify_member(&m);
    return m;
}

/* groups are created only after setsid() and cannot contain anything
 * outside this test. Never signal an inherited process group. */
static int send_group(const struct member *member, int current, int sig)
{
    CHECK(session > 1 && getsid(0) == session);
    verify_member(member);
    if (current)
        CHECK(getpgrp() == member->group);
    return kill(current ? 0 : -member->group, sig);
}

static void report(struct member *m, int sig, pid_t sender)
{
    struct report r;
    receive(m->events, &r, sizeof(r));
    CHECK(r.sig == sig && r.code == SI_USER);
    /* Signals delivered from U0 (L_base) into Level-1 pidns via UKN_SIGNAL
     * have si_pid zeroed by Linux's from_ancestor_ns rule; intra-pidns and
     * Guest-delivered signals carry the exact unified sender PID. */
    CHECK(r.sender == (forwarded && !emu && m->native ? 0 : sender));
    m->count++;
}

static void permissions(struct member *denied, struct member *permitted)
{
    pid_t sender = fork();
    CHECK(sender >= 0);
    if (!sender) {
        /* Leave the first group before dropping privileges. Otherwise
         * delivery to the caller itself could make the request succeed. */
        CHECK(!setpgid(0, 0));
        drop_identity();
        FAILS(send_group(denied, 0, 0), EPERM);
        FAILS(send_group(denied, 0, SIGUSR1), EPERM);
        CHECK(!send_group(permitted, 0, 0));
        CHECK(!send_group(permitted, 0, SIGUSR2));
        _exit(0);
    }
    int status;
    CHECK(waitpid(sender, &status, 0) == sender && !status);
    report(permitted, SIGUSR2, sender);
}

static void finish(struct member *m, int fatal)
{
    if (!fatal)
        CHECK(write(m->gate, "Q", 1) == 1);
    int status;
    CHECK(waitpid(m->pid, &status, 0) == m->pid);
    if (fatal)
        CHECK(WIFSIGNALED(status) && WTERMSIG(status) == fatal);
    else
        CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 60 + m->count);
    /* An extra delivery, including a broadcast to a different group or
     * to another thread of the same process, must not be left unread. */
    char extra;
    CHECK(!read(m->events, &extra, 1) && !close(m->events) && !close(m->gate));
}

static void controller(const char *native)
{
    session = emu ? getsid(0) : setsid();
    CHECK(session == getpid() && session > 1 && getpgrp() == session);
    struct sigaction ignore = {.sa_handler = SIG_IGN};
    CHECK(!sigemptyset(&ignore.sa_mask));
    CHECK(!sigaction(SIGUSR1, &ignore, NULL) && !sigaction(SIGUSR2, &ignore, NULL));
    struct member local = start(NULL, session, 0, SINGLE);
    struct member worker = start(native, session, 0, THREADED);
    struct member other = start(NULL, 0, !emu && !geteuid(), SINGLE);
    struct member target = start(native, other.group, 0, emu ? SURVIVOR : SINGLE);
    struct member back = {0};
    if (emu)
        back = start(native, session, 0, ROUND_TRIP);
    CHECK(other.group != session);
    if (emu) {
        CHECK(getpgid(0) == session && getsid(0) == session);
        FAILS(setpgid(0, 0), EPERM);
        FAILS(setpgid(other.pid, 0), EACCES);
        FAILS(kill(INT_MIN, 0), ESRCH);
        FAILS(kill(0, 65), EINVAL);
        FAILS(kill(-INT_MAX, 0), ESRCH);
        if (forwarded) {
            CHECK(getppid() > 0 && !kill(-1, 0));
            CHECK(getpgid(1) == 1);
            CHECK(getsid(1) == 1);
        }
    }
    if (!emu && !geteuid())
        permissions(&local, &other);
    CHECK(!send_group(&worker, 1, 0) && !send_group(&target, 0, 0));
    CHECK(!send_group(&local, 1, SIGUSR1));
    report(&worker, SIGUSR1, session);
    report(&local, SIGUSR1, session);
    if (emu)
        report(&back, SIGUSR1, session);
    CHECK(!send_group(&target, 0, SIGUSR2));
    report(&target, SIGUSR2, session);
    report(&other, SIGUSR2, session);
    CHECK(!send_group(&worker, 0, SIGUSR2));
    report(&local, SIGUSR2, session);
    report(&worker, SIGUSR2, session);
    if (emu) {
        report(&back, SIGUSR2, session);
        finish(&back, 0);
    }
    CHECK(!send_group(&other, 0, SIGUSR1));
    report(&other, SIGUSR1, session);
    report(&target, SIGUSR1, session);
    /* The second group's EMU leader exits first. Its Native member
     * remains addressable by the original Guest process group number. */
    finish(&other, 0);
    CHECK(!send_group(&target, 0, 0));
    CHECK(!send_group(&target, 0, SIGTERM));
    finish(&target, SIGTERM);
    FAILS(kill(-other.group, 0), ESRCH);
    finish(&worker, 0);
    finish(&local, 0);
    FAILS(waitpid(-1, NULL, WNOHANG), ECHILD);
}

int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "back")) {
        execl(argv[2], "receiver", "single", (char *)NULL);
        CHECK(0);
    }
    if (argc == 2 && !strcmp(argv[1], "receive"))
        receiver(0);
    if (argc == 4 && !strcmp(argv[1], "native")) {
        emu = argv[3];
        forwarded = access("/proc/kw_native_stats", F_OK) == 0;
        controller(argv[2]);
        puts("PASS-NATIVE-GROUPS");
        return 0;
    }
    CHECK(argc == 2 || (argc == 3 && !strcmp(argv[2], "forwarded")));
    forwarded = argc == 3;
    terminal(argv[1]);
    pid_t owner = fork();
    CHECK(owner >= 0);
    if (!owner) {
        controller(argv[1]);
        _exit(0);
    }
    int status;
    CHECK(waitpid(owner, &status, 0) == owner && !status);
    if (!geteuid())
        puts("PASS-PERMISSIONS");
    puts("PASS-GROUPS");
    return 0;
}

#else
static pthread_t leader;

static void *survivor(void *unused)
{
    (void)unused;
    CHECK(!pthread_join(leader, NULL));
    receiver(0);
    return NULL;
}

int main(int argc, char **argv)
{
    CHECK(argc == 2);
    if (!strcmp(argv[1], "tty")) {
        struct termios mode;
        struct winsize size;
        char byte;
        CHECK(getsid(0) == getpid() && getpgrp() == getpid());
        CHECK(isatty(0) && isatty(1) && !tcgetattr(0, &mode));
        CHECK(!(mode.c_lflag & (ECHO | ICANON)));
        CHECK(!ioctl(1, TIOCGWINSZ, &size) && size.ws_row == 37 && size.ws_col == 109);
        CHECK(read(0, &byte, 1) == 1 && byte == 'T');
        CHECK(write(1, "Y", 1) == 1);
        return 0;
    }
    if (!strcmp(argv[1], "survivor")) {
        pthread_t thread;
        leader = pthread_self();
        CHECK(!pthread_create(&thread, NULL, survivor, NULL));
        pthread_exit(NULL);
    }
    receiver(!strcmp(argv[1], "threaded"));
    return 0;
}
#endif
