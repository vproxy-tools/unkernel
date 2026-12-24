/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Unit verification for native eventfd/eventfd2, uname, and termios TCSETS*. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <termios.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "eventfd-term.c:%d: %s (errno=%d)\n", __LINE__, #expr, errno); \
    _exit(91); \
} } while (0)

struct wake_arg {
    int efd;
    uint64_t val;
};

static void *waker_thread(void *arg)
{
    struct wake_arg *w = arg;
    usleep(20000);
    CHECK(write(w->efd, &w->val, sizeof(w->val)) == (ssize_t)sizeof(w->val));
    return NULL;
}

static void test_eventfd(void)
{
    /* Invalid flags must fail with EINVAL. */
    errno = 0;
    CHECK(syscall(SYS_eventfd2, 0, 0x1000000) == -1 && errno == EINVAL);

    /* Non-blocking CLOEXEC counter eventfd. */
    int efd = eventfd(3, EFD_CLOEXEC | EFD_NONBLOCK);
    CHECK(efd >= 3);
    CHECK(fcntl(efd, F_GETFD) == FD_CLOEXEC);
    CHECK((fcntl(efd, F_GETFL) & O_NONBLOCK) != 0);

    uint64_t v = 0;
    CHECK(read(efd, &v, sizeof(v)) == 8 && v == 3);
    errno = 0;
    CHECK(read(efd, &v, sizeof(v)) == -1 && errno == EAGAIN);

    /* Cross-thread epoll wakeup on eventfd. */
    int ep = epoll_create1(EPOLL_CLOEXEC);
    CHECK(ep >= 3);
    struct epoll_event ev = { .events = EPOLLIN, .data.fd = efd };
    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, efd, &ev) == 0);

    struct wake_arg wa = { .efd = efd, .val = 7 };
    pthread_t th;
    CHECK(pthread_create(&th, NULL, waker_thread, &wa) == 0);
    struct epoll_event out[2];
    int n = epoll_pwait(ep, out, 2, 5000, NULL);
    CHECK(n == 1 && out[0].data.fd == efd && (out[0].events & EPOLLIN));
    CHECK(read(efd, &v, sizeof(v)) == 8 && v == 7);
    CHECK(pthread_join(th, NULL) == 0);
    CHECK(close(ep) == 0 && close(efd) == 0);

    /* Semaphore mode decrements by 1 per read. */
    int sfd = eventfd(2, EFD_CLOEXEC | EFD_NONBLOCK | EFD_SEMAPHORE);
    CHECK(sfd >= 3);
    CHECK(read(sfd, &v, sizeof(v)) == 8 && v == 1);
    CHECK(read(sfd, &v, sizeof(v)) == 8 && v == 1);
    errno = 0;
    CHECK(read(sfd, &v, sizeof(v)) == -1 && errno == EAGAIN);
    CHECK(close(sfd) == 0);

#ifdef SYS_eventfd
    /* Legacy x86-64 eventfd(initval). */
    int lfd = (int)syscall(SYS_eventfd, 5);
    CHECK(lfd >= 3);
    CHECK(fcntl(lfd, F_GETFD) == 0);
    CHECK(read(lfd, &v, sizeof(v)) == 8 && v == 5);
    CHECK(close(lfd) == 0);
#endif
}

static void test_uname(int expect_guest)
{
    struct utsname u;
    memset(&u, 0, sizeof(u));
    CHECK(uname(&u) == 0);
    CHECK(strcmp(u.sysname, "Linux") == 0);
    CHECK(u.release[0] != '\0');
    if (expect_guest)
        CHECK(strcmp(u.machine, "aarch64") == 0);
}

static void test_termios(int require_tty)
{
    /* Non-TTY pipe must return ENOTTY for TCGETS and TCSETS. */
    int p[2];
    CHECK(pipe2(p, O_CLOEXEC) == 0);
    struct termios dummy;
    memset(&dummy, 0, sizeof(dummy));
    errno = 0;
    CHECK(ioctl(p[0], TCGETS, &dummy) == -1 && errno == ENOTTY);
    errno = 0;
    CHECK(ioctl(p[0], TCSETS, &dummy) == -1 && errno == ENOTTY);
    CHECK(close(p[0]) == 0 && close(p[1]) == 0);

    if (!isatty(STDIN_FILENO)) {
        CHECK(!require_tty);
        return;
    }

    struct termios orig, cur, check;
    CHECK(ioctl(STDIN_FILENO, TCGETS, &orig) == 0);
    cur = orig;
    cur.c_lflag &= ~(tcflag_t)(ECHO | ICANON);
    CHECK(ioctl(STDIN_FILENO, TCSETS, &cur) == 0);
    memset(&check, 0, sizeof(check));
    CHECK(ioctl(STDIN_FILENO, TCGETS, &check) == 0);
    CHECK((check.c_lflag & (ECHO | ICANON)) == 0);

    /* Also exercise TCSETSW and TCSETSF, then restore original settings. */
    cur.c_lflag |= ICANON;
    CHECK(ioctl(STDIN_FILENO, TCSETSW, &cur) == 0);
    CHECK(ioctl(STDIN_FILENO, TCGETS, &check) == 0);
    CHECK((check.c_lflag & ICANON) != 0 && (check.c_lflag & ECHO) == 0);

    CHECK(ioctl(STDIN_FILENO, TCSETSF, &orig) == 0);
    CHECK(ioctl(STDIN_FILENO, TCGETS, &check) == 0);
    CHECK(check.c_lflag == orig.c_lflag);

    struct winsize ws = {0};
    CHECK(ioctl(STDIN_FILENO, TIOCGWINSZ, &ws) == 0);
}

int main(int argc, char **argv)
{
    int expect_guest = 0;
    int require_tty = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--guest"))
            expect_guest = 1;
        else if (!strcmp(argv[i], "--tty"))
            require_tty = 1;
    }
    test_eventfd();
    test_uname(expect_guest);
    test_termios(require_tty);
    puts("EVENTFD_UNAME_TERMIOS_OK");
    return 0;
}
