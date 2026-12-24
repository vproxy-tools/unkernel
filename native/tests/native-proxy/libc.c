/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Build the same static application against glibc and musl. */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "libc.c:%d: %s\n", __LINE__, #expr); _Exit(90); \
} } while (0)

static _Thread_local int marker = 73;
static _Thread_local volatile sig_atomic_t received;
static int phase, exit_marker;
static pid_t leader;

__attribute__((constructor)) static void before_main(void)
{
    CHECK(marker == 73 && !phase);
    marker = 74;
    phase = 1;
    CHECK(write(1, "ctor\n", 5) == 5);
}

static void on_return(void)
{
    CHECK(phase == 2 && marker == exit_marker);
    phase = 3;
    CHECK(puts("atexit") >= 0);
}

__attribute__((destructor)) static void after_main(void)
{
    CHECK(phase == 3 && marker == exit_marker);
    CHECK(puts("dtor") >= 0);
    /* Leave the final buffered bytes to libc's own exit path. */
}

static void stdio_test(void)
{
    for (int fd = 0; fd <= 2; ++fd) {
        errno = 0;
        CHECK(!isatty(fd) && errno == ENOTTY);
    }
    char buf[32];
    CHECK(fgets(buf, sizeof(buf), stdin) && !strcmp(buf, "guest input\n"));
    CHECK(printf("echo: %s", buf) > 0 && !fflush(stdout));
    CHECK(fread(buf, 1, sizeof(buf), stdin) == 4 && !memcmp(buf, "tail", 4));
    CHECK(feof(stdin) && !ferror(stdin) && fgetc(stdin) == EOF);
    CHECK(!fclose(stdin));
    CHECK(fputs("stderr marker\n", stderr) >= 0 && !fflush(stderr));
    CHECK(!close(2));
    errno = 0;
    CHECK(fputc('!', stderr) == EOF && ferror(stderr) && errno == EBADF);
    CHECK(puts("eof") >= 0);
}

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed = PTHREAD_COND_INITIALIZER;
static pthread_key_t key;
static int ready, released, destroyed;
static struct worker {
    int id;
    pid_t tid;
    pthread_t handle;
} workers[3];

static void cleanup(void *arg)
{
    struct worker *w = arg;
    CHECK(marker == w->id && !pthread_getspecific(key));
    CHECK(!pthread_mutex_lock(&lock));
    CHECK(!(destroyed & (1 << w->id)));
    destroyed |= 1 << w->id;
    CHECK(!pthread_cond_broadcast(&changed));
    CHECK(!pthread_mutex_unlock(&lock));
}

static void on_signal(int sig)
{
    int saved = errno;
    /* The harness withholds FIFO input until this handler runs. */
    received = write(2, "signal\n", 7) == 7 ? sig : -1;
    errno = saved;
}

static void *worker(void *arg)
{
    struct worker *w = arg;
    CHECK(marker == 73 && !received);
    marker = w->id;
    CHECK(!pthread_setspecific(key, w));
    CHECK(!pthread_mutex_lock(&lock));
    w->tid = syscall(SYS_gettid);
    CHECK(w->tid > 0 && w->tid != leader && getpid() == leader);
    ++ready;
    CHECK(!pthread_cond_broadcast(&changed));
    while (!released)
        CHECK(!pthread_cond_wait(&changed, &lock));
    CHECK(!pthread_mutex_unlock(&lock));
    CHECK(marker == w->id && pthread_getspecific(key) == w && !received);
    if (w->id == 1) {
        /* SIGUSR1 was sent to this particular blocked thread. Atomically
         * unblock it during the wait, avoiding a signal-before-sleep race. */
        sigset_t mask;
        CHECK(!sigemptyset(&mask));
        CHECK(sigsuspend(&mask) == -1 && errno == EINTR && received == SIGUSR1);
        CHECK(syscall(SYS_gettid) == w->tid);
        pthread_exit(w);
    }
    return w;
}

static void thread_test(void)
{
    struct sigaction act = {.sa_handler = on_signal};
    sigset_t mask, saved;
    CHECK(!sigemptyset(&act.sa_mask) && !sigaction(SIGUSR1, &act, NULL));
    CHECK(!sigemptyset(&mask) && !sigaddset(&mask, SIGUSR1));
    CHECK(!pthread_sigmask(SIG_BLOCK, &mask, &saved));
    CHECK(!pthread_key_create(&key, cleanup));
    CHECK(!pthread_mutex_lock(&lock));
    for (int i = 0; i < 3; ++i) {
        workers[i].id = i;
        CHECK(!pthread_create(&workers[i].handle, NULL, worker, &workers[i]));
    }
    while (ready != 3)
        CHECK(!pthread_cond_wait(&changed, &lock));
    for (int i = 0; i < 3; ++i)
        CHECK(workers[i].tid != workers[(i + 1) % 3].tid);
    CHECK(!pthread_detach(workers[2].handle));
    CHECK(!pthread_kill(workers[1].handle, SIGUSR1));
    released = 1;
    CHECK(!pthread_cond_broadcast(&changed));
    CHECK(!pthread_mutex_unlock(&lock));
    for (int i = 0; i < 2; ++i) {
        void *value = NULL;
        CHECK(!pthread_join(workers[i].handle, &value) && value == &workers[i]);
    }
    CHECK(!pthread_mutex_lock(&lock));
    while (destroyed != 7)
        CHECK(!pthread_cond_wait(&changed, &lock));
    CHECK(!pthread_mutex_unlock(&lock));
    CHECK(!pthread_key_delete(key));
    CHECK(!pthread_sigmask(SIG_SETMASK, &saved, NULL));
    CHECK(!received && marker == 74 && syscall(SYS_gettid) == leader);
    CHECK(puts("joined detached cleaned") >= 0);
}

static void *reader(void *arg)
{
    int restart = *(int *)arg;
    CHECK(!pthread_mutex_lock(&lock));
    ready = 1;
    CHECK(!pthread_cond_signal(&changed));
    CHECK(!pthread_mutex_unlock(&lock));
    char byte;
    ssize_t n = read(0, &byte, 1);
    if (!restart) {
        CHECK(n == -1 && errno == EINTR && received == SIGUSR1);
        n = read(0, &byte, 1);
    }
    CHECK(n == 1 && byte == 'X' && received == SIGUSR1);
    return arg;
}

static void interrupt_read(int restart)
{
    struct sigaction act = {.sa_handler = on_signal, .sa_flags = restart ? SA_RESTART : 0};
    CHECK(!sigemptyset(&act.sa_mask) && !sigaction(SIGUSR1, &act, NULL));
    sigset_t mask;
    CHECK(!sigemptyset(&mask) && !sigaddset(&mask, SIGUSR1));
    CHECK(!pthread_sigmask(SIG_UNBLOCK, &mask, NULL));
    pthread_t t;
    CHECK(!pthread_mutex_lock(&lock));
    CHECK(!pthread_create(&t, NULL, reader, &restart));
    while (!ready)
        CHECK(!pthread_cond_wait(&changed, &lock));
    CHECK(!pthread_mutex_unlock(&lock));
    /* Let the reader enter the blocking syscall before sending SIGUSR1. */
    struct timespec delay = {.tv_nsec = 50000000};
    int word = 0;
    CHECK(syscall(SYS_futex, &word, 0, 0, &delay, NULL, 0) == -1 && errno == ETIMEDOUT);
    CHECK(!pthread_kill(t, SIGUSR1));
    void *value = NULL;
    CHECK(!pthread_join(t, &value) && value == &restart && !received);
    CHECK(puts(restart ? "restarted" : "EINTR") >= 0);
}

static void *exit_process(void *unused)
{
    (void)unused;
    CHECK(!pthread_mutex_lock(&lock));
    CHECK(!pthread_mutex_unlock(&lock));
    CHECK(marker == 73 && syscall(SYS_gettid) != leader);
    marker = 75;
    exit(54);
}

int main(int argc, char **argv)
{
    static char buffer[1024];
    CHECK(argc == 3 && !strcmp(argv[2], "two words"));
    CHECK(getenv("UK_LIBC") && !strcmp(getenv("UK_LIBC"), "test value"));
    CHECK(phase == 1 && marker == 74 && !received);
    phase = 2;
    exit_marker = 74;
    leader = syscall(SYS_gettid);
    CHECK(leader > 0 && getpid() == leader);
    CHECK(!setvbuf(stdout, buffer, _IOFBF, sizeof(buffer)));
    CHECK(!setvbuf(stderr, NULL, _IONBF, 0));
    CHECK(!atexit(on_return));
    CHECK(printf("main %s\n", argv[1]) > 0);
    if (!strcmp(argv[1], "start"))
        return 51;
    if (!strcmp(argv[1], "stdio")) {
        stdio_test();
        return 52;
    }
    if (!strcmp(argv[1], "pthread")) {
        thread_test();
        return 53;
    }
    if (!strcmp(argv[1], "interrupt") || !strcmp(argv[1], "restart")) {
        int restart = !strcmp(argv[1], "restart");
        interrupt_read(restart);
        return restart ? 57 : 56;
    }
    pthread_t t;
    if (!strcmp(argv[1], "group")) {
        exit_marker = 75;
        CHECK(!pthread_mutex_lock(&lock));
        CHECK(!pthread_create(&t, NULL, exit_process, NULL));
        CHECK(!pthread_mutex_unlock(&lock));
        pthread_join(t, NULL);
        CHECK(0);
    }
    CHECK(!strcmp(argv[1], "limit"));
    for (int i = 0; i < 4; i++)
        CHECK(pthread_create(&t, NULL, worker, &workers[0]) == EAGAIN);
    CHECK(puts("EAGAIN") >= 0);
    return 55;
}
