/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Workload executed natively inside innermost Unkernel U_N at arbitrary depth N. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "nest-workload.c:%d: FAIL %s (errno=%d)\n", __LINE__, #expr, errno); \
    _exit(91); \
} } while (0)

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_sum = 0;

static void *worker(void *arg)
{
    uint64_t id = (uint64_t)(uintptr_t)arg;
    uint64_t acc = 0;
    for (uint64_t i = 1; i <= 10000; i++)
        acc += i * id;
    CHECK(pthread_mutex_lock(&g_mu) == 0);
    g_sum += acc;
    CHECK(pthread_mutex_unlock(&g_mu) == 0);
    return (void *)(uintptr_t)acc;
}

static uint64_t mono_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)ts.tv_nsec / 1000ULL;
}

int main(int argc, char **argv)
{
    if (argc >= 2 && !strcmp(argv[1], "--reexec-check")) {
        /* Verify large (>80 KiB) argv survived multi-layer UKN_STAGE_EXEC + UKN_EXEC_MORE! */
        CHECK(argc == 3);
        size_t len = strlen(argv[2]);
        CHECK(len == 80 * 1024);
        for (size_t i = 0; i < len; i++)
            CHECK(argv[2][i] == (char)('a' + (i % 26)));
        puts("REEXEC_BIG_ARGV_OK");
        return 37;
    }

    if (argc >= 2 && !strcmp(argv[1], "--sleep")) {
        /* Used for crash/SIGKILL teardown tests. */
        puts("WORKLOAD_SLEEPING");
        fflush(stdout);
        for (;;)
            pause();
    }

    /* 1. PID isolation check: parent Unkernel must be outside our PID family. */
    CHECK(getppid() == 0);

    /* 2. Multi-threaded pthread + futex test. */
    pthread_t th[4];
    for (int i = 0; i < 4; i++)
        CHECK(pthread_create(&th[i], NULL, worker, (void *)(uintptr_t)(i + 1)) == 0);
    for (int i = 0; i < 4; i++) {
        void *rv = NULL;
        CHECK(pthread_join(th[i], &rv) == 0);
    }
    /* (1+2+3+4) * (10000*10001/2) = 10 * 50005000 = 500050000 */
    CHECK(g_sum == 500050000ULL);

    /* 3. Large (>64 KiB) file write/read + private mmap demand fault + munmap. */
    const size_t fsize = 192 * 1024;
    uint8_t *wbuf = malloc(fsize);
    uint8_t *rbuf = malloc(fsize);
    CHECK(wbuf && rbuf);
    for (size_t i = 0; i < fsize; i++)
        wbuf[i] = (uint8_t)((i * 73 + 29) & 0xff);

    int fd = open("/tmp/nest_io.bin", O_CREAT | O_TRUNC | O_RDWR, 0644);
    CHECK(fd >= 0);
    size_t off = 0;
    while (off < fsize) {
        ssize_t n = write(fd, wbuf + off, fsize - off);
        CHECK(n > 0);
        off += (size_t)n;
    }
    CHECK(lseek(fd, 0, SEEK_SET) == 0);
    off = 0;
    while (off < fsize) {
        ssize_t n = read(fd, rbuf + off, fsize - off);
        CHECK(n > 0);
        off += (size_t)n;
    }
    CHECK(memcmp(wbuf, rbuf, fsize) == 0);

    /* Private file mmap + demand fault across multiple pages + close before fault! */
    uint8_t *mapped = mmap(NULL, fsize, PROT_READ, MAP_PRIVATE, fd, 0);
    CHECK(mapped != MAP_FAILED);
    CHECK(close(fd) == 0);
    for (size_t p = 0; p < fsize; p += 4096)
        CHECK(mapped[p] == wbuf[p] && mapped[p + 4095] == wbuf[p + 4095]);
    CHECK(munmap(mapped, fsize) == 0);
    CHECK(unlink("/tmp/nest_io.bin") == 0);
    free(wbuf);
    free(rbuf);

    /* 4. Pipe + Unix socketpair + poll test. */
    int pfd[2], sfd[2];
    CHECK(pipe(pfd) == 0);
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sfd) == 0);
    CHECK(write(pfd[1], "pipe-ok", 7) == 7);
    CHECK(write(sfd[1], "sock-ok", 7) == 7);
    struct pollfd pfds[2] = {
        { .fd = pfd[0], .events = POLLIN },
        { .fd = sfd[0], .events = POLLIN },
    };
    CHECK(poll(pfds, 2, 5000) == 2 && (pfds[0].revents & POLLIN) && (pfds[1].revents & POLLIN));
    char tmp[16] = {0};
    CHECK(read(pfd[0], tmp, 7) == 7 && !memcmp(tmp, "pipe-ok", 7));
    CHECK(read(sfd[0], tmp, 7) == 7 && !memcmp(tmp, "sock-ok", 7));
    CHECK(close(pfd[0]) == 0 && close(pfd[1]) == 0);
    CHECK(close(sfd[0]) == 0 && close(sfd[1]) == 0);

    /* 5. Fork + Native re-exec with >80 KiB argv (tests multi-layer UKN_STAGE_EXEC + UKN_EXEC_MORE). */
    size_t big_len = 80 * 1024;
    char *big_arg = malloc(big_len + 1);
    CHECK(big_arg != NULL);
    for (size_t i = 0; i < big_len; i++)
        big_arg[i] = (char)('a' + (i % 26));
    big_arg[big_len] = '\0';

    pid_t self_pid = getpid();
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        /* Same family: getppid() sees parent Native process! */
        CHECK(getppid() == self_pid);
        char *args[] = { argv[0], "--reexec-check", big_arg, NULL };
        char *envp[] = { "NEST_ENV=1", NULL };
        execve(argv[0], args, envp);
        _exit(92);
    }
    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 37);
    free(big_arg);

    /* 6. Fork + Native -> EMU fallback (execute Guest /bin/busybox echo). */
    pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        char *args[] = { "/bin/busybox", "echo", "NATIVE_TO_EMU_OK", NULL };
        char *envp[] = { NULL };
        execve("/bin/busybox", args, envp);
        _exit(93);
    }
    status = 0;
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);

    /* 7. Pure CPU + anonymous mmap O(1) benchmark. */
    uint64_t t0 = mono_us();
    size_t bench_sz = 1 << 20;
    uint32_t *buf = mmap(NULL, bench_sz, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(buf != MAP_FAILED);
    uint64_t h = 0x123456789abcdef0ULL;
    for (int round = 0; round < 16; round++) {
        for (size_t i = 0; i < bench_sz / sizeof(uint32_t); i++) {
            h = h * 6364136223846793005ULL + 1442695040888963407ULL + i;
            buf[i] = (uint32_t)(h >> 32);
        }
    }
    CHECK(munmap(buf, bench_sz) == 0);
    uint64_t dt_us = mono_us() - t0;

    printf("WORKLOAD_ALL_OK hash=%016llx cpu_us=%llu\n",
           (unsigned long long)h, (unsigned long long)dt_us);
    fflush(stdout);
    return 0;
}
