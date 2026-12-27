/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "../../../include/uk_syscall_types.h"

enum { TRIGGER = 2, FILLERS = UK_RING_CAPACITY - 1 };

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "kwfile FAIL file-hold.c:%d %s (errno %d)\n", __LINE__, #expr, errno); \
    return 1; \
} } while (0)

#ifdef EMULATED_PARENT
#include "../../../guest/src/kwnetns.h"

static int run(char **argv)
{
    unsigned cpu = !strncmp(argv[1], "cpu0-", 5) ? 0 : atoi(argv[2]) - 1;
    unsigned long mask = 1UL << cpu;
    CHECK(!syscall(SYS_sched_setaffinity, 0, sizeof(mask), &mask));
    CHECK(!mount("proc", "/proc", "proc", 0, NULL));
    CHECK(!kw_new_hostnet());
    /* Let the driver arm queue pressure before mounting the export. */
    int probe = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(probe >= 0 && !close(probe));
    CHECK(!mkdir("/direct", 0755));
    CHECK(!mount("kwfile:1", "/direct", "kwfilefs", MS_RDONLY, NULL));
    CHECK(!chdir("/direct"));
    /* Retain the same executable until shutdown. Its close must not
     * produce a file operation in the measured interval. */
    int image = open("hold", O_RDONLY | O_CLOEXEC);
    CHECK(image >= 0);
    /* Exercise guest page faults explicitly. An executable export maps
     * directly in the host and never enters the guest fault handler. */
    if (!strcmp(argv[1], "fault")) {
        CHECK(!mkdir("/mapped", 0755));
        CHECK(!mount("kwfile:1", "/mapped", "kwfilefs", MS_RDONLY | MS_NOEXEC, NULL));
        CHECK(!chdir("/mapped"));
    }
    int ring = !strcmp(argv[1], "ring"), start[2];
    if (ring)
        CHECK(!pipe2(start, O_CLOEXEC));
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        if (ring)
            CHECK(dup2(start[1], TRIGGER) == TRIGGER);
        syscall(SYS_execveat, image, "", argv, environ, AT_EMPTY_PATH);
        _exit(91);
    }
    int status;
    if (ring) {
        /* The Native task limit is smaller than the completion ring.
         * Populate all but one record from the same VM's EMU tasks. */
        char byte;
        pid_t fillers[FILLERS];
        CHECK(!close(start[1]) && read(start[0], &byte, 1) == 1 && byte == 'G');
        CHECK(!close(start[0]));
        for (int i = 0; i < FILLERS; i++) {
            fillers[i] = fork();
            CHECK(fillers[i] >= 0);
            if (!fillers[i]) {
                char path[PATH_MAX];
                long n = syscall(SYS_getcwd, path, sizeof(path));
                _exit(n != sizeof("/direct") || memcmp(path, "/direct", sizeof("/direct")));
            }
        }
        for (int i = 0; i < FILLERS; i++)
            CHECK(waitpid(fillers[i], &status, 0) == fillers[i] && !status);
    }
    CHECK(waitpid(child, &status, 0) == child && !status);
    return 0;
}

int main(int argc, char **argv)
{
    int ret = argc != 3 || run(argv);
    printf("kwfile %s %s\n", argv[1], ret ? "FAIL" : "PASS");
    fflush(NULL);
    reboot(ret ? RB_HALT_SYSTEM : RB_POWER_OFF);
    return ret;
}
#else
/* getcpu() would describe the Host. Read field 39 of the Guest task
 * instead, before and after both the held syscall and the UDP exchange. */
static int on_cpu(unsigned cpu)
{
    char buf[2048];
    int fd = open("/proc/thread-self/stat", O_RDONLY);
    CHECK(fd >= 0);
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    CHECK(n > 0 && !close(fd));
    buf[n] = 0;
    char *p = strrchr(buf, ')');
    CHECK(p);
    for (int field = 3; field <= 39; ++field) {
        p = strchr(p, ' ');
        CHECK(p);
        ++p;
    }
    char *end;
    CHECK(strtoul(p, &end, 10) == cpu && end > p && *end == ' ');
    return 0;
}

static int timer_tick(void)
{
    struct timespec start, end;
    CHECK(!clock_gettime(CLOCK_MONOTONIC, &start));
    CHECK(poll(NULL, 0, 20) == 0);
    CHECK(!clock_gettime(CLOCK_MONOTONIC, &end));
    CHECK((end.tv_sec - start.tv_sec) * 1000000000LL + end.tv_nsec - start.tv_nsec >= 19000000);
    return 0;
}

#include "../../../guest/src/test/kwfile_hold.h"

/* This VM has no other file mappings. The Guest counts a fault before
 * kernel_read(), so the held first page is visible even without a reply. */
static int check_faults(unsigned expected)
{
    char buf[2048], *line;
    int fd = open("/proc/kw_native_transport", O_RDONLY);
    CHECK(fd >= 0);
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    CHECK(n > 0 && !close(fd));
    buf[n] = 0;
    CHECK(strstr(buf, "\nactive_windows 0\n"));
    unsigned faults;
    line = strstr(buf, "\nfaults ");
    CHECK(line && sscanf(line, " faults %u", &faults) == 1 && faults == expected);
    return 0;
}

enum { PAGE = 4096, SPAN = 2 * PAGE };

static int vector_faults(char *src, char *dst, char *original)
{
    enum { BODY = 96, TOTAL = 7 + BODY + 9, EDGE = 4, MIDDLE = TOTAL - 2 * EDGE };
    char expected[TOTAL], first[EDGE], last[EDGE], extra;
    struct iovec in[] = {{"before:", 7}, {src + PAGE - 31, BODY}, {":trailing", 9}};
    struct iovec out[] = {{first, EDGE}, {dst + PAGE - 47, MIDDLE}, {last, EDGE}};
    int io[2];
    CHECK(!pipe(io));
    /* No user-space load or store touches either mapping until both
     * kernel copies have completed. The first vector is already copied
     * when the middle vector faults, and the final vector must survive. */
    CHECK(writev(io[1], in, 3) == TOTAL && !check_faults(2) && !close(io[1]));
    CHECK(readv(io[0], out, 3) == TOTAL && !check_faults(4));
    CHECK(!read(io[0], &extra, 1) && !close(io[0]));
    memcpy(expected, "before:", 7);
    memcpy(expected + 7, original + PAGE - 31, BODY);
    memcpy(expected + 7 + BODY, ":trailing", 9);
    CHECK(!memcmp(first, expected, EDGE) && !memcmp(last, expected + TOTAL - EDGE, EDGE));
    CHECK(!memcmp(src, original, SPAN));
    memcpy(original + PAGE - 47, expected + EDGE, MIDDLE);
    CHECK(!memcmp(dst, original, SPAN) && !check_faults(4));
    return 0;
}

static int fault_pressure(unsigned cpu)
{
    char original[SPAN], reply[8];
    int fd = open("hold", O_RDONLY);
    CHECK(fd >= 0 && pread(fd, original, SPAN, 0) == SPAN);
    char *src = mmap(NULL, SPAN, PROT_READ, MAP_PRIVATE, fd, 0);
    char *dst = mmap(NULL, SPAN, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    CHECK(src != MAP_FAILED && dst != MAP_FAILED && !check_faults(0));
    CHECK(!barrier("ready"));
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child)
        _exit(on_cpu(cpu) || vector_faults(src, dst, original));

    /* The driver acknowledges only after the file worker is gated.
     * New descriptors and both pipe copies must make independent progress
     * before the progress line lets the driver release that worker. */
    CHECK(!barrier("gate 1") && !check_faults(1) && !on_cpu(cpu));
    int p[2], status;
    CHECK(!pipe(p) && write(p[1], "parallel", 8) == 8 && !close(p[1]));
    CHECK(read(p[0], reply, sizeof(reply)) == 8 && !memcmp(reply, "parallel", 8));
    CHECK(!read(p[0], reply, 1) && !close(p[0]));
    CHECK(!udp_roundtrip() && !on_cpu(cpu) && !check_faults(1));
    CHECK(!waitpid(child, NULL, WNOHANG));
    puts("kwfile progress");
    fflush(stdout);
    CHECK(waitpid(child, &status, 0) == child && !status && !check_faults(4));
    CHECK(!munmap(src, SPAN) && !munmap(dst, SPAN));
    CHECK(!lseek(fd, 0, SEEK_CUR) && !close(fd));
    return 0;
}

static int ring_pressure(unsigned cpu)
{
    int files[2] = {open("hold", O_RDONLY), open("hold", O_RDONLY)};
    pid_t jobs[2];
    CHECK(files[0] >= 0 && files[1] >= 0);
    CHECK(!barrier("ready") && write(TRIGGER, "G", 1) == 1 && dup2(1, TRIGGER) == TRIGGER);
    CHECK(!barrier("fillers"));
    for (int i = 0; i < 2; i++) {
        jobs[i] = fork();
        CHECK(jobs[i] >= 0);
        if (!jobs[i]) {
            struct sigaction sa = {.sa_handler = interrupt, .sa_flags = i ? SA_RESTART : 0};
            char buf[5] = {0};
            if (sigaction(SIGUSR1, &sa, NULL) || on_cpu(cpu))
                _exit(92);
            ssize_t n = read(files[i], buf, 4);
            _exit(n != 4 || memcmp(buf, "\177ELF", 4) || buf[4] || !interrupted);
        }
        CHECK(!barrier(i ? "backlog" : "last-slot"));
    }
    for (int i = 0; i < 2; i++)
        CHECK(!kill(jobs[i], SIGUSR1));
    CHECK(!timer_tick() && !udp_roundtrip() && !on_cpu(cpu));
    for (int i = 0; i < 2; i++)
        CHECK(!waitpid(jobs[i], NULL, WNOHANG));
    puts("kwfile progress");
    fflush(stdout);
    for (int i = 0; i < 2; i++) {
        int status;
        CHECK(waitpid(jobs[i], &status, 0) == jobs[i] && !status);
        CHECK(lseek(files[i], 0, SEEK_CUR) == 4 && !close(files[i]));
    }
    return 0;
}

int main(int argc, char **argv)
{
    CHECK(argc == 3);
    int primary = !strncmp(argv[1], "cpu0-", 5);
    unsigned cpu = primary ? 0 : atoi(argv[2]) - 1;
    if (!strcmp(argv[1], "ring"))
        return ring_pressure(cpu);
    if (!strcmp(argv[1], "fault"))
        return fault_pressure(cpu);
    CHECK(!on_cpu(cpu) && !barrier("ready"));
    CHECK(!held_requests(argv[1] + (primary ? 5 : 0), cpu));
    return 0;
}
#endif
