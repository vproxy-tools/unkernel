/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Private file mappings in a native application. All fixtures are relative
 * to a fresh test directory, on either the local filesystem or kwfilefs. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "maps.c:%d: %s (errno %d)\n", __LINE__, #expr, errno); _Exit(90); \
} } while (0)
#define FAILS(expr, err) CHECK((expr) == -1 && errno == (err))

enum { PAGE = 4096, TAIL = 53, LENGTH = 8 * PAGE, RW = PROT_READ | PROT_WRITE };
typedef unsigned char byte;

static byte pattern(size_t offset)
{
    return (byte)(offset * 37 + offset / PAGE * 19 + 11);
}

static int fixture(void)
{
    int fd = open("source", O_WRONLY | O_CREAT | O_EXCL, 0600);
    CHECK(fd >= 0);
    FAILS(syscall(SYS_mmap, NULL, PAGE, PROT_READ, MAP_PRIVATE, fd, 0L), EACCES);
    for (size_t start = 0; start <= LENGTH; start += PAGE) {
        byte buf[PAGE];
        size_t len = start == LENGTH ? TAIL : PAGE;
        for (size_t i = 0; i < len; ++i)
            buf[i] = pattern(start + i);
        CHECK(write(fd, buf, len) == (ssize_t)len);
    }
    CHECK(!close(fd));
    fd = open("source", O_RDONLY);
    CHECK(fd >= 0);
    return fd;
}

static byte *map(int fd, size_t offset, size_t len, int prot)
{
    byte *p = mmap(NULL, len, prot, MAP_PRIVATE, fd, offset);
    CHECK(p != MAP_FAILED);
    return p;
}

static void handshake(const char *message, char reply)
{
    char value;
    size_t len = strlen(message);
    CHECK(write(1, message, len) == (ssize_t)len);
    CHECK(read(0, &value, 1) == 1 && value == reply);
}

static void *worker(void *arg)
{
    byte *p = arg;
    /* First touch the partial final page from a different thread. */
    for (size_t i = 0; i < PAGE; i++)
        CHECK(p[7 * PAGE + i] == (i < TAIL ? pattern(LENGTH + i) : 0));
    CHECK(p[0] == pattern(PAGE));
    p[0] ^= 0xff;
    p[7 * PAGE + TAIL] = 42;
    return p;
}

static void nested(byte *src, byte *dst)
{
    int fd = open("copy", O_CREAT | O_EXCL | O_RDWR, 0600);
    CHECK(fd >= 0);
    /* Both pointers span two untouched pages. The first faults occur inside
     * the write copy-in and read destination check, with another RPC live. */
    CHECK(write(fd, src + PAGE - 9, 32) == 32);
    CHECK(lseek(fd, 0, SEEK_SET) == 0);
    CHECK(read(fd, dst + PAGE - 11, 32) == 32);
    CHECK(!close(fd));
    for (size_t i = 0; i < 32; i++)
        CHECK(dst[PAGE - 11 + i] == pattern(3 * PAGE - 9 + i));
    CHECK(dst[PAGE - 12] == pattern(5 * PAGE - 12));
    CHECK(dst[PAGE + 21] == pattern(5 * PAGE + 21));
    CHECK(!madvise(dst, 2 * PAGE, MADV_DONTNEED));
    CHECK(dst[PAGE] == pattern(5 * PAGE));
    CHECK(!munmap(src, 2 * PAGE) && !munmap(dst, 2 * PAGE));
}

static void move_and_split(byte *p)
{
    void *reserved = mmap(NULL, LENGTH, PROT_NONE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    CHECK(reserved != MAP_FAILED);
    p = mremap(p, LENGTH, LENGTH, MREMAP_MAYMOVE | MREMAP_FIXED, reserved);
    CHECK(p == reserved);
    CHECK(p[0] == (byte)(pattern(PAGE) ^ 0xff) && p[7 * PAGE + TAIL] == 42);
    CHECK(!madvise(p, PAGE, MADV_DONTNEED));
    CHECK(p[0] == pattern(PAGE));
    CHECK(!munmap(p + 2 * PAGE, 2 * PAGE));
    CHECK(!mprotect(p, 2 * PAGE, PROT_READ));
    CHECK(p[PAGE + 7] == pattern(2 * PAGE + 7));
    CHECK(!munmap(p, 2 * PAGE));
    /* This is the last reference. Splitting must preserve vm_pgoff. */
    byte *last = p + 4 * PAGE;
    CHECK(!mprotect(last, 4 * PAGE, PROT_NONE));
    CHECK(!mprotect(last, 4 * PAGE, PROT_READ));
    CHECK(!madvise(last, 4 * PAGE, MADV_DONTNEED));
    CHECK(last[2 * PAGE + 1] == pattern(7 * PAGE + 1));
    CHECK(last[3 * PAGE + TAIL - 1] == pattern(LENGTH + TAIL - 1));
    CHECK(last[3 * PAGE + TAIL] == 0);
    CHECK(!munmap(last, 4 * PAGE));
}

static void ordinary(int fd, int kwfile)
{
    FAILS(syscall(SYS_mmap, NULL, 0, PROT_READ, MAP_PRIVATE, fd, 0L), EINVAL);
    FAILS(syscall(SYS_mmap, NULL, PAGE, PROT_READ, MAP_PRIVATE, fd, 1L), EINVAL);
    if (kwfile) {
        byte *shared = mmap(NULL, PAGE, PROT_READ, MAP_SHARED, fd, 0);
        CHECK(shared != MAP_FAILED && shared[7] == pattern(7));
        FAILS(mprotect(shared, PAGE, RW), EACCES);
        CHECK(!munmap(shared, PAGE));
    }

    byte *p = map(fd, PAGE, LENGTH, PROT_READ);
    byte *other = map(fd, PAGE, LENGTH, PROT_READ);
    byte *src = map(fd, 2 * PAGE, 2 * PAGE, PROT_READ);
    byte *dst = map(fd, 4 * PAGE, 2 * PAGE, RW);
    CHECK(!mprotect(p, LENGTH, RW));
    CHECK(!close(fd) && !unlink("source"));
    FAILS(syscall(SYS_mmap, NULL, PAGE, PROT_READ, MAP_PRIVATE, fd, 0L), EBADF);
    CHECK(open("source", O_RDWR | O_CREAT | O_EXCL, 0600) == fd);
    CHECK(write(fd, "new", 3) == 3);
    handshake("held\n", 'A');

    nested(src, dst);
    pthread_t thread;
    void *value;
    CHECK(!pthread_create(&thread, NULL, worker, p));
    CHECK(!pthread_join(thread, &value) && value == p);
    CHECK(other[0] == pattern(PAGE) && !other[7 * PAGE + TAIL]);
    CHECK(other[4 * PAGE] == pattern(5 * PAGE));
    CHECK(!munmap(other, LENGTH));
    move_and_split(p);
    handshake("clear\n", 'B');

    /* Leave a live mapping for normal process teardown. */
    byte *replacement = map(fd, 0, PAGE, PROT_READ);
    CHECK(!close(fd) && !memcmp(replacement, "new", 3) && !replacement[3]);
}

int main(int argc, char **argv)
{
    CHECK(argc == 2 && getpagesize() == PAGE);
    int fd = fixture();
    if (!strcmp(argv[1], "bus")) {
        volatile byte *p = map(fd, LENGTH, 2 * PAGE, PROT_READ);
        CHECK(!close(fd) && !unlink("source"));
        CHECK(p[TAIL - 1] == pattern(LENGTH + TAIL - 1) && !p[PAGE - 1]);
        CHECK(write(1, "edge\n", 5) == 5);
        /* A page entirely beyond EOF must raise SIGBUS. */
        (void)p[PAGE];
        CHECK(0);
    }
    int kwfile = !strcmp(argv[1], "kwfile");
    CHECK(kwfile || !strcmp(argv[1], "local"));
    ordinary(fd, kwfile);
    return 64;
}
