/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/filter.h>
#include <linux/fs.h>
#include <linux/netlink.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <pthread.h>
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/eventfd.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "compat.c:%d: %s (errno %d)\n", __LINE__, #expr, errno); _Exit(90); \
} } while (0)
#define FAILS(expr, err) CHECK((expr) == -1 && errno == (err))

static int native, guest_proxy;

static void proc_zero_reads(void)
{
    const char *paths[] = {
        "/proc/self/auxv", "/proc/self/oom_adj", "/proc/self/oom_score_adj",
    };
    char byte;

    for (unsigned int i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        int fd = open(paths[i], O_RDONLY);
        CHECK(fd >= 0);
        CHECK(read(fd, &byte, 0) == 0);
        CHECK(!close(fd));
    }
}

static void proc_vectors(void)
{
    char byte = 0;
    struct iovec read_parts[] = {{&byte, 1}, {(void *)1, 1}};
    int fd = open("/proc/self/environ", O_RDONLY);
    CHECK(fd >= 0);
    CHECK(readv(fd, read_parts, 2) == 1);
    CHECK(!close(fd));

    fd = open("/proc/self/oom_score_adj", O_RDWR);
    struct iovec write_parts[] = {{"1", 1}, {"2", 1}};
    CHECK(fd >= 0);
    CHECK(writev(fd, write_parts, 2) == 2);
    CHECK(!lseek(fd, 0, SEEK_SET));
    char buf[8] = {};
    CHECK(read(fd, buf, sizeof(buf)) == 2 && !memcmp(buf, "2\n", 2));
    FAILS(write(fd, "", 0), EINVAL);
    struct iovec empty = {buf, 0};
    CHECK(writev(fd, &empty, 1) == 0);
    CHECK(!lseek(fd, 0, SEEK_SET) && write(fd, "0", 1) == 1);
    CHECK(!close(fd));
}

static void proc_legacy(void)
{
    const char *paths[] = {
        "/proc/self/comm", "/proc/self/maps", "/proc/self/smaps",
        "/proc/self/smaps_rollup", "/proc/self/fdinfo/1",
        "/proc/self/sched", "/proc/self/coredump_filter",
    };
    char buf[128];

    for (unsigned int i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        int fd = open(paths[i], O_RDONLY);
        CHECK(fd >= 0);
        CHECK(read(fd, buf, sizeof(buf)) > 0);
        CHECK(!close(fd));
    }

    int fd = open("/proc/self/maps", O_RDONLY);
    struct iovec part = {buf, 8};
    CHECK(fd >= 0);
    FAILS(syscall(SYS_preadv2, fd, &part, 1, 0, 0, 0x40000000), EOPNOTSUPP);
    FAILS(syscall(SYS_preadv2, fd, &part, 1, 0, 0, RWF_NOWAIT), EOPNOTSUPP);
    CHECK(!close(fd));

    fd = open("/proc/self/comm", O_RDWR);
    CHECK(fd >= 0 && write(fd, "review", 6) == 6);
    CHECK(!lseek(fd, 0, SEEK_SET));
    CHECK(read(fd, buf, sizeof(buf)) == 7 && !memcmp(buf, "review\n", 7));
    CHECK(!write(fd, "", 0));
    CHECK(!lseek(fd, 0, SEEK_SET));
    CHECK(read(fd, buf, sizeof(buf)) == 1 && buf[0] == '\n');
    CHECK(!close(fd));
}

static int program_argc;
static char **program_argv;

static void proc_cmdline(const char *path)
{
    char out[256], byte;
    size_t total = 0;
    int fd = open(path, O_RDONLY);
    CHECK(fd >= 0);
    while (total < sizeof(out)) {
        size_t remaining = sizeof(out) - total;
        ssize_t n = read(fd, out + total, remaining < 3 ? remaining : 3);
        CHECK(n >= 0);
        if (!n)
            break;
        total += n;
        off_t current = lseek(fd, 0, SEEK_CUR);
        if (current != (off_t)total)
            fprintf(stderr, "%s: cmdline read=%zd total=%zu pos=%jd\n",
                    path, n, total, (intmax_t)current);
        CHECK(current == (off_t)total);
    }
    size_t expected = 0;
    for (int i = 0; i < program_argc; i++)
        expected += strlen(program_argv[i]) + 1;
    if (total != expected)
        fprintf(stderr, "%s: cmdline bytes=%zu expected=%zu\n", path, total, expected);
    CHECK(total < sizeof(out) && total == expected);
    size_t offset = 0;
    for (int i = 0; i < program_argc; i++) {
        size_t len = strlen(program_argv[i]) + 1;
        CHECK(!memcmp(out + offset, program_argv[i], len));
        offset += len;
    }
    CHECK(read(fd, out, 1) == 0 && lseek(fd, 0, SEEK_CUR) == (ssize_t)total);
    CHECK(pread(fd, &byte, 1, 0) == 1 && byte == program_argv[0][0]);
    CHECK(lseek(fd, 0, SEEK_CUR) == (ssize_t)total);
    CHECK(!close(fd));
}

static void proc_read_all(const char *path)
{
    char buf[7];
    size_t total = 0;
    int fd = open(path, O_RDONLY);
    CHECK(fd >= 0);
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        CHECK(n >= 0);
        if (!n)
            break;
        total += n;
        CHECK(total <= 1048576 && lseek(fd, 0, SEEK_CUR) == (ssize_t)total);
    }
    CHECK(total > 0 && read(fd, buf, 1) == 0);
    CHECK(!close(fd));
}

static void proc_rwf(void)
{
    static const char *paths[] = {
        "/proc/self/cmdline", "/proc/self/environ", "/proc/self/auxv",
        "/proc/self/status", "/proc/self/oom_score_adj", "/proc/self/coredump_filter",
    };
    char buf[64];
    struct iovec vec = {buf, 1};
    for (unsigned int i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        int fd = open(paths[i], O_RDONLY);
        CHECK(fd >= 0);
        FAILS(syscall(SYS_preadv2, fd, &vec, 1, 0, 0, RWF_DSYNC), EOPNOTSUPP);
        CHECK(!close(fd));
    }

    int fd = open("/proc/self/oom_score_adj", O_RDWR);
    CHECK(fd >= 0);
    struct iovec all_empty[] = {{buf, 0}, {buf, 0}, {buf, 0}};
    const unsigned int rwflags[] = {RWF_DSYNC, RWF_ATOMIC};
    for (unsigned int i = 0; i < sizeof(rwflags) / sizeof(rwflags[0]); i++) {
        CHECK(syscall(SYS_preadv2, fd, all_empty, 3, 0, 0, rwflags[i]) == 0);
        CHECK(syscall(SYS_pwritev2, fd, all_empty, 3, -1L, -1L, rwflags[i]) == 0);
    }
    struct iovec empty_then_value[] = {{buf, 0}, {buf, 0}, {buf, 0}, {"11", 2}};
    FAILS(writev(fd, empty_then_value, 4), EINVAL);
    CHECK(!lseek(fd, 0, SEEK_SET));
    CHECK(read(fd, buf, sizeof(buf)) == 2 && !memcmp(buf, "0\n", 2));
    struct iovec middle_empty[] = {{"1", 1}, {buf, 0}, {buf, 0}, {"2", 1}};
    CHECK(writev(fd, middle_empty, 4) == 2 && !lseek(fd, 0, SEEK_SET));
    CHECK(read(fd, buf, sizeof(buf)) == 2 && !memcmp(buf, "2\n", 2));
    struct iovec trailing_empty[] = {{"1", 1}, {buf, 0}, {buf, 0}};
    CHECK(writev(fd, trailing_empty, 3) == 1 && !lseek(fd, 0, SEEK_SET));
    CHECK(read(fd, buf, sizeof(buf)) == 2 && !memcmp(buf, "1\n", 2));
    CHECK(!lseek(fd, 0, SEEK_SET) && write(fd, "0\n", 2) == 2 && !lseek(fd, 0, SEEK_SET));
    vec.iov_base = "11\n";
    vec.iov_len = 3;
    FAILS(syscall(SYS_pwritev2, fd, &vec, 1, -1L, -1L, RWF_DSYNC), EOPNOTSUPP);
    CHECK(!lseek(fd, 0, SEEK_SET));
    CHECK(read(fd, buf, sizeof(buf)) == 2 && !memcmp(buf, "0\n", 2));
    CHECK(!close(fd));

    fd = open("/proc/self/comm", O_RDWR);
    CHECK(fd >= 0);
    errno = 0;
    CHECK(syscall(SYS_pwritev2, fd, &vec, 1, -1L, -1L, RWF_DSYNC) == -1 &&
          (errno == EOPNOTSUPP || errno == ESPIPE));
    struct iovec empty_then_fault[] = {{buf, 0}, {(void *)1, 3}};
    FAILS(writev(fd, empty_then_fault, 2), EFAULT);
    CHECK(!lseek(fd, 0, SEEK_SET));
    CHECK(read(fd, buf, sizeof(buf)) == 1 && buf[0] == '\n');
    struct iovec comm_middle_empty[] = {{"abc", 3}, {buf, 0}, {(void *)1, 2}};
    CHECK(writev(fd, comm_middle_empty, 3) == 3 && !lseek(fd, 0, SEEK_SET));
    CHECK(read(fd, buf, sizeof(buf)) == 4 && !memcmp(buf, "abc\n", 4));
    CHECK(!close(fd));
}

static void proc_partial_read(const char *path, char *buf, bool vector, bool fault)
{
    int fd = open(path, O_RDONLY);
    CHECK(fd >= 0);
    errno = 0;
    ssize_t n;
    if (vector) {
        struct iovec vec = {buf, 4};
        n = readv(fd, &vec, 1);
    } else {
        n = read(fd, buf, 4);
    }
    ssize_t expected = fault ? -1 : 2;
    if (!guest_proxy && !fault && n == 1)
        expected = 1;
    if (n != expected)
        fprintf(stderr, "%s: partial %s read=%zd errno=%d\n",
                path, vector ? "vector" : "scalar", n, errno);
    CHECK(n == expected && (!fault || errno == EFAULT));
    CHECK(lseek(fd, 0, SEEK_CUR) == (fault ? 0 : expected));
    CHECK(!close(fd));
}

static void proc_partial_write(const char *path, const char *buf)
{
    char original[64], current[64];
    int fd = open(path, O_RDWR);
    CHECK(fd >= 0);
    ssize_t original_len = read(fd, original, sizeof(original));
    CHECK(original_len > 0 && !lseek(fd, 0, SEEK_SET));
    FAILS(write(fd, buf, 4), EFAULT);
    CHECK(!lseek(fd, 0, SEEK_SET));
    CHECK(read(fd, current, sizeof(current)) == original_len);
    CHECK(!memcmp(original, current, original_len));
    CHECK(!close(fd));
}

static void proc_fault_semantics(void)
{
    CHECK(!setenv("KW_PROC_TEST", "1", 1));
    int comm = open("/proc/self/comm", O_WRONLY);
    CHECK(comm >= 0 && write(comm, "review", 6) == 6 && !close(comm));
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    char *area = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(area != MAP_FAILED);
    CHECK(!mprotect(area + page, page, PROT_NONE));
    memcpy(area + page - 2, "XY", 2);
    if (!native) {
        char target[] = "abcd";
        int fd = open("/proc/self/mem", O_RDWR);
        CHECK(fd >= 0);
        FAILS(pwrite(fd, area + page - 2, 4, (uintptr_t)target), EFAULT);
        CHECK(!memcmp(target, "abcd", 4));
        CHECK(!close(fd));
    }
    int fd = open("/proc/self/environ", O_RDONLY);
    CHECK(fd >= 0);
    errno = 0;
    ssize_t fault_read = read(fd, area + page - 2, 4);
    if (fault_read != -1 || errno != EFAULT)
        fprintf(stderr, "environ fault read=%zd errno=%d\n", fault_read, errno);
    CHECK(fault_read == -1 && errno == EFAULT);
    CHECK(!lseek(fd, 0, SEEK_CUR));
    CHECK(!close(fd));

    static const char *partial_paths[] = {
        "/proc/self/cmdline", "/proc/self/status", "/proc/self/environ",
        "/proc/self/auxv", "/proc/self/maps", "/proc/self/comm",
        "/proc/self/coredump_filter",
    };
    for (unsigned int i = 0; i < sizeof(partial_paths) / sizeof(partial_paths[0]); i++) {
        bool fault = !strcmp(partial_paths[i], "/proc/self/environ");
        proc_partial_read(partial_paths[i], area + page - 2, false, fault);
        proc_partial_read(partial_paths[i], area + page - 2, true, fault);
    }
    proc_partial_write("/proc/self/comm", area + page - 2);
    proc_partial_write("/proc/self/oom_score_adj", area + page - 2);
    proc_partial_write("/proc/self/coredump_filter", area + page - 2);
    CHECK(!munmap(area, 2 * page));
}

static void proc_traditional(void)
{
    static const char *paths[] = {
        "/proc/net/dev", "/proc/net/route", "/proc/net/tcp", "/proc/net/tcp6",
        "/proc/net/udp", "/proc/net/unix", "/proc/net/if_inet6", "/proc/net/arp",
        "/proc/net/snmp", "/proc/net/sockstat", "/proc/net/netstat", "/proc/self/net/dev",
    };
    for (unsigned int i = 0; i < sizeof(paths) / sizeof(paths[0]); i++)
        proc_read_all(paths[i]);
    char pagemap[32];
    int pagemap_fd = open("/proc/self/pagemap", O_RDONLY);
    CHECK(pagemap_fd >= 0 && read(pagemap_fd, pagemap, sizeof(pagemap)) == sizeof(pagemap));
    CHECK(!close(pagemap_fd));

    char original[64], current[64];
    int fd = open("/proc/self/coredump_filter", O_RDWR);
    CHECK(fd >= 0);
    ssize_t original_len = read(fd, original, sizeof(original));
    CHECK(original_len > 0 && !lseek(fd, 0, SEEK_SET));
    CHECK(write(fd, "1\n", 2) == 2 && !lseek(fd, 0, SEEK_SET));
    CHECK(read(fd, current, sizeof(current)) == 9 && !memcmp(current, "00000001\n", 9));
    char restore[68] = "0x";
    memcpy(restore + 2, original, original_len);
    CHECK(!lseek(fd, 0, SEEK_SET) &&
          write(fd, restore, original_len + 2) == original_len + 2);
    CHECK(!lseek(fd, 0, SEEK_SET));
    CHECK(read(fd, current, sizeof(current)) == original_len);
    CHECK(!memcmp(current, original, original_len));
    CHECK(!close(fd));
}

static void fionread_file(const char *dir)
{
    int left = -1;
    int dirfd = open(dir, O_RDONLY | O_DIRECTORY);
    CHECK(dirfd >= 0);
    FAILS(ioctl(dirfd, FIONREAD, &left), ENOTTY);
    CHECK(!close(dirfd));

    char path[PATH_MAX];
    snprintf(path, sizeof(path), "%s/compat-fionread-%d", dir, getpid());
    int fd = open(path, O_RDWR | O_CREAT | O_EXCL, 0600);
    CHECK(fd >= 0 && write(fd, "abc", 3) == 3 && lseek(fd, 1, SEEK_SET) == 1);
    left = -1;
    int rc = ioctl(fd, FIONREAD, &left);
    if (rc || left != 2)
        fprintf(stderr, "%s: FIONREAD rc=%d left=%d errno=%d\n", path, rc, left, errno);
    CHECK(!rc && left == 2);
    CHECK(!ftruncate(fd, 0) && lseek(fd, 4, SEEK_SET) == 4);
    left = 0;
    CHECK(!ioctl(fd, FIONREAD, &left) && left == -4);
    CHECK(!close(fd) && !unlink(path));
}

static void fault_iter_semantics(void)
{
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    char *area = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    char buf[64];
    CHECK(area != MAP_FAILED && !mprotect(area + page, page, PROT_NONE));
    memcpy(area + page - 2, "XY", 2);

    int fd = open("/dev/null", O_RDWR);
    CHECK(fd >= 0 && syscall(SYS_write, fd, (void *)1, 4) == 4);
    CHECK(write(fd, area + page - 2, 4) == 4);
    struct iovec device_vec = {area + page - 2, 4};
    CHECK(writev(fd, &device_vec, 1) == 4);
    CHECK(syscall(SYS_read, fd, (void *)1, 4) == 0 && !close(fd));
    fd = open("/dev/zero", O_RDWR);
    CHECK(fd >= 0 && write(fd, area + page - 2, 4) == 4);
    CHECK(writev(fd, &device_vec, 1) == 4);
    FAILS(syscall(SYS_read, fd, (void *)1, 4), EFAULT);
    CHECK(!close(fd));
    fd = open("/dev/full", O_WRONLY);
    CHECK(fd >= 0);
    FAILS(syscall(SYS_write, fd, (void *)1, 4), ENOSPC);
    const unsigned int full_flags[] = {RWF_HIPRI, RWF_DSYNC, RWF_SYNC, RWF_APPEND};
    for (unsigned int i = 0; i < sizeof(full_flags) / sizeof(full_flags[0]); i++) {
        ssize_t n = syscall(SYS_pwritev2, fd, &device_vec, 1, 0, 0, full_flags[i]);
        if (!i)
            CHECK(n == -1 && errno == ENOSPC);
        else
            CHECK(n == -1 && errno == EOPNOTSUPP);
    }
    CHECK(!close(fd));

    fd = eventfd(0, EFD_NONBLOCK);
    CHECK(fd >= 0);
    FAILS(syscall(SYS_write, fd, (void *)1, 8), EFAULT);
    uint64_t counter;
    FAILS(read(fd, &counter, sizeof(counter)), EAGAIN);
    FAILS(write(fd, area + page - 2, 8), EFAULT);
    FAILS(read(fd, &counter, sizeof(counter)), EAGAIN);
    CHECK(!close(fd));

    int p[2];
    CHECK(!pipe(p));
    FAILS(write(p[1], area + page - 2, 4), EFAULT);
    FAILS(syscall(SYS_write, p[1], (void *)1, 4), EFAULT);
    CHECK(write(p[1], "cdef", 4) == 4);
    FAILS(read(p[0], area + page - 2, 4), EFAULT);
    CHECK(read(p[0], buf, 4) == 4 && !memcmp(buf, "cdef", 4));
    CHECK(!close(p[0]) && !close(p[1]));

    char path[PATH_MAX];
    snprintf(path, sizeof(path), "/tmp/compat-iter-fault-%d", getpid());
    fd = open(path, O_RDWR | O_CREAT | O_EXCL, 0600);
    CHECK(fd >= 0);
    memcpy(buf, "abcd", 4);
    struct iovec parts[] = {{buf, 4}, {(void *)1, 4}};
    ssize_t vec_write = writev(fd, parts, 2);
    CHECK(vec_write == 4 || (!guest_proxy && vec_write == -1 && errno == EFAULT));
    CHECK(!ftruncate(fd, 0) && !lseek(fd, 0, SEEK_SET) && write(fd, "abcd", 4) == 4 &&
          !lseek(fd, 0, SEEK_SET));
    CHECK(read(fd, area + page - 2, 4) == 2);
    CHECK(!memcmp(area + page - 2, "ab", 2));
    CHECK(!lseek(fd, 0, SEEK_SET));
    ssize_t vec_read = readv(fd, parts, 2);
    CHECK(vec_read == 4 || (!guest_proxy && vec_read == -1 && errno == EFAULT));
    CHECK(vec_read != 4 || !memcmp(buf, "abcd", 4));
    FAILS(syscall(SYS_write, fd, (void *)1, 4), EFAULT);
    CHECK(!close(fd) && !unlink(path));

    int sv[2];
    memcpy(area + page - 2, "XY", 2);
    CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, sv));
    FAILS(sendto(sv[0], area + page - 2, 4, 0, NULL, 0), EFAULT);
    FAILS(sendto(sv[0], (void *)1, 4, 0, NULL, 0), EFAULT);

    struct iovec vec = {area + page - 2, 4};
    struct msghdr msg = {.msg_iov = &vec, .msg_iovlen = 1};
    FAILS(sendmsg(sv[0], &msg, 0), EFAULT);
    struct mmsghdr mmsg = {.msg_hdr = {.msg_iov = &vec, .msg_iovlen = 1}};
    FAILS(sendmmsg(sv[0], &mmsg, 1, 0), EFAULT);

    CHECK(send(sv[0], "abcd", 4, 0) == 4);
    FAILS(recvfrom(sv[1], area + page - 2, 4, 0, NULL, NULL), EFAULT);
    CHECK(recv(sv[1], buf, 4, 0) == 4 && !memcmp(buf, "abcd", 4));
    CHECK(send(sv[0], "abcd", 4, 0) == 4);
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &vec;
    msg.msg_iovlen = 1;
    FAILS(recvmsg(sv[1], &msg, 0), EFAULT);
    CHECK(recv(sv[1], buf, 4, 0) == 4 && !memcmp(buf, "abcd", 4));
    CHECK(send(sv[0], "abcd", 4, 0) == 4);
    memset(&mmsg, 0, sizeof(mmsg));
    mmsg.msg_hdr.msg_iov = &vec;
    mmsg.msg_hdr.msg_iovlen = 1;
    FAILS(recvmmsg(sv[1], &mmsg, 1, 0, NULL), EFAULT);
    CHECK(recv(sv[1], buf, 4, 0) == 4 && !memcmp(buf, "abcd", 4));
    CHECK(!close(sv[0]) && !close(sv[1]));

    fd = open("/tmp", O_RDONLY | O_DIRECTORY);
    CHECK(fd >= 0);
    FAILS(syscall(SYS_getdents64, fd, (void *)1, 4096), EFAULT);
    FAILS(syscall(SYS_getdents64, fd, area + page - 2, 4096), EFAULT);
    CHECK(!close(fd) && !munmap(area, 2 * page));
}

static void message_fault_semantics(void)
{
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    char *area = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(area != MAP_FAILED && !mprotect(area + page, page, PROT_NONE));
    memcpy(area + page - 2, "XY", 2);
    struct iovec vec = {area + page - 2, 4};
    struct msghdr msg = {.msg_iov = &vec, .msg_iovlen = 1};
    struct mmsghdr mmsg = {.msg_hdr = {.msg_iov = &vec, .msg_iovlen = 1}};
    int sv[2];

    CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, sv));
    int flags = fcntl(sv[1], F_GETFL);
    CHECK(flags >= 0 && !fcntl(sv[1], F_SETFL, flags | O_NONBLOCK));
    FAILS(recvmsg(sv[1], &msg, 0), EAGAIN);
    FAILS(recvmmsg(sv[1], &mmsg, 1, 0, NULL), EAGAIN);
    CHECK(!shutdown(sv[0], SHUT_WR));
    CHECK(recvmsg(sv[1], &msg, 0) == 0);
    CHECK(recvmmsg(sv[1], &mmsg, 1, 0, NULL) == 1 && mmsg.msg_len == 0);
    CHECK(!close(sv[0]) && !close(sv[1]));

    CHECK(!socketpair(AF_UNIX, SOCK_DGRAM, 0, sv));
    flags = fcntl(sv[1], F_GETFL);
    CHECK(flags >= 0 && !fcntl(sv[1], F_SETFL, flags | O_NONBLOCK));
    CHECK(send(sv[0], "abcd", 4, 0) == 4);
    FAILS(recvmsg(sv[1], &msg, 0), EFAULT);
    FAILS(recvmsg(sv[1], &msg, 0), EAGAIN);
    CHECK(send(sv[0], "efgh", 4, 0) == 4);
    FAILS(recvmmsg(sv[1], &mmsg, 1, 0, NULL), EFAULT);
    FAILS(recvmsg(sv[1], &msg, 0), EAGAIN);
    CHECK(!close(sv[0]) && !close(sv[1]));

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(fd >= 0);
    FAILS(write(fd, area + page - 2, 4), EDESTADDRREQ);
    FAILS(send(fd, area + page - 2, 4, 0), EDESTADDRREQ);
    FAILS(sendmsg(fd, &msg, 0), EDESTADDRREQ);
    CHECK(!close(fd) && !munmap(area, 2 * page));
}

static void directory_and_splice_semantics(void)
{
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    char *area = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(area != MAP_FAILED && !mprotect(area + page, page, PROT_NONE));
    for (size_t available = 20; available <= 24; available++) {
        int fd = open("/tmp", O_RDONLY | O_DIRECTORY);
        CHECK(fd >= 0);
        ssize_t n = syscall(SYS_getdents64, fd, area + page - available, 128);
        if (available == 20) {
            CHECK(n == -1 && errno == EFAULT && !lseek(fd, 0, SEEK_CUR));
        } else {
            CHECK(n == 24 && lseek(fd, 0, SEEK_CUR) == 1);
        }
        CHECK(!close(fd));
    }

    int fd = open("/tmp", O_RDONLY | O_DIRECTORY);
    char buf[8];
    struct iovec vec = {buf, 0};
    CHECK(fd >= 0 && readv(fd, &vec, 1) == 0);
    CHECK(preadv(fd, &vec, 1, 0) == 0);
    CHECK(syscall(SYS_preadv2, fd, &vec, 1, 0, 0, RWF_DSYNC) == 0);
    vec.iov_len = 1;
    FAILS(syscall(SYS_preadv2, fd, &vec, 1, 0, 0, RWF_DSYNC), EOPNOTSUPP);
    FAILS(read(fd, buf, 0), EISDIR);
    CHECK(!close(fd));

    int source[2], target[2];
    CHECK(!pipe(source) && !pipe(target));
    for (unsigned int i = 0; i < 2; i++) {
        int flags = fcntl(source[i], F_GETFL);
        CHECK(flags >= 0 && !fcntl(source[i], F_SETFL, flags | O_NONBLOCK));
        flags = fcntl(target[i], F_GETFL);
        CHECK(flags >= 0 && !fcntl(target[i], F_SETFL, flags | O_NONBLOCK));
    }
    vec.iov_base = buf;
    vec.iov_len = 1;
    FAILS(syscall(SYS_preadv2, source[0], &vec, 1, -1L, -1L, RWF_NOWAIT), EAGAIN);
    CHECK(syscall(SYS_pwritev2, target[1], &vec, 1, -1L, -1L, RWF_NOWAIT) == 1);
    CHECK(read(target[0], buf, 1) == 1);
    CHECK(write(source[1], "x", 1) == 1);
    CHECK(splice(source[0], NULL, target[1], NULL, 1, 0) == 1);
    FAILS(syscall(SYS_preadv2, source[0], &vec, 1, -1L, -1L, RWF_NOWAIT), EOPNOTSUPP);
    FAILS(syscall(SYS_pwritev2, target[1], &vec, 1, -1L, -1L, RWF_NOWAIT), EOPNOTSUPP);
    int left = 0;
    CHECK(!ioctl(target[0], FIONREAD, &left) && left == 1);
    CHECK(!close(source[0]) && !close(source[1]) && !close(target[0]) && !close(target[1]));

    char path[PATH_MAX];
    loff_t *bad_offset = (void *)1;
    snprintf(path, sizeof(path), "/tmp/compat-splice-fault-%d", getpid());
    int out = open(path, O_RDWR | O_CREAT | O_EXCL, 0600);
    CHECK(out >= 0 && !pipe(source));
    CHECK(write(source[1], "x", 1) == 1);
    FAILS(splice(source[0], NULL, out, bad_offset, 1, 0), EFAULT);
    FAILS(syscall(SYS_preadv2, source[0], &vec, 1, -1L, -1L, RWF_NOWAIT), EOPNOTSUPP);
    CHECK(!close(source[0]) && !close(source[1]));

    CHECK(!pipe(target) && write(out, "x", 1) == 1 && !lseek(out, 0, SEEK_SET));
    FAILS(splice(out, bad_offset, target[1], NULL, 1, 0), EFAULT);
    FAILS(syscall(SYS_pwritev2, target[1], &vec, 1, -1L, -1L, RWF_NOWAIT), EOPNOTSUPP);
    CHECK(!close(target[0]) && !close(target[1]) && !close(out) && !unlink(path));

    CHECK(!pipe(source) && !pipe(target) && write(source[1], "x", 1) == 1);
    errno = 0;
    CHECK(splice(source[0], NULL, target[1], bad_offset, 1, 0) == -1 &&
          (errno == EFAULT || errno == ESPIPE));
    FAILS(syscall(SYS_preadv2, source[0], &vec, 1, -1L, -1L, RWF_NOWAIT), EOPNOTSUPP);
    CHECK(!close(source[0]) && !close(source[1]) && !close(target[0]) && !close(target[1]));
    CHECK(!munmap(area, 2 * page));
}

static void large_vectors(void)
{
    size_t size = 4ULL * 1024 * 1024 * 1024;
    void *base = mmap(NULL, size, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    CHECK(base != MAP_FAILED);
    int fd = open("/dev/null", O_WRONLY);
    CHECK(fd >= 0);
    struct iovec one = {base, size};
    ssize_t result = writev(fd, &one, 1);
    CHECK(result > 0 && (!native || result == 65536));
    struct iovec two[] = {one, {base, 0}};
    CHECK(writev(fd, two, 2) == result);
    CHECK(!close(fd) && !munmap(base, size));
}

static volatile sig_atomic_t file_signals;

static void file_size_signal(int sig)
{
    CHECK(sig == SIGXFSZ);
    file_signals++;
}

static void file_size_limit(const char *dir)
{
    sig_atomic_t signal_base = file_signals;
    char path[PATH_MAX];
    snprintf(path, sizeof(path), "%s/compat-fsize-%d", dir, getpid());
    int fd = open(path, O_RDWR | O_CREAT | O_EXCL, 0600);
    char buf[16] = {};
    struct rlimit saved, tight;
    struct stat st;
    CHECK(fd >= 0 && write(fd, buf, 4) == 4);
    CHECK(!getrlimit(RLIMIT_FSIZE, &saved));
    tight = saved;
    tight.rlim_cur = 8;
    CHECK(!setrlimit(RLIMIT_FSIZE, &tight));
    struct sigaction act = {.sa_handler = file_size_signal};
    CHECK(!sigemptyset(&act.sa_mask) && !sigaction(SIGXFSZ, &act, NULL));
    sigset_t unblock;
    CHECK(!sigemptyset(&unblock) && !sigaddset(&unblock, SIGXFSZ) &&
          !sigprocmask(SIG_UNBLOCK, &unblock, NULL));

    CHECK(write(fd, buf, sizeof(buf)) == 4);
    CHECK(!fstat(fd, &st) && st.st_size == 8);
    struct iovec vec = {buf, sizeof(buf)};
    CHECK(lseek(fd, 4, SEEK_SET) == 4 && writev(fd, &vec, 1) == 4);
    CHECK(pwrite(fd, buf, sizeof(buf), 4) == 4);
    CHECK(!fstat(fd, &st) && st.st_size == 8);

    CHECK(!ftruncate(fd, 4));
    CHECK(!fcntl(fd, F_SETFL, O_APPEND));
    CHECK(!lseek(fd, 0, SEEK_SET));
    CHECK(write(fd, buf, sizeof(buf)) == 4);
    CHECK(!fstat(fd, &st) && st.st_size == 8 && lseek(fd, 0, SEEK_CUR) == 8);
    FAILS(write(fd, buf, 1), EFBIG);
    CHECK(file_signals == signal_base + 1);
    CHECK(!ftruncate(fd, 4));
    FAILS(ftruncate(fd, 16), EFBIG);
    CHECK(file_signals == signal_base + 2);
    FAILS(truncate(path, 16), EFBIG);
    CHECK(file_signals == signal_base + 3);

    CHECK(!ftruncate(fd, 8) && lseek(fd, 1, SEEK_SET) == 1);
    FAILS(write(fd, buf, 1), EFBIG);
    CHECK(file_signals == signal_base + 4 && lseek(fd, 0, SEEK_CUR) == 1);
    FAILS(writev(fd, &vec, 1), EFBIG);
    CHECK(file_signals == signal_base + 5 && lseek(fd, 0, SEEK_CUR) == 1);
    FAILS(syscall(SYS_write, fd, 1, 1), EFBIG);
    CHECK(file_signals == signal_base + 6 && lseek(fd, 0, SEEK_CUR) == 1);
    struct iovec invalid_vec = {(void *)1, 1};
    FAILS(writev(fd, &invalid_vec, 1), EFBIG);
    CHECK(file_signals == signal_base + 7 && lseek(fd, 0, SEEK_CUR) == 1);
    CHECK(!ftruncate(fd, 4));
    struct iovec partial_vec[] = {{"abcd", 4}, {(void *)1, 4}};
    CHECK(writev(fd, partial_vec, 2) == 4);
    CHECK(!fstat(fd, &st) && st.st_size == 8 && lseek(fd, 0, SEEK_CUR) == 8);
    CHECK(!ftruncate(fd, 4));
    size_t large_size = 32UL << 20;
    char *large = mmap(NULL, large_size, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(large != MAP_FAILED);
    CHECK(write(fd, large, large_size) == 4);
    CHECK(!fstat(fd, &st) && st.st_size == 8 && !munmap(large, large_size) &&
          lseek(fd, 0, SEEK_CUR) == 8);
    CHECK(file_signals == signal_base + 7);
    tight.rlim_cur = 12;
    CHECK(!setrlimit(RLIMIT_FSIZE, &tight) && !ftruncate(fd, 4));
    ssize_t prefix = writev(fd, partial_vec, 2);
    /* Some direct host kernels reject the second segment before writing. */
    CHECK(prefix == 4 || (!guest_proxy && prefix < 0 && errno == EFAULT));
    CHECK(!fstat(fd, &st) && st.st_size == (prefix == 4 ? 8 : 4) &&
          file_signals == signal_base + 7);
    CHECK(!setrlimit(RLIMIT_FSIZE, &saved) && lseek(fd, 1, SEEK_SET) == 1);
    FAILS(syscall(SYS_write, fd, 1, 1), EFAULT);
    CHECK(lseek(fd, 0, SEEK_CUR) == 1);
    if (ftruncate(fd, LLONG_MAX)) {
        CHECK(errno == EFBIG);
    } else {
        FAILS(write(fd, buf, 1), EFBIG);
    }
    CHECK(file_signals == signal_base + 7);
    CHECK(!close(fd) && !unlink(path));
}

#define FILE_APPEND_8 (-1)
#define FILE_TRUNCATE_0 (-2)
#define FILE_APPENDV_8 (-3)

struct file_race {
    pthread_barrier_t *barrier;
    const char *path;
    int operation, result;
};

static void *file_race_worker(void *opaque)
{
    struct file_race *r = opaque;
    int fd = -1;
    if (r->operation == FILE_APPEND_8 || r->operation == FILE_APPENDV_8) {
        fd = open(r->path, O_WRONLY | O_APPEND);
        CHECK(fd >= 0);
    }
    int ready = pthread_barrier_wait(r->barrier);
    CHECK(!ready || ready == PTHREAD_BARRIER_SERIAL_THREAD);
    if (r->operation == 0 || r->operation == FILE_APPEND_8 ||
        r->operation == FILE_APPENDV_8) {
        if (fd < 0) {
            fd = open(r->path, O_WRONLY | O_APPEND);
            CHECK(fd >= 0);
        }
        ssize_t ret;
        if (r->operation == FILE_APPENDV_8) {
            struct iovec vec[] = {{"abc", 3}, {"defgh", 5}};
            ret = writev(fd, vec, 2);
        } else {
            ret = write(fd, r->operation == FILE_APPEND_8 ? "abcdefgh" : "data",
                        r->operation == FILE_APPEND_8 ? 8 : 4);
        }
        r->result = ret < 0 ? -errno : ret;
        CHECK(!close(fd));
    } else {
        int ret = truncate(r->path, r->operation == FILE_TRUNCATE_0 ? 0 : r->operation);
        r->result = ret < 0 ? -errno : ret;
    }
    return NULL;
}

static void run_file_race(const char *path, int first, int second,
                          int *first_result, int *second_result)
{
    pthread_barrier_t barrier;
    CHECK(!pthread_barrier_init(&barrier, NULL, 2));
    struct file_race a = {&barrier, path, first, 0};
    struct file_race b = {&barrier, path, second, 0};
    pthread_t ta, tb;
    CHECK(!pthread_create(&ta, NULL, file_race_worker, &a) &&
          !pthread_create(&tb, NULL, file_race_worker, &b));
    CHECK(!pthread_join(ta, NULL) && !pthread_join(tb, NULL) &&
          !pthread_barrier_destroy(&barrier));
    if (first_result)
        *first_result = a.result;
    if (second_result)
        *second_result = b.result;
}

static void create_sized(const char *path, loff_t size)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    CHECK(fd >= 0 && !ftruncate(fd, size) && !close(fd));
}

static void file_size_concurrent(const char *dir)
{
    char path[PATH_MAX];
    struct rlimit saved, tight;
    CHECK(!getrlimit(RLIMIT_FSIZE, &saved));
    tight = saved;
    tight.rlim_cur = 8;
    for (int i = 0; i < 100; i++) {
        snprintf(path, sizeof(path), "%s/compat-append-race-%d", dir, getpid());
        CHECK(!setrlimit(RLIMIT_FSIZE, &saved));
        create_sized(path, 4);
        CHECK(!setrlimit(RLIMIT_FSIZE, &tight));
        int first, second;
        run_file_race(path, 0, 0, &first, &second);
        struct stat st;
        CHECK(!stat(path, &st) && st.st_size == 8);
        CHECK((first == 4 && second == -EFBIG) ||
              (second == 4 && first == -EFBIG));
        CHECK(!unlink(path));
    }
    for (int i = 0; i < 100; i++) {
        snprintf(path, sizeof(path), "%s/compat-truncate-race-%d", dir, getpid());
        CHECK(!setrlimit(RLIMIT_FSIZE, &saved));
        create_sized(path, 32);
        CHECK(!setrlimit(RLIMIT_FSIZE, &tight));
        run_file_race(path, 16, 4, NULL, NULL);
        struct stat st;
        CHECK(!stat(path, &st) && st.st_size <= 8);
        CHECK(!unlink(path));
    }
    CHECK(!setrlimit(RLIMIT_FSIZE, &saved));
}

static void file_size_cross_race(const char *dir)
{
    char path[PATH_MAX];
    struct rlimit saved, tight;
    CHECK(!getrlimit(RLIMIT_FSIZE, &saved));
    tight = saved;
    tight.rlim_cur = 8;
    CHECK(!setrlimit(RLIMIT_FSIZE, &tight));
    for (int i = 0; i < 1000; i++) {
        snprintf(path, sizeof(path), "%s/compat-cross-race-%d", dir, getpid());
        create_sized(path, 4);
        int written, truncated;
        run_file_race(path, i & 1 ? FILE_APPENDV_8 : FILE_APPEND_8,
                      FILE_TRUNCATE_0, &written, &truncated);
        struct stat st;
        CHECK(!stat(path, &st) && !truncated);
        if (st.st_size == 0) {
            CHECK(written == 4);
        } else {
            char data[8];
            int fd = open(path, O_RDONLY);
            CHECK(fd >= 0);
            ssize_t got = pread(fd, data, sizeof(data), 0);
            if (got != sizeof(data))
                fprintf(stderr, "%s: written=%d size=%lld pread=%zd errno=%d\n",
                        path, written, (long long)st.st_size, got, errno);
            CHECK(got == sizeof(data));
            CHECK(!close(fd) && written == 8 && !memcmp(data, "abcdefgh", 8));
        }
        CHECK(!unlink(path));
    }
    CHECK(!setrlimit(RLIMIT_FSIZE, &saved));
}

#define MIXED_LIMIT_ROUNDS 1500

struct mixed_limit_race {
    pthread_barrier_t prepare, ready, done;
    char path[PATH_MAX];
    int round, stop, result[2];
};

static void mixed_limit_wait(pthread_barrier_t *barrier)
{
    int rc = pthread_barrier_wait(barrier);
    CHECK(!rc || rc == PTHREAD_BARRIER_SERIAL_THREAD);
}

static void mixed_limit_child(struct mixed_limit_race *race, int index,
                              const struct rlimit *saved)
{
    struct rlimit limit = *saved;
    if (!index)
        limit.rlim_cur = 8;
    CHECK(!setrlimit(RLIMIT_FSIZE, &limit));
    CHECK(signal(SIGXFSZ, SIG_IGN) != SIG_ERR);
    for (;;) {
        mixed_limit_wait(&race->prepare);
        if (race->stop)
            _exit(0);
        int fd = -1;
        if (race->round < MIXED_LIMIT_ROUNDS) {
            fd = open(race->path, O_WRONLY | O_APPEND);
            CHECK(fd >= 0);
        }
        mixed_limit_wait(&race->ready);
        ssize_t ret;
        if (race->round < MIXED_LIMIT_ROUNDS)
            ret = write(fd, index ? "UUUU" : "LLLL", 4);
        else
            ret = truncate(race->path, index ? 0 : 16);
        race->result[index] = ret < 0 ? -errno : (int)ret;
        if (fd >= 0)
            CHECK(!close(fd));
        mixed_limit_wait(&race->done);
    }
}

static void file_size_mixed_limits(const char *dir)
{
    struct mixed_limit_race *race = mmap(NULL, sizeof(*race), PROT_READ | PROT_WRITE,
                                         MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(race != MAP_FAILED);
    pthread_barrierattr_t attr;
    CHECK(!pthread_barrierattr_init(&attr) &&
          !pthread_barrierattr_setpshared(&attr, PTHREAD_PROCESS_SHARED));
    CHECK(!pthread_barrier_init(&race->prepare, &attr, 3) &&
          !pthread_barrier_init(&race->ready, &attr, 3) &&
          !pthread_barrier_init(&race->done, &attr, 3));
    CHECK(!pthread_barrierattr_destroy(&attr));
    struct rlimit saved;
    CHECK(!getrlimit(RLIMIT_FSIZE, &saved));
    pid_t children[2];
    for (int i = 0; i < 2; i++) {
        children[i] = fork();
        CHECK(children[i] >= 0);
        if (!children[i])
            mixed_limit_child(race, i, &saved);
    }
    for (int round = 0; round < 2 * MIXED_LIMIT_ROUNDS; round++) {
        race->round = round;
        snprintf(race->path, sizeof(race->path), "%s/compat-mixed-limit-%d", dir, getpid());
        create_sized(race->path, round < MIXED_LIMIT_ROUNDS ? 4 : 32);
        mixed_limit_wait(&race->prepare);
        mixed_limit_wait(&race->ready);
        mixed_limit_wait(&race->done);
        struct stat st;
        CHECK(!stat(race->path, &st));
        if (round < MIXED_LIMIT_ROUNDS) {
            char data[12];
            int fd = open(race->path, O_RDONLY);
            CHECK(fd >= 0 && pread(fd, data, sizeof(data), 0) == st.st_size);
            CHECK(!close(fd) && race->result[1] == 4);
            CHECK(race->result[0] == 4 || race->result[0] == -EFBIG);
            if (race->result[0] == 4) {
                CHECK(st.st_size == 8 || st.st_size == 12);
                CHECK(!memcmp(data + 4, "LLLL", 4));
                if (st.st_size == 12)
                    CHECK(!memcmp(data + 8, "UUUU", 4));
            } else {
                CHECK(st.st_size == 8);
            }
        } else {
            CHECK(race->result[1] == 0 &&
                  (race->result[0] == 0 || race->result[0] == -EFBIG));
            CHECK(st.st_size == 0);
        }
        CHECK(!unlink(race->path));
    }
    race->stop = 1;
    mixed_limit_wait(&race->prepare);
    for (int i = 0; i < 2; i++) {
        int status;
        CHECK(waitpid(children[i], &status, 0) == children[i] &&
              WIFEXITED(status) && !WEXITSTATUS(status));
    }
    CHECK(!pthread_barrier_destroy(&race->prepare) &&
          !pthread_barrier_destroy(&race->ready) &&
          !pthread_barrier_destroy(&race->done) && !munmap(race, sizeof(*race)));
}

struct signal_pending {
    const char *path;
    int pending, result;
};

static void *signal_pending_worker(void *opaque)
{
    struct signal_pending *s = opaque;
    sigset_t blocked, pending;
    CHECK(!sigemptyset(&blocked) && !sigaddset(&blocked, SIGXFSZ) &&
          !pthread_sigmask(SIG_BLOCK, &blocked, NULL));
    int fd = open(s->path, O_WRONLY | O_APPEND);
    CHECK(fd >= 0);
    s->result = write(fd, "x", 1);
    if (s->result < 0)
        s->result = -errno;
    CHECK(!sigpending(&pending));
    s->pending = sigismember(&pending, SIGXFSZ);
    CHECK(!close(fd));
    return NULL;
}

static void file_size_thread(const char *dir)
{
    char path[PATH_MAX];
    struct rlimit saved, tight;
    CHECK(!getrlimit(RLIMIT_FSIZE, &saved));
    tight = saved;
    tight.rlim_cur = 8;
    snprintf(path, sizeof(path), "%s/compat-signal-thread-%d", dir, getpid());
    create_sized(path, 8);
    CHECK(!setrlimit(RLIMIT_FSIZE, &tight));
    sig_atomic_t before = file_signals;
    struct signal_pending s = {.path = path};
    pthread_t thread;
    CHECK(!pthread_create(&thread, NULL, signal_pending_worker, &s) &&
          !pthread_join(thread, NULL));
    CHECK(s.result == -EFBIG && s.pending == 1 && file_signals == before);
    CHECK(!setrlimit(RLIMIT_FSIZE, &saved) && !unlink(path));
}

static void resource_limits(void)
{
    struct rlimit saved, value, old;
    CHECK(!getrlimit(RLIMIT_NOFILE, &saved) && saved.rlim_cur > 64);

    value = saved;
    value.rlim_cur = 64;
    CHECK(!setrlimit(RLIMIT_NOFILE, &value));
    CHECK(!getrlimit(RLIMIT_NOFILE, &value) && value.rlim_cur == 64);
    CHECK(!syscall(SYS_getrlimit, RLIMIT_NOFILE, &value) && value.rlim_cur == 64);
    FAILS(syscall(SYS_getrlimit, RLIMIT_NOFILE, NULL), EFAULT);
    FAILS(syscall(SYS_setrlimit, RLIMIT_NOFILE, NULL), EFAULT);

    value.rlim_cur = 65;
    CHECK(!syscall(SYS_prlimit64, getpid(), RLIMIT_NOFILE, &value, &old));
    CHECK(old.rlim_cur == 64);
    CHECK(!syscall(SYS_prlimit64, 0, RLIMIT_NOFILE, NULL, &old) &&
          old.rlim_cur == 65);
    CHECK(!syscall(SYS_prlimit64, 0, RLIMIT_NOFILE, &value, NULL));
    CHECK(!getrlimit(RLIMIT_NOFILE, &old) && old.rlim_cur == 65);

    if (native) {
        CHECK(!syscall(SYS_prlimit64, 0, RLIMIT_AS, NULL, &old));
        FAILS(syscall(SYS_prlimit64, 0, RLIMIT_AS, &old, NULL), EOPNOTSUPP);
    }
    CHECK(!setrlimit(RLIMIT_NOFILE, &saved));
}

static void accept_limits(void)
{
    int listener = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0);
    CHECK(listener >= 0);
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    int name_len = snprintf(addr.sun_path, sizeof(addr.sun_path),
                            "compat-accept-%d", getpid()) + 1;
    CHECK(!bind(listener, (void *)&addr, offsetof(struct sockaddr_un, sun_path) + name_len));
    CHECK(!listen(listener, 1));

    struct rlimit saved, tight;
    CHECK(!getrlimit(RLIMIT_NOFILE, &saved));
    tight = saved;
    tight.rlim_cur = listener + 1;
    CHECK(!setrlimit(RLIMIT_NOFILE, &tight));
    FAILS(accept(listener, NULL, NULL), EMFILE);
    CHECK(!setrlimit(RLIMIT_NOFILE, &saved));

    int client = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(client >= 0 && !connect(client, (void *)&addr,
                                  offsetof(struct sockaddr_un, sun_path) + name_len));
    tight.rlim_cur = (client > listener ? client : listener) + 1;
    CHECK(!setrlimit(RLIMIT_NOFILE, &tight));
    FAILS(accept(listener, NULL, NULL), EMFILE);
    CHECK(!setrlimit(RLIMIT_NOFILE, &saved));
    int accepted = accept(listener, NULL, NULL);
    CHECK(accepted >= 0);
    CHECK(!close(accepted) && !close(client) && !close(listener));
}

static void ioctl_and_splice(void)
{
    int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    int count = 0;
    CHECK(fd >= 0);
    FAILS(ioctl(fd, FIONREAD, &count), ENOTTY);
    CHECK(!close(fd));

    int p[2];
    CHECK(!pipe(p));
    fd = open("/proc/self/oom_score_adj", O_RDONLY);
    CHECK(fd >= 0);
    FAILS(splice(fd, NULL, p[1], NULL, 1, 0), EINVAL);
    CHECK(!close(fd) && !close(p[0]) && !close(p[1]));
}

static void empty_path(void)
{
    int fd = open(".", O_RDONLY | O_DIRECTORY);
    struct stat st;
    CHECK(fd >= 0);
    errno = 0;
    int null_ret = syscall(SYS_newfstatat, fd, NULL, &st, AT_EMPTY_PATH | 0x40000000);
    int null_errno = errno;
    errno = 0;
    int empty_ret = syscall(SYS_newfstatat, fd, "", &st, AT_EMPTY_PATH | 0x40000000);
    int empty_errno = errno;
    CHECK(null_ret == empty_ret && null_errno == empty_errno);
    CHECK(!close(fd));
    if (geteuid())
        return;

    char source[64], target[64];
    snprintf(source, sizeof(source), "/tmp/compat-empty-source-%d", getpid());
    snprintf(target, sizeof(target), "/tmp/compat-empty-link-%d", getpid());
    fd = open(source, O_RDONLY | O_CREAT | O_EXCL, 0600);
    CHECK(fd >= 0);
    CHECK(!linkat(fd, "", AT_FDCWD, target, AT_EMPTY_PATH));
    CHECK(!close(fd) && !unlink(target) && !unlink(source));
}

static void uname_snapshot(void)
{
    struct utsname name;
    CHECK(!uname(&name));
    CHECK(!strcmp(name.sysname, "Linux") && name.release[0] && name.machine[0]);
}

static void *pty_reader(void *arg)
{
    int fd = *(int *)arg;
    for (int i = 0; i < 10000; i++) {
        int count;
        (void)ioctl(fd, FIONREAD, &count);
    }
    return NULL;
}

static void pty_hangup(void)
{
    int master = posix_openpt(O_RDWR | O_NOCTTY | O_NONBLOCK);
    CHECK(master >= 0 && !grantpt(master) && !unlockpt(master));
    char *path = ptsname(master);
    CHECK(path != NULL);
    int slave = open(path, O_RDWR | O_NOCTTY | O_NONBLOCK);
    CHECK(slave >= 0);
    pthread_t thread;
    CHECK(!pthread_create(&thread, NULL, pty_reader, &slave));
    CHECK(!close(master));
    CHECK(!pthread_join(thread, NULL) && !close(slave));
}

static void seccomp_cross(const char *path)
{
    struct sock_filter code[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog = {.len = 2, .filter = code};
    CHECK(!prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0));
    CHECK(!prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog, 0, 0));
    char *args[] = {(char *)path, "native-child", NULL};
    FAILS(execve(path, args, NULL), EOPNOTSUPP);
}

/* Exercise the same inode through different hard links and different CPUs'
 * file ABIs. The two pipes order each observation without sleeps.
 */
static void mixed_files(bool writer)
{
    struct flock lock = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
    char c;
    int a = open("/tmp/emu-ready", writer ? O_RDONLY : O_WRONLY);
    int b = open("/tmp/native-ready", writer ? O_WRONLY : O_RDONLY);
    CHECK(a >= 0 && b >= 0);
    if (writer)
        CHECK(read(a, &c, 1) == 1 && c == 'A');
    int fd = open(writer ? "/rw/alias" : "/rw/data", O_RDWR);
    CHECK(fd >= 0);
    if (writer) {
        int sock = socket(AF_INET, SOCK_DGRAM, 0), enable = 1;
        CHECK(sock >= 0);
        FAILS(fcntl(sock, F_SETOWN, INT_MAX - 1), ESRCH);
        CHECK(!fcntl(sock, F_SETOWN, getpid()));
        CHECK(!ioctl(sock, FIOASYNC, &enable));
        enable = 0;
        CHECK(!ioctl(sock, FIOASYNC, &enable) && !close(sock));
        FAILS(flock(fd, LOCK_EX | LOCK_NB), EWOULDBLOCK);
        CHECK(fcntl(fd, F_SETLK, &lock) == -1 && (errno == EAGAIN || errno == EACCES));
        volatile char *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        CHECK(m != MAP_FAILED && m[0] == 'A');
        m[0] = 'B';
        CHECK(write(b, "B", 1) == 1 && read(a, &c, 1) == 1 && c == 'C');
        CHECK(m[0] == 'C' && !munmap((void *)m, 4096));
        CHECK(!flock(fd, LOCK_EX | LOCK_NB) && !fcntl(fd, F_SETLK, &lock));
        CHECK(write(b, "D", 1) == 1 && read(a, &c, 1) == 1 && c == 'E');
    } else {
        CHECK(!flock(fd, LOCK_EX | LOCK_NB) && !fcntl(fd, F_SETLK, &lock));
        char *old = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
        CHECK(old != MAP_FAILED && old[0] == 'A');
        old[0] = 'X';
        CHECK(write(a, "A", 1) == 1 && read(b, &c, 1) == 1 && c == 'B');
        CHECK(pread(fd, &c, 1, 0) == 1 && c == 'B');
        char *fresh = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
        CHECK(fresh != MAP_FAILED && fresh[0] == 'B' && old[0] == 'X');
        CHECK(!munmap(old, 4096) && !munmap(fresh, 4096));
        CHECK(!rename("/rw/data", "/rw/moved") && !unlink("/rw/alias"));
        CHECK(pwrite(fd, "C", 1, 0) == 1);
        lock.l_type = F_UNLCK;
        CHECK(!fcntl(fd, F_SETLK, &lock) && !flock(fd, LOCK_UN));
        CHECK(write(a, "C", 1) == 1 && read(b, &c, 1) == 1 && c == 'D');
        FAILS(flock(fd, LOCK_EX | LOCK_NB), EWOULDBLOCK);
        lock.l_type = F_WRLCK;
        CHECK(fcntl(fd, F_SETLK, &lock) == -1 && (errno == EAGAIN || errno == EACCES));
        CHECK(write(a, "E", 1) == 1);
    }
    CHECK(!close(fd) && !close(a) && !close(b));
}

int main(int argc, char **argv)
{
    if (argc == 2 && (!strcmp(argv[1], "reader") || !strcmp(argv[1], "writer"))) {
        mixed_files(!strcmp(argv[1], "writer"));
        return 0;
    }
    if (argc == 2 && !strcmp(argv[1], "native-child")) {
        int fd = open("/tmp/compat-seccomp-unexpected", O_WRONLY | O_CREAT, 0600);
        CHECK(fd >= 0 && write(fd, "unexpected", 10) == 10);
        CHECK(!close(fd));
        return 0;
    }

    const char *cross = NULL;
    int arg = 1;
    if (arg < argc && !strcmp(argv[arg], "--native")) {
        native = 1;
        arg++;
    }
    if (arg + 1 < argc && !strcmp(argv[arg], "--cross")) {
        cross = argv[arg + 1];
        arg += 2;
    }
    CHECK(arg == argc);
    guest_proxy = native || cross;
    program_argc = argc;
    program_argv = argv;
    proc_zero_reads();
    proc_vectors();
    proc_legacy();
    proc_cmdline("/proc/self/cmdline");
    proc_cmdline("/proc/thread-self/cmdline");
    proc_traditional();
    proc_rwf();
    proc_fault_semantics();
    fault_iter_semantics();
    message_fault_semantics();
    directory_and_splice_semantics();
    fionread_file("/tmp");
    if (guest_proxy)
        fionread_file("/rw");
    large_vectors();
    file_size_limit("/tmp");
    file_size_concurrent("/tmp");
    file_size_cross_race("/tmp");
    file_size_mixed_limits("/tmp");
    file_size_thread("/tmp");
    if (native || cross) {
        file_size_limit("/rw");
        file_size_concurrent("/rw");
        file_size_cross_race("/rw");
        file_size_mixed_limits("/rw");
        file_size_thread("/rw");
    }
    resource_limits();
    accept_limits();
    ioctl_and_splice();
    empty_path();
    uname_snapshot();
    pty_hangup();
    if (cross)
        seccomp_cross(cross);
    CHECK(puts("PASS-COMPAT") >= 0);
    return 0;
}
