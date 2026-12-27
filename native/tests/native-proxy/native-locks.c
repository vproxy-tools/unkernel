/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Linux record locks must be shared by separate opens and hard links. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    dprintf(2, "%d: %s (errno %d)\n", __LINE__, #expr, errno); \
    _exit(1); \
} } while (0)

int main(void)
{
    static unsigned char data[1048576], copy[sizeof(data)];
    int status;
    struct flock fl = { .l_type = F_WRLCK, .l_whence = SEEK_SET };
    CHECK(!mkdir("./db/", 0700));
    int fd = open("db/test", O_CREAT | O_EXCL | O_RDWR, 0600);
    CHECK(fd >= 0);
    for (size_t i = 0; i < sizeof(data); ++i)
        data[i] = (i >> 16) + i % 239;
    CHECK(pwrite(fd, data, sizeof(data), 12) == sizeof(data));
    CHECK(pread(fd, copy, sizeof(copy), 12) == sizeof(copy));
    CHECK(!memcmp(copy, data, sizeof(data)));
    CHECK(!fallocate(fd, 0, 0, 2 * sizeof(data)));
    CHECK(lseek(fd, 0, SEEK_END) == 2 * sizeof(data));
    CHECK(!fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, 0, 4096));
    CHECK(lseek(fd, 0, SEEK_END) == 2 * sizeof(data));
    CHECK(pread(fd, copy, 4096, 0) == 4096);
    for (size_t i = 0; i < 4096; ++i)
        CHECK(!copy[i]);
    int dir = open("db", O_PATH | O_NOFOLLOW);
    CHECK(dir >= 0);
    int src = openat(dir, "test", O_RDONLY);
    CHECK(src >= 0);
    unsigned char *shared = mmap(NULL, 4096, PROT_READ, MAP_SHARED, src, 0);
    CHECK(shared != MAP_FAILED);
    CHECK(pwrite(fd, "K", 1, 0) == 1 && shared[0] == 'K');
    CHECK(mprotect(shared, 4096, PROT_READ | PROT_WRITE) < 0 && errno == EACCES);
    CHECK(!munmap(shared, 4096));
    CHECK(mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, src, 0) == MAP_FAILED);
    shared = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    CHECK(shared != MAP_FAILED);
    shared[1] = 'W';
    CHECK(pread(src, copy, 2, 0) == 2 && copy[1] == 'W');
    CHECK(!munmap(shared, 4096));
    int pipefd[2];
    CHECK(!pipe(pipefd));
    CHECK(sendfile(pipefd[1], src, NULL, 1) == 1);
    CHECK(read(pipefd[0], copy, 1) == 1 && copy[0] == 'K');
    CHECK(!close(pipefd[0]) && !close(pipefd[1]));
    CHECK(!close(src) && !close(dir));
    CHECK(!link("db/test", "db/alias"));
    CHECK(!flock(fd, LOCK_EX | LOCK_NB));
    CHECK(!fcntl(fd, F_SETLK, &fl));
    pid_t owner = getpid();
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        int other = open("db/alias", O_RDWR);
        CHECK(other >= 0);
        CHECK(flock(other, LOCK_EX | LOCK_NB) < 0 && errno == EWOULDBLOCK);
        CHECK(!fcntl(other, F_GETLK, &fl));
        CHECK(fl.l_type == F_WRLCK && fl.l_pid == owner);
        CHECK(fcntl(other, F_SETLK, &fl) < 0 && (errno == EACCES || errno == EAGAIN));
        _exit(0);
    }
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
    CHECK(!flock(fd, LOCK_UN));
    fl.l_type = F_UNLCK;
    CHECK(!fcntl(fd, F_SETLK, &fl));
    CHECK(!close(fd));
    CHECK(!unlink("db/alias") && !unlink("db/test") && !rmdir("db"));
    puts("PASS native record locks and 1 MiB positional I/O");
    return 0;
}
