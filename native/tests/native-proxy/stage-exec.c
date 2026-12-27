/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    if (argc < 2)
        return 2;
    if (!strcmp(argv[1], "ok")) {
        puts("STAGED");
        return 0;
    }
    if (!strcmp(argv[1], "memfd")) {
        int src = open("/rx/stage", O_RDONLY | O_CLOEXEC);
        int fd = memfd_create("stage", MFD_CLOEXEC);
        char buf[16384];
        ssize_t n;

        if (src < 0 || fd < 0)
            return 3;
        while ((n = read(src, buf, sizeof(buf))) > 0)
            if (write(fd, buf, n) != n)
                return 4;
        if (n < 0)
            return 5;
        execveat(fd, "", (char *[]){"stage", "ok", NULL}, environ, AT_EMPTY_PATH);
    } else if (!strcmp(argv[1], "emu")) {
        execl("/ram/emu", "busybox", "echo", "EMU", NULL);
    } else {
        execl(argv[1], "stage", "ok", NULL);
        if (argc == 3 && !strcmp(argv[2], "deny"))
            return errno == EACCES ? 0 : 6;
    }
    perror("exec");
    return 7;
}
