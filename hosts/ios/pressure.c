/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

enum { page = 4096, pages = 128 * 256 };

static void pattern(volatile uint64_t *p, unsigned index, int check)
{
    uint64_t seed = index + 1;
    for (unsigned i = 0; i < page / sizeof(*p); i++) {
        seed = seed * 6364136223846793005ULL + 1;
        if (p[i] != (check ? seed : 0)) {
            puts("FAIL live data or zero fill");
            exit(1);
        }
        if (!check)
            p[i] = seed;
    }
}

int main(int argc, char **argv)
{
    int clustered = argc > 1 && !strcmp(argv[1], "cluster");
    int rounds = argc > 2 ? atoi(argv[2]) : 3;
    setbuf(stdout, NULL);
    for (int r = 0; r < rounds; r++) {
        void *a = mmap(NULL, page * pages, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
        if (a == MAP_FAILED)
            return 1;
        for (int i = 0; i < pages; ++i)
            pattern(a + i * page, r * pages + i, 0);
        puts("@RAM full");
        if (clustered) {
            if (munmap(a + page * pages / 4, page * pages * 3 / 4))
                return 1;
        } else {
            for (int i = 0; i < pages; i += 4)
                if (munmap(a + (i + 1) * page, 3 * page))
                    return 1;
        }
        sleep(3);
        puts("@RAM retained");
        for (int i = 0; i < pages / 4; i++) {
            int index = clustered ? i : 4 * i;
            pattern(a + index * page, r * pages + index, 1);
        }
        if (munmap(a, page * pages))
            return 1;
        puts("@RAM released");
        sleep(3);
        puts("@RAM after");
    }
    puts("MEMORY_OK");
    return 0;
}
