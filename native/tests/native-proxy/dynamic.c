/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef __aarch64__
#define ABI "aarch64-linux-gnu"
#else
#define ABI "x86_64-linux-gnu"
#endif
#define LIBDIR "/lib/" ABI "/"
#define LIBM LIBDIR "libm.so.6"
#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "dynamic.c:%d: %s (errno %d)\n", __LINE__, #expr, errno); _Exit(90); \
} } while (0)

static int phase;

__attribute__((constructor)) static void start(void)
{
    /* A rejected PT_INTERP must fail before even this unbuffered write. */
    CHECK(write(1, "ctor\n", 5) == 5);
    phase = 1;
}

static void on_return(void)
{
    CHECK(phase == 2);
    phase = 3;
    CHECK(puts("atexit") >= 0);
}

__attribute__((destructor)) static void end(void)
{
    CHECK(phase == 3 && puts("dtor") >= 0);
}

static void load_math(void)
{
    void *handle = dlopen("libm.so.6", RTLD_NOW | RTLD_LOCAL);
    CHECK(handle);
    double (*cosine)(double) = dlsym(handle, "cos");
    CHECK(cosine && cosine(0.0) == 1.0);
    CHECK(!dlclose(handle));
    dlerror();
    CHECK(!dlopen(LIBDIR "libunkernel_missing.so.999", RTLD_NOW));
    CHECK(dlerror());
}

static int denied(void)
{
    return errno == EACCES || errno == EPERM || errno == ENOSYS || errno == EOPNOTSUPP;
}

static void check_policy(void)
{
    /* A relative library name resolves in the Guest cwd. A noncanonical
     * path must never resolve to the Host's installed copy of libm. */
    char marker[5];
    int fd = open("libm.so.6", O_RDONLY | O_CLOEXEC);
    CHECK(fd >= 0 && read(fd, marker, 5) == 5 && !memcmp(marker, "guest", 5));
    CHECK(!close(fd));
    /* Host files outside the runtime library allowlist must never be exposed
     * to Guest processes (Guest has its own built-in /proc/unkernel relay). */
    CHECK(open("/sys/module/unkernel/parameters/sessions", O_RDONLY | O_CLOEXEC) < 0 &&
          errno == ENOENT);
    CHECK(open(LIBDIR "../" ABI "/libm.so.6", O_RDONLY | O_CLOEXEC) < 0 && errno == ENOENT);
    CHECK(open(LIBM, O_WRONLY | O_CLOEXEC) < 0 && denied());
    CHECK(open(LIBM, O_RDWR | O_CLOEXEC) < 0 && denied());
}

static int open_math(void)
{
    int fd = open(LIBM, O_RDONLY | O_CLOEXEC);
    CHECK(fd >= 3);
    return fd;
}

static void consume(int fd)
{
    struct stat st;
    char bytes[4];
    CHECK(!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size >= 4096);
    CHECK(pread(fd, bytes, 4, 0) == 4 && !memcmp(bytes, "\177ELF", 4));
    CHECK(read(fd, bytes, 4) == 4 && !memcmp(bytes, "\177ELF", 4));
    CHECK(mmap(NULL, 4096, PROT_WRITE, MAP_SHARED, fd, 0) == MAP_FAILED && denied());
    void *m = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
    CHECK(m != MAP_FAILED && !close(fd));
    /* Closing retires the descriptor. An existing mapping remains valid. */
    CHECK(!memcmp(m, "\177ELF", 4) && !munmap(m, 4096));
    CHECK(read(fd, bytes, 1) == -1 && errno == EBADF);
    CHECK(mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0) == MAP_FAILED);
    CHECK(errno == EBADF || denied());
    CHECK(close(fd) == -1 && errno == EBADF);
}

enum { WORKERS = 3, ROUNDS = 6 };
static pthread_barrier_t barrier;
static int files[WORKERS];

static void sync_workers(void)
{
    int rc = pthread_barrier_wait(&barrier);
    CHECK(!rc || rc == PTHREAD_BARRIER_SERIAL_THREAD);
}

static void *worker(void *arg)
{
    int *slot = arg;
    int next = (slot - files + 1) % WORKERS;
    for (int i = 0; i < ROUNDS; i++) {
        /* Use the main thread's opens first, then concurrently open new
         * handles. Each worker reads, maps and closes another's handle. */
        if (i)
            *slot = open_math();
        sync_workers();
        consume(files[next]);
        sync_workers();
    }
    return slot;
}

static void concurrent(void)
{
    pthread_t threads[WORKERS];
    CHECK(!pthread_barrier_init(&barrier, NULL, WORKERS));
    for (int i = 0; i < WORKERS; ++i)
        files[i] = open_math();
    for (int i = 0; i < WORKERS; ++i)
        CHECK(!pthread_create(&threads[i], NULL, worker, &files[i]));
    for (int i = 0; i < WORKERS; ++i) {
        void *value;
        CHECK(!pthread_join(threads[i], &value) && value == &files[i]);
    }
    CHECK(!pthread_barrier_destroy(&barrier));
}

int main(int argc, char **argv)
{
    CHECK(argc == 2 && phase == 1 && !atexit(on_return));
    phase = 2;
    if (!strcmp(argv[1], "policy")) {
        check_policy();
        CHECK(puts("denied") >= 0);
        return 62;
    }
    CHECK(!strcmp(argv[1], "load"));
    char input[32];
    CHECK(fgets(input, sizeof(input), stdin) && !strcmp(input, "dynamic input\n"));
    CHECK(printf("echo: %s", input) > 0 && !fflush(stdout));
    load_math();
    concurrent();
    load_math();
    /* Leave one registered fd for the final thread's exit cleanup. */
    open_math();
    CHECK(fputs("libm\n", stderr) >= 0);
    return 61;
}
