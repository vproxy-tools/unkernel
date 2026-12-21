/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once

enum { BENCH_FILE_BYTES = 64 * 1024 };

static int bench_file(void) { return is_mode("bench-read") || is_mode("bench-write"); }
static int bench_net(void) { return is_mode("bench-udp") || is_mode("bench-tcp"); }
static int benchmark(void) { return bench_file() || bench_net(); }

static struct {
    uk_atomic_i32_t calls;
    int yields, wakes, peak;
    uint64_t cpu;
} perf;

static uint64_t process_ns(void)
{
#ifdef _WIN32
    FILETIME start, end, kernel, user;
    CHECK(GetProcessTimes(GetCurrentProcess(), &start, &end, &kernel, &user));
    return 100 * ((((uint64_t)kernel.dwHighDateTime + user.dwHighDateTime) << 32) +
                  kernel.dwLowDateTime + user.dwLowDateTime);
#else
    struct timespec t;
    CHECK(!clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t));
    return (uint64_t)t.tv_sec * 1000000000 + t.tv_nsec;
#endif
}

/* Each dispatched HOST_SOCKET or HOST_FILE yield calls one slot. Count
 * retries, readiness updates and ring kicks as well as data transfers. */
#define PERF_SLOT(group, field) \
    static int64_t perf_##group##_##field(void *ctx, uk_syscall_req_t *req) \
    { \
        uk_a_inc_i32(&perf.calls); \
        return test.host.group->field(ctx, req); \
    }
PERF_SLOT(socket, send)
PERF_SLOT(socket, recv)
PERF_SLOT(socket, arm)
PERF_SLOT(socket, ring)
PERF_SLOT(file, read)
PERF_SLOT(file, write)
PERF_SLOT(file, ring)
#undef PERF_SLOT

static void perf_setup(uk_socket_syscalls_t *net, uk_file_syscalls_t *file)
{
    memset(&perf, 0, sizeof(perf));
    net->send = perf_socket_send;
    net->recv = perf_socket_recv;
    net->arm = perf_socket_arm;
    net->ring = perf_socket_ring;
    file->read = perf_file_read;
    file->write = perf_file_write;
    file->ring = perf_file_ring;
    if (bench_file()) {
        fixture_create();
        fixture_path(fixture.payload, fixture.dir, "perf.bin");
#ifdef _WIN32
        FILE *f = NULL;
        CHECK(!fopen_s(&f, fixture.payload, "wbx"));
#else
        FILE *f = fopen(fixture.payload, "wbx");
#endif
        CHECK(f);
        memset(copied, 0x5a, BENCH_FILE_BYTES);
        for (unsigned i = 0; i < 256; ++i)
            CHECK(fwrite(copied, BENCH_FILE_BYTES, 1, f) == 1);
        CHECK(!fclose(f));
    }
}

static int perf_barrier(void)
{
    if (!strstr(test.log, test.ack ? "kwfile perf-end" : "kwfile perf-start"))
        return 0;
    int calls = uk_a_load_i32(&perf.calls), notices = uk_a_load_i32(&test.notices);
    uint64_t cpu = process_ns();
    if (!test.ack) {
        perf.yields = calls;
        perf.wakes = notices;
        perf.cpu = cpu;
    } else {
        perf.yields = calls - perf.yields;
        perf.wakes = notices - perf.wakes;
        perf.cpu = cpu - perf.cpu;
        test.progress = 1;
    }
    ++test.ack;
    test.reply = "ok\n";
    return 0;
}

static void perf_report(unsigned cpus)
{
    CHECK(test.progress && test.ack == 2 && perf.peak > 0);
    const char *line = strstr(test.log, "PERF samples=");
    unsigned samples, bytes;
    unsigned long long ns, p50, p95;
#ifdef _WIN32
#define PERF_SCAN sscanf_s
#else
#define PERF_SCAN sscanf
#endif
    CHECK(line && PERF_SCAN(line, "PERF samples=%u bytes=%u ns=%llu p50=%llu p95=%llu",
                            &samples, &bytes, &ns, &p50, &p95) == 5);
#undef PERF_SCAN
    CHECK(samples == (bench_file() ? 1024U : 4096U));
    CHECK(bytes == (bench_file() ? BENCH_FILE_BYTES : is_mode("bench-tcp") ? 4096U : 1024U));
    CHECK(ns >= p95 && p95 >= p50 && p50 && perf.cpu && perf.wakes >= 0);
    /* One send and one receive per network sample. Count useful bytes once. */
    int ios = (int)samples * (bench_file() ? 1 : 2);
    CHECK(perf.yields >= ios);
    printf("BENCH cpus=%u mode=%s samples=%u bytes=%u ns=%llu p50=%llu p95=%llu "
           "cpu_ns=%llu ios=%d yields=%d wakes=%d peak=%d\n",
           cpus, test.mode, samples, bytes, ns, p50, p95, (unsigned long long)perf.cpu,
           ios, perf.yields, perf.wakes, perf.peak);
    if (bench_file()) {
        CHECK(!remove(fixture.payload));
        fixture_remove();
    }
}
