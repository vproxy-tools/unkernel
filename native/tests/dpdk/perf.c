// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

#define _GNU_SOURCE
#include <stdlib.h>
#include <sys/time.h>
#include "kwxdp.h"

static uint64_t now_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
}

static unsigned histogram[1000001];

static unsigned percentile(unsigned count, unsigned percent)
{
    uint64_t total = 0;
    for (unsigned i = 0; i < COUNT(histogram); i++) {
        total += histogram[i];
        if (100 * total >= (uint64_t)count * percent)
            return i;
    }
    return COUNT(histogram);
}

static void record(uint64_t us)
{
    ++histogram[us < COUNT(histogram) ? us : COUNT(histogram) - 1];
}

static int mark(const char *path)
{
    int fd = open(path, O_CREAT | O_WRONLY, 0600);
    CHECK(fd >= 0);
    return close(fd);
}

static int management(unsigned port)
{
    struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(port) };
    CHECK(inet_pton(AF_INET, "10.0.2.2", &addr.sin_addr) == 1);
    static const char request[] = "GET / HTTP/1.0\r\nHost: localhost\r\n\r\n";
    const struct timeval timeout = { .tv_sec = 3 };
    unsigned n = 0;
    while (access("/tmp/go", F_OK))
        usleep(10000);
    while (access("/tmp/done", F_OK)) {
        uint64_t start = now_us();
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        CHECK(fd >= 0);
        /* Give each short connection its own tuple for the entire run,
         * including the NAT peer's TIME_WAIT interval. */
        struct sockaddr_in src = { .sin_family = AF_INET, .sin_port = htons(12000 + n) };
        CHECK(n < 20000 && !bind(fd, (void *)&src, sizeof(src)));
        CHECK(!setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)));
        CHECK(!setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)));
        if (connect(fd, (void *)&addr, sizeof(addr))) {
            fprintf(stderr, "FAIL management request=%u port=%u errno=%d\n",
                    n, ntohs(src.sin_port), errno);
            return 1;
        }
        CHECK(send(fd, request, sizeof(request) - 1, 0) == sizeof(request) - 1);
        char buf[512] = {0};
        size_t used = 0;
        while (!strstr(buf, "\r\n\r\ncontrol-ok")) {
            ssize_t bytes = recv(fd, buf + used, sizeof(buf) - used - 1, 0);
            CHECK(bytes > 0);
            used += bytes;
        }
        CHECK(strstr(buf, "200 OK"));
        close(fd);
        record(now_us() - start);
        ++n;
        usleep(250000);
    }
    CHECK(n);
    printf("CONTROL count=%u p50=%u p99=%u\n", n, percentile(n, 50), percentile(n, 99));
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 2)
        return management(atoi(argv[1]));
    CHECK(argc == 5);
    unsigned queues = atoi(argv[1]), len = atoi(argv[2]), batch = atoi(argv[3]);
    unsigned seconds = atoi(argv[4]);
    CHECK(queues && queues <= 2 && batch && batch <= 32 && len >= 60 && len <= 1514);
    unsigned char packet[1514] = {2,0x55,0x4b,0,0,1, 2,0x55,0x4b,0,0,1, 0x88,0xb6};
    unsigned char actual[1514];
    for (unsigned i = 20; i < len; i++)
        packet[i] = (i * 137) ^ 0x5a;
    index0 = if_nametoindex("dpdk0");
    control = socket(AF_PACKET, SOCK_RAW, 0);
    rx = listener(index0);
    int one = 1;
    struct timeval timeout = { .tv_sec = 1 };
    CHECK(index0 && control >= 0 && rx >= 0);
    CHECK(!setsockopt(rx, SOL_PACKET, PACKET_IGNORE_OUTGOING, &one, sizeof(one)));
    CHECK(!setsockopt(rx, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)));
    unsigned seq[2] = {0}, received[2] = {0};
    uint64_t stamp[2][32];
    for (unsigned pass = 0; pass < 2; ++pass) {
        if (pass) {
            CHECK(!mark("/m/start") && !mark("/tmp/go"));
            memset(histogram, 0, sizeof(histogram));
        }
        uint64_t start = now_us(), deadline = start + (pass ? seconds : 2) * 1000000ULL;
        unsigned n = 0;
        do {
            for (unsigned q = 0; q < queues; q++) {
                CHECK(!setsockopt(control, SOL_SOCKET, SO_PRIORITY, &q, sizeof(q)));
                packet[14] = q;
                for (unsigned i = 0; i < batch; ++i) {
                    memcpy(packet + 16, &seq[q], 4);
                    stamp[q][seq[q]++ % 32] = now_us();
                    CHECK(!transmit(index0, packet, len));
                }
            }
            for (unsigned i = 0; i < queues * batch; ++i) {
                CHECK(recv(rx, actual, sizeof(actual), 0) == len);
                unsigned q = actual[14];
                CHECK(q < queues);
                packet[14] = q;
                memcpy(packet + 16, &received[q], 4);
                CHECK(!memcmp(actual, packet, len));
                record(now_us() - stamp[q][received[q]++ % 32]);
                ++n;
            }
        } while (now_us() < deadline);
        uint64_t elapsed = now_us() - start;
        if (pass) {
            CHECK(!mark("/m/end") && !mark("/tmp/done"));
            printf("DATA count=%u us=%lu p50=%u p99=%u total=%u\n", n,
                   (unsigned long)elapsed, percentile(n, 50), percentile(n, 99),
                   received[0] + received[1]);
        }
    }
    usleep(150000);
    return 0;
}
