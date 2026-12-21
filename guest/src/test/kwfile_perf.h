/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once

#include <netinet/tcp.h>
#include <stdlib.h>
#include <time.h>

enum { PERF_BLOCKS = 256, PERF_BLOCK = 65536, PERF_NET_SAMPLES = 4096 };
static unsigned char perf_out[PERF_BLOCK];

static int perf_pair(int tcp, int *tx, int *rx)
{
	struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	socklen_t len = sizeof(addr);
	int type = tcp ? SOCK_STREAM : SOCK_DGRAM;
	int bound = socket(AF_INET, type, 0);
	*tx = socket(AF_INET, type, 0);
	CHECK(bound >= 0 && *tx >= 0 && !bind(bound, (void *)&addr, len));
	CHECK(!getsockname(bound, (void *)&addr, &len) && addr.sin_port);
	if (tcp)
		CHECK(!listen(bound, 1));
	CHECK(!connect(*tx, (void *)&addr, len));
	if (tcp) {
		int one = 1;
		*rx = accept(bound, NULL, NULL);
		CHECK(*rx >= 0 && !close(bound));
		CHECK(!setsockopt(*tx, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)));
	} else {
		*rx = bound;
	}
	return 0;
}

static int perf_io(int fd, int rx, unsigned char *input, size_t bytes, unsigned index)
{
	off_t offset = (index % PERF_BLOCKS) * PERF_BLOCK;
	if (rx >= 0) {
		int tcp = bytes == 4096;
		memcpy(perf_out, &index, sizeof(index));
		for (size_t pos = 0; pos < bytes;) {
			ssize_t n = send(fd, perf_out + pos, bytes - pos, MSG_NOSIGNAL);
			CHECK(n > 0 && (tcp || n == (ssize_t)bytes));
			pos += n;
		}
		CHECK(recv(rx, input, bytes, tcp ? MSG_WAITALL : MSG_TRUNC) == (ssize_t)bytes);
	} else if (!input) {
		CHECK(pwrite(fd, perf_out, bytes, offset) == (ssize_t)bytes);
	} else {
		CHECK(pread(fd, input, bytes, offset) == (ssize_t)bytes);
	}
	return 0;
}

static uint64_t perf_now(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts))
		return 0;
	return (uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

static int perf_compare(const void *a, const void *b)
{
	uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
	return (x > y) - (x < y);
}

static int perf_probe(const char *name, const char *fixture)
{
	static uint64_t times[PERF_NET_SAMPLES];
	int tcp = !strcmp(name, "bench-tcp"), net = tcp || !strcmp(name, "bench-udp");
	int writing = !strcmp(name, "bench-write"), fd, rx = -1;
	unsigned bytes = net ? (tcp ? 4096 : 1024) : PERF_BLOCK;
	unsigned samples = net ? PERF_NET_SAMPLES : 4 * PERF_BLOCKS;
	memset(perf_out, 0x5a, sizeof(perf_out));
	if (net) {
		CHECK(!fixture && !kw_new_hostnet() && !perf_pair(tcp, &fd, &rx));
	} else {
		char path[PATH_MAX];
		CHECK(fixture && (writing || !strcmp(name, "bench-read")));
		CHECK(!path_join(path, fixture, "perf.bin"));
		fd = open(path, writing ? O_RDWR : O_RDONLY);
		CHECK(fd >= 0);
	}
	/* Fault in the receive buffers before timing. Keep every sample so
	 * the emulator's memcmp cost is outside the measured interval. */
	unsigned blocks = writing ? PERF_BLOCKS : samples;
	unsigned char *data = malloc((size_t)blocks * bytes);
	CHECK(data);
	for (unsigned i = 0; i < PERF_BLOCKS; ++i) {
		CHECK(!perf_io(fd, rx, writing ? NULL : data, bytes, i));
		CHECK(writing || !memcmp(perf_out, data, bytes));
	}
	memset(data, 0, (size_t)blocks * bytes);
	if (writing)
		memset(perf_out, 0x6b, bytes);

	CHECK(!barrier("perf-start"));
	uint64_t start = perf_now(), prev = start;
	for (unsigned i = 0; i < samples; ++i) {
		CHECK(!perf_io(fd, rx, writing ? NULL : data + i * bytes, bytes, i));
		uint64_t now = perf_now();
		CHECK(now >= prev);
		times[i] = now - prev;
		prev = now;
	}
	CHECK(!barrier("perf-end"));
	CHECK(start && prev > start);
	for (unsigned i = 0; i < blocks; ++i) {
		unsigned char *block = data + i * bytes;
		if (writing)
			CHECK(!perf_io(fd, -1, block, bytes, i));
		if (net)
			memcpy(perf_out, &i, sizeof(i));
		CHECK(!memcmp(perf_out, block, bytes));
	}
	free(data);
	CHECK(!close(fd) && (rx < 0 || !close(rx)));
	qsort(times, samples, sizeof(times[0]), perf_compare);
	printf("PERF samples=%u bytes=%u ns=%llu p50=%llu p95=%llu\n", samples, bytes,
	       (unsigned long long)(prev - start), (unsigned long long)times[samples / 2 - 1],
	       (unsigned long long)times[(samples * 95 + 99) / 100 - 1]);
	fflush(stdout);
	return 0;
}
