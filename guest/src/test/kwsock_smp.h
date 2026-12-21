/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once

#include <pthread.h>

enum { SMP_WORKERS = 4, SMP_ROUNDS = 8 };

struct smp_endpoint {
	int fd;
	struct sockaddr_in addr;
};

static struct {
	unsigned cpus, workers;
	pthread_barrier_t gate;
	struct smp_endpoint sock[SMP_WORKERS];
	unsigned received[SMP_WORKERS];
	int error[SMP_WORKERS];
} smp;

static int smp_pin(unsigned cpu)
{
	unsigned long mask = 1UL << cpu;
	unsigned actual;

	CHECK(!syscall(SYS_sched_setaffinity, 0, sizeof(mask), &mask));
	CHECK(!syscall(SYS_getcpu, &actual, NULL, NULL) && actual == cpu);
	return 0;
}

/* On failure let all workers leave at the same barrier. Nobody may
 * overwrite the previous results while a peer is still checking them. */
static int smp_sync(unsigned id, int error)
{
	int failed = 0;

	smp.error[id] = error;
	pthread_barrier_wait(&smp.gate);
	for (unsigned i = 0; i < smp.workers; ++i)
		failed |= smp.error[i];
	pthread_barrier_wait(&smp.gate);
	return failed;
}

static int smp_open(unsigned id)
{
	struct smp_endpoint *s = &smp.sock[id];

	s->fd = socket(AF_INET, SOCK_DGRAM, 0);
	s->addr = (struct sockaddr_in){.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	CHECK(!server_bind(s->fd, &s->addr));
	CHECK(!timeout_ms(s->fd, SO_RCVTIMEO, 3000));
	return 0;
}

/* The shared pair may deliver to any reader. In the ring each worker
 * sends to its successor and receives from its predecessor after moving. */
static int smp_exchange(unsigned id, unsigned round, int shared)
{
	unsigned tx = shared ? round % smp.workers : id;
	unsigned dst = (tx + 1) % smp.workers;
	unsigned src = shared ? tx : (id + smp.workers - 1) % smp.workers;
	struct sockaddr_in *to = &smp.sock[dst].addr, from;
	socklen_t len = sizeof(from);
	unsigned char packet[257], data[sizeof(packet) + 1];
	int fd = smp.sock[shared ? dst : id].fd;

	packet[0] = id;
	for (size_t i = 1; i < sizeof(packet); ++i)
		packet[i] = id * 31 + round * 7 + shared + i;
	CHECK(sendto(smp.sock[tx].fd, packet, sizeof(packet), 0, (void *)to, sizeof(*to)) == sizeof(packet));
	if (!shared) {
		fd = dup(smp.sock[id].fd);
		CHECK(fd >= 0 && !close(smp.sock[id].fd));
		smp.sock[id].fd = fd;
		CHECK(!smp_pin((id + round + 1) % smp.cpus));
	}
	ssize_t n = recvfrom(fd, data, sizeof(data), 0, (void *)&from, &len);
	if (n != sizeof(packet)) {
		int error = errno, queued = -1;
		struct pollfd p = {.fd = fd, .events = POLLIN};
		poll(&p, 1, 0);
		ioctl(fd, FIONREAD, &queued);
		fprintf(stderr, "smp id=%u round=%u shared=%d fd=%d port=%u recv=%zd errno=%d revents=%x queued=%d\n",
			id, round, shared, fd, ntohs(smp.sock[shared ? dst : id].addr.sin_port),
			n, error, p.revents, queued);
		return 1;
	}
	CHECK(len == sizeof(from) && from.sin_family == AF_INET);
	CHECK(from.sin_addr.s_addr == htonl(INADDR_LOOPBACK) && from.sin_port == smp.sock[src].addr.sin_port);
	CHECK(data[0] < smp.workers);
	for (size_t i = 1; i < sizeof(packet); ++i)
		CHECK(data[i] == (unsigned char)(data[0] * 31 + round * 7 + shared + i));
	if (shared)
		smp.received[id] = data[0];
	else
		CHECK(data[0] == src);
	return 0;
}

static int smp_ring(unsigned id, unsigned round)
{
	unsigned seen = 0;

	for (unsigned i = 0; i < smp.workers; ++i)
		seen |= 1U << smp.received[i];
	CHECK(seen == (1U << smp.workers) - 1);
	return smp_exchange(id, round, 0);
}

static void *smp_worker(void *arg)
{
	unsigned id = *(unsigned *)arg;

	/* No socket before this rendezvous, including on CPU 0. */
	if (smp_sync(id, smp_pin(id % smp.cpus) || enter_hostnet()))
		return arg;
	for (unsigned round = 0; round < SMP_ROUNDS; ++round) {
		/* Keep the alias until every peer has received its packet.
		 * Winsock may discard queued datagrams on final close. */
		if (smp_sync(id, smp_open(id)) ||
		    smp_sync(id, smp_exchange(id, round, 1)) ||
		    smp_sync(id, smp_ring(id, round)) ||
		    smp_sync(id, close(smp.sock[id].fd)))
			return arg;
	}
	return NULL;
}

static int smp_probe(void)
{
	unsigned long mask = 0;
	unsigned ids[SMP_WORKERS];
	pthread_t threads[SMP_WORKERS];
	int failed = 0;

	CHECK(syscall(SYS_sched_getaffinity, 0, sizeof(mask), &mask) > 0);
	CHECK(mask == 1 || mask == 3 || mask == 15);
	smp.cpus = __builtin_popcountl(mask);
	smp.workers = smp.cpus == 1 ? 2 : smp.cpus;
	printf("kwsock smp cpus=%u workers=%u\n", smp.cpus, smp.workers);
	fflush(stdout);
	CHECK(!pthread_barrier_init(&smp.gate, NULL, smp.workers));
	for (unsigned i = 0; i < smp.workers; ++i) {
		ids[i] = i;
		CHECK(!pthread_create(&threads[i], NULL, smp_worker, &ids[i]));
	}
	for (unsigned i = 0; i < smp.workers; ++i) {
		void *result;
		CHECK(!pthread_join(threads[i], &result));
		failed |= result != NULL;
	}
	CHECK(!pthread_barrier_destroy(&smp.gate) && !failed);
	return 0;
}
