/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once

#include <linux/userfaultfd.h>
#include <sys/ioctl.h>

struct fault_send {
	struct sockaddr_in addr;
	const unsigned char *packet;
	unsigned cpu;
	int fd;
	atomic_int tid, done;
};

static void *fault_sender(void *arg)
{
	struct fault_send *s = arg;
	if (on_cpu(s->cpu))
		return arg;
	atomic_store(&s->tid, syscall(SYS_gettid));
	ssize_t sent = sendto(s->fd, s->packet, 8, 0, (void *)&s->addr, sizeof(s->addr));
	atomic_store(&s->done, 1);
	return sent != 8 || on_cpu(s->cpu) ? arg : NULL;
}

static int fault_progress(int uffd, uintptr_t missing, struct fault_send *s)
{
	struct pollfd p = {.fd = uffd, .events = POLLIN};
	struct uffd_msg msg;
	CHECK(poll(&p, 1, 5000) == 1 && p.revents == POLLIN);
	CHECK(read(uffd, &msg, sizeof(msg)) == sizeof(msg));
	CHECK(msg.event == UFFD_EVENT_PAGEFAULT && !msg.arg.pagefault.flags);
	CHECK(msg.arg.pagefault.address == missing);
	CHECK(msg.arg.pagefault.feat.ptid == (unsigned)atomic_load(&s->tid));
	CHECK(!atomic_load(&s->done) && !on_cpu(s->cpu));
	CHECK(!barrier("fault-pending"));

	struct itimerspec ts = {.it_value.tv_nsec = 20000000};
	uint64_t ticks;
	int timer = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC);
	CHECK(timer >= 0 && !timerfd_settime(timer, 0, &ts, NULL));
	CHECK(read(timer, &ticks, sizeof(ticks)) == sizeof(ticks) && ticks == 1 && !close(timer));
	CHECK(!on_cpu(s->cpu) && !udp_roundtrip() && !on_cpu(s->cpu));
	CHECK(!atomic_load(&s->done) && !barrier("fault-progress"));
	CHECK(!atomic_load(&s->done));
	return 0;
}

static int fault_probe(unsigned cpu)
{
	size_t page = sysconf(_SC_PAGESIZE);
	int file = memfd_create("kwfile-fault", MFD_CLOEXEC);
	CHECK(file >= 0 && !ftruncate(file, 2 * page));
	/* Populate only the first file page. The remaining five bytes of
	 * the datagram have to come from a missing shared shmem page. */
	CHECK(pwrite(file, "kw-", 3, page - 3) == 3);
	unsigned char *map = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_SHARED, file, 0);
	unsigned char *src = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(map != MAP_FAILED && src != MAP_FAILED);
	memcpy(src, "fault", 5);
	struct uffdio_api api = {.api = UFFD_API, .features = UFFD_FEATURE_THREAD_ID | UFFD_FEATURE_MISSING_SHMEM};
	int uffd = syscall(SYS_userfaultfd, O_NONBLOCK | O_CLOEXEC);
	CHECK(uffd >= 0 && !ioctl(uffd, UFFDIO_API, &api));
	struct uffdio_register reg = {
		.range = {(uintptr_t)(map + page), page},
		.mode = UFFDIO_REGISTER_MODE_MISSING,
	};
	CHECK(!ioctl(uffd, UFFDIO_REGISTER, &reg));
	CHECK(reg.ioctls & (1ULL << _UFFDIO_COPY));

	CHECK(!kw_new_hostnet());
	struct fault_send s = {
		.addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)},
		.packet = map + page - 3,
		.cpu = cpu,
		.fd = socket(AF_INET, SOCK_DGRAM, 0),
	};
	socklen_t len = sizeof(s.addr);
	CHECK(s.fd >= 0 && !bind(s.fd, (void *)&s.addr, len));
	CHECK(!getsockname(s.fd, (void *)&s.addr, &len) && len == sizeof(s.addr) && s.addr.sin_port);
	pthread_t sender;
	void *result;
	CHECK(!pthread_create(&sender, NULL, fault_sender, &s));
	int rc = fault_progress(uffd, reg.range.start, &s);
	/* Resolve the fault even on a failed progress check, so the sender
	 * can leave sendto before its stack and mapping are released. */
	struct uffdio_copy cp = {.dst = reg.range.start, .src = (uintptr_t)src, .len = page};
	int copied = ioctl(uffd, UFFDIO_COPY, &cp);
	CHECK(!close(uffd) && !pthread_join(sender, &result));
	CHECK(!rc && !copied && cp.copy == (int64_t)page && !result && atomic_load(&s.done));
	char bytes[9];
	CHECK(pread(file, bytes, 8, page - 3) == 8 && !memcmp(bytes, "kw-fault", 8));
	struct pollfd p = {.fd = s.fd, .events = POLLIN};
	struct sockaddr_in from;
	CHECK(poll(&p, 1, 3000) == 1 && p.revents == POLLIN);
	CHECK(recvfrom(s.fd, bytes, sizeof(bytes), MSG_DONTWAIT, (void *)&from, &len) == 8);
	CHECK(!memcmp(bytes, "kw-fault", 8) && len == sizeof(from) && from.sin_family == AF_INET);
	CHECK(from.sin_port == s.addr.sin_port && from.sin_addr.s_addr == s.addr.sin_addr.s_addr);
	CHECK(recv(s.fd, bytes, sizeof(bytes), MSG_DONTWAIT) == -1 && errno == EAGAIN);
	CHECK(!close(s.fd) && !munmap(map, 2 * page) && !munmap(src, page) && !close(file));
	CHECK(!on_cpu(cpu));
	return 0;
}
