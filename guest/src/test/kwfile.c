/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Native AArch64 PID 1. The driver controls the Host file worker gates. */
#define _GNU_SOURCE
#include "../kwnetns.h"
#include <sys/mount.h>
#include <sys/stat.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { \
	fprintf(stderr, "kwfile FAIL line %d: %s (errno %d)\n", __LINE__, #x, errno); \
	return 1; \
} } while (0)

static int guest_path(void)
{
	char cwd[64], magic[4];

	CHECK(syscall(SYS_getcwd, cwd, sizeof(cwd)) == sizeof("/bin"));
	CHECK(!memcmp(cwd, "/bin", sizeof("/bin")));
	int fd = open("busybox", O_RDONLY);
	CHECK(fd >= 0 && read(fd, magic, sizeof(magic)) == sizeof(magic));
	CHECK(!memcmp(magic, "\177ELF", sizeof(magic)) && !close(fd));
	return 0;
}

static int host_cwd(int error)
{
	char path[PATH_MAX + 1];
	memset(path, 0x5a, sizeof(path));
	long n = syscall(SYS_getcwd, path, PATH_MAX);

	if (error) {
		CHECK(n == -1 && errno == error && path[0] == 0x5a);
		return 0;
	}
	CHECK(n >= 2 && n <= PATH_MAX && memchr(path, 0, n) == path + n - 1);
	CHECK(path[n] == 0x5a && strcmp(path, "/bin"));
	CHECK(!strcmp(path, "/direct"));
	return 0;
}

static int on_cpu(unsigned cpu)
{
	unsigned actual;
	CHECK(!syscall(SYS_getcpu, &actual, NULL, NULL) && actual == cpu);
	return 0;
}

static int udp_roundtrip(void)
{
	struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	struct sockaddr_in from;
	socklen_t len = sizeof(addr);
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	struct pollfd p = {.fd = fd, .events = POLLIN};
	char data[5];

	CHECK(fd >= 0 && !bind(fd, (void *)&addr, len));
	CHECK(!getsockname(fd, (void *)&addr, &len) && len == sizeof(addr) && addr.sin_port);
	CHECK(addr.sin_family == AF_INET && addr.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
	CHECK(sendto(fd, "file", 4, 0, (void *)&addr, len) == 4);
	CHECK(poll(&p, 1, 3000) == 1 && p.revents == POLLIN);
	CHECK(recvfrom(fd, data, sizeof(data), MSG_DONTWAIT, (void *)&from, &len) == 4);
	CHECK(len == sizeof(from) && from.sin_family == AF_INET && from.sin_port == addr.sin_port);
	CHECK(from.sin_addr.s_addr == addr.sin_addr.s_addr && !memcmp(data, "file", 4));
	CHECK(!close(fd));
	return 0;
}

static int barrier(const char *phase)
{
	char reply[8];
	printf("kwfile %s\n", phase);
	fflush(stdout);
	CHECK(fgets(reply, sizeof(reply), stdin) && !strcmp(reply, "ok\n"));
	return 0;
}

static volatile sig_atomic_t interrupted;

static void interrupt(int sig)
{
	(void)sig;
	interrupted = 1;
}

static int cancel_queued(unsigned cpu)
{
	pid_t pid = fork();
	int status;

	CHECK(pid >= 0);
	if (!pid) {
		struct sigaction sa = {.sa_handler = interrupt};
		_exit(sigaction(SIGUSR1, &sa, NULL) || on_cpu(cpu) ||
		      host_cwd(EINTR) || !interrupted);
	}
	/* Both workers are occupied. Wait for the third submission before
	 * interrupting the queued syscall without SA_RESTART. */
	CHECK(!barrier("queued"));
	CHECK(!kill(pid, SIGUSR1));
	CHECK(waitpid(pid, &status, 0) == pid && !status);
	puts("kwfile interrupted");
	fflush(stdout);
	return 0;
}

static int held_requests(const char *name, unsigned cpu)
{
	/* Eight slots include the two running jobs. The ninth must wait for
	 * capacity and complete through the original getcwd syscall. */
	pid_t jobs[9];
	int full = !strcmp(name, "full"), cancel = !strcmp(name, "cancel");
	int count = full ? 9 : cancel ? 2 : 1;
	int status;

	for (int i = 0; i < count; ++i) {
		jobs[i] = fork();
		CHECK(jobs[i] >= 0);
		if (!jobs[i])
			_exit(on_cpu(cpu) || host_cwd(0) || on_cpu(cpu));
	}
	/* An ack only follows actual worker entry or a full submission queue.
	 * The driver holds the gate until it observes the progress line. */
	CHECK(!barrier(full ? "full" : cancel ? "gate 2" : "gate 1"));
	if (cancel)
		CHECK(!cancel_queued(cpu));
	struct itimerspec ts = {.it_value.tv_nsec = 20000000};
	uint64_t ticks;
	int timer = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC);
	CHECK(timer >= 0 && !timerfd_settime(timer, 0, &ts, NULL));
	CHECK(read(timer, &ticks, sizeof(ticks)) == sizeof(ticks) && ticks == 1 && !close(timer));
	CHECK(!on_cpu(cpu) && !udp_roundtrip() && !on_cpu(cpu));
	for (int i = 0; i < count; ++i)
		CHECK(waitpid(jobs[i], &status, WNOHANG) == 0);
	puts("kwfile progress");
	fflush(stdout);
	for (int i = 0; i < count; ++i)
		CHECK(waitpid(jobs[i], &status, 0) == jobs[i] && !status);
	/* A forced stop must terminate the VM while the job is still held. */
	CHECK(strcmp(name, "stop"));
	return 0;
}

#include "kwfile_paths.h"
#include "kwfile_read.h"
#include "kwfile_dir.h"
#include "kwfile_write.h"
#include "kwfile_attrs.h"
#include "kwfile_move.h"
#include "kwfile_mix.h"
#include "kwfile_inherit.h"
#include "kwfile_fault.h"
#include "kwfile_perf.h"

static int alloc_probe(void)
{
	struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	socklen_t len = sizeof(addr);
	char data[4093] = {0};
	CHECK(!kw_new_hostnet());
	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
	struct pollfd p = {.fd = fd, .events = POLLIN};
	CHECK(fd >= 0 && !bind(fd, (void *)&addr, len));
	CHECK(!getsockname(fd, (void *)&addr, &len) && addr.sin_port);
	CHECK(sendto(fd, data, sizeof(data), 0, (void *)&addr, len) == -1 && errno == ENOMEM);
	CHECK(!poll(&p, 1, 0));
	CHECK(sendto(fd, "file", 4, 0, (void *)&addr, len) == 4);
	CHECK(poll(&p, 1, 3000) == 1 && p.revents == POLLIN);
	CHECK(recv(fd, data, sizeof(data), 0) == -1 && errno == ENOMEM);
	CHECK(poll(&p, 1, 0) == 1 && p.revents == POLLIN);
	CHECK(recv(fd, data, 4, 0) == 4 && !memcmp(data, "file", 4));
	CHECK(recv(fd, data, 4, 0) == -1 && errno == EAGAIN);
	CHECK(!close(fd));
	/* Forced allocation failures must reach the smaller stream callback. */
	static char large[131109];
	fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	CHECK(fd >= 0);
	CHECK(send(fd, large, sizeof(large), MSG_NOSIGNAL) == -1 && errno == EPIPE);
	CHECK(recv(fd, large, sizeof(large), 0) == -1 && errno == ENOTCONN);
	CHECK(!close(fd));
	return 0;
}

static int probe(const char *name, unsigned cpus, const char *fixture, const char *platform)
{
	unsigned cpu = cpus - 1;
	unsigned long mask = 0;
	int disabled = !strcmp(name, "disabled"), file = !strcmp(name, "file");

	if (!strncmp(name, "cpu0-", 5)) {
		CHECK(cpus == 2);
		name += 5;
		cpu = 0;
	}
	CHECK(syscall(SYS_sched_getaffinity, 0, sizeof(mask), &mask) > 0);
	CHECK(mask == (1UL << cpus) - 1);
	mask = 1UL << cpu;
	CHECK(!syscall(SYS_sched_setaffinity, 0, sizeof(mask), &mask) && !on_cpu(cpu));
	CHECK(!chdir("/bin") && !guest_path());
	if (fixture || (strcmp(name, "fault") && strcmp(name, "alloc") && strncmp(name, "bench-", 6))) {
		const char *target = fixture ?: "/direct";
		CHECK(!mkdir(target, 0755));
		int rc = mount("kwfile:1", target, "kwfilefs", 0, NULL);
		if (!strcmp(name, "irq-fail"))
			return !(rc == -1 && errno == ENODEV);
		CHECK(!rc);
		if (!fixture)
			CHECK(!chdir(target));
	}
	if (!strncmp(name, "bench-", 6)) {
		CHECK(!perf_probe(name, fixture));
		CHECK(!guest_path() && !on_cpu(cpu));
		return 0;
	}
	if (fixture) {
		if (!strcmp(name, "loader"))
			CHECK(!loader_probe(fixture));
		else if (!strcmp(name, "inherit"))
			CHECK(!inherit_probe(fixture));
		else if (!strncmp(name, "mix-", 4))
			CHECK(!mixed_probe(name, fixture, cpu));
		else if (!strcmp(name, "move") || !strcmp(name, "no-mkdir") ||
		    !strcmp(name, "no-unlink") || !strcmp(name, "no-rename"))
			CHECK(platform && !move_probe(name, fixture, platform));
		else if (platform)
			CHECK(!attrs_probe(name, fixture, platform));
		else if (!strcmp(name, "large") || !strcmp(name, "fallback") ||
		    !strcmp(name, "copy") || !strcmp(name, "append") || !strcmp(name, "write-errors") ||
		    !strcmp(name, "no-create") || !strcmp(name, "no-write") || !strcmp(name, "no-truncate"))
			CHECK(!write_probe(name, fixture));
		else if (!strcmp(name, "readdir") || !strcmp(name, "no-readdir"))
			CHECK(!dir_probe(name, fixture));
		else if (!strcmp(name, "read") || !strcmp(name, "stat-only") ||
		    !strcmp(name, "no-read") || !strcmp(name, "no-stat"))
			CHECK(!read_probe(name, fixture));
		else
			CHECK(!paths_probe(name, fixture));
		CHECK(!chdir("/bin") && !guest_path() && !on_cpu(cpu));
		return 0;
	}
	if (!file && !disabled && strcmp(name, "early") && strcmp(name, "fault") && strcmp(name, "alloc"))
		CHECK(!kw_new_hostnet());
	if (!strcmp(name, "alloc")) {
		CHECK(!alloc_probe());
	} else if (!strcmp(name, "fault")) {
		CHECK(!fault_probe(cpu));
	} else if (file || !strcmp(name, "early")) {
		CHECK(!host_cwd(0));
	} else if (disabled || !strcmp(name, "irq-fail")) {
		CHECK(!host_cwd(EOPNOTSUPP));
	} else if (!strcmp(name, "both")) {
		CHECK(!host_cwd(0) && !udp_roundtrip());
	} else {
		CHECK(!strcmp(name, "wait") || !strcmp(name, "stop") ||
		      !strcmp(name, "cancel") || !strcmp(name, "full"));
		CHECK(!barrier("ready") && !held_requests(name, cpu));
	}
	CHECK(!access("/bin/busybox", F_OK) && !on_cpu(cpu));
	return 0;
}

int main(int argc, char **argv)
{
	const char *name = argc > 1 ? argv[1] : "missing";
	int rc = 1;

	if (!strcmp(name, "inherit-exec"))
		return inherit_exec(argc, argv);
	if (argc >= 3 && argc <= 5 && (!strcmp(argv[2], "1") || !strcmp(argv[2], "2")))
		rc = probe(name, argv[2][0] - '0', argv[3], argc == 5 ? argv[4] : NULL);
	else
		fprintf(stderr, "kwfile FAIL expected mode and 1 or 2 CPUs\n");
	printf("kwfile %s %s\n", name, rc ? "FAIL" : "PASS");
	fflush(NULL);
	if (getpid() == 1)
		reboot(rc ? RB_HALT_SYSTEM : RB_POWER_OFF);
	return rc;
}
