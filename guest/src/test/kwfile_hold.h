/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Shared by the AArch64 initramfs probe and the native ELF probe. */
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
	CHECK(!timer_tick());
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
