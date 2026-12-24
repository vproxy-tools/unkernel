/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Native AArch64 PID 1. The host counts sockets at each console barrier. */
#define _GNU_SOURCE
#include "../kwnetns.h"
#include <sys/mount.h>
#include <sys/stat.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/reboot.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/timerfd.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { \
	fprintf(stderr, "kwsock FAIL line %d: %s (errno %d)\n", __LINE__, #x, errno); \
	return 1; \
} } while (0)

static int guest_net = -1, host_net = -1;

static int network_setup(void)
{
	if (mkdir("/proc", 0555) && errno != EEXIST)
		return -1;
	if (mount("proc", "/proc", "proc", 0, NULL) && errno != EBUSY)
		return -1;
	guest_net = open("/proc/thread-self/ns/net", O_RDONLY | O_CLOEXEC);
	if (guest_net < 0)
		return -1;
	int rc = kw_new_hostnet();
	int error = errno;
	if (!rc) {
		host_net = open("/proc/thread-self/ns/net", O_RDONLY | O_CLOEXEC);
		if (host_net < 0)
			return -1;
	}
	if (setns(guest_net, CLONE_NEWNET))
		return -1;
	errno = error;
	return rc;
}

static int enter_hostnet(void)
{
	return setns(host_net, CLONE_NEWNET);
}

static int enter_guestnet(void)
{
	return setns(guest_net, 0);
}

static int barrier(const char *phase, int count)
{
	char reply[8];

	printf("kwsock %s %d\n", phase, count);
	fflush(stdout);
	CHECK(fgets(reply, sizeof(reply), stdin) && !strcmp(reply, "ok\n"));
	return 0;
}

static int option(int fd, int name)
{
	int n = -1;
	socklen_t len = sizeof(n);

	return !getsockopt(fd, SOL_SOCKET, name, &n, &len) && len == sizeof(n) ? n : -1;
}

static int inherited(int fd, int cloexec)
{
	CHECK(fcntl(cloexec, F_GETFD) == -1 && errno == EBADF);
	CHECK(option(fd, SO_TYPE) == SOCK_STREAM);
	CHECK(fcntl(fd, F_GETFL) & O_NONBLOCK);
	/* Drop the last file reference on fatal exit. */
	kill(getpid(), SIGKILL);
	return 1;
}

static int aliases(int tcp, int udp)
{
	int copy = dup(tcp);
	int cloexec = fcntl(tcp, F_DUPFD_CLOEXEC, 32);
	int p[2], status;

	CHECK(copy >= 0 && fcntl(copy, F_GETFD) == 0);
	CHECK(cloexec >= 32 && fcntl(cloexec, F_GETFD) == FD_CLOEXEC);
	CHECK(dup2(copy, udp) == udp && option(udp, SO_PROTOCOL) == IPPROTO_TCP);
	CHECK(!close(tcp) && !close(copy));
	CHECK(!barrier("dup", 1));
	CHECK(!pipe(p));
	pid_t child = fork();
	CHECK(child >= 0);
	if (!child) {
		char fd[16], gone[16], ch;

		close(p[1]);
		if (read(p[0], &ch, 1) != 1)
			_exit(2);
		close(p[0]);
		snprintf(fd, sizeof(fd), "%d", udp);
		snprintf(gone, sizeof(gone), "%d", cloexec);
		execl("/usr/bin/kwsock-test", "kwsock-test", "inherited", fd, gone, (char *)NULL);
		_exit(3);
	}
	CHECK(!close(p[0]) && !close(udp) && !close(cloexec));
	CHECK(!barrier("fork", 1));
	CHECK(write(p[1], "!", 1) == 1 && !close(p[1]));
	CHECK(waitpid(child, &status, 0) == child);
	CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
	return 0;
}

static int rollback(void)
{
	struct rlimit saved, limit;

	CHECK(!getrlimit(RLIMIT_NOFILE, &saved));
	limit = saved;
	limit.rlim_cur = 0;
	CHECK(!setrlimit(RLIMIT_NOFILE, &limit));
	/* sock_map_fd fails after the Host callback returned a live token. */
	CHECK(socket(AF_INET, SOCK_STREAM, 0) == -1 && errno == EMFILE);
	CHECK(socket(AF_INET, SOCK_DGRAM, 0) == -1 && errno == EMFILE);
	CHECK(!setrlimit(RLIMIT_NOFILE, &saved));
	CHECK(!barrier("rollback", 0));
	return 0;
}

/* The test wrapper limits only the objects probe and isolation VM A. */
enum { SOCKET_POLICY_LIMIT = 96 };

static int socket_growth(void)
{
	int fds[SOCKET_POLICY_LIMIT], count = 0;

	while (count < SOCKET_POLICY_LIMIT) {
		fds[count] = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
		CHECK(fds[count] >= 0);
		++count;
	}
	CHECK(socket(AF_INET, SOCK_STREAM, 0) == -1 && errno == EMFILE);
	CHECK(!barrier("growth", count));
	CHECK(!close(fds[0]));
	fds[0] = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
	CHECK(fds[0] >= 0 && socket(AF_INET, SOCK_DGRAM, 0) == -1 && errno == EMFILE);
	CHECK(!enter_guestnet());
	int guest = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(guest >= 0 && !close(guest));
	while (count)
		CHECK(!close(fds[--count]));
	CHECK(!barrier("closed", 0));
	return 0;
}

static int pending(int fd, int expected)
{
	int bytes = -1;

	/* Allow local delivery to finish after the peer enters sendto(). */
	for (int i = 0; i < 200; ++i) {
		CHECK(!ioctl(fd, FIONREAD, &bytes));
		if (bytes == expected)
			return 0;
		if (bytes != 0)
			break;
		usleep(1000);
	}
	fprintf(stderr, "kwsock FIONREAD expected %d, got %d\n", expected, bytes);
	return 1;
}

static int udp_data(int fd, struct sockaddr_in *peer)
{
	enum { SIZE = 4097 };
	long page = sysconf(_SC_PAGESIZE);
	CHECK(page >= 4096);
	char *base = mmap(NULL, 3 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(base != MAP_FAILED);
	char *end = base + 2 * page, *data = end - SIZE;
	CHECK(!mprotect(end, page, PROT_NONE));
	char small[16] = {0};
	struct sockaddr_in src = {0};
	socklen_t len = sizeof(src);
	struct iovec parts[] = {{data, 3}, {data + 3, SIZE - 3}};
	struct msghdr msg = {
		.msg_name = &src, .msg_namelen = sizeof(src),
		.msg_iov = parts, .msg_iovlen = 2,
	};

	/* A fault after copying a valid prefix must not send that prefix. */
	CHECK(sendto(fd, end - 1, 2, 0, (void *)peer, sizeof(*peer)) == -1 && errno == EFAULT);
	CHECK(sendto(fd, NULL, 1, 0, (void *)peer, sizeof(*peer)) == -1 && errno == EFAULT);
	CHECK(sendto(fd, data, 1, 0, (void *)end, sizeof(*peer)) == -1 && errno == EFAULT);
	CHECK(sendto(fd, data, 65508, 0, (void *)peer, sizeof(*peer)) == -1 && errno == EMSGSIZE);
	CHECK(!pending(fd, SIZE));
	/* Queue the second packet only after the first is visible. UDP
	 * makes no ordering guarantee, even on loopback. */
	CHECK(!barrier("udp-next", 31));
	CHECK(!pending(fd, SIZE));
	CHECK(recvfrom(fd, small, 7, MSG_PEEK, (void *)&src, &len) == 7);
	CHECK(len == sizeof(src) && src.sin_family == AF_INET && src.sin_port == peer->sin_port);
	CHECK(src.sin_addr.s_addr == peer->sin_addr.s_addr && !small[7]);
	CHECK(!pending(fd, SIZE));
	CHECK(recv(fd, NULL, 0, MSG_PEEK | MSG_TRUNC) == SIZE);
	CHECK(recvmsg(fd, &msg, MSG_DONTWAIT) == SIZE && !(msg.msg_flags & MSG_TRUNC));
	CHECK(!memcmp(data, small, 7) && !data[-1]);

	/* The C peer compares the transformed random payload byte for byte. */
	for (int i = 0; i < SIZE; ++i)
		data[i] ^= 0x5a;
	msg.msg_name = peer;
	msg.msg_namelen = sizeof(*peer);
	CHECK(sendmsg(fd, &msg, MSG_NOSIGNAL) == SIZE);

	CHECK(!pending(fd, 31));
	struct iovec shortbuf = {small, 7};
	msg = (struct msghdr){.msg_iov = &shortbuf, .msg_iovlen = 1};
	CHECK(recvmsg(fd, &msg, MSG_PEEK) == 7 && (msg.msg_flags & MSG_TRUNC));
	CHECK(!pending(fd, 31));
	CHECK(recvfrom(fd, small, 7, MSG_TRUNC, NULL, NULL) == 31 && !small[7]);
	for (int i = 0; i < 7; ++i)
		CHECK((unsigned char)small[i] == ((unsigned char)data[i] ^ 0x5a));
	CHECK(!barrier("udp-next", 0));
	CHECK(sendto(fd, NULL, 0, MSG_DONTWAIT, (void *)peer, sizeof(*peer)) == 0);
	/* FIONREAD alone cannot distinguish an empty packet from no packet. */
	for (int i = 0; ; ++i) {
		int rc = recv(fd, small, 1, MSG_PEEK);
		if (!rc)
			break;
		CHECK(rc == -1 && errno == EAGAIN && i < 200);
		usleep(1000);
	}
	CHECK(!barrier("udp-next", 29));
	CHECK(!pending(fd, 0));
	CHECK(!read(fd, NULL, 0));
	CHECK(!recv(fd, NULL, 0, 0));

	CHECK(!pending(fd, 29));
	CHECK(recv(fd, end - 1, 2, MSG_PEEK) == -1 && errno == EFAULT);
	CHECK(!pending(fd, 29));
	CHECK(recv(fd, end, 1, 0) == -1 && errno == EFAULT);
	CHECK(!barrier("udp-next", 17));
	CHECK(!pending(fd, 17));
	CHECK(recvfrom(fd, small, 7, 0, (void *)end, &len) == -1 && errno == EFAULT);
	CHECK(recv(fd, small, sizeof(small), 0) == -1 && errno == EAGAIN);
	CHECK(!munmap(base, 3 * page));
	return 0;
}

static int udp(const char *name)
{
	CHECK(!enter_hostnet());
	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
	CHECK(fd >= 0 && !enter_guestnet());
	struct sockaddr_in local = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	socklen_t len = sizeof(local);
	int denied = !strcmp(name, "udp-denied");
	char reply[32];

	if (!strcmp(name, "udp-control")) {
		int n = -1;
		CHECK(option(fd, SO_RCVBUF) == -1 && errno == EOPNOTSUPP);
		CHECK(setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &n, sizeof(n)) == -1 && errno == EOPNOTSUPP);
		CHECK(option(fd, SO_TYPE) == SOCK_DGRAM);
		CHECK(bind(fd, (void *)&local, len) == -1 && errno == EOPNOTSUPP);
		CHECK(getsockname(fd, (void *)&local, &len) == -1 && errno == EOPNOTSUPP);
		CHECK(ioctl(fd, FIONREAD, &n) == -1 && errno == EOPNOTSUPP && n == -1);
		CHECK(!close(fd));
		return 0;
	}
	CHECK(denied || !strcmp(name, "udp"));
	CHECK(!bind(fd, (void *)&local, len));
	CHECK(getsockname(fd, NULL, &len) == -1 && errno == EFAULT);
	CHECK(!getsockname(fd, (void *)&local, &len));
	CHECK(len == sizeof(local) && local.sin_family == AF_INET && local.sin_port);
	CHECK(local.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
	CHECK(!pending(fd, 0));
	CHECK(recv(fd, reply, 1, 0) == -1 && errno == (denied ? EOPNOTSUPP : EAGAIN));
	printf("kwsock udp-port %u\n", ntohs(local.sin_port));
	fflush(stdout);
	CHECK(fgets(reply, sizeof(reply), stdin));
	long port = strtol(reply, NULL, 10);
	CHECK(port > 0 && port <= 65535);
	struct sockaddr_in peer = local;
	peer.sin_port = htons(port);
	if (denied) {
		CHECK(!pending(fd, 4097));
		CHECK(sendto(fd, "x", 1, 0, (void *)&peer, len) == -1 && errno == EOPNOTSUPP);
		CHECK(recv(fd, reply, 1, 0) == -1 && errno == EOPNOTSUPP);
		CHECK(!pending(fd, 4097));
	} else {
		CHECK(!udp_data(fd, &peer));
	}
	CHECK(!close(fd));
	return 0;
}

static int events(void)
{
	CHECK(!enter_hostnet());
	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
	CHECK(fd >= 0);
	struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	socklen_t len = sizeof(addr);
	CHECK(!bind(fd, (void *)&addr, len));
	CHECK(!getsockname(fd, (void *)&addr, &len) && addr.sin_port);
	struct pollfd p = {.fd = fd, .events = POLLIN | POLLOUT};
	CHECK(poll(&p, 1, 0) == 1 && p.revents == POLLOUT);
	CHECK(!barrier("quiet", 1));
	p.events = POLLIN;
	CHECK(!poll(&p, 1, 100));

	/* No receive before the first poll. The host injects only at idle,
	 * without console input. A second packet follows an exact drain. */
	char data[4097], first;
	for (int i = 0; i < 2; ++i) {
		int size = i ? 31 : (int)sizeof(data);
		printf("kwsock event-%d %u\n", i, ntohs(addr.sin_port));
		fflush(stdout);
		CHECK(poll(&p, 1, 3000) == 1 && p.revents == POLLIN);
		CHECK(recv(fd, &first, 1, MSG_PEEK) == 1);
		CHECK(poll(&p, 1, 0) == 1 && p.revents == POLLIN);
		CHECK(recv(fd, data, size, 0) == size && data[0] == first);
		CHECK(!poll(&p, 1, 0));
	}
	p.events |= POLLOUT;
	CHECK(poll(&p, 1, 0) == 1 && p.revents == POLLOUT);
	CHECK(!close(fd));
	return 0;
}

static int bound_udp(int *fd, int *port)
{
	struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	socklen_t len = sizeof(addr);

	CHECK(!enter_hostnet());
	*fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(*fd >= 0 && !enter_guestnet());
	CHECK(!bind(*fd, (void *)&addr, len) && !getsockname(*fd, (void *)&addr, &len));
	*port = ntohs(addr.sin_port);
	CHECK(*port > 0);
	return 0;
}

static long long now_ms(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec * 1000LL + t.tv_nsec / 1000000;
}

static int timeout_ms(int fd, int opt, int ms)
{
	struct timeval set = {.tv_sec = ms / 1000, .tv_usec = ms % 1000 * 1000}, got;
	socklen_t len = sizeof(got);

	CHECK(!setsockopt(fd, SOL_SOCKET, opt, &set, sizeof(set)));
	CHECK(!getsockopt(fd, SOL_SOCKET, opt, &got, &len) && len == sizeof(got));
	long actual = got.tv_sec * 1000 + got.tv_usec / 1000;
	CHECK(ms ? actual >= ms && actual <= ms + 10 : !actual);
	return 0;
}

static volatile sig_atomic_t alarms, notify_fd = -1, announce_restart;

static void alarm_handler(int sig)
{
	(void)sig;
	++alarms;
	if (announce_restart && write(1, "kwsock restart\n", 15) != 15)
		_exit(2);
	if (notify_fd >= 0 && write(notify_fd, "!", 1) != 1)
		_exit(2);
}

static int interrupt_recv(int restart)
{
	struct sigaction sa = {.sa_handler = alarm_handler, .sa_flags = restart ? SA_RESTART : 0};
	struct itimerval timer = {.it_value.tv_usec = 30000};

	alarms = 0;
	CHECK(!sigaction(SIGALRM, &sa, NULL));
	CHECK(!setitimer(ITIMER_REAL, &timer, NULL));
	return 0;
}

static int timer_once(void)
{
	int fd = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC);
	struct itimerspec ts = {.it_value.tv_nsec = 20000000};
	if (fd < 0 || timerfd_settime(fd, 0, &ts, NULL))
		return -1;
	return fd;
}

/* The parent is waiting on a socket. Only this same-CPU task can release
 * the host barrier, after the timer and an independent guest file copy. */
static int progress(int pipefd, unsigned cpu)
{
	unsigned current;
	char data[4096], copy[4096];
	uint64_t ticks;

	if (pipefd >= 0)
		CHECK(read(pipefd, data, 1) == 1);
	int timer = timer_once();
	CHECK(timer >= 0 && read(timer, &ticks, sizeof(ticks)) == sizeof(ticks) && ticks == 1);
	CHECK(!syscall(SYS_getcpu, &current, NULL, NULL) && current == cpu);
	int src = open("/bin/busybox", O_RDONLY);
	int dst = open("/kwsock-copy", O_CREAT | O_EXCL | O_RDWR, 0600);
	CHECK(src >= 0 && dst >= 0 && !unlink("/kwsock-copy"));
	CHECK(read(src, data, sizeof(data)) == sizeof(data));
	CHECK(write(dst, data, sizeof(data)) == sizeof(data));
	CHECK(pread(dst, copy, sizeof(copy), 0) == sizeof(copy) && !memcmp(copy, data, sizeof(data)));
	CHECK(!close(src) && !close(dst));
	printf("kwsock progress %u\n", current);
	fflush(stdout);
	return 0;
}

static int blocking(void)
{
	int fd, port, status;
	char data[128];
	unsigned long allowed = 0;
	CHECK(!bound_udp(&fd, &port));
	CHECK(recv(fd, data, 1, MSG_DONTWAIT) == -1 && errno == EAGAIN);
	int one = 1, zero = 0;
	CHECK(!ioctl(fd, FIONBIO, &one));
	CHECK(recv(fd, data, 1, 0) == -1 && errno == EAGAIN);
	CHECK(!ioctl(fd, FIONBIO, &zero));
	/* AArch64 OLD and NEW both use pairs of signed 64-bit fields. */
	CHECK(!timeout_ms(fd, 21, 90) && !timeout_ms(fd, 67, 50));
	CHECK(!timeout_ms(fd, 20, 100));
	long long start = now_ms();
	CHECK(recv(fd, data, 1, 0) == -1 && errno == EAGAIN);
	long long elapsed = now_ms() - start;
	CHECK(elapsed >= 90 && elapsed < 2000);
	printf("kwsock timeout %lld ms\n", elapsed);
	CHECK(!timeout_ms(fd, 66, 1000) && !interrupt_recv(1));
	CHECK(recv(fd, data, 1, 0) == -1 && errno == EINTR && alarms == 1);
	CHECK(!timeout_ms(fd, SO_RCVTIMEO, 0) && !interrupt_recv(0));
	CHECK(recv(fd, data, 1, 0) == -1 && errno == EINTR && alarms == 1);

	CHECK(syscall(SYS_sched_getaffinity, 0, sizeof(allowed), &allowed) > 0);
	CHECK(!barrier("blocking", port));
	for (unsigned cpu = 0; cpu < 2 && (allowed & (1UL << cpu)); ++cpu) {
		unsigned long mask = 1UL << cpu;
		int p[2];
		CHECK(!syscall(SYS_sched_setaffinity, 0, sizeof(mask), &mask));
		CHECK(!pipe(p));
		pid_t child = fork();
		CHECK(child >= 0);
		if (!child) {
			close(p[1]);
			_exit(progress(p[0], cpu));
		}
		CHECK(!close(p[0]));
		notify_fd = p[1];
		CHECK(!interrupt_recv(1));
		CHECK(recv(fd, data, 100 + cpu, 0) == 17 && alarms == 1);
		notify_fd = -1;
		CHECK(!close(p[1]) && waitpid(child, &status, 0) == child && !status);
	}
	CHECK(!syscall(SYS_sched_setaffinity, 0, sizeof(allowed), &allowed));
	/* Both readers must have seen EAGAIN before the host sends one
	 * datagram. The loser must go back to sleep until its timeout. */
	CHECK(!timeout_ms(fd, SO_RCVTIMEO, 500));
	CHECK(!barrier("readers", 2));
	pid_t child = fork();
	CHECK(child >= 0);
	start = now_ms();
	int n = recv(fd, data, child ? 64 : 65, 0);
	int timed_out = n == -1 && errno == EAGAIN && now_ms() - start >= 480;
	if (!child)
		_exit(n == 31 ? 0 : timed_out ? 1 : 2);
	CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status));
	CHECK((n == 31 && WEXITSTATUS(status) == 1) || (timed_out && !WEXITSTATUS(status)));
	CHECK(!close(fd));
	return 0;
}

static int epoll_interest(int ep, int op, int fd, unsigned events)
{
	struct epoll_event ev = {.events = events, .data.fd = fd};
	return epoll_ctl(ep, op, fd, &ev);
}

static int select_readable(int fd, int ready)
{
	fd_set set;
	struct timeval timeout = {0};

	FD_ZERO(&set);
	FD_SET(fd, &set);
	CHECK(select(fd + 1, &set, NULL, NULL, &timeout) == ready);
	CHECK(!!FD_ISSET(fd, &set) == ready);
	return 0;
}

/* Queue the signal while blocked. Each wait atomically unblocks it and
 * must restore the original mask when the handler returns. */
static int masked_waits(int ep, int fd)
{
	struct sigaction sa = {.sa_handler = alarm_handler};
	sigset_t block, saved, during, after;
	struct pollfd p = {.fd = fd, .events = POLLIN};
	struct epoll_event ev;

	CHECK(!sigaction(SIGALRM, &sa, NULL));
	sigemptyset(&block);
	sigaddset(&block, SIGALRM);
	CHECK(!sigprocmask(SIG_BLOCK, &block, &saved));
	during = saved;
	sigdelset(&during, SIGALRM);
	sigaddset(&during, SIGUSR1);
	for (int i = 0; i < 3; ++i) {
		struct timespec timeout = {.tv_sec = 1};
		fd_set set;
		FD_ZERO(&set);
		FD_SET(fd, &set);
		alarms = 0;
		CHECK(!kill(getpid(), SIGALRM) && !alarms);
		if (i == 0)
			CHECK(pselect(fd + 1, &set, NULL, NULL, &timeout, &during) == -1 && errno == EINTR);
		else if (i == 1)
			CHECK(ppoll(&p, 1, &timeout, &during) == -1 && errno == EINTR);
		else
			CHECK(epoll_pwait(ep, &ev, 1, 1000, &during) == -1 && errno == EINTR);
		CHECK(alarms == 1 && !sigprocmask(SIG_BLOCK, NULL, &after));
		CHECK(sigismember(&after, SIGALRM) == 1);
		CHECK(sigismember(&after, SIGUSR1) == sigismember(&saved, SIGUSR1));
	}
	CHECK(!sigprocmask(SIG_SETMASK, &saved, NULL));
	return 0;
}

static int epoll_probe(void)
{
	int fd, port, pair[2], p[2], ep = epoll_create1(0);
	int efd = eventfd(0, EFD_NONBLOCK);
	struct epoll_event ev[5];
	char data[4097];
	uint64_t n = 1;

	CHECK(ep >= 0 && efd >= 0 && !pipe(p));
	CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
	CHECK(!bound_udp(&fd, &port));
	/* Inject before ADD. No preliminary poll, FIONREAD or receive. */
	CHECK(!barrier("epoll", port));
	CHECK(!epoll_interest(ep, EPOLL_CTL_ADD, fd, EPOLLIN));
	CHECK(epoll_wait(ep, ev, 5, 3000) == 1 && ev[0].data.fd == fd && ev[0].events == EPOLLIN);
	CHECK(!select_readable(fd, 1));
	CHECK(recv(fd, data, 1, MSG_PEEK) == 1);
	int timer = timer_once();
	int fds[] = {fd, pair[0], p[0], efd, timer};
	for (int i = 1; i < 5; ++i)
		CHECK(!epoll_interest(ep, EPOLL_CTL_ADD, fds[i], EPOLLIN));
	CHECK(write(pair[1], "a", 1) == 1 && write(p[1], "b", 1) == 1);
	CHECK(write(efd, &n, sizeof(n)) == sizeof(n));
	int seen = 0;
	while (seen != 31) {
		memset(ev, 0xcc, sizeof(ev));
		int count = epoll_wait(ep, ev, 5, 3000);
		CHECK(count > 0);
		for (int i = 0; i < count; ++i) {
			int index = 0;
			while (index < 5 && fds[index] != ev[i].data.fd)
				++index;
			if (index == 5 || (seen & (1 << index)) || ev[i].events != EPOLLIN) {
				fprintf(stderr, "epoll stride=%zu count=%d index=%d seen=%x fds=%d,%d,%d,%d,%d raw=",
					sizeof(*ev), count, i, seen, fds[0], fds[1], fds[2], fds[3], fds[4]);
				for (size_t j = 0; j < sizeof(ev); ++j)
					fprintf(stderr, "%02x", ((unsigned char *)ev)[j]);
				fputc('\n', stderr);
			}
			CHECK(index < 5 && !(seen & (1 << index)) && ev[i].events == EPOLLIN);
			seen |= 1 << index;
			if (!index)
				CHECK(recv(fd, data, sizeof(data), 0) == sizeof(data));
			else if (index < 3)
				CHECK(read(fds[index], data, 1) == 1 && data[0] == 'a' + index - 1);
			else
				CHECK(read(fds[index], &n, sizeof(n)) == sizeof(n) && n == 1);
		}
	}
	CHECK(!select_readable(fd, 0) && !epoll_wait(ep, ev, 5, 20));
	CHECK(!masked_waits(ep, fd));
	CHECK(!epoll_interest(ep, EPOLL_CTL_MOD, fd, EPOLLIN | EPOLLET));
	for (int i = 0; i < 2; ++i) {
		printf("kwsock edge %d\n", i);
		fflush(stdout);
		CHECK(epoll_wait(ep, ev, 5, 3000) == 1 && ev[0].data.fd == fd);
		CHECK(recv(fd, data, 1, MSG_PEEK) == 1 && !epoll_wait(ep, ev, 5, 20));
		CHECK(recv(fd, data, sizeof(data), 0) == 31 && !epoll_wait(ep, ev, 5, 0));
	}
	CHECK(!epoll_interest(ep, EPOLL_CTL_MOD, fd, EPOLLIN | EPOLLONESHOT));
	CHECK(!barrier("oneshot", 1));
	CHECK(epoll_wait(ep, ev, 5, 3000) == 1 && ev[0].data.fd == fd);
	CHECK(!epoll_wait(ep, ev, 5, 20));
	CHECK(!epoll_interest(ep, EPOLL_CTL_MOD, fd, EPOLLIN | EPOLLONESHOT));
	CHECK(epoll_wait(ep, ev, 5, 0) == 1 && ev[0].data.fd == fd);
	CHECK(recv(fd, data, sizeof(data), 0) == 17);
	CHECK(!close(ep) && !close(pair[1]) && !close(p[1]));
	for (int i = 0; i < 5; ++i)
		CHECK(!close(fds[i]));
	return 0;
}

#include "kwsock_tcp.h"
#include "kwsock_close.h"
#include "kwsock_server.h"
#include "kwsock_udp.h"
#include "kwsock_options.h"
#include "kwsock_io.h"
#include "kwsock_netns.h"
#include "kwsock_exec.h"
#include "kwsock_smp.h"
#include "kwsock_isolation.h"
#include "kwsock_ipv6.h"
#include "kwsock_interfaces.h"
#include "kwsock_dns.h"

/* A delayed SEND result on CPU 1 must preserve both its byte count
 * and the newer readable state already delivered on another CPU. */
static int order_probe(void)
{
	int fd, port, status;
	char data[137], reply[16];
	CHECK(!smp_pin(0) && !bound_udp(&fd, &port));
	printf("kwsock order-port %d\n", port);
	fflush(stdout);
	CHECK(fgets(reply, sizeof(reply), stdin));
	port = atoi(reply);
	CHECK(port > 0 && port <= 65535);
	struct sockaddr_in peer = {.sin_family = AF_INET, .sin_port = htons(port),
				   .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	pid_t child = fork();
	CHECK(child >= 0);
	if (!child) {
		memset(data, 'S', sizeof(data));
		_exit(smp_pin(1) || sendto(fd, data, sizeof(data), 0, (void *)&peer,
					    sizeof(peer)) != sizeof(data));
	}
	struct pollfd p = {.fd = fd, .events = POLLIN};
	CHECK(poll(&p, 1, 10000) == 1 && p.revents == POLLIN);
	CHECK(waitpid(child, &status, 0) == child && !status);
	CHECK(poll(&p, 1, 0) == 1 && p.revents == POLLIN);
	CHECK(recv(fd, data, sizeof(data), MSG_DONTWAIT) == 17);
	for (int i = 0; i < 17; i++)
		CHECK(data[i] == 'R');
	CHECK(!poll(&p, 1, 0) && !close(fd));
	return 0;
}

static int probe(const char *name)
{
	if (!strcmp(name, "guest"))
		return current_backend() != GUEST_NET;
	if (!strcmp(name, "disabled") || !strcmp(name, "irq-fail")) {
		int expected = !strcmp(name, "disabled") ? EOPNOTSUPP : ENXIO;
		CHECK(network_setup() == -1 && errno == expected);
		CHECK(current_backend() == GUEST_NET);
		return 0;
	}
	CHECK(!network_setup());
	if (!strcmp(name, "interfaces"))
		return interfaces_probe(AF_UNIX);
	if (!strcmp(name, "dns"))
		return dns_probe();
	if (!strcmp(name, "ipv6"))
		return ipv6_probe();
	if (!strncmp(name, "iso-", 4))
		return isolation_probe(name);
	if (!strcmp(name, "smp"))
		return smp_probe();
	if (!strcmp(name, "order"))
		return order_probe();
	if (!strcmp(name, "netns"))
		return netns_probe();
	if (!strcmp(name, "exec"))
		return exec_probe();
	if (!strcmp(name, "io"))
		return io_probe();
	if (!strcmp(name, "options"))
		return options_probe();
	if (!strcmp(name, "unreachable"))
		return unreachable_probe();
	if (!strcmp(name, "datagram") || !strcmp(name, "datagram-data"))
		return datagram_probe(!strcmp(name, "datagram-data"));
	if (!strcmp(name, "server") || !strcmp(name, "listen-denied") || !strcmp(name, "accept-denied"))
		return server_probe(name);
	if (!strcmp(name, "close") || !strcmp(name, "early-close"))
		return close_probe(!strcmp(name, "early-close"));
	if (!strcmp(name, "tcp") || !strcmp(name, "connect"))
		return tcp_probe(name);
	if (!strcmp(name, "blocking"))
		return blocking();
	if (!strcmp(name, "epoll"))
		return epoll_probe();
	if (!strncmp(name, "udp", 3))
		return udp(name);
	if (!strcmp(name, "events"))
		return events();
	if (!strcmp(name, "arm-fail")) {
		int error = ENOMEM;

		CHECK(!enter_hostnet());
		CHECK(socket(AF_INET, SOCK_DGRAM, 0) == -1 && errno == error);
		CHECK(!enter_guestnet());
		int fd = socket(AF_INET, SOCK_DGRAM, 0);
		CHECK(fd >= 0 && !close(fd));
		return 0;
	}
	int first = socket(AF_INET, SOCK_STREAM, 0);
	int pair[2];

	CHECK(first >= 0 && !enter_hostnet());
	CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
	CHECK(!close(pair[0]) && !close(pair[1]));
	CHECK(socket(AF_INET, SOCK_DGRAM | 0x10000000, 0) == -1 && errno == EINVAL);
	CHECK(!strcmp(name, "objects"));
	int tcp = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	int udp = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
	CHECK(tcp >= 0 && udp >= 0);
	CHECK(fcntl(tcp, F_GETFD) == FD_CLOEXEC && (fcntl(tcp, F_GETFL) & O_NONBLOCK));
	CHECK(!fcntl(udp, F_GETFD) && !(fcntl(udp, F_GETFL) & O_NONBLOCK));
	CHECK(option(tcp, SO_DOMAIN) == AF_INET && option(tcp, SO_PROTOCOL) == IPPROTO_TCP);
	CHECK(option(udp, SO_TYPE) == SOCK_DGRAM && option(udp, SO_PROTOCOL) == IPPROTO_UDP);
	CHECK(!enter_guestnet());
	int last = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(last >= 0 && !barrier("open", 2));
	CHECK(!close(first) && !close(last));
	CHECK(!aliases(tcp, udp));
	CHECK(!enter_hostnet() && !rollback() && !socket_growth());
	/* Halt with outstanding handles so detach has to clean them up. */
	CHECK(!enter_hostnet());
	CHECK(socket(AF_INET, SOCK_STREAM, 0) >= 0);
	CHECK(socket(AF_INET, SOCK_DGRAM, 0) >= 0);
	return 0;
}

int main(int argc, char **argv)
{
	if (argc == 5 && !strcmp(argv[1], "exec-check"))
		_exit(exec_check(argv));
	if (argc == 4 && !strcmp(argv[1], "inherited"))
		_exit(inherited(atoi(argv[2]), atoi(argv[3])));
	const char *name = argc == 2 ? argv[1] : "objects";
	int rc = probe(name);

	printf("kwsock %s %s\n", name, rc == 75 ? "TIMEOUT" : rc ? "FAIL" : "PASS");
	fflush(NULL);
	if (getpid() == 1)
		reboot(rc ? RB_HALT_SYSTEM : RB_POWER_OFF);
	return rc;
}
