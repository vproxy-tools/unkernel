/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once

#include <pthread.h>

enum { GUEST_NET, HOST_NET };

/* Only the guest stack supports a non-default receive low water mark. */
static int socket_backend(int fd)
{
	int value = 2;

	if (fd < 0 || option(fd, SO_RCVLOWAT) != 1)
		return -1;
	if (!setsockopt(fd, SOL_SOCKET, SO_RCVLOWAT, &value, sizeof(value)))
		return option(fd, SO_RCVLOWAT) == 2 ? GUEST_NET : -1;
	return errno == EOPNOTSUPP && option(fd, SO_RCVLOWAT) == 1 ? HOST_NET : -1;
}

static int current_backend(void)
{
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	int backend = socket_backend(fd);

	return fd < 0 || close(fd) ? -1 : backend;
}

struct netns_thread {
	int expected;
	int listener;
	int accepted;
};

static void *netns_start(void *arg)
{
	struct netns_thread *t = arg;
	int initial = current_backend();

	if (initial < 0)
		return arg;
	if (initial != t->expected)
		return arg;
	if (t->listener >= 0) {
		t->accepted = accept(t->listener, NULL, NULL);
		if (socket_backend(t->accepted) != HOST_NET)
			return arg;
	}
	return NULL;
}

static int netns_spawn(int expected, int listener, int *accepted)
{
	struct netns_thread t = {.expected = expected, .listener = listener};
	pthread_t thread;
	void *result;

	CHECK(!pthread_create(&thread, NULL, netns_start, &t));
	CHECK(!pthread_join(thread, &result) && !result);
	if (accepted)
		*accepted = t.accepted;
	return 0;
}

enum { NETNS_ROUNDS = 8 };

static void *netns_setter(void *arg)
{
	pthread_barrier_t *gate = arg;
	int failed = 0;

	for (int i = 0; i < NETNS_ROUNDS; ++i) {
		pthread_barrier_wait(gate);
		if (enter_hostnet() || current_backend() != HOST_NET ||
		    enter_guestnet() || current_backend() != GUEST_NET)
			failed = 1;
		pthread_barrier_wait(gate);
	}
	return failed ? arg : NULL;
}

static int netns_race(void)
{
	pthread_barrier_t gate;
	pthread_t setter;
	int failed = 0;
	void *result;

	CHECK(!pthread_barrier_init(&gate, NULL, 2));
	CHECK(!pthread_create(&setter, NULL, netns_setter, &gate));
	for (int i = 0; i < NETNS_ROUNDS; ++i) {
		pthread_barrier_wait(&gate);
		if (netns_spawn(GUEST_NET, -1, NULL))
			failed = 1;
		pthread_barrier_wait(&gate);
		if (current_backend() != GUEST_NET)
			failed = 1;
	}
	CHECK(!pthread_join(setter, &result));
	CHECK(!pthread_barrier_destroy(&gate));
	CHECK(!failed && !result);
	return 0;
}

/* The receiver waits for the sender to exit before dequeuing the fd. */
static int netns_rights(int channel, int *fd)
{
	union {
		struct cmsghdr align;
		char bytes[CMSG_SPACE(sizeof(int))];
	} control = {0};
	char byte = *fd >= 0 ? '!' : 0;
	struct iovec iov = {&byte, 1};
	struct msghdr msg = {
		.msg_iov = &iov, .msg_iovlen = 1,
		.msg_control = control.bytes, .msg_controllen = sizeof(control.bytes),
	};
	struct cmsghdr *c = CMSG_FIRSTHDR(&msg);

	if (*fd >= 0) {
		c->cmsg_level = SOL_SOCKET;
		c->cmsg_type = SCM_RIGHTS;
		c->cmsg_len = CMSG_LEN(sizeof(int));
		memcpy(CMSG_DATA(c), fd, sizeof(int));
		CHECK(sendmsg(channel, &msg, 0) == 1);
	} else {
		CHECK(recvmsg(channel, &msg, MSG_CMSG_CLOEXEC) == 1 && byte == '!');
		CHECK(!(msg.msg_flags & MSG_CTRUNC) && CMSG_FIRSTHDR(&msg) == c);
		CHECK(c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS);
		CHECK(c->cmsg_len == CMSG_LEN(sizeof(int)));
		memcpy(fd, CMSG_DATA(c), sizeof(int));
		CHECK(fcntl(*fd, F_GETFD) == FD_CLOEXEC);
	}
	return 0;
}

static int netns_child(int listener, int channel)
{
	int accepted;
	char byte;

	CHECK(read(channel, &byte, 1) == 1 && byte == '+');
	CHECK(current_backend() == HOST_NET);
	/* Accept a host connection after switching back to the initial netns. */
	CHECK(!enter_guestnet());
	CHECK(!netns_spawn(GUEST_NET, listener, &accepted));
	CHECK(!close(listener) && !netns_rights(channel, &accepted));
	CHECK(!close(accepted) && !close(channel));
	return 0;
}

static int netns_transfer(void)
{
	struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	int pair[2], status, accepted = -1;
	int listener = socket(AF_INET, SOCK_STREAM, 0);

	CHECK(socket_backend(listener) == HOST_NET);
	CHECK(!server_bind(listener, &addr) && !listen(listener, 1));
	CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
	pid_t child = fork();
	CHECK(child >= 0);
	if (!child)
		_exit(close(pair[0]) || netns_child(listener, pair[1]));
	CHECK(!close(pair[1]) && !close(listener));
	int client = socket(AF_INET, SOCK_STREAM, 0);
	CHECK(client >= 0 && !connect(client, (void *)&addr, sizeof(addr)));
	CHECK(write(pair[0], "+", 1) == 1);
	int target = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(target >= 0 && !enter_guestnet());
	CHECK(waitpid(child, &status, 0) == child && !status);
	CHECK(!netns_rights(pair[0], &accepted) && !close(pair[0]));
	CHECK(socket_backend(accepted) == HOST_NET);
	int alias = fcntl(accepted, F_DUPFD_CLOEXEC, 32);
	CHECK(alias >= 32 && fcntl(alias, F_GETFD) == FD_CLOEXEC);
	CHECK(dup2(alias, target) == target && !fcntl(target, F_GETFD));
	CHECK(!close(alias) && !close(accepted));
	char byte;
	CHECK(!timeout_ms(client, SO_RCVTIMEO, 3000) && !timeout_ms(target, SO_RCVTIMEO, 3000));
	CHECK(write(client, "a", 1) == 1 && read(target, &byte, 1) == 1 && byte == 'a');
	CHECK(write(target, "b", 1) == 1 && read(client, &byte, 1) == 1 && byte == 'b');
	CHECK(!close(target) && read(client, &byte, 1) == 0 && !close(client));
	return 0;
}

static int netns_unprivileged(void)
{
	int pidfd = syscall(SYS_pidfd_open, getpid(), 0);
	int mnt = open("/proc/thread-self/ns/mnt", O_RDONLY | O_CLOEXEC);
	struct stat target, here;

	CHECK(pidfd >= 0 && mnt >= 0 && !fstat(host_net, &target));
	CHECK(!setgid(1000) && !setuid(1000));
	CHECK(!enter_hostnet() && !stat("/proc/thread-self/ns/net", &here));
	CHECK(here.st_ino == target.st_ino && here.st_dev == target.st_dev);
	CHECK(!enter_guestnet() && !stat("/proc/thread-self/ns/net", &here));
	CHECK(here.st_ino != target.st_ino);
	CHECK(setns(pidfd, CLONE_NEWNET) == -1 && errno == EPERM);
	CHECK(setns(mnt, 0) == -1 && errno == EPERM);
	CHECK(setns(host_net, CLONE_NEWNS) == -1 && errno == EINVAL);
	CHECK(unshare(CLONE_NEWNET) == -1 && errno == EPERM);
	return 0;
}

static int netns_probe(void)
{
	int status;
	pid_t child = fork();

	CHECK(child >= 0);
	if (!child)
		_exit(netns_unprivileged());
	CHECK(waitpid(child, &status, 0) == child && !status);
	CHECK(current_backend() == GUEST_NET && !netns_spawn(GUEST_NET, -1, NULL));
	CHECK(!netns_race());
	CHECK(!enter_hostnet() && current_backend() == HOST_NET);
	CHECK(!netns_spawn(HOST_NET, -1, NULL));
	CHECK(!unshare(CLONE_NEWNET) && current_backend() == GUEST_NET);
	CHECK(!enter_hostnet());
	CHECK(!netns_transfer());
	CHECK(current_backend() == GUEST_NET);
	return 0;
}
