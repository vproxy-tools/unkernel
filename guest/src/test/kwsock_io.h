/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once

#include <limits.h>
#include <sys/uio.h>

static int io_ready(int ep, int fd, int ready)
{
	struct timespec timeout = {.tv_sec = ready ? 3 : 0};
	struct pollfd p = {.fd = fd, .events = POLLIN};
	struct epoll_event event;
	sigset_t mask;
	fd_set set;

	sigemptyset(&mask);
	sigaddset(&mask, SIGUSR1);
	FD_ZERO(&set);
	FD_SET(fd, &set);
	CHECK(pselect(fd + 1, &set, NULL, NULL, &timeout, &mask) == ready);
	CHECK(!!FD_ISSET(fd, &set) == ready);
	CHECK(ppoll(&p, 1, &timeout, &mask) == ready && p.revents == (ready ? POLLIN : 0));
	CHECK(epoll_pwait(ep, &event, 1, ready ? 3000 : 0, &mask) == ready);
	CHECK(!ready || (event.data.fd == fd && event.events == EPOLLIN));
	return 0;
}

static int io_nonblock(int fd)
{
	int copy = dup(fd), flags = fcntl(fd, F_GETFL);
	int on = 1, off = 0;
	char byte;

	CHECK(copy >= 0 && flags >= 0 && !(flags & O_NONBLOCK));
	CHECK(recv(fd, &byte, 1, MSG_DONTWAIT) == -1 && errno == EAGAIN);
	CHECK(fcntl(copy, F_GETFL) == flags);
	CHECK(!ioctl(copy, FIONBIO, &on) && fcntl(fd, F_GETFL) == (flags | O_NONBLOCK));
	CHECK(read(fd, &byte, 1) == -1 && errno == EAGAIN);
	CHECK(!fcntl(fd, F_SETFL, flags) && fcntl(copy, F_GETFL) == flags);
	CHECK(!fcntl(fd, F_SETFL, flags | O_NONBLOCK));
	CHECK(recv(copy, &byte, 1, 0) == -1 && errno == EAGAIN);
	CHECK(!ioctl(copy, FIONBIO, &off) && fcntl(fd, F_GETFL) == flags);
	CHECK(!close(copy));
	return 0;
}

static int io_stream(void)
{
	struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	int listener = tcp_socket(0), tx = tcp_socket(0);
	CHECK(tx >= 0 && !server_bind(listener, &addr) && !listen(listener, 1));
	CHECK(!connect(tx, (void *)&addr, sizeof(addr)));
	int rx = accept(listener, NULL, NULL);
	CHECK(rx >= 0 && !close(listener) && !io_nonblock(rx));
	int ep = epoll_create1(0);
	CHECK(ep >= 0 && !epoll_interest(ep, EPOLL_CTL_ADD, rx, EPOLLIN));
	CHECK(!io_ready(ep, rx, 0));

	char data[8] = {0};
	struct iovec out[] = {{"ab", 2}, {NULL, 0}, {"cdef", 4}};
	struct iovec in[] = {{data + 4, 2}, {data, 4}};
	CHECK(writev(tx, out, 3) == 6 && !io_ready(ep, rx, 1));
	CHECK(!pending(rx, 6));
	CHECK(recv(rx, data, 1, MSG_ERRQUEUE) == -1 && errno == EAGAIN);
	CHECK(readv(rx, in, 2) == 6 && !memcmp(data, "cdefab", 6));
	CHECK(!io_ready(ep, rx, 0));
	CHECK(write(rx, "!", 1) == 1 && read(tx, data, 1) == 1 && data[0] == '!');
	CHECK(!close(ep) && !close(rx) && !close(tx));
	return 0;
}

static int io_batch(int tx, int rx, struct msghdr *unsupported)
{
	struct iovec out[] = {{"one", 3}, {"two!", 4}};
	struct mmsghdr send_batch[] = {
		{.msg_hdr = {.msg_iov = out, .msg_iovlen = 1}},
		{.msg_hdr = {.msg_iov = out + 1, .msg_iovlen = 1}},
		{.msg_hdr = *unsupported, .msg_len = 99},
	};
	char buf[8];
	struct iovec in[] = {{buf, 4}, {buf + 4, 4}};
	struct mmsghdr batch[] = {
		{.msg_hdr = {.msg_iov = in, .msg_iovlen = 1}},
		{.msg_hdr = {.msg_iov = in + 1, .msg_iovlen = IOV_MAX + 1}, .msg_len = 99},
	};

	/* On 64-bit musl sendmmsg loops over sendmsg. Exercise Linux's MSG_BATCH path. */
	CHECK(syscall(SYS_sendmmsg, tx, send_batch, 3, MSG_DONTWAIT) == 2);
	CHECK(send_batch[0].msg_len == 3 && send_batch[1].msg_len == 4 && send_batch[2].msg_len == 99);
	CHECK(syscall(SYS_sendmmsg, tx, send_batch + 2, 1, 0) == -1 && errno == EOPNOTSUPP);

	/* A bad second header leaves its datagram queued. Linux saves this
	 * error for the next recvmmsg, unlike EAGAIN after MSG_WAITFORONE. */
	CHECK(recvmmsg(rx, batch, 2, 0, NULL) == 1);
	CHECK(batch[0].msg_len == 3 && !memcmp(buf, "one", 3) && batch[1].msg_len == 99);
	batch[1].msg_hdr.msg_iovlen = 1;
	CHECK(recvmmsg(rx, batch, 2, MSG_DONTWAIT, NULL) == -1 && errno == EMSGSIZE);
	CHECK(recvmmsg(rx, batch, 2, MSG_WAITFORONE, NULL) == 1);
	CHECK(batch[0].msg_len == 4 && !memcmp(buf, "two!", 4) && batch[1].msg_len == 99);
	CHECK(recvmmsg(rx, batch, 2, MSG_DONTWAIT, NULL) == -1 && errno == EAGAIN);
	return 0;
}

static int io_probe(void)
{
	CHECK(!io_stream());
	int rx, tx, port, source;
	CHECK(!bound_udp(&rx, &port) && !bound_udp(&tx, &source));
	struct sockaddr_in addr = {
		.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK), .sin_port = htons(port),
	};
	struct sockaddr_in from = {0};
	char data[8] = {0};
	struct iovec out[] = {{"a\0", 2}, {"xyz", 3}};
	struct iovec in[] = {{data, 1}, {data + 1, sizeof(data) - 1}};
	struct msghdr msg = {
		.msg_name = &addr, .msg_namelen = sizeof(addr), .msg_iov = out, .msg_iovlen = 2,
	};
	struct msghdr reply = {
		.msg_name = &from, .msg_namelen = sizeof(from), .msg_iov = in, .msg_iovlen = 2,
	};
	CHECK(sendmsg(tx, &msg, MSG_DONTWAIT) == 5 && !pending(rx, 5));
	CHECK(recvmsg(rx, &reply, MSG_ERRQUEUE) == -1 && errno == EAGAIN);
	CHECK(recvmsg(rx, &reply, MSG_OOB) == -1 && errno == EOPNOTSUPP);
	CHECK(recvmsg(rx, &reply, 0x10000000) == -1 && errno == EOPNOTSUPP);
	CHECK(recvmsg(rx, &reply, MSG_DONTWAIT) == 5 && !memcmp(data, "a\0xyz", 5));
	CHECK(!reply.msg_flags && reply.msg_namelen == sizeof(from) && from.sin_family == AF_INET);
	CHECK(from.sin_port == htons(source) && from.sin_addr.s_addr == addr.sin_addr.s_addr);

	CHECK(!connect(tx, (void *)&addr, sizeof(addr)));
	msg.msg_name = NULL;
	msg.msg_namelen = 0;
	CHECK(sendmsg(tx, &msg, MSG_OOB) == -1 && errno == EOPNOTSUPP);
	CHECK(sendmsg(tx, &msg, MSG_ZEROCOPY) == -1 && errno == EOPNOTSUPP);
	CHECK(sendmsg(tx, &msg, 0x10000000) == -1 && errno == EOPNOTSUPP);
	union {
		struct cmsghdr align;
		char bytes[CMSG_SPACE(sizeof(int))];
	} control = {0};
	msg.msg_control = control.bytes;
	msg.msg_controllen = sizeof(control.bytes);
	struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
	c->cmsg_level = IPPROTO_IP;
	c->cmsg_type = IP_TTL;
	c->cmsg_len = CMSG_LEN(sizeof(int));
	int ttl = 42;
	memcpy(CMSG_DATA(c), &ttl, sizeof(ttl));
	CHECK(sendmsg(tx, &msg, 0) == -1 && errno == EOPNOTSUPP);
	CHECK(!io_batch(tx, rx, &msg));
	CHECK(!close(tx) && !close(rx));
	return 0;
}
