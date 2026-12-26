/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once
#include <netinet/tcp.h>
#include <sys/sendfile.h>

/* A single initrd runs on every host. The launcher specifies the expected
 * policy independently of the provider's return values. */
static int byte_options(int fd)
{
	int one = 1, bad = 2, zero = 0;
	socklen_t len = sizeof(one);
	char buf[256];

	CHECK(setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &one, len) == -1 && errno == ENOPROTOOPT);
	CHECK(setsockopt(fd, IPPROTO_TCP, TCP_CORK, NULL, len) == -1 && errno == EFAULT);
	static unsigned char large[65537];
	socklen_t capacity = sizeof(large);
	memcpy(large, &one, sizeof(one));
	CHECK(!setsockopt(fd, IPPROTO_TCP, TCP_CORK, large, 65536));
	if (setsockopt(fd, IPPROTO_TCP, TCP_CORK, large, sizeof(large)))
		CHECK(errno == EINVAL && getenv("KW_TEST_NATIVE"));
	large[sizeof(one)] = 0x5a;
	CHECK(!getsockopt(fd, IPPROTO_TCP, TCP_CORK, large, &capacity));
	CHECK(capacity == sizeof(one) && large[sizeof(one)] == 0x5a);
	CHECK(setsockopt(fd, IPPROTO_TCP, TCP_CORK, &one, 1) == -1 && errno == EINVAL);
	CHECK(!setsockopt(fd, IPPROTO_TCP, TCP_CORK, &one, len));
	int value = -1;
	CHECK(!getsockopt(fd, IPPROTO_TCP, TCP_CORK, &value, &len) && len == sizeof(value));
	CHECK(!setsockopt(fd, IPPROTO_TCP, TCP_CORK, &zero, len));
	CHECK(!setsockopt(fd, IPPROTO_TCP, TCP_QUICKACK, &one, len));
	CHECK(setsockopt(fd, IPPROTO_TCP, 17 /* TCP_THIN_DUPACK */, &bad, len) == -1 && errno == EINVAL);
	CHECK(!setsockopt(fd, IPPROTO_TCP, 17, &one, len));
	CHECK(!setsockopt(fd, SOL_SOCKET, 14 /* SO_BSDCOMPAT */, &one, len));
	CHECK(!setsockopt(fd, SOL_SOCKET, 53 /* SO_CNX_ADVICE */, &one, len));
	CHECK(option(fd, 53) == -1 && errno == ENOPROTOOPT);
	CHECK(!setsockopt(fd, SOL_SOCKET, 46 /* SO_BUSY_POLL */, &zero, len));
	CHECK(!setsockopt(fd, SOL_SOCKET, 40 /* SO_RXQ_OVFL */, &one, len));
	if (!getenv("KW_TEST_LINUX_HOST")) {
		CHECK(option(fd, 40) == 0);
		CHECK(setsockopt(fd, SOL_SOCKET, SO_TIMESTAMP, &one, len) == -1 && errno == ENOPROTOOPT);
		CHECK(setsockopt(fd, IPPROTO_IP, IP_PKTINFO, &one, len) == -1 && errno == ENOPROTOOPT);
		CHECK(value == 0);
		CHECK(setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, len) == -1 && errno == ENOPROTOOPT);
		CHECK(getsockopt(fd, IPPROTO_TCP, TCP_INFO, buf, &len) == -1 && errno == ENOPROTOOPT);
		puts("kwsock portable option policy");
		return 0;
	}
	CHECK(value == 1);
	CHECK(option(fd, 40) == 1);
	CHECK(!setsockopt(fd, SOL_SOCKET, SO_TIMESTAMP, &one, len));
	CHECK(option(fd, SO_TIMESTAMP) == 1);
	CHECK(!setsockopt(fd, IPPROTO_IP, IP_PKTINFO, &one, len));
	CHECK(!getsockopt(fd, IPPROTO_IP, IP_PKTINFO, &value, &len) && value == 1);
	CHECK(!setsockopt(fd, IPPROTO_TCP, 36 /* TCP_INQ */, &one, len));
	CHECK(!getsockopt(fd, IPPROTO_TCP, 36, &value, &len) && value == 1);
	CHECK(!setsockopt(fd, IPPROTO_TCP, 36, &zero, len));
	CHECK(!setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, len) && option(fd, SO_REUSEPORT) == 1);
	CHECK(!setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &zero, len));
	value = 73;
	CHECK(!setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &value, len));
	CHECK(!getsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &value, &len) && value == 73);
	CHECK(setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &zero, len) == -1 && errno == EINVAL);
	CHECK(getsockopt(fd, IPPROTO_TCP, TCP_INFO, NULL, &len) == -1 && errno == EFAULT);
	len = 0;
	CHECK(!getsockopt(fd, IPPROTO_TCP, TCP_INFO, NULL, &len) && !len);
	memset(buf, 42, sizeof(buf));
	len = 7;
	CHECK(!getsockopt(fd, IPPROTO_TCP, TCP_INFO, buf, &len) && len == 7 && buf[7] == 42);
	len = sizeof(buf);
	CHECK(!getsockopt(fd, IPPROTO_TCP, TCP_INFO, buf, &len) && len > 32 && len <= sizeof(buf));
	len = sizeof(buf);
	CHECK(!getsockopt(fd, IPPROTO_TCP, TCP_CONGESTION, buf, &len));
	CHECK(len > 1 && len < sizeof(buf) && buf[0] && memchr(buf, 0, len));
	CHECK(!setsockopt(fd, IPPROTO_TCP, TCP_CONGESTION, buf, strlen(buf)));
	printf("kwsock Linux TCP_CONGESTION=%s optlen=%u\n", buf, (unsigned)len);
	return 0;
}

static int socket_options(int fd, int reject_disable)
{
	int one = 1, zero = 0, value = 2;
	socklen_t len = sizeof(value);
	struct linger ling = {1, 1};

	CHECK(!setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one)));
	CHECK(option(fd, SO_KEEPALIVE) == 1);
	CHECK(!setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)));
	CHECK(!getsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &value, &len) && value == 1);
	/* Preserve the caller's length on both sides of the small-buffer cutoff. */
	unsigned char opt[65] = {1};

	CHECK(!setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, opt, sizeof(opt)));
	len = sizeof(opt);
	memset(opt, 0x5a, sizeof(opt));
	CHECK(!getsockopt(fd, SOL_SOCKET, SO_REUSEADDR, opt, &len));
	CHECK(len == sizeof(one) && !memcmp(opt, &one, len) && opt[len] == 0x5a);
	len = 0;
	CHECK(!getsockopt(fd, SOL_SOCKET, SO_REUSEADDR, NULL, &len) && !len);
	len = sizeof(value);
	CHECK(option(fd, SO_REUSEADDR) == 1);
	/* The C host rejects this particular SETOPT before calling the provider. */
	if (reject_disable) {
		CHECK(setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &zero, sizeof(zero)) == -1 && errno == EACCES);
		CHECK(option(fd, SO_REUSEADDR) == 1);
	} else {
		CHECK(!setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &zero, sizeof(zero)));
		CHECK(option(fd, SO_REUSEADDR) == 0);
	}
	CHECK(!setsockopt(fd, SOL_SOCKET, SO_RCVLOWAT, &one, sizeof(one)));
	value = 2;
	CHECK(setsockopt(fd, SOL_SOCKET, SO_RCVLOWAT, &value, len) == -1 && errno == EOPNOTSUPP);
	CHECK(option(fd, SO_RCVLOWAT) == 1);
	CHECK(!byte_options(fd));
	CHECK(option(fd, 12345) == -1 && errno == ENOPROTOOPT);
	CHECK(setsockopt(fd, IPPROTO_TCP, 12345, &one, len) == -1 && errno == ENOPROTOOPT);
	CHECK(setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &zero, 1) == -1 && errno == EINVAL);
	CHECK(setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, NULL, len) == -1 && errno == EFAULT);
	CHECK(getsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, NULL, &len) == -1 && errno == EFAULT);
	len = 1;
	value = 0x12345600;
	CHECK(!getsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &value, &len));
	CHECK(len == 1 && value == 0x12345601);
	len = sizeof(ling) - 1;
	CHECK(setsockopt(fd, SOL_SOCKET, SO_LINGER, &ling, len) == -1 && errno == EINVAL);
	len = sizeof(ling);
	CHECK(setsockopt(fd, SOL_SOCKET, SO_LINGER, &ling, len) == -1 && errno == EOPNOTSUPP);
	CHECK(!getsockopt(fd, SOL_SOCKET, SO_LINGER, &ling, &len) && !ling.l_onoff);
	CHECK(len == sizeof(ling));
	return 0;
}

#ifndef KW_SOCKET_OPTIONS_ONLY
static int splice_probe(int from, int to)
{
	enum { PAGE = 4096, SIZE = 2 * 1024 * 1024 };
	unsigned char page[PAGE], buf[PAGE];
	off_t pos = 13;
	int pipefd[2];
	int file = open("/kwsock-sendfile", O_CREAT | O_EXCL | O_RDWR, 0600);

	CHECK(file >= 0 && !unlink("/kwsock-sendfile"));
	for (int i = 0; i < PAGE; ++i)
		page[i] = (unsigned char)(i ^ (i >> 8));
	for (int i = 0; i < SIZE; i += PAGE)
		CHECK(write(file, page, PAGE) == PAGE);
	CHECK(!lseek(file, 0, SEEK_SET));
	CHECK(!fcntl(from, F_SETFL, O_NONBLOCK));
	ssize_t n = sendfile(from, file, &pos, SIZE - pos);
	CHECK(n > 0 && n < SIZE - 13 && pos == n + 13);
	CHECK(!lseek(file, 0, SEEK_CUR));
	printf("kwsock sendfile short=%zd offset=%lld\n", n, (long long)pos);
	for (ssize_t i = 0; i < n;) {
		int bytes = read(to, buf, n - i > PAGE ? PAGE : n - i);
		CHECK(bytes > 0);
		for (int j = 0; j < bytes; ++j)
			CHECK(buf[j] == page[(13 + i + j) % PAGE]);
		i += bytes;
	}
	CHECK(!fcntl(from, F_SETFL, 0));
	CHECK(sendfile(from, file, &pos, 1) == 1 && pos == n + 14);
	CHECK(read(to, buf, 1) == 1 && buf[0] == page[(pos - 1) % PAGE]);
	CHECK(lseek(file, SIZE - 31, SEEK_SET) == SIZE - 31);
	CHECK(sendfile(from, file, NULL, PAGE) == 31 && lseek(file, 0, SEEK_CUR) == SIZE);
	CHECK(!sendfile(from, file, NULL, PAGE) && !close(file));
	CHECK(recv(to, buf, 31, MSG_WAITALL) == 31 && !memcmp(buf, page + PAGE - 31, 31));
	CHECK(!pipe(pipefd));
	CHECK(write(pipefd[1], page, PAGE) == PAGE);
	CHECK(splice(pipefd[0], NULL, from, NULL, PAGE, 0) == PAGE);
	CHECK(!shutdown(from, SHUT_WR));
	for (int i = 0; i < PAGE;) {
		int count = splice(to, NULL, pipefd[1], NULL, PAGE - i, 0);
		CHECK(count > 0 && read(pipefd[0], buf, count) == count);
		CHECK(!memcmp(buf, page + i, count));
		i += count;
	}
	CHECK(!splice(to, NULL, pipefd[1], NULL, 1, 0));
	CHECK(!close(pipefd[0]) && !close(pipefd[1]));
	return 0;
}

static int options_probe(void)
{
	struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	int server = tcp_socket(0);
	int size = 16384;

	CHECK(server >= 0 && !socket_options(server, 1));
	CHECK(!setsockopt(server, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size)));
	CHECK(option(server, SO_RCVBUF) >= size);
	CHECK(!server_bind(server, &addr) && !listen(server, 4));
	for (int reset = 0; reset <= 1; ++reset) {
		int client = tcp_socket(0);
		CHECK(client >= 0 && !setsockopt(client, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size)));
		CHECK(option(client, SO_SNDBUF) >= size);
		CHECK(!connect(client, (void *)&addr, sizeof(addr)));
		int accepted = accept(server, NULL, NULL);
		CHECK(accepted >= 0 && !timeout_ms(accepted, SO_RCVTIMEO, 5000));
		struct linger ling = {reset, 0};
		socklen_t len = sizeof(ling);
		CHECK(!setsockopt(client, SOL_SOCKET, SO_LINGER, &ling, len));
		ling = (struct linger){-1, -1};
		CHECK(!getsockopt(client, SOL_SOCKET, SO_LINGER, &ling, &len));
		CHECK(ling.l_onoff == reset && !ling.l_linger && len == sizeof(ling));
		if (!reset)
			CHECK(!splice_probe(client, accepted));
		CHECK(!close(client));
		char data;
		if (reset)
			CHECK(read(accepted, &data, 1) == -1 && errno == ECONNRESET);
		else
			CHECK(!read(accepted, &data, 1));
		CHECK(!close(accepted));
	}
	CHECK(!close(server));
	return 0;
}
#endif
