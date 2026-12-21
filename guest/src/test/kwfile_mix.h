/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once

/* Run on the same CPU as the blocked child. Read a Host file into a
 * Guest file and append its contents using an independent Host open. */
static int mixed_copy(int guest, const char *leaf, const char *path, int blocked_recv)
{
	char source[PATH_MAX], data[8];
	CHECK(!path_join(source, leaf, "same"));
	int fd = open(source, O_RDONLY);
	int tmp = openat(guest, "guest-only", O_RDWR);
	CHECK(fd >= 0 && tmp >= 0 && read(fd, data, sizeof(data)) == 4 && !close(fd));
	CHECK(!memcmp(data, "host", 4) && write(tmp, data, 4) == 4);
	CHECK(pread(tmp, data, 4, 0) == 4 && !close(tmp));
	fd = open(path, O_CREAT | O_RDWR | O_APPEND, 0600);
	int size = blocked_recv ? 4 : 7;
	CHECK(fd >= 0 && write(fd, data, 4) == 4 && lseek(fd, 0, SEEK_CUR) == size);
	CHECK(pread(fd, data, sizeof(data), 0) == size && !close(fd));
	CHECK(!memcmp(data, blocked_recv ? "host" : "abchost", size));
	return 0;
}

static int mixed_probe(const char *name, const char *leaf, unsigned cpu)
{
	int closing = !strcmp(name, "mix-close"), receiving = !strcmp(name, "mix-recv");
	int overlapped = !strcmp(name, "mix-iostop");
	int guest, fd, sync[2], status;
	char path[PATH_MAX], data[8];
	struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	socklen_t len = sizeof(addr);

	CHECK(!guest_fixture(leaf, &guest) && !path_join(path, leaf, "out"));
	CHECK(!kw_new_hostnet() && !pipe(sync));
	if (receiving) {
		fd = socket(AF_INET, SOCK_DGRAM, 0);
		CHECK(fd >= 0 && !bind(fd, (void *)&addr, len));
		CHECK(!getsockname(fd, (void *)&addr, &len) && addr.sin_port);
	} else {
		fd = open(path, O_RDWR | O_CREAT | O_EXCL | (overlapped ? 0 : O_APPEND), 0600);
		CHECK(fd >= 0);
		if (closing) {
			int alias = dup(fd);
			CHECK(alias >= 0 && write(alias, "abc", 3) == 3 && !close(alias));
		}
	}
	pid_t child = fork();
	CHECK(child >= 0);
	if (!child) {
		CHECK(!on_cpu(cpu) && read(sync[0], data, 1) == 1);
		if (receiving) {
			CHECK(recv(fd, data, sizeof(data), 0) == 4 && !memcmp(data, "file", 4));
		} else if (!closing) {
			CHECK(write(fd, "abc", 3) == 3);
			/* The second writer has already advanced global EOF to 7. */
			CHECK(lseek(fd, 0, SEEK_CUR) == 3 && lseek(fd, 0, SEEK_END) == 7);
		}
		CHECK(!close(fd) && !on_cpu(cpu));
		_exit(0);
	}
	if (!receiving)
		CHECK(!close(fd)); /* The child's close will be the final one. */
	CHECK(write(sync[1], "x", 1) == 1 && !close(sync[1]) && !close(sync[0]));
	CHECK(!barrier("mixed-held"));
	struct itimerspec ts = {.it_value.tv_nsec = 20000000};
	uint64_t ticks;
	int timer = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC);
	CHECK(timer >= 0 && !timerfd_settime(timer, 0, &ts, NULL));
	CHECK(read(timer, &ticks, sizeof(ticks)) == sizeof(ticks) && ticks == 1 && !close(timer));
	CHECK(!on_cpu(cpu));
	if (!overlapped)
		CHECK(!mixed_copy(guest, leaf, path, receiving));
	if (!receiving)
		CHECK(!udp_roundtrip());
	CHECK(!on_cpu(cpu) && !waitpid(child, &status, WNOHANG));
	CHECK(!barrier("mixed-progress"));
	CHECK(strcmp(name, "mix-stop") && !overlapped);
	if (receiving)
		CHECK(sendto(fd, "file", 4, 0, (void *)&addr, len) == 4 && !close(fd));
	CHECK(waitpid(child, &status, 0) == child && !status);
	CHECK(!guest_finish(guest));
	return 0;
}
