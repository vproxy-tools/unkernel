/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once

/* The exec child inherits these three descriptors, but neither the extra
 * alias nor the separately opened file with close-on-exec set. */
enum { INH_FILE = 40, INH_DIR, INH_GUEST, INH_ALIAS, INH_PRIVATE };

static int inherit_step(int host, int dir, int guest, int index)
{
	struct stat st;
	struct dirent d;
	char byte;
	CHECK(lseek(host, 0, SEEK_CUR) == index && lseek(guest, 0, SEEK_CUR) == index);
	CHECK(read(host, &byte, 1) == 1 && byte == "host"[index]);
	CHECK(read(guest, &byte, 1) == 1 && byte == "guest"[index]);
	/* Each name in this fixture fits one 24-byte Linux dirent64 record.
	 * Do not assume any particular order of the host directory entries. */
	CHECK(lseek(dir, 0, SEEK_CUR) == index);
	CHECK(syscall(SYS_getdents64, dir, &d, 24) == 24);
	CHECK(d.d_reclen == 24 && d.d_off == index + 1 && memchr(d.d_name, 0, 5));
	CHECK(!fstatat(dir, d.d_name, &st, AT_SYMLINK_NOFOLLOW) && st.st_ino == d.d_ino);
	return 0;
}

static int inherit_rights(int channel, int fds[3], int send)
{
	union {
		struct cmsghdr align;
		unsigned char bytes[CMSG_SPACE(3 * sizeof(int))];
	} control = {0};
	char byte = send ? 'F' : 0;
	struct iovec vec = {&byte, 1};
	struct msghdr msg = {
		.msg_iov = &vec, .msg_iovlen = 1,
		.msg_control = control.bytes, .msg_controllen = sizeof(control.bytes),
	};
	struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
	if (send) {
		c->cmsg_level = SOL_SOCKET;
		c->cmsg_type = SCM_RIGHTS;
		c->cmsg_len = CMSG_LEN(3 * sizeof(int));
		memcpy(CMSG_DATA(c), fds, 3 * sizeof(int));
		CHECK(sendmsg(channel, &msg, 0) == 1);
	} else {
		CHECK(recvmsg(channel, &msg, MSG_CMSG_CLOEXEC) == 1 && byte == 'F');
		CHECK(!(msg.msg_flags & MSG_CTRUNC) && CMSG_FIRSTHDR(&msg) == c);
		CHECK(c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS);
		CHECK(c->cmsg_len == CMSG_LEN(3 * sizeof(int)));
		memcpy(fds, CMSG_DATA(c), 3 * sizeof(int));
		for (int i = 0; i < 3; ++i)
			CHECK(fcntl(fds[i], F_GETFD) == FD_CLOEXEC);
	}
	return 0;
}

static int inherit_sender(int channel, int fds[3])
{
	char byte;
	CHECK(read(channel, &byte, 1) == 1 && byte == '+');
	CHECK(!inherit_step(fds[0], fds[1], fds[2], 1));
	/* This additional Host object must be released by task exit alone. */
	CHECK(openat(fds[1], "sub", O_DIRECTORY | O_RDONLY) >= 0);
	CHECK(!inherit_rights(channel, fds, 1));
	kill(getpid(), SIGKILL);
	return 1;
}

static int inherit_transfer(int fds[3])
{
	int pair[2], status;
	CHECK(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair));
	pid_t child = fork();
	CHECK(child >= 0);
	if (!child)
		_exit(close(pair[0]) || inherit_sender(pair[1], fds));
	CHECK(!close(pair[1]));
	for (int i = 0; i < 3; ++i)
		CHECK(!close(fds[i]));
	CHECK(write(pair[0], "+", 1) == 1);
	CHECK(waitpid(child, &status, 0) == child && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
	/* Only the queued message now owns these three open descriptions. */
	CHECK(!inherit_rights(pair[0], fds, 0) && !close(pair[0]));
	CHECK(!inherit_step(fds[0], fds[1], fds[2], 2));
	for (int i = 0; i < 3; ++i) {
		int target = INH_FILE + i;
		CHECK(dup2(fds[i], target) == target && !fcntl(target, F_GETFD));
		CHECK(!close(fds[i]));
	}
	return 0;
}

static int inherit_exec(int argc, char **argv)
{
	struct stat host, guest, st;
	char path[PATH_MAX];
	CHECK(argc == 3 && !strcmp(argv[1], "inherit-exec"));
	CHECK(fcntl(INH_ALIAS, F_GETFD) == -1 && errno == EBADF);
	CHECK(fcntl(INH_PRIVATE, F_GETFD) == -1 && errno == EBADF);
	CHECK(!fcntl(INH_FILE, F_GETFD) && !fcntl(INH_DIR, F_GETFD) && !fcntl(INH_GUEST, F_GETFD));
	CHECK(!fstat(INH_FILE, &host) && !fstat(INH_GUEST, &guest) && host.st_dev != guest.st_dev);
	/* Guest cwd and explicit mounted paths both survive exec. */
	CHECK(!path_join(path, argv[2], "same"));
	CHECK(!stat(path, &st) && !same_stat(&st, &host));
	CHECK(!stat("same", &st) && !same_stat(&st, &guest));
	CHECK(!fstatat(INH_DIR, "same", &st, 0) && !same_stat(&st, &host));
	CHECK(!inherit_step(INH_FILE, INH_DIR, INH_GUEST, 3));
	return 0;
}

static int inherit_launch(const char *fixture)
{
	int status;
	CHECK(fcntl(INH_FILE, F_DUPFD_CLOEXEC, INH_ALIAS) == INH_ALIAS);
	pid_t child = fork();
	CHECK(child >= 0);
	if (!child) {
		int fd = openat(INH_DIR, "same", O_RDONLY | O_CLOEXEC);
		if (fd < 0 || dup3(fd, INH_PRIVATE, O_CLOEXEC) != INH_PRIVATE ||
		    close(fd))
			_exit(2);
		execl("/usr/bin/kwfile-test", "kwfile-test", "inherit-exec", fixture, (char *)NULL);
		_exit(3);
	}
	CHECK(waitpid(child, &status, 0) == child && !status);
	char byte;
	CHECK(fcntl(INH_ALIAS, F_GETFD) == FD_CLOEXEC && lseek(INH_ALIAS, 0, SEEK_CUR) == 4);
	CHECK(!read(INH_FILE, &byte, 1) && lseek(INH_DIR, 0, SEEK_CUR) == 4);
	CHECK(read(INH_GUEST, &byte, 1) == 1 && byte == 't');
	CHECK(!close(INH_FILE) && !close(INH_GUEST) && !close(INH_DIR));
	CHECK(pread(INH_ALIAS, &byte, 1, 0) == 1 && byte == 'h' && !close(INH_ALIAS));
	return 0;
}

static int inherit_probe(const char *fixture)
{
	int guest, fds[3];
	CHECK(!guest_fixture(fixture, &guest));
	fds[2] = openat(guest, "same", O_RDONLY);
	CHECK(fds[2] >= 0);
	fds[1] = open(fixture, O_DIRECTORY | O_RDONLY);
	fds[0] = openat(fds[1], "same", O_RDONLY);
	CHECK(fds[0] >= 0 && fds[1] >= 0);
	int alias = dup(fds[0]);
	CHECK(alias >= 0 && !inherit_step(alias, fds[1], fds[2], 0) && !close(alias));
	CHECK(!inherit_transfer(fds) && !inherit_launch(fixture));
	CHECK(!guest_finish(guest) && !chdir("/bin"));
	return 0;
}
