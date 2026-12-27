/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once

#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/sysmacros.h>
#include <sys/uio.h>

enum { READ_BLOCK = 65536, PAYLOAD = 2 * READ_BLOCK + 37 };

static int check_bytes(const unsigned char *data, size_t offset, size_t size)
{
	for (size_t i = 0; i < size; ++i) {
		size_t pos = i + offset;
		CHECK(data[i] == (unsigned char)(pos * 37 + (pos >> 8) + (pos >> 16)));
	}
	return 0;
}

static int read_faults(int fd)
{
	size_t page = sysconf(_SC_PAGESIZE);
	size_t size = READ_BLOCK + 2 * page;
	unsigned char *map = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(map != MAP_FAILED);
	unsigned char *end = map + size - page;
	CHECK(!mprotect(end, page, PROT_NONE));
	CHECK(lseek(fd, 19, SEEK_SET) == 19);
	CHECK(read(fd, end, 1) == -1 && errno == EFAULT);
	CHECK(lseek(fd, 0, SEEK_CUR) == 19);
	/* The user fault lands inside the second worker buffer. Only bytes
	 * actually delivered may advance the shared position. */
	unsigned char *buf = end - READ_BLOCK - 13;
	CHECK(read(fd, buf, READ_BLOCK + 31) == READ_BLOCK + 13);
	CHECK(!check_bytes(buf, 19, READ_BLOCK + 13));
	CHECK(lseek(fd, 0, SEEK_CUR) == READ_BLOCK + 32);
	struct iovec v[] = {{map, 23}, {end, 7}};
	CHECK(preadv(fd, v, 2, 42) == 23 && !check_bytes(map, 42, 23));
	CHECK(lseek(fd, 0, SEEK_CUR) == READ_BLOCK + 32);
	CHECK(readv(fd, v, 2) == 23 && !check_bytes(map, READ_BLOCK + 32, 23));
	CHECK(lseek(fd, 0, SEEK_CUR) == READ_BLOCK + 55);
	CHECK(!munmap(map, size));
	return 0;
}

static int read_payload(int fd)
{
	struct pollfd p = { .fd = fd, .events = POLLIN };
	struct epoll_event event = { .events = EPOLLIN };
	int ep = epoll_create1(EPOLL_CLOEXEC), pipefd[2];

	CHECK(poll(&p, 1, 0) == 1 && p.revents == POLLIN);
	CHECK(ep >= 0 && epoll_ctl(ep, EPOLL_CTL_ADD, fd, &event) == -1 && errno == EPERM);
	CHECK(!close(ep));
	CHECK(mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd, 0) == MAP_FAILED && errno == ENODEV);
	unsigned char *map = mmap(NULL, READ_BLOCK + 4096, PROT_READ | PROT_WRITE,
				  MAP_PRIVATE, fd, READ_BLOCK);
	CHECK(map != MAP_FAILED && !check_bytes(map, READ_BLOCK, READ_BLOCK + 37));
	CHECK(!map[READ_BLOCK + 37] && !map[READ_BLOCK + 4095]);
	map[0] ^= 0xff;
	CHECK(!munmap(map, READ_BLOCK + 4096));
	CHECK(!pipe(pipefd));
	off_t off = 0;
	unsigned char first;
	CHECK(splice(fd, &off, pipefd[1], NULL, 1, 0) == 1 && off == 1);
	CHECK(read(pipefd[0], &first, 1) == 1 && !check_bytes(&first, 0, 1));
	CHECK(!close(pipefd[0]) && !close(pipefd[1]) && !lseek(fd, 0, SEEK_CUR));

	static unsigned char data[PAYLOAD + 1];
	struct iovec v[] = {{data, 17}, {NULL, 0}, {data + 17, READ_BLOCK},
			   {data + 17 + READ_BLOCK, sizeof(data) - 17 - READ_BLOCK}};
	int other = dup(fd);
	CHECK(other >= 0 && read(fd, NULL, 0) == 0);
	memset(data, 0xa5, sizeof(data));
	CHECK(read(fd, data, sizeof(data)) == PAYLOAD && data[PAYLOAD] == 0xa5);
	CHECK(!check_bytes(data, 0, PAYLOAD) && !read(other, data, 1));
	CHECK(lseek(other, -11, SEEK_END) == PAYLOAD - 11);
	CHECK(read(fd, data, 64) == 11 && !check_bytes(data, PAYLOAD - 11, 11));
	CHECK(lseek(fd, -PAYLOAD, SEEK_CUR) == 0);
	memset(data, 0x5a, sizeof(data));
	CHECK(readv(other, v, 4) == PAYLOAD && !check_bytes(data, 0, PAYLOAD));
	CHECK(data[PAYLOAD] == 0x5a && lseek(fd, 0, SEEK_CUR) == PAYLOAD);
	CHECK(preadv(fd, v, 4, 9) == PAYLOAD - 9 && !check_bytes(data, 9, PAYLOAD - 9));
	CHECK(pread(fd, data, 40, PAYLOAD - 3) == 3 && !check_bytes(data, PAYLOAD - 3, 3));
	CHECK(pread(fd, data, 1, -1) == -1 && errno == EINVAL);
	CHECK(lseek(fd, -1, SEEK_SET) == -1 && errno == EINVAL);
	CHECK(lseek(fd, 0, SEEK_DATA) == -1 && errno == EOPNOTSUPP);
	CHECK(lseek(other, 0, SEEK_CUR) == PAYLOAD);
	/* A truncated offset would read actual data at offset 13. */
	off_t high = (1LL << 32) + 13;
	CHECK(!pread(fd, data, 1, high) && lseek(fd, 0, SEEK_CUR) == PAYLOAD);
	CHECK(lseek(other, high, SEEK_SET) == high && !read(fd, data, 1));
	CHECK(lseek(fd, 0, SEEK_CUR) == high && !close(other));
	return read_faults(fd);
}

static int same_stat(const struct stat *a, const struct stat *b)
{
	CHECK(a->st_dev == b->st_dev && a->st_ino == b->st_ino && a->st_size == b->st_size);
	CHECK(a->st_mode == b->st_mode && a->st_nlink == b->st_nlink);
	CHECK(a->st_uid == b->st_uid && a->st_gid == b->st_gid);
	CHECK(a->st_mtim.tv_sec == b->st_mtim.tv_sec && a->st_mtim.tv_nsec == b->st_mtim.tv_nsec);
	return 0;
}

static int check_statx(int dir, const char *path, int flags, const struct stat *want)
{
	struct statx x;
	memset(&x, 0xa5, sizeof(x));
	CHECK(!syscall(SYS_statx, dir, path, flags, STATX_BASIC_STATS | STATX_BTIME, &x));
	CHECK((x.stx_mask & STATX_BASIC_STATS) == STATX_BASIC_STATS);
	CHECK(x.stx_dev_major == major(want->st_dev) && x.stx_dev_minor == minor(want->st_dev));
	CHECK(x.stx_ino == want->st_ino && x.stx_size == (uint64_t)want->st_size);
	CHECK(x.stx_nlink == want->st_nlink && x.stx_mode == want->st_mode);
	CHECK(x.stx_uid == want->st_uid && x.stx_gid == want->st_gid);
	CHECK(x.stx_mtime.tv_sec == want->st_mtim.tv_sec && x.stx_mtime.tv_nsec == want->st_mtim.tv_nsec);
	CHECK(!(x.stx_mask & STATX_BTIME) || x.stx_btime.tv_nsec < 1000000000);
	return 0;
}

static int path_stats(const char *leaf, struct stat *host, int follow_links)
{
	char path[PATH_MAX];
	struct stat target, link, follow;
	CHECK(!path_join(path, leaf, "same") && !stat(path, host));
	CHECK(S_ISREG(host->st_mode) && host->st_size == 4 && host->st_nlink == 1);
	CHECK(host->st_dev != paths.before.st_dev && !check_statx(AT_FDCWD, path, 0, host));
	CHECK(!path_join(path, leaf, "sub") && !stat(path, &target) && S_ISDIR(target.st_mode));
	CHECK(!path_join(path, leaf, "link") && !lstat(path, &link) && S_ISLNK(link.st_mode));
	CHECK(link.st_dev == host->st_dev && link.st_ino != target.st_ino);
	if (follow_links) {
		CHECK(!stat(path, &follow) && !same_stat(&target, &follow));
		CHECK(open(path, O_RDONLY | O_NOFOLLOW) == -1 && errno == ELOOP);
		int dir = open(path, O_RDONLY | O_DIRECTORY);
		CHECK(dir >= 0 && !close(dir));
	} else {
		CHECK(stat(path, &follow) == -1 && errno == EOPNOTSUPP);
	}
	CHECK(!check_statx(AT_FDCWD, path, AT_SYMLINK_NOFOLLOW, &link));
	CHECK(!path_join(path, leaf, "missing") && stat(path, &link) == -1 && errno == ENOENT);
	return 0;
}

static int stat_replies(const char *leaf, const struct stat *host)
{
	/* The driver changes only the stat-only lstat replies for "same".
	 * The final two repeat a file ID with its highest native bit flipped. */
	char path[PATH_MAX];
	struct stat st, wide;
	CHECK(!path_join(path, leaf, "same"));
	CHECK(lstat(path, &st) == -1 && errno == EOVERFLOW);
	CHECK(lstat(path, &st) == -1 && errno == EOVERFLOW);
	CHECK(!lstat(path, &wide) && wide.st_dev == host->st_dev && wide.st_ino != host->st_ino);
	CHECK(!lstat(path, &st) && !same_stat(&wide, &st));
	CHECK(!stat(path, &st) && !same_stat(host, &st));
	return 0;
}

static int read_probe(const char *name, const char *leaf)
{
	int guest, no_stat = !strcmp(name, "no-stat"), no_read = !strcmp(name, "no-read");
	struct stat host, st;
	struct statx x;
	char data[16], path[PATH_MAX];
	CHECK(!guest_fixture(leaf, &guest));
	if (!no_stat)
		CHECK(!path_stats(leaf, &host, !no_read && strcmp(name, "stat-only")));
	else
		CHECK(stat(leaf, &st) == -1 && errno == EOPNOTSUPP);
	int dir = open(leaf, O_RDONLY | O_DIRECTORY);
	if (!strcmp(name, "stat-only")) {
		CHECK(dir == -1 && errno == EOPNOTSUPP);
		CHECK(!stat(".", &st) && S_ISDIR(st.st_mode));
		CHECK(!check_statx(AT_FDCWD, "", AT_EMPTY_PATH, &st));
		CHECK(!check_statx(AT_FDCWD, NULL, AT_EMPTY_PATH, &st));
		CHECK(!stat_replies(leaf, &host));
		CHECK(chdir(leaf) == -1 && errno == EOPNOTSUPP);
		CHECK(!check_cwd(paths.guest));
		return guest_finish(guest);
	}
	CHECK(dir >= 0 && !path_join(path, leaf, "link"));
	if (no_read) {
		CHECK(readlink(path, data, sizeof(data)) == -1 && errno == EOPNOTSUPP);
	} else {
		memset(data, 0x5a, sizeof(data));
		CHECK(readlink(path, data, 2) == 2 && !memcmp(data, "su", 2) && data[2] == 0x5a);
	}
	/* From the guest cwd, an explicit host directory or file still
	 * addresses the original Host object, including empty-path lookups. */
	CHECK(!guest_copy(guest));
	int fd = openat(dir, "same", O_RDONLY);
	CHECK(fd >= 0);
	if (no_stat) {
		CHECK(fstat(fd, &st) == -1 && errno == EOPNOTSUPP);
		CHECK(syscall(SYS_statx, fd, "", AT_EMPTY_PATH, STATX_SIZE, &x) == -1 && errno == EOPNOTSUPP);
		CHECK(lseek(fd, 2, SEEK_SET) == 2 && lseek(fd, 0, SEEK_END) == -1 && errno == EOPNOTSUPP);
		CHECK(lseek(fd, 0, SEEK_CUR) == 2 && read(fd, data, 2) == 2 && !memcmp(data, "st", 2));
	} else {
		CHECK(!fstat(fd, &st) && !same_stat(&host, &st));
		CHECK(!fstatat(dir, "same", &st, 0) && !same_stat(&host, &st));
		CHECK(!fstatat(fd, "", &st, AT_EMPTY_PATH) && !same_stat(&host, &st));
		CHECK(!check_statx(fd, "", AT_EMPTY_PATH, &host));
		CHECK(!check_statx(fd, NULL, AT_EMPTY_PATH, &host));
		CHECK(!fstatat(guest, "same", &st, 0) && !same_stat(&paths.before, &st));
	}
	if (no_read) {
		CHECK(read(fd, data, 1) == -1 && errno == EOPNOTSUPP);
		CHECK(pread(fd, data, 1, 1) == -1 && errno == EOPNOTSUPP);
		/* A different group and a new descriptor must not confer READ. */
		int alias = dup(fd), status;
		CHECK(alias >= 0 && !kw_new_hostnet() && !udp_roundtrip());
		pid_t child = fork();
		CHECK(child >= 0);
		if (!child) {
			struct iovec vec[] = {{data, 1}, {data + 1, 1}};
			memset(data, 0x5a, sizeof(data));
			CHECK(readv(alias, vec, 2) == -1 && errno == EOPNOTSUPP);
			CHECK(preadv(alias, vec, 2, 1) == -1 && errno == EOPNOTSUPP);
			CHECK(data[0] == 0x5a && data[1] == 0x5a && !lseek(alias, 0, SEEK_CUR));
			_exit(0);
		}
		CHECK(!close(alias) && waitpid(child, &status, 0) == child && !status);
		CHECK(!lseek(fd, 0, SEEK_CUR) && lseek(fd, 0, SEEK_END) == 4);
	} else {
		memset(data, 0x5a, sizeof(data));
		CHECK(readlinkat(dir, "link", data, sizeof(data)) == 3 && !memcmp(data, "sub", 3));
		CHECK(data[3] == 0x5a);
		CHECK(readlinkat(dir, "same", data, sizeof(data)) == -1 && errno == EINVAL);
		CHECK(pread(fd, data, sizeof(data), 0) == 4 && !memcmp(data, "host", 4));
	}
	CHECK(!close(fd));
	if (!strcmp(name, "read")) {
		int payload = openat(dir, "payload", O_RDONLY);
		CHECK(payload >= 0 && !fstat(payload, &st) && st.st_size == PAYLOAD);
		CHECK(st.st_dev == host.st_dev && st.st_ino != host.st_ino);
		CHECK(!read_payload(payload) && !close(payload));
	}
	CHECK(!close(dir));
	return guest_finish(guest);
}

/* Use the unmodified distro executables from native/tests/build-dns.sh. */
static int loader_copy(int dir, const char *src, const char *dst)
{
	static char buf[65536];
	int in = open(src, O_RDONLY);
	int out = openat(dir, dst, O_WRONLY | O_CREAT | O_EXCL, 0755);
	ssize_t n;

	CHECK(in >= 0 && out >= 0);
	while ((n = read(in, buf, sizeof(buf))) > 0)
		CHECK(write(out, buf, n) == n);
	CHECK(!n && !close(in) && !close(out));
	return 0;
}

static int loader_probe(const char *fixture)
{
	char path[PATH_MAX];
	struct stat st;
	int status, dir = open(fixture, O_RDONLY | O_DIRECTORY);

	CHECK(dir >= 0);
	CHECK(!mount("proc", "/proc", "proc", 0, NULL));
	CHECK(!loader_copy(dir, "/alpine/busybox", "sub/busybox"));
	CHECK(!faccessat(dir, "sub/busybox", X_OK, 0));
	/* The POSIX fixture creates "same" with mode 0600. Windows can
	 * grant execute by default through the inherited ACL. */
	CHECK(!fstatat(dir, "same", &st, 0));
	if (!(st.st_mode & 0111))
		CHECK(faccessat(dir, "same", X_OK, 0) == -1 && errno == EACCES);
	CHECK(!loader_copy(dir, "/debian/getent", "sub/getent"));
	CHECK(!loader_copy(dir, "/lib/libc.so.6", "sub/libc.so.6"));
	/* Make fallback to the guest libc impossible in this disposable VM. */
	CHECK(!unlink("/lib/libc.so.6"));
	for (int i = 0; i < 2; i++) {
		CHECK(!path_join(path, fixture, i ? "link/getent" : "link/busybox"));
		pid_t child = fork();
		CHECK(child >= 0);
		if (!child) {
			if (i) {
				char *env[] = { "LD_LIBRARY_PATH=$ORIGIN", NULL };

				execle(path, "getent", "--version", (char *)NULL, env);
			} else {
				execl(path, "busybox", "true", (char *)NULL);
			}
			perror(path);
			_exit(127);
		}
		CHECK(waitpid(child, &status, 0) == child && !status);
	}
	CHECK(!unlinkat(dir, "sub/getent", 0) && !unlinkat(dir, "sub/busybox", 0));
	CHECK(!unlinkat(dir, "sub/libc.so.6", 0) && !close(dir));
	return barrier("settled");
}
