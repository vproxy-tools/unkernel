/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once

#ifndef RWF_APPEND
#define RWF_APPEND 0x10
#endif
#ifndef RWF_NOAPPEND
#define RWF_NOAPPEND 0x20
#endif

static int copy_verify(int fd, const unsigned char *want, size_t size)
{
	static unsigned char got[PAYLOAD + 1];
	struct stat st;
	CHECK(!fstat(fd, &st) && st.st_size == (off_t)size);
	CHECK(pread(fd, got, sizeof(got), 0) == (ssize_t)size && !memcmp(got, want, size));
	return 0;
}

static int copy_one(int src, int dst, const unsigned char *want, size_t size)
{
	static unsigned char buf[READ_BLOCK + 137];
	CHECK(syscall(SYS_copy_file_range, src, NULL, dst, NULL, PAYLOAD, 0) == -1 && errno == EXDEV);
	CHECK(!lseek(src, 0, SEEK_CUR) && !lseek(dst, 0, SEEK_CUR));
	for (;;) {
		ssize_t n = read(src, buf, sizeof(buf));
		CHECK(n >= 0);
		if (!n)
			break;
		CHECK(write(dst, buf, n) == n);
	}
	CHECK(lseek(src, 0, SEEK_CUR) == (off_t)size && lseek(dst, 0, SEEK_CUR) == (off_t)size);
	CHECK(!copy_verify(src, want, size) && !copy_verify(dst, want, size));
	return 0;
}

static int copy_both(int guest, int dir)
{
	static const size_t sizes[] = {0, 257, PAYLOAD};
	static unsigned char data[PAYLOAD];
	for (int i = 0; i < 3; ++i) {
		char from[] = "from0", to[] = "to0";
		from[4] += i;
		to[2] += i;
		size_t size = sizes[i];
		int flags = O_CREAT | O_RDWR | O_EXCL;
		int hs = openat(dir, from, O_RDONLY);
		int hd = openat(dir, to, flags, 0600);
		int gs = openat(guest, from, flags, 0600);
		int gd = openat(guest, to, flags, 0600);
		CHECK(hs >= 0 && hd >= 0 && gs >= 0 && gd >= 0);
		CHECK(syscall(SYS_copy_file_range, hs, NULL, hd, NULL, PAYLOAD, 0) == -1 &&
		      errno == EOPNOTSUPP);
		CHECK(!lseek(hs, 0, SEEK_CUR) && !lseek(hd, 0, SEEK_CUR));
		for (size_t j = 0; j < size; ++j)
			data[j] = (unsigned char)(j * 37 + (j >> 8) + (j >> 16));
		CHECK(!copy_one(hs, gd, data, size));
		for (size_t j = 0; j < size; ++j)
			data[j] ^= 0x93;
		CHECK(write(gs, data, size) == (ssize_t)size && !lseek(gs, 0, SEEK_SET));
		CHECK(!copy_one(gs, hd, data, size));
		CHECK(!fsync(hd) && !fdatasync(hd));
		CHECK(!close(hs) && !close(hd) && !close(gs) && !close(gd));
		CHECK(!unlinkat(guest, from, 0) && !unlinkat(guest, to, 0));
	}
	return 0;
}

static int copy_truncate(int dir, const char *leaf)
{
	char path[PATH_MAX], data[10];
	struct stat st;
	CHECK(!path_join(path, leaf, "scratch"));
	int created = creat(path, 0600);
	CHECK(created >= 0 && write(created, "0123456789", 10) == 10 && !close(created));
	CHECK(openat(dir, "scratch", O_RDWR | O_CREAT | O_EXCL, 0600) == -1 && errno == EEXIST);
	int fd = openat(dir, "scratch", O_RDWR);
	CHECK(fd >= 0 && read(fd, data, sizeof(data)) == 10 && !memcmp(data, "0123456789", 10));
	CHECK(!truncate(path, 3));
	CHECK(!fstat(fd, &st) && st.st_size == 3 && !ftruncate(fd, 8));
	CHECK(lseek(fd, 0, SEEK_CUR) == 10 && pread(fd, data, sizeof(data), 0) == 8);
	CHECK(!memcmp(data, "012\0\0\0\0\0", 8));
	int trunc = openat(dir, "scratch", O_WRONLY | O_TRUNC);
	CHECK(trunc >= 0 && !close(trunc) && !fstat(fd, &st) && !st.st_size && !close(fd));
	return 0;
}

static int copy_rename(int dir)
{
	const char *name = "复制-🎵";
	struct stat before, after;
	char buf[4];
	int sub = openat(dir, "sub", O_DIRECTORY | O_RDONLY);
	CHECK(sub >= 0 && !fstat(sub, &before));
	int fd = openat(sub, name, O_RDWR | O_CREAT | O_EXCL, 0600);
	CHECK(fd >= 0 && write(fd, "live", 4) == 4 && !close(fd));
	CHECK(!barrier("rename"));
	CHECK(!fstat(sub, &after) && after.st_dev == before.st_dev && after.st_ino == before.st_ino);
	CHECK(fstatat(dir, "sub", &after, 0) == -1 && errno == ENOENT);
	fd = openat(sub, name, O_RDONLY);
	CHECK(fd >= 0 && !barrier("delete"));
	CHECK(read(fd, buf, sizeof(buf)) == 4 && !memcmp(buf, "live", 4) && !close(fd));
	CHECK(fstatat(sub, name, &after, 0) == -1 && errno == ENOENT);
	CHECK(!close(sub));
	return 0;
}

static long write_vector(int fd, const char *str, off_t offset, unsigned flags)
{
	struct iovec v[] = {{(void *)str, 1}, {(void *)(str + 1), strlen(str) - 1}};
	return syscall(SYS_pwritev2, fd, v, 2, offset, 0, flags);
}

static int append_rounds(int fd, char byte)
{
	for (int i = 0; i < 8; ++i) {
		char got;
		CHECK(write(fd, &byte, 1) == 1);
		off_t end = lseek(fd, 0, SEEK_CUR);
		CHECK(end > READ_BLOCK + 13 && pread(fd, &got, 1, end - 1) == 1 && got == byte);
	}
	return 0;
}

static int append_probe(int dir)
{
	static unsigned char block[READ_BLOCK + 1];
	char got[14];
	struct stat st;
	int fd = openat(dir, "out", O_CREAT | O_EXCL | O_RDWR | O_APPEND, 0600);
	int alias = dup(fd);
	CHECK(fd >= 0 && alias >= 0 && (fcntl(alias, F_GETFL) & O_APPEND));
	CHECK(write(fd, "abc", 3) == 3 && lseek(alias, 0, SEEK_CUR) == 3);
	CHECK(lseek(fd, 1, SEEK_SET) == 1 && pwrite(alias, "D", 1, 1) == 1);
	CHECK(lseek(fd, 0, SEEK_CUR) == 1);
	struct iovec v[] = {{"E", 1}, {"F", 1}};
	CHECK(writev(alias, v, 2) == 2 && lseek(fd, 0, SEEK_CUR) == 6);
	CHECK(write_vector(fd, "GH", 6, 0) == 2 && lseek(alias, 0, SEEK_CUR) == 6);
	CHECK(write_vector(fd, "AB", 0, RWF_NOAPPEND) == 2 && lseek(fd, 0, SEEK_CUR) == 6);
	CHECK(write_vector(alias, "IJ", -1, 0) == 2 && lseek(fd, 0, SEEK_CUR) == 10);
	CHECK(!fcntl(alias, F_SETFL, 0) && !(fcntl(fd, F_GETFL) & O_APPEND));
	CHECK(write_vector(fd, "K", 0, RWF_APPEND) == 1 && lseek(alias, 0, SEEK_CUR) == 10);
	CHECK(lseek(fd, 2, SEEK_SET) == 2 && write_vector(alias, "L", -1, RWF_APPEND) == 1);
	CHECK(lseek(fd, 0, SEEK_CUR) == 12 && pwrite(fd, "C", 1, 2) == 1);
	CHECK(write_vector(fd, "M", -1, 0) == 1 && lseek(alias, 0, SEEK_CUR) == 13);
	CHECK(!fcntl(fd, F_SETFL, O_APPEND) && (fcntl(alias, F_GETFL) & O_APPEND));
	CHECK(!lseek(fd, 0, SEEK_SET) && write_vector(alias, "Z", -1, RWF_NOAPPEND) == 1);
	CHECK(lseek(fd, 0, SEEK_CUR) == 1);
	CHECK(pread(fd, got, sizeof(got), 0) == 13 && !memcmp(got, "ZBCDEFGHIJKLM", 13));
	memset(block, 0x5a, sizeof(block));
	struct iovec big[] = {{block, 3}, {block + 3, sizeof(block) - 3}};
	CHECK(!write(fd, NULL, 0));
	CHECK(writev(fd, big, 2) == sizeof(block) && lseek(alias, 0, SEEK_CUR) == READ_BLOCK + 14);
	CHECK(!close(alias));

	int other = openat(dir, "out", O_RDWR | O_APPEND), status;
	CHECK(other >= 0);
	pid_t child = fork();
	CHECK(child >= 0);
	if (!child)
		_exit(append_rounds(other, 'a'));
	CHECK(!append_rounds(fd, 'b') && waitpid(child, &status, 0) == child && !status);
	CHECK(!fstat(fd, &st) && st.st_size == READ_BLOCK + 30);
	CHECK(!close(other) && !close(fd));
	return 0;
}

static int io_size_probe(int dir, int fallback)
{
	static unsigned char data[PAYLOAD], got[PAYLOAD];
	struct iovec v[] = {{data, 17}, {data + 17, sizeof(data) - 17}};
	struct stat st;
	int fd = openat(dir, "out", O_CREAT | O_EXCL | O_RDWR, 0600);

	CHECK(fd >= 0);
	CHECK(syscall(SYS_getdents64, dir, got, sizeof(got)) > 0);
	CHECK(!syscall(SYS_getdents64, dir, got, sizeof(got)));
	for (size_t i = 0; i < sizeof(data); i++)
		data[i] = (unsigned char)(i * 37 + (i >> 8) + (i >> 16));
	CHECK(writev(fd, v, 2) == PAYLOAD && lseek(fd, 0, SEEK_CUR) == PAYLOAD);
	CHECK(pread(fd, got, sizeof(got), 0) == PAYLOAD && !memcmp(got, data, PAYLOAD));
	CHECK(!fcntl(fd, F_SETFL, O_APPEND) && lseek(fd, 7, SEEK_SET) == 7);
	if (fallback) {
		CHECK(write(fd, data, PAYLOAD) == -1 && errno == ENOMEM);
		CHECK(pwritev(fd, v, 2, 0) == -1 && errno == ENOMEM);
	} else {
		CHECK(pwritev(fd, v, 2, 0) == PAYLOAD);
	}
	CHECK(lseek(fd, 0, SEEK_CUR) == 7);
	CHECK(!fstat(fd, &st) && st.st_size == (fallback ? PAYLOAD : 2 * PAYLOAD));
	CHECK(!close(fd));
	return 0;
}

static int write_errors(int dir)
{
	char data[8];
	int fd = openat(dir, "out", O_CREAT | O_EXCL | O_RDWR, 0600);
	CHECK(fd >= 0 && write(fd, "abcdef", 6) == 3 && lseek(fd, 0, SEEK_CUR) == 3);
	CHECK(write(fd, "d", 1) == -1 && errno == ENOSPC && lseek(fd, 0, SEEK_CUR) == 3);
	int alias = dup(fd);
	CHECK(alias >= 0 && write_vector(alias, "!", -1, RWF_APPEND) == 1);
	CHECK(lseek(fd, 0, SEEK_CUR) == -1 && errno == EIO);
	CHECK(read(alias, data, 1) == -1 && errno == EIO);
	CHECK(write(fd, "x", 1) == -1 && errno == EIO);
	CHECK(pread(fd, data, sizeof(data), 0) == 4 && !memcmp(data, "abc!", 4));
	CHECK(pwrite(alias, "A", 1, 0) == 1 && lseek(fd, 0, SEEK_CUR) == -1 && errno == EIO);
	CHECK(!lseek(fd, 0, SEEK_SET) && read(alias, data, 1) == 1 && data[0] == 'A');
	CHECK(write_vector(fd, "?", -1, RWF_APPEND) == 1);
	CHECK(lseek(alias, 0, SEEK_CUR) == -1 && errno == EIO);
	CHECK(write_vector(alias, "#", -1, RWF_APPEND) == 1 && lseek(fd, 0, SEEK_CUR) == 6);
	CHECK(pread(fd, data, sizeof(data), 0) == 6 && !memcmp(data, "Abc!?#", 6));
	CHECK(!close(alias) && !close(fd));
	return 0;
}

static int denied_write(const char *name, const char *leaf, int dir)
{
	char path[PATH_MAX], data[5];
	int no_write = !strcmp(name, "no-write");
	CHECK(openat(dir, "new", O_CREAT | O_TRUNC | O_RDWR, 0600) == -1 && errno == EOPNOTSUPP);
	CHECK(openat(dir, "same", O_CREAT | O_TRUNC | O_WRONLY, 0600) == -1 && errno == EOPNOTSUPP);
	if (no_write) {
		CHECK(openat(dir, "same", O_RDWR) == -1 && errno == EOPNOTSUPP);
		CHECK(openat(dir, "new", O_CREAT | O_WRONLY, 0600) == -1 && errno == EOPNOTSUPP);
	} else if (!strcmp(name, "no-create")) {
		CHECK(openat(dir, "same", O_CREAT | O_RDONLY, 0600) == -1 && errno == EOPNOTSUPP);
	}
	int fd = openat(dir, "same", no_write ? O_RDONLY : O_RDWR);
	CHECK(fd >= 0);
	if (!strcmp(name, "no-truncate")) {
		CHECK(openat(dir, "same", O_WRONLY | O_TRUNC) == -1 && errno == EOPNOTSUPP);
		CHECK(ftruncate(fd, 0) == -1 && errno == EOPNOTSUPP);
		CHECK(!path_join(path, leaf, "same"));
		CHECK(truncate(path, 0) == -1 && errno == EOPNOTSUPP);
	}
	CHECK(read(fd, data, sizeof(data)) == 4 && !memcmp(data, "host", 4) && !close(fd));
	CHECK(faccessat(dir, "new", F_OK, 0) == -1 && errno == ENOENT);
	return 0;
}

static int write_probe(const char *name, const char *leaf)
{
	int guest;
	CHECK(!guest_fixture(leaf, &guest));
	int dir = open(leaf, O_DIRECTORY | O_RDONLY);
	CHECK(dir >= 0);
	if (!strcmp(name, "copy")) {
		CHECK(!copy_both(guest, dir) && !copy_truncate(dir, leaf) && !copy_rename(dir));
	} else if (!strcmp(name, "append")) {
		CHECK(!append_probe(dir));
	} else if (!strcmp(name, "large") || !strcmp(name, "fallback")) {
		CHECK(!io_size_probe(dir, !strcmp(name, "fallback")));
	} else if (!strcmp(name, "write-errors")) {
		CHECK(!write_errors(dir));
	} else {
		CHECK(!denied_write(name, leaf, dir));
	}
	CHECK(!close(dir));
	return guest_finish(guest);
}
