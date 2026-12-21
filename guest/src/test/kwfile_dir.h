/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once

#include <stddef.h>
#include <stdlib.h>

enum { ITEMS = 100, ENTRIES = ITEMS + 6 };
static struct dirent entries[ENTRIES];

/* Keep the native enumeration order. Neither the dots nor ordinary names
 * have a prescribed sort order across host filesystems. */
static int dir_index(const char *name)
{
	if (!strcmp(name, "."))
		return 0;
	if (!strcmp(name, ".."))
		return 1;
	if (!strcmp(name, "empty"))
		return 2;
	if (!strcmp(name, "link"))
		return 3;
	if (!strcmp(name, "项目-🎵"))
		return 4;
	if (strlen(name) == 144 && strspn(name, "q") == 144)
		return 5;
	if (strlen(name) == 8 && !memcmp(name, "item-0", 6) && strspn(name + 6, "0123456789") == 2)
		return 6 + 10 * (name[6] - '0') + name[7] - '0';
	return -1;
}

static int dir_match(const struct dirent *d, int i)
{
	CHECK(d && d->d_off == entries[i].d_off && d->d_reclen == entries[i].d_reclen);
	CHECK(d->d_type == entries[i].d_type && d->d_ino == entries[i].d_ino);
	CHECK(!strcmp(d->d_name, entries[i].d_name));
	return 0;
}

static int dir_libc(int fd, int empty)
{
	DIR *dir = fdopendir(dup(fd));
	int seen[ENTRIES] = {0}, count = empty ? 2 : ENTRIES;
	CHECK(dir && !telldir(dir));
	for (int i = 0; i < count; ++i) {
		struct dirent *d = readdir(dir);
		CHECK(d && d->d_off == i + 1 && telldir(dir) == d->d_off);
		size_t head = offsetof(struct dirent, d_name);
		CHECK(d->d_reclen > head && d->d_reclen <= sizeof(*d));
		CHECK(memchr(d->d_name, 0, d->d_reclen - head));
		CHECK(d->d_reclen == ((head + strlen(d->d_name) + 8) & ~(size_t)7));
		int index = dir_index(d->d_name);
		CHECK(index >= 0 && index < count && !seen[index]++);
		struct stat st;
		CHECK(!fstatat(fd, d->d_name, &st, AT_SYMLINK_NOFOLLOW));
		CHECK(d->d_ino == st.st_ino && d->d_type == IFTODT(st.st_mode));
		CHECK(d->d_type == (index < 3 ? DT_DIR : index == 3 ? DT_LNK : DT_REG));
		memcpy(&entries[i], d, d->d_reclen);
	}
	errno = 0;
	CHECK(!readdir(dir) && !errno && !readdir(dir) && !errno);
	seekdir(dir, entries[count - 2].d_off);
	CHECK(!dir_match(readdir(dir), count - 1));
	rewinddir(dir);
	CHECK(!telldir(dir) && !dir_match(readdir(dir), 0));
	CHECK(!closedir(dir));
	return 0;
}

static int dir_one(int fd, int index)
{
	struct dirent d;
	size_t size = entries[index].d_reclen;
	CHECK(syscall(SYS_getdents64, fd, &d, size) == (long)size);
	CHECK(!dir_match(&d, index));
	return 0;
}

static int compare_ino(const void *a, const void *b)
{
	ino_t x = *(const ino_t *)a, y = *(const ino_t *)b;

	return (x > y) - (x < y);
}

/* The test driver supplies 66,000 synthetic identities on 257 volumes.
 * Check both growth and repeat lookups after the hash table has resized.
 */
static int dir_identities(int fd)
{
	static unsigned char data[65536] __attribute__((aligned(8)));
	static ino_t ids[66000];
	struct dirent d;
	long n;
	int count = 0;

	CHECK(lseek(fd, 5000, SEEK_SET) == 5000);
	CHECK(!syscall(SYS_getdents64, fd, data, sizeof(data)));
	CHECK(lseek(fd, 1000000, SEEK_SET) == 1000000);
	while ((n = syscall(SYS_getdents64, fd, data, sizeof(data))) > 0) {
		for (long pos = 0; pos < n;) {
			struct dirent *e = (void *)(data + pos);
			CHECK(e->d_reclen && pos + e->d_reclen <= n);
			CHECK(count < 66000 && e->d_off == 1000001 + count);
			if (count < 2)
				CHECK(e->d_ino == (count ? INT64_MAX : 1));
			else
				CHECK(e->d_ino > INT64_MAX);
			ids[count++] = e->d_ino;
			pos += e->d_reclen;
		}
	}
	CHECK(!n && count == 66000);
	const int replay[] = { 0, 1, 2, 3, 4, 5, 65999 };
	for (size_t i = 0; i < sizeof(replay) / sizeof(replay[0]); ++i) {
		off_t off = 1000000 + replay[i];
		CHECK(lseek(fd, off, SEEK_SET) == off);
		CHECK(syscall(SYS_getdents64, fd, &d, sizeof(d)) > 0 && d.d_ino == ids[replay[i]]);
	}
	qsort(ids, count, sizeof(*ids), compare_ino);
	for (int i = 1; i < count; ++i)
		CHECK(ids[i - 1] != ids[i]);
	return 0;
}

static int dir_cursors(int fd, int independent)
{
	int alias = dup(fd);
	struct dirent d;
	CHECK(alias >= 0 && !lseek(alias, 0, SEEK_SET));
	CHECK(lseek(fd, -1, SEEK_CUR) == -1 && errno == EINVAL);
	CHECK(lseek(fd, 0, SEEK_END) == -1 && errno == EINVAL);
	CHECK(syscall(SYS_getdents64, fd, &d, 1) == -1 && errno == EINVAL);
	size_t page = sysconf(_SC_PAGESIZE);
	char *map = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(map != MAP_FAILED && !mprotect(map + page, page, PROT_NONE));
	CHECK(syscall(SYS_getdents64, alias, map + page - 8, sizeof(d)) == -1 && errno == EFAULT);
	CHECK(!munmap(map, 2 * page));
	CHECK(!lseek(fd, 0, SEEK_CUR) && !dir_one(alias, 0));
	CHECK(lseek(fd, 0, SEEK_CUR) == entries[0].d_off);
	/* A single large getdents64 must return every record, in order. */
	unsigned char all[16385];
	long n = syscall(SYS_getdents64, independent, all, sizeof(all));
	CHECK(n > 0 && n <= sizeof(all));
	size_t pos = 0;
	for (int i = 0; i < ENTRIES; i++) {
		CHECK(pos + entries[i].d_reclen <= (size_t)n);
		memcpy(&d, all + pos, entries[i].d_reclen);
		CHECK(!dir_match(&d, i));
		pos += d.d_reclen;
	}
	CHECK(pos == (size_t)n && !lseek(independent, 0, SEEK_SET) && !dir_one(independent, 0));
	int status;
	pid_t child = fork();
	CHECK(child >= 0);
	if (!child)
		_exit(dir_one(fd, 1));
	CHECK(waitpid(child, &status, 0) == child && !status);
	CHECK(lseek(alias, 0, SEEK_CUR) == entries[1].d_off);
	CHECK(lseek(independent, 0, SEEK_CUR) == entries[0].d_off);
	CHECK(lseek(alias, -1, SEEK_CUR) == entries[0].d_off && !dir_one(fd, 1));
	CHECK(!dir_identities(independent));
	CHECK(!close(alias) && !close(independent));
	return 0;
}

static int dir_renamed(int parent, int fd)
{
	struct stat st, moved;
	CHECK(!barrier("rename"));
	CHECK(fstatat(parent, "sub", &st, 0) == -1 && errno == ENOENT);
	CHECK(!fstatat(parent, "moved", &moved, 0) && !fstat(fd, &st));
	CHECK(st.st_ino == moved.st_ino && st.st_dev == moved.st_dev);
	int item = openat(fd, "项目-🎵", O_RDONLY);
	CHECK(item >= 0 && !fstat(item, &st) && S_ISREG(st.st_mode) && !close(item));

	/* Continue from the shared cursor. These short buffers end mid-batch. */
	unsigned char data[311];
	for (int i = 2; i < ENTRIES;) {
		long n = syscall(SYS_getdents64, fd, data, sizeof(data));
		CHECK(n > 0 && n <= sizeof(data));
		for (size_t pos = 0; pos < (size_t)n; ) {
			CHECK(i < ENTRIES && pos + entries[i].d_reclen <= (size_t)n);
			struct dirent d;
			memcpy(&d, data + pos, entries[i].d_reclen);
			CHECK(!dir_match(&d, i));
			pos += d.d_reclen;
			++i;
		}
		CHECK(lseek(fd, 0, SEEK_CUR) == entries[i - 1].d_off);
	}
	CHECK(!syscall(SYS_getdents64, fd, data, sizeof(data)));
	CHECK(!syscall(SYS_getdents64, fd, data, sizeof(data)));
	CHECK(!lseek(fd, 0, SEEK_SET) && !dir_one(fd, 0));
	return 0;
}

static int dir_probe(const char *name, const char *leaf)
{
	int guest;
	struct dirent d;
	CHECK(!guest_fixture(leaf, &guest));
	int parent = open(leaf, O_RDONLY | O_DIRECTORY);
	int fd = openat(parent, "sub", O_RDONLY | O_DIRECTORY);
	CHECK(parent >= 0 && fd >= 0);
	CHECK(read(fd, &d, 1) == -1 && errno == EISDIR);
	if (!strcmp(name, "no-readdir")) {
		CHECK(syscall(SYS_getdents64, fd, &d, sizeof(d)) == -1 && errno == EOPNOTSUPP);
		CHECK(!lseek(fd, 0, SEEK_CUR));
	} else {
		int independent = openat(parent, "sub", O_RDONLY | O_DIRECTORY);
		int empty = openat(fd, "empty", O_RDONLY | O_DIRECTORY);
		CHECK(independent >= 0 && empty >= 0 && !dir_libc(empty, 1) && !close(empty));
		CHECK(!dir_libc(fd, 0) && !dir_cursors(fd, independent));
		CHECK(!dir_renamed(parent, fd));
	}
	CHECK(!close(fd) && !close(parent));
	return guest_finish(guest);
}
