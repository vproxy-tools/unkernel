/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once

#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE 1
#define RENAME_EXCHANGE 2
#endif

static long move_flags(int src, const char *from, int dst, const char *to, unsigned flags)
{
	return syscall(SYS_renameat2, src, from, dst, to, flags);
}

static int move_new(int parent, const char *name, const char *bytes, int *out)
{
	*out = openat(parent, name, O_CREAT | O_RDWR | O_EXCL, 0600);
	CHECK(*out >= 0 && write(*out, bytes, 3) == 3);
	return 0;
}

static int move_match(int dir, const char *name, int fd, const char *bytes)
{
	char data[4];
	struct stat path, st;
	CHECK(!fstatat(dir, name, &path, AT_SYMLINK_NOFOLLOW) && !fstat(fd, &st));
	CHECK(!same_stat(&path, &st) && st.st_size == 3);
	CHECK(pread(fd, data, sizeof(data), 0) == 3 && !memcmp(data, bytes, 3));
	return 0;
}

static int move_unlink(int dir)
{
	int old, fresh;
	struct stat before, after, st;
	char data[4];
	CHECK(!move_new(dir, "reused", "old", &old) && !fstat(old, &before));
	CHECK(unlinkat(dir, "reused", AT_REMOVEDIR) == -1 && errno == ENOTDIR);
	CHECK(!unlinkat(dir, "reused", 0));
	CHECK(fstatat(dir, "reused", &st, 0) == -1 && errno == ENOENT);
	CHECK(!move_new(dir, "reused", "new", &fresh));
	CHECK(!fstat(fresh, &st) && before.st_dev == st.st_dev && before.st_ino != st.st_ino);
	CHECK(pread(old, data, sizeof(data), 0) == 3 && !memcmp(data, "old", 3));
	CHECK(!fchmod(old, 0611) && !fstat(old, &after));
	CHECK(after.st_dev == before.st_dev && after.st_ino == before.st_ino && (after.st_mode & 07777) == 0611);
	CHECK(pwrite(old, "OLD", 3, 0) == 3 && !move_match(dir, "reused", fresh, "new"));
	CHECK(!fstat(fresh, &after) && !same_stat(&after, &st));
	CHECK(!close(old) && !move_match(dir, "reused", fresh, "new"));
	CHECK(!close(fresh) && !unlinkat(dir, "reused", 0));
	CHECK(unlinkat(dir, "reused", 0) == -1 && errno == ENOENT);
	return 0;
}

static int move_replace(int parent, int dir, int windows)
{
	const char *source = "源-🎵", *target = "目标";
	int a, b;
	struct stat st;
	char data[4];
	CHECK(!move_new(parent, source, "aaa", &a) && !move_new(dir, target, "bbb", &b));
	CHECK(move_flags(parent, source, dir, target, RENAME_NOREPLACE) == -1 && errno == EEXIST);
	CHECK(!move_match(parent, source, a, "aaa") && !move_match(dir, target, b, "bbb"));
	long result = move_flags(parent, source, dir, target, RENAME_EXCHANGE);
	if (windows) {
		CHECK(result == -1 && errno == EOPNOTSUPP);
	} else {
		CHECK(!result);
		CHECK(!move_match(parent, source, b, "bbb") && !move_match(dir, target, a, "aaa"));
		CHECK(!move_flags(parent, source, dir, target, RENAME_EXCHANGE));
	}
	CHECK(!move_match(parent, source, a, "aaa") && !move_match(dir, target, b, "bbb"));
	CHECK(!renameat(parent, source, dir, target));
	CHECK(fstatat(parent, source, &st, 0) == -1 && errno == ENOENT);
	CHECK(!move_match(dir, target, a, "aaa"));
	CHECK(pread(b, data, sizeof(data), 0) == 3 && !memcmp(data, "bbb", 3));
	CHECK(!close(b) && !move_flags(dir, target, parent, "returned", RENAME_NOREPLACE));
	CHECK(!move_match(parent, "returned", a, "aaa") && !close(a));
	CHECK(!unlinkat(parent, "returned", 0));
	return 0;
}

static int move_dirs(int parent, int guest, const char *leaf, int windows)
{
	char path[PATH_MAX], absolute[PATH_MAX];
	struct stat before, st;
	CHECK(!path_join(path, leaf, "work"));
	CHECK(syscall(SYS_getcwd, paths.initial, sizeof(paths.initial)) >= 2);
	CHECK(strcpy(paths.host, leaf) && !path_join(absolute, paths.host, "renamed"));
	umask(0027);
	CHECK(!mkdir(path, 0777));
	CHECK(mkdirat(parent, "work", 0777) == -1 && errno == EEXIST);
	int dir = openat(parent, "work", O_DIRECTORY | O_RDONLY);
	CHECK(dir >= 0 && !fstat(dir, &before) && S_ISDIR(before.st_mode));
	if (windows)
		CHECK((before.st_mode & 07777) == 0750 && before.st_uid == geteuid() && before.st_gid == getegid());
	else
		CHECK(!(before.st_mode & 0027) && (before.st_mode & 0700) == 0700);
	/* The absolute second name ignores the supplied Guest fd. The first
	 * name resolves through the Host parent, independently of that choice. */
	CHECK(!renameat(parent, "work", guest, absolute));
	CHECK(fstatat(parent, "work", &st, 0) == -1 && errno == ENOENT);
	CHECK(!fstatat(parent, "renamed", &st, 0));
	CHECK(before.st_dev == st.st_dev && before.st_ino == st.st_ino);
	CHECK(!mkdirat(dir, "empty", 0700));
	CHECK(unlinkat(parent, "renamed", AT_REMOVEDIR) == -1 && errno == ENOTEMPTY);
	CHECK(unlinkat(dir, "empty", 0) == -1 && errno == EISDIR);
	int empty = openat(dir, "empty", O_RDONLY | O_DIRECTORY);
	int alias = dup(empty);
	CHECK(empty >= 0 && alias >= 0 && !close(empty) && !close(alias));
	CHECK(!unlinkat(dir, "empty", AT_REMOVEDIR));
	CHECK(!move_unlink(dir) && !move_replace(parent, dir, windows));
	CHECK(!close(dir) && !unlinkat(parent, "renamed", AT_REMOVEDIR));
	CHECK(fstatat(parent, "renamed", &st, 0) == -1 && errno == ENOENT);
	return 0;
}

static int move_links(int parent, int windows)
{
	struct stat st;
	char buf[64];

	/* The cwd contains a different "same". Resolve from the link parent. */
	CHECK(!symlinkat("../same", parent, "sub/ref"));
	CHECK(readlinkat(parent, "sub/ref", buf, sizeof(buf)) == 7 && !memcmp(buf, "../same", 7));
	CHECK(!fstatat(parent, "sub/ref", &st, AT_SYMLINK_NOFOLLOW) && S_ISLNK(st.st_mode));
	CHECK(!fstatat(parent, "sub/ref", &st, 0) && st.st_size == 4);
	CHECK(symlinkat("same", parent, "sub/ref") == -1 && errno == EEXIST);
	CHECK(!symlinkat("sub", parent, "alias"));
	CHECK(!symlinkat("alias/ref", parent, "chain"));
	CHECK(!fstatat(parent, "chain", &st, 0) && st.st_size == 4);
	CHECK(!symlinkat("/bin/busybox", parent, "absolute"));
	CHECK(readlinkat(parent, "absolute", buf, sizeof(buf)) == 12 && !memcmp(buf, "/bin/busybox", 12));
	CHECK(!fstatat(parent, "absolute", &st, 0) && st.st_size > 4);
	if (windows) {
		CHECK(symlinkat("absent", parent, "dangling") == -1 && errno == ENOENT);
		CHECK(fstatat(parent, "dangling", &st, AT_SYMLINK_NOFOLLOW) == -1 && errno == ENOENT);
	} else {
		CHECK(!symlinkat("absent", parent, "dangling"));
		CHECK(fstatat(parent, "dangling", &st, 0) == -1 && errno == ENOENT);
		CHECK(!unlinkat(parent, "dangling", 0));
	}
	CHECK(!unlinkat(parent, "absolute", 0) && !unlinkat(parent, "chain", 0));
	CHECK(!unlinkat(parent, "alias", 0) && !unlinkat(parent, "sub/ref", 0));
	return 0;
}

static int move_denied(const char *name, int parent)
{
	struct stat st;
	if (!strcmp(name, "no-mkdir")) {
		CHECK(mkdirat(parent, "new", 0700) == -1 && errno == EOPNOTSUPP);
	} else if (!strcmp(name, "no-rename")) {
		CHECK(symlinkat("same", parent, "new") == -1 && errno == EOPNOTSUPP);
		CHECK(renameat(parent, "same", parent, "new") == -1 && errno == EOPNOTSUPP);
		CHECK(move_flags(parent, "same", parent, "new", RENAME_NOREPLACE) == -1 &&
		      errno == EOPNOTSUPP);
	} else {
		CHECK(!strcmp(name, "no-unlink"));
		CHECK(unlinkat(parent, "same", 0) == -1 && errno == EOPNOTSUPP);
		CHECK(unlinkat(parent, "sub", AT_REMOVEDIR) == -1 && errno == EOPNOTSUPP);
		/* Granting rename alone still permits replacement. */
		int a, b;
		CHECK(!move_new(parent, "new", "new", &a) && !move_new(parent, "victim", "old", &b));
		CHECK(!close(b) && !renameat(parent, "new", parent, "victim"));
		CHECK(!move_match(parent, "victim", a, "new") && !close(a));
	}
	CHECK(fstatat(parent, "new", &st, 0) == -1 && errno == ENOENT);
	CHECK(!fstatat(parent, "sub", &st, 0) && S_ISDIR(st.st_mode));
	return 0;
}

static int move_probe(const char *name, const char *leaf, const char *platform)
{
	int guest;
	CHECK(!guest_fixture(leaf, &guest));
	int parent = open(leaf, O_RDONLY | O_DIRECTORY);
	CHECK(parent >= 0);
	if (!strcmp(name, "move")) {
		CHECK(renameat(guest, "same", parent, "same") == -1 && errno == EXDEV);
		CHECK(renameat(parent, "same", guest, "same") == -1 && errno == EXDEV);
		CHECK(!guest_unchanged(guest));
		CHECK(!move_links(parent, !strcmp(platform, "windows")));
		CHECK(!move_dirs(parent, guest, leaf, !strcmp(platform, "windows")));
	} else {
		CHECK(!move_denied(name, parent));
	}
	int fd = openat(parent, "same", O_RDONLY);
	char data[5];
	CHECK(fd >= 0 && read(fd, data, sizeof(data)) == 4 && !memcmp(data, "host", 4));
	CHECK(!close(fd) && !close(parent));
	return guest_finish(guest);
}
