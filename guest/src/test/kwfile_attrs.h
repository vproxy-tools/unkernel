/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once

#ifndef SYS_fchmodat2
#define SYS_fchmodat2 452
#endif

static int attrs_windows, attrs_apple, attrs_ios;

static int owner_result(int rc)
{
	/* The sandbox may reject even an owner-preserving chown. */
	return !rc || (attrs_apple && rc == -1 && (errno == EPERM || errno == EACCES));
}

static int attrs_check(int parent, const char *name, int fd, uid_t uid, gid_t gid, mode_t mode)
{
	struct stat path, object;
	CHECK(!fstatat(parent, name, &path, 0) && !fstat(fd, &object));
	CHECK(!same_stat(&path, &object));
	CHECK(object.st_uid == uid && object.st_gid == gid && (object.st_mode & 07777) == mode);
	CHECK(!check_statx(parent, name, 0, &object) && !check_statx(fd, "", AT_EMPTY_PATH, &object));
	return 0;
}

static int attrs_denied(const char *name, int parent, int fd)
{
	struct stat before, after;
	CHECK(!fstat(fd, &before));
	if (!strcmp(name, "no-chmod")) {
		CHECK(fchmodat(parent, "same", 0711, 0) == -1 && errno == EOPNOTSUPP);
		CHECK(fchmod(fd, 0711) == -1 && errno == EOPNOTSUPP);
		CHECK(syscall(SYS_fchmodat2, fd, "", 0711, AT_EMPTY_PATH) == -1 && errno == EOPNOTSUPP);
	} else {
		CHECK(!strcmp(name, "no-chown"));
		CHECK(fchownat(parent, "same", 1234, -1, 0) == -1 && errno == EOPNOTSUPP);
		CHECK(fchown(fd, -1, 2345) == -1 && errno == EOPNOTSUPP);
		CHECK(fchownat(fd, "", 1234, 2345, AT_EMPTY_PATH) == -1 && errno == EOPNOTSUPP);
	}
	CHECK(!fstat(fd, &after) && !same_stat(&before, &after));
	return 0;
}

static int attrs_created(int parent)
{
	struct stat st;
	umask(0027);
	int fd = openat(parent, "created", O_RDONLY | O_CREAT | O_EXCL, 0677);
	CHECK(fd >= 0 && !fstat(fd, &st) && S_ISREG(st.st_mode));
	if (attrs_windows)
		CHECK((st.st_mode & 07777) == 0650 && st.st_uid == geteuid() && st.st_gid == getegid());
	else
		CHECK(!(st.st_mode & 0127) && (st.st_mode & 0600) == 0600);
	/* Reopening an existing file with O_CREAT must not reset its attributes. */
	umask(0077);
	int other = openat(parent, "created", O_RDONLY | O_CREAT, 0400);
	CHECK(other >= 0 && !attrs_check(parent, "created", other, st.st_uid, st.st_gid, st.st_mode & 07777));
	CHECK(!fchmod(fd, 0664) && !attrs_check(parent, "created", other, st.st_uid, st.st_gid, 0664));
	CHECK(!close(other) && !close(fd));
	return 0;
}

static int attrs_directory(int parent, const char *leaf)
{
	char path[PATH_MAX];
	struct stat st, link;
	int dir = openat(parent, "sub", O_RDONLY | O_DIRECTORY);
	CHECK(dir >= 0 && !fstat(dir, &st));
	uid_t uid = attrs_windows ? 2234 : st.st_uid;
	gid_t gid = attrs_windows ? 3345 : st.st_gid;
	CHECK(owner_result(fchownat(parent, "sub", uid, -1, AT_SYMLINK_NOFOLLOW)));
	CHECK(owner_result(fchown(dir, -1, gid)));
	CHECK(owner_result(fchownat(dir, "", uid, gid, AT_EMPTY_PATH)));
	CHECK(!syscall(SYS_fchmodat2, parent, "sub", 0701, AT_SYMLINK_NOFOLLOW));
	CHECK(!attrs_check(parent, "sub", dir, uid, gid, 0701));
	CHECK(!fchmod(dir, 0750) && !attrs_check(parent, "sub", dir, uid, gid, 0750));
	CHECK(!syscall(SYS_fchmodat2, dir, "", 0751, AT_EMPTY_PATH));
	CHECK(!attrs_check(parent, "sub", dir, uid, gid, 0751));

	CHECK(!path_join(path, leaf, "link"));
	CHECK(!lstat(path, &link) && S_ISLNK(link.st_mode));
	uid_t link_uid = attrs_windows ? 4567 : link.st_uid;
	CHECK(owner_result(lchown(path, link_uid, -1)));
	long rc = syscall(SYS_fchmodat2, AT_FDCWD, path, 0713, AT_SYMLINK_NOFOLLOW);
	if (attrs_windows)
		CHECK(!rc);
	else if (attrs_apple)
		CHECK(!rc || (rc == -1 && (errno == EOPNOTSUPP || errno == EPERM || errno == EACCES)));
	else
		CHECK(rc == -1 && errno == EOPNOTSUPP);
	CHECK(!lstat(path, &link) && link.st_uid == link_uid && S_ISLNK(link.st_mode));
	CHECK(rc || (link.st_mode & 07777) == 0713);
	CHECK(!attrs_check(parent, "sub", dir, uid, gid, 0751));
	CHECK(!chmod(path, 0741) && !attrs_check(parent, "sub", dir, uid, gid, 0741));
	CHECK(!fchmod(dir, 0751));
	CHECK(!attrs_check(parent, "sub", dir, uid, gid, 0751));
	CHECK(!close(dir));
	return 0;
}

static int attrs_file(int parent, int fd, const char *leaf)
{
	struct stat st, after;
	char path[PATH_MAX];
	CHECK(!path_join(path, leaf, "same"));
	CHECK(!stat(path, &st) && S_ISREG(st.st_mode));
	if (attrs_windows)
		CHECK(st.st_uid == 65534 && st.st_gid == 65534);
	if (attrs_ios)
		CHECK(chown(path, 0, -1) == -1 && (errno == EPERM || errno == EACCES));
	/* Distinct driver policy failures must leave both copies intact. */
	CHECK(chmod(path, 0001) == -1 && errno == EACCES);
	CHECK(fchmod(fd, 0002) == -1 && errno == EOPNOTSUPP);
	CHECK(chown(path, 60401, -1) == -1 && errno == EPERM);
	CHECK(!fstat(fd, &after) && !same_stat(&st, &after));
	uid_t uid = attrs_windows ? 1234 : st.st_uid;
	gid_t gid = attrs_windows ? 2345 : st.st_gid;
	CHECK(owner_result(chown(path, uid, -1)));
	CHECK(!fstat(fd, &after) && after.st_uid == uid && after.st_gid == st.st_gid);
	CHECK(owner_result(fchownat(parent, "same", -1, gid, AT_SYMLINK_NOFOLLOW)));
	CHECK(!chmod(path, 0641) && !attrs_check(parent, "same", fd, uid, gid, 0641));
	CHECK(!syscall(SYS_fchmodat2, fd, "", 0651, AT_EMPTY_PATH));
	CHECK(owner_result(fchownat(fd, "", uid, -1, AT_EMPTY_PATH)));
	CHECK(!attrs_check(parent, "same", fd, uid, gid, 0651));
	if (attrs_windows) {
		CHECK(!fchmod(fd, 06755) && !attrs_check(parent, "same", fd, uid, gid, 06755));
		CHECK(!fchown(fd, -1, -1) && !attrs_check(parent, "same", fd, uid, gid, 0755));
	}
	CHECK(!barrier("rename-file"));
	CHECK(fstatat(parent, "same", &after, 0) == -1 && errno == ENOENT);
	if (attrs_windows)
		gid = 9876;
	CHECK(owner_result(fchown(fd, -1, gid)) && !fchmod(fd, 0640));
	CHECK(!attrs_check(parent, "moved", fd, uid, gid, 0640));
	return 0;
}

static int attrs_probe(const char *name, const char *leaf, const char *platform)
{
	attrs_windows = !strcmp(platform, "windows");
	attrs_ios = !strcmp(platform, "ios");
	attrs_apple = attrs_ios || !strcmp(platform, "macos");
	CHECK(attrs_windows || attrs_apple || !strcmp(platform, "linux"));
	int guest;
	CHECK(!guest_fixture(leaf, &guest));
	int parent = open(leaf, O_RDONLY | O_DIRECTORY);
	int fd = openat(parent, "same", O_RDONLY);
	CHECK(parent >= 0 && fd >= 0);
	if (!strcmp(name, "attrs")) {
		CHECK(!attrs_created(parent) && !attrs_directory(parent, leaf));
		CHECK(!attrs_file(parent, fd, leaf));
	} else {
		CHECK(!attrs_denied(name, parent, fd));
	}
	char bytes[5];
	CHECK(read(fd, bytes, sizeof(bytes)) == 4 && !memcmp(bytes, "host", 4));
	CHECK(!close(fd) && !close(parent));
	return guest_finish(guest);
}
