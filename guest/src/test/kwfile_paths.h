/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once

#include <dirent.h>
#include <linux/openat2.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/xattr.h>

static struct {
	char initial[PATH_MAX], host[PATH_MAX], guest[PATH_MAX], file[PATH_MAX];
	struct stat before;
} paths;

static int path_join(char *out, const char *parent, const char *name)
{
	int n = snprintf(out, PATH_MAX, "%s%s%s", parent, parent[strlen(parent) - 1] == '/' ? "" : "/", name);
	CHECK(n > 0 && n < PATH_MAX);
	return 0;
}

static int check_cwd(const char *want)
{
	char buf[PATH_MAX + 1];
	size_t size = strlen(want) + 1;

	memset(buf, 0x5a, sizeof(buf));
	CHECK(syscall(SYS_getcwd, buf, size) == (long)size);
	CHECK(!memcmp(buf, want, size) && buf[size] == 0x5a);
	return 0;
}

static int guest_copy(int dir)
{
	char data[8];
	int fd = openat(dir, "same", O_RDONLY);
	CHECK(fd >= 0 && read(fd, data, sizeof(data)) == 5);
	CHECK(!memcmp(data, "guest", 5) && !close(fd));
	return 0;
}

static int guest_unchanged(int dir)
{
	struct stat st;
	struct dirent *entry;
	int count = 0;

	CHECK(!check_cwd(paths.guest) && !guest_copy(dir));
	CHECK(!fstatat(dir, "same", &st, 0));
	CHECK(st.st_ino == paths.before.st_ino && st.st_nlink == 1 && st.st_size == 5);
	CHECK(st.st_uid == paths.before.st_uid && st.st_gid == paths.before.st_gid);
	CHECK(st.st_mode == paths.before.st_mode && st.st_mtim.tv_sec == paths.before.st_mtim.tv_sec);
	CHECK(st.st_mtim.tv_nsec == paths.before.st_mtim.tv_nsec);
	DIR *d = opendir(".");
	CHECK(d);
	errno = 0;
	while ((entry = readdir(d))) {
		if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, ".."))
			continue;
		CHECK(!strcmp(entry->d_name, "same") || !strcmp(entry->d_name, "guest-only"));
		count++;
	}
	CHECK(!errno && count == 2 && !closedir(d));
	return 0;
}

/* A Host operation may neither fall back to the guest copy nor alter it
 * through an unsupported path or the anonymous file behind a Host fd. */
static int path_guards(int guest, int fd)
{
	struct open_how how = {.flags = O_RDONLY, .resolve = RESOLVE_BENEATH};
	struct statfs fs;
	struct timespec times[2] = {{0, UTIME_OMIT}, {0, UTIME_OMIT}};

	CHECK(syscall(SYS_openat, AT_FDCWD, (void *)-1, O_RDONLY, 0) == -1 && errno == EFAULT);
	CHECK(syscall(SYS_faccessat2, AT_FDCWD, "same", 8, 0) == -1 && errno == EINVAL);
	CHECK(open("same", O_PATH | O_NOFOLLOW) == -1 && errno == EOPNOTSUPP);
	CHECK(open(".", O_TMPFILE | O_RDWR, 0600) == -1 && errno == EOPNOTSUPP);
	CHECK(syscall(SYS_openat2, AT_FDCWD, "same", &how, sizeof(how)) == -1 && errno == EOPNOTSUPP);
	CHECK(open("same", O_WRONLY | O_TRUNC) == -1 && errno == EOPNOTSUPP);
	CHECK(open("new", O_CREAT | O_EXCL | O_WRONLY, 0600) == -1 && errno == EOPNOTSUPP);
	CHECK(!utimensat(AT_FDCWD, "same", times, 0));
	CHECK(utimensat(AT_FDCWD, "same", NULL, 0) == -1 && errno == EOPNOTSUPP);
	CHECK(futimens(fd, NULL) == -1 && errno == EOPNOTSUPP);
	CHECK(link("same", "new") == -1 && errno == EOPNOTSUPP);
	CHECK(linkat(AT_FDCWD, "same", guest, "new", 0) == -1 && errno == EXDEV);
	CHECK(mkfifo("new", 0600) == -1 && errno == EOPNOTSUPP);
	CHECK(statfs("same", &fs) == -1 && errno == EOPNOTSUPP);
	CHECK(fstatfs(fd, &fs) == -1 && errno == EOPNOTSUPP);
	CHECK(setxattr("same", "user.kwfile", "x", 1, 0) == -1 && errno == EOPNOTSUPP);
	CHECK(getxattr(paths.file, "user.kwfile", NULL, 0) == -1 && errno == EOPNOTSUPP);
	CHECK(listxattr("same", NULL, 0) == -1 && errno == EOPNOTSUPP);
	CHECK(removexattr(paths.file, "user.kwfile") == -1 && errno == EOPNOTSUPP);
	CHECK(fgetxattr(fd, "user.kwfile", NULL, 0) == -1 && errno == EOPNOTSUPP);
	CHECK(mkdir("new", 0700) == -1 && errno == EOPNOTSUPP);
	CHECK(rename("same", "new") == -1 && errno == EOPNOTSUPP);
	CHECK(unlink("same") == -1 && errno == EOPNOTSUPP);
	CHECK(access("new", F_OK) == -1 && errno == ENOENT);
	return 0;
}

static void *shared_chdir(void *arg)
{
	return check_cwd(paths.host) || chdir("sub") ? arg : NULL;
}

static int path_cwd(int dir)
{
	char sub[PATH_MAX];
	int status;
	pthread_t thread;
	void *result;

	CHECK(!path_join(sub, paths.host, "sub"));
	pid_t pid = fork();
	CHECK(pid >= 0);
	if (!pid)
		_exit(check_cwd(paths.host) || chdir("sub") || check_cwd(sub));
	CHECK(waitpid(pid, &status, 0) == pid && !status && !check_cwd(paths.host));
	CHECK(!pthread_create(&thread, NULL, shared_chdir, &thread));
	CHECK(!pthread_join(thread, &result) && !result && !check_cwd(sub));
	CHECK(!barrier("rename"));
	CHECK(!path_join(sub, paths.host, "moved") && !check_cwd(sub));
	CHECK(!fchdir(dir) && !check_cwd(paths.host));
	return 0;
}

static atomic_int closed;

static void *close_alias(void *arg)
{
	int rc = close(*(int *)arg);

	atomic_store(&closed, 1);
	return rc ? arg : NULL;
}

static int paths_allowed(int guest, int dir)
{
	/* The host checks the handle before and after dropping the final fd. */
	int fd = openat(dir, "same", O_RDONLY | O_CLOEXEC);
	CHECK(fd >= 0 && fcntl(fd, F_GETFD) == FD_CLOEXEC);
	int alias = dup(fd);
	CHECK(alias >= 0 && !fcntl(alias, F_GETFD) && !close(fd));
	CHECK(!syscall(SYS_faccessat2, alias, "", F_OK, AT_EMPTY_PATH));
	CHECK(!barrier("alias"));
	pthread_t closer;
	void *result;
	CHECK(!pthread_create(&closer, NULL, close_alias, &alias));
	/* The driver acknowledges only after CLOSE reaches the worker. */
	CHECK(!barrier("closing") && !atomic_load(&closed));
	CHECK(!barrier("release-close"));
	CHECK(!pthread_join(closer, &result) && !result && atomic_load(&closed));
	CHECK(!barrier("final"));

	CHECK(openat(-1, "same", O_RDONLY) == -1 && errno == EBADF);
	CHECK(openat(dir, "guest-only", O_RDONLY) == -1 && errno == ENOENT);
	CHECK(openat(dir, "same", O_DIRECTORY) == -1 && errno == ENOTDIR);
	CHECK(!chdir(paths.host) && !check_cwd(paths.host));
	CHECK(chdir("same") == -1 && errno == ENOTDIR && !check_cwd(paths.host));
	CHECK(access("guest-only", F_OK) == -1 && errno == ENOENT);
	CHECK(!faccessat(guest, "guest-only", F_OK, 0) && !guest_copy(guest));
	CHECK(!chdir("/tmp"));
	CHECK(!fchdir(guest) && !check_cwd(paths.guest));
	CHECK(!fchdir(dir) && !check_cwd(paths.host));
	fd = open("same", O_RDONLY);
	CHECK(fd >= 0 && fchdir(fd) == -1 && errno == ENOTDIR);
	CHECK(openat(fd, "same", O_RDONLY) == -1 && errno == ENOTDIR);
	CHECK(!path_guards(guest, fd) && !close(fd));

	/* Absolute paths ignore even a dirfd on the other stack. */
	fd = openat(guest, paths.file, O_RDONLY);
	CHECK(fd >= 0 && !close(fd));
	CHECK(!fchdir(guest) && !check_cwd(paths.guest));
	char absolute[PATH_MAX];
	CHECK(!path_join(absolute, paths.guest, "guest-only"));
	fd = openat(dir, absolute, O_RDONLY);
	CHECK(fd >= 0 && !close(fd));
	CHECK(!faccessat(dir, "sub", R_OK, 0));
	CHECK(utimensat(AT_FDCWD, paths.host, NULL, 0) == -1 && errno == EOPNOTSUPP);
	/* The test provider injects ESTALE at the first parent step. */
	fd = openat(dir, "sub/../same", O_RDONLY);
	CHECK(fd >= 0 && !close(fd));
	fd = openat(dir, "sub/./.", O_RDONLY | O_DIRECTORY);
	CHECK(fd >= 0 && !close(fd));
	CHECK(!access("/bin/busybox", R_OK));
	CHECK(openat(dir, "guest-only", O_RDONLY) == -1 && errno == ENOENT);
	fd = openat(dir, "same", O_RDONLY);
	CHECK(fd >= 0 && !syscall(SYS_faccessat2, fd, "", F_OK, AT_EMPTY_PATH) && !close(fd));
	CHECK(!fchdir(dir) && !path_cwd(dir));
	return 0;
}

static int guest_fixture(const char *leaf, int *dir)
{
	CHECK(!strncmp(leaf, "/kwfile-", 8) && !strchr(leaf + 1, '/'));
	CHECK(!path_join(paths.guest, "/tmp", leaf + 1));
	CHECK(!mkdir(paths.guest, 0700) && !chdir(paths.guest));
	*dir = open(".", O_RDONLY | O_DIRECTORY);
	int fd = open("same", O_CREAT | O_EXCL | O_RDWR, 0600);
	CHECK(*dir >= 0 && fd >= 0 && write(fd, "guest", 5) == 5);
	CHECK(!fstat(fd, &paths.before) && !close(fd));
	fd = open("guest-only", O_CREAT | O_EXCL | O_WRONLY, 0600);
	CHECK(fd >= 0 && !close(fd));
	return 0;
}

static int guest_finish(int guest)
{
	CHECK(!fchdir(guest) && !guest_unchanged(guest));
	CHECK(!barrier("settled"));
	CHECK(!close(guest) && !unlink("guest-only") && !unlink("same"));
	CHECK(!chdir("/tmp") && !rmdir(paths.guest));
	return 0;
}

static int paths_probe(const char *name, const char *leaf)
{
	int guest, denied = !strcmp(name, "no-open");
	CHECK(denied || !strcmp(name, "no-chdir") || !strcmp(name, "paths"));
	CHECK(!guest_fixture(leaf, &guest));
	long n = syscall(SYS_getcwd, paths.initial, sizeof(paths.initial));
	CHECK(n >= 2 && n <= PATH_MAX && memchr(paths.initial, 0, n) == paths.initial + n - 1);
	CHECK(strlen(leaf) < sizeof(paths.host));
	strcpy(paths.host, leaf);
	CHECK(!path_join(paths.file, paths.host, "same"));
	char short_buf[PATH_MAX];
	memset(short_buf, 0x5a, sizeof(short_buf));
	CHECK(syscall(SYS_getcwd, short_buf, n - 1) == -1 && errno == ERANGE);
	CHECK(short_buf[0] == 0x5a && !check_cwd(paths.initial));
	CHECK(!access(leaf, R_OK) && !access(paths.file, R_OK));
	int dir = open(leaf, O_RDONLY | O_DIRECTORY);
	if (denied) {
		CHECK(dir == -1 && errno == EOPNOTSUPP);
		CHECK(!chdir(leaf) && !check_cwd(paths.host) && !access("same", F_OK));
		CHECK(open("same", O_RDONLY) == -1 && errno == EOPNOTSUPP);
		CHECK(open("same", O_CREAT | O_RDWR | O_TRUNC, 0600) == -1 && errno == EOPNOTSUPP);
		CHECK(open("new", O_CREAT | O_RDONLY, 0600) == -1 && errno == EOPNOTSUPP);
		CHECK(access("new", F_OK) == -1 && errno == ENOENT);
	} else {
		CHECK(dir >= 0);
		if (!strcmp(name, "no-chdir")) {
			CHECK(chdir(leaf) == -1 && errno == EOPNOTSUPP);
			CHECK(fchdir(dir) == -1 && errno == EOPNOTSUPP);
			CHECK(!check_cwd(paths.guest));
			CHECK(!check_cwd(paths.initial));
		} else {
			CHECK(!paths_allowed(guest, dir));
		}
		CHECK(!close(dir));
	}
	return guest_finish(guest);
}
