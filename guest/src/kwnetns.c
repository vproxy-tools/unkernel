// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors
#define _GNU_SOURCE
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include "kwnetns.h"

int main(int argc, char **argv)
{
	const char *self = "/proc/self/ns/net";
	char path[NAME_MAX + sizeof("/run/netns/")];
	struct stat a, b;
	if (argc != 2 || !*argv[1] || strchr(argv[1], '/') || strlen(argv[1]) > NAME_MAX ||
	    !strcmp(argv[1], ".") || !strcmp(argv[1], "..")) {
		fprintf(stderr, "usage: kwbox syscall-netns NAME\n");
		return 2;
	}
	snprintf(path, sizeof(path), "/run/netns/%s", argv[1]);
	umask(022);
	if ((mkdir("/run/netns", 0755) && errno != EEXIST) || lstat("/run/netns", &a))
		goto fail;
	if (!S_ISDIR(a.st_mode) || !(a.st_mode & S_IXOTH)) {
		errno = EACCES;
		goto fail;
	}
	if (kw_new_hostnet() || stat(self, &a))
		goto fail;
	int fd = open(path, O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0444);
	if (fd < 0)
		goto fail;
	close(fd);
	int mounted = !mount(self, path, NULL, MS_BIND, NULL);
	if (mounted && !stat(path, &b)) {
		if (a.st_dev == b.st_dev && a.st_ino == b.st_ino && (b.st_mode & S_IROTH))
			return 0;
		errno = EIO;
	}
	int saved = errno;
	if (mounted)
		umount2(path, MNT_DETACH);
	unlink(path);
	errno = saved;
fail:
	perror("kwbox syscall-netns");
	return 1;
}
