// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors
/* Exercise the same /dev/shm inode via an open mapping and a renamed path. */
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void)
{
	const char *path = "/dev/shm/shared";
	const char *moved = "/dev/shm/moved";
	int fd = open(path, O_CREAT | O_EXCL | O_RDWR, 0600);
	assert(fd >= 0 && ftruncate(fd, 4096) == 0);
	char *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	assert(p != MAP_FAILED);
	close(fd);
	memcpy(p, "start", 5);
	assert(rename(path, moved) == 0);
	pid_t pid = fork();
	assert(pid >= 0);
	if (pid == 0) {
		char buf[5];
		int fresh = open(moved, O_RDWR);
		assert(fresh >= 0 && read(fresh, buf, 5) == 5 && !memcmp(buf, "start", 5));
		assert(pwrite(fresh, "child", 5, 0) == 5);
		assert(unlink(moved) == 0);
		close(fresh);
		_exit(0);
	}
	int status;
	assert(waitpid(pid, &status, 0) == pid && status == 0);
	assert(!memcmp(p, "child", 5));
	assert(munmap(p, 4096) == 0);
	return 0;
}
