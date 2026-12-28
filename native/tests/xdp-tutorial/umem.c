/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Opt-in adapter for the one 4096 x 4096 buffer in advanced03. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <stdio.h>
#include <sys/mman.h>
#include <unistd.h>

#define BYTES (4096UL * 4096)

#ifdef WRAP
#define ADAPT(name) __wrap_##name
extern void __real_free(void *);
extern int __real_posix_memalign(void **, size_t, size_t);
#define release __real_free
#else
#define ADAPT(name) name
/* This preload build targets the tutorial's glibc binary. Calling dlsym
 * from free itself would be unsafe during loader initialization. */
extern void __libc_free(void *);
#define release __libc_free
#endif

static _Atomic(void *) allocated;

int ADAPT(posix_memalign)(void **ptr, size_t align, size_t size)
{
	if (size != BYTES || align != 4096) {
#ifdef WRAP
		return __real_posix_memalign(ptr, align, size);
#else
		int (*fn)(void **, size_t, size_t) = dlsym(RTLD_NEXT, "posix_memalign");
		return fn ? fn(ptr, align, size) : ENOSYS;
#endif
	}
	int saved = errno;
	int fd = open("/dev/kwumem", O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		int err = errno;
		perror("kwumem open");
		errno = saved;
		return err;
	}
	/* DROP_MAP and XSK final release can run just after the preceding
	 * application exits. Retry that short interval without spinning.
	 */
	void *p;
	for (unsigned i = 0;; i++) {
		p = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
		if (p != MAP_FAILED || errno != ENOMEM || i == 50)
			break;
		usleep(10000);
	}
	int err = errno;
	close(fd);
	if (p == MAP_FAILED) {
		errno = err;
		perror("kwumem mmap");
		errno = saved;
		return err;
	}
	void *empty = NULL;
	if (!atomic_compare_exchange_strong(&allocated, &empty, p)) {
		munmap(p, size);
		errno = saved;
		return ENOMEM;
	}
	*ptr = p;
	errno = saved;
	return 0;
}

void ADAPT(free)(void *ptr)
{
	void *p = ptr;
	if (ptr && atomic_compare_exchange_strong(&allocated, &p, NULL)) {
		int saved = errno;
		munmap(ptr, BYTES);
		errno = saved;
	} else {
		release(ptr);
	}
}
