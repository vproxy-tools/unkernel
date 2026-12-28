// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
/*
 * kwbox: the kw layer's guest tools as one program (static aarch64 musl),
 * /usr/bin/kwbox in the base's kw layer, so that they share one copy of
 * libc. guest/base/build.sh compiles each tool's source as an object of
 * its own with its main renamed (-Dmain=kwtty_main, ...) and links them
 * with this file; each source still builds alone.
 *
 *   kwbox TOOL [ARG...]   run TOOL: tty (kwtty.c), 9p (kw9p.c), vsock
 *                         (kwvsock.c), shm (kwshm.c), wasi (kwwasi.c), cmd
 *                         (kwcmd.c), hotplug (kwhotplug.c), vtest
 *                         (gl/bridge/vtest-bridge.c, the guest GL
 *                         forwarder: vtest clients to the host),
 *                         with argv[0] and the process name (comm) the
 *                         program's own (kwtty, ..., vtest-bridge), so ps,
 *                         top and pidof tell the tools apart and their
 *                         messages keep their names
 *   /usr/lib/kw/kwwasi    kwwasi: binfmt_misc's interpreter for WASI
 *                         programs (/usr/lib/kw/rc registers this path,
 *                         and the kernel passes it as argv[0]; it cannot
 *                         pass a TOOL), a link to kwbox
 *   kwbox growfs DEV DIR  grow the ext4 file system on DEV, mounted at DIR,
 *                         to DEV's size (EXT4_IOC_RESIZE_FS, online); says
 *                         so on stdout when it grew it, nothing when it
 *                         already fills DEV. The base's /init runs it on
 *                         /data, whose disk the host may have made larger
 *                         (the page's Disk size setting)
 *   any other name        kwcmd's host command of that name: the links
 *                         /run/kw/bin/NAME -> /usr/bin/kwbox that
 *                         `kwbox cmd sync` makes (kwcmd.c)
 *
 * So a host command may have any name but kwbox and kwcmd
 * (js/core/commands.ts checkCommandName(), kwcmd.c valid_name()), the
 * tools' names included.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <linux/fs.h>
#include <linux/reboot.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/reboot.h>

#ifndef EXT4_IOC_RESIZE_FS
#define EXT4_IOC_RESIZE_FS _IOW('f', 16, uint64_t)
#endif

typedef int tool_main(int argc, char **argv);
tool_main kwtty_main, kw9p_main, kwnetns_main, kwboot_main;
tool_main kwinit_main;
#ifndef KWBOX_EMBEDDED
tool_main kwvsock_main, kwshm_main, kwwasi_main, kwcmd_main, kwhotplug_main, vtest_bridge_main;
#endif

static int umount_main(int argc, char **argv)
{
	if (argc != 2) {
		fprintf(stderr, "usage: kwbox umount MOUNTPOINT\n");
		return 2;
	}
	if (umount2(argv[1], 0) != 0 && umount2(argv[1], MNT_DETACH) != 0) {
		fprintf(stderr, "umount: %s: %s\n", argv[1], strerror(errno));
		return 1;
	}
	return 0;
}

static int shutdown_main(int argc, char **argv)
{
	if (argc == 1) {
		/* Preserve the distro shutdown hooks when it owns PID 1. */
		if (!access("/usr/local/sbin/poweroff", X_OK))
			execl("/usr/local/sbin/poweroff", "poweroff", (char *)NULL);
		else
			execlp("poweroff", "poweroff", (char *)NULL);
		perror("poweroff");
		return 1;
	}
	if (argc != 2 || strcmp(argv[1], "managed"))
		return 2;
	/* Signal PID 1 gracefully; if still alive after brief grace, power off. */
	(void)kill(1, SIGTERM);
	usleep(100000);
	sync();
	(void)reboot(LINUX_REBOOT_CMD_POWER_OFF);
	return 0;
}

#ifdef KWBOX_EMBEDDED
/* Keep instance control independent of the image's userspace and PATH. */
static int signal_init_main(int argc, char **argv)
{
	char *end;
	long sig;

	if (argc != 2)
		return 2;
	sig = strtol(argv[1], &end, 10);
	if (*end || sig < 1 || sig >= NSIG)
		return 2;
	if (kill(1, (int)sig)) {
		perror("signal PID 1");
		return 1;
	}
	return 0;
}
#endif

static const struct { const char *name, *prog; tool_main *main; } tools[] = {
	{ "configure", "kwboot", kwboot_main },
	{ "tty", "kwtty", kwtty_main },
	{ "9p", "kw9p", kw9p_main },
	{ "syscall-mount", "kwfilefs", kw9p_main },
	{ "syscall-netns", "kwnetns", kwnetns_main },
	{ "umount", "umount", umount_main },
	{ "shutdown", "shutdown", shutdown_main },
	{ "init", "kwinit", kwinit_main },
#ifdef KWBOX_EMBEDDED
	{ "signal-init", "signal-init", signal_init_main },
#else
	{ "vsock", "kwvsock", kwvsock_main }, { "shm", "kwshm", kwshm_main },
	{ "wasi", "kwwasi", kwwasi_main }, { "cmd", "kwcmd", kwcmd_main },
	{ "hotplug", "kwhotplug", kwhotplug_main },
	{ "vtest", "vtest-bridge", vtest_bridge_main },
#endif
};

static uint32_t le32(const unsigned char *p)
{
	return p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24;
}

/* kwbox growfs DEV DIR: the superblock (offset 1024 on DEV) gives the
 * block size and count, BLKGETSIZE64 the device's size. */
int kwbox_growfs_main(int argc, char **argv)
{
	unsigned char sb[1024];
	uint64_t bytes, old, n;
	uint32_t bs;
	int dev, dir;

	if (argc != 3) {
		fprintf(stderr, "usage: kwbox growfs DEV DIR\n");
		return 2;
	}
	dev = open(argv[1], O_RDONLY | O_CLOEXEC);
	if (dev < 0 || ioctl(dev, BLKGETSIZE64, &bytes) < 0 || pread(dev, sb, sizeof(sb), 1024) != sizeof(sb)) {
		fprintf(stderr, "growfs: %s: %s\n", argv[1], strerror(errno));
		return 1;
	}
	close(dev);
	if (sb[56] != 0x53 || sb[57] != 0xef || le32(sb + 24) > 6) {
		fprintf(stderr, "growfs: %s: not an ext4 file system\n", argv[1]);
		return 1;
	}
	bs = 1024u << le32(sb + 24);
	old = le32(sb + 4) | (le32(sb + 96) & 0x80 /* INCOMPAT_64BIT */ ? (uint64_t)le32(sb + 0x150) << 32 : 0);
	n = bytes / bs;
	if (n <= old)
		return 0;
	dir = open(argv[2], O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (dir < 0 || ioctl(dir, EXT4_IOC_RESIZE_FS, &n) < 0) {
		fprintf(stderr, "growfs: %s: %s\n", argv[2], strerror(errno));
		return 1;
	}
	close(dir);
	printf("grew %s from %llu MiB to %llu MiB\n", argv[2],
	       (unsigned long long)(old * bs >> 20), (unsigned long long)(n * bs >> 20));
	return 0;
}

int kwbox_inproc_main(int argc, char **argv)
{
	for (size_t i = 0; argc >= 2 && i < sizeof(tools) / sizeof(tools[0]); i++) {
		if (!strcmp(argv[1], tools[i].name)) {
			argv[1] = (char *)tools[i].prog;
			prctl(PR_SET_NAME, tools[i].prog);
			return tools[i].main(argc - 1, argv + 1);
		}
	}
	if (argc >= 2 && !strcmp(argv[1], "growfs"))
		return kwbox_growfs_main(argc - 1, argv + 1);
	fprintf(stderr, "usage: kwbox TOOL [ARG...]\n");
	return 2;
}

int main(int argc, char **argv)
{
	const char *base = argc ? strrchr(argv[0], '/') : NULL;

	base = base ? base + 1 : argc ? argv[0] : "kwbox";
#ifdef KWBOX_EMBEDDED
	if (!strcmp(base, "kwinit"))
		return kwinit_main(argc, argv);
	if (argc <= 1 && getpid() == 1)
		return kwinit_main(argc, argv);
	return kwbox_inproc_main(argc, argv);
#else
	if (argc && !strcmp(argv[0], "/usr/lib/kw/kwwasi"))
		return kwwasi_main(argc, argv);
	if (strcmp(base, "kwbox"))
		return kwcmd_main(argc, argv);
	return kwbox_inproc_main(argc, argv);
#endif
}
