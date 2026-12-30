/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Startup options shared by the embedded init and the distro control tool. */
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "kwboot.h"

extern int kw_mkdirs(char *path);
extern int kwbox_growfs_main(int argc, char **argv);
extern int kw9p_main(int argc, char **argv);
extern int kwnetns_main(int argc, char **argv);

/* Open before applying mounts and dropping privileges. The descriptor is
 * private to the launcher and never reaches the application.
 */
static int status_fd = -1;

int kw_boot_fd(void)
{
	return status_fd;
}

int kw_boot_report(const char *event)
{
	size_t len = strlen(event);
	ssize_t n;

	if (status_fd < 0)
		return 0;
	do
		n = write(status_fd, event, len);
	while (n < 0 && errno == EINTR);
	return n == (ssize_t)len ? 0 : 1;
}

int kw_boot_error(int code, int error, const char *stage, const char *path)
{
	char text[4096 + 128];

	snprintf(text, sizeof(text), "failed %d %d %s %s", code, error ?: EIO,
		 stage, path ?: "");
	kw_boot_report(text);
	return code;
}

static void parse_boot_spec(struct boot_cfg *cfg, char *buf, size_t len)
{
	size_t off = 0;

	while (off < len) {
		char *rec = buf + off;
		size_t rlen = strnlen(rec, len - off);
		off += rlen + 1;
		if (!rlen)
			continue;
		char *eq = strchr(rec, '=');
		if (!eq)
			continue;
		*eq = '\0';
		char *key = rec;
		char *val = eq + 1;

		if (!strcmp(key, "notify")) {
			cfg->notify = true;
		} else if (!strcmp(key, "mode")) {
			cfg->mode = val;
		} else if (!strcmp(key, "hostname")) {
			cfg->hostname = val;
		} else if (!strcmp(key, "app_cpus")) {
			cfg->app_cpus = val;
		} else if (!strcmp(key, "workdir")) {
			cfg->workdir = val;
		} else if (!strcmp(key, "user")) {
			cfg->user = val;
		} else if (!strcmp(key, "stdio")) {
			cfg->stdio_mode = val;
		} else if (!strcmp(key, "host_net")) {
			cfg->host_net = val;
		} else if (!strcmp(key, "tty_daemon")) {
			cfg->tty_daemon = strcmp(val, "0") != 0;
		} else if (!strcmp(key, "net")) {
			/* format: static <ip> <mask> <gw> <dns> */
			if (!strncmp(val, "static ", 7)) {
				char *p = val + 7;
				char *s2 = strchr(p, ' ');
				if (s2) {
					*s2 = '\0';
					cfg->net_ip = p;
					p = s2 + 1;
					char *s3 = strchr(p, ' ');
					if (s3) {
						*s3 = '\0';
						cfg->net_mask = p;
						p = s3 + 1;
						char *s4 = strchr(p, ' ');
						if (s4) {
							*s4 = '\0';
							cfg->net_gw = p;
							cfg->net_dns = s4 + 1;
						} else {
							cfg->net_gw = p;
						}
					}
				}
			}
		} else if (!strcmp(key, "syscall_mount") || !strcmp(key, "mount_9p")) {
			/* Both records encode source, guest path (may contain spaces), mode. */
			bool direct = !strcmp(key, "syscall_mount");
			char *path = strchr(val, ' '), *mode = strrchr(val, ' ');

			if (!path || path == mode || (direct ? cfg->n_sc_mounts == MAX_SC_MOUNTS :
								cfg->n_p9_mounts == MAX_MOUNTS))
				continue;
			*path++ = 0;
			*mode++ = 0;
			char *exec = strchr(mode, ',');

			if (exec)
				*exec++ = 0;
			struct mount_item item = { val, path, !strcmp(mode, "ro"), exec };
			if (direct)
				cfg->sc_mounts[cfg->n_sc_mounts++] = item;
			else
				cfg->p9_mounts[cfg->n_p9_mounts++] = item;
			if (!strcmp(path, "/tmp"))
				cfg->has_tmp_mount = true;
			if (!strcmp(path, "/run"))
				cfg->has_run_mount = true;
			if (!strcmp(path, "/dev/shm"))
				cfg->has_shm_mount = true;
		} else if (!strcmp(key, "data_disk")) {
			char *s1 = strchr(val, ' ');
			if (s1) {
				*s1 = '\0';
				cfg->data_disk = (struct mount_item){ val, s1 + 1, false, NULL };
			}
		} else if (!strcmp(key, "env") && cfg->n_envs < MAX_ENVS) {
			cfg->envs[cfg->n_envs++] = val;
		} else if (!strcmp(key, "argv") && cfg->argc < MAX_ARGS) {
			cfg->argv[cfg->argc++] = val;
		}
	}
	cfg->argv[cfg->argc] = NULL;
}

static int setup_hostname(const char *wanted)
{
	char buf[65] = { 0 };
	const char *name = wanted;

	if (!name || !*name) {
		int fd = open("/etc/hostname", O_RDONLY | O_CLOEXEC);
		if (fd >= 0) {
			ssize_t n = read(fd, buf, sizeof(buf) - 1);
			close(fd);
			while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' ||
					 buf[n - 1] == ' ' || buf[n - 1] == '\t'))
				buf[--n] = '\0';
			buf[strcspn(buf, "\r\n")] = 0;
			if (*buf && strcmp(buf, "localhost") && strncmp(buf, "localhost.", 10))
				name = buf;
		}
	}
	if (!name || !*name)
		name = "unkernel";
	return sethostname(name, strlen(name));
}

static int kw_read_boot(struct boot_cfg *cfg)
{
	static char buf[MAX_BOOT_SPEC + 1];
	size_t len = 0;
	int fd = open("/proc/kw-boot", O_RDONLY | O_CLOEXEC);

	memset(cfg, 0, sizeof(*cfg));
	cfg->tty_daemon = true;
	/* The base and direct C callers can boot without any records. */
	if (fd < 0 && errno == ENOENT)
		return 0;
	if (fd < 0) {
		perror("open /proc/kw-boot");
		return 1;
	}
	while (len < sizeof(buf)) {
		ssize_t n = read(fd, buf + len, sizeof(buf) - len);

		if (n < 0 && errno == EINTR)
			continue;
		if (n < 0) {
			perror("read /proc/kw-boot");
			close(fd);
			return 1;
		}
		if (!n)
			break;
		len += n;
	}
	close(fd);
	if (len > MAX_BOOT_SPEC || !len || buf[len - 1])
		return 1;
	parse_boot_spec(cfg, buf, len);
	if (cfg->notify) {
		status_fd = open("/proc/kw-boot-status", O_RDWR | O_CLOEXEC);
		if (status_fd < 0) {
			perror("open /proc/kw-boot-status");
			return 1;
		}
	}
	return 0;
}

/* kwfilefs can create synthetic mount points even on a read-only root.
 * Only create directories if the underlying filesystem needs them.
 */
static int mount_temp(const char *source, char *path, const char *type,
		      unsigned long flags, const char *data)
{
	int ret = mount(source, path, type, flags, data);

	if (ret && errno == ENOENT && !kw_mkdirs(path))
		ret = mount(source, path, type, flags, data);
	return ret;
}

static int mount_export(const struct mount_item *item, bool direct)
{
	char *args[] = { direct ? "kwfilefs" : "kw9p", item->a, item->b,
			 item->ro ? "ro" : NULL, NULL };

	if (direct && (!strcmp(item->a, "tmpfs") || !strncmp(item->a, "tmpfs:", 6))) {
		unsigned long flags = MS_NOSUID | MS_NODEV | (item->ro ? MS_RDONLY : 0);
		bool run = !strcmp(item->b, "/run");
		bool guest = !strcmp(item->a, "tmpfs");
		char source[64], data[64] = "";
		int ret;

		if (guest) {
			strcpy(source, "tmpfs");
			strcpy(data, run ? "mode=0755" : "mode=1777");
		} else {
			snprintf(source, sizeof(source), "kwfile:%s", item->a + 6);
		}
		if (item->exec && !strcmp(item->exec, "noexec")) {
			flags |= MS_NOEXEC;
		} else if (item->exec) {
			size_t n = strlen(data);

			snprintf(data + n, sizeof(data) - n, "%skwexec=%s", n ? "," : "", item->exec);
		}
		ret = mount_temp(source, item->b, guest ? "tmpfs" : "kwfilefs", flags, *data ? data : NULL);
		if (!ret && guest && run && !item->ro)
			ret = mkdir("/run/lock", 0755);
		if (ret)
			perror(item->b);
		return ret;
	}
	return kw9p_main(item->ro ? 4 : 3, args);
}

/* The initramfs uses /run for its own state and mounts it before pivot_root.
 * The mount moves with /dev, /proc and /sys. All remaining exports are
 * installed once, on the final root, before handing control to init.
 */
static int exports(const struct boot_cfg *cfg, bool run_only)
{
	for (int i = 0; i < cfg->n_sc_mounts + cfg->n_p9_mounts; i++) {
		bool direct = i < cfg->n_sc_mounts;
		const struct mount_item *item = direct ? cfg->sc_mounts + i :
			cfg->p9_mounts + (i - cfg->n_sc_mounts);

		if ((!strcmp(item->b, "/run")) != run_only)
			continue;
		if (mount_export(item, direct))
			return kw_boot_error(125, errno, direct ? "kwfilefs" : "9p", item->b);
	}
	return 0;
}

/* The boot mounts are distinct filesystems. Compare with the parent,
 * including on kwfilefs where statx describes the exported host inode.
 */
bool kw_is_mount(const char *path)
{
	struct stat st, parent;
	const char *slash = strrchr(path, '/');
	char dir[PATH_MAX];
	size_t n;

	if (!slash)
		return false;
	n = slash == path ? 1 : slash - path;

	if (n >= sizeof(dir))
		return false;
	memcpy(dir, path, n);
	dir[n] = 0;
	return !stat(path, &st) && !stat(dir, &parent) && st.st_dev != parent.st_dev;
}

/* The base needs these before pivot_root. An exported root starts here
 * directly, and a second call on the final root keeps the moved mounts.
 */
int kw_boot_early(struct boot_cfg *cfg)
{
	const unsigned long flags = MS_NOSUID | MS_NODEV | MS_NOEXEC;

	if ((!kw_is_mount("/dev") && mount("devtmpfs", "/dev", "devtmpfs", MS_NOSUID, "mode=0755")) ||
	    (!kw_is_mount("/proc") && mount("proc", "/proc", "proc", flags, NULL)) ||
	    (!kw_is_mount("/sys") && mount("sysfs", "/sys", "sysfs", flags, NULL))) {
		perror("kwbox: early mounts");
		return 125;
	}
	if (kw_read_boot(cfg))
		return 125;
	if (kw_is_mount("/run"))
		return 0;
	if (cfg->has_run_mount)
		return exports(cfg, true);
	if (mount("tmpfs", "/run", "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755"))
		return kw_boot_error(125, errno, "tmpfs", "/run");
	(void)mkdir("/run/lock", 0755);
	return 0;
}

static void tune_writeback(const char *path)
{
	int fd = open(path, O_WRONLY | O_CLOEXEC);

	if (fd >= 0) {
		(void)!write(fd, "100\n", 4);
		close(fd);
	}
}

/* /init selects the labelled disk for the overlay. With an exported root
 * the host supplies the block device explicitly. Apply the same settings.
 */
static int mount_data(char *dev, char *path)
{
	char *args[] = { "growfs", dev, path, NULL };
	char queue[128], value[32];
	struct stat st;
	bool discard = false;
	int fd;

	if (kw_is_mount(path))
		return 0;
	snprintf(queue, sizeof(queue), "/sys/class/block/%s/queue/discard_max_bytes",
		 strrchr(dev, '/') ? strrchr(dev, '/') + 1 : dev);
	fd = open(queue, O_RDONLY | O_CLOEXEC);
	if (fd >= 0) {
		discard = read(fd, value, sizeof(value)) > 0 && value[0] != '0';
		close(fd);
	}
	if (mount(dev, path, "ext4", MS_NOATIME, discard ? "commit=1,discard" : "commit=1"))
		return -1;
	if (!stat(path, &st) && (st.st_uid || st.st_gid))
		(void)chown(path, 0, 0);
	(void)kwbox_growfs_main(3, args);
	tune_writeback("/proc/sys/vm/dirty_expire_centisecs");
	tune_writeback("/proc/sys/vm/dirty_writeback_centisecs");
	return 0;
}

int kw_configure(const struct boot_cfg *cfg)
{
	if (setup_hostname(cfg->hostname))
		return kw_boot_error(125, errno, "hostname", cfg->hostname);
	if (cfg->data_disk.a && mount_data(cfg->data_disk.a, cfg->data_disk.b))
		return kw_boot_error(125, errno, "data", cfg->data_disk.b);
	if (exports(cfg, false))
		return 125;
	if (cfg->host_net && !strncmp(cfg->host_net, "netns:", 6)) {
		char *av[] = { "kwnetns", cfg->host_net + 6, NULL };
		int status;
		pid_t waited, pid = fork();

		if (!pid)
			_exit(kwnetns_main(2, av));
		if (pid < 0)
			return kw_boot_error(125, errno, "fork", "netns");
		do
			waited = waitpid(pid, &status, 0);
		while (waited < 0 && errno == EINTR);
		if (waited < 0 || !WIFEXITED(status) || WEXITSTATUS(status))
			return kw_boot_error(125, waited < 0 ? errno : EIO, "netns", cfg->host_net + 6);
	}
	return kw_boot_report("configured");
}

int main(int argc, char **argv)
{
	struct boot_cfg cfg;

	if (argc == 3 && !strcmp(argv[1], "data"))
		return mount_data(argv[2], "/data") ? 1 : 0;
	if (argc != 2 || strcmp(argv[1], "early"))
		return 2;
	if (kw_boot_early(&cfg))
		return 125;
	if (access("/run", W_OK))
		return kw_boot_error(125, errno, "initramfs", "/run");
	return 0;
}
