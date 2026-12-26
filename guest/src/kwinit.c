// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors
/*
 * kwinit: Native-Only PID 1 bootstrapper embedded inside static Native kwbox.
 *
 * Launched directly from read-only shmem (root->kwbox_image) by Guest Linux
 * kernel_init() in Native-Only mode (zero kwemu, zero files written to RootFS).
 *
 * Responsibilities:
 *   1. Mount /proc, read structured NUL-delimited /proc/kw-boot spec.
 *   2. Mount /sys, /sys/fs/cgroup, /dev/pts, /dev/shm, /run, /tmp; symlink
 *      /dev/{fd,stdin,stdout,stderr}.
 *   3. Set hostname and ping_group_range.
 *   4. Mount additional --syscall-mount (kwfilefs), --mount (9p), and --data.
 *   5. Configure lo, eth0 (static IP/mask/gw + bind-mounted /etc/resolv.conf),
 *      and optional --host-net (init or netns:NAME).
 *   6. Fork background in-memory Native kwbox tty serve (AF_VSOCK:1022).
 *   7. In direct mode: apply workdir, user, env, stdio (console/pipes), then
 *      execve() in-place into the target PID 1 executable.
 *      In idle mode: reap orphans until SIGTERM/SIGINT, then sync & poweroff.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/reboot.h>
#include <linux/vm_sockets.h>
#include <net/if.h>
#include <net/route.h>
#include <netinet/in.h>
#include <pwd.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "kwnetns.h"

extern int kwtty_main(int argc, char **argv);
extern int kw9p_main(int argc, char **argv);
extern int kwnetns_main(int argc, char **argv);
extern int kwbox_growfs_main(int argc, char **argv);

#define KW_STDIO_VSOCK_PORT 1023U
#define MAX_BOOT_SPEC       65536
#define MAX_MOUNTS          64
#define MAX_ARGS            256
#define MAX_ENVS            256

struct mount_item {
	char *a; /* export id or 9p aname or dev */
	char *b; /* guest path */
	bool ro;
};

struct boot_cfg {
	char *mode;       /* "direct" or "idle" */
	char *hostname;
	char *workdir;
	char *user;
	char *stdio_mode; /* "console", "pipes", "pty" */
	char *host_net;   /* "off", "init", "netns:NAME" */
	char *net_ip, *net_mask, *net_gw, *net_dns;
	bool tty_daemon;
	bool has_tmp_mount;
	struct mount_item sc_mounts[MAX_MOUNTS];
	int n_sc_mounts;
	struct mount_item p9_mounts[MAX_MOUNTS];
	int n_p9_mounts;
	struct mount_item data_disk;
	char *envs[MAX_ENVS];
	int n_envs;
	char *argv[MAX_ARGS + 1];
	int argc;
};

static volatile sig_atomic_t g_stop = 0;

static void on_stop_sig(int sig)
{
	(void)sig;
	g_stop = 1;
}

static void try_mount(const char *src, const char *tgt, const char *fstype,
		      unsigned long flags, const void *data)
{
	if (mount(src, tgt, fstype, flags, data) != 0 && errno != EBUSY) {
		/* Best-effort for optional pseudofs (e.g. cgroup2). */
		if (strcmp(fstype, "cgroup2") != 0)
			fprintf(stderr, "kwinit: mount %s on %s (%s): %s\n",
				src, tgt, fstype, strerror(errno));
	}
}

static void write_file_str(const char *path, const char *s)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
	if (fd < 0)
		return;
	(void)!write(fd, s, strlen(s));
	close(fd);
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

		if (!strcmp(key, "mode")) {
			cfg->mode = val;
		} else if (!strcmp(key, "hostname")) {
			cfg->hostname = val;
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
			char *s1 = strchr(val, ' ');
			if (s1 && !strncmp(val, "static ", 7)) {
				char *p = s1 + 1;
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
		} else if (!strcmp(key, "syscall_mount") && cfg->n_sc_mounts < MAX_MOUNTS) {
			/* format: <id> <guest_path> <rw|ro> */
			char *s1 = strchr(val, ' ');
			if (s1) {
				*s1 = '\0';
				char *p = s1 + 1;
				char *s2 = strchr(p, ' ');
				bool ro = false;
				if (s2) {
					*s2 = '\0';
					ro = !strcmp(s2 + 1, "ro");
				}
				cfg->sc_mounts[cfg->n_sc_mounts++] = (struct mount_item){ val, p, ro };
				if (!strcmp(p, "/tmp"))
					cfg->has_tmp_mount = true;
			}
		} else if (!strcmp(key, "mount_9p") && cfg->n_p9_mounts < MAX_MOUNTS) {
			/* format: <aname> <guest_path> <rw|ro> */
			char *s1 = strchr(val, ' ');
			if (s1) {
				*s1 = '\0';
				char *p = s1 + 1;
				char *s2 = strchr(p, ' ');
				bool ro = false;
				if (s2) {
					*s2 = '\0';
					ro = !strcmp(s2 + 1, "ro");
				}
				cfg->p9_mounts[cfg->n_p9_mounts++] = (struct mount_item){ val, p, ro };
			}
		} else if (!strcmp(key, "data_disk")) {
			char *s1 = strchr(val, ' ');
			if (s1) {
				*s1 = '\0';
				cfg->data_disk = (struct mount_item){ val, s1 + 1, false };
			}
		} else if (!strcmp(key, "env") && cfg->n_envs < MAX_ENVS) {
			cfg->envs[cfg->n_envs++] = val;
		} else if (!strcmp(key, "argv") && cfg->argc < MAX_ARGS) {
			cfg->argv[cfg->argc++] = val;
		}
	}
	cfg->argv[cfg->argc] = NULL;
}

static void setup_hostname(const char *wanted)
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
			if (n > 0)
				name = buf;
		}
	}
	if (!name || !*name)
		name = "unkernel";
	(void)sethostname(name, strlen(name));
}

static void setup_network(const struct boot_cfg *cfg)
{
	int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (s >= 0) {
		struct ifreq ifr;
		memset(&ifr, 0, sizeof(ifr));
		strcpy(ifr.ifr_name, "lo");
		if (ioctl(s, SIOCGIFFLAGS, &ifr) == 0) {
			ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
			(void)ioctl(s, SIOCSIFFLAGS, &ifr);
		}

		if (cfg->net_ip && *cfg->net_ip && cfg->net_mask && *cfg->net_mask) {
			memset(&ifr, 0, sizeof(ifr));
			strcpy(ifr.ifr_name, "eth0");
			if (ioctl(s, SIOCGIFFLAGS, &ifr) == 0) {
				struct sockaddr_in *sin;

				ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
				(void)ioctl(s, SIOCSIFFLAGS, &ifr);

				memset(&ifr, 0, sizeof(ifr));
				strcpy(ifr.ifr_name, "eth0");
				sin = (struct sockaddr_in *)&ifr.ifr_addr;
				sin->sin_family = AF_INET;
				if (inet_pton(AF_INET, cfg->net_ip, &sin->sin_addr) == 1)
					(void)ioctl(s, SIOCSIFADDR, &ifr);

				memset(&ifr, 0, sizeof(ifr));
				strcpy(ifr.ifr_name, "eth0");
				sin = (struct sockaddr_in *)&ifr.ifr_netmask;
				sin->sin_family = AF_INET;
				if (inet_pton(AF_INET, cfg->net_mask, &sin->sin_addr) == 1)
					(void)ioctl(s, SIOCSIFNETMASK, &ifr);

				if (cfg->net_gw && *cfg->net_gw) {
					struct rtentry rt;
					memset(&rt, 0, sizeof(rt));
					((struct sockaddr_in *)&rt.rt_dst)->sin_family = AF_INET;
					((struct sockaddr_in *)&rt.rt_genmask)->sin_family = AF_INET;
					sin = (struct sockaddr_in *)&rt.rt_gateway;
					sin->sin_family = AF_INET;
					if (inet_pton(AF_INET, cfg->net_gw, &sin->sin_addr) == 1) {
						rt.rt_flags = RTF_UP | RTF_GATEWAY;
						(void)ioctl(s, SIOCADDRT, &rt);
					}
				}
			}
			if (cfg->net_dns && *cfg->net_dns) {
				char resolv[128];
				snprintf(resolv, sizeof(resolv), "nameserver %s\n", cfg->net_dns);
				write_file_str("/run/kw-resolv.conf", resolv);
				(void)mount("/run/kw-resolv.conf", "/etc/resolv.conf", NULL, MS_BIND, NULL);
			}
		}
		close(s);
	}

	if (cfg->host_net && *cfg->host_net) {
		if (!strcmp(cfg->host_net, "init")) {
			int nl = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
			if (nl >= 0) {
				(void)kw_marker(nl, 1);
				(void)kw_marker(nl, 0);
				close(nl);
			}
		} else if (!strncmp(cfg->host_net, "netns:", 6) && cfg->host_net[6]) {
			char *av[3] = { "kwnetns", cfg->host_net + 6, NULL };
			pid_t pid = fork();
			if (pid == 0)
				_exit(kwnetns_main(2, av));
			if (pid > 0)
				waitpid(pid, NULL, 0);
		}
	}
}

static int connect_stdio_pipe(char kind)
{
	struct sockaddr_vm a = {
		.svm_family = AF_VSOCK,
		.svm_cid = VMADDR_CID_HOST,
		.svm_port = KW_STDIO_VSOCK_PORT,
	};
	int s = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (s < 0)
		return -1;
	if (connect(s, (struct sockaddr *)&a, sizeof(a)) < 0) {
		close(s);
		return -1;
	}
	if (write(s, &kind, 1) != 1) {
		close(s);
		return -1;
	}
	char go = 0;
	if (read(s, &go, 1) != 1 || go != 'G') {
		close(s);
		return -1;
	}
	return s;
}

static int apply_user(const char *spec, char *home_out, size_t home_cap, char *user_out, size_t user_cap)
{
	uid_t uid = 0;
	gid_t gid = 0;
	bool has_gid = false;
	const char *uname = "root";

	snprintf(home_out, home_cap, "/root");
	snprintf(user_out, user_cap, "root");
	if (!spec || !*spec || !strcmp(spec, "0") || !strcmp(spec, "0:0") || !strcmp(spec, "root"))
		return 0;

	char copy[128];
	snprintf(copy, sizeof(copy), "%s", spec);
	char *colon = strchr(copy, ':');
	if (colon) {
		*colon = '\0';
		char *end = NULL;
		unsigned long g = strtoul(colon + 1, &end, 10);
		if (end && *end == '\0') {
			gid = (gid_t)g;
			has_gid = true;
		} else {
			struct group *gr = getgrnam(colon + 1);
			if (!gr)
				return -ENOENT;
			gid = gr->gr_gid;
			has_gid = true;
		}
	}

	char *end = NULL;
	unsigned long u = strtoul(copy, &end, 10);
	struct passwd *pw = NULL;
	if (end && *end == '\0' && copy[0] != '\0') {
		uid = (uid_t)u;
		pw = getpwuid(uid);
	} else {
		pw = getpwnam(copy);
		if (!pw)
			return -ENOENT;
		uid = pw->pw_uid;
	}
	if (pw) {
		if (!has_gid)
			gid = pw->pw_gid;
		if (pw->pw_dir && *pw->pw_dir)
			snprintf(home_out, home_cap, "%s", pw->pw_dir);
		if (pw->pw_name && *pw->pw_name)
			uname = pw->pw_name;
	}
	snprintf(user_out, user_cap, "%s", uname);

	if (pw) {
		(void)initgroups(pw->pw_name, gid);
	} else {
		(void)setgroups(0, NULL);
	}
	if (setgid(gid) != 0 || setuid(uid) != 0)
		return -errno;
	return 0;
}

static bool find_in_path(const char *cmd, const char *path_env, char *out, size_t cap)
{
	if (strchr(cmd, '/')) {
		snprintf(out, cap, "%s", cmd);
		return true;
	}
	if (!path_env)
		path_env = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
	const char *p = path_env;
	while (*p) {
		const char *c = strchr(p, ':');
		size_t dlen = c ? (size_t)(c - p) : strlen(p);
		if (dlen == 0) {
			snprintf(out, cap, "./%s", cmd);
		} else {
			snprintf(out, cap, "%.*s/%s", (int)dlen, p, cmd);
		}
		struct stat st;
		if (stat(out, &st) == 0 && S_ISREG(st.st_mode) && access(out, X_OK) == 0)
			return true;
		if (!c)
			break;
		p = c + 1;
	}
	snprintf(out, cap, "%s", cmd);
	return false;
}

int kwinit_main(int argc, char **argv)
{
	(void)argc;
	(void)argv;

	/* 1. Mount /proc first so /proc/kw-boot is accessible. Also ensure /dev is
	 *    available even on a minimal scratch rootfs with no pre-existing /dev. */
	try_mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
	if (access("/dev/null", F_OK) != 0)
		try_mount("devtmpfs", "/dev", "devtmpfs", MS_NOSUID, "mode=0755");
	if (fcntl(0, F_GETFD) < 0) {
		int cfd = open("/dev/console", O_RDWR);
		if (cfd >= 0) {
			if (cfd != 0)
				dup2(cfd, 0);
			dup2(0, 1);
			dup2(0, 2);
			if (cfd > 2)
				close(cfd);
		}
	}

	static char spec_buf[MAX_BOOT_SPEC + 1];
	ssize_t spec_len = 0;
	int bfd = open("/proc/kw-boot", O_RDONLY | O_CLOEXEC);
	if (bfd >= 0) {
		while (spec_len < MAX_BOOT_SPEC) {
			ssize_t n = read(bfd, spec_buf + spec_len, MAX_BOOT_SPEC - spec_len);
			if (n <= 0)
				break;
			spec_len += n;
		}
		close(bfd);
		spec_buf[spec_len] = '\0';
	}

	struct boot_cfg cfg;
	memset(&cfg, 0, sizeof(cfg));
	cfg.tty_daemon = true;
	parse_boot_spec(&cfg, spec_buf, (size_t)spec_len);

	/* 2. Mount standard pseudofilesystems & /dev symlinks. */
	try_mount("sysfs", "/sys", "sysfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
	try_mount("cgroup2", "/sys/fs/cgroup", "cgroup2", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
	(void)mkdir("/dev/pts", 0755);
	try_mount("devpts", "/dev/pts", "devpts", MS_NOSUID | MS_NOEXEC, "gid=5,mode=620,ptmxmode=0666");
	(void)mkdir("/dev/shm", 01777);
	try_mount("tmpfs", "/dev/shm", "tmpfs", MS_NOSUID | MS_NODEV, "mode=1777");
	try_mount("tmpfs", "/run", "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755");
	(void)mkdir("/run/lock", 0755);
	if (!cfg.has_tmp_mount)
		try_mount("tmpfs", "/tmp", "tmpfs", MS_NOSUID | MS_NODEV, "mode=1777");
	(void)symlink("/proc/self/fd", "/dev/fd");
	(void)symlink("/proc/self/fd/0", "/dev/stdin");
	(void)symlink("/proc/self/fd/1", "/dev/stdout");
	(void)symlink("/proc/self/fd/2", "/dev/stderr");

	/* 3. Hostname & ping_group_range. */
	setup_hostname(cfg.hostname);
	write_file_str("/proc/sys/net/ipv4/ping_group_range", "0 2147483647\n");

	/* 4. Additional mounts (syscall-mount, 9p, data disk). */
	for (int i = 0; i < cfg.n_sc_mounts; i++) {
		char src[64];
		unsigned long fl = cfg.sc_mounts[i].ro ? MS_RDONLY : 0;
		snprintf(src, sizeof(src), "kwfile:%s", cfg.sc_mounts[i].a);
		if (mount(src, cfg.sc_mounts[i].b, "kwfilefs", fl, NULL) != 0) {
			fprintf(stderr, "kwinit: mount %s on %s: %s\n",
				src, cfg.sc_mounts[i].b, strerror(errno));
		}
	}
	for (int i = 0; i < cfg.n_p9_mounts; i++) {
		char *av[5] = { "kw9p", cfg.p9_mounts[i].a, cfg.p9_mounts[i].b,
				cfg.p9_mounts[i].ro ? "ro" : NULL, NULL };
		int ac = cfg.p9_mounts[i].ro ? 4 : 3;
		(void)kw9p_main(ac, av);
	}
	if (cfg.data_disk.a && cfg.data_disk.b) {
		if (mount(cfg.data_disk.a, cfg.data_disk.b, "ext4", 0, NULL) == 0) {
			char *av[4] = { "growfs", cfg.data_disk.a, cfg.data_disk.b, NULL };
			(void)kwbox_growfs_main(3, av);
		}
	}

	/* 5. Network setup. */
	setup_network(&cfg);

	/* 6. Optional background Native kwbox tty serve (in-memory fork). */
	if (cfg.tty_daemon) {
		pid_t tp = fork();
		if (tp == 0) {
			char *av[3] = { "kwtty", "serve", NULL };
			setsid();
			prctl(PR_SET_NAME, "kwtty");
			_exit(kwtty_main(2, av));
		}
	}

	/* 7. Decide Idle vs Direct mode. */
	bool idle = (cfg.mode && !strcmp(cfg.mode, "idle")) || cfg.argc == 0;
	if (idle) {
		struct sigaction sa;
		memset(&sa, 0, sizeof(sa));
		sa.sa_handler = on_stop_sig;
		sigaction(SIGTERM, &sa, NULL);
		sigaction(SIGINT, &sa, NULL);
		while (!g_stop) {
			pid_t w = waitpid(-1, NULL, 0);
			if (w < 0 && errno == ECHILD)
				pause();
		}
		sync();
		reboot(LINUX_REBOOT_CMD_POWER_OFF);
		_exit(0);
	}

	/* 8. Direct mode: stdio, workdir, user, env, then in-place execve(). */
	if (cfg.stdio_mode && !strcmp(cfg.stdio_mode, "pipes")) {
		int s_io = connect_stdio_pipe('I');
		int s_err = connect_stdio_pipe('E');
		if (s_io >= 0 && s_err >= 0) {
			dup2(s_io, 0);
			dup2(s_io, 1);
			dup2(s_err, 2);
			if (s_io > 2)
				close(s_io);
			if (s_err > 2)
				close(s_err);
		} else {
			if (s_io >= 0)
				close(s_io);
			if (s_err >= 0)
				close(s_err);
		}
	} else {
		setsid();
		(void)ioctl(0, TIOCSCTTY, 1);
	}

	if (cfg.workdir && *cfg.workdir) {
		if (chdir(cfg.workdir) != 0) {
			fprintf(stderr, "kwinit: chdir %s: %s\n", cfg.workdir, strerror(errno));
			_exit(126);
		}
	}

	char home_val[256], user_val[128];
	int uerr = apply_user(cfg.user, home_val, sizeof(home_val), user_val, sizeof(user_val));
	if (uerr) {
		fprintf(stderr, "kwinit: user %s: %s\n", cfg.user ? cfg.user : "", strerror(-uerr));
		_exit(126);
	}

	/* Build environment with defaults overridden by cfg.envs. */
	static char env_home[300], env_user[160];
	snprintf(env_home, sizeof(env_home), "HOME=%s", home_val);
	snprintf(env_user, sizeof(env_user), "USER=%s", user_val);
	char *defaults[] = {
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"TERM=xterm-256color",
		env_home,
		env_user,
	};
	char *envp[MAX_ENVS + 8];
	int nenv = 0;
	for (size_t i = 0; i < sizeof(defaults) / sizeof(defaults[0]); i++)
		envp[nenv++] = defaults[i];
	for (int i = 0; i < cfg.n_envs; i++) {
		char *eq = strchr(cfg.envs[i], '=');
		if (!eq)
			continue;
		size_t klen = (size_t)(eq - cfg.envs[i]) + 1;
		bool replaced = false;
		for (int j = 0; j < nenv; j++) {
			if (!strncmp(envp[j], cfg.envs[i], klen)) {
				envp[j] = cfg.envs[i];
				replaced = true;
				break;
			}
		}
		if (!replaced && nenv < MAX_ENVS + 6)
			envp[nenv++] = cfg.envs[i];
	}
	envp[nenv] = NULL;

	const char *path_env = NULL;
	for (int i = 0; i < nenv; i++) {
		if (!strncmp(envp[i], "PATH=", 5)) {
			path_env = envp[i] + 5;
			break;
		}
	}

	char resolved[4096];
	find_in_path(cfg.argv[0], path_env, resolved, sizeof(resolved));

	/* Close any stray descriptors >= 3 before execve. */
	(void)syscall(SYS_close_range, 3, ~0U, 0);

	execve(resolved, cfg.argv, envp);
	int err = errno;
	fprintf(stderr, "kwinit: exec %s: %s\n", cfg.argv[0], strerror(err));
	_exit(err == ENOENT ? 127 : 126);
}
