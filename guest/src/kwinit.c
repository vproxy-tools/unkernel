// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors
/*
 * PID 1 launcher for both the embedded kwbox and the initramfs.
 * A distro supplies its normal init argv after choosing the final root.
 *
 * Responsibilities:
 *   1. Mount /proc, read structured NUL-delimited /proc/kw-boot spec.
 *   2. Mount /sys, /sys/fs/cgroup, /dev/pts, /dev/shm, /run, /tmp; symlink
 *      /dev/{fd,stdin,stdout,stderr}.
 *   3. Set hostname and ping_group_range.
 *   4. Mount additional --syscall-mount (kwfilefs), --mount (9p), and --data.
 *   5. Configure lo, eth0 (static IP/mask/gw + bind-mounted /etc/resolv.conf),
 *      and optional --host-net (init or netns:NAME).
 *   6. Fork background in-memory kwbox tty serve (AF_VSOCK:1022).
 *   7. In direct mode: apply workdir, user, env, stdio (console/pipes/pty), then
 *      execve() in-place into the target PID 1 executable.
 *      In idle mode: reap orphans until SIGTERM/SIGINT, then sync & poweroff.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/reboot.h>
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

#include "kwuser.h"

extern int kwtty_main(int argc, char **argv);
#include "kwboot.h"

static volatile sig_atomic_t g_stop = 0;

static void on_stop_sig(int sig)
{
	(void)sig;
	g_stop = 1;
}

static void try_mount(const char *src, const char *tgt, const char *fstype,
		      unsigned long flags, const void *data)
{
	if (!kw_is_mount(tgt) && mount(src, tgt, fstype, flags, data) != 0 && errno != EBUSY) {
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

static int cgroup_write(const char *path, const char *value)
{
	int fd = open(path, O_WRONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	ssize_t n = write(fd, value, strlen(value));
	int error = n < 0 ? errno : EIO;
	close(fd);
	if (n == (ssize_t)strlen(value))
		return 0;
	errno = error;
	return -1;
}

/* Restrict PID 1 before it can fork. A process changing its affinity
 * still cannot use a worker CPU outside the inherited cpuset. */
static int restrict_apps(const char *cpus)
{
	const char *dir = "/sys/fs/cgroup/uk-apps";

	if (cgroup_write("/sys/fs/cgroup/cgroup.subtree_control", "+cpuset") ||
	    mkdir(dir, 0755) ||
	    cgroup_write("/sys/fs/cgroup/uk-apps/cpuset.cpus", cpus) ||
	    cgroup_write("/sys/fs/cgroup/uk-apps/cgroup.procs", "0"))
		return kw_boot_error(125, errno, "cpuset", dir);
	return 0;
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
				/* Bind sources need a guest VFS dentry. /run can be
				 * a kwfilefs export even with a read-only root. */
				const char *source = "/dev/.kw-resolv.conf";
				write_file_str(source, resolv);
				(void)mount(source, "/etc/resolv.conf", NULL, MS_BIND, NULL);
				(void)unlink(source);
			}
		}
		close(s);
	}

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
	struct boot_cfg cfg;
	char **system_argv = argc > 1 ? argv + 1 : NULL;

	if (getpid() != 1)
		return 125;

	if (kw_boot_early(&cfg))
		return 125;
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

	/* 2. Mount remaining pseudofilesystems and /dev symlinks. */
	try_mount("cgroup2", "/sys/fs/cgroup", "cgroup2", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
	if (cfg.app_cpus && restrict_apps(cfg.app_cpus))
		return 125;
	(void)mkdir("/dev/pts", 0755);
	try_mount("devpts", "/dev/pts", "devpts", MS_NOSUID | MS_NOEXEC, "gid=5,mode=620,ptmxmode=0666");
	(void)mkdir("/dev/shm", 01777);
	if (!cfg.has_shm_mount)
		try_mount("tmpfs", "/dev/shm", "tmpfs", MS_NOSUID | MS_NODEV, "mode=1777");
	if (!cfg.has_tmp_mount)
		try_mount("tmpfs", "/tmp", "tmpfs", MS_NOSUID | MS_NODEV, "mode=1777");
	(void)symlink("/proc/self/fd", "/dev/fd");
	(void)symlink("/proc/self/fd/0", "/dev/stdin");
	(void)symlink("/proc/self/fd/1", "/dev/stdout");
	(void)symlink("/proc/self/fd/2", "/dev/stderr");

	/* 3. Hostname & ping_group_range. */
	write_file_str("/proc/sys/net/ipv4/ping_group_range", "0 2147483647\n");

	/* 4. Apply the host's startup configuration before launching PID 1. */
	if (kw_configure(&cfg))
		_exit(125);

	/* A system init owns network and service startup. The base chooses
	 * the distro-specific argv, an exported root supplies /sbin/init.
	 */
	bool system = cfg.mode ? !strcmp(cfg.mode, "system") : system_argv != NULL;
	if (system && system_argv) {
		if (kw_boot_report("exec"))
			_exit(125);
		execv(system_argv[0], system_argv);
		_exit(kw_boot_error(125, errno, "init", system_argv[0]));
	}
	if (!system)
		setup_network(&cfg);

	/* 6. Optional background kwbox tty serve (in-memory fork). */
	if (cfg.tty_daemon) {
		pid_t tp = fork();
		if (tp < 0)
			_exit(kw_boot_error(125, errno, "fork", "kwtty"));
		if (tp == 0) {
			if (kw_boot_fd() >= 0)
				close(kw_boot_fd());
			char *av[3] = { "kwtty", "serve", NULL };
			setsid();
			prctl(PR_SET_NAME, "kwtty");
			_exit(kwtty_main(2, av));
		}
	}

	if (system) {
		if (kw_boot_report("exec"))
			_exit(125);
		execl("/sbin/init", "/sbin/init", NULL);
		_exit(kw_boot_error(125, errno, "init", "/sbin/init"));
	}

	bool idle = cfg.mode ? !strcmp(cfg.mode, "idle") : !cfg.argc;
	if (!idle && (!cfg.argc || (cfg.mode && strcmp(cfg.mode, "direct"))))
		_exit(kw_boot_error(125, EINVAL, "mode", cfg.mode));
	if (idle) {
		struct sigaction sa;
		memset(&sa, 0, sizeof(sa));
		sa.sa_handler = on_stop_sig;
		sigaction(SIGTERM, &sa, NULL);
		sigaction(SIGINT, &sa, NULL);
		if (kw_boot_report("ready"))
			_exit(125);
		if (kw_boot_fd() >= 0)
			close(kw_boot_fd());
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
	if (kw_initial_stdio(cfg.stdio_mode))
		_exit(kw_boot_error(125, errno, "stdio", cfg.stdio_mode));

	struct kw_user account;
	int uerr = kw_resolve_user(cfg.user, &account);
	if (!uerr)
		uerr = kw_set_user(&account);
	if (uerr) {
		fprintf(stderr, "kwinit: user %s: %s\n", cfg.user ? cfg.user : "", strerror(-uerr));
		_exit(kw_boot_error(126, -uerr, "user", cfg.user));
	}

	if (cfg.workdir && *cfg.workdir) {
		if (chdir(cfg.workdir) != 0) {
			int err = errno;
			fprintf(stderr, "kwinit: chdir %s: %s\n", cfg.workdir, strerror(err));
			_exit(kw_boot_error(126, err, "chdir", cfg.workdir));
		}
	}

	/* Build environment with defaults overridden by cfg.envs. */
	static char env_home[300], env_user[160];
	snprintf(env_home, sizeof(env_home), "HOME=%s", account.home);
	snprintf(env_user, sizeof(env_user), "USER=%s", account.name);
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

	/* Keep only the CLOEXEC status descriptor to report exec failure. */
	int report = kw_boot_fd();
	if (report > 3)
		(void)syscall(SYS_close_range, 3, report - 1, 0);
	(void)syscall(SYS_close_range, report < 3 ? 3 : report + 1, ~0U, 0);
	if (kw_boot_report("exec"))
		_exit(125);

	execve(resolved, cfg.argv, envp);
	int err = errno;
	fprintf(stderr, "kwinit: exec %s: %s\n", cfg.argv[0], strerror(err));
	_exit(kw_boot_error(err == ENOENT ? 127 : 126, err, "exec", cfg.argv[0]));
}
