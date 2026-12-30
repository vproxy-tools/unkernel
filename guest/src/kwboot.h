/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#ifndef KWBOOT_H
#define KWBOOT_H

#include <stdbool.h>

#define MAX_BOOT_SPEC       65536
#define MAX_MOUNTS          64
#define MAX_SC_MOUNTS       (MAX_MOUNTS + 3) /* /tmp, /run and /dev/shm */
#define MAX_ARGS            256
#define MAX_ENVS            256

struct mount_item {
	char *a; /* export id or 9p aname or dev */
	char *b; /* guest path */
	bool ro;
	char *exec;
};

struct boot_cfg {
	char *mode;       /* "direct", "idle" or "system" */
	char *hostname;
	char *app_cpus;
	char *workdir;
	char *user;
	char *stdio_mode; /* "console", "pipes", "pty" */
	char *host_net;   /* "off", "init", "netns:NAME" */
	char *net_ip, *net_mask, *net_gw, *net_dns;
	bool tty_daemon, notify;
	bool has_tmp_mount, has_run_mount, has_shm_mount;
	struct mount_item sc_mounts[MAX_SC_MOUNTS];
	int n_sc_mounts;
	struct mount_item p9_mounts[MAX_MOUNTS];
	int n_p9_mounts;
	struct mount_item data_disk;
	char *envs[MAX_ENVS];
	int n_envs;
	char *argv[MAX_ARGS + 1];
	int argc;
};

int kw_boot_report(const char *event);
int kw_boot_error(int code, int error, const char *stage, const char *path);
int kw_boot_fd(void);
int kw_initial_stdio(const char *mode);
int kw_boot_early(struct boot_cfg *cfg);
int kw_configure(const struct boot_cfg *cfg);
bool kw_is_mount(const char *path);

#endif
