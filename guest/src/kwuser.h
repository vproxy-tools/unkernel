/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#ifndef KWUSER_H
#define KWUSER_H

#include <errno.h>
#include <grp.h>
#include <pwd.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct kw_user {
	uid_t uid;
	gid_t gid;
	bool supplementary;
	char name[256], home[256], shell[256];
};

/* PID 1 and kwtty commands use the same USER[:GROUP] resolution.
 * Numeric IDs work even in an image without passwd or group entries.
 */
static int kw_resolve_user(const char *spec, struct kw_user *user)
{
	uid_t uid;
	gid_t gid = 0;
	bool has_gid = false;

	if (!spec || !*spec)
		spec = "0";
	char copy[256];
	if (strlen(spec) >= sizeof(copy))
		return -EINVAL;
	strcpy(copy, spec);
	char *group = strchr(copy, ':');
	if (group) {
		*group++ = '\0';
		if (!*group || strchr(group, ':'))
			return -EINVAL;
		if (strspn(group, "0123456789") == strlen(group)) {
			unsigned long g = strtoul(group, NULL, 10);
			if (g >= UINT32_MAX)
				return -EINVAL;
			gid = (gid_t)g;
		} else {
			struct group *gr = getgrnam(group);
			if (!gr)
				return -ENOENT;
			gid = gr->gr_gid;
		}
		has_gid = true;
	}

	if (!*copy)
		return -EINVAL;
	if (!strcmp(copy, "root"))
		strcpy(copy, "0");
	struct passwd *pw;
	if (strspn(copy, "0123456789") == strlen(copy)) {
		unsigned long u = strtoul(copy, NULL, 10);
		if (u >= UINT32_MAX)
			return -EINVAL;
		uid = (uid_t)u;
		pw = getpwuid(uid);
	} else {
		pw = getpwnam(copy);
		if (!pw)
			return -ENOENT;
		uid = pw->pw_uid;
	}
	if (pw && !has_gid)
		gid = pw->pw_gid;
	user->uid = uid;
	user->gid = gid;
	user->supplementary = pw && !has_gid;
	const char *name = uid ? copy : "root";
	const char *home = uid ? "/" : "/root";
	snprintf(user->name, sizeof(user->name), "%s", pw && *pw->pw_name ? pw->pw_name : name);
	snprintf(user->home, sizeof(user->home), "%s", pw && *pw->pw_dir ? pw->pw_dir : home);
	snprintf(user->shell, sizeof(user->shell), "%s", pw && *pw->pw_shell ? pw->pw_shell : "/bin/sh");
	return 0;
}

static int kw_set_user(const struct kw_user *user)
{
	if ((user->supplementary ? initgroups(user->name, user->gid) : setgroups(0, NULL)) ||
	    setgid(user->gid) || setuid(user->uid))
		return -errno;
	return 0;
}

#endif
