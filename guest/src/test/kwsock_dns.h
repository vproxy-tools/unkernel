/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once

/* Use the distro executables through their original ELF interpreters.
 * The child inherits its network namespace across exec. */
static int dns_client(const char *program, const char *name, int wget)
{
	int fds[2], status;
	CHECK(!pipe(fds));
	pid_t pid = fork();
	CHECK(pid >= 0);
	if (!pid) {
		if (close(fds[0]) || dup2(fds[1], STDOUT_FILENO) < 0 || close(fds[1]))
			_exit(126);
		if (wget)
			execl(program, program, "wget", "-q", "-O", "-", name, (char *)NULL);
		else
			execl(program, program, "ahostsv4", name, (char *)NULL);
		_exit(127);
	}
	CHECK(!close(fds[1]));
	char buf[2048];
	size_t used = 0;
	for (;;) {
		CHECK(used < sizeof(buf) - 1);
		ssize_t n = read(fds[0], buf + used, sizeof(buf) - 1 - used);
		if (n < 0 && errno == EINTR)
			continue;
		CHECK(n >= 0);
		if (!n)
			break;
		used += n;
	}
	buf[used] = 0;
	CHECK(!close(fds[0]) && waitpid(pid, &status, 0) == pid);
	printf("kwsock resolver %s %s status=%d output=%s\n", program, name, status, buf);
	CHECK(!status && (wget ? used == 8 && !strcmp(buf, "kw-ok-42") :
			     !strncmp(buf, "127.0.0.1", 9) && (buf[9] == ' ' || buf[9] == '\t')));
	return 0;
}

static int dns_probe(void)
{
	static const char config[] = "nameserver 127.0.0.1\noptions timeout:2 attempts:1\n";
	char port[16], url[64];
	/* glibc's AI_ADDRCONFIG consults guest netlink before sending DNS. */
	struct sockaddr_in addr = {.sin_family = AF_INET}, mask = {.sin_family = AF_INET};
	CHECK(inet_pton(AF_INET, "10.0.2.15", &addr.sin_addr) == 1);
	CHECK(inet_pton(AF_INET, "255.255.255.0", &mask.sin_addr) == 1);
	CHECK(!enter_hostnet());
	int guest = socket(AF_UNIX, SOCK_DGRAM, 0);
	CHECK(guest >= 0 && !interfaces_setup(guest, &addr) && !close(guest));
	CHECK(access("/etc/resolv.conf", F_OK) == -1 && errno == ENOENT);
	puts("kwsock resolver missing /etc/resolv.conf");
	int fd = open("/etc/resolv.conf", O_WRONLY | O_CREAT | O_EXCL, 0644);
	CHECK(fd >= 0 && write(fd, config, sizeof(config) - 1) == sizeof(config) - 1 && !close(fd));
	puts("kwsock dns-ready");
	fflush(stdout);
	CHECK(fgets(port, sizeof(port), stdin));
	long number = strtol(port, NULL, 10);
	CHECK(number > 0 && number <= 65535);
	snprintf(url, sizeof(url), "http://app.test:%ld/ok", number);
	CHECK(!dns_client("/alpine/getent", "alpine.test", 0));
	/* glibc sets IP_RECVERR before its first UDP query. Also exercise
	 * an explicitly configured TCP resolver in a fresh process. */
	CHECK(!dns_client("/debian/getent", "debian.test", 0));
	static const char vc[] = "options use-vc\n";
	fd = open("/etc/resolv.conf", O_WRONLY | O_APPEND);
	CHECK(fd >= 0 && write(fd, vc, sizeof(vc) - 1) == sizeof(vc) - 1 && !close(fd));
	CHECK(!dns_client("/debian/getent", "debian.test", 0));
	CHECK(!truncate("/etc/resolv.conf", sizeof(config) - 1));
	CHECK(!dns_client("/alpine/busybox", url, 1));
	return 0;
}
