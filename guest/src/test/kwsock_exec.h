/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once
#include <sys/auxv.h>

static int exec_check(char **argv)
{
	int expected = atoi(argv[2]), secure = atoi(argv[3]), inherited = atoi(argv[4]);

	CHECK(!!getauxval(AT_SECURE) == secure);
	CHECK(socket_backend(inherited) == HOST_NET && !close(inherited));
	CHECK(current_backend() == expected);
	CHECK(!netns_spawn(expected, -1, NULL));
	return 0;
}

static int exec_probe(void)
{
	const char *test = "/usr/bin/kwsock-test";
	int fd = tcp_socket(0), status;
	char number[16];

	CHECK(fd >= 0);
	snprintf(number, sizeof(number), "%d", fd);
	for (int i = 0; i < 3; ++i) {
		pid_t child = fork();
		CHECK(child >= 0);
		if (!child) {
			if (i && enter_hostnet())
				_exit(3);
			if (i == 2 && setegid(12345))
				_exit(4);
			execl(test, test, "exec-check", i ? "1" : "0",
			      i == 2 ? "1" : "0", number, (char *)NULL);
			_exit(5);
		}
		CHECK(waitpid(child, &status, 0) == child && !status);
	}
	CHECK(!close(fd));
	return 0;
}
