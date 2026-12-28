/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include "kwxdp.h"
#include <linux/if_xdp.h>
#include <linux/if_addr.h>
#include <stdlib.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>

int tutorial_lessons(int idx, int src, int jit);
int core_checks(int jit);

#define BYTES (16UL << 20)

static int write_setting(const char *path, const char *value)
{
	int fd = open(path, O_WRONLY);
	CHECK(fd >= 0 && write(fd, value, strlen(value)) == (ssize_t)strlen(value));
	return close(fd);
}

static void *allocate(void)
{
	int fd = open("/dev/kwumem", O_RDWR | O_CLOEXEC);
	if (fd < 0)
		return MAP_FAILED;
	void *p = mmap(NULL, BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	int saved = errno;
	close(fd);
	errno = saved;
	return p;
}

static int pool_test(void)
{
	unsigned char *p = allocate();
	CHECK(p != MAP_FAILED);
	for (size_t i = 0; i < BYTES; i += 4096)
		p[i] = 0x5a;
	CHECK(allocate() == MAP_FAILED && errno == ENOMEM);
	int fd = socket(AF_XDP, SOCK_RAW, 0);
	uint64_t cookie = 0;
	socklen_t len = sizeof(cookie);
	CHECK(fd >= 0 && !getsockopt(fd, SOL_SOCKET, SO_NETNS_COOKIE, &cookie, &len) && cookie);
	struct xdp_umem_reg reg = { .addr = (uintptr_t)p, .len = BYTES, .chunk_size = 4096 };
	CHECK(!setsockopt(fd, SOL_XDP, XDP_UMEM_REG, &reg, sizeof(reg)));
	CHECK(!munmap(p, BYTES));
	CHECK(allocate() == MAP_FAILED && errno == ENOMEM);
	CHECK(!close(fd));
	for (int i = 0; (p = allocate()) == MAP_FAILED; i++) {
		CHECK(i < 500 && errno == ENOMEM);
		usleep(1000);
	}
	for (size_t i = 0; i < BYTES; i += 4096)
		CHECK(p[i] == 0);
	CHECK(!munmap(p, BYTES));
	printf("T01 UMEM 16 MiB pin, exhaustion, zero and reuse OK cookie=%llu\n",
	       (unsigned long long)cookie);
	return 0;
}

static int query(int idx, int *mode)
{
	struct request q = link_request(RTM_GETLINK, idx), reply;
	CHECK(!netlink(&q, &reply));
	int n = IFLA_PAYLOAD(&reply.hdr);
	struct rtattr *a;
	for (a = IFLA_RTA(&reply.link); RTA_OK(a, n); a = RTA_NEXT(a, n)) {
		if ((a->rta_type & NLA_TYPE_MASK) != IFLA_XDP)
			continue;
		int len = RTA_PAYLOAD(a), id = 0;
		struct rtattr *v;
		for (v = RTA_DATA(a); RTA_OK(v, len); v = RTA_NEXT(v, len)) {
			if (v->rta_type == IFLA_XDP_ATTACHED)
				*mode = *(unsigned char *)RTA_DATA(v);
			if (v->rta_type == IFLA_XDP_PROG_ID)
				memcpy(&id, RTA_DATA(v), sizeof(id));
		}
		return id;
	}
	return -1;
}

static int counter_map(int prog)
{
	uint32_t ids[4] = {};
	struct bpf_prog_info info = { .nr_map_ids = COUNT(ids), .map_ids = (uintptr_t)ids };
	union bpf_attr a = { .info = { .bpf_fd = prog, .info_len = sizeof(info),
				       .info = (uintptr_t)&info } };
	CHECK(!bpf(BPF_OBJ_GET_INFO_BY_FD, &a) && info.nr_map_ids == 2);
	int stats = -1, xsk = 0;
	for (unsigned i = 0; i < info.nr_map_ids; i++) {
		union bpf_attr id = { .map_id = ids[i] };
		int fd = bpf(BPF_MAP_GET_FD_BY_ID, &id);
		struct bpf_map_info map = {};
		union bpf_attr q = { .info = { .bpf_fd = fd, .info_len = sizeof(map),
					       .info = (uintptr_t)&map } };
		CHECK(fd >= 0 && !bpf(BPF_OBJ_GET_INFO_BY_FD, &q));
		if (map.type == BPF_MAP_TYPE_PERCPU_ARRAY) {
			CHECK(map.value_size == sizeof(uint32_t));
			stats = fd;
		} else {
			CHECK(map.type == BPF_MAP_TYPE_XSKMAP);
			xsk++;
			close(fd);
		}
	}
	CHECK(xsk == 1 && stats >= 0);
	return stats;
}

static int counters(int fd)
{
	uint64_t values[64] = {};
	CHECK(!element(BPF_MAP_LOOKUP_ELEM, fd, 0, values));
	int total = 0, active = 0;
	for (unsigned i = 0; i < COUNT(values); i++) {
		if (values[i]) {
			printf("T02 cpu=%u hits=%llu\n", i, (unsigned long long)values[i]);
			total += values[i];
			active++;
		}
	}
	CHECK(active == 1 && total == 8);
	close(fd);
	return 0;
}

enum variant { ORIGINAL, PRELOAD, WRAPPED };
static int trial(int jit, int idx, int source, enum variant binary, int custom, int poll_mode, int skb)
{
	const char *name = source ? "veth-adv03" : "eth0";
	int pipes[2], status, id = 0, mode = 0;
	CHECK(!pipe(pipes));
	rx = listener(idx);
	CHECK(rx >= 0);
	printf("T03 starting dev=%s variant=%d custom=%d poll=%d skb=%d\n",
	       name, binary, custom, poll_mode, skb);
	pid_t pid = fork();
	CHECK(pid >= 0);
	if (!pid) {
		close(rx);
		close(control);
		close(pipes[0]);
		dup2(pipes[1], STDOUT_FILENO);
		if (binary == ORIGINAL)
			dup2(pipes[1], STDERR_FILENO);
		close(pipes[1]);
		char *args[16] = {binary == WRAPPED ? "./wrapped" : "./af_xdp_user", "-d", (char *)name};
		int i = 3;
		if (!source) {
			args[i++] = "-Q";
			args[i++] = "0";
			args[i++] = "-c";
			args[i++] = skb ? "-S" : "-N";
		}
		if (poll_mode)
			args[i++] = "-p";
		if (custom) {
			args[i++] = "--filename";
			args[i++] = "af_xdp_kern.o";
		}
		if (binary != WRAPPED)
			setenv("LIBXDP_SKIP_DISPATCHER", "1", 1);
		setenv("LIBXDP_OBJECT_PATH", "/tutorial", 1);
		if (binary == PRELOAD)
			setenv("LD_PRELOAD", "/tutorial/umem.so", 1);
		execv(args[0], args);
		perror("exec tutorial");
		_exit(127);
	}
	close(pipes[1]);
	int exited = 0;
	for (int i = 0; i < 500; i++) {
		usleep(10000);
		if (waitpid(pid, &status, WNOHANG) == pid) {
			exited = 1;
			break;
		}
		id = query(idx, &mode);
		if (id > 0 && binary != ORIGINAL)
			break;
	}
	if (binary == ORIGINAL && exited) {
		char reason[512] = {};
		CHECK(read(pipes[0], reason, sizeof(reason) - 1) > 0);
		printf("T01 original allocator exit=%d %s", status, reason);
		CHECK(strstr(reason, "Can't create umem") &&
		      (strstr(reason, "Cannot allocate memory") || strstr(reason, "Operation not supported")));
		close(pipes[0]);
		close(rx);
		CHECK(WIFEXITED(status) && WEXITSTATUS(status) != 0 && query(idx, &mode) == 0);
		return 0;
	}
	CHECK(!exited && id > 0);
	union bpf_attr attr = { .prog_id = id };
	int prog = bpf(BPF_PROG_GET_FD_BY_ID, &attr);
	CHECK(prog >= 0 && !execution_mode(prog, BPF_PROG_TYPE_XDP, jit));
	int stats = custom ? counter_map(prog) : -1;
	CHECK(!custom || stats >= 0);
	close(prog);
	printf("T03 id=%d attached=%d\n", id, mode);
	CHECK(mode == (skb ? XDP_ATTACHED_SKB : XDP_ATTACHED_DRV));
	usleep(450000);
	CHECK(!waitpid(pid, &status, WNOHANG));
	/* Keep each set of paired frames in a single RX batch. */
	if (source) {
		for (int i = 0; i < 8; i++) {
			unsigned char f[64] = {2,0,0,0,0,1, 2,0,0,0,0,2, 0x88,0xb6};
			f[18] = 0xa5;
			f[20] = i;
			CHECK(!transmit(source, f, sizeof(f)));
		}
	} else {
		CHECK(!inject(8, 64, 0, 0xa5));
	}
	usleep(50000);
	if (custom) {
		CHECK(!counters(stats));
		for (int i = 1; i < 8; i += 2)
			CHECK(!receive(rx, 0xa5, i, 64));
	}
	CHECK(!receive(rx, 0, 0, 0));
	close(rx);
	sleep(2);
	CHECK(!kill(pid, SIGINT));
	for (int i = 0; waitpid(pid, &status, WNOHANG) != pid; i++) {
		CHECK(i < 500);
		usleep(10000);
	}
	char out[4096] = {};
	ssize_t n = read(pipes[0], out, sizeof(out) - 1);
	close(pipes[0]);
	printf("T03 exit=%d stdout=%s\n", status, out);
	CHECK(n > 0 && !status && query(idx, &mode) == 0);
	int count = -1;
	for (char *p = out; (p = strstr(p, "AF_XDP RX:")); p++)
		CHECK(sscanf(p, "AF_XDP RX: %d", &count) == 1);
	CHECK(count == (custom ? 4 : 8));
	printf("T0%d %s RX=%d PASS=%d detach OK\n", custom ? 2 : 1, name, count, 8 - count);
	return 0;
}

/* Like testenv, wait for DAD in each namespace. Carrier alone says
 * nothing about pending IPv6 address configuration on the peer. */
static int addresses_ready(const char *dev)
{
	for (int n = 0; n < 80; n++) {
		FILE *fp = fopen("/proc/net/if_inet6", "r");
		char address[33], name[16];
		unsigned idx, prefix, scope, flags;
		int global = 0, pending = 0;
		CHECK(fp);
		while (fscanf(fp, "%32s%x%x%x%x%15s", address, &idx, &prefix,
			      &scope, &flags, name) == 6) {
			if (strcmp(dev, name))
				continue;
			CHECK(!(flags & IFA_F_DADFAILED));
			pending |= flags & IFA_F_TENTATIVE;
			global |= !scope;
		}
		fclose(fp);
		if (global && !pending) {
			printf("T01 %s IPv6 ready after %d checks\n", dev, n + 1);
			return 0;
		}
		usleep(100000);
	}
	return -1;
}

static int tool(char **args)
{
	pid_t pid = fork();
	CHECK(pid >= 0);
	if (!pid) {
		/* ip -n also unshares the mount namespace. Only a network
		 * namespace switch is needed for the peer configuration. */
		if (!strcmp(args[1], "-n")) {
			int ns = open("/run/netns/test", O_RDONLY | O_CLOEXEC);
			if (ns < 0 || setns(ns, CLONE_NEWNET)) {
				perror("setns");
				_exit(126);
			}
			args[2] = args[0];
			args += 2;
		}
		if (!strcmp(args[0], "wait-ipv6"))
			_exit(!!addresses_ready(args[1]));
		execv(args[0], args);
		perror(args[0]);
		_exit(127);
	}
	int status;
	CHECK(waitpid(pid, &status, 0) == pid && !status);
	return 0;
}

#define RUN(...) CHECK(!tool((char *[]){__VA_ARGS__, NULL}))
static int testenv(int guest)
{
	CHECK(!mount("tmpfs", "/run", "tmpfs", 0, NULL));
	RUN("ip", "netns", "add", "test");
	RUN("ip", "link", "add", "lab", "address", "02:00:00:00:01:01", "type", "veth",
	    "peer", "name", "veth0", "address", "02:00:00:00:01:02", "netns", "test");
	RUN("ip", "link", "set", "lo", "up");
	RUN("ip", "-n", "test", "link", "set", "lo", "up");
	RUN("ip", "link", "set", "lab", "up");
	RUN("ip", "-n", "test", "link", "set", "veth0", "up");
	RUN("ip", "addr", "add", "fd00:1::1/64", "dev", "lab");
	RUN("ip", "-n", "test", "addr", "add", "fd00:1::2/64", "dev", "veth0");
	RUN("ip", "neigh", "add", "fd00:1::2", "lladdr", "02:00:00:00:01:02",
	    "dev", "lab", "nud", "permanent");
	RUN("ip", "-n", "test", "neigh", "add", "fd00:1::1", "lladdr", "02:00:00:00:01:01",
	    "dev", "veth0", "nud", "permanent");
	RUN("tc", "qdisc", "show", "dev", "lab");
	if (guest)
		RUN("ethtool", "-K", "lab", "rxvlan", "off", "txvlan", "off");
	else
		RUN("ethtool", "--version");
	CHECK(!write_setting("/proc/sys/net/ipv4/ping_group_range", "0 0"));
	/* Wait for the veth carrier transition before probing. The lab is
	 * only for IPv6 reachability. Frame accounting starts separately. */
	for (int i = 0; ; i++) {
		char ready;
		int fd = open("/sys/class/net/lab/carrier", O_RDONLY | O_CLOEXEC);
		CHECK(fd >= 0 && read(fd, &ready, 1) == 1);
		close(fd);
		if (ready == '1')
			break;
		CHECK(i < 200);
		usleep(10000);
	}
	RUN("wait-ipv6", "lab");
	RUN("wait-ipv6", "-n", "test", "veth0");
	RUN("ping", "-6", "-n", "-c", "3", "-i", "0.2", "-W", "2", "fd00:1::2");
	RUN("ip", "netns", "del", "test");
	puts("T01 netns/veth IPv6 neighbors and ping OK");
	return 0;
}

static int checks(int jit, int guest)
{
	if (guest) {
		mkdir("/dev", 0755);
		mkdir("/proc", 0755);
		mkdir("/sys", 0755);
		CHECK(!mount("devtmpfs", "/dev", "devtmpfs", 0, NULL));
		CHECK(!mount("proc", "/proc", "proc", 0, NULL));
	}
	if (access("/sys/class/net", F_OK))
		CHECK(!mount("sysfs", "/sys", "sysfs", 0, NULL));
	CHECK(!mount("bpf", "/sys/fs/bpf", "bpf", 0, NULL));
	CHECK(!chdir("/tutorial"));
	CHECK(!testenv(guest));
	if (jit)
		CHECK(!write_setting("/proc/sys/net/core/bpf_jit_enable", "1"));
	CHECK(!write_setting("/proc/sys/net/ipv6/conf/default/disable_ipv6", "1"));
	CHECK(!write_setting("/proc/sys/net/ipv6/conf/eth0/disable_ipv6", "1"));
	CHECK(!pool_test());
	index0 = if_nametoindex("eth0");
	control = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, 0);
	CHECK(control >= 0 && index0 > 0 && !up(index0, 1));
	int a, b;
	CHECK(!named_pair(&a, &b, "veth-adv03", "veth-peer"));
	RUN("matrix", jit ? "jit" : "interp");
	RUN("commands", jit ? "jit" : "interp");
	RUN("network", jit ? "jit" : "interp");
	CHECK(!tutorial_lessons(a, b, jit));
	CHECK(!core_checks(jit));
	CHECK(!trial(jit, a, b, ORIGINAL, 0, 0, 0));
	CHECK(!trial(jit, a, b, PRELOAD, 0, 0, 0));
	CHECK(!trial(jit, a, b, PRELOAD, 1, 0, 0));
	CHECK(!trial(jit, index0, 0, PRELOAD, 0, 1, 0));
	CHECK(!trial(jit, index0, 0, PRELOAD, 1, 1, 0));
	CHECK(!trial(jit, index0, 0, WRAPPED, 1, 1, 1));
	close(control);
	puts("PASS xdp-tutorial advanced03");
	return 0;
}

int main(int argc, char **argv)
{
	setbuf(stdout, NULL);
	int guest = argc >= 2 && !strcmp(argv[1], "guest");
	int jit = argc >= 3 && !strcmp(argv[2], "jit");
	int result = checks(jit, guest);
	if (guest)
		reboot(result ? RB_HALT_SYSTEM : RB_POWER_OFF);
	return !!result;
}
