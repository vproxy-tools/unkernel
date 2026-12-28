/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#define _GNU_SOURCE
#include "kwxdp.h"
#include <linux/capability.h>
#include <linux/if_xdp.h>
#include <stdlib.h>
#include <sys/epoll.h>
#include <sys/resource.h>
#include <sys/syscall.h>

enum { PAGE = 4096, RING = 2, FILL = 8, TAG = 0xa5, IN = 1, OUT = 2 };
struct ring {
	void *base;
	uint32_t *producer, *consumer, *flags;
	union {
		struct xdp_desc *packet;
		uint64_t *addr;
	};
};
struct xsk {
	int fd;
	unsigned char *mem;
	unsigned size, chunk;
	struct ring fq, cq, in, out;
};

static uint32_t acquire(uint32_t *p)
{
	return __atomic_load_n(p, __ATOMIC_ACQUIRE);
}

static void publish(uint32_t *p, uint32_t n)
{
	__atomic_store_n(p, n, __ATOMIC_RELEASE);
}

static int reg_umem(int fd, void *p, unsigned bytes, unsigned chunk, int flags)
{
	struct xdp_umem_reg r = {
		.addr = (uintptr_t)p, .len = bytes, .chunk_size = chunk, .flags = flags,
	};
	return setsockopt(fd, SOL_XDP, XDP_UMEM_REG, &r, sizeof(r));
}

static int pfns(unsigned char *p, uint64_t *pf, unsigned count)
{
	int fd = open("/proc/self/pagemap", O_RDONLY);
	ssize_t bytes = count * sizeof(*pf);
	CHECK(fd >= 0 && pread(fd, pf, bytes, (uintptr_t)p / PAGE * 8) == bytes);
	close(fd);
	for (unsigned i = 0; i < count; i++) {
		CHECK(pf[i] >> 63);
		pf[i] &= (1ULL << 55) - 1;
		CHECK(pf[i]);
	}
	return 0;
}

struct sample {
	uint64_t pfn;
	unsigned char *ptr;
};

static int by_pfn(const void *left, const void *right)
{
	const struct sample *a = left, *b = right;
	return (a->pfn > b->pfn) - (a->pfn < b->pfn);
}

static int pages(unsigned char **contiguous, unsigned char **scattered)
{
	/* SMP can fault consecutive addresses on different CPUs. Select a
	 * physical run first, then order its virtual mappings for this test.
	 */
	enum { N = 512 };
	unsigned char *p = mmap(NULL, N * PAGE, PROT_READ | PROT_WRITE,
				MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	unsigned char *dst = mmap(NULL, 6 * PAGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(p != MAP_FAILED && dst != MAP_FAILED);
	memset(p, 1, N * PAGE);
	uint64_t pf[N];
	struct sample s[N];
	CHECK(!pfns(p, pf, N));
	for (int i = 0; i < N; i++)
		s[i] = (struct sample){pf[i], p + i * PAGE};
	qsort(s, N, sizeof(s[0]), by_pfn);
	int first = 2;
	while (first + 3 < N && s[first + 3].pfn != s[first].pfn + 3)
		first++;
	CHECK(first + 3 < N);
	for (int i = 0; i < 6; i++) {
		unsigned char *from = s[i < 4 ? first + i : 5 - i].ptr;
		unsigned char *to = dst + i * PAGE;
		CHECK(mremap(from, PAGE, PAGE, MREMAP_MAYMOVE | MREMAP_FIXED, to) == to);
	}
	CHECK(!munmap(p, N * PAGE) && !pfns(dst, pf, 6));
	for (int i = 0; i < 4; i++)
		CHECK(pf[i] == s[first].pfn + i);
	CHECK(pf[4] > pf[5]);
	*contiguous = dst;
	*scattered = dst + 4 * PAGE;
	return 0;
}

static int shared_pages(unsigned char **p, unsigned char **bad)
{
	int fd = open("/dev/kwumem", O_RDWR | O_CLOEXEC);
	CHECK(fd >= 0);
	CHECK(mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0) == MAP_FAILED);
	*p = mmap(NULL, 6 * PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	CHECK(*p != MAP_FAILED);
	unsigned char *alias = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, PAGE);
	CHECK(alias != MAP_FAILED && !close(fd));
	for (int i = 0; i < 6 * PAGE; i++)
		CHECK(!(*p)[i]);
	(*p)[PAGE] = 29;
	CHECK(alias[0] == 29);
	alias[8] = 37;
	CHECK((*p)[PAGE + 8] == 37);
	CHECK(mprotect(alias, PAGE, PROT_READ | PROT_EXEC) < 0 && errno == EACCES);
	int sock = socket(AF_XDP, SOCK_RAW, 0);
	CHECK(sock >= 0 && !mprotect(alias, PAGE, PROT_READ));
	CHECK(reg_umem(sock, alias, PAGE, PAGE, 0) < 0 && errno == EFAULT);
	CHECK(!mprotect(alias, PAGE, PROT_READ | PROT_WRITE));
	CHECK(!reg_umem(sock, alias, PAGE, PAGE, 0));
	CHECK(!munmap(alias, PAGE) && !close(sock));
	*bad = mmap(NULL, 2 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(*bad != MAP_FAILED);
	return 0;
}

static int maps_released(void)
{
	for (int retry = 0; retry < 500; retry++) {
		char line[32] = {};
		int fd = open("/proc/kw_native_maps", O_RDONLY);
		CHECK(fd >= 0 && read(fd, line, sizeof(line) - 1) > 0 && !close(fd));
		if (!strcmp(line, "0\n"))
			return 0;
		usleep(1000);
	}
	return -1;
}

/* An exact two-page limit catches both full and partial GUP rollback leaks. */
static int limits(unsigned char *good, unsigned char *bad, int native)
{
	struct __user_cap_header_struct h = { .version = _LINUX_CAPABILITY_VERSION_3 };
	struct __user_cap_data_struct caps[2];
	struct rlimit orig;
	CHECK(!getrlimit(RLIMIT_MEMLOCK, &orig));
	struct rlimit limit = {2 * PAGE, orig.rlim_max};
	CHECK(!syscall(SYS_capget, &h, caps));
	caps[0].effective &= ~(1U << CAP_IPC_LOCK);
	CHECK(!syscall(SYS_capset, &h, caps) && !setrlimit(RLIMIT_MEMLOCK, &limit));
	int fd = socket(AF_XDP, SOCK_RAW, 0);
	CHECK(fd >= 0);
	CHECK(reg_umem(fd, good, 3 * PAGE, PAGE, 0) < 0 && errno == ENOBUFS);
	CHECK(reg_umem(fd, good + 1, PAGE, PAGE, 0) < 0 && errno == EINVAL);
	CHECK(reg_umem(fd, good, PAGE, 1024, 0) < 0 && errno == EINVAL);
	CHECK(reg_umem(fd, good, PAGE, PAGE, XDP_UMEM_UNALIGNED_CHUNK_FLAG) < 0 && errno == EOPNOTSUPP);
	if (!native)
		CHECK(!mprotect(good + 3 * PAGE, PAGE, PROT_NONE));
	for (int i = 0; i < 16; i++) {
		if (native) {
			CHECK(reg_umem(fd, bad, 2 * PAGE, PAGE, 0) < 0 && errno == EOPNOTSUPP);
			CHECK(reg_umem(fd, good + 5 * PAGE, 2 * PAGE, PAGE, 0) < 0 && errno == EFAULT);
		} else {
			CHECK(reg_umem(fd, bad, 2 * PAGE, PAGE, 0) < 0 && errno == ENOMEM);
			CHECK(reg_umem(fd, good + 2 * PAGE, 2 * PAGE, PAGE, 0) < 0 && errno == ENOMEM);
		}
	}
	CHECK(!reg_umem(fd, good, 2 * PAGE, PAGE, 0));
	caps[0].effective |= 1U << CAP_IPC_LOCK;
	if (!native)
		CHECK(!mprotect(good + 3 * PAGE, PAGE, PROT_READ | PROT_WRITE));
	CHECK(!syscall(SYS_capset, &h, caps) && !setrlimit(RLIMIT_MEMLOCK, &orig));
	return close(fd);
}

static int set_ring(int fd, int opt, unsigned n)
{
	return setsockopt(fd, SOL_XDP, opt, &n, sizeof(n));
}

static int map_ring(int fd, int opt, unsigned count, off_t off,
		    struct xdp_ring_offset *o, struct ring *r)
{
	CHECK(set_ring(fd, opt, 3) < 0 && errno == EINVAL);
	CHECK(!set_ring(fd, opt, count));
	CHECK(mmap(NULL, PAGE * 2, PROT_READ | PROT_WRITE, MAP_SHARED, fd, off) == MAP_FAILED &&
	      errno == EINVAL);
	unsigned char *p = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, off);
	CHECK(p != MAP_FAILED && !((uintptr_t)p % PAGE));
	CHECK(o->producer <= PAGE - 4 && o->consumer <= PAGE - 4 && o->flags <= PAGE - 4 &&
	      o->desc <= PAGE - count * sizeof(struct xdp_desc));
	r->base = p;
	r->producer = (void *)(p + o->producer);
	r->consumer = (void *)(p + o->consumer);
	r->flags = (void *)(p + o->flags);
	r->packet = (void *)(p + o->desc);
	for (unsigned i = 0; i < PAGE; i++)
		CHECK(p[i] == (opt == XDP_TX_RING && i == o->flags ? XDP_RING_NEED_WAKEUP : 0));
	return 0;
}

static int pins_released(unsigned min)
{
	for (int retry = 0; retry < 50; retry++) {
		/* Flush per-CPU vmstat deltas on SMP before reading the counters. */
		char line[160];
		int fd = open("/proc/sys/vm/stat_refresh", O_RDONLY);
		if (fd >= 0) {
			CHECK(read(fd, line, sizeof(line)) >= 0);
			close(fd);
		} else {
			CHECK(errno == ENOENT);
		}
		FILE *f = fopen("/proc/vmstat", "r");
		unsigned long pinned = 0, released = 0;
		CHECK(f);
		while (fgets(line, sizeof(line), f)) {
			sscanf(line, "nr_foll_pin_acquired %lu", &pinned);
			sscanf(line, "nr_foll_pin_released %lu", &released);
		}
		fclose(f);
		if (pinned >= min && pinned == released) {
			printf("XSK pins acquired=%lu released=%lu\n", pinned, released);
			return 0;
		}
		usleep(10000);
	}
	return -1;
}

static int partial_setup(void)
{
	/* A multi-page RX mapping survives a failed TX mmap and descriptor
	 * close. A second mapping observes writes at both ends.
	 */
	int fd = socket(AF_XDP, SOCK_RAW, 0);
	CHECK(fd >= 0 && !set_ring(fd, XDP_RX_RING, 2048));
	size_t len = 9 * PAGE;
	unsigned char *a = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, XDP_PGOFF_RX_RING);
	unsigned char *b = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, XDP_PGOFF_RX_RING);
	CHECK(a != MAP_FAILED && b != MAP_FAILED && a != b);
	CHECK(mmap(NULL, PAGE, PROT_READ, MAP_SHARED, fd, XDP_PGOFF_TX_RING) == MAP_FAILED && errno == EINVAL);
	CHECK(!close(fd));
	for (size_t i = 0; i < len; i++)
		CHECK(!a[i]);
	a[0] = 42;
	a[len - 1] = 123;
	CHECK(!munmap(a, len) && b[0] == 42 && b[len - 1] == 123);
	return munmap(b, len);
}

static int bind_queue(int fd, int idx, int q, int flags)
{
	struct sockaddr_xdp a = { .sxdp_family = AF_XDP, .sxdp_ifindex = idx,
				  .sxdp_flags = flags, .sxdp_queue_id = q };
	return bind(fd, (void *)&a, sizeof(a));
}

static int setup(struct xsk *x, unsigned char *p, unsigned bytes, unsigned chunk,
		 int direction, int flags, int idx)
{
	struct xdp_mmap_offsets o;
	struct xdp_options opt;
	socklen_t len = sizeof(o);
	int fd = socket(AF_XDP, SOCK_RAW, 0);
	CHECK(fd >= 0 && !reg_umem(fd, p, bytes, chunk, 0));
	*x = (struct xsk){ .fd = fd, .mem = p, .size = bytes, .chunk = chunk };
	CHECK(!getsockopt(fd, SOL_XDP, XDP_MMAP_OFFSETS, &o, &len) && len == sizeof(o));
	CHECK(!map_ring(fd, XDP_UMEM_FILL_RING, FILL, XDP_UMEM_PGOFF_FILL_RING, &o.fr, &x->fq));
	CHECK(!map_ring(fd, XDP_UMEM_COMPLETION_RING, RING, XDP_UMEM_PGOFF_COMPLETION_RING, &o.cr, &x->cq));
	if (direction & IN)
		CHECK(!map_ring(fd, XDP_RX_RING, RING, XDP_PGOFF_RX_RING, &o.rx, &x->in));
	if (direction & OUT)
		CHECK(!map_ring(fd, XDP_TX_RING, RING, XDP_PGOFF_TX_RING, &o.tx, &x->out));
	CHECK(bind_queue(fd, 0, 0, flags) < 0 && errno == ENODEV);
	CHECK(bind_queue(fd, idx, 1, flags) < 0 && errno == EINVAL);
	CHECK(bind_queue(fd, idx, 0, XDP_ZEROCOPY) < 0 && errno == EOPNOTSUPP);
	CHECK(bind_queue(fd, idx, 0, XDP_USE_SG) < 0 && errno == EOPNOTSUPP);
	CHECK(bind_queue(fd, idx, 0, XDP_SHARED_UMEM) < 0 && errno == EOPNOTSUPP);
	for (int i = 0; bind_queue(fd, idx, 0, flags); i++) {
		CHECK(errno == EBUSY && i < 500);
		usleep(1000);
	}
	len = sizeof(opt);
	CHECK(!getsockopt(fd, SOL_XDP, XDP_OPTIONS, &opt, &len) && len == sizeof(opt));
	CHECK(!(opt.flags & XDP_OPTIONS_ZEROCOPY));
	return 0;
}

static int finish(struct xsk *x)
{
	CHECK(!close(x->fd));
	struct ring *rings[] = { &x->in, &x->out, &x->fq, &x->cq };
	for (unsigned i = 0; i < COUNT(rings); i++) {
		struct ring *r = rings[i];
		if (r->base) {
			CHECK(acquire(r->producer) - acquire(r->consumer) <= FILL);
			CHECK(!munmap(r->base, PAGE));
		}
	}
	return 0;
}

static int event(int fd, int mask, int timeout)
{
	struct pollfd p = { .fd = fd, .events = mask };
	int n = poll(&p, 1, timeout);
	CHECK(n >= 0 && !(p.revents & ~mask));
	return p.revents;
}

static int fill(struct xsk *x, uint64_t addr)
{
	struct ring *r = &x->fq;
	unsigned i = *r->producer;
	CHECK(i - acquire(r->consumer) < FILL);
	r->addr[i % FILL] = addr;
	publish(r->producer, i + 1);
	return 0;
}

static int consume(struct xsk *x, unsigned addr, unsigned count, unsigned seq, unsigned len)
{
	struct ring *r = &x->in;
	unsigned i = *r->consumer;
	CHECK(event(x->fd, POLLIN, 1000) == POLLIN && acquire(r->producer) != i);
	struct xdp_desc d = r->packet[i % RING];
	CHECK(d.addr == addr + XDP_PACKET_HEADROOM && d.len == len && !d.options);
	CHECK(d.addr + len <= x->size);
	unsigned char hdr[] = {2,0,0,0,0,1, 2,0,0,0,0,2, 0x88,0xb6,
			       count, len >> 8, len, 0, TAG, 0, seq};
	CHECK(!memcmp(x->mem + d.addr, hdr, sizeof(hdr)));
	for (unsigned j = sizeof(hdr); j < len; j++)
		CHECK(!x->mem[d.addr + j]);
	publish(r->consumer, i + 1);
	return 0;
}

static unsigned sent;

static int submit(struct xsk *x, unsigned addr)
{
	struct ring *r = &x->out;
	unsigned i = *r->producer;
	CHECK(i - acquire(r->consumer) < RING);
	unsigned len = 64 + sent;
	if (addr < x->size) {
		unsigned char hdr[] = {2,0,0,0,0,2, 2,0,0,0,0,1, 0x88,0xbb};
		CHECK(addr + len <= x->size);
		memcpy(x->mem + addr, hdr, sizeof(hdr));
		for (unsigned j = sizeof(hdr); j < len; j++)
			x->mem[addr + j] = sent + j;
		sent++;
	}
	r->packet[i % RING] = (struct xdp_desc){ .addr = addr, .len = len };
	publish(r->producer, i + 1);
	return 0;
}

static int kick(int fd)
{
	return sendto(fd, NULL, 0, MSG_DONTWAIT, NULL, 0);
}

static int complete(struct xsk *x, unsigned addr)
{
	struct ring *r = &x->cq;
	unsigned i = *r->consumer;
	for (int retry = 0; acquire(r->producer) == i; retry++) {
		CHECK(retry < 500);
		usleep(1000);
	}
	CHECK(r->addr[i % RING] == addr);
	publish(r->consumer, i + 1);
	return 0;
}

/* A timeout without readable packets does not prove the driver has
 * processed the burst. Wait for the exact drop counters before refill.
 */
static int wait_drop(int fd, unsigned full)
{
	struct xdp_statistics s;
	for (int i = 0; i < 500; i++) {
		socklen_t len = sizeof(s);
		CHECK(!getsockopt(fd, SOL_XDP, XDP_STATISTICS, &s, &len) && len == sizeof(s));
		if (s.rx_dropped == 1 && s.rx_fill_ring_empty_descs && s.rx_ring_full == full)
			return 0;
		usleep(1000);
	}
	printf("XSK dropped=%llu empty=%llu full=%llu expected=%u\n",
	       (unsigned long long)s.rx_dropped, (unsigned long long)s.rx_fill_ring_empty_descs,
	       (unsigned long long)s.rx_ring_full, full);
	return -1;
}

static int pressure(struct xsk *x)
{
	struct xdp_statistics stats;
	socklen_t len = sizeof(stats);
	int fd = x->fd;
	int ep = epoll_create1(EPOLL_CLOEXEC);
	struct epoll_event ev = { .events = EPOLLIN, .data.fd = fd };
	CHECK(ep >= 0 && !epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev));
	CHECK(!inject(1, 64, 0, TAG) && !wait_drop(fd, 0) && !event(fd, POLLIN, 0));
	CHECK(!fill(x, x->size) && !fill(x, 0) && !fill(x, x->chunk) && !fill(x, 2 * x->chunk));
	CHECK(!inject(3, 64, 0, TAG));
	CHECK(epoll_wait(ep, &ev, 1, 1000) == 1 && (ev.events & EPOLLIN) && ev.data.fd == fd);
	CHECK(!close(ep) && !wait_drop(fd, 1));
	CHECK(!receive(rx, 0, 0, 0));
	CHECK(!consume(x, 0, 3, 0, 64) && !consume(x, x->chunk, 3, 1, 64));
	/* RX full leaves the last frame on the pool's free list. */
	CHECK(!inject(1, 128, 0, TAG) && !consume(x, 2 * x->chunk, 1, 0, 128));
	CHECK(!submit(x, 0) && !submit(x, x->chunk) && !kick(fd));
	CHECK(!submit(x, 2 * x->chunk) && kick(fd) < 0 && errno == EAGAIN);
	CHECK(!complete(x, 0) && !complete(x, x->chunk));
	CHECK(!kick(fd) && !complete(x, 2 * x->chunk));
	CHECK(!submit(x, x->size) && !kick(fd) && !complete(x, x->size));
	CHECK(!getsockopt(fd, SOL_XDP, XDP_STATISTICS, &stats, &len) && stats.tx_invalid_descs == 1);
	CHECK(!up(index0, 0) && kick(fd) < 0 && errno == ENETDOWN);
	int error;
	socklen_t errlen = sizeof(error);
	CHECK(!getsockopt(rx, SOL_SOCKET, SO_ERROR, &error, &errlen) && error == ENETDOWN);
	CHECK(!up(index0, 1) && event(fd, POLLOUT, 500) == POLLOUT);
	return 0;
}

static int exchange(struct xsk *x, int map, int direction)
{
	int fd = x->fd;
	if (direction & IN) {
		CHECK(!element(BPF_MAP_UPDATE_ELEM, map, 0, &fd));
		CHECK(!inject(1, 64, 0, 4) && !receive(rx, 4, 0, 64));
	} else {
		CHECK(element(BPF_MAP_UPDATE_ELEM, map, 0, &fd) < 0);
	}
	if ((direction & OUT) && (direction & IN) && x->size > PAGE)
		CHECK(!pressure(x));
	for (int n = 0; n < 3; n++) {
		for (unsigned a = 0; a < x->size; a += x->chunk) {
			if (direction & IN) {
				unsigned len = 96 + a / x->chunk + n;
				CHECK(!fill(x, a) && !inject(1, len, 0, TAG));
				CHECK(!consume(x, a, 1, 0, len));
			}
			if (direction & OUT) {
				CHECK(acquire(x->out.flags) & XDP_RING_NEED_WAKEUP);
				CHECK(!submit(x, a));
				if (n % 2)
					CHECK(event(fd, POLLOUT, 500) == POLLOUT);
				else
					CHECK(!kick(fd));
				CHECK(!complete(x, a));
			}
		}
	}
	CHECK(!event(fd, POLLIN, 5) && !receive(rx, 0, 0, 0));
	CHECK(acquire(x->cq.producer) == *x->cq.consumer);
	return 0;
}

static int run_mode(unsigned char *p, unsigned char *other, int jit, int mode, int native)
{
	int map = array(BPF_MAP_TYPE_XSKMAP, 4), prog = tagged_redirect(map, TAG);
	int kind = mode == XDP_FLAGS_DRV_MODE ? XDP_ATTACHED_DRV : XDP_ATTACHED_SKB;
	CHECK(map >= 0 && prog >= 0 && !execution_mode(prog, BPF_PROG_TYPE_XDP, jit));
	CHECK(!attach(index0, prog, mode, 0) && !attached(index0, kind, prog));
	CHECK(!inject(1, 64, 0, TAG) && !receive(rx, TAG, 0, 64));
	int a, b;
	struct xsk wrong;
	CHECK(!pair_create(&a, &b));
	CHECK(!setup(&wrong, other, PAGE, 2048, IN, XDP_COPY, a));
	CHECK(!element(BPF_MAP_UPDATE_ELEM, map, 0, &wrong.fd));
	CHECK(!fill(&wrong, 0) && !inject(1, 64, 0, TAG));
	CHECK(!event(wrong.fd, POLLIN, 15) && !receive(rx, 0, 0, 0));
	const struct {
		int size, chunk, direction, flags;
	} cases[] = {
		{PAGE, 2048, IN | OUT, XDP_COPY},
		{4 * PAGE, 4096, IN | OUT, 0},
		{4 * PAGE, 2048, IN, XDP_COPY | XDP_USE_NEED_WAKEUP},
		{4 * PAGE, 2048, OUT, XDP_COPY | XDP_USE_NEED_WAKEUP},
	};
	for (unsigned i = 0; i < COUNT(cases); i++) {
		struct xsk x;
		if (native && i == 1) {
			/* Register a subrange. Close the allocator and unmap the
			 * registered pointer. Transfer through a second alias.
			 */
			int fd = open("/dev/kwumem", O_RDWR | O_CLOEXEC);
			CHECK(fd >= 0);
			unsigned char *base = mmap(NULL, 5 * PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
			unsigned char *alias = mmap(NULL, 4 * PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, PAGE);
			CHECK(base != MAP_FAILED && alias != MAP_FAILED && !close(fd));
			CHECK(!setup(&x, base + PAGE, cases[i].size, cases[i].chunk,
				     cases[i].direction, cases[i].flags, index0));
			CHECK(!munmap(base, 5 * PAGE));
			x.mem = alias;
		} else {
			CHECK(!setup(&x, p, cases[i].size, cases[i].chunk,
				     cases[i].direction, cases[i].flags, index0));
		}
		CHECK(!exchange(&x, map, cases[i].direction));
		if (x.mem != p)
			CHECK(!munmap(x.mem, x.size));
		if (!i) {
			CHECK(!finish(&wrong));
			struct request q = link_request(RTM_DELLINK, a);
			CHECK(!netlink(&q, NULL));
		}
		if (i == 1)
			CHECK(!element(BPF_MAP_DELETE_ELEM, map, 0, NULL));
		CHECK(!finish(&x));
		/* The final host VMA queues DROP_MAP asynchronously. */
		if (native)
			CHECK(!pins_released(3));
		CHECK(!inject(1, 64, 0, TAG) && !receive(rx, TAG, 0, 64));
	}
	CHECK(!attach(index0, -1, mode, 0));
	close(prog);
	close(map);
	printf("XSK-01/03/04/05 %s copy/default RX/TX/duplex pressure OK tx=%u\n",
	       mode == XDP_FLAGS_DRV_MODE ? "DRV" : "Generic", sent);
	return 0;
}

int kwxsk_checks(int jit, int native)
{
	unsigned char *p = NULL, *bad = NULL;
	if (jit) {
		int fd = open("/proc/sys/net/core/bpf_jit_enable", O_WRONLY);
		CHECK(fd >= 0 && write(fd, "1", 1) == 1 && !close(fd));
	}
	if (native)
		CHECK(!shared_pages(&p, &bad));
	else
		CHECK(!pages(&p, &bad));
	CHECK(!limits(p, bad, native) && !partial_setup() && !pins_released(native ? 3 : 50));
	if (native) {
		CHECK(!munmap(bad, 2 * PAGE));
		bad = p + 4 * PAGE;
		puts("XSK-02 shared UMEM, aliases, bounds and memlock rollback OK");
	} else {
		puts("XSK-02 PFNs, partial pins, scatter rejection and memlock rollback OK");
	}
	index0 = if_nametoindex("eth0");
	CHECK(index0 > 0 && !up(index0, 1));
	control = socket(AF_PACKET, SOCK_RAW, 0);
	rx = listener(index0);
	CHECK(control >= 0 && rx >= 0);
	CHECK(!run_mode(p, bad, jit, XDP_FLAGS_SKB_MODE, native));
	CHECK(!run_mode(p, bad, jit, XDP_FLAGS_DRV_MODE, native));

	int status;
	pid_t pid = fork();
	CHECK(pid >= 0);
	struct xsk x;
	if (!pid) {
		if (setup(&x, p, PAGE, 2048, IN | OUT, XDP_COPY, index0))
			_exit(1);
		kill(getpid(), SIGKILL);
		_exit(2);
	}
	CHECK(waitpid(pid, &status, 0) == pid && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
	CHECK(!setup(&x, p, PAGE, PAGE, IN | OUT, XDP_COPY, index0) && !finish(&x));
	close(rx);
	close(control);
	CHECK(!munmap(p, 6 * PAGE) && !pins_released(native ? 33 : 80));
	if (native) {
		CHECK(!maps_released());
		/* Leave a fresh allocation and socket to the VM exit path. */
		int fd = open("/dev/kwumem", O_RDWR | O_CLOEXEC);
		CHECK(fd >= 0);
		p = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
		CHECK(p != MAP_FAILED && !close(fd));
		CHECK(!setup(&x, p, PAGE, PAGE, IN | OUT, XDP_COPY, index0));
		puts("PASS native XSK");
	}
	puts("XSK-06 close, unmap, down/up and SIGKILL rebind OK");
	return 0;
}
