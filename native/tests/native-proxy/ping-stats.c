/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/ethtool.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <netinet/icmp6.h>
#include <netinet/ip_icmp.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "%d: %s (errno %d)\n", __LINE__, #expr, errno); \
    return 1; \
} } while (0)

static int groups(const char *range)
{
    int fd = open("/proc/sys/net/ipv4/ping_group_range", O_WRONLY);
    CHECK(fd >= 0 && write(fd, range, strlen(range)) == (ssize_t)strlen(range));
    return close(fd);
}

static int ping(int family)
{
    int v6 = family == AF_INET6;
    int protocol = v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP;
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    struct sockaddr_in6 b = { .sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT };
    const void *dst = v6 ? (void *)&b : (void *)&a;
    unsigned char packet[12] = {v6 ? ICMP6_ECHO_REQUEST : ICMP_ECHO, 0, 0, 0, 0, 0, 0, 7, 1, 2, 3, 4};
    unsigned char reply[64];
    CHECK(!groups("1 0"));
    CHECK(socket(family, SOCK_DGRAM, protocol) < 0 && errno == EACCES);
    CHECK(!groups("0 0"));
    int fd = socket(family, SOCK_DGRAM, protocol);
    CHECK(fd >= 0);
    CHECK(sendto(fd, packet, sizeof(packet), 0, dst, v6 ? sizeof(b) : sizeof(a)) == sizeof(packet));
    struct pollfd p = { .fd = fd, .events = POLLIN };
    CHECK(poll(&p, 1, 2000) == 1 && (p.revents & POLLIN));
    CHECK(recv(fd, reply, sizeof(reply), 0) == sizeof(packet));
    CHECK(reply[0] == (v6 ? ICMP6_ECHO_REPLY : ICMP_ECHOREPLY));
    CHECK(!memcmp(packet + 6, reply + 6, sizeof(packet) - 6));
    return close(fd);
}

static int dpdk(int fd)
{
    struct ifreq req = { .ifr_name = "dpdk0" };
    struct sockaddr_in ip = { .sin_family = AF_INET };
    int on = 1;
    CHECK(!ioctl(fd, SIOCGIFFLAGS, &req));
    req.ifr_flags |= IFF_UP;
    CHECK(!ioctl(fd, SIOCSIFFLAGS, &req));
    CHECK(inet_pton(AF_INET, "192.0.2.1", &ip.sin_addr) == 1);
    memcpy(&req.ifr_addr, &ip, sizeof(ip));
    CHECK(!ioctl(fd, SIOCSIFADDR, &req));
    CHECK(inet_pton(AF_INET, "255.255.255.0", &ip.sin_addr) == 1);
    memcpy(&req.ifr_netmask, &ip, sizeof(ip));
    CHECK(!ioctl(fd, SIOCSIFNETMASK, &req));
    CHECK(!setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &on, sizeof(on)));
    CHECK(inet_pton(AF_INET, "192.0.2.255", &ip.sin_addr) == 1);
    ip.sin_port = htons(42000);
    enum { per_queue = 15, count = 2 * per_queue };
    struct {
        uint32_t cmd, n;
        uint64_t values[count];
    } stats = { .cmd = ETHTOOL_GSTATS, .n = count };
    req.ifr_data = (void *)&stats;
    CHECK(!ioctl(fd, SIOCETHTOOL, &req) && stats.n == count);
    uint64_t rx = stats.values[2] + stats.values[per_queue + 2];
    uint64_t tx = stats.values[3] + stats.values[per_queue + 3];
    CHECK(sendto(fd, "ring", 4, 0, (void *)&ip, sizeof(ip)) == 4);
    for (int i = 0; ; ++i) {
        CHECK(i < 200);
        usleep(10000);
        CHECK(!ioctl(fd, SIOCETHTOOL, &req) && stats.n == count);
        if (stats.values[2] + stats.values[per_queue + 2] > rx &&
            stats.values[3] + stats.values[per_queue + 3] > tx)
            break;
    }
    CHECK(!stats.values[1] && !stats.values[per_queue + 1]);
    CHECK(!ioctl(fd, SIOCGIFFLAGS, &req));
    req.ifr_flags &= ~IFF_UP;
    CHECK(!ioctl(fd, SIOCSIFFLAGS, &req));
    puts("PASS native DPDK UDP, IPv4/IPv6 ping, link and queue stats");
    return close(fd);
}

int main(int argc, char **argv)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq lo = { .ifr_name = "lo" }, eth = { .ifr_name = "eth0" };
    CHECK(fd >= 0 && !ioctl(fd, SIOCGIFFLAGS, &lo));
    lo.ifr_flags |= IFF_UP;
    CHECK(!ioctl(fd, SIOCSIFFLAGS, &lo));
    CHECK(!ping(AF_INET) && !ping(AF_INET6));
    if (argc == 2 && !strcmp(argv[1], "dpdk0"))
        return dpdk(fd);

    /* GSTATS requires the exact count from the kwnet driver. */
    enum { counters = 25 };
    struct {
        uint32_t cmd, n;
        uint64_t values[counters + 1];
    } stats = { .cmd = ETHTOOL_GSTATS };
    eth.ifr_data = (void *)&stats;
    CHECK(ioctl(fd, SIOCETHTOOL, &eth) < 0 && errno == EOPNOTSUPP);
    stats.n = UINT32_MAX;
    CHECK(ioctl(fd, SIOCETHTOOL, &eth) < 0 && errno == EOPNOTSUPP);
    stats.n = counters + 1;
    memset(stats.values, 0xff, sizeof(stats.values));
    CHECK(!ioctl(fd, SIOCETHTOOL, &eth) && !stats.n && stats.values[0] == UINT64_MAX);
    stats.n = counters;
    CHECK(!ioctl(fd, SIOCETHTOOL, &eth) && stats.n == counters);
    CHECK(stats.values[0] != UINT64_MAX && stats.values[counters] == UINT64_MAX);
    CHECK(!close(fd));
    printf("PASS ping IPv4/IPv6 and permissions, ethtool counters=%u and bounds\n", stats.n);
    return 0;
}
