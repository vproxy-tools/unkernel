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

int main(void)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq lo = { .ifr_name = "lo" }, eth = { .ifr_name = "eth0" };
    CHECK(fd >= 0 && !ioctl(fd, SIOCGIFFLAGS, &lo));
    lo.ifr_flags |= IFF_UP;
    CHECK(!ioctl(fd, SIOCSIFFLAGS, &lo));
    CHECK(!ping(AF_INET) && !ping(AF_INET6));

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
