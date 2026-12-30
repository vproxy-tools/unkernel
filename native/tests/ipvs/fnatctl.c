// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors
// Small Guest-only IPVS and address client. Build with the matching Linux UAPI.
#include <arpa/inet.h>
#include <errno.h>
#include <linux/genetlink.h>
#include <linux/ip_vs.h>
#include <linux/pkt_sched.h>
#include <linux/rtnetlink.h>
#include <linux/veth.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static struct {
    struct nlmsghdr h;
    unsigned char data[4096];
} req;
static int fd;
static unsigned seq;
static unsigned char reply[32768] __attribute__((aligned(8)));

static void die(const char *s)
{
    perror(s);
    exit(1);
}

static unsigned number(const char *s, unsigned max)
{
    char *end;
    unsigned long n = strtoul(s, &end, 0);
    if (!*s || *end || n > max) {
        fprintf(stderr, "invalid number %s\n", s);
        exit(2);
    }
    return n;
}

static uint32_t ipv4(const char *s)
{
    struct in_addr a;
    if (inet_pton(AF_INET, s, &a) != 1) {
        fprintf(stderr, "invalid IPv4 address %s\n", s);
        exit(2);
    }
    return a.s_addr;
}

static void start(unsigned type, unsigned flags, const void *p, size_t n)
{
    memset(&req, 0, sizeof(req));
    req.h.nlmsg_type = type;
    req.h.nlmsg_seq = ++seq;
    req.h.nlmsg_flags = NLM_F_REQUEST | flags;
    req.h.nlmsg_len = NLMSG_LENGTH(n);
    memcpy(req.data, p, n);
}

static void genl(unsigned family, unsigned command, int write)
{
    struct genlmsghdr g = {.cmd = command, .version = IPVS_GENL_VERSION};
    start(family, write ? NLM_F_ACK : 0, &g, sizeof(g));
}

static struct rtattr *attr(unsigned type, const void *p, size_t n)
{
    unsigned off = NLMSG_ALIGN(req.h.nlmsg_len);
    if (off + RTA_SPACE(n) > sizeof(req)) abort();
    struct rtattr *a = (void *)((char *)&req + off);
    a->rta_type = type;
    a->rta_len = RTA_LENGTH(n);
    if (n) memcpy(RTA_DATA(a), p, n);
    req.h.nlmsg_len = off + RTA_SPACE(n);
    return a;
}

static void end(struct rtattr *a)
{
    a->rta_len = (char *)&req + req.h.nlmsg_len - (char *)a;
}

static void u16(unsigned type, uint16_t v) { attr(type, &v, sizeof(v)); }
static void u32(unsigned type, uint32_t v) { attr(type, &v, sizeof(v)); }

static void *lookup(void *data, int len, int type, size_t size)
{
    for (struct rtattr *a = data; RTA_OK(a, len); a = RTA_NEXT(a, len))
        if ((a->rta_type & NLA_TYPE_MASK) == type && RTA_PAYLOAD(a) >= size)
            return RTA_DATA(a);
    return NULL;
}

static void *field(struct nlmsghdr *h, int type, size_t size)
{
    return lookup((char *)NLMSG_DATA(h) + GENL_HDRLEN, NLMSG_PAYLOAD(h, GENL_HDRLEN),
                  type, size);
}

static struct nlmsghdr *exchange(void (*visit)(struct nlmsghdr *))
{
    struct sockaddr_nl kernel = {.nl_family = AF_NETLINK};
    if (sendto(fd, &req, req.h.nlmsg_len, 0, (void *)&kernel, sizeof(kernel)) < 0)
        die("netlink send");
    for (;;) {
        ssize_t bytes = recv(fd, reply, sizeof(reply), 0);
        if (bytes <= 0) die("netlink receive");
        int len = bytes;
        for (struct nlmsghdr *h = (void *)reply; len > 0 && NLMSG_OK(h, (unsigned)len);
             h = NLMSG_NEXT(h, len)) {
            if (h->nlmsg_seq != seq) continue;
            if (h->nlmsg_type == NLMSG_ERROR) {
                struct nlmsgerr *e = NLMSG_DATA(h);
                if ((errno = -e->error)) die("kernel rejected request");
                return NULL;
            }
            if (h->nlmsg_type == NLMSG_DONE) return NULL;
            if (!visit) return h;
            visit(h);
        }
    }
}

static unsigned iface;

static void netem(const char *dev, const char *mode)
{
    struct tcmsg t = {.tcm_family = AF_UNSPEC, .tcm_ifindex = if_nametoindex(dev),
                      .tcm_handle = 1U << 16, .tcm_parent = TC_H_ROOT};
    if (!t.tcm_ifindex) die("qdisc device");
    if (!strcmp(mode, "remove")) {
        start(RTM_DELQDISC, NLM_F_ACK, &t, sizeof(t));
    } else {
        struct tc_netem_qopt opt = {.limit = 512};
        if (!strcmp(mode, "reorder")) {
            opt.latency = 156250;  // 10 ms in 64 ns scheduler ticks
            opt.gap = 2;
        } else if (!strcmp(mode, "drop")) opt.loss = ~0U;
        else exit(2);
        start(RTM_NEWQDISC, NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE, &t, sizeof(t));
        attr(TCA_KIND, "netem", 6);
        attr(TCA_OPTIONS, &opt, sizeof(opt));
    }
    exchange(NULL);
}

/* The base shell's ip applet cannot set the peer namespace on creation. */
static void veth(char **argv)
{
    struct ifinfomsg link = {.ifi_family = AF_UNSPEC};
    start(RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK, &link, sizeof(link));
    attr(IFLA_IFNAME, argv[2], strlen(argv[2]) + 1);
    struct rtattr *info = attr(IFLA_LINKINFO, NULL, 0);
    attr(IFLA_INFO_KIND, "veth", 5);
    struct rtattr *data = attr(IFLA_INFO_DATA, NULL, 0);
    struct rtattr *peer = attr(VETH_INFO_PEER, &link, sizeof(link));
    attr(IFLA_IFNAME, argv[3], strlen(argv[3]) + 1);
    u32(IFLA_NET_NS_PID, number(argv[4], 0x7fffffff));
    end(peer);
    end(data);
    end(info);
    exchange(NULL);
}

static void show_address(struct nlmsghdr *h)
{
    struct ifaddrmsg *m = NLMSG_DATA(h);
    if (m->ifa_index != iface || m->ifa_family != AF_INET) return;
    int n = IFA_PAYLOAD(h);
    struct in_addr *ip = lookup(IFA_RTA(m), n, IFA_LOCAL, 4);
    uint8_t *proto = lookup(IFA_RTA(m), n, IFA_PROTO, 1);
    if (ip) printf("%s/%d proto %u\n", inet_ntoa(*ip), m->ifa_prefixlen, proto ? *proto : 0);
}

static void address(int argc, char **argv)
{
    iface = if_nametoindex(argv[2]);
    if (!iface) die("interface");
    struct ifaddrmsg m = {.ifa_family = AF_INET, .ifa_prefixlen = argc == 6 ? number(argv[5], 32) : 32,
                          .ifa_index = iface};
    if (argc == 3) {
        start(RTM_GETADDR, NLM_F_DUMP, &m, sizeof(m));
        exchange(show_address);
    } else {
        uint8_t proto = number(argv[4], 255);
        start(RTM_NEWADDR, NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE, &m, sizeof(m));
        u32(IFA_LOCAL, ipv4(argv[3]));
        u32(IFA_ADDRESS, ipv4(argv[3]));
        attr(IFA_PROTO, &proto, sizeof(proto));
        exchange(NULL);
    }
}

static unsigned family;

/* Cross-check ordinary netlink destinations with the original socket ABI. */
static void legacy(const char *op)
{
    struct {
        struct ip_vs_service_user svc;
        struct ip_vs_dest_user dest;
    } pair = {0};
    pair.svc.addr = ipv4("10.0.0.100");
    pair.svc.protocol = IPPROTO_UDP;
    pair.svc.port = htons(9090);
    strcpy(pair.svc.sched_name, "rr");
    pair.svc.netmask = ~0U;
    pair.dest.addr = ipv4("10.1.0.2");
    pair.dest.port = htons(9001);
    pair.dest.weight = 1;
    int sock = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (sock < 0) die("legacy socket");
    if (!strcmp(op, "add")) {
        if (setsockopt(sock, SOL_IP, IP_VS_SO_SET_ADD, &pair.svc, sizeof(pair.svc)))
            die("legacy add");
        pair.dest.conn_flags = IP_VS_CONN_F_FULLNAT;
        if (!setsockopt(sock, SOL_IP, IP_VS_SO_SET_ADDDEST, &pair, sizeof(pair)) ||
            errno != EOPNOTSUPP) die("legacy must reject FNAT");
        pair.dest.conn_flags = IP_VS_CONN_F_MASQ;
        if (setsockopt(sock, SOL_IP, IP_VS_SO_SET_ADDDEST, &pair, sizeof(pair)))
            die("legacy destination");
    } else if (!strcmp(op, "read")) {
        socklen_t size = sizeof(struct ip_vs_get_dests) + sizeof(struct ip_vs_dest_entry);
        struct ip_vs_get_dests *get = calloc(1, size);
        if (!get) die("calloc");
        get->addr = pair.svc.addr;
        get->protocol = pair.svc.protocol;
        get->port = pair.svc.port;
        get->num_dests = 1;
        if (getsockopt(sock, SOL_IP, IP_VS_SO_GET_DESTS, get, &size)) die("legacy read");
        struct ip_vs_dest_entry *d = get->entrytable;
        if (d->addr != pair.dest.addr || d->port != pair.dest.port ||
            (d->conn_flags & IP_VS_CONN_F_FWD_MASK) != IP_VS_CONN_F_MASQ || d->weight != 1)
            exit(1);
        free(get);
    } else if (!strcmp(op, "delete")) {
        if (setsockopt(sock, SOL_IP, IP_VS_SO_SET_DEL, &pair.svc, sizeof(pair.svc)))
            die("legacy delete");
    } else exit(2);
    close(sock);
}

static int capability(void)
{
    genl(GENL_ID_CTRL, CTRL_CMD_GETFAMILY, 0);
    attr(CTRL_ATTR_FAMILY_NAME, IPVS_GENL_NAME, sizeof(IPVS_GENL_NAME));
    uint16_t *id = field(exchange(NULL), CTRL_ATTR_FAMILY_ID, 2);
    if (!id) exit(1);
    family = *id;
    genl(family, IPVS_CMD_GET_INFO, 0);
    uint8_t *mode = field(exchange(NULL), IPVS_INFO_ATTR_FNAT, 1);
    return mode ? *mode : -1;
}

static void show_dest(struct nlmsghdr *h)
{
    void *data = field(h, IPVS_CMD_ATTR_DEST, RTA_LENGTH(0));
    if (!data) exit(1);
    int len = RTA_PAYLOAD((struct rtattr *)((char *)data - RTA_LENGTH(0)));
    struct in_addr *ip = lookup(data, len, IPVS_DEST_ATTR_ADDR, 4);
    uint16_t *port = lookup(data, len, IPVS_DEST_ATTR_PORT, 2);
    uint32_t *method = lookup(data, len, IPVS_DEST_ATTR_FWD_METHOD, 4);
    uint8_t *mode = lookup(data, len, IPVS_DEST_ATTR_FNAT_MODE, 1);
    if (!ip || !port || !method) exit(1);
    printf("%s:%d method=%u mode=%d\n", inet_ntoa(*ip), ntohs(*port), *method, mode ? *mode : -1);
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "unprivileged")) {
        FILE *control = fopen("/proc/net/ip_vs_fnat", "w");
        if (!control || setuid(65534)) die("drop privileges");
        if (write(fileno(control), "refresh\n", 8) != -1 || errno != EPERM)
            die("unprivileged refresh");
        fclose(control);
        puts("PASS unprivileged refresh denied");
        return 0;
    }
    if (argc == 3 && !strcmp(argv[1], "legacy")) {
        legacy(argv[2]);
        return 0;
    }
    int pool = argc == 6 && !strcmp(argv[1], "pool");
    int addr = pool || (argc > 1 && !strcmp(argv[1], "addr"));
    int pair = argc == 5 && !strcmp(argv[1], "veth");
    int tc = argc == 4 && !strcmp(argv[1], "netem");
    fd = socket(AF_NETLINK, SOCK_RAW, addr || pair || tc ? NETLINK_ROUTE : NETLINK_GENERIC);
    if (fd < 0) die("netlink");
    if (tc) {
        netem(argv[2], argv[3]);
        return 0;
    }
    if (pair) {
        veth(argv);
        return 0;
    }
    if (pool) {
        uint32_t first = ntohl(ipv4(argv[3]));
        unsigned count = number(argv[5], 254);
        if (!count || (first & 255) + count > 255) goto usage;
        for (unsigned i = 0; i < count; i++) {
            struct in_addr ip = {.s_addr = htonl(first + i)};
            char text[INET_ADDRSTRLEN];
            if (!inet_ntop(AF_INET, &ip, text, sizeof(text))) die("inet_ntop");
            argv[3] = text;
            address(5, argv);
        }
        return 0;
    }
    if (addr && (argc == 3 || argc == 5 || argc == 6)) {
        address(argc, argv);
        return 0;
    }
    if (addr || argc < 2) goto usage;
    int cap = capability();
    if (argc == 3 && !strcmp(argv[1], "udp-timeout")) {
        genl(family, IPVS_CMD_SET_CONFIG, 1);
        u32(IPVS_CMD_ATTR_TIMEOUT_UDP, number(argv[2], 86400));
        exchange(NULL);
        return 0;
    }
    if (!strcmp(argv[1], "info")) {
        printf("fnat_max_mode=%d\n", cap);
        return 0;
    }
    int sip = !strcmp(argv[1], "sip");
    int update = sip || !strcmp(argv[1], "persistent") || !strcmp(argv[1], "onepacket");
    int svc = !strcmp(argv[1], "service") || update;
    int del = !strcmp(argv[1], "delete");
    int list = !strcmp(argv[1], "list");
    int drain = !strcmp(argv[1], "drain");
    int edit = !strcmp(argv[1], "edit") || drain;
    int remove = !strcmp(argv[1], "remove");
    if (argc != (list || del || svc ? 5 : remove ? 7 : 8) ||
        !(list || svc || del || edit || remove || !strcmp(argv[1], "dest"))) goto usage;
    int proto = !strcmp(argv[2], "tcp") ? IPPROTO_TCP :
                !strcmp(argv[2], "udp") ? IPPROTO_UDP : 0;
    if (!proto) goto usage;
    genl(family, update ? IPVS_CMD_SET_SERVICE : svc ? IPVS_CMD_NEW_SERVICE : del ? IPVS_CMD_DEL_SERVICE :
         list ? IPVS_CMD_GET_DEST : remove ? IPVS_CMD_DEL_DEST :
         edit ? IPVS_CMD_SET_DEST : IPVS_CMD_NEW_DEST, !list);
    struct rtattr *a = attr(IPVS_CMD_ATTR_SERVICE, NULL, 0);
    u16(IPVS_SVC_ATTR_AF, AF_INET);
    u16(IPVS_SVC_ATTR_PROTOCOL, proto);
    u32(IPVS_SVC_ATTR_ADDR, ipv4(argv[3]));
    u16(IPVS_SVC_ATTR_PORT, htons(number(argv[4], 65535)));
    if (svc) {
        struct ip_vs_flags flags = {.mask = ~0U};
        if (sip) attr(IPVS_SVC_ATTR_PE_NAME, "sip", 4);
        else if (update) flags.flags = !strcmp(argv[1], "persistent") ?
                                  IP_VS_SVC_F_PERSISTENT : IP_VS_SVC_F_ONEPACKET;
        attr(IPVS_SVC_ATTR_SCHED_NAME, "rr", 3);
        attr(IPVS_SVC_ATTR_FLAGS, &flags, sizeof(flags));
        u32(IPVS_SVC_ATTR_TIMEOUT, 0);
        u32(IPVS_SVC_ATTR_NETMASK, ~0U);
    }
    end(a);
    if (list) {
        req.h.nlmsg_flags |= NLM_F_DUMP;
        exchange(show_dest);
        return 0;
    }
    if (!svc && !del) {
        a = attr(IPVS_CMD_ATTR_DEST, NULL, 0);
        u32(IPVS_DEST_ATTR_ADDR, ipv4(argv[5]));
        u16(IPVS_DEST_ATTR_PORT, htons(number(argv[6], 65535)));
        if (remove) {
            end(a);
            exchange(NULL);
            return 0;
        }
        unsigned method = !strcmp(argv[7], "nat") ? IP_VS_CONN_F_MASQ :
                          !strcmp(argv[7], "invalid") ? 7 :
                          !strcmp(argv[7], "dr") ? IP_VS_CONN_F_DROUTE :
                          !strcmp(argv[7], "tun") ? IP_VS_CONN_F_TUNNEL : IP_VS_CONN_F_FULLNAT;
        int ordinary = method != IP_VS_CONN_F_FULLNAT;
        uint8_t mode = ordinary || !strcmp(argv[7], "auto") ? IPVS_FNAT_AUTO :
                       !strcmp(argv[7], "pool-only") ? IPVS_FNAT_POOL_ONLY :
                       !strcmp(argv[7], "route-only") ? IPVS_FNAT_ROUTE_ONLY : number(argv[7], 255);
        if (!ordinary && cap < 0) {
            fprintf(stderr, "IPVS Full NAT unavailable\n");
            return 1;
        }
        u32(IPVS_DEST_ATTR_FWD_METHOD, method);
        if (!ordinary) attr(IPVS_DEST_ATTR_FNAT_MODE, &mode, sizeof(mode));
        u32(IPVS_DEST_ATTR_WEIGHT, drain ? 0 : 1);
        u32(IPVS_DEST_ATTR_U_THRESH, 0);
        u32(IPVS_DEST_ATTR_L_THRESH, 0);
        end(a);
    }
    exchange(NULL);
    return 0;
usage:
    fprintf(stderr, "fnatctl info | addr DEV [IP PROTO [PREFIX]] | service|delete|list tcp|udp VIP PORT\n"
                    "fnatctl netem DEV drop|reorder|remove\n"
                    "fnatctl veth DEVICE PEER PEER_PID | udp-timeout SECONDS | pool DEV IP PROTO COUNT\n"
                    "fnatctl persistent|onepacket|sip tcp|udp VIP PORT | unprivileged\n"
                    "fnatctl legacy add|read|delete | remove tcp|udp VIP PORT RIP PORT\n"
                    "fnatctl dest|edit|drain tcp|udp VIP PORT RIP PORT auto|pool-only|route-only|nat|dr|tun\n");
    return 2;
}
