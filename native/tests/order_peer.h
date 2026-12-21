/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once

static struct {
    uk_atomic_i32_t prepared, emitted, confirmed;
    uint64_t token, seq;
    uint32_t after;
    uk_atomic_i32_t sent;
} order_peer;

static const char *order_ack(const char *log)
{
    const char *marker = "kwsock order-port ";
    const char *p = strstr(log, marker);
    if (sockets.stage || !p || !strchr(p, '\n'))
        return NULL;
    udp_prepare(strtol(p + strlen(marker), NULL, 10));
    memset(udp_peer.data, 'R', 17);
    sockets.stage++;
    uk_a_xchg_i32(&order_peer.prepared, 1);
    return udp_peer.port;
}

static int64_t order_send(void *ctx, uk_syscall_req_t *req)
{
    int64_t rc = sockets.host.socket->send(ctx, req);
    SOCK_CHECK(rc == 137 && req->result.socket.seq && !(req->result.socket.mask & UK_SOCKET_IN));
    SOCK_CHECK(uk_a_load_i32(&order_peer.prepared) && udp_readable(3000) == 1);
    struct sockaddr_in src;
    peer_len_t len = sizeof(src);
    char packet[138];
    SOCK_CHECK(recvfrom(udp_peer.fd, packet, sizeof(packet), 0, (void *)&src, &len) == rc);
    SOCK_CHECK(src.sin_addr.s_addr == udp_peer.guest.sin_addr.s_addr &&
               src.sin_port == udp_peer.guest.sin_port);
    for (int i = 0; i < rc; i++)
        SOCK_CHECK(packet[i] == 'S');
    order_peer.token = req->token;
    order_peer.seq = req->result.socket.seq;
    uk_a_xchg_i32(&order_peer.sent, 1);
    udp_send_packet(17);
    /* Another vCPU must apply the newer snapshot before this SEND returns. */
    for (int i = 0; i < 5000; i++) {
        if (uk_a_load_i32(&order_peer.emitted) && kwsock_consumed(order_peer.after)) {
            uk_a_xchg_i32(&order_peer.confirmed, 1);
            return rc;
        }
#ifdef _WIN32
        Sleep(1);
#else
        usleep(1000);
#endif
    }
    SOCK_CHECK(0);
    return -1;
}

static void order_ready(const struct uk_host_socket_event *e, uint32_t after)
{
    SOCK_CHECK(uk_a_load_i32(&order_peer.sent) && e->token == order_peer.token);
    SOCK_CHECK(e->seq > order_peer.seq && (e->mask & UK_SOCKET_IN));
    order_peer.after = after;
    SOCK_CHECK(!uk_a_xchg_i32(&order_peer.emitted, 1));
}
