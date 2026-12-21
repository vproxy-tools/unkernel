/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#pragma once

static struct {
    unsigned port;
    peer_fd_t peers[5];
    uint16_t ports[5];
    uk_atomic_i32_t waiting, accepted;
} server;

static int64_t server_accept(void *ctx, uk_syscall_req_t *req)
{
    int64_t rc = sockets.host.socket->accept(ctx, req);
    SOCK_CHECK(req->result.socket.seq);
    if (!rc) {
        uint64_t token = req->result.socket.token;
        SOCK_CHECK(token && token != req->token && sockets.inspect(ctx, token) > 0);
        uk_a_inc_i32(&server.accepted);
    } else {
        SOCK_CHECK(rc == -11 && !req->result.socket.token);
        uk_a_inc_i32(&server.waiting);
        sockets.driver->notify(sockets.driver->user_data);
    }
    return rc;
}

static void server_connect(unsigned id, int send_data)
{
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
                               .sin_port = htons((uint16_t)server.port)};
    peer_len_t len = sizeof(addr);
    peer_fd_t fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    SOCK_CHECK(fd != PEER_INVALID);
#ifdef _WIN32
    DWORD limit = 5000;
#else
    struct timeval limit = {5, 0};
#endif
#ifdef __APPLE__
    addr.sin_len = sizeof(addr);
    int enabled = 1;
    SOCK_CHECK(!setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled)));
#endif
    SOCK_CHECK(!setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, (void *)&limit, sizeof(limit)));
    SOCK_CHECK(!setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, (void *)&limit, sizeof(limit)));
    SOCK_CHECK(!connect(fd, (void *)&addr, len));
    SOCK_CHECK(!getsockname(fd, (void *)&addr, &len) && addr.sin_port);
    server.peers[id] = fd;
    server.ports[id] = addr.sin_port;
    if (send_data) {
        char data[4] = {0, 0, (char)id, 0x5a};
        memcpy(data, &addr.sin_port, 2);
        tcp.fd = fd;
        tcp_write(data, sizeof(data));
    }
}

static void server_reply(unsigned id)
{
    unsigned char data[4] = {0, 0, (unsigned char)id, 0xa5};
    memcpy(data, &server.ports[id], 2);
    tcp.fd = server.peers[id];
    if (id != 3)
        tcp_expect((const char *)data, sizeof(data));
    SOCK_CHECK(recv(tcp.fd, (char *)data, 1, 0) == 0);
    SOCK_CHECK(!PEER_CLOSE(tcp.fd));
}

static const char *server_ack(const char *log)
{
    static const char *const markers[] = {
        "kwsock serving ", "kwsock accept-task ", "kwsock progress ", "kwsock queue ",
        "kwsock bad-address ", "kwsock recovered ", "kwsock served "
    };
    if (sockets.listen_denied || sockets.accept_denied) {
        const char *marker = sockets.listen_denied ? "kwsock unlisted " :
                             tcp.step ? "kwsock retained " : "kwsock unaccepted ";
        const char *p = tcp_marker(log, marker);
        if (!p)
            return NULL;
        SOCK_CHECK(sockets.inspect(sockets.ctx, 0) == 1);
        if (sockets.accept_denied && !tcp.step) {
            server.port = (unsigned)strtoul(p, NULL, 10);
            server_connect(0, 0);
        } else if (sockets.accept_denied) {
            SOCK_CHECK(!PEER_CLOSE(server.peers[0]));
        }
        tcp.step++;
        return "ok\n";
    }
    /* The child may print its marker before the parent enters accept.
     * Acknowledge only after the host callback has returned EAGAIN. */
    if (tcp.step == 1 && !uk_a_load_i32(&server.waiting))
        return NULL;
    const char *p = tcp_marker(log, markers[tcp.step]);
    if (!p)
        return NULL;
    unsigned n = (unsigned)strtoul(p, NULL, 10);
    SOCK_CHECK(tcp.step ? n == tcp.cpu : n > 0 && n <= 65535);
    switch (tcp.step++) {
    case 0:
        server.port = n;
        uk_a_xchg_i32(&server.waiting, 0);
        break;
    case 1:
        SOCK_CHECK(sockets.inspect(sockets.ctx, 0) == 1);
        break;
    case 2:
        server_connect(0, 1);
        return NULL;
    case 3:
        server_reply(0);
        server_connect(1, 1);
        server_connect(2, 1);
        break;
    case 4:
        server_reply(1);
        server_reply(2);
        server_connect(3, 0);
        break;
    case 5:
        server_reply(3);
        SOCK_CHECK(sockets.inspect(sockets.ctx, 0) == 1);
        server_connect(4, 1);
        break;
    case 6:
        server_reply(4);
        SOCK_CHECK(!sockets.inspect(sockets.ctx, 0));
        printf("HOST server cpu=%u port=%u accepted=5 rollback=1\n", tcp.cpu, server.port);
        tcp.step = 0;
        tcp.cpu++;
        break;
    }
    return "ok\n";
}
