/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Standalone Linux peer. Native clients use port 53 without port translation. */
#include "../../internal.h"
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef int peer_fd_t;
typedef socklen_t peer_len_t;
#define PEER_INVALID (-1)
#define PEER_CLOSE close
#define SOCK_CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "%s:%d: %s (errno %d)\n", __FILE__, __LINE__, #x, errno); \
    exit(1); \
} } while (0)
#include "../dns_peer.h"

int main(void)
{
    /* Vary the loopback address to avoid TCP TIME_WAIT between runs. */
    uint32_t address = 0x7f400001U + ((unsigned)getpid() & 0x3fff) * 256U;
    struct in_addr addr = {htonl(address)};
    setbuf(stdout, NULL);
    dns_start(address);
    SOCK_CHECK(dns_port() == 53);
    printf("%s %u\n", inet_ntoa(addr), http_port());
    SOCK_CHECK(getchar() == 'q');
    dns_finish();
    return 0;
}
