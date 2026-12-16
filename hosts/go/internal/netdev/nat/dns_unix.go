// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

//go:build unix && cgo

package nat

/*
#include <netdb.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>

static int uk_resolve_ipv4(const char *host, uint32_t *out_ips, int max_ips)
{
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *res = NULL;
    int rc = getaddrinfo(host, NULL, &hints, &res);
    if (rc != 0 || !res) {
        return -rc;
    }
    int count = 0;
    for (struct addrinfo *p = res; p != NULL && count < max_ips; p = p->ai_next) {
        if (p->ai_family == AF_INET && p->ai_addr && p->ai_addrlen >= sizeof(struct sockaddr_in)) {
            const struct sockaddr_in *sin = (const struct sockaddr_in *)p->ai_addr;
            memcpy(&out_ips[count], &sin->sin_addr.s_addr, sizeof(uint32_t));
            count++;
        }
    }
    freeaddrinfo(res);
    return count;
}
*/
import "C"

import (
	"net"
	"unsafe"
)

// lookupIPv4Fallback queries the OS libc getaddrinfo(AF_INET) when Go's pure-Go
// DNS resolver fails (e.g. WSL2 dnsTunneling EDNS responses or custom NSS modules).
func lookupIPv4Fallback(name string) ([]net.IP, bool) {
	cName := C.CString(name)
	defer C.free(unsafe.Pointer(cName))

	var raw [16]C.uint32_t
	n := int(C.uk_resolve_ipv4(cName, &raw[0], C.int(len(raw))))
	if n <= 0 {
		return nil, false
	}
	ips := make([]net.IP, 0, n)
	for i := 0; i < n; i++ {
		b := (*[4]byte)(unsafe.Pointer(&raw[i]))
		ip := net.IPv4(b[0], b[1], b[2], b[3])
		ips = append(ips, ip)
	}
	return ips, true
}
