// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package nat

import (
	"encoding/binary"
	"net"
)

const (
	ethTypeIPv6   = 0x86dd
	ipProtoICMPv6 = 58
	ipv6HdrLen    = 40

	icmpv6RouterSolicit   = 133
	icmpv6RouterAdvert    = 134
	icmpv6NeighborSolicit = 135
	icmpv6NeighborAdvert  = 136

	ndpOptSrcLinkLayer = 1
	ndpOptTgtLinkLayer = 2
	ndpOptPrefixInfo   = 3
	ndpOptMTU          = 5
	ndpOptRDNSS        = 25
)

var (
	defaultGatewayIPv6 = [16]byte{0xfd, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x02, 0, 0, 0, 0, 0, 0, 0, 2}
	defaultDNSIPv6     = [16]byte{0xfd, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x02, 0, 0, 0, 0, 0, 0, 0, 3}
	defaultPrefixIPv6  = [16]byte{0xfd, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x02, 0, 0, 0, 0, 0, 0, 0, 0}

	allNodesIPv6 = [16]byte{0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	allNodesMAC  = [6]byte{0x33, 0x33, 0x00, 0x00, 0x00, 0x01}
)

// macToLinkLocalIPv6 computes the RFC 4291 modified EUI-64 link-local address fe80::/64.
func macToLinkLocalIPv6(mac [6]byte) [16]byte {
	return [16]byte{
		0xfe, 0x80, 0, 0, 0, 0, 0, 0,
		mac[0] ^ 0x02, mac[1], mac[2], 0xff, 0xfe, mac[3], mac[4], mac[5],
	}
}

func parseIPv6OrDefault(s string, def [16]byte) [16]byte {
	if s == "" {
		return def
	}
	ip := net.ParseIP(s)
	if ip == nil || ip.To4() != nil {
		return def
	}
	ip16 := ip.To16()
	if ip16 == nil {
		return def
	}
	var out [16]byte
	copy(out[:], ip16)
	return out
}

// tryHandleNeighborSolicitation inspects a raw L2 Ethernet frame from the guest
// for ICMPv6 Neighbor Solicitations (type 135).
//   - For targets belonging to the virtual router/DNS (gwLL, gwIP6, dnsIP6), it
//     synthesizes a RFC 4861 Neighbor Advertisement directly at L2 with the
//     Router (R) flag set for gwLL/gwIP6. Answering here instead of letting
//     gVisor reply with R=0 prevents Linux NUD probes (5s after first use) from
//     clearing the router flag and deleting the guest's IPv6 default route.
//   - For guest DAD probes (src == ::) targeting any other address, it returns
//     (nil, true) to drop the probe before gVisor's promiscuous+spoofing mode
//     can falsely answer it and cause Linux to remove its own addresses.
func tryHandleNeighborSolicitation(frame []byte, gwMAC [6]byte, gwLL, gwIP6, dnsIP6 [16]byte) ([]byte, bool) {
	if len(frame) < ethHdrLen+ipv6HdrLen+24 {
		return nil, false
	}
	if binary.BigEndian.Uint16(frame[12:14]) != ethTypeIPv6 {
		return nil, false
	}
	ip6 := frame[ethHdrLen:]
	if ip6[0]>>4 != 6 || ip6[6] != ipProtoICMPv6 {
		return nil, false
	}
	payloadLen := int(binary.BigEndian.Uint16(ip6[4:6]))
	if payloadLen < 24 || len(ip6) < ipv6HdrLen+payloadLen {
		return nil, false
	}
	icmp := ip6[ipv6HdrLen : ipv6HdrLen+payloadLen]
	if icmp[0] != icmpv6NeighborSolicit || icmp[1] != 0 {
		return nil, false
	}
	var srcIP, target [16]byte
	copy(srcIP[:], ip6[8:24])
	copy(target[:], icmp[8:24])

	isRouter := target == gwLL || target == gwIP6
	isLocal := isRouter || target == dnsIP6
	if !isLocal {
		if isZeroIPv6(srcIP) {
			return nil, true // Drop guest DAD probe for its own address.
		}
		return nil, false
	}

	var flags byte = 0x20 // O=1 (Override)
	if isRouter {
		flags |= 0x80 // R=1 (Router)
	}
	dstIP := allNodesIPv6
	dstMAC := allNodesMAC
	if !isZeroIPv6(srcIP) {
		flags |= 0x40 // S=1 (Solicited)
		dstIP = srcIP
		copy(dstMAC[:], frame[6:12])
	}
	return buildNeighborAdvertisementFrame(dstMAC, gwMAC, target, dstIP, target, flags), true
}

func buildNeighborAdvertisementFrame(dstMAC, srcMAC [6]byte, srcIP, dstIP, target [16]byte, flags byte) []byte {
	// NA header (24B) + TLLAO (8B) = 32B.
	const naLen = 24 + 8
	na := make([]byte, naLen)
	na[0] = icmpv6NeighborAdvert
	na[1] = 0     // code
	na[4] = flags // R|S|O flags
	copy(na[8:24], target[:])

	// Option 2: Target Link-Layer Address (8B)
	na[24] = ndpOptTgtLinkLayer
	na[25] = 1
	copy(na[26:32], srcMAC[:])

	binary.BigEndian.PutUint16(na[2:4], icmpv6Checksum(srcIP, dstIP, na))

	frame := make([]byte, ethHdrLen+ipv6HdrLen+len(na))
	copy(frame[0:6], dstMAC[:])
	copy(frame[6:12], srcMAC[:])
	binary.BigEndian.PutUint16(frame[12:14], ethTypeIPv6)

	ip6 := frame[ethHdrLen : ethHdrLen+ipv6HdrLen]
	ip6[0] = 0x60 // version 6
	binary.BigEndian.PutUint16(ip6[4:6], uint16(len(na)))
	ip6[6] = ipProtoICMPv6
	ip6[7] = 255 // RFC 4861 requires Hop Limit == 255
	copy(ip6[8:24], srcIP[:])
	copy(ip6[24:40], dstIP[:])

	copy(frame[ethHdrLen+ipv6HdrLen:], na)
	return frame
}

// tryHandleRouterSolicitation inspects a raw L2 Ethernet frame from the guest.
// If it is an ICMPv6 Router Solicitation (type 133), it returns a complete
// Ethernet + IPv6 + ICMPv6 Router Advertisement frame advertising the /64 ULA
// prefix for SLAAC and true.
func tryHandleRouterSolicitation(frame []byte, gwMAC [6]byte, gwLL, prefix6, dnsIP6 [16]byte, mtu uint32) ([]byte, bool) {
	if len(frame) < ethHdrLen+ipv6HdrLen+8 {
		return nil, false
	}
	if binary.BigEndian.Uint16(frame[12:14]) != ethTypeIPv6 {
		return nil, false
	}
	ip6 := frame[ethHdrLen:]
	if ip6[0]>>4 != 6 || ip6[6] != ipProtoICMPv6 {
		return nil, false
	}
	payloadLen := int(binary.BigEndian.Uint16(ip6[4:6]))
	if payloadLen < 8 || len(ip6) < ipv6HdrLen+payloadLen {
		return nil, false
	}
	icmp := ip6[ipv6HdrLen : ipv6HdrLen+payloadLen]
	if icmp[0] != icmpv6RouterSolicit || icmp[1] != 0 {
		return nil, false
	}

	var srcIP [16]byte
	copy(srcIP[:], ip6[8:24])
	dstIP := allNodesIPv6
	dstMAC := allNodesMAC
	if !isZeroIPv6(srcIP) {
		dstIP = srcIP
		copy(dstMAC[:], frame[6:12])
	}

	return buildRouterAdvertisementFrame(dstMAC, gwMAC, gwLL, dstIP, prefix6, dnsIP6, mtu), true
}

func buildRouterAdvertisementFrame(dstMAC, srcMAC [6]byte, srcIP, dstIP, prefix6, dnsIP6 [16]byte, mtu uint32) []byte {
	// RA header (16B) + SLLAO (8B) + PIO (32B) + MTU (8B) + RDNSS (24B) = 88B.
	const raLen = 16 + 8 + 32 + 8 + 24
	ra := make([]byte, raLen)
	ra[0] = icmpv6RouterAdvert
	ra[1] = 0                                      // code
	ra[4] = 64                                     // cur hop limit
	ra[5] = 0                                      // M=0, O=0 (pure SLAAC)
	binary.BigEndian.PutUint16(ra[6:8], 1800)      // router lifetime: 1800s
	binary.BigEndian.PutUint32(ra[8:12], 0)        // reachable time
	binary.BigEndian.PutUint32(ra[12:16], 0)       // retrans timer

	off := 16
	// Option 1: Source Link-Layer Address (8B)
	ra[off] = ndpOptSrcLinkLayer
	ra[off+1] = 1
	copy(ra[off+2:off+8], srcMAC[:])
	off += 8

	// Option 3: Prefix Information (32B)
	ra[off] = ndpOptPrefixInfo
	ra[off+1] = 4
	ra[off+2] = 64                                 // /64 prefix length
	ra[off+3] = 0xc0                               // L=1 (on-link) | A=1 (autonomous)
	binary.BigEndian.PutUint32(ra[off+4:off+8], 86400)  // valid lifetime
	binary.BigEndian.PutUint32(ra[off+8:off+12], 14400) // preferred lifetime
	copy(ra[off+16:off+32], prefix6[:])
	off += 32

	// Option 5: MTU (8B)
	ra[off] = ndpOptMTU
	ra[off+1] = 1
	binary.BigEndian.PutUint32(ra[off+4:off+8], mtu)
	off += 8

	// Option 25: RDNSS (24B)
	ra[off] = ndpOptRDNSS
	ra[off+1] = 3
	binary.BigEndian.PutUint32(ra[off+4:off+8], 1800)
	copy(ra[off+8:off+24], dnsIP6[:])

	binary.BigEndian.PutUint16(ra[2:4], icmpv6Checksum(srcIP, dstIP, ra))

	frame := make([]byte, ethHdrLen+ipv6HdrLen+len(ra))
	copy(frame[0:6], dstMAC[:])
	copy(frame[6:12], srcMAC[:])
	binary.BigEndian.PutUint16(frame[12:14], ethTypeIPv6)

	ip6 := frame[ethHdrLen : ethHdrLen+ipv6HdrLen]
	ip6[0] = 0x60 // version 6
	binary.BigEndian.PutUint16(ip6[4:6], uint16(len(ra)))
	ip6[6] = ipProtoICMPv6
	ip6[7] = 255 // RFC 4861 requires Hop Limit == 255
	copy(ip6[8:24], srcIP[:])
	copy(ip6[24:40], dstIP[:])

	copy(frame[ethHdrLen+ipv6HdrLen:], ra)
	return frame
}

func icmpv6Checksum(srcIP, dstIP [16]byte, payload []byte) uint16 {
	var sum uint32
	for i := 0; i < 16; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(srcIP[i : i+2]))
		sum += uint32(binary.BigEndian.Uint16(dstIP[i : i+2]))
	}
	plen := uint32(len(payload))
	sum += (plen >> 16) & 0xffff
	sum += plen & 0xffff
	sum += uint32(ipProtoICMPv6)
	for i := 0; i+1 < len(payload); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(payload[i : i+2]))
	}
	if len(payload)%2 == 1 {
		sum += uint32(payload[len(payload)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func isZeroIPv6(ip [16]byte) bool {
	for _, b := range ip {
		if b != 0 {
			return false
		}
	}
	return true
}

func isLoopbackIPv6(ip [16]byte) bool {
	for i := 0; i < 15; i++ {
		if ip[i] != 0 {
			return false
		}
	}
	return ip[15] == 1
}

func isLinkLocalIPv6(ip [16]byte) bool {
	return ip[0] == 0xfe && (ip[1]&0xc0) == 0x80
}

func isIPv4MappedIPv6(ip [16]byte) ([4]byte, bool) {
	for i := 0; i < 10; i++ {
		if ip[i] != 0 {
			return [4]byte{}, false
		}
	}
	if ip[10] != 0xff || ip[11] != 0xff {
		return [4]byte{}, false
	}
	return [4]byte{ip[12], ip[13], ip[14], ip[15]}, true
}
