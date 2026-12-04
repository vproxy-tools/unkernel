// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package main

import (
	"encoding/binary"
)

const (
	ethTypeIPv4 = 0x0800
	ethTypeARP  = 0x0806
	ethTypeVLAN = 0x8100
	ethTypeIPv6 = 0x86dd

	ipProtoICMPv4 = 1
	ipProtoTCP    = 6
	ipProtoUDP    = 17
	ipProtoICMPv6 = 58
)

// prepareKwnetFrames adapts raw Ethernet frames emitted by unkernel's kwnet
// driver for injection into a standard Linux TAP device:
//   1. kwnet advertises NETIF_F_HW_CSUM, so guest Linux writes partial
//      pseudo-header checksums for TCP, UDP and ICMPv6 (DHCP/NDP/etc.).
//   2. kwnet advertises NETIF_F_TSO, so guest Linux can emit TCP frames up to
//      64 KiB; any TCP frame larger than tapMTU is segmented into MTU-sized
//      Ethernet frames before writing to TAP.
//
// Doing this on the server keeps the browser 100% free of protocol inspection
// or packet processing. ARP, ICMPv4, and other EtherTypes pass untouched.
func prepareKwnetFrames(frame []byte, tapMTU int) [][]byte {
	if len(frame) < 14 {
		return nil
	}
	l2Len := 14
	ethType := binary.BigEndian.Uint16(frame[12:14])
	for ethType == ethTypeVLAN {
		if len(frame) < l2Len+4 {
			return [][]byte{frame}
		}
		ethType = binary.BigEndian.Uint16(frame[l2Len+2 : l2Len+4])
		l2Len += 4
	}
	switch ethType {
	case ethTypeIPv4:
		if tapMTU > 0 && len(frame)-l2Len > tapMTU {
			if segs := segmentIPv4TCP(frame, l2Len, tapMTU); segs != nil {
				return segs
			}
		}
		fixIPv4L4Checksum(frame[l2Len:])
		return [][]byte{frame}
	case ethTypeIPv6:
		if tapMTU > 0 && len(frame)-l2Len > tapMTU {
			if segs := segmentIPv6TCP(frame, l2Len, tapMTU); segs != nil {
				return segs
			}
		}
		fixIPv6L4Checksum(frame[l2Len:])
		return [][]byte{frame}
	default:
		return [][]byte{frame}
	}
}

// fixKwnetChecksum completes L4 checksums in place on a single non-TSO frame.
func fixKwnetChecksum(frame []byte) {
	if len(frame) < 14 {
		return
	}
	off := 12
	ethType := binary.BigEndian.Uint16(frame[off : off+2])
	off += 2
	for ethType == ethTypeVLAN {
		if len(frame) < off+4 {
			return
		}
		ethType = binary.BigEndian.Uint16(frame[off+2 : off+4])
		off += 4
	}
	switch ethType {
	case ethTypeIPv4:
		fixIPv4L4Checksum(frame[off:])
	case ethTypeIPv6:
		fixIPv6L4Checksum(frame[off:])
	}
}

func segmentIPv4TCP(frame []byte, l2Len int, tapMTU int) [][]byte {
	ip := frame[l2Len:]
	if len(ip) < 40 || ip[0]>>4 != 4 || ip[9] != ipProtoTCP {
		return nil
	}
	ihl := int(ip[0]&0x0f) * 4
	totalLen := int(binary.BigEndian.Uint16(ip[2:4]))
	if totalLen == 0 || totalLen > len(ip) {
		totalLen = len(ip)
	}
	if ihl < 20 || totalLen < ihl+20 {
		return nil
	}
	// Fragmented packets are not TSO.
	if binary.BigEndian.Uint16(ip[6:8])&0x3fff != 0 {
		return nil
	}
	tcpOff := ihl
	tcpHdrLen := int(ip[tcpOff+12]>>4) * 4
	if tcpHdrLen < 20 || totalLen < tcpOff+tcpHdrLen {
		return nil
	}
	hdrLen := tcpOff + tcpHdrLen
	mss := tapMTU - hdrLen
	if mss <= 0 {
		return nil
	}
	payload := ip[hdrLen:totalLen]
	if len(payload) <= mss {
		return nil
	}

	baseID := binary.BigEndian.Uint16(ip[4:6])
	baseSeq := binary.BigEndian.Uint32(ip[tcpOff+4 : tcpOff+8])
	baseFlags := ip[tcpOff+13]

	var out [][]byte
	for off, idx := 0, 0; off < len(payload); off, idx = off+mss, idx+1 {
		n := mss
		if off+n > len(payload) {
			n = len(payload) - off
		}
		seg := make([]byte, l2Len+hdrLen+n)
		copy(seg[:l2Len], frame[:l2Len])
		sip := seg[l2Len:]
		copy(sip[:hdrLen], ip[:hdrLen])
		copy(sip[hdrLen:], payload[off:off+n])

		binary.BigEndian.PutUint16(sip[2:4], uint16(hdrLen+n))
		binary.BigEndian.PutUint16(sip[4:6], baseID+uint16(idx))
		binary.BigEndian.PutUint32(sip[tcpOff+4:tcpOff+8], baseSeq+uint32(off))

		flags := baseFlags
		if off+n < len(payload) {
			flags &^= 0x09 // clear FIN (0x01) and PSH (0x08) on non-final segments
		}
		if idx > 0 {
			flags &^= 0x80 // clear CWR (0x80) on subsequent segments
		}
		sip[tcpOff+13] = flags

		fixIPv4HeaderChecksum(sip[:ihl])
		fixIPv4L4Checksum(sip)
		out = append(out, seg)
	}
	return out
}

func segmentIPv6TCP(frame []byte, l2Len int, tapMTU int) [][]byte {
	ip := frame[l2Len:]
	if len(ip) < 60 || ip[0]>>4 != 6 || ip[6] != ipProtoTCP {
		return nil
	}
	payloadLen := int(binary.BigEndian.Uint16(ip[4:6]))
	totalLen := 40 + payloadLen
	if payloadLen == 0 || totalLen > len(ip) {
		totalLen = len(ip)
	}
	tcpHdrLen := int(ip[40+12]>>4) * 4
	if tcpHdrLen < 20 || totalLen < 40+tcpHdrLen {
		return nil
	}
	hdrLen := 40 + tcpHdrLen
	mss := tapMTU - hdrLen
	if mss <= 0 {
		return nil
	}
	payload := ip[hdrLen:totalLen]
	if len(payload) <= mss {
		return nil
	}

	baseSeq := binary.BigEndian.Uint32(ip[44:48])
	baseFlags := ip[40+13]

	var out [][]byte
	for off, idx := 0, 0; off < len(payload); off, idx = off+mss, idx+1 {
		n := mss
		if off+n > len(payload) {
			n = len(payload) - off
		}
		seg := make([]byte, l2Len+hdrLen+n)
		copy(seg[:l2Len], frame[:l2Len])
		sip := seg[l2Len:]
		copy(sip[:hdrLen], ip[:hdrLen])
		copy(sip[hdrLen:], payload[off:off+n])

		binary.BigEndian.PutUint16(sip[4:6], uint16(tcpHdrLen+n))
		binary.BigEndian.PutUint32(sip[44:48], baseSeq+uint32(off))

		flags := baseFlags
		if off+n < len(payload) {
			flags &^= 0x09
		}
		if idx > 0 {
			flags &^= 0x80
		}
		sip[40+13] = flags

		fixIPv6L4Checksum(sip)
		out = append(out, seg)
	}
	return out
}

func fixIPv4HeaderChecksum(hdr []byte) {
	hdr[10] = 0
	hdr[11] = 0
	csum := foldChecksum(addBytesChecksum(0, hdr))
	binary.BigEndian.PutUint16(hdr[10:12], csum)
}

func fixIPv4L4Checksum(pkt []byte) {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl {
		return
	}
	totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if totalLen < ihl || totalLen > len(pkt) {
		return
	}
	// Fragmented packets: Linux computes checksum in software before fragmenting.
	fragField := binary.BigEndian.Uint16(pkt[6:8])
	if fragField&0x3fff != 0 {
		return
	}

	proto := pkt[9]
	if proto != ipProtoTCP && proto != ipProtoUDP {
		return
	}
	l4 := pkt[ihl:totalLen]
	var csumOff int
	if proto == ipProtoTCP {
		if len(l4) < 20 {
			return
		}
		csumOff = 16
	} else {
		if len(l4) < 8 {
			return
		}
		csumOff = 6
	}

	l4[csumOff] = 0
	l4[csumOff+1] = 0

	var sum uint32
	sum += uint32(binary.BigEndian.Uint16(pkt[12:14]))
	sum += uint32(binary.BigEndian.Uint16(pkt[14:16]))
	sum += uint32(binary.BigEndian.Uint16(pkt[16:18]))
	sum += uint32(binary.BigEndian.Uint16(pkt[18:20]))
	sum += uint32(proto)
	sum += uint32(len(l4))
	sum = addBytesChecksum(sum, l4)
	csum := foldChecksum(sum)
	if proto == ipProtoUDP && csum == 0 {
		csum = 0xffff
	}
	binary.BigEndian.PutUint16(l4[csumOff:csumOff+2], csum)
}

func fixIPv6L4Checksum(pkt []byte) {
	if len(pkt) < 40 || pkt[0]>>4 != 6 {
		return
	}
	payloadLen := int(binary.BigEndian.Uint16(pkt[4:6]))
	if 40+payloadLen > len(pkt) {
		return
	}
	end := 40 + payloadLen
	nextHdr := pkt[6]
	off := 40

	// Walk standard IPv6 extension headers.
	for {
		switch nextHdr {
		case 0, 43, 60: // Hop-by-Hop, Routing, Destination Options
			if off+2 > end {
				return
			}
			extLen := (int(pkt[off+1]) + 1) * 8
			if off+extLen > end {
				return
			}
			nextHdr = pkt[off]
			off += extLen
		case 44: // Fragment header
			if off+8 > end {
				return
			}
			fragOff := binary.BigEndian.Uint16(pkt[off+2 : off+4])
			if fragOff&0xfff9 != 0 {
				return
			}
			nextHdr = pkt[off]
			off += 8
		default:
			goto doneExt
		}
	}
doneExt:
	if nextHdr != ipProtoTCP && nextHdr != ipProtoUDP && nextHdr != ipProtoICMPv6 {
		return
	}
	l4 := pkt[off:end]
	var csumOff int
	switch nextHdr {
	case ipProtoTCP:
		if len(l4) < 20 {
			return
		}
		csumOff = 16
	case ipProtoUDP:
		if len(l4) < 8 {
			return
		}
		csumOff = 6
	case ipProtoICMPv6:
		if len(l4) < 4 {
			return
		}
		csumOff = 2
	}

	l4[csumOff] = 0
	l4[csumOff+1] = 0

	var sum uint32
	for i := 8; i < 40; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(pkt[i : i+2]))
	}
	l4Len := uint32(len(l4))
	sum += l4Len >> 16
	sum += l4Len & 0xffff
	sum += uint32(nextHdr)
	sum = addBytesChecksum(sum, l4)
	csum := foldChecksum(sum)
	if nextHdr == ipProtoUDP && csum == 0 {
		csum = 0xffff
	}
	binary.BigEndian.PutUint16(l4[csumOff:csumOff+2], csum)
}

func addBytesChecksum(sum uint32, b []byte) uint32 {
	i := 0
	for ; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if i < len(b) {
		sum += uint32(b[i]) << 8
	}
	return sum
}

func foldChecksum(sum uint32) uint16 {
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
