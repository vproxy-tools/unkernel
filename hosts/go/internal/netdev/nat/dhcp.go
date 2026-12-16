// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package nat

import (
	"encoding/binary"
	"net"
)

const (
	ethHdrLen   = 14
	ethTypeIPv4 = 0x0800
	ipProtoUDP  = 17

	dhcpServerPort = 67
	dhcpClientPort = 68

	dhcpOpRequest = 1
	dhcpOpReply   = 2

	dhcpMsgDiscover = 1
	dhcpMsgOffer    = 2
	dhcpMsgRequest  = 3
	dhcpMsgAck      = 5
)

var dhcpMagicCookie = [4]byte{99, 130, 83, 99}

// tryHandleDHCP inspects a raw L2 Ethernet frame from the guest. If it is a
// DHCPv4 DISCOVER or REQUEST (UDP dst port 67), it returns a complete Ethernet
// reply frame (OFFER or ACK) and true.
func tryHandleDHCP(frame []byte, gwMAC [6]byte, gwIP, dnsIP, guestIP [4]byte, mtu uint16) ([]byte, bool) {
	if len(frame) < ethHdrLen+20+8+240 {
		return nil, false
	}
	if binary.BigEndian.Uint16(frame[12:14]) != ethTypeIPv4 {
		return nil, false
	}
	ip := frame[ethHdrLen:]
	ihl := int(ip[0]&0x0f) * 4
	if ihl < 20 || len(ip) < ihl+8 || ip[9] != ipProtoUDP {
		return nil, false
	}
	udp := ip[ihl:]
	dstPort := binary.BigEndian.Uint16(udp[2:4])
	if dstPort != dhcpServerPort {
		return nil, false
	}
	udpLen := int(binary.BigEndian.Uint16(udp[4:6]))
	if udpLen < 8+240 || len(udp) < udpLen {
		return nil, false
	}
	bootp := udp[8:udpLen]
	if bootp[0] != dhcpOpRequest {
		return nil, false
	}
	if bootp[236] != dhcpMagicCookie[0] || bootp[237] != dhcpMagicCookie[1] ||
		bootp[238] != dhcpMagicCookie[2] || bootp[239] != dhcpMagicCookie[3] {
		return nil, false
	}

	var msgType byte
	opts := bootp[240:]
	for i := 0; i < len(opts); {
		code := opts[i]
		if code == 255 {
			break
		}
		if code == 0 {
			i++
			continue
		}
		if i+1 >= len(opts) {
			break
		}
		olen := int(opts[i+1])
		if i+2+olen > len(opts) {
			break
		}
		if code == 53 && olen == 1 {
			msgType = opts[i+2]
		}
		i += 2 + olen
	}

	var replyType byte
	switch msgType {
	case dhcpMsgDiscover:
		replyType = dhcpMsgOffer
	case dhcpMsgRequest:
		replyType = dhcpMsgAck
	default:
		return nil, false
	}

	// Build BOOTP/DHCP reply payload.
	resp := make([]byte, 300)
	resp[0] = dhcpOpReply
	resp[1] = 1 // Ethernet
	resp[2] = 6 // MAC length
	copy(resp[4:8], bootp[4:8])     // xid
	copy(resp[10:12], bootp[10:12]) // flags
	copy(resp[16:20], guestIP[:])   // yiaddr
	copy(resp[20:24], gwIP[:])      // siaddr
	copy(resp[28:44], bootp[28:44]) // chaddr
	copy(resp[236:240], dhcpMagicCookie[:])

	pos := 240
	putOpt := func(code byte, val ...byte) {
		resp[pos] = code
		resp[pos+1] = byte(len(val))
		copy(resp[pos+2:], val)
		pos += 2 + len(val)
	}
	putOpt(53, replyType)                    // Message Type
	putOpt(54, gwIP[0], gwIP[1], gwIP[2], gwIP[3])
	putOpt(51, 0x00, 0x01, 0x51, 0x80)       // Lease time: 86400s
	putOpt(1, 255, 255, 255, 0)              // Subnet mask /24
	putOpt(3, gwIP[0], gwIP[1], gwIP[2], gwIP[3])
	putOpt(6, dnsIP[0], dnsIP[1], dnsIP[2], dnsIP[3])
	putOpt(26, byte(mtu>>8), byte(mtu))      // Interface MTU
	resp[pos] = 255                          // End
	pos++
	resp = resp[:pos]

	// Determine destination MAC & IP (broadcast if flags bit 15 set or ciaddr == 0).
	dstMAC := [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	dstIP := [4]byte{255, 255, 255, 255}
	flags := binary.BigEndian.Uint16(bootp[10:12])
	if flags&0x8000 == 0 && len(frame) >= 12 {
		copy(dstMAC[:], frame[6:12])
		dstIP = guestIP
	}

	return buildIPv4UDPFrame(dstMAC, gwMAC, gwIP, dstIP, dhcpServerPort, dhcpClientPort, resp), true
}

func buildIPv4UDPFrame(dstMAC, srcMAC [6]byte, srcIP, dstIP [4]byte, srcPort, dstPort uint16, payload []byte) []byte {
	udpLen := 8 + len(payload)
	ipLen := 20 + udpLen
	frame := make([]byte, ethHdrLen+ipLen)

	// Ethernet header
	copy(frame[0:6], dstMAC[:])
	copy(frame[6:12], srcMAC[:])
	binary.BigEndian.PutUint16(frame[12:14], ethTypeIPv4)

	// IPv4 header
	ip := frame[ethHdrLen : ethHdrLen+20]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipLen))
	ip[6] = 0x40 // DF
	ip[8] = 64   // TTL
	ip[9] = ipProtoUDP
	copy(ip[12:16], srcIP[:])
	copy(ip[16:20], dstIP[:])
	binary.BigEndian.PutUint16(ip[10:12], inetChecksum(ip))

	// UDP header + payload
	udp := frame[ethHdrLen+20:]
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(udpLen))
	copy(udp[8:], payload)
	binary.BigEndian.PutUint16(udp[6:8], udpChecksum(srcIP, dstIP, udp))

	return frame
}

func inetChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func udpChecksum(srcIP, dstIP [4]byte, udp []byte) uint16 {
	var sum uint32
	sum += uint32(binary.BigEndian.Uint16(srcIP[0:2]))
	sum += uint32(binary.BigEndian.Uint16(srcIP[2:4]))
	sum += uint32(binary.BigEndian.Uint16(dstIP[0:2]))
	sum += uint32(binary.BigEndian.Uint16(dstIP[2:4]))
	sum += uint32(ipProtoUDP)
	sum += uint32(len(udp))
	for i := 0; i+1 < len(udp); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(udp[i : i+2]))
	}
	if len(udp)%2 == 1 {
		sum += uint32(udp[len(udp)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	cs := ^uint16(sum)
	if cs == 0 {
		return 0xffff
	}
	return cs
}

func parseIPv4OrDefault(s string, def [4]byte) [4]byte {
	if s == "" {
		return def
	}
	ip := net.ParseIP(s).To4()
	if ip == nil {
		return def
	}
	var out [4]byte
	copy(out[:], ip)
	return out
}
