// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package main

import (
	"encoding/binary"
	"testing"
)

func verifyIPv4L4Checksum(t *testing.T, frame []byte) uint16 {
	t.Helper()
	pkt := frame[14:]
	ihl := int(pkt[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(pkt[2:4]))
	proto := pkt[9]
	l4 := pkt[ihl:total]
	var sum uint32
	sum += uint32(binary.BigEndian.Uint16(pkt[12:14]))
	sum += uint32(binary.BigEndian.Uint16(pkt[14:16]))
	sum += uint32(binary.BigEndian.Uint16(pkt[16:18]))
	sum += uint32(binary.BigEndian.Uint16(pkt[18:20]))
	sum += uint32(proto)
	sum += uint32(len(l4))
	sum = addBytesChecksum(sum, l4)
	return foldChecksum(sum)
}

func verifyIPv6L4Checksum(t *testing.T, frame []byte) uint16 {
	t.Helper()
	pkt := frame[14:]
	payloadLen := int(binary.BigEndian.Uint16(pkt[4:6]))
	next := pkt[6]
	l4 := pkt[40 : 40+payloadLen]
	var sum uint32
	for i := 8; i < 40; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(pkt[i : i+2]))
	}
	sum += uint32(len(l4)) >> 16
	sum += uint32(len(l4)) & 0xffff
	sum += uint32(next)
	sum = addBytesChecksum(sum, l4)
	return foldChecksum(sum)
}

func TestFixKwnetChecksumIPv4UDP(t *testing.T) {
	// Ethernet (14) + IPv4 (20) + UDP (8) + payload (5) = 47 bytes
	frame := make([]byte, 47)
	binary.BigEndian.PutUint16(frame[12:14], ethTypeIPv4)
	ip := frame[14:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], 33)
	ip[8] = 64
	ip[9] = ipProtoUDP
	copy(ip[12:16], []byte{10, 10, 0, 10})
	copy(ip[16:20], []byte{10, 10, 0, 1})
	udp := ip[20:]
	binary.BigEndian.PutUint16(udp[0:2], 68)
	binary.BigEndian.PutUint16(udp[2:4], 67)
	binary.BigEndian.PutUint16(udp[4:6], 13)
	// Simulate partial checksum from kwnet
	binary.BigEndian.PutUint16(udp[6:8], 0x1234)
	copy(udp[8:], []byte("hello"))

	fixKwnetChecksum(frame)
	if got := verifyIPv4L4Checksum(t, frame); got != 0 {
		t.Fatalf("IPv4 UDP checksum verification failed: residual=0x%04x", got)
	}
}

func TestFixKwnetChecksumIPv4TCP(t *testing.T) {
	// Ethernet (14) + IPv4 (20) + TCP (20) + payload (4) = 58 bytes
	frame := make([]byte, 58)
	binary.BigEndian.PutUint16(frame[12:14], ethTypeIPv4)
	ip := frame[14:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], 44)
	ip[8] = 64
	ip[9] = ipProtoTCP
	copy(ip[12:16], []byte{10, 10, 0, 10})
	copy(ip[16:20], []byte{10, 10, 0, 1})
	tcp := ip[20:]
	binary.BigEndian.PutUint16(tcp[0:2], 54321)
	binary.BigEndian.PutUint16(tcp[2:4], 80)
	tcp[12] = 0x50
	tcp[13] = 0x02 // SYN
	binary.BigEndian.PutUint16(tcp[16:18], 0xabcd)
	copy(tcp[20:], []byte("test"))

	fixKwnetChecksum(frame)
	if got := verifyIPv4L4Checksum(t, frame); got != 0 {
		t.Fatalf("IPv4 TCP checksum verification failed: residual=0x%04x", got)
	}
}

func TestFixKwnetChecksumIPv6ICMPv6(t *testing.T) {
	// Ethernet (14) + IPv6 (40) + ICMPv6 Neighbor Solicitation (24) = 78 bytes
	frame := make([]byte, 78)
	binary.BigEndian.PutUint16(frame[12:14], ethTypeIPv6)
	ip := frame[14:]
	ip[0] = 0x60
	binary.BigEndian.PutUint16(ip[4:6], 24)
	ip[6] = ipProtoICMPv6
	ip[7] = 255
	copy(ip[8:24], []byte{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2})
	copy(ip[24:40], []byte{0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, 0, 0, 1})
	icmp := ip[40:]
	icmp[0] = 135 // Neighbor Solicitation
	binary.BigEndian.PutUint16(icmp[2:4], 0xdead)
	copy(icmp[8:24], []byte{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})

	fixKwnetChecksum(frame)
	if got := verifyIPv6L4Checksum(t, frame); got != 0 {
		t.Fatalf("IPv6 ICMPv6 checksum verification failed: residual=0x%04x", got)
	}
}

func TestFixKwnetChecksumARPUntouched(t *testing.T) {
	frame := make([]byte, 42)
	binary.BigEndian.PutUint16(frame[12:14], ethTypeARP)
	for i := 14; i < len(frame); i++ {
		frame[i] = byte(i)
	}
	orig := append([]byte(nil), frame...)
	fixKwnetChecksum(frame)
	for i := range frame {
		if frame[i] != orig[i] {
			t.Fatalf("ARP frame modified at byte %d", i)
		}
	}
}

func TestPrepareKwnetFramesTSOSegmentation(t *testing.T) {
	// Ethernet (14) + IPv4 (20) + TCP (20) + 4096 bytes payload = 4150 bytes
	payloadLen := 4096
	frame := make([]byte, 14+20+20+payloadLen)
	binary.BigEndian.PutUint16(frame[12:14], ethTypeIPv4)
	ip := frame[14:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+20+payloadLen))
	binary.BigEndian.PutUint16(ip[4:6], 100)
	ip[8] = 64
	ip[9] = ipProtoTCP
	copy(ip[12:16], []byte{10, 10, 0, 10})
	copy(ip[16:20], []byte{10, 10, 0, 1})
	tcp := ip[20:]
	binary.BigEndian.PutUint16(tcp[0:2], 50000)
	binary.BigEndian.PutUint16(tcp[2:4], 8089)
	binary.BigEndian.PutUint32(tcp[4:8], 1000)
	tcp[12] = 0x50
	tcp[13] = 0x19 // ACK | PSH | FIN
	for i := 0; i < payloadLen; i++ {
		tcp[20+i] = byte(i)
	}

	segs := prepareKwnetFrames(frame, 1500)
	if len(segs) != 3 {
		t.Fatalf("expected 3 segments for 4096B payload at MTU 1500, got %d", len(segs))
	}
	var reassembled []byte
	for i, seg := range segs {
		if len(seg) > 1514 {
			t.Fatalf("segment %d exceeds 1514B: %d", i, len(seg))
		}
		if got := verifyIPv4L4Checksum(t, seg); got != 0 {
			t.Fatalf("segment %d TCP checksum invalid: residual=0x%04x", i, got)
		}
		if got := foldChecksum(addBytesChecksum(0, seg[14:34])); got != 0 {
			t.Fatalf("segment %d IPv4 header checksum invalid: residual=0x%04x", i, got)
		}
		flags := seg[14+20+13]
		if i < len(segs)-1 && (flags&0x09) != 0 {
			t.Fatalf("non-final segment %d should not have FIN/PSH set: 0x%02x", i, flags)
		}
		if i == len(segs)-1 && (flags&0x09) != 0x09 {
			t.Fatalf("final segment should preserve FIN/PSH: 0x%02x", flags)
		}
		reassembled = append(reassembled, seg[14+20+20:]...)
	}
	if len(reassembled) != payloadLen {
		t.Fatalf("reassembled payload length %d != %d", len(reassembled), payloadLen)
	}
	for i := 0; i < payloadLen; i++ {
		if reassembled[i] != byte(i) {
			t.Fatalf("payload mismatch at byte %d", i)
		}
	}
}

func TestDatagramChunkRoundTrip(t *testing.T) {
	r := newDatagramReassembler()
	// Single-datagram frame
	small := make([]byte, 64)
	for i := range small {
		small[i] = byte(i)
	}
	dgs := splitForDatagrams(small, 1180)
	if len(dgs) != 1 || dgs[0][0] != dgramKindSingle {
		t.Fatalf("expected 1 single datagram, got %d", len(dgs))
	}
	got := r.Feed(dgs[0])
	if len(got) != len(small) {
		t.Fatalf("single round-trip length mismatch")
	}

	// Multi-chunk frame delivered out of order
	big := make([]byte, 4162)
	for i := range big {
		big[i] = byte(i * 7)
	}
	chunks := splitForDatagrams(big, 1180)
	if len(chunks) != 4 {
		t.Fatalf("expected 4 chunks for 4162B, got %d", len(chunks))
	}
	order := []int{2, 0, 3, 1}
	var out []byte
	for _, idx := range order {
		out = r.Feed(chunks[idx])
	}
	if len(out) != len(big) {
		t.Fatalf("chunked round-trip length %d != %d", len(out), len(big))
	}
	for i := range big {
		if out[i] != big[i] {
			t.Fatalf("chunked mismatch at byte %d", i)
		}
	}
}
