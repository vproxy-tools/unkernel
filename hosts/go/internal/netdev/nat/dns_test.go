// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package nat

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestHandleDNSQueryHostAliasAndAAAA(t *testing.T) {
	gw := [4]byte{10, 0, 2, 2}
	gw6 := defaultGatewayIPv6

	// IPv4 host.unkernel.internal with loopback allowed.
	q := new(dns.Msg)
	q.SetQuestion("host.unkernel.internal.", dns.TypeA)
	raw, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	replyRaw, ok := handleDNSQuery(context.Background(), raw, gw, gw6, false, true, nil)
	if !ok {
		t.Fatal("expected host.unkernel.internal A reply")
	}
	var resp dns.Msg
	if err := resp.Unpack(replyRaw); err != nil {
		t.Fatal(err)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("got %d answers, want 1", len(resp.Answer))
	}
	a, ok := resp.Answer[0].(*dns.A)
	if !ok || !a.A.Equal(net.IPv4(10, 0, 2, 2)) {
		t.Fatalf("got answer %v, want 10.0.2.2", resp.Answer[0])
	}

	// IPv6 host.unkernel.internal AAAA when IPv6 disabled -> empty NOERROR.
	q6 := new(dns.Msg)
	q6.SetQuestion("host.unkernel.internal.", dns.TypeAAAA)
	raw6, err := q6.Pack()
	if err != nil {
		t.Fatal(err)
	}
	reply6Off, ok := handleDNSQuery(context.Background(), raw6, gw, gw6, false, true, nil)
	if !ok {
		t.Fatal("expected AAAA reply when ipv6=false")
	}
	var resp6Off dns.Msg
	if err := resp6Off.Unpack(reply6Off); err != nil {
		t.Fatal(err)
	}
	if resp6Off.Rcode != dns.RcodeSuccess || len(resp6Off.Answer) != 0 {
		t.Fatalf("ipv6=false got rcode=%d answers=%d, want NOERROR/0", resp6Off.Rcode, len(resp6Off.Answer))
	}

	// IPv6 host.unkernel.internal AAAA when IPv6 enabled + loopback allowed -> fd00:10:0:2::2.
	reply6On, ok := handleDNSQuery(context.Background(), raw6, gw, gw6, true, true, nil)
	if !ok {
		t.Fatal("expected AAAA reply when ipv6=true")
	}
	var resp6On dns.Msg
	if err := resp6On.Unpack(reply6On); err != nil {
		t.Fatal(err)
	}
	if len(resp6On.Answer) != 1 {
		t.Fatalf("ipv6=true got %d answers, want 1", len(resp6On.Answer))
	}
	aaaa, ok := resp6On.Answer[0].(*dns.AAAA)
	if !ok || !aaaa.AAAA.Equal(net.ParseIP("fd00:10:0:2::2")) {
		t.Fatalf("got AAAA %v, want fd00:10:0:2::2", resp6On.Answer[0])
	}

	// IPv6 host.unkernel.internal AAAA when loopback denied -> empty NOERROR.
	reply6Deny, ok := handleDNSQuery(context.Background(), raw6, gw, gw6, true, false, nil)
	if !ok {
		t.Fatal("expected AAAA reply when loopback denied")
	}
	var resp6Deny dns.Msg
	if err := resp6Deny.Unpack(reply6Deny); err != nil {
		t.Fatal(err)
	}
	if resp6Deny.Rcode != dns.RcodeSuccess || len(resp6Deny.Answer) != 0 {
		t.Fatalf("loopback denied got rcode=%d answers=%d, want NOERROR/0", resp6Deny.Rcode, len(resp6Deny.Answer))
	}
}

func TestRouterSolicitationAndAdvertisement(t *testing.T) {
	guestMAC := [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}
	guestLL := macToLinkLocalIPv6(guestMAC)
	gwLL := macToLinkLocalIPv6(gatewayMAC)

	// Build minimal ICMPv6 Router Solicitation frame.
	rs := make([]byte, ethHdrLen+ipv6HdrLen+8)
	copy(rs[0:6], []byte{0x33, 0x33, 0x00, 0x00, 0x00, 0x02})
	copy(rs[6:12], guestMAC[:])
	binary.BigEndian.PutUint16(rs[12:14], ethTypeIPv6)
	ip6 := rs[ethHdrLen:]
	ip6[0] = 0x60
	binary.BigEndian.PutUint16(ip6[4:6], 8)
	ip6[6] = ipProtoICMPv6
	ip6[7] = 255
	copy(ip6[8:24], guestLL[:])
	copy(ip6[24:40], []byte{0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2})
	ip6[ipv6HdrLen] = icmpv6RouterSolicit

	raFrame, ok := tryHandleRouterSolicitation(rs, gatewayMAC, gwLL, defaultPrefixIPv6, defaultDNSIPv6, 1500)
	if !ok {
		t.Fatal("tryHandleRouterSolicitation returned false")
	}
	if binary.BigEndian.Uint16(raFrame[12:14]) != ethTypeIPv6 {
		t.Fatalf("bad ethertype: %x", binary.BigEndian.Uint16(raFrame[12:14]))
	}
	raIP6 := raFrame[ethHdrLen:]
	if raIP6[6] != ipProtoICMPv6 || raIP6[7] != 255 {
		t.Fatalf("bad nextHdr=%d hopLimit=%d", raIP6[6], raIP6[7])
	}
	var srcIP, dstIP [16]byte
	copy(srcIP[:], raIP6[8:24])
	copy(dstIP[:], raIP6[24:40])
	if srcIP != gwLL || dstIP != guestLL {
		t.Fatalf("unexpected RA addresses src=%v dst=%v", net.IP(srcIP[:]), net.IP(dstIP[:]))
	}
	raPayload := raIP6[ipv6HdrLen:]
	if raPayload[0] != icmpv6RouterAdvert {
		t.Fatalf("got icmpv6 type %d, want %d", raPayload[0], icmpv6RouterAdvert)
	}
	// RFC 1071 checksum verification: checksum over message including checksum field == 0.
	if csum := icmpv6Checksum(srcIP, dstIP, raPayload); csum != 0 {
		t.Fatalf("invalid ICMPv6 checksum residual: 0x%04x", csum)
	}
}

func TestNeighborSolicitationRouterFlagAndDAD(t *testing.T) {
	gwLL := macToLinkLocalIPv6(gatewayMAC)
	guestMAC := [6]byte{0x52, 0x54, 0x00, 0x11, 0x22, 0x33}
	guestLL := macToLinkLocalIPv6(guestMAC)

	makeNS := func(srcIP, target [16]byte) []byte {
		f := make([]byte, ethHdrLen+ipv6HdrLen+24)
		copy(f[0:6], gatewayMAC[:])
		copy(f[6:12], guestMAC[:])
		binary.BigEndian.PutUint16(f[12:14], ethTypeIPv6)
		ip6 := f[ethHdrLen:]
		ip6[0] = 0x60
		binary.BigEndian.PutUint16(ip6[4:6], 24)
		ip6[6] = ipProtoICMPv6
		ip6[7] = 255
		copy(ip6[8:24], srcIP[:])
		copy(ip6[24:40], target[:])
		icmp := ip6[ipv6HdrLen:]
		icmp[0] = icmpv6NeighborSolicit
		copy(icmp[8:24], target[:])
		return f
	}

	// 1. Unicast NUD probe for router link-local address must return NA with R=1, S=1, O=1 (0xe0).
	reply, handled := tryHandleNeighborSolicitation(makeNS(guestLL, gwLL), gatewayMAC, gwLL, defaultGatewayIPv6, defaultDNSIPv6)
	if !handled || reply == nil {
		t.Fatal("expected handled NA reply for gwLL NUD probe")
	}
	if !bytes.Equal(reply[0:6], guestMAC[:]) || !bytes.Equal(reply[6:12], gatewayMAC[:]) {
		t.Fatalf("unexpected NA MACs: dst=%x src=%x", reply[0:6], reply[6:12])
	}
	ip6 := reply[ethHdrLen : ethHdrLen+ipv6HdrLen]
	if ip6[7] != 255 {
		t.Fatalf("NA hop limit = %d, want 255", ip6[7])
	}
	na := reply[ethHdrLen+ipv6HdrLen:]
	if na[0] != icmpv6NeighborAdvert || na[4] != 0xe0 {
		t.Fatalf("NA type=%d flags=%#02x, want type=136 flags=0xe0 (R|S|O)", na[0], na[4])
	}
	if !bytes.Equal(na[8:24], gwLL[:]) {
		t.Fatalf("NA target = %x, want %x", na[8:24], gwLL)
	}
	if na[24] != ndpOptTgtLinkLayer || na[25] != 1 || !bytes.Equal(na[26:32], gatewayMAC[:]) {
		t.Fatalf("invalid TLLAO: %x", na[24:32])
	}
	var src16, dst16 [16]byte
	copy(src16[:], ip6[8:24])
	copy(dst16[:], ip6[24:40])
	if csum := icmpv6Checksum(src16, dst16, na); csum != 0 {
		t.Fatalf("invalid NA ICMPv6 checksum residual: 0x%04x", csum)
	}

	// 2. Unicast NS for gwIP6 also gets R=1, S=1, O=1 (0xe0).
	reply, handled = tryHandleNeighborSolicitation(makeNS(guestLL, defaultGatewayIPv6), gatewayMAC, gwLL, defaultGatewayIPv6, defaultDNSIPv6)
	if !handled || reply == nil || reply[ethHdrLen+ipv6HdrLen+4] != 0xe0 {
		t.Fatalf("gwIP6 NS reply invalid: handled=%v reply=%v", handled, reply)
	}

	// 3. Unicast NS for dnsIP6 gets R=0, S=1, O=1 (0x60).
	reply, handled = tryHandleNeighborSolicitation(makeNS(guestLL, defaultDNSIPv6), gatewayMAC, gwLL, defaultGatewayIPv6, defaultDNSIPv6)
	if !handled || reply == nil || reply[ethHdrLen+ipv6HdrLen+4] != 0x60 {
		t.Fatalf("dnsIP6 NS reply invalid: handled=%v flags=%#02x", handled, reply[ethHdrLen+ipv6HdrLen+4])
	}

	// 4. Guest DAD probe (src == ::) for its own address is silently dropped.
	var zero [16]byte
	reply, handled = tryHandleNeighborSolicitation(makeNS(zero, guestLL), gatewayMAC, gwLL, defaultGatewayIPv6, defaultDNSIPv6)
	if !handled || reply != nil {
		t.Fatalf("guest DAD probe = (reply=%v, handled=%v), want (nil, true)", reply != nil, handled)
	}

	// 5. Guest DAD probe colliding with gwIP6 gets multicast NA with R=1, S=0, O=1 (0xa0).
	reply, handled = tryHandleNeighborSolicitation(makeNS(zero, defaultGatewayIPv6), gatewayMAC, gwLL, defaultGatewayIPv6, defaultDNSIPv6)
	if !handled || reply == nil || !bytes.Equal(reply[0:6], allNodesMAC[:]) || reply[ethHdrLen+ipv6HdrLen+4] != 0xa0 {
		t.Fatalf("gwIP6 DAD collision reply invalid")
	}
}

func TestResolveTarget6Policy(t *testing.T) {
	must16 := func(s string) [16]byte {
		var b [16]byte
		copy(b[:], net.ParseIP(s).To16())
		return b
	}

	denyDev := &Device{ipv6: true, gwIP6: defaultGatewayIPv6, allowHostLoopback: false}
	allowDev := &Device{ipv6: true, gwIP6: defaultGatewayIPv6, allowHostLoopback: true}

	// Loopback & gateway alias denied by default.
	for _, addr := range []string{"::1", "::", "fd00:10:0:2::2", "::ffff:127.0.0.1", "fe80::1", "ff02::1"} {
		if _, _, ok := denyDev.resolveTarget6(must16(addr)); ok {
			t.Fatalf("denyDev unexpectedly allowed %s", addr)
		}
	}
	// Loopback & gateway alias allowed when allowHostLoopback=true -> ::1 (or 127.0.0.1 for mapped).
	for _, addr := range []string{"::1", "::", "fd00:10:0:2::2"} {
		ip, suf, ok := allowDev.resolveTarget6(must16(addr))
		if !ok || suf != "6" || !ip.Equal(net.IPv6loopback) {
			t.Fatalf("allowDev(%s) = (%v, %q, %v), want (::1, 6, true)", addr, ip, suf, ok)
		}
	}
	// Link-local and multicast stay denied even with allowHostLoopback=true.
	for _, addr := range []string{"fe80::1", "ff02::1"} {
		if _, _, ok := allowDev.resolveTarget6(must16(addr)); ok {
			t.Fatalf("allowDev unexpectedly allowed %s", addr)
		}
	}
	// Concrete global & non-gateway ULA IPv6 allowed regardless of allowHostLoopback.
	for _, addr := range []string{"2409:8a20:4ac1:4ad4::1", "fd12:3456:789a::1"} {
		ip, suf, ok := denyDev.resolveTarget6(must16(addr))
		if !ok || suf != "6" || !ip.Equal(net.ParseIP(addr)) {
			t.Fatalf("denyDev(%s) = (%v, %q, %v), want (%s, 6, true)", addr, ip, suf, ok, addr)
		}
	}
}

func TestUnixDNSResolverNoRetry(t *testing.T) {
	if runtime.GOOS == "windows" || runtime.GOOS == "ios" {
		t.Skip("unix single-attempt dialer only")
	}
	r := newDNSResolver()
	origDial := r.Dial
	var attempts atomic.Int32
	r.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := origDial(ctx, network, address)
		if err == nil {
			attempts.Add(1)
			_ = conn.Close()
			pc, lerr := net.ListenPacket("udp4", "127.0.0.1:0")
			if lerr != nil {
				return nil, lerr
			}
			dconn, derr := net.Dial("udp4", pc.LocalAddr().String())
			if derr != nil {
				_ = pc.Close()
				return nil, derr
			}
			t.Cleanup(func() { _ = pc.Close() })
			return dconn, nil
		}
		return nil, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_, _ = r.LookupIP(ctx, "ip4", "no-retry-check.invalid.")
	if got := attempts.Load(); got > 1 {
		t.Fatalf("resolver made %d upstream attempts, want <= 1", got)
	}
}
