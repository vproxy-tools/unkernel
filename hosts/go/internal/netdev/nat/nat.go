// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors

package nat

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/link/ethernet"
	"gvisor.dev/gvisor/pkg/tcpip/network/arp"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"unkernel-host/internal/netdev"
)

const (
	nicID          tcpip.NICID = 1
	defaultMTU     uint32      = 1500
	tcpRecvBufSize int         = 256 * 1024
	udpIdleTimeout             = 30 * time.Second
	dialTimeout                = 10 * time.Second
	maxDNSInFlight             = 64
)

var (
	defaultGatewayIP = [4]byte{10, 0, 2, 2}
	defaultDNSIP     = [4]byte{10, 0, 2, 3}
	defaultGuestIP   = [4]byte{10, 0, 2, 15}
	gatewayMAC       = [6]byte{0x52, 0x54, 0x00, 0x12, 0x34, 0x02}
)

// PortForward maps a host TCP listen address (e.g. "127.0.0.1:8080" or "127.0.0.1:0")
// to a TCP port inside the guest (10.0.2.15:GuestPort).
type PortForward struct {
	HostAddr  string
	GuestPort uint16
}

// Options configures the pure-Go gVisor IPv4 NAT network device.
type Options struct {
	// MAC optionally overrides the guest Ethernet MAC address.
	MAC string
	// MTU sets Ethernet MTU (default 1500).
	MTU uint16
	// GatewayIP overrides the virtual gateway/host alias IP (default "10.0.2.2").
	GatewayIP string
	// DNSIP overrides the virtual DNS server IP (default "10.0.2.3").
	DNSIP string
	// GuestIP overrides the IPv4 address handed out by DHCP (default "10.0.2.15").
	GuestIP string
	// AllowHostLoopback controls whether the guest can reach host loopback
	// (10.0.2.2, 127.0.0.0/8, ::1, and fd00:10:0:2::2 when IPv6 is enabled).
	// Defaults to false (blocked with TCP RST / drop).
	AllowHostLoopback bool
	// IPv6 enables SLAAC IPv6 (fd00:10:0:2::/64), TCPv6/UDPv6 NAT66, ICMPv6
	// gateway echo, and DNS AAAA resolution. Defaults to false.
	IPv6 bool
	// GatewayIPv6 optionally overrides the virtual IPv6 gateway (default "fd00:10:0:2::2").
	GatewayIPv6 string
	// DNSIPv6 optionally overrides the virtual IPv6 DNS server (default "fd00:10:0:2::3").
	DNSIPv6 string
	// PortForwards exposes guest TCP services on host addresses.
	PortForwards []PortForward
	// Log receives optional diagnostic messages.
	Log func(format string, args ...any)
}

// Stats exposes NAT counters for observability and testing.
type Stats struct {
	TxFrames        uint64
	RxFrames        uint64
	DHCPReplies     uint64
	DNSQueries      uint64
	TCPConnections  uint64
	UDPConnections  uint64
	BlockedLoopback uint64
}

type forwardListener struct {
	ln        net.Listener
	guestPort uint16
}

// Device implements netdev.Device using gVisor's userspace TCP/IP stack with
// complete deterministic lifecycle cleanup (stack.Close + stack.Wait + active
// connection & listener teardown -> zero goroutine leaks).
type Device struct {
	mac               [6]byte
	mtu               uint32
	gwIP              [4]byte
	dnsIP             [4]byte
	guestIP           [4]byte
	ipv6              bool
	gwLLIP6           [16]byte
	gwIP6             [16]byte
	dnsIP6            [16]byte
	prefixIP6         [16]byte
	allowHostLoopback bool
	logFn             func(string, ...any)

	stack     *stack.Stack
	channelEP *channel.Endpoint

	ctx       context.Context
	cancel    context.CancelFunc
	startOnce sync.Once
	closeOnce sync.Once

	deliverMu sync.RWMutex
	deliver   func([]byte)

	txCh   chan []byte
	dnsSem chan struct{}

	// Lifecycle tracking: mu guards closed, conns, listeners, and wg.Add so Close()
	// can never race with spawning new goroutines.
	mu        sync.Mutex
	closed    bool
	conns     map[io.Closer]struct{}
	listeners []forwardListener
	wg        sync.WaitGroup

	// Maps virtual 198.18.x.y addresses handed to guest DNS -> host transparent-proxy
	// fake-IPs (127.x.x.x != 127.0.0.1) so guest routes them out eth0 instead of lo.
	proxyMu       sync.RWMutex
	proxyToReal   map[[4]byte][4]byte
	realToProxy   map[[4]byte][4]byte
	nextProxySeq  uint32

	txFrames        atomic.Uint64
	rxFrames        atomic.Uint64
	dhcpReplies     atomic.Uint64
	dnsQueries      atomic.Uint64
	tcpConns        atomic.Uint64
	udpConns        atomic.Uint64
	blockedLoopback atomic.Uint64
}

// New creates a pure-Go gVisor IPv4 NAT network device (ARP, DHCP, DNS, TCP/UDP NAT,
// ICMPv4 gateway ping, Host->Guest port forwarding, and AllowHostLoopback policy).
func New(opts Options) (*Device, error) {
	mac, err := netdev.ParseMAC(opts.MAC)
	if err != nil {
		return nil, err
	}
	mtu := uint32(opts.MTU)
	if mtu < 576 || mtu > 65500 {
		mtu = defaultMTU
	}
	gwIP := parseIPv4OrDefault(opts.GatewayIP, defaultGatewayIP)
	dnsIP := parseIPv4OrDefault(opts.DNSIP, defaultDNSIP)
	guestIP := parseIPv4OrDefault(opts.GuestIP, defaultGuestIP)
	gwLLIP6 := macToLinkLocalIPv6(gatewayMAC)
	gwIP6 := parseIPv6OrDefault(opts.GatewayIPv6, defaultGatewayIPv6)
	dnsIP6 := parseIPv6OrDefault(opts.DNSIPv6, defaultDNSIPv6)
	var prefixIP6 [16]byte
	copy(prefixIP6[:8], gwIP6[:8])

	netProtos := []stack.NetworkProtocolFactory{
		arp.NewProtocol,
		ipv4.NewProtocol,
	}
	transProtos := []stack.TransportProtocolFactory{
		tcp.NewProtocol,
		udp.NewProtocol,
		icmp.NewProtocol4,
	}
	if opts.IPv6 {
		netProtos = append(netProtos, ipv6.NewProtocol)
		transProtos = append(transProtos, icmp.NewProtocol6)
	}
	s := stack.New(stack.Options{
		NetworkProtocols:   netProtos,
		TransportProtocols: transProtos,
	})

	chEP := channel.New(2048, mtu, tcpip.LinkAddress(gatewayMAC[:]))
	ethEP := ethernet.New(chEP)

	// Enable TCP SACK and keep TCP buffer sizes well within the host RX queue capacity
	// so large downloads never suffer tail-drop congestion collapse.
	sack := tcpip.TCPSACKEnabled(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &tcpip.TCPSendBufferSizeRangeOption{
		Min: 4096, Default: 128 * 1024, Max: 512 * 1024,
	})
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &tcpip.TCPReceiveBufferSizeRangeOption{
		Min: 4096, Default: 128 * 1024, Max: 512 * 1024,
	})

	if err := s.CreateNIC(nicID, ethEP); err != nil {
		chEP.Close()
		s.Close()
		s.Wait()
		return nil, fmt.Errorf("nat: CreateNIC: %v", err)
	}

	// Add gateway IP and DNS IP so ARP and ICMPv4 echo work natively.
	for _, ip4 := range [][4]byte{gwIP, dnsIP} {
		pa := tcpip.ProtocolAddress{
			Protocol: ipv4.ProtocolNumber,
			AddressWithPrefix: tcpip.AddressWithPrefix{
				Address:   tcpip.AddrFrom4(ip4),
				PrefixLen: 24,
			},
		}
		if err := s.AddProtocolAddress(nicID, pa, stack.AddressProperties{}); err != nil {
			chEP.Close()
			s.Close()
			s.Wait()
			return nil, fmt.Errorf("nat: AddProtocolAddress(%v): %v", ip4, err)
		}
	}

	if opts.IPv6 {
		for _, ip6 := range [][16]byte{gwLLIP6, gwIP6, dnsIP6} {
			pa := tcpip.ProtocolAddress{
				Protocol: ipv6.ProtocolNumber,
				AddressWithPrefix: tcpip.AddressWithPrefix{
					Address:   tcpip.AddrFrom16(ip6),
					PrefixLen: 64,
				},
			}
			if err := s.AddProtocolAddress(nicID, pa, stack.AddressProperties{}); err != nil {
				chEP.Close()
				s.Close()
				s.Wait()
				return nil, fmt.Errorf("nat: AddProtocolAddress6(%v): %v", net.IP(ip6[:]), err)
			}
		}
	}

	// Enable promiscuous + spoofing so gVisor intercepts all guest outbound IPs.
	if err := s.SetPromiscuousMode(nicID, true); err != nil {
		chEP.Close()
		s.Close()
		s.Wait()
		return nil, fmt.Errorf("nat: SetPromiscuousMode: %v", err)
	}
	if err := s.SetSpoofing(nicID, true); err != nil {
		chEP.Close()
		s.Close()
		s.Wait()
		return nil, fmt.Errorf("nat: SetSpoofing: %v", err)
	}

	routes := []tcpip.Route{
		{
			Destination: header.IPv4EmptySubnet,
			NIC:         nicID,
		},
	}
	if opts.IPv6 {
		routes = append(routes, tcpip.Route{
			Destination: header.IPv6EmptySubnet,
			NIC:         nicID,
		})
	}
	s.SetRouteTable(routes)

	// Bind configured Host -> Guest TCP port forward listeners early so errors surface immediately.
	var listeners []forwardListener
	closeListeners := func() {
		for _, fl := range listeners {
			_ = fl.ln.Close()
		}
	}
	for _, pf := range opts.PortForwards {
		if pf.GuestPort == 0 {
			closeListeners()
			chEP.Close()
			s.Close()
			s.Wait()
			return nil, errors.New("nat: port forward GuestPort must be non-zero")
		}
		addr := pf.HostAddr
		if addr == "" {
			addr = "127.0.0.1:0"
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			closeListeners()
			chEP.Close()
			s.Close()
			s.Wait()
			return nil, fmt.Errorf("nat: listen %s for guest:%d: %w", addr, pf.GuestPort, err)
		}
		listeners = append(listeners, forwardListener{ln: ln, guestPort: pf.GuestPort})
	}

	ctx, cancel := context.WithCancel(context.Background())
	d := &Device{
		mac:               mac,
		mtu:               mtu,
		gwIP:              gwIP,
		dnsIP:             dnsIP,
		guestIP:           guestIP,
		ipv6:              opts.IPv6,
		gwLLIP6:           gwLLIP6,
		gwIP6:             gwIP6,
		dnsIP6:            dnsIP6,
		prefixIP6:         prefixIP6,
		allowHostLoopback: opts.AllowHostLoopback,
		logFn:             opts.Log,
		stack:             s,
		channelEP:         chEP,
		ctx:               ctx,
		cancel:            cancel,
		txCh:              make(chan []byte, 2048),
		dnsSem:            make(chan struct{}, maxDNSInFlight),
		conns:             make(map[io.Closer]struct{}),
		listeners:         listeners,
		proxyToReal:       make(map[[4]byte][4]byte),
		realToProxy:       make(map[[4]byte][4]byte),
	}

	tcpFwd := tcp.NewForwarder(s, tcpRecvBufSize, 1024, d.handleTCPForward)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	udpFwd := udp.NewForwarder(s, d.handleUDPForward)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	return d, nil
}

func (d *Device) MAC() [6]byte { return d.mac }

// InitCaps returns KWNET_INIT_CAPS | MTU (software checksums + standard MTU frames, no TSO/HW_CSUM).
func (d *Device) InitCaps() int64 {
	return netdev.InitCapsFlag | int64(d.mtu)
}

// ForwardedAddrs returns the actual bound host addresses for each configured PortForward.
func (d *Device) ForwardedAddrs() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]string, len(d.listeners))
	for i, fl := range d.listeners {
		out[i] = fl.ln.Addr().String()
	}
	return out
}

// Stats returns a snapshot of NAT traffic and policy counters.
func (d *Device) Stats() Stats {
	return Stats{
		TxFrames:        d.txFrames.Load(),
		RxFrames:        d.rxFrames.Load(),
		DHCPReplies:     d.dhcpReplies.Load(),
		DNSQueries:      d.dnsQueries.Load(),
		TCPConnections:  d.tcpConns.Load(),
		UDPConnections:  d.udpConns.Load(),
		BlockedLoopback: d.blockedLoopback.Load(),
	}
}

// Attach binds the guest delivery callback and starts the TX/RX and port-forward loops.
func (d *Device) Attach(deliver func(frame []byte)) {
	d.deliverMu.Lock()
	d.deliver = deliver
	d.deliverMu.Unlock()

	d.startOnce.Do(func() {
		d.spawn(d.txLoop)
		d.spawn(d.rxLoop)
		d.mu.Lock()
		lns := append([]forwardListener(nil), d.listeners...)
		d.mu.Unlock()
		for _, fl := range lns {
			fl := fl
			d.spawn(func() { d.acceptLoop(fl) })
		}
	})
}

// Send enqueues an outbound guest Ethernet frame without blocking CPU 0.
func (d *Device) Send(frame []byte) {
	if len(frame) < ethHdrLen {
		return
	}
	select {
	case d.txCh <- frame:
	default:
	}
}

// Close deterministically shuts down all listeners, active NAT connections,
// gVisor link endpoint and TCP/IP stack, and waits for every goroutine to exit.
func (d *Device) Close() error {
	d.closeOnce.Do(func() {
		d.mu.Lock()
		d.closed = true
		lns := d.listeners
		d.listeners = nil
		active := make([]io.Closer, 0, len(d.conns))
		for c := range d.conns {
			active = append(active, c)
		}
		d.mu.Unlock()

		d.cancel()
		for _, fl := range lns {
			_ = fl.ln.Close()
		}
		for _, c := range active {
			_ = c.Close()
		}
		d.channelEP.Close()
		d.stack.Close()
		d.stack.Wait()
		d.wg.Wait()
	})
	return nil
}

func (d *Device) spawn(fn func()) bool {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return false
	}
	d.wg.Add(1)
	d.mu.Unlock()
	go func() {
		defer d.wg.Done()
		fn()
	}()
	return true
}

func (d *Device) trackConn(c io.Closer) bool {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		_ = c.Close()
		return false
	}
	d.conns[c] = struct{}{}
	d.mu.Unlock()
	return true
}

func (d *Device) untrackConn(c io.Closer) {
	d.mu.Lock()
	delete(d.conns, c)
	d.mu.Unlock()
}

func (d *Device) deliverToGuest(frame []byte) {
	d.rxFrames.Add(1)
	d.deliverMu.RLock()
	fn := d.deliver
	d.deliverMu.RUnlock()
	if fn != nil {
		fn(frame)
	}
}

func (d *Device) txLoop() {
	var raCh <-chan time.Time
	if d.ipv6 {
		// RFC 4861 periodic unsolicited Router Advertisement (600s = 1/3 of 1800s lifetime)
		// keeps the guest's default IPv6 route refreshed in long-running VMs.
		raTicker := time.NewTicker(600 * time.Second)
		defer raTicker.Stop()
		raCh = raTicker.C
	}
	for {
		select {
		case <-d.ctx.Done():
			return
		case <-raCh:
			ra := buildRouterAdvertisementFrame(allNodesMAC, gatewayMAC, d.gwLLIP6, allNodesIPv6, d.prefixIP6, d.dnsIP6, d.mtu)
			d.deliverToGuest(ra)
		case frame := <-d.txCh:
			d.txFrames.Add(1)
			// Fast-path L2 DHCPv4 server (avoids 0.0.0.0 -> 255.255.255.255 gVisor routing edge cases).
			if reply, ok := tryHandleDHCP(frame, gatewayMAC, d.gwIP, d.dnsIP, d.guestIP, uint16(d.mtu)); ok {
				d.dhcpReplies.Add(1)
				d.deliverToGuest(reply)
				if d.ipv6 {
					// Send an unsolicited Router Advertisement right after DHCP so
					// SLAAC converges immediately even if an early RS was missed.
					ra := buildRouterAdvertisementFrame(allNodesMAC, gatewayMAC, d.gwLLIP6, allNodesIPv6, d.prefixIP6, d.dnsIP6, d.mtu)
					d.deliverToGuest(ra)
				}
				continue
			}
			// Fast-path L2 ICMPv6 NDP (RS -> RA, NS -> NA with R=1 for router, guest DAD drop).
			if d.ipv6 {
				if reply, ok := tryHandleRouterSolicitation(frame, gatewayMAC, d.gwLLIP6, d.prefixIP6, d.dnsIP6, d.mtu); ok {
					d.deliverToGuest(reply)
					continue
				}
				if reply, handled := tryHandleNeighborSolicitation(frame, gatewayMAC, d.gwLLIP6, d.gwIP6, d.dnsIP6); handled {
					if reply != nil {
						d.deliverToGuest(reply)
					}
					continue
				}
			}
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(frame),
			})
			d.channelEP.InjectInbound(0, pkt)
			pkt.DecRef()
		}
	}
}

func (d *Device) rxLoop() {
	for {
		pkt := d.channelEP.ReadContext(d.ctx)
		if pkt == nil {
			return
		}
		v := pkt.ToView()
		frame := append([]byte(nil), v.AsSlice()...)
		v.Release()
		pkt.DecRef()
		if len(frame) >= ethHdrLen {
			d.deliverToGuest(frame)
		}
	}
}

func (d *Device) mapTransparentProxyIP(realIP [4]byte) [4]byte {
	d.proxyMu.Lock()
	defer d.proxyMu.Unlock()
	if virt, ok := d.realToProxy[realIP]; ok {
		return virt
	}
	d.nextProxySeq++
	seq := d.nextProxySeq
	hi := byte((seq >> 8) & 0xff)
	lo := byte(seq & 0xff)
	if lo == 0 || lo == 255 {
		d.nextProxySeq++
		seq = d.nextProxySeq
		hi = byte((seq >> 8) & 0xff)
		lo = byte(seq & 0xff)
	}
	virt := [4]byte{198, 18, hi, lo}
	d.realToProxy[realIP] = virt
	d.proxyToReal[virt] = realIP
	return virt
}

// resolveTarget applies the AllowHostLoopback access policy to a guest-requested IPv4 address.
func (d *Device) resolveTarget(ip4 [4]byte) (targetIP net.IP, allowed bool) {
	if ip4[0] == 198 && ip4[1] == 18 {
		d.proxyMu.RLock()
		realIP, ok := d.proxyToReal[ip4]
		d.proxyMu.RUnlock()
		if ok {
			return net.IPv4(realIP[0], realIP[1], realIP[2], realIP[3]), true
		}
	}
	isHostAlias := ip4 == d.gwIP
	isLoopback := ip4[0] == 127 || (ip4[0] == 0 && ip4[1] == 0 && ip4[2] == 0 && ip4[3] == 0)
	if isHostAlias || isLoopback {
		if !d.allowHostLoopback {
			d.blockedLoopback.Add(1)
			return nil, false
		}
		if isHostAlias || (ip4[0] == 0 && ip4[1] == 0 && ip4[2] == 0 && ip4[3] == 0) {
			return net.IPv4(127, 0, 0, 1), true
		}
		return net.IPv4(ip4[0], ip4[1], ip4[2], ip4[3]), true
	}
	return net.IPv4(ip4[0], ip4[1], ip4[2], ip4[3]), true
}

// resolveTarget6 applies the AllowHostLoopback access policy to a guest-requested IPv6 address.
// Returns the host destination IP, the Go dial network suffix ("4" or "6"), and whether allowed.
func (d *Device) resolveTarget6(ip6 [16]byte) (targetIP net.IP, suffix string, allowed bool) {
	if ip4, mapped := isIPv4MappedIPv6(ip6); mapped {
		ip, ok := d.resolveTarget(ip4)
		if !ok {
			return nil, "", false
		}
		return ip, "4", true
	}
	// Block link-local and multicast outbound dials (unscoped host link-local is unsafe).
	if isLinkLocalIPv6(ip6) || ip6[0] == 0xff {
		return nil, "", false
	}
	isHostAlias := ip6 == d.gwIP6
	isLoopback := isLoopbackIPv6(ip6) || isZeroIPv6(ip6)
	if isHostAlias || isLoopback {
		if !d.allowHostLoopback {
			d.blockedLoopback.Add(1)
			return nil, "", false
		}
		return net.IPv6loopback, "6", true
	}
	out := make(net.IP, 16)
	copy(out, ip6[:])
	return out, "6", true
}

func (d *Device) handleTCPForward(r *tcp.ForwarderRequest) {
	id := r.ID()
	var (
		targetIP net.IP
		suffix   string
		allowed  bool
	)
	switch id.LocalAddress.Len() {
	case 4:
		targetIP, allowed = d.resolveTarget(id.LocalAddress.As4())
		suffix = "4"
	case 16:
		if !d.ipv6 {
			r.Complete(true)
			return
		}
		targetIP, suffix, allowed = d.resolveTarget6(id.LocalAddress.As16())
	default:
		r.Complete(true)
		return
	}
	dstPort := id.LocalPort

	if !allowed {
		r.Complete(true) // immediate TCP RST
		return
	}

	ok := d.spawn(func() {
		d.tcpConns.Add(1)
		targetAddr := net.JoinHostPort(targetIP.String(), strconv.Itoa(int(dstPort)))
		dialer := net.Dialer{Timeout: dialTimeout}
		hostConn, err := dialer.DialContext(d.ctx, "tcp"+suffix, targetAddr)
		if err != nil {
			r.Complete(true)
			return
		}
		if !d.trackConn(hostConn) {
			r.Complete(true)
			return
		}
		defer func() {
			d.untrackConn(hostConn)
			_ = hostConn.Close()
		}()

		var wq waiter.Queue
		ep, tcpErr := r.CreateEndpoint(&wq)
		if tcpErr != nil {
			r.Complete(true)
			return
		}
		r.Complete(false)

		guestConn := gonet.NewTCPConn(&wq, ep)
		if !d.trackConn(guestConn) {
			return
		}
		defer func() {
			d.untrackConn(guestConn)
			_ = guestConn.Close()
		}()

		d.relayBidirectional(guestConn, hostConn)
	})
	if !ok {
		r.Complete(true)
	}
}

func (d *Device) handleUDPForward(r *udp.ForwarderRequest) bool {
	id := r.ID()
	dstPort := id.LocalPort
	var (
		isBuiltInDNS bool
		targetIP     net.IP
		suffix       string
		allowed      bool
	)
	switch id.LocalAddress.Len() {
	case 4:
		dstIP4 := id.LocalAddress.As4()
		isBuiltInDNS = dstPort == 53 && (dstIP4 == d.dnsIP || dstIP4 == d.gwIP)
		if !isBuiltInDNS {
			targetIP, allowed = d.resolveTarget(dstIP4)
			suffix = "4"
		}
	case 16:
		if !d.ipv6 {
			return false
		}
		dstIP6 := id.LocalAddress.As16()
		isBuiltInDNS = dstPort == 53 && (dstIP6 == d.dnsIP6 || dstIP6 == d.gwIP6 || dstIP6 == d.gwLLIP6)
		if !isBuiltInDNS {
			targetIP, suffix, allowed = d.resolveTarget6(dstIP6)
		}
	default:
		return false
	}

	// Built-in DNS proxy on 10.0.2.3:53 / 10.0.2.2:53 (and IPv6 equivalents when enabled).
	if isBuiltInDNS {
		select {
		case d.dnsSem <- struct{}{}:
		default:
			// Drop when saturated; let the guest resolver retry on its own.
			return true
		}
		var wq waiter.Queue
		ep, err := r.CreateEndpoint(&wq)
		if err != nil {
			<-d.dnsSem
			return true
		}
		guestUDP := gonet.NewUDPConn(&wq, ep)
		if !d.spawn(func() {
			defer func() { <-d.dnsSem }()
			if !d.trackConn(guestUDP) {
				return
			}
			defer func() {
				d.untrackConn(guestUDP)
				_ = guestUDP.Close()
			}()
			buf := make([]byte, 4096)
			for {
				// Loop on the same UDP 4-tuple: musl libc pipelines A + AAAA queries
				// over a single client UDP socket.
				_ = guestUDP.SetReadDeadline(time.Now().Add(2 * time.Second))
				n, err := guestUDP.Read(buf)
				if err != nil || n == 0 {
					return
				}
				d.dnsQueries.Add(1)
				if reply, ok := handleDNSQuery(d.ctx, buf[:n], d.gwIP, d.gwIP6, d.ipv6, d.allowHostLoopback, d.mapTransparentProxyIP); ok {
					_, _ = guestUDP.Write(reply)
				}
			}
		}) {
			_ = guestUDP.Close()
			<-d.dnsSem
		}
		return true
	}

	if !allowed {
		return true
	}

	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	if err != nil {
		return true
	}
	guestUDP := gonet.NewUDPConn(&wq, ep)

	if !d.spawn(func() {
		d.udpConns.Add(1)
		if !d.trackConn(guestUDP) {
			return
		}
		defer func() {
			d.untrackConn(guestUDP)
			_ = guestUDP.Close()
		}()

		targetAddr := net.JoinHostPort(targetIP.String(), strconv.Itoa(int(dstPort)))
		dialer := net.Dialer{Timeout: dialTimeout}
		hostUDP, err := dialer.DialContext(d.ctx, "udp"+suffix, targetAddr)
		if err != nil {
			return
		}
		if !d.trackConn(hostUDP) {
			return
		}
		defer func() {
			d.untrackConn(hostUDP)
			_ = hostUDP.Close()
		}()

		var pumpWG sync.WaitGroup
		pumpWG.Add(2)
		go func() {
			defer pumpWG.Done()
			buf := make([]byte, 65536)
			for {
				_ = guestUDP.SetReadDeadline(time.Now().Add(udpIdleTimeout))
				n, err := guestUDP.Read(buf)
				if n > 0 {
					if _, werr := hostUDP.Write(buf[:n]); werr != nil {
						break
					}
				}
				if err != nil {
					break
				}
			}
			_ = hostUDP.Close()
		}()
		go func() {
			defer pumpWG.Done()
			buf := make([]byte, 65536)
			for {
				_ = hostUDP.SetReadDeadline(time.Now().Add(udpIdleTimeout))
				n, err := hostUDP.Read(buf)
				if n > 0 {
					if _, werr := guestUDP.Write(buf[:n]); werr != nil {
						break
					}
				}
				if err != nil {
					break
				}
			}
			_ = guestUDP.Close()
		}()
		pumpWG.Wait()
	}) {
		_ = guestUDP.Close()
	}
	return true
}

func (d *Device) acceptLoop(fl forwardListener) {
	for {
		hostConn, err := fl.ln.Accept()
		if err != nil {
			return
		}
		if !d.spawn(func() {
			if !d.trackConn(hostConn) {
				return
			}
			defer func() {
				d.untrackConn(hostConn)
				_ = hostConn.Close()
			}()

			dialCtx, cancel := context.WithTimeout(d.ctx, dialTimeout)
			guestConn, err := gonet.DialContextTCP(dialCtx, d.stack, tcpip.FullAddress{
				NIC:  nicID,
				Addr: tcpip.AddrFrom4(d.guestIP),
				Port: fl.guestPort,
			}, ipv4.ProtocolNumber)
			cancel()
			if err != nil {
				return
			}
			if !d.trackConn(guestConn) {
				return
			}
			defer func() {
				d.untrackConn(guestConn)
				_ = guestConn.Close()
			}()

			d.relayBidirectional(hostConn, guestConn)
		}) {
			_ = hostConn.Close()
		}
	}
}

func (d *Device) relayBidirectional(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	copyHalf := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}
	go copyHalf(a, b)
	go copyHalf(b, a)
	wg.Wait()
}
