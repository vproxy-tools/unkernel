# unkernel HTTP/3 WebTransport L2 Bridge Server

Standalone QUIC HTTP/3 WebTransport server implementing a Layer-2 learning
bridge that connects multiple browser unkernel guests (`WebTransportNetDevice`)
and a Linux TAP interface (`kwtap0` by default) in a single L2 broadcast domain
over unreliable QUIC datagrams.

The browser performs **zero** network packet processing: ARP, NDP, DHCP, IPv4,
IPv6, ICMP, TCP, and UDP frames are forwarded verbatim as opaque L2 frames.

## Features

- **HTTP/3 WebTransport unreliable QUIC datagrams** (no retransmission).
- **L2 learning bridge (browser <-> server TAP and browser <-> browser)**:
  - Learns source MACs per port with configurable expiry (`-mac-ttl`, default `10m`).
  - Forwards known unicast frames directly to the target port; floods broadcast,
    multicast, and unknown/expired unicast frames to all other ports.
  - Immediately flushes a port's learned MACs when that session disconnects.
- **Temporary self-signed ECDSA P-256 certificate** (auto-generated, <= 14 days
  validity, SANs auto-populated for `localhost`, `127.0.0.1`, `::1`, and local
  interface IPs) for browser `WebTransport` `serverCertificateHashes`.
- **Linux TAP interface** (`/dev/net/tun`, `IFF_TAP | IFF_NO_PI`, default MTU
  1500, IPv4 `10.10.0.1/24`, IPv6 `fd00:10:10::1/64`). No embedded DHCP server:
  configure static IPs manually in the guest or run your own DHCP server on
  `kwtap0`.
- **Server-side `kwnet` offload emulation**: completes partial L4 checksums
  (`NETIF_F_HW_CSUM` for IPv4 TCP/UDP and IPv6 TCP/UDP/ICMPv6-NDP) and segments
  oversized guest TSO TCP frames (`NETIF_F_TSO`) on ingress so both TAP and
  peer browser ports receive standard valid L2 frames.
- **Opaque datagram chunking**: carries standard 1514-byte Ethernet frames and
  `kwnet` TSO frames across Chrome's ~1215-byte QUIC datagram limit without
  inspecting L2/L3/L4 headers or retransmitting lost datagrams.

## Build

On Linux (or cross-compile from Windows/macOS for Linux/WSL2):

```sh
cd server
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o ../vendor/build/unkernel-net-server .
```

## Run

Requires root / `CAP_NET_ADMIN` on Linux (or WSL2) to create and configure the
TAP interface:

```sh
sudo ./vendor/build/unkernel-net-server
```

Useful flags:

- `-listen :4433` — UDP listen address for HTTP/3 WebTransport
- `-path /net` — WebTransport endpoint path
- `-tap kwtap0` — Linux TAP interface name
- `-ip 10.10.0.1/24` — IPv4 CIDR assigned to the TAP interface (empty to skip)
- `-ip6 fd00:10:10::1/64` — IPv6 CIDR assigned to the TAP interface
- `-mtu 1500` — TAP interface MTU
- `-mac-ttl 10m` — L2 bridge MAC address learning table expiry duration
- `-public-host <ip>` — override advertised host in `wt-server.json` (auto-detects WSL2 IPv4 on WSL)
- `-verbose` — log every forwarded L2 frame summary and MAC learning events

Example manual IP configuration inside each guest browser:

```sh
# Browser 1
ip addr add 10.10.0.11/24 dev eth0 && ip link set eth0 up
ping 10.10.0.1   # server host TAP
ping 10.10.0.12  # browser 2

# Browser 2
ip addr add 10.10.0.12/24 dev eth0 && ip link set eth0 up
ping 10.10.0.1   # server host TAP
ping 10.10.0.11  # browser 1
```
