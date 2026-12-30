#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
# Run inside a fresh unkernel Guest with the test binaries mounted at /u.
set -eu
c=/u/fnatctl
pool=/proc/net/ip_vs_fnat
vip=10.0.0.100
rs=10.1.0.2
front=10.0.0.1
back=10.1.0.1
a=10.1.0.32
b=10.1.0.33
if [ "${1:-}" = off ]; then
    $c info | grep -x fnat_max_mode=-1
    test ! -e "$pool"
    $c service udp "$vip" 9090
    if $c dest udp "$vip" 9090 "$rs" 9001 pool-only; then exit 1; fi
    test -z "$($c list udp "$vip" 9090)"
    $c dest udp "$vip" 9090 "$rs" 9001 nat
    $c legacy read
    $c legacy delete
    echo PASS-IPVS-FNAT
    exit 0
fi
$c info | grep -x fnat_max_mode=2
if [ "${1:-}" = cleanup ]; then
    n=0
    while [ "$n" -lt 25 ]; do
        n=$((n+1))
        unshare -n sh /u/guest.sh dispose
        sleep .3
        if [ $((n%5)) -eq 0 ]; then
            # Guest-only slab measurements in a freshly booted test VM.
            sleep 2
            echo 2 >/proc/sys/vm/drop_caches
            echo 1 >/sys/kernel/slab/ip_vs_conn/shrink
            echo "CLEANUP round=$n objects=$(cat /sys/kernel/slab/ip_vs_conn/objects) slab_kib=$(awk '/^Slab:/ {print $2}' /proc/meminfo)"
            test "$(cat /sys/kernel/slab/ip_vs_conn/objects)" = 0
        fi
    done
    echo PASS-IPVS-FNAT
    exit 0
fi
if [ "${1:-}" = churn ]; then
    n=0
    while [ "$n" -lt 10 ]; do
        n=$((n+1))
        unshare -n sh /u/guest.sh cycle
        sleep 1
        echo 1 >/sys/kernel/slab/ip_vs_conn/shrink
        echo "CHURN round=$n objects=$(cat /sys/kernel/slab/ip_vs_conn/objects) slab_kib=$(awk '/^Slab:/ {print $2}' /proc/meminfo)"
        test "$(cat /sys/kernel/slab/ip_vs_conn/objects)" = 0
    done
    echo PASS-IPVS-FNAT
    exit 0
fi
if [ "${1:-}" = coexist ]; then
    echo 1 >/proc/sys/net/ipv4/vs/conntrack
    /u/policy coexist init
fi
unshare -n sleep 240 &
client=$!
unshare -n sleep 240 &
server=$!
trap 'kill "$client" "$server" 2>/dev/null || true; wait || true' EXIT
sleep 0.2
for dev in front back; do
    pid=$client
    localip=$front
    peer=10.0.0.2
    if [ "$dev" = back ]; then
        pid=$server
        localip=$back
        peer=$rs
    fi
    $c veth "$dev" eth0 "$pid"
    ip link set "$dev" up
    ip addr add "$localip/24" dev "$dev"
    nsenter -n -t "$pid" ip link set eth0 up
    nsenter -n -t "$pid" ip addr add "$peer/24" dev eth0
done
ip addr add "$vip/32" dev lo
echo 1 >/proc/sys/net/ipv4/ip_forward
$c addr back "$a" 200
$c addr back "$b" 200
$c addr back | grep -F "$a/32 proto 200"
for proto in tcp udp; do
    $c service "$proto" "$vip" 9000
    $c dest "$proto" "$vip" 9000 "$rs" 9001 pool-only
    $c list "$proto" "$vip" 9000 | grep -F "$rs:9001 method=5 mode=1"
done
refresh() {
    echo refresh >"$pool"
    grep 'stale=0 ' "$pool"
}
probe() {
    /u/socket "$client" "$server" "$1" "$vip" "$rs" "$2" "$3"
}
wait_file() {
    i=0
    until test -f "$1"; do
        i=$((i+1))
        test "$i" -lt 50
        sleep 0.1
    done
}
case "${1:-}" in
    sameport)
        $c addr back "$b" 201
        echo config 200 16384 16384 >"$pool"
        refresh
        probe udp "$a" "$a"
        probe tcp "$a" "$a"
        for proto in tcp udp; do
            grep "lip=$a $proto capacity=1 active=1 " "$pool"
        done
        echo PASS protocol-independent-port
        exit 0
        ;;
    dispose) probe udp "$a" "$b"; probe tcp "$a" "$b"; exit 0 ;;
    coexist|routes|compat|wire|diagnostic|timers|modes|evict|table|pool) . /u/extra.sh; echo PASS-IPVS-FNAT; exit 0 ;;
esac
if [ "${1:-}" = lifecycle ]; then
    # Exercise fallback, port conflicts, and an empty strict pool in a fresh netns.
    $c addr back "$a" 201
    $c addr back "$b" 201
    echo config 200 16384 16399 >"$pool"
    probe drop "$a" "$b"
    grep 'unavailable=1 ' "$pool"
    $c edit udp "$vip" 9000 "$rs" 9001 auto
    /u/socket occupy "$back" &
    owner=$!
    wait_file /tmp/occupied
    probe udp "$back" "$back"
    $c edit udp "$vip" 9000 "$rs" 9001 route-only
    i=0
    while [ "$i" -lt 5 ]; do
        probe udp "$back" "$back"
        i=$((i+1))
    done
    grep -E "lip=$back udp .*conflicts=[1-9]" "$pool"
    kill "$owner"
    $c addr back "$a" 200
    # No explicit refresh here. IFA_PROTO replacement has no inetaddr event.
    i=0
    until grep -F "lip=$a tagged=1" "$pool"; do
        i=$((i+1))
        test "$i" -le 10
        sleep 1
    done
    $c edit udp "$vip" 9000 "$rs" 9001 auto
    probe udp "$a" "$a"
    /u/socket "$client" "$server" hold "$vip" "$rs" "$a" "$a" &
    holder=$!
    wait_file /tmp/connected
    grep -F "$vip:9000 $rs:9001 $a:" /proc/net/ip_vs_fnat_conn
    $c addr back "$a" 201
    refresh
    grep 'draining=1' "$pool"
    probe drop "$back" "$back"
    touch /tmp/resume
    wait "$holder"
    ip addr del "$a/32" dev back
    refresh
    grep -E "lip=$a tcp .*active=1 .*present=0" "$pool"
    $c addr back "$a" 200
    refresh
    probe tcp "$a" "$a"
    grep -E "lip=$a tcp .*active=2 .*present=1" "$pool"
    $c service tcp "$a" 9020
    grep -E "lip=$a tcp .*vip=1" "$pool"
    probe drop "$a" "$a"
    $c delete tcp "$a" 9020
    refresh
    second=10.0.0.101
    ip addr add "$second/32" dev lo
    $c service tcp "$second" 9000
    $c dest tcp "$second" 9000 "$rs" 9001 pool-only
    /u/socket "$client" "$server" tcp "$second" "$rs" "$a" "$a"
    grep -E "lip=$a tcp .*active=3 " "$pool"
    test "$(awk '/TCP/ {print $5}' /proc/net/ip_vs_fnat_conn | sort -u | wc -l)" -eq 3
    $c veth extra eth1 "$server"
    ip link set extra up
    ip addr add 10.2.0.1/24 dev extra
    nsenter -n -t "$server" ip link set eth1 up
    nsenter -n -t "$server" ip addr add 10.2.0.2/24 dev eth1
    $c addr extra 10.2.0.32 200
    $c dest tcp "$vip" 9000 10.2.0.2 9001 pool-only
    refresh
    probe multi "$rs" 10.2.0.2
    probe multi "$rs" 10.2.0.2
    grep -F "$vip:9000 10.2.0.2:9001 10.2.0.32:" /proc/net/ip_vs_fnat_conn
    $c service udp "$second" 9000
    $c dest udp "$second" 9000 10.2.0.2 9001 pool-only
    extra_probe() {
        /u/socket "$client" "$server" "$1" "$second" 10.2.0.2 10.2.0.32 10.2.0.32
    }
    extra_probe udp
    ip link set extra down
    refresh
    extra_probe drop
    grep 'route_failed=1 ' "$pool"
    ip link set extra up
    refresh
    extra_probe udp
    ip link del extra
    refresh
    grep -E 'lip=10.2.0.32 udp .*active=2 .*present=0' "$pool"
    $c veth extra eth1 "$server"
    ip link set extra up
    ip addr add 10.2.0.1/24 dev extra
    nsenter -n -t "$server" ip link set eth1 up
    nsenter -n -t "$server" ip addr add 10.2.0.2/24 dev eth1
    $c addr extra 10.2.0.32 200
    refresh
    extra_probe udp
    grep -E 'lip=10.2.0.32 udp .*active=3 .*present=1' "$pool"
    # Same tagged address and service in another netns. Its bitmap starts empty.
    nsenter -n -t "$client" "$c" addr eth0 10.2.0.32 200
    nsenter -n -t "$client" "$c" service udp "$second" 9000
    nsenter -n -t "$client" "$c" dest udp "$second" 9000 10.2.0.2 9001 pool-only
    nsenter -n -t "$client" grep -E 'lip=10.2.0.32 udp .*active=0 .*present=1' "$pool"
    grep -E 'lip=10.2.0.32 udp .*active=3 .*present=1' "$pool"
    echo PASS device-replacement-and-netns
    cat "$pool"
    echo PASS-IPVS-FNAT
    exit 0
fi
if [ "${1:-}" = pressure ] || [ "${1:-}" = cycle ]; then
    echo config 200 16384 16391 >"$pool"
    $c udp-timeout 2
    round=0
    total=10
    if [ "$1" = cycle ]; then total=1; fi
    while [ "$round" -lt "$total" ]; do
        round=$((round + 1))
        probe fill "$a" "$b"
        grep "exhausted=$round " "$pool"
        test "$(grep -c 'udp capacity=8 active=8 ' "$pool")" -eq 2
        if echo config 200 16384 16390 >"$pool"; then exit 1; fi
        i=0
        while grep -E 'udp .* (active|pending)=[1-9]' "$pool" >/dev/null; do
            i=$((i + 1))
            test "$i" -lt 20
            sleep 1
        done
        echo "PASS recovery round=$round"
        grep -E '^Conns:[[:space:]]+0$' /proc/net/ip_vs_status
    done
    cat "$pool"
    if [ "$1" = cycle ]; then
        $c delete udp "$vip" 9000
        $c delete tcp "$vip" 9000
        grep -E '^Services:[[:space:]]+0$' /proc/net/ip_vs_status
        exit 0
    fi
    echo PASS-IPVS-FNAT
    exit 0
fi
refresh
probe tcp "$a" "$b"
echo 1 >/proc/sys/net/ipv4/vs/conn_reuse_mode
probe rst "$a" "$b"
old=$(awk '/10.0.0.2:42000 / {print $5}' /proc/net/ip_vs_fnat_conn)
probe rst "$a" "$b"
new=$(awk '/10.0.0.2:42000 / {print $5}' /proc/net/ip_vs_fnat_conn)
test -n "$old" && test -n "$new" && test "$new" != "$old" || exit 1
echo "PASS reuse $old -> $new"
probe udp "$a" "$b"
probe zero "$a" "$b"
probe frag "$a" "$b"
probe icmp "$a" "$b"
$c addr back "$a" 201
refresh
grep -F "lip=$a tagged=0" "$pool"
probe tcp "$b" "$b"
$c edit tcp "$vip" 9000 "$rs" 9001 route-only
probe tcp "$back" "$back"
if $c edit tcp "$vip" 9000 "$rs" 9001 3; then exit 1; fi
if $c edit tcp "$vip" 9000 "$rs" 9001 nat; then exit 1; fi
if $c dest tcp "$vip" 9000 10.1.0.3 9001 nat; then exit 1; fi
if $c dest tcp "$vip" 9000 "$back" 9001 auto; then exit 1; fi
if $c persistent tcp "$vip" 9000; then exit 1; fi
if $c onepacket udp "$vip" 9000; then exit 1; fi
$c service udp "$vip" 9090
$c onepacket udp "$vip" 9090
if $c dest udp "$vip" 9090 "$rs" 9001 auto; then exit 1; fi
$c delete udp "$vip" 9090
for method in nat dr tun; do
    $c service tcp "$vip" 9090
    $c dest tcp "$vip" 9090 "$rs" 9001 "$method"
    $c list tcp "$vip" 9090 | grep 'mode=-1'
    $c delete tcp "$vip" 9090
done
ip link set back mtu 1200
probe mtu "$b" "$b"
probe udp "$b" "$b"
cat "$pool"
cat /proc/net/ip_vs
cat /proc/net/ip_vs_conn
cat /proc/net/ip_vs_fnat_conn
echo PASS-IPVS-FNAT
