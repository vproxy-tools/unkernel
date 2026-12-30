# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
# Sourced by guest.sh after provisioning isolated front and back veth pairs.
srv() { nsenter -n -t "$server" "$@"; }
cli() { nsenter -n -t "$client" "$@"; }

coexist() {
    port=$1
    ip addr add 10.33.0.1/32 dev lo
    ip route add 10.0.2.2/32 dev eth0 src 10.33.0.1
    echo 1 >/proc/sys/net/ipv4/conf/back/accept_local
    srv ip link set lo up
    srv ip route add 10.0.0.0/24 via "$back"
    srv ip tunnel add tunnel mode ipip local "$rs" remote "$back"
    srv ip link set tunnel up
    for spec in nat:101 dr:102 tun:103; do
        method=${spec%:*}
        addr=10.0.0.${spec#*:}
        dstport=9000
        if [ "$method" = nat ]; then dstport=9101; else srv ip addr add "$addr/32" dev lo; fi
        ip addr add "$addr/32" dev lo
        $c service udp "$addr" 9000
        $c dest udp "$addr" 9000 "$rs" "$dstport" "$method"
    done
    refresh
    grep kwnet /proc/interrupts
    /u/socket "$client" "$server" fnat "$vip" "$rs" "$a" "$b" &
    f=$!
    /u/socket "$client" "$server" nat 10.0.0.101 "$rs" 10.0.0.2 10.0.0.2 &
    m=$!
    /u/socket "$client" "$server" dr 10.0.0.102 "$rs" 10.0.0.2 10.0.0.2 &
    d=$!
    /u/socket "$client" "$server" tun 10.0.0.103 "$rs" 10.0.0.2 10.0.0.2 &
    t=$!
    sleep .25
    for i in 1 2 3 4; do
        test "$(wget -T 2 -qO- "http://10.0.2.2:$port/control")" = management-ok
    done
    for pid in "$f" "$m" "$d" "$t"; do kill -0 "$pid"; done
    grep kwnet /proc/interrupts
    grep 'src=10.33.0.1 dst=10.0.2.2 .*src=10.0.2.2 dst=10.0.2.15' /proc/net/nf_conntrack
    grep 'dst=10.0.0.101 .*src=10.1.0.2' /proc/net/nf_conntrack
    if grep -E 'dst=10.0.0.100 |dst=10.1.0.3[23] ' /proc/net/nf_conntrack; then exit 1; fi
    for pid in "$f" "$m" "$d" "$t"; do wait "$pid"; done
    /u/policy coexist check
    cat /proc/net/ip_vs
    cat /proc/net/ip_vs_stats_percpu
    grep 'lip=10.1.0.3[23] udp .*active=1 ' "$pool"
    echo PASS coexist
}
routes() {
    $c edit udp "$vip" 9000 "$rs" 9001 route-only
    ip route add "$rs/32" dev back src "$a"
    probe udp "$a" "$a"
    ip route replace "$rs/32" dev back src "$b"
    probe udp "$b" "$b"
    # The first lookup selects back. The selected source then moves the
    # final route to front. Reject the allocation before publishing it.
    ip route add "$rs/32" dev front table 110
    ip rule add from "$b/32" lookup 110
    probe drop "$a" "$b"
    grep 'route_failed=1 rollbacks=1 ' "$pool"
    grep -E "lip=$b udp .*active=1 pending=0" "$pool"
    ip rule del from "$b/32" lookup 110
    ip route add "$rs/32" dev back src "$a" table 120
    ip rule add fwmark 42 lookup 120
    /u/policy mark init
    probe udp "$a" "$a"
    /u/policy mark check
    ip rule del fwmark 42 lookup 120
    probe udp "$b" "$b"
    ip route del "$rs/32"
    probe udp "$back" "$back"
    # A live connection must keep its LIP across a preferred-source change.
    $c edit tcp "$vip" 9000 "$rs" 9001 route-only
    ip route add "$rs/32" dev back src "$a"
    /u/socket "$client" "$server" hold "$vip" "$rs" "$a" "$a" &
    holder=$!
    wait_file /tmp/connected
    ip route replace "$rs/32" dev back src "$b"
    touch /tmp/resume
    wait "$holder"
    probe tcp "$b" "$b"
    ip route del "$rs/32"
    ip link set back down
    ip link set back name rear
    ip link set rear up
    refresh
    probe udp "$back" "$back"
    ip link set rear netns "$client"
    refresh
    grep -E "lip=$a udp .*present=0" "$pool"
    probe drop "$a" "$b"
    cli ip link set rear netns 1
    ip link set rear name back
    ip link set back up
    ip addr add "$back/24" dev back
    $c addr back "$a" 200
    $c addr back "$b" 200
    refresh
    $c edit udp "$vip" 9000 "$rs" 9001 pool-only
    probe udp "$a" "$b"
    echo PASS routes-mark-rollback-migration
}
compat() {
    $c unprivileged
    if [ -e /proc/sys/net/ipv4/vs/conntrack ]; then
        $c service udp "$vip" 5060
        $c sip udp "$vip" 5060
        if $c dest udp "$vip" 5060 "$rs" 5060 pool-only; then exit 1; fi
        $c delete udp "$vip" 5060
        echo PASS sip-PE-rejected
    fi
    $c legacy add
    $c list udp "$vip" 9090 | grep 'method=0 mode=-1'
    $c delete udp "$vip" 9090
    $c service udp "$vip" 9090
    if $c dest udp "$vip" 9090 "$rs" 9001 invalid; then exit 1; fi
    test -z "$($c list udp "$vip" 9090)"
    $c dest udp "$vip" 9090 "$rs" 9001 nat
    $c legacy read
    $c legacy delete
    $c service tcp "$vip" 21
    if $c dest tcp "$vip" 21 "$rs" 21 pool-only; then exit 1; fi
    $c delete tcp "$vip" 21
    $c service tcp "$vip" 9090
    $c persistent tcp "$vip" 9090
    if $c dest tcp "$vip" 9090 "$rs" 9001 pool-only; then exit 1; fi
    $c delete tcp "$vip" 9090
    for config in '3 1024 2048' '256 1024 2048' '200 0 1' '200 4096 2048' \
                  '200 1024 65536' '200 1024 4294969344' '200 1024 2048 extra'; do
        if echo config "$config" >"$pool"; then exit 1; fi
        grep 'proto=200 low=16384 high=32767' "$pool"
    done
    $c udp-timeout 2
    $c edit udp "$vip" 9000 "$rs" 9001 auto
    probe udp "$a" "$b"
    $c drain udp "$vip" 9000 "$rs" 9001 auto
    grep -E 'FullNat +0 ' /proc/net/ip_vs
    i=0
    while grep -E 'udp .* (active|pending)=[1-9]' "$pool"; do
        i=$((i+1))
        test "$i" -lt 24
        sleep 1
    done
    $c remove udp "$vip" 9000 "$rs" 9001
    if [ -e /proc/sys/net/ipv4/vs/conntrack ]; then
        # No explicit NOTRACK rules in this namespace. Restore tracked MASQ.
        echo 1 >/proc/sys/net/ipv4/vs/conntrack
        /u/policy rollback init
        $c dest udp "$vip" 9000 "$rs" 9001 nat
        probe rollback "$back" "$back"
        /u/policy rollback check
        grep 'dst=10.0.0.100 .*src=10.1.0.2 dst=10.1.0.1 ' /proc/net/nf_conntrack
        echo PASS rollback-to-masq-postrouting
        $c remove udp "$vip" 9000 "$rs" 9001
    fi
    $c dest udp "$vip" 9000 "$rs" 9001 pool-only
    probe udp "$a" "$b"
    $c remove udp "$vip" 9000 "$rs" 9001
    test -z "$($c list udp "$vip" 9000)"
    $c delete udp "$vip" 9000
    i=0
    while grep -E 'udp .* (active|pending)=[1-9]' "$pool"; do
        i=$((i+1))
        test "$i" -lt 24
        sleep 1
    done
    $c service udp "$vip" 9000
    $c dest udp "$vip" 9000 "$rs" 9001 pool-only
    probe udp "$a" "$b"
    echo PASS legacy-ABI-rejections-remove-rebuild
}
diagnostics() {
    # Commands below exist only in the Clang-overlay test build.
    echo packets >"$pool"
    echo PASS cloned-nonlinear-skb-16
    $c service tcp "$vip" 9090
    $c dest tcp "$vip" 9090 "$rs" 9001 nat
    echo sync >"$pool"
    grep 'sync_skipped=3' "$pool"
    grep -E '^Conns:[[:space:]]+1$' /proc/net/ip_vs_status
    ! grep -q '^TCP' /proc/net/ip_vs_fnat_conn || exit 1
    echo PASS sync-v0-v1
    echo fault 1 >"$pool"
    probe drop "$a" "$b"
    echo fault 3 >"$pool"
    probe drop "$a" "$b"
    grep 'rollbacks=1 ' "$pool"
    if grep -E 'udp .* (active|pending)=[1-9]' "$pool"; then exit 1; fi
    echo fault 2 >"$pool"
    if echo refresh >"$pool"; then exit 1; fi
    grep 'stale=1 ' "$pool"
    grep 'refresh_failed=1 ' "$pool"
    refresh
    probe udp "$a" "$b"
    probe tcp "$a" "$b"
    probe gso "$a" "$b"
    echo rcu >"$pool"
    grep '^COST ' "$pool"
    echo PASS injected-allocation-rollback-refresh
}

case "$1" in
    modes)
        unshare -n sh /u/guest.sh sameport
        $c udp-timeout 2
        $c addr back "$a" 201
        $c addr back "$b" 201
        refresh
        refresh
        for group in empty single aliases primary; do
            low=$a
            high=$b
            case $group in
                empty) low=$back; high=$back ;;
                single) $c addr back "$a" 200; high=$a ;;
                aliases) $c addr back "$b" 200 ;;
                primary) $c addr back "$back" 200 24; low=$back ;;
            esac
            refresh
            for mode in auto route-only pool-only; do
                $c edit udp "$vip" 9000 "$rs" 9001 "$mode"
                if [ "$mode" = route-only ]; then
                    probe udp "$back" "$back"
                elif [ "$group" = empty ] && [ "$mode" = pool-only ]; then
                    probe drop "$a" "$b"
                else
                    probe udp "$low" "$high"
                fi
                echo "PASS group=$group mode=$mode"
            done
        done
        $c addr back "$back" 201 24
        $c addr back "$a" 201
        $c addr back "$b" 201
        $c edit udp "$vip" 9000 "$rs" 9001 auto
        refresh
        grep 'draining=1' "$pool"
        probe drop "$a" "$b"
        i=0
        while grep -q 'draining=1' "$pool"; do
            sleep 1
            i=$((i+1))
            test "$i" -lt 22
            refresh
        done
        probe udp "$back" "$back"
        echo PASS auto-fallback-after-drain
        ;;
    pool)
        # One partial batch. The LIP port range is deliberately much larger.
        status=/proc/net/ip_vs_status
        test "$(cat /sys/module/ip_vs/parameters/conn_pool_size)" = 65
        wait_pool() {
            attempt=0
            until grep -E "^Conn pool:.*size=65 free=$1 pending=0 gets=$2 puts=$3 .* misses=$4$" "$status"; do
                attempt=$((attempt+1))
                test "$attempt" -lt 100 || { cat "$status"; exit 1; }
                sleep .1
            done
        }
        wait_pool 65 0 0 0
        # A failed FNAT bind must give the unpublished object back immediately.
        $c addr back "$a" 201
        $c addr back "$b" 201
        refresh
        probe drop "$a" "$b"
        grep 'unavailable=1 ' "$pool"
        wait_pool 65 1 1 0
        $c addr back "$a" 200
        $c addr back "$b" 200
        refresh
        $c udp-timeout 2
        for round in 1 2 3; do
            probe objects "$a" "$b"
            got=$((1+round*65))
            wait_pool 0 "$got" "$((got-65))" "$round"
            grep -E '^Conns:[[:space:]]+65$' "$status"
            grep '^exhausted=0 ' "$pool"
            wait_pool 65 "$got" "$got" "$round"
            grep -E '^Conns:[[:space:]]+0$' "$status"
            echo "PASS connection-pool reuse round=$round"
        done
        # Exiting a namespace with active connections must return its objects.
        unshare -n sh /u/guest.sh dispose
        wait_pool 65 198 198 3
        echo PASS connection-pool-netns
        # ONE_PACKET returns the object synchronously for each datagram.
        addr=10.0.0.102
        echo 1 >/proc/sys/net/ipv4/conf/back/accept_local
        srv ip link set lo up
        srv ip route add 10.0.0.0/24 via "$back"
        srv ip addr add "$addr/32" dev lo
        ip addr add "$addr/32" dev lo
        $c service udp "$addr" 9000
        $c onepacket udp "$addr" 9000
        $c dest udp "$addr" 9000 "$rs" 9000 dr
        /u/socket "$client" "$server" dr "$addr" "$rs" 10.0.0.2 10.0.0.2
        wait_pool 65 318 318 3
        echo PASS connection-pool-onepacket
        ;;
    table)
        # This suite deliberately boots with no IPVS command-line overrides.
        params=/sys/module/ip_vs/parameters
        test "$(cat "$params/conn_tab_fixed")" = Y
        test "$(cat "$params/conn_tab_bits")" = 21
        check_table() {
            grep -F '(size=2097152)' /proc/net/ip_vs
            grep -F '21 bits, lfactor -4)' /proc/net/ip_vs_status
        }
        check_table
        $c udp-timeout 2
        probe udp "$a" "$b"
        echo -8 >/proc/sys/net/ipv4/vs/conn_lfactor
        test "$(cat /proc/sys/net/ipv4/vs/conn_lfactor)" = -8
        sleep 4
        grep -E '^Conns:[[:space:]]+0$' /proc/net/ip_vs_status
        check_table
        probe udp "$a" "$b"
        echo PASS fixed-table-survives-lfactor-and-idle
        ;;
    evict)
        # Start well below the normal SYN_RECV timeout and watch IPVS
        # retire a random subset. Only the server-facing link drops SYNs.
        echo config 200 16384 16415 >"$pool"
        $c netem back drop
        probe evict "$a" "$b"
        $c netem back remove
        test "$(grep -c SYN_RECV /proc/net/ip_vs_conn)" -eq 64
        echo 3 >/proc/sys/net/ipv4/vs/drop_entry
        i=0
        until grep -Eq 'tcp .*pending=[1-9]' "$pool"; do
            sleep 1
            i=$((i+1))
            test "$i" -lt 25
        done
        echo 0 >/proc/sys/net/ipv4/vs/drop_entry
        cat "$pool"
        test "$(grep -c SYN_RECV /proc/net/ip_vs_conn)" -lt 64
        sleep 11
        probe tcp "$a" "$b"
        probe udp "$a" "$b"
        echo PASS early-eviction-and-reuse
        ;;
    timers)
        $c netem back reorder
        probe reorder "$a" "$b"
        srv awk '/^TcpExt:/ && !col {for (i=2; i<=NF; i++) if ($i=="TCPOFOQueue") col=i; next}
                 /^TcpExt:/ && col {print "TCPOFOQueue=" $col; ok=$col>0}
                 END {exit !ok}' /proc/net/netstat
        $c netem back remove
        $c netem back drop
        probe half "$a" "$b"
        test "$(grep -c SYN_RECV /proc/net/ip_vs_conn)" -eq 1
        $c netem back remove
        i=0
        while grep -q SYN_RECV /proc/net/ip_vs_conn; do
            i=$((i+1))
            test "$i" -lt 90
            sleep 1
        done
        echo "PASS SYN_RECV expired seconds=$i"
        ;;
    diagnostic) diagnostics ;;
    wire)
        cli ip addr add 10.0.0.77/32 dev eth0
        srv ip addr add 10.1.0.77/32 dev eth0
        probe gso "$a" "$b"
        probe quote-udp "$a" "$b"
        probe quote-tcp "$a" "$b"
        $c udp-timeout 2
        probe expiry "$a" "$b"
        ;;
    coexist) coexist "$2" ;;
    routes) routes ;;
    compat) compat ;;
    *) exit 2 ;;
esac
