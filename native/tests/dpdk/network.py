#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Run a real guest against the software PMDs, without a host interface."""
import http.server
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
import time

suite, directory, queue_count = sys.argv[1:]
out = Path(directory)
queues = int(queue_count)
env = os.environ
workers = env["UK_DP_WORKERS"]
cpus = int(env["UK_DP_CPUS"])
worker_ids = list(map(int, re.split("[,-]", workers)))
reports = []


def check(value, reason):
    if not value:
        raise RuntimeError(reason)


def sample_cycles(proc):
    root = Path(f"/proc/{proc.pid}")
    records = []
    deadline = time.monotonic() + 145
    for cycle in range(20, 101, 20):
        while not (out / f"cycle-{cycle}").exists():
            check(proc.poll() is None and time.monotonic() < deadline, out / "cycles.log")
            time.sleep(.01)
        status = (root / "status").read_text()
        row = {k: int(v) for k, v in re.findall(r"^(Threads|VmRSS):\s+(\d+)", status, re.M)}
        row.update(cycle=cycle, fds=len(list((root / "fd").iterdir())))
        records.append(row)
        print("resources", row, flush=True)
        (out / f"ack-{cycle}").touch()
    (out / "resources.json").write_text(json.dumps(records, indent=2))
    # Allow runtime thread/cache fluctuations but reject linear leaks.
    for key, allowance in (("Threads", 4), ("fds", 2), ("VmRSS", 16384)):
        check(records[-1][key] <= records[0][key] + allowance, records)


def run(name, ports, management, commands, required=(), extra=(), port_cpus=None, directions=None):
    args = [str(out / "unkernel"), "--dll", env["UK_DP_DLL"], "--kernel", env["UK_DP_KERNEL"],
            "--initrd", env["UK_DP_BASE"], "--distro", "none", "--cpus", str(cpus),
            "--user", "root", "--boot-log", "--timeout", "140s",
            "--mount", env["UK_DP_PROBE"] + ":/u:ro"]
    if directions:
        for i, (rx, tx) in enumerate(directions):
            args += ["--dpdk-port", f"ring:pair{i},rx-workers=" + ",".join(map(str, rx)) +
                     ",tx-workers=" + ",".join(map(str, tx))]
    elif port_cpus:
        for i, ids in enumerate(port_cpus):
            args += ["--dpdk-port", f"ring:pair{i},workers=" + ",".join(map(str, ids))]
    elif ports:
        args += ["--dpdk-workers", workers]
        for p in range(ports):
            args += ["--dpdk-port", "ring:pair%d" % p]
    elif name == "veth":
        args += ["--cmdline", "console=hvc0 rdinit=/init bonding.max_bonds=0 ifb.numifbs=0 "
                 "fb_tunnels=none isolcpus=domain," + workers]
    args.append("--allow-host-loopback" if management else "--no-net")
    script = "set -e\nq=%d\n" % queues + commands + "\necho PASS-end"
    args += [*extra, "--exec", script]
    log = out / (name + ".log")
    print("running", name, log, flush=True)
    with log.open("w") as stream, subprocess.Popen(
            args, stdin=subprocess.DEVNULL, stdout=stream, stderr=subprocess.STDOUT) as p:
        try:
            if name == "cycles":
                sample_cycles(p)
            p.wait(timeout=160)
        finally:
            if p.poll() is None:
                p.kill()
    text = log.read_text(errors="replace")
    if p.returncode or "PASS-end" not in text or re.search("FAIL|BUG:|WARNING:|Kernel panic|rcu: .*stall", text):
        raise RuntimeError(f"{name} exit={p.returncode}\n{text[-1800:]}")
    for token in required:
        check(token in text, f"{name} missing {token}")
    counters = []
    for line in text.splitlines():
        if not line.startswith("DPDK port=") or "polls=" not in line:
            continue
        row = {k: int(v) for k, v in re.findall(r"(\w+)=(-?\d+)", line)}
        check(row["close"] == 0 and (row["polls"] or row["tx_polls"]), line)
        check(row["peer_rx"] == row["peer_tx"] + row["peer_drop"], line)
        if name in ("frames", "loop", "protocols") or name.startswith(("redirect-", "split-")):
            check(not row["rejected"] and not row["peer_drop"], line)
            check(row["tx"] == row["peer_rx"], line)
        counters.append(row)
    expected = sum(map(len, port_cpus)) if port_cpus else queues * ports
    if directions:
        expected = sum(max(len(rx), len(tx)) for rx, tx in directions)
        for row in counters:
            rx, tx = directions[row["port"]]
            q = row["queue"]
            check(bool(row["polls"]) == (q < len(rx)), row)
            check(bool(row["tx_polls"]) == (q < len(tx)), row)
        for i, (rx, tx) in enumerate(directions):
            for direction, ids in (("rx", rx), ("tx", tx)):
                for q, cpu in enumerate(sorted(ids)):
                    check(re.search(rf"^DPDK vcpu={cpu} .* dpdk{i}_{direction}_queue={q}\b", text, re.M),
                          (name, direction, q, cpu))
    check(len(counters) == expected, f"{name} counters {counters}")
    if port_cpus:
        bindings = set()
        for line in text.splitlines():
            if line.startswith("DPDK vcpu="):
                cpu = int(line.split()[1].split("=")[1])
                for p, q in re.findall(r"dpdk(\d+)_queue=(\d+)", line):
                    bindings.add((int(p), int(q), cpu))
        check(bindings == {(p, q, cpu) for p, ids in enumerate(port_cpus)
                           for q, cpu in enumerate(sorted(ids))}, bindings)
    if ports:
        check("DPDK EAL cleanup=0" in text and "DPDK final arena_refs=0 munmap=0" in text, text[-1200:])
        tx = [dict((k, int(v)) for k, v in re.findall(r"(\w+)=(-?\d+)", line))
              for line in text.splitlines() if line.startswith("DPDK tx ")]
        if directions:
            check(len(tx) == sum(len(t) for _, t in directions), tx)
        else:
            check(len(tx) == len(counters), tx)
        by_queue = {(c["port"], c["queue"]): c for c in counters}
        for r in tx:
            c = by_queue[r["port"], r["queue"]]
            check(not r["errors"] and not r["close"] and r["shared"] + r["copied"] == c["tx"], r)
            check(r["shared"] == r["completed"] + r["retired"], r)
            if name in ("copy", "hold-pool"):
                check(r["baseline" if name == "copy" else "unmapped"] == c["tx"], r)
            else:
                check(not r["copied"], r)
        if name == "protocols":
            check(any(r["segments"] > r["shared"] for r in tx), tx)
        check(re.search(r"DPDK map registered=(\d+) removed=\1 remaining=0", text), text[-1200:])
        shared = [dict((k, int(v)) for k, v in re.findall(r"(\w+)=(-?\d+)", line))
                  for line in text.splitlines() if line.startswith("DPDK shared ")]
        if name == "copy":
            check(not shared and all(c["rx_copy"] == c["rx"] for c in counters), counters)
        else:
            nrx = sum(len(r) for r, _ in directions) if directions else len(counters)
            check(len(shared) == nrx and not any(c["rx_copy"] for c in counters), counters)
            for r in shared:
                check(not r["errors"] and not r["close"] and
                      r["delivered"] == r["returned"] + r["retired"], r)
                if name.startswith("hold") and r["port"] == 1:
                    check(r["exhausted"] == 8 and r["returned"] == 1357, r)
    reports.append(dict(test=name, args=args, counters=counters))
    (out / "network.json").write_text(json.dumps(reports, indent=2))
    for line in text.splitlines():
        if "PASS " in line:
            print(line, flush=True)
    return text


def smoke():
    if cpus >= 4:
        port_topologies()
        split_skb()
    run("loop", 1, False, """
test ! -e /sys/class/net/eth0
test ! -e /sys/class/net/dpdk1
echo 1 >/proc/sys/net/ipv6/conf/all/disable_ipv6
ip link set dpdk0 up
/u/guest frames "$q" dpdk0
ip link set dpdk0 down
""", [f"port=dpdk0 q={i} count=1101" for i in range(queues)])
    run("frames", 2, False, """
test ! -e /sys/class/net/eth0
test "$(cat /sys/class/net/dpdk0/ifindex)" != "$(cat /sys/class/net/dpdk1/ifindex)"
echo 1 >/proc/sys/net/ipv6/conf/all/disable_ipv6
for d in dpdk0 dpdk1; do
    test "$(ls /sys/class/net/$d/queues/ | grep -c ^rx-)" = "$q"
    test "$(ls /sys/class/net/$d/queues/ | grep -c ^tx-)" = "$q"
    ip link set "$d" up
    if ip link set "$d" mtu 1501 2>/dev/null; then exit 11; fi
    if ip link set "$d" mtu 67 2>/dev/null; then exit 12; fi
    ip link set "$d" mtu 1280
    test "$(cat /sys/class/net/$d/mtu)" = 1280
    ip link set "$d" mtu 1500
done
/u/guest frames "$q" dpdk1
ip link set dpdk0 down
ip link set dpdk1 down
""", [f"port=dpdk1 q={i} count=1101" for i in range(queues)])
    run("protocols", 2, True, """
unshare -n sleep 110 & pid=$!
while [ "$(readlink /proc/self/ns/net)" = "$(readlink /proc/$pid/ns/net)" ]; do
    kill -0 "$pid"
    sleep 0.01
done
peer() { nsenter -t "$pid" -n "$@"; }
ip link set dpdk1 netns "$pid"
# Bring up both ends before IPv6 starts sending discovery packets.
echo 1 >/proc/sys/net/ipv6/conf/dpdk0/disable_ipv6
peer sysctl -w net.ipv6.conf.dpdk1.disable_ipv6=1
ip addr add 192.0.2.1/24 dev dpdk0
ip link set dpdk0 up
peer ip addr add 192.0.2.2/24 dev dpdk1
peer ip link set dpdk1 up
echo 0 >/proc/sys/net/ipv6/conf/dpdk0/disable_ipv6
peer sysctl -w net.ipv6.conf.dpdk1.disable_ipv6=0
ip -6 addr add fd42::1/64 dev dpdk0
peer ip -6 addr add fd42::2/64 dev dpdk1
sleep 2
ping -c 2 -W 2 192.0.2.2
peer ping6 -c 2 -W 2 fd42::1
ip neigh | grep '192.0.2.2 dev dpdk0 lladdr 02:55:4b:00:00:02'
for family in 4 6; do
    for proto in udp tcp; do
        peer /u/guest serve "$family" "$proto" & server=$!
        sleep 0.2
        /u/guest client "$family" "$proto"
        wait "$server"
    done
done
ping -c 1 -W 2 192.0.2.2
echo 0 >/sys/class/net/dpdk0/carrier
peer ip link set dpdk1 down
ip link set dpdk0 down
kill "$pid"
""", [f"PASS IPv{v} {proto}" for v in (4, 6) for proto in ("UDP", "TCP")])


class Handler(http.server.BaseHTTPRequestHandler):
    count = 0

    def do_GET(self):
        check(self.path == "/control", self.path)
        Handler.count += 1
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"management-ok")

    def log_message(self, *args):
        pass


def coexist():
    httpd = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    get = """
get() {
    test "$(wget -qO- http://10.0.2.2:PORT/control)" = management-ok
}
""".replace("PORT", str(httpd.server_port))
    run("management", 0, True, get + """
test ! -e /sys/class/net/dpdk0
get
""")
    if queues == 2:
        control = run("veth", 0, True, get + """
echo 1 >/proc/sys/net/ipv6/conf/all/disable_ipv6
/u/guest veth %d %d
grep kwnet /proc/interrupts
i=0
while [ "$i" -lt 12 ]; do get; i=$((i+1)); done
grep kwnet /proc/interrupts
ip link set xp0 down
ip link set xp1 down
""" % tuple(worker_ids), ["PASS veth threaded NAPI"])
        check_irqs(control)
    baseline = Handler.count
    result = run("coexist", 2, True, get + """
echo 1 >/proc/sys/net/ipv6/conf/all/disable_ipv6
ip link set dpdk0 up
ip link set dpdk1 up
get
/u/guest frames "$q" dpdk1
/u/guest drop "$q"
get
/u/guest detach "$q"
echo 0 >/sys/class/net/dpdk1/carrier
get
echo 1 >/sys/class/net/dpdk1/carrier
ip link set dpdk1 mtu 1280
get
ip link set dpdk1 mtu 1500
ip link set dpdk1 down
get
ip link set dpdk1 up
get
grep kwnet /proc/interrupts
cat /sys/class/net/dpdk1/statistics/rx_packets
/u/guest load "$q" >/tmp/load-log 2>&1 & sender=$!
i=0
while [ "$i" -lt 100 ]; do
    get
    i=$((i+1))
    if [ "$i" = 50 ]; then
        cat /sys/class/net/dpdk1/statistics/rx_packets
    fi
done
kill -0 "$sender"
cat /sys/class/net/dpdk1/statistics/rx_packets
kill "$sender"
wait "$sender" || :
grep kwnet /proc/interrupts
ip link set dpdk0 down
ip link set dpdk1 down
get
echo "PASS concurrent HTTP=$i"
""", ["PASS concurrent HTTP=100"])
    httpd.shutdown()
    httpd.server_close()
    check(Handler.count - baseline == 107, f"HTTP count={Handler.count - baseline}")
    check_irqs(result)
    samples = [int(line) for line in result.splitlines() if line.isdigit()]
    check(len(samples) == 3 and samples[0] < samples[1] < samples[2], f"RX stalled {samples}")
    print("PASS data RX", samples)


def check_irqs(result):
    irq = [list(map(int, line.split()[1:cpus+1])) for line in result.splitlines()
           if re.match(r"^\s*\d+:.*kwnet", line)]
    check(len(irq) == 2 and irq[1][0] > irq[0][0], f"missing kwnet IRQs {irq}")
    for cpu in worker_ids:
        check(irq[1][cpu] == irq[0][cpu], f"IRQ reached worker {cpu}")
    print("PASS management IRQ", irq)


def buffers():
    start = """
echo 1 >/proc/sys/net/ipv6/conf/all/disable_ipv6
ip link set dpdk0 up
"""
    loop = start + """
/u/guest frames "$q" dpdk0
ip link set dpdk0 down
"""
    high = run("high", 1, False, loop, ["model=full"],
               ["--memory", "4608", "--dpdk-dma", "full"])
    gpas = list(map(int, re.findall(r"DPDK external .*?gpa=(\d+)", high)))
    check(len(gpas) == queues and min(gpas) >= 2**32, gpas)
    print("PASS high RX GPAs", gpas, flush=True)
    run("copy", 1, False, loop, ["count=1101"], ["--cmdline",
        "console=hvc0 rdinit=/init bonding.max_bonds=0 ifb.numifbs=0 fb_tunnels=none "
        "kw_dpdk_copy_rx=1 kw_dpdk_copy_tx=1"])
    for mode in ("pool", "auto"):
        run("hold-" + mode, 2, False, start + """
ip link set dpdk1 up
/u/guest hold "$q"
sleep 0.1
ip link set dpdk0 down
ip link set dpdk1 down
""", ["PASS two taps", "model=" + ("pool" if mode == "pool" else "full")],
            ["--dpdk-dma", mode])


def faults():
    result = run("router", 2, False, """
echo 1 >/proc/sys/net/ipv6/conf/all/disable_ipv6
echo 1 >/proc/sys/net/ipv4/ip_forward
ns() {
    unshare -n sleep 90 & pid=$!
    while [ "$(readlink /proc/self/ns/net)" = "$(readlink /proc/$pid/ns/net)" ]; do
        kill -0 "$pid"
        sleep 0.01
    done
    nsenter -t "$pid" -n sysctl -w net.ipv6.conf.all.disable_ipv6=1
}
ns
left=$pid
ns
right=$pid
client() { nsenter -t "$left" -n "$@"; }
peer() { nsenter -t "$right" -n "$@"; }
/u/guest pair 1
ip link set xp1 netns "$left"
ip link set dpdk1 netns "$right"
ip addr add 192.0.2.1/24 dev dpdk0
ip addr add 198.51.100.1/24 dev xp0
ip link set dpdk0 up
ip link set xp0 up
client ip addr add 198.51.100.2/24 dev xp1
client ip link set xp1 up
client ip route add default via 198.51.100.1
peer ip addr add 192.0.2.2/24 dev dpdk1
peer ip link set dpdk1 up
peer ip route add default via 192.0.2.1
client ping -c 2 -W 2 192.0.2.2
for mode in frag gso tcp; do
    peer /u/guest serve 4 "$mode" & server=$!
    sleep 0.15
    if [ "$mode" = tcp ]; then
        peer /u/guest blackhole 1
        client /u/guest client 4 tcp & sender=$!
        sleep 0.4
        peer /u/guest blackhole 0
        wait "$sender"
        client cat /proc/net/snmp
    else
        client /u/guest client 4 "$mode"
    fi
    wait "$server"
done
sleep 0.2
peer ip link set dpdk1 down
ip link set dpdk0 down
kill "$left" "$right"
""", ["PASS IPv4 UDP-GSO", "PASS IPv4 UDP-frag", "PASS IPv4 TCP"])
    hdr, values = [line.split() for line in result.splitlines() if line.startswith("Tcp:")]
    check(int(values[hdr.index("RetransSegs")]) > 0, values)
    print("PASS forwarded TCP retransmission, UDP fragmentation and software segmentation")


def redirect_routes():
    # Each vector lists expected TX queue numbers in source worker order.
    def exercise(name, a, b, ab, ba, resize=False):
        commands = ["echo 1 >/proc/sys/net/ipv6/conf/all/disable_ipv6",
                    "ip link set dpdk0 up", "ip link set dpdk1 up"]

        def probe(port, src, count, want):
            check(len(src) == len(want), want)
            expected = " ".join(f"{cpu}:{tx}" for cpu, tx in zip(src, want))
            commands.append(f"/u/xdp 0 routes {port} {count} {expected}")

        probe(0, a, len(b), ab)
        probe(1, b, len(a), ba)
        if resize:
            # Removing CPU 3 from dpdk0 frees dpdk1 queue 1 for CPU 1.
            # Reopening at full width must restore both original maps.
            for n, forward, reverse in [(2, [1, 0], [1, 0]), (1, [0], [0, 0]),
                                        (3, ab, ba)]:
                commands.extend(["ip link set dpdk0 down", f"/u/guest channels {n} dpdk0",
                                 "ip link set dpdk0 up"])
                probe(0, a[:n], len(b), forward)
                probe(1, b, n, reverse)
        commands.extend(["ip link set dpdk1 down", "ip link set dpdk0 down"])
        run("redirect-" + name, 2, False, "\n".join(commands),
            ["PASS redirect dpdk0", "PASS redirect dpdk1"], port_cpus=[a, b])

    if cpus >= 4:
        exercise("overlap", [1, 2], [2, 3], [1, 0], [1, 0])
        exercise("split", [1, 3], [2], [0, 0], [0])
        exercise("resize", [1, 2, 3], [2, 3], [0, 0, 1], [1, 2], True)
    if cpus >= 5:
        exercise("split-pairs", [1, 3], [2, 4], [0, 1], [0, 1])
    if cpus >= 6:
        exercise("split-unequal", [1, 3, 5], [2, 4], [0, 1, 0], [0, 1])
    if cpus >= 7:
        exercise("overlap-unequal", [1, 3, 4, 6], [2, 3, 5], [0, 1, 2, 0], [0, 1, 2])
    if cpus >= 8:
        exercise("shared-pairs", [2, 3, 4, 5], [4, 5, 6, 7],
                 [2, 3, 0, 1], [2, 3, 0, 1])


def split_skb():
    # Request sockets run on CPU 0. Echo replies on dpdk0 have to cross
    # CPUs, whereas dpdk1 can respond on its own RX poller.
    run("split-skb", 2, False, """
echo 1 >/proc/sys/net/ipv6/conf/all/disable_ipv6
ip link set dpdk0 up
ip link set dpdk1 up
/u/guest split 1 2 1 2
unshare -n sleep 80 & pid=$!
while [ "$(readlink /proc/self/ns/net)" = "$(readlink /proc/$pid/ns/net)" ]; do
    kill -0 "$pid"
    sleep 0.01
done
peer() { nsenter -t "$pid" -n "$@"; }
ip link set dpdk1 netns "$pid"
peer sysctl -w net.ipv6.conf.dpdk1.disable_ipv6=1
ip addr add 192.0.2.1/24 dev dpdk0
peer ip addr add 192.0.2.2/24 dev dpdk1
peer ip link set dpdk1 up
ping -c 3 -i 0.1 -W 2 192.0.2.2
peer ping -c 3 -i 0.1 -W 2 192.0.2.1
/u/guest txstats 2 dpdk0 0
peer /u/guest txstats 2 dpdk1 1
peer ip link set dpdk1 down
ip link set dpdk0 down
kill "$pid"
""", ["PASS skb dpdk0", "PASS skb dpdk1"], directions=[([1], [2, 3]), ([2], [2, 3])])


def split_directions():
    # Expected TX queue and path per source CPU, in ascending RX queue order.
    def exercise(name, a, b, ab, ba, aa, bb):
        ar, at = a
        br, bt = b
        commands = [POLLERS, "echo 1 >/proc/sys/net/ipv6/conf/all/disable_ipv6"]
        for i, (rx, tx) in enumerate((a, b)):
            commands.append(f"ip link set dpdk{i} up")
            for direction, ids in (("rx", rx), ("tx", tx)):
                commands.append(f'test "$(ls /sys/class/net/dpdk{i}/queues/ | grep -c ^{direction}-)" = {len(ids)}')
        commands += ["pollers both", f"/u/guest split {len(ar)} {len(at)} {len(br)} {len(bt)}"]
        for i, src, dst, want in ((0, ar, bt, ab), (1, br, at, ba)):
            check(len(src) == len(want), want)
            expected = " ".join(f"{cpu}:{q}:" + ("L" if cpu == dst[q] and j < len(dst) else "R")
                                for j, (cpu, q) in enumerate(zip(src, want)))
            commands.append(f"/u/xdp 0 routes {i} {len(dst)} {expected}")
        # The virtual wire can inject at most one RX queue per peer TX queue.
        for i, tx, want in ((0, at, aa), (1, bt, bb)):
            commands.append(f"/u/xdp 0 bounce {i} {len(tx)} {want}")
        for nr, nt in ((1, 1), (len(ar), len(at))):
            commands += ["ip link set dpdk0 down", f"/u/guest resize {nr} {nt} dpdk0",
                         "ip link set dpdk0 up", f"/u/guest split {nr} {nt} {len(br)} {len(bt)}"]
        commands += ["pollers reopened", "ip link set dpdk0 down", "ip link set dpdk1 down"]
        text = run("split-" + name, 2, False, "\n".join(commands),
                   ["PASS redirect dpdk0", "PASS redirect dpdk1", "PASS XDP_TX dpdk0", "PASS XDP_TX dpdk1"],
                   directions=[a, b])
        for phase in ("both", "reopened"):
            ids = re.findall(rf"^POLLER {phase} /proc/\d+ Cpus_allowed_list:\s+(\S+)", text, re.M)
            check(sorted(map(int, ids)) == sorted(set(ar+at+br+bt)), (phase, ids))
        print("PASS independent RX/TX", name, a, b)

    if cpus >= 4:
        exercise("local", ([1, 2], [3]), ([3], [1, 2]), [0, 1], [0], "0:R 0:R", "0:R")
        exercise("mixed", ([1, 2], [2, 3]), ([1, 3], [2, 3]), [1, 0], [0, 1], "1:R 0:L", "0:R 1:L")
        exercise("remote", ([1], [2, 3]), ([1], [2, 3]), [0], [0], "0:R", "0:R")
        exercise("unequal", ([1, 2, 3], [2]), ([1, 3], [2, 3]), [0, 0, 1], [0, 0], "0:R 0:L", "0:R")
    if cpus >= 5:
        exercise("disjoint", ([1, 3], [2, 4]), ([1, 3], [2, 4]), [0, 1], [0, 1], "0:R 1:R", "0:R 1:R")
    if cpus >= 6:
        exercise("disjoint-wide", ([1, 3, 5], [2, 4]), ([1, 3, 5], [2, 4]), [0, 1, 0], [0, 1, 0],
                 "0:R 1:R", "0:R 1:R")


def xdp():
    split_directions()
    redirect_routes()
    if cpus >= 4:
        # CPU 2 owns dpdk0 queue 1 and dpdk1 queue 0. Check the actual
        # ingress CPU and queue via XDP, including a cross-CPU redirect.
        run("xdp-overlap", 2, False, """
echo 1 >/proc/sys/net/ipv6/conf/all/disable_ipv6
ip link set dpdk0 up
ip link set dpdk1 up
/u/xdp 0 2 2 check
ip link set dpdk0 down
ip link set dpdk1 down
""", ["PASS XDP checks"], port_cpus=[[1, 2], [2, 3]])
    httpd = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    run("separate", 2, True, """
echo 1 >/proc/sys/net/ipv6/conf/all/disable_ipv6
unshare -n sleep 100 & pid=$!
while [ "$(readlink /proc/self/ns/net)" = "$(readlink /proc/$pid/ns/net)" ]; do
    kill -0 "$pid"
    sleep 0.01
done
data() { nsenter -t "$pid" -n "$@"; }
get() { test "$(wget -qO- http://10.0.2.2:PORT/control)" = management-ok; }
data sysctl -w net.ipv6.conf.all.disable_ipv6=1
for d in dpdk0 dpdk1; do
    ip link set "$d" netns "$pid"
    data ip link set "$d" up
done
get
eth() { cat /sys/class/net/eth0/statistics/rx_packets /sys/class/net/eth0/statistics/tx_packets; }
ports() { data cat /proc/net/dev | grep dpdk; }
before=$(ports)
for i in 1 2 3 4 5; do get; done
test "$before" = "$(ports)"
sleep 0.3
before=$(eth)
data /u/guest frames "$q" dpdk1
test "$before" = "$(eth)"
get
data ip link set dpdk0 down
data ip link set dpdk1 down
kill "$pid"
echo PASS isolated management and data traffic
""".replace("PORT", str(httpd.server_port)), ["PASS isolated management"])
    httpd.shutdown()
    httpd.server_close()
    check(Handler.count == 7, Handler.count)
    for jit in (0, 1):
        text = run("xdp-%d" % jit, 2, True, """
echo 1 >/proc/sys/net/ipv6/conf/all/disable_ipv6
echo %d >/proc/sys/net/core/bpf_jit_enable
ip link set dpdk0 up
ip link set dpdk1 up
/u/xdp %d "$q" %d check
/u/guest xstats "$q"
/u/guest load "$q" >/tmp/load 2>&1 & sender=$!
/u/xdp %d "$q" %d swap
kill -0 "$sender"
kill "$sender"
wait "$sender" || :
ip link set dpdk0 down
ip link set dpdk1 down
""" % (jit, jit, worker_ids[0], jit, worker_ids[0]),
                   ["PASS XDP checks", "PASS 40 XDP", "PASS driver XDP queue statistics"],
                   ["--allow-bpf-jit"] if jit else [])
        lengths = [int(n) for n in re.findall(r" jited=(\d+)", text)]
        check(lengths and all(bool(n) == bool(jit) for n in lengths), lengths)
        print("PASS JIT=%d, programs=%d, code lengths=%s" % (jit, len(lengths), sorted(set(lengths))))


POLLERS = """
pollers() {
    for task in /proc/[0-9]*; do
        read -r name <"$task/comm" || continue
        case "$name" in
            napi/dpdk*) echo "POLLER $1 $task $(grep '^Cpus_allowed_list:' "$task/status")" ;;
        esac
    done
}
"""


def port_topologies():
    for name, a, b in (("disjoint", [3], [2]), ("overlap", [1, 2], [2, 3]),
                       ("narrow", [3, 1], [3]), ("wide", [1], [2, 3])):
        text = run(name, 2, False, POLLERS + f"""
echo 1 >/proc/sys/net/ipv6/conf/all/disable_ipv6
ip link set dpdk1 up
pollers first
ip link set dpdk0 up
pollers both
test "$(ls /sys/class/net/dpdk0/queues/ | grep -c ^rx-)" = {len(a)}
test "$(ls /sys/class/net/dpdk1/queues/ | grep -c ^tx-)" = {len(b)}
/u/guest mapped {len(a)} {len(b)}
ip link set dpdk0 down
/u/guest paired {len(a)} {len(b)}
ip link set dpdk0 up
pollers reopened
/u/guest mapped {len(a)} {len(b)}
ip link set dpdk1 down
ip link set dpdk0 down
""", ["PASS sibling queues", "resets=6"], port_cpus=[a, b])
        previous = {}
        for phase, expected in (("first", set(b)), ("both", set(a+b)), ("reopened", set(a+b))):
            entries = re.findall(rf"^POLLER {phase} /proc/(\d+) Cpus_allowed_list:\s+(\S+)", text, re.M)
            check(sorted(int(cpu) for _, cpu in entries) == sorted(expected), (phase, entries))
            current = {cpu: pid for pid, cpu in entries}
            check(previous.items() <= current.items(), (previous, current))
            previous = current
        print("PASS per-port workers", name, a, b, previous)


def lifecycle():
    text = run("paired", 2, False, POLLERS + """
echo 1 >/proc/sys/net/ipv6/conf/all/disable_ipv6
ip link set dpdk1 up
pollers first
ip link set dpdk0 up
pollers both
ip link set dpdk0 down
/u/guest paired "$q"
pollers survivor
ip link set dpdk0 up
ip link set dpdk1 down
pollers reversed
ip link set dpdk1 up
/u/guest frames "$q" dpdk1
ip link set dpdk1 down
ip link set dpdk0 down
""", ["PASS sibling queues", "resets=6"])
    baseline = None
    for phase in ("first", "both", "survivor", "reversed"):
        threads = re.findall(rf"^POLLER {phase} /proc/(\d+) Cpus_allowed_list:\s+(\S+)", text, re.M)
        check(sorted(cpu for _, cpu in threads) == sorted(map(str, worker_ids)), (phase, threads))
        if baseline is None:
            baseline = sorted(threads)
        check(sorted(threads) == baseline, (phase, threads, baseline))
    print("PASS one persistent NAPI thread per worker", baseline)
    for i in range(3):
        marker = out / ("active%d" % i)
        marker.mkdir()
        with (marker / "vm.log").open("w") as stream, subprocess.Popen([
                str(out / "unkernel"), "--dll", env["UK_DP_DLL"], "--kernel", env["UK_DP_KERNEL"],
                "--initrd", env["UK_DP_BASE"], "--cpus", str(cpus), "--user", "root",
                "--distro", "none", "--no-net", "--boot-log", "--dpdk-workers", workers,
                "--dpdk-port", "ring:pair0", "--mount", str(marker) + ":/sync", "--exec",
                "set -e; ip link set dpdk0 up; echo 1 >/sync/ready; sleep 40"],
                stdin=subprocess.DEVNULL, stdout=stream, stderr=subprocess.STDOUT) as proc:
            try:
                limit = time.monotonic() + 25
                while not (marker / "ready").exists():
                    check(proc.poll() is None and time.monotonic() < limit, marker)
                    time.sleep(.02)
                proc.kill()
                check(proc.wait(timeout=5) == -9, proc.returncode)
            finally:
                if proc.poll() is None:
                    proc.kill()
    result = run("cycles", 1, False, """
echo 1 >/proc/sys/net/ipv6/conf/all/disable_ipv6
/u/guest lifecycle "$q"
""", ["PASS 100 port cycles", "resets=100"], ["--mount", str(out) + ":/sync"])
    if queues == 2:
        check("changes=100" in result, result[-1300:])
    print("PASS three forced exits and clean relaunch")


if suite == "lifecycle":
    lifecycle()
elif suite == "xdp":
    xdp()
elif suite == "faults":
    faults()
elif suite == "buffers":
    buffers()
elif suite == "smoke":
    smoke()
elif suite == "coexist":
    coexist()
else:
    raise SystemExit("unknown network suite")
