#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Closed-loop guest socket benchmark. Run one VM per sample."""
import http.server
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import threading
import time

out = Path(sys.argv[1])
env = os.environ
ticks = os.sysconf("SC_CLK_TCK")
results = []
duration = int(env.get("UK_DP_SECONDS", "30"))
rounds = int(env.get("UK_DP_ROUNDS", "3"))
if env["UK_DP_CPUS"] != "4" or env["UK_DP_WORKERS"] != "2-3" or duration < 1 or rounds < 1:
    raise SystemExit("perf needs --cpus 4 --workers 2-3 and positive seconds and rounds")


class Control(http.server.BaseHTTPRequestHandler):
    requests = 0
    timeout = 5

    def do_GET(self):
        Control.requests += 1
        self.send_response(200)
        self.send_header("Content-Length", "10")
        self.end_headers()
        self.wfile.write(b"control-ok")

    def log_message(self, *args):
        pass


def check(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def counters(text, prefix):
    return [dict((k, int(v)) for k, v in re.findall(r"(\w+)=(-?\d+)", line))
            for line in text.splitlines() if line.startswith(prefix)]


def accounting(pid, queues):
    def sample(path):
        fields = (path / "stat").read_text().rsplit(")", 1)[1].split()
        return int(fields[11]) + int(fields[12]), int(fields[36])

    root = Path(f"/proc/{pid}")
    stats = {"total": sample(root)[0]}
    for path in (root / "task").iterdir():
        try:
            name = (path / "comm").read_text().strip()
            if name not in ("uk-vcpu2", "uk-vcpu3", "uk-ring-peer"):
                continue
            value, cpu = sample(path)
            mask = os.sched_getaffinity(int(path.name))
        except (FileNotFoundError, ProcessLookupError):
            continue
        if name == "uk-ring-peer":
            check(not mask.intersection(range(2, 2 + queues)), mask)
        elif int(name[-1]) < 2 + queues:
            check(mask == {int(name[-1])} and cpu == int(name[-1]), (name, mask, cpu))
        stats[name] = value
    check("uk-ring-peer" in stats and all(f"uk-vcpu{i}" in stats for i in range(2, 2+queues)), stats)
    return stats


def run(mode, queues, size, burst, iteration):
    name = f"{mode}-{queues}-{size}-{burst}-{iteration}"
    marks = out / name
    marks.mkdir()
    log = marks / "vm.log"
    cmdline = "console=hvc0 rdinit=/init bonding.max_bonds=0 ifb.numifbs=0 fb_tunnels=none"
    if mode == "copy":
        cmdline += " kw_dpdk_copy_rx=1"
    if mode != "shared":
        cmdline += " kw_dpdk_copy_tx=1"
    args = [str(out / "unkernel"), "--dll", env["UK_DP_DLL"], "--kernel", env["UK_DP_KERNEL"],
            "--initrd", env["UK_DP_BASE"], "--distro", "none", "--cpus", "4",
            "--user", "root", "--boot-log", "--timeout", f"{duration+40}s",
            "--mount", env["UK_DP_PROBE"] + ":/u:ro", "--mount", str(marks) + ":/m",
            "--dpdk-workers", "2-3" if queues == 2 else "2", "--dpdk-port", "ring:pair0",
            "--allow-host-loopback", "--cmdline", cmdline, "--exec", f"""
set -e
echo 1 >/proc/sys/net/ipv6/conf/all/disable_ipv6
ip link set dpdk0 up
cat /proc/interrupts /proc/stat /proc/softirqs /proc/uk_dpdk_ipi
/u/perf {server.server_port} >/m/control.log 2>&1 & control=$!
/u/perf {queues} {size} {burst} {duration} >/m/data.log 2>&1
wait "$control"
cat /proc/interrupts /proc/stat /proc/softirqs /proc/uk_dpdk_ipi
ip link set dpdk0 down
echo PASS-end
"""]
    before = Control.requests
    with log.open("w") as stream, subprocess.Popen(
            args, stdin=subprocess.DEVNULL, stdout=stream, stderr=subprocess.STDOUT) as proc:
        deadline = time.monotonic() + duration + 50
        try:
            samples = []
            for mark in ("start", "end"):
                while not (marks / mark).exists():
                    check(proc.poll() is None and time.monotonic() < deadline, log)
                    time.sleep(.01)
                samples.append(accounting(proc.pid, queues))
            check(proc.wait(timeout=25) == 0, log)
        finally:
            if proc.poll() is None:
                proc.kill()
    text = log.read_text(errors="replace")
    for path in ("data.log", "control.log"):
        text += "\n" + (marks / path).read_text(errors="replace")
    check("PASS-end" in text and not re.search(r"FAIL|BUG:|WARNING:|Kernel panic|rcu: .*stall", text), log)
    check("DPDK final arena_refs=0 munmap=0" in text and "DPDK EAL cleanup=0" in text, log)
    data, = counters(text, "DATA ")
    http, = counters(text, "CONTROL ")
    ports = [r for r in counters(text, "DPDK port=") if "polls" in r]
    tx = counters(text, "DPDK tx ")
    workers = counters(text, "DPDK worker=")
    check(data["us"] >= duration * 1000000 and http["count"] == Control.requests - before, log)
    check(len(ports) == len(workers) == len(tx) == queues, log)
    for p, t in zip(ports, tx):
        check(not p["peer_drop"] and not p["close"] and not p["rejected"] and
              p["rx"] == p["tx"] == p["peer_rx"] == p["peer_tx"] == data["total"] // queues, p)
        check(p["rx_copy"] == (p["rx"] if mode == "copy" else 0), p)
        check(t["copied"] == (0 if mode == "shared" else p["tx"]) and not t["errors"] and
              t["completed"] == t["shared"] and not t["close"], t)
    check(all(not w["callbacks"] and not w["devices"] for w in workers), workers)
    elapsed = data["us"] / 1e6
    usage = {k: (samples[1][k] - v) / ticks for k, v in samples[0].items()}
    cpu = sum(usage[f"uk-vcpu{i}"] for i in range(2, 2 + queues))
    summary = dict(arch=platform.machine(), mode=mode, queues=queues, frame=size, burst=burst,
                   iteration=iteration, seconds=elapsed, packets=data["count"],
                   pps=round(data["count"] / elapsed), p50_us=data["p50"], p99_us=data["p99"],
                   cpu_ns=round(usage["total"] * 1e9 / data["count"]),
                   worker_ns=round(cpu * 1e9 / data["count"]),
                   peer_pct=round(100 * usage["uk-ring-peer"] / elapsed, 2),
                   control_us=http["p99"], requests=http["count"],
                   polls=sum(p["polls"] for p in ports), wakes=sum(w["wakes"] for w in workers),
                   callbacks=sum(w["callbacks"] for w in workers),
                   drops=sum(p["peer_drop"] for p in ports),
                   skew=max(p["rx"] for p in ports) - min(p["rx"] for p in ports))
    print("PASS", name, json.dumps(summary), flush=True)
    results.append(dict(summary=summary, cpu_seconds=usage, ports=ports, tx=tx, workers=workers,
                        peer=counters((out / "peer.log").read_text(), "PEER ")))
    (out / "perf.json").write_text(json.dumps(results, indent=2))


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Control)
threading.Thread(target=server.serve_forever, daemon=True).start()
cases = [("copy", 2, 64, 32), ("rx", 2, 64, 32), ("shared", 2, 64, 32),
         ("shared", 1, 64, 32), ("shared", 2, 1514, 32), ("shared", 2, 64, 1)]
for iteration in range(rounds):
    # Rotate to avoid putting the same case first in every round.
    for i in range(len(cases)):
        run(*cases[(i + iteration) % len(cases)], iteration)
server.shutdown()
server.server_close()
