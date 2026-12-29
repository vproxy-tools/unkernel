#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Compare IPI delivery, actual wakes and thread accounting on a live VM."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

out = Path(sys.argv[1])
workers = set(map(int, sys.argv[2:]))
env = os.environ
cpus = int(env["UK_DP_CPUS"])
reports = {}
clock = os.sysconf("SC_CLK_TCK")
start = """
set -e
echo 1 >/proc/sys/net/ipv6/conf/all/disable_ipv6
ip link set dpdk0 up
"""
stop = """
ip link set dpdk0 down
echo PASS-end
"""


def check(ok, msg):
    if not ok:
        raise RuntimeError(str(msg))


def thread_sample(pid):
    result = {}
    for task in Path(f"/proc/{pid}/task").iterdir():
        try:
            name = (task / "comm").read_text().strip()
            mask = os.sched_getaffinity(int(task.name))
            times = (task / "stat").read_text().rsplit(")", 1)[1].split()
        except (ProcessLookupError, FileNotFoundError):
            continue
        m = re.fullmatch(r"uk-vcpu(\d+)", name)
        if m:
            cpu = int(m[1])
            check(mask == {cpu}, (task, name, mask))
            result[cpu] = (int(times[11]) + int(times[12])) / clock
        else:
            check(not workers.intersection(mask), (task, name, mask))
    check(workers <= result.keys(), result)
    return result


def measure(proc, seconds):
    begin = time.monotonic()
    times = thread_sample(proc.pid)
    time.sleep(seconds)
    after = thread_sample(proc.pid)
    duration = time.monotonic() - begin
    return {i: round((after[i] - t) / duration, 4) for i, t in times.items()}


def rows(text, prefix):
    return [dict((k, int(v)) for k, v in re.findall(r"(\w+)=(\d+)", line))
            for line in text.splitlines() if line.startswith(prefix)]


def run(name, workload, suppress=1, sample=False, force=False):
    sync = out / (name + "-sync")
    sync.mkdir()
    args = [str(out / "unkernel"), "--dll", env["UK_DP_DLL"], "--kernel", env["UK_DP_KERNEL"],
            "--initrd", env["UK_DP_BASE"], "--distro", "none", "--cpus", str(cpus),
            "--user", "root", "--boot-log", "--no-net", "--timeout", "6s" if force else "60s",
            "--mount", env["UK_DP_PROBE"] + ":/u:ro", "--mount", str(sync) + ":/sync",
            "--dpdk-workers", env["UK_DP_WORKERS"], "--dpdk-port", "ring:pair0",
            "--cmdline", "console=hvc0 rdinit=/init bonding.max_bonds=0 ifb.numifbs=0 "
                         f"fb_tunnels=none kw_dpdk_suppress={suppress}"]
    script = start + f"q={len(workers)}\n" + """
echo 1 >/sync/ready
cat /proc/uk_dpdk_ipi
""" + workload + "\ncat /proc/uk_dpdk_ipi\n" + stop
    if sample:
        script += "echo 1 >/sync/idle\nsleep 3\ncat /proc/uk_dpdk_ipi\n"
    args += ["--exec", script]
    log = out / (name + ".log")
    result = {}
    t = time.monotonic()
    with log.open("w") as stream, subprocess.Popen(
            args, stdin=subprocess.DEVNULL, stdout=stream, stderr=subprocess.STDOUT) as proc:
        def wait_for(marker):
            while not (sync / marker).exists():
                check(proc.poll() is None and time.monotonic() - t < 45,
                      (name, marker, log.read_text(errors="replace")[-1100:]))
                time.sleep(.01)
        try:
            wait_for("ready")
            thread_sample(proc.pid)
            if sample:
                result["busy"] = measure(proc, 10)
                wait_for("idle")
                result["idle"] = measure(proc, 2)
            proc.wait(timeout=26 if force else 75)
        finally:
            if proc.poll() is None:
                proc.kill()
    text = log.read_text(errors="replace")
    check(not re.search(r"FAIL|BUG:|WARNING:|Kernel panic|rcu: .*stall", text), text[-1400:])
    if name.startswith("churn"):
        check(text.count("PASS mprotect rounds=") == 2, text[-1200:])
    if force:
        check(proc.returncode != 0 and "PASS-end" not in text and
              re.search(r"deadline|timed out|timeout", text, re.I), text[-1500:])
    else:
        check(proc.returncode == 0 and "PASS-end" in text, text[-1500:])
    traces = rows(text, "DPDK worker=")
    check({r["worker"] for r in traces} == workers, text[-1500:])
    check(all(r["polls"] and not r["devices"] and not r["callbacks"] for r in traces), traces)
    ports = [r for r in rows(text, "DPDK port=") if "polls" in r]
    check(len(ports) == len(workers) and all(r["close"] == 0 for r in ports), text[-1100:])
    result.update(traces=traces, frames=sum(r["rx"] for r in ports),
                  wakes=sum(r["wakes"] for r in traces), seconds=round(time.monotonic() - t, 3))
    if not force:
        marks = rows(text, "cpu=")
        edges = rows(text, "src=")
        check(len(marks) >= 2 * cpus and len(edges) >= 2 * cpus * cpus, text[-1700:])
        check(all(marks[i]["polling"] and marks[i+cpus]["polling"] for i in workers), marks)
        if sample:
            check(all(not marks[2*cpus+i]["polling"] for i in workers), marks)
            check(all(result["busy"][i] >= .95 and result["idle"][i] < .25 for i in workers), result)
            check(all(t < .25 for i, t in result["busy"].items() if i not in workers), result)
        changes = []
        for first, last in zip(edges[:cpus*cpus], edges[cpus*cpus:]):
            delta = {k: last[k] - v for k, v in first.items() if k not in ("src", "dst")}
            changes.append(dict(src=first["src"], dst=first["dst"], **delta))
        result.update(ipi=changes, samples=marks)
        to_workers = [r for r in changes if r["dst"] in workers]
        result.update(sends=sum(r["sends"] for r in to_workers),
                      skipped=sum(r["skipped"] for r in to_workers))
        if suppress and name.startswith("rate"):
            check(all(r["skipped"] == r["sends"] for r in to_workers if r["src"] in workers),
                  changes)
    reports[name] = result
    (out / "polling.json").write_text(json.dumps(reports, indent=2))
    print("PASS", name, {k: v for k, v in result.items() if k not in ("traces", "ipi", "samples")},
          flush=True)
    return result


churn = """
/u/guest memory "$q" & m=$!
/u/guest memory "$q" & n=$!
i=0
while [ "$i" -lt 20 ]; do
    ip link set dpdk0 down
    ip link set dpdk0 up
    i=$((i+1))
done
wait "$m"
wait "$n"
"""
run("empty", "sleep 12", sample=True)
for opt in (0, 1):
    data = run("churn%d" % opt, churn, opt)
    check(data["sends"] > 0 and bool(data["skipped"]) == bool(opt), data)
for rate in (1000, 10000, 0):
    data = run(f"rate{rate}", f'/u/guest paced "$q" {rate}\nsleep 0.2')
    check(data["frames"] > 0, data)
check(reports["rate10000"]["frames"] >= 9 * reports["rate1000"]["frames"], reports.keys())
check(reports["rate10000"]["wakes"] < 5 * max(1, reports["rate1000"]["wakes"]),
      "worker wakes scaled with packet rate")
run("stop", '/u/guest load "$q"', force=True)
for i in range(13):
    run(f"cold{i}", "sleep 0.2")
print("PASS 20 cold boots")
