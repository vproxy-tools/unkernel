#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Check the P7e log set and emit one CSV row per execution mode (EBPF_PLAN.md)."""
import csv
from pathlib import Path
import re
import sys


def read(path):
    text = path.read_text().replace("\r", "")
    for failure in ("FAIL ", "FAIL:", "BUG: ", "WARNING: CPU:", "panic - not syncing"):
        if failure in text:
            raise ValueError(f"{path}: {failure}")
    return text


def require(text, token, count=1):
    if text.count(token) != count:
        raise ValueError(f"{token!r}: expected {count}, found {text.count(token)}")


def check(base, tutorial, cpus, jit, proxy):
    require(base, f"M01 LRU per-CPU={cpus} ")
    for marker, count in (
        ("M02 IPv", 2), ("M03 outer=", 2), ("M04 type=", 2), ("M05 Bloom", 1),
        ("M06 type=", 2), ("M07 XDP", 1), ("M08 stage=", 3), ("D01 Array", 1),
        ("D06 storage type=", 3), ("RB-01 socket", 2), ("RB-02 wrap", 1),
        ("RB-03 poll", 1), ("RB-04 mapping", 1), ("RB-05 native", int(proxy)),
    ):
        require(base, marker, count)
    stats = re.findall(r"M08 stage=(\d+) count=(\d+) time=(\d+)", base)
    if ([(a, b) for a, b, _ in stats] != [("0", "64"), ("1", "128"), ("2", "128")]
            or not 0 < int(stats[0][2]) < int(stats[1][2]) == int(stats[2][2])):
        raise ValueError(f"unexpected counters {stats}")
    for marker, count in (
        ("N01 map=", 2), ("N02 map=", 4), ("N03 IPv4/6", 1), ("N04 hook=", 5),
        ("N05 kwt", 2), ("N06 route references released", 1), ("N07 round=", 3),
        ("N08 netkit mode=", 2), ("N09 xt_bpf", 2), ("N10 round=", 3),
        ("D02 vmlinux bytes=", 1), ("D03/D05 CO-RE", 1), ("D03 required field", 1),
        ("D04 kmsg", 1), ("D06 SOCK_OPS", 1), ("D07 current task", 1),
        ("UR01 aliases", 1), ("JIT gate drain err=-22", 1),
        ("err=-524 log=JIT is required for calling kernel function", 4),
        ("P7e classic drop and truncate=3 OK", 1), ("P7e unaligned arithmetic cases=7", 1),
        ("PASS execution matrix", 1), ("PASS user ring and kfunc", 1),
        ("PASS network extensions", 1), ("PASS D02-D07 clean skeleton reload", 1),
        ("PASS xdp-tutorial advanced03", 1),
    ):
        require(tutorial, marker, count)
    for marker in ("UR02 wrap", "UR03 busy record", "J01 XDP and TC", "J02 UNIX",
                   "J03 task exit", "J01 runtime disable", "P7e timer fired once",
                   "P7e pressure callback=-22", "P7e pressure fallback", "P7e pressure kfunc=-524"):
        require(tutorial, marker, int(jit))
    require(tutorial, "UR03 SMP EBUSY and recovery OK", int(jit and cpus == 2))
    for program in ("mixed", "loop_test", "each", "timer_test"):
        result = "jit=1 OK" if jit else "err=-22"
        require(tutorial, f"P7e {program} {result}")
    lengths = re.findall(r"ebpf type=\d+ id=\d+ xlated=\d+ jited=(\d+)", tutorial)
    maps = re.findall(r"ebpf type=31 id=\d+ xlated=\d+ jited=(\d+)", base)
    if (len(lengths) != (86 if jit else 74) or len(maps) != 1
            or any(bool(int(n)) != jit for n in lengths + maps)):
        raise ValueError(f"unexpected JIT lengths {maps}, {lengths}")
    held = re.findall(r"P7e pressure kfunc=-524 held=([1-9]\d*)", tutorial)
    if len(held) != int(jit):
        raise ValueError(f"unexpected pool results {held}")
    return len(lengths), lengths[0], held[0] if held else "-"


def cases(root):
    for host in ("wsl", "windows", "arm", "mac"):
        log = read(root / f"{host}-tests.log")
        for cpu in ("up", "smp"):
            for jit in (False, True):
                mode = "jit" if jit else "ring"
                end = f"M1 {cpu.upper()} ebpf-{mode} PASS"
                require(log, end)
                base = log.split(end)[0].split("M1 ")[-1]
                name = f"{host}-{cpu}-tutorial{'-jit' if jit else ''}.log"
                tutorial = read(root / name)
                require(tutorial, f"M1 {cpu.upper()} tutorial{'-jit' if jit else ''} PASS")
                yield host, "guest", cpu, jit, base, tutorial
    ios, = root.glob("ebpf-*")
    for cpu in ("up", "smp"):
        base = read(ios / f"{cpu}-ebpf.log")
        tutorial = read(ios / f"{cpu}-tutorial.log")
        require(base, "BPF code pool disabled OK")
        for log in (base, tutorial):
            require(log, "RESULT 0")
        yield "ios", "guest", cpu, False, base, tutorial
    for arch in ("x64", "arm64"):
        log = read(root / f"{arch}-proxy.log")
        tests = read(root / f"{arch}-tutorial.log")
        for kernel in (("vmlinux", "vmlinux-hybrid") if arch == "x64" else ("vmlinux",)):
            for cpu in ("up", "smp"):
                for jit in (False, True):
                    mode = "jit" if jit else "interp"
                    end = f"PASS native BPF {kernel} cpus={1 if cpu == 'up' else 2} {mode}"
                    require(log, end)
                    base = log.split(end)[0].split("PASS native BPF vmlinux")[-1]
                    case = f"TestNativeTutorial/{kernel}{'-smp' if cpu == 'smp' else ''}-{mode}"
                    require(tests, f"--- PASS: {case} ")
                    start = f"=== RUN   {case}\n"
                    require(tests, start)
                    tutorial = tests.split(start)[1].split("=== RUN   ")[0]
                    yield arch, kernel, cpu, jit, base, tutorial


def main(root):
    rows = []
    for host, path, cpu, jit, base, tutorial in cases(root):
        label = (host, path, cpu, "jit" if jit else "interp")
        try:
            result = check(base, tutorial, 1 if cpu == "up" else 2, jit, path != "guest")
        except ValueError as error:
            raise ValueError(f"{label}: {error}") from error
        rows.append((*label, *result))
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(("host", "path", "cpu", "mode", "queries", "math_jited_bytes", "held"))
    writer.writerows(rows)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
