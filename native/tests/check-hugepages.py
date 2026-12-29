#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Check the native Linux guest RAM mapping without changing host page pools."""
import argparse
from pathlib import Path
import re
import subprocess
import tempfile
import time

sizes = {"2M": 2, "512M": 512, "1G": 1024}
parser = argparse.ArgumentParser()
parser.add_argument("--reject", action="store_true", help="expect unavailable HugeTLB pages")
parser.add_argument("mode", choices=[*sizes, "thp"])
parser.add_argument("command", nargs=argparse.REMAINDER, help="unkernel executable and image flags")
args = parser.parse_args()
if not args.command or (args.reject and args.mode == "thp"):
    parser.error("supply the unkernel command and use --reject only for explicit page sizes")


def verify(pid, log):
    policy = "THP requested" if args.mode == "thp" else f"HugeTLB page={sizes[args.mode]}MiB"
    match = re.search(rf"Guest RAM {policy} .*?bytes=(\d+)", log)
    if not match:
        raise RuntimeError(log[-1200:])
    length = int(match[1])
    smaps = Path(f"/proc/{pid}/smaps").read_text()
    for entry in re.split(r"\n(?=[0-9a-f]+-[0-9a-f]+ )", smaps):
        address, perms, *_ = entry.split()
        start, end = (int(v, 16) for v in address.split("-"))
        if perms != "rw-p" or end - start != length:
            continue
        flags = re.search(r"^VmFlags: (.*)", entry, re.M)[1].split()
        kb = {k: int(v) for k, v in re.findall(r"^(\w+):\s+(\d+) kB", entry, re.M)}
        if args.mode == "thp":
            if "hg" in flags and start % (2 << 20) == 0:
                print("PASS MADV_HUGEPAGE, AnonHugePages KiB", kb["AnonHugePages"])
                return
        elif ("ht" in flags and kb["KernelPageSize"] == sizes[args.mode] * 1024
              and start % (sizes[args.mode] << 20) == 0 and kb["Private_Hugetlb"] > 0):
            print("PASS", match[0], "Private_Hugetlb KiB", kb["Private_Hugetlb"])
            return
    raise RuntimeError(f"guest RAM missing from smaps for {match[0]}")


cmd = args.command + ["--hugepages", args.mode, "--no-net", "--distro", "none",
                      "--exec", "echo RAM_READY && sleep 2"]
with tempfile.TemporaryDirectory() as directory:
    path = Path(directory) / "boot.log"
    with path.open("w") as stream, subprocess.Popen(
            cmd, stdin=subprocess.DEVNULL, stdout=stream, stderr=subprocess.STDOUT) as proc:
        try:
            deadline = time.monotonic() + 60
            while proc.poll() is None and time.monotonic() < deadline:
                text = path.read_text(errors="replace")
                if re.search(r"^RAM_READY", text, re.M):
                    if args.reject:
                        raise RuntimeError("unexpected guest boot")
                    verify(proc.pid, text)
                    break
                time.sleep(.05)
            else:
                text = path.read_text(errors="replace")
                if not (args.reject and proc.returncode == 1 and
                        f"HugeTLB {sizes[args.mode]} MiB x" in text):
                    raise RuntimeError(text[-1200:])
                print("PASS rejected", args.mode)
            if proc.wait(timeout=20) and not args.reject:
                raise RuntimeError(path.read_text(errors="replace")[-1200:])
        finally:
            if proc.poll() is None:
                proc.kill()
