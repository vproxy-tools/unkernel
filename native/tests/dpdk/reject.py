#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Reject inconsistent ABI and isolation settings before guest execution."""
import ctypes as ct
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

lib = ct.CDLL(os.environ["UK_DP_DLL"])
lib.uk_create.restype = ct.c_void_p
lib.uk_create.argtypes = [ct.c_void_p, ct.c_char_p, ct.c_uint64]
error = ct.create_string_buffer(512)
if lib.uk_create(ct.byref(ct.c_uint32(7)), error, len(error)) or b"abi_version mismatch" not in error.value:
    raise SystemExit("old public ABI accepted or wrong diagnostic")
print("PASS old public ABI rejected")

kernel = Path(os.environ["UK_DP_KERNEL"])
base = [sys.argv[1], "--dll", os.environ["UK_DP_DLL"], "--distro", "none",
        "--no-net", "--cpus", "2", "--dpdk-workers", "1", "--dpdk-port", "ring:pair0",
        "--kernel", str(kernel), "--initrd", os.environ["UK_DP_BASE"], "--exec", "true"]


def reject(reason, *args, restrict=False):
    cmd = base + list(args)
    if restrict:
        cmd = ["taskset", "-c", "0"] + cmd
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
    if not p.returncode or reason not in p.stderr:
        raise SystemExit(f"wrong rejection: {reason} exit={p.returncode} {p.stderr}")
    print("PASS rejected", reason)


reject("CPU 0", "--dpdk-workers", "0")
reject("duplicate CPU", "--dpdk-cpu-map", "0,0")
reject("outside the management", "--go-cpus", "1")
reject("unavailable", restrict=True)
reject("conflicts", "--cmdline", "console=hvc0 isolcpus=1")
reject("expected ring:pair1", "--dpdk-port", "ring:pair0")
reject("duplicate CPU", "--dpdk-port", "ring:pair1,workers=1,1")
reject("CPU 0", "--dpdk-port", "ring:pair1,workers=0")
reject("union of port", "--cpus", "3", "--dpdk-port", "ring:pair1,workers=2")
reject("CPU 0", "--dpdk-port", "ring:pair1,rx-workers=0,tx-workers=1")
reject("duplicate CPU", "--dpdk-port", "ring:pair1,tx-workers=1,1")
reject("union of port", "--cpus", "3", "--dpdk-port", "ring:pair1,tx-workers=2")
with tempfile.TemporaryDirectory() as tmp:
    altered = Path(tmp) / "bad.elf"
    data = bytearray(kernel.read_bytes())
    offset = data.index(b"UNKERNEL\0") + 12
    version, _, _, flags = struct.unpack_from("<IIII", data, offset)
    for abi, caps, diagnostic in [
        (version - 1, flags, "runtime ABI mismatch"),
        (version, flags & ~1, "CONFIG_SMP"),
        (version, flags & ~(1 << 17), "CONFIG_KW_DPDK"),
    ]:
        struct.pack_into("<I", data, offset, abi)
        struct.pack_into("<I", data, offset + 12, caps)
        altered.write_bytes(data)
        reject(diagnostic, "--kernel", str(altered))
