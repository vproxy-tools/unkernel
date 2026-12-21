#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Generate native Linux syscall signatures from a clean upstream source tree.

Run python3 generate.py /path/to/linux with LLVM and the kernel build
prerequisites on PATH. For typed pointers size=N[M] gives the pointer size
and the final element's sizeof in bytes, regardless of pointer depth.
The reports cover the native tables regardless of optional kernel features.
"""

import argparse
import os
import re
import shutil
import struct
import subprocess
import tempfile
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

import layouts

HERE = Path(__file__).resolve().parent
COMMON = ("block", "drivers", "fs", "io_uring", "ipc", "kernel", "mm", "net",
          "security", "virt")


@dataclass
class Syscall:
    nr: str
    result: str
    params: list[str]


def syscall_table(src, build, arch):
    # Pair the public __NR_ name with the native handler, e.g. stat -> newstat.
    headers = build / "arch" / arch / "include/generated"
    numbers = (headers / "uapi/asm/unistd_64.h").read_text()
    table = "syscalls_64.h" if arch == "x86" else "syscall_table_64.h"
    entries = (headers / "asm" / table).read_text()
    handlers = dict(re.findall(
        r"^__SYSCALL(?:_WITH_COMPAT|_NORETURN)?\((\d+),\s*sys_(\w+)[,)]",
        entries, re.M))
    aliases = {}
    if arch == "arm64":
        aliases = dict(re.findall(
            r"^#define\s+__arm64_sys_(\w+)\s+__arm64_sys_(\w+)",
            (src / "arch/arm64/kernel/sys.c").read_text(), re.M))

    calls = {}
    for name, nr in re.findall(r"^#define __NR_(\w+)\s+(\d+)", numbers, re.M):
        if name == "syscalls":
            continue
        handler = handlers[nr]
        if handler != "ni_syscall":
            calls[name] = (nr, aliases.get(handler, handler))
    if not calls:
        raise ValueError(f"No native syscalls found for {arch}")
    return calls


def parse_definitions(path):
    # The prototypes in linux/syscalls.h omit some parameter names. Read
    # SYSCALL_DEFINE directly, including calls disabled in defconfig.
    data = path.read_bytes()
    if b"SYSCALL_DEFINE" not in data:
        return
    code = re.sub(r"/\*.*?\*/|//[^\n]*", "", data.decode(errors="replace"), flags=re.S)
    for count, body in re.findall(r"\bSYSCALL_DEFINE([0-6])\s*\(([^)]*)\)", code):
        name, *args = [" ".join(s.split()) for s in body.split(",")]
        if len(args) == 2 * int(count):
            yield name, tuple(zip(args[::2], args[1::2]))


def definitions(src, directories):
    result = defaultdict(list)
    for directory in directories:
        for path in (src / directory).rglob("*.c"):
            for name, params in parse_definitions(path):
                result[name].append((path.relative_to(src), params))
    return result


def signature(handler, candidates, make, build):
    variants = {args for _, args in candidates}
    if len(variants) == 1:
        return variants.pop()
    # In particular clone has several CONFIG_CLONE_BACKWARDS variants.
    # Ask the target's preprocessor which declaration is actually selected.
    for path in {path for path, _ in candidates}:
        target = path.with_suffix(".i")
        subprocess.run([*make, "-s", target], check=True)
        code = (build / target).read_text()
        match = re.search(rf"\b__do_sys_{handler}\(([^()]*)\)", code)
        if match:
            args = re.findall(r"(\w+)\s*(?:,|$)", match[1])
            selected = [v for v in variants if [name for _, name in v] == args]
            if len(selected) == 1:
                return selected[0]
    raise ValueError(f"Missing or ambiguous SYSCALL_DEFINE for sys_{handler}")


def type_name(ctype):
    # Keep tag names, pointer depth and qualifiers. Some typedefs hide
    # the pointer itself. Anonymous structs keep their kernel typedef.
    name = " ".join(t for t in ctype.split() if t != "__user").replace("* *", "**")
    name = {
        "cap_user_header_t": "struct __user_cap_header_struct *",
        "cap_user_data_t": "struct __user_cap_data_struct *",
        "const cap_user_data_t": "struct __user_cap_data_struct *const",
    }.get(name, name)
    name = name.replace("stack_t ", "struct sigaltstack ")
    return name.replace("siginfo_t ", "struct siginfo ")


def private_types(src, types):
    # Two syscall argument structs are defined locally in implementation files.
    for name, path in (("__aio_sigset", "fs/aio.c"), ("linux_dirent", "fs/readdir.c")):
        if any(f"struct {name} " in t for t in types):
            code = (src / path).read_text()
            match = re.search(rf"^struct {name}\s*{{.*?^}};", code, re.M | re.S)
            if match:
                yield match[0] + "\n"


def probe_line(ctype):
    name = type_name(ctype)
    depth = name.count("*")
    # sizeof never evaluates the null-pointer expression. void has no object size.
    base = "0"
    if depth and "void " not in name:
        base = f"sizeof({'*' * depth}({ctype})0)"
    return f"MEASURE({ctype}, {base})\n"


def describe(ctype, size, kind, base):
    name = type_name(ctype)
    if "enum " not in name and chr(kind) in "iu":
        name = ("uint" if kind == ord("u") else "int") + str(size * 8)
    return f"{name} size={size}" + (f"[{base}]" if base else "")


def measure(src, make, build, types):
    probe = build / "probe"
    probe.mkdir()
    shutil.copyfile(HERE / "probe.c", probe / "probe.c")
    (probe / "Kbuild").write_text(
        "obj-m := probe.o\nCFLAGS_probe.o += -Xclang -fdump-record-layouts-canonical\n")
    (probe / "private_types.h").write_text("".join(private_types(src, types)))
    (probe / "types.h").write_text("".join(map(probe_line, types)))
    # Silent Kbuild discards Clang's layout dump on stdout.
    dump = subprocess.check_output([*make, f"M={probe}", "probe.o"], text=True)
    subprocess.run(["llvm-objcopy", "--dump-section=.syscall_sizes=sizes", "probe.o"],
                   cwd=probe, check=True)
    data = (probe / "sizes").read_bytes()
    record = struct.Struct("<III")  # Both target defconfigs are little-endian.
    if len(data) != record.size * (len(types) + 1):
        raise ValueError("Unexpected sizeof probe output")
    info = {t: describe(t, *fields)
            for t, fields in zip(["return", *types], record.iter_unpack(data))}
    return info, layouts.parse_layouts(dump, info.values())


def generate(src, build, arch, common):
    target = "x86_64" if arch == "x86" else arch
    make = ["make", "-j", str(min(os.cpu_count() or 1, 8)),
            "-C", src, f"O={build}", f"ARCH={target}", "LLVM=1"]
    # A cross-build pkg-config shim on PATH can hide the host libelf from objtool.
    pkg_config = os.environ.get("HOSTPKG_CONFIG") or shutil.which("pkg-config", path=os.defpath)
    if pkg_config:
        make.append(f"HOSTPKG_CONFIG={pkg_config}")
    subprocess.run([*make, "-s", "defconfig"], check=True)
    subprocess.run([*make, "-s", "prepare"], check=True)
    calls = syscall_table(src, build, arch)
    native = definitions(src, [f"arch/{arch}/kernel", f"arch/{arch}/mm"])
    params = {name: signature(handler, native.get(handler) or common[handler], make, build)
              for name, (_, handler) in calls.items()}
    types = sorted({t for args in params.values() for t, _ in args})
    info, records = measure(src, make, build, types)
    report = {name: Syscall(nr, info["return"], [f"{info[t]} {arg}" for t, arg in params[name]])
              for name, (nr, _) in calls.items()}
    return report, records


def signatures(calls):
    for name, call in sorted(calls.items()):
        lines = [f"{name} num={call.nr} {call.result}"]
        lines.extend(f"    {param}" for param in call.params)
        yield "\n".join(lines)


def compare(x64, aarch64, changes):
    for name in sorted(x64.keys() | aarch64.keys()):
        if name not in x64 or name not in aarch64:
            arch, call = ("x64", x64[name]) if name in x64 else ("aarch64", aarch64[name])
            lines = [f"{name} {arch}-only"]
            lines.extend(f"    {p}" for p in layouts.void_params(call))
            yield "\n".join(lines)
            continue

        x, a = x64[name], aarch64[name]
        header = f"{name} x64={x.nr} aarch64={a.nr}"
        if x.result == a.result:
            lines = [f"{header} same-return"]
        else:
            lines = [header, f"    x64-return: {x.result}", f"    aarch64-return: {a.result}"]
        records = {layouts.record_name(p) for p in x.params + a.params}
        changed = sorted(changes.keys() & records)
        if x.params == a.params and not changed:
            lines.append("    same-params")
            lines.extend(f"    {p}" for p in layouts.void_params(x))
        else:
            lines.extend(f"    {changes[t]} {t}" for t in changed)
            for label, call in (("x64", x), ("aarch64", a)):
                lines.append(f"    {label}:")
                lines.extend(f"        {param}" for param in call.params)
        yield "\n".join(lines)


def write_report(label, blocks):
    path = HERE / f"linux-{label}.txt"
    path.write_text("\n\n".join(blocks) + "\n")
    print(f"{path} ({len(blocks)} entries)")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("linux", type=Path, help="upstream Linux source directory")
    src = parser.parse_args().linux.expanduser().resolve()
    if not (src / "include/linux/syscalls.h").is_file():
        parser.error(f"Not a Linux source tree: {src}")
    common = definitions(src, COMMON)
    reports = {}
    records = {}
    with tempfile.TemporaryDirectory(prefix="linux-syscalls-") as tmp:
        for arch, label in (("x86", "x64"), ("arm64", "aarch64")):
            print(f"Probing {label}...", flush=True)
            reports[label], records[label] = generate(src, Path(tmp) / arch, arch, common)
    changes = layouts.differences(records["x64"], records["aarch64"])
    for label, calls in reports.items():
        write_report(label, list(signatures(calls)))
    write_report("diff", list(compare(reports["x64"], reports["aarch64"], changes)))
    write_report("layout", list(layouts.report(reports, records, changes)))


if __name__ == "__main__":
    main()
