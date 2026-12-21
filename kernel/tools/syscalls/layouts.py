# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Compare Clang's target record layouts for syscall pointer arguments."""

import re
from dataclasses import dataclass


@dataclass
class Layout:
    size: int
    align: int
    fields: list[tuple[str, str]]

    def members(self):
        # Ignore byte/bit offsets and explicit filler, but retain declaration
        # order, nested fields, signedness, array bounds and bit-field widths.
        members = []
        for offset, decl in self.fields:
            if re.search(r"\b__(?:pad|unused)\d*$", decl):
                continue
            bits = re.search(r":(\d+)-(\d+)$", offset)
            width = int(bits[2]) - int(bits[1]) + 1 if bits else None
            members.append((decl, width))
        return members


def record_name(param):
    # fd_set and sigset_t are typedefs for anonymous structs.
    match = re.search(r"\b((?:struct|union) \w+|fd_set|sigset_t)\s+\*", param)
    return match[1] if match else None


def parse_layouts(dump, params):
    expected = {}
    for param in params:
        name = record_name(param)
        if name:
            expected[name] = int(re.search(r"\[(\d+)\]", param)[1])

    records = {}
    for block in dump.split("*** Dumping AST Record Layout\n")[1:]:
        header, _, body = block.partition("\n")
        name = header.partition("| ")[2]
        if name == "__kernel_fd_set":
            name = "fd_set"
        if name not in expected:
            continue
        fields = []
        for line in body.splitlines():
            offset, _, decl = line.partition("| ")
            end = re.fullmatch(r"\[sizeof=(\d+), align=(\d+)\]", decl)
            if end:
                layout = Layout(int(end[1]), int(end[2]), fields)
                if layout.size != expected[name]:
                    raise ValueError(f"Layout and sizeof disagree for {name}")
                records[name] = layout
                break
            # Anonymous records contain absolute paths and source coordinates.
            decl = re.sub(r"\((anonymous|unnamed) at .*?\)", r"(\1)", decl)
            fields.append((offset.strip(), decl.rstrip()))
    missing = expected.keys() - records.keys()
    if missing:
        raise ValueError(f"Missing Clang record layouts: {sorted(missing)}")
    return records


def differences(x64, aarch64):
    changes = {}
    for name in sorted(x64.keys() & aarch64.keys()):
        x, a = x64[name], aarch64[name]
        if x != a:
            changes[name] = "padding-only" if x.members() == a.members() else "different-fields"
    return changes


def void_params(call):
    return [p for p in call.params if "void *" in p]


def report(calls, records, changes):
    for name, kind in changes.items():
        lines = [f"{name} {kind}"]
        for arch, table in records.items():
            layout = table[name]
            affected = sorted(n for n, call in calls[arch].items()
                              if any(record_name(p) == name for p in call.params))
            lines.append(f"    {arch} size={layout.size} align={layout.align}")
            lines.append(f"        syscalls={' '.join(affected)}")
            for offset, decl in layout.fields:
                lines.append(f"        offset={offset} {decl.strip()}")
        yield "\n".join(lines)

    lines = ["void *"]
    for name in sorted(calls["x64"].keys() | calls["aarch64"].keys()):
        for arch, table in calls.items():
            if name in table:
                for param in void_params(table[name]):
                    lines.append(f"    {name} {arch}={table[name].nr} {param}")
    yield "\n".join(lines)
