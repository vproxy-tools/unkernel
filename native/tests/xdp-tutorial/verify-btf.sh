#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
# Compare the guest's D02 line to Kbuild DWARF and the packaged ELF.
set -euo pipefail
out=$1
elf=$2
log=$3
layout=$(pahole -F dwarf -C task_struct "$out/vmlinux")
stack=$(awk '$3 == "stack;" && $6 == 8 {print $5}' <<<"$layout")
pid=$(awk '$2 == "pid;" && $5 == 4 {print $4}' <<<"$layout")
test -n "$pid"
grep -q "^#define TASK_STRUCT_STACK $stack " "$out/include/generated/asm-offsets.h"
sections=$(llvm-readelf -SW "$elf")
read -r base file_offset < <(awk '$2 == ".BTF_ids" {print $4,$5}' <<<"$sections")
size=$(awk '$2 == ".BTF" {print $6}' <<<"$sections")
test -n "$size"
task=$(llvm-nm "$elf" | awk '$3 == "btf_tracing_ids" {print $1}')
test -n "$task"
# The first slot is BTF_TRACING_TYPE_TASK. It must match the ID
# returned by libbpf in the guest, including after iOS conversion.
offset=$((16#$file_offset + 16#$task - 16#$base))
id=$(od -An -j "$offset" -N 4 -tu4 "$elf" | tr -d ' ')
test "$id" -gt 0
grep -F "D02 vmlinux bytes=$((16#$size)) task=$id stack=$stack pid=$pid bpf_map_get=" "$log"
