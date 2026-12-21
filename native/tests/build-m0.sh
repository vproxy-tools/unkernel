#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
set -euo pipefail
cd "$(dirname "$0")/../.."
target="${KW_NATIVE:-$(uname -m)}"
flags=(-target "$target-unknown-none" -mno-red-zone -fpie -ffreestanding)
if [[ "$target" == aarch64 ]]; then flags+=(-ffixed-x18); fi
src=native/tests/m0_elf
out=native/build
mkdir -p "$out"
clang "${flags[@]}" -O2 -gline-tables-only -Iinclude -c "$src/m0_main.c" -o "$out/m0_main.o"
clang "${flags[@]}" -c "$src/m0_switch_asm.S" -o "$out/m0_switch.o"
ld.lld -pie -z dynamic-undefined-weak --no-dynamic-linker -T "$src/m0_elf.lds" "$out/m0_main.o" "$out/m0_switch.o" -o "$out/m0_test.elf"
clang "${flags[@]}" -O2 -Iinclude -c native/tests/syscall_elf.c -o "$out/syscall.o"
ld.lld -pie --no-dynamic-linker -T "$src/m0_elf.lds" "$out/syscall.o" -o "$out/syscall.elf"
