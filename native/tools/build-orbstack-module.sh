#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
#
# Build on OrbStack ARM64 where the running kernel ships only kheaders.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
name=unkernel
out=${1:-"$root/native/build/module"}
mkdir -p "$out"
out=$(cd "$out" && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
tar -xJf /sys/kernel/kheaders.tar.xz
[[ $(uname -m) == aarch64 && $(uname -r) == *-orbstack-* ]]
grep -Fxq "#define UTS_RELEASE \"$(uname -r)\"" include/generated/utsrelease.h
if grep -Eq '^#define CONFIG_(MODVERSIONS|CFI|LTO_CLANG|KASAN) ' include/generated/autoconf.h; then
    echo "This kernel needs a complete Kbuild tree" >&2
    exit 1
fi
canary=$(awk '$2 == "TSK_STACK_CANARY" {print $3}' include/generated/asm-offsets.h)
flags=(
    -nostdinc -I"$root/include"
    -isystem arch/arm64/include -isystem arch/arm64/include/generated -isystem include
    -isystem arch/arm64/include/uapi -isystem arch/arm64/include/generated/uapi
    -isystem include/uapi -isystem include/generated/uapi
    -include linux/compiler-version.h -include linux/kconfig.h -include linux/compiler_types.h
    -D__KERNEL__ -DMODULE "-DKBUILD_MODNAME=\"$name\"" "-DKBUILD_BASENAME=\"$name\""
    "-D__KBUILD_MODNAME=kmod_$name"
    -std=gnu11 -O2 -Wall -Werror=implicit-function-declaration
    -fno-strict-aliasing -fno-strict-overflow -fno-delete-null-pointer-checks
    -fno-pic -fno-omit-frame-pointer -fno-asynchronous-unwind-tables
    -ffreestanding -fms-extensions -mgeneral-regs-only -falign-functions=8
    -fstack-protector-strong -mstack-protector-guard=sysreg
    -mstack-protector-guard-reg=sp_el0 "-mstack-protector-guard-offset=$canary"
)
cat >module.mod.c <<'EOF'
#include <linux/module.h>
#define INCLUDE_VERMAGIC
#include <linux/vermagic.h>
MODULE_INFO(vermagic, VERMAGIC_STRING);
MODULE_INFO(name, KBUILD_MODNAME);
MODULE_INFO(depends, "");
__visible struct module __this_module
__section(".gnu.linkonce.this_module") = {
    .name = KBUILD_MODNAME,
    .init = init_module,
    .exit = cleanup_module,
    .arch = MODULE_ARCH_INIT,
};
EOF
clang "${flags[@]}" -c "$root/native/module/$name.c" -o module.o
clang "${flags[@]}" -c module.mod.c -o module.mod.o
clang "${flags[@]}" -D__ASSEMBLY__ -E -P -x assembler-with-cpp arch/arm64/include/asm/module.lds.h > module.lds
echo 'SECTIONS { /DISCARD/ : { *(.discard .discard.*) } }' >> module.lds
ld.lld -r -T module.lds -o "$out/$name.ko" module.o module.mod.o
