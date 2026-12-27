#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
#
# WSL2 6.6 ships modules but no build tree. Pass a clean source tree from
# microsoft/WSL2-Linux-Kernel, tag linux-msft-wsl-<version>, e.g. 6.6.114.1.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
src=$(realpath "${1:?usage: build-wsl-module.sh KERNEL_SOURCE [OUTPUT_DIR]}")
out=${2:-"$root/native/build/module"}
release=$(uname -r)
if [[ $release != 6.6.*-microsoft-standard-WSL2 || $(uname -m) != x86_64 ]]; then
    echo "Expected an x86_64 WSL2 6.6 kernel" >&2
    exit 1
fi
work=${XDG_CACHE_HOME:-"$HOME/.cache"}/unkernel/native-module/$release
mkdir -p "$work" "$out"
work=$(realpath "$work")
exec 9>"$work/build.lock"
flock 9
build=(make -s -C "$src" O="$work" -j"${JOBS:-$(nproc)}")

zcat /proc/config.gz >"$work/.config"
"${build[@]}" olddefconfig
# Without pahole, olddefconfig drops the BTF fields of struct module.
# Keep the running kernel's layout even when not emitting debug info.
if zgrep -qx CONFIG_DEBUG_INFO_BTF_MODULES=y /proc/config.gz &&
   ! grep -qx CONFIG_DEBUG_INFO_BTF_MODULES=y "$work/.config"; then
    build+=(KCFLAGS=-DCONFIG_DEBUG_INFO_BTF_MODULES=1)
fi
build+=(CONFIG_DEBUG_INFO_BTF=)
"${build[@]}" modules_prepare
if [[ $(<"$work/include/config/kernel.release") != "$release" ]]; then
    echo "Kernel source does not match $release" >&2
    exit 1
fi

# Installed modules cover most imports. Ask Kbuild for the remaining
# probe, trace and user-access CRCs and cross-check overlapping entries.
"${build[@]}" kernel/module/version.o kernel/trace/ftrace.o kernel/tracepoint.o \
    kernel/kprobes.o kernel/signal.o mm/gup.o mm/maccess.o mm/shmem.o fs/open.o fs/read_write.o fs/seq_file.o \
    lib/strncpy_from_user.o
find "/lib/modules/$release/kernel" -name '*.ko*' -print0 |
    xargs -0 -r -n1 modprobe --show-modversions | sort -u >"$work/installed.crcs"
grep -qw module_layout "$work/installed.crcs"
grep -h '^#SYMVER ' "$work"/{kernel/{module/.version,trace/.ftrace,.tracepoint,.kprobes,.signal},mm/{.gup,.maccess,.shmem},fs/{.open,.read_write,.seq_file},lib/.strncpy_from_user}.o.cmd |
    awk '{ print $3, $2 }' >"$work/generated.crcs"
grep -qw module_layout "$work/generated.crcs"
# Include only built-in symbols. Imported CRCs have no license information,
# so conservatively treat all exports as GPL-only for this private build.
awk '
    NR == FNR { if (NF == 3 && $3 ~ /^__ksymtab_/) exported[substr($3, 11)] = 1; next }
    !($2 in exported) { next }
    $2 in crc && crc[$2] != $1 { print "CRC mismatch for " $2 > "/dev/stderr"; exit 1 }
    !($2 in crc) { crc[$2] = $1; print $1 "\t" $2 "\tvmlinux\tEXPORT_SYMBOL_GPL\t" }
    END { if (!("module_layout" in crc)) exit 1 }
' /proc/kallsyms "$work/installed.crcs" "$work/generated.crcs" >"$work/Module.symvers"

rm -rf "$work/native/module"
mkdir -p "$work/native/module" "$work/include"
cp "$root/native/module/"{Makefile,unkernel.c,*.h} "$work/native/module/"
cp "$root/include/uk_native"*.h "$work/include/"
"${build[@]}" M="$work/native/module" modules
cp "$work/native/module/unkernel.ko" "$out/"
