#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=${1:-"$here/../../build/native-proxy"}
mkdir -p "$out"

flags=(-O2 -Wall -Wextra -Werror -pthread)
cc "${flags[@]}" "$here/dynamic.c" -ldl -o "$out/dynamic"
cc "${flags[@]}" "$here/libc.c" -o "$out/libc-dynamic"
if command -v musl-gcc >/dev/null; then
    musl-gcc "${flags[@]}" "$here/libc.c" -o "$out/libc-musl-dynamic"
else
    "${ZIG:-/opt/zig/zig}" cc -target "$(uname -m)-linux-musl" -dynamic \
        "${flags[@]}" "$here/libc.c" -o "$out/libc-musl-dynamic"
fi
for app in dynamic libc-dynamic libc-musl-dynamic; do
    headers=$(readelf -lW "$out/$app")
    [[ $headers == *INTERP* ]] || { echo "$app is not dynamic" >&2; exit 1; }
done
# Negative fixture only. This spelling of the trusted system loader is
# outside the interpreter allowlist. Never run the fixture on the host.
case $(uname -m) in
    x86_64)  ld=/lib64/ld-linux-x86-64.so.2 ;;
    aarch64) ld=/lib/ld-linux-aarch64.so.1 ;;
    *) exit 1 ;;
esac
cc "${flags[@]}" "$here/dynamic.c" -ldl -Wl,--dynamic-linker="/.$ld" -o "$out/bad-interp"
