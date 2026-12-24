#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
set -euo pipefail
cd "$(dirname "$0")/../../.."
out=native/build/native-proxy
mkdir -p "$out/hold-root" "$out/hold-export"
flags=(-O2 -Wall -Wextra -Werror native/tests/native-proxy/file-hold.c)
cc "${flags[@]}" -o "$out/hold-export/hold"
"${ZIG:-zig}" cc -target aarch64-linux-musl -static -DEMULATED_PARENT "${flags[@]}" -o "$out/hold-root/hold-init"
python3 guest/tools/mkcpio.py "$out/hold-root" "$out/hold-root.cpio"
cat native/build/base.cpio "$out/hold-root.cpio" > "$out/hold.cpio"
cmake --build "$out/build" --target uk_file_test -j 3
