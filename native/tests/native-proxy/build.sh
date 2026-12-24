#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
set -euo pipefail
cd "$(dirname "$0")/../../.."
testdir=native/tests/native-proxy
out=native/build/native-proxy
mkdir -p "$out/root"
flags=(-Os -Wall -Wextra -Werror -static -nostdlib -fno-stack-protector -fno-pie -ffreestanding)
cc "${flags[@]}" "$testdir/app.c" -o "$out/app"
cc "${flags[@]}" "$testdir/queue-reader.c" -o "$out/queue-reader"
cp "$out/app" "$out/mount-io"
cc "${flags[@]}" "$testdir/mount-app.c" -o "$out/probe"
cc "${flags[@]}" "$testdir/threads.c" -o "$out/threads"
cc "${flags[@]}" "$testdir/streams.c" -o "$out/streams"
cc "${flags[@]}" -DEARLY_EXIT "$testdir/threads.c" -o "$out/threads-early"
clang --target=aarch64-linux-gnu -fuse-ld=lld "${flags[@]}" -DGUEST_HELPER \
    "$testdir/mount-app.c" -o "$out/helper"
if readelf -lW "$out/app" | grep -q INTERP; then exit 1; fi
install -m755 "$testdir/init" "$out/root/proxy-init"
python3 guest/tools/mkcpio.py "$out/root" "$out/tests.cpio"
cat native/build/base.cpio "$out/tests.cpio" > "$out/initrd.cpio"
cmake -S native -B "$out/build" -DCMAKE_BUILD_TYPE=Release
cmake --build "$out/build" --target libunkernel -j 4
cc -Wall -Wextra -Werror -Iinclude "$testdir/run.c" -L"$out/build/Release" \
    -Wl,-rpath,'$ORIGIN/build/Release' -lunkernel -o "$out/run"
