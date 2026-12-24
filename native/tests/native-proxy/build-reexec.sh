#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=${1:-"$here/../../build/native-proxy"}
mkdir -p "$out"
flags=(-O2 -Wall -Wextra -Werror "$here/reexec.c")
cc "${flags[@]}" -o "$out/reexec"
cc "${flags[@]}" -DREEXEC_TARGET -o "$out/reexec-target"
cc "${flags[@]}" -DREEXEC_TARGET -DREEXEC_STEP -o "$out/reexec-step"

# Only stage this negative fixture for Guest rejection. The loader is a
# spelling of the real system loader outside the runtime path allowlist.
case $(uname -m) in
    x86_64)  ld=/lib64/ld-linux-x86-64.so.2 ;;
    aarch64) ld=/lib/ld-linux-aarch64.so.1 ;;
    *) exit 1 ;;
esac
cc "${flags[@]}" -DREEXEC_TARGET -DDENIED_INTERP -Wl,--dynamic-linker="/.$ld" -o "$out/reexec-denied"
