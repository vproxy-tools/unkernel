#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
# Build the test root from an existing xdp-tutorial build on the target Linux ABI.
set -eu
src=$(realpath "$1")
out=$(realpath -m "$2")
cd "$(dirname "$0")/../../.."
d=$out/tutorial
here=native/tests/xdp-tutorial
mkdir -p "$out"/{proc,dev,sys,run,tmp} "$d"
for name in basic01 basic02 basic03 basic04 packet01 packet02 packet03 experiment01 solution02; do
    if [[ $name == solution02 ]]; then
        file=$src/packet-solutions/xdp_prog_kern_02.c
    else
        file=$(echo "$src/$name"-*/*_kern.c)
    fi
    clang -O2 -g -target bpf -I"$src/lib/install/include" -I"/usr/include/$(gcc -print-multiarch)" \
          -c "$file" -o "$d/$name.o"
done
# The advanced01 README points to Linux's XDP-to-TC sample.
uapi=$(mktemp -d)
trap 'rm -f "$uapi/uapi"; rmdir "$uapi"' EXIT
ln -s /usr/include "$uapi/uapi"
clang -O2 -g -target bpf -I"$src/lib/install/include" -I"/usr/include/$(gcc -print-multiarch)" \
      -I"$uapi" -c "${KSRC:-$HOME/unkernel-linux}/samples/bpf/xdp2skb_meta_kern.c" -o "$d/meta.o"
# Share the generated headers to run identical BPF bytecode on both Linux ABIs.
skeleton() {
    local name=$1 header=$2
    if [[ -n $header ]]; then
        cp "$header" "$d/$name.skel.h"
    else
        clang -O2 -g -target bpfel -I"$src/lib/install/include" -I"/usr/include/$(gcc -print-multiarch)" \
              -c "$here/$name.bpf.c" -o "$d/$name.bpf.o"
        "${BPFTOOL:-bpftool}" gen skeleton "$d/$name.bpf.o" name "$name" > "$d/$name.skel.h"
    fi
}
skeleton kwcore "${KW_CORE_SKEL:-}"
skeleton network "${KW_NETWORK_SKEL:-}"
skeleton commands "${KW_COMMANDS_SKEL:-}"
skeleton matrix "${KW_MATRIX_SKEL:-}"
build_test() {
    local target=$1
    shift
    cc -O2 -I"$src/lib/install/include" -ffunction-sections -Wall -Wextra -Wno-unused-function -Werror \
       -Iguest/src/test -I"$d" -Wl,--gc-sections "$@" guest/src/test/kwbpf.c \
       -L"$src/lib/install/lib" -l:libbpf.a -lelf -lz -o "$d/$target"
}
build_test check "$here/runner.c" "$here/lessons.c" "$here/core.c"
build_test network "$here/network.c"
build_test commands "$here/commands.c"
build_test matrix "$here/matrix.c"
cc -O2 -shared -fPIC -Wall -Wextra -Werror "$here/umem.c" -ldl -o "$d/umem.so"
cp "$src/advanced03-AF_XDP/"{af_xdp_user,af_xdp_kern.o} "$d/"
cp "$src"/lib/install/lib/bpf/*.o "$d/"
cc -O2 -g -I"$src/lib/install/include" -I"$src/common" \
    "$src/advanced03-AF_XDP/af_xdp_user.c" "$src/common/"{common_params,common_user_bpf_xdp}.o \
    "$here/umem.c" -DWRAP -Wl,--wrap=posix_memalign,--wrap=free \
    -L"$src/lib/install/lib" -l:libxdp.a -l:libbpf.a -lelf -lz -lpthread -o "$d/wrapped"
for tool in ip tc ethtool ping; do
    install -m 0755 "$(command -v "$tool")" "$d/$tool"
done
for path in $(ldd "$d"/{af_xdp_user,ip,tc,ethtool,ping} | awk '/=> \// {print $3} /^[ \t]+\// {print $1}'); do
    install -D -m 0755 "$path" "$out$path"
done
mkdir -p "$out/lib/$(gcc -print-multiarch)"
cp -L /usr/lib/"$(gcc -print-multiarch)"/{libelf.so.1,libz.so.1,libc.so.6,libzstd.so.1} "$out/lib/$(gcc -print-multiarch)/"
sha256sum "$d"/{af_xdp_user,af_xdp_kern.o,wrapped,umem.so,check,network,commands,matrix}
