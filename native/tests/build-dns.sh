#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
# Append unmodified distro clients and their loaders to a test-only initrd.
set -euo pipefail
cd "$(dirname "$0")/../.."
images=${1:-vendor/build/distro}
fsck=vendor/toolchain/erofs-utils/bin/fsck.erofs
if [[ ! -x "$fsck" ]]; then fsck="$(guest/tools/erofs-utils.sh)/fsck.erofs"; fi
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
extract() {
    mkdir -p "$root/${3%/*}"
    "$fsck" --extract="$root/$3" --path="$2" "$images/$1.erofs"
    chmod 755 "$root/$3"
    sha256sum "$root/$3"
}
extract alpine /lib/ld-musl-aarch64.so.1 lib/ld-musl-aarch64.so.1
extract alpine /usr/bin/getent alpine/getent
extract alpine /bin/busybox alpine/busybox
extract debian /usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1 lib/ld-linux-aarch64.so.1
extract debian /usr/lib/aarch64-linux-gnu/libc.so.6 lib/libc.so.6
extract debian /usr/bin/getent debian/getent
python3 guest/tools/mkcpio.py "$root" native/build/dns-apps.cpio
cat native/build/{base,dns-apps}.cpio >native/build/dns.cpio
sha256sum native/build/{base,dns-apps,dns}.cpio
