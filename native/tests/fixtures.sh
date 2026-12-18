#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
# Native tests need the distro images and ext4 template, but no wasm bundle.
set -euo pipefail
cd "$(dirname "$0")/../.."
. kernel/tools/env.sh
images="$vendor/build/distro"
release=https://github.com/pithings/unkernel/releases/download/v0.3.0-261211-8c60aa6
for name in alpine debian; do
    if [ -s "$images/$name.erofs" ]; then continue; fi
    case "$name" in
        alpine) sum=562fe5903b78ff621cb06ba89c16a07a62eb951fbbad3a2873975a09541c28bc ;;
        debian) sum=15c80aff5089bf6cbcd82964bcecafa1bea5086aa526170bcbd4974b947cdf78 ;;
    esac
    fetch_verified "$release/$name.erofs" "$images/$name.erofs" "$sum"
done
if [ ! -s "$vendor/build/disk/kwdata.kwsparse.gz" ]; then
    KW_BUILD="$vendor/build" kernel/build.sh datadisk
    test -s "$vendor/build/disk/kwdata.kwsparse.gz"
fi
