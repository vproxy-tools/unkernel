#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
# UDID=... hosts/ios/device.sh I1
set -euo pipefail
cd "$(dirname "$0")/../../native/build/ios"
: "${UDID:?Set UDID to the test iPhone}"
log="$PWD/${1:?test stage}-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$log"
install_app() {
    local app="$1/Derived/Build/Products/Debug-iphoneos/unkernel.app"
    codesign --verify --strict --deep "$app"
    cp "$1/hashes.txt" "$log/$1.hashes"
    xcrun devicectl device install app --device "$UDID" --timeout 90 "$app" >"$log/$1.install"
}
launch() {
    local file="$log/$1.log"
    shift
    if ! env "$@" xcrun devicectl device process launch --console --device "$UDID" \
            --timeout 90 io.vproxy.unkernel >"$file" 2>&1 ||
        ! grep -q '^START model=' "$file" || ! grep -q '^RESULT 0' "$file" ||
        ! grep -q 'canary OK' "$file" || ! grep -q '^halt=0' "$file"; then
        tail -30 "$file"
        exit 1
    fi
    grep -E '^START |^VM |^PASS |^RESULT |canary OK|^halt=' "$file"
}
case "$1" in
    I1)
        install_app up
        for n in {0..6}; do
            mode=abi
            if (( n % 4 >= 2 )); then mode=shell; fi
            launch "up-$n" DEVICECTL_CHILD_RAM_MIB=$((256 + 256 * (n % 2))) DEVICECTL_CHILD_CHECK="$mode"
            grep -q "^PASS $mode" "$log/up-$n.log"
        done ;;
    *) exit 2 ;;
esac
echo "$log"
