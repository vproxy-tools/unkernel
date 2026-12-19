#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
# UDID=... hosts/ios/device.sh I1
set -euo pipefail
cd "$(dirname "$0")/../../native/build/ios"
: "${UDID:?Set UDID to the test iPhone}"
log="${IOS_RESULTS:-$PWD}/${1:?test stage}-$(date +%Y%m%d-%H%M%S)"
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
            --timeout "${RUN_TIMEOUT:-160}" io.vproxy.unkernel >"$file" 2>&1 ||
        ! grep -q '^START model=' "$file" || ! grep -q '^RESULT 0' "$file" ||
        ! grep -q 'canary OK' "$file" || ! grep -Eq '(^| )halt=0' "$file"; then
        tail -30 "$file"
        exit 1
    fi
    grep -E '^START |^VM |^PASS |^RESULT |canary OK|^halt=' "$file"
}
case "$1" in
    I1)
        export DEVICECTL_CHILD_REPORT=off
        install_app up
        for n in {0..6}; do
            mode=abi
            if (( n % 4 >= 2 )); then mode=shell; fi
            launch "up-$n" DEVICECTL_CHILD_RAM_MIB=$((256 + 256 * (n % 2))) DEVICECTL_CHILD_CHECK="$mode"
            grep -q "^PASS $mode" "$log/up-$n.log"
            grep -q '^STATS batches=0 bytes=0' "$log/up-$n.log"
        done ;;
    I2)
        export DEVICECTL_CHILD_REPORT=off
        for v in up smp; do
            install_app "$v"
            launch "$v-reset" DEVICECTL_CHILD_RESET=1 DEVICECTL_CHILD_LIFECYCLE=1
            grep -q '^PASS lifecycle' "$log/$v-reset.log"
            for line in '^PASS abi' '(^| )halt=0' 'canary OK'; do
                [[ $(grep -Ec "$line" "$log/$v-reset.log") == 5 ]]
            done
        done
        for n in {0..3}; do
            launch "smp-$n" DEVICECTL_CHILD_PAD="$n" DEVICECTL_CHILD_CHECK=smp
            grep -q '^PASS smp' "$log/smp-$n.log"
        done
        for residue in 0 16384 32768 49152; do
            grep -qh "residue=$residue" "$log"/smp-?.log
        done ;;
    no-report)
        install_app no-report
        launch no-report DEVICECTL_CHILD_CHECK=scatter
        grep -q '^STATS batches=0 bytes=0' "$log/no-report.log" ;;
    I3)
        for v in up smp; do
            install_app "$v"
            launch "$v-partial" DEVICECTL_CHILD_CHECK=scatter DEVICECTL_CHILD_REPORT=partial
            grep -q 'injected=1' "$log/$v-partial.log"
        done
        for mode in map observe off; do
            launch "$mode" DEVICECTL_CHILD_RAM_MIB=512 DEVICECTL_CHILD_CHECK=scatter DEVICECTL_CHILD_REPORT="$mode"
        done
        launch cluster DEVICECTL_CHILD_RAM_MIB=512 DEVICECTL_CHILD_CHECK=cluster
        DEVICECTL_CHILD_CHECK=scatter DEVICECTL_CHILD_REPORT=lost \
            xcrun devicectl device process launch --console --device "$UDID" \
            --timeout 60 io.vproxy.unkernel >"$log/lost.log" 2>&1
        grep -q '^START model=' "$log/lost.log"
        grep -q 'PASS lost mapping stopped VM' "$log/lost.log"
        grep -q '^RESULT 0' "$log/lost.log"
        python3 ../../../hosts/ios/compare.py "$log" | tee "$log/metrics.txt" ;;
    I5)
        install_app app
        RUN_TIMEOUT=2250 launch stress DEVICECTL_CHILD_CHECK=stress
        RUN_TIMEOUT=300 launch cycles DEVICECTL_CHILD_CHECK=cycles
        python3 ../../../hosts/ios/endurance.py "$log" | tee "$log/metrics.txt" ;;
    I4)
        export DEVICECTL_CHILD_UK_TEST_ALPINE_HOST="${UK_TEST_ALPINE_HOST:-}"
        install_app app
        printf '%s\n' 'ui 128 MiB 1 CPU x2 -> 256 MiB 2 CPUs x2 -> 64 MiB 1 CPU' 'background 512 MiB 2 CPUs x4' >"$log/settings.txt"
        for mode in write deny allow mixed ui read public; do
            launch "$mode" DEVICECTL_CHILD_CHECK="$mode"
            file="$log/$mode.log"
            grep -q "^PASS $mode" "$file"
            expected="0"
            if [[ $mode == ui ]]; then expected="2 0 2 0 0"; fi
            [[ $(grep -c 'canary OK' "$file") == $(wc -w <<<"$expected" | tr -d ' ') ]]
            [[ $(grep -Eo 'halt=-?[0-9]+' "$file" | cut -d= -f2 | paste -sd ' ' -) == "$expected" ]]
            awk '/^LOADED Kernel/{k=NR} /^INITIALIZED Go/{g=NR} END{exit !(k && k < g)}' "$file"
        done
        bash ../../../hosts/ios/background.sh "$log/background.log" ;;
    *) exit 2 ;;
esac
echo "$log"
