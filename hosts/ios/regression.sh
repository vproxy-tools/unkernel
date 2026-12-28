#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
# Run from macOS with the native dependencies, Xcode, xcodegen, an authorized
# iPhone and a development profile. TEAM=... UDID=... hosts/ios/regression.sh
# Set IOS_I5=1 to include the 30-minute endurance and restart tests.
# Set WINDOWS_RESULTS to the output directory of desktop.sh on Windows.
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${TEAM:?Set the development team ID}" "${UDID:?Set the test iPhone UDID}"
src="$PWD/hosts/ios"
out="$PWD/native/build/ios"
export IOS_RESULTS="$out/results-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$IOS_RESULTS"
archive() {
    local status=$?
    if (( status )); then echo "FAILED during $step" >>"$IOS_RESULTS/results.txt"; fi
    tar -C "$out" -czf "$IOS_RESULTS.tar.gz" "$(basename "$IOS_RESULTS")"
    echo "$IOS_RESULTS.tar.gz"
}
step=configuration
trap archive EXIT
run() {
    step=$1
    shift
    echo "Running $step"
    "$@" 2>&1 | tee "$IOS_RESULTS/$step.log"
    echo "$step PASS" >>"$IOS_RESULTS/results.txt"
}
{
    git rev-parse HEAD
    git status --short
    xcodebuild -version
    xcodegen --version
    xcrun --sdk iphoneos --show-sdk-version
    go version
    native/linux-arm64.sh exec bash -ec 'clang --version; zig version'
} >"$IOS_RESULTS/build.txt"
export CAPACITY_MIB=4096
run fixtures native/linux-arm64.sh fixtures
run kernel native/linux-arm64.sh exec bash -ec '
    for variant in native native-smp; do
        kernel/build.sh "$variant"
        cp "$KW_BUILD/$variant/.config" "native/build/$variant.config"
    done
    KW_PAGE_REPORTING=0 kernel/build.sh native
    cp "$KW_BUILD/native/.config" native/build/no-report.config'
cp native/build/linux-arm64/{vmlinux.elf,vmlinux-smp.elf,no-report-vmlinux.elf,base.cpio} native/build/
cp native/build/linux-arm64/{native,native-smp,no-report}.config "$IOS_RESULTS/"
for variant in up smp no-report app; do
    run "$variant-build" "$src/build.sh" "$variant" --reuse-elf
    mkdir "$IOS_RESULTS/$variant"
    cp "$out/$variant"/{hashes.txt,kernel_image.h,dependencies.txt,xcode.log} "$IOS_RESULTS/$variant/"
done
for stage in I1 I2 no-report I3 I4; do
    run "$stage" "$src/device.sh" "$stage"
done
if [[ ${IOS_I5:-0} == 1 ]]; then
    run I5 "$src/device.sh" I5
else
    echo "I5 NOT RUN (set IOS_I5=1 to include endurance)" >>"$IOS_RESULTS/results.txt"
fi
run macOS "$src/desktop.sh" host
run Linux "$src/desktop.sh" docker
step=Windows
if [[ -n ${WINDOWS_RESULTS:-} ]]; then
    cp -R "$WINDOWS_RESULTS" "$IOS_RESULTS/Windows"
    for target in dll node go test-c test test-go; do
        grep -qx "$target PASS" "$IOS_RESULTS/Windows/results.txt"
    done
    cmp "$IOS_RESULTS/Windows/revision.txt" <(git rev-parse HEAD)
    echo "Windows PASS" >>"$IOS_RESULTS/results.txt"
else
    echo "Windows NOT RUN" | tee -a "$IOS_RESULTS/results.txt"
fi
