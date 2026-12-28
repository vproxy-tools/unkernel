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
    plutil -extract CFBundleIdentifier raw -o - "$app/Info.plist" >"$log/$1.bundle-id"
    grep -Fxq io.vproxy.unkernel "$log/$1.bundle-id"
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
    grep -E '^START |^VM |^PASS |^RESULT |^BENCH |canary OK|^halt=' "$file"
}
case "$1" in
    ebpf)
        for v in up smp; do
            install_app "$v"
            launch "$v-ebpf" DEVICECTL_CHILD_CHECK=ebpf
            grep -q '^PASS ebpf' "$log/$v-ebpf.log"
            launch "$v-xdp" DEVICECTL_CHILD_CHECK=xdp
            grep -q '^PASS xdp' "$log/$v-xdp.log"
            launch "$v-xsk" DEVICECTL_CHILD_CHECK=xsk
            grep -q '^PASS xsk' "$log/$v-xsk.log"
            if [[ ${KW_TUTORIAL:-0} == 1 ]]; then
                launch "$v-tutorial" DEVICECTL_CHILD_CHECK=tutorial
                grep -q '^PASS tutorial' "$log/$v-tutorial.log"
            fi
        done ;;
    xdp-control)
        for v in up smp; do
            install_app "$v"
            launch "$v-control" DEVICECTL_CHILD_CHECK=xdp-control
            grep -q '^PASS xdp-control' "$log/$v-control.log"
        done ;;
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
            if [[ $v == up ]]; then
                launch isolation DEVICECTL_CHILD_CHECK=isolation
                grep -q '^PASS isolation mapping busy, retained arena and rebuild' "$log/isolation.log"
            fi
            launch "$v-irq" DEVICECTL_CHILD_CHECK=irq
            grep -q '^PASS IRQ cpus=.* busy' "$log/$v-irq.log"
            launch "$v-stop" DEVICECTL_CHILD_CHECK=stop
            grep -q '^PASS stop cpus=' "$log/$v-stop.log"
            launch "$v-syscall" DEVICECTL_CHILD_CHECK=syscall
            grep -q '^BUILTIN host syscalls' "$log/$v-syscall.log"
            grep -q '^PASS syscall' "$log/$v-syscall.log"
            for mode in interfaces ipv6 objects disabled udp udp-denied udp-control events arm-fail blocking epoll \
                    connect tcp close listen-denied accept-denied server datagram io options netns exec smp; do
                launch "$v-kwsock-$mode" DEVICECTL_CHILD_CHECK="kwsock-$mode"
                grep -q "^PASS kwsock-$mode" "$log/$v-kwsock-$mode.log"
                grep -q "^kwsock $mode PASS" "$log/$v-kwsock-$mode.log"
            done
            launch "$v-reset" DEVICECTL_CHILD_RESET=1 DEVICECTL_CHILD_LIFECYCLE=1
            grep -q '^PASS lifecycle' "$log/$v-reset.log"
            for line in '^PASS abi' '(^| )halt=0' 'canary OK'; do
                [[ $(grep -Ec "$line" "$log/$v-reset.log") == 5 ]]
            done
        done
        for mode in order smp4 order4; do
            launch "smp-kwsock-$mode" DEVICECTL_CHILD_CHECK="kwsock-$mode"
            grep -q "^PASS kwsock-$mode" "$log/smp-kwsock-$mode.log"
            grep -q "^kwsock ${mode%4} PASS" "$log/smp-kwsock-$mode.log"
        done
        launch smp-shell DEVICECTL_CHILD_CHECK=shell
        grep -q '^PASS shell' "$log/smp-shell.log"
        for n in {0..3}; do
            launch "smp-$n" DEVICECTL_CHILD_PAD="$n" DEVICECTL_CHILD_CHECK=smp
            grep -q '^PASS smp' "$log/smp-$n.log"
        done
        for residue in 0 16384 32768 49152; do
            grep -qh "residue=$residue" "$log"/smp-?.log
        done ;;
    socket-resume)
        install_app up
        file="$log/socket.log"
        phone=(xcrun devicectl device process launch --device "$UDID")
        DEVICECTL_CHILD_CHECK=isolation DEVICECTL_CHILD_SOCKET_RESUME=1 \
            "${phone[@]}" --console --timeout 120 io.vproxy.unkernel >"$file" 2>&1 &
        pid=$!
        until grep -q '^SWITCH socket' "$file"; do
            if ! kill -0 "$pid" 2>/dev/null; then tail -30 "$file"; exit 1; fi
            sleep .25
        done
        "${phone[@]}" --timeout 10 com.apple.Preferences
        sleep 2
        "${phone[@]}" --timeout 10 io.vproxy.unkernel
        wait "$pid"
        for line in 'BACKGROUND socket' 'FOREGROUND socket' 'RESUMED socket' \
                    'PASS isolation' 'RESULT 0' 'halt=0'; do
            grep "^$line" "$file"
        done
        grep 'canary OK' "$file" ;;
    dns)
        install_app dns
        launch loader DEVICECTL_CHILD_CHECK=kwfile-loader
        grep -q '^PASS file cpus=1 mode=loader' "$log/loader.log"
        launch dns DEVICECTL_CHILD_CHECK=kwsock-dns
        grep -q '^PASS kwsock-dns' "$log/dns.log"
        grep -q '^HOST DNS port=' "$log/dns.log"
        grep -q 'status=0 output=kw-ok-42' "$log/dns.log" ;;
    file)
        install_app irq-fail
        for mode in early irq-fail alloc fallback; do
            launch "$mode" DEVICECTL_CHILD_CHECK="kwfile-$mode"
            grep -q "^PASS file cpus=1 mode=$mode" "$log/$mode.log"
        done
        for v in up smp; do
            install_app "$v"
            cpus=1
            if [[ $v == smp ]]; then cpus=2; fi
            for mode in bench-udp bench-tcp bench-read bench-write \
                file disabled both wait delivery cancel full paths no-chdir no-open read stat-only no-read no-stat \
                readdir no-readdir copy large append write-errors no-write no-create no-truncate attrs no-chmod no-chown \
                move no-mkdir no-unlink no-rename inherit mix-append mix-close mix-recv fault cpu0-fault \
                cpu0-wait cpu0-delivery cpu0-mix-append cpu0-mix-close cpu0-mix-recv; do
                if [[ $v == up && $mode == cpu0-* ]]; then continue; fi
                launch "$v-$mode" DEVICECTL_CHILD_CHECK="kwfile-$mode"
                grep -q "^PASS file cpus=$cpus mode=$mode" "$log/$v-$mode.log"
            done
            # Stop with a file worker still held. The VM cannot print
            # a normal shutdown report on this path.
            for mode in stop mix-stop cpu0-mix-stop; do
                if [[ $v == up && $mode == cpu0-* ]]; then continue; fi
                DEVICECTL_CHILD_CHECK="kwfile-$mode" xcrun devicectl device process launch \
                    --console --device "$UDID" --timeout 120 io.vproxy.unkernel >"$log/$v-$mode.log" 2>&1
                grep "^PASS file cpus=$cpus mode=$mode" "$log/$v-$mode.log"
                grep '^RESULT 0' "$log/$v-$mode.log"
            done
        done ;;
    irq-fail)
        install_app irq-fail
        launch irq-fail DEVICECTL_CHILD_CHECK=kwsock-irq-fail
        grep -q '^PASS kwsock-irq-fail' "$log/irq-fail.log"
        grep -q 'TEST IRQ installation rejected' "$log/irq-fail.log"
        launch early-close DEVICECTL_CHILD_CHECK=kwsock-early-close
        grep -q '^PASS kwsock-early-close' "$log/early-close.log"
        grep -q 'TEST CLOSE_DONE before wait' "$log/early-close.log" ;;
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
