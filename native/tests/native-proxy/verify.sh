#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
# Linux only. Supply the native UP/SMP kernels in native/build/native-proxy/
# and base.cpio in native/build/. Build as a regular user, then run the
# suite as the authorized runtime user with unkernel already loaded.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
out=$root/native/build/native-proxy
cd "$root"

case ${1:-} in
    --build)
        bash "$here/build.sh"
        mkdir -p "$out/ipc"
        cc -static -O2 -Wall -Wextra -Werror "$here/ipc.c" -o "$out/ipc/native"
        "${ZIG:-zig}" cc -target aarch64-linux-musl -static -O2 -Wall -Wextra -Werror "$here/ipc.c" -o "$out/ipc/emu"
        for suite in libc dynamic files paths file-ops compat maps sockets socket-options socket-signals \
                     waits messages interfaces rights rights-exec runtime-dup process unshare \
                     splice file-hold reexec exec-emu child-emu exec-shared emu-signals emu-groups pidns; do
            bash "$here/build-$suite.sh"
        done
        cc -O2 -Wall -Wextra -Werror "$here/emu-pidfd.c" -o "$out/emu-pidfd-native"
        "${ZIG:-zig}" cc -target aarch64-linux-musl -static -O2 -Wall -Wextra -Werror \
            "$here/emu-pidfd.c" -o "$out/emu-pidfd"
        cc -O2 -Wall -Wextra -Werror "$here/map-lifetime.c" -o "$out/map-lifetime"
        cc -O2 -Wall -Wextra -Werror -pthread "$here/wait-lifetime.c" -o "$out/wait-lifetime"
        cc -O2 -Wall -Wextra -Werror -pthread "$here/process-races.c" -o "$out/process-races"
        cc -O2 -Wall -Wextra -Werror -static "$here/stage-exec.c" -o "$out/stage-exec"
        cc -O2 -Wall -Wextra -Werror -pthread "$here/exec-threads.c" -o "$out/exec-threads"
        cc -O2 -Wall -Wextra -Werror "$here/exec-lifetime.c" -o "$out/exec-lifetime"
        cc -O2 -Wall -Wextra -Werror -Iinclude "$here/waiter-registration.c" -o "$out/waiter-registration"
        cc -O2 -Wall -Wextra -Werror "$here/waiter-lifetime.c" -o "$out/waiter-lifetime"
        cc -O2 -Wall -Wextra -Werror -pthread -Iinclude "$here/signal-session.c" -o "$out/signal-session"
        cc -O2 -Wall -Wextra -Werror -Iinclude "$here/queue-session.c" -o "$out/queue-session"
        cc -static -O2 -Wall -Wextra -Werror -pthread -Iinclude "$here/exchange-session.c" -o "$out/exchange-session"
        cc -static -O2 -Wall -Wextra -Werror -Iinclude "$here/ukn-relay-r2.c" -o "$out/ukn-relay-r2"
        cc -O2 -Wall -Wextra -Werror -pthread "$here/pressure.c" -o "$out/pressure"
        for helper in nest-workload eventfd-term high-threads nested-nonroot-check; do
            cc -O2 -Wall -Wextra -Werror -pthread -Iinclude "$here/$helper.c" -o "$out/$helper"
        done
        cc -O2 -Wall -Wextra -Werror -pthread "$here/signal-exec.c" -o "$out/signal-exec"
        "${ZIG:-zig}" cc -target aarch64-linux-musl -static -O2 -Wall -Wextra -Werror -pthread \
            "$here/signal-exec.c" -o "$out/signal-exec-emu"
        (cd hosts/go && CGO_ENABLED=1 go build -o "$out/unkernel" ./cmd/unkernel)
        exit 0 ;;
    '') ;;
    *) echo "usage: bash $0 [--build]" >&2; exit 2 ;;
esac

test -r /proc/unkernel
ulimit -c 0
export PYTHONDONTWRITEBYTECODE=1
# The tests compare deltas of module-wide counters. Run one suite per host.
"$out/waiter-registration"
timeout 20 "$out/signal-session" "$out/app"
timeout 20 "$out/queue-session" "$out/queue-reader"
timeout 20 "$out/exchange-session"
timeout 20 "$out/ukn-relay-r2"
python3 -B "$here/threads.py" --direct
for suite in files paths file-ops compat ipc maps map-lifetime sockets socket-options socket-signals \
             waits wait-lifetime messages rights rights-exec runtime-dup process process-races \
             unshare splice reexec exec-lifetime exec-emu child-emu exec-shared waiter-lifetime \
             exec-threads stage-exec emu-signals emu-groups emu-pidfd signal-exec pidns parallel \
             mount threads limits libc dynamic native-lib pressure; do
    echo "Running $suite"
    python3 -B "$here/$suite.py"
done
(
    cd "$out/hold-export"
    for mode in wait delivery cpu0-wait cpu0-delivery full cancel ring fault stop; do
        log="$out/hold-$mode.log"
        timeout 150 "$out/build/Release/uk_file_test" "$out/vmlinux.elf" "$out/vmlinux-smp.elf" \
            "$out/hold.cpio" unused "native-$mode" >"$log" 2>&1 || { tail -c 1600 "$log"; exit 1; }
        grep -Fx "PASS native file cpus=2 mode=$mode" "$log" >/dev/null
        if [[ $mode != cpu0-* ]]; then
            grep -Fx "PASS native file cpus=1 mode=$mode" "$log" >/dev/null
        fi
        grep '^PASS native file' "$log"
    done
)
if [[ -d "$out/clients" ]]; then
    python3 -B "$here/interfaces.py" --clients "$out/clients"
else
    echo "DNS clients unavailable in $out/clients. Running interface checks only."
    python3 -B "$here/interfaces.py"
fi
bash "$here/check.sh" "$out/vmlinux.elf" "$out/vmlinux-smp.elf"
cd "$here"
python3 -B - <<'PY'
from limits import counters, idle

idle()
transport = counters(('waiting_space', 'awaiting_replies', 'queued_controls', 'queued_requests',
                      'active_windows', 'pool_bytes', 'private_bytes', 'cached_bytes'))
assert not any(transport.values()), transport
counts = counters(('bindings', 'sessions', 'pending_requests', 'streams', 'active_maps',
                   'pidns_active', 'pidns_created', 'pidns_reclaimed',
                   'pid1_takeovers', 'set_tid_retries', 'set_tid_collisions',
                   'guest_maps', 'guest_faults', 'guest_drops',
                   'guest_installs', 'guest_closes', 'runtime_opens', 'runtime_closes',
                   'thread_creates', 'thread_reports', 'thread_failures', 'cancellations',
                   'reexecs', 'reexec_failures', 'reexec_emu', 'emu_waits', 'guest_signals'))
assert counts['runtime_opens'] == counts['runtime_closes'], counts
assert counts['pidns_active'] == 0 and counts['pidns_created'] == counts['pidns_reclaimed'], counts
print('PASS all native proxy checks', counts)
PY
