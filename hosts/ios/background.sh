#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
# The app signals readiness after boot and each workload starts.
set -euo pipefail
log=$1
launch=(xcrun devicectl device process launch --device "$UDID")
DEVICECTL_CHILD_CHECK=background "${launch[@]}" --timeout 150 --console io.vproxy.unkernel >"$log" 2>&1 &
pid=$!
for phase in idle cpu io; do
    until grep -q "^SWITCH $phase" "$log"; do
        if ! kill -0 "$pid" 2>/dev/null; then tail -30 "$log"; exit 1; fi
        sleep .25
    done
    "${launch[@]}" --timeout 10 com.apple.Preferences
    sleep 2
    "${launch[@]}" --timeout 10 io.vproxy.unkernel
done
wait "$pid"
for line in '^BACKGROUND' '^FOREGROUND'; do
    [[ $(grep -c "$line" "$log") == 3 ]]
done
for line in 'canary OK' 'halt=0'; do
    [[ $(grep -c "$line" "$log") == 4 ]]
done
grep -q '^PASS background' "$log"
grep -q '^RESULT 0' "$log"
