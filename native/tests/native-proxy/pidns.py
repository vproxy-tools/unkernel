# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Verify flat Level-1 PIDNS mapping, Guest/Native PID/TID alignment,
unprivileged cred invariants, PID 1 direct/takeover, multi-PIDNS,
cross-family & Native->EMU kill, and event-driven kill -9 reclaim."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

out = Path(__file__).resolve().parents[2] / 'build/native-proxy'


def read_param(name):
    return int(Path(f'/sys/module/unkernel/parameters/{name}').read_text().strip())


def run_guest(cpus, root, script, timeout=60):
    kernel = 'vmlinux-smp.elf' if cpus > 1 else 'vmlinux.elf'
    cmd = [
        out / 'unkernel', '--dll', out / 'build/Release/libunkernel.so',
        '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
        '--cpus', str(cpus), '--distro', 'none', '--user', 'root',
        '--syscall-mount', f'{root}/rx:/rx:rx',
        '--syscall-mount', f'{root}/plain:/plain:r',
        '--timeout', f'{timeout}s', '--no-net', '--exec', script,
    ]
    return subprocess.run(cmd, capture_output=True, timeout=timeout + 15)


def check_basic_and_scenarios(cpus):
    from limits import counters, idle
    idle()
    before = counters(('pidns_active', 'pidns_created', 'pidns_reclaimed',
                       'pid1_takeovers', 'set_tid_collisions'))
    assert before['pidns_active'] == 0, before

    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        (root / 'rx').mkdir()
        (root / 'plain').mkdir()
        shutil.copy(out / 'pidns-native', root / 'rx/pidns-native')
        shutil.copy(out / 'pidns-emu', root / 'plain/pidns-emu')
        (root / 'rx/bad-elf').write_bytes(b'NOT_AN_ELF_FILE')
        os.chmod(root / 'rx/bad-elf', 0o755)

        script = r"""
set -ex
# 1. P1: Exact PID/TID alignment (EMU shell -> Native -> threads -> forked child)
sh -c 'exec /rx/pidns-native align $$ '"$$"

# 2. P2: Cross-family same-pidns Native->Native kill & Anchor immunity
mkfifo /tmp/f_nat
/rx/pidns-native kill-receiver > /tmp/f_nat &
NPID=$!
exec 3< /tmp/f_nat
dd bs=4 count=1 <&3 of=/dev/null 2>/dev/null
/rx/pidns-native kill-sender "$NPID" 3<&-
dd bs=1 count=1 <&3 of=/dev/null 2>/dev/null
exec 3<&-
wait "$NPID"

# 3. P2: Native -> EMU kill in same Guest pidns
mkfifo /tmp/f_emu
/plain/pidns-emu kill-receiver > /tmp/f_emu &
EPID=$!
exec 3< /tmp/f_emu
dd bs=4 count=1 <&3 of=/dev/null 2>/dev/null
/rx/pidns-native kill-sender "$EPID" 3<&-
dd bs=1 count=1 <&3 of=/dev/null 2>/dev/null
exec 3<&-
wait "$EPID"

# 4. P1: kill -9 event-driven reclaim (must reclaim pidns immediately on SIGKILL)
mkfifo /tmp/f_k9
/rx/pidns-native sleep-kill9 > /tmp/f_k9 &
KPID=$!
# Wait until Native process writes its 4-byte PID to fifo
dd if=/tmp/f_k9 bs=4 count=1 of=/dev/null 2>/dev/null
kill -9 "$KPID"
wait "$KPID" || true

# 5. P2: Scenario B (direct PID 1), Scenario C (uk-pid1 takeover + rollback), Multi-PIDNS
/plain/pidns-emu run-scenarios /rx/pidns-native /plain/pidns-emu /rx/bad-elf

for i in 1 2 3 4 5 6 7 8 9 10; do
    if ! grep -q '[1-9]' /proc/kw_native_stats; then break; fi
    sleep 0.1
done
cat /proc/kw_native_stats
"""
        res = run_guest(cpus, root, script)
        (out / f'pidns-{cpus}.log').write_bytes(res.stdout + res.stderr)
        if res.returncode != 0:
            raise AssertionError((res.returncode, res.stdout.decode(errors='replace'),
                                  res.stderr.decode(errors='replace')[-2000:]))
        text = res.stdout.decode(errors='replace')
        for marker in ('PASS-ALIGN', 'PASS-SCENARIO-B', 'PASS-SCENARIO-C', 'PASS-MULTI-PIDNS'):
            assert marker in text, (marker, text, res.stderr.decode(errors='replace')[-1500:])
        assert 'tasks 0\nslots 0\nbuffers 0\npending 0\nruntime_objects 0\n' in text, text

    idle()
    after = counters(('pidns_active', 'pidns_created', 'pidns_reclaimed',
                      'pid1_takeovers', 'set_tid_collisions'))
    assert after['pidns_active'] == 0, after
    created = after['pidns_created'] - before['pidns_created']
    reclaimed = after['pidns_reclaimed'] - before['pidns_reclaimed']
    takeovers = after['pid1_takeovers'] - before['pid1_takeovers']
    collisions = after['set_tid_collisions'] - before['set_tid_collisions']
    assert created >= 5 and created == reclaimed, (created, reclaimed, after)
    assert takeovers == 1, (takeovers, after)
    assert collisions == 0, (collisions, after)
    print(f'PASS pidns (cpus={cpus}) created={created} reclaimed={reclaimed} '
          f'takeovers={takeovers} collisions={collisions}')


def check_host_cred_and_anchor_invariants():
    """Inspect live Host /proc/<pid>/status of both uk-pid1 Anchor and Native
    process while running inside Unkernel: verify Threads=1 for uk-pid1,
    CapEff=0, CapPrm=0, NoNewPrivs=1, and pidns_active==1 reuse across 2 trees."""
    from limits import idle
    idle()
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        (root / 'rx').mkdir()
        (root / 'sync').mkdir()
        shutil.copy(out / 'pidns-native', root / 'rx/pidns-native')

        script = r"""
set -e
mkfifo /tmp/f1 /tmp/f2
/rx/pidns-native sleep-kill9 > /tmp/f1 &
P1=$!
/rx/pidns-native sleep-kill9 > /tmp/f2 &
P2=$!
dd if=/tmp/f1 bs=4 count=1 of=/dev/null 2>/dev/null
dd if=/tmp/f2 bs=4 count=1 of=/dev/null 2>/dev/null
echo ready > /sync/ready
while [ ! -f /sync/done ]; do
    sleep 0.05
done
kill -9 "$P1" "$P2" 2>/dev/null || true
wait "$P1" "$P2" 2>/dev/null || true
"""
        kernel = 'vmlinux.elf'
        cmd = [
            out / 'unkernel', '--dll', out / 'build/Release/libunkernel.so',
            '--kernel', out / kernel, '--initrd', out.parent / 'base.cpio',
            '--cpus', '1', '--distro', 'none', '--user', 'root',
            '--syscall-mount', f'{root}/rx:/rx:rx',
            '--syscall-mount', f'{root}/sync:/sync:rw',
            '--timeout', '30s', '--no-net', '--exec', script,
        ]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        checked = False
        try:
            deadline = time.monotonic() + 20.0
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    break
                if (root / 'sync/ready').exists():
                    # Both P1 and P2 are alive in the SAME Guest init_pid_ns -> pidns_active MUST be 1!
                    assert read_param('pidns_active') == 1, read_param('pidns_active')
                    # Inspect all Host children of unkernel (uk-pid1 + P1 + P2)!
                    children = []
                    for entry in Path('/proc').iterdir():
                        if not entry.name.isdigit():
                            continue
                        try:
                            st = (entry / 'status').read_text()
                        except OSError:
                            continue
                        fields = {}
                        for ln in st.splitlines():
                            if ':' in ln:
                                k, v = ln.split(':', 1)
                                fields[k.strip()] = v.strip()
                        if fields.get('PPid') == str(proc.pid):
                            children.append((int(entry.name), fields))
                    # Expect 1 Anchor (uk-pid1) + 2 Native children (pidns-native)
                    anchors = [c for c in children if c[1].get('Name') == 'uk-pid1']
                    natives = [c for c in children if c[1].get('Name') == 'pidns-native']
                    assert len(anchors) == 1, (anchors, children)
                    assert len(natives) == 2, (natives, children)
                    for pid, fields in anchors + natives:
                        assert fields.get('CapEff') == '0000000000000000', (pid, fields)
                        assert fields.get('CapPrm') == '0000000000000000', (pid, fields)
                        assert fields.get('NoNewPrivs') == '1', (pid, fields)
                    assert anchors[0][1].get('Threads') == '1', anchors[0]
                    checked = True
                    (root / 'sync/done').write_text('1')
                    break
                time.sleep(0.05)
            proc.wait(timeout=15)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
        assert checked, ('did not reach /sync/ready', proc.stdout.read(), proc.stderr.read())
        assert proc.returncode == 0, proc.stderr.read()
    idle()
    assert read_param('pidns_active') == 0
    print('PASS pidns host invariants (reuse pidns_active=1, uk-pid1 Threads=1, CapEff=0/CapPrm=0/NNP=1)')


def check_nested_zero_collision():
    """P3: U0 launches U1 (PID P); U1 launches Native processes inside U1's own
    flat Level-1 pidns while U0 launches P+1, P+2, P+3 concurrently -> zero
    outer PID collision (set_tid_collisions == 0) and alignment in both layers."""
    from limits import counters, idle
    idle()
    before = counters(('pidns_active', 'pidns_created', 'pidns_reclaimed', 'set_tid_collisions'))
    assert before['pidns_active'] == 0, before

    with tempfile.TemporaryDirectory() as folder:
        share = Path(folder)
        shutil.copy2(out / 'unkernel', share / 'unkernel')
        shutil.copy2(out / 'build/Release/libunkernel.so', share / 'libunkernel.so')
        shutil.copy2(out / 'vmlinux.elf', share / 'vmlinux.elf')
        shutil.copy2(out.parent / 'base.cpio', share / 'base.cpio')
        shutil.copy2(out / 'pidns-native', share / 'pidns-native')

        (share / 'inner.sh').write_text(
            'set -e\n'
            'sh -c \'exec /u/pidns-native align $$ \'$$\n'
            'sh -c \'exec /u/pidns-native align $$ \'$$\n'
            'echo INNER_ALIGN_OK\n'
        )
        outer_script = (
            'set -e\n'
            '/u/unkernel --kernel /u/vmlinux.elf --initrd /u/base.cpio '
            '--distro none --user root --cpus 1 --memory 128 --no-net --timeout 40s '
            '--syscall-mount /u:/u:rx '
            '--exec "sh /u/inner.sh" &\n'
            'U1PID=$!\n'
            # Immediately launch 5 Native processes in U0 taking P+1..P+5 while U1 is active!
            'for i in 1 2 3 4 5; do\n'
            '    sh -c \'exec /u/pidns-native align $$ \'$$\n'
            'done\n'
            'wait "$U1PID"\n'
            'echo OUTER_NEST_COLLISION_ZERO_OK\n'
        )
        cmd = [
            str(share / 'unkernel'),
            '--kernel', str(share / 'vmlinux.elf'),
            '--initrd', str(share / 'base.cpio'),
            '--distro', 'none', '--user', 'root', '--cpus', '1',
            '--memory', '384', '--no-net', '--timeout', '60s',
            '--syscall-mount', f'{share}:/u:rx',
            '--exec', outer_script,
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=75)
        (out / 'pidns-nest.log').write_text(res.stdout + res.stderr)
        if res.returncode != 0 or 'INNER_ALIGN_OK' not in res.stdout or 'OUTER_NEST_COLLISION_ZERO_OK' not in res.stdout:
            raise AssertionError((res.returncode, res.stdout[-2000:], res.stderr[-2000:]))

    idle()
    after = counters(('pidns_active', 'pidns_created', 'pidns_reclaimed', 'set_tid_collisions'))
    assert after['pidns_active'] == 0, after
    assert after['pidns_created'] - before['pidns_created'] == after['pidns_reclaimed'] - before['pidns_reclaimed'], after
    assert after['set_tid_collisions'] == before['set_tid_collisions'], after
    print('PASS pidns nested U0->U1 zero outer PID collision & dual-layer alignment')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cpus', type=int, choices=(1, 2))
    args = parser.parse_args()
    check_host_cred_and_anchor_invariants()
    for c in ([args.cpus] if args.cpus else (1, 2)):
        check_basic_and_scenarios(c)
    if not args.cpus:
        check_nested_zero_collision()
