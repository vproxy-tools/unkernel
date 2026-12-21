# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Contend on one Host context and consume its coalesced events in small batches."""
from concurrent.futures import ThreadPoolExecutor
import ctypes as c
import faulthandler
from queue import Queue
import socket
import threading
import time

from events import CLOSED, IN, INIT, OUT, READY, VM, arm, monitor, request, wait_contexts
from handles import MANY, RING_SIZE, Address, allow_many_handles, create, inspect, lib, load, ptr, u32

CREATE, ARM = 1, 14
WORKERS, ROUNDS = 8, 16
starts = lib.uk_host_socket_starts
starts.argtypes, starts.restype = [ptr, u32], c.c_int32


def startup(vm, pool):
    def race(call, requests):
        barrier = threading.Barrier(WORKERS, timeout=5)

        def attempt(req):
            barrier.wait()
            return call(vm.ctx, req)

        results = list(pool.map(attempt, requests))
        # Late arrivals can observe an already initialized provider.
        assert -115 in results and set(results) <= {-115, 0}
        vm.take(INIT)
        for req, rc in zip(requests, results):
            if rc == -115:
                assert not req.result_token and call(vm.ctx, req) == 0

    assert starts(vm.ctx, CREATE) == starts(vm.ctx, ARM) == 0
    reqs = [request(CREATE, addr=Address(2), type=2) for _ in range(WORKERS)]
    race(lib.uk_host_socket_create, reqs)
    tokens = [r.result_token for r in reqs]
    assert all(tokens) and len(set(tokens)) == inspect(vm.ctx, 0) == WORKERS
    assert starts(vm.ctx, CREATE) == 1 and starts(vm.ctx, ARM) == monitor(vm.ctx) == 0
    reqs = [request(ARM, token, flags=IN | OUT) for token in tokens]
    race(arm, reqs)
    assert all(r.seq and r.mask == OUT for r in reqs)
    assert starts(vm.ctx, ARM) == monitor(vm.ctx) == 1 and len(vm.masks) == 2
    return tokens


def register(vm, token):
    req = request(ARM, token, flags=IN | OUT)
    assert arm(vm.ctx, req) == 0 and req.mask == OUT and req.seq
    return vm.bind(token)


def receive(vm, token, expected):
    buf = c.create_string_buffer(len(expected))
    req = request(10, token, output=c.addressof(buf), length=len(buf))
    assert lib.uk_host_socket_recv(vm.ctx, req) == len(expected)
    assert buf.raw == expected and req.mask == OUT
    return req.seq


def backlog(vm, pool, tokens):
    tokens.extend(create(vm.ctx, 2) for _ in range(MANY - len(tokens)))
    assert len(set(tokens)) == inspect(vm.ctx, 0) == MANY
    addresses = {t: register(vm, t) for t in tokens}
    consume = set(tokens[::3])
    before = len(vm.masks)

    def queue(token, generation=0):
        data = bytes([generation]) + token.to_bytes(8, 'little')
        assert peer.sendto(data, addresses[token]) == len(data)
        probe = request(11, token)
        deadline = time.monotonic() + 5
        while (n := lib.uk_host_socket_readable_bytes(vm.ctx, probe)) == 0:
            assert time.monotonic() < deadline
            time.sleep(0.001)
        assert n == len(data) and probe.mask == IN | OUT
        if not generation and token in consume:
            # The data has gone but the rising edge still needs delivery.
            return receive(vm, token, data), OUT, None
        return probe.seq, IN | OUT, data

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
        peer.bind(('127.0.0.1', 0))
        expected = dict(zip(tokens, pool.map(queue, tokens)))
        vm.wait()
        ring = vm.ctx.events
        ring.wait_count(RING_SIZE)
        assert load(ring.waiting) == 1 and load(ring.tail) < load(ring.head)
        assert not load(ring.armed) and not ring.kicks
        held = {}
        pages = 0
        while expected:
            events = ring.read(3)
            assert len(events) == min(3, len(expected))
            for ev in events:
                seq, mask, data = expected.pop(ev.token)
                assert ev.kind == READY and ev.edges == IN
                # Already published edges predate the synchronous receive.
                # Unpublished ones can carry its newer empty snapshot.
                assert ev.mask == (IN | OUT if ev.seq < seq else mask)
                if data:
                    assert receive(vm, ev.token, data) > ev.seq
                held[ev.token] = ev
            assert ring.more == bool(expected)
            pages += 1
            if pages == 1:
                # Refill just the delivered records while other records are
                # still queued. Reading the backlog needs no second IRQ.
                for ev in events:
                    expected[ev.token] = queue(ev.token, 1)
                    assert expected[ev.token][0] > ev.seq
        assert ring.kicks and not ring.count() and not load(ring.waiting)
        assert len(vm.masks) == before + 1 and len(held) == len(tokens)
        return held, pages


def retire(vm, pool, tokens):
    def close(token):
        rc = lib.uk_host_socket_close(vm.ctx, request(3, token))
        assert rc in (0, 1) and inspect(vm.ctx, token) == -9
        return rc

    pending = {t for t, rc in zip(tokens, pool.map(close, tokens)) if rc}
    while pending:
        for ev in vm.events(2):
            assert ev.kind == CLOSED and not (ev.mask or ev.edges or ev.seq)
            pending.remove(ev.token)
    assert not vm.ctx.events.more and not vm.ctx.events.count()


def exchange(vm, pool, tokens, held):
    # Keep a delivered event across close. Its token must stay invalid
    # even while the replacement is busy receiving.
    old = tokens[:WORKERS]
    retire(vm, pool, old)
    replacements = [create(vm.ctx, 2) for _ in old]
    assert len(set(replacements)) == WORKERS and set(replacements).isdisjoint(tokens)
    stale = {t: held[previous].token for t, previous in zip(replacements, old)}
    addresses = {t: register(vm, t) for t in replacements}
    barrier = threading.Barrier(WORKERS, timeout=5)
    replies = {t: Queue(maxsize=1) for t in replacements}
    before = len(vm.masks)

    def producer(token):
        previous = stale[token]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
            peer.bind(('127.0.0.1', 0))
            peer.settimeout(5)
            dest = Address(2, socket.htons(peer.getsockname()[1]))
            dest.ip[:4] = socket.inet_aton('127.0.0.1')
            for i in range(ROUNDS):
                barrier.wait()
                payload = bytes([i]) + token.to_bytes(8, 'little')
                buf = c.create_string_buffer(payload)
                sent = request(9, token, addr=dest, input=c.addressof(buf), length=len(payload))
                n = lib.uk_host_socket_send(vm.ctx, sent)
                assert peer.recvfrom(10) == (payload, addresses[token])
                peer.sendto(payload, addresses[token])
                assert arm(vm.ctx, request(ARM, previous, flags=IN)) == -9
                assert lib.uk_host_socket_recv(vm.ctx, request(10, previous)) == -9
                assert lib.uk_host_socket_close(vm.ctx, request(3, previous)) == -9
                # Hold this synchronous result past the newer IRQ snapshot.
                edge, consumed = replies[token].get(timeout=5)
                assert n == len(payload) and sent.mask == OUT and sent.seq < edge < consumed
                req = request(ARM, token, flags=IN | OUT)
                assert arm(vm.ctx, req) == 0 and req.seq > consumed and req.mask == OUT

    work = [pool.submit(producer, t) for t in replacements]
    counts = dict.fromkeys(replacements, 0)
    remaining = WORKERS * ROUNDS
    while remaining:
        for ev in vm.events(2):
            assert ev.kind == READY and ev.edges == IN and ev.mask == IN | OUT
            data = bytes([counts[ev.token]]) + ev.token.to_bytes(8, 'little')
            consumed = receive(vm, ev.token, data)
            counts[ev.token] += 1
            remaining -= 1
            replies[ev.token].put_nowait((ev.seq, consumed))
    for task in work:
        task.result()
    assert set(counts.values()) == {ROUNDS} and not vm.ctx.events.more
    assert not vm.ctx.events.count() and len(vm.masks) >= before + ROUNDS
    return replacements + tokens[WORKERS:]


def check():
    allow_many_handles()
    vm = VM(index=0xfffffff0)
    try:
        with ThreadPoolExecutor(WORKERS) as pool:
            tokens = startup(vm, pool)
            held, pages = backlog(vm, pool, tokens)
            tokens = exchange(vm, pool, tokens, held)
            retire(vm, pool, tokens)
            assert starts(vm.ctx, CREATE) == starts(vm.ctx, ARM) == 1
            assert inspect(vm.ctx, 0) == 0 and set(vm.masks) == {1 << 15}
    finally:
        vm.finish()
    wait_contexts()
    print(f'PASS Host single provider and monitor, {len(tokens)} sockets, '
          f'{pages} backlog batches, {WORKERS * ROUNDS} concurrent echoes')


if __name__ == '__main__':
    faulthandler.dump_traceback_later(45, exit=True)
    check()
    faulthandler.cancel_dump_traceback_later()
