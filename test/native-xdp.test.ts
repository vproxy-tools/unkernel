// SPDX-License-Identifier: MIT
// Copyright (C) 2026 unkernel contributors
import assert from "node:assert/strict";
import test from "node:test";
import { createKernel } from "../js/node.ts";
import type { Kernel } from "../js/core/kernel.ts";

for (const capabilities of [undefined,
		{ sg: false, tso: false, rxChecksum: false, txChecksum: false },
		{ sg: true, tso: false, rxChecksum: true, txChecksum: true }]) {
	test("kwnet XDP and VM isolation caps=" + JSON.stringify(capabilities), { timeout: 45000 }, async () => {
		const waiting: (() => void)[] = [];
		await Promise.all([1, 2].map(async cpus => {
			let kernel: Kernel;
			let output = "";
			let rx = 0;
			const tx: number[] = [];
			const vm = await createKernel({
				native: true, memoryMiB: 512, cpus, vsock: false,
				initrd: new URL("../native/build/base.cpio", import.meta.url),
				cmdline: "console=hvc0 rdinit=/usr/bin/kwtest -- xdp-net",
				onOutput: b => { output += new TextDecoder().decode(b); },
				log: () => {},
				net: {
					capabilities,
					mac: Uint8Array.of(2, 0, 0, 0, 0, 1),
					attach(k) { kernel = k; },
					send(frame) {
						if (frame[12] !== 0x88) return;
						if (frame[13] === 0xb6) tx.push(frame[18]);
						if (frame[13] !== 0xb5) return;
						const reply = new Uint8Array(frame);
						reply[5] = 1;
						reply[11] = 2;
						reply[13] = 0xb6;
						const payload = frame[17] === 4 ? reply.slice(22) : reply;
						if (++rx === 1) {
							waiting.push(() => kernel.receiveFrame(payload));
							if (waiting.length === 2) for (const release of waiting) release();
						} else {
							kernel.receiveFrame(payload);
						}
					},
				},
			});
			const result = await vm.exited;
			assert.equal(result.kind, "halt", output);
			assert.equal(result.code, 0, output);
			assert.match(output, /XDP host device PASS/);
			assert.equal(rx, 8);
			assert.deepEqual(tx, [3]);
		}));
	});
}
