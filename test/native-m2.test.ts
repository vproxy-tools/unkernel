// SPDX-License-Identifier: MIT
// Copyright (C) 2026 unkernel contributors
// M2 verification: Node N-API addon, refcounted External ArrayBuffer,
// napi_detach_arraybuffer, rw_slice isolation, re-entrancy (UK_EXIT_BUSY),
// terminal interaction (Ctrl-C, SIGWINCH), and 50-cycle GC leak check.

import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { mkdtempSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { setFlagsFromString } from "node:v8";
import { runInNewContext } from "node:vm";
import { createKernel, loadNativeAddon, nodeNativeRuntime, UK_EXIT_BUSY } from "../js/node.ts";
import { UK_RUNTIME_ABI_VERSION } from "../js/core/native-devices.ts";

setFlagsFromString("--expose_gc");
const forceGc = runInNewContext("gc") as () => void;

const rootDir = path.resolve(fileURLToPath(new URL("..", import.meta.url)));
const kernelPath = nodeNativeRuntime().defaultKernelPath();
const initrdPath = path.join(rootDir, "native", "build", "base.cpio");

function collectConsole(vm: Awaited<ReturnType<typeof createKernel>>) {
	const dec = new TextDecoder();
	let text = "";
	let waiters: Array<{ re: RegExp; resolve: () => void }> = [];
	const unsub = vm.onOutput((bytes) => {
		text += dec.decode(bytes, { stream: true });
		waiters = waiters.filter((w) => {
			if (w.re.test(text)) {
				w.resolve();
				return false;
			}
			return true;
		});
	});
	return {
		get text() { return text; },
		waitFor(re: RegExp, timeoutMs = 20000): Promise<void> {
			if (re.test(text)) return Promise.resolve();
			return new Promise((resolve, reject) => {
				const timer = setTimeout(() => {
					waiters = waiters.filter((w) => w !== entry);
					reject(new Error(`Timed out waiting for ${re} after ${timeoutMs} ms.\nOutput tail:\n${text.slice(-1000)}`));
				}, timeoutMs);
				const entry = {
					re,
					resolve: () => {
						clearTimeout(timer);
						resolve();
					},
				};
				waiters.push(entry);
			});
		},
		close() { unsub(); },
	};
}

test("M2: reject incompatible ELF machines, segment alignment and architecture notes before entry", (t) => {
	const dir = mkdtempSync(path.join(tmpdir(), "uk-machine-"));
	t.after(() => rmSync(dir, { recursive: true, force: true }));
	const file = path.join(dir, "wrong.elf");
	const image = readFileSync(kernelPath);
	const addon = loadNativeAddon();
	const create = () => addon.create({ kernelPath: file, memoryBytes: 128 << 20 });
	const arm = process.arch === "arm64";
	assert.equal(image.readUInt16LE(18), arm ? 183 : 62);
	image.writeUInt16LE(arm ? 62 : 183, 18);
	writeFileSync(file, image);
	assert.throws(create, /expected PIE .* ELF/);
	image.writeUInt16LE(arm ? 183 : 62, 18);
	const phoff = Number(image.readBigUInt64LE(32));
	const headers = Array.from({ length: image.readUInt16LE(56) }, (_, n) => phoff + n * image.readUInt16LE(54));
	const load = headers.find((ph) => image.readUInt32LE(ph) === 1);
	assert.ok(load !== undefined, "missing PT_LOAD");
	const addr = image.readBigUInt64LE(load + 16);
	// 4 KiB guest alignment alone is insufficient on Apple Silicon.
	image.writeBigUInt64LE(addr + (process.platform === "darwin" ? 4096n : 1n), load + 16);
	writeFileSync(file, image);
	assert.throws(create, /PT_LOAD incompatible with host page size/);
	image.writeBigUInt64LE(addr, load + 16);

	const entry = image.readBigUInt64LE(24);
	for (const bad of arm ? [0n, entry + 1n] : [0n]) {
		image.writeBigUInt64LE(bad, 24);
		writeFileSync(file, image);
		assert.throws(create, /invalid ELF entry point/);
	}
	image.writeBigUInt64LE(entry, 24);

	// Translate DT_RELA from a guest address to a file offset.
	const dynamic = headers.find((ph) => image.readUInt32LE(ph) === 2);
	assert.ok(dynamic !== undefined, "missing PT_DYNAMIC");
	const start = Number(image.readBigUInt64LE(dynamic + 8));
	const end = start + Number(image.readBigUInt64LE(dynamic + 32));
	let rela = 0n;
	for (let off = start; off < end; off += 16) {
		if (image.readBigUInt64LE(off) === 7n) rela = image.readBigUInt64LE(off + 8);
	}
	const data = headers.find((ph) => {
		const va = image.readBigUInt64LE(ph + 16);
		return image.readUInt32LE(ph) === 1 && va <= rela && rela < va + image.readBigUInt64LE(ph + 32);
	});
	assert.ok(data !== undefined, "missing relocation table");
	const offset = Number(image.readBigUInt64LE(data + 8) + rela - image.readBigUInt64LE(data + 16));
	const dst = image.readBigUInt64LE(offset);
	image.writeBigUInt64LE(addr, offset);
	writeFileSync(file, image);
	assert.throws(create, /relocation offset .* out of bounds/);
	image.writeBigUInt64LE(dst, offset);

	// ELF64 PT_NOTE. The descriptor follows the header and padded name.
	for (const ph of headers) {
		if (image.readUInt32LE(ph) !== 4) continue;
		const note = Number(image.readBigUInt64LE(ph + 8));
		if (image.readUInt32LE(note + 8) !== 0x4b570001) continue;
		assert.equal(image.readUInt32LE(note + 32), arm ? 2 : 1);
		// Node needs the emulation-capable arm64 UAPI on either host ISA.
		const flags = image.readUInt32LE(note + 36);
		assert.equal(flags & ((1 << 13) | (1 << 14)), 0);
		image.writeUInt32LE(flags | (1 << 13), note + 36);
		writeFileSync(file, image);
		assert.throws(create, /native syscall ABI mismatch/);
		image.writeUInt32LE(flags, note + 36);
		image.writeUInt32LE(arm ? 1 : 2, note + 32);
		writeFileSync(file, image);
		assert.throws(create, /image arch mismatch/);
		return;
	}
	assert.fail("missing .note.unkernel");
});

test("M2: interactive console, Ctrl-C, SIGWINCH, and clean poweroff", async (t) => {
	const vm = await createKernel({
		native: true,
		kernel: kernelPath,
		initrd: initrdPath,
		cmdline: "console=hvc0 rdinit=/init",
		memoryMiB: 256,
		forceHighArena: true,
		vsock: false,
		consoleSize: { cols: 80, rows: 24 },
	});
	t.after(() => vm.stop({ reason: "test cleanup" }));

	const con = collectConsole(vm);
	t.after(() => con.close());

	// Wait for base shell prompt
	await con.waitFor(/# /, 20000);

	// Basic command + aarch64 userspace check
	vm.write("uname -a; echo M2_OK\n");
	await con.waitFor(/aarch64.*Linux[\s\S]*M2_OK/, 10000);

	// Check initial console size and SIGWINCH delivery via resize()
	vm.write("stty size\n");
	await con.waitFor(/\n24 80\r?\n/, 10000);

	vm.write("sh -c 'trap \"echo WINCH_OK; exit 0\" WINCH; echo WAIT_WINCH; sleep 10 & wait'\n");
	await con.waitFor(/\nWAIT_WINCH\r?\n/, 10000);
	vm.resize(132, 43);
	await con.waitFor(/\nWINCH_OK\r?\n/, 10000);

	vm.write("stty size\n");
	await con.waitFor(/\n43 132\r?\n/, 10000);

	// Test Ctrl-C interrupts a long-running foreground command quickly
	const t0 = performance.now();
	vm.write("sleep 30 && echo SLEEP_DONE\n");
	await con.waitFor(/sleep 30 && echo SLEEP_DONE\r?\n/, 5000);
	await new Promise((r) => setTimeout(r, 250));
	vm.write("\x03");
	await con.waitFor(/\^C[\s\S]*# /, 10000);
	const ctrlcMs = performance.now() - t0;
	assert.ok(ctrlcMs < 8000, `Ctrl-C took too long (${ctrlcMs.toFixed(0)} ms)`);
	assert.ok(!con.text.includes("\nSLEEP_DONE"), "sleep 30 should have been interrupted by Ctrl-C");

	vm.write("echo AFTER_CTRLC\n");
	await con.waitFor(/\nAFTER_CTRLC\r?\n/, 10000);

	// Clean poweroff
	vm.write("poweroff\n");
	const exit = await vm.exited;
	assert.equal(exit.kind, "halt");
	assert.equal(exit.code, 0);
	assert.equal(vm.kernel.memory.buffer.byteLength, 0, "External ArrayBuffer must be detached after exit");
});

test("M2: an unregistered Node VM uses the guest network", () => {
	const addon = loadNativeAddon();
	const cmdline = "console=hvc0 rdinit=/usr/bin/kwsock-test -- guest";
	let output = "";
	let memory: Buffer;
	const vm = addon.create({
		kernelPath,
		initrdPath,
		cmdline,
		memoryBytes: 256 * 1024 * 1024,
		onConsoleWrite(gpa, len) {
			output += memory.toString("utf8", gpa, gpa + len);
			return len;
		},
	});
	try {
		memory = Buffer.from(vm.memory);
		// uk_boot_layout places the boot block just after the page-aligned initrd.
		const args = memory.indexOf(cmdline + "\0", vm.rwStart);
		assert.ok(args >= vm.rwStart);
		const boot = args + 4096 + Math.ceil(statSync(initrdPath).size / 4096) * 4096;
		assert.equal(memory.readUInt32LE(boot), UK_RUNTIME_ABI_VERSION);
		assert.equal(memory.readUInt32LE(boot + 4), 96);
		assert.equal(memory.readBigUInt64LE(boot + 80), 0n); // no Native-Only boot spec
		assert.equal(memory.readBigUInt64LE(boot + 88), 0n);
		assert.equal(memory.readBigUInt64LE(boot + 48), BigInt(args));
		assert.equal(memory.readUInt32LE(boot + 12) & 6, 0);
		const deadline = Date.now() + 30000;
		for (;;) {
			const e = addon.resume(vm);
			if (e.kind === addon.EXIT_HALT) {
				assert.equal(e.exitCode, 0, output.slice(-1000));
				break;
			}
			assert.ok(e.kind === addon.EXIT_IDLE || e.kind === addon.EXIT_YIELD);
			assert.ok(Date.now() < deadline, output.slice(-1000));
		}
		assert.match(output, /kwsock guest PASS/);
		const report = process.report.getReport() as { sharedObjects: string[] };
		assert.ok(!report.sharedObjects.some(p => /libunkernel_syscall\.(dll|so|dylib)$/i.test(p)));
		if (process.env.UNKERNEL_NATIVE_ADDON) {
			const plugin = realpathSync.native(process.env.UNKERNEL_NATIVE_ADDON);
			const loaded = report.sharedObjects.filter(p => /[\\/](unkernel_node\.node|libunkernel\.(dll|so|dylib))$/i.test(p));
			assert.equal(loaded.length, 2, loaded.join("\n"));
			for (const p of loaded) {
				const actual = realpathSync.native(p);
				assert.equal(path.dirname(actual), path.dirname(plugin));
				console.log("loaded", actual);
			}
		}
	} finally {
		addon.destroy(vm);
	}
});

test("M2: re-entrancy returns UK_EXIT_BUSY and rwSlice isolation + detach works", async () => {
	const addon = loadNativeAddon();
	let busyResultKind = -1;
	let vmRef: ReturnType<typeof addon.create> | undefined;
	let checked = false;

	const vm = addon.create({
		kernelPath,
		initrdPath,
		cmdline: "console=hvc0 rdinit=/init",
		memoryBytes: 128 * 1024 * 1024,
		forceHighArena: true,
		onConsoleWrite: (_gpa, len) => {
			if (!checked && vmRef) {
				checked = true;
				// Attempt re-entrant resume from inside a synchronous callback
				const r = addon.resume(vmRef);
				busyResultKind = r.kind;
				// Also test deferred destroy from inside a synchronous callback
				addon.destroy(vmRef);
			}
			return len;
		},
	});
	vmRef = vm;

	// Check rwSlice protection before destroy
	assert.equal(addon.retainRwSlice(vm, 0, 4096), null, "Guard page must be rejected by retainRwSlice");
	assert.equal(addon.retainRwSlice(vm, 0x10000, 4096), null, "RX text page must be rejected by retainRwSlice");
	assert.equal(addon.retainRwSlice(vm, vm.rwStart - 4096, 8192), null, "Slice crossing rwStart must be rejected");
	assert.equal(addon.retainRwSlice(vm, vm.memorySize - 2048, 4096), null, "Slice past end must be rejected");

	const slice = addon.retainRwSlice(vm, vm.rwStart, 4096);
	assert.ok(slice instanceof ArrayBuffer, "Valid RW slice should return ArrayBuffer");
	assert.equal(slice.byteLength, 4096, "RW slice byteLength must equal requested length (cannot escape via view.buffer)");
	const sliceView = new Uint8Array(slice);
	assert.equal(sliceView.buffer.byteLength, 4096);

	// Drive resume until onConsoleWrite fires re-entrant resume + deferred destroy
	for (let i = 0; i < 100 && !checked; i++) {
		const ex = addon.resume(vm);
		if (ex.kind === addon.EXIT_HALT || ex.kind === addon.EXIT_ERROR) break;
	}

	assert.equal(checked, true, "onConsoleWrite should have fired");
	assert.equal(busyResultKind, UK_EXIT_BUSY, `Expected UK_EXIT_BUSY (${UK_EXIT_BUSY}), got ${busyResultKind}`);

	// Deferred destroy should have completed when resume() unwound, detaching both main memory and slice
	assert.equal(vm.memory.byteLength, 0, "Main arena External ArrayBuffer must be detached");
	assert.equal(slice.byteLength, 0, "RW slice External ArrayBuffer must be detached");
});

test("M2: 50-cycle boot -> stop -> destroy -> gc has no VirtualAlloc leak", async () => {
	const runtime = nodeNativeRuntime();
	const CYCLES = 50;
	let baselinePrivate = 0;

	// Warm up and settle any earlier test garbage
	for (let g = 0; g < 3; g++) forceGc();
	await new Promise((r) => setTimeout(r, 50));

	for (let i = 0; i < CYCLES; i++) {
		let gotOutput = false;
		let onFirst!: () => void;
		const firstP = new Promise<void>((r) => (onFirst = r));

		const vm = await createKernel({
			native: true,
			kernel: kernelPath,
			initrd: initrdPath,
			cmdline: "console=hvc0 rdinit=/init",
			memoryMiB: 128,
			vsock: false,
			onOutput: () => {
				if (!gotOutput) {
					gotOutput = true;
					onFirst();
				}
			},
		});

		await Promise.race([firstP, vm.exited, new Promise((r) => setTimeout(r, 5000))]);
		assert.ok(gotOutput, `Cycle ${i}: expected console output during boot`);

		await vm.stop({ reason: `cycle ${i}` });
		vm.destroy();

		if ((i + 1) % 5 === 0) {
			forceGc();
			await new Promise((r) => setTimeout(r, 20));
			if (i === 4) {
				baselinePrivate = runtime.debugStats().privateBytes;
			}
		}
	}

	// Final GC sweeps so all External ArrayBuffer finalizers run and VirtualFree completes
	for (let g = 0; g < 5; g++) {
		forceGc();
		await new Promise((r) => setTimeout(r, 50));
	}

	const stats = runtime.debugStats();
	const deltaMiB = (stats.privateBytes - baselinePrivate) / (1024 * 1024);
	console.log(`[M2 50-cycle] liveVms=${stats.liveVms}, liveBuffers=${stats.liveBuffers}, privateMiB=${(stats.privateBytes / 1048576).toFixed(1)}, deltaMiB=${deltaMiB.toFixed(1)}`);

	assert.equal(stats.liveVms, 0, `Expected 0 live VMs, got ${stats.liveVms}`);
	assert.equal(stats.liveBuffers, 0, `Expected 0 live External ArrayBuffers, got ${stats.liveBuffers}`);
	// 50 x 128 MiB = 6400 MiB if leaked; healthy delta should stay well under 128 MiB
	assert.ok(deltaMiB < 128, `Private memory grew by ${deltaMiB.toFixed(1)} MiB over 50 cycles (possible VirtualAlloc leak)`);
});
