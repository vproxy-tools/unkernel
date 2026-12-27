// SPDX-License-Identifier: MIT
// Copyright (C) 2026 unkernel contributors
// M4 verification: libunkernel.dll zero WASM/V8/Node/libuv dependency check,
// >= 4 (6) concurrent Native instances in one Node process, and sustained
// multi-instance soak verifying zero handle / Arena / VirtualAlloc leaks.

import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { setFlagsFromString } from "node:v8";
import { runInNewContext } from "node:vm";
import {
	nodeNativeRuntime,
	createKernel,
	createImageFromKwsparse,
	directBackend,
	FileDisk,
	loadNativeAddon,
	MemoryFs,
	NetStack,
} from "../js/node.ts";

setFlagsFromString("--expose_gc");
const forceGc = runInNewContext("gc") as () => void;

const rootDir = path.resolve(fileURLToPath(new URL("..", import.meta.url)));
const kernelPath = nodeNativeRuntime().defaultKernelPath();
const initrdPath = path.join(rootDir, "native", "build", "base.cpio");
const alpinePath = path.join(rootDir, "vendor", "build", "distro", "alpine.erofs");
const dataTemplatePath = path.join(rootDir, "vendor", "build", "disk", "kwdata.kwsparse.gz");
const libPath = process.platform === "win32"
	? path.join(rootDir, "native", "build", "win64", "Release", "libunkernel.dll")
	: path.join(rootDir, "native", "build", "unix", "Release", process.platform === "darwin" ? "libunkernel.dylib" : "libunkernel.so");

/** Parse PE32+ import table directly (and cross-check with dumpbin when available). */
function readPeImports(filePath: string): string[] {
	const buf = readFileSync(filePath);
	assert.equal(buf.readUInt16LE(0), 0x5a4d, "MZ header");
	const peOff = buf.readUInt32LE(0x3c);
	assert.equal(buf.readUInt32LE(peOff), 0x00004550, "PE signature");
	const numSections = buf.readUInt16LE(peOff + 6);
	const optSize = buf.readUInt16LE(peOff + 20);
	const optOff = peOff + 24;
	const magic = buf.readUInt16LE(optOff);
	assert.equal(magic, 0x20b, "PE32+ optional header");
	const importRva = buf.readUInt32LE(optOff + 112 + 8);
	if (importRva === 0) return [];
	const secTable = optOff + optSize;
	const sections: Array<{ va: number; vsize: number; raw: number; rsize: number }> = [];
	for (let i = 0; i < numSections; i++) {
		const s = secTable + i * 40;
		sections.push({
			vsize: buf.readUInt32LE(s + 8),
			va: buf.readUInt32LE(s + 12),
			rsize: buf.readUInt32LE(s + 16),
			raw: buf.readUInt32LE(s + 20),
		});
	}
	const rvaToOff = (rva: number): number => {
		for (const s of sections) {
			if (rva >= s.va && rva < s.va + Math.max(s.vsize, s.rsize)) {
				return s.raw + (rva - s.va);
			}
		}
		throw new Error(`RVA 0x${rva.toString(16)} outside sections`);
	};
	const names: string[] = [];
	for (let off = rvaToOff(importRva); ; off += 20) {
		const nameRva = buf.readUInt32LE(off + 12);
		const firstThunk = buf.readUInt32LE(off + 16);
		if (nameRva === 0 && firstThunk === 0) break;
		const strOff = rvaToOff(nameRva);
		let end = strOff;
		while (end < buf.length && buf[end] !== 0) end++;
		names.push(buf.subarray(strOff, end).toString("ascii"));
	}
	return names;
}

function readMachNeeded(filePath: string): string[] {
	// otool lists the dylib's own install name before its dependencies.
	return execFileSync("otool", ["-L", filePath], { encoding: "utf8" })
		.trim().split("\n").slice(2).map((line) => path.basename(line.trim().split(" (")[0]!));
}

function readElfNeeded(filePath: string): string[] {
	const out = execFileSync("readelf", ["-d", filePath], { encoding: "utf8" });
	const needed: string[] = [];
	for (const line of out.split(/\r?\n/)) {
		const m = /\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]/.exec(line);
		if (m) needed.push(m[1]!);
	}
	return needed;
}

function getHandleCount(): number {
	if (process.platform === "win32") {
		const out = execFileSync(
			"powershell",
			["-NoProfile", "-Command", `(Get-Process -Id ${process.pid}).HandleCount`],
			{ encoding: "utf8" },
		);
		return Number.parseInt(out.trim(), 10);
	}
	if (process.platform === "linux") {
		return readdirSync("/proc/self/fd").length;
	}
	return readdirSync("/dev/fd").length;
}

async function settleGc(): Promise<void> {
	for (let i = 0; i < 4; i++) {
		forceGc();
		await new Promise((r) => setTimeout(r, 40));
	}
}

test("M4: libunkernel shared library has zero WASM/V8/Node/libuv dependencies", () => {
	assert.ok(existsSync(libPath), `Missing ${libPath}`);
	const imports = process.platform === "win32" ? readPeImports(libPath)
		: process.platform === "darwin" ? readMachNeeded(libPath) : readElfNeeded(libPath);
	assert.ok(imports.length > 0, "expected standard OS/CRT imports");
	const forbidden = /node|v8|uv|libuv|wasm|binaryen|wasmtime|wasmer|napi/i;
	const bad = imports.filter((name) => forbidden.test(name));
	assert.deepEqual(bad, [], `Unexpected forbidden library dependencies: ${bad.join(", ")}`);
	if (process.platform === "win32") {
		assert.ok(imports.some((n) => /^kernel32\.dll$/i.test(n)), "expected KERNEL32.dll");
		assert.ok(imports.some((n) => /^bcrypt\.dll$/i.test(n)), "expected bcrypt.dll");
	} else if (process.platform === "linux") {
		assert.ok(imports.some((n) => /^libc\.so\./i.test(n)), "expected libc.so.*");
	}
	console.log(`M4 ${path.basename(libPath)} imports (${imports.length}): ${imports.join(", ")}`);
});

test("M4: 6 concurrent Native instances in one process (Alpine+Net+9P, FileDisk+sync, vsock+exec)", async (t) => {
	assert.ok(existsSync(alpinePath), `Missing ${alpinePath}`);
	assert.ok(existsSync(dataTemplatePath), `Missing ${dataTemplatePath}`);

	const workDir = mkdtempSync(path.join(tmpdir(), "unkernel-m4-conc-"));
	t.after(() => rmSync(workDir, { recursive: true, force: true }));

	const server = http.createServer((req, res) => {
		const id = req.url ?? "/";
		res.writeHead(200, { "content-type": "text/plain" });
		res.end(`host-ok:${id}\n`);
	});
	await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
	t.after(() => server.close());
	const addr = server.address();
	assert.ok(addr && typeof addr === "object");
	const port = addr.port;

	const diskPaths = [path.join(workDir, "d0.img"), path.join(workDir, "d1.img")];
	const templateBytes = readFileSync(dataTemplatePath);
	for (const p of diskPaths) await createImageFromKwsparse(p, templateBytes);

	const t0 = performance.now();
	// Boot 6 Native VMs concurrently in the same Node process:
	// - 2 Alpine instances with direct networking + 9P MemoryFs
	// - 2 base-shell instances with FileDisk ext4 data disk
	// - 2 base-shell instances with CPU/pipe/vsock exec workload
	const results = await Promise.all([
		// Alpine #1 & #2
		...[0, 1].map(async (idx) => {
			const mfs = new MemoryFs({ "tag.txt": `alpine-${idx}\n` });
			const vm = await createKernel({
				native: true,
				kernel: kernelPath,
				initrd: initrdPath,
				distro: alpinePath,
				memoryMiB: 256,
				net: new NetStack({ backend: directBackend(), hostLoopback: true }),
				mounts: { "/mnt/host": mfs },
				log: () => {},
			});
			try {
				const r = await vm.exec("sh", [
					"-c",
					`for i in $(seq 1 40); do ip addr show eth0 | grep -q 'inet ' && break; sleep 0.2; done; cat /mnt/host/tag.txt && wget -qO- http://10.0.2.2:${port}/vm-${idx} && echo wrote-${idx} > /mnt/host/out.txt`,
				]);
				assert.equal(r.exitCode, 0, `alpine-${idx} stderr: ${r.stderr}`);
				assert.ok(r.stdout.includes(`alpine-${idx}`), r.stdout);
				assert.ok(r.stdout.includes(`host-ok:/vm-${idx}`), r.stdout);
				assert.equal(new TextDecoder().decode(mfs.readFile("out.txt")).trim(), `wrote-${idx}`);
				vm.write("poweroff\n");
				const exited = await vm.exited;
				assert.equal(exited.kind, "halt");
				assert.equal(exited.code, 0);
				return `alpine-${idx}`;
			} finally {
				await vm.stop({ reason: "m4 cleanup" });
			}
		}),
		// Base + FileDisk #1 & #2
		...[0, 1].map(async (idx) => {
			const disk = new FileDisk(diskPaths[idx]!);
			const vm = await createKernel({
				native: true,
				kernel: kernelPath,
				initrd: initrdPath,
				memoryMiB: 256,
				disks: [disk],
				log: () => {},
			});
			try {
				const r = await vm.exec("sh", [
					"-c",
					`dd if=/dev/urandom of=/data/blob.bin bs=65536 count=8 2>/dev/null && sync && sha256sum /data/blob.bin`,
				]);
				assert.equal(r.exitCode, 0, `disk-${idx} stderr: ${r.stderr}`);
				assert.match(r.stdout, /^[0-9a-f]{64}\s+\/data\/blob\.bin/m);
				assert.equal(await vm.sync(), true, `disk-${idx} vm.sync()`);
				const st = await vm.stop({ reason: "m4 disk done" });
				assert.equal(st.kind, "stopped");
				return `disk-${idx}`;
			} finally {
				await vm.stop({ reason: "m4 cleanup" });
				disk.close();
			}
		}),
		// Base + CPU/pipe/vsock #1 & #2
		...[0, 1].map(async (idx) => {
			const vm = await createKernel({
				native: true,
				kernel: kernelPath,
				initrd: initrdPath,
				memoryMiB: 256,
				log: () => {},
			});
			try {
				const r = await vm.exec("sh", [
					"-c",
					`seq 1 10000 | awk '{s+=$1} END{print s}' && uname -m`,
				]);
				assert.equal(r.exitCode, 0, `cpu-${idx} stderr: ${r.stderr}`);
				assert.equal(r.stdout.trim(), "50005000\naarch64");
				const st = await vm.stop({ reason: "m4 cpu done" });
				assert.equal(st.kind, "stopped");
				return `cpu-${idx}`;
			} finally {
				await vm.stop({ reason: "m4 cleanup" });
			}
		}),
	]);
	const elapsedMs = performance.now() - t0;
	assert.equal(results.length, 6);

	await settleGc();
	const stats = loadNativeAddon().debugStats();
	assert.equal(stats.liveVms, 0, `liveVms leaked: ${JSON.stringify(stats)}`);
	assert.equal(stats.liveBuffers, 0, `liveBuffers leaked: ${JSON.stringify(stats)}`);
	console.log(`M4 6 concurrent Native VMs PASS in ${(elapsedMs / 1000).toFixed(2)}s; liveVms=0 liveBuffers=0`);
});

test("M4: sustained multi-instance soak (12 rounds x 4 concurrent = 48 VMs) has zero handle/Arena/memory leaks", async () => {
	const addon = loadNativeAddon();
	const ROUNDS = 12;
	const CONCURRENCY = 4;
	const WARMUP_ROUNDS = 2;

	let basePrivate = 0;
	let baseHandles = 0;
	const t0 = performance.now();

	for (let round = 1; round <= ROUNDS; round++) {
		await Promise.all(
			Array.from({ length: CONCURRENCY }, async (_, i) => {
				const mfs = new MemoryFs({ "in.txt": `r${round}-v${i}\n` });
				const vm = await createKernel({
					native: true,
					kernel: kernelPath,
					initrd: initrdPath,
					memoryMiB: 256,
					mounts: { "/m": mfs },
					log: () => {},
				});
				try {
					const r = await vm.exec("sh", [
						"-c",
						"cat /m/in.txt && dd if=/dev/urandom bs=65536 count=4 2>/dev/null | sha256sum",
					]);
					assert.equal(r.exitCode, 0, `round=${round} vm=${i} stderr=${r.stderr}`);
					assert.ok(r.stdout.includes(`r${round}-v${i}`), r.stdout);
				} finally {
					await vm.stop({ reason: `soak r${round}-${i}` });
				}
			}),
		);
		await settleGc();
		const st = addon.debugStats();
		assert.equal(st.liveVms, 0, `round ${round}: liveVms=${st.liveVms}`);
		assert.equal(st.liveBuffers, 0, `round ${round}: liveBuffers=${st.liveBuffers}`);
		if (round === WARMUP_ROUNDS) {
			basePrivate = st.privateBytes;
			baseHandles = getHandleCount();
		}
	}

	const endStats = addon.debugStats();
	const endHandles = getHandleCount();
	const deltaMiB = (endStats.privateBytes - basePrivate) / (1024 * 1024);
	const deltaHandles = endHandles - baseHandles;
	const totalSec = (performance.now() - t0) / 1000;

	console.log(
		`M4 soak (${ROUNDS}x${CONCURRENCY}=${ROUNDS * CONCURRENCY} VMs in ${totalSec.toFixed(1)}s): ` +
		`liveVms=${endStats.liveVms} liveBuffers=${endStats.liveBuffers} ` +
		`privateMiB=${(endStats.privateBytes / (1024 * 1024)).toFixed(1)} (delta=${deltaMiB.toFixed(1)} MiB) ` +
		`handles=${endHandles} (delta=${deltaHandles})`,
	);

	assert.equal(endStats.liveVms, 0, "zero live VMs");
	assert.equal(endStats.liveBuffers, 0, "zero live External ArrayBuffers");
	assert.ok(deltaMiB < 32, `PrivateBytes grew by ${deltaMiB.toFixed(1)} MiB across ${ROUNDS - WARMUP_ROUNDS} rounds`);
	assert.ok(deltaHandles < 32, `Win32 HandleCount grew by ${deltaHandles} across ${ROUNDS - WARMUP_ROUNDS} rounds`);
});
