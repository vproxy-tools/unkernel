// SPDX-License-Identifier: MIT
// Copyright (C) 2026 unkernel contributors
// M4 system-level performance baseline:
// Interleaved comparison of Native (decoded tier), WASM interp (jit: false),
// and WASM JIT (jit: true) across boot time, kwbench, disk throughput,
// network throughput, RSS/Private memory, and Node.js event loop lag.
//
// Usage:
//   node --experimental-wasm-jspi --expose-gc native/tests/bench_m4.ts

import http from "node:http";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { monitorEventLoopDelay } from "node:perf_hooks";
import { fileURLToPath } from "node:url";
import {
	nodeNativeRuntime,
	createKernel,
	createImageFromKwsparse,
	directBackend,
	FileDisk,
	loadNativeAddon,
	NetStack,
} from "../../js/node.ts";

const rootDir = path.resolve(fileURLToPath(new URL("../..", import.meta.url)));
const nativeKernel = nodeNativeRuntime().defaultKernelPath();
const nativeInitrd = path.join(rootDir, "native", "build", "base.cpio");
const wasmKernel = path.join(rootDir, "vendor", "build", "bundle", "unkernel.wasm");
const alpinePath = path.join(rootDir, "vendor", "build", "distro", "alpine.erofs");
const dataTemplatePath = path.join(rootDir, "vendor", "build", "disk", "kwdata.kwsparse.gz");

type Mode = "native" | "wasm-interp" | "wasm-jit";
const MODES: Mode[] = ["native", "wasm-interp", "wasm-jit"];
const ROUNDS = Number(process.env.BENCH_ROUNDS) || 3;

function modeOpts(mode: Mode) {
	if (mode === "native") {
		return {
			native: true as const,
			kernel: nativeKernel,
			initrd: nativeInitrd,
			memoryMiB: 256,
			log: () => {},
		};
	}
	return {
		native: false as const,
		kernel: wasmKernel,
		jit: mode === "wasm-jit",
		memoryMiB: 256,
		log: () => {},
	};
}

function median(vals: number[]): number {
	const s = [...vals].sort((a, b) => a - b);
	const mid = Math.floor(s.length / 2);
	return s.length % 2 ? s[mid]! : (s[mid - 1]! + s[mid]!) / 2;
}

function parseKwbench(out: string) {
	const num = (re: RegExp, label: string): number => {
		const m = out.match(re);
		if (!m) throw new Error(`Failed to parse ${label} from kwbench:\n${out}`);
		return Number(m[1]);
	};
	return {
		intMips: num(/int loop:.*~(\d+(?:\.\d+)?) MIPS/, "intMips"),
		memMBs: num(/mem loop:.*=\s*(\d+(?:\.\d+)?) MB\/s/, "memMBs"),
		fpMiter: num(/fp loop:.*=\s*(\d+(?:\.\d+)?) Miter\/s/, "fpMiter"),
		getppidUs: num(/syscall:\s*(\d+(?:\.\d+)?) us\/getppid/, "getppidUs"),
		clockMonoNs: num(/clock:\s*(\d+(?:\.\d+)?) ns\/clock_gettime\(MONOTONIC\)/, "clockMonoNs"),
		clockRealNs: num(/clock:\s*(\d+(?:\.\d+)?) ns\/clock_gettime\(REALTIME\)/, "clockRealNs"),
		forkMs: num(/fork\+exit\+wait:\s*(\d+(?:\.\d+)?) ms each/, "forkMs"),
	};
}

/** Child-process RSS/PrivateBytes probe so memory measurements are cleanly isolated per mode. */
async function runMemoryProbe(mode: Mode) {
	const addon = loadNativeAddon();
	const snap = () => {
		const st = addon.debugStats();
		return {
			wsMiB: st.workingSetBytes / (1024 * 1024),
			privMiB: st.privateBytes / (1024 * 1024),
		};
	};
	const idle = snap();

	// 1 Alpine instance
	const vm1 = await createKernel({ ...modeOpts(mode), distro: alpinePath });
	const r1 = await vm1.exec("cat", ["/etc/alpine-release"]);
	if (r1.exitCode !== 0) throw new Error(`alpine probe failed: ${r1.stderr}`);
	const oneAlpine = snap();
	await vm1.stop({ reason: "mem probe 1" });

	// 4 concurrent base-shell instances
	const vms = await Promise.all(
		Array.from({ length: 4 }, () => createKernel({ ...modeOpts(mode) })),
	);
	await Promise.all(vms.map((v) => v.exec("true")));
	const fourVms = snap();
	await Promise.all(vms.map((v) => v.stop({ reason: "mem probe 4" })));

	console.log(JSON.stringify({ idle, oneAlpine, fourVms }));
}

if (process.argv[2] === "--mem-probe") {
	const mode = process.argv[3] as Mode;
	await runMemoryProbe(mode);
	process.exit(0);
}

async function benchBootAndKwbench(mode: Mode) {
	// 1. Base shell cold boot -> kwtty exec ready
	const t0 = performance.now();
	const vm = await createKernel({ ...modeOpts(mode) });
	const ready = await vm.exec("true");
	const baseBootMs = performance.now() - t0;
	if (ready.exitCode !== 0) throw new Error(`base boot failed (${mode})`);

	// 2. kwbench + Node.js event loop lag while guest runs busy workload
	const h = monitorEventLoopDelay({ resolution: 1 });
	h.enable();
	const kb = await vm.exec("/usr/bin/kwbench");
	h.disable();
	if (kb.exitCode !== 0) throw new Error(`kwbench failed (${mode}): ${kb.stderr}`);
	const kwbench = parseKwbench(kb.stdout);
	const elLag = {
		p50Ms: h.percentile(50) / 1e6,
		p99Ms: h.percentile(99) / 1e6,
		maxMs: h.max / 1e6,
	};
	await vm.stop({ reason: "bench done" });

	// 3. Alpine distro cold boot -> kwtty exec ready
	const ta0 = performance.now();
	const avm = await createKernel({ ...modeOpts(mode), distro: alpinePath });
	const ar = await avm.exec("cat", ["/etc/alpine-release"]);
	const alpineBootMs = performance.now() - ta0;
	if (ar.exitCode !== 0) throw new Error(`alpine boot failed (${mode})`);
	await avm.stop({ reason: "bench alpine done" });

	return { baseBootMs, alpineBootMs, kwbench, elLag };
}

async function benchDiskAndNet(mode: Mode, port: number, templateBytes: Buffer) {
	const dir = mkdtempSync(path.join(tmpdir(), `unkernel-bench-${mode}-`));
	const imgPath = path.join(dir, "data.img");
	await createImageFromKwsparse(imgPath, templateBytes);
	const disk = new FileDisk(imgPath);
	const vm = await createKernel({
		...modeOpts(mode),
		distro: alpinePath,
		disks: [disk],
		net: new NetStack({ backend: directBackend(), hostLoopback: true }),
	});
	try {
		// Wait for eth0 DHCP
		const dhcp = await vm.exec("sh", [
			"-c",
			"for i in $(seq 1 40); do ip addr show eth0 | grep -q 'inet ' && break; sleep 0.2; done; ip addr show eth0 | grep -q 'inet '",
		]);
		if (dhcp.exitCode !== 0) throw new Error(`DHCP failed (${mode})`);

		// Disk sequential write (16 MiB + sync + host vm.sync())
		const WRITE_MIB = 16;
		const tw0 = performance.now();
		const wr = await vm.exec("sh", [
			"-c",
			`dd if=/dev/zero of=/data/bench.bin bs=1048576 count=${WRITE_MIB} && sync`,
		], { user: "root" });
		await vm.sync();
		const writeSec = (performance.now() - tw0) / 1000;
		if (wr.exitCode !== 0) throw new Error(`disk write failed (${mode}): ${wr.stderr}`);

		// Disk sequential read (drop page cache first)
		const dc = await vm.exec("sh", ["-c", "echo 3 > /proc/sys/vm/drop_caches"], { user: "root" });
		if (dc.exitCode !== 0) throw new Error(`drop_caches failed (${mode}): ${dc.stderr}`);
		const tr0 = performance.now();
		const rd = await vm.exec("sh", [
			"-c",
			"dd if=/data/bench.bin of=/dev/null bs=1048576",
		], { user: "root" });
		const readSec = (performance.now() - tr0) / 1000;
		if (rd.exitCode !== 0) throw new Error(`disk read failed (${mode}): ${rd.stderr}`);

		// Network direct TCP throughput (16 MiB HTTP download from 10.0.2.2)
		const NET_MIB = 16;
		const tn0 = performance.now();
		const nr = await vm.exec("sh", [
			"-c",
			`wget -qO /dev/null http://10.0.2.2:${port}/blob`,
		], { user: "root" });
		const netSec = (performance.now() - tn0) / 1000;
		if (nr.exitCode !== 0) throw new Error(`net wget failed (${mode}): ${nr.stderr}`);

		return {
			diskWriteMBs: WRITE_MIB / writeSec,
			diskReadMBs: WRITE_MIB / readSec,
			netDownMBs: NET_MIB / netSec,
		};
	} finally {
		await vm.stop({ reason: "bench io done" });
		disk.close();
		rmSync(dir, { recursive: true, force: true });
	}
}

// Start local HTTP server serving 16 MiB payload for direct NetStack benchmark
const PAYLOAD_BYTES = 16 * 1024 * 1024;
const payload = Buffer.alloc(PAYLOAD_BYTES, 0x5a);
const server = http.createServer((_req, res) => {
	res.writeHead(200, {
		"content-type": "application/octet-stream",
		"content-length": String(payload.length),
	});
	res.end(payload);
});
await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
const port = (server.address() as { port: number }).port;
const templateBytes = readFileSync(dataTemplatePath);

type Sample = {
	baseBootMs: number;
	alpineBootMs: number;
	intMips: number;
	memMBs: number;
	fpMiter: number;
	getppidUs: number;
	clockMonoNs: number;
	clockRealNs: number;
	forkMs: number;
	elP50Ms: number;
	elP99Ms: number;
	elMaxMs: number;
	diskWriteMBs: number;
	diskReadMBs: number;
	netDownMBs: number;
};

const samples: Record<Mode, Sample[]> = {
	native: [],
	"wasm-interp": [],
	"wasm-jit": [],
};

// Interleaved rounds rotating mode order each round
for (let r = 0; r < ROUNDS; r++) {
	const order: Mode[] = [
		MODES[r % 3]!,
		MODES[(r + 1) % 3]!,
		MODES[(r + 2) % 3]!,
	];
	for (const mode of order) {
		console.error(`[round ${r + 1}/${ROUNDS}] running ${mode}...`);
		const a = await benchBootAndKwbench(mode);
		const b = await benchDiskAndNet(mode, port, templateBytes);
		samples[mode].push({
			baseBootMs: a.baseBootMs,
			alpineBootMs: a.alpineBootMs,
			intMips: a.kwbench.intMips,
			memMBs: a.kwbench.memMBs,
			fpMiter: a.kwbench.fpMiter,
			getppidUs: a.kwbench.getppidUs,
			clockMonoNs: a.kwbench.clockMonoNs,
			clockRealNs: a.kwbench.clockRealNs,
			forkMs: a.kwbench.forkMs,
			elP50Ms: a.elLag.p50Ms,
			elP99Ms: a.elLag.p99Ms,
			elMaxMs: a.elLag.maxMs,
			diskWriteMBs: b.diskWriteMBs,
			diskReadMBs: b.diskReadMBs,
			netDownMBs: b.netDownMBs,
		});
		if (typeof globalThis.gc === "function") globalThis.gc();
	}
}
server.close();

// Isolated child-process RSS / PrivateBytes measurement per mode
const memResults: Record<Mode, {
	idle: { wsMiB: number; privMiB: number };
	oneAlpine: { wsMiB: number; privMiB: number };
	fourVms: { wsMiB: number; privMiB: number };
}> = {} as never;

const scriptPath = fileURLToPath(import.meta.url);
for (const mode of MODES) {
	console.error(`[mem-probe] running ${mode}...`);
	const out = execFileSync(
		process.execPath,
		["--experimental-wasm-jspi", scriptPath, "--mem-probe", mode],
		{ encoding: "utf8" },
	);
	memResults[mode] = JSON.parse(out.trim());
}

const summary: Record<string, unknown> = { rounds: ROUNDS, modes: {} };
for (const mode of MODES) {
	const arr = samples[mode];
	const med = (k: keyof Sample) => Number(median(arr.map((s) => s[k])).toFixed(2));
	(summary.modes as Record<string, unknown>)[mode] = {
		baseBootMs: med("baseBootMs"),
		alpineBootMs: med("alpineBootMs"),
		intMips: med("intMips"),
		memMBs: med("memMBs"),
		fpMiter: med("fpMiter"),
		getppidUs: med("getppidUs"),
		clockMonoNs: med("clockMonoNs"),
		clockRealNs: med("clockRealNs"),
		forkMs: med("forkMs"),
		diskWriteMBs: med("diskWriteMBs"),
		diskReadMBs: med("diskReadMBs"),
		netDownMBs: med("netDownMBs"),
		elP50Ms: med("elP50Ms"),
		elP99Ms: med("elP99Ms"),
		elMaxMs: med("elMaxMs"),
		memOneAlpineWsMiB: Number(memResults[mode].oneAlpine.wsMiB.toFixed(1)),
		memOneAlpinePrivMiB: Number(memResults[mode].oneAlpine.privMiB.toFixed(1)),
		memFourVmsWsMiB: Number(memResults[mode].fourVms.wsMiB.toFixed(1)),
		memFourVmsPrivMiB: Number(memResults[mode].fourVms.privMiB.toFixed(1)),
	};
}

console.log(JSON.stringify(summary, null, 2));
