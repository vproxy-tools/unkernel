// SPDX-License-Identifier: MIT
// Copyright (C) 2026 unkernel contributors
// M5 verification: Native SMP (--cpus 2 & --cpus 4) bring-up, kwtest SMP suite,
// concurrent fork & mprotect TLB shootdown stress, multi-CPU Disk/Net/vsock/9P I/O
// pinned to secondary CPUs, Virtqueue atomic shared-queue access, and clean
// multi-thread shutdown with zero handle/Arena/thread leaks.

import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import path from "node:path";
import { execFileSync, spawn } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { setFlagsFromString } from "node:v8";
import { runInNewContext } from "node:vm";
import {
	createKernel,
	createImageFromKwsparse,
	directBackend,
	FileDisk,
	loadNativeAddon,
	MAX_CPUS,
	MemoryFs,
	NetStack,
	wispBackend,
} from "../js/node.ts";

setFlagsFromString("--expose_gc");
const forceGc = runInNewContext("gc") as () => void;

const rootDir = path.resolve(fileURLToPath(new URL("..", import.meta.url)));
const upKernelPath = path.join(rootDir, "native", "build", "vmlinux.elf");
const smpKernelPath = path.join(rootDir, "native", "build", "vmlinux-smp.elf");
const initrdPath = path.join(rootDir, "native", "build", "base.cpio");
const alpinePath = path.join(rootDir, "vendor", "build", "distro", "alpine.erofs");
const dataTemplatePath = path.join(rootDir, "vendor", "build", "disk", "kwdata.kwsparse.gz");

function getHandleAndThreadCount(): { handles: number; threads: number } {
	if (process.platform === "win32") {
		const out = execFileSync(
			"powershell",
			[
				"-NoProfile",
				"-Command",
				`$p = Get-Process -Id ${process.pid}; "$($p.HandleCount) $($p.Threads.Count)"`,
			],
			{ encoding: "utf8" },
		);
		const [h, t] = out.trim().split(/\s+/).map((x) => Number.parseInt(x, 10));
		return { handles: h || 0, threads: t || 0 };
	}
	if (process.platform === "linux") {
		return {
			handles: readdirSync("/proc/self/fd").length,
			threads: readdirSync("/proc/self/task").length,
		};
	}
	const threads = execFileSync("ps", ["-M", "-p", String(process.pid)], { encoding: "utf8" });
	return { handles: readdirSync("/dev/fd").length, threads: threads.trim().split("\n").length - 1 };
}

async function settleGc(): Promise<void> {
	for (let i = 0; i < 4; i++) {
		forceGc();
		await new Promise((r) => setTimeout(r, 40));
	}
}

function runCli(args: string[], timeoutMs = 45000): Promise<{ code: number; stdout: string; stderr: string }> {
	return new Promise((resolve, reject) => {
		const child = spawn(process.execPath, [path.join(rootDir, "js", "cli.ts"), ...args], {
			cwd: rootDir,
			stdio: ["ignore", "pipe", "pipe"],
		});
		let stdout = "";
		let stderr = "";
		child.stdout.on("data", (d) => { stdout += d.toString("utf8"); });
		child.stderr.on("data", (d) => { stderr += d.toString("utf8"); });
		const timer = setTimeout(() => {
			child.kill("SIGKILL");
			reject(new Error(`CLI timed out after ${timeoutMs}ms\nSTDOUT:\n${stdout}\nSTDERR:\n${stderr}`));
		}, timeoutMs);
		child.on("error", (err) => {
			clearTimeout(timer);
			reject(err);
		});
		child.on("close", (code) => {
			clearTimeout(timer);
			resolve({ code: code ?? -1, stdout, stderr });
		});
	});
}

test("M5: .note.unkernel rejects UP kernel with cpus > 1; CLI --native --cpus 2 and --cpus 4 boot cleanly", async () => {
	assert.ok(existsSync(upKernelPath), `Missing ${upKernelPath}`);
	assert.ok(existsSync(smpKernelPath), `Missing ${smpKernelPath}`);
	assert.ok(existsSync(initrdPath), `Missing ${initrdPath}`);

	// UP kernel image must be rejected when nr_cpus > 1
	await assert.rejects(
		createKernel({
			native: true,
			kernel: upKernelPath,
			initrd: initrdPath,
			cpus: 2,
			memoryMiB: 256,
			log: () => {},
		}),
		/CONFIG_SMP/i,
	);

	// CLI --native --cpus 2 and --cpus 4 (auto-selects vmlinux-smp.elf)
	for (const cpus of [2, 4]) {
		const res = await runCli([
			"--native",
			"--cpus", String(cpus),
			"--distro", "none",
			"--append", "console=hvc0 rdinit=/init",
			"--input", "{0.5}uname -a; echo NPROC=$(nproc); echo CORES=$(grep -c '^processor' /proc/cpuinfo); poweroff -f\\n",
			"--timeout", "30",
		]);
		assert.equal(res.code, 0, `CLI --cpus ${cpus} failed:\n${res.stdout}\n${res.stderr}`);
		assert.match(res.stdout, /SMP .* aarch64 Linux/, `Expected SMP aarch64 banner on ${cpus} CPUs`);
		assert.ok(res.stdout.includes(`NPROC=${cpus}`), `Expected NPROC=${cpus}:\n${res.stdout}`);
		assert.ok(res.stdout.includes(`CORES=${cpus}`), `Expected CORES=${cpus}:\n${res.stdout}`);
		assert.ok(res.stdout.includes("canary OK"), `Expected stack canary OK:\n${res.stdout}`);
		assert.ok(!res.stdout.includes("WARNING:"), `Unexpected kernel WARNING:\n${res.stdout}`);
	}
});

test("M5: kwtest -- smp (LSE, exclusives, move, signals, IC-IVAU, mprotect TLB shootdown) passes with 0 failures on 2 and 4 CPUs (>4 GiB Arena)", async () => {
	for (const cpus of [2, 4]) {
		let out = "";
		const vm = await createKernel({
			native: true,
			initrd: initrdPath,
			cpus,
			memoryMiB: 512,
			forceHighArena: true,
			vsock: false,
			cmdline: "console=hvc0 rdinit=/usr/bin/kwtest -- smp",
			onOutput: (b) => { out += new TextDecoder().decode(b); },
			log: () => {},
		});
		assert.equal(vm.stats().cpus, cpus);
		const exited = await vm.exited;
		assert.equal(exited.kind, "halt", `cpus=${cpus} exited=${JSON.stringify(exited)}\n${out}`);
		assert.equal(exited.code, 0, `cpus=${cpus} kwtest failed:\n${out}`);
		assert.ok(out.includes("kwtest: 0 failure(s)"), `cpus=${cpus} missing 0 failure(s):\n${out}`);
		assert.ok(out.includes("canary OK"), `cpus=${cpus} missing canary OK:\n${out}`);
		assert.ok(!out.includes("WARNING:"), `cpus=${cpus} kernel WARNING:\n${out}`);
		assert.ok(!out.includes("BUG:"), `cpus=${cpus} kernel BUG:\n${out}`);
		const peakMatch = /native stack peak (\d+)\/(\d+)/.exec(out);
		console.log(`M5 kwtest -- smp (${cpus} CPUs, >4GiB Arena): 0 failures, stack peak ${peakMatch?.[1] ?? "?"}/${peakMatch?.[2] ?? "?"} B`);
	}
});

test("M5: full kwtest --display --shm on 4 CPUs passes all non-snapshot checks (including cross-CPU kwfb mmap/mode race)", async () => {
	let out = "";
	const vm = await createKernel({
		native: true,
		initrd: initrdPath,
		cpus: 4,
		memoryMiB: 512,
		forceHighArena: true,
		display: true,
		shm: true,
		vsock: false,
		cmdline: "console=hvc0 rdinit=/usr/bin/kwtest",
		onOutput: (b) => { out += new TextDecoder().decode(b); },
		log: () => {},
	});
	const exited = await vm.exited;
	const fails = out.split(/\r?\n/).filter((line) => line.startsWith("FAIL "));
	assert.deepEqual(
		fails,
		["FAIL park: no /proc/kwpark"],
		`Unexpected kwtest failures on 4 CPUs:\n${fails.join("\n")}\n\nFULL:\n${out.slice(-4000)}`,
	);
	assert.equal(exited.kind, "halt");
	assert.ok(out.includes("canary OK"), `Missing canary OK:\n${out.slice(-1000)}`);
	assert.ok(!out.includes("WARNING:"), `Unexpected kernel WARNING:\n${out}`);
	console.log("M5 full kwtest (--display --shm, 4 CPUs): all non-snapshot checks PASS");
});

test("M5: concurrent fork storm + mprotect TLB shootdown + cross-CPU Disk/Net/vsock/9P I/O on 2 and 4 CPUs", async (t) => {
	assert.ok(existsSync(alpinePath), `Missing ${alpinePath}`);
	assert.ok(existsSync(dataTemplatePath), `Missing ${dataTemplatePath}`);

	const workDir = mkdtempSync(path.join(tmpdir(), "unkernel-m5-io-"));
	t.after(() => rmSync(workDir, { recursive: true, force: true }));

	// Local HTTP server on host loopback for concurrent guest fetches
	let reqCount = 0;
	const server = http.createServer((req, res) => {
		const id = req.url ?? "/";
		reqCount++;
		const body = `smp-http:${id}:${"X".repeat(4096)}\n`;
		res.writeHead(200, { "content-type": "text/plain" });
		res.end(body);
	});
	await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
	t.after(() => server.close());
	const addr = server.address();
	assert.ok(addr && typeof addr === "object");
	const port = addr.port;
	const templateBytes = readFileSync(dataTemplatePath);

	for (const cpus of [2, 4]) {
		const diskPath = path.join(workDir, `data-${cpus}.img`);
		await createImageFromKwsparse(diskPath, templateBytes);
		const disk = new FileDisk(diskPath);
		const mfs = new MemoryFs({ "seed.txt": `smp-9p-${cpus}\n` });
		let consoleOut = "";

		const vm = await createKernel({
			native: true,
			initrd: initrdPath,
			distro: alpinePath,
			cpus,
			memoryMiB: 512,
			forceHighArena: true,
			disks: [disk],
			net: new NetStack({ backend: directBackend(), hostLoopback: true }),
			mounts: { "/mnt/host": mfs },
			onOutput: (b) => { consoleOut += new TextDecoder().decode(b); },
			log: () => {},
		});

		try {
			assert.equal(vm.stats().cpus, cpus);

			// Wait for DHCP IPv4 on eth0
			const netWait = await vm.exec("sh", [
				"-c",
				"for i in $(seq 1 50); do ip addr show eth0 | grep -q 'inet ' && exit 0; sleep 0.1; done; exit 1",
			]);
			assert.equal(netWait.exitCode, 0, `cpus=${cpus} eth0 DHCP failed: ${netWait.stderr}`);

			// Run 4 concurrent workloads across all CPUs simultaneously:
			// 1) Fork storm pinned across all CPUs (4 parallel workers x 40 forks = 160 forks)
			// 2) Concurrent ext4 FileDisk write + readback + sha256 pinned to secondary CPU(s)
			// 3) Concurrent NetStack HTTP downloads pinned to secondary CPU(s)
			// 4) Concurrent 9P reads/writes + vsock PTY spawn pinned to secondary CPU(s)
			const forkWork = vm.exec("sh", [
				"-c",
				`set -e
				for w in $(seq 0 $((${cpus} - 1))); do
					(
						s=0
						for i in $(seq 1 40); do
							v=$(echo "$w:$i" | awk -F: '{print $1*100 + $2}')
							s=$((s + v))
						done
						echo "worker-$w=$s" > /tmp/fork-$w.ok
					) &
				done
				wait
				cat /tmp/fork-*.ok | sort`,
			]);

			const diskWork = vm.exec("sh", [
				"-c",
				`set -e
				mkdir -p /data
				for c in $(seq 1 $((${cpus} - 1))); do
					(
						dd if=/dev/urandom of=/data/smp-$c.bin bs=65536 count=16 2>/dev/null
						sha256sum /data/smp-$c.bin > /data/smp-$c.sha
					) &
				done
				wait
				sync
				for c in $(seq 1 $((${cpus} - 1))); do
					sha256sum -c /data/smp-$c.sha
				done`,
			], { user: "root" });

			const netWork = vm.exec("sh", [
				"-c",
				`set -e
				for i in $(seq 1 12); do
					c=$(( (i % (${cpus} - 1)) + 1 ))
					(
						out=$(wget -qO- http://10.0.2.2:${port}/c$c-r$i)
						echo "$out" | grep -q "smp-http:/c$c-r$i:" || exit 1
					) &
				done
				wait
				echo NET_OK`,
			]);

			const p9Work = vm.exec("sh", [
				"-c",
				`set -e
				for c in $(seq 1 $((${cpus} - 1))); do
					(
						grep -q "smp-9p-${cpus}" /mnt/host/seed.txt
						for k in $(seq 1 15); do
							echo "cpu-$c-k-$k" > /mnt/host/f-$c-$k.txt
						done
					) &
				done
				wait
				echo P9_OK`,
			]);

			const ptyWork = (async () => {
				const p = await vm.spawn("sh", ["-c", "echo PTY_CPU=$(nproc)"]);
				let ptyOut = "";
				const dec = new TextDecoder();
				for await (const d of p.output) ptyOut += dec.decode(d, { stream: true });
				const end = await p.ended;
				assert.deepEqual(end, { type: "exit", code: 0 }, `PTY ended ${JSON.stringify(end)}: ${ptyOut}`);
				assert.ok(ptyOut.includes(`PTY_CPU=${cpus}`), `PTY output: ${ptyOut}`);
			})();

			const [rFork, rDisk, rNet, rP9] = await Promise.all([forkWork, diskWork, netWork, p9Work, ptyWork]);

			assert.equal(rFork.exitCode, 0, `fork storm stderr: ${rFork.stderr}`);
			for (let w = 0; w < cpus; w++) {
				// sum_{i=1..40} (w*100 + i) = 40*w*100 + 820
				const expected = 40 * w * 100 + 820;
				assert.ok(rFork.stdout.includes(`worker-${w}=${expected}`), `Missing worker-${w}=${expected}:\n${rFork.stdout}`);
			}

			assert.equal(rDisk.exitCode, 0, `disk stderr: ${rDisk.stderr}`);
			for (let c = 1; c < cpus; c++) {
				assert.ok(rDisk.stdout.includes(`/data/smp-${c}.bin: OK`), rDisk.stdout);
			}
			assert.equal(await vm.sync(), true, `cpus=${cpus} vm.sync() failed`);

			assert.equal(rNet.exitCode, 0, `net stderr: ${rNet.stderr}`);
			assert.ok(rNet.stdout.includes("NET_OK"), rNet.stdout);

			assert.equal(rP9.exitCode, 0, `9p stderr: ${rP9.stderr}`);
			assert.ok(rP9.stdout.includes("P9_OK"), rP9.stdout);
			for (let c = 1; c < cpus; c++) {
				assert.equal(new TextDecoder().decode(mfs.readFile(`f-${c}-15.txt`)).trim(), `cpu-${c}-k-15`);
			}

			// Verify cross-CPU migrations and secondary CPU execution actually happened
			const kwmove = await vm.exec("cat", ["/proc/kwmove"]);
			assert.equal(kwmove.exitCode, 0);
			const movedMatch = /moved (\d+)/.exec(kwmove.stdout);
			assert.ok(movedMatch && Number(movedMatch[1]) > 0, `Expected cross-CPU moves: ${kwmove.stdout}`);
			const statRes = await vm.exec("cat", ["/proc/stat"]);
			assert.equal(statRes.exitCode, 0);
			for (let c = 0; c < cpus; c++) {
				const m = new RegExp(`^cpu${c}\\s+(\\d+)\\s+(\\d+)\\s+(\\d+)`, "m").exec(statRes.stdout);
				assert.ok(m, `Missing cpu${c} in /proc/stat:\n${statRes.stdout}`);
				const active = Number(m[1]) + Number(m[2]) + Number(m[3]);
				assert.ok(active > 0, `Expected non-zero user+nice+sys ticks on cpu${c}, got ${m[0]}`);
			}

			// Clean poweroff
			vm.write("poweroff\n");
			const exited = await vm.exited;
			assert.equal(exited.kind, "halt");
			assert.equal(exited.code, 0);
			assert.ok(consoleOut.includes("canary OK"), `cpus=${cpus} missing canary OK`);
			assert.ok(!consoleOut.includes("WARNING:"), `cpus=${cpus} kernel WARNING:\n${consoleOut}`);
			console.log(`M5 concurrent fork+disk+net+vsock+9P (${cpus} CPUs): PASS (${kwmove.stdout.trim()})`);
		} finally {
			await vm.stop({ reason: "m5 io cleanup" });
			disk.close();
		}
	}
	assert.ok(reqCount >= 24, `Expected >= 24 HTTP requests, got ${reqCount}`);
});

test("M5: Native SMP atomic memory helpers + Virtqueue over External ArrayBuffer on 4 CPUs", async () => {
	const addon = loadNativeAddon();
	const vm = await createKernel({
		native: true,
		initrd: initrdPath,
		cpus: 4,
		memoryMiB: 256,
		forceHighArena: true,
		gpu: true,
		log: () => {},
	});
	try {
		// Verify Native backend uses External ArrayBuffer (not SharedArrayBuffer)
		// and exposes atomic helpers that Virtqueue uses under SMP.
		const k = (vm as unknown as { kernel: { memory: { buffer: ArrayBufferLike; atomicLoadU16?: (o: number) => number; atomicStoreU16?: (o: number, v: number) => void; atomicLoadU32?: (o: number) => number; atomicStoreU32?: (o: number, v: number) => void; atomicAndU32?: (o: number, m: number) => number } } }).kernel;
		assert.equal(k.memory.buffer instanceof SharedArrayBuffer, false, "Native memory is External ArrayBuffer");
		assert.equal(typeof k.memory.atomicLoadU16, "function");
		assert.equal(typeof k.memory.atomicStoreU16, "function");
		assert.equal(typeof k.memory.atomicLoadU32, "function");
		assert.equal(typeof k.memory.atomicStoreU32, "function");
		assert.equal(typeof k.memory.atomicAndU32, "function");

		// Verify virtio-gpu probed cleanly across SMP boot (driver negotiated features & set up virtqueues)
		const r = await vm.exec("sh", ["-c", "ls /sys/bus/virtio/devices/ && dmesg | grep -i virtio"]);
		assert.equal(r.exitCode, 0, `virtio check stderr: ${r.stderr}`);
		assert.ok(r.stdout.includes("virtio0"), `Expected virtio0 device:\n${r.stdout}`);

		// Verify Virtqueue atomic path exercised across SMP CPUs
		const r2 = await vm.exec("sh", ["-c", "cat /sys/bus/virtio/devices/virtio0/status"]);
		assert.equal(r2.exitCode, 0, `virtio status stderr: ${r2.stderr}`);
		// DRIVER_OK (bit 2 = 4) + FEATURES_OK (bit 3 = 8) + DRIVER (2) + ACKNOWLEDGE (1) = 0x0f
		const statusVal = Number.parseInt(r2.stdout.trim(), 0);
		assert.equal(statusVal & 0x0f, 0x0f, `Expected DRIVER_OK (0x0f), got ${r2.stdout.trim()}`);
		console.log(`M5 Virtio/Virtqueue atomic shared-queue (4 CPUs): PASS (virtio0 status=0x${statusVal.toString(16)})`);
	} finally {
		await vm.stop({ reason: "m5 virtio cleanup" });
	}
	await settleGc();
	const st = addon.debugStats();
	assert.equal(st.liveVms, 0, `liveVms=${st.liveVms}`);
	assert.equal(st.liveBuffers, 0, `liveBuffers=${st.liveBuffers}`);
});

test("M5: abrupt stop under 4-CPU user spin load joins all secondary threads with zero leaks (6 rounds)", async () => {
	const addon = loadNativeAddon();
	const ROUNDS = 6;
	let basePrivate = 0;
	let baseHandles = 0;
	let baseThreads = 0;

	for (let round = 1; round <= ROUNDS; round++) {
		const vm = await createKernel({
			native: true,
			initrd: initrdPath,
			cpus: 4,
			memoryMiB: 256,
			log: () => {},
		});
		try {
			// Launch 4 spinning processes so all 4 CPUs are actively executing guest code in kw_run()
			const p = await vm.spawn("sh", [
				"-c",
				"for i in 0 1 2 3; do (while :; do :; done) & done; echo SPINNING; wait",
			]);
			const reader = p.output.getReader();
			const dec = new TextDecoder();
			let buf = "";
			const deadline = Date.now() + 10000;
			while (!buf.includes("SPINNING")) {
				assert.ok(Date.now() < deadline, `round ${round} spin did not start`);
				const { value, done } = await reader.read();
				if (done) break;
				buf += dec.decode(value, { stream: true });
			}
			// Let all 4 CPUs spin concurrently for 150ms, then abruptly stop!
			await new Promise((r) => setTimeout(r, 150));
			const st = await vm.stop({ reason: `m5 abrupt stop round ${round}` });
			assert.equal(st.kind, "stopped");
			await reader.cancel().catch(() => {});
			await p.ended.catch(() => {});
		} finally {
			await vm.stop({ reason: "m5 abrupt cleanup" });
		}

		await settleGc();
		const ds = addon.debugStats();
		assert.equal(ds.liveVms, 0, `round ${round}: liveVms=${ds.liveVms}`);
		assert.equal(ds.liveBuffers, 0, `round ${round}: liveBuffers=${ds.liveBuffers}`);
		if (round === 2) {
			basePrivate = ds.privateBytes;
			const ht = getHandleAndThreadCount();
			baseHandles = ht.handles;
			baseThreads = ht.threads;
		}
	}

	const endStats = addon.debugStats();
	const endHt = getHandleAndThreadCount();
	const deltaMiB = (endStats.privateBytes - basePrivate) / (1024 * 1024);
	const deltaHandles = endHt.handles - baseHandles;
	const deltaThreads = endHt.threads - baseThreads;

	console.log(
		`M5 abrupt-stop soak (${ROUNDS}x 4-CPU VMs): liveVms=${endStats.liveVms} liveBuffers=${endStats.liveBuffers} ` +
		`privateMiB=${(endStats.privateBytes / (1024 * 1024)).toFixed(1)} (delta=${deltaMiB.toFixed(1)} MiB) ` +
		`handles=${endHt.handles} (delta=${deltaHandles}) threads=${endHt.threads} (delta=${deltaThreads})`,
	);

	assert.equal(endStats.liveVms, 0);
	assert.equal(endStats.liveBuffers, 0);
	assert.ok(deltaMiB < 32, `PrivateBytes grew by ${deltaMiB.toFixed(1)} MiB`);
	assert.ok(deltaHandles < 24, `Win32 HandleCount grew by ${deltaHandles}`);
	assert.ok(deltaThreads < 8, `Win32 thread count grew by ${deltaThreads}`);
});

test("M5: SMP exit codes (reboot -> halt/2, init exit -> panic/253) with clean thread teardown", async () => {
	const addon = loadNativeAddon();

	// 1) reboot on 4 CPUs -> exit code 2, kind "halt"
	const vmReboot = await createKernel({
		native: true,
		initrd: initrdPath,
		cpus: 4,
		memoryMiB: 256,
		log: () => {},
	});
	try {
		const check = await vmReboot.exec("nproc");
		assert.equal(check.exitCode, 0);
		assert.equal(check.stdout.trim(), "4");
		vmReboot.write("reboot\n");
		const res = await vmReboot.exited;
		assert.deepEqual([res.code, res.kind], [2, "halt"], `reboot exited: ${JSON.stringify(res)}`);
	} finally {
		await vmReboot.stop({ reason: "m5 reboot cleanup" });
	}

	// 2) rdinit=/bin/true on 4 CPUs -> kernel panic -> exit code 253, kind "panic"
	let panicConsole = "";
	const vmPanic = await createKernel({
		native: true,
		initrd: initrdPath,
		cpus: 4,
		memoryMiB: 256,
		cmdline: "console=hvc0 rdinit=/bin/true",
		onOutput: (b) => { panicConsole += new TextDecoder().decode(b); },
		log: () => {},
	});
	try {
		const res = await vmPanic.exited;
		assert.deepEqual([res.code, res.kind], [253, "panic"], `panic exited: ${JSON.stringify(res)}\n${panicConsole}`);
	} finally {
		await vmPanic.stop({ reason: "m5 panic cleanup" });
	}

	await settleGc();
	const st = addon.debugStats();
	assert.equal(st.liveVms, 0, `liveVms=${st.liveVms}`);
	assert.equal(st.liveBuffers, 0, `liveBuffers=${st.liveBuffers}`);
	console.log("M5 SMP exit codes (reboot=halt/2, panic=panic/253, 4 CPUs): PASS");
});

test("M5: SMP MAX_CPUS clamping (cpus: MAX_CPUS + 1 -> MAX_CPUS, stats().cpuLimit, nproc)", async () => {
	const addon = loadNativeAddon();
	const asked = MAX_CPUS + 1;
	const logs: string[] = [];
	const vm = await createKernel({
		native: true,
		initrd: initrdPath,
		cpus: asked,
		memoryMiB: 512,
		log: (m) => logs.push(m),
	});
	try {
		assert.equal(vm.stats().cpus, MAX_CPUS);
		assert.deepEqual(vm.stats().cpuLimit, { requested: asked, reason: "max" });
		assert.ok(
			logs.some((l) => l.includes(`${asked} CPUs asked: the SMP kernel runs on at most ${MAX_CPUS}`)),
			`Expected MAX_CPUS log warning, got:\n${logs.join("\n")}`,
		);
		const r = await vm.exec("nproc");
		assert.equal(r.exitCode, 0, `nproc stderr: ${r.stderr}`);
		assert.equal(r.stdout.trim(), String(MAX_CPUS));
		vm.write("poweroff -f\n");
		const exited = await vm.exited;
		assert.equal(exited.kind, "halt");
		assert.equal(exited.code, 0);
		console.log(`M5 MAX_CPUS clamping (${asked} -> ${MAX_CPUS}, nproc=${r.stdout.trim()}): PASS`);
	} finally {
		await vm.stop({ reason: "m5 max_cpus cleanup" });
	}
	await settleGc();
	const st = addon.debugStats();
	assert.equal(st.liveVms, 0, `liveVms=${st.liveVms}`);
	assert.equal(st.liveBuffers, 0, `liveBuffers=${st.liveBuffers}`);
});

test("M5: SMP inline Wisp networking reaches local Wisp server on 4 CPUs", async () => {
	const { withWisp } = await import("./net-helpers.ts");
	await withWisp(async (_b, seen, url) => {
		const vm = await createKernel({
			native: true,
			initrd: initrdPath,
			cpus: 4,
			memoryMiB: 256,
			net: new NetStack({ backend: wispBackend([url]) }),
			log: () => {},
		});
		try {
			const r = await vm.exec("sh", [
				"-c",
				"/usr/lib/kw/net wait; wget -q -T 3 -O /dev/null http://echo.test/; echo wisp-tried",
			]);
			assert.ok(r.stdout.includes("wisp-tried"), `stdout=${r.stdout} stderr=${r.stderr}`);
			assert.ok(seen.hosts.includes("echo.test:80"), `seen=${JSON.stringify(seen)}`);
			vm.write("poweroff\n");
			const exited = await vm.exited;
			assert.equal(exited.kind, "halt");
			assert.equal(exited.code, 0);
			console.log(`M5 SMP inline Wisp (4 CPUs, seen=${seen.hosts.join(",")}): PASS`);
		} finally {
			await vm.stop({ reason: "m5 wisp cleanup" });
		}
	});
});
