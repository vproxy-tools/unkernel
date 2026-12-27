// SPDX-License-Identifier: MIT
// Copyright (C) 2026 unkernel contributors
// M3 verification: full kw_defconfig native kernel + all 64 device imports,
// Alpine & Debian boot via CLI --native, erofs root + ext4 data disk + sync(),
// NetStack + WebTransport networking, vm.spawn()/vm.exec() (kwtty over vsock),
// 9P mounts (MemoryFs + nodeFs), and kwtest (non-snapshot) + abitest.

import test from "node:test";
import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { nodeNativeRuntime, createKernel, directBackend, MemoryFs, NetStack, nodeFs, WebTransportNetDevice } from "../js/node.ts";

const execFileP = promisify(execFile);
const rootDir = path.resolve(fileURLToPath(new URL("..", import.meta.url)));
const cliPath = path.join(rootDir, "js", "cli.ts");
const kernelPath = nodeNativeRuntime().defaultKernelPath();
const initrdPath = path.join(rootDir, "native", "build", "base.cpio");
const alpinePath = path.join(rootDir, "vendor", "build", "distro", "alpine.erofs");
const debianPath = path.join(rootDir, "vendor", "build", "distro", "debian.erofs");

async function runCli(args: string[], timeoutMs = 90000): Promise<{ code: number; stdout: string; stderr: string }> {
	try {
		const { stdout, stderr } = await execFileP(process.execPath, [cliPath, ...args], {
			cwd: rootDir,
			timeout: timeoutMs,
			maxBuffer: 16 * 1024 * 1024,
		});
		return { code: 0, stdout, stderr };
	} catch (e) {
		const err = e as { code?: number; stdout?: string; stderr?: string };
		return { code: typeof err.code === "number" ? err.code : 1, stdout: err.stdout ?? "", stderr: err.stderr ?? "" };
	}
}

test("M3: CLI --native boots Alpine with erofs root + ext4 data disk, sync() and persistence", async (t) => {
	const dir = mkdtempSync(path.join(tmpdir(), "uk-m3-data-"));
	t.after(() => rmSync(dir, { recursive: true, force: true }));
	const dataImg = path.join(dir, "kwdata.img");

	// First boot: create ext4 data disk from template, write to /data and overlay root, sync, poweroff
	const r1 = await runCli([
		"--native", "--distro", "alpine", "--data", dataImg, "--no-net", "--timeout", "60",
		"--input", "{3}sudo sh -c 'echo M3_DATA_OK > /data/persist.txt && echo M3_ROOT_OK > /etc/m3_root.txt'; sync; cat /data/persist.txt /etc/m3_root.txt\\n{1}{sync}{2}poweroff\\n",
	]);
	assert.equal(r1.code, 0, `First Alpine boot failed (code=${r1.code}):\n${r1.stderr}\n${r1.stdout.slice(-1000)}`);
	assert.match(r1.stdout, /Welcome to Alpine Linux/);
	assert.match(r1.stdout, /M3_DATA_OK/);
	assert.match(r1.stdout, /M3_ROOT_OK/);
	assert.match(r1.stderr, /sync: block flush after \d+ ms/, `Expected block flush on sync:\n${r1.stderr}`);

	// Second boot with same data disk: verify persistence on both /data and overlay root
	const r2 = await runCli([
		"--native", "--distro", "alpine", "--data", dataImg, "--no-net", "--timeout", "60",
		"--input", "{3}echo CHECK_DATA=$(cat /data/persist.txt); echo CHECK_ROOT=$(cat /etc/m3_root.txt)\\n{2}poweroff\\n",
	]);
	assert.equal(r2.code, 0, `Second Alpine boot failed (code=${r2.code}):\n${r2.stderr}\n${r2.stdout.slice(-1000)}`);
	assert.match(r2.stdout, /CHECK_DATA=M3_DATA_OK/);
	assert.match(r2.stdout, /CHECK_ROOT=M3_ROOT_OK/);
});

test("M3: CLI --native boots Debian (erofs + glibc + apt)", { skip: !existsSync(debianPath) && "debian.erofs not present" }, async () => {
	const r = await runCli([
		"--native", "--distro", "debian", "--no-net", "--timeout", "90",
		"--input", "{5}getconf GNU_LIBC_VERSION; apt --version; head -n 2 /etc/os-release\\n{2}poweroff\\n",
	], 120000);
	assert.equal(r.code, 0, `Debian boot failed (code=${r.code}):\n${r.stderr}\n${r.stdout.slice(-1000)}`);
	assert.match(r.stdout, /glibc \d+\.\d+/);
	assert.match(r.stdout, /apt \d+\.\d+/);
	assert.match(r.stdout, /Debian GNU\/Linux/);
});

test("M3: NetStack direct networking, vm.spawn()/vm.exec() (kwtty over vsock), vm.fetch(), and 9P mounts", async (t) => {
	const hostDir = mkdtempSync(path.join(tmpdir(), "uk-m3-9p-"));
	t.after(() => rmSync(hostDir, { recursive: true, force: true }));
	writeFileSync(path.join(hostDir, "from_host.txt"), "HELLO_FROM_WINDOWS_HOST\n");

	const memfs = new MemoryFs({ "greeting.txt": "HELLO_MEMFS\n" });

	const httpSrv = createServer((req, res) => {
		res.writeHead(200, { "content-type": "text/plain" });
		res.end(`NETSTACK_OK:${req.url}`);
	});
	await new Promise<void>((resolve) => httpSrv.listen(0, "127.0.0.1", () => resolve()));
	t.after(() => httpSrv.close());
	const port = (httpSrv.address() as AddressInfo).port;

	const net = new NetStack({ backend: directBackend(), hostLoopback: true });
	const vm = await createKernel({
		native: true,
		kernel: kernelPath,
		initrd: initrdPath,
		distro: alpinePath,
		memoryMiB: 512,
		forceHighArena: true,
		net,
		mounts: {
			"/mnt/mem": memfs,
			"/mnt/host": nodeFs(hostDir),
		},
	});
	t.after(() => vm.stop({ reason: "test cleanup" }));

	// 1. vm.exec() over kwtty/vsock
	const ex1 = await vm.exec("sh", ["-c", "uname -m && id -un"]);
	assert.equal(ex1.exitCode, 0);
	assert.match(ex1.stdout, /aarch64/);

	// 2. 9P mounts (both MemoryFs and nodeFs) read & write
	const ex9p = await vm.exec("sh", ["-c",
		"cat /mnt/mem/greeting.txt && cat /mnt/host/from_host.txt && " +
		"echo WRITTEN_BY_GUEST > /mnt/host/from_guest.txt && " +
		"echo MEM_BY_GUEST > /mnt/mem/from_guest.txt",
	]);
	assert.equal(ex9p.exitCode, 0, `9P exec failed: ${ex9p.stderr}`);
	assert.match(ex9p.stdout, /HELLO_MEMFS/);
	assert.match(ex9p.stdout, /HELLO_FROM_WINDOWS_HOST/);
	assert.equal(readFileSync(path.join(hostDir, "from_guest.txt"), "utf8").trim(), "WRITTEN_BY_GUEST");
	assert.equal(new TextDecoder().decode(memfs.readFile("from_guest.txt")).trim(), "MEM_BY_GUEST");

	// 3. NetStack outbound HTTP to host loopback (10.0.2.2)
	const exNet = await vm.exec("sh", ["-c", `for i in 1 2 3 4 5 6 7 8 9 10; do ip addr show eth0 | grep -q 'inet ' && break; sleep 0.3; done; wget -qO- http://10.0.2.2:${port}/hello`]);
	assert.equal(exNet.exitCode, 0, `NetStack wget failed: ${exNet.stderr}`);
	assert.equal(exNet.stdout.trim(), "NETSTACK_OK:/hello");

	// 4. vm.spawn() on PTY
	const pty = await vm.spawn("sh", ["-c", "stty size; echo PTY_NATIVE_OK"], { cols: 100, rows: 30 });
	let ptyOut = "";
	const ptyReader = pty.output.getReader();
	const dec = new TextDecoder();
	for (;;) {
		const { done, value } = await ptyReader.read();
		if (done) break;
		ptyOut += dec.decode(value, { stream: true });
	}
	const ptyEnd = await pty.ended;
	assert.equal(ptyEnd.type, "exit");
	assert.equal(ptyEnd.code, 0);
	assert.match(ptyOut, /30 100/);
	assert.match(ptyOut, /PTY_NATIVE_OK/);

	// 5. vm.fetch() inbound to guest loopback HTTP server over kwtty/vsock
	// Alpine can install OpenBSD nc, which does not support BusyBox's -e.
	const srvProc = await vm.spawn("busybox", [
		"nc", "-lk", "-s", "127.0.0.1", "-p", "8088", "-e", "sh", "-c", "printf 'HTTP/1.0 200 OK\\r\\n\\r\\nGUEST_HTTP_OK'",
	], { pty: false });
	void new Response(srvProc.stdout).arrayBuffer().catch(() => {});
	void new Response(srvProc.stderr).arrayBuffer().catch(() => {});
	let resp: Response | undefined;
	for (let i = 0; !resp; i++) {
		try {
			resp = await vm.fetch("http://127.0.0.1:8088/");
		} catch (e) {
			if (i > 30) throw e;
			await new Promise((r) => setTimeout(r, 100));
		}
	}
	assert.equal(resp.status, 200);
	assert.equal(await resp.text(), "GUEST_HTTP_OK");
	srvProc.kill();
});

async function detectWsl2Distro(): Promise<string | null> {
	if (process.env.WSL_DISTRO) return process.env.WSL_DISTRO;
	try {
		const { stdout } = await execFileP("wsl", ["-l", "-v"], {
			encoding: "buffer",
			env: { ...process.env, WSL_UTF8: "1" },
			timeout: 5000,
		});
		const text = (stdout.includes(0) ? stdout.toString("utf16le") : stdout.toString("utf8")).replace(/^\uFEFF/, "");
		const candidates: Array<{ name: string; isDefault: boolean; running: boolean }> = [];
		for (const line of text.split(/\r?\n/).slice(1)) {
			const m = /^\s*(\*)?\s*(.+?)\s+(\S+)\s+([12])\s*$/.exec(line);
			if (!m || m[4] !== "2") continue;
			const name = m[2]!.trim();
			if (/^(docker-desktop|rancher-desktop|podman-machine)/i.test(name)) continue;
			candidates.push({ name, isDefault: Boolean(m[1]), running: m[3]!.toLowerCase() === "running" });
		}
		const pick = candidates.find((c) => c.isDefault) ?? candidates.find((c) => c.running) ?? candidates[0];
		return pick ? pick.name : null;
	} catch {
		return null;
	}
}

test("M3: WebTransport (HTTP/3 QUIC datagrams) L2 bridge networking on Native", async (t) => {
	// Verify the optional native WebTransport addon matches the current OS/arch
	// (shared Windows/WSL2 checkouts may only have Windows webtransport.node in node_modules).
	const quicheAddonPath = path.join(
		rootDir,
		"node_modules",
		"@fails-components",
		"webtransport-transport-http3-quiche",
		"build",
		"Release",
		"webtransport.node",
	);
	if (!existsSync(quicheAddonPath)) {
		t.skip("@fails-components/webtransport-transport-http3-quiche native addon not installed");
		return;
	}
	const hdr = readFileSync(quicheAddonPath).subarray(0, 4);
	const isElf = hdr[0] === 0x7f && hdr[1] === 0x45 && hdr[2] === 0x4c && hdr[3] === 0x46;
	const isPe = hdr[0] === 0x4d && hdr[1] === 0x5a;
	if ((process.platform === "linux" && !isElf) || (process.platform === "win32" && !isPe)) {
		t.skip(`@fails-components/webtransport native addon (${quicheAddonPath}) is built for another OS, not ${process.platform}`);
		return;
	}

	const isWin = process.platform === "win32";
	const serverPath = path.join(rootDir, "vendor", "build", "unkernel-net-server");
	const netServerBin = process.platform === "darwin" ? "/artifacts/unkernel-net-server" : isWin
		? `/mnt/${rootDir[0]!.toLowerCase()}${rootDir.slice(2).replace(/\\/g, "/")}/vendor/build/unkernel-net-server`
		: serverPath;

	let runRootCmd: (script: string) => ReturnType<typeof spawn>;
	let runRootCleanup: (cmd: string) => Promise<unknown>;
	if (isWin) {
		const wslDistro = await detectWsl2Distro();
		if (!wslDistro) {
			t.skip("no WSL2 distro found; set WSL_DISTRO to override");
			return;
		}
		runRootCmd = (script) => {
			const p = spawn("wsl", ["-d", wslDistro, "-u", "root", "--", "bash", "-s"], {
				stdio: ["pipe", "pipe", "pipe"],
			});
			p.stdin!.end(script + "\n");
			return p;
		};
		runRootCleanup = (cmd) =>
			execFileP("wsl", ["-d", wslDistro, "-u", "root", "--", "bash", "-c", cmd], { timeout: 5000 });
	} else if (process.platform === "darwin") {
		const container = process.env.UK_TAP_CONTAINER;
		if (!container) {
			t.skip("run node native/build.mjs test for the Linux TAP container");
			return;
		}
		runRootCmd = (script) => {
			const p = spawn("docker", ["exec", "-i", container, "bash", "-s"], { stdio: ["pipe", "pipe", "pipe"] });
			p.stdin!.end(script + "\n");
			return p;
		};
		runRootCleanup = (cmd) => execFileP("docker", ["exec", container, "bash", "-c", cmd], { timeout: 5000 });
	} else {
		const isRoot = typeof process.getuid === "function" && process.getuid() === 0;
		let useSudo = false;
		if (!isRoot) {
			try {
				await execFileP("sudo", ["-n", "true"], { timeout: 3000 });
				useSudo = true;
			} catch {
				t.skip("requires root or passwordless sudo to create TAP kwtap9");
				return;
			}
		}
		runRootCmd = (script) => {
			const p = useSudo
				? spawn("sudo", ["-n", "bash", "-s"], { stdio: ["pipe", "pipe", "pipe"] })
				: spawn("bash", ["-s"], { stdio: ["pipe", "pipe", "pipe"] });
			p.stdin!.end(script + "\n");
			return p;
		};
		runRootCleanup = (cmd) =>
			useSudo
				? execFileP("sudo", ["-n", "bash", "-c", cmd], { timeout: 5000 })
				: execFileP("bash", ["-c", cmd], { timeout: 5000 });
	}

	// Only build after the addon, WSL and TAP checks. Shared Windows/WSL
	// checkouts may already have a Linux server but no Go on this host.
	try {
		await execFileP("go", ["build", "-buildvcs=false", "-o", serverPath, "."], {
			cwd: path.join(rootDir, "server"),
			env: { ...process.env, GOOS: "linux", GOARCH: process.arch === "arm64" ? "arm64" : "amd64", CGO_ENABLED: "0" },
		});
	} catch (err) {
		if ((err as NodeJS.ErrnoException).code !== "ENOENT" || !existsSync(serverPath)) throw err;
	}

	// Start vendor/build/unkernel-net-server + tiny HTTP server on TAP kwtap9 (10.19.0.1)
	const wslScript = [
		"rm -f /tmp/uk-m3-wt.json /tmp/uk-m3-wt.log",
		`'${netServerBin.replace(/'/g, "'\\''")}' ` +
			(process.platform === "darwin" ? "-public-host 127.0.0.1 " : "") +
			"-listen :14433 -tap kwtap9 -ip 10.19.0.1/24 -ip6 '' -state-file /tmp/uk-m3-wt.json -cert-dir /tmp/uk-m3-wt-cert >/tmp/uk-m3-wt.log 2>&1 &",
		"WT_PID=$!",
		"trap 'kill $WT_PID $HTTP_PID 2>/dev/null || true' EXIT",
		"for i in $(seq 1 50); do [ -s /tmp/uk-m3-wt.json ] && break; sleep 0.1; done",
		"python3 - <<'PY' &",
		"import http.server",
		"class H(http.server.BaseHTTPRequestHandler):",
		"    def do_GET(self):",
		"        self.send_response(200)",
		"        self.send_header('Content-Length', '15')",
		"        self.end_headers()",
		"        self.wfile.write(b'WEBTRANSPORT_OK')",
		"    def log_message(self, *a): pass",
		"http.server.HTTPServer(('10.19.0.1', 18089), H).serve_forever()",
		"PY",
		"HTTP_PID=$!",
		"cat /tmp/uk-m3-wt.json",
		"echo READY_WT",
		"wait $WT_PID",
	].join("\n");

	const wslProc = runRootCmd(wslScript);
	t.after(async () => {
		try { wslProc.kill(); } catch {}
		wslProc.stdout?.destroy();
		wslProc.stderr?.destroy();
		wslProc.unref();
		try {
			await runRootCleanup("pkill -f 'kwtap9' || true; pkill -f '10.19.0.1.*18089' || true; ip link del kwtap9 2>/dev/null || true");
		} catch {}
	});

	let wslOut = "";
	await new Promise<void>((resolve, reject) => {
		const timer = setTimeout(() => reject(new Error(`WebTransport server did not become ready:\n${wslOut}`)), 15000);
		wslProc.stdout!.on("data", (d: Buffer) => {
			wslOut += d.toString("utf8");
			if (wslOut.includes("READY_WT")) {
				clearTimeout(timer);
				resolve();
			}
		});
		wslProc.stderr!.on("data", (d: Buffer) => { wslOut += d.toString("utf8"); });
		wslProc.once("exit", (code) => {
			clearTimeout(timer);
			reject(new Error(`WebTransport server exited early (${code}):\n${wslOut}`));
		});
	});

	const jsonMatch = wslOut.match(/\{[\s\S]*?\}/);
	assert.ok(jsonMatch, `Failed to parse wt-server JSON:\n${wslOut}`);
	const wtInfo = JSON.parse(jsonMatch[0]!) as { url: string; certHash: string; mtu: number };

	const wtNet = new WebTransportNetDevice({
		url: wtInfo.url,
		certHash: wtInfo.certHash,
		mtu: wtInfo.mtu,
		log: () => {},
	});

	const vm = await createKernel({
		native: true,
		kernel: kernelPath,
		initrd: initrdPath,
		distro: alpinePath,
		memoryMiB: 512,
		forceHighArena: true,
		net: wtNet,
	});
	t.after(() => vm.stop({ reason: "test cleanup" }));

	// Configure static IP on guest eth0, ping TAP 10.19.0.1, and fetch HTTP over real QUIC datagrams
	const res = await vm.exec("sh", ["-c",
		"sudo ip addr flush dev eth0 && " +
		"sudo ip addr add 10.19.0.11/24 dev eth0 && " +
		"sudo ip link set eth0 up && " +
		"ping -c 2 -W 3 10.19.0.1 && " +
		"wget -qO- http://10.19.0.1:18089/",
	]);
	assert.equal(res.exitCode, 0, `WebTransport guest ping/HTTP failed:\nstdout=${res.stdout}\nstderr=${res.stderr}`);
	assert.match(res.stdout, /2 packets received|2 received/);
	assert.match(res.stdout, /WEBTRANSPORT_OK/);
});

test("M3: kwtest non-snapshot checks all pass and abitest passes with 0 failures", async () => {
	// 1. abitest
	const abiRes = await runCli([
		"--native", "--no-net", "--append", "console=hvc0 rdinit=/usr/bin/abitest", "--timeout", "60",
	]);
	assert.equal(abiRes.code, 0, `abitest failed (code=${abiRes.code}):\n${abiRes.stdout.slice(-1500)}`);
	assert.match(abiRes.stdout, /abitest: 0 failure\(s\)/);
	assert.match(abiRes.stdout, /canary OK/);

	// 2. kwtest (with --display --shm; expect ONLY park failure since CONFIG_KW_PARK is disabled in native)
	const kwRes = await runCli([
		"--native", "--display", "--shm", "--append", "console=hvc0 rdinit=/usr/bin/kwtest", "--timeout", "120",
	]);
	const failLines = kwRes.stdout
		.split(/\r?\n/)
		.filter((l) => l.trim().startsWith("FAIL "));
	assert.deepEqual(
		failLines.map((l) => l.trim()),
		["FAIL park: no /proc/kwpark"],
		`Unexpected kwtest failures:\n${failLines.join("\n")}\nOutput tail:\n${kwRes.stdout.slice(-2000)}`,
	);
	assert.match(kwRes.stdout, /kwtest: 1 failure\(s\)/);
	assert.match(kwRes.stdout, /canary OK/);
});
