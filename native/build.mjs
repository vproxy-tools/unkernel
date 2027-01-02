#!/usr/bin/env node
// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors
// Build and check the Native host artifacts (libunkernel.{dll,so,dylib}, unkernel_node.node, unkernel[.exe])
// and the Native Linux kernels (vmlinux.elf, vmlinux-smp.elf, base.cpio via kernel/build.sh native[-smp]).
//
//   node native/build.mjs [check|abi|dll|node|go|kernel|kernel-smp|all|m0|fixtures|deps|test-c|test-ebpf|test|test-go]   (default: all)
//
// Environment:
//   CMAKE=...            Path to cmake executable (auto-detected from PATH or VS2022)
//   CONFIG=Release|Debug CMake build configuration (default: Release)
//   UK_DPDK=ON           Build the optional Linux DPDK plugin (default: OFF)
//   WSL_DISTRO=...       Override the auto-detected WSL2 distro on Windows
//   KSRC=...             Linux kernel tree path in Linux/WSL2 (optional; kernel/build.sh defaults to ~/.cache/unkernel)
//   LINUX_REPO=...       Optional unkernel-linux mirror accessible from Linux/WSL2
//   KW_BUILD=...         Kernel build output root in Linux/WSL2 (optional)
//   NODE_INCLUDE_DIR=... Override Node N-API headers dir for hosts/node
//   NODE_LIB=...         Override node.lib path on Windows for hosts/node

import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, readFileSync, writeFileSync, unlinkSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const rootDir = path.resolve(fileURLToPath(new URL("..", import.meta.url)));
const nativeDir = path.join(rootDir, "native");
const nodeHostDir = path.join(rootDir, "hosts", "node");
const goHostDir = path.join(rootDir, "hosts", "go");
const transportDir = path.join(rootDir, "transport");
const config = process.env.CONFIG || "Release";
const isWin = process.platform === "win32";
const isMac = process.platform === "darwin";
const linuxArm = path.join(nativeDir, "linux-arm64.sh");

function detectWsl2Distro() {
	if (process.env.WSL_DISTRO) return process.env.WSL_DISTRO;
	if (!isWin) return null;
	try {
		const raw = execFileSync("wsl", ["-l", "-v"], {
			stdio: ["ignore", "pipe", "ignore"],
			env: { ...process.env, WSL_UTF8: "1" },
		});
		const text = (raw.includes(0) ? raw.toString("utf16le") : raw.toString("utf8")).replace(/^\uFEFF/, "");
		const candidates = [];
		for (const line of text.split(/\r?\n/).slice(1)) {
			const m = /^\s*(\*)?\s*(.+?)\s+(\S+)\s+([12])\s*$/.exec(line);
			if (!m || m[4] !== "2") continue;
			const name = m[2].trim();
			if (/^(docker-desktop|rancher-desktop|podman-machine)/i.test(name)) continue;
			candidates.push({ name, isDefault: Boolean(m[1]), running: m[3].toLowerCase() === "running" });
		}
		const pick = candidates.find((c) => c.isDefault) || candidates.find((c) => c.running) || candidates[0];
		return pick ? pick.name : null;
	} catch {
		return null;
	}
}

function run(cmd, args, opts = {}) {
	const r = spawnSync(cmd, args, { stdio: "inherit", cwd: rootDir, ...opts });
	if (r.error) throw r.error;
	if (r.status !== 0) process.exit(r.status ?? 1);
}

function capture(cmd, args) {
	try {
		return execFileSync(cmd, args, { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
	} catch {
		return null;
	}
}

function findCmake() {
	if (process.env.CMAKE && existsSync(process.env.CMAKE)) return process.env.CMAKE;
	if (capture("cmake", ["--version"])) return "cmake";
	if (isWin) {
		const vswhere = path.join(
			process.env["ProgramFiles(x86)"] || "C:\\Program Files (x86)",
			"Microsoft Visual Studio",
			"Installer",
			"vswhere.exe",
		);
		if (existsSync(vswhere)) {
			const vsPath = capture(vswhere, ["-latest", "-products", "*", "-property", "installationPath"]);
			if (vsPath) {
				const candidate = path.join(
					vsPath,
					"Common7",
					"IDE",
					"CommonExtensions",
					"Microsoft",
					"CMake",
					"CMake",
					"bin",
					"cmake.exe",
				);
				if (existsSync(candidate)) return candidate;
			}
		}
		for (const edition of ["Community", "Professional", "Enterprise", "BuildTools"]) {
			const candidate = `C:\\Program Files\\Microsoft Visual Studio\\2022\\${edition}\\Common7\\IDE\\CommonExtensions\\Microsoft\\CMake\\CMake\\bin\\cmake.exe`;
			if (existsSync(candidate)) return candidate;
		}
	}
	return null;
}

function toWslPath(winPath) {
	const m = /^([A-Za-z]):[\\/](.*)$/.exec(winPath);
	if (!m) return winPath.replace(/\\/g, "/");
	return `/mnt/${m[1].toLowerCase()}/${m[2].replace(/\\/g, "/")}`;
}

function shQuote(s) {
	return `'${s.replace(/'/g, "'\\''")}'`;
}

function shPath(s) {
	if (s === "~") return '"$HOME"';
	if (s.startsWith("~/")) return `"$HOME"/${shQuote(s.slice(2))}`;
	return shQuote(s);
}

function note(name, msg) {
	console.log(`  ${name.padEnd(16)} ${msg}`);
}

function checkPrereqs() {
	let ok = true;
	console.log("Checking Native build prerequisites:");

	const nodeVer = process.versions.node;
	const major = Number(nodeVer.split(".")[0]);
	if (major >= 24) {
		note("node", `v${nodeVer}`);
	} else {
		note("node", `MISSING: need >= 24, have v${nodeVer}`);
		ok = false;
	}

	const cmake = findCmake();
	if (cmake) {
		const firstLine = (capture(cmake, ["--version"]) || "").split(/\r?\n/)[0];
		note("cmake", `${firstLine} (${cmake})`);
	} else {
		note("cmake", "MISSING: install CMake >= 3.24 or Visual Studio 2022 C++ CMake tools (or set CMAKE=)");
		ok = false;
	}

	if (isWin) {
		const gypDir = path.join(process.env.LOCALAPPDATA || "", "node-gyp", "Cache", nodeVer);
		const incDir = process.env.NODE_INCLUDE_DIR || path.join(gypDir, "include", "node");
		const libFile = process.env.NODE_LIB || path.join(gypDir, "x64", "node.lib");
		if (existsSync(path.join(incDir, "node_api.h"))) {
			note("node-api", incDir);
		} else {
			note("node-api", `MISSING: node_api.h not found in ${incDir} (run 'npx node-gyp install' or set NODE_INCLUDE_DIR=)`);
			ok = false;
		}
		if (existsSync(libFile)) {
			note("node.lib", libFile);
		} else {
			note("node.lib", `MISSING: ${libFile} (run 'npx node-gyp install' or set NODE_LIB=)`);
			ok = false;
		}

		const wslDistro = detectWsl2Distro();
		if (!wslDistro) {
			note("wsl2", "not found (needed only for `kernel`; install a WSL2 distro or set WSL_DISTRO=)");
		} else {
			const wslCheck = capture("wsl", ["-d", wslDistro, "--", "bash", "-ic", "echo ok && zig version && clang --version | head -1"]);
			if (wslCheck) {
				const lines = wslCheck.split(/\r?\n/).filter(Boolean);
				note(`wsl:${wslDistro}`, lines.slice(1).join("; ") || "ok");
			} else {
				note(`wsl:${wslDistro}`, "not ready (needed only for `kernel`; see native/README.md)");
			}
		}
	} else {
		const prefixInc = path.resolve(process.execPath, "..", "..", "include", "node");
		const gypInc = path.join(process.env.HOME || "", ".cache", "node-gyp", nodeVer, "include", "node");
		const incDir = process.env.NODE_INCLUDE_DIR || (existsSync(path.join(prefixInc, "node_api.h")) ? prefixInc : gypInc);
		if (existsSync(path.join(incDir, "node_api.h"))) {
			note("node-api", incDir);
		} else {
			note("node-api", `MISSING: node_api.h not found in ${incDir} (run 'npx node-gyp install' or set NODE_INCLUDE_DIR=)`);
			ok = false;
		}
		if (isMac) {
			const docker = capture("docker", ["info", "--format", "{{.Architecture}}"]);
			note("docker", docker || "not running (needed for Linux builds)");
			if (process.arch !== "arm64") note("host", "Apple Silicon requires arm64 Node.js");
			if (!docker || process.arch !== "arm64") ok = false;
		} else {
			const zig = capture("zig", ["version"]);
			note("zig", zig || "not found (needed for `kernel`)");
		}
		const clang = capture("clang", ["--version"]);
		note("clang", clang ? clang.split(/\r?\n/)[0] : "not found (needed for `kernel`)");
	}

	const goVer = capture("go", ["version"]);
	if (goVer) {
		const toolchain = capture("go", ["env", "GOTOOLCHAIN"]) || "auto";
		note("go", `${goVer} (GOTOOLCHAIN=${toolchain})`);
	} else {
		note("go", "not found (needed for Go and WebTransport tests; see hosts/go/README.md)");
	}

	if (!ok) process.exit(1);
}

function buildAbi() {
	run(process.execPath, [path.join(nativeDir, "tools", "gen_device_abi.mjs")]);
}

function sharedLibName() {
	if (isWin) return "libunkernel.dll";
	if (process.platform === "darwin") return "libunkernel.dylib";
	return "libunkernel.so";
}

function buildDll() {
	const cmake = findCmake();
	if (!cmake) {
		console.error("cmake not found. Install CMake >= 3.24 / VS2022 C++ tools or set CMAKE=.");
		process.exit(1);
	}
	const buildDir = path.join(nativeDir, "build", isWin ? "win64" : "unix");
	const configureArgs = ["-S", nativeDir, "-B", buildDir, `-DUK_DPDK=${process.env.UK_DPDK || "OFF"}`];
	if (isWin) {
		configureArgs.push("-A", "x64");
	} else {
		configureArgs.push(`-DCMAKE_BUILD_TYPE=${config}`);
	}
	run(cmake, configureArgs);
	run(cmake, ["--build", buildDir, "--config", config]);
}

function buildNode() {
	const cmake = findCmake();
	if (!cmake) {
		console.error("cmake not found. Install CMake >= 3.24 / VS2022 C++ tools or set CMAKE=.");
		process.exit(1);
	}
	const dllDir = path.join(nativeDir, "build", isWin ? "win64" : "unix", config);
	const expectedLib = isWin ? "libunkernel.lib" : sharedLibName();
	if (!existsSync(path.join(dllDir, expectedLib))) {
		buildDll();
	}
	const buildDir = isWin ? path.join(nodeHostDir, "build") : path.join(nodeHostDir, "build", "unix");
	const configureArgs = ["-S", nodeHostDir, "-B", buildDir];
	if (isWin) {
		configureArgs.push("-A", "x64");
	} else {
		configureArgs.push(`-DCMAKE_BUILD_TYPE=${config}`);
	}
	if (process.env.NODE_INCLUDE_DIR) configureArgs.push(`-DNODE_INCLUDE_DIR=${process.env.NODE_INCLUDE_DIR}`);
	if (process.env.NODE_LIB) configureArgs.push(`-DNODE_LIB=${process.env.NODE_LIB}`);
	configureArgs.push(`-DLIBUNKERNEL_DIR=${dllDir}`);
	run(cmake, configureArgs);
	run(cmake, ["--build", buildDir, "--config", config]);
}

function linuxBuild(step, hybrid = process.env.KW_NATIVE_HYBRID === "1") {
	if (isMac) {
		run(linuxArm, [step]);
		return;
	}
	const script = {
		kernel: "kernel/build.sh native",
		"kernel-smp": "kernel/build.sh native-smp",
		m0: "native/tests/build-m0.sh",
		fixtures: "native/tests/fixtures.sh",
	}[step];
	if (isWin) {
		const wslDistro = detectWsl2Distro();
		if (!wslDistro) {
			console.error("No WSL2 distro found. Install a WSL2 distro or set WSL_DISTRO=.");
			process.exit(1);
		}
		const wslRoot = toWslPath(rootDir);
		const envParts = [];
		if (process.env.KSRC) envParts.push(`KSRC=${shPath(process.env.KSRC)}`);
		if (process.env.KW_BUILD) envParts.push(`KW_BUILD=${shPath(process.env.KW_BUILD)}`);
		if (hybrid) envParts.push("KW_NATIVE_HYBRID=1");
		const envPrefix = envParts.length ? `${envParts.join(" ")} ` : "";
		const cmd = `cd ${shQuote(wslRoot)} && ${envPrefix}${script}`;
		console.log(`Running in WSL2 (${wslDistro}): ${cmd}`);
		const env = { ...process.env };
		if (env.LINUX_REPO) env.WSLENV = [env.WSLENV, "LINUX_REPO/u"].filter(Boolean).join(":");
		run("wsl", ["-d", wslDistro, "--", "bash", "-ic", cmd], { env });
	} else {
		run("bash", ["-c", hybrid ? `KW_NATIVE_HYBRID=1 ${script}` : script]);
	}
}

function buildGo() {
	if (!capture("go", ["version"])) {
		console.error("go not found. Install Go (GOTOOLCHAIN=auto with go 1.26.0 in hosts/go/go.mod).");
		process.exit(1);
	}
	const dllDir = path.join(nativeDir, "build", isWin ? "win64" : "unix", config);
	if (!existsSync(path.join(dllDir, sharedLibName()))) {
		buildDll();
	}
	const outBin = path.join(nativeDir, "build", isWin ? "unkernel.exe" : "unkernel");
	run("go", ["build", "-o", outBin, "./cmd/unkernel"], {
		cwd: goHostDir,
		env: { ...process.env, CGO_ENABLED: isWin ? "0" : "1" },
	});
	console.log(`Built Go host CLI: ${outBin}`);
	if (process.platform === "linux") {
		const undocker = path.join(nativeDir, "build", "undocker");
		run("go", ["build", "-o", undocker, "./cmd/undocker"], {
			cwd: goHostDir,
			env: { ...process.env, CGO_ENABLED: "1" },
		});
		console.log(`Built undocker: ${undocker}`);
	}
}

function runCTests(extendedBpf = false) {
	linuxBuild("m0");
	const out = path.join(nativeDir, "build");
	const host = path.join(out, isWin ? "win64" : "unix", config);
	const exe = isWin ? ".exe" : "";
	run(path.join(host, "uk_m0_test" + exe), [path.join(out, "m0_test.elf")]);
	// Refuse an incompatible boot block before entering any kernel code.
	const bad = path.join(out, "wrong-abi.elf");
	const prefix = process.arch === "x64" ? "vmlinux-hybrid" : "vmlinux";
	const image = readFileSync(path.join(out, prefix + ".elf"));
	const note = image.indexOf(Buffer.from("UNKERNEL\0"));
	if (note < 0) throw new Error("missing image note");
	image.writeUInt32LE(0, note + 12);
	writeFileSync(bad, image);
	try {
		const result = spawnSync(path.join(host, "uk_m1_test" + exe), [bad, path.join(out, "base.cpio"), "abi"], {
			encoding: "utf8",
		});
		if (result.status !== 1 || !result.stderr.includes("runtime ABI mismatch")) {
			throw new Error("incompatible kernel not rejected at load time");
		}
	} finally {
		unlinkSync(bad);
	}
	if (extendedBpf) {
		run(path.join(host, "uk_bpf_pool_test" + exe), [path.join(out, prefix + ".elf")]);
	}
	const modes = extendedBpf ? ["ebpf-ring", "ebpf-pool"] : ["ebpf"];
	if (extendedBpf) modes.push("ebpf-jit", "xdp", "xdp-jit", "xsk", "xsk-jit");
	if (extendedBpf && process.arch === "arm64") modes.push("ebpf-far");
	for (const smp of [false, true]) {
		const kernel = path.join(out, prefix + (smp ? "-smp.elf" : ".elf"));
		for (const mode of ["abi", "shell", ...modes]) {
			run(path.join(host, "uk_m1_test" + exe), [kernel, path.join(out, "base.cpio"), mode, ...(smp ? ["--smp"] : [])]);
		}
		if (extendedBpf && process.arch === "x64") {
			run(path.join(host, "uk_m1_test" + exe), [path.join(out, smp ? "vmlinux-smp.elf" : "vmlinux.elf"),
				path.join(out, "base.cpio"), "ebpf-core", ...(smp ? ["--smp"] : [])]);
		}
	}
	run(path.join(host, "uk_irq_test" + exe), ["syscall.elf", prefix + ".elf", prefix + "-smp.elf", "base.cpio"].map(name => path.join(out, name)));
}

// The TAP container publishes its QUIC test ports on macOS loopback.
function startTapServer() {
	if (!isMac || process.env.UK_TAP_CONTAINER) return;
	const id = execFileSync(linuxArm, ["tap"], { encoding: "utf8", cwd: rootDir }).trim();
	process.env.UK_TAP_CONTAINER = id;
	process.once("exit", () => spawnSync("docker", ["rm", "-f", id], { stdio: "ignore" }));
}

function runGoTests() {
	if (!capture("go", ["version"])) {
		console.error("go not found. Install Go (GOTOOLCHAIN=auto with go 1.26.0 in hosts/go/go.mod).");
		process.exit(1);
	}
	run("go", ["test", "./..."], { cwd: transportDir, env: { ...process.env, CGO_ENABLED: "0" } });
	startTapServer();
	run("go", ["test", "-count=1", "./..."], { cwd: goHostDir, env: { ...process.env, CGO_ENABLED: isWin ? "0" : "1" } });
}

function runTests() {
	run(process.execPath, ["--expose-gc", "--test", "test/native-m2.test.ts"]);
	if (existsSync(path.join(rootDir, "node_modules/@fails-components/webtransport-transport-http3-quiche/build/Release/webtransport.node"))) {
		startTapServer();
	}
	run(process.execPath, ["--test", "--test-force-exit", "test/native-m3.test.ts"]);
	run(process.execPath, ["--expose-gc", "--test", "test/native-m4.test.ts"]);
	run(process.execPath, ["--expose-gc", "--test", "test/native-m5.test.ts"]);
	run(process.execPath, ["--expose-gc", "--test", "test/api.test.ts"], {
		env: { ...process.env, UNKERNEL_TEST_NATIVE: "1", UNKERNEL_TEST_CONCURRENCY: "4" },
	});
}

const cmd = process.argv[2] || "all";
switch (cmd) {
	case "check":
		checkPrereqs();
		break;
	case "abi":
		buildAbi();
		break;
	case "dll":
		buildDll();
		break;
	case "node":
		buildNode();
		break;
	case "go":
		buildGo();
		break;
	case "kernel":
	case "kernel-smp":
	case "fixtures":
	case "m0":
		linuxBuild(cmd);
		break;
	case "deps":
		run("bash", ["native/tests/arm64-deps.sh"]);
		break;
	case "test-c":
	case "test-ebpf":
		runCTests(cmd === "test-ebpf");
		break;
	case "test-dpdk": {
		if (process.platform !== "linux") throw new Error("Run test-dpdk inside Linux with libdpdk installed");
		const suites = process.argv.slice(3);
		if (!suites.length)
			suites.push("prototype", "plugin", "isolation", "smoke", "coexist", "buffers", "faults", "xdp", "lifecycle", "polling");
		for (const suite of suites)
			run("bash", ["native/tests/dpdk/run.sh", "--suite", suite, "--cpus", "4", "--workers", "2-3"]);
		break;
	}
	case "all":
		buildDll();
		buildNode();
		linuxBuild("kernel");
		linuxBuild("kernel-smp");
		if (process.arch === "x64" && !isMac && process.env.KW_NATIVE_HYBRID !== "1") {
			linuxBuild("kernel", true);
			linuxBuild("kernel-smp", true);
		}
		break;
	case "test":
		runTests();
		break;
	case "test-go":
		runGoTests();
		break;
	default:
		console.error("usage: node native/build.mjs [check|abi|dll|node|go|kernel|kernel-smp|all|m0|fixtures|deps|test-c|test-ebpf|test-dpdk|test|test-go]");
		process.exit(2);
}
