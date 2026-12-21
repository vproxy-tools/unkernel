// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors
// Run after building the runtime, Node addon, Host library and both kernels.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../..", import.meta.url));
const out = path.join(root, "native/build");
const win = process.platform === "win32";
const config = process.env.CONFIG || "Release";
const bin = path.join(out, win ? "win64" : "unix", config);
const rebuilt = path.join(root, "hosts/node/build", win ? "" : "unix", config);
const ext = win ? "dll" : process.platform === "darwin" ? "dylib" : "so";
const core = "libunkernel." + ext;
const addon = "unkernel_node.node";
const node = process.execPath;
const host = path.join(bin, core);
const [original, images] = process.argv.slice(2).map(p => path.resolve(p));
if (!images) throw new Error("usage: node native/tests/check-syscalls.mjs ORIGINAL_ADDON_DIR BASELINE_IMAGE_DIR");

function run(cmd, args, env = {}, timeout = 0, cwd = root) {
	console.log("+", cmd, ...args);
	execFileSync(cmd, args, {
		cwd, stdio: "inherit", env: { ...process.env, ...env }, timeout, killSignal: "SIGKILL"
	});
}

function tool(name, ...args) {
	// The guest progress barriers must also fail if uk_resume itself stops returning.
	// On WSL the checkout can be on DrvFS, where even fstat on a held
	// directory can fail after rename. Exercise local filesystem semantics.
	const cwd = name === "uk_file_test" && process.platform === "linux" ? tmpdir() : root;
	run(path.join(bin, name + (win ? ".exe" : "")), args, {}, 180_000, cwd);
}

function compatibility(src, runtime, legacy = false) {
	const dir = mkdtempSync(path.join(out, "syscall-test-"));
	try {
		const plugin = path.join(dir, addon);
		const env = { UNKERNEL_NATIVE_ADDON: plugin };
		copyFileSync(path.join(src, addon), plugin);
		copyFileSync(path.join(runtime, core), path.join(dir, core));
		for (const file of [plugin, path.join(dir, core)]) {
			console.log(createHash("sha256").update(readFileSync(file)).digest("hex"), file);
		}
		const probe = ["--expose-gc", "--test", "--test-name-pattern=unregistered Node VM", "test/native-m2.test.ts"];
		if (legacy) {
			run(node, probe, env);
			run(node, ["--test", "--test-name-pattern=note.unkernel", "test/native-m5.test.ts"], env);
			return;
		}
		run(node, ["--expose-gc", "--test", "--test-concurrency=1", "test/native-m2.test.ts", "test/native-m5.test.ts"], env);
		run(node, ["--test", "--test-name-pattern=NetStack direct networking", "test/native-m3.test.ts"], env);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
}

assert.notEqual(path.resolve(original), path.resolve(rebuilt));
const base = readFileSync(path.join(out, "base.cpio"));
const dns = path.join(out, "dns.cpio");
assert(readFileSync(dns).subarray(0, base.length).equals(base),
	"rebuild the DNS fixture with bash native/tests/build-dns.sh");
run(node, ["native/build.mjs", "test-c"]);
for (const script of ["native/tests/syscall_ffi.py", "hosts/syscall/tests/handles.py",
	"hosts/syscall/tests/events.py", "hosts/syscall/tests/tcp.py", "hosts/syscall/tests/udp.py",
	"hosts/syscall/tests/options.py", "hosts/syscall/tests/lifecycle.py",
	"hosts/syscall/tests/concurrency.py", "hosts/syscall/tests/ipv6.py", "hosts/syscall/tests/file.py",
	"hosts/syscall/tests/paths.py", "hosts/syscall/tests/reads.py", "hosts/syscall/tests/dirs.py",
	"hosts/syscall/tests/writes.py", "hosts/syscall/tests/attrs.py", "hosts/syscall/tests/moves.py",
	"hosts/syscall/tests/file_lifetime.py"])
	run(process.env.PYTHON || (win ? "python" : "python3"), ["-B", script, host,
		...(win && script === "hosts/syscall/tests/udp.py" ? ["--split-udp"] : [])]);
if (win) {
	run(process.env.PYTHON || "python", ["-B", "hosts/syscall/tests/file_win.py", host]);
	run(process.env.PYTHON || "python", ["-B", "hosts/syscall/tests/read_win.py", host]);
	run(process.env.PYTHON || "python", ["-B", "hosts/syscall/tests/write_win.py", host]);
	run(process.env.PYTHON || "python", ["-B", "hosts/syscall/tests/attr_win.py", host]);
	run(process.env.PYTHON || "python", ["-B", "hosts/syscall/tests/move_win.py", host]);
	run(process.env.PYTHON || "python", ["-B", "hosts/syscall/tests/lifetime_win.py", host]);
	const afd = path.join(path.dirname(host), "uk_afd_test.exe");
	run(afd, ["--split-udp"]);
	run(process.env.PYTHON || "python", ["-B", "hosts/syscall/tests/udp.py", host,
		"--udp-unreachable", afd, path.join(bin, "uk_socket_test.exe"),
		...["vmlinux.elf", "vmlinux-smp.elf", "base.cpio"].map(name => path.join(out, name))]);
}
tool("uk_stop_test", ...["syscall.elf", "vmlinux.elf", "vmlinux-smp.elf", "base.cpio"]
	.map(name => path.join(out, name)));
tool("uk_socket_test", path.join(out, "syscall.elf"), path.join(images, "vmlinux.elf"));
tool("uk_file_test", ...["vmlinux.elf", "vmlinux-smp.elf", "base.cpio", "irq-fail.elf"]
	.map(name => path.join(out, name)));
tool("uk_file_test", path.join(out, "vmlinux.elf"), path.join(out, "vmlinux-smp.elf"), dns,
	path.join(out, "irq-fail.elf"), "loader");
tool("uk_socket_test", path.join(out, "vmlinux.elf"), path.join(out, "vmlinux-smp.elf"), dns, "--dns");
tool("uk_socket_test", path.join(out, "vmlinux.elf"), path.join(out, "vmlinux-smp.elf"),
	path.join(out, "base.cpio"), ...(win ? ["--split-udp"] : []));
tool("uk_socket_test", path.join(out, "irq-fail.elf"), path.join(out, "base.cpio"), "--irq-fail");
compatibility(original, original, true);
compatibility(original, bin);
compatibility(rebuilt, bin);
console.log("PASS Host syscall regression", process.platform, process.arch);
