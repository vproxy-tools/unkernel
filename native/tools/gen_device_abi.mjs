#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 unkernel contributors
// Single source of truth for all 63 wasm_driver_* device imports (plus
// wasm_driver_console_size = 64 total). Generates:
//   - include/uk_device_ids.h
//   - native/generated/native_devices.c   (copied to arch/wasm/kernel/native_devices.c)
//   - js/core/native-devices.ts
//   - hosts/go/internal/abi/device_abi_gen.go

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const rootDir = path.resolve(fileURLToPath(new URL("../..", import.meta.url)));
const publicHeader = readFileSync(path.join(rootDir, "include", "unkernel.h"), "utf8");
const publicABIVersion = publicHeader.match(/^#define UK_PUBLIC_ABI_VERSION\s+(\d+)U$/m)?.[1];
if (!publicABIVersion)
	throw new Error("UK_PUBLIC_ABI_VERSION not found");
const runtimeHeader = readFileSync(path.join(rootDir, "include", "uk_runtime_abi.h"), "utf8");
const runtimeABIVersion = runtimeHeader.match(/^#define UK_RUNTIME_ABI_VERSION\s+(\d+)U$/m)?.[1];
if (!runtimeABIVersion)
	throw new Error("UK_RUNTIME_ABI_VERSION not found");

// Arg / return type tags:
//   u32, i32, u64, i64, ptr (const void* -> gpa), mut_ptr (void* -> gpa), ret_ptr (gpa -> void*), void
export const DEVICES = [
	{
		id: 1,
		key: "blk",
		jsSource: "kernel.block.imports()",
		ops: [
			{ op: 1, name: "wasm_driver_block_info", args: ["u32", "mut_ptr"], ret: "i32" },
			{ op: 2, name: "wasm_driver_block_submit", args: ["mut_ptr"], ret: "i32" },
			{ op: 3, name: "wasm_driver_block_reap", args: [], ret: "ret_ptr" },
		],
	},
	{
		id: 2,
		key: "net",
		jsSource: "kernel.netImports()",
		ops: [
			{ op: 1, name: "wasm_driver_net_init", args: ["mut_ptr"], ret: "i64" },
			{ op: 2, name: "wasm_driver_net_send", args: ["ptr", "u64"], ret: "i64" },
			{ op: 3, name: "wasm_driver_net_rx_len", args: [], ret: "i64" },
			{ op: 4, name: "wasm_driver_net_recv", args: ["mut_ptr", "u64"], ret: "i64" },
		],
	},
	{
		id: 3,
		key: "vsock",
		jsSource: "kernel.vsock.imports()",
		ops: [
			{ op: 1, name: "wasm_driver_vsock_init", args: ["u32", "u32"], ret: "i32" },
			{ op: 2, name: "wasm_driver_vsock_send", args: ["ptr", "ptr", "u32"], ret: "i32" },
			{ op: 3, name: "wasm_driver_vsock_rx_len", args: [], ret: "u32" },
			{ op: 4, name: "wasm_driver_vsock_recv", args: ["mut_ptr", "u32"], ret: "i32" },
			{ op: 5, name: "wasm_driver_vsock_keep", args: ["u32", "u32"], ret: "i32" },
		],
	},
	{
		id: 4,
		key: "fb",
		jsSource: "kernel.display.imports()",
		ops: [
			{ op: 1, name: "wasm_driver_fb_init", args: [], ret: "i64" },
			{ op: 2, name: "wasm_driver_fb_mode", args: [], ret: "u32" },
			{ op: 3, name: "wasm_driver_fb_attach", args: ["mut_ptr", "u32", "u32", "u32", "u32"], ret: "u32" },
		],
	},
	{
		id: 5,
		key: "input",
		jsSource: "kernel.evdev.imports()",
		ops: [
			{ op: 1, name: "wasm_driver_input_init", args: [], ret: "i64" },
			{ op: 2, name: "wasm_driver_input_read", args: ["mut_ptr", "i64"], ret: "i64" },
			{ op: 3, name: "wasm_driver_input_state", args: ["u32"], ret: "void" },
		],
	},
	{
		id: 6,
		key: "snd",
		jsSource: "kernel.sound.imports()",
		ops: [
			{ op: 1, name: "wasm_driver_sound_init", args: [], ret: "i64" },
			{ op: 2, name: "wasm_driver_sound_event", args: ["u32", "u32", "u32", "u32"], ret: "void" },
			{ op: 3, name: "wasm_driver_sound_write", args: ["ptr", "i64"], ret: "i64" },
			{ op: 4, name: "wasm_driver_sound_capture_event", args: ["u32", "u32", "u32", "u32"], ret: "void" },
			{ op: 5, name: "wasm_driver_sound_read", args: ["mut_ptr", "i64"], ret: "i64" },
		],
	},
	{
		id: 7,
		key: "cam",
		jsSource: "kernel.camera.imports()",
		ops: [
			{ op: 1, name: "wasm_driver_camera_init", args: [], ret: "i64" },
			{ op: 2, name: "wasm_driver_camera_stream", args: ["u32", "u32", "u32", "u32", "u32", "u32", "u32"], ret: "void" },
			{ op: 3, name: "wasm_driver_camera_frame", args: ["mut_ptr", "i64", "mut_ptr", "mut_ptr"], ret: "i64" },
		],
	},
	{
		id: 8,
		key: "shm",
		jsSource: "kernel.shm.imports()",
		ops: [
			{ op: 1, name: "wasm_driver_shm_init", args: ["u32"], ret: "i32" },
			{ op: 2, name: "wasm_driver_shm_request", args: ["mut_ptr", "u32"], ret: "u32" },
			{ op: 3, name: "wasm_driver_shm_attach", args: ["u32", "u32", "u32", "u64", "ptr", "u32"], ret: "void" },
			{ op: 4, name: "wasm_driver_shm_detach", args: ["u32"], ret: "void" },
			{ op: 5, name: "wasm_driver_shm_reply", args: ["u32", "i32"], ret: "void" },
		],
	},
	{
		id: 9,
		key: "virtio",
		jsSource: "kernel.virtio.imports()",
		ops: [
			{ op: 1, name: "wasm_driver_virtio_init", args: ["u32"], ret: "i32" },
			{ op: 2, name: "wasm_driver_virtio_features", args: ["u32"], ret: "u64" },
			{ op: 3, name: "wasm_driver_virtio_set_features", args: ["u32", "u64"], ret: "i32" },
			{ op: 4, name: "wasm_driver_virtio_config", args: ["u32", "u32", "mut_ptr", "u32", "u32"], ret: "void" },
			{ op: 5, name: "wasm_driver_virtio_status", args: ["u32", "u32"], ret: "void" },
			{ op: 6, name: "wasm_driver_virtio_queue_max", args: ["u32", "u32"], ret: "u32" },
			{ op: 7, name: "wasm_driver_virtio_queue_set", args: ["u32", "u32", "u32", "u64", "u64", "u64"], ret: "i32" },
			{ op: 8, name: "wasm_driver_virtio_notify", args: ["u32", "u32"], ret: "void" },
			{ op: 9, name: "wasm_driver_virtio_interrupt", args: ["u32"], ret: "u32" },
		],
	},
	{
		id: 10,
		key: "serial",
		jsSource: "kernel.serial.imports()",
		ops: [
			{ op: 1, name: "wasm_driver_serial_init", args: [], ret: "i32" },
			{ op: 2, name: "wasm_driver_serial_open", args: ["u32"], ret: "i32" },
			{ op: 3, name: "wasm_driver_serial_close", args: ["u32"], ret: "void" },
			{ op: 4, name: "wasm_driver_serial_config", args: ["u32", "u32", "u32"], ret: "void" },
			{ op: 5, name: "wasm_driver_serial_write", args: ["u32", "ptr", "u32"], ret: "i32" },
			{ op: 6, name: "wasm_driver_serial_read", args: ["u32", "mut_ptr", "u32"], ret: "i32" },
			{ op: 7, name: "wasm_driver_serial_set_signals", args: ["u32", "u32"], ret: "void" },
			{ op: 8, name: "wasm_driver_serial_status", args: ["u32"], ret: "u32" },
		],
	},
	{
		id: 11,
		key: "bt",
		jsSource: "kernel.bluetooth.imports()",
		ops: [
			{ op: 1, name: "wasm_driver_bt_init", args: [], ret: "i32" },
			{ op: 2, name: "wasm_driver_bt_status", args: [], ret: "u32" },
			{ op: 3, name: "wasm_driver_bt_info", args: ["u32"], ret: "i32" },
			{ op: 4, name: "wasm_driver_bt_open", args: ["u32"], ret: "i32" },
			{ op: 5, name: "wasm_driver_bt_close", args: ["u32"], ret: "void" },
			{ op: 6, name: "wasm_driver_bt_send", args: ["u32", "ptr", "u32"], ret: "i32" },
			{ op: 7, name: "wasm_driver_bt_rx_len", args: ["u32"], ret: "i32" },
			{ op: 8, name: "wasm_driver_bt_recv", args: ["u32", "mut_ptr", "u32"], ret: "i32" },
		],
	},
	{
		id: 12,
		key: "usb",
		jsSource: "kernel.usb.imports()",
		ops: [
			{ op: 1, name: "wasm_driver_usb_init", args: [], ret: "i32" },
			{ op: 2, name: "wasm_driver_usb_changed", args: [], ret: "u32" },
			{ op: 3, name: "wasm_driver_usb_port", args: ["u32"], ret: "u32" },
			{ op: 4, name: "wasm_driver_usb_port_op", args: ["u32", "u32"], ret: "i32" },
			{ op: 5, name: "wasm_driver_usb_submit", args: ["ptr"], ret: "i32" },
			{ op: 6, name: "wasm_driver_usb_cancel", args: ["u32"], ret: "void" },
			{ op: 7, name: "wasm_driver_usb_reap", args: ["mut_ptr", "u32"], ret: "i32" },
		],
	},
];

function cType(t) {
	switch (t) {
	case "u32": return "u32";
	case "i32": return "int";
	case "u64": return "u64";
	case "i64": return "long";
	case "ptr": return "const void *";
	case "mut_ptr": return "void *";
	case "ret_ptr": return "void *";
	case "void": return "void";
	default: throw new Error(`Unknown type ${t}`);
	}
}

function cArgExpr(t, idx) {
	const name = `a${idx}`;
	if (t === "ptr" || t === "mut_ptr") return `uk_ptr_to_gpa_opt(${name})`;
	if (t === "i32") return `(u64)(s64)${name}`;
	return `(u64)${name}`;
}

function cRetExpr(t) {
	switch (t) {
	case "void": return null;
	case "i32": return "return (int)r;";
	case "u32": return "return (u32)r;";
	case "i64": return "return (long)r;";
	case "u64": return "return (u64)r;";
	case "ret_ptr": return "return uk_gpa_to_ptr_opt((u64)r);";
	default: throw new Error(`Unknown return type ${t}`);
	}
}

function macroName(devKey, opName) {
	return `UK_OP_${devKey.toUpperCase()}_${opName.replace(/^wasm_driver_/, "").toUpperCase()}`;
}

// Native boot notifications share the device callback, without a wasm import.
const BOOT_DEVICE = 13;

function genIdsHeader() {
	const lines = [
		"/* SPDX-License-Identifier: GPL-2.0-or-later */",
		"/* Copyright (C) 2026 unkernel contributors */",
		"/* Auto-generated by native/tools/gen_device_abi.mjs -- DO NOT EDIT BY HAND. */",
		"#pragma once",
		"",
	];
	for (const d of DEVICES) {
		lines.push(`#define UK_DEV_${d.key.toUpperCase().padEnd(8)} ${d.id}U`);
	}
	lines.push(`#define UK_DEV_BOOT     ${BOOT_DEVICE}U`, "");
	for (const d of DEVICES) {
		lines.push(`/* ${d.key} (${d.ops.length} ops) */`);
		for (const o of d.ops) {
			lines.push(`#define ${macroName(d.key, o.name).padEnd(44)} ${o.op}U`);
		}
		lines.push("");
	}
	return lines.join("\n");
}

function genKernelC() {
	const lines = [
		"/* SPDX-License-Identifier: GPL-2.0-only */",
		"/* Copyright (C) 2026 unkernel contributors */",
		"/* Auto-generated by native/tools/gen_device_abi.mjs -- DO NOT EDIT BY HAND. */",
		"#include <linux/types.h>",
		"#include <asm/native.h>",
		"#include <uk_runtime_abi.h>",
		"#include <uk_device_ids.h>",
		"",
	];
	for (const d of DEVICES) {
		lines.push(`/* ---- ${d.key} (device_id=${d.id}) ---- */`);
		for (const o of d.ops) {
			const retT = cType(o.ret);
			const params = o.args.length
				? o.args.map((t, i) => `${cType(t)}${t.endsWith("ptr") ? "" : " "}a${i}`).join(", ")
				: "void";
			lines.push(`${retT}${o.ret === "ret_ptr" ? "" : " "}${o.name}(${params});`);
			lines.push(`${retT}${o.ret === "ret_ptr" ? "" : " "}${o.name}(${params})`);
			lines.push("{");
			lines.push("\tstruct uk_yield_req req = {");
			lines.push("\t\t.kind = UK_YIELD_DEVICE,");
			lines.push("\t\t.device = {");
			lines.push(`\t\t\t.device_id = UK_DEV_${d.key.toUpperCase()},`);
			lines.push(`\t\t\t.op_id = ${macroName(d.key, o.name)},`);
			lines.push(`\t\t\t.argc = ${o.args.length},`);
			if (o.args.length) {
				lines.push(`\t\t\t.args = { ${o.args.map((t, i) => cArgExpr(t, i)).join(", ")} },`);
			}
			lines.push("\t\t},");
			lines.push("\t};");
			const retStmt = cRetExpr(o.ret);
			if (retStmt) {
				lines.push("\ts64 r = uk_host_device(&req);");
				lines.push(`\t${retStmt}`);
			} else {
				lines.push("\tuk_host_device(&req);");
			}
			lines.push("}");
			lines.push("");
		}
	}
	return lines.join("\n");
}

function jsArgExpr(t, idx) {
	switch (t) {
	case "u32": return `u32[${idx * 2}]!`;
	case "i32": return `i32[${idx * 2}]!`;
	case "u64":
	case "ptr":
	case "mut_ptr":
		return `u64[${idx}]!`;
	case "i64":
		return `i64[${idx}]!`;
	default:
		throw new Error(`Unknown JS arg type ${t}`);
	}
}

function genTsDispatcher() {
	const lines = [
		"// SPDX-License-Identifier: MIT",
		"// Copyright (C) 2026 unkernel contributors",
		"// Auto-generated by native/tools/gen_device_abi.mjs -- DO NOT EDIT BY HAND.",
		"",
		'import type { Kernel } from "./kernel.ts";',
		"",
		`export const UK_RUNTIME_ABI_VERSION = ${runtimeABIVersion};`,
		"",
		"type ImportFn = (...args: never[]) => unknown;",
		"",
		"export function createNativeDeviceDispatcher(",
		"\tkernel: Kernel,",
		"\treqBuffer: ArrayBuffer,",
		"): (deviceId: number, opId: number, argc: number) => number | bigint {",
		"\tconst u32 = new Uint32Array(reqBuffer, 16, 16);",
		"\tconst i32 = new Int32Array(reqBuffer, 16, 16);",
		"\tconst u64 = new BigUint64Array(reqBuffer, 16, 8);",
		"\tconst i64 = new BigInt64Array(reqBuffer, 16, 8);",
		"",
	];
	for (const d of DEVICES) {
		lines.push(`\tconst ${d.key} = ${d.jsSource} as Record<string, ImportFn>;`);
	}
	lines.push("");
	lines.push("\treturn (deviceId: number, opId: number, _argc: number): number | bigint => {");
	lines.push("\t\tswitch (deviceId) {");
	for (const d of DEVICES) {
		lines.push(`\t\tcase ${d.id}: // ${d.key}`);
		lines.push("\t\t\tswitch (opId) {");
		for (const o of d.ops) {
			const callArgs = o.args.map((t, i) => jsArgExpr(t, i)).join(", ");
			const call = `(${d.key}.${o.name} as (...a: unknown[]) => unknown)(${callArgs})`;
			if (o.ret === "void") {
				lines.push(`\t\t\tcase ${o.op}: ${call}; return 0;`);
			} else {
				lines.push(`\t\t\tcase ${o.op}: return ${call} as number | bigint;`);
			}
		}
		lines.push("\t\t\tdefault: return -19;");
		lines.push("\t\t\t}");
	}
	lines.push("\t\tdefault: return -19;");
	lines.push("\t\t}");
	lines.push("\t};");
	lines.push("}");
	lines.push("");
	return lines.join("\n");
}

function goCamel(snake) {
	return snake
		.split("_")
		.filter(Boolean)
		.map((part) => {
			if (part === "fb") return "FB";
			if (part === "bt") return "BT";
			if (part === "usb") return "USB";
			if (part === "rx") return "Rx";
			return part[0].toUpperCase() + part.slice(1);
		})
		.join("");
}

function genGoDeviceABI() {
	const lines = [
		"// SPDX-License-Identifier: GPL-2.0-or-later",
		"// Copyright (C) 2026 unkernel contributors",
		"// Code generated by native/tools/gen_device_abi.mjs; DO NOT EDIT.",
		"",
		"package abi",
		"",
		'import "unsafe"',
		"",
		"const (",
		`\tPublicABIVersion uint32 = ${publicABIVersion}`,
		"\tDeviceABIVersion uint32 = 1",
		"\tDeviceMaxArgs    uint32 = 8",
		"\tDeviceOpCount    int    = 63",
		")",
		"",
		"// Device IDs matching include/uk_device_ids.h.",
		"const (",
	];
	for (const d of DEVICES) {
		lines.push(`\tDev${goCamel(d.key).padEnd(8)} uint32 = ${d.id}`);
	}
	lines.push(`\tDevBoot     uint32 = ${BOOT_DEVICE}`, ")", "");

	for (const d of DEVICES) {
		lines.push(`// ${d.key} (${d.ops.length} ops)`);
		lines.push("const (");
		for (const o of d.ops) {
			const goName = `Op${goCamel(o.name.replace(/^wasm_driver_/, ""))}`;
			lines.push(`\t${goName.padEnd(32)} uint32 = ${o.op}`);
		}
		lines.push(")", "");
	}

	lines.push(
		"// Compile-time ABI layout checks against include/unkernel.h & include/uk_device_req.h.",
		"const (",
		"\t_ uint = 16 - uint(unsafe.Sizeof(Exit{}))",
		"\t_ uint = uint(unsafe.Sizeof(Exit{})) - 16",
		"\t_ uint = 4 - uint(unsafe.Offsetof(Exit{}.ExitCode))",
		"\t_ uint = uint(unsafe.Offsetof(Exit{}.ExitCode)) - 4",
		"\t_ uint = 8 - uint(unsafe.Offsetof(Exit{}.TimeoutNS))",
		"\t_ uint = uint(unsafe.Offsetof(Exit{}.TimeoutNS)) - 8",
		"",
		"\t_ uint = 88 - uint(unsafe.Sizeof(DeviceReq{}))",
		"\t_ uint = uint(unsafe.Sizeof(DeviceReq{})) - 88",
		"\t_ uint = 16 - uint(unsafe.Offsetof(DeviceReq{}.Args))",
		"\t_ uint = uint(unsafe.Offsetof(DeviceReq{}.Args)) - 16",
		"\t_ uint = 80 - uint(unsafe.Offsetof(DeviceReq{}.Result))",
		"\t_ uint = uint(unsafe.Offsetof(DeviceReq{}.Result)) - 80",
		"",
		"\t_ uint = 80 - uint(unsafe.Sizeof(HostOps{}))",
		"\t_ uint = uint(unsafe.Sizeof(HostOps{})) - 80",
		"\t_ uint = 72 - uint(unsafe.Offsetof(HostOps{}.DeviceCall))",
		"\t_ uint = uint(unsafe.Offsetof(HostOps{}.DeviceCall)) - 72",
		"",
		"\t_ uint = 96 - uint(unsafe.Sizeof(Config{}))",
		"\t_ uint = uint(unsafe.Sizeof(Config{})) - 96",
		"\t_ uint = 88 - uint(unsafe.Offsetof(Config{}.DPDK))",
		"\t_ uint = uint(unsafe.Offsetof(Config{}.DPDK)) - 88",
		"\t_ uint = 96 - uint(unsafe.Sizeof(DPDKConfig{}))",
		"\t_ uint = uint(unsafe.Sizeof(DPDKConfig{})) - 96",
		"\t_ uint = 56 - uint(unsafe.Offsetof(Config{}.Ops))",
		"\t_ uint = uint(unsafe.Offsetof(Config{}.Ops)) - 56",
		"\t_ uint = 64 - uint(unsafe.Offsetof(Config{}.Flags))",
		"\t_ uint = uint(unsafe.Offsetof(Config{}.Flags)) - 64",
		")",
		"",
	);
	return lines.join("\n");
}

const totalOps = DEVICES.reduce((acc, d) => acc + d.ops.length, 0);
if (totalOps !== 63) {
	throw new Error(`Expected 63 device ops (+ console_size = 64), got ${totalOps}`);
}

mkdirSync(path.join(rootDir, "native", "generated"), { recursive: true });
mkdirSync(path.join(rootDir, "hosts", "go", "internal", "abi"), { recursive: true });
writeFileSync(path.join(rootDir, "include", "uk_device_ids.h"), genIdsHeader());
writeFileSync(path.join(rootDir, "native", "generated", "native_devices.c"), genKernelC());
writeFileSync(path.join(rootDir, "js", "core", "native-devices.ts"), genTsDispatcher());
writeFileSync(path.join(rootDir, "hosts", "go", "internal", "abi", "device_abi_gen.go"), genGoDeviceABI());
console.log(`Generated device ABI (${DEVICES.length} devices, ${totalOps} device ops + console_size = ${totalOps + 1}):`);
console.log("  include/uk_device_ids.h");
console.log("  native/generated/native_devices.c");
console.log("  js/core/native-devices.ts");
console.log("  hosts/go/internal/abi/device_abi_gen.go");
