// SPDX-License-Identifier: MIT
// Copyright (C) 2026 unkernel contributors
// Node.js native runtime backend backed by hosts/node/build/Release/unkernel_node.node.

import { existsSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { KernelMemory, NativeDebugStats, NativeExit, NativeRuntime, NativeVmHandle, NativeVmOptions } from "../core/native-abi.ts";

interface RawNativeVm {
	readonly memory: ArrayBuffer;
	readonly memorySize: number;
	readonly rwStart: number;
	readonly reqBuffer: ArrayBuffer;
}

interface NativeAddon {
	create(opts: NativeVmOptions): RawNativeVm;
	resume(vm: RawNativeVm): NativeExit;
	raiseIrqMask(vm: RawNativeVm, mask: number): void;
	requestStop(vm: RawNativeVm): void;
	destroy(vm: RawNativeVm): void;
	setRef(vm: RawNativeVm, ref: boolean): void;
	getIrqWordOffset(vm: RawNativeVm): number;
	getLinuxBanner(vm: RawNativeVm): string | null;
	retainRwSlice(vm: RawNativeVm, offset: number, len: number): ArrayBuffer | null;
	atomicLoadU16(vm: RawNativeVm, offset: number): number;
	atomicStoreU16(vm: RawNativeVm, offset: number, value: number): void;
	atomicLoadU32(vm: RawNativeVm, offset: number): number;
	atomicStoreU32(vm: RawNativeVm, offset: number, value: number): void;
	atomicAndU32(vm: RawNativeVm, offset: number, mask: number): number;
	debugStats(): NativeDebugStats;
	readonly EXIT_IDLE: number;
	readonly EXIT_YIELD: number;
	readonly EXIT_HALT: number;
	readonly EXIT_BUSY: number;
	readonly EXIT_ERROR: number;
}

let cachedAddon: NativeAddon | undefined;

function repoRoot(): string {
	return path.resolve(fileURLToPath(new URL("../..", import.meta.url)));
}

function addonSearchPaths(): string[] {
	const root = repoRoot();
	const out: string[] = [];
	if (process.env.UNKERNEL_NATIVE_ADDON) out.push(path.resolve(process.env.UNKERNEL_NATIVE_ADDON));
	if (process.platform === "win32") {
		out.push(
			path.join(root, "hosts", "node", "build", "Release", "unkernel_node.node"),
			path.join(root, "hosts", "node", "build", "Debug", "unkernel_node.node"),
		);
	} else {
		out.push(
			path.join(root, "hosts", "node", "build", "unix", "Release", "unkernel_node.node"),
			path.join(root, "hosts", "node", "build", "unix", "Debug", "unkernel_node.node"),
		);
	}
	out.push(path.join(root, "dist", "unkernel_node.node"));
	return out;
}

export function loadNativeAddon(): NativeAddon {
	if (cachedAddon) return cachedAddon;
	const req = createRequire(import.meta.url);
	const candidates = addonSearchPaths();
	for (const p of candidates) {
		if (!existsSync(p)) continue;
		cachedAddon = req(p) as NativeAddon;
		return cachedAddon;
	}
	throw new Error(`native addon unkernel_node.node not found (searched: ${candidates.join(", ")})`);
}

function createNativeVmHandle(addon: NativeAddon, opts: NativeVmOptions): NativeVmHandle {
	const raw = addon.create(opts);
	let destroyed = false;
	const memory: KernelMemory = {
		get buffer(): ArrayBufferLike {
			return raw.memory;
		},
		rwSlice: (offset: number, len: number): ArrayBuffer | null => {
			if (destroyed) return null;
			return addon.retainRwSlice(raw, offset, len);
		},
		atomicLoadU16: (offset: number): number => (destroyed ? 0 : addon.atomicLoadU16(raw, offset)),
		atomicStoreU16: (offset: number, value: number): void => {
			if (!destroyed) addon.atomicStoreU16(raw, offset, value & 0xffff);
		},
		atomicLoadU32: (offset: number): number => (destroyed ? 0 : addon.atomicLoadU32(raw, offset)),
		atomicStoreU32: (offset: number, value: number): void => {
			if (!destroyed) addon.atomicStoreU32(raw, offset, value >>> 0);
		},
		atomicAndU32: (offset: number, mask: number): number => (destroyed ? 0 : addon.atomicAndU32(raw, offset, mask >>> 0)),
	};
	return {
		memory,
		memorySize: raw.memorySize,
		rwStart: raw.rwStart,
		reqBuffer: raw.reqBuffer,
		resume: () => addon.resume(raw),
		raiseIrqMask: (mask: number) => {
			if (!destroyed) addon.raiseIrqMask(raw, mask >>> 0);
		},
		requestStop: () => {
			if (!destroyed) addon.requestStop(raw);
		},
		destroy: () => {
			if (destroyed) return;
			destroyed = true;
			addon.destroy(raw);
		},
		setRef: (ref: boolean) => {
			if (!destroyed) addon.setRef(raw, ref);
		},
		getIrqWordOffset: () => (destroyed ? 0 : addon.getIrqWordOffset(raw)),
		getLinuxBanner: () => (destroyed ? null : addon.getLinuxBanner(raw)),
		retainRwSlice: (offset: number, len: number) => (destroyed ? null : addon.retainRwSlice(raw, offset, len)),
	};
}

let cachedRuntime: NativeRuntime | undefined;

export function nodeNativeRuntime(): NativeRuntime {
	if (cachedRuntime) return cachedRuntime;
	const root = repoRoot();
	cachedRuntime = {
		create(opts: NativeVmOptions): NativeVmHandle {
			return createNativeVmHandle(loadNativeAddon(), opts);
		},
		defaultKernelPath(smp = false): string {
			const override = smp ? process.env.UNKERNEL_NATIVE_SMP_KERNEL : process.env.UNKERNEL_NATIVE_KERNEL;
			if (override) return path.resolve(override);
			// Node boots AArch64 user space, including on an x86-64 host.
			const base = process.arch === "x64" ? "vmlinux-hybrid" : "vmlinux";
			return path.join(root, "native", "build", base + (smp ? "-smp.elf" : ".elf"));
		},
		defaultInitrdPath(): string {
			if (process.env.UNKERNEL_NATIVE_INITRD) return path.resolve(process.env.UNKERNEL_NATIVE_INITRD);
			return path.join(root, "native", "build", "base.cpio");
		},
		defaultDataTemplatePath(): string | undefined {
			const p = path.join(root, "vendor", "build", "disk", "kwdata.kwsparse.gz");
			return existsSync(p) ? p : undefined;
		},
		debugStats(): NativeDebugStats {
			return loadNativeAddon().debugStats();
		},
		scheduleImmediate(fn: () => void): unknown {
			return setImmediate(fn);
		},
		cancelImmediate(handle: unknown): void {
			clearImmediate(handle as NodeJS.Immediate);
		},
	};
	return cachedRuntime;
}
