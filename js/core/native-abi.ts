// SPDX-License-Identifier: MIT
// Copyright (C) 2026 unkernel contributors
// Universal types shared by Kernel, device hosts, and platform native runtimes.

/**
 * Minimal memory interface shared by WebAssembly.Memory and a Native Arena's
 * refcounted External ArrayBuffer.
 */
export interface KernelMemory {
	readonly buffer: ArrayBufferLike;
	/**
	 * Native backend only: construct an independent range-checked External
	 * ArrayBuffer covering [offset, offset + len) inside the RW arena region,
	 * preventing public zero-copy views from escaping via `view.buffer` into
	 * Guard, RX, or RO pages.
	 */
	readonly rwSlice?: (offset: number, len: number) => ArrayBuffer | null;
	/** Native SMP atomic guest-memory helpers for cross-thread rings/queues. */
	readonly atomicLoadU16?: (offset: number) => number;
	readonly atomicStoreU16?: (offset: number, value: number) => void;
	readonly atomicLoadU32?: (offset: number) => number;
	readonly atomicStoreU32?: (offset: number, value: number) => void;
	readonly atomicAndU32?: (offset: number, mask: number) => number;
}

export const UK_EXIT_IDLE = 1;
export const UK_EXIT_YIELD = 2;
export const UK_EXIT_HALT = 3;
export const UK_EXIT_BUSY = 4;
export const UK_EXIT_ERROR = 5;

export interface NativeExit {
	kind: number;
	exitCode: number;
	timeoutNs: number;
}

export interface NativeVmOptions {
	kernelPath: string;
	initrdPath?: string;
	initrdBytes?: Uint8Array;
	cmdline?: string;
	memoryBytes: number;
	nrCpus?: number;
	forceHighArena?: boolean;
	onNotify?: () => void;
	onConsoleWrite?: (gpa: number, len: number) => number;
	onConsoleRead?: (gpa: number, len: number) => number;
	onConsoleSize?: () => number;
	onPanicWrite?: (gpa: number, len: number) => void;
	onDeviceCall?: (deviceId: number, opId: number, argc: number) => number | bigint;
	onClockMonotonic?: () => bigint | number;
	onClockRealtime?: () => bigint | number;
	onRandomGet?: (gpa: number, len: number) => number;
}

export interface NativeVmHandle {
	readonly memory: KernelMemory;
	readonly memorySize: number;
	readonly rwStart: number;
	readonly reqBuffer: ArrayBuffer;
	resume(): NativeExit;
	raiseIrqMask(mask: number): void;
	requestStop(): void;
	destroy(): void;
	setRef(ref: boolean): void;
	getIrqWordOffset(): number;
	getLinuxBanner(): string | null;
	retainRwSlice(offset: number, len: number): ArrayBuffer | null;
}

export interface NativeDebugStats {
	liveVms: number;
	liveBuffers: number;
	privateBytes: number;
	workingSetBytes: number;
}

export interface NativeRuntime {
	create(opts: NativeVmOptions): NativeVmHandle;
	defaultKernelPath(smp?: boolean): string;
	defaultInitrdPath(): string;
	defaultDataTemplatePath(): string | undefined;
	debugStats(): NativeDebugStats;
	scheduleImmediate(fn: () => void): unknown;
	cancelImmediate(handle: unknown): void;
}
