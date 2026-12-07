// SPDX-License-Identifier: MIT
// Copyright (C) 2026 unkernel contributors
// Raw L2 Ethernet NetDevice over HTTP/3 WebTransport unreliable QUIC datagrams.
//
// Zero network protocol processing happens here: every raw Ethernet frame from
// the guest's kwnet device (ARP, NDP, DHCP, IPv4, IPv6, etc.) is treated as an
// opaque byte slice and sent over WebTransport's unreliable datagrams stream,
// and every datagram received from the server is delivered verbatim into
// Kernel.receiveFrame().
//
// Opaque transport framing (handles standard 1500-MTU Ethernet frames that
// exceed a single QUIC datagram via a private 2-chunk header without touching
// IP fragmentation, while MSS-clamped TCP and small frames fit in a single
// [0x00] datagram with zero chunking):
//   [0x00][raw L2 frame...]
//   [0x01][frameId u16 BE][chunkIdx u8][totalChunks u8][slice...]

import type { Kernel, NetCapabilities, NetDevice } from "./kernel.ts";
import { parseMac, randomMac } from "./net.ts";
import { errorText } from "./output.ts";

/** Minimal structural types for the browser WebTransport API (Window, DedicatedWorker, and Node). */
export interface WebTransportHash {
	algorithm: string;
	value: BufferSource;
}

export interface WebTransportOptions {
	serverCertificateHashes?: WebTransportHash[];
	requireUnreliable?: boolean;
	/** Node only: skip TLS certificate verification for self-signed/dev servers (ignored by browsers). */
	insecure?: boolean;
}

export interface WebTransportDatagramDuplexStream {
	readonly readable: ReadableStream<Uint8Array>;
	readonly writable: WritableStream<Uint8Array>;
	createWritable?(): WritableStream<Uint8Array>;
	readonly maxDatagramSize: number;
}

export interface WebTransportSession {
	readonly ready: Promise<void>;
	readonly closed: Promise<{ closeCode?: number; reason?: string }>;
	readonly datagrams: WebTransportDatagramDuplexStream;
	close(info?: { closeCode?: number; reason?: string }): void;
}

export type WebTransportConstructor = new (url: string, options?: WebTransportOptions) => WebTransportSession;

type WebTransportLoader = () => Promise<WebTransportConstructor>;

let defaultWebTransportLoader: WebTransportLoader | undefined;

/**
 * Register a platform fallback loader (e.g. Node's optional WebTransport package)
 * used when neither `opts.WebTransport` nor `globalThis.WebTransport` is defined.
 */
export function registerDefaultWebTransport(loader: WebTransportLoader): void {
	defaultWebTransportLoader = loader;
}

/** Default guest Ethernet MTU over HTTP/3 WebTransport datagrams (large frames use opaque 2-chunk framing). */
export const DEFAULT_WEBTRANSPORT_MTU = 1500;

export interface WebTransportNetOptions {
	/** HTTP/3 WebTransport endpoint URL, e.g. "https://127.0.0.1:4433/net". */
	url: string;
	/**
	 * SHA-256 digest of a temporary self-signed ECDSA server certificate
	 * (<= 14 days validity): base64, hex (with optional colons), or 32 bytes.
	 */
	certHash?: string | Uint8Array;
	/** Node only: trust any TLS server certificate without verification (for dev/self-signed servers). */
	insecure?: boolean;
	/** Guest MAC address, default random locally-administered unicast 52:54:00:xx:xx:xx. */
	mac?: string;
	/** Guest Ethernet MTU advertised to kwnet; default 1500. */
	mtu?: number;
	/** Offload capabilities advertised to kwnet; defaults to disabling TSO ({ tso: false }). */
	capabilities?: NetCapabilities;
	log?: (msg: string) => void;
	/** Optional WebTransport constructor override for tests. */
	WebTransport?: WebTransportConstructor;
}

export interface WebTransportNetStats {
	/** Frames received from the guest (sent to the server). */
	rx: number;
	/** Frames delivered to the guest (received from the server). */
	tx: number;
	/** Frames dropped (disconnected, too many chunks, or backpressure). */
	dropped: number;
	connected: boolean;
	maxDatagramSize: number;
}

const DGRAM_SINGLE = 0x00;
const DGRAM_CHUNK = 0x01;
const SINGLE_HDR_LEN = 1;
const CHUNK_HDR_LEN = 5;
const MAX_CHUNKS = 128;
const MAX_REASM_ENTRIES = 64;
const REASM_TTL_MS = 250;
const DEFAULT_MAX_DGRAM = 1180;
const PRECONNECT_QUEUE_MAX = 32;
const MAX_INFLIGHT_WRITES = 128;
const RECONNECT_INITIAL_MS = 1000;
const RECONNECT_MAX_MS = 5000;

interface ReasmEntry {
	total: number;
	received: number;
	chunks: (Uint8Array | undefined)[];
	totalSize: number;
	created: number;
}

/** Decode a SHA-256 cert digest from Uint8Array, hex (with optional ':'), or base64/base64url. */
export function parseCertHash(input: string | Uint8Array): Uint8Array<ArrayBuffer> {
	if (input instanceof Uint8Array) {
		if (input.byteLength !== 32) throw new Error(`certHash must be 32 bytes (got ${input.byteLength})`);
		const out = new Uint8Array(new ArrayBuffer(32));
		out.set(input);
		return out;
	}
	const trimmed = input.trim();
	const hex = trimmed.replace(/^sha-?256:/i, "").replace(/[:\s-]/g, "");
	if (/^[0-9a-f]{64}$/i.test(hex)) {
		const out = new Uint8Array(new ArrayBuffer(32));
		for (let i = 0; i < 32; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
		return out;
	}
	const std = trimmed.replace(/-/g, "+").replace(/_/g, "/");
	const padded = std + "=".repeat((4 - (std.length % 4)) % 4);
	const bin = atob(padded);
	if (bin.length !== 32) throw new Error(`certHash must decode to 32 bytes (got ${bin.length})`);
	const out = new Uint8Array(new ArrayBuffer(32));
	for (let i = 0; i < 32; i++) out[i] = bin.charCodeAt(i);
	return out;
}

/**
 * Pure L2 NetDevice forwarding raw Ethernet frames over WebTransport HTTP/3
 * QUIC unreliable datagrams without any in-browser packet processing.
 */
export class WebTransportNetDevice implements NetDevice {
	readonly mac: Uint8Array;
	readonly mtu: number;
	readonly capabilities: NetCapabilities;
	readonly url: string;
	readonly stats: WebTransportNetStats = { rx: 0, tx: 0, dropped: 0, connected: false, maxDatagramSize: 0 };

	#certHash: Uint8Array<ArrayBuffer> | undefined;
	#insecure: boolean;
	#log: (msg: string) => void;
	#ctor: WebTransportConstructor | undefined;
	#kernel: Kernel | null = null;
	#transport: WebTransportSession | null = null;
	#writer: WritableStreamDefaultWriter<Uint8Array> | null = null;
	#reader: ReadableStreamDefaultReader<Uint8Array> | null = null;
	#pending: Uint8Array[] = [];
	#reasm = new Map<number, ReasmEntry>();
	#nextFrameId = 0;
	#inFlight = 0;
	#closed = false;
	#reconnectDelay = RECONNECT_INITIAL_MS;
	#reconnectTimer: ReturnType<typeof setTimeout> | null = null;
	#connectGen = 0;

	constructor(opts: WebTransportNetOptions) {
		this.url = opts.url;
		this.mac = opts.mac ? parseMac(opts.mac) : randomMac();
		this.mtu = opts.mtu !== undefined && Number.isFinite(opts.mtu) && opts.mtu > 0 ? Math.trunc(opts.mtu) : DEFAULT_WEBTRANSPORT_MTU;
		this.capabilities = { tso: false, ...opts.capabilities };
		this.#certHash = opts.certHash ? parseCertHash(opts.certHash) : undefined;
		this.#insecure = !!opts.insecure;
		this.#log = opts.log ?? (() => {});
		this.#ctor = opts.WebTransport;
	}

	attach(kernel: Kernel): void {
		this.#kernel = kernel;
		if (!this.#closed && !this.#transport && this.#reconnectTimer === null) this.#connect();
	}

	/** Raw L2 Ethernet frame from guest kwnet -> QUIC unreliable datagram(s). */
	send(frame: Uint8Array): void {
		this.stats.rx++;
		if (this.#closed) return;
		if (!this.#writer || !this.stats.connected) {
			if (this.#pending.length >= PRECONNECT_QUEUE_MAX) {
				this.#pending.shift();
				this.stats.dropped++;
			}
			this.#pending.push(frame);
			return;
		}
		this.#sendFrame(frame);
	}

	close(): void {
		if (this.#closed) return;
		this.#closed = true;
		this.#connectGen++;
		if (this.#reconnectTimer !== null) {
			clearTimeout(this.#reconnectTimer);
			this.#reconnectTimer = null;
		}
		this.#pending.length = 0;
		this.#reasm.clear();
		this.#teardownTransport();
	}

	#sendFrame(frame: Uint8Array): void {
		const maxPayload = this.stats.maxDatagramSize > CHUNK_HDR_LEN + 64 ? this.stats.maxDatagramSize : DEFAULT_MAX_DGRAM;
		if (frame.byteLength + SINGLE_HDR_LEN <= maxPayload) {
			const dg = new Uint8Array(SINGLE_HDR_LEN + frame.byteLength);
			dg[0] = DGRAM_SINGLE;
			dg.set(frame, SINGLE_HDR_LEN);
			this.#writeDatagram(dg);
			return;
		}
		const maxStep = maxPayload - CHUNK_HDR_LEN;
		const total = Math.ceil(frame.byteLength / maxStep);
		if (total > MAX_CHUNKS || this.#inFlight + total > MAX_INFLIGHT_WRITES) {
			this.stats.dropped++;
			return;
		}
		// Balanced split for 2-chunk frames (e.g. 1514B Ethernet -> 757B + 757B)
		const step = total === 2 ? Math.ceil(frame.byteLength / 2) : maxStep;
		const id = (this.#nextFrameId = (this.#nextFrameId + 1) & 0xffff);
		for (let i = 0; i < total; i++) {
			const start = i * step;
			const end = Math.min(start + step, frame.byteLength);
			const dg = new Uint8Array(CHUNK_HDR_LEN + (end - start));
			dg[0] = DGRAM_CHUNK;
			dg[1] = id >> 8;
			dg[2] = id & 0xff;
			dg[3] = i;
			dg[4] = total;
			dg.set(frame.subarray(start, end), CHUNK_HDR_LEN);
			this.#writeDatagram(dg);
		}
	}

	#writeDatagram(dgram: Uint8Array): void {
		const writer = this.#writer;
		if (!writer || this.#inFlight >= MAX_INFLIGHT_WRITES) {
			this.stats.dropped++;
			return;
		}
		this.#inFlight++;
		writer.write(dgram).then(
			() => { this.#inFlight--; },
			() => {
				this.#inFlight--;
				this.stats.dropped++;
			},
		);
	}

	#ingestDatagram(dg: Uint8Array): Uint8Array | null {
		if (dg.byteLength < 2) return null;
		const kind = dg[0]!;
		if (kind === DGRAM_SINGLE) return dg.subarray(SINGLE_HDR_LEN);
		if (kind !== DGRAM_CHUNK || dg.byteLength <= CHUNK_HDR_LEN) return null;
		const id = (dg[1]! << 8) | dg[2]!;
		const idx = dg[3]!;
		const total = dg[4]!;
		if (total < 2 || total > MAX_CHUNKS || idx >= total) return null;
		const now = performance.now();
		if (this.#reasm.size >= MAX_REASM_ENTRIES) {
			for (const [k, e] of this.#reasm) {
				if (now - e.created > REASM_TTL_MS) this.#reasm.delete(k);
			}
			if (this.#reasm.size >= MAX_REASM_ENTRIES) {
				const first = this.#reasm.keys().next().value;
				if (first !== undefined) this.#reasm.delete(first);
			}
		}
		let entry = this.#reasm.get(id);
		if (!entry || entry.total !== total || now - entry.created > REASM_TTL_MS) {
			entry = { total, received: 0, chunks: new Array(total), totalSize: 0, created: now };
			this.#reasm.set(id, entry);
		}
		if (!entry.chunks[idx]) {
			const slice = dg.slice(CHUNK_HDR_LEN);
			entry.chunks[idx] = slice;
			entry.received++;
			entry.totalSize += slice.byteLength;
		}
		if (entry.received < entry.total) return null;
		this.#reasm.delete(id);
		const out = new Uint8Array(entry.totalSize);
		let off = 0;
		for (const c of entry.chunks) {
			out.set(c!, off);
			off += c!.byteLength;
		}
		return out;
	}

	#connect(): void {
		if (this.#closed) return;
		const gen = ++this.#connectGen;
		const WT = this.#ctor ?? (globalThis as { WebTransport?: WebTransportConstructor }).WebTransport;
		if (typeof WT === "function") {
			this.#openWith(WT, gen);
			return;
		}
		if (!defaultWebTransportLoader) {
			this.#log("[net/wt] WebTransport API is not available in this runtime");
			return;
		}
		defaultWebTransportLoader().then(
			(LoadedWT) => {
				if (this.#closed || gen !== this.#connectGen) return;
				this.#ctor = LoadedWT;
				this.#openWith(LoadedWT, gen);
			},
			(e) => {
				if (this.#closed || gen !== this.#connectGen) return;
				this.#log(`[net/wt] ${errorText(e)}`);
			},
		);
	}

	#openWith(WT: WebTransportConstructor, gen: number): void {
		if (this.#closed || gen !== this.#connectGen) return;
		const options: WebTransportOptions = this.#certHash
			? { requireUnreliable: true, serverCertificateHashes: [{ algorithm: "sha-256", value: this.#certHash }] }
			: this.#insecure
				? { requireUnreliable: true, insecure: true }
				: { requireUnreliable: true };

		let wt: WebTransportSession;
		try {
			wt = new WT(this.url, options);
		} catch (e) {
			this.#log(`[net/wt] failed to create WebTransport(${this.url}): ${errorText(e)}`);
			this.#scheduleReconnect();
			return;
		}
		this.#transport = wt;
		this.#log(`[net/wt] connecting to ${this.url} (HTTP/3 QUIC datagrams)...`);

		wt.ready.then(
			() => {
				if (this.#closed || gen !== this.#connectGen) {
					try { wt.close(); } catch {}
					return;
				}
				this.#reconnectDelay = RECONNECT_INITIAL_MS;
				this.stats.connected = true;
				this.stats.maxDatagramSize = wt.datagrams.maxDatagramSize;
				const writable = typeof wt.datagrams.createWritable === "function"
					? wt.datagrams.createWritable()
					: wt.datagrams.writable;
				this.#writer = writable.getWriter();
				this.#log(`[net/wt] connected to ${this.url} (maxDatagramSize=${this.stats.maxDatagramSize})`);
				const queued = this.#pending;
				this.#pending = [];
				for (const f of queued) this.#sendFrame(f);
				void this.#readLoop(wt, gen);
			},
			(e) => {
				if (this.#closed || gen !== this.#connectGen) return;
				this.#log(`[net/wt] handshake failed (${this.url}): ${errorText(e)}`);
				this.#teardownTransport();
				this.#scheduleReconnect();
			},
		);

		wt.closed.then(
			() => {
				if (this.#closed || gen !== this.#connectGen) return;
				this.#log(`[net/wt] session closed (${this.url})`);
				this.#teardownTransport();
				this.#scheduleReconnect();
			},
			(e) => {
				if (this.#closed || gen !== this.#connectGen) return;
				this.#log(`[net/wt] session error (${this.url}): ${errorText(e)}`);
				this.#teardownTransport();
				this.#scheduleReconnect();
			},
		);
	}

	async #readLoop(wt: WebTransportSession, gen: number): Promise<void> {
		const reader = wt.datagrams.readable.getReader();
		this.#reader = reader;
		try {
			for (;;) {
				const { value, done } = await reader.read();
				if (done || this.#closed || gen !== this.#connectGen) break;
				if (value && value.byteLength > 0 && this.#kernel) {
					const frame = this.#ingestDatagram(value);
					if (frame && frame.byteLength > 0) {
						this.stats.tx++;
						this.#kernel.receiveFrame(frame);
					}
				}
			}
		} catch (e) {
			if (!this.#closed && gen === this.#connectGen)
				this.#log(`[net/wt] datagram read ended: ${errorText(e)}`);
		} finally {
			if (this.#reader === reader) this.#reader = null;
			try { reader.releaseLock(); } catch {}
		}
	}

	#teardownTransport(): void {
		this.stats.connected = false;
		this.stats.maxDatagramSize = 0;
		this.#inFlight = 0;
		this.#reasm.clear();
		const writer = this.#writer;
		this.#writer = null;
		if (writer) {
			try { writer.releaseLock(); } catch {}
		}
		const reader = this.#reader;
		this.#reader = null;
		if (reader) {
			void reader.cancel().catch(() => {});
		}
		const wt = this.#transport;
		this.#transport = null;
		if (wt) {
			try { wt.close(); } catch {}
		}
	}

	#scheduleReconnect(): void {
		if (this.#closed || this.#reconnectTimer !== null) return;
		const delay = this.#reconnectDelay;
		this.#reconnectDelay = Math.min(this.#reconnectDelay * 2, RECONNECT_MAX_MS);
		this.#reconnectTimer = setTimeout(() => {
			this.#reconnectTimer = null;
			this.#connect();
		}, delay);
	}
}
