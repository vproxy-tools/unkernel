// SPDX-License-Identifier: MIT
// Copyright (C) 2026 unkernel contributors

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { buildNet, coreDevices } from "../js/core/devices.ts";
import { DEFAULT_WEBTRANSPORT_MTU, WebTransportNetDevice, parseCertHash } from "../js/core/net-webtransport.ts";
import { KWNET_INIT_CAPS, KWNET_INIT_F_HW_CSUM, KWNET_INIT_F_RXCSUM, KWNET_INIT_F_SG, KWNET_INIT_F_TSO, netInitBits, type Kernel } from "../js/core/kernel.ts";

class FakeWebTransport {
	static instances: FakeWebTransport[] = [];
	readonly url: string;
	readonly options: unknown;
	readonly sent: Uint8Array[] = [];
	readonly ready: Promise<void>;
	readonly closed: Promise<{ closeCode?: number; reason?: string }>;
	readonly datagrams: {
		readable: ReadableStream<Uint8Array>;
		writable: WritableStream<Uint8Array>;
		maxDatagramSize: number;
	};
	resolveReady!: () => void;
	resolveClosed!: (info: { closeCode?: number; reason?: string }) => void;
	enqueueRx!: (frame: Uint8Array) => void;
	closedCalled = false;

	constructor(url: string, options?: unknown) {
		this.url = url;
		this.options = options;
		FakeWebTransport.instances.push(this);
		this.ready = new Promise<void>((r) => { this.resolveReady = r; });
		this.closed = new Promise((r) => { this.resolveClosed = r; });
		let ctrl!: ReadableStreamDefaultController<Uint8Array>;
		const readable = new ReadableStream<Uint8Array>({
			start(c) { ctrl = c; },
		});
		this.enqueueRx = (frame) => ctrl.enqueue(frame);
		const writable = new WritableStream<Uint8Array>({
			write: (chunk) => { this.sent.push(chunk.slice()); },
		});
		this.datagrams = { readable, writable, maxDatagramSize: 1215 };
	}

	close(): void {
		this.closedCalled = true;
	}
}

describe("parseCertHash", () => {
	const raw = Uint8Array.from({ length: 32 }, (_, i) => i);
	const hex = [...raw].map((b) => b.toString(16).padStart(2, "0")).join("");
	const b64 = Buffer.from(raw).toString("base64");
	const b64url = Buffer.from(raw).toString("base64url");

	it("parses hex, colon-hex, sha256:hex, base64, base64url, and Uint8Array", () => {
		assert.deepEqual(parseCertHash(hex), raw);
		assert.deepEqual(parseCertHash(`sha256:${hex.match(/../g)!.join(":")}`), raw);
		assert.deepEqual(parseCertHash(b64), raw);
		assert.deepEqual(parseCertHash(b64url), raw);
		assert.deepEqual(parseCertHash(raw), raw);
	});

	it("rejects wrong length", () => {
		assert.throws(() => parseCertHash(new Uint8Array(16)));
		assert.throws(() => parseCertHash("abcd"));
	});
});

describe("WebTransportNetDevice", () => {
	it("rejects invalid MAC option", () => {
		assert.throws(() => new WebTransportNetDevice({ url: "https://127.0.0.1:4433/net", mac: "ff:ff:ff:ff:ff:ff" }));
		assert.throws(() => new WebTransportNetDevice({ url: "https://127.0.0.1:4433/net", mac: "00:00:00:00:00:00" }));
	});
	it("forwards raw L2 frames verbatim in single and multi-chunk datagrams without packet processing", async () => {
		FakeWebTransport.instances = [];
		const certHash = "00".repeat(32);
		const dev = new WebTransportNetDevice({
			url: "https://127.0.0.1:4433/net",
			certHash,
			WebTransport: FakeWebTransport,
		});

		const rxFrames: Uint8Array[] = [];
		const fakeKernel = { receiveFrame: (f: Uint8Array) => { rxFrames.push(f.slice()); } } as unknown as Kernel;
		dev.attach(fakeKernel);

		assert.equal(FakeWebTransport.instances.length, 1);
		const wt = FakeWebTransport.instances[0]!;
		assert.equal(wt.url, "https://127.0.0.1:4433/net");
		assert.deepEqual(
			(wt.options as { serverCertificateHashes: Array<{ algorithm: string; value: Uint8Array }> }).serverCertificateHashes[0]!.algorithm,
			"sha-256",
		);

		// Raw ARP request queued before WebTransport ready completes
		const arpFrame = Uint8Array.from([
			0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
			0x52, 0x54, 0x00, 0x12, 0x34, 0x56,
			0x08, 0x06,
			0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01,
		]);
		dev.send(arpFrame);
		assert.equal(wt.sent.length, 0);

		wt.resolveReady();
		await new Promise((r) => setTimeout(r, 10));
		assert.equal(wt.sent.length, 1);
		assert.equal(wt.sent[0]![0], 0x00);
		assert.deepEqual(wt.sent[0]!.subarray(1), arpFrame);

		// Raw NDP / IPv6 frame sent in a single datagram
		const ndpFrame = Uint8Array.from([
			0x33, 0x33, 0x00, 0x00, 0x00, 0x02,
			0x52, 0x54, 0x00, 0x12, 0x34, 0x56,
			0x86, 0xdd, 0x60, 0x00, 0x00, 0x00,
		]);
		dev.send(ndpFrame);
		await new Promise((r) => setTimeout(r, 10));
		assert.equal(wt.sent.length, 2);
		assert.equal(wt.sent[1]![0], 0x00);
		assert.deepEqual(wt.sent[1]!.subarray(1), ndpFrame);

		// Large opaque L2 frame (e.g., 1514B Ethernet or 4162B kwnet TSO) splits across chunked datagrams <= 1215B
		const bigFrame = Uint8Array.from({ length: 4162 }, (_, i) => i & 0xff);
		dev.send(bigFrame);
		await new Promise((r) => setTimeout(r, 10));
		const chunks = wt.sent.slice(2);
		assert.equal(chunks.length, 4);
		for (const c of chunks) {
			assert.ok(c.byteLength <= 1215);
			assert.equal(c[0], 0x01);
			assert.equal(c[4], 4);
		}

		// Server -> client single datagram arrives verbatim at kernel.receiveFrame()
		const serverReply = Uint8Array.from([
			0x52, 0x54, 0x00, 0x12, 0x34, 0x56,
			0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
			0x08, 0x06, 0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x02,
		]);
		const singleDg = new Uint8Array(1 + serverReply.length);
		singleDg[0] = 0x00;
		singleDg.set(serverReply, 1);
		wt.enqueueRx(singleDg);

		// Server -> client chunked datagram (out of order) reassembles verbatim
		wt.enqueueRx(chunks[3]!);
		wt.enqueueRx(chunks[1]!);
		wt.enqueueRx(chunks[0]!);
		wt.enqueueRx(chunks[2]!);

		await new Promise((r) => setTimeout(r, 10));
		assert.equal(rxFrames.length, 2);
		assert.deepEqual(rxFrames[0], serverReply);
		assert.deepEqual(rxFrames[1], bigFrame);
		assert.equal(dev.stats.rx, 3);
		assert.equal(dev.stats.tx, 2);
		assert.equal(dev.stats.dropped, 0);

		dev.close();
		assert.equal(wt.closedCalled, true);
	});

	it("is constructed directly by buildNet without NetStack wrapping and assigns random LAA MAC by default", () => {
		const dev1 = buildNet(
			{ kind: "net", backend: { kind: "webtransport", url: "https://127.0.0.1:4433/net" } },
			coreDevices,
			{ module: {} as WebAssembly.Module, log: () => {}, onDiskError: () => {} },
		);
		const dev2 = buildNet(
			{ kind: "net", backend: { kind: "webtransport", url: "https://127.0.0.1:4433/net" } },
			coreDevices,
			{ module: {} as WebAssembly.Module, log: () => {}, onDiskError: () => {} },
		);
		assert.ok(dev1 instanceof WebTransportNetDevice);
		assert.ok(dev2 instanceof WebTransportNetDevice);
		assert.equal(dev1.mac[0], 0x52);
		assert.equal(dev1.mac[1], 0x54);
		assert.equal(dev1.mac[2], 0x00);
		assert.equal(dev1.mac[0]! & 0x01, 0);
		assert.notDeepEqual(dev1.mac, dev2.mac);
		assert.equal(dev1.mtu, DEFAULT_WEBTRANSPORT_MTU);
		assert.equal(dev1.capabilities.tso, false);

		const dev3 = buildNet(
			{ kind: "net", mtu: 1400, backend: { kind: "webtransport", url: "https://127.0.0.1:4433/net" } },
			coreDevices,
			{ module: {} as WebAssembly.Module, log: () => {}, onDiskError: () => {} },
		);
		assert.ok(dev3 instanceof WebTransportNetDevice);
		assert.equal(dev3.mtu, 1400);
		const bits = netInitBits(dev3);
		assert.equal(bits, BigInt(KWNET_INIT_CAPS | KWNET_INIT_F_SG | KWNET_INIT_F_HW_CSUM | KWNET_INIT_F_RXCSUM | 1400));
		assert.equal(bits & BigInt(KWNET_INIT_F_TSO), 0n);
	});

	it("sends MSS-clamped frames in a single 0x00 datagram and splits 1500-MTU frames (1514B) into 2 balanced 0x01 chunks", async () => {
		FakeWebTransport.instances = [];
		const dev = new WebTransportNetDevice({
			url: "https://127.0.0.1:4433/net",
			WebTransport: FakeWebTransport,
		});
		const rxFrames: Uint8Array[] = [];
		dev.attach({ receiveFrame: (f: Uint8Array) => { rxFrames.push(f.slice()); } } as unknown as Kernel);
		const wt = FakeWebTransport.instances[0]!;
		wt.resolveReady();
		await new Promise((r) => setTimeout(r, 10));

		// MSS-clamped TCP segment (14 + 20 + 32 + 1080 = 1146B) fits in a single 0x00 datagram
		const tcpFrame = Uint8Array.from({ length: 1146 }, (_, i) => (i * 7) & 0xff);
		dev.send(tcpFrame);
		await new Promise((r) => setTimeout(r, 10));
		assert.equal(wt.sent.length, 1);
		assert.equal(wt.sent[0]![0], 0x00);
		assert.deepEqual(wt.sent[0]!.subarray(1), tcpFrame);

		// Full 1500-MTU Ethernet frame (1514B) splits into 2 balanced 0x01 chunks (757B + 757B)
		const fullFrame = Uint8Array.from({ length: 14 + 1500 }, (_, i) => (i * 13 + 3) & 0xff);
		dev.send(fullFrame);
		await new Promise((r) => setTimeout(r, 10));
		assert.equal(wt.sent.length, 3);
		const c0 = wt.sent[1]!;
		const c1 = wt.sent[2]!;
		assert.equal(c0[0], 0x01);
		assert.equal(c1[0], 0x01);
		assert.equal(c0[1], c1[1]);
		assert.equal(c0[2], c1[2]);
		assert.equal(c0[3], 0);
		assert.equal(c1[3], 1);
		assert.equal(c0[4], 2);
		assert.equal(c1[4], 2);
		assert.equal(c0.byteLength, 5 + 757);
		assert.equal(c1.byteLength, 5 + 757);

		// Out-of-order 2-chunk delivery reassembles to the exact original 1514B frame
		wt.enqueueRx(c1);
		wt.enqueueRx(c0);
		await new Promise((r) => setTimeout(r, 10));
		assert.equal(rxFrames.length, 1);
		assert.deepEqual(rxFrames[0], fullFrame);
		dev.close();
	});

	it("forwards insecure option when no certHash is provided", () => {
		FakeWebTransport.instances = [];
		const dev = new WebTransportNetDevice({
			url: "https://127.0.0.1:4433/net",
			insecure: true,
			WebTransport: FakeWebTransport,
		});
		dev.attach({ receiveFrame: () => {} } as unknown as Kernel);
		assert.equal(FakeWebTransport.instances.length, 1);
		assert.deepEqual(FakeWebTransport.instances[0]!.options, { requireUnreliable: true, insecure: true });
		dev.close();
	});
});
