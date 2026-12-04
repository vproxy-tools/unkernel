// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Local Wisp v1 WebSocket proxy mounted on /wisp/ of the Vite dev server, so
// self-hosted pages need no external Wisp server. Implements RFC 6455 binary
// framing and Wisp v1 TCP/UDP multiplexing using Node built-ins only.
import { createHash } from "node:crypto";
import { createSocket, type Socket as UdpSocket } from "node:dgram";
import type { IncomingMessage } from "node:http";
import { createConnection, type Socket as TcpSocket } from "node:net";
import type { Duplex } from "node:stream";
import type { Plugin } from "vite";

const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const INITIAL_CREDIT = 128;
const REFILL_AT = 64;
const MAX_FRAME = 64 * 1024;

const TYPE_CONNECT = 0x01;
const TYPE_DATA = 0x02;
const TYPE_CONTINUE = 0x03;
const TYPE_CLOSE = 0x04;

const STREAM_TCP = 0x01;
const STREAM_UDP = 0x02;

function wispPacket(type: number, id: number, payload?: Uint8Array): Buffer {
	const n = payload?.length ?? 0;
	const b = Buffer.allocUnsafe(5 + n);
	b[0] = type;
	b.writeUInt32LE(id, 1);
	if (payload && n) b.set(payload, 5);
	return b;
}

function continuePacket(id: number, credit: number): Buffer {
	const b = Buffer.allocUnsafe(9);
	b[0] = TYPE_CONTINUE;
	b.writeUInt32LE(id, 1);
	b.writeUInt32LE(credit, 5);
	return b;
}

function closeReason(err: NodeJS.ErrnoException): number {
	switch (err.code) {
	case "ECONNREFUSED": return 0x44;
	case "ETIMEDOUT": return 0x43;
	case "ENOTFOUND":
	case "EAI_NONAME":
	case "EAI_AGAIN":
	case "EHOSTUNREACH":
	case "ENETUNREACH": return 0x42;
	default: return 0x03;
	}
}

interface WsConn {
	send(payload: Uint8Array): boolean;
	close(code?: number): void;
	readonly socket: Duplex;
}

function acceptWs(
	req: IncomingMessage,
	socket: Duplex & { setNoDelay?(v: boolean): void },
	head: Buffer,
	onMessage: (msg: Buffer) => void,
	onClose: () => void,
): WsConn | null {
	const key = req.headers["sec-websocket-key"];
	if (typeof key !== "string") {
		socket.write("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
		socket.destroy();
		return null;
	}
	const accept = createHash("sha1").update(key + WS_GUID).digest("base64");
	socket.write(
		"HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		`Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
	);
	socket.setNoDelay?.(true);

	let buf: Buffer = head.length ? Buffer.from(head) : Buffer.alloc(0);
	let frags: Buffer[] = [];
	let closed = false;

	const writeFrame = (op: number, payload: Uint8Array): boolean => {
		if (closed) return false;
		const n = payload.length;
		const h = n < 126
			? Buffer.from([0x80 | op, n])
			: n < 65536
				? Buffer.from([0x80 | op, 126, n >> 8, n & 0xff])
				: Buffer.from([0x80 | op, 127, 0, 0, 0, 0, (n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]);
		socket.write(h);
		return n ? socket.write(payload) : true;
	};

	const ws: WsConn = {
		socket,
		send: (payload) => writeFrame(2, payload),
		close: (code = 1000) => {
			if (closed) return;
			writeFrame(8, Buffer.from([code >> 8, code & 0xff]));
			closed = true;
			socket.end();
		},
	};

	socket.on("data", (chunk: Buffer) => {
		buf = buf.length ? Buffer.concat([buf, chunk]) : chunk;
		while (buf.length >= 2 && !closed) {
			const fin = (buf[0]! & 0x80) !== 0;
			const op = buf[0]! & 0x0f;
			const masked = (buf[1]! & 0x80) !== 0;
			let len = buf[1]! & 0x7f;
			let off = 2;
			if (len === 126) {
				if (buf.length < 4) return;
				len = buf.readUInt16BE(2);
				off = 4;
			} else if (len === 127) {
				if (buf.length < 10) return;
				len = Number(buf.readBigUInt64BE(2));
				off = 10;
			}
			const maskLen = masked ? 4 : 0;
			if (buf.length < off + maskLen + len) return;
			const payload = Buffer.from(buf.subarray(off + maskLen, off + maskLen + len));
			if (masked) {
				const mask = buf.subarray(off, off + 4);
				for (let i = 0; i < len; i++) payload[i] = payload[i]! ^ mask[i & 3]!;
			}
			buf = buf.subarray(off + maskLen + len);
			if (op === 8) { ws.close(); return; }
			if (op === 9) { writeFrame(10, payload); continue; }
			if (op === 10) continue;
			if (op !== 0) frags = [];
			frags.push(payload);
			if (fin) {
				const msg = frags.length === 1 ? frags[0]! : Buffer.concat(frags);
				frags = [];
				onMessage(msg);
			}
		}
	});
	socket.on("error", () => {});
	socket.on("close", () => { closed = true; onClose(); });
	return ws;
}

interface TcpStream {
	kind: "tcp";
	sock: TcpSocket;
	credit: number;
	waitingDrain: boolean;
}

interface UdpStream {
	kind: "udp";
	sock: UdpSocket;
	host: string;
	port: number;
}

type Stream = TcpStream | UdpStream;

export function handleWispUpgrade(req: IncomingMessage, socket: Duplex, head: Buffer): void {
	const streams = new Map<number, Stream>();
	let ws: WsConn | null = null;
	const paused = new Set<TcpSocket>();

	const closeStream = (id: number, reason?: number) => {
		const st = streams.get(id);
		if (!st) return;
		streams.delete(id);
		if (st.kind === "tcp") {
			paused.delete(st.sock);
			st.sock.destroy();
		} else {
			try { st.sock.close(); } catch {}
		}
		if (reason !== undefined) ws?.send(wispPacket(TYPE_CLOSE, id, Uint8Array.of(reason)));
	};

	const cleanup = () => {
		for (const id of [...streams.keys()]) closeStream(id);
	};

	ws = acceptWs(req, socket as Duplex & { setNoDelay?(v: boolean): void }, head, (msg) => {
		if (msg.length < 5) return;
		const type = msg[0]!;
		const id = msg.readUInt32LE(1);

		if (type === TYPE_CONNECT) {
			if (msg.length < 8) {
				ws?.send(wispPacket(TYPE_CLOSE, id, Uint8Array.of(0x41)));
				return;
			}
			const stype = msg[5]!;
			const port = msg.readUInt16LE(6);
			const host = msg.subarray(8).toString("utf8").trim();
			if (!host || port === 0) {
				ws?.send(wispPacket(TYPE_CLOSE, id, Uint8Array.of(0x41)));
				return;
			}
			closeStream(id);
			if (stype === STREAM_TCP) {
				const sock = createConnection({ host, port });
				sock.setNoDelay(true);
				const st: TcpStream = { kind: "tcp", sock, credit: INITIAL_CREDIT, waitingDrain: false };
				streams.set(id, st);
				sock.on("data", (chunk: Buffer) => {
					for (let off = 0; off < chunk.length; off += MAX_FRAME) {
						const slice = chunk.subarray(off, Math.min(off + MAX_FRAME, chunk.length));
						if (ws && !ws.send(wispPacket(TYPE_DATA, id, slice)) && !paused.has(sock)) {
							sock.pause();
							paused.add(sock);
						}
					}
				});
				sock.on("drain", () => {
					if (!st.waitingDrain) return;
					st.waitingDrain = false;
					st.credit = INITIAL_CREDIT;
					ws?.send(continuePacket(id, INITIAL_CREDIT));
				});
				sock.on("end", () => closeStream(id, 0x02));
				sock.on("error", (err: NodeJS.ErrnoException) => closeStream(id, closeReason(err)));
				sock.on("close", () => {
					if (streams.has(id)) closeStream(id, 0x02);
				});
			} else if (stype === STREAM_UDP) {
				const sock = createSocket("udp4");
				const st: UdpStream = { kind: "udp", sock, host, port };
				streams.set(id, st);
				sock.on("message", (d) => { ws?.send(wispPacket(TYPE_DATA, id, d)); });
				sock.on("error", (err: NodeJS.ErrnoException) => closeStream(id, closeReason(err)));
			} else {
				ws?.send(wispPacket(TYPE_CLOSE, id, Uint8Array.of(0x41)));
			}
		} else if (type === TYPE_DATA) {
			const st = streams.get(id);
			if (!st) return;
			const data = msg.subarray(5);
			if (st.kind === "tcp") {
				const ok = st.sock.write(data);
				st.credit = Math.max(0, st.credit - 1);
				if (!ok) {
					st.waitingDrain = true;
				} else if (st.credit <= REFILL_AT) {
					st.credit = INITIAL_CREDIT;
					ws?.send(continuePacket(id, INITIAL_CREDIT));
				}
			} else {
				st.sock.send(data, st.port, st.host);
			}
		} else if (type === TYPE_CLOSE) {
			closeStream(id);
		}
	}, cleanup);

	if (!ws) return;
	ws.socket.on("drain", () => {
		for (const sock of paused) sock.resume();
		paused.clear();
	});
	ws.send(continuePacket(0, INITIAL_CREDIT));
}

export function wispPlugin(): Plugin {
	return {
		name: "unkernel:local-wisp",
		configureServer(server) {
			server.httpServer?.on("upgrade", (req, socket, head) => {
				const pathname = (req.url ?? "").split("?")[0];
				if (pathname !== "/wisp" && pathname !== "/wisp/") return;
				handleWispUpgrade(req, socket, head);
			});
		},
	};
}
