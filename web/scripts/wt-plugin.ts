// SPDX-License-Identifier: MIT
// Copyright (C) 2026 unkernel contributors
// Dev-server endpoint serving the local HTTP/3 WebTransport TAP server's
// endpoint URL and temporary self-signed certificate SHA-256 hash
// (written by `server/` to vendor/build/wt-server.json, or configured via
// KW_WT / KW_WT_HASH environment variables).

import { readFileSync } from "node:fs";
import path from "node:path";
import type { Plugin } from "vite";

const STATE_FILE = path.resolve(import.meta.dirname, "../../vendor/build/wt-server.json");

interface WtConfigPayload {
	url: string;
	certHash?: string;
	mtu?: number;
}

function readWtConfig(): WtConfigPayload | null {
	const envUrl = (process.env.KW_WT ?? "").trim();
	if (envUrl) {
		const envHash = (process.env.KW_WT_HASH ?? "").trim() || undefined;
		return { url: envUrl, ...(envHash ? { certHash: envHash } : {}) };
	}
	try {
		const parsed = JSON.parse(readFileSync(STATE_FILE, "utf8")) as Partial<WtConfigPayload>;
		if (typeof parsed.url === "string" && parsed.url) {
			return {
				url: parsed.url,
				...(typeof parsed.certHash === "string" && parsed.certHash ? { certHash: parsed.certHash } : {}),
				...(typeof parsed.mtu === "number" && parsed.mtu > 0 ? { mtu: parsed.mtu } : {}),
			};
		}
	} catch {}
	return null;
}

export function wtPlugin(): Plugin {
	return {
		name: "unkernel:webtransport-config",
		apply: "serve",
		configureServer(server) {
			server.middlewares.use((req, res, next) => {
				if ((req.url ?? "").split("?")[0] !== "/wt-config.json") return next();
				const cfg = readWtConfig();
				res.setHeader("content-type", "application/json; charset=utf-8");
				res.setHeader("cache-control", "no-store");
				if (!cfg) {
					res.statusCode = 404;
					res.end(JSON.stringify({ error: "WebTransport server not running (vendor/build/wt-server.json not found)" }));
					return;
				}
				res.end(JSON.stringify(cfg));
			});
		},
	};
}
