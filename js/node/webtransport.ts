// SPDX-License-Identifier: MIT
// Copyright (C) 2026 unkernel contributors
// Lazy loader for a Node.js HTTP/3 WebTransport client implementation
// (@fails-components/webtransport + @fails-components/webtransport-transport-http3-quiche).
// Uses only Node built-ins (no static bare package imports, no import.meta) so
// both inline Node execution and inlined data:-URL kernel workers can load it.

import { createRequire } from "node:module";
import path from "node:path";
import { pathToFileURL } from "node:url";
import type { WebTransportConstructor, WebTransportOptions, WebTransportSession } from "../core/net-webtransport.ts";

const WT_PKG = "@fails-components/webtransport";

type VerifyProofFn = (obj: { hostname?: string; certs?: ArrayBuffer[] }) => boolean;

interface FailsWebTransportModule {
	WebTransport?: WebTransportConstructor;
	quicheLoaded?: Promise<unknown>;
}

const g = globalThis as {
	WebTransport?: WebTransportConstructor;
	FAILSVerifyProof?: VerifyProofFn;
};

let cached: Promise<WebTransportConstructor> | undefined;
let verifyHookInstalled = false;
let origVerifyProof: VerifyProofFn | undefined;
const insecureHosts = new Map<string, number>();

function normalizeHost(host: string): string {
	const h = host.trim().toLowerCase();
	return h.startsWith("[") && h.endsWith("]") ? h.slice(1, -1) : h;
}

function installVerifyHook(): void {
	if (verifyHookInstalled) return;
	verifyHookInstalled = true;
	origVerifyProof = g.FAILSVerifyProof;
	g.FAILSVerifyProof = (obj) => {
		const host = obj?.hostname ? normalizeHost(obj.hostname) : "";
		if (host && (insecureHosts.get(host) ?? 0) > 0) return true;
		return origVerifyProof ? origVerifyProof(obj) : false;
	};
}

function addInsecureHost(url: string): () => void {
	const host = normalizeHost(new URL(url).hostname);
	installVerifyHook();
	insecureHosts.set(host, (insecureHosts.get(host) ?? 0) + 1);
	let released = false;
	return () => {
		if (released) return;
		released = true;
		const left = (insecureHosts.get(host) ?? 1) - 1;
		if (left <= 0) insecureHosts.delete(host);
		else insecureHosts.set(host, left);
	};
}

function wrapNodeWebTransport(Base: WebTransportConstructor): WebTransportConstructor {
	return class NodeWebTransport implements WebTransportSession {
		readonly #inner: WebTransportSession;
		readonly #release: (() => void) | undefined;

		constructor(url: string, options?: WebTransportOptions) {
			const useInsecure = !!options?.insecure && !options?.serverCertificateHashes?.length;
			let release: (() => void) | undefined;
			if (useInsecure) release = addInsecureHost(url);
			const forwardOpts = options && "insecure" in options
				? (({ insecure: _ignored, ...rest }) => rest)(options)
				: options;
			try {
				this.#inner = forwardOpts ? new Base(url, forwardOpts) : new Base(url);
			} catch (e) {
				release?.();
				throw e;
			}
			this.#release = release;
			if (release) {
				this.#inner.closed.then(release, release);
			}
		}

		get ready() { return this.#inner.ready; }
		get closed() { return this.#inner.closed; }
		get datagrams() { return this.#inner.datagrams; }

		close(info?: { closeCode?: number; reason?: string }): void {
			try {
				this.#inner.close(info);
			} finally {
				this.#release?.();
			}
		}
	};
}

function resolvePackageUrl(pkgName: string): string | undefined {
	const anchors: string[] = [path.join(process.cwd(), "package.json")];
	if (process.argv[1]) {
		const entry = path.resolve(process.argv[1]);
		anchors.push(entry, path.join(path.dirname(entry), "package.json"));
	}
	for (const anchor of anchors) {
		try {
			const req = createRequire(anchor);
			return pathToFileURL(req.resolve(pkgName)).href;
		} catch {}
	}
	return undefined;
}

/**
 * Load a WebTransport constructor for Node.js: prefers a runtime-provided
 * `globalThis.WebTransport`, else dynamically imports the optional
 * `@fails-components/webtransport` package and awaits its quiche HTTP/3 backend.
 */
export function loadNodeWebTransport(): Promise<WebTransportConstructor> {
	const native = g.WebTransport;
	if (typeof native === "function") return Promise.resolve(native);
	cached ??= (async () => {
		const resolved = resolvePackageUrl(WT_PKG);
		let mod: FailsWebTransportModule;
		try {
			mod = (await import(resolved ?? WT_PKG)) as FailsWebTransportModule;
		} catch (e) {
			cached = undefined;
			const msg = e instanceof Error ? e.message : String(e);
			throw new Error(
				`WebTransport API is not available in Node; install optional packages ${WT_PKG} and @fails-components/webtransport-transport-http3-quiche (${msg})`,
				{ cause: e },
			);
		}
		if (mod.quicheLoaded) await mod.quicheLoaded;
		if (typeof mod.WebTransport !== "function") {
			cached = undefined;
			throw new Error(`${WT_PKG} did not export a WebTransport constructor`);
		}
		return wrapNodeWebTransport(mod.WebTransport);
	})();
	return cached;
}
