// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// The page's guest network: raw L2 Ethernet frames over HTTP/3 WebTransport
// unreliable QUIC datagrams (WebTransportNetDevice, no in-browser packet
// processing), with optional fallback to legacy Wisp when ?wisp= is given.
import { NetStack, WebTransportNetDevice, fetchRoutes, formatMac, normalizeMac, randomMac, wispBackend, type NetDevice, type NetSpec, type TailscaleSpec } from "./sdk.ts";

/** localStorage key holding this browser's persistent guest eth0 MAC address. */
export const NET_MAC_KEY = "kw.net.mac";

/**
 * Determine the guest's persistent eth0 MAC address:
 * 1. Valid `?mac=` in the URL -> normalize, persist to localStorage (overwriting
 *    any previous value), and use it. Invalid `?mac=` logs a warning and is ignored.
 * 2. Previously saved valid MAC in localStorage -> reuse it.
 * 3. First boot -> generate a random locally-administered unicast MAC
 *    (`52:54:00:xx:xx:xx`), persist to localStorage, and return it.
 */
export function resolveGuestMac(macParam: string | null, log?: (m: string) => void): string {
	if (macParam) {
		const norm = normalizeMac(macParam);
		if (norm) {
			try { localStorage.setItem(NET_MAC_KEY, norm); } catch {}
			return norm;
		}
		log?.(`[net] ignoring invalid ?mac=${macParam} (must be a non-zero unicast MAC like 52:54:00:12:34:56)`);
	}
	try {
		const saved = localStorage.getItem(NET_MAC_KEY);
		if (saved) {
			const norm = normalizeMac(saved);
			if (norm) return norm;
		}
	} catch {}
	const generated = formatMac(randomMac());
	try { localStorage.setItem(NET_MAC_KEY, generated); } catch {}
	return generated;
}

/** The project's Wisp server (used only if explicitly requested via KW_WISP or ?wisp=). */
const PROJECT_WISP_SERVERS = ["wss://wisp.unkernel.dev:6680/"];

/** A build's Wisp URL: a relative one (`/wisp/`) is on the page's own origin, over ws: or wss: as the page is http: or https:. */
function wispUrl(u: string): string {
	if (/^wss?:\/\//i.test(u) || typeof location === "undefined") return u;
	const url = new URL(u, location.href);
	if (url.protocol === "https:" || url.protocol === "http:") url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
	return url.href;
}

/** Legacy Wisp servers (used only when ?wisp= or KW_WISP is configured). */
export const DEFAULT_WISP_SERVERS: readonly string[] = Object.freeze(__KW_WISP__.length ? __KW_WISP__.map(wispUrl) : PROJECT_WISP_SERVERS);

/** Resolved HTTP/3 WebTransport L2 transport configuration. */
export interface WebTransportConfig {
	url: string;
	certHash?: string;
	mtu?: number;
}

/**
 * Resolve the WebTransport server URL and temporary self-signed cert SHA-256
 * hash from URL parameters (?wt= / ?wthash=) or the local dev server's
 * `/wt-config.json` endpoint (same-origin, no external requests).
 */
export async function resolveWebTransportConfig(opts: { wt: string | null; wtHash: string | null; log?: (m: string) => void }): Promise<WebTransportConfig | null> {
	if (opts.wt) {
		return { url: opts.wt, ...(opts.wtHash ? { certHash: opts.wtHash } : {}) };
	}
	try {
		const res = await fetch("/wt-config.json", { cache: "no-store" });
		if (res.ok) {
			const data = (await res.json()) as Partial<WebTransportConfig>;
			if (typeof data.url === "string" && data.url) {
				const certHash = opts.wtHash ?? (typeof data.certHash === "string" && data.certHash ? data.certHash : undefined);
				return { url: data.url, ...(certHash ? { certHash } : {}), ...(typeof data.mtu === "number" ? { mtu: data.mtu } : {}) };
			}
		}
	} catch {}
	opts.log?.("[net/wt] no WebTransport server config found (start server/ or pass ?wt=https://...&wthash=...)");
	return null;
}

/** Guest-visible host name to base URL; null or empty: none. */
type Routes = Record<string, string> | null;

/**
 * The page's network (inline mode): raw L2 WebTransportNetDevice when `wt` is
 * resolved, or legacy NetStack over Wisp only when `servers` (?wisp=) is set.
 */
export function browserNet(opts: { enabled: boolean; wt?: WebTransportConfig | null; servers: string[] | null; routes: Routes; mac?: string; log?: (m: string) => void }): NetDevice | undefined {
	if (!opts.enabled) return undefined;
	if (opts.wt && !opts.servers) {
		return new WebTransportNetDevice({ url: opts.wt.url, certHash: opts.wt.certHash, mac: opts.mac, mtu: opts.wt.mtu, log: opts.log });
	}
	if (!opts.servers) return undefined;
	const wisp = wispBackend(opts.servers, { log: opts.log });
	const backend = opts.routes && Object.keys(opts.routes).length ? fetchRoutes(wisp, opts.routes, { log: opts.log }) : wisp;
	return new NetStack({ backend, mac: opts.mac, log: opts.log });
}

/**
 * The same network as a structured-cloneable spec, for worker mode (?worker=1:
 * the worker opens WebTransport directly next to the kernel).
 */
export function browserNetSpec(opts: { enabled: boolean; wt?: WebTransportConfig | null; servers: string[] | null; routes: Routes; mac?: string; tailscale?: TailscaleSpec }): NetSpec | undefined {
	if (!opts.enabled) return undefined;
	if (opts.wt && !opts.servers) {
		return {
			kind: "net",
			...(opts.mac ? { mac: opts.mac } : {}),
			...(opts.wt.mtu && opts.wt.mtu > 0 ? { mtu: opts.wt.mtu } : {}),
			backend: { kind: "webtransport", url: opts.wt.url, ...(opts.wt.certHash ? { certHash: opts.wt.certHash } : {}) },
		};
	}
	if (!opts.servers) return undefined;
	return { kind: "net", ...(opts.mac ? { mac: opts.mac } : {}), backend: { kind: "wisp", servers: opts.servers, routes: opts.routes ?? undefined }, ...(opts.tailscale ? { tailscale: opts.tailscale } : {}) };
}
