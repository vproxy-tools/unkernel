// SPDX-License-Identifier: MIT
// Copyright (C) 2026 unkernel contributors

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { formatMac, normalizeMac, parseMac, randomMac } from "../js/core/net.ts";

describe("normalizeMac", () => {
	it("normalizes valid unicast MACs with : or - separators", () => {
		assert.equal(normalizeMac("52:54:00:AA:BB:CC"), "52:54:00:aa:bb:cc");
		assert.equal(normalizeMac("  02-11-22-33-44-55 "), "02:11:22:33:44:55");
		assert.equal(formatMac(Uint8Array.from([0x52, 0x54, 0x00, 0x0a, 0xbc, 0x01])), "52:54:00:0a:bc:01");
	});

	it("rejects broadcast, multicast, all-zero, and malformed MACs", () => {
		assert.equal(normalizeMac("ff:ff:ff:ff:ff:ff"), null);
		assert.equal(normalizeMac("01:00:5e:00:00:01"), null);
		assert.equal(normalizeMac("33:33:00:00:00:01"), null);
		assert.equal(normalizeMac("00:00:00:00:00:00"), null);
		assert.equal(normalizeMac("52:54:00:12:34"), null);
		assert.equal(normalizeMac("52:54:00:12:34:gg"), null);
		assert.equal(normalizeMac("52:54-00:12:34:56"), null);
		assert.throws(() => parseMac("ff:ff:ff:ff:ff:ff"));
		assert.throws(() => parseMac("00:00:00:00:00:00"));
	});

	it("generates distinct locally-administered unicast MACs", () => {
		const m1 = randomMac();
		const m2 = randomMac();
		assert.equal(m1[0], 0x52);
		assert.equal(m1[1], 0x54);
		assert.equal(m1[2], 0x00);
		assert.equal(m1[0]! & 0x01, 0);
		assert.notDeepEqual(m1, m2);
	});
});
