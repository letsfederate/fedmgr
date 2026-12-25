/**
 * WAYPOINT_ANCHOR_JWKS can carry a per-anchor `algorithms` list: the anchor's
 * alg policy, and the one way to keep a classic partner anchor while the rest
 * of the waypoint runs the default pqc profile.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { hardPinnedAnchors } from "../dist/trust-validator.js";

test("per-anchor algorithms are parsed onto the pinned anchor", () => {
  const m = hardPinnedAnchors(JSON.stringify({
    "https://ta-pqc.example/": { keys: [{ kty: "AKP", alg: "ML-DSA-65", pub: "x" }] },
    "https://ta-partner.example": { keys: [{ kty: "EC", crv: "P-521", x: "x", y: "y" }], algorithms: ["ES512"] },
  }));
  assert.equal(m.get("https://ta-pqc.example").algorithms, undefined, "no list → the crypto profile decides");
  assert.deepEqual(m.get("https://ta-partner.example").algorithms, ["ES512"]);
  assert.equal(m.get("https://ta-partner.example").jwks.keys.length, 1);
});

test("bad per-anchor algorithms fail closed", () => {
  for (const algorithms of [[], ["RS256"], "ES512", ["none"]]) {
    assert.throws(
      () => hardPinnedAnchors(JSON.stringify({ "https://ta.example": { keys: [], algorithms } })),
      /algorithms must be a non-empty list/,
    );
  }
});
