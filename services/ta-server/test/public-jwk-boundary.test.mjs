/**
 * Codex review (Dec 28), P0: a subject JWKS carrying ML-DSA `priv` must never
 * reach a signed subordinate statement. Uses the default pqc profile.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { decodeJwt } from "jose";
import { EphemeralKeyProvider, generateSigningKeyPair } from "@letsfederate/kms";
import { signSubordinateStatement } from "../dist/federation/subordinate-statements.js";

test("subordinate statement publishes only public members of an AKP subject key", async () => {
  const ta = new EphemeralKeyProvider({ alg: "ML-DSA-65", cryptoProfile: "pqc" });
  const { privateJwk } = await generateSigningKeyPair("ML-DSA-44");
  assert.ok(privateJwk.priv);
  const jws = await signSubordinateStatement(
    {
      issuerEntityId: "https://ta.example",
      subjectEntityId: "https://leaf.example",
      subjectJwks: { keys: [{ ...privateJwk, seed: "x" }] },
    },
    ta,
  );
  const [key] = decodeJwt(jws).jwks.keys;
  assert.equal("priv" in key, false);
  assert.equal("seed" in key, false);
  assert.equal(key.kty, "AKP");
  assert.equal(key.alg, "ML-DSA-44");
  assert.equal(key.pub, privateJwk.pub);
});
