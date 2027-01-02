/** Codex review (Dec 28): the leaf entity configuration publishes public members only. */
import test from "node:test";
import assert from "node:assert/strict";
import { decodeJwt } from "jose";
import { mintLeafKeypair, buildLeafEntityConfig } from "../dist/entity-config.js";

test("buildLeafEntityConfig strips priv even if handed the private JWK as publicJwk", async () => {
  const kp = await mintLeafKeypair("ML-DSA-65");
  const jws = await buildLeafEntityConfig({
    entityId: "https://leaf.example",
    authorityHints: ["https://ta.example"],
    privateJwk: kp.privateJwk,
    publicJwk: kp.privateJwk, // the mistake under test
  });
  const [key] = decodeJwt(jws).jwks.keys;
  assert.equal("priv" in key, false);
  assert.equal(key.alg, "ML-DSA-65");
});
