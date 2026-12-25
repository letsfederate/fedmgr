/**
 * FEDMGR_CRYPTO_PROFILE picks the verifier's DEFAULT allowlist (when a caller
 * passes no `algorithms`): pqc (default) → ML-DSA only, transition → EC and
 * ML-DSA, legacy → EC only. Unknown values fail closed.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { verifyTrustChain, cryptoProfileFromEnv, algorithmsForProfile, defaultJwsAlgs, PQC_JWS_ALGS, CLASSIC_JWS_ALGS } from "../dist/index.js";
import { makeEntity, entityConfig, subordinateStatement, federation, pin } from "./harness.mjs";

async function withProfile(value, fn) {
  const saved = process.env.FEDMGR_CRYPTO_PROFILE;
  if (value === undefined) delete process.env.FEDMGR_CRYPTO_PROFILE;
  else process.env.FEDMGR_CRYPTO_PROFILE = value;
  try {
    return await fn();
  } finally {
    if (saved === undefined) delete process.env.FEDMGR_CRYPTO_PROFILE;
    else process.env.FEDMGR_CRYPTO_PROFILE = saved;
  }
}

async function fed(alg) {
  const ta = await makeEntity("https://ta.example", alg);
  const leaf = await makeEntity("https://mcp.example", alg);
  const f = federation();
  f.setConfig(ta.entityId, await entityConfig(ta, { authorityHints: [] }));
  f.setConfig(leaf.entityId, await entityConfig(leaf, { authorityHints: [ta.entityId] }));
  f.setSubordinate(ta.entityId, leaf.entityId, await subordinateStatement(ta, leaf));
  return (extra = {}) => verifyTrustChain(leaf.entityId, { trustAnchors: [pin(ta)], fetchFn: f.fetchFn, ...extra });
}

test("profile parsing: unset → pqc; names are case-insensitive; unknown throws", () => {
  assert.equal(cryptoProfileFromEnv({}), "pqc");
  assert.equal(cryptoProfileFromEnv({ FEDMGR_CRYPTO_PROFILE: " Legacy " }), "legacy");
  assert.throws(() => cryptoProfileFromEnv({ FEDMGR_CRYPTO_PROFILE: "classic" }), /not a crypto profile/);
  assert.deepEqual([...algorithmsForProfile("pqc")], [...PQC_JWS_ALGS]);
  assert.deepEqual([...algorithmsForProfile("legacy")], [...CLASSIC_JWS_ALGS]);
});

test("default (no profile set) is pqc: ML-DSA chains VALID, classic chains refused", async () => {
  const pq = await fed("ML-DSA-65");
  const ec = await fed("ES512");
  await withProfile(undefined, async () => {
    assert.deepEqual([...defaultJwsAlgs()], [...PQC_JWS_ALGS]);
    assert.equal((await pq()).state, "VALID");
    const r = await ec();
    assert.equal(r.state, "INVALID");
    assert.match(r.message, /alg ES512 is not allowed/);
  });
});

test("transition accepts both; legacy accepts EC only", async () => {
  const pq = await fed("ML-DSA-65");
  const ec = await fed("ES512");
  await withProfile("transition", async () => {
    assert.equal((await pq()).state, "VALID");
    assert.equal((await ec()).state, "VALID");
  });
  await withProfile("legacy", async () => {
    assert.equal((await ec()).state, "VALID");
    const r = await pq();
    assert.equal(r.state, "INVALID");
    assert.match(r.message, /alg ML-DSA-65 is not allowed/);
  });
});

test("an explicit `algorithms` option overrides the profile", async () => {
  const ec = await fed("ES256");
  await withProfile("pqc", async () => {
    assert.equal((await ec()).state, "INVALID");
    assert.equal((await ec({ algorithms: CLASSIC_JWS_ALGS })).state, "VALID", "a caller can still opt a call into EC");
  });
});

test("a typo in the profile fails closed instead of downgrading", async () => {
  const ec = await fed("ES256");
  await withProfile("clasic", async () => {
    await assert.rejects(ec(), /not a crypto profile/);
  });
});
