/**
 * FEDMGR_CRYPTO_PROFILE in @letsfederate/kms: default pqc, opt-in transition
 * and legacy. Covers parsing, what each profile mints, signs and accepts,
 * provider enforcement, and the Node keygen that replaces step-cli.
 */
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { generateKeyPair, exportJWK, decodeProtectedHeader } from "jose";
import {
  parseCryptoProfile,
  cryptoProfileFromEnv,
  acceptedJwsAlgs,
  defaultSigningAlg,
  assertSigningAlgAllowed,
  CryptoProfileError,
  SoftKmsProvider,
  EphemeralKeyProvider,
  OpenBaoTransitProvider,
  MemoryOpenBaoTransitClient,
  generateSigningKeyPair,
  encryptPrivateJwk,
  decryptPrivateJwk,
} from "../dist/index.js";

// Own temp dir: node --test runs files in parallel, and softkms.test.mjs
// removes the shared test/.tmp/ when it finishes.
const TMP = (await fs.mkdtemp(path.join(os.tmpdir(), "kms-pqc-"))) + "/";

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

test("default profile is pqc; unknown names fail closed", () => {
  assert.equal(parseCryptoProfile(undefined), "pqc");
  assert.equal(parseCryptoProfile(""), "pqc");
  assert.equal(cryptoProfileFromEnv({}), "pqc");
  assert.equal(cryptoProfileFromEnv({ FEDMGR_CRYPTO_PROFILE: "TRANSITION" }), "transition");
  assert.throws(() => parseCryptoProfile("classic"), CryptoProfileError);
});

test("what each profile mints and accepts", () => {
  assert.deepEqual(acceptedJwsAlgs("pqc"), ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]);
  assert.deepEqual(acceptedJwsAlgs("transition"), ["ES256", "ES384", "ES512", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]);
  assert.deepEqual(acceptedJwsAlgs("legacy"), ["ES256", "ES384", "ES512"]);
  assert.equal(defaultSigningAlg("pqc"), "ML-DSA-65");
  assert.equal(defaultSigningAlg("transition"), "ML-DSA-65");
  assert.equal(defaultSigningAlg("legacy"), "ES512");
  assert.throws(() => assertSigningAlgAllowed("ES256", "pqc"), /transition \(or legacy\)/);
  assert.doesNotThrow(() => assertSigningAlgAllowed("ES256", "transition"));
  assert.throws(() => assertSigningAlgAllowed("ML-DSA-65", "legacy"), CryptoProfileError);
});

test("SoftKmsProvider: an EC key is refused under the default pqc profile and allowed under transition", async () => {
  const { publicKey, privateKey } = await generateKeyPair("ES256", { extractable: true });
  const pub = `${TMP}profile-ec.pub.jwk`, priv = `${TMP}profile-ec.priv.jwk`;
  await fs.writeFile(pub, JSON.stringify({ ...(await exportJWK(publicKey)), kid: "ec" }));
  await fs.writeFile(priv, JSON.stringify({ ...(await exportJWK(privateKey)), kid: "ec" }));
  const cfg = { privateJwkPath: priv, publicJwkPath: pub, issuer: "x", jwksUrl: "x" };
  await withProfile(undefined, async () => {
    await assert.rejects(new SoftKmsProvider(cfg).signJwt({ a: 1 }), /ES256 is not allowed under crypto profile "pqc"/);
    // A per-provider override beats the env.
    const jws = await new SoftKmsProvider({ ...cfg, cryptoProfile: "transition" }).signJwt({ a: 1 });
    assert.equal(decodeProtectedHeader(jws).alg, "ES256");
  });
  await withProfile("transition", async () => {
    assert.equal(decodeProtectedHeader(await new SoftKmsProvider(cfg).signJwt({ a: 1 })).alg, "ES256");
  });
});

test("EphemeralKeyProvider mints the profile's default alg", async () => {
  await withProfile(undefined, async () => {
    const p = new EphemeralKeyProvider();
    assert.equal(decodeProtectedHeader(await p.signJwt({ a: 1 })).alg, "ML-DSA-65");
    assert.equal((await p.jwks()).keys[0].kty, "AKP");
  });
  await withProfile("legacy", async () => {
    assert.equal(decodeProtectedHeader(await new EphemeralKeyProvider().signJwt({ a: 1 })).alg, "ES512");
  });
});

test("OpenBao Transit (RS256 only) refuses under pqc and still signs under transition", async () => {
  const mk = (cryptoProfile) => new OpenBaoTransitProvider({ issuer: "https://ta", client: new MemoryOpenBaoTransitClient(), ...(cryptoProfile ? { cryptoProfile } : {}) });
  await withProfile(undefined, async () => {
    await assert.rejects(mk().signJwt({ a: 1 }), /Transit has no ML-DSA/);
  });
  assert.equal(decodeProtectedHeader(await mk("transition").signJwt({ a: 1 })).alg, "RS256");
});

test("keygen: profile default alg, encrypted at rest, round-trips; wrong passphrase fails", async () => {
  await withProfile(undefined, async () => {
    const kp = await generateSigningKeyPair();
    assert.equal(kp.alg, "ML-DSA-65");
    assert.equal(kp.publicJwk.priv, undefined);
    const jwe = await encryptPrivateJwk(kp.privateJwk, "correct horse");
    assert.equal(jwe.split(".").length, 5);
    assert.equal(JSON.parse(Buffer.from(jwe.split(".")[0], "base64url")).alg, "PBES2-HS512+A256KW");
    assert.ok(!jwe.includes(kp.privateJwk.priv), "the private seed never appears in clear");
    const back = await decryptPrivateJwk(jwe, "correct horse");
    assert.deepEqual(back, kp.privateJwk);
    await assert.rejects(decryptPrivateJwk(jwe, "wrong"));
  });
  const ec = await generateSigningKeyPair("ES512");
  assert.equal(ec.publicJwk.crv, "P-521");
});
