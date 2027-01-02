/**
 * Regression tests for the Codex review of feat/mldsa-pqc-anchors (Dec 28):
 * public-JWK projection, header-aware key selection, PBES2 iteration count.
 */
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { CompactEncrypt, SignJWT, generateKeyPair, exportJWK, decodeProtectedHeader } from "jose";
import {
  toPublicJwk,
  toPublicJwks,
  selectVerificationKeys,
  PublicJwkError,
  generateSigningKeyPair,
  encryptPrivateJwk,
  decryptPrivateJwk,
  PBES2_ITERATIONS,
  SoftKmsProvider,
  EphemeralKeyProvider,
} from "../dist/index.js";

const PRIVATE_MEMBERS = ["d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv", "seed"];
const assertNoPrivate = (jwk) => {
  for (const m of PRIVATE_MEMBERS) assert.equal(m in jwk, false, `private member "${m}" leaked`);
};

test("toPublicJwk drops ML-DSA priv and keeps alg/pub/kid", async () => {
  const { privateJwk } = await generateSigningKeyPair("ML-DSA-65");
  assert.ok(privateJwk.priv, "fixture has priv");
  const pub = toPublicJwk({ ...privateJwk, seed: "x", extra: "y" });
  assertNoPrivate(pub);
  assert.equal(pub.kty, "AKP");
  assert.equal(pub.alg, "ML-DSA-65");
  assert.ok(pub.pub);
  assert.equal(pub.kid, privateJwk.kid);
  assert.equal("extra" in pub, false, "unknown members are dropped (allowlist)");
});

test("toPublicJwk drops EC d and RSA private members; refuses oct", async () => {
  const ec = await exportJWK((await generateKeyPair("ES256", { extractable: true })).privateKey);
  assertNoPrivate(toPublicJwk(ec));
  const rsa = await exportJWK((await generateKeyPair("RS256", { extractable: true })).privateKey);
  const rsaPub = toPublicJwk(rsa);
  assertNoPrivate(rsaPub);
  assert.ok(rsaPub.n && rsaPub.e);
  assert.throws(() => toPublicJwk({ kty: "oct", k: "c2VjcmV0" }), PublicJwkError);
  assert.equal(toPublicJwks({ keys: [ec] }).keys.length, 1);
});

test("SoftKmsProvider never serves priv, even from a mis-provisioned public file", async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "kms-pubjwk-"));
  const { privateJwk } = await generateSigningKeyPair("ML-DSA-44");
  const privFile = path.join(dir, "k.priv.jwk");
  const pubFile = path.join(dir, "k.pub.jwk");
  await fs.writeFile(privFile, JSON.stringify(privateJwk));
  await fs.writeFile(pubFile, JSON.stringify(privateJwk)); // the mistake: private material in the public file
  const kms = new SoftKmsProvider({ privateJwkPath: privFile, publicJwkPath: pubFile, cryptoProfile: "pqc" });
  const { keys } = await kms.jwks();
  assertNoPrivate(keys[0]);
  await fs.rm(dir, { recursive: true, force: true });
});

test("EphemeralKeyProvider serves a public-only JWKS", async () => {
  const kms = new EphemeralKeyProvider({ alg: "ML-DSA-87", cryptoProfile: "pqc" });
  const { keys } = await kms.jwks();
  assertNoPrivate(keys[0]);
  assert.equal(keys[0].alg, "ML-DSA-87");
});

test("selectVerificationKeys picks by header alg, matching kid first, never the first key", async () => {
  const ec = { ...toPublicJwk((await generateSigningKeyPair("ES256")).publicJwk), kid: "ec-1" };
  const a = await generateSigningKeyPair("ML-DSA-65");
  const b = await generateSigningKeyPair("ML-DSA-65");
  const { importJWK } = await import("jose");
  const jws = await new SignJWT({ x: 1 })
    .setProtectedHeader({ alg: "ML-DSA-65", kid: b.publicJwk.kid })
    .sign(await importJWK(b.privateJwk, "ML-DSA-65"));
  const sel = selectVerificationKeys([ec, a.publicJwk, b.publicJwk], jws);
  assert.equal(sel.alg, "ML-DSA-65");
  assert.deepEqual(sel.keys.map((k) => k.kid), [b.publicJwk.kid, a.publicJwk.kid], "kid match first, EC excluded");
  // An AKP key with no alg is never a candidate (no parameter-set guessing).
  const { alg: _drop, ...noAlg } = b.publicJwk;
  assert.equal(selectVerificationKeys([noAlg], jws).keys.length, 0);
});

test(`encryptPrivateJwk writes p2c=${PBES2_ITERATIONS} in the serialized header`, async () => {
  for (const alg of ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "ES256"]) {
    const { privateJwk } = await generateSigningKeyPair(alg);
    const jwe = await encryptPrivateJwk(privateJwk, "correct horse");
    const header = decodeProtectedHeader(jwe);
    assert.equal(header.p2c, 600_000, `${alg}: p2c`);
    assert.equal(header.alg, "PBES2-HS512+A256KW");
    assert.deepEqual(await decryptPrivateJwk(jwe, "correct horse"), privateJwk);
  }
});

test("decryptPrivateJwk still opens keys written with the old 2,048 count", async () => {
  const { privateJwk } = await generateSigningKeyPair("ML-DSA-44");
  const old = await new CompactEncrypt(new TextEncoder().encode(JSON.stringify(privateJwk)))
    .setProtectedHeader({ alg: "PBES2-HS512+A256KW", enc: "A256GCM", cty: "jwk+json" })
    .encrypt(new TextEncoder().encode("pw"));
  assert.equal(decodeProtectedHeader(old).p2c, 2048);
  assert.deepEqual(await decryptPrivateJwk(old, "pw"), privateJwk);
});
