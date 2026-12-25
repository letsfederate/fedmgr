/**
 * ML-DSA (post-quantum) support in @letsfederate/kms — software keys.
 *
 * Covers the alg policy (jwsAlgForJwk / SUPPORTED_JWS_ALGS) and SoftKmsProvider
 * signing with ML-DSA-44/65/87 JWKs (kty "AKP", RFC 9964). Needs Node >= 24.7
 * (WebCrypto ML-DSA via OpenSSL 3.5). HSM-backed ML-DSA is in
 * pkcs11-mldsa.test.mjs (SoftHSM-gated).
 */
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { generateKeyPair, exportJWK, importJWK, jwtVerify, decodeProtectedHeader } from "jose";
import {
  SoftKmsProvider,
  jwsAlgForJwk,
  isPqcJwsAlg,
  SUPPORTED_JWS_ALGS,
  CLASSIC_JWS_ALGS,
  PQC_JWS_ALGS,
} from "../dist/index.js";

// Own temp dir: node --test runs files in parallel, and softkms.test.mjs
// removes the shared test/.tmp/ when it finishes.
const TMP = (await fs.mkdtemp(path.join(os.tmpdir(), "kms-pqc-"))) + "/";

test("SUPPORTED_JWS_ALGS is classic EC ∪ pure ML-DSA, and nothing looser", () => {
  assert.deepEqual([...CLASSIC_JWS_ALGS], ["ES256", "ES384", "ES512"]);
  assert.deepEqual([...PQC_JWS_ALGS], ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]);
  assert.deepEqual([...SUPPORTED_JWS_ALGS], [...CLASSIC_JWS_ALGS, ...PQC_JWS_ALGS]);
  for (const bad of ["RS256", "HS256", "EdDSA", "none", "ML-DSA-65-ES256"]) {
    assert.ok(!SUPPORTED_JWS_ALGS.includes(bad), `${bad} must stay out`);
  }
  assert.equal(isPqcJwsAlg("ML-DSA-65"), true);
  assert.equal(isPqcJwsAlg("ES256"), false);
});

test("jwsAlgForJwk: AKP keys use their own alg; incoherent kty/alg/crv combinations fail closed", () => {
  assert.equal(jwsAlgForJwk({ kty: "AKP", alg: "ML-DSA-65", pub: "x" }), "ML-DSA-65");
  assert.equal(jwsAlgForJwk({ kty: "EC", crv: "P-256", x: "x", y: "y" }), "ES256");
  assert.throws(() => jwsAlgForJwk({ kty: "AKP", pub: "x" }), /requires one/);
  assert.throws(() => jwsAlgForJwk({ kty: "EC", crv: "P-256", alg: "ML-DSA-65" }), /requires kty=AKP/);
  assert.throws(() => jwsAlgForJwk({ kty: "AKP", alg: "ES256", pub: "x" }), /requires kty=EC/);
  assert.throws(() => jwsAlgForJwk({ kty: "EC", crv: "P-384", alg: "ES256" }), /does not match curve/);
  assert.throws(() => jwsAlgForJwk({ kty: "AKP", alg: "ML-DSA-65-ES256", pub: "x" }), /unsupported JWS alg/);
});

for (const alg of PQC_JWS_ALGS) {
  test(`SoftKmsProvider signs with an ${alg} key; jwks() never leaks the private seed`, async () => {
    const { publicKey, privateKey } = await generateKeyPair(alg, { extractable: true });
    const pub = { ...(await exportJWK(publicKey)), use: "sig", kid: `soft-${alg}` };
    const priv = { ...(await exportJWK(privateKey)), use: "sig", kid: `soft-${alg}` };
    assert.equal(priv.kty, "AKP");
    assert.ok(priv.priv, "jose exports the ML-DSA seed as `priv`");
    const pubPath = `${TMP}${alg}.pub.jwk`;
    const privPath = `${TMP}${alg}.priv.jwk`;
    await fs.writeFile(pubPath, JSON.stringify(pub));
    await fs.writeFile(privPath, JSON.stringify(priv));
    const kms = new SoftKmsProvider({ privateJwkPath: privPath, publicJwkPath: pubPath, issuer: "https://ta.local", jwksUrl: "https://ta.local/jwks" });

    const jws = await kms.signJwt({ iss: "https://ta.local", sub: "https://ta.local" }, { typ: "entity-statement+jwt" });
    assert.equal(decodeProtectedHeader(jws).alg, alg);

    const { keys } = await kms.jwks();
    assert.equal(keys.length, 1);
    assert.equal(keys[0].kty, "AKP");
    assert.equal(keys[0].priv, undefined);
    assert.equal(keys[0].d, undefined);

    const { payload } = await jwtVerify(jws, await importJWK(keys[0], alg), { algorithms: [alg] });
    assert.equal(payload.iss, "https://ta.local");
  });
}

test("SoftKmsProvider: a public file that wrongly carries `priv` is still served without it", async () => {
  const { privateKey } = await generateKeyPair("ML-DSA-44", { extractable: true });
  const priv = { ...(await exportJWK(privateKey)), kid: "leaky" };
  const p = `${TMP}leaky.jwk`;
  await fs.writeFile(p, JSON.stringify(priv));
  const kms = new SoftKmsProvider({ privateJwkPath: p, publicJwkPath: p, issuer: "x", jwksUrl: "x" });
  const { keys } = await kms.jwks();
  assert.equal(keys[0].priv, undefined);
  assert.ok(keys[0].pub);
});

test("SoftKmsProvider refuses a mismatched pair (ES256 private, ML-DSA-65 public)", async () => {
  const ec = await generateKeyPair("ES256", { extractable: true });
  const pq = await generateKeyPair("ML-DSA-65", { extractable: true });
  const privPath = `${TMP}mismatch.priv.jwk`;
  const pubPath = `${TMP}mismatch.pub.jwk`;
  await fs.writeFile(privPath, JSON.stringify(await exportJWK(ec.privateKey)));
  await fs.writeFile(pubPath, JSON.stringify(await exportJWK(pq.publicKey)));
  const kms = new SoftKmsProvider({ privateJwkPath: privPath, publicJwkPath: pubPath, issuer: "x", jwksUrl: "x" });
  await assert.rejects(kms.signJwt({ a: 1 }), /key pair mismatch/);
});
