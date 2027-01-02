/**
 * Pkcs11Provider with ML-DSA keys on a PKCS#11 3.2 token (SoftHSMv2 built with
 * --enable-mldsa against OpenSSL >= 3.5).
 *
 * SKIPPED unless SOFTHSM2_MLDSA_MODULE points at such a libsofthsm2.so (stock
 * distro SoftHSM has no ML-DSA). Build recipe: docs/design/pqc-trust-anchors.md.
 * The test makes its own key pairs on the token and destroys them afterwards.
 *
 *   SOFTHSM2_CONF=~/softhsm/softhsm2.conf \
 *   SOFTHSM2_MLDSA_MODULE=/opt/softhsm-pqc/lib/softhsm/libsofthsm2.so \
 *   PKCS11_MLDSA_PIN=<user pin> node --test test/pkcs11-mldsa.test.mjs   (both variables required)
 */
import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { importJWK, jwtVerify, compactVerify, decodeProtectedHeader } from "jose";
import { Pkcs11Provider } from "../dist/index.js";

const MODULE = process.env.SOFTHSM2_MLDSA_MODULE;
const PIN = process.env.PKCS11_MLDSA_PIN;
const skip = !MODULE
  ? "SOFTHSM2_MLDSA_MODULE not set — skipping ML-DSA HSM integration test"
  : !PIN
    ? "PKCS11_MLDSA_PIN not set — skipping ML-DSA HSM integration test"
    : false;

// PKCS#11 3.2 values (pkcs11js has no named constants for ML-DSA)
const CKA_CLASS = 0x0, CKA_TOKEN = 0x1, CKA_PRIVATE = 0x2, CKA_LABEL = 0x3, CKA_VALUE = 0x11,
  CKA_KEY_TYPE = 0x100, CKA_SENSITIVE = 0x103, CKA_SIGN = 0x108, CKA_VERIFY = 0x10a,
  CKA_EXTRACTABLE = 0x162, CKA_EC_PARAMS = 0x180, CKA_PARAMETER_SET = 0x61d;
const CKO_PUBLIC_KEY = 2, CKO_PRIVATE_KEY = 3, CKK_EC = 0x3, CKK_ML_DSA = 0x4a;
const CKM_EC_KEY_PAIR_GEN = 0x1040, CKM_ML_DSA_KEY_PAIR_GEN = 0x1c;
const SETS = { "ML-DSA-44": 1, "ML-DSA-65": 2, "ML-DSA-87": 3 };
const P256_OID = Buffer.from("06082a8648ce3d030107", "hex");
const RUN = Math.random().toString(36).slice(2, 8);

let p11, session, slotIndex = 0;
const created = [];

function keygen(label, alg) {
  const isEc = alg === "ES256";
  const pub = [
    { type: CKA_CLASS, value: CKO_PUBLIC_KEY },
    { type: CKA_KEY_TYPE, value: isEc ? CKK_EC : CKK_ML_DSA },
    { type: CKA_TOKEN, value: true }, { type: CKA_VERIFY, value: true },
    { type: CKA_LABEL, value: label },
    isEc ? { type: CKA_EC_PARAMS, value: P256_OID } : { type: CKA_PARAMETER_SET, value: SETS[alg] },
  ];
  const priv = [
    { type: CKA_CLASS, value: CKO_PRIVATE_KEY },
    { type: CKA_KEY_TYPE, value: isEc ? CKK_EC : CKK_ML_DSA },
    { type: CKA_TOKEN, value: true }, { type: CKA_PRIVATE, value: true },
    { type: CKA_SENSITIVE, value: true }, { type: CKA_EXTRACTABLE, value: false },
    { type: CKA_SIGN, value: true }, { type: CKA_LABEL, value: label },
  ];
  const keys = p11.C_GenerateKeyPair(session, { mechanism: isEc ? CKM_EC_KEY_PAIR_GEN : CKM_ML_DSA_KEY_PAIR_GEN }, pub, priv);
  created.push(keys.publicKey, keys.privateKey);
  return keys;
}

const provider = (label, extra = {}) =>
  new Pkcs11Provider({ libraryPath: MODULE, slot: slotIndex, pin: PIN, keyLabel: label, kid: label, ...extra });

test.before(() => {
  if (skip) return;
  const require = createRequire(import.meta.url);
  const pkcs11js = require("pkcs11js");
  p11 = new pkcs11js.PKCS11();
  p11.load(MODULE);
  try { p11.C_Initialize(); } catch (e) { if (e.code !== 401) throw e; }
  const slot = p11.C_GetSlotList(true)[slotIndex];
  session = p11.C_OpenSession(slot, pkcs11js.CKF_SERIAL_SESSION | pkcs11js.CKF_RW_SESSION);
  try { p11.C_Login(session, pkcs11js.CKU_USER, PIN); } catch (e) { if (e.code !== 256) throw e; }
});

test.after(() => {
  if (skip) return;
  for (const h of created) { try { p11.C_DestroyObject(session, h); } catch { /* already gone */ } }
});

for (const alg of Object.keys(SETS)) {
  test(`HSM ${alg}: provider reads the alg from the token, signs, and jose verifies`, { skip }, async () => {
    const label = `kms-${alg.toLowerCase()}-${RUN}`;
    const keys = keygen(label, alg);
    const kms = provider(label);
    assert.equal(await kms.alg(), alg);

    const { keys: [jwk] } = await kms.jwks();
    assert.equal(jwk.kty, "AKP");
    assert.equal(jwk.alg, alg);
    assert.equal(jwk.kid, label);

    // A caller-supplied header can't relabel the signature.
    const jws = await kms.signJwt({ iss: "https://ta.hsm", sub: "https://ta.hsm" }, { typ: "entity-statement+jwt", alg: "ES256" });
    assert.equal(decodeProtectedHeader(jws).alg, alg);
    const key = await importJWK(jwk, alg);
    const { payload } = await jwtVerify(jws, key, { algorithms: [alg], typ: "entity-statement+jwt" });
    assert.equal(payload.iss, "https://ta.hsm");

    const bad = jws.slice(0, -4) + (jws.endsWith("AAAA") ? "BBBB" : "AAAA");
    await assert.rejects(compactVerify(bad, key, { algorithms: [alg] }));

    // Key policy: the private key never leaves the token.
    assert.throws(() => p11.C_GetAttributeValue(session, keys.privateKey, [{ type: CKA_VALUE }]));
  });
}

test("HSM ES256: an EC P-256 key on the same token is still auto-detected as ES256", { skip }, async () => {
  const label = `kms-es256-${RUN}`;
  keygen(label, "ES256");
  // EC is classic: refused under the default pqc profile, allowed under transition.
  await assert.rejects(provider(label, { cryptoProfile: "pqc" }).signJwt({ iss: "x" }), /not allowed under crypto profile "pqc"/);
  const kms = provider(label, { cryptoProfile: "transition" });
  assert.equal(await kms.alg(), "ES256");
  const { keys: [jwk] } = await kms.jwks();
  const jws = await kms.signJwt({ iss: "x" });
  await jwtVerify(jws, await importJWK(jwk, "ES256"), { algorithms: ["ES256"] });
});

test("HSM: a configured algorithm that doesn't match the token key fails closed", { skip }, async () => {
  const label = `kms-assert-${RUN}`;
  keygen(label, "ML-DSA-65");
  await assert.rejects(provider(label, { algorithm: "ES256", cryptoProfile: "transition" }).signJwt({ a: 1 }), /does not match token key/);
  await assert.rejects(provider(label, { algorithm: "ML-DSA-87" }).jwks(), /does not match token key/);
  assert.equal(await provider(label, { algorithm: "ML-DSA-65" }).alg(), "ML-DSA-65");
});

test("HSM end to end: an HSM-held ML-DSA-65 anchor and ML-DSA-44 leaf pass oidf-verify under a PQC-only anchor policy", { skip }, async () => {
  const { verifyTrustChain, PQC_JWS_ALGS } = await import("../../oidf-verify/dist/index.js");
  const taLabel = `kms-ta-${RUN}`, leafLabel = `kms-leaf-${RUN}`;
  keygen(taLabel, "ML-DSA-65");
  keygen(leafLabel, "ML-DSA-44");
  const ta = provider(taLabel), leaf = provider(leafLabel);
  const TA = "https://ta.hsm.example", LEAF = "https://mcp.hsm.example";
  const now = Math.floor(Date.now() / 1000);
  const taJwks = await ta.jwks(), leafJwks = await leaf.jwks();
  const typ = { typ: "entity-statement+jwt" };
  const docs = {
    [`${TA}/.well-known/openid-federation`]: await ta.signJwt({ iss: TA, sub: TA, iat: now, exp: now + 600, jwks: taJwks }, typ),
    [`${LEAF}/.well-known/openid-federation`]: await leaf.signJwt({ iss: LEAF, sub: LEAF, iat: now, exp: now + 600, jwks: leafJwks, authority_hints: [TA] }, typ),
    [`${TA}/federation_fetch?sub=${encodeURIComponent(LEAF)}`]: await ta.signJwt({ iss: TA, sub: LEAF, iat: now, exp: now + 600, jwks: leafJwks }, typ),
  };
  const fetchFn = async (u) => {
    const body = docs[String(u)];
    return { ok: !!body, status: body ? 200 : 404, text: async () => body ?? "" };
  };
  const r = await verifyTrustChain(LEAF, {
    trustAnchors: [{ entityId: TA, jwks: taJwks, algorithms: [...PQC_JWS_ALGS] }],
    fetchFn,
  });
  assert.equal(r.state, "VALID", r.message);
  assert.equal(r.posture, "pqc");
  assert.deepEqual(r.signatures.map((s) => s.alg), ["ML-DSA-44", "ML-DSA-65"]);
});
