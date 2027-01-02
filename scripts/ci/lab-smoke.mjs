#!/usr/bin/env node
// Lab smoke check, run against a live lab (deploy/lab/up.sh):
//   node scripts/ci/lab-smoke.mjs <expect>   where <expect> is "pqc" or "classic"
// For the TA (:8090) and TMI (:8080): fetch the entity configuration, check the
// JWS alg is the expected family, verify the self-signature with the entity's
// own published key (picked by header alg and kid), and check that the served
// JWKS holds no private members. Exits non-zero on any failure.
import { compactVerify, decodeProtectedHeader, decodeJwt, importJWK } from "jose";
import { selectVerificationKeys, PQC_JWS_ALGS, CLASSIC_JWS_ALGS } from "@letsfederate/kms";

const expect = process.argv[2];
if (expect !== "pqc" && expect !== "classic") {
  console.error("usage: lab-smoke.mjs pqc|classic");
  process.exit(2);
}
const family = expect === "pqc" ? PQC_JWS_ALGS : CLASSIC_JWS_ALGS;
const PRIVATE = ["d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv", "seed"];
let failed = 0;
const ok = (m) => console.log(`PASS ${m}`);
const bad = (m) => { console.log(`FAIL ${m}`); failed++; };

for (const [name, base] of [["TA", "http://localhost:8090"], ["TMI", "http://localhost:8080"]]) {
  try {
    const res = await fetch(`${base}/.well-known/openid-federation`);
    if (!res.ok) { bad(`${name}: entity configuration HTTP ${res.status}`); continue; }
    const jws = (await res.text()).trim();
    const { alg, kid } = decodeProtectedHeader(jws);
    if (family.includes(alg)) ok(`${name}: entity configuration signed ${alg}`);
    else bad(`${name}: entity configuration signed ${alg}, expected one of ${family.join(", ")}`);
    const payload = decodeJwt(jws);
    const keys = payload.jwks?.keys ?? [];
    const { keys: candidates } = selectVerificationKeys(keys, jws);
    let verified = false;
    for (const k of candidates) {
      try { await compactVerify(jws, await importJWK(k, alg), { algorithms: [alg] }); verified = true; break; } catch { /* next */ }
    }
    if (verified) ok(`${name}: self-signature verifies with its published key (kid ${kid})`);
    else bad(`${name}: self-signature did not verify with any published ${alg} key`);
    for (const k of keys) {
      const leaked = PRIVATE.filter((m) => m in k);
      if (leaked.length) bad(`${name}: published key ${k.kid} carries private members ${leaked.join(", ")}`);
    }
    if (keys.every((k) => !PRIVATE.some((m) => m in k))) ok(`${name}: published keys carry public members only`);
  } catch (err) {
    bad(`${name}: ${err instanceof Error ? err.message : String(err)}`);
  }
}
console.log(failed ? `lab smoke: ${failed} failure(s)` : "lab smoke: all checks passed");
process.exit(failed ? 1 : 0);
