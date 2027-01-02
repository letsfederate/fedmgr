/**
 * Post-quantum (ML-DSA) trust chains: what "classic", "PQC-only" and "hybrid"
 * mean in an OpenID Federation that uses compact, single-signature JWS.
 *
 * Read these tests as the executable half of docs/design/pqc-trust-anchors.md.
 * Every scenario uses real keys and real signatures (ES256 and ML-DSA via
 * jose + Node 24 WebCrypto) — nothing is mocked.
 *
 * Vocabulary
 *   - classic RP   : a relying party whose JWS allowlist is EC-only
 *                    (CLASSIC_JWS_ALGS) — fedmgr <= 0.0.2 and most of today's
 *                    OpenID Federation stacks.
 *   - PQC RP       : pins an anchor with `algorithms: PQC_JWS_ALGS`, i.e. it
 *                    refuses any classic signature on a chain to that anchor.
 *   - posture      : classic | pqc | mixed — a chain is only as strong as its
 *                    weakest signature.
 *
 * Profile: these scenarios run under FEDMGR_CRYPTO_PROFILE=transition, so an
 * RP that passes no `algorithms` accepts both EC and ML-DSA ("loose RP"). The
 * default `pqc` profile is covered in crypto-profile.test.mjs.
 *
 * The headline findings these tests pin down:
 *   1. A PQC trust anchor is NOT a PQC chain unless the verifier enforces an
 *      algorithm policy on every hop (section C).
 *   2. Two parallel anchors (one classic, one PQC) give OR semantics: an RP
 *      that trusts both is only as strong as the classic one (D3).
 *   3. An entity has ONE Entity Configuration with ONE signature, shared by
 *      every chain it is on — so no single EC satisfies both a classic-only RP
 *      and a PQC-only RP (D1, D2). Parallel trees only stay "pure" with a
 *      separate entity identifier per tree (D4).
 *   4. Composite signatures are the only way to put both algorithms in one
 *      compact JWS; until the stack can verify them they are rejected (E1).
 */
process.env.FEDMGR_CRYPTO_PROFILE ??= "transition"; // loose RP = transition profile

import test from "node:test";
import assert from "node:assert/strict";
import {
  verifyTrustChain,
  verifyTrustMark,
  chainPosture,
  CLASSIC_JWS_ALGS,
  PQC_JWS_ALGS,
  SUPPORTED_JWS_ALGS,
} from "../dist/index.js";
import {
  makeEntity,
  entityConfig,
  subordinateStatement,
  trustMark,
  federation,
  pin,
} from "./harness.mjs";

const b64u = (x) => Buffer.from(typeof x === "string" ? x : JSON.stringify(x)).toString("base64url");

/** leaf → TA, both with the given algs. */
async function twoHop(taAlg, leafAlg) {
  const ta = await makeEntity("https://ta.example", taAlg);
  const leaf = await makeEntity("https://mcp.example", leafAlg);
  const fed = federation();
  fed.setConfig(ta.entityId, await entityConfig(ta, { authorityHints: [] }));
  fed.setConfig(leaf.entityId, await entityConfig(leaf, { authorityHints: [ta.entityId] }));
  fed.setSubordinate(ta.entityId, leaf.entityId, await subordinateStatement(ta, leaf));
  return { ta, leaf, fed };
}

/** leaf → intermediate → TA with per-entity algs. */
async function threeHop(taAlg, intAlg, leafAlg) {
  const ta = await makeEntity("https://ta.example", taAlg);
  const int = await makeEntity("https://int.example", intAlg);
  const leaf = await makeEntity("https://mcp.example", leafAlg);
  const fed = federation();
  fed.setConfig(ta.entityId, await entityConfig(ta, { authorityHints: [] }));
  fed.setConfig(int.entityId, await entityConfig(int, { authorityHints: [ta.entityId] }));
  fed.setConfig(leaf.entityId, await entityConfig(leaf, { authorityHints: [int.entityId] }));
  fed.setSubordinate(ta.entityId, int.entityId, await subordinateStatement(ta, int));
  fed.setSubordinate(int.entityId, leaf.entityId, await subordinateStatement(int, leaf));
  return { ta, int, leaf, fed };
}

// ---------------------------------------------------------------------------
// A. Algorithm coverage and the cost of ML-DSA
// ---------------------------------------------------------------------------

for (const alg of PQC_JWS_ALGS) {
  test(`A1: ${alg} federation (TA and leaf) verifies end to end, posture pqc`, async () => {
    const { ta, leaf, fed } = await twoHop(alg, alg);
    const r = await verifyTrustChain(leaf.entityId, { trustAnchors: [pin(ta)], fetchFn: fed.fetchFn });
    assert.equal(r.state, "VALID", r.message);
    assert.equal(r.posture, "pqc");
    assert.deepEqual(r.signatures.map((s) => s.alg), [alg, alg]);
  });
}

test("A2: size — an ML-DSA-65 trust mark no longer fits a 4 KB metadata slot; ES256 does", async () => {
  // Context: the MCP registry's publisher-provided server.json `_meta` is
  // limited to 4096 bytes. A compact ML-DSA-65 JWS carries a 3309-byte
  // signature (≈4412 base64url chars) before header and claims.
  const ec = await makeEntity("https://tmi.example", "ES256");
  const pq = await makeEntity("https://tmi.example", "ML-DSA-65");
  const claims = { trustMarkType: "https://letsfederate.org/tm/publisher" };
  const ecMark = await trustMark(ec, "https://mcp.example", claims);
  const pqMark = await trustMark(pq, "https://mcp.example", claims);
  assert.ok(Buffer.byteLength(ecMark) < 1024, `ES256 mark is ${ecMark.length} bytes`);
  assert.ok(Buffer.byteLength(pqMark) > 4096, `ML-DSA-65 mark is ${pqMark.length} bytes`);
  // And an ML-DSA-65 public key is 1952 raw bytes vs 64 for P-256.
  assert.equal(Buffer.from(pq.pub.pub, "base64url").length, 1952);
});

// ---------------------------------------------------------------------------
// B. The classic model (what fedmgr 0.0.2 does today)
// ---------------------------------------------------------------------------

test("B1: classic federation is VALID for a classic RP and for an RP accepting both, posture classic", async () => {
  const { ta, leaf, fed } = await twoHop("ES256", "ES256");
  for (const algorithms of [CLASSIC_JWS_ALGS, SUPPORTED_JWS_ALGS]) {
    const r = await verifyTrustChain(leaf.entityId, { trustAnchors: [pin(ta)], fetchFn: fed.fetchFn, algorithms });
    assert.equal(r.state, "VALID", r.message);
    assert.equal(r.posture, "classic");
  }
});

test("B2: an RP that requires PQC refuses a classic federation outright", async () => {
  const { ta, leaf, fed } = await twoHop("ES256", "ES256");
  const r = await verifyTrustChain(leaf.entityId, {
    trustAnchors: [pin(ta)],
    fetchFn: fed.fetchFn,
    algorithms: PQC_JWS_ALGS,
  });
  assert.equal(r.state, "INVALID");
  assert.match(r.message, /alg ES256 is not allowed/);
});

// ---------------------------------------------------------------------------
// C. PQC-only trust anchor
// ---------------------------------------------------------------------------

test("C1: PQC-only federation (ML-DSA-65 TA → ML-DSA-65 intermediate → ML-DSA-44 leaf) is VALID under a PQC anchor policy", async () => {
  const { ta, int, leaf, fed } = await threeHop("ML-DSA-65", "ML-DSA-65", "ML-DSA-44");
  const r = await verifyTrustChain(leaf.entityId, {
    trustAnchors: [pin(ta, undefined, PQC_JWS_ALGS)],
    fetchFn: fed.fetchFn,
  });
  assert.equal(r.state, "VALID", r.message);
  assert.equal(r.posture, "pqc");
  assert.deepEqual(
    r.signatures.map((s) => [s.kind, s.iss, s.alg]),
    [
      ["entity-configuration", leaf.entityId, "ML-DSA-44"],
      ["subordinate-statement", int.entityId, "ML-DSA-65"],
      ["entity-configuration", int.entityId, "ML-DSA-65"],
      ["subordinate-statement", ta.entityId, "ML-DSA-65"],
    ],
  );
});

test("C2: a PQC-only federation is invisible to classic RPs — they fail at the leaf's own EC", async () => {
  const { ta, leaf, fed } = await twoHop("ML-DSA-65", "ML-DSA-65");
  const r = await verifyTrustChain(leaf.entityId, {
    trustAnchors: [pin(ta)], // even with the PQC anchor pinned
    fetchFn: fed.fetchFn,
    algorithms: CLASSIC_JWS_ALGS, // fedmgr 0.0.2 / EC-only verifier
  });
  assert.equal(r.state, "INVALID");
  assert.match(r.message, /alg ML-DSA-65 is not allowed/);
  assert.equal(r.chainDepth, undefined, "fails before the first hop");
});

test("C3: a PQC anchor is NOT a PQC chain — without a policy an ML-DSA anchor vouches for an ES256 subtree", async () => {
  const { ta, leaf, fed } = await threeHop("ML-DSA-65", "ES256", "ES256");
  const loose = await verifyTrustChain(leaf.entityId, { trustAnchors: [pin(ta)], fetchFn: fed.fetchFn });
  assert.equal(loose.state, "VALID", loose.message);
  assert.equal(loose.posture, "mixed", "3 of 4 signatures on this 'PQC' chain are ES256");

  const strict = await verifyTrustChain(leaf.entityId, {
    trustAnchors: [pin(ta, undefined, PQC_JWS_ALGS)],
    fetchFn: fed.fetchFn,
  });
  assert.equal(strict.state, "INVALID");
  assert.match(strict.message, /requires ML-DSA-44\/ML-DSA-65\/ML-DSA-87 but the entity-configuration https:\/\/mcp\.example .* signed ES256/);
});

test("C4: trust marks follow the anchor policy — an ES256 mark can't ride a PQC chain", async () => {
  const TYPE = "https://letsfederate.org/tm/publisher";
  const ta = await makeEntity("https://ta.example", "ML-DSA-65");
  const tmi = await makeEntity("https://tmi.example", "ML-DSA-65");
  await tmi.addKey("ES256"); // TMI publishes a hybrid key set
  const fed = federation();
  fed.setConfig(ta.entityId, await entityConfig(ta, { authorityHints: [], trustMarkIssuers: { [TYPE]: [tmi.entityId] } }));
  fed.setConfig(tmi.entityId, await entityConfig(tmi, { authorityHints: [ta.entityId] }));
  fed.setSubordinate(ta.entityId, tmi.entityId, await subordinateStatement(ta, tmi));

  const pqMark = await trustMark(tmi, "https://mcp.example", { trustMarkType: TYPE });
  const ecMark = await trustMark(tmi, "https://mcp.example", { trustMarkType: TYPE, signWith: "ES256" });
  const strict = { trustAnchors: [pin(ta, undefined, PQC_JWS_ALGS)], fetchFn: fed.fetchFn };
  const loose = { trustAnchors: [pin(ta)], fetchFn: fed.fetchFn };

  const a = await verifyTrustMark(pqMark, strict);
  assert.equal(a.state, "VALID", a.message);
  assert.equal(a.alg, "ML-DSA-65");

  const b = await verifyTrustMark(ecMark, strict);
  assert.equal(b.state, "INVALID");
  assert.match(b.message, /trust-mark .* signed ES256/);

  const c = await verifyTrustMark(ecMark, loose);
  assert.equal(c.state, "VALID", "without a policy the classic mark is accepted");
  assert.equal(c.alg, "ES256");
});

// ---------------------------------------------------------------------------
// D. "Hybrid" as two parallel anchors (classic TA + PQC TA)
// ---------------------------------------------------------------------------

/**
 * One leaf, two trees. The leaf publishes a hybrid key set (ES256 + ML-DSA-65)
 * and lists both anchors in authority_hints; each anchor's subordinate
 * statement vouches for both keys. `leafSignsWith` picks the ONE key that
 * signs the leaf's ONE Entity Configuration.
 */
async function parallelAnchors(leafSignsWith) {
  const taC = await makeEntity("https://ta-classic.example", "ES256");
  const taQ = await makeEntity("https://ta-pqc.example", "ML-DSA-65");
  const leaf = await makeEntity("https://mcp.example", "ES256");
  await leaf.addKey("ML-DSA-65");
  const fed = federation();
  fed.setConfig(taC.entityId, await entityConfig(taC, { authorityHints: [] }));
  fed.setConfig(taQ.entityId, await entityConfig(taQ, { authorityHints: [] }));
  fed.setConfig(
    leaf.entityId,
    await entityConfig(leaf, { authorityHints: [taQ.entityId, taC.entityId], signWith: leafSignsWith }),
  );
  fed.setSubordinate(taC.entityId, leaf.entityId, await subordinateStatement(taC, leaf));
  fed.setSubordinate(taQ.entityId, leaf.entityId, await subordinateStatement(taQ, leaf));
  return { taC, taQ, leaf, fed };
}

test("D1: leaf EC signed ES256 — the classic RP is happy, the PQC RP is not (the leaf is the weak link of BOTH chains)", async () => {
  const { taC, taQ, leaf, fed } = await parallelAnchors("ES256");

  const classic = await verifyTrustChain(leaf.entityId, {
    trustAnchors: [pin(taC)],
    fetchFn: fed.fetchFn,
    algorithms: CLASSIC_JWS_ALGS,
  });
  assert.equal(classic.state, "VALID", classic.message);
  assert.equal(classic.posture, "classic");

  const pqc = await verifyTrustChain(leaf.entityId, {
    trustAnchors: [pin(taQ, undefined, PQC_JWS_ALGS)],
    fetchFn: fed.fetchFn,
  });
  assert.equal(pqc.state, "INVALID");
  assert.match(pqc.message, /entity-configuration https:\/\/mcp\.example .* signed ES256/);

  // Without a policy the PQC anchor accepts it — as a MIXED chain.
  const loose = await verifyTrustChain(leaf.entityId, { trustAnchors: [pin(taQ)], fetchFn: fed.fetchFn });
  assert.equal(loose.state, "VALID", loose.message);
  assert.equal(loose.posture, "mixed");
});

test("D2: leaf EC signed ML-DSA-65 — the PQC RP is happy, the classic RP is locked out even via the classic anchor", async () => {
  const { taC, taQ, leaf, fed } = await parallelAnchors("ML-DSA-65");

  const pqc = await verifyTrustChain(leaf.entityId, {
    trustAnchors: [pin(taQ, undefined, PQC_JWS_ALGS)],
    fetchFn: fed.fetchFn,
  });
  assert.equal(pqc.state, "VALID", pqc.message);
  assert.equal(pqc.posture, "pqc");

  const classic = await verifyTrustChain(leaf.entityId, {
    trustAnchors: [pin(taC)],
    fetchFn: fed.fetchFn,
    algorithms: CLASSIC_JWS_ALGS,
  });
  assert.equal(classic.state, "INVALID", "the classic anchor's ES256 statement is fine; the leaf's ML-DSA EC is not");
  assert.match(classic.message, /alg ML-DSA-65 is not allowed/);

  // A PQC-capable RP that pins only the classic anchor gets a mixed chain.
  const upgraded = await verifyTrustChain(leaf.entityId, { trustAnchors: [pin(taC)], fetchFn: fed.fetchFn });
  assert.equal(upgraded.state, "VALID", upgraded.message);
  assert.equal(upgraded.trustAnchor, taC.entityId);
  assert.equal(upgraded.posture, "mixed");
});

test("D3: an RP that trusts both anchors has OR semantics — a fully classic chain still gets in (downgrade by anchor set)", async () => {
  // An entity enrolled ONLY in the classic tree. Think of it as what a
  // quantum-capable attacker can forge once ES256 falls.
  const taC = await makeEntity("https://ta-classic.example", "ES256");
  const taQ = await makeEntity("https://ta-pqc.example", "ML-DSA-65");
  const rogue = await makeEntity("https://rogue.example", "ES256");
  const fed = federation();
  fed.setConfig(taC.entityId, await entityConfig(taC, { authorityHints: [] }));
  fed.setConfig(taQ.entityId, await entityConfig(taQ, { authorityHints: [] }));
  fed.setConfig(rogue.entityId, await entityConfig(rogue, { authorityHints: [taC.entityId] }));
  fed.setSubordinate(taC.entityId, rogue.entityId, await subordinateStatement(taC, rogue));

  // Even with the PQC anchor under a strict policy, the classic anchor beside it admits the rogue.
  const both = await verifyTrustChain(rogue.entityId, {
    trustAnchors: [pin(taQ, undefined, PQC_JWS_ALGS), pin(taC)],
    fetchFn: fed.fetchFn,
  });
  assert.equal(both.state, "VALID", both.message);
  assert.equal(both.trustAnchor, taC.entityId);
  assert.equal(both.posture, "classic");

  // The fix is the RP's anchor set, not the JWS header: drop (or policy-gate) the classic anchor.
  const pqOnly = await verifyTrustChain(rogue.entityId, {
    trustAnchors: [pin(taQ, undefined, PQC_JWS_ALGS)],
    fetchFn: fed.fetchFn,
  });
  assert.equal(pqOnly.state, "INVALID");
});

test("D4: parallel trees stay pure only with one entity identifier per tree (two ECs, two identities)", async () => {
  const taC = await makeEntity("https://ta-classic.example", "ES256");
  const taQ = await makeEntity("https://ta-pqc.example", "ML-DSA-65");
  const svcC = await makeEntity("https://mcp.example", "ES256");
  const svcQ = await makeEntity("https://pq.mcp.example", "ML-DSA-65");
  const fed = federation();
  fed.setConfig(taC.entityId, await entityConfig(taC, { authorityHints: [] }));
  fed.setConfig(taQ.entityId, await entityConfig(taQ, { authorityHints: [] }));
  fed.setConfig(svcC.entityId, await entityConfig(svcC, { authorityHints: [taC.entityId] }));
  fed.setConfig(svcQ.entityId, await entityConfig(svcQ, { authorityHints: [taQ.entityId] }));
  fed.setSubordinate(taC.entityId, svcC.entityId, await subordinateStatement(taC, svcC));
  fed.setSubordinate(taQ.entityId, svcQ.entityId, await subordinateStatement(taQ, svcQ));

  const legacy = await verifyTrustChain(svcC.entityId, {
    trustAnchors: [pin(taC)],
    fetchFn: fed.fetchFn,
    algorithms: CLASSIC_JWS_ALGS,
  });
  assert.equal(legacy.state, "VALID", legacy.message);
  assert.equal(legacy.posture, "classic");

  const pqc = await verifyTrustChain(svcQ.entityId, {
    trustAnchors: [pin(taQ, undefined, PQC_JWS_ALGS)],
    fetchFn: fed.fetchFn,
  });
  assert.equal(pqc.state, "VALID", pqc.message);
  assert.equal(pqc.posture, "pqc");
  // Nothing in OpenID Federation links the two identities: that binding (and
  // keeping two sets of metadata in sync) is on the operator.
});

test("D5: a hybrid key set verifies either signature regardless of key order", async () => {
  // Regression: the verifier used to try each key with the whole allowlist,
  // so an ML-DSA key listed first aborted verification of an ES256 signature.
  for (const [first, signer] of [["ML-DSA-65", "ES256"], ["ES256", "ML-DSA-65"]]) {
    const ta = await makeEntity("https://ta.example", first);
    await ta.addKey(first === "ES256" ? "ML-DSA-65" : "ES256");
    const leaf = await makeEntity("https://mcp.example", "ES256");
    const fed = federation();
    fed.setConfig(ta.entityId, await entityConfig(ta, { authorityHints: [], signWith: signer }));
    fed.setConfig(leaf.entityId, await entityConfig(leaf, { authorityHints: [ta.entityId] }));
    fed.setSubordinate(ta.entityId, leaf.entityId, await subordinateStatement(ta, leaf, { signWith: signer }));
    const r = await verifyTrustChain(leaf.entityId, { trustAnchors: [pin(ta)], fetchFn: fed.fetchFn });
    assert.equal(r.state, "VALID", `${first}-first jwks, ${signer} signature: ${r.message}`);
    assert.equal(r.signatures.at(-1).alg, signer);
  }
});

// ---------------------------------------------------------------------------
// E. Composite signatures and algorithm confusion
// ---------------------------------------------------------------------------

test("E1: a composite ML-DSA-65-ES256 JWS is rejected — the stack can't verify composites yet", async () => {
  // draft-ietf-jose-pq-composite-sigs: ONE alg value, ONE signature value
  // carrying both component signatures, so it fits OpenID Federation's compact
  // single-signature JWS. It still needs verifier support we don't have.
  const ta = await makeEntity("https://ta.example", "ML-DSA-65");
  const now = Math.floor(Date.now() / 1000);
  const header = { alg: "ML-DSA-65-ES256", typ: "entity-statement+jwt", kid: ta.pub.kid };
  const payload = { iss: ta.entityId, sub: ta.entityId, iat: now, exp: now + 3600, jwks: ta.jwks };
  const fakeSig = Buffer.alloc(3309 + 64, 7);
  const jws = `${b64u(header)}.${b64u(payload)}.${fakeSig.toString("base64url")}`;
  const fed = federation().setConfig(ta.entityId, jws);
  const r = await verifyTrustChain(ta.entityId, { trustAnchors: [pin(ta)], fetchFn: fed.fetchFn });
  assert.equal(r.state, "INVALID");
  assert.match(r.message, /alg ML-DSA-65-ES256 is not allowed/);
});

test("E2: relabelling the header alg can't move a signature between ES256 and ML-DSA", async () => {
  for (const [realAlg, claimedAlg] of [["ML-DSA-65", "ES256"], ["ES256", "ML-DSA-65"]]) {
    const ta = await makeEntity("https://ta.example", realAlg);
    await ta.addKey(claimedAlg); // the claimed alg even has a key in the jwks
    const leaf = await makeEntity("https://mcp.example", "ES256");
    const sub = await subordinateStatement(ta, leaf);
    const [, p, sig] = sub.split(".");
    const forged = `${b64u({ alg: claimedAlg, typ: "entity-statement+jwt" })}.${p}.${sig}`;
    const fed = federation();
    fed.setConfig(ta.entityId, await entityConfig(ta, { authorityHints: [] }));
    fed.setConfig(leaf.entityId, await entityConfig(leaf, { authorityHints: [ta.entityId] }));
    fed.setSubordinate(ta.entityId, leaf.entityId, forged);
    const r = await verifyTrustChain(leaf.entityId, { trustAnchors: [pin(ta)], fetchFn: fed.fetchFn });
    assert.equal(r.state, "INVALID", `${realAlg} signature relabelled ${claimedAlg} must fail`);
  }
});

test("E3: alg none is never accepted", async () => {
  const ta = await makeEntity("https://ta.example", "ML-DSA-65");
  const now = Math.floor(Date.now() / 1000);
  const jws = `${b64u({ alg: "none", typ: "entity-statement+jwt" })}.${b64u({ iss: ta.entityId, sub: ta.entityId, iat: now, exp: now + 3600, jwks: ta.jwks })}.`;
  const fed = federation().setConfig(ta.entityId, jws);
  const r = await verifyTrustChain(ta.entityId, { trustAnchors: [pin(ta)], fetchFn: fed.fetchFn });
  assert.equal(r.state, "INVALID");
  assert.match(r.message, /alg none is not allowed/);
});

test("chainPosture classifies by the weakest hop", () => {
  const s = (alg) => ({ kind: "subordinate-statement", iss: "a", sub: "b", alg });
  assert.equal(chainPosture([s("ES256"), s("ES512")]), "classic");
  assert.equal(chainPosture([s("ML-DSA-44"), s("ML-DSA-87")]), "pqc");
  assert.equal(chainPosture([s("ML-DSA-65"), s("ES256")]), "mixed");
});
