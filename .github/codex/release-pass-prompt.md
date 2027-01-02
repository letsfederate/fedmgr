Independent verification pass: fedmgr, branch feat/mldsa-pqc-anchors

You are an independent reviewer. A different AI agent (Claude) wrote this
branch and claims it is ready to release. Your job is to find out whether that
is true. Try to refute each claim before you accept it. Do not edit files,
commit, push or open PRs.

Evidence rules: commit messages, docs, code comments, test names and the
claims below are NOT evidence. Only code you read (file:line) and commands you
run (with their output) count.

## Setup
- Repo: letsfederate/fedmgr. Branch: feat/mldsa-pqc-anchors. Base: origin/main
  (2e75791, last published release @letsfederate/fedmgr@0.0.2).
- Run: git fetch origin && git diff --stat origin/main...HEAD && git log --oneline origin/main..HEAD
- Needs Node 24.7 or newer (WebCrypto ML-DSA). Check with node --version.
- If you can run commands: npm ci && npm run build -ws --if-present && npm test
  Report the totals per workspace. Then run the PQC tests alone:
  node --test packages/oidf-verify/test/pqc-anchors.test.mjs packages/kms/test/pqc.test.mjs packages/kms/test/crypto-profile.test.mjs
- Rules to check against: "Code Review Rules" in AGENTS.md.

## Claims to confirm or refute (one verdict each)
C1. FEDMGR_CRYPTO_PROFILE defaults to "pqc". Under pqc, acceptedJwsAlgs() is
    exactly ML-DSA-44, ML-DSA-65, ML-DSA-87, and defaultSigningAlg() is ML-DSA-65.
    "transition" accepts classic and PQC; "legacy" accepts EC only and signs ES512.
    An unknown or misspelled value throws (no silent fallback).
    Look at: packages/kms/src/crypto-profile.ts, packages/oidf-verify/src/verify.ts
C2. Under pqc, no FEDMGR TRUST verifier (statements, trust marks, MCP invocation
    tokens) accepts a classic signature (ES256/384/512, RS256, PS*, EdDSA, HS*, none).
    Search every jwtVerify / compactVerify / flattenedVerify / importJWK call site
    (rg -n "Verify\(|importJWK" packages services) and check each passes an
    algorithms allowlist derived from the profile. The two deliberate exceptions
    are in AGENTS.md (OpenBao RS256 outside pqc; the waypoint OAuth edge's own
    WAYPOINT_OIDC_ALGS allowlist, which must still refuse none and HMAC). Judge
    the exceptions against their stated rules, and flag any OTHER exception.
C3. Verifiers only try keys whose JWK alg equals the JWS header alg, with a
    matching kid first, and never fall back to the first key. The one allowed
    inference is an EC key without alg, from its curve (AGENTS.md). Try to build
    a JWKS (classic key first, ML-DSA second, a key with the right kty but wrong
    alg, an AKP key without alg) that makes verification pick the wrong key.
C4. A pinned anchor's algorithms policy (PinnedAnchor.algorithms) is enforced on
    EVERY statement in the chain (leaf EC, subordinate statements, anchor EC)
    and on trust marks validated against that anchor. A PQC-only anchor never
    accepts a chain with any classic signature in it.
C5. With two parallel anchors (one classic, one PQC), the result is "either
    anchor", never "both required", and the chain walk backtracks across
    authority_hints instead of stopping at the first hint. The search is
    bounded (MAX_HOPS_EXPLORED = 64 in verify.ts). Check whether a crafted
    federation (cycles, wide fan-out of authority_hints) can exceed the bound
    or cause exponential work.
C6. ChainResult.posture is correct: "classic", "pqc" or "mixed", matching the
    actual signature algorithms recorded in ChainResult.signatures.
C7. Served JWKS never contain private material: no "priv" (ML-DSA) and no "d" (EC)
    from SoftKmsProvider, EphemeralKeyProvider or any entity-configuration builder.
    An AKP JWK without "alg" is rejected.
C8. PKCS#11 provider (packages/kms/src/providers/pkcs11.ts): constants match
    PKCS#11 3.2 (CKK_ML_DSA 0x4a, CKM_ML_DSA 0x1d, CKM_ML_DSA_KEY_PAIR_GEN 0x1c,
    CKA_PARAMETER_SET 0x61d with 1/2/3 = 44/65/87). ML-DSA signs the raw message
    (no pre-hash), and public key and signature sizes are checked against FIPS 204
    (pk 1312/1952/2592, sig 2420/3309/4627). A configured algorithm that doesn't
    match the token's key fails closed. EC P-256 still signs ES256 correctly
    (raw r||s, not DER).
C9. OpenBao provider refuses to sign under pqc (Transit has no ML-DSA) instead
    of quietly signing with EC.
C10. Key generation (packages/kms/src/keygen.ts, fedmgr "keys init softkms"):
    private JWKs are encrypted with PBES2-HS512+A256KW / A256GCM, p2c 600000,
    and decryption caps the PBES2 count (maxPBES2Count) so a hostile file can't
    force huge work. File permissions on written keys are restrictive.
C11. Tests are honest: no test was skipped, weakened or deleted to get green.
    Compare test files against origin/main. Every test file that sets
    FEDMGR_CRYPTO_PROFILE ??= "transition" really uses classic fixtures. The HSM
    tests (packages/kms/test/pkcs11-mldsa.test.mjs) are gated only on
    SOFTHSM2_MLDSA_MODULE / PKCS11_MLDSA_PIN and the CI job fails if they skip.
C12. Backward compatibility: a deployment that sets FEDMGR_CRYPTO_PROFILE=transition
    keeps working with existing EC keys and existing federations. The lab
    (deploy/lab/docker-compose.yml) pins transition. Note what breaks for an
    existing user who upgrades WITHOUT setting the variable.
C13. Docs match code: docs/design/pqc-trust-anchors.md, docs/design/crypto-profile.md
    and docs/testing.md. Flag any number, default or behaviour they state that
    the code or test output contradicts.
C14. CI (.github/workflows/ci.yml): third-party actions are pinned to a full SHA,
    secrets are never exposed to fork PRs, and the Codex job can't write to the repo.

## Beyond the list
Spend real effort looking for what the author missed. Ideas: algorithm
confusion between AKP and EC keys, header alg vs JWK alg vs anchor policy
disagreeing, trust marks signed by a different issuer key than the chain,
expired or not-yet-valid statements, metadata policy interaction, resource
exhaustion from large ML-DSA keys or signatures, and anything in the diff that
changes behaviour for classic-only users.

## Your own view on the design
In a short paragraph, say whether you agree with the design choice: a PQC
anchor is PQC-only with an enforced policy, hybrid means two parallel anchors
("either one"), and JOSE composite signatures are not supported yet. Say what
you would do differently and why. Disagreement is useful.

## Reply format
VERDICT: SHIP, SHIP WITH FIXES, or DO NOT SHIP
Test run: what you ran, totals per workspace, or why you couldn't run it
Claims: a table with columns Claim | CONFIRMED / REFUTED / UNCLEAR | Evidence (file:line or command output)
Findings: one bullet per issue, P0 (wrong trust decision or key leak), P1 (real bug or broken rule), P2 (worth fixing), each with file:line, what is wrong, how to reproduce, and a suggested fix
Design view: one paragraph
Not checked: what you skipped and why
