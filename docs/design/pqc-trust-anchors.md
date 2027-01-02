# PQC trust anchors: classic, PQC-only, or hybrid?

Status: proposal, branch `feat/mldsa-pqc-anchors` (2026-12-19).
Executable companion: `packages/oidf-verify/test/pqc-anchors.test.mjs`
(scenario letters below match the test names).

## Short answer

Yes: **a PQC (ML-DSA) trust anchor should be PQC only**, not hybrid, and
the verifier must enforce that with an algorithm policy on the anchor.
Otherwise "PQC anchor" doesn't mean "PQC chain" (C3).

"Hybrid" in the two-anchor sense, with a classic anchor and a PQC anchor in
parallel, is a **migration bridge, not a security property**. Call it
migration, not hybrid assurance. A relying party (RP) that trusts both anchors
accepts either chain, so it is only as strong as the classic one (D3), and a
chain that succeeds through the classic anchor carries no PQC assurance. To
tell which happened, read `ChainResult.trustAnchor`, `ChainResult.signatures`
and `ChainResult.posture` together. Composite signatures are the only way to get both
algorithms into one OpenID Federation statement, and nothing can verify them
yet (E1).

Recommendation: run a separate ML-DSA-65 trust anchor with
`algorithms: PQC_JWS_ALGS` enforced, next to the existing classic anchor while
RPs and entities migrate. Then retire the classic anchor from RP
configurations. Leave composite until the IETF draft is an RFC and jose
supports it.

## What OpenID Federation allows

- **Compact JWS only.** OpenID Federation 1.1 §1.1: statements use the JWS
  Compact Serialization; the JWS JSON Serialization is not used. So a
  statement carries **one `alg` and one signature**. There is no
  multi-signature JWS, and so no "sign it twice" hybrid.
- **Mixed chains are legal.** §3 lets the statements in one Trust Chain use
  different signing algorithms. Federations SHOULD name mandatory-to-implement
  algorithms, and `none` is forbidden. Nothing in the spec stops an ML-DSA
  anchor from signing a subordinate statement for an ES256 intermediate. A
  "PQC-only" federation is therefore a **verifier policy**, not something the
  data format guarantees.
- **Several anchors are normal.** An RP validates that the chain ends at one of
  the anchors configured for the deployment (§3.2). Choosing among several valid
  chains is up to the RP (§10.3).
- **One Entity Configuration per entity.** It sits at one well-known URL and
  has one signature. **Every chain from that entity starts with the same leaf
  signature.**

## The three options

### (a) PQC-only anchor

Every statement in the tree (leaf ECs, intermediate ECs, subordinate
statements, trust marks) is signed with ML-DSA.

- **Works:** a pure PQC chain (C1). An HSM-held ML-DSA-65 anchor and an
  ML-DSA-44 leaf pass end to end on SoftHSM (kms `pkcs11-mldsa.test.mjs`).
- **Breaks:** classic-only verifiers (fedmgr 0.0.2, and EC-only OpenID
  Federation stacks generally) fail at the leaf's own EC, before the first hop
  (C2). Sizes grow about 12×: an ML-DSA-65 entity configuration is about
  8.3 KB, compared with 0.7 KB for ES256 (table below).
- **The verifier must:** accept ML-DSA (done) and enforce
  `PinnedAnchor.algorithms` on **every** signature on the path, trust marks
  included (done, C3 and C4). Without that policy, an ML-DSA anchor happily
  vouches for an ES256 subtree, and three of the chain's four signatures are
  classic (C3).

### (b) Two parallel anchors (classic + PQC)

Your "two anchors that would be parallel" model. Entities enroll under one or
both.

- **OR semantics.** An RP that pins both anchors accepts a fully classic chain
  through the classic anchor, even when the PQC anchor carries a strict policy
  (D3). Against a quantum-capable attacker, that RP has classic strength until
  it drops the classic anchor. The downgrade lives in the **RP's anchor set**,
  not in the JWS header. Relabelling the header can't move a signature between
  algorithms (E2).
- **The leaf EC is shared.** An entity in both trees must sign its one EC with
  one algorithm:
  - **Classic leaf EC:** legacy RPs are fine. In the PQC tree the chain is
    *mixed* and fails a strict PQC policy (D1).
  - **ML-DSA leaf EC:** PQC RPs are fine. Legacy RPs are locked out even
    through the classic anchor, whose own ES256 statement is fine (D2).
  - **Pure parallel trees need one entity identifier per tree**, such as
    `https://mcp.example` and `https://pq.mcp.example`, each with its own EC
    (D4). Nothing in OpenID Federation links the two identities, so keeping
    their metadata in step is the operator's job.
- **The verifier must:** search *all* `authority_hints` with backtracking, so
  an entity in two trees is found through whichever anchor this RP pins. The
  0.0.2 walker took the first hint that bound and never backtracked, so D1 and
  D2 failed with "no authority_hints" on the wrong tree. That is now a
  depth-first search with a 64-hop budget. The verifier also has to report each
  chain's posture so operators can see what they're relying on, and let RPs
  remove the classic anchor when ready.

### (c) Composite signatures in one JWS

`draft-ietf-jose-pq-composite-sigs` (WG draft -07, Nov 2026, not an RFC)
defines `ML-DSA-44-ES256`, `ML-DSA-65-ES256`, `ML-DSA-65-ES384`,
`ML-DSA-87-ES384` and `ML-DSA-44-Ed25519`. Each has one `alg` and one
signature value that carries both component signatures, built on the RFC
10073 composite ML-DSA construction (prefix, label, pre-hash).

- **Works with OpenID Federation's format:** it is still one compact JWS with
  one signature. A composite verifies only if **both** components verify, so it
  hedges against ML-DSA implementation flaws as well as quantum attacks on
  ECDSA.
- **Breaks:** it is a *new* alg. A classic-only verifier can't check it any
  more than it can check pure ML-DSA, so composite buys no backward
  compatibility. jose can't verify it today, OpenID Federation has no profile
  for it, and every verifier in the federation would need it. Signatures are
  ML-DSA plus ECDSA in size.
- **The verifier must:** add the composite algs and a verifier for them
  (custom code over WebCrypto or a jose release). Until then the verifier
  rejects composites (E1). go-oidfed reportedly signs composite ML-DSA, but
  that wasn't re-checked for this note.

## Why (a) for the PQC anchor

1. The whole point of a PQC anchor is that a forged classic signature can't get
   anything in. That only holds if every signature on the path is ML-DSA,
   which is the per-anchor policy.
2. A hybrid at the anchor (b) gives OR, not AND. A hybrid in the signature (c)
   gives AND, but nothing can verify it and it doesn't help legacy RPs either.
3. Running (a) beside the classic anchor is the realistic bridge:
   - **Bridge phase:** pin the PQC anchor *without* a policy, or log
     `posture`. Entities enrolled in both trees still have classic ECs and
     show up as `mixed`.
   - **Rotation:** entities rotate their EC signing key to ML-DSA (or take a
     second identity) as their RPs upgrade.
   - **Strict phase:** turn on `algorithms: PQC_JWS_ALGS` for the PQC anchor
     and remove the classic anchor from RP configurations. The CBOM's
     2031-12-31 ML-DSA deadline is the outer bound.
4. Default parameter set: **ML-DSA-65** (NIST category 3) for anchors,
   intermediates and trust mark issuers. ML-DSA-44 is reasonable for
   short-lived leaves.

## Sizes (measured on this branch, compact JWS characters)

| alg | entity configuration (own key, 1 hint) | trust mark | raw signature | raw public key |
|---|---|---|---|---|
| ES256 | 674 | 407 | 64 B | 64 B |
| ES512 | 884 | 497 | 132 B | 132 B |
| ML-DSA-44 | 6,021 | 3,554 | 2,420 B | 1,312 B |
| ML-DSA-65 | 8,343 | 4,739 | 3,309 B | 1,952 B |
| ML-DSA-87 | 11,238 | 6,497 | 4,627 B | 2,592 B |

An ML-DSA-65 trust mark doesn't fit a 4 KB metadata slot such as the MCP
registry's `_meta` (A2), so PQC marks need a fetch-by-reference endpoint.

## What changed on the branch

- `@letsfederate/kms`:
  - `CLASSIC_JWS_ALGS`, `PQC_JWS_ALGS` and `isPqcJwsAlg` are new.
    `SUPPORTED_JWS_ALGS` is now EC ∪ ML-DSA-44/65/87.
  - `jwsAlgForJwk` handles AKP keys and rejects incoherent kty, alg or curve
    combinations.
  - SoftKMS signs ML-DSA and strips `priv` as well as `d` from served JWKS.
  - `Pkcs11Provider` reads the alg from the token key: `CKK_EC` P-256 gives
    ES256, and `CKK_ML_DSA` gives ML-DSA by `CKA_PARAMETER_SET`, signed with
    `CKM_ML_DSA` (pure, empty context).
  - The optional `algorithm` config is an assertion that fails closed. A
    caller-supplied header can no longer override `alg`.
- `@letsfederate/oidf-verify`:
  - `PinnedAnchor.algorithms` (per-anchor policy) and `algorithms` (RP
    allowlist) are new options.
  - Results carry `signatures[]` and `posture`. `chainPosture()` and the alg
    sets are exported.
  - The header alg must be allowed and must equal the candidate key's alg. This
    fixes a hybrid-jwks bug where a key of another type listed first aborted
    verification (D5).
  - Trust marks are checked against the anchor policy.
  - The chain search is depth-first with backtracking across
    `authority_hints`.
- `@letsfederate/ssc-attest`: accepts ML-DSA signer keys and tries mixed pin
  sets key by key.
- `fedmgr-mcp`: an AKP key with no alg is rejected instead of guessed.

## Not done (follow-ups)

Done since this note was first written: the ta-server chain verifier picks
keys by header alg and kid; `fedmgr keys init softkms` mints ML-DSA keys; the
HSM tests run in CI on SoftHSM built with ML-DSA; `engines` requires Node
24.7. Still open:

- **OpenBao Transit:** no ML-DSA signing upstream yet, so the openbao provider
  signs RS256 only and refuses to sign under `pqc`.
- **Lab under `pqc`:** the lab still mints EC keys with step-cli and is pinned
  to `transition`; an end-to-end run under `pqc` hasn't been done.
- **Composite support (c):** revisit when the draft is an RFC.

## Upgrading from 0.0.2

- With `FEDMGR_CRYPTO_PROFILE` unset, the default is now `pqc`. Existing EC
  keys stop signing, classic federations stop verifying, and the OpenBao
  provider refuses to sign. Set `FEDMGR_CRYPTO_PROFILE=transition` before
  upgrading to keep classic operation, then rotate to ML-DSA.
- Under `transition`, newly generated keys are ML-DSA-65; existing EC keys
  keep working.
- Private keys written by `fedmgr keys init softkms` on this branch before the
  PBES2 fix used 2,048 iterations instead of 600,000. Re-encrypt them
  (`fedmgr keys decrypt`, then encrypt again) or mint new ones.
- The waypoint OAuth edge has its own allowlist (`WAYPOINT_OIDC_ALGS`), not the
  federation profile: IdP tokens are signed by the IdP. The default is
  asymmetric algs only (RS, PS, ES, EdDSA, ML-DSA); `none` and HMAC are refused.

## SoftHSM with ML-DSA (for `npm run test:hsm:mldsa -w @letsfederate/kms`)

Build OpenSSL 3.6.5 into `/opt/ossl36`. Then build SoftHSMv2 main @ ad79831
(2.7.0) with:

```
--with-crypto-backend=openssl --with-openssl=/opt/ossl36 --enable-mldsa
```

`configure` must print `checking for ML-DSA support... yes`. Initialise a
token, then run:

```
SOFTHSM2_CONF=~/softhsm/softhsm2.conf \
SOFTHSM2_MLDSA_MODULE=/opt/softhsm-pqc/lib/softhsm/libsofthsm2.so \
PKCS11_MLDSA_PIN=<user pin> npm run test:hsm:mldsa -w @letsfederate/kms
```
