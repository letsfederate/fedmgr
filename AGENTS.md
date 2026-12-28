# fedmgr: notes for coding agents

fedmgr is an OpenID Federation trust backplane for MCP: a TypeScript npm
workspace (`packages/*`, `services/*`). Read `docs/dev/gotchas.md` before
changing builds, Dockerfiles or dependencies.

- Build: `npm run build -ws --if-present`. Test: `npm test`.
- Node 24.7 or newer. The default `pqc` crypto profile needs WebCrypto ML-DSA.
- Commits are authored by Chris Phillips only, with no Co-Authored-By or tool trailers.
- Never commit private keys, PINs or tokens. The SoftHSM test PIN `123456` in CI is the only exception.

## Code Review Rules

These rules guide reviewers, human or agent, including the Codex check job in
CI (`.github/codex/verify-prompt.md`). Flag only real defects (P0 or P1), each
with a file and line.

### Crypto profile and algorithms
Scope: the profile governs **federation trust**: entity and subordinate
statements, trust marks, MCP invocation tokens and the keys fedmgr signs with.
Two deliberate exceptions are listed below; anything else outside the profile
is a defect.

- `FEDMGR_CRYPTO_PROFILE` defaults to `pqc`, which accepts and signs ML-DSA-44/65/87 only. `transition` (EC and ML-DSA) and `legacy` (EC only) are opt-in. An unknown value must throw, never fall back.
- Federation verifiers and signers use only `acceptedJwsAlgs()` for the active profile. `none` and HMAC are never accepted anywhere.
- Exception 1, OpenBao Transit: Transit has no ML-DSA, so `OpenBaoTransitProvider` signs RS256 only. It must refuse to sign under `pqc`, and fedmgr-mcp accepts RS256 only outside `pqc`, for that path.
- Exception 2, the waypoint OAuth edge: access tokens are signed by the user's IdP, not by fedmgr, so the edge uses its own explicit allowlist (`WAYPOINT_OIDC_ALGS`, default `OAUTH_DEFAULT_ALGS`: RS*, PS*, ES*, EdDSA, ML-DSA). It must never accept `none` or HMAC, and it is never used for federation trust decisions.
- Verifiers check the JWS header `alg` against the allowlist and only try keys whose `alg` equals it, with a key whose `kid` matches the header first. No first-key fallback.
- Key alg comes from the JWK's own `alg`. The one inference allowed is an EC key with no `alg`, from its curve (P-256 → ES256, P-384 → ES384, P-521 → ES512, one alg per curve per RFC 7518), and the result must still equal the header alg and pass the allowlist. An AKP (ML-DSA) JWK must carry `alg` and is never inferred.
- Published JWKS go through `toPublicJwk()` (an allowlist of public members per `kty`), so `priv`, `d` and other private members never appear.

### Trust anchors and chains
- `PinnedAnchor.algorithms` is enforced on every statement in the chain and on trust marks checked against that anchor.
- A PQC-only anchor never accepts a classic signature anywhere in its chain. Two parallel anchors mean "either one", not "both".
- Chain search stays bounded (`MAX_HOPS_EXPLORED`) and prefers reporting a policy error over a generic one.

### PKCS#11 and ML-DSA sizes
- Constants match PKCS#11 3.2: `CKK_ML_DSA` 0x4a, `CKM_ML_DSA` 0x1d, `CKM_ML_DSA_KEY_PAIR_GEN` 0x1c, `CKA_PARAMETER_SET` 0x61d (1, 2, 3 = ML-DSA-44, 65, 87).
- Sizes match FIPS 204. Public keys: 1312, 1952, 2592 bytes. Signatures: 2420, 3309, 4627 bytes.
- A configured `algorithm` that doesn't match the token key fails closed.
- OpenBao Transit has no ML-DSA, so it must refuse to sign under `pqc`.

### Tests and evidence
- No test is skipped, weakened or deleted to get a green run. A test file opts into `transition` only when it uses classic fixtures.
- The HSM job must run every HSM test. A "not set — skipping" line fails the job.
- Claims in `docs/design/*.md` and `docs/testing.md` match the code and the CI test reports.

### Supply chain
- No new runtime dependency without a stated reason.
- Third-party GitHub Actions outside `actions/*` are pinned to a full commit SHA.
