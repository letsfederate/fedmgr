# Crypto profile: PQC by default, classic by opt-in

Status: on branch `feat/mldsa-pqc-anchors` (2026-12-25). Companion to
`pqc-trust-anchors.md`.

## The setting

`FEDMGR_CRYPTO_PROFILE` is read at call time by every signer, verifier and
key minter in the stack (kms, oidf-verify, ssc-attest, ta-server, tmi-server,
waypoint, fedmgr CLI, fedmgr-mcp).

| Profile | New keys | Signs with | Accepts |
|---|---|---|---|
| `pqc` (**default**, also when unset) | ML-DSA-65 | ML-DSA only | ML-DSA only |
| `transition` | ML-DSA-65 | ML-DSA, or an existing EC key | EC and ML-DSA |
| `legacy` | ES512 | EC only | EC only |

An unknown value **throws**. A typo never downgrades a deployment to classic
crypto.

## Overrides, narrowest first

1. **Per call:** `verifyTrustChain(..., { algorithms })`, or a provider's
   `cryptoProfile` config.
2. **Per anchor at waypoint:** in `WAYPOINT_ANCHOR_JWKS`, an entry may carry
   `"algorithms": ["ES512"]`. This keeps one classic partner anchor while
   everything else stays `pqc`. The list is both the allowlist and the policy
   for chains to that anchor.
3. **Per pinned anchor in code:** `PinnedAnchor.algorithms`.
4. **Process-wide:** `FEDMGR_CRYPTO_PROFILE`.

## What enforces it

- **Signers:** SoftKMS, PKCS#11 and the new in-memory `EphemeralKeyProvider`
  refuse to sign with a key outside the profile. The error names the fix:
  rotate to ML-DSA, or opt into `transition` or `legacy`.
- **OpenBao Transit** has no ML-DSA upstream, so it signs RS256 only. It is
  refused under `pqc`, and fedmgr-mcp still accepts RS256 under `transition`
  and `legacy` for that path.
- **Verifiers:** oidf-verify, ssc-attest, the ta-server chain verifier and
  enrollment, `fedmgr trustmark verify` and fedmgr-mcp's `openid-ops` all
  default to the profile's set.
- **Key minting:**
  - `mintLeafKeypair()` (used by `fedmgr entity`) follows the profile.
  - `fedmgr keys init softkms` (`--alg`, `--name`) mints with Node instead of
    step-cli and writes the private key only as a PBES2-HS512+A256KW JWE with
  600,000 iterations (`p2c`; checked by `kms/test/public-jwk.test.mjs`).
  - `fedmgr keys decrypt` reads it back to a 0600 tmpfs file.
  - `scripts/tmi-keys-init.sh` and `tmi-decrypt.sh` use these. Setting
    `KEY_CURVE` keeps the old step-cli EC path.
- **fedmgr-mcp:** the `provision_mcp_trust_circle` tool now uses in-memory keys
  that follow the profile (ML-DSA-65 by default) instead of RS256.

## Known limits

- **Lab:** the lab (`deploy/lab`) still mints EC P-521 keys with step-cli and
  decrypts with `step crypto jwe decrypt`. So `docker-compose.yml` pins it to
  `transition` until its keygen moves to `fedmgr keys init`. Running the lab
  under `pqc` hasn't been checked end to end yet.
- **Outside fedmgr:** IdP access tokens at waypoint, TLS certificates and
  cosign/Sigstore are set by those parties. The profile covers federation
  signing. The waypoint OAuth edge has its own explicit allowlist,
  `WAYPOINT_OIDC_ALGS` (default: asymmetric algs only, never `none` or HMAC),
  so it can be narrowed to ML-DSA once the IdP signs PQC.
- **Tests:** existing classic-fixture tests opt into `transition` on their
  first line. New tests cover the `pqc` default directly (`crypto-profile.test.mjs`
  in kms, oidf-verify, fedmgr and fedmgr-mcp, plus waypoint's
  `anchor-algorithms.test.mjs`).
