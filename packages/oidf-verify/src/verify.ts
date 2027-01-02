/**
 * OpenID Federation §10 trust-chain and trust-mark verification.
 *
 * The single, spec-correct verifier the whole stack routes through. It fixes the
 * two criticals and two highs from the 2026-07 deep re-assessment:
 *
 *   #1 (crit) trust marks are verified against the issuer's CHAIN-RESOLVED
 *             federation keys, never the presenter-supplied `jku` header.
 *   #2 (crit) every hop BINDS the subject's entity-configuration signing key to
 *             the `jwks` in its superior's subordinate statement; `iss`/`sub`/
 *             `typ`/`exp` are checked; the trust anchor key is PINNED
 *             out-of-band (never network-fetched-and-self-trusted); ALL
 *             `authority_hints` are tried, not just the first.
 *   #3 (high) trust marks require `typ: trust-mark+jwt`; `trust_mark_type` is
 *             read (with legacy `id` accepted for migration).
 *   #4 (high) a trust mark's (type, issuer) pair must be authorized by the
 *             anchor's `trust_mark_issuers`.
 *
 * All network access goes through an injectable `fetchFn`. Production callers
 * should pass an SSRF-guarding fetch (e.g. wrapping @letsfederate/kms
 * assertSafeUrl); the structural guard here only rejects non-http(s) URLs.
 */
import { jwtVerify, decodeJwt, decodeProtectedHeader, importJWK, calculateJwkThumbprint, type JWK } from "jose";

const ENTITY_TYP = "entity-statement+jwt";
const TRUST_MARK_TYP = "trust-mark+jwt";
const WELL_KNOWN = "/.well-known/openid-federation";

export interface PinnedAnchor {
  /** Trust-anchor entity identifier. */
  entityId: string;
  /** The anchor's public keys, pinned OUT-OF-BAND (config, not the network). */
  jwks: { keys: JWK[] };
  /** Optional: `type → [authorized issuer ids]`. If absent, read from the anchor EC. */
  trustMarkIssuers?: Record<string, string[]>;
  /**
   * Optional per-anchor algorithm policy. When set, EVERY signature on a chain
   * that terminates at this anchor (leaf Entity Configuration, each
   * Subordinate Statement, and trust marks resolved through it) must use one
   * of these algs. This is what makes a "PQC anchor" mean a PQC chain:
   * without it, an ML-DSA anchor happily vouches for an ES256 intermediate.
   * E.g. `PQC_JWS_ALGS` for a post-quantum-only trust anchor.
   */
  algorithms?: string[];
}

/** One verified signature on a chain, in verification order (leaf first). */
export interface SignatureRecord {
  kind: "entity-configuration" | "subordinate-statement" | "trust-mark";
  iss: string;
  sub: string;
  alg: string;
}

/** Quantum posture of a verified chain: what its WEAKEST signature allows. */
export type ChainPosture = "classic" | "pqc" | "mixed";

export interface VerifyChainOptions {
  /** Anchors trusted by out-of-band pinned keys. Empty = nothing is trusted. */
  trustAnchors: PinnedAnchor[];
  fetchFn?: typeof fetch;
  /** Clock skew tolerance in seconds (default 60). */
  clockTolerance?: number;
  /**
   * Verify as of this instant instead of now (default: now). For replaying
   * ARCHIVED evidence — e.g. an audit bundle whose statements and marks have
   * since expired. Signatures, key binding and authorization are unchanged;
   * only the exp/nbf/iat reference time moves.
   */
  currentDate?: Date;
  /** Max hops before giving up (default 10). */
  maxDepth?: number;
  /** Optional SSRF guard applied to every fetched URL. Throws to reject. */
  assertUrl?: (url: string) => void;
  /**
   * Relying-party JWS alg allowlist (default: the FEDMGR_CRYPTO_PROFILE set —
   * ML-DSA only under the default pqc profile). Pass CLASSIC_JWS_ALGS to
   * emulate a legacy verifier, or SUPPORTED_JWS_ALGS to accept both. Per-anchor
   * `PinnedAnchor.algorithms` narrows this further for chains to that anchor.
   */
  algorithms?: string[];
}

/** Time reference for exp/nbf checks. */
interface Clock {
  tolerance: number;
  currentDate?: Date;
}
const clockOf = (o: { clockTolerance?: number; currentDate?: Date }): Clock => ({
  tolerance: o.clockTolerance ?? 60,
  ...(o.currentDate ? { currentDate: o.currentDate } : {}),
});

export interface ChainResult {
  state: "VALID" | "INVALID";
  subject: string;
  trustAnchor?: string;
  chainDepth?: number;
  /** Entity ids from leaf up to and including the anchor. */
  path?: string[];
  message: string;
  /** The verified anchor (pinned jwks ∪ EC-derived trust_mark_issuers). */
  anchor?: PinnedAnchor;
  /** entityId → verified federation jwks, for each entity whose EC was verified. */
  verifiedKeys?: Record<string, { keys: JWK[] }>;
  /** Every signature verified on the chosen path, leaf first (VALID only). */
  signatures?: SignatureRecord[];
  /** classic / pqc / mixed — the chain is only as strong as its weakest hop. */
  posture?: ChainPosture;
}

export interface VerifyTrustMarkOptions {
  trustAnchors: PinnedAnchor[];
  fetchFn?: typeof fetch;
  clockTolerance?: number;
  /** Verify as of this instant instead of now (see VerifyChainOptions.currentDate). */
  currentDate?: Date;
  maxDepth?: number;
  assertUrl?: (url: string) => void;
  /** Relying-party policy: if set, the mark's type must be one of these. */
  requiredTypes?: string[];
  /** Relying-party JWS alg allowlist (see VerifyChainOptions.algorithms). */
  algorithms?: string[];
}

export interface TrustMarkResult {
  state: "VALID" | "INVALID";
  subject: string;
  issuer: string;
  trustMarkType?: string;
  /** True when the type came from the legacy `id` claim, not `trust_mark_type`. */
  legacyClaim?: boolean;
  trustAnchor?: string;
  message: string;
  /** The mark's own signature alg (VALID only). */
  alg?: string;
}

const norm = (id: string): string => id.replace(/\/$/, "");

function defaultAssertUrl(url: string): void {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    throw new Error(`malformed URL: ${url}`);
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") {
    throw new Error(`unsupported URL scheme: ${u.protocol}`);
  }
  if (u.username || u.password) throw new Error("URL must not embed credentials");
}

/** jose error code for a signature that simply didn't match this key. */
function isSignatureMismatch(err: unknown): boolean {
  return (err as { code?: string })?.code === "ERR_JWS_SIGNATURE_VERIFICATION_FAILED";
}
function isExpired(err: unknown): boolean {
  return (err as { code?: string })?.code === "ERR_JWT_EXPIRED";
}

class VerifyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "VerifyError";
  }
}

/**
 * JWS alg sets accepted by this verifier. Mirrors CLASSIC_JWS_ALGS /
 * PQC_JWS_ALGS in @letsfederate/kms — kept local so this package stays
 * dependency-free. The alg for each candidate key is derived from the key
 * itself, never from the JWS header alone; the header alg must ALSO be in the
 * relying party's allowlist and equal the key's alg, and jose enforces it
 * again at verification time.
 */
export const CLASSIC_JWS_ALGS: readonly string[] = ["ES256", "ES384", "ES512"];
/** Pure ML-DSA (FIPS 204, RFC 9964 JOSE registration; JWK kty "AKP"). */
export const PQC_JWS_ALGS: readonly string[] = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];
/** Every alg this verifier can check (the `transition` profile's set). */
export const SUPPORTED_JWS_ALGS: readonly string[] = [...CLASSIC_JWS_ALGS, ...PQC_JWS_ALGS];

/**
 * Crypto profile (mirrors @letsfederate/kms; kept local so this package stays
 * dependency-free). FEDMGR_CRYPTO_PROFILE picks the DEFAULT allowlist when a
 * caller passes no `algorithms`: pqc (default) → ML-DSA only; transition →
 * EC + ML-DSA; legacy → EC only. Unknown values throw: a typo must never
 * downgrade a verifier to classic crypto.
 */
export type CryptoProfile = "pqc" | "transition" | "legacy";
export function algorithmsForProfile(profile: CryptoProfile): readonly string[] {
  switch (profile) {
    case "pqc":
      return PQC_JWS_ALGS;
    case "transition":
      return SUPPORTED_JWS_ALGS;
    case "legacy":
      return CLASSIC_JWS_ALGS;
  }
}
export function cryptoProfileFromEnv(env: Record<string, string | undefined> = process.env): CryptoProfile {
  const raw = env["FEDMGR_CRYPTO_PROFILE"];
  const v = (raw ?? "").trim().toLowerCase();
  if (v === "") return "pqc";
  if (v === "pqc" || v === "transition" || v === "legacy") return v;
  throw new Error(`FEDMGR_CRYPTO_PROFILE="${raw}" is not a crypto profile (use pqc, transition, legacy)`);
}
/** The allowlist used when a caller passes none: the active profile's. */
export function defaultJwsAlgs(): readonly string[] {
  return algorithmsForProfile(cryptoProfileFromEnv());
}

const EC_CRV_TO_ALG: Record<string, string> = {
  "P-256": "ES256",
  "P-384": "ES384",
  "P-521": "ES512",
};

/** Classify a chain by the algorithms that signed it. */
export function chainPosture(signatures: SignatureRecord[]): ChainPosture {
  const pq = signatures.filter((s) => PQC_JWS_ALGS.includes(s.alg)).length;
  if (pq === 0) return "classic";
  return pq === signatures.length ? "pqc" : "mixed";
}

/**
 * alg for a candidate JWK, or undefined when the key can't verify anything
 * under `allowed`: its own `alg` if allowed and coherent with its kty,
 * else (EC only) from its curve. Curve inference is deliberate: an EC key has
 * exactly one JWS alg per curve (RFC 7518 §3.4), many federation JWKS omit
 * `alg`, and the result must still equal the header alg and pass the
 * allowlist. ML-DSA keys always carry `alg` (RFC 9964) and are never inferred.
 */
function algForCandidateJwk(jwk: JWK, allowed: readonly string[]): string | undefined {
  let alg: string | undefined;
  if (jwk.alg) {
    const pq = PQC_JWS_ALGS.includes(jwk.alg);
    if (pq && jwk.kty !== "AKP") return undefined;
    if (!pq && jwk.kty !== "EC") return undefined;
    if (jwk.kty === "EC" && jwk.crv && EC_CRV_TO_ALG[jwk.crv] !== jwk.alg) return undefined;
    alg = jwk.alg;
  } else {
    alg = jwk.kty === "EC" && jwk.crv ? EC_CRV_TO_ALG[jwk.crv] : undefined;
  }
  return alg && allowed.includes(alg) ? alg : undefined;
}

/**
 * Verify a compact JWS against a set of candidate JWKs.
 * Returns the payload, the JWK that verified it and its alg. Only keys whose
 * own alg equals the header alg are candidates (so a hybrid jwks holding both
 * an EC and an ML-DSA key verifies either signature regardless of key order).
 * A key that fails only on SIGNATURE is skipped; a key that matches but
 * yields an invalid claim (expiry, typ, iss…) fails immediately with that
 * reason (so we don't mask an expired but correctly-signed token as
 * "signature failed").
 */
async function verifyAgainstJwks(
  jws: string,
  jwks: { keys: JWK[] } | undefined,
  opts: { typ?: string; clock: Clock; algorithms?: readonly string[] },
): Promise<{ payload: Record<string, unknown>; jwk: JWK; alg: string }> {
  const allowed = opts.algorithms ?? defaultJwsAlgs();
  const keys = jwks?.keys ?? [];
  if (keys.length === 0) throw new VerifyError("no candidate keys");
  let headerAlg: string;
  let headerKid: string | undefined;
  try {
    const h = decodeProtectedHeader(jws);
    headerAlg = String(h.alg);
    headerKid = typeof h.kid === "string" ? h.kid : undefined;
  } catch {
    throw new VerifyError("token rejected: malformed JWS header");
  }
  if (!allowed.includes(headerAlg)) {
    throw new VerifyError(`token rejected: alg ${headerAlg} is not allowed (allowed: ${allowed.join(", ")})`);
  }
  let sawMismatch = false;
  // A key whose kid matches the header is tried first (rotation, hybrid sets).
  const ordered = headerKid
    ? [...keys.filter((k) => k.kid === headerKid), ...keys.filter((k) => k.kid !== headerKid)]
    : keys;
  for (const jwk of ordered) {
    const alg = algForCandidateJwk(jwk, allowed);
    if (!alg || alg !== headerAlg) continue; // not a verifier for this signature
    let key: Awaited<ReturnType<typeof importJWK>>;
    try {
      key = await importJWK(jwk, alg);
    } catch {
      continue;
    }
    try {
      const { payload } = await jwtVerify(jws, key, {
        algorithms: [alg],
        clockTolerance: opts.clock.tolerance,
        ...(opts.clock.currentDate ? { currentDate: opts.clock.currentDate } : {}),
        ...(opts.typ ? { typ: opts.typ } : {}),
      });
      return { payload: payload as Record<string, unknown>, jwk, alg };
    } catch (err) {
      if (isSignatureMismatch(err)) {
        sawMismatch = true;
        continue;
      }
      if (isExpired(err)) throw new VerifyError("token expired");
      throw new VerifyError(
        `token rejected: ${(err as { code?: string })?.code ?? String((err as Error)?.message ?? err)}`,
      );
    }
  }
  throw new VerifyError(sawMismatch ? "signature verification failed" : "no usable key");
}

/** Throws unless every signature satisfies the anchor's algorithm policy. */
function assertAnchorPolicy(anchor: PinnedAnchor, sigs: SignatureRecord[]): void {
  if (!anchor.algorithms) return;
  const bad = sigs.find((x) => !anchor.algorithms!.includes(x.alg));
  if (bad) {
    throw new VerifyError(
      `anchor ${anchor.entityId} requires ${anchor.algorithms.join("/")} but the ${bad.kind} ${bad.iss} → ${bad.sub} is signed ${bad.alg}`,
    );
  }
}

const thumb = (jwk: JWK): Promise<string> => calculateJwkThumbprint(jwk);

async function jwksContainsKey(jwks: { keys: JWK[] } | undefined, jwk: JWK): Promise<boolean> {
  if (!jwks?.keys?.length) return false;
  const target = await thumb(jwk);
  for (const k of jwks.keys) {
    try {
      if ((await thumb(k)) === target) return true;
    } catch {
      /* skip unfingerprintable key */
    }
  }
  return false;
}

interface VerifiedConfig {
  entityId: string;
  payload: Record<string, unknown>;
  jwks: { keys: JWK[] };
  /** The key that signed this entity's self-signed configuration. */
  signingJwk: JWK;
  /** The alg of that signature. */
  alg: string;
}

/**
 * Fetch and verify an entity's self-signed Entity Configuration.
 * Confirms the self-signature against the jwks in its own payload and that
 * iss == sub == entityId, plus typ/exp. Returns the verified keys + signing key.
 */
async function verifyEntityConfig(
  entityId: string,
  fetchFn: typeof fetch,
  clock: Clock,
  assertUrl: (u: string) => void,
  algorithms: readonly string[],
): Promise<VerifiedConfig> {
  const url = `${norm(entityId)}${WELL_KNOWN}`;
  assertUrl(url);
  const r = await fetchFn(url);
  if (!r.ok) throw new VerifyError(`entity configuration fetch failed for ${entityId} (HTTP ${r.status})`);
  const jwt = await r.text();
  let unverified: Record<string, unknown>;
  try {
    unverified = decodeJwt(jwt) as Record<string, unknown>;
  } catch {
    throw new VerifyError(`entity configuration for ${entityId} is not a JWT`);
  }
  const jwks = unverified["jwks"] as { keys: JWK[] } | undefined;
  const { payload, jwk, alg } = await verifyAgainstJwks(jwt, jwks, { typ: ENTITY_TYP, clock, algorithms });
  if (payload["iss"] !== entityId || payload["sub"] !== entityId) {
    throw new VerifyError(
      `entity configuration for ${entityId} has iss/sub mismatch (iss=${String(payload["iss"])}, sub=${String(payload["sub"])})`,
    );
  }
  return { entityId, payload, jwks: jwks as { keys: JWK[] }, signingJwk: jwk, alg };
}

async function fetchSubordinateStatement(
  authorityId: string,
  subId: string,
  fetchFn: typeof fetch,
  assertUrl: (u: string) => void,
): Promise<string> {
  const url = `${norm(authorityId)}/federation_fetch?sub=${encodeURIComponent(subId)}`;
  assertUrl(url);
  const r = await fetchFn(url);
  if (r.status === 403) throw new VerifyError(`subordinate ${subId} is revoked at ${authorityId} (403)`);
  if (!r.ok) throw new VerifyError(`no subordinate statement for ${subId} at ${authorityId} (HTTP ${r.status})`);
  return r.text();
}

/**
 * Verify a trust chain from `entityId` up to any pinned trust anchor, applying
 * §10 binding at every hop.
 *
 * The walk is a depth-first search over ALL authority_hints with backtracking:
 * an entity in two trees (e.g. a classic and a PQC anchor) is found through
 * whichever hint leads to an anchor this relying party pins and whose
 * algorithm policy the path satisfies, not just through the first hint.
 */
export async function verifyTrustChain(
  entityId: string,
  opts: VerifyChainOptions,
): Promise<ChainResult> {
  const fetchFn = opts.fetchFn ?? fetch;
  const clock = clockOf(opts);
  const maxDepth = opts.maxDepth ?? 10;
  const assertUrl = opts.assertUrl ?? defaultAssertUrl;
  const algorithms = opts.algorithms ?? defaultJwsAlgs();
  const pinned = new Map<string, PinnedAnchor>(opts.trustAnchors.map((a) => [norm(a.entityId), a]));
  const verifiedKeys: Record<string, { keys: JWK[] }> = {};
  // Bound the total work a hostile authority_hints graph can cause.
  let hopBudget = MAX_HOPS_EXPLORED;

  const invalid = (message: string, chainDepth?: number): ChainResult => ({
    state: "INVALID",
    subject: entityId,
    message: `[TRUST:FAIL] ${message}`,
    ...(chainDepth !== undefined ? { chainDepth } : {}),
  });

  let leaf: VerifiedConfig;
  try {
    leaf = await verifyEntityConfig(entityId, fetchFn, clock, assertUrl, algorithms);
  } catch (err) {
    return invalid((err as Error).message);
  }
  verifiedKeys[norm(entityId)] = leaf.jwks;
  // The leaf's own EC signature is shared by EVERY chain from this entity.
  const leafSigs: SignatureRecord[] = [
    { kind: "entity-configuration", iss: entityId, sub: entityId, alg: leaf.alg },
  ];

  type Walk = { result: ChainResult } | { err: string; depth: number; policy: boolean };

  const walk = async (
    current: VerifiedConfig,
    path: string[],
    sigs: SignatureRecord[],
    visited: Set<string>,
    depth: number,
  ): Promise<Walk> => {
    const selfAnchor = pinned.get(norm(current.entityId));
    if (selfAnchor) {
      // The subject itself is a pinned anchor.
      try {
        assertAnchorPolicy(selfAnchor, sigs);
      } catch (err) {
        return { err: (err as Error).message, depth, policy: true };
      }
      return { result: await finishAtAnchor(selfAnchor, current, path, depth, verifiedKeys, entityId, fetchFn, clock, assertUrl, algorithms, sigs) };
    }
    if (depth > maxDepth) {
      return { err: `chain exceeded max depth (${maxDepth}) without reaching a pinned anchor`, depth, policy: false };
    }
    const hints = (current.payload["authority_hints"] as string[] | undefined) ?? [];
    if (hints.length === 0) {
      return { err: `${current.entityId} has no authority_hints — no path to a pinned anchor`, depth, policy: false };
    }

    let lastErr = "no authority_hint produced a valid binding";
    let policyErr: string | undefined;
    for (const authorityId of hints) {
      if (hopBudget-- <= 0) {
        return { err: `trust chain search budget exhausted (${MAX_HOPS_EXPLORED} hops)`, depth, policy: false };
      }
      try {
        const anchor = pinned.get(norm(authorityId));
        let authorityKeys: { keys: JWK[] };
        let authEC: VerifiedConfig | undefined;
        if (anchor) {
          authorityKeys = anchor.jwks; // pinned out-of-band
        } else {
          if (visited.has(norm(authorityId))) throw new VerifyError("authority_hints cycle detected");
          authEC = await verifyEntityConfig(authorityId, fetchFn, clock, assertUrl, algorithms);
          authorityKeys = authEC.jwks;
        }
        const subJwt = await fetchSubordinateStatement(authorityId, current.entityId, fetchFn, assertUrl);
        const { payload: subPayload, alg: subAlg } = await verifyAgainstJwks(subJwt, authorityKeys, {
          typ: ENTITY_TYP,
          clock,
          algorithms,
        });
        if (subPayload["iss"] !== authorityId) throw new VerifyError("subordinate statement iss mismatch");
        if (subPayload["sub"] !== current.entityId) throw new VerifyError("subordinate statement sub mismatch");
        // §10 KEY BINDING: the subject's EC signing key must be vouched for.
        const subJwks = subPayload["jwks"] as { keys: JWK[] } | undefined;
        if (!(await jwksContainsKey(subJwks, current.signingJwk))) {
          throw new VerifyError(`key binding failed: ${current.entityId} signing key not in ${authorityId}'s subordinate statement`);
        }
        const hopSigs: SignatureRecord[] = [
          ...sigs,
          { kind: "subordinate-statement", iss: authorityId, sub: current.entityId, alg: subAlg },
        ];
        if (anchor) {
          // Enforce the anchor's alg policy HERE, so a policy miss falls
          // through to the next authority_hint instead of failing the chain.
          try {
            assertAnchorPolicy(anchor, hopSigs);
          } catch (err) {
            policyErr ??= (err as Error).message;
            continue;
          }
          return {
            result: await finishAtAnchor(anchor, current, [...path, authorityId], depth + 1, verifiedKeys, entityId, fetchFn, clock, assertUrl, algorithms, hopSigs),
          };
        }
        // Record the intermediate's EC signature too: it vouches for its own
        // keys, so its alg is part of the chain's strength.
        hopSigs.push({ kind: "entity-configuration", iss: authorityId, sub: authorityId, alg: authEC!.alg });
        verifiedKeys[norm(authorityId)] = authEC!.jwks;
        const next = await walk(authEC!, [...path, authorityId], hopSigs, new Set([...visited, norm(authorityId)]), depth + 1);
        if ("result" in next) return next;
        if (next.policy) policyErr ??= next.err;
        else lastErr = next.err;
      } catch (err) {
        lastErr = (err as Error).message;
      }
    }
    // A policy miss is the more useful explanation when one occurred.
    return policyErr !== undefined
      ? { err: policyErr, depth, policy: true }
      : { err: lastErr, depth, policy: false };
  };

  const outcome = await walk(leaf, [entityId], leafSigs, new Set([norm(entityId)]), 0);
  return "result" in outcome ? outcome.result : invalid(outcome.err, outcome.depth);
}

/** Upper bound on authority hops examined by one verifyTrustChain call. */
const MAX_HOPS_EXPLORED = 64;

/** Terminal step: record the anchor, enrich trust_mark_issuers from its EC. */
async function finishAtAnchor(
  anchor: PinnedAnchor,
  _current: VerifiedConfig,
  path: string[],
  depth: number,
  verifiedKeys: Record<string, { keys: JWK[] }>,
  subject: string,
  fetchFn: typeof fetch,
  clock: Clock,
  assertUrl: (u: string) => void,
  algorithms: readonly string[],
  sigs: SignatureRecord[],
): Promise<ChainResult> {
  verifiedKeys[norm(anchor.entityId)] = anchor.jwks;
  const anchorAlgs = anchor.algorithms
    ? algorithms.filter((a) => anchor.algorithms!.includes(a))
    : algorithms;
  let trustMarkIssuers = anchor.trustMarkIssuers;
  if (!trustMarkIssuers) {
    // Read trust_mark_issuers from the anchor's EC, verified against PINNED keys.
    try {
      const url = `${norm(anchor.entityId)}${WELL_KNOWN}`;
      assertUrl(url);
      const r = await fetchFn(url);
      if (r.ok) {
        const jwt = await r.text();
        const { payload } = await verifyAgainstJwks(jwt, anchor.jwks, { typ: ENTITY_TYP, clock, algorithms: anchorAlgs });
        const tmi = payload["trust_mark_issuers"] as Record<string, string[]> | undefined;
        if (tmi) trustMarkIssuers = tmi;
      }
    } catch {
      /* anchor EC optional; pinned descriptor is authoritative */
    }
  }
  return {
    state: "VALID",
    subject,
    trustAnchor: anchor.entityId,
    chainDepth: depth,
    path,
    message: `[TRUST:VALID] ${subject} → ${anchor.entityId} (${depth} hop${depth === 1 ? "" : "s"})`,
    anchor: { ...anchor, ...(trustMarkIssuers ? { trustMarkIssuers } : {}) },
    verifiedKeys,
    signatures: sigs,
    posture: chainPosture(sigs),
  };
}

/**
 * Verify a trust mark: its issuer must chain to a pinned anchor, the mark must
 * be signed by the issuer's chain-resolved keys (never `jku`), and the
 * (type, issuer) pair must be authorized by the anchor's trust_mark_issuers.
 */
export async function verifyTrustMark(
  markJws: string,
  opts: VerifyTrustMarkOptions,
): Promise<TrustMarkResult> {
  let unverified: Record<string, unknown>;
  try {
    unverified = decodeJwt(markJws) as Record<string, unknown>;
  } catch {
    return { state: "INVALID", subject: "(unknown)", issuer: "(unknown)", message: "[TRUST:FAIL] trust mark is not a JWT" };
  }
  const issuer = unverified["iss"] as string | undefined;
  const subject = (unverified["sub"] as string | undefined) ?? "(unknown)";
  const typedType = unverified["trust_mark_type"] as string | undefined;
  const legacyType = unverified["id"] as string | undefined;
  const markType = typedType ?? legacyType;
  const legacyClaim = !typedType && !!legacyType;

  const fail = (message: string): TrustMarkResult => ({
    state: "INVALID",
    subject,
    issuer: issuer ?? "(unknown)",
    ...(markType ? { trustMarkType: markType } : {}),
    message: `[TRUST:FAIL] ${message}`,
  });

  if (!issuer) return fail("trust mark has no iss");
  if (!markType) return fail("trust mark has neither trust_mark_type nor legacy id");

  // 1. Resolve the ISSUER's chain to a pinned anchor.
  const chain = await verifyTrustChain(issuer, {
    trustAnchors: opts.trustAnchors,
    ...(opts.fetchFn ? { fetchFn: opts.fetchFn } : {}),
    ...(opts.clockTolerance !== undefined ? { clockTolerance: opts.clockTolerance } : {}),
    ...(opts.currentDate ? { currentDate: opts.currentDate } : {}),
    ...(opts.maxDepth !== undefined ? { maxDepth: opts.maxDepth } : {}),
    ...(opts.assertUrl ? { assertUrl: opts.assertUrl } : {}),
    ...(opts.algorithms ? { algorithms: opts.algorithms } : {}),
  });
  if (chain.state !== "VALID") return fail(`trust mark issuer ${issuer} does not chain to a trusted anchor`);

  // 2. Verify the mark with the issuer's CHAIN-RESOLVED keys (never jku).
  const issuerKeys = chain.verifiedKeys?.[norm(issuer)];
  let markAlg: string;
  try {
    ({ alg: markAlg } = await verifyAgainstJwks(markJws, issuerKeys, {
      typ: TRUST_MARK_TYP,
      clock: clockOf(opts),
      algorithms: opts.algorithms ?? defaultJwsAlgs(),
    }));
  } catch (err) {
    const m = (err as Error).message;
    return fail(m.includes("expired") ? "trust mark expired" : `trust mark signature/typ invalid: ${m}`);
  }
  // The anchor's alg policy covers the mark too: a PQC-only anchor must not
  // let a classic-signed mark ride on its PQC chain.
  try {
    assertAnchorPolicy(chain.anchor!, [{ kind: "trust-mark", iss: issuer, sub: subject, alg: markAlg }]);
  } catch (err) {
    return fail((err as Error).message);
  }

  // 3. Authorization: anchor.trust_mark_issuers[type] must include the issuer.
  const tmIssuers = chain.anchor?.trustMarkIssuers;
  const authorized = tmIssuers?.[markType]?.some((i) => norm(i) === norm(issuer)) ?? false;
  if (!authorized) {
    return fail(`issuer ${issuer} is not authorized for ${markType} in the anchor's trust_mark_issuers`);
  }

  // 4. Relying-party policy.
  if (opts.requiredTypes && !opts.requiredTypes.includes(markType)) {
    return fail(`trust mark type ${markType} is not among the required types`);
  }

  return {
    state: "VALID",
    subject,
    issuer,
    trustMarkType: markType,
    ...(legacyClaim ? { legacyClaim: true } : {}),
    trustAnchor: chain.trustAnchor!,
    alg: markAlg,
    message: `[TRUST:VALID] trust mark ${markType} for ${subject} issued by ${issuer} (chain → ${chain.trustAnchor})`,
  };
}

export interface ResolveAnchorOptions {
  /** The trust anchor's entity id (its base URL). */
  entityId: string;
  /** Hard-pinned keys (from config/env/inline). When present, no network fetch. */
  pinnedJwks?: { keys: JWK[] };
  /** Optional pinned type → issuer-id authorization. */
  trustMarkIssuers?: Record<string, string[]>;
  /** Optional per-anchor alg policy (see PinnedAnchor.algorithms). */
  algorithms?: string[];
  fetchFn?: typeof fetch;
  assertUrl?: (u: string) => void;
  /** Invoked when falling back to trust-on-first-use (so the caller can warn). */
  onTofu?: (entityId: string) => void;
}

/**
 * Resolve a PinnedAnchor for a consumer: prefer hard-pinned keys; otherwise fall
 * back to trust-on-first-use (fetch + verify the anchor EC once) and invoke
 * `onTofu` so the caller can log the weaker posture. Every trust-deciding
 * surface should route anchor resolution through this so pinning is consistent.
 */
export async function resolvePinnedAnchor(opts: ResolveAnchorOptions): Promise<PinnedAnchor> {
  if (opts.pinnedJwks?.keys?.length) {
    return {
      entityId: opts.entityId,
      jwks: opts.pinnedJwks,
      ...(opts.trustMarkIssuers ? { trustMarkIssuers: opts.trustMarkIssuers } : {}),
      ...(opts.algorithms ? { algorithms: opts.algorithms } : {}),
    };
  }
  opts.onTofu?.(opts.entityId);
  const descriptor = await fetchAnchorDescriptor(opts.entityId, {
    ...(opts.fetchFn ? { fetchFn: opts.fetchFn } : {}),
    ...(opts.assertUrl ? { assertUrl: opts.assertUrl } : {}),
  });
  return {
    ...descriptor,
    ...(opts.trustMarkIssuers ? { trustMarkIssuers: opts.trustMarkIssuers } : {}),
    ...(opts.algorithms ? { algorithms: opts.algorithms } : {}),
  };
}

/**
 * Helper for consumers: fetch an anchor's Entity Configuration and derive a
 * PinnedAnchor from it. This is TRUST-ON-FIRST-USE — the caller SHOULD prefer a
 * hard-pinned jwks from config; use this only when bootstrapping, and log it.
 */
export async function fetchAnchorDescriptor(
  entityId: string,
  opts: { fetchFn?: typeof fetch; assertUrl?: (u: string) => void } = {},
): Promise<PinnedAnchor> {
  const fetchFn = opts.fetchFn ?? fetch;
  const assertUrl = opts.assertUrl ?? defaultAssertUrl;
  const url = `${norm(entityId)}${WELL_KNOWN}`;
  assertUrl(url);
  const r = await fetchFn(url);
  if (!r.ok) throw new Error(`anchor EC fetch failed for ${entityId} (HTTP ${r.status})`);
  const jwt = await r.text();
  const payload = decodeJwt(jwt) as Record<string, unknown>;
  const jwks = payload["jwks"] as { keys: JWK[] } | undefined;
  if (!jwks?.keys?.length) throw new Error(`anchor ${entityId} EC has no jwks`);
  // Confirm the EC is self-consistent (self-signed by a listed key).
  await verifyAgainstJwks(jwt, jwks, { typ: ENTITY_TYP, clock: clockOf({}) });
  const trustMarkIssuers = payload["trust_mark_issuers"] as Record<string, string[]> | undefined;
  return { entityId, jwks, ...(trustMarkIssuers ? { trustMarkIssuers } : {}) };
}
