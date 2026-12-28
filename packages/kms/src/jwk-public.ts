/**
 * Public-JWK projection and header-aware key selection, shared by every place
 * that publishes or verifies with a JWKS.
 *
 * `toPublicJwk` is an ALLOWLIST: it copies only the public members defined for
 * each key type, so a private member we don't know about (or forgot, like
 * ML-DSA `priv`) can never be published.
 */
import { decodeProtectedHeader, type JWK } from "jose";

const EC_CRV_TO_ALG: Record<string, string> = { "P-256": "ES256", "P-384": "ES384", "P-521": "ES512" };

/** Members that may appear on any published JWK (RFC 7517 §4). */
const COMMON_PUBLIC_MEMBERS = ["kty", "kid", "use", "key_ops", "alg", "x5u", "x5c", "x5t", "x5t#S256", "iat", "nbf", "exp", "revoked"] as const;

/** Public key members per kty. Anything else is dropped. */
const PUBLIC_MEMBERS_BY_KTY: Record<string, readonly string[]> = {
  EC: ["crv", "x", "y"],
  RSA: ["n", "e"],
  OKP: ["crv", "x"],
  AKP: ["pub"], // RFC 9964: ML-DSA public key; the private key is `priv`
};

export class PublicJwkError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PublicJwkError";
  }
}

/**
 * Return only the public members of `jwk`. Throws for symmetric keys (`oct`)
 * and unknown key types, which have no public form.
 */
export function toPublicJwk(jwk: JWK): JWK {
  const kty = String(jwk.kty ?? "");
  const keyMembers = PUBLIC_MEMBERS_BY_KTY[kty];
  if (!keyMembers) throw new PublicJwkError(`no public form for kty=${kty || "(missing)"}`);
  const out: Record<string, unknown> = {};
  const src = jwk as Record<string, unknown>;
  for (const m of [...COMMON_PUBLIC_MEMBERS, ...keyMembers]) {
    if (src[m] !== undefined) out[m] = src[m];
  }
  return out as JWK;
}

/** Map every key of a JWKS to its public form. */
export function toPublicJwks(jwks: { keys: JWK[] }): { keys: JWK[] } {
  return { keys: (jwks.keys ?? []).map(toPublicJwk) };
}

/** The JWS alg a JWK can verify, or undefined if it can't say. */
function algOfJwk(jwk: JWK, headerAlg: string): string | undefined {
  if (jwk.alg) return jwk.alg;
  if (jwk.kty === "EC" && jwk.crv) return EC_CRV_TO_ALG[jwk.crv];
  // RSA keys without alg can serve any RS*/PS* header; the caller's allowlist decides.
  if (jwk.kty === "RSA" && /^(RS|PS)(256|384|512)$/.test(headerAlg)) return headerAlg;
  return undefined; // AKP must carry alg (RFC 9964); OKP/other: no inference
}

/**
 * The keys of `keys` that can verify `jws`: those whose alg equals the JWS
 * header alg, with a matching `kid` first. Never falls back to "the first key".
 */
export function selectVerificationKeys(keys: readonly JWK[] | undefined, jws: string): { alg: string; keys: JWK[] } {
  let header: { alg?: unknown; kid?: unknown };
  try {
    header = decodeProtectedHeader(jws);
  } catch {
    throw new PublicJwkError("malformed JWS header");
  }
  const alg = typeof header.alg === "string" ? header.alg : "";
  if (!alg) throw new PublicJwkError("JWS header has no alg");
  const kid = typeof header.kid === "string" ? header.kid : undefined;
  const matching = (keys ?? []).filter((k) => algOfJwk(k, alg) === alg);
  const ordered = kid
    ? [...matching.filter((k) => k.kid === kid), ...matching.filter((k) => k.kid !== kid)]
    : matching;
  return { alg, keys: ordered };
}
