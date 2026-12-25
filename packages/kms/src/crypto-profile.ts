/**
 * Crypto profile — the one setting that decides which signature algorithms
 * fedmgr mints, signs with and accepts.
 *
 *   FEDMGR_CRYPTO_PROFILE=pqc         (default) new keys ML-DSA-65; sign and
 *                                     accept ML-DSA only.
 *   FEDMGR_CRYPTO_PROFILE=transition  new keys ML-DSA-65; sign with ML-DSA or
 *                                     existing EC keys; accept both. For
 *                                     federating with today's EC stacks.
 *   FEDMGR_CRYPTO_PROFILE=legacy      new keys ES512; sign and accept EC only.
 *                                     The pre-PQC behaviour, as an explicit opt-in.
 *
 * Unknown values fail closed (throw) rather than silently falling back: a
 * typo must never downgrade a deployment to classic crypto. The env is read at
 * call time, so a process (or test) that sets it before use is honoured.
 */
import { CLASSIC_JWS_ALGS, PQC_JWS_ALGS, type SupportedJwsAlg } from "./index.js";

export const CRYPTO_PROFILES = ["pqc", "transition", "legacy"] as const;
export type CryptoProfile = (typeof CRYPTO_PROFILES)[number];
export const DEFAULT_CRYPTO_PROFILE: CryptoProfile = "pqc";
export const CRYPTO_PROFILE_ENV = "FEDMGR_CRYPTO_PROFILE";

export class CryptoProfileError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CryptoProfileError";
  }
}

/** Parse a profile name; undefined/empty → the default (pqc). */
export function parseCryptoProfile(raw: string | undefined | null): CryptoProfile {
  const v = (raw ?? "").trim().toLowerCase();
  if (v === "") return DEFAULT_CRYPTO_PROFILE;
  if ((CRYPTO_PROFILES as readonly string[]).includes(v)) return v as CryptoProfile;
  throw new CryptoProfileError(
    `${CRYPTO_PROFILE_ENV}="${raw}" is not a crypto profile (use ${CRYPTO_PROFILES.join(", ")})`,
  );
}

/** The active profile from FEDMGR_CRYPTO_PROFILE (default pqc). */
export function cryptoProfileFromEnv(env: Record<string, string | undefined> = process.env): CryptoProfile {
  return parseCryptoProfile(env[CRYPTO_PROFILE_ENV]);
}

/** JWS algs a verifier accepts under a profile. */
export function acceptedJwsAlgs(profile: CryptoProfile = cryptoProfileFromEnv()): SupportedJwsAlg[] {
  switch (profile) {
    case "pqc":
      return [...PQC_JWS_ALGS];
    case "transition":
      return [...CLASSIC_JWS_ALGS, ...PQC_JWS_ALGS];
    case "legacy":
      return [...CLASSIC_JWS_ALGS];
  }
}

/** The alg for freshly minted keys under a profile. */
export function defaultSigningAlg(profile: CryptoProfile = cryptoProfileFromEnv()): SupportedJwsAlg {
  return profile === "legacy" ? "ES512" : "ML-DSA-65";
}

/**
 * Throw unless `alg` may be used to SIGN under the profile. Signing and
 * accepting use the same set: a pqc deployment refuses to sign with an
 * existing EC key instead of quietly emitting classic signatures.
 */
export function assertSigningAlgAllowed(
  alg: string,
  profile: CryptoProfile = cryptoProfileFromEnv(),
  who = "signer",
): void {
  if (!(acceptedJwsAlgs(profile) as string[]).includes(alg)) {
    const hint =
      profile === "pqc"
        ? `rotate to an ML-DSA key, or set ${CRYPTO_PROFILE_ENV}=transition (or legacy) to keep signing with classic keys`
        : `set ${CRYPTO_PROFILE_ENV} to a profile that allows ${alg}`;
    throw new CryptoProfileError(`${who}: ${alg} is not allowed under crypto profile "${profile}" — ${hint}`);
  }
}
