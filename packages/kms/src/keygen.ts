/**
 * Key generation and at-rest encryption without step-cli.
 *
 * step-cli cannot mint ML-DSA (AKP) JWKs, so fedmgr mints keys itself with
 * jose/WebCrypto and keeps the same at-rest policy: the private JWK only ever
 * hits disk as a PBES2-encrypted JWE (PBES2-HS512+A256KW / A256GCM), and the
 * public JWK is plaintext. Default alg follows the crypto profile.
 */
import {
  generateKeyPair,
  exportJWK,
  calculateJwkThumbprint,
  CompactEncrypt,
  compactDecrypt,
  flattenedDecrypt,
  type JWK,
} from "jose";
import { defaultSigningAlg } from "./crypto-profile.js";
import { jwsAlgForJwk, type SupportedJwsAlg, SUPPORTED_JWS_ALGS } from "./index.js";

export interface GeneratedKeyPair {
  alg: SupportedJwsAlg;
  publicJwk: JWK;
  privateJwk: JWK;
}

/** Mint a signing key pair (default alg from the crypto profile). */
export async function generateSigningKeyPair(
  alg: SupportedJwsAlg = defaultSigningAlg(),
): Promise<GeneratedKeyPair> {
  if (!(SUPPORTED_JWS_ALGS as readonly string[]).includes(alg)) {
    throw new Error(`unsupported alg ${alg} (supported: ${SUPPORTED_JWS_ALGS.join(", ")})`);
  }
  const { publicKey, privateKey } = await generateKeyPair(alg, { extractable: true });
  const publicJwk = { ...(await exportJWK(publicKey)), alg, use: "sig" } as JWK;
  publicJwk.kid = await calculateJwkThumbprint(publicJwk);
  const privateJwk = { ...(await exportJWK(privateKey)), alg, use: "sig", kid: publicJwk.kid } as JWK;
  jwsAlgForJwk(publicJwk); // coherence check
  return { alg, publicJwk, privateJwk };
}

const PBES2_ALG = "PBES2-HS512+A256KW";
export const PBES2_ITERATIONS = 600_000;

/** Encrypt a private JWK under a passphrase (compact PBES2 JWE). */
export async function encryptPrivateJwk(privateJwk: JWK, passphrase: string): Promise<string> {
  if (!passphrase) throw new Error("encryptPrivateJwk: empty passphrase");
  return new CompactEncrypt(new TextEncoder().encode(JSON.stringify(privateJwk)))
    .setProtectedHeader({ alg: PBES2_ALG, enc: "A256GCM", cty: "jwk+json" })
    // jose takes the PBES2 count from the key management parameters; a `p2c`
    // in the protected header input is ignored (it would silently use 2,048).
    .setKeyManagementParameters({ p2c: PBES2_ITERATIONS })
    .encrypt(new TextEncoder().encode(passphrase));
}

/**
 * Decrypt a PBES2 JWE (compact, or flattened JSON as some tools write) back to
 * the private JWK. Iteration counts up to 1,000,000 are accepted.
 */
export async function decryptPrivateJwk(jwe: string, passphrase: string): Promise<JWK> {
  const key = new TextEncoder().encode(passphrase);
  const opts = { keyManagementAlgorithms: ["PBES2-HS256+A128KW", "PBES2-HS384+A192KW", PBES2_ALG], maxPBES2Count: 1_000_000 };
  const text = jwe.trim();
  const { plaintext } = text.startsWith("{")
    ? await flattenedDecrypt(JSON.parse(text), key, opts)
    : await compactDecrypt(text, key, opts);
  return JSON.parse(new TextDecoder().decode(plaintext)) as JWK;
}
