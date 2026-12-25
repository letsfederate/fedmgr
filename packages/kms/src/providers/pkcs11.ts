/**
 * PKCS#11 KMS Provider
 *
 * Implements the KeyProvider interface using a PKCS#11 token (SoftHSM2,
 * YubiKey, Cloud HSM). Requires the `pkcs11js` npm package and a working
 * PKCS#11 library (e.g. SoftHSM2) installed on the host.
 *
 * Key policy:
 *   - Private key material never leaves the HSM.
 *   - signJwt() submits the signature operation to the token.
 *   - jwks() exports only public key material from the token.
 *
 * Algorithms (derived from the token key, never from config alone):
 *   - EC P-256 key (CKK_EC)      → ES256 via CKM_ECDSA over SHA-256(input).
 *   - ML-DSA key (CKK_ML_DSA)    → ML-DSA-44/65/87 by CKA_PARAMETER_SET, via
 *     CKM_ML_DSA (pure ML-DSA, empty context) over the raw signing input — no
 *     caller-side hashing, which is what JOSE ML-DSA (RFC 9964) specifies.
 *     Needs a PKCS#11 3.2 token, e.g. SoftHSMv2 >= 2.7 built --enable-mldsa
 *     against OpenSSL >= 3.5. Public key = CKA_VALUE (raw FIPS 204 encoding).
 *   `Pkcs11Config.algorithm`, if set, is an assertion: a mismatch with the
 *   token key fails closed instead of signing with an unexpected algorithm.
 *
 * ECDSA signature format:
 *   PKCS#11 C_Sign with CKM_ECDSA returns a DER-encoded ASN.1 SEQUENCE
 *   { r INTEGER, s INTEGER }. JWS RFC 7518 §3.4 requires a fixed-size
 *   raw R||S encoding (32 bytes each for P-256). This class performs the
 *   conversion without external dependencies via a minimal ASN.1 parser.
 *
 * Usage:
 *   const provider = new Pkcs11Provider({
 *     libraryPath: '/usr/lib/softhsm/libsofthsm2.so',
 *     slot: 0,
 *     pin: 'userpin',
 *     keyLabel: 'ta-signing-key',
 *     kid: 'ta-key-v1',
 *   });
 *
 * CI / test environments:
 *   Decision 2 — CI uses SoftKMS only. Tests that exercise this class are
 *   gated behind the SOFTHSM2_MODULE env var and will be skipped in CI.
 */

import { importJWK, type JWK, type JWTPayload } from "jose";
import { createHash } from "node:crypto";
import type { KeyProvider } from "../index.js";
import { assertSigningAlgAllowed, type CryptoProfile } from "../crypto-profile.js";

/** Algorithms this provider can drive on a token key. */
export type Pkcs11Alg = "ES256" | "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87";

// PKCS#11 3.2 constants (pkcs11js 2.1.x has no named constants for ML-DSA).
const CKA_KEY_TYPE = 0x100;
const CKA_VALUE = 0x11;
const CKA_PARAMETER_SET = 0x61d;
const CKK_EC = 0x3;
const CKK_ML_DSA = 0x4a;
const CKM_ML_DSA = 0x1d;
const ML_DSA_PARAMETER_SETS: Record<number, Pkcs11Alg> = {
  1: "ML-DSA-44", // CKP_ML_DSA_44
  2: "ML-DSA-65", // CKP_ML_DSA_65
  3: "ML-DSA-87", // CKP_ML_DSA_87
};
/** FIPS 204 sizes — sanity checks on what the token returns. */
const ML_DSA_SIZES: Record<string, { pub: number; sig: number }> = {
  "ML-DSA-44": { pub: 1312, sig: 2420 },
  "ML-DSA-65": { pub: 1952, sig: 3309 },
  "ML-DSA-87": { pub: 2592, sig: 4627 },
};

/** Read a CK_ULONG attribute (little-endian on every platform pkcs11js ships). */
function readUlong(buf: Buffer): number {
  if (buf.length >= 8) return Number(buf.readBigUInt64LE(0));
  return buf.readUInt32LE(0);
}

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

export type Pkcs11Config = {
  /** Filesystem path to the PKCS#11 shared library (e.g. libsofthsm2.so). */
  libraryPath: string;
  /** HSM slot index (default 0). */
  slot?: number;
  /** User PIN for the token. */
  pin: string;
  /** CKA_LABEL of the signing key pair to use (EC P-256 or ML-DSA). */
  keyLabel: string;
  /**
   * Optional assertion of the expected algorithm. The real alg is read from
   * the token key; if this is set and differs, the provider refuses to sign.
   */
  algorithm?: Pkcs11Alg;
  /** Crypto profile override (default: FEDMGR_CRYPTO_PROFILE, else pqc). */
  cryptoProfile?: CryptoProfile;
  /** Stable key identifier returned by kid() and used as the JWK kid. */
  kid?: string;
};

// ---------------------------------------------------------------------------
// ASN.1 DER helpers (no external deps)
// ---------------------------------------------------------------------------

/**
 * Parse a DER-encoded ECDSA signature (SEQUENCE { r INTEGER, s INTEGER })
 * and return a fixed-size raw R||S buffer suitable for JWS (RFC 7518 §3.4).
 *
 * For P-256, coordinateBytes = 32.
 */
function derEcdsaToRaw(der: Buffer, coordinateBytes = 32): Buffer {
  let offset = 0;

  if (der[offset++] !== 0x30) throw new Error("ECDSA DER: expected SEQUENCE tag");
  // skip length byte(s)
  let seqLen = der[offset++];
  if (seqLen & 0x80) {
    const lenBytes = seqLen & 0x7f;
    offset += lenBytes; // skip multi-byte length
  }

  function readInt(): Buffer {
    if (der[offset++] !== 0x02) throw new Error("ECDSA DER: expected INTEGER tag");
    let len = der[offset++];
    if (len & 0x80) {
      const lb = len & 0x7f;
      len = 0;
      for (let i = 0; i < lb; i++) len = (len << 8) | der[offset++];
    }
    const value = der.subarray(offset, offset + len);
    offset += len;
    return Buffer.from(value);
  }

  const rBuf = readInt();
  const sBuf = readInt();

  // Pad or trim to coordinateBytes (DER INTEGERs may have a leading 0x00 sign byte)
  const raw = Buffer.alloc(coordinateBytes * 2, 0);

  const rTrimmed = rBuf[0] === 0 ? rBuf.subarray(1) : rBuf;
  const sTrimmed = sBuf[0] === 0 ? sBuf.subarray(1) : sBuf;

  rTrimmed.copy(raw, coordinateBytes - rTrimmed.length);
  sTrimmed.copy(raw, coordinateBytes * 2 - sTrimmed.length);

  return raw;
}

// ---------------------------------------------------------------------------
// Pkcs11Provider
// ---------------------------------------------------------------------------

export class Pkcs11Provider implements KeyProvider {
  private readonly cfg: Pkcs11Config;
  private _pkcs11: unknown; // lazy-loaded pkcs11js instance
  private _session: unknown;
  private _cachedKid: string | undefined;
  private _cachedJwk: JWK | undefined;
  private _alg: Pkcs11Alg | undefined;

  constructor(config: Pkcs11Config) {
    this.cfg = config;
  }

  // -------------------------------------------------------------------------
  // KeyProvider interface
  // -------------------------------------------------------------------------

  async kid(): Promise<string> {
    if (this._cachedKid) return this._cachedKid;
    if (this.cfg.kid) {
      this._cachedKid = this.cfg.kid;
      return this._cachedKid;
    }
    // Use the key label as the kid when no explicit kid is configured
    this._cachedKid = this.cfg.keyLabel;
    return this._cachedKid;
  }

  async jwks(): Promise<{ keys: JWK[] }> {
    const jwk = await this._getPublicJwk();
    return { keys: [{ ...jwk, kid: await this.kid() }] };
  }

  /** The JWS alg this provider signs with (read from the token key). */
  async alg(): Promise<Pkcs11Alg> {
    await this._getPublicJwk();
    return this._alg!;
  }

  async signJwt(
    payload: JWTPayload,
    additionalHeader: Record<string, unknown> = {}
  ): Promise<string> {
    // The alg is a property of the HSM key, not config: _getPublicJwk() reads
    // CKA_KEY_TYPE / CKA_PARAMETER_SET and fails closed on anything else.
    const pubJwk = await this._getPublicJwk();
    const alg = this._alg!;
    assertSigningAlgAllowed(alg, this.cfg.cryptoProfile, "Pkcs11Provider");

    // jose's SignJWT.sign() is not interceptable, so we assemble the signing
    // input manually, call C_Sign, and reconstruct the compact JWS. `alg` is
    // spread LAST so a caller-supplied header can never relabel the signature.
    const header = {
      kid: await this.kid(),
      ...additionalHeader,
      alg,
    };

    const headerB64 = base64url(JSON.stringify(header));
    const payloadB64 = base64url(JSON.stringify(payload));
    const signingInput = `${headerB64}.${payloadB64}`;

    let rawSig: Buffer;
    if (alg === "ES256") {
      // PKCS#11 CKM_ECDSA signs the *hash* of the message (not the message
      // itself). Pre-compute SHA-256 of the signing input (RFC 7518 §3.4).
      // Output from CKM_ECDSA is raw R||S (32 bytes each = 64 bytes for P-256).
      const hash = createHash("sha256").update(signingInput).digest();
      rawSig = await this._pkcs11Sign(hash, 0x00001041 /* CKM_ECDSA */, 128);
      // Sanity: the public key must import as ES256.
      await importJWK(pubJwk, "ES256");
    } else {
      // Pure ML-DSA: the token signs the message itself (empty context).
      rawSig = await this._pkcs11Sign(Buffer.from(signingInput), CKM_ML_DSA, 8192);
      const want = ML_DSA_SIZES[alg]!.sig;
      if (rawSig.length !== want) {
        throw new Error(`Pkcs11Provider: ${alg} signature is ${rawSig.length} bytes, expected ${want}`);
      }
    }

    return `${signingInput}.${rawSig.toString("base64url")}`;
  }

  // -------------------------------------------------------------------------
  // Private helpers
  // -------------------------------------------------------------------------

  private async _initPkcs11(): Promise<void> {
    if (this._pkcs11 && this._session) return;

    // Lazy-load pkcs11js — will throw at runtime if not installed, which is
    // the correct behaviour for environments without a PKCS#11 library.
    let Pkcs11Js: { PKCS11: new () => unknown };
    try {
      // Dynamic import to allow the rest of the KMS package to work without
      // pkcs11js installed (per Decision 2 — CI uses SoftKMS only).
      Pkcs11Js = (await import("pkcs11js")) as { PKCS11: new () => unknown };
    } catch {
      throw new Error(
        "Pkcs11Provider: pkcs11js is not installed. " +
        "Install it with: npm install pkcs11js\n" +
        "For local dev/test use SoftKmsProvider instead (Decision 2)."
      );
    }

    const pkcs11 = new (Pkcs11Js as { PKCS11: new () => {
      load(lib: string): void;
      C_Initialize(): void;
      C_GetSlotList(present: boolean): number[];
      C_OpenSession(slot: number, flags: number): unknown;
      C_Login(session: unknown, userType: number, pin: string): void;
    } }).PKCS11();

    pkcs11.load(this.cfg.libraryPath);
    try {
      pkcs11.C_Initialize();
    } catch (err: unknown) {
      // CKR_CRYPTOKI_ALREADY_INITIALIZED (0x191 = 401): library already
      // initialised in this process (e.g. multiple providers in tests). Safe
      // to continue — the library is ready.
      const pkcs11Err = err as { code?: number };
      if (pkcs11Err.code !== 401) throw err;
    }

    const slots = pkcs11.C_GetSlotList(true);
    const slotIndex = this.cfg.slot ?? 0;
    if (slotIndex >= slots.length) {
      throw new Error(
        `Pkcs11Provider: slot ${slotIndex} not found. Available slots: ${slots.length}`
      );
    }

    // CKF_SERIAL_SESSION (0x4) | CKF_RW_SESSION (0x2) — RW required for login
    const CKF_SERIAL_SESSION = 0x00000004;
    const CKF_RW_SESSION = 0x00000002;
    const session = pkcs11.C_OpenSession(slots[slotIndex], CKF_SERIAL_SESSION | CKF_RW_SESSION);
    const CKU_USER = 1;
    try {
      pkcs11.C_Login(session, CKU_USER, this.cfg.pin);
    } catch (err: unknown) {
      // CKR_USER_ALREADY_LOGGED_IN (0x100 = 256): token's user is already
      // authenticated on another session in this process. The session we just
      // opened inherits that login state — safe to continue.
      const pkcs11Err = err as { code?: number };
      if (pkcs11Err.code !== 256) throw err;
    }

    this._pkcs11 = pkcs11;
    this._session = session;
  }

  private async _getPublicJwk(): Promise<JWK> {
    if (this._cachedJwk) return this._cachedJwk;
    await this._initPkcs11();

    // Find the public key object with the configured label
    const p11 = this._pkcs11 as {
      C_FindObjectsInit(session: unknown, template: unknown[]): void;
      C_FindObjects(session: unknown, max: number): unknown[];
      C_FindObjectsFinal(session: unknown): void;
      C_GetAttributeValue(session: unknown, obj: unknown, template: unknown[]): unknown[];
    };
    const CKO_PUBLIC_KEY = 2; // CKO_PUBLIC_KEY = 0x00000002
    const CKA_CLASS = 0;
    const CKA_LABEL = 3;
    const CKA_EC_POINT = 0x0181;
    const CKA_EC_PARAMS = 0x0180;

    // pkcs11js accepts plain numbers/strings; it marshals to the correct
    // CK_ULONG / UTF8String buffer internally.
    p11.C_FindObjectsInit(this._session, [
      { type: CKA_CLASS, value: CKO_PUBLIC_KEY },
      { type: CKA_LABEL, value: this.cfg.keyLabel },
    ]);
    const objs = p11.C_FindObjects(this._session, 1);
    p11.C_FindObjectsFinal(this._session);

    if (objs.length === 0) {
      throw new Error(
        `Pkcs11Provider: no public key found with label '${this.cfg.keyLabel}'`
      );
    }

    const [{ value: keyTypeBuf }] = p11.C_GetAttributeValue(this._session, objs[0], [
      { type: CKA_KEY_TYPE },
    ]) as Array<{ value: Buffer }>;
    const keyType = readUlong(keyTypeBuf);

    let jwk: JWK;
    let alg: Pkcs11Alg;
    if (keyType === CKK_ML_DSA) {
      const [{ value: pub }, { value: psBuf }] = p11.C_GetAttributeValue(this._session, objs[0], [
        { type: CKA_VALUE },
        { type: CKA_PARAMETER_SET },
      ]) as Array<{ value: Buffer }>;
      const ps = readUlong(psBuf);
      const mldsa = ML_DSA_PARAMETER_SETS[ps];
      if (!mldsa) throw new Error(`Pkcs11Provider: unknown ML-DSA parameter set ${ps}`);
      if (pub.length !== ML_DSA_SIZES[mldsa]!.pub) {
        throw new Error(`Pkcs11Provider: ${mldsa} public key is ${pub.length} bytes, expected ${ML_DSA_SIZES[mldsa]!.pub}`);
      }
      alg = mldsa;
      jwk = { kty: "AKP", alg, pub: pub.toString("base64url"), use: "sig" };
    } else if (keyType === CKK_EC) {
      const attrs = p11.C_GetAttributeValue(this._session, objs[0], [
        { type: CKA_EC_POINT },
        { type: CKA_EC_PARAMS },
      ]) as Array<{ value: Buffer }>;

      // EC_POINT is DER-encoded OCTET STRING wrapping the uncompressed point (04 || X || Y)
      // EC_PARAMS is the OID for the curve (P-256: 1.2.840.10045.3.1.7)
      const ecPointDer = attrs[0].value;
      // Strip the outer OCTET STRING tag (04) and length byte if present
      let point = ecPointDer;
      if (point[0] === 0x04 && point[1] === 0x41) {
        // OCTET STRING length prefix
        point = point.subarray(2);
      }
      // point should now be: 0x04 || X (32 bytes) || Y (32 bytes)
      if (point[0] !== 0x04 || point.length !== 65) {
        throw new Error("Pkcs11Provider: unexpected EC point format (only P-256 is supported)");
      }
      const x = point.subarray(1, 33).toString("base64url");
      const y = point.subarray(33, 65).toString("base64url");
      alg = "ES256";
      jwk = { kty: "EC", crv: "P-256", x, y, use: "sig", alg };
    } else {
      throw new Error(`Pkcs11Provider: unsupported key type 0x${keyType.toString(16)} for '${this.cfg.keyLabel}' (EC P-256 or ML-DSA only)`);
    }

    if (this.cfg.algorithm && this.cfg.algorithm !== alg) {
      throw new Error(
        `Pkcs11Provider: configured algorithm ${this.cfg.algorithm} does not match token key '${this.cfg.keyLabel}' (${alg})`
      );
    }
    this._alg = alg;
    this._cachedJwk = jwk;
    return jwk;
  }

  private async _pkcs11Sign(data: Buffer, mechanism: number, maxSigBytes: number): Promise<Buffer> {
    await this._initPkcs11();

    const p11 = this._pkcs11 as {
      C_FindObjectsInit(session: unknown, template: unknown[]): void;
      C_FindObjects(session: unknown, max: number): unknown[];
      C_FindObjectsFinal(session: unknown): void;
      C_SignInit(session: unknown, mechanism: unknown, key: unknown): void;
      // pkcs11js C_Sign(session, data, outputBuffer): fills outputBuffer and
      // returns a slice of it containing the actual signature bytes.
      C_Sign(session: unknown, data: Buffer, out: Buffer): Buffer;
    };

    const CKO_PRIVATE_KEY = 3; // CKO_PRIVATE_KEY = 0x00000003
    const CKA_CLASS = 0;
    const CKA_LABEL = 3;

    p11.C_FindObjectsInit(this._session, [
      { type: CKA_CLASS, value: CKO_PRIVATE_KEY },
      { type: CKA_LABEL, value: this.cfg.keyLabel },
    ]);
    const objs = p11.C_FindObjects(this._session, 1);
    p11.C_FindObjectsFinal(this._session);

    if (objs.length === 0) {
      throw new Error(
        `Pkcs11Provider: no private key found with label '${this.cfg.keyLabel}'`
      );
    }

    // CKM_ECDSA (0x1041): raw ECDSA — caller pre-hashes (ES256 semantics),
    // output raw R||S. CKM_ML_DSA (0x1D): pure ML-DSA over the message.
    p11.C_SignInit(this._session, { mechanism }, objs[0]);
    // pkcs11js C_Sign(session, data, outputBuffer): returns a slice of
    // outputBuffer containing exactly the signature bytes.
    return p11.C_Sign(this._session, data, Buffer.allocUnsafe(maxSigBytes));
  }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function base64url(s: string): string {
  return Buffer.from(s).toString("base64url");
}
