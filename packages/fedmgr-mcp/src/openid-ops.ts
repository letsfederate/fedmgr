/**
 * MCP-native OpenID Federation operations.
 *
 * Ontology for humans and LLM agents:
 * - Trust Anchor (TA): entity that signs subordinate statements.
 * - MCP entity: an MCP server represented as an OpenID Federation subordinate.
 * - Entity statement: self-signed JWT at /.well-known/openid-federation.
 * - Subordinate statement: TA-signed JWT returned by federation_fetch.
 * - Invocation token: runtime authorization JWT whose `aud` enumerates MCP
 *   endpoints a harness may connect to after federation trust succeeds.
 *
 * Spec mapping:
 * - Uses @letsfederate/ta-server federation helpers for OpenID Federation
 *   entity/subordinate statement semantics.
 * - Keeps MCP endpoint authorization outside entity statements so OIDF trust
 *   metadata and runtime invocation authorization remain separate layers.
 */
import { createHash } from "node:crypto";
import { importJWK, jwtVerify, type JWK } from "jose";
import { acceptedJwsAlgs, cryptoProfileFromEnv, selectVerificationKeys } from "@letsfederate/kms";
import { type KeyProvider } from "@letsfederate/kms";
import { signEntityStatement } from "@letsfederate/ta-server/federation/entity-statements";
import { signSubordinateStatement } from "@letsfederate/ta-server/federation/subordinate-statements";

export const MCP_TRUST_MARK_ID = "https://letsfederate.dev/trust-mark/mcp-server/v1";

function nowSeconds(): number {
  return Math.floor(Date.now() / 1000);
}

function stableKid(value: string): string {
  return createHash("sha256").update(value).digest("base64url").slice(0, 16);
}

export type McpEntityRegistration = {
  mcpId: string;
  entityId: string;
  endpoint: string;
  jwks: { keys: JWK[] };
  metadata: Record<string, unknown>;
  entityStatement: string;
  subordinateStatement: string;
};

export type TrustCircle = {
  trustAnchor: string;
  registrations: McpEntityRegistration[];
  invocationToken: string;
  audiences: string[];
};

export function mcpServerMetadata(opts: {
  displayName: string;
  endpoint: string;
  trustMarks?: string[];
}): Record<string, unknown> {
  return {
    federation_entity: {
      organization_name: opts.displayName,
      trust_marks: opts.trustMarks ?? [MCP_TRUST_MARK_ID],
    },
    mcp_server: {
      endpoint: opts.endpoint,
      transports: ["http"],
      capabilities: ["tools", "resources"],
      trust_policy: {
        required_trust_marks: opts.trustMarks ?? [MCP_TRUST_MARK_ID],
      },
    },
  };
}

export async function registerMcpEntity(opts: {
  trustAnchorEntityId: string;
  trustAnchorKms: KeyProvider;
  entityKms: KeyProvider;
  entityId: string;
  mcpId: string;
  endpoint: string;
  displayName?: string;
  ttlSeconds?: number;
}): Promise<McpEntityRegistration> {
  const jwks = await opts.entityKms.jwks();
  const metadata = mcpServerMetadata({
    displayName: opts.displayName ?? opts.mcpId,
    endpoint: opts.endpoint,
  });
  const entityStatement = await signEntityStatement(
    {
      entityId: opts.entityId,
      authorityHints: [opts.trustAnchorEntityId],
      ttlSeconds: opts.ttlSeconds,
      metadata,
    },
    opts.entityKms
  );
  const subordinateStatement = await signSubordinateStatement(
    {
      issuerEntityId: opts.trustAnchorEntityId,
      subjectEntityId: opts.entityId,
      subjectJwks: jwks,
      subjectMetadata: metadata,
      ttlSeconds: opts.ttlSeconds,
    },
    opts.trustAnchorKms
  );
  return {
    mcpId: opts.mcpId,
    entityId: opts.entityId,
    endpoint: opts.endpoint,
    jwks,
    metadata,
    entityStatement,
    subordinateStatement,
  };
}

export async function issueMcpInvocationToken(opts: {
  issuer: string;
  subject: string;
  audiences: string[];
  kms: KeyProvider;
  ttlSeconds?: number;
  trustMarks?: string[];
}): Promise<string> {
  if (opts.audiences.length === 0) {
    throw new Error("audiences must enumerate at least one MCP endpoint");
  }
  const now = nowSeconds();
  return opts.kms.signJwt({
    iss: opts.issuer,
    sub: opts.subject,
    aud: opts.audiences,
    iat: now,
    exp: now + (opts.ttlSeconds ?? 3600),
    scope: "mcp.invoke",
    trust_marks: opts.trustMarks ?? [MCP_TRUST_MARK_ID],
  });
}

export async function provisionMcpTrustCircle(opts: {
  trustAnchorEntityId: string;
  trustAnchorKms: KeyProvider;
  entityKmsFactory: (mcpId: string) => KeyProvider;
  issuerBase: string;
  endpointBase: string;
  subject: string;
  mcpCount: number;
}): Promise<TrustCircle> {
  const registrations: McpEntityRegistration[] = [];
  const issuerBase = opts.issuerBase.replace(/\/+$/, "");
  const endpointBase = opts.endpointBase.replace(/\/+$/, "");
  for (let i = 1; i <= opts.mcpCount; i += 1) {
    const mcpId = `mcp-${i}`;
    registrations.push(await registerMcpEntity({
      trustAnchorEntityId: opts.trustAnchorEntityId,
      trustAnchorKms: opts.trustAnchorKms,
      entityKms: opts.entityKmsFactory(mcpId),
      entityId: `${issuerBase}/mcp/${mcpId}`,
      mcpId,
      endpoint: `${endpointBase}/${mcpId}`,
      displayName: `MCP Server ${i}`,
    }));
  }
  const audiences = registrations.map((registration) => registration.endpoint);
  const invocationToken = await issueMcpInvocationToken({
    issuer: opts.trustAnchorEntityId,
    subject: opts.subject,
    audiences,
    kms: opts.trustAnchorKms,
  });
  return { trustAnchor: opts.trustAnchorEntityId, registrations, invocationToken, audiences };
}

/**
 * Algs this verifier accepts: the crypto profile's set (ML-DSA only under the
 * default pqc profile), plus RS256 outside pqc for the OpenBao Transit path,
 * which has no ML-DSA signing yet (review Finding #5).
 */
function verifyAlgs(): string[] {
  const profile = cryptoProfileFromEnv();
  return [...acceptedJwsAlgs(profile), ...(profile === "pqc" ? [] : ["RS256"])];
}

/**
 * Verify `jws` against a key set: only keys whose alg equals the header alg
 * are tried, a matching kid first. A key that fails only on the signature is
 * skipped; any other failure (claims, expiry) is reported at once. Never picks
 * "the first key" (hybrid and rotated key sets verify in any order).
 */
async function verifyWithKeySet(
  jws: string,
  keys: readonly JWK[] | undefined,
  options: Parameters<typeof jwtVerify>[2],
  what: string,
) {
  if (!keys || keys.length === 0) throw new Error(`${what}: key set is empty`);
  const { alg, keys: candidates } = selectVerificationKeys(keys, jws);
  if (candidates.length === 0) throw new Error(`${what}: no key for alg ${alg}`);
  let lastErr: unknown;
  for (const jwk of candidates) {
    try {
      return await jwtVerify(jws, await importJWK(jwk, alg), options);
    } catch (err) {
      lastErr = err;
      if ((err as { code?: string }).code === "ERR_JWS_SIGNATURE_VERIFICATION_FAILED") continue;
      throw err;
    }
  }
  throw lastErr;
}

/**
 * Validate that an MCP invocation is admissible against the trust fabric.
 *
 * INVARIANT: returns a verdict for every well-formed input; only programmer
 * error throws. Malformed / invalid / tampered input ⇒
 * `{ trusted:false, checks, error }` — the validator must never propagate a
 * thrown exception to its caller (review Finding #8).
 *
 * `trusted` is the conjunction of five INDEPENDENT checks, each surfaced in
 * `checks` for diagnostics:
 *   1. subordinateSignatureValid  — the TA actually signed the subordinate stmt
 *   2. entitySelfStatementValid   — the subject signed its own entity config
 *   3. invocationSignatureValid   — the TA/issuer signed the invocation token
 *   4. invocationAudienceValid    — the target endpoint is in the token's `aud`
 *   5. requiredTrustMarkPresent   — the required mark is in the token (see #1)
 */
export async function validateMcpInvocation(opts: {
  trustAnchorJwks: { keys: JWK[] };
  subordinateStatement: string;
  entityStatement: string;
  invocationToken: string;
  endpoint: string;
  requiredTrustMark?: string;
}): Promise<{
  trusted: boolean;
  entityId: string | null;
  endpoint: string;
  checks: Record<string, boolean>;
  error?: string;
}> {
  const required = opts.requiredTrustMark ?? MCP_TRUST_MARK_ID;
  const checks: Record<string, boolean> = {
    subordinateSignatureValid: false,
    entitySelfStatementValid: false,
    invocationSignatureValid: false,
    invocationAudienceValid: false,
    requiredTrustMarkPresent: false,
  };
  let entityId: string | null = null;

  try {
    // 1. Trust Anchor key. SECURITY (#8): guard the array access rather than
    //    dereferencing keys[0] on a possibly-empty/absent array.
    //    Keys are picked per token by header alg and kid (hybrid/rotated sets).
    const taKeys = opts.trustAnchorJwks?.keys;
    if (!taKeys || taKeys.length === 0) throw new Error("trust anchor JWKS has no keys");

    // 2. Subordinate statement: the TA vouches for the subject's keys + metadata.
    //    SPEC: OIDF Subordinate Statements — these carry no `aud`. Audience
    //    binding is enforced on the invocation token below, NOT here. The prior
    //    `audience`-then-`.catch(retry)` pattern was a no-op that masked intent
    //    (review Finding #4).
    const subordinate = await verifyWithKeySet(opts.subordinateStatement, taKeys, { algorithms: verifyAlgs() }, "subordinate statement");
    checks.subordinateSignatureValid = true;

    // 3. Subject key from the subordinate (#8 guard before dereference).
    const subjectKeys = (subordinate.payload["jwks"] as { keys?: JWK[] } | undefined)?.keys;
    if (!subjectKeys || subjectKeys.length === 0) throw new Error("subordinate statement has no subject jwks");

    // 4. Entity self-statement: the subject signs its own configuration
    //    (iss === sub === the subject entity id).
    const subjectEntityId = subordinate.payload.sub as string;
    const entity = await verifyWithKeySet(opts.entityStatement, subjectKeys, {
      algorithms: verifyAlgs(),
      issuer: subjectEntityId,
      subject: subjectEntityId,
    }, "entity statement");
    checks.entitySelfStatementValid = true;
    entityId = (entity.payload.sub as string | undefined) ?? null;

    // 5. Invocation token: issued by the TA/issuer. Verify signature + issuer
    //    here; evaluate audience as a CHECK (not a hard `audience:` assertion)
    //    so a mismatch yields a verdict instead of a thrown error (#4, #8).
    const access = await verifyWithKeySet(opts.invocationToken, taKeys, {
      algorithms: verifyAlgs(),
      issuer: subordinate.payload.iss as string,
    }, "invocation token");
    checks.invocationSignatureValid = true;
    const aud = access.payload.aud;
    checks.invocationAudienceValid = Array.isArray(aud)
      ? aud.includes(opts.endpoint)
      : aud === opts.endpoint;

    // 6. SECURITY (#1): the required trust mark must be present in the ISSUED
    //    invocation JWT — the token the relying party is actually presented —
    //    not merely asserted in the TA's subordinate metadata. Gating on
    //    subordinate metadata let a token with no marks pass.
    //    SPEC: OIDF Trust Marks.
    const marks = access.payload["trust_marks"];
    const invocationMarks = Array.isArray(marks) ? marks.map((m) => String(m)) : [];
    checks.requiredTrustMarkPresent = invocationMarks.includes(required);

    const trusted =
      checks.subordinateSignatureValid &&
      checks.entitySelfStatementValid &&
      checks.invocationSignatureValid &&
      checks.invocationAudienceValid &&
      checks.requiredTrustMarkPresent;

    return { trusted, entityId, endpoint: opts.endpoint, checks };
  } catch (err) {
    // INVARIANT: fail closed — any verification error is a denial, surfaced via
    // `error` for diagnostics, never propagated as a throw.
    return {
      trusted: false,
      entityId,
      endpoint: opts.endpoint,
      checks,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export function mcpKeyName(mcpId: string): string {
  return `fedmgr-mcp-${stableKid(mcpId)}`;
}
