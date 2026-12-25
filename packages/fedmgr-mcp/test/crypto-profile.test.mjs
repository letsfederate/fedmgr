/**
 * Under the default pqc crypto profile, fedmgr-mcp's local trust circle mints
 * ML-DSA-65 keys and validates end to end; RS256 (OpenBao Transit) is refused.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { provisionMcpTrustCircle, validateMcpInvocation } from "../dist/openid-ops.js";
import { EphemeralKeyProvider, OpenBaoTransitProvider, MemoryOpenBaoTransitClient } from "@letsfederate/kms";

test("default pqc profile: an ML-DSA-65 trust circle validates end to end", async () => {
  const saved = process.env.FEDMGR_CRYPTO_PROFILE;
  delete process.env.FEDMGR_CRYPTO_PROFILE;
  try {
    const ta = new EphemeralKeyProvider();
    const circle = await provisionMcpTrustCircle({
      trustAnchorEntityId: "https://ta.example",
      trustAnchorKms: ta,
      issuerBase: "https://fedmgr.local",
      endpointBase: "https://mcp.local",
      subject: "claude-code",
      mcpCount: 1,
      entityKmsFactory: () => new EphemeralKeyProvider(),
    });
    const [reg] = circle.registrations;
    const v = await validateMcpInvocation({
      trustAnchorJwks: await ta.jwks(),
      entityStatement: reg.entityStatement,
      subordinateStatement: reg.subordinateStatement,
      invocationToken: circle.invocationToken,
      endpoint: reg.endpoint,
    });
    assert.equal(v.trusted, true, JSON.stringify(v));
    assert.equal((await ta.jwks()).keys[0].alg, "ML-DSA-65");

    const rsa = new OpenBaoTransitProvider({ issuer: "https://ta.example", client: new MemoryOpenBaoTransitClient() });
    await assert.rejects(rsa.signJwt({ a: 1 }), /Transit has no ML-DSA/);
  } finally {
    if (saved === undefined) delete process.env.FEDMGR_CRYPTO_PROFILE;
    else process.env.FEDMGR_CRYPTO_PROFILE = saved;
  }
});
