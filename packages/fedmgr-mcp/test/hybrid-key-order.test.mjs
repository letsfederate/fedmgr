/**
 * Codex review (Dec 28), P1: validateMcpInvocation picked keys[0] for the TA and
 * the subject. With a hybrid or rotated key set, the right key may be second.
 */
process.env.FEDMGR_CRYPTO_PROFILE ??= "transition"; // hybrid sets mix EC and ML-DSA

import test from "node:test";
import assert from "node:assert/strict";
import { EphemeralKeyProvider } from "@letsfederate/kms";
import { provisionMcpTrustCircle, validateMcpInvocation } from "../dist/openid-ops.js";

const TA = "https://ta.local";

async function circle(taAlg) {
  const ta = new EphemeralKeyProvider({ alg: taAlg });
  const c = await provisionMcpTrustCircle({
    trustAnchorEntityId: TA,
    trustAnchorKms: ta,
    issuerBase: "https://fedmgr.local",
    endpointBase: "https://mcp.local",
    subject: "claude-code:test",
    mcpCount: 1,
    entityKmsFactory: () => new EphemeralKeyProvider({ alg: "ML-DSA-44" }),
  });
  return { c, taKeys: (await ta.jwks()).keys };
}

for (const [taAlg, otherAlg] of [["ML-DSA-65", "ES256"], ["ES256", "ML-DSA-65"]]) {
  test(`TA signs ${taAlg}; the ${otherAlg} key listed first doesn't matter`, async () => {
    const { c, taKeys } = await circle(taAlg);
    const decoy = (await new EphemeralKeyProvider({ alg: otherAlg }).jwks()).keys[0];
    const reg = c.registrations[0];
    for (const keys of [[decoy, ...taKeys], [...taKeys, decoy]]) {
      const r = await validateMcpInvocation({
        trustAnchorJwks: { keys },
        subordinateStatement: reg.subordinateStatement,
        entityStatement: reg.entityStatement,
        invocationToken: c.invocationToken,
        endpoint: reg.endpoint,
      });
      assert.equal(r.trusted, true, JSON.stringify(r));
    }
  });
}

test("a same-alg key that didn't sign is skipped, not fatal (rotation)", async () => {
  const { c, taKeys } = await circle("ML-DSA-65");
  const retired = (await new EphemeralKeyProvider({ alg: "ML-DSA-65" }).jwks()).keys[0];
  const reg = c.registrations[0];
  const r = await validateMcpInvocation({
    trustAnchorJwks: { keys: [retired, ...taKeys] },
    subordinateStatement: reg.subordinateStatement,
    entityStatement: reg.entityStatement,
    invocationToken: c.invocationToken,
    endpoint: reg.endpoint,
  });
  assert.equal(r.trusted, true, JSON.stringify(r));
});

test("only a non-signing key: trusted:false, no throw", async () => {
  const { c } = await circle("ML-DSA-65");
  const stranger = (await new EphemeralKeyProvider({ alg: "ML-DSA-65" }).jwks()).keys[0];
  const reg = c.registrations[0];
  const r = await validateMcpInvocation({
    trustAnchorJwks: { keys: [stranger] },
    subordinateStatement: reg.subordinateStatement,
    entityStatement: reg.entityStatement,
    invocationToken: c.invocationToken,
    endpoint: reg.endpoint,
  });
  assert.equal(r.trusted, false);
  assert.equal(r.checks.subordinateSignatureValid, false);
});
