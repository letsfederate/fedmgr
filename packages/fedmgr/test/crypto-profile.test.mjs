/**
 * fedmgr CLI and leaf keys follow FEDMGR_CRYPTO_PROFILE: ML-DSA-65 by default,
 * ES512 under legacy. `keys init softkms` mints without step-cli and writes
 * the private key only as a PBES2 JWE; `keys decrypt` reads it back.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { mintLeafKeypair } from "../dist/entity-config.js";

const BIN = new URL("../dist/bin.js", import.meta.url).pathname;
const run = (args, profile) =>
  execFileSync(process.execPath, [BIN, ...args], {
    env: { ...process.env, FEDMGR_CRYPTO_PROFILE: profile ?? "" },
    encoding: "utf8",
  });

test("mintLeafKeypair follows the profile", async () => {
  const saved = process.env.FEDMGR_CRYPTO_PROFILE;
  try {
    delete process.env.FEDMGR_CRYPTO_PROFILE;
    assert.equal((await mintLeafKeypair()).publicJwk.alg, "ML-DSA-65");
    process.env.FEDMGR_CRYPTO_PROFILE = "legacy";
    assert.equal((await mintLeafKeypair()).publicJwk.alg, "ES512");
  } finally {
    if (saved === undefined) delete process.env.FEDMGR_CRYPTO_PROFILE;
    else process.env.FEDMGR_CRYPTO_PROFILE = saved;
  }
});

test("keys init softkms: ML-DSA-65 by default, ES512 under legacy, decrypt round-trips", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "fedmgr-keys-"));
  try {
    run(["keys", "init", "softkms", "--dir", dir]);
    const pub = JSON.parse(fs.readFileSync(path.join(dir, "tmi.pub.jwk"), "utf8"));
    assert.equal(pub.alg, "ML-DSA-65");
    assert.equal(pub.priv, undefined);
    const jwe = fs.readFileSync(path.join(dir, "tmi.priv.jwe"), "utf8");
    assert.equal(jwe.trim().split(".").length, 5);
    assert.equal((fs.statSync(path.join(dir, "tmi.priv.jwe")).mode & 0o777).toString(8), "600");

    const out = path.join(dir, "plain.jwk");
    run(["keys", "decrypt", "--dir", dir, "--out", out]);
    const priv = JSON.parse(fs.readFileSync(out, "utf8"));
    assert.equal(priv.kty, "AKP");
    assert.equal(priv.kid, pub.kid);

    run(["keys", "init", "softkms", "--dir", dir, "--name", "ta", "--force"], "legacy");
    assert.equal(JSON.parse(fs.readFileSync(path.join(dir, "ta.pub.jwk"), "utf8")).alg, "ES512");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("a typo in FEDMGR_CRYPTO_PROFILE stops key minting", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "fedmgr-keys-"));
  try {
    assert.throws(() => run(["keys", "init", "softkms", "--dir", dir], "clasic"));
    assert.equal(fs.existsSync(path.join(dir, "tmi.priv.jwe")), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
