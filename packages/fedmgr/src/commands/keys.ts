/**
 * fedmgr keys — key management subcommands
 *
 * keys init softkms [--dir <path>] [--alg <alg>] [--force]
 *   Mints a signing key pair with Node (no step CLI needed). The alg defaults
 *   to the crypto profile (FEDMGR_CRYPTO_PROFILE): ML-DSA-65 under the default
 *   `pqc` profile, ES512 under `legacy`. The private JWK is written ONLY as a
 *   PBES2-encrypted JWE (PBES2-HS512+A256KW / A256GCM); never plaintext.
 *
 * keys decrypt [--dir <path>] [--out <file>]
 *   Decrypts the private JWE to a 0600 file (default: a tmpfs path) for
 *   SoftKMS to read at startup. Also reads step-cli JWEs (EC keys).
 */
import { type Command } from "commander";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import {
  SUPPORTED_JWS_ALGS,
  cryptoProfileFromEnv,
  defaultSigningAlg,
  generateSigningKeyPair,
  encryptPrivateJwk,
  decryptPrivateJwk,
  type SupportedJwsAlg,
} from "@letsfederate/kms";

const DEFAULT_KEYS_DIR = "services/tmi-server/keys";

export function registerKeysCommands(program: Command): void {
  const keys = program.command("keys").description("Key management operations");

  const init = keys
    .command("init")
    .description("Initialize a new signing key pair");

  init
    .command("softkms")
    .description(
      "Mint a signing key pair (default alg from FEDMGR_CRYPTO_PROFILE: ML-DSA-65 under pqc); private key encrypted at rest"
    )
    .option("--dir <path>", "Directory to write keys into", DEFAULT_KEYS_DIR)
    .option("--alg <alg>", `Signing alg (${SUPPORTED_JWS_ALGS.join(", ")})`)
    .option("--name <prefix>", "File name prefix (<prefix>.pub.jwk / <prefix>.priv.jwe)", "tmi")
    .option("--force", "Overwrite existing keys", false)
    .action(async (opts: { dir: string; alg?: string; name: string; force: boolean }) => {
      const profile = cryptoProfileFromEnv();
      const alg = (opts.alg ?? defaultSigningAlg(profile)) as SupportedJwsAlg;
      if (!(SUPPORTED_JWS_ALGS as readonly string[]).includes(alg)) {
        process.stderr.write(`[keys init] unsupported --alg ${alg} (use ${SUPPORTED_JWS_ALGS.join(", ")})\n`);
        process.exit(1);
      }

      const keysDir = path.resolve(opts.dir);
      const passFile = path.join(keysDir, ".pass");
      const pubJwk = path.join(keysDir, `${opts.name}.pub.jwk`);
      const privJwe = path.join(keysDir, `${opts.name}.priv.jwe`);

      if (!opts.force && fs.existsSync(privJwe)) {
        process.stderr.write(`[keys init] Keys already exist at ${keysDir}. Use --force to overwrite.\n`);
        process.exit(1);
      }

      fs.mkdirSync(keysDir, { recursive: true });

      if (!fs.existsSync(passFile)) {
        fs.writeFileSync(passFile, crypto.randomBytes(32).toString("base64"), { mode: 0o600 });
        process.stdout.write(`[keys init] Generated passphrase at ${passFile}\n`);
      }
      const pass = fs.readFileSync(passFile, "utf8").trim();

      process.stdout.write(`[keys init] Minting ${alg} key pair (crypto profile: ${profile})...\n`);
      const kp = await generateSigningKeyPair(alg);
      fs.writeFileSync(pubJwk, JSON.stringify(kp.publicJwk, null, 2) + "\n", { mode: 0o644 });
      fs.writeFileSync(privJwe, (await encryptPrivateJwk(kp.privateJwk, pass)) + "\n", { mode: 0o600 });

      process.stdout.write(
        `\n[keys init] Keys created in ${keysDir}:\n` +
          `  Public JWK:     ${pubJwk}  (${alg}, kid ${String(kp.publicJwk.kid)})\n` +
          `  Encrypted priv: ${privJwe}  (PBES2-HS512+A256KW)\n` +
          `  Passphrase:     ${passFile} (chmod 600 — do not commit)\n`
      );
    });

  keys
    .command("decrypt")
    .description("Decrypt the PBES2 private JWE to a 0600 file (tmpfs by default) for SoftKMS")
    .option("--dir <path>", "Keys directory", DEFAULT_KEYS_DIR)
    .option("--name <prefix>", "File name prefix", "tmi")
    .option("--out <file>", "Output path (default /dev/shm/<prefix>-<random>.priv.jwk)")
    .action(async (opts: { dir: string; name: string; out?: string }) => {
      const keysDir = path.resolve(opts.dir);
      const pass = fs.readFileSync(path.join(keysDir, ".pass"), "utf8").trim();
      const jwe = fs.readFileSync(path.join(keysDir, `${opts.name}.priv.jwe`), "utf8");
      const jwk = await decryptPrivateJwk(jwe, pass);
      const shm = fs.existsSync("/dev/shm") ? "/dev/shm" : "/tmp";
      const out = opts.out ?? path.join(shm, `${opts.name}-${crypto.randomBytes(4).toString("hex")}.priv.jwk`);
      fs.writeFileSync(out, JSON.stringify(jwk), { mode: 0o600 });
      process.stdout.write(out + "\n");
    });
}
