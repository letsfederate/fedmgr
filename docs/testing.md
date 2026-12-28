# Testing

How fedmgr is tested, how to run each layer, and what "green" means. Last refreshed 2026-12-25, on Node 24.

## 1. The layers

| Layer | What it proves | Command | Needs |
|---|---|---|---|
| **Structure guards** | Repo shape: workspaces, no package depends on a service, Dockerfiles in SSC reach, durable lab state, no tracked private keys | `npm run test:structure` | Node |
| **Package tests** | Each workspace's unit and in-process integration tests (`node:test`) | `npm test` | Node |
| **HSM tests** | `Pkcs11Provider` against a real PKCS#11 token | `npm run test:hsm -w @letsfederate/kms` | SoftHSM2 + `pkcs11js` (§4) |
| **HSM ML-DSA tests** | `Pkcs11Provider` with ML-DSA-44/65/87 keys on a PKCS#11 3.2 token, plus an HSM-held PQC chain through oidf-verify | `npm run test:hsm:mldsa -w @letsfederate/kms` | SoftHSMv2 >= 2.7 built `--enable-mldsa` (see `docs/design/pqc-trust-anchors.md`) |
| **Lab durability** | TA state survives `down` → `up` with real containers | `deploy/lab/verify-durability.sh` | Docker |
| **Supply-chain scan** | SSC gate: secrets, deps, IaC, Dockerfiles, SBOM | `npm run scan` | scanners (`SSC/scripts/install-sectools.sh`) |

`npm test` is the gate: CI runs the same tests on Node 24 and 26 (`.github/workflows/ci.yml`; Node 22 was dropped because
the default `pqc` crypto profile needs WebCrypto ML-DSA), through `scripts/ci/test-report.sh`, which writes a spec log
and JUnit XML per workspace. CI also runs the **HSM** and **HSM ML-DSA** layers in their own job, on SoftHSM built
with ML-DSA (`scripts/ci/build-softhsm-mldsa.sh`, cached), and fails unless exactly 13 HSM tests run with 0
skips and 0 failures.

**Evidence of every CI run:** each run's Summary page shows the per-workspace counts, and its artifacts
(`test-reports-node-24.x`, `test-reports-node-26.x`, `test-reports-hsm`, kept 90 days) hold the JUnit XML and spec logs.
The other layers are run by hand when the area they cover changes. The other layers are run by
hand when the area they cover changes.

## 2. Running the package tests

```bash
npm ci
npm test                                        # structure guards, then every workspace
npm test -w @letsfederate/oidf-verify           # one workspace
node --test packages/fedmgr/test/ca.test.mjs    # one file
node --test --test-name-pattern="currentDate" packages/oidf-verify/test/*.test.mjs   # filter by name
```

Each workspace's `test` script is `node --test test/*.test.mjs`. Packages with a `pretest` build themselves first, so
a stale `dist/` is not a source of false results.

**JUnit output**, when a tool wants it:

```bash
mkdir -p test-results
node --test --test-reporter=spec --test-reporter-destination=stdout \
     --test-reporter=junit --test-reporter-destination=test-results/oidf-verify.junit.xml \
     packages/oidf-verify/test/*.test.mjs
```

The generated files in `test-results/` are gitignored.

## 3. Current status (2026-12-28, Node 24.24, branch `feat/mldsa-pqc-anchors`, after the Codex review fixes)

Default crypto profile (`pqc`, `FEDMGR_CRYPTO_PROFILE` unset). Tests with classic EC fixtures opt into `transition`
on their first line.

| Workspace | Tests | Pass | Skip | Skip reason |
|---|---:|---:|---:|---|
| structure guards (`test/`) | 9 | 9 | 0 | |
| `@letsfederate/fedmgr` | 55 | 51 | 4 | `docker`, `syft`, `cosign`, `trivy` not available |
| `@letsfederate/fedmgr-mcp` | 42 | 42 | 0 | |
| `@letsfederate/fedvec` | 5 | 5 | 0 | |
| `@letsfederate/kms` | 60 | 47 | 13 | `SOFTHSM2_MODULE` (7) / `SOFTHSM2_MLDSA_MODULE` + `PKCS11_MLDSA_PIN` (6) not set |
| `@letsfederate/obs` | 8 | 8 | 0 | |
| `@letsfederate/oidf-verify` | 52 | 52 | 0 | |
| `@letsfederate/ssc-attest` | 10 | 10 | 0 | |
| `@letsfederate/ta-server` | 75 | 75 | 0 | |
| `@letsfederate/tmi-server` | 18 | 18 | 0 | |
| `@letsfederate/waypoint` | 35 | 35 | 0 | |
| `@letsfederate/site` | 26 | 26 | 0 | |
| **Total** | **395** | **378** | **17** | **0 failures** |

With SoftHSMv2 2.7 (`--enable-mldsa`, OpenSSL 3.6.5) configured, all 13 HSM tests run and pass, EC and ML-DSA,
with 0 skips. (Earlier counts of "14 of 15" included an empty placeholder test that only ever skipped; it was
removed.)

CI runs the HSM layers in a separate job; it does not run the lab or the SSC scan. In a rootless Docker
environment the `fedmgr` CA ownership test can fail (expected UID 1000, got 65534); that test and `ca.ts` are
unchanged from `main`, so it is an environment issue, not a PQC regression, and it is not covered here yet.

## 4. HSM tests (SoftHSM2)

`pkcs11js` is a native addon and a dependency of `@letsfederate/kms`; it needs a C toolchain to build. Without
`SOFTHSM2_MODULE` (EC tests) or `SOFTHSM2_MLDSA_MODULE` plus `PKCS11_MLDSA_PIN` (ML-DSA tests), the 13 HSM tests
skip locally and everything else runs. In CI the HSM job checks the JUnit report and requires exactly 13 executed,
0 failed and 0 skipped (`scripts/ci/check-junit.mjs`).

One-time setup (Debian/Ubuntu):

```bash
sudo apt-get install -y softhsm2 opensc
npm rebuild pkcs11js --foreground-scripts                # needs a C toolchain

mkdir -p ~/.softhsm2/tokens
printf 'directories.tokendir = %s\nobjectstore.backend = file\n' ~/.softhsm2/tokens > ~/.softhsm2/softhsm2.conf
export SOFTHSM2_CONF=~/.softhsm2/softhsm2.conf
export SOFTHSM2_MODULE=$(find /usr -name libsofthsm2.so 2>/dev/null | head -1)

softhsm2-util --init-token --free --label test-token --pin testpin --so-pin soadmin
pkcs11-tool --module "$SOFTHSM2_MODULE" --login --pin testpin \
  --keypairgen --key-type EC:prime256v1 --label kms-test-key --id 01
```

Run:

```bash
npm run test:hsm -w @letsfederate/kms      # PKCS11_PIN defaults to testpin, PKCS11_KEY_LABEL to kms-test-key
```

There is also a containerized path for hosts where Docker works normally: `deploy/lab/docker-compose.softhsm-test.yml`.
It fails inside devcontainers, because nested overlayfs mounts are not supported. Use the native setup there.

## 5. Lab and end-to-end tests

Bring the lab up first. Under rootless Docker, set `DOCKER_HOST` (see [dev/running.md](dev/running.md)).

```bash
deploy/lab/up.sh
deploy/lab/verify-durability.sh          # exit 0 = the TA db survived down → up
```

## 6. Conventions for writing tests

- **Runner:** `node:test` and `node:assert/strict` only. No Jest and no Babel.
- **Per-file temp directories.** `node --test` runs files in parallel. A file that writes to disk uses its own
  subdirectory (`test/.tmp/<file-name>/`), never a shared one. `.tmp/` is gitignored.
- **Keys and fixtures at module level.** Generate keys and sign fixtures with top-level `await`, not inside
  `test()` callbacks, so tests in one file cannot race on shared fixtures.
- **No network.** Chain and mark tests inject a `fetchFn` backed by an in-memory `Map<url, jwt>`. Tests that need
  a real server bind to `127.0.0.1` on port 0.
- **Time.** To test expiry, use `currentDate` (verifier) or sign with explicit `iat` and `exp`. Do not sleep. jose
  does not reject a future `iat`, so do not assert on that.
- **Guard optional tools with a skip that names them**, e.g. `{ skip: !process.env.SOFTHSM2_MODULE && "SOFTHSM2_MODULE not set" }`.
  A missing tool never fails the suite.
- **Trust chains go up through `authority_hints`, not `iss`.** Entity configurations are self-signed
  (`iss === sub`), so following `iss` loops.
- **Isolate CLI state.** CLI tests pass explicit temp paths to the code under test and never write under the real
  `$HOME`.

## 7. PKCS#11 gotchas (kms)

| Gotcha | Detail |
|---|---|
| Object classes | `CKO_PUBLIC_KEY = 2`, `CKO_PRIVATE_KEY = 3`. Swapping them finds nothing. |
| Template values | Pass plain numbers and strings to `pkcs11js`, not Buffers. A Buffer is silently ignored for numeric attributes. |
| `CKM_ECDSA` | Input is the **hash**, not the message. Output is raw `R‖S` (64 bytes for P-256), not DER, so it is ready for JWS. |
| No `CKM_ECDSA_SHA256` in SoftHSM2 | It throws `CKR_MECHANISM_INVALID`. Pre-hash in code and use `CKM_ECDSA`. |
| Repeated init/login | `CKR_CRYPTOKI_ALREADY_INITIALIZED` (401) and `CKR_USER_ALREADY_LOGGED_IN` (256) are per process. Catch them and continue. |
| `C_Sign` arity | `pkcs11js` needs 3 arguments: `C_Sign(session, data, Buffer.allocUnsafe(128))`. |
| Debug "no private key found" | `pkcs11-tool --module "$SOFTHSM2_MODULE" --login --pin "$PKCS11_PIN" --list-objects`, then check the label. |

## 8. CI

`.github/workflows/ci.yml` runs on pushes to `main`, `feat/**` and `fix/**`, and on PRs to `main`:

- **Package tests:** `npm ci`, build, then every workspace on Node 24 and 26 via
  `scripts/ci/test-report.sh`. JUnit and spec reports are kept as the
  `test-reports-node-*` artifacts for 90 days, and the run summary shows counts per workspace.
- **HSM tests:** builds OpenSSL 3.6 and SoftHSM2 with ML-DSA (cached), creates a token,
  and runs the EC and ML-DSA PKCS#11 tests. The job fails unless the JUnit report shows exactly 13 executed,
  0 failed and 0 skipped.
  Reports: `test-reports-hsm`.
- **Codex check (read-only):** after both test jobs, OpenAI's Codex reads the diff
  against `main` and this run's test reports, and checks them against the
  "Code Review Rules" in `AGENTS.md` (prompt: `.github/codex/verify-prompt.md`).
  It cannot edit files or reach the network. Its verdict goes to the run summary
  and the `codex-verdict` artifact, and the job fails unless the verdict is `PASS`.
  It is skipped, with a notice, until the `OPENAI_API_KEY` repository secret exists,
  and it never runs for PRs from forks. Each run uses paid OpenAI API credit.
  For a one-off check of a single claim, fill in `.github/codex/one-off-prompt.md`
  and run `codex exec - < .github/codex/one-off-prompt.md` from a checkout (read-only by default).
  For a full independent pass on the branch, use `.github/codex/release-pass-prompt.md`
  (`codex exec --sandbox workspace-write - < .github/codex/release-pass-prompt.md` so it can run the tests).
- **TypeScript type-check:** build on Node 22.
- **SBOM:** generated on `main` only, after the package tests pass.

Container builds, the SSC scan and releases have their own workflows (`containers.yml`, `daily-scan.yml`,
`release.yml`).
