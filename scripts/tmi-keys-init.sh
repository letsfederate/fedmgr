#!/usr/bin/env bash
# scripts/tmi-keys-init.sh
#
# Generates an encrypted signing JWK pair for the TMI (or TA) server. The alg
# follows FEDMGR_CRYPTO_PROFILE (default pqc → ML-DSA-65; legacy → ES512);
# KEY_ALG overrides it. ML-DSA keys are minted by `fedmgr keys init` (Node);
# KEY_CURVE=<EC curve> keeps the old step-cli EC path.
#
# POLICY:
#   - Private key is NEVER stored as plaintext on disk.
#   - step CLI produces a PBES2-encrypted JWE for the private key.
#   - The passphrase is generated randomly and stored in keys/.pass (chmod 600).
#   - The public JWK is plaintext and safe to serve at /.well-known/jwks.json.
#
# Prerequisites:
#   - Node 24.7+ and a built repo (npm run build), or step CLI for KEY_CURVE
#
# Usage:
#   bash scripts/tmi-keys-init.sh [keys-dir]
#   Default keys-dir: services/tmi-server/keys

set -euo pipefail

KEYS_DIR="${1:-services/tmi-server/keys}"
PASS_FILE="${KEYS_DIR}/.pass"
PUB_JWK="${KEYS_DIR}/tmi.pub.jwk"
PRIV_JWE="${KEYS_DIR}/tmi.priv.jwe"

# Crypto profile (FEDMGR_CRYPTO_PROFILE, default pqc) picks the default alg:
# ML-DSA-65 under pqc/transition, ES512 under legacy. KEY_ALG overrides it.
# Back-compat: setting KEY_CURVE (an EC curve) without KEY_ALG keeps the old
# step-cli EC path.
PROFILE="${FEDMGR_CRYPTO_PROFILE:-pqc}"
if [[ -z "${KEY_ALG:-}" && -n "${KEY_CURVE:-}" ]]; then
  KEY_ALG="step-ec"
elif [[ -z "${KEY_ALG:-}" ]]; then
  if [[ "${PROFILE}" == "legacy" ]]; then KEY_ALG="ES512"; else KEY_ALG="ML-DSA-65"; fi
fi

mkdir -p "${KEYS_DIR}"

if [[ "${KEY_ALG}" == "step-ec" ]]; then
  # Check step CLI is available.
  if ! command -v step &>/dev/null; then
    echo "ERROR: 'step' CLI not found. Install from https://smallstep.com/docs/step-cli/" >&2
    exit 1
  fi
  # Generate passphrase if it doesn't exist.
  if [[ ! -f "${PASS_FILE}" ]]; then
    head -c 32 /dev/urandom | base64 >"${PASS_FILE}"
    chmod 600 "${PASS_FILE}"
    echo "Generated passphrase at ${PASS_FILE} (chmod 600)"
  fi
  # --password-file ensures the private JWK is PBES2-encrypted; no naked key.
  step crypto jwk create "${PUB_JWK}" "${PRIV_JWE}" \
    --kty EC --curve "${KEY_CURVE}" \
    --use sig \
    --password-file "${PASS_FILE}" \
    --no-password=false \
    --force
else
  # Node keygen (step-cli can't mint ML-DSA): same files, same at-rest policy.
  REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
  node "${REPO_ROOT}/packages/fedmgr/dist/bin.js" keys init softkms \
    --dir "${KEYS_DIR}" --name tmi --alg "${KEY_ALG}" --force
fi

chmod 600 "${PRIV_JWE}" "${PASS_FILE}"

echo ""
echo "Keys created:"
echo "  Public JWK:      ${PUB_JWK}"
echo "  Encrypted priv:  ${PRIV_JWE}  (PBES2, protected)"
echo "  Passphrase:      ${PASS_FILE} (chmod 600 — do not commit)"
echo ""
echo "To start tmi-server, first decrypt via:"
echo "  bash scripts/tmi-decrypt.sh"
echo "Then set:"
echo "  export TMI_PUBLIC_JWK=${PUB_JWK}"
echo "  export TMI_PRIVATE_JWK=/dev/shm/tmi.priv.jwk"
