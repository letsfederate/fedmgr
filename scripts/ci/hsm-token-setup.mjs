// Prepare a SoftHSM token for the kms HSM tests: the EC P-256 key pair that
// pkcs11.test.mjs expects (label from PKCS11_KEY_LABEL, default kms-test-key).
// The ML-DSA tests make and remove their own keys. The token itself is made
// with softhsm2-util before this runs.
//   node scripts/ci/hsm-token-setup.mjs <libsofthsm2.so> <user pin>
import { createRequire } from "node:module";

const [lib, pin] = process.argv.slice(2);
if (!lib || !pin) throw new Error("usage: hsm-token-setup.mjs <libsofthsm2.so> <user pin>");
const require = createRequire(new URL("../../packages/kms/package.json", import.meta.url));
const pkcs11js = require("pkcs11js");
const label = process.env.PKCS11_KEY_LABEL ?? "kms-test-key";

const p11 = new pkcs11js.PKCS11();
p11.load(lib);
p11.C_Initialize();
try {
  const slot = p11.C_GetSlotList(true)[0];
  const s = p11.C_OpenSession(slot, pkcs11js.CKF_SERIAL_SESSION | pkcs11js.CKF_RW_SESSION);
  p11.C_Login(s, pkcs11js.CKU_USER, pin);
  const P256 = Buffer.from("06082a8648ce3d030107", "hex");
  p11.C_GenerateKeyPair(s, { mechanism: pkcs11js.CKM_EC_KEY_PAIR_GEN },
    [
      { type: pkcs11js.CKA_CLASS, value: pkcs11js.CKO_PUBLIC_KEY },
      { type: pkcs11js.CKA_KEY_TYPE, value: pkcs11js.CKK_EC },
      { type: pkcs11js.CKA_TOKEN, value: true },
      { type: pkcs11js.CKA_VERIFY, value: true },
      { type: pkcs11js.CKA_LABEL, value: label },
      { type: pkcs11js.CKA_EC_PARAMS, value: P256 },
    ],
    [
      { type: pkcs11js.CKA_CLASS, value: pkcs11js.CKO_PRIVATE_KEY },
      { type: pkcs11js.CKA_KEY_TYPE, value: pkcs11js.CKK_EC },
      { type: pkcs11js.CKA_TOKEN, value: true },
      { type: pkcs11js.CKA_PRIVATE, value: true },
      { type: pkcs11js.CKA_SENSITIVE, value: true },
      { type: pkcs11js.CKA_SIGN, value: true },
      { type: pkcs11js.CKA_LABEL, value: label },
    ]);
  const mechs = p11.C_GetMechanismList(slot);
  console.log(`EC P-256 key '${label}' created; CKM_ML_DSA advertised: ${mechs.includes(0x1d)}`);
  p11.C_Logout(s);
  p11.C_CloseSession(s);
} finally {
  p11.C_Finalize();
}
