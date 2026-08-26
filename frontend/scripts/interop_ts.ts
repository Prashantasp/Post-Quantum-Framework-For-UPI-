// Tier 2 of the differential harness: exchange real post-quantum artefacts with
// the Python implementation in both directions.
//
//   npx tsx scripts/interop_ts.ts <challenge.json> <response.json>
//
// Driven by scripts/verify_differential.py; not meant to be run by hand.

import fs from "fs";

import {
  DOMAIN,
  NobleCryptoProvider,
  b64d,
  b64e,
  compositeSign,
  compositeVerify,
  generateDeviceKeyPair,
  getSuite,
  wrapCredential,
} from "../lib/pqcrypto";

async function main(): Promise<void> {
  const [, , challengePath, responsePath] = process.argv;
  if (!challengePath || !responsePath) {
    console.error("usage: interop_ts.ts <challenge.json> <response.json>");
    process.exit(1);
  }

  const challenge = JSON.parse(fs.readFileSync(challengePath, "utf8"));
  const provider = new NobleCryptoProvider();
  const suite = getSuite(challenge.suite_id);
  const message = b64d(challenge.message_b64);
  const domain: string = challenge.domain;

  // ---- 1. verify the signature Python produced -------------------------- //
  const pythonPub = {
    ecdsa: b64d(challenge.python_pub_ecdsa_b64),
    mldsa: b64d(challenge.python_pub_mldsa_b64),
  };
  const pythonSigOk = compositeVerify(
    provider,
    pythonPub,
    suite,
    domain,
    message,
    b64d(challenge.python_signature_b64),
  );
  console.log(
    pythonSigOk
      ? "  [ok]   typescript verified a Python composite signature"
      : "  [FAIL] typescript could not verify the Python signature",
  );

  // ---- 2. produce artefacts for Python to check ------------------------- //
  const device = generateDeviceKeyPair(provider, suite);
  const tsSignature = compositeSign(device, suite, domain, message);

  const switchKem = {
    x25519: b64d(challenge.switch_kem_x25519_b64),
    mlkem: b64d(challenge.switch_kem_mlkem_b64),
  };
  const wrapped = await wrapCredential(
    provider,
    switchKem,
    suite,
    DOMAIN.KEY_ESTABLISHMENT,
    b64d(challenge.credential_b64),
    message,
    message,
  );

  fs.writeFileSync(
    responsePath,
    JSON.stringify({
      python_signature_verified: pythonSigOk,
      ts_pub_ecdsa_b64: b64e(device.publicKey.ecdsa),
      ts_pub_mldsa_b64: b64e(device.publicKey.mldsa),
      ts_signature_b64: b64e(tsSignature),
      wrapped_credential_b64: b64e(wrapped),
    }),
    "utf8",
  );

  if (!pythonSigOk) process.exit(1);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
