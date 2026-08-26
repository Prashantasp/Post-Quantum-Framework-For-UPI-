// Differential check: recompute every Python-generated vector in TypeScript.
//
//   cd frontend && npm run verify:vectors
//
// A mismatch here means a signature produced by the browser will not verify at
// the switch. Exits non-zero if anything diverges.

import fs from "fs";
import path from "path";

import { sha384 } from "@noble/hashes/sha512";
import { hkdf } from "@noble/hashes/hkdf";

import {
  b64d,
  b64e,
  bindStatement,
  concat,
  getSuite,
  payCanonical,
  type CapabilityFlags,
} from "../lib/pqcrypto";

interface CanonicalVector {
  name: string;
  kind: "bind" | "pay";
  inputs: Record<string, any>;
  expected_b64: string;
}

interface SuiteBindingVector {
  suite_id: string;
  domain: string;
  transcript_b64: string;
  signature_message_b64: string;
  hkdf_info_b64: string;
}

interface HkdfVector {
  ss_classical_b64: string;
  ss_pq_b64: string;
  info_b64: string;
  okm_b64: string;
}

let checks = 0;
const failures: string[] = [];

function expectBytes(name: string, actual: Uint8Array, expectedB64: string): void {
  checks++;
  const actualB64 = b64e(actual);
  if (actualB64 !== expectedB64) {
    failures.push(
      `${name}\n    python: ${expectedB64}\n    typescript: ${actualB64}`,
    );
  }
}

// A suite that only exists in the field-boundary vectors; those exercise the
// encoder, not the suite registry.
function bindPrefixFor(suiteId: string, domain: string): Uint8Array {
  return new TextEncoder().encode(`${suiteId}|${domain}|`);
}

function main(): void {
  const file =
    process.argv[2] ??
    path.join(__dirname, "..", "..", "test-vectors", "protocol_vectors.json");
  if (!fs.existsSync(file)) {
    console.error(
      `vector file not found: ${file}\nRun: python scripts/generate_test_vectors.py`,
    );
    process.exit(1);
  }

  const bundle = JSON.parse(fs.readFileSync(file, "utf8"));
  console.log(`verifying ${path.basename(file)} (protocol ${bundle.version})\n`);

  // ---- canonical encodings ------------------------------------------- //
  for (const v of bundle.canonical as CanonicalVector[]) {
    const caps: CapabilityFlags = v.inputs.caps;
    if (v.kind === "bind") {
      expectBytes(
        `canonical ${v.name}`,
        bindStatement(
          v.inputs.suite_id,
          v.inputs.device_id,
          v.inputs.vpa,
          b64d(v.inputs.device_verify_public_b64),
          caps,
        ),
        v.expected_b64,
      );
    } else {
      expectBytes(
        `canonical ${v.name}`,
        payCanonical(
          v.inputs.suite_id,
          v.inputs.txn_id,
          v.inputs.device_id,
          v.inputs.payer_vpa,
          v.inputs.payee_vpa,
          v.inputs.amount_paise,
          v.inputs.ts,
          caps,
        ),
        v.expected_b64,
      );
    }
  }

  // ---- suite / domain binding ---------------------------------------- //
  for (const v of bundle.suite_binding as SuiteBindingVector[]) {
    const suite = getSuite(v.suite_id);
    const transcript = b64d(v.transcript_b64);
    expectBytes(
      `binding ${v.suite_id}|${v.domain}|sig`,
      suite.bindSignatureMessage(v.domain, transcript),
      v.signature_message_b64,
    );
    expectBytes(
      `binding ${v.suite_id}|${v.domain}|hkdf`,
      suite.bindHkdfInfo(v.domain, transcript),
      v.hkdf_info_b64,
    );
    // Independent recomputation of the prefix, so a bug shared by both
    // bindSignatureMessage and the vector generator cannot pass silently.
    expectBytes(
      `binding ${v.suite_id}|${v.domain}|prefix`,
      concat(bindPrefixFor(v.suite_id, v.domain), transcript),
      v.signature_message_b64,
    );
  }

  // ---- HKDF ----------------------------------------------------------- //
  for (const [i, v] of (bundle.hkdf as HkdfVector[]).entries()) {
    const ikm = concat(b64d(v.ss_classical_b64), b64d(v.ss_pq_b64));
    const okm = hkdf(sha384, ikm, new Uint8Array(0), b64d(v.info_b64), 32);
    expectBytes(`hkdf[${i}] empty-salt SHA384`, okm, v.okm_b64);
  }

  // ---- report --------------------------------------------------------- //
  if (failures.length) {
    console.error(`FAILED — ${failures.length} of ${checks} checks diverged:\n`);
    for (const f of failures) console.error(`  ✕ ${f}\n`);
    process.exit(1);
  }
  console.log(`OK — ${checks} checks, TypeScript matches Python byte for byte.`);
}

main();
