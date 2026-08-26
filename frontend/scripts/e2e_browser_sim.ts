// Drives the real browser wallet code against a running switch.
//
//   cd frontend && npx tsx scripts/e2e_browser_sim.ts
//
// This imports lib/wallet.ts and lib/pqcrypto.ts unmodified -- the same modules
// the UI ships -- so a pass here means the browser's composite signatures and
// hybrid-wrapped credentials are accepted by the Python switch, and that every
// attack-lab scenario is actually refused.

import { ATTACKS, enrollDevice, loadContext, makePayment } from "../lib/wallet";
import { api, type ProtocolEvent } from "../lib/api";

const log: ProtocolEvent[] = [];
let seq = 0;
const emit = (e: Omit<ProtocolEvent, "seq" | "at" | "local">) => {
  log.push({ ...e, seq: ++seq, at: new Date().toISOString(), local: true });
};

const money = (paise: number) => `₹${(paise / 100).toFixed(2)}`;

async function main(): Promise<void> {
  const ctx = await loadContext(emit);
  console.log(
    `switch: suite=${ctx.keys.suite_id} provider=${ctx.keys.provider} ` +
      `post_quantum=${ctx.keys.post_quantum}`,
  );
  if (!ctx.keys.post_quantum) {
    console.error(
      "\nFATAL: the switch is running the simulated provider. The browser uses " +
        "real ML-KEM-768 / ML-DSA-65, which cannot interoperate with it.",
    );
    process.exit(1);
  }

  const device = await enrollDevice(ctx, "alice@psp", emit);
  console.log(`enrolled ${device.deviceId} (fp ${device.fingerprint})\n`);

  const before = await api.accounts();
  const outcome = await makePayment(
    ctx,
    device,
    { payee: "bob@psp", amountPaise: 25_000 },
    emit,
  );
  if (outcome.error || outcome.response?.status !== "SUCCESS") {
    console.error(`FATAL: honest payment failed — ${outcome.error ?? outcome.response?.reason}`);
    process.exit(1);
  }
  const after = await api.accounts();
  const at = (rows: typeof after, vpa: string, bank: string) =>
    rows.find((a) => a.vpa === vpa && a.bank === bank)?.balance_paise ?? 0;
  const delta = (vpa: string, bank: string) =>
    at(after, vpa, bank) - at(before, vpa, bank);

  console.log(
    `honest payment ${outcome.txnId}: SUCCESS  ` +
      `alice@remitter ${money(delta("alice@psp", "remitter"))}  ` +
      `bob@beneficiary ${money(delta("bob@psp", "beneficiary"))}`,
  );
  console.log(
    `  transcript ${outcome.transcript.length} B · composite signature ` +
      `${outcome.signatureBytes} B · wrapped MPIN ${outcome.credentialBytes} B\n`,
  );

  console.log("attack lab:");
  let blocked = 0;
  const lastCredential = String(outcome.request.wrapped_credential);
  const lastAccepted = outcome.request;

  for (const attack of ATTACKS) {
    const balancesBefore = await api.accounts();
    const result = await makePayment(
      ctx,
      device,
      {
        payee: "bob@psp",
        amountPaise: 100,
        attack: attack.id,
        previousCredential: lastCredential,
        previousRequest: lastAccepted,
      },
      emit,
    );
    const balancesAfter = await api.accounts();

    const moved = balancesAfter.some((a) => {
      const prior = balancesBefore.find((b) => b.vpa === a.vpa && b.bank === a.bank);
      return prior && prior.balance_paise !== a.balance_paise;
    });
    const refused = result.error !== null || result.response?.status !== "SUCCESS";
    const ok = refused && !moved;
    if (ok) blocked++;

    const why =
      result.error ?? result.response?.reason ?? result.response?.status ?? "no response";
    console.log(
      `  ${ok ? "[BLOCKED]" : "[LEAKED ]"} ${attack.title.padEnd(30)} ${why}` +
        (moved ? "  !! BALANCES MOVED" : ""),
    );
  }

  console.log(`\n${blocked}/${ATTACKS.length} attacks blocked.`);
  if (blocked !== ATTACKS.length) process.exit(1);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
