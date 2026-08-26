// lib/api.ts -- typed client for the PQ-UPI switch.

export const SWITCH_URL =
  process.env.NEXT_PUBLIC_SWITCH_URL ?? "http://127.0.0.1:8100";

export interface SuiteInfo {
  suite_id: string;
  kem: string;
  sig: string;
  kdf: string;
  aead: string;
  post_quantum: boolean;
}

export interface SwitchKeysResponse {
  version: string;
  kem_public: string;
  verify_public: string;
  kem_fingerprint: string;
  verify_fingerprint: string;
  suite_id: string;
  supported_suites: SuiteInfo[];
  provider: string;
  post_quantum: boolean;
}

export interface BankAck {
  suite_id: string;
  txn_id: string;
  role: string;
  vpa: string;
  amount_paise: number;
  status: "OK" | "DECLINED";
  reason: string;
  bank_signature: string;
}

export interface PayResponse {
  txn_id: string;
  suite_id: string;
  status: "SUCCESS" | "FAILED";
  reason: string;
  remitter_ack: BankAck | null;
  beneficiary_ack: BankAck | null;
  reversed: boolean;
}

export interface Account {
  vpa: string;
  balance_paise: number;
  /** Which bank's ledger this row came from ("remitter" | "beneficiary"). */
  bank: string;
}

export interface ProtocolEvent {
  seq: number;
  at: string;
  actor: string;
  target: string | null;
  stage: string;
  label: string;
  status: "ok" | "fail" | "info" | "warn";
  txn_id: string | null;
  detail: Record<string, unknown>;
  duration_us: number | null;
  /** Set on events produced in the browser rather than received from the switch. */
  local?: boolean;
}

export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly body: unknown,
  ) {
    super(message);
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const r = await fetch(`${SWITCH_URL}${path}`, {
    ...init,
    headers: { "content-type": "application/json", ...(init?.headers ?? {}) },
  });
  const text = await r.text();
  const body = text ? JSON.parse(text) : null;
  if (!r.ok) {
    const detail =
      (body && (body.detail ?? body.message)) ?? `${r.status} ${r.statusText}`;
    throw new ApiError(
      typeof detail === "string" ? detail : JSON.stringify(detail),
      r.status,
      body,
    );
  }
  return body as T;
}

export const api = {
  switchKeys: () => request<SwitchKeysResponse>("/switch/keys"),

  health: () => request<Record<string, unknown>>("/switch/health"),

  accounts: () => request<Account[]>("/accounts"),

  regToken: (vpa: string) =>
    request<{ token: string; expires_at: string }>("/register/token", {
      method: "POST",
      body: JSON.stringify({ vpa }),
    }),

  bind: (body: unknown) =>
    request<{
      suite_id: string;
      device_id: string;
      device_fingerprint: string;
      binding_cert: string;
      bound_at: string;
    }>("/bind", { method: "POST", body: JSON.stringify(body) }),

  pay: (body: unknown) =>
    request<PayResponse>("/pay", { method: "POST", body: JSON.stringify(body) }),

  events: (after = 0) =>
    request<{ latest_seq: number; events: ProtocolEvent[] }>(
      `/events?after=${after}`,
    ),
};

/** Subscribe to the switch's protocol event stream. Returns an unsubscribe fn. */
export function subscribeEvents(
  onEvent: (event: ProtocolEvent) => void,
  onStatus?: (connected: boolean) => void,
): () => void {
  let source: EventSource | null = null;
  let closed = false;
  let retry: ReturnType<typeof setTimeout> | null = null;

  const connect = () => {
    if (closed) return;
    source = new EventSource(`${SWITCH_URL}/events/stream`);
    source.addEventListener("open", () => onStatus?.(true));
    source.addEventListener("protocol", (e) => {
      try {
        onEvent(JSON.parse((e as MessageEvent).data) as ProtocolEvent);
      } catch {
        /* malformed frame -- skip it rather than tearing down the stream */
      }
    });
    source.addEventListener("error", () => {
      onStatus?.(false);
      source?.close();
      if (!closed) retry = setTimeout(connect, 1500);
    });
  };

  connect();
  return () => {
    closed = true;
    if (retry) clearTimeout(retry);
    source?.close();
  };
}
