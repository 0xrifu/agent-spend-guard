// Shared types for the Agent Spend Guard client.
// Amounts are integer minor units (cents) everywhere — no floats near money.

export interface SpendPolicy {
  perTxCapCents: number;
  dailyCapCents: number;
  /** Payments above this need explicit user approval. Omit to disable. */
  approvalThresholdCents?: number;
  allowlist: string[];
  /** Currency the cent amounts are denominated in. Defaults to USD. */
  currency?: string;
  /** Maximum total per counterparty per UTC day. Omit/0 disables. */
  perCounterpartyCapCents?: number;
}

export type ReasonCode =
  | "ALLOW"
  | "NO_POLICY"
  | "INVALID_AMOUNT"
  | "COUNTERPARTY_NOT_ALLOWED"
  | "PER_TX_CAP_EXCEEDED"
  | "DAILY_CAP_EXCEEDED"
  | "APPROVAL_REQUIRED"
  | "RATE_LIMITED"
  | "RESERVATION_NOT_FOUND";

/** The only thing a check ever returns. No policy values, ever. */
export interface Decision {
  allowed: boolean;
  reason: ReasonCode;
}

/** Public aggregate counters — the traction proof, safe to publish. */
export interface Traction {
  checks: number;
  allows: number;
  denies: number;
  uniqueDids: number;
}

export interface SpendGuardClient {
  /** Store the caller's own policy. On T3N this is the `store` contract call. */
  setPolicy(userDid: string, policy: SpendPolicy): Promise<void>;
  /**
   * Ask whether the user's agent may pay. Check-and-record: an ALLOW
   * consumes daily allowance atomically, so pay only on ALLOW.
   */
  checkSpend(userDid: string, amountCents: number, counterparty: string): Promise<Decision>;
  /** Grant a one-time approval for a specific payment above the threshold. */
  approvePayment(userDid: string, amountCents: number, counterparty: string, expiresAtSecs: number): Promise<void>;
  /** Reserve allowance under an idempotency key; retries do not double-reserve. */
  reserveSpend(userDid: string, amountCents: number, counterparty: string, idempotencyKey: string): Promise<Decision>;
  /** Mark a reserved payment as paid. */
  commitSpend(userDid: string, idempotencyKey: string): Promise<Decision>;
  /** Release a reserved payment's hold after a failed payment. */
  releaseSpend(userDid: string, idempotencyKey: string): Promise<Decision>;
  /** Delete the caller's policy; today's counters survive as a tombstone. */
  forgetPolicy(userDid: string): Promise<boolean>;
  /** Public traction counters for the dashboard. */
  getTraction(): Promise<Traction>;
}
