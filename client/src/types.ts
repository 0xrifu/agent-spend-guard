// Shared types for the Agent Spend Guard client.
// Amounts are integer minor units (cents) everywhere — no floats near money.

export interface SpendPolicy {
  perTxCapCents: number;
  dailyCapCents: number;
  /** Payments above this need explicit user approval. Omit to disable. */
  approvalThresholdCents?: number;
  allowlist: string[];
}

export type ReasonCode =
  | "ALLOW"
  | "NO_POLICY"
  | "INVALID_AMOUNT"
  | "COUNTERPARTY_NOT_ALLOWED"
  | "PER_TX_CAP_EXCEEDED"
  | "DAILY_CAP_EXCEEDED"
  | "APPROVAL_REQUIRED";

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
  /** Delete the caller's policy and counters. */
  forgetPolicy(userDid: string): Promise<boolean>;
  /** Public traction counters for the dashboard. */
  getTraction(): Promise<Traction>;
}
