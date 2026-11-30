// Local adapter: an in-process mirror of the Rust TEE contract logic
// (contract/src/logic.rs), for local development, tests, and the demo.
// It is NOT a security boundary — on T3N the same rules run inside the
// enclave and the policy never reaches the agent. Keep the two in sync;
// client/test/e2e.test.ts pins the shared behaviour.

import type { Decision, ReasonCode, SpendGuardClient, SpendPolicy, Traction } from "./types.ts";

const SECONDS_PER_DAY = 86_400;

interface Entry {
  policy: SpendPolicy;
  dayIndex: number;
  spentTodayCents: number;
}

function validate(policy: SpendPolicy): void {
  if (!Number.isInteger(policy.perTxCapCents) || policy.perTxCapCents <= 0) {
    throw new Error("per_tx_cap_cents must be positive");
  }
  if (!Number.isInteger(policy.dailyCapCents) || policy.dailyCapCents <= 0) {
    throw new Error("daily_cap_cents must be positive");
  }
  if (policy.dailyCapCents < policy.perTxCapCents) {
    throw new Error("daily_cap_cents must be at least per_tx_cap_cents");
  }
  if (policy.allowlist.some((c) => c.trim() === "")) {
    throw new Error("allowlist entries must be non-empty");
  }
}

const deny = (reason: ReasonCode): Decision => ({ allowed: false, reason });

export class LocalSpendGuard implements SpendGuardClient {
  #entries = new Map<string, Entry>();
  #traction: Traction = { checks: 0, allows: 0, denies: 0, uniqueDids: 0 };
  #seenDids = new Set<string>();
  #now: () => number;

  /** `now` returns unix seconds; injectable so tests can cross midnight. */
  constructor(now: () => number = () => Math.floor(Date.now() / 1000)) {
    this.#now = now;
  }

  async setPolicy(userDid: string, policy: SpendPolicy): Promise<void> {
    validate(policy);
    // Replacing a policy keeps today's counters (mirrors the contract).
    const prev = this.#entries.get(userDid);
    this.#entries.set(userDid, {
      policy: structuredClone(policy),
      dayIndex: prev?.dayIndex ?? -1,
      spentTodayCents: prev?.spentTodayCents ?? 0,
    });
    this.#seenDids.add(userDid);
    this.#traction.uniqueDids = this.#seenDids.size;
  }

  async checkSpend(userDid: string, amountCents: number, counterparty: string): Promise<Decision> {
    const entry = this.#entries.get(userDid);
    const decision = entry ? this.#evaluate(entry, amountCents, counterparty) : deny("NO_POLICY");
    this.#traction.checks += 1;
    if (decision.allowed) this.#traction.allows += 1;
    else this.#traction.denies += 1;
    return decision;
  }

  #evaluate(entry: Entry, amountCents: number, counterparty: string): Decision {
    const today = Math.floor(this.#now() / SECONDS_PER_DAY);
    if (entry.dayIndex !== today) {
      entry.dayIndex = today;
      entry.spentTodayCents = 0;
    }
    const { policy } = entry;
    if (!Number.isInteger(amountCents) || amountCents <= 0) return deny("INVALID_AMOUNT");
    if (!policy.allowlist.includes(counterparty)) return deny("COUNTERPARTY_NOT_ALLOWED");
    if (amountCents > policy.perTxCapCents) return deny("PER_TX_CAP_EXCEEDED");
    if (entry.spentTodayCents + amountCents > policy.dailyCapCents) return deny("DAILY_CAP_EXCEEDED");
    if (policy.approvalThresholdCents !== undefined && amountCents > policy.approvalThresholdCents) {
      return deny("APPROVAL_REQUIRED");
    }
    entry.spentTodayCents += amountCents;
    return { allowed: true, reason: "ALLOW" };
  }

  async forgetPolicy(userDid: string): Promise<boolean> {
    return this.#entries.delete(userDid);
  }

  async getTraction(): Promise<Traction> {
    return { ...this.#traction };
  }
}
