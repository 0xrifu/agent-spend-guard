// Local adapter: an in-process mirror of the Rust TEE contract logic
// (contract/src/logic.rs), for local development, tests, and the demo.
// It is NOT a security boundary — on T3N the same rules run inside the
// enclave and the policy never reaches the agent. Keep the two in sync;
// test-vectors.json pins the shared behaviour on both sides.

import type { Decision, ReasonCode, SpendGuardClient, SpendPolicy, Traction } from "./types.ts";

const SECONDS_PER_DAY = 86_400;
const MAX_ALLOWLIST_ENTRIES = 64;
const MAX_CHECKS_PER_WINDOW = 100;
const RATE_WINDOW_SECS = 60;
const MAX_APPROVALS = 16;

interface Approval {
  amountCents: number;
  counterparty: string;
  expiresAtSecs: number;
}

interface Reservation {
  amountCents: number;
  counterparty: string;
  dayIndex: number;
  committed: boolean;
}

interface Entry {
  policy: SpendPolicy;
  dayIndex: number;
  spentTodayCents: number;
  reservedTodayCents: number;
  perCounterpartyToday: Map<string, number>;
  approvals: Approval[];
  reservations: Map<string, Reservation>;
  windowStartSecs: number;
  windowChecks: number;
}

interface Tombstone {
  dayIndex: number;
  spentTodayCents: number;
  perCounterpartyToday: Map<string, number>;
}

function normalizeCounterparty(counterparty: string): string {
  return /^0[xX][0-9a-fA-F]{40}$/.test(counterparty) ? counterparty.toLowerCase() : counterparty;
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
  if (policy.allowlist.length > MAX_ALLOWLIST_ENTRIES) {
    throw new Error("allowlist exceeds the entry limit");
  }
  if (policy.currency !== undefined && policy.currency.trim() === "") {
    throw new Error("currency must be non-empty");
  }
}

const deny = (reason: ReasonCode): Decision => ({ allowed: false, reason });

export class LocalSpendGuard implements SpendGuardClient {
  #entries = new Map<string, Entry>();
  #tombstones = new Map<string, Tombstone>();
  #traction: Traction = { checks: 0, allows: 0, denies: 0, uniqueDids: 0 };
  #seenDids = new Set<string>();
  #now: () => number;

  /** `now` returns unix seconds; injectable so tests can cross midnight. */
  constructor(now: () => number = () => Math.floor(Date.now() / 1000)) {
    this.#now = now;
  }

  async setPolicy(userDid: string, policy: SpendPolicy): Promise<void> {
    validate(policy);
    // Replacing a policy keeps today's counters (mirrors the contract),
    // including via forget+store, which leaves a tombstone.
    const prev = this.#entries.get(userDid);
    const tomb = this.#tombstones.get(userDid);
    this.#entries.set(userDid, {
      policy: structuredClone(policy),
      dayIndex: prev?.dayIndex ?? tomb?.dayIndex ?? -1,
      spentTodayCents: prev?.spentTodayCents ?? tomb?.spentTodayCents ?? 0,
      reservedTodayCents: prev?.reservedTodayCents ?? 0,
      perCounterpartyToday: new Map(prev?.perCounterpartyToday ?? tomb?.perCounterpartyToday ?? []),
      approvals: prev?.approvals ?? [],
      reservations: prev?.reservations ?? new Map(),
      windowStartSecs: prev?.windowStartSecs ?? 0,
      windowChecks: prev?.windowChecks ?? 0,
    });
    this.#seenDids.add(userDid);
    this.#traction.uniqueDids = this.#seenDids.size;
  }

  #rollover(entry: Entry): void {
    const today = Math.floor(this.#now() / SECONDS_PER_DAY);
    // Monotonic: only a strictly later day resets counters.
    if (today > entry.dayIndex) {
      entry.dayIndex = today;
      entry.spentTodayCents = 0;
      entry.reservedTodayCents = 0;
      entry.perCounterpartyToday.clear();
    }
  }

  #rateLimitOk(entry: Entry): boolean {
    const now = this.#now();
    if (now >= entry.windowStartSecs + RATE_WINDOW_SECS) {
      entry.windowStartSecs = now;
      entry.windowChecks = 0;
    }
    entry.windowChecks += 1;
    return entry.windowChecks <= MAX_CHECKS_PER_WINDOW;
  }

  #evaluate(entry: Entry, amountCents: number, counterparty: string, record: boolean): Decision {
    this.#rollover(entry);
    entry.approvals = entry.approvals.filter((a) => a.expiresAtSecs > this.#now());
    const { policy } = entry;
    if (!Number.isInteger(amountCents) || amountCents <= 0) return deny("INVALID_AMOUNT");
    const normalized = normalizeCounterparty(counterparty);
    if (!policy.allowlist.some((c) => normalizeCounterparty(c) === normalized)) {
      return deny("COUNTERPARTY_NOT_ALLOWED");
    }
    if (amountCents > policy.perTxCapCents) return deny("PER_TX_CAP_EXCEEDED");
    if (entry.spentTodayCents + entry.reservedTodayCents + amountCents > policy.dailyCapCents) {
      return deny("DAILY_CAP_EXCEEDED");
    }
    if (policy.perCounterpartyCapCents) {
      const cpTotal = (entry.perCounterpartyToday.get(normalized) ?? 0) + amountCents;
      if (cpTotal > policy.perCounterpartyCapCents) return deny("DAILY_CAP_EXCEEDED");
    }
    if (policy.approvalThresholdCents !== undefined && amountCents > policy.approvalThresholdCents) {
      const idx = entry.approvals.findIndex(
        (a) => a.amountCents === amountCents && normalizeCounterparty(a.counterparty) === normalized,
      );
      if (idx === -1) return deny("APPROVAL_REQUIRED");
      entry.approvals.splice(idx, 1);
    }
    if (record) {
      entry.spentTodayCents += amountCents;
      entry.perCounterpartyToday.set(normalized, (entry.perCounterpartyToday.get(normalized) ?? 0) + amountCents);
    }
    return { allowed: true, reason: "ALLOW" };
  }

  async checkSpend(userDid: string, amountCents: number, counterparty: string): Promise<Decision> {
    const entry = this.#entries.get(userDid);
    let decision: Decision;
    if (!entry) {
      decision = deny("NO_POLICY");
    } else if (!this.#rateLimitOk(entry)) {
      decision = deny("RATE_LIMITED");
    } else {
      decision = this.#evaluate(entry, amountCents, counterparty, true);
    }
    this.#traction.checks += 1;
    if (decision.allowed) this.#traction.allows += 1;
    else this.#traction.denies += 1;
    return decision;
  }

  async approvePayment(userDid: string, amountCents: number, counterparty: string, expiresAtSecs: number): Promise<void> {
    const entry = this.#entries.get(userDid);
    if (!entry) throw new Error("no policy stored");
    if (!Number.isInteger(amountCents) || amountCents <= 0) throw new Error("approval amount must be positive");
    if (expiresAtSecs <= this.#now()) throw new Error("approval expiry must be in the future");
    entry.approvals = entry.approvals.filter((a) => a.expiresAtSecs > this.#now());
    if (entry.approvals.length >= MAX_APPROVALS) throw new Error("too many live approvals");
    entry.approvals.push({ amountCents, counterparty, expiresAtSecs });
  }

  async reserveSpend(userDid: string, amountCents: number, counterparty: string, idempotencyKey: string): Promise<Decision> {
    const entry = this.#entries.get(userDid);
    if (!entry) return deny("NO_POLICY");
    this.#rollover(entry);
    const existing = entry.reservations.get(idempotencyKey);
    if (existing) {
      const same =
        existing.amountCents === amountCents &&
        normalizeCounterparty(existing.counterparty) === normalizeCounterparty(counterparty) &&
        existing.dayIndex === entry.dayIndex;
      return same ? { allowed: true, reason: "ALLOW" } : deny("INVALID_AMOUNT");
    }
    if (!this.#rateLimitOk(entry)) return deny("RATE_LIMITED");
    const decision = this.#evaluate(entry, amountCents, counterparty, false);
    if (decision.allowed) {
      entry.reservedTodayCents += amountCents;
      const normalized = normalizeCounterparty(counterparty);
      entry.perCounterpartyToday.set(normalized, (entry.perCounterpartyToday.get(normalized) ?? 0) + amountCents);
      entry.reservations.set(idempotencyKey, {
        amountCents,
        counterparty,
        dayIndex: entry.dayIndex,
        committed: false,
      });
    }
    return decision;
  }

  async commitSpend(userDid: string, idempotencyKey: string): Promise<Decision> {
    const entry = this.#entries.get(userDid);
    if (!entry) return deny("NO_POLICY");
    const r = entry.reservations.get(idempotencyKey);
    if (!r) return deny("RESERVATION_NOT_FOUND");
    if (!r.committed) {
      r.committed = true;
      entry.reservedTodayCents -= r.amountCents;
      entry.spentTodayCents += r.amountCents;
    }
    return { allowed: true, reason: "ALLOW" };
  }

  async releaseSpend(userDid: string, idempotencyKey: string): Promise<Decision> {
    const entry = this.#entries.get(userDid);
    if (!entry) return deny("NO_POLICY");
    const r = entry.reservations.get(idempotencyKey);
    if (!r || r.committed) return deny("RESERVATION_NOT_FOUND");
    entry.reservations.delete(idempotencyKey);
    entry.reservedTodayCents -= r.amountCents;
    const normalized = normalizeCounterparty(r.counterparty);
    entry.perCounterpartyToday.set(normalized, (entry.perCounterpartyToday.get(normalized) ?? 0) - r.amountCents);
    return { allowed: true, reason: "ALLOW" };
  }

  async forgetPolicy(userDid: string): Promise<boolean> {
    const entry = this.#entries.get(userDid);
    if (!entry) return false;
    this.#tombstones.set(userDid, {
      dayIndex: entry.dayIndex,
      spentTodayCents: entry.spentTodayCents,
      perCounterpartyToday: new Map(entry.perCounterpartyToday),
    });
    return this.#entries.delete(userDid);
  }

  async getTraction(): Promise<Traction> {
    return { ...this.#traction };
  }
}
