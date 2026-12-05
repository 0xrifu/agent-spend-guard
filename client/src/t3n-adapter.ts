// T3N adapter: talks to the deployed Agent Spend Guard TEE contract via
// @terminal3/t3n-sdk 5.44.1. Verified SDK shape:
// TenantClient.contracts.execute(tail, { version, functionName, input }).
// This adapter is the authenticated user's own session path: the contract
// keys every record by the host-reported calling_user_did, so it can only
// store/check/forget the authenticated user's policy. Delegated agent calls
// use the member-delegation + invoke flow, not this session adapter.

import type { Decision, SpendGuardClient, SpendPolicy, Traction } from "./types.ts";
import {
  connectT3nSession,
  decodeContractResponse,
  type T3nEnvironment,
  type T3nSession,
} from "./t3n-session.ts";

export interface T3nAdapterOptions {
  /** Contract tail/name as registered with tenant.contracts.register. */
  contractTail: string;
  /** Registered contract version to execute. Defaults to "0.1.0". */
  contractVersion?: string;
  /** T3N environment. Defaults to "testnet". */
  environment?: T3nEnvironment;
}

export class T3nSpendGuard implements SpendGuardClient {
  #options: Required<T3nAdapterOptions>;
  #session: T3nSession | null = null;
  #traction: Traction = { checks: 0, allows: 0, denies: 0, uniqueDids: 0 };
  #seenDids = new Set<string>();

  constructor(options: T3nAdapterOptions) {
    this.#options = {
      contractVersion: "0.1.0",
      environment: "testnet",
      ...options,
    };
  }

  async #connect(): Promise<T3nSession> {
    if (!this.#session) {
      this.#session = await connectT3nSession(this.#options.environment);
      this.#seenDids.add(this.#session.tenantDid);
      this.#traction.uniqueDids = this.#seenDids.size;
    }
    return this.#session;
  }

  #assertOwnDid(session: T3nSession, userDid: string): void {
    if (userDid && userDid !== session.tenantDid) {
      throw new Error(
        "T3nSpendGuard session can only act for the authenticated DID; use the delegated agent invoke flow for another user's check.",
      );
    }
  }

  async #execute<T>(functionName: string, input: Record<string, unknown>): Promise<T> {
    const session = await this.#connect();
    const result = await session.tenant.contracts.execute(this.#options.contractTail, {
      version: this.#options.contractVersion,
      functionName,
      input,
    });
    return decodeContractResponse<T>(result);
  }

  async setPolicy(userDid: string, policy: SpendPolicy): Promise<void> {
    const session = await this.#connect();
    this.#assertOwnDid(session, userDid);
    const out = await this.#execute<{ stored: boolean }>("store", {
      per_tx_cap_cents: policy.perTxCapCents,
      daily_cap_cents: policy.dailyCapCents,
      ...(policy.approvalThresholdCents !== undefined
        ? { approval_threshold_cents: policy.approvalThresholdCents }
        : {}),
      allowlist: policy.allowlist,
      ...(policy.currency !== undefined ? { currency: policy.currency } : {}),
      ...(policy.perCounterpartyCapCents !== undefined
        ? { per_counterparty_cap_cents: policy.perCounterpartyCapCents }
        : {}),
    });
    if (!out.stored) {
      throw new Error("store did not confirm the policy was saved");
    }
  }

  async checkSpend(userDid: string, amountCents: number, counterparty: string): Promise<Decision> {
    const session = await this.#connect();
    this.#assertOwnDid(session, userDid);
    const decision = await this.#execute<Decision>("check", {
      amount_cents: amountCents,
      counterparty,
    });
    if (typeof decision.allowed !== "boolean" || typeof decision.reason !== "string") {
      throw new Error("check returned an unexpected response shape");
    }
    this.#traction.checks += 1;
    if (decision.allowed) this.#traction.allows += 1;
    else this.#traction.denies += 1;
    return decision;
  }

  async approvePayment(
    userDid: string,
    amountCents: number,
    counterparty: string,
    expiresAtSecs: number,
  ): Promise<void> {
    const session = await this.#connect();
    this.#assertOwnDid(session, userDid);
    await this.#execute<{ approved: boolean }>("approve", {
      amount_cents: amountCents,
      counterparty,
      expires_at_secs: expiresAtSecs,
    });
  }

  async reserveSpend(
    userDid: string,
    amountCents: number,
    counterparty: string,
    idempotencyKey: string,
  ): Promise<Decision> {
    const session = await this.#connect();
    this.#assertOwnDid(session, userDid);
    return this.#execute<Decision>("reserve", {
      amount_cents: amountCents,
      counterparty,
      idempotency_key: idempotencyKey,
    });
  }

  async commitSpend(userDid: string, idempotencyKey: string): Promise<Decision> {
    const session = await this.#connect();
    this.#assertOwnDid(session, userDid);
    return this.#execute<Decision>("commit", { idempotency_key: idempotencyKey });
  }

  async releaseSpend(userDid: string, idempotencyKey: string): Promise<Decision> {
    const session = await this.#connect();
    this.#assertOwnDid(session, userDid);
    return this.#execute<Decision>("release", { idempotency_key: idempotencyKey });
  }

  async forgetPolicy(userDid: string): Promise<boolean> {
    const session = await this.#connect();
    this.#assertOwnDid(session, userDid);
    const out = await this.#execute<{ forgotten: boolean }>("forget", {});
    return out.forgotten;
  }

  async getTraction(): Promise<Traction> {
    // Local tally of this client's calls. The submission-grade traction
    // proof is the platform-side credits-consumed-per-DID metric plus the
    // public dashboard (web/), not this counter.
    return { ...this.#traction };
  }
}
