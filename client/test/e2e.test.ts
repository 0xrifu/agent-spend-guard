// End-to-end demo run against the local adapter. Mirrors the Rust
// contract tests so the TS mirror and the enclave logic cannot drift.
import assert from "node:assert/strict";
import { test } from "node:test";
import { LocalSpendGuard } from "../src/local-adapter.ts";
import { readFileSync } from "node:fs";

const DAY0 = 1_796_083_200; // 2026-12-01T00:00:00Z
const POLICY = {
  perTxCapCents: 5_000,
  dailyCapCents: 12_000,
  approvalThresholdCents: 4_000,
  allowlist: ["coffee-shop", "bookstore"],
};

test("allow within policy, deny over caps and off-allowlist, rollover next day", async () => {
  let now = DAY0;
  const guard = new LocalSpendGuard(() => now);
  const did = "did:t3n:alice";

  // No policy yet.
  assert.deepEqual(await guard.checkSpend(did, 100, "coffee-shop"), {
    allowed: false,
    reason: "NO_POLICY",
  });

  await guard.setPolicy(did, POLICY);

  // Allow: $12 coffee.
  assert.deepEqual(await guard.checkSpend(did, 1_200, "coffee-shop"), {
    allowed: true,
    reason: "ALLOW",
  });
  // Deny: counterparty not allowlisted.
  assert.deepEqual(await guard.checkSpend(did, 100, "casino"), {
    allowed: false,
    reason: "COUNTERPARTY_NOT_ALLOWED",
  });
  // Deny: over the $50 per-transaction cap.
  assert.deepEqual(await guard.checkSpend(did, 5_001, "bookstore"), {
    allowed: false,
    reason: "PER_TX_CAP_EXCEEDED",
  });
  // Deny: $45 is legal but above the $40 approval threshold.
  assert.deepEqual(await guard.checkSpend(did, 4_500, "bookstore"), {
    allowed: false,
    reason: "APPROVAL_REQUIRED",
  });

  // Fill the $120 daily cap: $12 already spent, add 2 x $40 + $28 = $120.
  assert.equal((await guard.checkSpend(did, 4_000, "coffee-shop")).allowed, true);
  assert.equal((await guard.checkSpend(did, 4_000, "bookstore")).allowed, true);
  assert.equal((await guard.checkSpend(did, 2_800, "coffee-shop")).allowed, true);
  assert.deepEqual(await guard.checkSpend(did, 1, "coffee-shop"), {
    allowed: false,
    reason: "DAILY_CAP_EXCEEDED",
  });

  // Next UTC day: the counter rolls over and payments pass again.
  now = DAY0 + 86_400;
  assert.deepEqual(await guard.checkSpend(did, 100, "coffee-shop"), {
    allowed: true,
    reason: "ALLOW",
  });

  // Traction: every check counted, one unique DID.
  const traction = await guard.getTraction();
  assert.equal(traction.uniqueDids, 1);
  assert.equal(traction.allows + traction.denies, traction.checks);
  assert.ok(traction.checks >= 10);
});

test("allowlist matching is exact; threshold boundary; midnight rollover", async () => {
  let now = DAY0 + 86_399; // last second of the UTC day
  const guard = new LocalSpendGuard(() => now);
  const did = "did:t3n:alice";
  await guard.setPolicy(did, POLICY);

  // Near-miss counterparties never match.
  for (const nearMiss of ["Coffee-Shop", "coffee-shop ", "coffee", ""]) {
    assert.deepEqual(await guard.checkSpend(did, 100, nearMiss), {
      allowed: false,
      reason: "COUNTERPARTY_NOT_ALLOWED",
    });
  }
  // Exactly at the $40 approval threshold: allowed.
  assert.equal((await guard.checkSpend(did, 4_000, "coffee-shop")).allowed, true);
  // One cent above: approval required, and nothing is recorded.
  assert.deepEqual(await guard.checkSpend(did, 4_001, "coffee-shop"), {
    allowed: false,
    reason: "APPROVAL_REQUIRED",
  });
  assert.equal((await guard.checkSpend(did, 4_000, "coffee-shop")).allowed, true);

  // One second later is a new UTC day: the counter resets.
  now = DAY0 + 86_400;
  assert.equal((await guard.checkSpend(did, 4_000, "coffee-shop")).allowed, true);
});

test("policies are isolated per DID and forget removes them", async () => {
  const guard = new LocalSpendGuard(() => DAY0);
  await guard.setPolicy("did:t3n:alice", POLICY);
  assert.deepEqual(await guard.checkSpend("did:t3n:bob", 100, "coffee-shop"), {
    allowed: false,
    reason: "NO_POLICY",
  });
  assert.equal(await guard.forgetPolicy("did:t3n:alice"), true);
  assert.deepEqual(await guard.checkSpend("did:t3n:alice", 100, "coffee-shop"), {
    allowed: false,
    reason: "NO_POLICY",
  });
});

test("shared test vectors match the Rust contract", async () => {
  const doc = JSON.parse(readFileSync(new URL("../../test-vectors.json", import.meta.url), "utf8"));
  for (const c of doc.cases) {
    const guard = new LocalSpendGuard(() => DAY0);
    const did = "did:t3n:alice";
    await guard.setPolicy(did, {
      perTxCapCents: c.policy.per_tx_cap_cents,
      dailyCapCents: c.policy.daily_cap_cents,
      approvalThresholdCents: c.policy.approval_threshold_cents,
      allowlist: c.policy.allowlist,
      currency: c.policy.currency,
      perCounterpartyCapCents: c.policy.per_counterparty_cap_cents,
    });
    for (const step of c.steps) {
      let decision;
      if (step.op === "check") decision = await guard.checkSpend(did, step.amount_cents, step.counterparty);
      else if (step.op === "approve") {
        await guard.approvePayment(did, step.amount_cents, step.counterparty, DAY0 + step.expires_in_secs);
        continue;
      } else if (step.op === "reserve") decision = await guard.reserveSpend(did, step.amount_cents, step.counterparty, step.key);
      else if (step.op === "commit") decision = await guard.commitSpend(did, step.key);
      else if (step.op === "release") decision = await guard.releaseSpend(did, step.key);
      assert.deepEqual(decision, step.expect, `case ${c.name}`);
    }
  }
});

test("forget+store keeps the daily counter; backwards clock does not reset", async () => {
  let now = DAY0;
  const guard = new LocalSpendGuard(() => now);
  const did = "did:t3n:alice";
  await guard.setPolicy(did, POLICY);
  for (let i = 0; i < 3; i++) assert.equal((await guard.checkSpend(did, 4_000, "coffee-shop")).allowed, true);
  await guard.forgetPolicy(did);
  await guard.setPolicy(did, POLICY);
  assert.deepEqual(await guard.checkSpend(did, 100, "coffee-shop"), { allowed: false, reason: "DAILY_CAP_EXCEEDED" });
  now = DAY0 - 86_400;
  assert.deepEqual(await guard.checkSpend(did, 100, "coffee-shop"), { allowed: false, reason: "DAILY_CAP_EXCEEDED" });
});
