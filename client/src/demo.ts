// Local end-to-end demo: an agent tries to spend, the guard decides.
// Run: node src/demo.ts   (from client/)
import { LocalSpendGuard } from "./local-adapter.ts";

const guard = new LocalSpendGuard();
const did = "did:t3n:demo-user";

await guard.setPolicy(did, {
  perTxCapCents: 5_000,
  dailyCapCents: 12_000,
  approvalThresholdCents: 4_000,
  allowlist: ["coffee-shop", "bookstore"],
});
console.log("Policy stored inside the (local) enclave. The agent never sees it.\n");

const attempts: Array<[number, string, string]> = [
  [1_200, "coffee-shop", "agent buys coffee"],
  [100, "casino", "agent tries a casino"],
  [9_900, "bookstore", "agent tries an expensive book"],
  [4_500, "bookstore", "agent tries a mid-size book"],
  [4_000, "bookstore", "agent buys a book"],
  [4_000, "coffee-shop", "agent buys more coffee"],
  [2_800, "coffee-shop", "agent tops up"],
  [1, "coffee-shop", "agent tries one cent more"],
];

for (const [cents, counterparty, label] of attempts) {
  const d = await guard.checkSpend(did, cents, counterparty);
  const amount = `$${(cents / 100).toFixed(2)}`;
  console.log(
    `${d.allowed ? "ALLOW" : "DENY "}  ${amount.padStart(7)} -> ${counterparty.padEnd(12)} (${d.reason})  ${label}`,
  );
}

console.log("\nTraction:", await guard.getTraction());
