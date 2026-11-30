// Agent Spend Guard demo — local mirror of the TEE contract rules
// (contract/src/logic.rs). In production these checks run inside the
// Terminal 3 enclave via the T3N adapter; here they run in the browser so
// the demo works with no credentials. Policy values stay on this device.
"use strict";

const $ = (id) => document.getElementById(id);
const SECONDS_PER_DAY = 86400;

function demoDid() {
  let did = localStorage.getItem("asg-did");
  if (!did) {
    did = "did:t3n:demo-" + Math.random().toString(36).slice(2, 10);
    localStorage.setItem("asg-did", did);
  }
  return did;
}

function loadState() {
  try {
    return JSON.parse(localStorage.getItem("asg-state")) || {};
  } catch {
    return {};
  }
}

function saveState(state) {
  localStorage.setItem("asg-state", JSON.stringify(state));
}

const state = Object.assign(
  { policy: null, dayIndex: -1, spentTodayCents: 0, traction: { checks: 0, allows: 0, denies: 0 }, dids: [] },
  loadState(),
);

function renderTraction() {
  $("tChecks").textContent = state.traction.checks;
  $("tAllows").textContent = state.traction.allows;
  $("tDenies").textContent = state.traction.denies;
  $("tDids").textContent = state.dids.length;
}

function logDecision(amountCents, counterparty, decision) {
  const li = document.createElement("li");
  const verdict = decision.allowed ? "ALLOW" : "DENY";
  li.innerHTML =
    `<span class="${decision.allowed ? "allow" : "deny"}">${verdict}</span> ` +
    `$${(amountCents / 100).toFixed(2)} -> ${counterparty} (${decision.reason})`;
  $("log").prepend(li);
}

// Same rule order as the Rust contract: rollover, amount, allowlist,
// per-tx cap, daily cap, approval threshold. Check-and-record on ALLOW.
function evaluate(amountCents, counterparty) {
  const today = Math.floor(Date.now() / 1000 / SECONDS_PER_DAY);
  if (state.dayIndex !== today) {
    state.dayIndex = today;
    state.spentTodayCents = 0;
  }
  const p = state.policy;
  if (!p) return { allowed: false, reason: "NO_POLICY" };
  if (!Number.isInteger(amountCents) || amountCents <= 0) return { allowed: false, reason: "INVALID_AMOUNT" };
  if (!p.allowlist.includes(counterparty)) return { allowed: false, reason: "COUNTERPARTY_NOT_ALLOWED" };
  if (amountCents > p.perTxCapCents) return { allowed: false, reason: "PER_TX_CAP_EXCEEDED" };
  if (state.spentTodayCents + amountCents > p.dailyCapCents) return { allowed: false, reason: "DAILY_CAP_EXCEEDED" };
  if (p.approvalThresholdCents != null && amountCents > p.approvalThresholdCents) {
    return { allowed: false, reason: "APPROVAL_REQUIRED" };
  }
  state.spentTodayCents += amountCents;
  return { allowed: true, reason: "ALLOW" };
}

function attempt(amountCents, counterparty) {
  const decision = evaluate(amountCents, counterparty);
  state.traction.checks += 1;
  if (decision.allowed) state.traction.allows += 1;
  else state.traction.denies += 1;
  saveState(state);
  renderTraction();
  logDecision(amountCents, counterparty, decision);
  return decision;
}

$("did").textContent = demoDid();
if (!state.dids.includes(demoDid())) {
  state.dids.push(demoDid());
  saveState(state);
}
renderTraction();
if (state.policy) $("policyStatus").textContent = "Policy stored.";

$("savePolicy").addEventListener("click", () => {
  const approvalRaw = $("approval").value.trim();
  state.policy = {
    perTxCapCents: Math.round(parseFloat($("perTx").value) * 100),
    dailyCapCents: Math.round(parseFloat($("daily").value) * 100),
    approvalThresholdCents: approvalRaw === "" ? null : Math.round(parseFloat(approvalRaw) * 100),
    allowlist: $("allowlist").value.split(",").map((s) => s.trim()).filter(Boolean),
  };
  saveState(state);
  $("policyStatus").textContent = "Policy stored. The agent still cannot see it.";
});

$("forgetPolicy").addEventListener("click", () => {
  state.policy = null;
  state.spentTodayCents = 0;
  saveState(state);
  $("policyStatus").textContent = "Policy forgotten.";
});

$("attempt").addEventListener("click", () => {
  attempt(Math.round(parseFloat($("amount").value) * 100), $("counterparty").value.trim());
});

$("runScript").addEventListener("click", () => {
  const script = [
    [1200, "coffee-shop"],
    [100, "casino"],
    [9900, "bookstore"],
    [4500, "bookstore"],
    [4000, "bookstore"],
    [4000, "coffee-shop"],
    [2800, "coffee-shop"],
    [1, "coffee-shop"],
  ];
  script.forEach(([cents, cp], i) => setTimeout(() => attempt(cents, cp), i * 350));
});
