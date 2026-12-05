# Agent Spend Guard

[![CI](https://github.com/0xrifu/agent-spend-guard/actions/workflows/test.yml/badge.svg)](https://github.com/0xrifu/agent-spend-guard/actions/workflows/test.yml)

A privacy-preserving spending-policy guard for AI agents, built on the
Terminal 3 (T3N) platform for the Build+Scale Agent Micro Grant.

Repo: https://github.com/0xrifu/agent-spend-guard

**The problem.** AI agents that can pay for things need limits — per-payment
caps, daily budgets, merchant allowlists. But the limits themselves are
sensitive: an agent (or anyone who compromises it) that can read your caps
can spend exactly up to them, and a merchant that learns your budget prices
against it.

**The idea.** The policy lives in a T3 TEE vault under the user's DID. Before
paying, the agent asks the enclave one question — *may I pay this amount to
this counterparty?* — and gets back only `allowed` plus a reason code. Caps,
counters, and allowlists never leave the enclave. This extends the Allowance
Guardian work (on-chain allowance guarding) to the private, off-chain policy
layer agents actually need.

## How it works

```
User ──store(policy)──▶ TEE contract (enclave)     Agent ──check(amount, counterparty)──▶ TEE contract
                              │  kv: z:<tid>:vault        │  reads only calling_user_did's record
                              │  keyed by hex(DID)        │  returns {allowed, reason} only
                              ▼                           ▼
                        policy + daily counters     ALLOW → agent pays (spend recorded in the same call)
                                                    DENY  → agent stops, reason code shown
```

Rules, in order: daily rollover (UTC cluster day) → amount sanity →
counterparty allowlist → per-transaction cap → daily cap → approval
threshold. An ALLOW records the spend in the same call, so two racing
checks cannot both spend the same remaining allowance. Denied checks record
nothing. Re-storing a policy keeps today's counters, so limits cannot be
reset by re-storing. `store`/`forget` refuse delegated (agent) calls; the
record read is always keyed by the host-reported `calling_user_did`, never a
DID from the input.

Reason codes: `ALLOW`, `NO_POLICY`, `INVALID_AMOUNT`,
`COUNTERPARTY_NOT_ALLOWED`, `PER_TX_CAP_EXCEEDED`, `DAILY_CAP_EXCEEDED`,
`APPROVAL_REQUIRED`.

## Layout

| Path | What |
| --- | --- |
| `contract/` | Rust TEE contract. `src/logic.rs` is the pure, host-independent policy core; `src/lib.rs` is the JSON dispatch (`store`/`check`/`forget`) plus the wit-bindgen guest layer; `wit/world.wit` declares the interface and `wit/deps/` vendors the T3N host WIT packages. The policy logic has no external dependencies; only the WASM guest uses wit-bindgen. |
| `client/` | TypeScript client. `LocalSpendGuard` mirrors the contract rules for local dev/tests; `T3nSpendGuard` is the production adapter over `@terminal3/t3n-sdk` 5.44.1; `src/deploy.ts` registers the contract, creates the private vault map, and runs a live check. |
| `web/` | Static demo: set a policy, run agent payment attempts, watch decisions and the public traction dashboard. |
| `scripts/run-tests.sh` | Everything: Rust tests, WASM build, TS e2e, demo run. |

## Run it locally

```bash
# All tests + demo
./scripts/run-tests.sh

# Just the contract
cd contract && cargo test

# Just the client demo / e2e
cd client && node src/demo.ts
cd client && node --test test/e2e.test.ts

# Web demo
cd web && python3 -m http.server 8000   # then open http://localhost:8000
```

Requirements: Rust with `wasm32-wasip2`, Node ≥ 22, and `npm install` in
`client/` for the SDK/typecheck path. The local demo/tests need no
credentials and make no network calls.

## Deploy preparation (done locally)

The production component builds to
`contract/target/wasm32-wasip2/release/agent_spend_guard.wasm` with
wit-bindgen bindings generated from the vendored host WIT packages
(`host:interfaces@2.4.0`, `host:tenant@2.0.0`). The client was verified
against `@terminal3/t3n-sdk` 5.44.1: session setup uses `setEnvironment`,
`loadWasmComponent`, `resolveTrustAnchor`, `handshake`, and
`authenticate` (whose returned `did.value` becomes `tenantDid`); contract
calls use `tenant.contracts.execute(tail, { version, functionName, input })`.

Dry-run the deploy plan without any credential or network call:

```bash
cd client && node src/deploy.ts --dry-run
```

## Live deployment

Deployed on Terminal 3 (T3N) testnet:

- Tenant DID: `did:t3n:f54a491debe13359d5399f5b53c7748e38f21f1d`
- Contract: `z:f54a491debe13359d5399f5b53c7748e38f21f1d:spend-guard`
  (tail `spend-guard`, version `0.1.0`, contract_id `1227`)
- Private vault map: `z:f54a491debe13359d5399f5b53c7748e38f21f1d:vault`
- Live check passed: allow → `{"allowed":true,"reason":"ALLOW"}`,
  deny → `{"allowed":false,"reason":"COUNTERPARTY_NOT_ALLOWED"}`,
  cleanup forget → `{"forgotten":true}`.

To redeploy under your own tenant, claim access (DID, API key, and test
credits from the Terminal 3 claim page), then run
`cd client && node src/deploy.ts` with `T3N_API_KEY` present in the
environment. Inject the API key through secure storage; never write it
to a file. No DID input is needed: the deploy script reads `did.value`
from `authenticate()`. It registers tail `spend-guard` version `0.1.0`,
creates the private `z:<tid>:vault` map readable/writable only by the
returned `contract_id`, then runs store → allow check → deny check →
forget against the live contract.

Remaining work:

1. **Agent grants (client side)** — the contract already handles delegated
   calls (see "Agent-grants flow" below); the TypeScript client still needs
   the member-delegation invoke path so a real agent DID can call `check`
   for its user, funded with its own test credits.
2. **Traction & visibility** — host the demo, invite real users (judging is
   80% traction: credits consumed across unique DIDs plus dashboard proof),
   post on X/Telegram tagging @terminal3io.
3. **Submission** — build submitted on DoraHacks (Under Review); demo video
   and visibility work continue before 2026-12-24T15:59Z.

## Agent-grants flow

How another builder's agent checks a payment on behalf of its user, as the
code supports it today:

1. **The user stores their own policy.** `store` runs in the user's own
   authenticated session. The contract keys the record by the
   host-reported `calling_user_did` (`tenant_context`), never by a DID in
   the input, and refuses `store`/`forget` for delegated calls — an agent
   can never set or delete its user's policy.
2. **The platform grants the agent.** On T3N, a delegated call carries the
   data owner's DID as `calling_user_did` with `is_delegated` true. That
   grant is issued by the platform's member-delegation mechanism, outside
   this contract; the contract only reads the host context it is given.
3. **The agent calls `check`.** A delegated `check` reads exactly the
   granting user's record, evaluates the same rules, and — on ALLOW —
   records the spend against that user's daily counter in the same call. The
   response is only `{allowed, reason}`; the agent learns nothing about
   caps, counters, or the allowlist. An agent delegated for a different
   user gets `NO_POLICY`, never another user's record. These behaviours
   are pinned by tests (`delegated_check_records_spend_on_the_users_counters`,
   `delegated_check_cannot_reach_another_users_policy`).

What is **not** wired yet: the TypeScript client's `T3nSpendGuard` is the
user's own-session adapter and deliberately throws if asked to act for a
different DID. The delegated invoke path (agent session + member grant)
is the remaining client work in item 1 above; until it lands, external
builders can exercise the delegated semantics locally through the Rust
tests and the `LocalSpendGuard` mirror, and the live contract through
their own authenticated session.

## Traction: try it, and what counts

External builders can try Agent Spend Guard three ways:

- **Local, no credentials:** `./scripts/run-tests.sh` runs the contract
  tests, the TypeScript e2e mirror, and the demo; `web/` is a static demo
  of policy → check → decision.
- **Live contract, own session:** claim a Terminal 3 DID and test credits,
  then call `store`/`check`/`forget` on the deployed contract
  (`z:f54a491debe13359d5399f5b53c7748e38f21f1d:spend-guard`, v0.1.0) from
  your own authenticated session, or redeploy under your own tenant with
  `client/src/deploy.ts`.
- **Integration:** mirror the `SpendGuardClient` interface
  (`client/src/types.ts`) — `setPolicy`, `checkSpend`, `forgetPolicy` —
  and treat only `{allowed, reason}` as the contract surface.

For the Build+Scale Agent Micro Grant, traction is judged on credits
consumed across unique DIDs plus dashboard proof (80% of the score), with
visibility making up the rest. Honest current state: the live deployment
is verified by the author (store → allow → deny → forget on testnet); no
external users are claimed yet. The `web/` dashboard and the client's
local traction tally are demo surfaces — the submission-grade proof is
the platform-side per-DID credit metric.

## Security notes

- Responses, errors, and logs never contain policy values — enforced by
  tests (`check_response_never_contains_policy_values`).
- Money is integer minor units end-to-end; cap arithmetic is overflow-checked.
- The local adapter and web demo are mirrors for development, **not**
  security boundaries. The boundary is the T3N enclave.

## Payment safety: approvals and reservations

Payments above the approval threshold need a one-time user approval:
`approve` stores an approval for a specific amount and counterparty with
an expiry; a matching check or reserve consumes it exactly once.

For real payments use `reserve` → pay → `commit` (or `release` on
failure), keyed by an idempotency key. A reserve holds allowance without
finalizing spend, retries with the same key never double-count, and a
failed payment releases its hold instead of burning the daily allowance.
Plain `check` remains check-and-record for simple flows.

## Probing model and atomicity caveat

Reason codes are an oracle: an agent can binary-search the per-tx cap and
enumerate allowlist membership one check at a time. Checks and reserves
are therefore rate-limited per DID (100 per 60-second window), which
blunts probing without affecting normal payment rates. Policy values
themselves are never returned.

Counter updates are load-modify-save against the host kv-store inside
one contract call. Their atomicity depends on the host's transaction
semantics for a single call; this contract does not claim stronger
atomicity than the host provides.

## Roadmap

Currency and per-counterparty daily caps are supported in the policy.
Not yet: multi-currency conversion, approval notifications, and the
delegated agent invoke path in the TypeScript client (the contract side
already keys delegated checks to the granting user).
