//! Agent Spend Guard — policy logic.
//!
//! Host-independent core of the TEE contract. Everything in this module is
//! pure: it takes values and returns decisions, so it can be unit-tested
//! natively with `cargo test` and compiled unchanged into the WASM
//! component. The host bindings (kv-store, tenant-context, cluster time)
//! live in `lib.rs` behind `#[cfg(target_arch = "wasm32")]`, following the
//! reference private-vault layout.
//!
//! Privacy rule (from the T3 walkthrough): return answers, not values.
//! A `check` response contains only `allowed` plus a stable reason code —
//! never a cap, a counter, or an allowlist entry.

use std::collections::HashMap;

/// Seconds per UTC day. "Today" for the daily cap is the cluster day,
/// derived from `cluster_timestamp_secs()` on T3N so every node agrees.
pub const SECONDS_PER_DAY: u64 = 86_400;

/// Stable reason codes returned by `check`. These are safe to show to an
/// agent or a user: they name the rule that fired, never a policy value.
pub mod reason {
    pub const ALLOW: &str = "ALLOW";
    pub const NO_POLICY: &str = "NO_POLICY";
    pub const INVALID_AMOUNT: &str = "INVALID_AMOUNT";
    pub const COUNTERPARTY_NOT_ALLOWED: &str = "COUNTERPARTY_NOT_ALLOWED";
    pub const PER_TX_CAP_EXCEEDED: &str = "PER_TX_CAP_EXCEEDED";
    pub const DAILY_CAP_EXCEEDED: &str = "DAILY_CAP_EXCEEDED";
    pub const APPROVAL_REQUIRED: &str = "APPROVAL_REQUIRED";
    pub const RATE_LIMITED: &str = "RATE_LIMITED";
    pub const RESERVATION_NOT_FOUND: &str = "RESERVATION_NOT_FOUND";
}

/// Maximum allowlist entries a policy may carry.
pub const MAX_ALLOWLIST_ENTRIES: usize = 64;
/// Check/reserve calls allowed per DID per rate-limit window. Reason codes
/// let an agent probe policy shape (binary-search a cap, enumerate the
/// allowlist), so checks are budgeted; see README "Probing model".
pub const MAX_CHECKS_PER_WINDOW: u32 = 100;
pub const RATE_WINDOW_SECS: u64 = 60;
/// Maximum live one-time approvals per user.
pub const MAX_APPROVALS: usize = 16;

/// Normalize a counterparty for comparison: EVM addresses (`0x` + 40 hex)
/// compare case-insensitively; everything else stays exact-match.
pub fn normalize_counterparty(counterparty: &str) -> String {
    let bytes = counterparty.as_bytes();
    if bytes.len() == 42
        && bytes[0] == b'0'
        && (bytes[1] == b'x' || bytes[1] == b'X')
        && bytes[2..].iter().all(|b| b.is_ascii_hexdigit())
    {
        counterparty.to_ascii_lowercase()
    } else {
        counterparty.to_string()
    }
}

/// A user's private spend policy. Amounts are integer minor units (cents)
/// so arithmetic is exact — no floats anywhere near money.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// Maximum amount for a single payment.
    pub per_tx_cap_cents: u64,
    /// Maximum total amount per UTC day.
    pub daily_cap_cents: u64,
    /// Payments above this need explicit user approval. `u64::MAX` disables.
    pub approval_threshold_cents: u64,
    /// Counterparties the agent may pay (merchant ids / addresses / labels).
    pub allowlist: Vec<String>,
    /// Currency the cent amounts are denominated in (e.g. "USD").
    pub currency: String,
    /// Maximum total per counterparty per UTC day. 0 disables.
    pub per_counterparty_cap_cents: u64,
}

impl Policy {
    /// Validation errors name the field, never the value.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.per_tx_cap_cents == 0 {
            return Err("per_tx_cap_cents must be positive");
        }
        if self.daily_cap_cents == 0 {
            return Err("daily_cap_cents must be positive");
        }
        if self.daily_cap_cents < self.per_tx_cap_cents {
            return Err("daily_cap_cents must be at least per_tx_cap_cents");
        }
        if self.allowlist.iter().any(|c| c.trim().is_empty()) {
            return Err("allowlist entries must be non-empty");
        }
        if self.allowlist.len() > MAX_ALLOWLIST_ENTRIES {
            return Err("allowlist exceeds the entry limit");
        }
        if self.currency.trim().is_empty() {
            return Err("currency must be non-empty");
        }
        Ok(())
    }
}

/// Per-user spend counters. Only the current day is kept; older days are
/// discarded on rollover.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpendState {
    pub day_index: u64,
    pub spent_today_cents: u64,
    /// Allowance held by live reservations (not yet committed spend).
    pub reserved_today_cents: u64,
    /// Committed+reserved spend per normalized counterparty, today.
    pub per_counterparty_today: HashMap<String, u64>,
    /// Rate-limit window for check/reserve calls.
    pub window_start_secs: u64,
    pub window_checks: u32,
}

/// A one-time user approval for a specific payment above the threshold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approval {
    pub amount_cents: u64,
    pub counterparty: String,
    pub expires_at_secs: u64,
}

/// A reserved allowance hold, keyed by the caller's idempotency key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reservation {
    pub amount_cents: u64,
    pub counterparty: String,
    pub day_index: u64,
    pub committed: bool,
}

/// Today's counters preserved across `forget` so delete+re-store cannot
/// reset the daily allowance. Expires naturally at rollover.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tombstone {
    pub day_index: u64,
    pub spent_today_cents: u64,
    pub per_counterparty_today: HashMap<String, u64>,
}

/// The answer to a spend check. Deliberately carries no policy values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub allowed: bool,
    pub reason: &'static str,
}

fn deny(reason: &'static str) -> Decision {
    Decision {
        allowed: false,
        reason,
    }
}

/// UTC day index for a unix timestamp.
pub fn day_index(now_secs: u64) -> u64 {
    now_secs / SECONDS_PER_DAY
}

/// Evaluate one payment against a policy.
///
/// Semantics: check-and-record. If the decision is ALLOW, the amount is
/// added to today's counter inside the same call, so an agent cannot race
/// two checks against one remaining allowance. Denied checks record
/// nothing. Callers must only pay when `allowed` is true.
pub fn evaluate(
    policy: &Policy,
    state: &mut SpendState,
    amount_cents: u64,
    counterparty: &str,
    now_secs: u64,
) -> Decision {
    evaluate_with_approvals(policy, state, &mut Vec::new(), amount_cents, counterparty, now_secs, true)
}

/// Core evaluation. With `record` true an ALLOW finalizes spend immediately
/// (legacy check-and-record); with false it only validates (reserve path
/// records the hold itself). A live one-time approval matching amount and
/// counterparty is consumed to pass the approval threshold.
pub fn evaluate_with_approvals(
    policy: &Policy,
    state: &mut SpendState,
    approvals: &mut Vec<Approval>,
    amount_cents: u64,
    counterparty: &str,
    now_secs: u64,
    record: bool,
) -> Decision {
    rollover(state, now_secs);
    approvals.retain(|a| a.expires_at_secs > now_secs);

    if amount_cents == 0 {
        return deny(reason::INVALID_AMOUNT);
    }
    let normalized = normalize_counterparty(counterparty);
    if !policy
        .allowlist
        .iter()
        .any(|c| normalize_counterparty(c) == normalized)
    {
        return deny(reason::COUNTERPARTY_NOT_ALLOWED);
    }
    if amount_cents > policy.per_tx_cap_cents {
        return deny(reason::PER_TX_CAP_EXCEEDED);
    }
    let projected = state
        .spent_today_cents
        .checked_add(state.reserved_today_cents)
        .and_then(|t| t.checked_add(amount_cents));
    match projected {
        Some(total) if total <= policy.daily_cap_cents => {}
        _ => return deny(reason::DAILY_CAP_EXCEEDED),
    }
    if policy.per_counterparty_cap_cents > 0 {
        let cp_total = state
            .per_counterparty_today
            .get(&normalized)
            .copied()
            .unwrap_or(0)
            .checked_add(amount_cents);
        match cp_total {
            Some(total) if total <= policy.per_counterparty_cap_cents => {}
            _ => return deny(reason::DAILY_CAP_EXCEEDED),
        }
    }
    if amount_cents > policy.approval_threshold_cents {
        let pos = approvals.iter().position(|a| {
            a.amount_cents == amount_cents
                && normalize_counterparty(&a.counterparty) == normalized
                && a.expires_at_secs > now_secs
        });
        match pos {
            Some(i) => {
                approvals.remove(i);
            }
            None => return deny(reason::APPROVAL_REQUIRED),
        }
    }

    if record {
        state.spent_today_cents += amount_cents;
        *state.per_counterparty_today.entry(normalized).or_insert(0) += amount_cents;
    }
    Decision {
        allowed: true,
        reason: reason::ALLOW,
    }
}

/// Monotonic daily rollover: only a strictly later day resets counters, so
/// a backwards clock can never refund allowance.
pub fn rollover(state: &mut SpendState, now_secs: u64) {
    let today = day_index(now_secs);
    if today > state.day_index {
        state.day_index = today;
        state.spent_today_cents = 0;
        state.reserved_today_cents = 0;
        state.per_counterparty_today.clear();
    }
}

/// Budget check/reserve calls per DID. Returns false when over budget.
pub fn rate_limit_ok(state: &mut SpendState, now_secs: u64) -> bool {
    if now_secs >= state.window_start_secs.saturating_add(RATE_WINDOW_SECS) {
        state.window_start_secs = now_secs;
        state.window_checks = 0;
    }
    state.window_checks += 1;
    state.window_checks <= MAX_CHECKS_PER_WINDOW
}

/// One user's vault entry: policy plus counters.
#[derive(Debug, Clone)]
pub struct VaultEntry {
    pub policy: Policy,
    pub state: SpendState,
    pub approvals: Vec<Approval>,
    pub reservations: HashMap<String, Reservation>,
}

/// The vault: policies keyed by the calling user's DID.
///
/// On T3N this map is the contract's kv-store (`z:<tid>:vault`), keyed by
/// `hex(calling_user_did)` — never by a DID taken from the input, so an
/// agent can only ever reach the customer who granted it. The in-memory
/// version here exists so the full store/check/forget behaviour is
/// testable natively and in the local demo.
#[derive(Debug, Default)]
pub struct Vault {
    entries: HashMap<String, VaultEntry>,
    tombstones: HashMap<String, Tombstone>,
}

impl Vault {
    pub fn new() -> Self {
        Self::default()
    }

    /// Build a one-entry vault around a record loaded from kv-store. The
    /// WASM guest uses this so the exact native-tested dispatch below runs
    /// against the persisted entry, then writes the updated entry back.
    pub fn with_entry(calling_user_did: &str, entry: VaultEntry) -> Self {
        let mut vault = Self::new();
        vault.entries.insert(calling_user_did.to_string(), entry);
        vault
    }

    /// Build a vault carrying only a forget-tombstone (kv write-back path).
    pub fn with_tombstone(calling_user_did: &str, tombstone: Tombstone) -> Self {
        let mut vault = Self::new();
        vault.tombstones.insert(calling_user_did.to_string(), tombstone);
        vault
    }

    pub fn tombstone_for(&self, calling_user_did: &str) -> Option<Tombstone> {
        self.tombstones.get(calling_user_did).cloned()
    }

    /// Clone the entry for a caller, if one exists, for kv-store write-back.
    pub fn entry_for(&self, calling_user_did: &str) -> Option<VaultEntry> {
        self.entries.get(calling_user_did).cloned()
    }

    /// Store or replace the caller's policy. Refused for delegated calls:
    /// only the user themselves may set their policy.
    pub fn store(
        &mut self,
        calling_user_did: &str,
        is_delegated: bool,
        policy: Policy,
    ) -> Result<(), &'static str> {
        if is_delegated {
            return Err("delegated callers cannot store a policy");
        }
        policy.validate()?;
        // Replacing a policy keeps today's counters: a user must not be
        // able to reset their daily spend by re-storing — including via
        // forget+store, which leaves a tombstone applied here.
        let (state, approvals, reservations) = match self.entries.get(calling_user_did) {
            Some(e) => (e.state.clone(), e.approvals.clone(), e.reservations.clone()),
            None => match self.tombstones.get(calling_user_did) {
                Some(t) => (
                    SpendState {
                        day_index: t.day_index,
                        spent_today_cents: t.spent_today_cents,
                        per_counterparty_today: t.per_counterparty_today.clone(),
                        ..Default::default()
                    },
                    Vec::new(),
                    HashMap::new(),
                ),
                None => (SpendState::default(), Vec::new(), HashMap::new()),
            },
        };
        self.entries.insert(
            calling_user_did.to_string(),
            VaultEntry {
                policy,
                state,
                approvals,
                reservations,
            },
        );
        Ok(())
    }

    /// Ask whether the caller's agent may pay. The record read is always
    /// the calling user's — the DID comes from the host context, not input.
    pub fn check(
        &mut self,
        calling_user_did: &str,
        amount_cents: u64,
        counterparty: &str,
        now_secs: u64,
    ) -> Decision {
        match self.entries.get_mut(calling_user_did) {
            Some(entry) => {
                if !rate_limit_ok(&mut entry.state, now_secs) {
                    return deny(reason::RATE_LIMITED);
                }
                evaluate_with_approvals(
                    &entry.policy,
                    &mut entry.state,
                    &mut entry.approvals,
                    amount_cents,
                    counterparty,
                    now_secs,
                    true,
                )
            }
            None => deny(reason::NO_POLICY),
        }
    }

    /// Delete the caller's policy. Refused for delegated calls. Today's
    /// counters survive as a tombstone until rollover, so forget+store
    /// cannot reset the daily allowance.
    pub fn forget(&mut self, calling_user_did: &str, is_delegated: bool) -> Result<bool, &'static str> {
        if is_delegated {
            return Err("delegated callers cannot forget a policy");
        }
        match self.entries.remove(calling_user_did) {
            Some(entry) => {
                self.tombstones.insert(
                    calling_user_did.to_string(),
                    Tombstone {
                        day_index: entry.state.day_index,
                        spent_today_cents: entry.state.spent_today_cents,
                        per_counterparty_today: entry.state.per_counterparty_today.clone(),
                    },
                );
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Grant a one-time approval for a specific payment above the
    /// threshold. Only the user themselves may approve.
    pub fn approve(
        &mut self,
        calling_user_did: &str,
        is_delegated: bool,
        amount_cents: u64,
        counterparty: &str,
        expires_at_secs: u64,
        now_secs: u64,
    ) -> Result<(), &'static str> {
        if is_delegated {
            return Err("delegated callers cannot approve payments");
        }
        if amount_cents == 0 {
            return Err("approval amount must be positive");
        }
        if expires_at_secs <= now_secs {
            return Err("approval expiry must be in the future");
        }
        let entry = self
            .entries
            .get_mut(calling_user_did)
            .ok_or("no policy stored")?;
        entry.approvals.retain(|a| a.expires_at_secs > now_secs);
        if entry.approvals.len() >= MAX_APPROVALS {
            return Err("too many live approvals");
        }
        entry.approvals.push(Approval {
            amount_cents,
            counterparty: counterparty.to_string(),
            expires_at_secs,
        });
        Ok(())
    }

    /// Reserve allowance for a payment under an idempotency key. Retrying
    /// with the same key returns the original decision without reserving
    /// twice. The hold counts against the daily and per-counterparty caps
    /// until `commit` (payment succeeded) or `release` (payment failed).
    pub fn reserve(
        &mut self,
        calling_user_did: &str,
        amount_cents: u64,
        counterparty: &str,
        idempotency_key: &str,
        now_secs: u64,
    ) -> Decision {
        let entry = match self.entries.get_mut(calling_user_did) {
            Some(e) => e,
            None => return deny(reason::NO_POLICY),
        };
        rollover(&mut entry.state, now_secs);
        if let Some(existing) = entry.reservations.get(idempotency_key) {
            if existing.amount_cents == amount_cents
                && normalize_counterparty(&existing.counterparty) == normalize_counterparty(counterparty)
                && existing.day_index == entry.state.day_index
            {
                return Decision {
                    allowed: true,
                    reason: reason::ALLOW,
                };
            }
            return deny(reason::INVALID_AMOUNT);
        }
        if !rate_limit_ok(&mut entry.state, now_secs) {
            return deny(reason::RATE_LIMITED);
        }
        let decision = evaluate_with_approvals(
            &entry.policy,
            &mut entry.state,
            &mut entry.approvals,
            amount_cents,
            counterparty,
            now_secs,
            false,
        );
        if decision.allowed {
            entry.state.reserved_today_cents += amount_cents;
            *entry
                .state
                .per_counterparty_today
                .entry(normalize_counterparty(counterparty))
                .or_insert(0) += amount_cents;
            entry.reservations.insert(
                idempotency_key.to_string(),
                Reservation {
                    amount_cents,
                    counterparty: counterparty.to_string(),
                    day_index: entry.state.day_index,
                    committed: false,
                },
            );
        }
        decision
    }

    /// Mark a reserved payment as paid: the hold becomes final spend.
    pub fn commit(&mut self, calling_user_did: &str, idempotency_key: &str) -> Decision {
        let entry = match self.entries.get_mut(calling_user_did) {
            Some(e) => e,
            None => return deny(reason::NO_POLICY),
        };
        match entry.reservations.get_mut(idempotency_key) {
            Some(r) if !r.committed => {
                r.committed = true;
                entry.state.reserved_today_cents =
                    entry.state.reserved_today_cents.saturating_sub(r.amount_cents);
                entry.state.spent_today_cents += r.amount_cents;
                Decision {
                    allowed: true,
                    reason: reason::ALLOW,
                }
            }
            Some(_) => Decision {
                allowed: true,
                reason: reason::ALLOW,
            },
            None => deny(reason::RESERVATION_NOT_FOUND),
        }
    }

    /// Release a reserved payment that failed: the hold is returned.
    pub fn release(&mut self, calling_user_did: &str, idempotency_key: &str) -> Decision {
        let entry = match self.entries.get_mut(calling_user_did) {
            Some(e) => e,
            None => return deny(reason::NO_POLICY),
        };
        match entry.reservations.remove(idempotency_key) {
            Some(r) if !r.committed => {
                entry.state.reserved_today_cents =
                    entry.state.reserved_today_cents.saturating_sub(r.amount_cents);
                if let Some(total) = entry
                    .state
                    .per_counterparty_today
                    .get_mut(&normalize_counterparty(&r.counterparty))
                {
                    *total = total.saturating_sub(r.amount_cents);
                }
                Decision {
                    allowed: true,
                    reason: reason::ALLOW,
                }
            }
            Some(r) => {
                // Already committed: spend is final, release is a no-op deny.
                entry.reservations.insert(idempotency_key.to_string(), r);
                deny(reason::RESERVATION_NOT_FOUND)
            }
            None => deny(reason::RESERVATION_NOT_FOUND),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // 2026-12-01T00:00:00Z
    const DAY0: u64 = 1_796_083_200;

    fn policy() -> Policy {
        Policy {
            per_tx_cap_cents: 5_000,          // $50.00
            daily_cap_cents: 12_000,          // $120.00
            approval_threshold_cents: 4_000,  // $40.00
            allowlist: vec!["coffee-shop".into(), "bookstore".into()],
            currency: "USD".into(),
            per_counterparty_cap_cents: 0,
        }
    }

    #[test]
    fn allows_within_policy_and_records_spend() {
        let mut v = Vault::new();
        v.store("did:t3n:alice", false, policy()).unwrap();
        let d = v.check("did:t3n:alice", 1_200, "coffee-shop", DAY0 + 60);
        assert_eq!(d, Decision { allowed: true, reason: reason::ALLOW });
        // Second identical payment still fits: 1200 + 1200 <= 12000.
        let d = v.check("did:t3n:alice", 1_200, "bookstore", DAY0 + 120);
        assert!(d.allowed);
    }

    #[test]
    fn denies_over_per_tx_cap() {
        let mut v = Vault::new();
        v.store("did:t3n:alice", false, policy()).unwrap();
        let d = v.check("did:t3n:alice", 5_001, "coffee-shop", DAY0);
        assert_eq!(d, deny(reason::PER_TX_CAP_EXCEEDED));
    }

    #[test]
    fn denies_non_allowlisted_counterparty() {
        let mut v = Vault::new();
        v.store("did:t3n:alice", false, policy()).unwrap();
        let d = v.check("did:t3n:alice", 100, "casino", DAY0);
        assert_eq!(d, deny(reason::COUNTERPARTY_NOT_ALLOWED));
    }

    #[test]
    fn denies_over_daily_cap_and_denied_checks_record_nothing() {
        let mut v = Vault::new();
        v.store("did:t3n:alice", false, policy()).unwrap();
        // 3 x $40 = $120 exactly at the daily cap (threshold is "above", so $40 passes).
        for i in 0..3 {
            let d = v.check("did:t3n:alice", 4_000, "coffee-shop", DAY0 + i);
            assert!(d.allowed, "payment {i} should pass");
        }
        let d = v.check("did:t3n:alice", 1, "coffee-shop", DAY0 + 10);
        assert_eq!(d, deny(reason::DAILY_CAP_EXCEEDED));
        // A denied check must not consume allowance: still denied, same reason.
        let d = v.check("did:t3n:alice", 1, "coffee-shop", DAY0 + 11);
        assert_eq!(d, deny(reason::DAILY_CAP_EXCEEDED));
    }

    #[test]
    fn daily_cap_rolls_over_next_day() {
        let mut v = Vault::new();
        v.store("did:t3n:alice", false, policy()).unwrap();
        for i in 0..3 {
            assert!(v.check("did:t3n:alice", 4_000, "coffee-shop", DAY0 + i).allowed);
        }
        assert_eq!(
            v.check("did:t3n:alice", 100, "coffee-shop", DAY0 + 10),
            deny(reason::DAILY_CAP_EXCEEDED)
        );
        // Next UTC day: counter reset, payment allowed again.
        let d = v.check("did:t3n:alice", 100, "coffee-shop", DAY0 + SECONDS_PER_DAY);
        assert!(d.allowed);
    }

    #[test]
    fn approval_threshold_blocks_large_but_legal_payment() {
        let mut v = Vault::new();
        v.store("did:t3n:alice", false, policy()).unwrap();
        // $45 is under the $50 per-tx cap but above the $40 approval threshold.
        let d = v.check("did:t3n:alice", 4_500, "coffee-shop", DAY0);
        assert_eq!(d, deny(reason::APPROVAL_REQUIRED));
    }

    #[test]
    fn no_policy_and_zero_amount() {
        let mut v = Vault::new();
        assert_eq!(v.check("did:t3n:nobody", 100, "coffee-shop", DAY0), deny(reason::NO_POLICY));
        v.store("did:t3n:alice", false, policy()).unwrap();
        assert_eq!(v.check("did:t3n:alice", 0, "coffee-shop", DAY0), deny(reason::INVALID_AMOUNT));
    }

    #[test]
    fn delegated_callers_cannot_store_or_forget() {
        let mut v = Vault::new();
        assert!(v.store("did:t3n:alice", true, policy()).is_err());
        v.store("did:t3n:alice", false, policy()).unwrap();
        assert!(v.forget("did:t3n:alice", true).is_err());
        // The policy survived the delegated forget attempt.
        assert!(v.check("did:t3n:alice", 100, "coffee-shop", DAY0).allowed);
    }

    #[test]
    fn policies_are_isolated_per_did() {
        let mut v = Vault::new();
        v.store("did:t3n:alice", false, policy()).unwrap();
        // Bob has no policy; Alice's does not leak to him.
        assert_eq!(v.check("did:t3n:bob", 100, "coffee-shop", DAY0), deny(reason::NO_POLICY));
    }

    #[test]
    fn restoring_policy_keeps_daily_counters() {
        let mut v = Vault::new();
        v.store("did:t3n:alice", false, policy()).unwrap();
        for i in 0..3 {
            assert!(v.check("did:t3n:alice", 4_000, "coffee-shop", DAY0 + i).allowed);
        }
        // Re-store (even a looser policy) must not reset today's spend.
        let mut looser = policy();
        looser.daily_cap_cents = 12_000;
        v.store("did:t3n:alice", false, looser).unwrap();
        assert_eq!(
            v.check("did:t3n:alice", 100, "coffee-shop", DAY0 + 20),
            deny(reason::DAILY_CAP_EXCEEDED)
        );
    }

    #[test]
    fn forget_removes_policy() {
        let mut v = Vault::new();
        v.store("did:t3n:alice", false, policy()).unwrap();
        assert_eq!(v.forget("did:t3n:alice", false), Ok(true));
        assert_eq!(v.check("did:t3n:alice", 100, "coffee-shop", DAY0), deny(reason::NO_POLICY));
        assert_eq!(v.forget("did:t3n:alice", false), Ok(false));
    }

    #[test]
    fn invalid_policies_are_rejected() {
        let mut v = Vault::new();
        let mut p = policy();
        p.per_tx_cap_cents = 0;
        assert!(v.store("did:t3n:alice", false, p).is_err());
        let mut p = policy();
        p.daily_cap_cents = 100; // below per-tx cap
        assert!(v.store("did:t3n:alice", false, p).is_err());
        let mut p = policy();
        p.allowlist = vec!["  ".into()];
        assert!(v.store("did:t3n:alice", false, p).is_err());
    }

    #[test]
    fn overflow_amount_is_denied_not_wrapped() {
        let mut v = Vault::new();
        let mut p = policy();
        p.per_tx_cap_cents = u64::MAX;
        p.daily_cap_cents = u64::MAX;
        p.approval_threshold_cents = u64::MAX;
        v.store("did:t3n:alice", false, p).unwrap();
        assert!(v.check("did:t3n:alice", u64::MAX - 10, "coffee-shop", DAY0).allowed);
        // spent + amount would overflow u64: must deny, never wrap to allow.
        assert_eq!(
            v.check("did:t3n:alice", 100, "coffee-shop", DAY0 + 1),
            deny(reason::DAILY_CAP_EXCEEDED)
        );
    }

    #[test]
    fn rollover_boundary_is_exactly_midnight_utc() {
        let mut v = Vault::new();
        v.store("did:t3n:alice", false, policy()).unwrap();
        for i in 0..3 {
            assert!(v.check("did:t3n:alice", 4_000, "coffee-shop", DAY0 + i).allowed);
        }
        // Last second of the same UTC day: still capped.
        assert_eq!(
            v.check("did:t3n:alice", 100, "coffee-shop", DAY0 + SECONDS_PER_DAY - 1),
            deny(reason::DAILY_CAP_EXCEEDED)
        );
        // First second of the next UTC day: counter reset.
        assert!(v.check("did:t3n:alice", 100, "coffee-shop", DAY0 + SECONDS_PER_DAY).allowed);
    }

    #[test]
    fn multi_day_gap_resets_counter_once() {
        let mut v = Vault::new();
        v.store("did:t3n:alice", false, policy()).unwrap();
        for i in 0..3 {
            assert!(v.check("did:t3n:alice", 4_000, "coffee-shop", DAY0 + i).allowed);
        }
        // Five idle days later the allowance is one day's worth, not five:
        // three $40 payments fit, the fourth does not.
        let later = DAY0 + 5 * SECONDS_PER_DAY;
        for i in 0..3 {
            assert!(v.check("did:t3n:alice", 4_000, "coffee-shop", later + i).allowed);
        }
        assert_eq!(
            v.check("did:t3n:alice", 100, "coffee-shop", later + 10),
            deny(reason::DAILY_CAP_EXCEEDED)
        );
    }

    #[test]
    fn allowlist_matching_is_exact_and_case_sensitive() {
        let mut v = Vault::new();
        v.store("did:t3n:alice", false, policy()).unwrap();
        for near_miss in ["Coffee-Shop", "coffee-shop ", " coffee-shop", "coffee", "coffee-shops", ""] {
            assert_eq!(
                v.check("did:t3n:alice", 100, near_miss, DAY0),
                deny(reason::COUNTERPARTY_NOT_ALLOWED),
                "near-miss {near_miss:?} must not match"
            );
        }
        assert!(v.check("did:t3n:alice", 100, "coffee-shop", DAY0).allowed);
    }

    #[test]
    fn empty_allowlist_denies_every_counterparty() {
        let mut v = Vault::new();
        let mut p = policy();
        p.allowlist = Vec::new();
        v.store("did:t3n:alice", false, p).unwrap();
        assert_eq!(
            v.check("did:t3n:alice", 100, "coffee-shop", DAY0),
            deny(reason::COUNTERPARTY_NOT_ALLOWED)
        );
    }

    #[test]
    fn approval_threshold_boundary_and_zero_threshold() {
        let mut v = Vault::new();
        v.store("did:t3n:alice", false, policy()).unwrap();
        // Exactly at the $40 threshold: allowed ("above" triggers approval).
        assert!(v.check("did:t3n:alice", 4_000, "coffee-shop", DAY0).allowed);
        // One cent above: approval required, and the denial records nothing,
        // so a follow-up payment at the threshold still fits the daily cap.
        assert_eq!(
            v.check("did:t3n:alice", 4_001, "coffee-shop", DAY0 + 1),
            deny(reason::APPROVAL_REQUIRED)
        );
        assert!(v.check("did:t3n:alice", 4_000, "coffee-shop", DAY0 + 2).allowed);

        // A zero threshold means every positive payment needs approval.
        let mut strict = policy();
        strict.approval_threshold_cents = 0;
        v.store("did:t3n:bob", false, strict).unwrap();
        assert_eq!(
            v.check("did:t3n:bob", 1, "coffee-shop", DAY0),
            deny(reason::APPROVAL_REQUIRED)
        );
    }

    #[test]
    fn threshold_at_or_above_per_tx_cap_never_fires() {
        let mut v = Vault::new();
        let mut p = policy();
        p.approval_threshold_cents = p.per_tx_cap_cents;
        v.store("did:t3n:alice", false, p).unwrap();
        // At the per-tx cap exactly: allowed, not approval-gated.
        assert!(v.check("did:t3n:alice", 5_000, "coffee-shop", DAY0).allowed);
        // Above it, the per-tx cap fires first.
        assert_eq!(
            v.check("did:t3n:alice", 5_001, "coffee-shop", DAY0 + 1),
            deny(reason::PER_TX_CAP_EXCEEDED)
        );
    }

    #[test]
    fn rule_order_allowlist_before_caps_and_daily_before_approval() {
        let mut v = Vault::new();
        v.store("did:t3n:alice", false, policy()).unwrap();
        // Off-allowlist AND over the per-tx cap: allowlist reason wins.
        assert_eq!(
            v.check("did:t3n:alice", 99_999, "casino", DAY0),
            deny(reason::COUNTERPARTY_NOT_ALLOWED)
        );
        // Fill the daily cap, then an over-threshold payment reports the
        // daily cap (checked first), not APPROVAL_REQUIRED.
        for i in 0..3 {
            assert!(v.check("did:t3n:alice", 4_000, "coffee-shop", DAY0 + i).allowed);
        }
        assert_eq!(
            v.check("did:t3n:alice", 4_500, "coffee-shop", DAY0 + 10),
            deny(reason::DAILY_CAP_EXCEEDED)
        );
    }
    #[test]
    fn approval_allows_once_then_is_consumed() {
        let mut v = Vault::new();
        v.store("did:t3n:alice", false, policy()).unwrap();
        assert_eq!(v.check("did:t3n:alice", 4_500, "coffee-shop", DAY0), deny(reason::APPROVAL_REQUIRED));
        v.approve("did:t3n:alice", false, 4_500, "coffee-shop", DAY0 + 600, DAY0).unwrap();
        assert!(v.check("did:t3n:alice", 4_500, "coffee-shop", DAY0 + 10).allowed);
        // Consumed: the same payment needs a fresh approval.
        assert_eq!(v.check("did:t3n:alice", 4_500, "coffee-shop", DAY0 + 20), deny(reason::APPROVAL_REQUIRED));
    }

    #[test]
    fn approval_expiry_and_mismatch_do_not_allow() {
        let mut v = Vault::new();
        v.store("did:t3n:alice", false, policy()).unwrap();
        v.approve("did:t3n:alice", false, 4_500, "coffee-shop", DAY0 + 60, DAY0).unwrap();
        // Wrong counterparty: approval does not transfer.
        assert_eq!(v.check("did:t3n:alice", 4_500, "bookstore", DAY0 + 10), deny(reason::APPROVAL_REQUIRED));
        // Expired: no longer usable.
        assert_eq!(v.check("did:t3n:alice", 4_500, "coffee-shop", DAY0 + 61), deny(reason::APPROVAL_REQUIRED));
        // Delegated callers cannot approve.
        assert!(v.approve("did:t3n:alice", true, 4_500, "coffee-shop", DAY0 + 600, DAY0).is_err());
    }

    #[test]
    fn reserve_commit_release_and_idempotent_retry() {
        let mut v = Vault::new();
        v.store("did:t3n:alice", false, policy()).unwrap();
        assert!(v.reserve("did:t3n:alice", 4_000, "coffee-shop", "pay-1", DAY0).allowed);
        // Retry with the same key: allowed again, but reserved only once.
        assert!(v.reserve("did:t3n:alice", 4_000, "coffee-shop", "pay-1", DAY0 + 1).allowed);
        // Same key, different amount: rejected.
        assert_eq!(v.reserve("did:t3n:alice", 3_000, "coffee-shop", "pay-1", DAY0 + 2), deny(reason::INVALID_AMOUNT));
        // Payment failed: release returns the hold.
        assert!(v.release("did:t3n:alice", "pay-1").allowed);
        // Reserve again and commit: spend becomes final.
        assert!(v.reserve("did:t3n:alice", 4_000, "coffee-shop", "pay-2", DAY0 + 3).allowed);
        assert!(v.commit("did:t3n:alice", "pay-2").allowed);
        // Committed reservations cannot be released.
        assert_eq!(v.release("did:t3n:alice", "pay-2"), deny(reason::RESERVATION_NOT_FOUND));
        // Two more $40 payments fit ($120 cap); the next does not, proving
        // the committed $40 counted exactly once.
        assert!(v.check("did:t3n:alice", 4_000, "coffee-shop", DAY0 + 4).allowed);
        assert!(v.check("did:t3n:alice", 4_000, "coffee-shop", DAY0 + 5).allowed);
        assert_eq!(v.check("did:t3n:alice", 100, "coffee-shop", DAY0 + 6), deny(reason::DAILY_CAP_EXCEEDED));
    }

    #[test]
    fn forget_then_store_keeps_daily_counter() {
        let mut v = Vault::new();
        v.store("did:t3n:alice", false, policy()).unwrap();
        for i in 0..3 {
            assert!(v.check("did:t3n:alice", 4_000, "coffee-shop", DAY0 + i).allowed);
        }
        assert_eq!(v.forget("did:t3n:alice", false), Ok(true));
        v.store("did:t3n:alice", false, policy()).unwrap();
        // Tombstone applied: today's $120 is still spent.
        assert_eq!(v.check("did:t3n:alice", 100, "coffee-shop", DAY0 + 10), deny(reason::DAILY_CAP_EXCEEDED));
        // Next day the tombstone has rolled over.
        assert!(v.check("did:t3n:alice", 100, "coffee-shop", DAY0 + SECONDS_PER_DAY).allowed);
    }

    #[test]
    fn backwards_clock_does_not_reset_counter() {
        let mut v = Vault::new();
        v.store("did:t3n:alice", false, policy()).unwrap();
        for i in 0..3 {
            assert!(v.check("did:t3n:alice", 4_000, "coffee-shop", DAY0 + i).allowed);
        }
        // Clock jumps back a day: counters must not reset.
        assert_eq!(v.check("did:t3n:alice", 100, "coffee-shop", DAY0 - SECONDS_PER_DAY), deny(reason::DAILY_CAP_EXCEEDED));
    }

    #[test]
    fn evm_allowlist_normalizes_case_and_limit_enforced() {
        let mut v = Vault::new();
        let mut p = policy();
        p.allowlist = vec!["0xAbC000000000000000000000000000000000dEaD".into()];
        v.store("did:t3n:alice", false, p).unwrap();
        assert!(v.check("did:t3n:alice", 100, "0xabc000000000000000000000000000000000dead", DAY0).allowed);
        assert_eq!(v.check("did:t3n:alice", 100, "0xabc000000000000000000000000000000000beef", DAY0), deny(reason::COUNTERPARTY_NOT_ALLOWED));
        // Non-EVM entries stay case-sensitive.
        let mut p2 = policy();
        p2.allowlist = vec!["Coffee-Shop".into()];
        v.store("did:t3n:bob", false, p2).unwrap();
        assert_eq!(v.check("did:t3n:bob", 100, "coffee-shop", DAY0), deny(reason::COUNTERPARTY_NOT_ALLOWED));
        // Oversized allowlist rejected.
        let mut p3 = policy();
        p3.allowlist = (0..=MAX_ALLOWLIST_ENTRIES).map(|i| format!("cp-{i}")).collect();
        assert!(v.store("did:t3n:carol", false, p3).is_err());
    }

    #[test]
    fn per_counterparty_cap_and_rate_limit() {
        let mut v = Vault::new();
        let mut p = policy();
        p.per_counterparty_cap_cents = 5_000;
        v.store("did:t3n:alice", false, p).unwrap();
        assert!(v.check("did:t3n:alice", 4_000, "coffee-shop", DAY0).allowed);
        assert_eq!(v.check("did:t3n:alice", 2_000, "coffee-shop", DAY0 + 1), deny(reason::DAILY_CAP_EXCEEDED));
        assert!(v.check("did:t3n:alice", 2_000, "bookstore", DAY0 + 2).allowed);
        // Rate limit: exhaust the window with denied probes, then RATE_LIMITED.
        let mut v2 = Vault::new();
        v2.store("did:t3n:alice", false, policy()).unwrap();
        for _ in 0..MAX_CHECKS_PER_WINDOW {
            v2.check("did:t3n:alice", 100, "casino", DAY0);
        }
        assert_eq!(v2.check("did:t3n:alice", 100, "coffee-shop", DAY0), deny(reason::RATE_LIMITED));
        // Next window: checks flow again.
        assert!(v2.check("did:t3n:alice", 100, "coffee-shop", DAY0 + RATE_WINDOW_SECS).allowed);
    }
}
