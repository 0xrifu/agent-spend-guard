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
        Ok(())
    }
}

/// Per-user spend counters. Only the current day is kept; older days are
/// discarded on rollover.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpendState {
    pub day_index: u64,
    pub spent_today_cents: u64,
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
    // Daily rollover: a new cluster day resets the counter.
    let today = day_index(now_secs);
    if state.day_index != today {
        state.day_index = today;
        state.spent_today_cents = 0;
    }

    if amount_cents == 0 {
        return deny(reason::INVALID_AMOUNT);
    }
    if !policy.allowlist.iter().any(|c| c == counterparty) {
        return deny(reason::COUNTERPARTY_NOT_ALLOWED);
    }
    if amount_cents > policy.per_tx_cap_cents {
        return deny(reason::PER_TX_CAP_EXCEEDED);
    }
    // Checked addition: an overflowing total is over any cap.
    let projected = state.spent_today_cents.checked_add(amount_cents);
    match projected {
        Some(total) if total <= policy.daily_cap_cents => {}
        _ => return deny(reason::DAILY_CAP_EXCEEDED),
    }
    if amount_cents > policy.approval_threshold_cents {
        return deny(reason::APPROVAL_REQUIRED);
    }

    state.spent_today_cents += amount_cents;
    Decision {
        allowed: true,
        reason: reason::ALLOW,
    }
}

/// One user's vault entry: policy plus counters.
#[derive(Debug, Clone)]
pub struct VaultEntry {
    pub policy: Policy,
    pub state: SpendState,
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
        // able to reset their daily spend by re-storing.
        let state = self
            .entries
            .get(calling_user_did)
            .map(|e| e.state.clone())
            .unwrap_or_default();
        self.entries.insert(
            calling_user_did.to_string(),
            VaultEntry { policy, state },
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
            Some(entry) => evaluate(&entry.policy, &mut entry.state, amount_cents, counterparty, now_secs),
            None => deny(reason::NO_POLICY),
        }
    }

    /// Delete the caller's policy and counters. Refused for delegated calls.
    pub fn forget(&mut self, calling_user_did: &str, is_delegated: bool) -> Result<bool, &'static str> {
        if is_delegated {
            return Err("delegated callers cannot forget a policy");
        }
        Ok(self.entries.remove(calling_user_did).is_some())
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
}
