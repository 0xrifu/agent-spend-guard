//! Agent Spend Guard — TEE contract entry points.
//!
//! Shape follows the Terminal 3 reference private-vault contract: exported
//! functions take JSON bytes (`generic-input`) and return
//! `result<list<u8>, string>`. On T3N the host bindings (`tenant-context`,
//! `kv-store`, cluster time) are generated from `wit/` by wit-bindgen and
//! live in the `#[cfg(target_arch = "wasm32")]` module at the bottom, so
//! `cargo test` runs the same dispatch natively against an in-memory vault.
//!
//! The JSON handling here is a deliberately small, dependency-free reader
//! for the three fixed input shapes. It rejects anything it cannot parse
//! exactly, and its error messages name fields, never values.

extern crate alloc;

pub mod logic;

use logic::{Approval, Decision, Policy, Reservation, SpendState, Tombstone, Vault, VaultEntry};
use std::collections::HashMap;

/// Who is calling, as reported by the host's `tenant-context` interface.
/// On T3N: `calling_user_did` is the data owner (the user, or the customer
/// an agent was granted for), `is_delegated` is true on agent calls.
#[derive(Debug, Clone)]
pub struct CallerContext {
    pub calling_user_did: String,
    pub is_delegated: bool,
    /// Cluster time (`cluster_timestamp_secs()`), so every node agrees on
    /// which UTC day a check belongs to.
    pub now_secs: u64,
}

// ---------------------------------------------------------------------------
// Minimal JSON readers for the fixed input shapes.
// ---------------------------------------------------------------------------

fn parse_json(input: &str) -> Result<serde_json::Value, String> {
    serde_json::from_str(input).map_err(|_| "input must be valid JSON".to_string())
}

fn field<'a>(value: &'a serde_json::Value, key: &str) -> Result<&'a serde_json::Value, String> {
    value
        .get(key)
        .ok_or_else(|| format!("missing field: {key}"))
}

fn read_u64(value: &serde_json::Value, key: &str) -> Result<u64, String> {
    field(value, key)?
        .as_u64()
        .ok_or_else(|| format!("field must be a non-negative integer: {key}"))
}

fn read_u64_opt(value: &serde_json::Value, key: &str, default: u64) -> Result<u64, String> {
    match value.get(key) {
        None => Ok(default),
        Some(v) => v
            .as_u64()
            .ok_or_else(|| format!("field must be a non-negative integer: {key}")),
    }
}

fn read_string(value: &serde_json::Value, key: &str) -> Result<String, String> {
    field(value, key)?
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| format!("field must be a string: {key}"))
}

fn read_string_opt(value: &serde_json::Value, key: &str, default: &str) -> Result<String, String> {
    match value.get(key) {
        None => Ok(default.to_string()),
        Some(v) => v
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| format!("field must be a string: {key}")),
    }
}

fn read_string_array(value: &serde_json::Value, key: &str) -> Result<Vec<String>, String> {
    let arr = field(value, key)?
        .as_array()
        .ok_or_else(|| format!("field must be an array: {key}"))?;
    arr.iter()
        .map(|item| {
            item.as_str()
                .map(str::to_string)
                .ok_or_else(|| format!("array must contain only strings: {key}"))
        })
        .collect()
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn policy_from_value(value: &serde_json::Value) -> Result<Policy, String> {
    Ok(Policy {
        per_tx_cap_cents: read_u64(value, "per_tx_cap_cents")?,
        daily_cap_cents: read_u64(value, "daily_cap_cents")?,
        approval_threshold_cents: read_u64_opt(value, "approval_threshold_cents", u64::MAX)?,
        allowlist: read_string_array(value, "allowlist")?,
        currency: read_string_opt(value, "currency", "USD")?,
        per_counterparty_cap_cents: read_u64_opt(value, "per_counterparty_cap_cents", 0)?,
    })
}

fn parse_policy(input: &str) -> Result<Policy, String> {
    policy_from_value(&parse_json(input)?)
}

#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
fn serialize_entry(entry: &VaultEntry) -> Vec<u8> {
    let approvals: Vec<serde_json::Value> = entry
        .approvals
        .iter()
        .map(|a| {
            serde_json::json!({
                "amount_cents": a.amount_cents,
                "counterparty": a.counterparty,
                "expires_at_secs": a.expires_at_secs,
            })
        })
        .collect();
    let reservations: Vec<serde_json::Value> = entry
        .reservations
        .iter()
        .map(|(key, r)| {
            serde_json::json!({
                "key": key,
                "amount_cents": r.amount_cents,
                "counterparty": r.counterparty,
                "day_index": r.day_index,
                "committed": r.committed,
            })
        })
        .collect();
    let per_counterparty: serde_json::Map<String, serde_json::Value> = entry
        .state
        .per_counterparty_today
        .iter()
        .map(|(k, v)| (k.clone(), serde_json::json!(v)))
        .collect();
    serde_json::json!({
        "per_tx_cap_cents": entry.policy.per_tx_cap_cents,
        "daily_cap_cents": entry.policy.daily_cap_cents,
        "approval_threshold_cents": entry.policy.approval_threshold_cents,
        "allowlist": entry.policy.allowlist,
        "currency": entry.policy.currency,
        "per_counterparty_cap_cents": entry.policy.per_counterparty_cap_cents,
        "day_index": entry.state.day_index,
        "spent_today_cents": entry.state.spent_today_cents,
        "reserved_today_cents": entry.state.reserved_today_cents,
        "per_counterparty_today": per_counterparty,
        "window_start_secs": entry.state.window_start_secs,
        "window_checks": entry.state.window_checks,
        "approvals": approvals,
        "reservations": reservations,
    })
    .to_string()
    .into_bytes()
}

#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
fn serialize_tombstone(tombstone: &Tombstone) -> Vec<u8> {
    let per_counterparty: serde_json::Map<String, serde_json::Value> = tombstone
        .per_counterparty_today
        .iter()
        .map(|(k, v)| (k.clone(), serde_json::json!(v)))
        .collect();
    serde_json::json!({
        "tombstone_day_index": tombstone.day_index,
        "tombstone_spent_today_cents": tombstone.spent_today_cents,
        "tombstone_per_counterparty_today": per_counterparty,
    })
    .to_string()
    .into_bytes()
}

#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
fn parse_tombstone(bytes: &[u8]) -> Option<Tombstone> {
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let day_index = value.get("tombstone_day_index")?.as_u64()?;
    let per_counterparty_today = value
        .get("tombstone_per_counterparty_today")
        .and_then(|v| v.as_object())
        .map(|obj| {
            obj.iter()
                .filter_map(|(k, v)| v.as_u64().map(|n| (k.clone(), n)))
                .collect()
        })
        .unwrap_or_default();
    Some(Tombstone {
        day_index,
        spent_today_cents: value
            .get("tombstone_spent_today_cents")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
        per_counterparty_today,
    })
}

#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
fn parse_entry(bytes: &[u8]) -> Result<VaultEntry, String> {
    let input = std::str::from_utf8(bytes).map_err(|_| "stored policy must be UTF-8 JSON".to_string())?;
    let value = parse_json(input)?;
    let policy = policy_from_value(&value)?;
    policy.validate().map_err(str::to_string)?;
    let per_counterparty_today: HashMap<String, u64> = value
        .get("per_counterparty_today")
        .and_then(|v| v.as_object())
        .map(|obj| {
            obj.iter()
                .filter_map(|(k, v)| v.as_u64().map(|n| (k.clone(), n)))
                .collect()
        })
        .unwrap_or_default();
    let approvals = value
        .get("approvals")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|a| {
                    Some(Approval {
                        amount_cents: a.get("amount_cents")?.as_u64()?,
                        counterparty: a.get("counterparty")?.as_str()?.to_string(),
                        expires_at_secs: a.get("expires_at_secs")?.as_u64()?,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let reservations = value
        .get("reservations")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|r| {
                    Some((
                        r.get("key")?.as_str()?.to_string(),
                        Reservation {
                            amount_cents: r.get("amount_cents")?.as_u64()?,
                            counterparty: r.get("counterparty")?.as_str()?.to_string(),
                            day_index: r.get("day_index")?.as_u64()?,
                            committed: r.get("committed")?.as_bool()?,
                        },
                    ))
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(VaultEntry {
        policy,
        state: SpendState {
            day_index: read_u64_opt(&value, "day_index", 0)?,
            spent_today_cents: read_u64_opt(&value, "spent_today_cents", 0)?,
            reserved_today_cents: read_u64_opt(&value, "reserved_today_cents", 0)?,
            per_counterparty_today,
            window_start_secs: read_u64_opt(&value, "window_start_secs", 0)?,
            window_checks: read_u64_opt(&value, "window_checks", 0)? as u32,
        },
        approvals,
        reservations,
    })
}

fn decision_json(d: &Decision) -> String {
    format!(
        "{{\"allowed\":{},\"reason\":\"{}\"}}",
        d.allowed,
        json_escape(d.reason)
    )
}

// ---------------------------------------------------------------------------
// Exported functions. Each takes JSON bytes and returns JSON bytes or an
// error string, exactly like the reference vault's `contracts` interface.
// ---------------------------------------------------------------------------

/// `store` — the user stores their own policy. Refused for delegated calls.
pub fn store(vault: &mut Vault, caller: &CallerContext, input: &[u8]) -> Result<Vec<u8>, String> {
    let input = std::str::from_utf8(input).map_err(|_| "input must be UTF-8 JSON".to_string())?;
    let policy = parse_policy(input)?;
    vault
        .store(&caller.calling_user_did, caller.is_delegated, policy)
        .map_err(str::to_string)?;
    Ok(b"{\"stored\":true}".to_vec())
}

/// `check` — answer allow/deny for one payment. Returns only the decision.
pub fn check(vault: &mut Vault, caller: &CallerContext, input: &[u8]) -> Result<Vec<u8>, String> {
    let input = std::str::from_utf8(input).map_err(|_| "input must be UTF-8 JSON".to_string())?;
    let value = parse_json(input)?;
    let amount_cents = read_u64(&value, "amount_cents")?;
    let counterparty = read_string(&value, "counterparty")?;
    let decision = vault.check(
        &caller.calling_user_did,
        amount_cents,
        &counterparty,
        caller.now_secs,
    );
    Ok(decision_json(&decision).into_bytes())
}

/// `approve` — the user grants a one-time approval for a specific payment
/// above the threshold. Refused for delegated calls.
pub fn approve(vault: &mut Vault, caller: &CallerContext, input: &[u8]) -> Result<Vec<u8>, String> {
    let input = std::str::from_utf8(input).map_err(|_| "input must be UTF-8 JSON".to_string())?;
    let value = parse_json(input)?;
    let amount_cents = read_u64(&value, "amount_cents")?;
    let counterparty = read_string(&value, "counterparty")?;
    let expires_at_secs = read_u64(&value, "expires_at_secs")?;
    vault
        .approve(
            &caller.calling_user_did,
            caller.is_delegated,
            amount_cents,
            &counterparty,
            expires_at_secs,
            caller.now_secs,
        )
        .map_err(str::to_string)?;
    Ok(b"{\"approved\":true}".to_vec())
}

/// `reserve` — hold allowance for a payment under an idempotency key.
pub fn reserve(vault: &mut Vault, caller: &CallerContext, input: &[u8]) -> Result<Vec<u8>, String> {
    let input = std::str::from_utf8(input).map_err(|_| "input must be UTF-8 JSON".to_string())?;
    let value = parse_json(input)?;
    let amount_cents = read_u64(&value, "amount_cents")?;
    let counterparty = read_string(&value, "counterparty")?;
    let key = read_string(&value, "idempotency_key")?;
    let decision = vault.reserve(
        &caller.calling_user_did,
        amount_cents,
        &counterparty,
        &key,
        caller.now_secs,
    );
    Ok(decision_json(&decision).into_bytes())
}

/// `commit` — mark a reserved payment as paid.
pub fn commit(vault: &mut Vault, caller: &CallerContext, input: &[u8]) -> Result<Vec<u8>, String> {
    let input = std::str::from_utf8(input).map_err(|_| "input must be UTF-8 JSON".to_string())?;
    let value = parse_json(input)?;
    let key = read_string(&value, "idempotency_key")?;
    let decision = vault.commit(&caller.calling_user_did, &key);
    Ok(decision_json(&decision).into_bytes())
}

/// `release` — return a reserved payment's hold after a failed payment.
pub fn release(vault: &mut Vault, caller: &CallerContext, input: &[u8]) -> Result<Vec<u8>, String> {
    let input = std::str::from_utf8(input).map_err(|_| "input must be UTF-8 JSON".to_string())?;
    let value = parse_json(input)?;
    let key = read_string(&value, "idempotency_key")?;
    let decision = vault.release(&caller.calling_user_did, &key);
    Ok(decision_json(&decision).into_bytes())
}

/// `forget` — delete the caller's policy. Refused for delegated calls.
pub fn forget(vault: &mut Vault, caller: &CallerContext, _input: &[u8]) -> Result<Vec<u8>, String> {
    let existed = vault
        .forget(&caller.calling_user_did, caller.is_delegated)
        .map_err(str::to_string)?;
    Ok(format!("{{\"forgotten\":{existed}}}").into_bytes())
}

// ---------------------------------------------------------------------------
// WASM host bindings (T3N), generated by wit-bindgen from wit/world.wit.
// The guest loads the caller's one kv-store entry, runs the exact native-
// tested dispatch above against it, and writes the updated entry back in
// the same host transaction.
// ---------------------------------------------------------------------------
#[cfg(target_arch = "wasm32")]
mod guest {
    use alloc::format;
    use alloc::string::{String, ToString};
    use alloc::vec::Vec;

    use super::{parse_entry, parse_tombstone, serialize_entry, serialize_tombstone, CallerContext, Vault};

    wit_bindgen::generate!({
        world: "agent-spend-guard",
        path: "wit",
        generate_all,
    });

    use exports::z::agent_spend_guard::contracts::{GenericInput, Guest};
    use host::interfaces::{kv_store, logging};
    use host::tenant::tenant_context;

    const VAULT_MAP_TAIL: &str = "vault";

    fn hex_encode(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
        out
    }

    fn vault_map() -> String {
        format!(
            "z:{}:{}",
            hex_encode(&tenant_context::tenant_did()),
            VAULT_MAP_TAIL
        )
    }

    fn caller() -> Result<(String, CallerContext), String> {
        let did = tenant_context::calling_user_did().ok_or_else(|| {
            "no calling user: call this contract through an authenticated T3N session".to_string()
        })?;
        let key = hex_encode(&did);
        Ok((
            key.clone(),
            CallerContext {
                calling_user_did: key,
                is_delegated: tenant_context::is_delegated(),
                now_secs: tenant_context::cluster_timestamp_secs(),
            },
        ))
    }

    fn input(req: &GenericInput) -> Result<&[u8], String> {
        req.input
            .as_deref()
            .ok_or_else(|| "missing input".to_string())
    }

    fn load_vault(map: &str, key: &str) -> Result<Vault, String> {
        match kv_store::get(map, key.as_bytes())? {
            Some(bytes) => {
                if let Some(tombstone) = parse_tombstone(&bytes) {
                    return Ok(Vault::with_tombstone(key, tombstone));
                }
                let entry = parse_entry(&bytes)
                    .map_err(|_| "stored policy could not be read".to_string())?;
                Ok(Vault::with_entry(key, entry))
            }
            None => Ok(Vault::new()),
        }
    }

    fn save_vault(map: &str, key: &str, vault: &Vault) -> Result<(), String> {
        if let Some(entry) = vault.entry_for(key) {
            kv_store::put(map, key.as_bytes(), &serialize_entry(&entry))?;
        } else if let Some(tombstone) = vault.tombstone_for(key) {
            kv_store::put(map, key.as_bytes(), &serialize_tombstone(&tombstone))?;
        }
        Ok(())
    }

    struct Component;

    impl Guest for Component {
        fn store(req: GenericInput) -> Result<Vec<u8>, String> {
            let (key, caller) = caller()?;
            let map = vault_map();
            let mut vault = load_vault(&map, &key)?;
            let out = super::store(&mut vault, &caller, input(&req)?)?;
            save_vault(&map, &key, &vault)?;
            logging::info("store: spend policy saved")?;
            Ok(out)
        }

        fn check(req: GenericInput) -> Result<Vec<u8>, String> {
            let (key, caller) = caller()?;
            let map = vault_map();
            let mut vault = load_vault(&map, &key)?;
            let out = super::check(&mut vault, &caller, input(&req)?)?;
            // Persist an ALLOW's spend (and any daily rollover) atomically
            // with the decision in the host transaction.
            save_vault(&map, &key, &vault)?;
            logging::info("check: spend decision returned")?;
            Ok(out)
        }

        fn approve(req: GenericInput) -> Result<Vec<u8>, String> {
            let (key, caller) = caller()?;
            let map = vault_map();
            let mut vault = load_vault(&map, &key)?;
            let out = super::approve(&mut vault, &caller, input(&req)?)?;
            save_vault(&map, &key, &vault)?;
            logging::info("approve: one-time approval stored")?;
            Ok(out)
        }

        fn reserve(req: GenericInput) -> Result<Vec<u8>, String> {
            let (key, caller) = caller()?;
            let map = vault_map();
            let mut vault = load_vault(&map, &key)?;
            let out = super::reserve(&mut vault, &caller, input(&req)?)?;
            save_vault(&map, &key, &vault)?;
            logging::info("reserve: spend decision returned")?;
            Ok(out)
        }

        fn commit(req: GenericInput) -> Result<Vec<u8>, String> {
            let (key, caller) = caller()?;
            let map = vault_map();
            let mut vault = load_vault(&map, &key)?;
            let out = super::commit(&mut vault, &caller, input(&req)?)?;
            save_vault(&map, &key, &vault)?;
            logging::info("commit: reservation settled")?;
            Ok(out)
        }

        fn release(req: GenericInput) -> Result<Vec<u8>, String> {
            let (key, caller) = caller()?;
            let map = vault_map();
            let mut vault = load_vault(&map, &key)?;
            let out = super::release(&mut vault, &caller, input(&req)?)?;
            save_vault(&map, &key, &vault)?;
            logging::info("release: reservation settled")?;
            Ok(out)
        }

        fn forget(req: GenericInput) -> Result<Vec<u8>, String> {
            let _ = req;
            let (key, caller) = caller()?;
            let map = vault_map();
            let mut vault = load_vault(&map, &key)?;
            let out = super::forget(&mut vault, &caller, b"{}")?;
            // Persist the tombstone so forget+store cannot reset today.
            save_vault(&map, &key, &vault)?;
            logging::info("forget: spend policy deleted")?;
            Ok(out)
        }
    }

    export!(Component);
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY0: u64 = 1_796_083_200;

    fn user() -> CallerContext {
        CallerContext {
            calling_user_did: "did:t3n:alice".into(),
            is_delegated: false,
            now_secs: DAY0,
        }
    }

    fn agent_for_alice() -> CallerContext {
        CallerContext {
            calling_user_did: "did:t3n:alice".into(),
            is_delegated: true,
            now_secs: DAY0,
        }
    }

    const POLICY_JSON: &[u8] = br#"{
        "per_tx_cap_cents": 5000,
        "daily_cap_cents": 12000,
        "approval_threshold_cents": 4000,
        "allowlist": ["coffee-shop", "bookstore"]
    }"#;

    #[test]
    fn store_then_agent_check_round_trip() {
        let mut v = Vault::new();
        let out = store(&mut v, &user(), POLICY_JSON).unwrap();
        assert_eq!(out, b"{\"stored\":true}");

        let out = check(
            &mut v,
            &agent_for_alice(),
            br#"{"amount_cents": 1200, "counterparty": "coffee-shop"}"#,
        )
        .unwrap();
        assert_eq!(out, br#"{"allowed":true,"reason":"ALLOW"}"#);

        let out = check(
            &mut v,
            &agent_for_alice(),
            br#"{"amount_cents": 9900, "counterparty": "coffee-shop"}"#,
        )
        .unwrap();
        assert_eq!(out, br#"{"allowed":false,"reason":"PER_TX_CAP_EXCEEDED"}"#);
    }

    #[test]
    fn check_response_never_contains_policy_values() {
        let mut v = Vault::new();
        store(&mut v, &user(), POLICY_JSON).unwrap();
        let out = check(
            &mut v,
            &agent_for_alice(),
            br#"{"amount_cents": 100, "counterparty": "casino"}"#,
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        for secret in ["5000", "12000", "4000", "coffee-shop", "bookstore"] {
            assert!(!text.contains(secret), "response leaked: {secret}");
        }
    }

    #[test]
    fn delegated_store_and_forget_are_refused() {
        let mut v = Vault::new();
        assert!(store(&mut v, &agent_for_alice(), POLICY_JSON).is_err());
        store(&mut v, &user(), POLICY_JSON).unwrap();
        assert!(forget(&mut v, &agent_for_alice(), b"{}").is_err());
        assert_eq!(forget(&mut v, &user(), b"{}").unwrap(), b"{\"forgotten\":true}");
    }

    #[test]
    fn delegated_check_records_spend_on_the_users_counters() {
        let mut v = Vault::new();
        store(&mut v, &user(), POLICY_JSON).unwrap();
        // The agent (delegated) spends $40 three times: daily cap reached.
        for _ in 0..3 {
            let out = check(
                &mut v,
                &agent_for_alice(),
                br#"{"amount_cents": 4000, "counterparty": "coffee-shop"}"#,
            )
            .unwrap();
            assert_eq!(out, br#"{"allowed":true,"reason":"ALLOW"}"#);
        }
        // The user's own next check sees the agent's recorded spend.
        let out = check(
            &mut v,
            &user(),
            br#"{"amount_cents": 100, "counterparty": "coffee-shop"}"#,
        )
        .unwrap();
        assert_eq!(out, br#"{"allowed":false,"reason":"DAILY_CAP_EXCEEDED"}"#);
    }

    #[test]
    fn delegated_check_cannot_reach_another_users_policy() {
        let mut v = Vault::new();
        store(&mut v, &user(), POLICY_JSON).unwrap();
        // An agent delegated for Bob (host reports Bob as calling user)
        // gets NO_POLICY; Alice's record is unreachable from his context.
        let agent_for_bob = CallerContext {
            calling_user_did: "did:t3n:bob".into(),
            is_delegated: true,
            now_secs: DAY0,
        };
        let out = check(
            &mut v,
            &agent_for_bob,
            br#"{"amount_cents": 100, "counterparty": "coffee-shop"}"#,
        )
        .unwrap();
        assert_eq!(out, br#"{"allowed":false,"reason":"NO_POLICY"}"#);
        // Alice's allowance is untouched by Bob's agent.
        let out = check(
            &mut v,
            &agent_for_alice(),
            br#"{"amount_cents": 100, "counterparty": "coffee-shop"}"#,
        )
        .unwrap();
        assert_eq!(out, br#"{"allowed":true,"reason":"ALLOW"}"#);
    }

    #[test]
    fn malformed_inputs_error_without_echoing_values() {
        let mut v = Vault::new();
        let err = store(&mut v, &user(), br#"{"per_tx_cap_cents": "lots"}"#).unwrap_err();
        assert!(err.contains("per_tx_cap_cents"));
        assert!(!err.contains("lots"));
        assert!(check(&mut v, &user(), b"not json").is_err());
        assert!(check(&mut v, &user(), br#"{"amount_cents": -5, "counterparty": "x"}"#).is_err());
    }

    #[test]
    fn persisted_entry_round_trips_policy_and_counters() {
        let mut v = Vault::new();
        store(&mut v, &user(), POLICY_JSON).unwrap();
        check(
            &mut v,
            &agent_for_alice(),
            br#"{"amount_cents": 1200, "counterparty": "coffee-shop"}"#,
        )
        .unwrap();

        let entry = v.entry_for("did:t3n:alice").unwrap();
        let restored = parse_entry(&serialize_entry(&entry)).unwrap();
        assert_eq!(restored.policy, entry.policy);
        assert_eq!(restored.state, entry.state);
        assert_eq!(restored.state.spent_today_cents, 1200);
    }

    #[test]
    fn approval_threshold_is_optional() {
        let mut v = Vault::new();
        store(
            &mut v,
            &user(),
            br#"{"per_tx_cap_cents": 5000, "daily_cap_cents": 12000, "allowlist": ["coffee-shop"]}"#,
        )
        .unwrap();
        // No threshold stored: a $49 payment under the per-tx cap is allowed.
        let out = check(
            &mut v,
            &agent_for_alice(),
            br#"{"amount_cents": 4900, "counterparty": "coffee-shop"}"#,
        )
        .unwrap();
        assert_eq!(out, br#"{"allowed":true,"reason":"ALLOW"}"#);
    }
    #[test]
    fn parser_handles_keys_inside_strings_and_brackets() {
        let mut v = Vault::new();
        // A counterparty literally containing a fake key and a bracket.
        store(
            &mut v,
            &user(),
            br#"{"per_tx_cap_cents": 5000, "daily_cap_cents": 12000, "allowlist": ["a]b", "x \"amount_cents\": 99999", "caf\u00e9"]}"#,
        )
        .unwrap();
        let out = check(
            &mut v,
            &agent_for_alice(),
            br#"{"amount_cents": 100, "counterparty": "a]b"}"#,
        )
        .unwrap();
        assert_eq!(out, br#"{"allowed":true,"reason":"ALLOW"}"#);
        // The fake key inside the allowlist string must not shadow the real amount.
        let out = check(
            &mut v,
            &agent_for_alice(),
            br#"{"amount_cents": 100, "counterparty": "caf\u00e9"}"#,
        )
        .unwrap();
        assert_eq!(out, br#"{"allowed":true,"reason":"ALLOW"}"#);
    }

    #[test]
    fn approve_reserve_commit_flow_over_json() {
        let mut v = Vault::new();
        store(&mut v, &user(), POLICY_JSON).unwrap();
        // $45 needs approval; user approves once.
        approve(
            &mut v,
            &user(),
            format!(r#"{{"amount_cents": 4500, "counterparty": "coffee-shop", "expires_at_secs": {}}}"#, DAY0 + 600).as_bytes(),
        )
        .unwrap();
        let out = reserve(
            &mut v,
            &agent_for_alice(),
            br#"{"amount_cents": 4500, "counterparty": "coffee-shop", "idempotency_key": "p1"}"#,
        )
        .unwrap();
        assert_eq!(out, br#"{"allowed":true,"reason":"ALLOW"}"#);
        // Retry: same key, no double reserve.
        let out = reserve(
            &mut v,
            &agent_for_alice(),
            br#"{"amount_cents": 4500, "counterparty": "coffee-shop", "idempotency_key": "p1"}"#,
        )
        .unwrap();
        assert_eq!(out, br#"{"allowed":true,"reason":"ALLOW"}"#);
        let out = commit(&mut v, &agent_for_alice(), br#"{"idempotency_key": "p1"}"#).unwrap();
        assert_eq!(out, br#"{"allowed":true,"reason":"ALLOW"}"#);
        // $45 spent; $75 remains: a $40 check passes, another $40 does not.
        let out = check(&mut v, &agent_for_alice(), br#"{"amount_cents": 4000, "counterparty": "bookstore"}"#).unwrap();
        assert_eq!(out, br#"{"allowed":true,"reason":"ALLOW"}"#);
        let out = check(&mut v, &agent_for_alice(), br#"{"amount_cents": 4000, "counterparty": "bookstore"}"#).unwrap();
        assert_eq!(out, br#"{"allowed":false,"reason":"DAILY_CAP_EXCEEDED"}"#);
    }
    #[test]
    fn shared_test_vectors_match() {
        let raw = include_str!("../../test-vectors.json");
        let doc: serde_json::Value = serde_json::from_str(raw).unwrap();
        for case in doc["cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let mut v = Vault::new();
            let policy = policy_from_value(&case["policy"]).unwrap();
            v.store("did:t3n:alice", false, policy).unwrap();
            let mut now = DAY0;
            for step in case["steps"].as_array().unwrap() {
                let decision = match step["op"].as_str().unwrap() {
                    "check" => v.check("did:t3n:alice", step["amount_cents"].as_u64().unwrap(), step["counterparty"].as_str().unwrap(), now),
                    "approve" => {
                        v.approve("did:t3n:alice", false, step["amount_cents"].as_u64().unwrap(), step["counterparty"].as_str().unwrap(), now + step["expires_in_secs"].as_u64().unwrap(), now).unwrap();
                        continue;
                    }
                    "reserve" => v.reserve("did:t3n:alice", step["amount_cents"].as_u64().unwrap(), step["counterparty"].as_str().unwrap(), step["key"].as_str().unwrap(), now),
                    "commit" => v.commit("did:t3n:alice", step["key"].as_str().unwrap()),
                    "release" => v.release("did:t3n:alice", step["key"].as_str().unwrap()),
                    other => panic!("unknown op {other}"),
                };
                assert_eq!(decision.allowed, step["expect"]["allowed"].as_bool().unwrap(), "case {name}");
                assert_eq!(decision.reason, step["expect"]["reason"].as_str().unwrap(), "case {name}");
            }
        }
    }
}
