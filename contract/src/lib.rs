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

use logic::{Decision, Policy, SpendState, Vault, VaultEntry};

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

fn find_key<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let start = json.find(&needle)? + needle.len();
    let rest = json[start..].trim_start();
    rest.strip_prefix(':').map(str::trim_start)
}

fn read_u64(json: &str, key: &str) -> Result<u64, String> {
    let rest = find_key(json, key).ok_or_else(|| format!("missing field: {key}"))?;
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return Err(format!("field must be a non-negative integer: {key}"));
    }
    digits
        .parse::<u64>()
        .map_err(|_| format!("field out of range: {key}"))
}

fn read_u64_opt(json: &str, key: &str, default: u64) -> Result<u64, String> {
    if find_key(json, key).is_none() {
        return Ok(default);
    }
    read_u64(json, key)
}

fn read_string(json: &str, key: &str) -> Result<String, String> {
    let rest = find_key(json, key).ok_or_else(|| format!("missing field: {key}"))?;
    let rest = rest
        .strip_prefix('"')
        .ok_or_else(|| format!("field must be a string: {key}"))?;
    let mut out = String::new();
    let mut chars = rest.chars();
    loop {
        match chars.next() {
            None => return Err(format!("unterminated string: {key}")),
            Some('"') => break,
            Some('\\') => match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('r') => out.push('\r'),
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('/') => out.push('/'),
                _ => return Err(format!("unsupported escape in string: {key}")),
            },
            Some(c) => out.push(c),
        }
    }
    Ok(out)
}

fn read_string_array(json: &str, key: &str) -> Result<Vec<String>, String> {
    let rest = find_key(json, key).ok_or_else(|| format!("missing field: {key}"))?;
    let rest = rest
        .strip_prefix('[')
        .ok_or_else(|| format!("field must be an array: {key}"))?;
    let end = rest.find(']').ok_or_else(|| format!("unterminated array: {key}"))?;
    let inner = &rest[..end];
    let mut out = Vec::new();
    let mut i = 0;
    let bytes = inner.as_bytes();
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                let mut s = String::new();
                i += 1;
                loop {
                    if i >= bytes.len() {
                        return Err(format!("unterminated string in array: {key}"));
                    }
                    match bytes[i] {
                        b'"' => {
                            i += 1;
                            break;
                        }
                        b'\\' => {
                            i += 1;
                            if i >= bytes.len() {
                                return Err(format!("unterminated escape in array: {key}"));
                            }
                            s.push(bytes[i] as char);
                            i += 1;
                        }
                        b => {
                            s.push(b as char);
                            i += 1;
                        }
                    }
                }
                out.push(s);
            }
            b',' | b' ' | b'\t' | b'\n' | b'\r' => i += 1,
            _ => return Err(format!("array must contain only strings: {key}")),
        }
    }
    Ok(out)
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

fn parse_policy(input: &str) -> Result<Policy, String> {
    Ok(Policy {
        per_tx_cap_cents: read_u64(input, "per_tx_cap_cents")?,
        daily_cap_cents: read_u64(input, "daily_cap_cents")?,
        approval_threshold_cents: read_u64_opt(input, "approval_threshold_cents", u64::MAX)?,
        allowlist: read_string_array(input, "allowlist")?,
    })
}

#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
fn serialize_entry(entry: &VaultEntry) -> Vec<u8> {
    let allowlist = entry
        .policy
        .allowlist
        .iter()
        .map(|item| format!("\"{}\"", json_escape(item)))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "{{\"per_tx_cap_cents\":{},\"daily_cap_cents\":{},\"approval_threshold_cents\":{},\"allowlist\":[{}],\"day_index\":{},\"spent_today_cents\":{}}}",
        entry.policy.per_tx_cap_cents,
        entry.policy.daily_cap_cents,
        entry.policy.approval_threshold_cents,
        allowlist,
        entry.state.day_index,
        entry.state.spent_today_cents,
    )
    .into_bytes()
}

#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
fn parse_entry(bytes: &[u8]) -> Result<VaultEntry, String> {
    let input = std::str::from_utf8(bytes).map_err(|_| "stored policy must be UTF-8 JSON".to_string())?;
    let policy = parse_policy(input)?;
    policy.validate().map_err(str::to_string)?;
    Ok(VaultEntry {
        policy,
        state: SpendState {
            day_index: read_u64_opt(input, "day_index", 0)?,
            spent_today_cents: read_u64_opt(input, "spent_today_cents", 0)?,
        },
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
    let amount_cents = read_u64(input, "amount_cents")?;
    let counterparty = read_string(input, "counterparty")?;
    let decision = vault.check(
        &caller.calling_user_did,
        amount_cents,
        &counterparty,
        caller.now_secs,
    );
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

    use super::{parse_entry, serialize_entry, CallerContext, Vault};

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

        fn forget(req: GenericInput) -> Result<Vec<u8>, String> {
            let _ = req;
            let (key, caller) = caller()?;
            let map = vault_map();
            let mut vault = load_vault(&map, &key)?;
            let existed = vault.entry_for(&key).is_some();
            let out = super::forget(&mut vault, &caller, b"{}")?;
            if existed {
                kv_store::delete(&map, key.as_bytes())?;
            }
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
}
