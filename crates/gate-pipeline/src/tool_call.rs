use audit::{AuditEvent, AuditStore, EventKind};
use chrono::Utc;
use host::{CapabilityDecision, GatePolicy};

use crate::{review, Proposal};

/// How an adapter classified one harness tool call.
#[derive(Debug, Clone)]
pub enum ToolCall {
    /// Translated into a proposal the pipeline reviews.
    Gated(Proposal),
    /// A tool the adapter knows has no filesystem, process or network
    /// side effects (e.g. a todo list). Allowed, and logged.
    KnownSafe,
    /// Anything else. **Denied** unless the operator explicitly listed the
    /// tool in `allowed_ungated_tools` (CONTEXT.md §2, default-deny).
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateDecision {
    pub granted: bool,
    pub reason: String,
    pub subject_id: String,
}

/// The single decision path every adapter uses, so no adapter can apply a
/// looser standard than another (CONTEXT.md §7). Always logs a `Verdict`
/// event under `actor`.
pub fn gate_tool_call(
    actor: &str,
    tool_name: &str,
    call: ToolCall,
    policy: &GatePolicy,
    cwd: &str,
    store: &AuditStore,
) -> anyhow::Result<GateDecision> {
    let fallback_id =
        || format!("{actor}-{}-{}", Utc::now().timestamp_nanos_opt().unwrap_or_default(), std::process::id());
    let decision = match call {
        ToolCall::Gated(proposal) => {
            let subject_id = review(&proposal, policy, cwd, store)?;
            match host::gate_verdict::evaluate(store, &subject_id)? {
                CapabilityDecision::Granted => {
                    GateDecision { granted: true, reason: "gate-pipeline granted this proposal".into(), subject_id }
                }
                CapabilityDecision::Denied { reason } => GateDecision { granted: false, reason, subject_id },
            }
        }
        ToolCall::KnownSafe => GateDecision {
            granted: true,
            reason: format!("'{tool_name}' has no side effects the gate needs to check"),
            subject_id: fallback_id(),
        },
        ToolCall::Unknown if policy.is_ungated_tool_allowed(tool_name) => GateDecision {
            granted: true,
            reason: format!("'{tool_name}' is not gated, but the operator allowed it via allowed_ungated_tools"),
            subject_id: fallback_id(),
        },
        ToolCall::Unknown => GateDecision {
            granted: false,
            reason: format!(
                "'{tool_name}' is not a tool the gate knows how to check, so it is denied by default (an operator can allow it via allowed_ungated_tools)"
            ),
            subject_id: fallback_id(),
        },
    };

    store.log_event(&AuditEvent {
        timestamp: Utc::now(),
        actor: actor.to_string(),
        subject_id: decision.subject_id.clone(),
        kind: EventKind::Verdict,
        detail: format!(
            "tool '{tool_name}': {} ({})",
            if decision.granted { "allow" } else { "deny" },
            decision.reason
        ),
    })?;
    Ok(decision)
}

/// Shared helpers for adapters reading JSON tool arguments.
pub mod args {
    pub fn str_field<'a>(v: &'a serde_json::Value, field: &str, tool: &str) -> anyhow::Result<&'a str> {
        v.get(field)
            .and_then(|x| x.as_str())
            .ok_or_else(|| anyhow::anyhow!("{tool} input missing string field '{field}'"))
    }

    pub fn opt_str_field<'a>(v: &'a serde_json::Value, field: &str) -> Option<&'a str> {
        v.get(field).and_then(|x| x.as_str())
    }
}

/// Applies a single find/replace with the uniqueness contract shared by
/// Claude Code's `Edit` and Copilot's `str_replace`: `old` must occur
/// exactly once unless `replace_all` is set; errors instead of guessing.
pub fn apply_replace(current: &str, old: &str, new: &str, replace_all: bool) -> anyhow::Result<String> {
    anyhow::ensure!(!old.is_empty(), "old string must not be empty");
    match current.matches(old).count() {
        0 => Err(anyhow::anyhow!("old string not found in file")),
        _ if replace_all => Ok(current.replace(old, new)),
        1 => Ok(current.replacen(old, new, 1)),
        n => Err(anyhow::anyhow!("old string appears {n} times in the file; ambiguous without replace_all")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fx() -> (tempfile::TempDir, tempfile::TempDir, GatePolicy, AuditStore) {
        let ws = tempfile::tempdir().unwrap();
        let st = tempfile::tempdir().unwrap();
        let policy = GatePolicy::new(ws.path(), &st.path().join("a.redb")).unwrap();
        let store = AuditStore::open(policy.audit_db()).unwrap();
        (ws, st, policy, store)
    }

    #[test]
    fn unknown_tools_are_denied_by_default_and_allowed_only_when_configured() {
        let (_ws, _st, policy, store) = fx();
        let d = gate_tool_call("t", "WebFetch", ToolCall::Unknown, &policy, "", &store).unwrap();
        assert!(!d.granted);
        let policy = policy.with_allowed_ungated_tools(&["WebFetch"]);
        let d = gate_tool_call("t", "WebFetch", ToolCall::Unknown, &policy, "", &store).unwrap();
        assert!(d.granted);
        assert_eq!(store.events().unwrap().iter().filter(|e| e.kind == EventKind::Verdict).count(), 2);
    }

    #[test]
    fn known_safe_tools_are_allowed_and_logged() {
        let (_ws, _st, policy, store) = fx();
        assert!(gate_tool_call("t", "TodoWrite", ToolCall::KnownSafe, &policy, "", &store).unwrap().granted);
        assert!(store.events().unwrap().iter().any(|e| e.kind == EventKind::Verdict));
    }

    #[test]
    fn apply_replace_contract() {
        assert_eq!(apply_replace("a b", "b", "c", false).unwrap(), "a c");
        assert!(apply_replace("a a", "a", "c", false).is_err());
        assert_eq!(apply_replace("a a", "a", "c", true).unwrap(), "c c");
        assert!(apply_replace("a", "z", "c", true).is_err());
        assert!(apply_replace("a", "", "c", true).is_err());
    }
}
