//! GitHub Copilot CLI `preToolUse` hook adapter.
//!
//! Translates Copilot CLI's hook payloads into `gate_pipeline::ToolCall`s
//! and relays the verdict back. No verdict logic lives here — every
//! decision comes from `gate_pipeline::gate_tool_call`, the same path every
//! adapter uses (CONTEXT.md §7). The workspace root is pinned by the
//! operator, never taken from the payload.

mod hook_io;

pub use hook_io::{to_tool_call, HookInput, HookOutput};

use audit::AuditStore;
use host::GatePolicy;

pub const ACTOR: &str = "adapter-copilot-cli";

/// Handles one `preToolUse` hook invocation end to end.
pub fn handle_hook(input: &HookInput, policy: &GatePolicy, store: &AuditStore) -> anyhow::Result<HookOutput> {
    let call = to_tool_call(input, policy)?;
    let decision = gate_pipeline::gate_tool_call(ACTOR, &input.tool_name, call, policy, &input.cwd, store)?;
    Ok(if decision.granted { HookOutput::allow(decision.reason) } else { HookOutput::deny(decision.reason) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use audit::EventKind;

    fn fx() -> (tempfile::TempDir, tempfile::TempDir, GatePolicy, AuditStore) {
        let ws = tempfile::tempdir().unwrap();
        let st = tempfile::tempdir().unwrap();
        let policy = GatePolicy::new(ws.path(), &st.path().join("a.redb")).unwrap();
        let store = AuditStore::open(policy.audit_db()).unwrap();
        (ws, st, policy, store)
    }

    fn input(tool: &str, cwd: &str, args: serde_json::Value) -> HookInput {
        HookInput { session_id: "s".into(), timestamp: 0, cwd: cwd.into(), tool_name: tool.into(), tool_args: args }
    }

    #[test]
    fn safe_bash_allowed_destructive_denied() {
        let (_ws, _st, p, store) = fx();
        let root = p.workspace_root().display().to_string();
        assert!(!handle_hook(&input("bash", &root, serde_json::json!({ "command": "echo hi" })), &p, &store)
            .unwrap()
            .is_deny());
        assert!(handle_hook(&input("bash", &root, serde_json::json!({ "command": "rm -rf ." })), &p, &store)
            .unwrap()
            .is_deny());
        assert!(store.events().unwrap().iter().any(|e| e.kind == EventKind::Verdict && e.actor == ACTOR));
    }

    #[test]
    fn payload_cwd_outside_root_is_denied() {
        let (_ws, _st, p, store) = fx();
        assert!(handle_hook(&input("bash", "/", serde_json::json!({ "command": "ls" })), &p, &store)
            .unwrap()
            .is_deny());
    }

    #[test]
    fn create_to_protected_or_outside_is_denied() {
        let (_ws, _st, p, store) = fx();
        let root = p.workspace_root().display().to_string();
        let create = |path: &str| {
            handle_hook(&input("create", &root, serde_json::json!({ "path": path, "file_text": "x" })), &p, &store)
                .unwrap()
        };
        assert!(!create("src/ok.rs").is_deny());
        assert!(create(".github/workflows/x.yml").is_deny());
        assert!(create("/etc/x").is_deny());
    }

    #[test]
    fn unknown_tools_are_denied() {
        let (_ws, _st, p, store) = fx();
        let root = p.workspace_root().display().to_string();
        assert!(handle_hook(&input("apply_patch", &root, serde_json::json!({})), &p, &store).unwrap().is_deny());
    }
}
