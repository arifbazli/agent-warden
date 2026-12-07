//! Pi (pi.dev) extension adapter.
//!
//! Pi extensions run in-process as TypeScript, so this crate is the Rust
//! half of a bridge: `bin/pi_bridge.rs` is a small local HTTP server; the
//! companion TS extension (`extension/pi-gate.ts`) intercepts Pi's
//! `tool_call` event and POSTs it here with a shared secret. Decisions come
//! from `gate_pipeline::gate_tool_call`, the same path every adapter uses
//! (CONTEXT.md §7). The workspace root is pinned when the bridge starts.

mod hook_io;

pub use hook_io::{normalize_pi_path, to_completed_write, to_tool_call, BridgeDecision, BridgeRequest};

use audit::AuditStore;
use host::GatePolicy;

pub const ACTOR: &str = "adapter-pi";

/// Minimum length of the shared bridge token.
pub const MIN_TOKEN_LEN: usize = 32;

/// Handles one intercepted `tool_call` event end to end.
pub fn handle_hook(request: &BridgeRequest, policy: &GatePolicy, store: &AuditStore) -> anyhow::Result<BridgeDecision> {
    match request.phase.as_str() {
        "" | "pre" => {}
        "post" => return handle_post(request, policy, store),
        other => return Ok(BridgeDecision::denied(format!("unknown phase {other:?}"))),
    }
    let call = to_tool_call(&request.tool_name, &request.input, &request.cwd, policy)?;
    let decision = gate_pipeline::gate_tool_call(ACTOR, &request.tool_name, call, policy, &request.cwd, store)?;
    Ok(if decision.granted {
        BridgeDecision::granted(decision.reason)
    } else {
        BridgeDecision::denied(decision.reason)
    })
}

/// Post-write re-check for a completed `write`/`edit` (`phase: "post"`).
/// `granted: false` means a violation the extension must surface.
fn handle_post(request: &BridgeRequest, policy: &GatePolicy, store: &AuditStore) -> anyhow::Result<BridgeDecision> {
    let write = match to_completed_write(&request.tool_name, &request.input) {
        Ok(Some(w)) => w,
        Ok(None) => return Ok(BridgeDecision::granted("no file write to verify")),
        Err(e) => return Ok(BridgeDecision::denied(format!("post-write check could not run: {e:#}"))),
    };
    let outcome = gate_pipeline::post_check_write(ACTOR, &request.tool_name, &write, policy, &request.cwd, store)?;
    Ok(if outcome.ok { BridgeDecision::granted(outcome.reason) } else { BridgeDecision::denied(outcome.reason) })
}

/// Constant-time comparison for the bridge token.
pub fn token_matches(expected: &str, presented: &str) -> bool {
    let (a, b) = (expected.as_bytes(), presented.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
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

    fn req(tool: &str, cwd: &str, input: serde_json::Value) -> BridgeRequest {
        BridgeRequest { tool_name: tool.into(), input, cwd: cwd.into(), phase: String::new() }
    }

    #[test]
    fn safe_bash_allowed_destructive_denied() {
        let (_ws, _st, p, store) = fx();
        let root = p.workspace_root().display().to_string();
        assert!(handle_hook(&req("bash", &root, serde_json::json!({ "command": "ls" })), &p, &store).unwrap().granted);
        assert!(
            !handle_hook(&req("bash", &root, serde_json::json!({ "command": "rm -rf ." })), &p, &store)
                .unwrap()
                .granted
        );
        assert!(store.events().unwrap().iter().any(|e| e.kind == EventKind::Verdict && e.actor == ACTOR));
    }

    #[test]
    fn relative_paths_resolve_against_pi_cwd_not_the_bridge_cwd() {
        let (ws, _st, p, store) = fx();
        std::fs::create_dir(ws.path().join("sub")).unwrap();
        let sub = p.workspace_root().join("sub").display().to_string();
        let w = |path: &str| {
            handle_hook(&req("write", &sub, serde_json::json!({ "path": path, "content": "x" })), &p, &store).unwrap()
        };
        assert!(w("ok.rs").granted);
        assert!(!w("../../escape.rs").granted);
        assert!(!w("../.pi/extensions/evil.ts").granted);
        assert!(!w("~/.bashrc").granted);
    }

    #[test]
    fn cwd_outside_root_and_unknown_tools_are_denied() {
        let (_ws, _st, p, store) = fx();
        let root = p.workspace_root().display().to_string();
        assert!(!handle_hook(&req("bash", "/", serde_json::json!({ "command": "ls" })), &p, &store).unwrap().granted);
        assert!(!handle_hook(&req("subagent", &root, serde_json::json!({})), &p, &store).unwrap().granted);
    }

    #[test]
    fn edit_outside_workspace_is_denied_without_reading() {
        let (_ws, _st, p, store) = fx();
        let outside = tempfile::tempdir().unwrap();
        let f = outside.path().join("x.txt");
        std::fs::write(&f, "hello").unwrap();
        let root = p.workspace_root().display().to_string();
        let input = serde_json::json!({ "path": f, "edits": [{ "oldText": "hello", "newText": "bye" }] });
        assert!(!handle_hook(&req("edit", &root, input), &p, &store).unwrap().granted);
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "hello");
    }

    #[test]
    fn token_comparison() {
        assert!(token_matches("abc", "abc"));
        assert!(!token_matches("abc", "abd"));
        assert!(!token_matches("abc", "ab"));
    }

    #[test]
    fn post_phase_verifies_completed_writes() {
        let (_ws, _st, p, store) = fx();
        let root = p.workspace_root().display().to_string();
        std::fs::write(p.workspace_root().join("f.txt"), "done").unwrap();
        let mk = |content: &str| BridgeRequest {
            tool_name: "write".into(),
            input: serde_json::json!({ "path": "f.txt", "content": content }),
            cwd: root.clone(),
            phase: "post".into(),
        };
        assert!(handle_hook(&mk("done"), &p, &store).unwrap().granted);
        assert!(!handle_hook(&mk("other"), &p, &store).unwrap().granted);
    }
}
