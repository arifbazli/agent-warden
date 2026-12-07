//! Claude Code `PreToolUse` hook adapter.
//!
//! Translates Claude Code's hook payloads into `gate_pipeline::ToolCall`s
//! and relays the verdict back. No verdict logic lives here — every
//! decision comes from `gate_pipeline::gate_tool_call`, the same path every
//! adapter uses (CONTEXT.md §7).
//!
//! The workspace root is **not** taken from the payload. It is pinned by
//! the operator (`--workspace-root "$CLAUDE_PROJECT_DIR"` in the hook
//! command, `WARDEN_WORKSPACE_ROOT`, or the gate config); the payload's `cwd`
//! is only a base for relative paths and must itself be inside the root.

mod hook_io;

pub use hook_io::{to_completed_write, to_tool_call, HookInput, HookOutput, HookSpecificOutput, PostHookOutput};

use audit::AuditStore;
use host::GatePolicy;

pub const ACTOR: &str = "adapter-claude-code";

/// Handles one `PreToolUse` hook invocation end to end.
pub fn handle_hook(input: &HookInput, policy: &GatePolicy, store: &AuditStore) -> anyhow::Result<HookOutput> {
    let call = to_tool_call(input, policy)?;
    let decision = gate_pipeline::gate_tool_call(ACTOR, &input.tool_name, call, policy, &input.cwd, store)?;
    Ok(if decision.granted { HookOutput::allow(decision.reason) } else { HookOutput::deny(decision.reason) })
}

/// Handles one `PostToolUse` invocation: re-checks a completed file write.
/// Returns `Some(output)` only on a violation (the binary prints nothing
/// otherwise). Errors are reported as violations — a post-check that can't
/// run must not look like a pass.
pub fn handle_post_hook(
    input: &HookInput,
    policy: &GatePolicy,
    store: &AuditStore,
) -> anyhow::Result<Option<PostHookOutput>> {
    let write = match to_completed_write(input) {
        Ok(Some(w)) => w,
        Ok(None) => return Ok(None),
        Err(e) => return Ok(Some(PostHookOutput::violation(format!("post-write check could not run: {e:#}")))),
    };
    let outcome = gate_pipeline::post_check_write(ACTOR, &input.tool_name, &write, policy, &input.cwd, store)?;
    Ok((!outcome.ok).then(|| PostHookOutput::violation(outcome.reason)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use audit::EventKind;

    struct Fx {
        ws: tempfile::TempDir,
        _st: tempfile::TempDir,
        policy: GatePolicy,
        store: AuditStore,
    }

    fn fx() -> Fx {
        let ws = tempfile::tempdir().unwrap();
        let st = tempfile::tempdir().unwrap();
        let policy = GatePolicy::new(ws.path(), &st.path().join("a.redb")).unwrap();
        let store = AuditStore::open(policy.audit_db()).unwrap();
        Fx { ws, _st: st, policy, store }
    }

    fn input(f: &Fx, tool: &str, cwd: &str, tool_input: serde_json::Value) -> HookInput {
        HookInput {
            session_id: "s".into(),
            prompt_id: "p".into(),
            cwd: cwd.into(),
            permission_mode: "default".into(),
            hook_event_name: "PreToolUse".into(),
            tool_name: tool.into(),
            tool_input,
            tool_use_id: format!("toolu-{}", f.ws.path().display()),
            tool_response: serde_json::Value::Null,
        }
    }

    fn root(f: &Fx) -> String {
        f.policy.workspace_root().display().to_string()
    }

    #[test]
    fn safe_bash_command_is_allowed_and_logged() {
        let f = fx();
        let out = handle_hook(
            &input(&f, "Bash", &root(&f), serde_json::json!({ "command": "echo hello" })),
            &f.policy,
            &f.store,
        )
        .unwrap();
        assert!(!out.is_deny());
        assert!(f.store.events().unwrap().iter().any(|e| e.kind == EventKind::Verdict && e.actor == ACTOR));
    }

    #[test]
    fn destructive_bash_command_is_denied_with_reason() {
        let f = fx();
        let out = handle_hook(
            &input(&f, "Bash", &root(&f), serde_json::json!({ "command": "rm -fr src" })),
            &f.policy,
            &f.store,
        )
        .unwrap();
        assert!(out.is_deny());
        assert!(!out.hook_specific_output.permission_decision_reason.is_empty());
    }

    #[test]
    fn payload_cwd_cannot_widen_the_workspace() {
        let f = fx();
        // The agent `cd /` and now writes "etc/evil" relative to it.
        let out = handle_hook(
            &input(&f, "Write", "/", serde_json::json!({ "file_path": "etc/evil", "content": "x" })),
            &f.policy,
            &f.store,
        )
        .unwrap();
        assert!(out.is_deny());
        let out =
            handle_hook(&input(&f, "Bash", "/", serde_json::json!({ "command": "ls" })), &f.policy, &f.store).unwrap();
        assert!(out.is_deny());
    }

    #[test]
    fn write_inside_is_allowed_but_protected_and_outside_are_denied() {
        let f = fx();
        let w = |path: &str| {
            handle_hook(
                &input(&f, "Write", &root(&f), serde_json::json!({ "file_path": path, "content": "x" })),
                &f.policy,
                &f.store,
            )
            .unwrap()
        };
        assert!(!w("src/new.rs").is_deny());
        assert!(w(".claude/settings.json").is_deny());
        assert!(w("../escape.txt").is_deny());
        assert!(!f.policy.workspace_root().join("src/new.rs").exists(), "the gate never performs the write");
    }

    #[test]
    fn edit_inside_workspace_is_allowed_and_does_not_touch_the_file() {
        let f = fx();
        let file = f.policy.workspace_root().join("out.txt");
        std::fs::write(&file, "hello world").unwrap();
        let out = handle_hook(
            &input(
                &f,
                "Edit",
                &root(&f),
                serde_json::json!({ "file_path": file, "old_string": "world", "new_string": "there" }),
            ),
            &f.policy,
            &f.store,
        )
        .unwrap();
        assert!(!out.is_deny());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "hello world");
    }

    #[test]
    fn read_outside_workspace_is_denied() {
        let f = fx();
        let outside = tempfile::tempdir().unwrap();
        let out = handle_hook(
            &input(&f, "Read", &root(&f), serde_json::json!({ "file_path": outside.path() })),
            &f.policy,
            &f.store,
        )
        .unwrap();
        assert!(out.is_deny());
    }

    #[test]
    fn ungated_tools_are_denied_unless_configured() {
        let f = fx();
        let out = handle_hook(
            &input(&f, "WebFetch", &root(&f), serde_json::json!({ "url": "https://x" })),
            &f.policy,
            &f.store,
        )
        .unwrap();
        assert!(out.is_deny());
        let policy = f.policy.clone().with_allowed_ungated_tools(&["WebFetch"]);
        let out = handle_hook(
            &input(&f, "WebFetch", &root(&f), serde_json::json!({ "url": "https://x" })),
            &policy,
            &f.store,
        )
        .unwrap();
        assert!(!out.is_deny());
    }

    #[test]
    fn post_hook_is_silent_on_match_and_blocks_on_mismatch() {
        let f = fx();
        let file = f.policy.workspace_root().join("w.txt");
        std::fs::write(&file, "approved").unwrap();
        let mk =
            |content: &str| input(&f, "Write", &root(&f), serde_json::json!({ "file_path": file, "content": content }));
        assert_eq!(handle_post_hook(&mk("approved"), &f.policy, &f.store).unwrap(), None);
        let out = handle_post_hook(&mk("something else"), &f.policy, &f.store).unwrap().unwrap();
        assert_eq!(out.decision, "block");
        assert!(handle_post_hook(
            &input(&f, "Bash", &root(&f), serde_json::json!({ "command": "ls" })),
            &f.policy,
            &f.store
        )
        .unwrap()
        .is_none());
    }
}
