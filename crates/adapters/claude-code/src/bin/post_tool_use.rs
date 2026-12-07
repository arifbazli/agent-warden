//! Claude Code `PostToolUse` hook: re-checks completed file writes
//! (detective control for the check-then-write gap — see
//! `gate_pipeline::post_check_write`).
//!
//! Configure with the same pinned root as `warden-claude-pre-tool-use`, e.g.
//! `warden-claude-post-tool-use --workspace-root "$CLAUDE_PROJECT_DIR"`.
//!
//! On a pass it prints nothing. On a violation — or if the check can't run
//! at all — it prints `{"decision":"block", ...}` so Claude is told to stop
//! and the user sees a warning. It cannot undo a write that already happened.

use std::io::{self, Read};

use adapter_claude_code::{handle_post_hook, HookInput, PostHookOutput};
use audit::AuditStore;
use host::GatePolicy;

fn main() {
    if let Some(output) = run() {
        match serde_json::to_string(&output) {
            Ok(json) => println!("{json}"),
            Err(_) => println!(r#"{{"decision":"block","reason":"post-write check failed to serialize its output"}}"#),
        }
        eprintln!("{}", output.system_message);
    }
}

fn run() -> Option<PostHookOutput> {
    let fail = |msg: String| Some(PostHookOutput::violation(msg));
    let policy = match GatePolicy::from_args_and_env(std::env::args().skip(1)) {
        Ok(p) => p,
        Err(e) => return fail(format!("post-write check is not configured: {e:#}")),
    };
    let mut raw = String::new();
    if let Err(e) = io::stdin().read_to_string(&mut raw) {
        return fail(format!("failed to read hook input: {e}"));
    }
    let input: HookInput = match serde_json::from_str(&raw) {
        Ok(i) => i,
        Err(e) => return fail(format!("failed to parse hook input JSON: {e}")),
    };
    let store = match AuditStore::open(policy.audit_db()) {
        Ok(s) => s.with_chain_key(policy.audit_chain_key().unwrap_or_default().to_vec()),
        Err(e) => return fail(format!("failed to open audit store: {e:#}")),
    };
    match handle_post_hook(&input, &policy, &store) {
        Ok(out) => out,
        Err(e) => fail(format!("post-write check error: {e:#}")),
    }
}
