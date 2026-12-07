//! Copilot CLI `postToolUse` hook: re-checks completed file writes
//! (detective control for the check-then-write gap — see
//! `gate_pipeline::post_check_write`).
//!
//! Configure with the same pinned root as `ras-copilot-pre-tool-use`. Copilot CLI
//! ignores `postToolUse` output, so a violation is recorded in the audit
//! store and printed to stderr; it cannot undo a write that already happened.

use std::io::{self, Read};

use adapter_copilot_cli::{handle_post_hook, HookInput};
use audit::AuditStore;
use host::GatePolicy;

fn main() {
    if let Some(reason) = run() {
        eprintln!("rust-agentic-sandbox: {reason}");
    }
}

fn run() -> Option<String> {
    let policy = match GatePolicy::from_args_and_env(std::env::args().skip(1)) {
        Ok(p) => p,
        Err(e) => return Some(format!("post-write check is not configured: {e:#}")),
    };
    let mut raw = String::new();
    if let Err(e) = io::stdin().read_to_string(&mut raw) {
        return Some(format!("failed to read hook input: {e}"));
    }
    let input: HookInput = match serde_json::from_str(&raw) {
        Ok(i) => i,
        Err(e) => return Some(format!("failed to parse hook input JSON: {e}")),
    };
    let store = match AuditStore::open(policy.audit_db()) {
        Ok(s) => s.with_chain_key(policy.audit_chain_key().unwrap_or_default().to_vec()),
        Err(e) => return Some(format!("failed to open audit store: {e:#}")),
    };
    handle_post_hook(&input, &policy, &store).unwrap_or_else(|e| Some(format!("post-write check error: {e:#}")))
}
