//! Claude Code `PreToolUse` hook entry point.
//!
//! Configure it in the hook command with a pinned root, e.g.
//! `warden-claude-pre-tool-use --workspace-root "$CLAUDE_PROJECT_DIR"` (see README).
//!
//! On a grant the hook prints nothing and exits 0, so Claude Code's own
//! permission rules and prompts still apply — the gate is an extra layer,
//! not a replacement for them. Set `WARDEN_GRANT_MODE=allow` to emit an
//! explicit `"allow"` instead, which skips Claude Code's prompts.
//!
//! Fails closed: per the hooks reference, exit 2 is an unconditional block
//! while other non-zero codes let the action proceed, so every error path
//! (unreadable stdin, bad JSON, missing/invalid gate config, audit-store
//! failure, adapter error) becomes an explicit deny + exit 2.

use std::io::{self, Read};

use adapter_claude_code::{handle_hook, HookInput, HookOutput};
use audit::AuditStore;
use host::GatePolicy;

fn main() {
    std::process::exit(run());
}

fn run() -> i32 {
    let policy = match GatePolicy::from_args_and_env(std::env::args().skip(1)) {
        Ok(p) => p,
        Err(e) => return respond(&HookOutput::deny(format!("gate is not configured, failing closed: {e:#}"))),
    };

    let mut raw_input = String::new();
    if let Err(e) = io::stdin().read_to_string(&mut raw_input) {
        return respond(&HookOutput::deny(format!("failed to read hook input from stdin: {e}")));
    }
    let input: HookInput = match serde_json::from_str(&raw_input) {
        Ok(input) => input,
        Err(e) => return respond(&HookOutput::deny(format!("failed to parse hook input JSON: {e}"))),
    };

    let store = match AuditStore::open(policy.audit_db()) {
        Ok(store) => store.with_chain_key(policy.audit_chain_key().unwrap_or_default().to_vec()),
        Err(e) => return respond(&HookOutput::deny(format!("failed to open audit store: {e:#}"))),
    };

    match handle_hook(&input, &policy, &store) {
        Ok(output) => respond(&output),
        Err(e) => respond(&HookOutput::deny(format!("adapter error, failing closed: {e:#}"))),
    }
}

fn respond(output: &HookOutput) -> i32 {
    if !output.is_deny() && !explicit_allow() {
        return 0;
    }
    match serde_json::to_string(output) {
        Ok(json) => println!("{json}"),
        Err(_) => println!(
            r#"{{"hookSpecificOutput":{{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"adapter failed to serialize its own output"}}}}"#
        ),
    }
    if output.is_deny() {
        eprintln!("{}", output.hook_specific_output.permission_decision_reason);
        2
    } else {
        0
    }
}

/// `WARDEN_GRANT_MODE=allow` opts into answering "allow" (bypassing Claude
/// Code's own permission prompts); the default defers to them.
fn explicit_allow() -> bool {
    std::env::var("WARDEN_GRANT_MODE").is_ok_and(|m| m.eq_ignore_ascii_case("allow"))
}
