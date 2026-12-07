//! Copilot CLI `preToolUse` hook entry point (stdin JSON → stdout JSON).
//!
//! On a grant the hook prints nothing and exits 0, deferring to Copilot
//! CLI's own permission flow; set `WARDEN_GRANT_MODE=allow` to emit an
//! explicit `"allow"` instead.
//!
//! Fails closed: every error path (bad stdin/JSON, missing gate config,
//! audit-store or adapter error) becomes an explicit deny + exit 2, which
//! Copilot CLI treats as an unconditional deny. The one documented
//! fail-open case is a hook *timeout*; every check here is bounded and
//! in-process, so that isn't expected, but it is a residual risk.

use std::io::{self, Read};

use adapter_copilot_cli::{handle_hook, HookInput, HookOutput};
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
            r#"{{"permissionDecision":"deny","permissionDecisionReason":"adapter failed to serialize its own output"}}"#
        ),
    }
    if output.is_deny() {
        2
    } else {
        0
    }
}

/// `WARDEN_GRANT_MODE=allow` opts into answering "allow"; the default defers
/// to Copilot CLI's own permission flow.
fn explicit_allow() -> bool {
    std::env::var("WARDEN_GRANT_MODE").is_ok_and(|m| m.eq_ignore_ascii_case("allow"))
}
