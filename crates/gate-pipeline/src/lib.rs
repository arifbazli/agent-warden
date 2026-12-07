//! Harness gate review pipeline for proposed file writes/reads and shell
//! commands.
//!
//! Every proposal is checked against the operator-pinned
//! `host::GatePolicy`: path containment and protected paths for file
//! operations, deterministic content checks for writes, and a parsed,
//! allowlist-based policy for shell commands (`shell_policy`). Each stage's
//! evidence is logged to the audit store; `host::gate_verdict` turns that
//! evidence into the final Allow/Block decision.

mod content_check;
mod edit;
mod post_check;
mod proposal;
mod review;
pub mod shell_policy;
mod tool_call;

pub use content_check::check_content;
pub use edit::read_existing_for_edit;
pub use post_check::{completed, post_check_write, CompletedWrite, Expectation, PostCheckOutcome};
pub use proposal::Proposal;
pub use review::review;
pub use tool_call::{apply_replace, args, gate_tool_call, GateDecision, ToolCall};
