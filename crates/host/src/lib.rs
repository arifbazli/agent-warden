//! Trusted orchestrator: capability broker and deterministic verdict engine.
//!
//! `host` sits at the center of both the harness gate and the attack/defend
//! lab. It is the only component authorized to grant sandbox capabilities
//! or emit a final pass/fail/block verdict; every other crate in this
//! workspace feeds proposals or evidence into it and receives a verdict
//! back. LLM-backed agents may summarize a verdict but never author or
//! override one.

mod broker;
mod gate_config;
mod gate_policy;
pub mod gate_verdict;
mod scope;

pub use broker::{evaluate, CapabilityDecision};
pub use gate_config::{default_audit_db_path, GatePolicy, DEFAULT_MAX_WRITE_BYTES, DEFAULT_PROTECTED_PATHS};
pub use gate_policy::{evaluate_containment, evaluate_file_write, resolve_path};
pub use scope::{Account, Environment, Exclusions, Network, ScopeConfig, Target, Techniques, Validity};
