//! Attacker and defender agents for the attack/defend lab.
//!
//! Both agents are confined to the environment declared in `lab/scope.toml`
//! by `host::evaluate` (structurally, not by instruction — CONTEXT.md §3).
//!
//! Execution status: only the synthetic proving technique
//! (`research_agent::synthetic_proving_technique`) actually runs, inside a
//! fuel- and memory-limited wasmtime/WASI Preview 1 sandbox. Real Atomic Red
//! Team techniques are native shell one-liners that WASI cannot run
//! verbatim, so they are capability-checked, logged and `ExecutionBlocked`.
//! Running them needs an OS-level sandbox — an open policy question, see
//! `DESIGN-execution-engine.md` (Option B).

mod attacker;
mod defender;
mod sandbox;

pub use attacker::{attempt_all, AttackAttempt};
pub use defender::{check_all, DetectionResult};
pub use sandbox::{execute_synthetic_marker_write, ExecutionOutcome, MARKER_FILE_NAME};
