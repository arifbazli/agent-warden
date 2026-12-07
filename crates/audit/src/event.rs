use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// A single deterministically-logged occurrence: a capability grant/denial,
/// an execution attempt, a detection check, or a verdict. See CONTEXT.md
/// section 5 — every one of these is logged in full, never sampled or
/// LLM-summarized before being written.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub timestamp: DateTime<Utc>,
    /// Which component emitted this, e.g. "lab-agents::attacker".
    pub actor: String,
    /// ATT&CK technique ID for lab-loop events, or a proposal ID for
    /// harness-gate events. Empty if not applicable.
    pub subject_id: String,
    pub kind: EventKind,
    /// Human-readable context only. Never parse this to make a decision —
    /// decisions must be driven by `kind`.
    pub detail: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum EventKind {
    CapabilityGranted,
    CapabilityDenied,
    ExecutionAttempted,
    ExecutionBlocked,
    /// A technique with a real execution path ran inside a wasmtime/WASI
    /// sandbox and its declared operation succeeded.
    ExecutionSucceeded,
    /// Same real-execution path as `ExecutionSucceeded`, but it failed.
    ExecutionFailed,
    /// Legacy (pre-structured) detection event whose result lived only in
    /// `detail`. No longer emitted; kept so old audit stores still parse.
    /// The verifier treats it as inconclusive rather than parsing text.
    DetectionChecked,
    /// The defender ran a real post-condition check and the expected
    /// signal was present.
    DetectionSignalPresent,
    /// The defender ran a real post-condition check and the expected
    /// signal was absent.
    DetectionSignalAbsent,
    /// The technique has no defined post-condition check, so no detection
    /// claim (positive or negative) can honestly be made.
    DetectionUnsupported,
    Verdict,
    /// Shell-command policy check passed.
    StaticAnalysisClean,
    /// Shell-command policy check rejected the command.
    StaticAnalysisFlagged,
    /// Legacy: emitted by the former WASI dry-run stage of the gate.
    /// No longer emitted; kept so old audit stores still parse.
    SandboxDryRunSucceeded,
    /// Legacy counterpart of `SandboxDryRunSucceeded`. Still honoured as a
    /// denial by `host::gate_verdict` if found in an old store.
    SandboxDryRunDenied,
    /// Proposed file content passed the deterministic content checks.
    ContentCheckPassed,
    /// Proposed file content failed a deterministic content check
    /// (size limit, NUL bytes, embedded secret material, ...).
    ContentCheckFlagged,
    /// After the harness performed an approved write, the target still
    /// resolved inside the workspace and held the approved content.
    PostCheckPassed,
    /// After the harness performed an approved write, the target resolved
    /// outside the workspace / into a protected path, was missing, or held
    /// different content (possible TOCTOU race). Detective only — the write
    /// has already happened.
    PostCheckViolation,
}

impl EventKind {
    /// Gate-pipeline evidence kinds that force a deny verdict.
    pub fn is_gate_denial(self) -> bool {
        matches!(
            self,
            EventKind::StaticAnalysisFlagged
                | EventKind::CapabilityDenied
                | EventKind::SandboxDryRunDenied
                | EventKind::ContentCheckFlagged
        )
    }
}
