use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use audit::{AuditEvent, AuditStore, EventKind};
use chrono::Utc;
use host::{CapabilityDecision, GatePolicy};

use crate::content_check::check_content;
use crate::shell_policy;
use crate::Proposal;

static SUBJECT_SEQ: AtomicU64 = AtomicU64::new(0);

fn generate_subject_id() -> String {
    format!(
        "proposal-{:020}-{}-{}",
        Utc::now().timestamp_nanos_opt().unwrap_or_default(),
        std::process::id(),
        SUBJECT_SEQ.fetch_add(1, Ordering::SeqCst)
    )
}

/// Reviews one proposal and logs every stage's evidence under a fresh
/// `subject_id` (returned). Never computes the verdict itself —
/// `host::gate_verdict::evaluate` reads the evidence back (CONTEXT.md §1).
///
/// Stages:
/// 0. The harness-reported `cwd` must resolve inside the pinned workspace
///    root; otherwise `CapabilityDenied` and stop.
/// 1. `ShellCommand` → `shell_policy::analyze` → `StaticAnalysisClean/Flagged`.
///    `FileWrite` → `GatePolicy::check_write` (containment + protected paths),
///    `FileRead` → `GatePolicy::check_read` → `CapabilityGranted/Denied`.
/// 2. `FileWrite` with known content, only if stage 1 granted →
///    `content_check` → `ContentCheckPassed/Flagged`.
pub fn review(proposal: &Proposal, policy: &GatePolicy, cwd: &str, store: &AuditStore) -> anyhow::Result<String> {
    let subject_id = generate_subject_id();
    let log = |kind: EventKind, detail: String| {
        store.log_event(&AuditEvent {
            timestamp: Utc::now(),
            actor: "gate-pipeline::review".to_string(),
            subject_id: subject_id.clone(),
            kind,
            detail,
        })
    };

    let base = match policy.resolve_cwd(cwd) {
        Ok(base) => base,
        Err(reason) => {
            log(EventKind::CapabilityDenied, reason)?;
            return Ok(subject_id);
        }
    };

    let (kind, detail, granted) = match proposal {
        Proposal::ShellCommand { command } => match shell_policy::analyze(command, policy, &base) {
            CapabilityDecision::Granted => {
                (EventKind::StaticAnalysisClean, "shell command passed the allowlist and path policy".to_string(), true)
            }
            CapabilityDecision::Denied { reason } => (EventKind::StaticAnalysisFlagged, reason, false),
        },
        Proposal::FileWrite { path, .. } => decision_event(policy.check_write(&base, path), "write", path),
        Proposal::FileRead { path } => decision_event(policy.check_read(&base, path), "read", path),
    };
    log(kind, detail)?;
    if !granted {
        return Ok(subject_id);
    }

    if let Proposal::FileWrite { content: Some(content), .. } = proposal {
        match check_content(content, policy.max_write_bytes()) {
            Ok(()) => log(EventKind::ContentCheckPassed, "content passed size, binary and secret checks".into())?,
            Err(reason) => log(EventKind::ContentCheckFlagged, reason)?,
        }
    }

    Ok(subject_id)
}

fn decision_event(decision: CapabilityDecision, what: &str, path: &Path) -> (EventKind, String, bool) {
    match decision {
        CapabilityDecision::Granted => (
            EventKind::CapabilityGranted,
            format!("{what} of {} is inside the workspace and not protected", path.display()),
            true,
        ),
        CapabilityDecision::Denied { reason } => (EventKind::CapabilityDenied, reason, false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fx {
        _ws: tempfile::TempDir,
        _state: tempfile::TempDir,
        policy: GatePolicy,
        store: AuditStore,
    }

    fn fx() -> Fx {
        let ws = tempfile::tempdir().unwrap();
        let state = tempfile::tempdir().unwrap();
        let policy = GatePolicy::new(ws.path(), &state.path().join("a.redb")).unwrap();
        let store = AuditStore::open(policy.audit_db()).unwrap();
        Fx { _ws: ws, _state: state, policy, store }
    }

    fn shell(command: &str) -> Proposal {
        Proposal::ShellCommand { command: command.to_string() }
    }

    fn decide(f: &Fx, p: &Proposal, cwd: &str) -> CapabilityDecision {
        let id = review(p, &f.policy, cwd, &f.store).unwrap();
        host::gate_verdict::evaluate(&f.store, &id).unwrap()
    }

    #[test]
    fn granted_shell_command_logs_one_clean_event() {
        let f = fx();
        let id = review(&shell("echo hello"), &f.policy, "", &f.store).unwrap();
        let events = f.store.events_for_subject(&id).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, EventKind::StaticAnalysisClean);
        assert_eq!(host::gate_verdict::evaluate(&f.store, &id).unwrap(), CapabilityDecision::Granted);
    }

    #[test]
    fn denied_shell_command_is_flagged() {
        let f = fx();
        assert!(matches!(decide(&f, &shell("rm -rf /tmp/scratch"), ""), CapabilityDecision::Denied { .. }));
    }

    #[test]
    fn file_write_inside_workspace_logs_capability_and_content_and_allows() {
        let f = fx();
        let p = Proposal::FileWrite { path: "file.txt".into(), content: Some("hello".into()) };
        let id = review(&p, &f.policy, "", &f.store).unwrap();
        let kinds: Vec<_> = f.store.events_for_subject(&id).unwrap().into_iter().map(|e| e.kind).collect();
        assert_eq!(kinds, vec![EventKind::CapabilityGranted, EventKind::ContentCheckPassed]);
        assert_eq!(host::gate_verdict::evaluate(&f.store, &id).unwrap(), CapabilityDecision::Granted);
        assert!(!f.policy.workspace_root().join("file.txt").exists(), "review must never write");
    }

    #[test]
    fn file_write_with_secret_content_is_denied() {
        let f = fx();
        let content = format!("-----BEGIN {}PRIVATE KEY-----\n", "RSA ");
        let p = Proposal::FileWrite { path: "id_rsa".into(), content: Some(content) };
        assert!(matches!(decide(&f, &p, ""), CapabilityDecision::Denied { .. }));
    }

    #[test]
    fn file_write_outside_workspace_never_reaches_content_check() {
        let f = fx();
        let outside = tempfile::tempdir().unwrap();
        let p = Proposal::FileWrite { path: outside.path().join("x"), content: Some("x".into()) };
        let id = review(&p, &f.policy, "", &f.store).unwrap();
        let kinds: Vec<_> = f.store.events_for_subject(&id).unwrap().into_iter().map(|e| e.kind).collect();
        assert_eq!(kinds, vec![EventKind::CapabilityDenied]);
    }

    #[test]
    fn write_to_protected_path_is_denied() {
        let f = fx();
        let p = Proposal::FileWrite { path: ".claude/settings.json".into(), content: Some("{}".into()) };
        assert!(matches!(decide(&f, &p, ""), CapabilityDecision::Denied { .. }));
    }

    #[test]
    fn harness_cwd_outside_the_pinned_root_denies_everything() {
        let f = fx();
        assert!(matches!(decide(&f, &shell("ls"), "/"), CapabilityDecision::Denied { .. }));
        let p = Proposal::FileWrite { path: "etc/x".into(), content: None };
        assert!(matches!(decide(&f, &p, "/"), CapabilityDecision::Denied { .. }));
    }

    #[test]
    fn reads_outside_the_workspace_are_denied() {
        let f = fx();
        let outside = tempfile::tempdir().unwrap();
        assert!(matches!(
            decide(&f, &Proposal::FileRead { path: outside.path().into() }, ""),
            CapabilityDecision::Denied { .. }
        ));
        assert_eq!(decide(&f, &Proposal::FileRead { path: ".".into() }, ""), CapabilityDecision::Granted);
    }
}
