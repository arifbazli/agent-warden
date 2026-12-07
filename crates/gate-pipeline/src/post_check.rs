//! Post-write integrity check (detective control for the TOCTOU gap).
//!
//! The pre-check runs *before* the harness performs a write, so the
//! filesystem can change in between — e.g. a directory swapped for a
//! symlink that points outside the workspace. After the harness reports a
//! write as done, this check re-resolves the target and verifies:
//!
//! 1. it still resolves inside the workspace and outside protected paths,
//! 2. the file exists and is a regular file,
//! 3. its content matches what was approved (exact for full writes; every
//!    inserted snippet present for edits).
//!
//! It **detects, it does not undo**: by the time it runs, a write that
//! escaped has already landed. Violations are logged to the audit store
//! and reported back to the agent/user by each adapter. A swap that is
//! reverted again before this check runs is not detected.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use audit::{AuditEvent, AuditStore, EventKind};
use chrono::Utc;
use host::{CapabilityDecision, GatePolicy};
use sha2::{Digest, Sha256};

/// What the file should contain after a successful write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expectation {
    /// The whole file (e.g. a `Write`/`create` tool).
    FullContent(String),
    /// Each snippet must appear in the file (e.g. the `new_string`s of an edit).
    Contains(Vec<String>),
    /// Content can't be predicted (e.g. notebook edits); only the path is checked.
    Unknown,
}

/// A write the harness reports as completed.
#[derive(Debug, Clone)]
pub struct CompletedWrite {
    pub path: PathBuf,
    pub expect: Expectation,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostCheckOutcome {
    pub ok: bool,
    pub reason: String,
    pub subject_id: String,
}

static POST_SEQ: AtomicU64 = AtomicU64::new(0);

/// Runs the post-write check and logs `PostCheckPassed`/`PostCheckViolation`.
pub fn post_check_write(
    actor: &str,
    tool_name: &str,
    write: &CompletedWrite,
    policy: &GatePolicy,
    cwd: &str,
    store: &AuditStore,
) -> anyhow::Result<PostCheckOutcome> {
    let subject_id = format!(
        "postcheck-{:020}-{}-{}",
        Utc::now().timestamp_nanos_opt().unwrap_or_default(),
        std::process::id(),
        POST_SEQ.fetch_add(1, Ordering::SeqCst)
    );
    let result = check(write, policy, cwd);
    let (ok, reason) = match result {
        Ok(()) => (true, format!("'{tool_name}' write to {} verified after execution", write.path.display())),
        Err(reason) => (false, format!("'{tool_name}' post-write check failed for {}: {reason}", write.path.display())),
    };
    store.log_event(&AuditEvent {
        timestamp: Utc::now(),
        actor: actor.to_string(),
        subject_id: subject_id.clone(),
        kind: if ok { EventKind::PostCheckPassed } else { EventKind::PostCheckViolation },
        detail: reason.clone(),
    })?;
    Ok(PostCheckOutcome { ok, reason, subject_id })
}

fn check(write: &CompletedWrite, policy: &GatePolicy, cwd: &str) -> Result<(), String> {
    let base = policy.resolve_cwd(cwd)?;
    if let CapabilityDecision::Denied { reason } = policy.check_write(&base, &write.path) {
        return Err(format!(
            "the target no longer passes the write policy ({reason}) — the path may have been redirected (e.g. a symlink swap) between the pre-check and the write"
        ));
    }
    let resolved = host::resolve_path(&base, &write.path).map_err(|e| e.to_string())?;
    let meta = std::fs::metadata(&resolved).map_err(|e| format!("written file is not present: {e}"))?;
    if !meta.is_file() {
        return Err("written path is not a regular file".into());
    }
    if matches!(write.expect, Expectation::Unknown) {
        return Ok(());
    }

    let limit = policy.max_write_bytes();
    let mut bytes = Vec::new();
    std::fs::File::open(&resolved)
        .and_then(|f| f.take(limit + 1).read_to_end(&mut bytes))
        .map_err(|e| format!("could not read written file: {e}"))?;
    if bytes.len() as u64 > limit {
        return Err(format!("written file is larger than the {limit}-byte limit"));
    }
    let on_disk = String::from_utf8_lossy(&bytes);

    match &write.expect {
        Expectation::FullContent(expected) => {
            if !same_content(expected, &on_disk) {
                return Err(format!(
                    "content on disk (sha256 {}) differs from the approved content (sha256 {})",
                    sha256_hex(on_disk.as_bytes()),
                    sha256_hex(expected.as_bytes())
                ));
            }
        }
        Expectation::Contains(snippets) => {
            let normalized = normalize_newlines(&on_disk);
            if let Some(missing) =
                snippets.iter().filter(|s| !s.is_empty()).find(|s| !normalized.contains(&normalize_newlines(s)))
            {
                return Err(format!(
                    "approved edit text ({} bytes) is not present in the file on disk",
                    missing.len()
                ));
            }
        }
        Expectation::Unknown => {}
    }
    Ok(())
}

/// Harnesses may normalise line endings when writing; treat CRLF and LF as equal.
fn same_content(a: &str, b: &str) -> bool {
    a == b || normalize_newlines(a) == normalize_newlines(b)
}

fn normalize_newlines(s: &str) -> String {
    s.replace("\r\n", "\n")
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().take(8).map(|b| format!("{b:02x}")).collect()
}

/// Convenience for adapters: path-only expectation helper.
pub fn completed(path: impl AsRef<Path>, expect: Expectation) -> CompletedWrite {
    CompletedWrite { path: path.as_ref().to_path_buf(), expect }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fx {
        _ws: tempfile::TempDir,
        _st: tempfile::TempDir,
        policy: GatePolicy,
        store: AuditStore,
    }

    fn fx() -> Fx {
        let ws = tempfile::tempdir().unwrap();
        let st = tempfile::tempdir().unwrap();
        let policy = GatePolicy::new(ws.path(), &st.path().join("a.redb")).unwrap();
        let store = AuditStore::open(policy.audit_db()).unwrap();
        Fx { _ws: ws, _st: st, policy, store }
    }

    fn run(f: &Fx, path: &str, expect: Expectation) -> PostCheckOutcome {
        post_check_write("test", "Write", &completed(path, expect), &f.policy, "", &f.store).unwrap()
    }

    #[test]
    fn matching_full_write_passes_and_is_logged() {
        let f = fx();
        std::fs::write(f.policy.workspace_root().join("a.txt"), "hello\n").unwrap();
        assert!(run(&f, "a.txt", Expectation::FullContent("hello\n".into())).ok);
        assert!(f.store.events().unwrap().iter().any(|e| e.kind == EventKind::PostCheckPassed));
    }

    #[test]
    fn crlf_normalisation_is_tolerated() {
        let f = fx();
        std::fs::write(f.policy.workspace_root().join("a.txt"), "a\r\nb\r\n").unwrap();
        assert!(run(&f, "a.txt", Expectation::FullContent("a\nb\n".into())).ok);
    }

    #[test]
    fn content_mismatch_is_a_violation() {
        let f = fx();
        std::fs::write(f.policy.workspace_root().join("a.txt"), "tampered").unwrap();
        let out = run(&f, "a.txt", Expectation::FullContent("approved".into()));
        assert!(!out.ok);
        assert!(out.reason.contains("differs"));
        assert!(f.store.events().unwrap().iter().any(|e| e.kind == EventKind::PostCheckViolation));
    }

    #[test]
    fn missing_file_is_a_violation() {
        let f = fx();
        assert!(!run(&f, "gone.txt", Expectation::Unknown).ok);
    }

    #[test]
    fn edit_snippets_must_be_present() {
        let f = fx();
        std::fs::write(f.policy.workspace_root().join("e.rs"), "fn a() {}\nfn b() {}\n").unwrap();
        assert!(run(&f, "e.rs", Expectation::Contains(vec!["fn b() {}".into(), String::new()])).ok);
        assert!(!run(&f, "e.rs", Expectation::Contains(vec!["fn c() {}".into()])).ok);
    }

    /// The TOCTOU scenario: the approved path is swapped for a symlink to a
    /// directory outside the workspace before the harness writes.
    #[test]
    #[cfg(unix)]
    fn symlink_swap_between_check_and_write_is_detected() {
        let f = fx();
        let root = f.policy.workspace_root().to_path_buf();
        std::fs::create_dir(root.join("out")).unwrap();
        // Pre-check would have approved out/x.txt (inside the workspace).
        assert_eq!(f.policy.check_write(&root, Path::new("out/x.txt")), CapabilityDecision::Granted);
        // Attacker swaps `out` for a symlink to an outside directory, then the write lands there.
        let outside = tempfile::tempdir().unwrap();
        std::fs::remove_dir(root.join("out")).unwrap();
        std::os::unix::fs::symlink(outside.path(), root.join("out")).unwrap();
        std::fs::write(root.join("out/x.txt"), "payload").unwrap();

        let out = run(&f, "out/x.txt", Expectation::FullContent("payload".into()));
        assert!(!out.ok);
        assert!(out.reason.contains("symlink swap"), "{}", out.reason);
    }

    #[test]
    fn write_into_protected_path_is_a_violation() {
        let f = fx();
        let root = f.policy.workspace_root();
        std::fs::create_dir(root.join(".claude")).unwrap();
        std::fs::write(root.join(".claude/settings.json"), "{}").unwrap();
        assert!(!run(&f, ".claude/settings.json", Expectation::FullContent("{}".into())).ok);
    }
}
