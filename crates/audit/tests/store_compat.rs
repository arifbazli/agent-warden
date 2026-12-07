//! Audit stores written by older versions must keep opening — the audit
//! log is evidence, so a dependency upgrade must never strand it.
//!
//! `fixtures/redb4-store.redb` was written by this crate on redb 4.x with
//! chain key `fixture-key`: three chained events (two for subject `T1059`,
//! one for `proposal-1`), one technique and one verdict.

use audit::{AuditEvent, AuditStore, ChainReport, EventKind};
use chrono::Utc;

fn open_copy() -> (tempfile::TempDir, AuditStore) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.redb");
    std::fs::copy(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/redb4-store.redb"), &path).unwrap();
    let store = AuditStore::open(&path).unwrap().with_chain_key(b"fixture-key".to_vec());
    (dir, store)
}

#[test]
fn redb4_store_opens_and_its_chain_verifies() {
    let (_dir, store) = open_copy();
    assert_eq!(store.verify_chain().unwrap(), ChainReport { verified: 3, unchained_events: 0 });
    assert_eq!(store.events().unwrap().len(), 3);
    let t1059: Vec<_> = store.events_for_subject("T1059").unwrap().into_iter().map(|e| e.kind).collect();
    assert_eq!(t1059, vec![EventKind::ExecutionBlocked, EventKind::DetectionUnsupported]);
    assert_eq!(store.techniques::<serde_json::Value>().unwrap().len(), 1);
    assert_eq!(store.verdicts::<serde_json::Value>().unwrap().len(), 1);
}

#[test]
fn redb4_store_accepts_new_events_and_the_chain_continues() {
    let (_dir, store) = open_copy();
    store
        .log_event(&AuditEvent {
            timestamp: Utc::now(),
            actor: "compat-test".into(),
            subject_id: "T1059".into(),
            kind: EventKind::Verdict,
            detail: "appended after upgrade".into(),
        })
        .unwrap();
    assert_eq!(store.verify_chain().unwrap(), ChainReport { verified: 4, unchained_events: 0 });
    assert_eq!(store.events_for_subject("T1059").unwrap().len(), 3);
}

#[test]
fn redb4_store_with_the_wrong_key_fails_verification() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.redb");
    std::fs::copy(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/redb4-store.redb"), &path).unwrap();
    let store = AuditStore::open(&path).unwrap().with_chain_key(b"wrong".to_vec());
    assert!(store.verify_chain().is_err());
}
