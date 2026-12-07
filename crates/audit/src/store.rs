use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use hmac::{Hmac, KeyInit, Mac};
use redb::{
    Database, DatabaseError, MultimapTableDefinition, ReadableDatabase, ReadableMultimapTable, ReadableTable,
    ReadableTableMetadata, TableDefinition,
};
use serde::{de::DeserializeOwned, Serialize};
use sha2::{Digest, Sha256};

use crate::event::AuditEvent;

const EVENTS: TableDefinition<&str, &str> = TableDefinition::new("events");
const TECHNIQUES: TableDefinition<&str, &str> = TableDefinition::new("techniques");
const VERDICTS: TableDefinition<&str, &str> = TableDefinition::new("verdicts");
/// subject_id -> event keys, so per-subject lookups don't scan the whole log.
const SUBJECT_INDEX: MultimapTableDefinition<&str, &str> = MultimapTableDefinition::new("events_by_subject");
/// Insertion-ordered hash chain over every event: seq -> "<event key>\t<hex hash>".
const CHAIN: TableDefinition<u64, &str> = TableDefinition::new("event_chain");

/// How long `open` keeps retrying while another process (e.g. a concurrent
/// hook invocation) holds the database lock.
const LOCK_RETRY_BUDGET: Duration = Duration::from_secs(10);

type HmacSha256 = Hmac<Sha256>;

/// Append-only store backing the audit log.
///
/// Every event is also appended to a hash chain (`event_chain`). With a
/// chain key (`with_chain_key`) each link is an HMAC-SHA256, so anyone
/// without the key cannot rewrite or delete history undetected; without a
/// key it is a plain SHA-256 chain that still catches accidental or naive
/// tampering. `verify_chain` re-checks the whole chain.
pub struct AuditStore {
    db: Database,
    /// Per-process counter appended to every event key so events stamped
    /// with the same timestamp never overwrite each other.
    event_seq: AtomicU64,
    chain_key: Option<Vec<u8>>,
}

/// Result of `AuditStore::verify_chain`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainReport {
    /// Number of chained events whose links verified.
    pub verified: u64,
    /// Events present in the log but not covered by the chain (e.g. written
    /// by an older version of this crate).
    pub unchained_events: u64,
}

impl AuditStore {
    /// Opens (creating it and its parent directory if absent) the audit
    /// database at `path`. If another process holds the lock, retries with
    /// backoff for a bounded time instead of failing immediately — hooks for
    /// parallel tool calls run concurrently.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating audit store directory {}", parent.display()))?;
        }

        let started = Instant::now();
        let mut backoff = Duration::from_millis(5);
        let db = loop {
            match Database::create(path) {
                Ok(db) => break db,
                Err(DatabaseError::DatabaseAlreadyOpen) if started.elapsed() < LOCK_RETRY_BUDGET => {
                    std::thread::sleep(backoff);
                    backoff = (backoff * 2).min(Duration::from_millis(200));
                }
                Err(e) => return Err(e).with_context(|| format!("opening audit store {}", path.display())),
            }
        };

        let write_txn = db.begin_write()?;
        {
            write_txn.open_table(EVENTS)?;
            write_txn.open_table(TECHNIQUES)?;
            write_txn.open_table(VERDICTS)?;
            write_txn.open_multimap_table(SUBJECT_INDEX)?;
            write_txn.open_table(CHAIN)?;
        }
        write_txn.commit()?;
        Ok(Self { db, event_seq: AtomicU64::new(0), chain_key: None })
    }

    /// Uses `key` to HMAC every new chain link (and to verify the chain).
    pub fn with_chain_key(mut self, key: impl Into<Vec<u8>>) -> Self {
        let key = key.into();
        self.chain_key = if key.is_empty() { None } else { Some(key) };
        self
    }

    fn link_hash(&self, prev: &str, key: &str, value: &str) -> String {
        let mut material = Vec::with_capacity(prev.len() + key.len() + value.len() + 2);
        material.extend_from_slice(prev.as_bytes());
        material.push(0);
        material.extend_from_slice(key.as_bytes());
        material.push(0);
        material.extend_from_slice(value.as_bytes());
        let digest = match &self.chain_key {
            Some(k) => {
                let mut mac = HmacSha256::new_from_slice(k).expect("HMAC accepts keys of any length");
                mac.update(&material);
                mac.finalize().into_bytes().to_vec()
            }
            None => Sha256::digest(&material).to_vec(),
        };
        digest.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Logs one audit event, in full, in a single transaction that also
    /// updates the subject index and the hash chain.
    pub fn log_event(&self, event: &AuditEvent) -> Result<()> {
        let seq = self.event_seq.fetch_add(1, Ordering::SeqCst);
        let key = format!(
            "{:020}-{:020}-{}-{}",
            event.timestamp.timestamp_nanos_opt().unwrap_or_default(),
            seq,
            std::process::id(),
            event.subject_id
        );
        let value = serde_json::to_string(event)?;
        let write_txn = self.db.begin_write()?;
        {
            let mut table = write_txn.open_table(EVENTS)?;
            table.insert(key.as_str(), value.as_str())?;

            let mut index = write_txn.open_multimap_table(SUBJECT_INDEX)?;
            index.insert(event.subject_id.as_str(), key.as_str())?;

            let mut chain = write_txn.open_table(CHAIN)?;
            let (next_seq, prev_hash) = match chain.last()? {
                Some((k, v)) => {
                    let prev = v.value().rsplit('\t').next().unwrap_or_default().to_string();
                    (k.value() + 1, prev)
                }
                None => (0, String::new()),
            };
            let hash = self.link_hash(&prev_hash, &key, &value);
            chain.insert(next_seq, format!("{key}\t{hash}").as_str())?;
        }
        write_txn.commit()?;
        Ok(())
    }

    /// All logged events, in chronological (key) order.
    pub fn events(&self) -> Result<Vec<AuditEvent>> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(EVENTS)?;
        let mut out = Vec::new();
        for entry in table.iter()? {
            let (_, value) = entry?;
            out.push(serde_json::from_str(value.value())?);
        }
        Ok(out)
    }

    /// Events for one subject, in chronological order, via the subject
    /// index — O(events for that subject), not O(whole log).
    pub fn events_for_subject(&self, subject_id: &str) -> Result<Vec<AuditEvent>> {
        let read_txn = self.db.begin_read()?;
        let index = read_txn.open_multimap_table(SUBJECT_INDEX)?;
        let table = read_txn.open_table(EVENTS)?;
        let mut out = Vec::new();
        for key in index.get(subject_id)? {
            let key = key?;
            if let Some(value) = table.get(key.value())? {
                out.push(serde_json::from_str(value.value())?);
            }
        }
        Ok(out)
    }

    /// Re-computes every chain link and checks it against the stored event
    /// content. Errors on the first mismatch or missing event.
    pub fn verify_chain(&self) -> Result<ChainReport> {
        let read_txn = self.db.begin_read()?;
        let chain = read_txn.open_table(CHAIN)?;
        let events = read_txn.open_table(EVENTS)?;
        let mut prev = String::new();
        let mut verified = 0u64;
        for entry in chain.iter()? {
            let (seq, link) = entry?;
            let link = link.value();
            let (key, stored_hash) =
                link.rsplit_once('\t').ok_or_else(|| anyhow::anyhow!("malformed chain link at seq {}", seq.value()))?;
            let value = events
                .get(key)?
                .ok_or_else(|| anyhow::anyhow!("chain link {} references deleted event {key}", seq.value()))?;
            let expected = self.link_hash(&prev, key, value.value());
            anyhow::ensure!(
                expected == stored_hash,
                "audit chain broken at seq {} (event {key}): content or link was modified",
                seq.value()
            );
            prev = stored_hash.to_string();
            verified += 1;
        }
        let total = events.len()?;
        Ok(ChainReport { verified, unchained_events: total.saturating_sub(verified) })
    }

    /// Persists a technique queue entry, keyed by the caller-supplied key.
    pub fn put_technique<T: Serialize>(&self, key: &str, technique: &T) -> Result<()> {
        self.put(TECHNIQUES, key, technique)
    }

    /// Reads back every persisted technique queue entry.
    pub fn techniques<T: DeserializeOwned>(&self) -> Result<Vec<(String, T)>> {
        self.all(TECHNIQUES)
    }

    /// Persists one verdict summary record.
    pub fn put_verdict<T: Serialize>(&self, key: &str, verdict: &T) -> Result<()> {
        self.put(VERDICTS, key, verdict)
    }

    /// Reads back every persisted verdict summary record.
    pub fn verdicts<T: DeserializeOwned>(&self) -> Result<Vec<(String, T)>> {
        self.all(VERDICTS)
    }

    fn put<T: Serialize>(&self, def: TableDefinition<&str, &str>, key: &str, item: &T) -> Result<()> {
        let value = serde_json::to_string(item)?;
        let write_txn = self.db.begin_write()?;
        {
            let mut table = write_txn.open_table(def)?;
            table.insert(key, value.as_str())?;
        }
        write_txn.commit()?;
        Ok(())
    }

    fn all<T: DeserializeOwned>(&self, def: TableDefinition<&str, &str>) -> Result<Vec<(String, T)>> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(def)?;
        let mut out = Vec::new();
        for entry in table.iter()? {
            let (key, value) = entry?;
            out.push((key.value().to_string(), serde_json::from_str(value.value())?));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EventKind;
    use chrono::Utc;

    fn ev(subject: &str, detail: &str) -> AuditEvent {
        AuditEvent {
            timestamp: Utc::now(),
            actor: "test".into(),
            subject_id: subject.into(),
            kind: EventKind::Verdict,
            detail: detail.into(),
        }
    }

    #[test]
    fn creates_missing_parent_directories() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a").join("b").join("store.redb");
        AuditStore::open(&path).unwrap();
        assert!(path.exists());
    }

    #[test]
    fn events_for_subject_returns_only_that_subject_in_order() {
        let dir = tempfile::tempdir().unwrap();
        let store = AuditStore::open(dir.path().join("s.redb")).unwrap();
        store.log_event(&ev("a", "1")).unwrap();
        store.log_event(&ev("b", "x")).unwrap();
        store.log_event(&ev("a", "2")).unwrap();
        let a: Vec<_> = store.events_for_subject("a").unwrap().into_iter().map(|e| e.detail).collect();
        assert_eq!(a, vec!["1", "2"]);
        assert!(store.events_for_subject("missing").unwrap().is_empty());
    }

    #[test]
    fn same_timestamp_events_do_not_overwrite_each_other() {
        let dir = tempfile::tempdir().unwrap();
        let store = AuditStore::open(dir.path().join("s.redb")).unwrap();
        let e = ev("a", "same");
        store.log_event(&e).unwrap();
        store.log_event(&e).unwrap();
        assert_eq!(store.events().unwrap().len(), 2);
    }

    #[test]
    fn chain_verifies_and_detects_tampering() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.redb");
        {
            let store = AuditStore::open(&path).unwrap().with_chain_key(b"k".to_vec());
            store.log_event(&ev("a", "1")).unwrap();
            store.log_event(&ev("a", "2")).unwrap();
            assert_eq!(store.verify_chain().unwrap(), ChainReport { verified: 2, unchained_events: 0 });
        }
        // Tamper with an event directly.
        {
            let db = Database::create(&path).unwrap();
            let txn = db.begin_write().unwrap();
            {
                let mut t = txn.open_table(EVENTS).unwrap();
                let first_key = t.iter().unwrap().next().unwrap().unwrap().0.value().to_string();
                let forged = serde_json::to_string(&ev("a", "forged")).unwrap();
                t.insert(first_key.as_str(), forged.as_str()).unwrap();
            }
            txn.commit().unwrap();
        }
        let store = AuditStore::open(&path).unwrap().with_chain_key(b"k".to_vec());
        assert!(store.verify_chain().is_err());
    }

    #[test]
    fn chain_with_wrong_key_fails_verification() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.redb");
        {
            let store = AuditStore::open(&path).unwrap().with_chain_key(b"right".to_vec());
            store.log_event(&ev("a", "1")).unwrap();
        }
        let store = AuditStore::open(&path).unwrap().with_chain_key(b"wrong".to_vec());
        assert!(store.verify_chain().is_err());
    }
}
