//! Tamper-evident hash-chain ledger.
//!
//! Every state-changing event in the registry (project registration, credit
//! issuance, transfer, retirement) is appended to this ledger as an
//! immutable entry. Each entry embeds the hash of the previous entry, so
//! altering or deleting any past entry breaks the chain and is detectable
//! by `verify_chain`. This gives the registry an audit trail with the same
//! integrity guarantee as a blockchain, without needing a distributed
//! network for the MVP.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// The kind of event being recorded. Kept as a closed set so every ledger
/// entry corresponds to a well-defined state transition.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum EventType {
    ProjectRegistered,
    CreditIssued,
    CreditTransferred,
    CreditRetired,
    AnomalyFlagged,
}

impl EventType {
    pub fn as_str(&self) -> &'static str {
        match self {
            EventType::ProjectRegistered => "PROJECT_REGISTERED",
            EventType::CreditIssued => "CREDIT_ISSUED",
            EventType::CreditTransferred => "CREDIT_TRANSFERRED",
            EventType::CreditRetired => "CREDIT_RETIRED",
            EventType::AnomalyFlagged => "ANOMALY_FLAGGED",
        }
    }
}

/// A single, immutable entry in the ledger.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub index: i64,
    pub event_type: String,
    /// Free-form JSON payload describing the event (credit id, actor id, etc).
    pub data: serde_json::Value,
    pub actor_id: String,
    pub timestamp: DateTime<Utc>,
    /// Hash of the previous entry's `entry_hash`. Genesis entry uses a fixed
    /// seed value.
    pub prev_hash: String,
    /// SHA-256 hash of (index || event_type || data || actor_id || timestamp || prev_hash).
    pub entry_hash: String,
}

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000";

impl LedgerEntry {
    /// Compute the hash for this entry's contents. This is deterministic:
    /// hashing the same fields always produces the same hash, which is what
    /// lets `verify_chain` detect tampering with any historical entry.
    fn compute_hash(
        index: i64,
        event_type: &str,
        data: &serde_json::Value,
        actor_id: &str,
        timestamp: &DateTime<Utc>,
        prev_hash: &str,
    ) -> String {
        let mut hasher = Sha256::new();
        hasher.update(index.to_string());
        hasher.update(event_type);
        hasher.update(data.to_string());
        hasher.update(actor_id);
        hasher.update(timestamp.to_rfc3339());
        hasher.update(prev_hash);
        hex::encode(hasher.finalize())
    }

    /// Build a new entry that chains onto `prev_hash`.
    pub fn new(
        index: i64,
        event_type: EventType,
        data: serde_json::Value,
        actor_id: &str,
        prev_hash: &str,
    ) -> Self {
        let timestamp = Utc::now();
        let event_str = event_type.as_str().to_string();
        let entry_hash = Self::compute_hash(
            index,
            &event_str,
            &data,
            actor_id,
            &timestamp,
            prev_hash,
        );
        LedgerEntry {
            index,
            event_type: event_str,
            data,
            actor_id: actor_id.to_string(),
            timestamp,
            prev_hash: prev_hash.to_string(),
            entry_hash,
        }
    }

    /// Recompute this entry's hash from its own fields and compare against
    /// the stored `entry_hash`. Returns false if the entry's contents have
    /// been altered after the fact.
    pub fn is_internally_valid(&self) -> bool {
        let recomputed = Self::compute_hash(
            self.index,
            &self.event_type,
            &self.data,
            &self.actor_id,
            &self.timestamp,
            &self.prev_hash,
        );
        recomputed == self.entry_hash
    }
}

/// Walk the full chain and verify:
///   1. each entry's own hash matches its recomputed hash (no field tampering)
///   2. each entry's `prev_hash` matches the previous entry's `entry_hash` (no
///      reordering, deletion, or insertion)
///
/// Entries must be passed in ascending `index` order.
pub fn verify_chain(entries: &[LedgerEntry]) -> Result<(), ChainError> {
    let mut expected_prev = GENESIS_HASH.to_string();

    for entry in entries {
        if !entry.is_internally_valid() {
            return Err(ChainError::TamperedEntry(entry.index));
        }
        if entry.prev_hash != expected_prev {
            return Err(ChainError::BrokenLink {
                at_index: entry.index,
                expected: expected_prev,
                found: entry.prev_hash.clone(),
            });
        }
        expected_prev = entry.entry_hash.clone();
    }

    Ok(())
}

#[derive(Debug)]
pub enum ChainError {
    /// An entry's stored hash doesn't match its recomputed hash - its
    /// contents were altered after being written.
    TamperedEntry(i64),
    /// An entry's prev_hash doesn't match the actual previous entry's hash -
    /// the chain has a gap, a reordering, or a deleted/inserted entry.
    BrokenLink {
        at_index: i64,
        expected: String,
        found: String,
    },
}

impl std::fmt::Display for ChainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ChainError::TamperedEntry(i) => {
                write!(f, "ledger entry {} has been altered after being written", i)
            }
            ChainError::BrokenLink { at_index, expected, found } => write!(
                f,
                "chain broken at entry {}: expected prev_hash {}, found {}",
                at_index, expected, found
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_chain() -> Vec<LedgerEntry> {
        let e0 = LedgerEntry::new(
            0,
            EventType::ProjectRegistered,
            json!({"project_id": "proj-1", "name": "Jigawa Afforestation"}),
            "dev-1",
            GENESIS_HASH,
        );
        let e1 = LedgerEntry::new(
            1,
            EventType::CreditIssued,
            json!({"credit_id": "cr-1", "project_id": "proj-1", "verifier_id": "ver-1"}),
            "ver-1",
            &e0.entry_hash,
        );
        let e2 = LedgerEntry::new(
            2,
            EventType::CreditRetired,
            json!({"credit_id": "cr-1", "buyer_id": "buy-1"}),
            "buy-1",
            &e1.entry_hash,
        );
        vec![e0, e1, e2]
    }

    #[test]
    fn valid_chain_passes_verification() {
        let chain = sample_chain();
        assert!(verify_chain(&chain).is_ok());
    }

    #[test]
    fn tampering_with_entry_data_is_detected() {
        let mut chain = sample_chain();
        // Attacker tries to change who a credit was issued to, without
        // recomputing the hash - simulating a direct DB edit.
        chain[1].data = serde_json::json!({"credit_id": "cr-1", "project_id": "proj-1", "verifier_id": "attacker"});

        let result = verify_chain(&chain);
        assert!(result.is_err());
        match result.unwrap_err() {
            ChainError::TamperedEntry(idx) => assert_eq!(idx, 1),
            other => panic!("expected TamperedEntry, got {:?}", other),
        }
    }

    #[test]
    fn deleting_an_entry_breaks_the_chain() {
        let chain = sample_chain();
        let mut tampered = vec![chain[0].clone(), chain[2].clone()]; // entry 1 removed
        tampered[1].index = 1; // renumber to look contiguous

        let result = verify_chain(&tampered);
        assert!(result.is_err());
    }

    #[test]
    fn reordering_entries_breaks_the_chain() {
        let chain = sample_chain();
        let reordered = vec![chain[0].clone(), chain[2].clone(), chain[1].clone()];

        let result = verify_chain(&reordered);
        assert!(result.is_err());
    }

    #[test]
    fn double_retirement_is_a_data_layer_concern_not_ledger_concern() {
        // The ledger only proves *what was recorded* wasn't tampered with.
        // Preventing a credit from being retired twice is enforced by the
        // credits table's status column (see db.rs) - this test documents
        // that boundary so it isn't confused with the ledger's job.
        let chain = sample_chain();
        assert!(verify_chain(&chain).is_ok());
    }
}
