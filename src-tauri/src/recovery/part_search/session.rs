//! Thread-safe session cache and cooperative cancellation manager for read-only
//! lost-partition search, directory preview, and emergency file export.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use diskops_proto::DiskFingerprint;

use super::types::{PartSearchResult, PartitionCandidate};
use crate::recovery::elevated_worker::ElevatedWorkerManager;
use crate::recovery::worker_protocol::{
    PhysicalDiskOpenMeta, ERR_DISK_FINGERPRINT_CHANGED, ERR_WORKER_IDLE_DISCONNECTED,
};

/// Cached snapshot of the most recent read-only partition search for a physical disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartSearchSessionEntry {
    pub disk_number: u32,
    pub fingerprint: DiskFingerprint,
    pub open_meta: PhysicalDiskOpenMeta,
    pub scan_result: PartSearchResult,
    pub scanned_at_unix_ms: u64,
}

type ActiveTokenMap = Arc<Mutex<HashMap<u32, (u64, Arc<AtomicBool>)>>>;

/// RAII registration guard keeping an active task's cancel token registered only while running.
pub struct ActiveTaskGuard {
    disk_number: u32,
    op_id: u64,
    cancel_flag: Arc<AtomicBool>,
    active_tokens: ActiveTokenMap,
}

impl ActiveTaskGuard {
    #[inline]
    pub fn op_id(&self) -> u64 {
        self.op_id
    }

    #[inline]
    pub fn cancel_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.cancel_flag)
    }
}

impl Drop for ActiveTaskGuard {
    fn drop(&mut self) {
        let mut map = self
            .active_tokens
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let matches_self = map
            .get(&self.disk_number)
            .is_some_and(|(registered_op_id, _)| *registered_op_id == self.op_id);
        if matches_self {
            map.remove(&self.disk_number);
        }
    }
}

/// Tauri-managed state holding per-disk lost-partition scan snapshots, active cancellation
/// tokens, and a shared handle to the read-only [`ElevatedWorkerManager`].
#[derive(Clone, Default)]
pub struct PartSearchSessionManager {
    sessions: Arc<Mutex<HashMap<u32, PartSearchSessionEntry>>>,
    active_tokens: ActiveTokenMap,
    next_op_id: Arc<AtomicU64>,
    worker: Arc<ElevatedWorkerManager>,
}

impl PartSearchSessionManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_worker(worker: Arc<ElevatedWorkerManager>) -> Self {
        Self {
            sessions: Arc::new(Mutex::new(HashMap::new())),
            active_tokens: Arc::new(Mutex::new(HashMap::new())),
            next_op_id: Arc::new(AtomicU64::new(0)),
            worker,
        }
    }

    pub fn worker(&self) -> &Arc<ElevatedWorkerManager> {
        &self.worker
    }

    /// Stores or replaces the latest scan snapshot for `disk_number`.
    pub fn store_session(
        &self,
        disk_number: u32,
        open_meta: PhysicalDiskOpenMeta,
        scan_result: PartSearchResult,
        scanned_at_unix_ms: u64,
    ) {
        let fingerprint = open_meta.fingerprint.clone();
        let entry = PartSearchSessionEntry {
            disk_number,
            fingerprint,
            open_meta,
            scan_result,
            scanned_at_unix_ms,
        };
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        sessions.insert(disk_number, entry);
    }

    /// Returns a cloned snapshot of the cached session for `disk_number`, if present.
    pub fn get_session(&self, disk_number: u32) -> Option<PartSearchSessionEntry> {
        let sessions = self
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        sessions.get(&disk_number).cloned()
    }

    /// Looks up `(expected_fingerprint, candidate)` from the cached session for `disk_number`.
    pub fn get_candidate_for_session(
        &self,
        disk_number: u32,
        candidate_id: &str,
    ) -> Result<(DiskFingerprint, PartitionCandidate), String> {
        let sessions = self
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(session) = sessions.get(&disk_number) else {
            return Err(format!(
                "物理磁盘 {disk_number} 暂无有效分区搜索会话，请先执行扫描"
            ));
        };
        let Some(candidate) = session
            .scan_result
            .candidates
            .iter()
            .find(|c| c.id == candidate_id)
            .cloned()
        else {
            return Err(format!(
                "未在物理磁盘 {disk_number} 的当前搜索会话中找到候选分区：{candidate_id}"
            ));
        };
        Ok((session.fingerprint.clone(), candidate))
    }

    /// Removes the cached session for `disk_number` (e.g. after fingerprint drift).
    /// Returns `true` if a session existed and was removed.
    pub fn invalidate_disk_session(&self, disk_number: u32) -> bool {
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        sessions.remove(&disk_number).is_some()
    }

    /// Registers a fresh cooperative cancel token for `disk_number`.
    /// Any previously active token registered on the same disk is signalled immediately before
    /// being replaced so stale work exits promptly.
    pub fn begin_task(&self, disk_number: u32) -> ActiveTaskGuard {
        let op_id = self
            .next_op_id
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1);
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let mut map = self
            .active_tokens
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some((_, prev_flag)) =
            map.insert(disk_number, (op_id, Arc::clone(&cancel_flag)))
        {
            prev_flag.store(true, Ordering::SeqCst);
        }
        ActiveTaskGuard {
            disk_number,
            op_id,
            cancel_flag,
            active_tokens: Arc::clone(&self.active_tokens),
        }
    }

    /// Signals every active scan/export token and wakes the elevated worker cancel event.
    /// Returns `true` if at least one in-flight task was signalled.
    pub fn cancel_active(&self) -> bool {
        let tokens: Vec<Arc<AtomicBool>> = {
            let map = self
                .active_tokens
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            map.values().map(|(_, flag)| Arc::clone(flag)).collect()
        };
        if tokens.is_empty() {
            return false;
        }
        for flag in tokens {
            flag.store(true, Ordering::SeqCst);
        }
        self.worker.signal_cancel();
        true
    }

    /// Returns `true` when any scan or export task currently holds a registered token.
    pub fn has_active_task(&self) -> bool {
        let map = self
            .active_tokens
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        !map.is_empty()
    }

    #[inline]
    pub fn is_fingerprint_changed_error(err: &str) -> bool {
        err.contains(ERR_DISK_FINGERPRINT_CHANGED)
    }

    #[inline]
    pub fn is_worker_idle_disconnected_error(err: &str) -> bool {
        err.contains(ERR_WORKER_IDLE_DISCONNECTED)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery::part_search::types::{
        CandidateConfidence, CandidateFsKind, SearchMode, WritebackEligibility,
    };
    use diskops_proto::PartitionStyle;

    fn sample_meta(disk_len: u64, sha_byte: char) -> PhysicalDiskOpenMeta {
        PhysicalDiskOpenMeta {
            disk_size_bytes: disk_len,
            logical_sector_size: 512,
            physical_sector_size: 4096,
            buffer_align_bytes: 4096,
            fingerprint: DiskFingerprint {
                serial_number: Some("SN-TEST-001".to_string()),
                disk_length_bytes: disk_len,
                partition_style: PartitionStyle::Gpt,
                disk_id: Some("11111111-2222-3333-4444-555555555555".to_string()),
                raw_layout_sha256: std::iter::repeat_n(sha_byte, 64).collect(),
            },
            is_read_only: false,
            is_offline: false,
            is_virtual_disk: true,
            is_ldm_dynamic: false,
            is_storage_spaces: false,
            is_system_disk: false,
            live_partitions: Vec::new(),
            mbr_extended_containers: Vec::new(),
            gpt_first_usable_lba: Some(34),
            gpt_last_usable_lba: Some(20_000),
        }
    }

    fn sample_result(candidate_id: &str) -> PartSearchResult {
        PartSearchResult {
            mode: SearchMode::Quick,
            tier0_backup_gpt_hit: false,
            ldm_detected: false,
            storage_spaces_detected: false,
            skipped_hit_ranges: true,
            cancelled: false,
            scanned_gaps: Vec::new(),
            candidates: vec![PartitionCandidate {
                id: candidate_id.to_string(),
                starting_offset: 1_048_576,
                partition_length: 4 * 1_048_576,
                fs_kind: CandidateFsKind::Ntfs,
                confidence: CandidateConfidence::High,
                writeback_eligibility: WritebackEligibility::Eligible,
                volume_label: Some("DATA".to_string()),
                conflict_group_id: None,
                backup_gpt_meta: None,
                warnings: Vec::new(),
            }],
            warnings: Vec::new(),
        }
    }

    #[test]
    fn session_store_query_isolation_and_overwrite() {
        let mgr = PartSearchSessionManager::new();
        assert!(mgr.get_session(0).is_none());

        let meta0_v1 = sample_meta(16 * 1024 * 1024, 'a');
        let meta1 = sample_meta(32 * 1024 * 1024, 'b');
        mgr.store_session(0, meta0_v1.clone(), sample_result("cand-0a"), 100);
        mgr.store_session(1, meta1.clone(), sample_result("cand-1"), 200);

        assert_eq!(mgr.get_session(0).unwrap().fingerprint, meta0_v1.fingerprint);
        assert_eq!(mgr.get_session(1).unwrap().fingerprint, meta1.fingerprint);

        // Overwrite disk 0 without disturbing disk 1.
        let meta0_v2 = sample_meta(16 * 1024 * 1024, 'c');
        mgr.store_session(0, meta0_v2.clone(), sample_result("cand-0b"), 300);
        let s0 = mgr.get_session(0).unwrap();
        assert_eq!(s0.fingerprint, meta0_v2.fingerprint);
        assert_eq!(s0.scanned_at_unix_ms, 300);
        assert_eq!(mgr.get_session(1).unwrap().scanned_at_unix_ms, 200);
    }

    #[test]
    fn get_candidate_for_session_checks_disk_and_id() {
        let mgr = PartSearchSessionManager::new();
        assert!(mgr.get_candidate_for_session(2, "missing").is_err());

        let meta = sample_meta(16 * 1024 * 1024, 'd');
        mgr.store_session(2, meta.clone(), sample_result("cand-ntfs-1"), 500);

        let (fp, cand) = mgr
            .get_candidate_for_session(2, "cand-ntfs-1")
            .expect("candidate must exist");
        assert_eq!(fp, meta.fingerprint);
        assert_eq!(cand.id, "cand-ntfs-1");

        assert!(mgr.get_candidate_for_session(2, "does-not-exist").is_err());
    }

    #[test]
    fn fingerprint_changed_detection_and_invalidation() {
        let mgr = PartSearchSessionManager::new();
        mgr.store_session(
            0,
            sample_meta(16 * 1024 * 1024, 'e'),
            sample_result("cand-x"),
            999,
        );

        let err = format!("{ERR_DISK_FINGERPRINT_CHANGED}: raw_layout_sha256 mismatch");
        assert!(PartSearchSessionManager::is_fingerprint_changed_error(&err));
        assert!(!PartSearchSessionManager::is_worker_idle_disconnected_error(
            &err
        ));
        assert!(PartSearchSessionManager::is_worker_idle_disconnected_error(
            &format!("{ERR_WORKER_IDLE_DISCONNECTED}: idle")
        ));

        assert!(mgr.invalidate_disk_session(0));
        assert!(!mgr.invalidate_disk_session(0));
        assert!(mgr.get_candidate_for_session(0, "cand-x").is_err());
    }

    #[test]
    fn cancel_tokens_set_reset_replace_and_drop_safely() {
        let mgr = PartSearchSessionManager::new();
        assert!(!mgr.has_active_task());
        assert!(!mgr.cancel_active());

        let guard1 = mgr.begin_task(0);
        let flag1 = guard1.cancel_flag();
        assert!(mgr.has_active_task());
        assert!(!flag1.load(Ordering::SeqCst));

        // Replacing disk 0 task immediately cancels the older token.
        let guard2 = mgr.begin_task(0);
        let flag2 = guard2.cancel_flag();
        assert!(flag1.load(Ordering::SeqCst));
        assert!(!flag2.load(Ordering::SeqCst));

        // Dropping the superseded guard1 must NOT remove guard2's registration.
        drop(guard1);
        assert!(mgr.has_active_task());
        assert!(mgr.cancel_active());
        assert!(flag2.load(Ordering::SeqCst));

        drop(guard2);
        assert!(!mgr.has_active_task());
        assert!(!mgr.cancel_active());
    }
}
