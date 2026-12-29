//! Cross-module physical-disk and volume task mutex gate (`DiskTaskGate`).
//!
//! Prevents concurrent high-risk or long-running tasks (`shredder`, `migrator`,
//! `surface_scan`, `recovery`) from colliding on the same physical disk or volume.
//!
//! Safety & deadlock invariants:
//! - Strictly non-blocking `try_acquire`: never waits on another lock, making
//!   circular-wait deadlocks mathematically impossible.
//! - Atomic multi-key acquisition under a single short-lived mutex: if any target
//!   disk/volume is busy, zero keys are acquired.
//! - Deduplicated keys: locking the same physical disk twice in one task (e.g.
//!   migrating between two partitions on `PhysicalDrive0`) succeeds without self-conflict.
//! - RAII [`DiskTaskGuard`]: automatically releases all acquired keys on normal
//!   return, error propagation, or thread panic (including poisoned mutex recovery).

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

/// Normalized lock target representing either a physical disk index or a fallback volume root.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum DiskLockKey {
    /// Physical drive number (e.g., `0` for `\\.\PhysicalDrive0`).
    PhysicalDisk(u32),
    /// Fallback normalized volume identifier (e.g., `"C:"` or mount root) when physical disk
    /// resolution is unavailable (non-Windows, virtual/network mount, or restricted device).
    VolumeRoot(String),
}

impl fmt::Display for DiskLockKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PhysicalDisk(idx) => write!(f, "物理磁盘 {idx}"),
            Self::VolumeRoot(vol) => write!(f, "逻辑卷 {vol}"),
        }
    }
}

/// High-level module category owning a disk task lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskTaskKind {
    SurfaceScan,
    ShredFiles,
    FreeSpaceWipe,
    Migration,
    MigrationRestore,
    RecoveryScan,
    RecoveryExport,
    DiskOpsHelper,
}

impl DiskTaskKind {
    pub fn display_name(self) -> &'static str {
        match self {
            Self::SurfaceScan => "硬盘只读表面扫描",
            Self::ShredFiles => "文件安全粉碎",
            Self::FreeSpaceWipe => "空闲空间擦除",
            Self::Migration => "软件目录迁移",
            Self::MigrationRestore => "迁移目录还原",
            Self::RecoveryScan => "数据恢复扫描",
            Self::RecoveryExport => "数据恢复导出",
            Self::DiskOpsHelper => "底层磁盘安全底座操作",
        }
    }
}

/// Active task metadata stored inside the gate for clear conflict diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActiveDiskTask {
    pub task_id: u64,
    pub kind: DiskTaskKind,
    pub detail: String,
}

/// Conflict returned when a requested disk/volume is already held by another active task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskTaskConflict {
    pub key: DiskLockKey,
    pub holder: ActiveDiskTask,
    pub requested: DiskTaskKind,
}

impl fmt::Display for DiskTaskConflict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}当前正被「{}」（{}）占用，为避免并发冲突与性能抖动，请等待该任务完成后再启动「{}」",
            self.key,
            self.holder.kind.display_name(),
            self.holder.detail,
            self.requested.display_name()
        )
    }
}

#[derive(Default)]
struct DiskTaskGateInner {
    held: Mutex<HashMap<DiskLockKey, ActiveDiskTask>>,
    next_task_id: AtomicU64,
}

/// Global Tauri-managed cross-module disk task mutex gate.
#[derive(Clone, Default)]
pub struct DiskTaskGate {
    inner: Arc<DiskTaskGateInner>,
}

/// RAII lease guard that releases every acquired [`DiskLockKey`] on drop (even across panics).
pub struct DiskTaskGuard {
    inner: Arc<DiskTaskGateInner>,
    task_id: u64,
    keys: Vec<DiskLockKey>,
}

impl DiskTaskGuard {
    /// Returns the deduplicated keys currently held by this guard.
    pub fn keys(&self) -> &[DiskLockKey] {
        &self.keys
    }
}

impl Drop for DiskTaskGuard {
    fn drop(&mut self) {
        let mut guard = self
            .inner
            .held
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for key in &self.keys {
            let matches_owner = guard
                .get(key)
                .is_some_and(|active| active.task_id == self.task_id);
            if matches_owner {
                guard.remove(key);
            }
        }
    }
}

impl DiskTaskGate {
    pub fn new() -> Self {
        Self::default()
    }

    /// Atomically acquires all deduplicated `keys` or fails immediately without modifying state.
    pub fn try_acquire<I>(
        &self,
        keys: I,
        kind: DiskTaskKind,
        detail: impl Into<String>,
    ) -> Result<DiskTaskGuard, DiskTaskConflict>
    where
        I: IntoIterator<Item = DiskLockKey>,
    {
        let deduped: Vec<DiskLockKey> = keys
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let task_id = self
            .inner
            .next_task_id
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1);

        if deduped.is_empty() {
            return Ok(DiskTaskGuard {
                inner: Arc::clone(&self.inner),
                task_id,
                keys: Vec::new(),
            });
        }

        let mut map = self
            .inner
            .held
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        for key in &deduped {
            if let Some(existing) = map.get(key) {
                return Err(DiskTaskConflict {
                    key: key.clone(),
                    holder: existing.clone(),
                    requested: kind,
                });
            }
        }

        let active = ActiveDiskTask {
            task_id,
            kind,
            detail: detail.into(),
        };
        for key in &deduped {
            map.insert(key.clone(), active.clone());
        }

        Ok(DiskTaskGuard {
            inner: Arc::clone(&self.inner),
            task_id,
            keys: deduped,
        })
    }

    /// Returns a snapshot of currently locked keys for diagnostics and testing.
    pub fn active_locks(&self) -> Vec<(DiskLockKey, ActiveDiskTask)> {
        let map = self
            .inner
            .held
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut list: Vec<_> = map.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        list.sort_by(|a, b| a.0.cmp(&b.0));
        list
    }
}

/// Resolves a known physical disk index into a [`DiskLockKey`].
pub fn key_for_physical_disk(physical_index: u32) -> DiskLockKey {
    DiskLockKey::PhysicalDisk(physical_index)
}

/// Extracts an uppercase Windows drive root like `"C:"` from a path string if present.
pub fn extract_drive_letter_key(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix(r"\\?\")
        .or_else(|| trimmed.strip_prefix(r"\\.\"))
        .or_else(|| trimmed.strip_prefix("//?/"))
        .or_else(|| trimmed.strip_prefix("//./"))
        .unwrap_or(trimmed);
    let bytes = stripped.as_bytes();
    if bytes.first().is_some_and(u8::is_ascii_alphabetic) && (bytes.len() == 1 || bytes[1] == b':')
    {
        Some(format!("{}:", (bytes[0] as char).to_ascii_uppercase()))
    } else {
        None
    }
}

/// Resolves a drive letter (e.g. `'C'`) into its backing physical disk lock keys on Windows,
/// falling back to `DiskLockKey::VolumeRoot("C:")` when extent lookup is unavailable.
pub fn resolve_keys_for_drive_letter(letter: char) -> Vec<DiskLockKey> {
    let upper = letter.to_ascii_uppercase();
    #[cfg(windows)]
    {
        let root = format!(r"{upper}:\");
        let disks =
            crate::disk_smart::win_ioctl::resolve_physical_disks_for_mount_path(Path::new(&root));
        if !disks.is_empty() {
            return disks.into_iter().map(DiskLockKey::PhysicalDisk).collect();
        }
    }
    vec![DiskLockKey::VolumeRoot(format!("{upper}:"))]
}

/// Resolves one or more filesystem paths into deduplicated physical-disk / fallback-volume keys.
pub fn resolve_keys_for_paths<P: AsRef<Path>>(paths: &[P]) -> Vec<DiskLockKey> {
    let mut keys = BTreeSet::new();
    for path in paths {
        let p = path.as_ref();
        #[cfg(windows)]
        {
            let disks = crate::disk_smart::win_ioctl::resolve_physical_disks_for_mount_path(p);
            if !disks.is_empty() {
                for disk in disks {
                    keys.insert(DiskLockKey::PhysicalDisk(disk));
                }
                continue;
            }
        }
        let raw = p.to_string_lossy();
        if let Some(drive) = extract_drive_letter_key(&raw) {
            keys.insert(DiskLockKey::VolumeRoot(drive));
        } else if !raw.trim().is_empty() {
            keys.insert(DiskLockKey::VolumeRoot(raw.trim().to_string()));
        }
    }
    keys.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::sync::atomic::AtomicUsize;
    use std::thread;

    #[test]
    fn mutual_exclusion_and_release_on_drop() {
        let gate = DiskTaskGate::new();
        let g1 = gate
            .try_acquire(
                [DiskLockKey::PhysicalDisk(0)],
                DiskTaskKind::SurfaceScan,
                "PhysicalDrive0",
            )
            .expect("initial acquire must succeed");

        let err = gate
            .try_acquire(
                [DiskLockKey::PhysicalDisk(0)],
                DiskTaskKind::FreeSpaceWipe,
                "C:\\",
            )
            .err()
            .expect("second task on same disk must conflict");
        assert_eq!(err.key, DiskLockKey::PhysicalDisk(0));
        assert_eq!(err.holder.kind, DiskTaskKind::SurfaceScan);
        assert!(err.to_string().contains("硬盘只读表面扫描"));

        // Unrelated disk must succeed concurrently.
        let g2 = gate
            .try_acquire(
                [DiskLockKey::PhysicalDisk(1)],
                DiskTaskKind::RecoveryScan,
                "D:",
            )
            .expect("different disk must not conflict");

        drop(g1);
        let g3 = gate
            .try_acquire(
                [DiskLockKey::PhysicalDisk(0)],
                DiskTaskKind::ShredFiles,
                "C:\\tmp",
            )
            .expect("released disk must be acquirable again");
        drop(g2);
        drop(g3);
        assert!(gate.active_locks().is_empty());
    }

    #[test]
    fn multi_key_acquire_is_atomic_and_deduplicated() {
        let gate = DiskTaskGate::new();

        // Duplicate keys in same request (e.g. migrating between C: and D: on Disk 0) must not self-deadlock.
        let same_disk = gate
            .try_acquire(
                [DiskLockKey::PhysicalDisk(0), DiskLockKey::PhysicalDisk(0)],
                DiskTaskKind::Migration,
                "C: -> D:",
            )
            .expect("duplicate keys in same call must deduplicate");
        assert_eq!(same_disk.keys(), &[DiskLockKey::PhysicalDisk(0)]);

        // Requesting [Disk 1, Disk 0] must fail atomically without leaving Disk 1 locked.
        let conflict = gate
            .try_acquire(
                [DiskLockKey::PhysicalDisk(1), DiskLockKey::PhysicalDisk(0)],
                DiskTaskKind::Migration,
                "E: -> C:",
            )
            .err()
            .expect("overlap on Disk 0 must fail");
        assert_eq!(conflict.key, DiskLockKey::PhysicalDisk(0));

        // Verify Disk 1 was NOT leaked.
        let d1 = gate
            .try_acquire(
                [DiskLockKey::PhysicalDisk(1)],
                DiskTaskKind::RecoveryExport,
                "E:",
            )
            .expect("failed multi-key acquire must not leak partial locks");
        drop(d1);
        drop(same_disk);
        assert!(gate.active_locks().is_empty());
    }

    #[test]
    fn raii_guard_releases_lock_across_thread_panic() {
        let gate = DiskTaskGate::new();
        let gate_clone = gate.clone();

        let res = catch_unwind(AssertUnwindSafe(move || {
            let _guard = gate_clone
                .try_acquire(
                    [
                        DiskLockKey::PhysicalDisk(2),
                        DiskLockKey::VolumeRoot("F:".to_string()),
                    ],
                    DiskTaskKind::ShredFiles,
                    "panic-test",
                )
                .expect("acquire before panic");
            panic!("simulated worker panic");
        }));
        assert!(res.is_err());

        assert!(
            gate.active_locks().is_empty(),
            "RAII guard must release every key even on panic"
        );
        let reacquired = gate
            .try_acquire(
                [DiskLockKey::PhysicalDisk(2)],
                DiskTaskKind::SurfaceScan,
                "after-panic",
            )
            .expect("disk must be immediately reusable after panic");
        drop(reacquired);
    }

    #[test]
    fn concurrent_threads_never_hold_same_disk_simultaneously() {
        let gate = DiskTaskGate::new();
        let active_on_disk0 = Arc::new(AtomicUsize::new(0));
        let max_observed = Arc::new(AtomicUsize::new(0));
        let successes = Arc::new(AtomicUsize::new(0));

        let mut handles = Vec::new();
        for tid in 0..8 {
            let g = gate.clone();
            let active = Arc::clone(&active_on_disk0);
            let max_obs = Arc::clone(&max_observed);
            let succ = Arc::clone(&successes);
            handles.push(thread::spawn(move || {
                for iter in 0..50 {
                    if let Ok(_guard) = g.try_acquire(
                        [DiskLockKey::PhysicalDisk(0)],
                        DiskTaskKind::RecoveryScan,
                        format!("t{tid}-{iter}"),
                    ) {
                        let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                        max_obs.fetch_max(now, Ordering::SeqCst);
                        thread::yield_now();
                        active.fetch_sub(1, Ordering::SeqCst);
                        succ.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }));
        }

        for h in handles {
            h.join().expect("worker thread must not panic");
        }
        assert_eq!(max_observed.load(Ordering::SeqCst), 1);
        assert!(successes.load(Ordering::SeqCst) > 0);
        assert!(gate.active_locks().is_empty());
    }

    #[test]
    fn extract_drive_letter_handles_verbatim_and_plain_paths() {
        assert_eq!(
            extract_drive_letter_key(r"c:\Users\test"),
            Some("C:".to_string())
        );
        assert_eq!(
            extract_drive_letter_key(r"\\?\d:\Apps\Node"),
            Some("D:".to_string())
        );
        assert_eq!(extract_drive_letter_key(r"\\.\e:"), Some("E:".to_string()));
        assert_eq!(extract_drive_letter_key(r"\\server\share\dir"), None);
        assert_eq!(extract_drive_letter_key("/mnt/data"), None);
    }
}
