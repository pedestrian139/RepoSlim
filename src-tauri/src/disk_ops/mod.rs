//! Main-app client for the physically isolated One-Shot `reposlim-diskops.exe` helper.
//!
//! Compile-time physical isolation invariant:
//! - Depends ONLY on `diskops-proto` (NEVER depends on `diskops-helper`).
//! - Contains ZERO physical disk `GENERIC_WRITE` handles and ZERO write-to-disk IOCTLs.
//! - Acquires `DiskTaskGate` before spawning the One-Shot UAC helper and holds the RAII guard
//!   until execution completes, fails, times out, or panics.

#[cfg(any(windows, test))]
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(any(windows, test))]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(any(windows, test))]
use std::sync::{Arc, Mutex};

pub mod artifacts;
pub mod commands;
#[cfg(windows)]
mod win_client;

pub use diskops_proto::{
    BitLockerDiagnostics, BitLockerVolumeDiag, CancellationToken, CompensationStatus,
    ConvertOpResult, CrudOpResult, DiskFingerprint, DiskOpDiagnostics, DiskOpKind, DiskOpPlan,
    DiskOpPlanDraft, DiskOpProgress, DiskOpReceipt, HelperBitLockerStatus, HelperPipeMessage,
    PartitionLocator, PartitionShrinkPath, PartitionStyle, ResizeOpResult, RollbackScope,
    ShiftJournalPhase, ShiftJournalRecord, ShiftOpResult, ShrinkBlockerInfo, SnapshotManifest,
    ERR_USER_CANCELLED, IPC_HEARTBEAT_TIMEOUT_MS,
};

use crate::disk_gate::{key_for_physical_disk, DiskLockKey, DiskTaskGate, DiskTaskGuard, DiskTaskKind};
use crate::disk_smart::partition::{DiskHardwareFingerprint, PartitionTableStyle};
use crate::rules::is_symlink_or_reparse;

/// Global mutual-exclusion lock key ensuring at most one DiskOps task executes at a time
/// across all physical disks (prevents overlapping UAC prompts and cross-disk race conditions).
pub const DISKOPS_GLOBAL_LOCK_KEY: &str = "__DISKOPS_GLOBAL__";

/// Structured error code returned on non-Windows platforms.
pub const ERR_UNSUPPORTED_PLATFORM: &str = "UNSUPPORTED_PLATFORM";

/// Structured error code returned when `DiskTaskGate` refuses a conflicting task.
pub const ERR_DISK_TASK_GATE_BUSY: &str = "DISK_TASK_GATE_BUSY";

/// Structured error code returned when the IPC pipe disconnects before the helper exits.
#[cfg_attr(not(windows), allow(dead_code))]
pub const ERR_IPC_DISCONNECTED_HELPER_RUNNING: &str = "IPC_DISCONNECTED_HELPER_STILL_RUNNING";

/// Returns the global DiskOps lock key used to serialize all DiskOps tasks.
pub fn key_for_diskops_global() -> DiskLockKey {
    DiskLockKey::VolumeRoot(DISKOPS_GLOBAL_LOCK_KEY.to_string())
}

/// Returns `[PhysicalDisk(target_disk_number), VolumeRoot("__DISKOPS_GLOBAL__")]`.
/// Because `PhysicalDisk` orders before `VolumeRoot` in `BTreeSet`, conflicts on a busy
/// physical disk still report that disk first while any concurrent DiskOps task on another
/// disk is immediately rejected via the global key.
pub fn diskops_lock_keys(target_disk_number: u32) -> [DiskLockKey; 2] {
    [
        key_for_physical_disk(target_disk_number),
        key_for_diskops_global(),
    ]
}

/// Returns deduplicated lock keys for a dual-disk operation in strict ascending physical-disk
/// order, followed by the global DiskOps lock key (`key_for_diskops_global()`), ready to feed
/// directly into `DiskTaskGate::try_acquire`.
pub fn diskops_dual_disk_lock_keys(source_disk: u32, target_disk: u32) -> Vec<DiskLockKey> {
    if source_disk == target_disk {
        vec![
            key_for_physical_disk(source_disk),
            key_for_diskops_global(),
        ]
    } else {
        let low = source_disk.min(target_disk);
        let high = source_disk.max(target_disk);
        vec![
            key_for_physical_disk(low),
            key_for_physical_disk(high),
            key_for_diskops_global(),
        ]
    }
}

#[cfg(any(windows, test))]
type CancelTriggerFn = Arc<dyn Fn() -> Result<(), String> + Send + Sync>;

#[cfg(any(windows, test))]
#[derive(Default)]
struct ActiveDiskOpCancelRegistryInner {
    entries: Mutex<HashMap<String, (u64, CancelTriggerFn)>>,
    next_token: AtomicU64,
}

/// Thread-safe registry mapping in-flight DiskOps `op_id`s to their out-of-band cancel triggers.
/// Windows (and cross-platform unit tests) store active triggers with RAII auto-unregister;
/// non-Windows runtime builds keep a zero-overhead empty stub.
#[derive(Clone, Default)]
pub struct ActiveDiskOpCancelRegistry {
    #[cfg(any(windows, test))]
    inner: Arc<ActiveDiskOpCancelRegistryInner>,
}

/// RAII guard that unregisters an `op_id` from [`ActiveDiskOpCancelRegistry`] on drop
/// (normal return, error propagation, or thread panic).
#[cfg(any(windows, test))]
pub struct ActiveCancelRegistration {
    inner: Arc<ActiveDiskOpCancelRegistryInner>,
    op_id: String,
    token: u64,
}

#[cfg(any(windows, test))]
impl Drop for ActiveCancelRegistration {
    fn drop(&mut self) {
        let mut guard = self
            .inner
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let matches = guard
            .get(&self.op_id)
            .is_some_and(|(tok, _)| *tok == self.token);
        if matches {
            guard.remove(&self.op_id);
        }
    }
}

impl ActiveDiskOpCancelRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg(any(windows, test))]
    pub fn register<F>(&self, op_id: impl Into<String>, trigger: F) -> ActiveCancelRegistration
    where
        F: Fn() -> Result<(), String> + Send + Sync + 'static,
    {
        let op_id = op_id.into();
        let token = self
            .inner
            .next_token
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1);
        let mut guard = self
            .inner
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.insert(op_id.clone(), (token, Arc::new(trigger)));
        ActiveCancelRegistration {
            inner: Arc::clone(&self.inner),
            op_id,
            token,
        }
    }

    #[cfg(any(windows, test))]
    pub fn cancel(&self, op_id: &str) -> Result<bool, String> {
        let trigger = {
            let guard = self
                .inner
                .entries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.get(op_id).map(|(_, cb)| Arc::clone(cb))
        };
        match trigger {
            Some(cb) => cb().map(|()| true),
            None => Ok(false),
        }
    }

    #[cfg(any(windows, test))]
    pub fn active_count(&self) -> usize {
        self.inner
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }
}

/// Binary name of the physically isolated DiskOps helper executable.
#[cfg(windows)]
pub const DISKOPS_HELPER_BIN_NAME: &str = "reposlim-diskops.exe";
#[cfg(not(windows))]
pub const DISKOPS_HELPER_BIN_NAME: &str = "reposlim-diskops";

/// Converts a Stage 1 [`DiskHardwareFingerprint`] into a Stage 2 [`DiskFingerprint`] 1:1.
pub fn fingerprint_from_stage1(fp: &DiskHardwareFingerprint) -> DiskFingerprint {
    let partition_style = match fp.partition_style {
        PartitionTableStyle::Gpt => PartitionStyle::Gpt,
        PartitionTableStyle::Mbr => PartitionStyle::Mbr,
        PartitionTableStyle::Raw => PartitionStyle::Raw,
        PartitionTableStyle::Unknown => PartitionStyle::Unknown,
    };
    DiskFingerprint {
        serial_number: fp.serial_number.clone(),
        disk_length_bytes: fp.disk_length_bytes,
        partition_style,
        disk_id: fp.disk_id.clone(),
        raw_layout_sha256: fp.raw_layout_sha256.clone(),
    }
}

/// Read-only `migrator` WAL journal & ledger dependency audit summary for DiskOps preflight.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskOpsMigrationAudit {
    /// `true` when `<AppData>/migration_journal.json` exists or cannot be read (Fail-Closed).
    pub has_incomplete_journal: bool,
    pub incomplete_journal_tx_id: Option<String>,
    pub incomplete_journal_detail: Option<String>,
    pub affected_migrations: Vec<crate::migrator::journal::MigrationDriveDependencyItem>,
    pub ledger_read_warning: Option<String>,
}

/// Strictly read-only audit of `<app_data_dir>/migration_journal.json` and `migrations.json`
/// for a set of target drive letters.
pub fn audit_migrator_state_for_drives(
    app_data_dir: &Path,
    target_drive_letters: &[String],
    physical_disk_index: Option<u32>,
) -> DiskOpsMigrationAudit {
    let (has_incomplete_journal, incomplete_journal_tx_id, incomplete_journal_detail) =
        match crate::migrator::journal::read_journal(app_data_dir) {
            Ok(Some(journal)) => (
                true,
                Some(journal.tx_id.clone()),
                Some(format!(
                    "检测到未完成的应用搬家事务（tx_id={}，应用「{}」，阶段 {:?}），必须先完成搬家崩溃恢复再执行磁盘写操作",
                    journal.tx_id, journal.app_name, journal.stage
                )),
            ),
            Ok(None) => (false, None, None),
            Err(err) => (
                true,
                None,
                Some(format!(
                    "无法读取或解析 migration_journal.json（Fail-Closed 硬阻断）：{err}"
                )),
            ),
        };

    let (affected_migrations, ledger_read_warning) =
        match crate::migrator::journal::audit_migrations_file_for_drives(
            app_data_dir,
            target_drive_letters,
            physical_disk_index,
        ) {
            Ok(report) => (report.affected_items, None),
            Err(err) => (
                Vec::new(),
                Some(format!("无法读取 migrations.json 搬家账本：{err}")),
            ),
        };

    DiskOpsMigrationAudit {
        has_incomplete_journal,
        incomplete_journal_tx_id,
        incomplete_journal_detail,
        affected_migrations,
        ledger_read_warning,
    }
}

/// Binary name of the target-triple-qualified Windows sidecar executable.
#[cfg(all(windows, target_arch = "x86_64"))]
pub const DISKOPS_SIDECAR_BIN_NAME: &str = "reposlim-diskops-x86_64-pc-windows-msvc.exe";
#[cfg(all(windows, target_arch = "aarch64"))]
pub const DISKOPS_SIDECAR_BIN_NAME: &str = "reposlim-diskops-aarch64-pc-windows-msvc.exe";
#[cfg(not(all(windows, any(target_arch = "x86_64", target_arch = "aarch64"))))]
pub const DISKOPS_SIDECAR_BIN_NAME: &str = "reposlim-diskops";

/// Resolves the `reposlim-diskops` helper binary path safely:
/// 1. Explicit caller-provided override path (if any),
/// 2. Sibling next to `current_exe()` (plain name, then target-triple sidecar name),
/// 3. In dev builds (`debug_assertions`), sibling `target/{debug,release}` and
///    `src-tauri/binaries/` sidecar fallback.
///
/// Rejects symlinks / NTFS reparse points so an attacker cannot swap the binary via link spoofing.
pub fn resolve_diskops_helper_path(explicit_override: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(override_path) = explicit_override {
        return validate_helper_binary_candidate(override_path);
    }

    let current_exe = std::env::current_exe()
        .map_err(|e| format!("无法获取当前程序路径以定位 {DISKOPS_HELPER_BIN_NAME}：{e}"))?;
    let exe_dir = current_exe
        .parent()
        .ok_or_else(|| "当前程序路径缺少父目录".to_string())?;

    let mut candidates = vec![exe_dir.join(DISKOPS_HELPER_BIN_NAME)];
    if DISKOPS_SIDECAR_BIN_NAME != DISKOPS_HELPER_BIN_NAME {
        candidates.push(exe_dir.join(DISKOPS_SIDECAR_BIN_NAME));
    }

    #[cfg(debug_assertions)]
    {
        if let Some(target_dir) = exe_dir.parent() {
            candidates.push(target_dir.join("debug").join(DISKOPS_HELPER_BIN_NAME));
            candidates.push(target_dir.join("release").join(DISKOPS_HELPER_BIN_NAME));
        }
        let manifest_binaries = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("binaries")
            .join(DISKOPS_SIDECAR_BIN_NAME);
        candidates.push(manifest_binaries);
    }

    for candidate in &candidates {
        if candidate.exists() {
            return validate_helper_binary_candidate(candidate);
        }
    }

    Err(format!(
        "未找到独立写盘底座可执行文件 {DISKOPS_HELPER_BIN_NAME}（已检查同目录、sidecar 目录及开发构建目录）"
    ))
}

fn validate_helper_binary_candidate(path: &Path) -> Result<PathBuf, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("无法访问写盘助手路径（{}）：{e}", path.display()))?;
    if is_symlink_or_reparse(&meta) {
        return Err(format!(
            "拒绝加载符号链接或重解析点伪装的写盘助手：{}",
            path.display()
        ));
    }
    if !meta.is_file() {
        return Err(format!("写盘助手路径不是常规可执行文件：{}", path.display()));
    }
    Ok(path.to_path_buf())
}

/// Executes an already-sealed [`DiskOpPlan`] while transferring ownership of an active
/// `DiskTaskGuard` so that if the IPC pipe drops before the helper exits, the guard can stay
/// held by a reaper thread until the helper process actually terminates.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn execute_sealed_plan_streaming_with_lease<F>(
    lease: DiskTaskGuard,
    plan: &DiskOpPlan,
    helper_override: Option<&Path>,
    cancel_registry: Option<&ActiveDiskOpCancelRegistry>,
    on_progress: F,
) -> Result<DiskOpReceipt, String>
where
    F: FnMut(DiskOpProgress),
{
    plan.verify_integrity().map_err(|e| e.to_string())?;

    #[cfg(windows)]
    {
        let helper_path = resolve_diskops_helper_path(helper_override)?;
        win_client::run_oneshot_elevated_helper_streaming(
            &helper_path,
            plan,
            lease,
            cancel_registry,
            on_progress,
        )
    }
    #[cfg(not(windows))]
    {
        let _ = (lease, helper_override, cancel_registry, on_progress);
        Err(format!(
            "{ERR_UNSUPPORTED_PLATFORM}: 当前平台不支持 Windows 独立写盘底座 reposlim-diskops"
        ))
    }
}

/// Builds a sealed [`DiskOpPlan`] and executes it via One-Shot UAC `reposlim-diskops.exe`
/// strictly under `DiskTaskGate` mutual exclusion, forwarding streaming progress/heartbeat
/// frames to `on_progress` until the terminal receipt arrives and the helper exits.
pub fn execute_diskops_plan_streaming<F>(
    gate: &DiskTaskGate,
    draft: DiskOpPlanDraft,
    helper_override: Option<&Path>,
    on_progress: F,
) -> Result<DiskOpReceipt, String>
where
    F: FnMut(DiskOpProgress),
{
    let plan = DiskOpPlan::seal(draft).map_err(|e| e.to_string())?;
    let detail = format!(
        "PhysicalDrive{} ({:?})",
        plan.target_disk_number, plan.operation
    );
    let lease = gate
        .try_acquire(
            diskops_lock_keys(plan.target_disk_number),
            DiskTaskKind::DiskOpsHelper,
            detail,
        )
        .map_err(|conflict| format!("{ERR_DISK_TASK_GATE_BUSY}: {conflict}"))?;

    let helper_path = resolve_diskops_helper_path(helper_override)?;

    #[cfg(windows)]
    {
        win_client::run_oneshot_elevated_helper_streaming(
            &helper_path,
            &plan,
            lease,
            None,
            on_progress,
        )
    }
    #[cfg(not(windows))]
    {
        let _ = (lease, helper_path, on_progress);
        Err(format!(
            "{ERR_UNSUPPORTED_PLATFORM}: 当前平台不支持 Windows 独立写盘底座 reposlim-diskops"
        ))
    }
}

/// Builds a sealed [`DiskOpPlan`] and executes it via One-Shot UAC `reposlim-diskops.exe`
/// strictly under `DiskTaskGate` mutual exclusion, discarding intermediate progress frames.
pub fn execute_diskops_plan_guarded(
    gate: &DiskTaskGate,
    draft: DiskOpPlanDraft,
    helper_override: Option<&Path>,
) -> Result<DiskOpReceipt, String> {
    execute_diskops_plan_streaming(gate, draft, helper_override, |_| {})
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disk_gate::{DiskLockKey, DiskTaskKind};
    use tempfile::TempDir;

    fn sample_draft(disk: u32) -> DiskOpPlanDraft {
        DiskOpPlanDraft {
            op_id: "stage2-dryrun-001".to_string(),
            target_disk_number: disk,
            expected_fingerprint: DiskFingerprint {
                serial_number: Some("TEST-SN-01".to_string()),
                disk_length_bytes: 1024 * 1024 * 64,
                partition_style: PartitionStyle::Gpt,
                disk_id: Some("11111111-2222-3333-4444-555555555555".to_string()),
                raw_layout_sha256: "a".repeat(64),
            },
            operation: DiskOpKind::VerifyPlanDryRun,
            backup_path: None,
            expected_snapshot_sha256: None,
            rollback_scope: RollbackScope::WholeDiskTableChange,
            require_virtual_disk_only: true,
        }
    }

    #[test]
    fn disk_task_gate_blocks_concurrent_diskops_and_releases_on_missing_helper() {
        let gate = DiskTaskGate::new();
        let active = gate
            .try_acquire(
                [DiskLockKey::PhysicalDisk(5)],
                DiskTaskKind::SurfaceScan,
                "PhysicalDrive5",
            )
            .expect("initial lock");

        let err = execute_diskops_plan_guarded(&gate, sample_draft(5), None)
            .expect_err("must reject when target disk is busy");
        assert!(err.contains("物理磁盘 5"));

        drop(active);

        // With non-existent override path, call fails before UAC and MUST release DiskTaskGate.
        let tmp = TempDir::new().expect("tempdir");
        let missing = tmp.path().join("does-not-exist.exe");
        let err = execute_diskops_plan_guarded(&gate, sample_draft(5), Some(&missing))
            .expect_err("missing helper must fail cleanly");
        assert!(err.contains("无法访问写盘助手路径"));
        assert!(
            gate.active_locks().is_empty(),
            "DiskTaskGate must be released immediately on failure"
        );

        let mut progress_count = 0usize;
        let err_stream =
            execute_diskops_plan_streaming(&gate, sample_draft(5), Some(&missing), |_| {
                progress_count += 1;
            })
            .expect_err("streaming call with missing helper must fail cleanly");
        assert!(err_stream.contains("无法访问写盘助手路径"));
        assert_eq!(progress_count, 0);
        assert!(
            gate.active_locks().is_empty(),
            "DiskTaskGate must be released after streaming failure"
        );
    }

    #[test]
    fn resolve_helper_accepts_regular_file_and_converts_stage1_fingerprint() {
        let tmp = TempDir::new().expect("tempdir");
        let fake_bin = tmp.path().join(DISKOPS_HELPER_BIN_NAME);
        fs::write(&fake_bin, b"stub").expect("write stub");
        let resolved =
            resolve_diskops_helper_path(Some(&fake_bin)).expect("regular file must resolve");
        assert_eq!(resolved, fake_bin);

        let stage1 = DiskHardwareFingerprint {
            serial_number: Some("SN-99".to_string()),
            disk_length_bytes: 512 * 1024,
            partition_style: PartitionTableStyle::Mbr,
            disk_id: Some("0xCAFEBABE".to_string()),
            raw_layout_sha256: "b".repeat(64),
        };
        let converted = fingerprint_from_stage1(&stage1);
        assert_eq!(converted.serial_number, stage1.serial_number);
        assert_eq!(converted.disk_length_bytes, stage1.disk_length_bytes);
        assert_eq!(converted.partition_style, PartitionStyle::Mbr);
        assert_eq!(converted.disk_id, stage1.disk_id);
        assert_eq!(converted.raw_layout_sha256, stage1.raw_layout_sha256);
    }

    #[test]
    fn diskops_global_key_blocks_concurrent_tasks_even_on_different_disks() {
        let gate = DiskTaskGate::new();
        let active = gate
            .try_acquire(
                diskops_lock_keys(1),
                DiskTaskKind::DiskOpsHelper,
                "PhysicalDrive1",
            )
            .expect("first diskops lease");

        let conflict = gate
            .try_acquire(
                diskops_lock_keys(2),
                DiskTaskKind::DiskOpsHelper,
                "PhysicalDrive2",
            )
            .err()
            .expect("second diskops lease on different disk must conflict via global key");
        assert_eq!(conflict.key, key_for_diskops_global());

        // Non-diskops read-only scan on unrelated disk 2 must still work.
        let unrelated = gate
            .try_acquire(
                [DiskLockKey::PhysicalDisk(2)],
                DiskTaskKind::SurfaceScan,
                "PhysicalDrive2",
            )
            .expect("unrelated disk surface scan must remain independent");

        drop(unrelated);
        drop(active);
        assert!(gate.active_locks().is_empty());
    }

    #[test]
    fn stage1_verified_fingerprint_matches_diskops_proto_1_to_1() {
        use crate::disk_smart::partition::{
            parse_raw_drive_layout_ex_bytes, try_build_verified_hardware_fingerprint,
        };
        const DISK_LEN: u64 = 4_294_967_296;
        let mut raw = vec![0u8; 48 + 144];
        raw[0..4].copy_from_slice(&1u32.to_le_bytes()); // GPT
        raw[4..8].copy_from_slice(&1u32.to_le_bytes());
        raw[8..12].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        raw[12..14].copy_from_slice(&0x9ABCu16.to_le_bytes());
        raw[14..16].copy_from_slice(&0xDEF0u16.to_le_bytes());
        raw[16..24].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        let e = &mut raw[48..48 + 144];
        e[0..4].copy_from_slice(&1u32.to_le_bytes());
        e[8..16].copy_from_slice(&(16_777_216i64).to_le_bytes());
        e[16..24].copy_from_slice(&(4_278_173_184i64).to_le_bytes());
        e[24..28].copy_from_slice(&1u32.to_le_bytes());

        let parsed = parse_raw_drive_layout_ex_bytes(&raw).expect("parse raw layout");
        let stage1 = try_build_verified_hardware_fingerprint(
            Some("  VHD-SN-4G  ".to_string()),
            Some(DISK_LEN),
            &parsed,
        )
        .expect("verified fingerprint");
        let converted = fingerprint_from_stage1(&stage1);
        let helper_fp = DiskFingerprint {
            serial_number: Some("VHD-SN-4G".to_string()),
            disk_length_bytes: DISK_LEN,
            partition_style: PartitionStyle::Gpt,
            disk_id: Some("12345678-9abc-def0-0102-030405060708".to_string()),
            raw_layout_sha256: diskops_proto::sha256_hex(&raw),
        };
        converted
            .verify_against(&helper_fp)
            .expect("stage1 fingerprint must match diskops-helper 1:1");
    }

    #[test]
    fn migrator_audit_blocks_incomplete_or_corrupt_journal_and_reports_affected_records() {
        use crate::disk_ops::commands::apply_migrator_audit_to_preflight_issues;
        use crate::migrator::journal::{
            journal_file_path, ledger_file_path, write_journal_atomic, JournalStage,
            MigrationJournal,
        };
        use crate::migrator::MigrationRecord;

        let tmp = TempDir::new().expect("tempdir");
        let empty = audit_migrator_state_for_drives(tmp.path(), &["D:".to_string()], Some(1));
        assert!(!empty.has_incomplete_journal);
        assert!(empty.affected_migrations.is_empty());
        assert!(empty.ledger_read_warning.is_none());

        // Write two ledger records: one touching D:, one only touching E:/F:.
        let records = vec![
            MigrationRecord {
                id: "rec-d".to_string(),
                app_name: "DemoToolD".to_string(),
                source_path: r"C:\Users\Demo\AppData\Local\DemoToolD".to_string(),
                target_path: r"D:\Migrated\DemoToolD".to_string(),
                total_bytes: 4096,
                total_files: 3,
                migrated_at: 100,
                requires_admin: false,
            },
            MigrationRecord {
                id: "rec-ef".to_string(),
                app_name: "OtherTool".to_string(),
                source_path: r"E:\Apps\OtherTool".to_string(),
                target_path: r"F:\Moved\OtherTool".to_string(),
                total_bytes: 2048,
                total_files: 2,
                migrated_at: 200,
                requires_admin: false,
            },
        ];
        fs::write(
            ledger_file_path(tmp.path()),
            serde_json::to_vec(&records).expect("serialize ledger"),
        )
        .expect("write ledger");

        let ledger_only =
            audit_migrator_state_for_drives(tmp.path(), &["d:".to_string()], Some(1));
        assert!(!ledger_only.has_incomplete_journal);
        assert_eq!(ledger_only.affected_migrations.len(), 1);
        assert_eq!(ledger_only.affected_migrations[0].record.id, "rec-d");

        let mut blockers = Vec::new();
        let mut warnings = Vec::new();
        apply_migrator_audit_to_preflight_issues(&ledger_only, &mut blockers, &mut warnings);
        assert!(blockers.is_empty());
        assert!(warnings
            .iter()
            .any(|w| w.code == "MIGRATION_JUNCTION_DEPENDENCIES" && !w.blocking));

        // Active WAL journal must hard-block.
        let journal = MigrationJournal {
            tx_id: "tx-active-01".to_string(),
            app_name: "DemoToolD".to_string(),
            source_path: r"C:\Users\Demo\AppData\Local\DemoToolD".to_string(),
            target_path: r"D:\Migrated\DemoToolD".to_string(),
            staging_path: r"D:\Migrated\DemoToolD.__staging".to_string(),
            backup_path: r"C:\Users\Demo\AppData\Local\DemoToolD.__bak".to_string(),
            restore_path: None,
            stage: JournalStage::Copying,
            started_at: 300,
            total_files: 3,
            total_bytes: 4096,
            requires_admin: false,
        };
        write_journal_atomic(tmp.path(), &journal).expect("write journal");

        let blocked = audit_migrator_state_for_drives(tmp.path(), &["D:".to_string()], Some(1));
        assert!(blocked.has_incomplete_journal);
        assert_eq!(
            blocked.incomplete_journal_tx_id.as_deref(),
            Some("tx-active-01")
        );
        assert_eq!(blocked.affected_migrations.len(), 1);

        blockers.clear();
        warnings.clear();
        apply_migrator_audit_to_preflight_issues(&blocked, &mut blockers, &mut warnings);
        assert!(blockers
            .iter()
            .any(|b| b.code == "MIGRATION_JOURNAL_INCOMPLETE" && b.blocking));
        assert!(warnings
            .iter()
            .any(|w| w.code == "MIGRATION_JUNCTION_DEPENDENCIES"));

        // Corrupted WAL journal must fail-closed as incomplete.
        fs::write(journal_file_path(tmp.path()), b"{not valid json").expect("corrupt journal");
        let corrupt = audit_migrator_state_for_drives(tmp.path(), &["D:".to_string()], Some(1));
        assert!(corrupt.has_incomplete_journal);
        assert!(corrupt.incomplete_journal_tx_id.is_none());
    }

    #[test]
    fn c0_dual_disk_lock_keys_sorted_deduplicated_and_gate_compatible() {
        assert_eq!(
            diskops_dual_disk_lock_keys(3, 1),
            vec![
                DiskLockKey::PhysicalDisk(1),
                DiskLockKey::PhysicalDisk(3),
                key_for_diskops_global(),
            ]
        );
        assert_eq!(
            diskops_dual_disk_lock_keys(1, 3),
            vec![
                DiskLockKey::PhysicalDisk(1),
                DiskLockKey::PhysicalDisk(3),
                key_for_diskops_global(),
            ]
        );
        assert_eq!(
            diskops_dual_disk_lock_keys(2, 2),
            vec![DiskLockKey::PhysicalDisk(2), key_for_diskops_global()]
        );

        let gate = DiskTaskGate::new();
        let dual_guard = gate
            .try_acquire(
                diskops_dual_disk_lock_keys(3, 1),
                DiskTaskKind::DiskOpsHelper,
                "dual 3->1",
            )
            .expect("dual-disk acquire succeeds");
        assert_eq!(
            dual_guard.keys(),
            &[
                DiskLockKey::PhysicalDisk(1),
                DiskLockKey::PhysicalDisk(3),
                key_for_diskops_global(),
            ]
        );
        let conflict = gate
            .try_acquire(
                diskops_lock_keys(5),
                DiskTaskKind::DiskOpsHelper,
                "single 5",
            )
            .err()
            .expect("global key must serialize single-disk ops against dual-disk ops");
        assert_eq!(conflict.key, key_for_diskops_global());
        drop(dual_guard);
        assert!(gate.active_locks().is_empty());
    }

    #[test]
    fn c0_cancel_registry_register_trigger_and_raii_auto_unregister() {
        use std::panic::{catch_unwind, AssertUnwindSafe};
        use std::sync::atomic::AtomicUsize;

        let registry = ActiveDiskOpCancelRegistry::new();
        assert_eq!(registry.active_count(), 0);
        assert_eq!(registry.cancel("missing-op"), Ok(false));

        let fired = Arc::new(AtomicUsize::new(0));
        let fired_cb = Arc::clone(&fired);
        let reg = registry.register("op-c0-active", move || {
            fired_cb.fetch_add(1, Ordering::SeqCst);
            Ok(())
        });
        assert_eq!(registry.active_count(), 1);
        assert_eq!(registry.cancel("other-op"), Ok(false));
        assert_eq!(registry.cancel("op-c0-active"), Ok(true));
        assert_eq!(fired.load(Ordering::SeqCst), 1);

        drop(reg);
        assert_eq!(registry.active_count(), 0);
        assert_eq!(registry.cancel("op-c0-active"), Ok(false));

        // Verify RAII guard also unregisters cleanly on unwind/panic.
        let reg_clone = registry.clone();
        let panic_res = catch_unwind(AssertUnwindSafe(move || {
            let _guard = reg_clone.register("op-c0-panic", || Ok(()));
            assert_eq!(reg_clone.active_count(), 1);
            panic!("simulated panic during streaming execution");
        }));
        assert!(panic_res.is_err());
        assert_eq!(registry.active_count(), 0);
        assert_eq!(registry.cancel("op-c0-panic"), Ok(false));
    }
}
