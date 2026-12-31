//! Read-only Tauri IPC commands for lost-partition search, single-level directory preview,
//! cooperative cancellation, and emergency read-only file export.
//!
//! Security & isolation invariants:
//! - Strictly read-only physical disk access via short-lease `with_remote_physical_disk`.
//! - Zero `unsafe`, zero write-to-disk primitives, zero partition-table modification.
//! - Emergency export enforces disjoint destination physical disk check, blacklist / device
//!   namespace checks, reparse/symlink traversal rejection, path traversal sanitization, and
//!   `create_new(true)` non-overwriting streaming writes.
//! - Non-Windows builds compile cleanly and return `ERR_UNSUPPORTED_PLATFORM`.

#[cfg(any(windows, test))]
use std::path::Path;
#[cfg(windows)]
use std::collections::BTreeSet;
#[cfg(windows)]
use std::fs;
#[cfg(windows)]
use std::io::BufWriter;
#[cfg(windows)]
use std::sync::atomic::Ordering;
#[cfg(windows)]
use std::sync::Arc;
#[cfg(windows)]
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use diskops_proto::DiskFingerprint;
use serde::{Deserialize, Serialize};
#[cfg(windows)]
use tauri::{Emitter, Manager};

#[cfg(windows)]
use super::live_browser::{browse_candidate_directory, stream_candidate_file_to_writer, LiveFileReadTarget};
#[cfg(windows)]
use super::scanner::search_lost_partitions;
use super::session::PartSearchSessionManager;
#[cfg(any(windows, test))]
use super::types::PartSearchResult;
use super::types::{
    ByteRange, CandidateFsKind, LiveDirListing, PartitionCandidate, SearchMode,
    WritebackEligibility,
};
use crate::disk_gate::DiskTaskGate;
#[cfg(windows)]
use crate::disk_gate::{key_for_physical_disk, DiskLockKey, DiskTaskKind};
pub use crate::disk_ops::ERR_UNSUPPORTED_PLATFORM;
#[cfg(windows)]
use crate::recovery::export::{
    create_unique_export_file_from_segments, flush_export_writer, validate_export_target_dir,
};
use crate::recovery::export::RecoveryOpPhase;
use crate::recovery::export_policy::sanitize_filename_segment;
#[cfg(windows)]
use crate::recovery::ntfs::scanner::ExtractError;
#[cfg(any(windows, test))]
use crate::recovery::worker_protocol::PhysicalDiskOpenMeta;
use crate::recovery::worker_protocol::{
    ERR_DISK_FINGERPRINT_CHANGED, ERR_WORKER_IDLE_DISCONNECTED,
};
use crate::rules::strip_verbatim_prefix_str;

/// Tauri event emitted for throttled lost-partition scan progress updates.
pub const PART_SEARCH_PROGRESS_EVENT: &str = "part-search-progress";
/// Tauri event emitted for throttled emergency file export progress updates.
pub const PART_SEARCH_EXPORT_PROGRESS_EVENT: &str = "part-search-export-progress";
/// Minimum spacing between consecutive non-critical same-stage IPC progress events.
pub const PART_SEARCH_PROGRESS_THROTTLE_MS: u64 = 120;
/// Upper bound on items accepted in a single emergency export request.
pub const MAX_LIVE_EXPORT_FILES: usize = 10_000;

/// Throttled scan progress event pushed via [`PART_SEARCH_PROGRESS_EVENT`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PartSearchProgressEvent {
    pub op_id: u64,
    pub disk_number: u32,
    pub stage: String,
    pub bytes_scanned: u64,
    pub total_bytes: u64,
    pub candidates_found: usize,
}

/// Consolidated lost-partition scan response returned to the frontend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PartSearchScanResponse {
    pub disk_number: u32,
    pub mode: SearchMode,
    pub fingerprint: DiskFingerprint,
    pub disk_size_bytes: u64,
    pub logical_sector_size: u32,
    pub physical_sector_size: u32,
    pub is_system_disk: bool,
    pub is_read_only: bool,
    pub is_offline: bool,
    pub is_virtual_disk: bool,
    pub is_ldm_dynamic: bool,
    pub is_storage_spaces: bool,
    pub tier0_backup_gpt_hit: bool,
    pub ldm_detected: bool,
    pub storage_spaces_detected: bool,
    pub skipped_hit_ranges: bool,
    pub cancelled: bool,
    pub scanned_gaps: Vec<ByteRange>,
    pub candidates: Vec<PartitionCandidate>,
    pub conflict_group_ids: Vec<u32>,
    pub warnings: Vec<String>,
    pub scanned_at_unix_ms: u64,
}

/// Single active file requested for read-only emergency export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveExportRequest {
    /// NTFS FRN, or exFAT / FAT32 starting cluster number.
    pub node_id: u64,
    /// Untrusted relative path or file name from directory preview (strictly sanitized).
    #[serde(alias = "name")]
    pub relative_path: String,
    /// Expected logical file length in bytes (used for exFAT / FAT32 cluster chains).
    pub size: u64,
    /// exFAT stream flag indicating contiguous clusters without consulting the FAT table.
    #[serde(default)]
    pub no_fat_chain: bool,
}

/// Throttled export progress event pushed via [`PART_SEARCH_EXPORT_PROGRESS_EVENT`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PartSearchExportProgressEvent {
    pub op_id: u64,
    pub disk_number: u32,
    pub candidate_id: String,
    pub phase: RecoveryOpPhase,
    pub current_index: usize,
    pub total_files: usize,
    pub current_file_name: String,
    pub bytes_written: u64,
    pub total_bytes: u64,
    pub succeeded_count: usize,
    pub failed_count: usize,
    pub message: Option<String>,
}

/// Per-file outcome receipt returned by [`recovery_part_search_export_files`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveExportItemReceipt {
    pub node_id: u64,
    pub requested_path: String,
    pub succeeded: bool,
    pub saved_path: Option<String>,
    pub bytes_written: u64,
    pub partial_bad_bytes: u64,
    pub fixup_degraded: bool,
    pub error: Option<String>,
}

/// Batch summary returned by [`recovery_part_search_export_files`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PartSearchExportResult {
    pub op_id: u64,
    pub disk_number: u32,
    pub candidate_id: String,
    pub dest_dir: String,
    pub phase: RecoveryOpPhase,
    pub total_requested: usize,
    pub succeeded_count: usize,
    pub partial_count: usize,
    pub failed_count: usize,
    pub cancelled: bool,
    pub total_bytes_written: u64,
    pub total_bad_bytes: u64,
    pub items: Vec<LiveExportItemReceipt>,
    pub stop_reason: Option<String>,
}

/// Lightweight time throttler ensuring progress IPC emits on first event, stage switch,
/// completion, or when `min_interval_ms` has elapsed.
#[derive(Debug, Clone)]
pub struct PartSearchProgressThrottler {
    min_interval_ms: u64,
    last_emit_ms: Option<u64>,
    last_stage: Option<String>,
}

impl PartSearchProgressThrottler {
    pub fn new(min_interval_ms: u64) -> Self {
        Self {
            min_interval_ms,
            last_emit_ms: None,
            last_stage: None,
        }
    }

    pub fn should_emit(&mut self, stage: &str, done: bool, now_ms: u64) -> bool {
        let stage_changed = self.last_stage.as_deref() != Some(stage);
        let elapsed_ok = self
            .last_emit_ms
            .is_none_or(|prev| now_ms.saturating_sub(prev) >= self.min_interval_ms);
        if stage_changed || done || elapsed_ok {
            self.last_emit_ms = Some(now_ms);
            self.last_stage = Some(stage.to_string());
            true
        } else {
            false
        }
    }
}

/// Validates emergency export batch cardinality.
pub fn validate_live_export_requests(file_refs: &[LiveExportRequest]) -> Result<(), String> {
    if file_refs.is_empty() {
        return Err("请至少选择一个待导出的文件".to_string());
    }
    if file_refs.len() > MAX_LIVE_EXPORT_FILES {
        return Err(format!(
            "单次应急导出文件数超过上限（{} > {MAX_LIVE_EXPORT_FILES}）",
            file_refs.len()
        ));
    }
    Ok(())
}

fn strip_leading_export_prefixes(raw: &str) -> &str {
    let mut s = raw.trim();
    loop {
        if let Some(rest) = s.strip_prefix(r"\\.\").or_else(|| s.strip_prefix("//./")) {
            s = rest;
            continue;
        }
        if let Some(rest) = s.strip_prefix(r"\??\").or_else(|| s.strip_prefix("/??/")) {
            s = rest;
            continue;
        }
        if let Some(rest) = s.strip_prefix(r"\\?\").or_else(|| s.strip_prefix("//?/")) {
            s = rest;
            continue;
        }
        let b = s.as_bytes();
        if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
            s = &s[2..];
            continue;
        }
        if b.len() >= 4 && b[..3].eq_ignore_ascii_case(b"UNC") && matches!(b[3], b'\\' | b'/') {
            s = &s[4..];
            continue;
        }
        break;
    }
    s
}

/// Sanitizes an untrusted relative export path into safe path segments, rejecting empty or
/// traversal-only inputs instead of inventing placeholder names.
pub fn sanitize_live_export_segments(raw_path: &str) -> Result<Vec<String>, String> {
    let unprefixed = strip_verbatim_prefix_str(raw_path);
    let body = strip_leading_export_prefixes(&unprefixed);
    let mut segments = Vec::new();
    for part in body.split(['\\', '/']) {
        let trimmed = part.trim();
        if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
            continue;
        }
        if trimmed.chars().all(|c| c == '.' || c == ' ') {
            continue;
        }
        segments.push(sanitize_filename_segment(trimmed));
    }
    if segments.is_empty() {
        return Err(format!("非法导出文件路径（不能为空或仅包含路径穿越片段）：{raw_path}"));
    }
    Ok(segments)
}

/// Enforces fail-closed physical disk separation between source recovery disk and export target.
pub fn ensure_dest_disks_disjoint(
    source_disk_number: u32,
    dest_physical_disks: &[u32],
) -> Result<(), String> {
    if dest_physical_disks.is_empty() {
        return Err(
            "无法确认导出目标目录所在的物理磁盘，出于防同盘覆写安全策略已拒绝导出".to_string(),
        );
    }
    if dest_physical_disks.contains(&source_disk_number) {
        return Err(format!(
            "禁止导出到源物理磁盘 {source_disk_number} 上，请改选其他物理磁盘上的目录以防覆写待恢复数据"
        ));
    }
    Ok(())
}

/// Ensures a candidate permits live read-only browsing or emergency file export.
/// Explicitly blocks `ProtectedBoundaryOnly` (e.g. BitLocker boundaries) while permitting both
/// `Eligible` and `ReadOnlyExportOnly` candidates.
pub fn ensure_candidate_accessible_for_live_ops(
    candidate: &PartitionCandidate,
) -> Result<(), String> {
    if let WritebackEligibility::ProtectedBoundaryOnly(ref reason) =
        candidate.writeback_eligibility
    {
        return Err(format!(
            "该候选属于受保护边界（禁止目录预览或导出）：{reason}"
        ));
    }
    if !matches!(
        candidate.fs_kind,
        CandidateFsKind::Ntfs | CandidateFsKind::Exfat | CandidateFsKind::Fat32
    ) {
        return Err(format!(
            "该候选类型不支持目录预览或只读导出：{:?}",
            candidate.fs_kind
        ));
    }
    Ok(())
}

/// Rejects any existing intermediate directory under `target_root` that is a symlink, junction,
/// or reparse point.
#[cfg(any(windows, test))]
pub fn ensure_no_reparse_in_relative_dirs(
    target_root: &Path,
    dir_segments: &[String],
) -> Result<(), String> {
    let mut current = target_root.to_path_buf();
    for seg in dir_segments {
        current.push(seg);
        match std::fs::symlink_metadata(&current) {
            Ok(meta) => {
                if crate::rules::is_symlink_or_reparse(&meta) {
                    return Err("导出子路径包含符号链接或目录联接，已拒绝写入".to_string());
                }
                if !meta.is_dir() {
                    return Err("导出子路径已存在同名非目录项，已拒绝写入".to_string());
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
            Err(err) => {
                return Err(format!("无法校验导出子目录安全性：{err}"));
            }
        }
    }
    Ok(())
}

/// Normalizes physical-disk IPC errors, invalidating stale session cache on fingerprint drift
/// and preserving canonical error prefixes for frontend handling.
pub fn normalize_physical_disk_error(
    session_mgr: &PartSearchSessionManager,
    disk_number: u32,
    err: String,
) -> String {
    if PartSearchSessionManager::is_fingerprint_changed_error(&err) {
        session_mgr.invalidate_disk_session(disk_number);
        if err.starts_with(ERR_DISK_FINGERPRINT_CHANGED) {
            err
        } else {
            format!("{ERR_DISK_FINGERPRINT_CHANGED}: {err}")
        }
    } else if PartSearchSessionManager::is_worker_idle_disconnected_error(&err) {
        if err.starts_with(ERR_WORKER_IDLE_DISCONNECTED) {
            err
        } else {
            format!("{ERR_WORKER_IDLE_DISCONNECTED}: {err}")
        }
    } else {
        err
    }
}

/// Converts raw worker metadata + engine scan result into the frontend response DTO.
#[cfg(any(windows, test))]
pub fn build_scan_response(
    disk_number: u32,
    open_meta: &PhysicalDiskOpenMeta,
    result: PartSearchResult,
    scanned_at_unix_ms: u64,
) -> PartSearchScanResponse {
    let mut conflict_group_ids: Vec<u32> = result
        .candidates
        .iter()
        .filter_map(|c| c.conflict_group_id)
        .collect();
    conflict_group_ids.sort_unstable();
    conflict_group_ids.dedup();

    PartSearchScanResponse {
        disk_number,
        mode: result.mode,
        fingerprint: open_meta.fingerprint.clone(),
        disk_size_bytes: open_meta.disk_size_bytes,
        logical_sector_size: open_meta.logical_sector_size,
        physical_sector_size: open_meta.physical_sector_size,
        is_system_disk: open_meta.is_system_disk,
        is_read_only: open_meta.is_read_only,
        is_offline: open_meta.is_offline,
        is_virtual_disk: open_meta.is_virtual_disk,
        is_ldm_dynamic: open_meta.is_ldm_dynamic,
        is_storage_spaces: open_meta.is_storage_spaces,
        tier0_backup_gpt_hit: result.tier0_backup_gpt_hit,
        ldm_detected: open_meta.is_ldm_dynamic || result.ldm_detected,
        storage_spaces_detected: open_meta.is_storage_spaces || result.storage_spaces_detected,
        skipped_hit_ranges: result.skipped_hit_ranges,
        cancelled: result.cancelled,
        scanned_gaps: result.scanned_gaps,
        candidates: result.candidates,
        conflict_group_ids,
        warnings: result.warnings,
        scanned_at_unix_ms,
    }
}

#[cfg(windows)]
fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[cfg(windows)]
fn resolve_app_dirs(app: &tauri::AppHandle) -> (Option<std::path::PathBuf>, Option<std::path::PathBuf>) {
    let app_data = app.path().app_data_dir().ok();
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    (app_data, exe_dir)
}

/// Scans a physical disk read-only for lost partitions (`Quick` or `Deep`), caches the
/// verified 5-tuple fingerprint session snapshot, and emits throttled `part-search-progress`.
#[tauri::command]
pub async fn recovery_part_search_scan(
    app: tauri::AppHandle,
    state: tauri::State<'_, PartSearchSessionManager>,
    gate: tauri::State<'_, DiskTaskGate>,
    disk_number: u32,
    mode: SearchMode,
) -> Result<PartSearchScanResponse, String> {
    #[cfg(not(windows))]
    {
        let _ = (app, state, gate, disk_number, mode);
        Err(format!(
            "{ERR_UNSUPPORTED_PLATFORM}: 当前平台不支持物理磁盘丢失分区搜索"
        ))
    }

    #[cfg(windows)]
    {
        let gate_guard = gate
            .inner()
            .try_acquire(
                [key_for_physical_disk(disk_number)],
                DiskTaskKind::RecoveryScan,
                format!("PhysicalDrive{disk_number} 丢失分区搜索"),
            )
            .map_err(|conflict| conflict.to_string())?;

        let session_mgr = state.inner().clone();
        let worker = Arc::clone(session_mgr.worker());
        let task_guard = session_mgr.begin_task(disk_number);
        let op_id = task_guard.op_id();
        let cancel_flag = task_guard.cancel_flag();
        let emitter = app.clone();

        let join_res = tauri::async_runtime::spawn_blocking(move || {
            let _gate_guard = gate_guard;
            let _task_guard = task_guard;
            let started = Instant::now();
            let mut throttler = PartSearchProgressThrottler::new(PART_SEARCH_PROGRESS_THROTTLE_MS);
            let search_cancel = Arc::clone(&cancel_flag);

            let (open_meta, scan_result) = worker
                .with_remote_physical_disk(disk_number, None, cancel_flag, |reader, meta| {
                    let geometry = meta.to_search_geometry();
                    let result = search_lost_partitions(
                        reader,
                        &geometry,
                        mode,
                        &search_cancel,
                        |progress| {
                            let now_ms =
                                u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                            let done = progress.total_bytes > 0
                                && progress.bytes_scanned >= progress.total_bytes;
                            if throttler.should_emit(&progress.stage, done, now_ms) {
                                let _ = emitter.emit(
                                    PART_SEARCH_PROGRESS_EVENT,
                                    PartSearchProgressEvent {
                                        op_id,
                                        disk_number,
                                        stage: progress.stage,
                                        bytes_scanned: progress.bytes_scanned,
                                        total_bytes: progress.total_bytes,
                                        candidates_found: progress.candidates_found,
                                    },
                                );
                            }
                        },
                    )
                    .map_err(|e| e.to_string())?;
                    Ok((meta.clone(), result))
                })
                .map_err(|err| normalize_physical_disk_error(&session_mgr, disk_number, err))?;

            let scanned_at_unix_ms = current_unix_ms();
            let response =
                build_scan_response(disk_number, &open_meta, scan_result.clone(), scanned_at_unix_ms);
            session_mgr.store_session(disk_number, open_meta, scan_result, scanned_at_unix_ms);
            Ok(response)
        })
        .await;

        match join_res {
            Ok(res) => res,
            Err(join_err) => Err(format!("丢失分区搜索任务异常终止：{join_err}")),
        }
    }
}

/// Requests cooperative cancellation of any active lost-partition scan or emergency export.
/// Returns `true` if at least one in-flight task was signalled.
#[tauri::command]
pub fn recovery_part_search_cancel(
    state: tauri::State<'_, PartSearchSessionManager>,
) -> Result<bool, String> {
    #[cfg(not(windows))]
    {
        let _ = state;
        Err(format!(
            "{ERR_UNSUPPORTED_PLATFORM}: 当前平台不支持取消物理磁盘丢失分区搜索"
        ))
    }

    #[cfg(windows)]
    {
        Ok(state.cancel_active())
    }
}

/// Opens a short-lease read-only handle to browse one level of active entries inside a
/// cached lost-partition candidate. Auto-invalidates stale sessions on fingerprint drift.
#[tauri::command]
pub async fn recovery_part_search_browse_dir(
    state: tauri::State<'_, PartSearchSessionManager>,
    disk_number: u32,
    candidate_id: String,
    dir_id: Option<u64>,
    dir_no_fat_chain: Option<bool>,
) -> Result<LiveDirListing, String> {
    #[cfg(not(windows))]
    {
        let _ = (state, disk_number, candidate_id, dir_id, dir_no_fat_chain);
        Err(format!(
            "{ERR_UNSUPPORTED_PLATFORM}: 当前平台不支持丢失分区目录树预览"
        ))
    }

    #[cfg(windows)]
    {
        let session_mgr = state.inner().clone();
        let (expected_fp, candidate) =
            session_mgr.get_candidate_for_session(disk_number, &candidate_id)?;
        ensure_candidate_accessible_for_live_ops(&candidate)?;
        let worker = Arc::clone(session_mgr.worker());
        let no_fat_chain = dir_no_fat_chain.unwrap_or(false);

        let join_res = tauri::async_runtime::spawn_blocking(move || {
            let browse_cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
            worker
                .with_remote_physical_disk(
                    disk_number,
                    Some(&expected_fp),
                    browse_cancel,
                    |reader, meta| {
                        browse_candidate_directory(
                            reader,
                            candidate.starting_offset,
                            candidate.partition_length,
                            meta.logical_sector_size,
                            candidate.fs_kind,
                            dir_id,
                            no_fat_chain,
                        )
                        .map_err(|e| e.to_string())
                    },
                )
                .map_err(|err| normalize_physical_disk_error(&session_mgr, disk_number, err))
        })
        .await;

        match join_res {
            Ok(res) => res,
            Err(join_err) => Err(format!("目录树预览任务异常终止：{join_err}")),
        }
    }
}

/// Streams selected active files from a lost-partition candidate to a disjoint destination
/// physical disk using strict path sanitization, reparse guards, and non-overwriting writes.
#[tauri::command]
pub async fn recovery_part_search_export_files(
    app: tauri::AppHandle,
    state: tauri::State<'_, PartSearchSessionManager>,
    gate: tauri::State<'_, DiskTaskGate>,
    disk_number: u32,
    candidate_id: String,
    file_refs: Vec<LiveExportRequest>,
    dest_dir: String,
) -> Result<PartSearchExportResult, String> {
    #[cfg(not(windows))]
    {
        let _ = (app, state, gate, disk_number, candidate_id, file_refs, dest_dir);
        Err(format!(
            "{ERR_UNSUPPORTED_PLATFORM}: 当前平台不支持丢失分区只读应急导出"
        ))
    }

    #[cfg(windows)]
    {
        validate_live_export_requests(&file_refs)?;
        let session_mgr = state.inner().clone();
        let (expected_fp, candidate) =
            session_mgr.get_candidate_for_session(disk_number, &candidate_id)?;
        ensure_candidate_accessible_for_live_ops(&candidate)?;

        let (app_data_dir, exe_dir) = resolve_app_dirs(&app);
        let validated_dest =
            validate_export_target_dir(&dest_dir, app_data_dir.as_deref(), exe_dir.as_deref())?;
        let dest_disks =
            crate::disk_smart::win_ioctl::resolve_physical_disks_for_mount_path(&validated_dest);
        ensure_dest_disks_disjoint(disk_number, &dest_disks)?;

        let mut lock_keys: BTreeSet<DiskLockKey> = BTreeSet::new();
        lock_keys.insert(key_for_physical_disk(disk_number));
        for d in &dest_disks {
            lock_keys.insert(key_for_physical_disk(*d));
        }
        let gate_guard = gate
            .inner()
            .try_acquire(
                lock_keys,
                DiskTaskKind::RecoveryExport,
                format!("PhysicalDrive{disk_number} 应急导出 -> {}", dest_dir.trim()),
            )
            .map_err(|conflict| conflict.to_string())?;

        let worker = Arc::clone(session_mgr.worker());
        let task_guard = session_mgr.begin_task(disk_number);
        let op_id = task_guard.op_id();
        let cancel_flag = task_guard.cancel_flag();
        let emitter = app.clone();
        let dest_dir_echo = strip_verbatim_prefix_str(&validated_dest.to_string_lossy());
        let candidate_id_echo = candidate_id.clone();

        let join_res = tauri::async_runtime::spawn_blocking(move || {
            let _gate_guard = gate_guard;
            let _task_guard = task_guard;
            let total_files = file_refs.len();
            let total_bytes: u64 = file_refs
                .iter()
                .fold(0u64, |acc, f| acc.saturating_add(f.size));
            let io_cancel = Arc::clone(&cancel_flag);

            worker
                .with_remote_physical_disk(
                    disk_number,
                    Some(&expected_fp),
                    cancel_flag,
                    |reader, meta| {
                        let started = Instant::now();
                        let mut throttler =
                            PartSearchProgressThrottler::new(PART_SEARCH_PROGRESS_THROTTLE_MS);
                        let mut items = Vec::with_capacity(total_files);
                        let mut succeeded_count = 0usize;
                        let mut partial_count = 0usize;
                        let mut failed_count = 0usize;
                        let mut total_bytes_written = 0u64;
                        let mut total_bad_bytes = 0u64;
                        let mut phase = RecoveryOpPhase::Completed;
                        let mut stop_reason = None;

                        let _ = emitter.emit(
                            PART_SEARCH_EXPORT_PROGRESS_EVENT,
                            PartSearchExportProgressEvent {
                                op_id,
                                disk_number,
                                candidate_id: candidate_id_echo.clone(),
                                phase: RecoveryOpPhase::Running,
                                current_index: 0,
                                total_files,
                                current_file_name: String::new(),
                                bytes_written: 0,
                                total_bytes,
                                succeeded_count: 0,
                                failed_count: 0,
                                message: None,
                            },
                        );

                        for (idx, req_item) in file_refs.iter().enumerate() {
                            if io_cancel.load(Ordering::SeqCst) {
                                phase = RecoveryOpPhase::Cancelled;
                                stop_reason = Some("已按用户请求取消应急导出".to_string());
                                break;
                            }

                            let segments = match sanitize_live_export_segments(
                                &req_item.relative_path,
                            ) {
                                Ok(segs) => segs,
                                Err(err) => {
                                    failed_count = failed_count.saturating_add(1);
                                    items.push(LiveExportItemReceipt {
                                        node_id: req_item.node_id,
                                        requested_path: req_item.relative_path.clone(),
                                        succeeded: false,
                                        saved_path: None,
                                        bytes_written: 0,
                                        partial_bad_bytes: 0,
                                        fixup_degraded: false,
                                        error: Some(err),
                                    });
                                    continue;
                                }
                            };

                            if segments.len() > 1 {
                                if let Err(err) = ensure_no_reparse_in_relative_dirs(
                                    &validated_dest,
                                    &segments[..segments.len() - 1],
                                ) {
                                    failed_count = failed_count.saturating_add(1);
                                    items.push(LiveExportItemReceipt {
                                        node_id: req_item.node_id,
                                        requested_path: req_item.relative_path.clone(),
                                        succeeded: false,
                                        saved_path: None,
                                        bytes_written: 0,
                                        partial_bad_bytes: 0,
                                        fixup_degraded: false,
                                        error: Some(err),
                                    });
                                    continue;
                                }
                            }

                            let (saved_path, file) =
                                match create_unique_export_file_from_segments(
                                    &validated_dest,
                                    &segments,
                                ) {
                                    Ok(pair) => pair,
                                    Err(err) => {
                                        failed_count = failed_count.saturating_add(1);
                                        items.push(LiveExportItemReceipt {
                                            node_id: req_item.node_id,
                                            requested_path: req_item.relative_path.clone(),
                                            succeeded: false,
                                            saved_path: None,
                                            bytes_written: 0,
                                            partial_bad_bytes: 0,
                                            fixup_degraded: false,
                                            error: Some(err),
                                        });
                                        continue;
                                    }
                                };

                            let file_label = segments
                                .last()
                                .cloned()
                                .unwrap_or_else(|| req_item.relative_path.clone());
                            let base_written = total_bytes_written;
                            let target = LiveFileReadTarget {
                                node_id: req_item.node_id,
                                file_size: req_item.size,
                                no_fat_chain: req_item.no_fat_chain,
                            };

                            let mut writer = BufWriter::with_capacity(256 * 1024, file);
                            let stream_res = stream_candidate_file_to_writer(
                                reader,
                                candidate.starting_offset,
                                candidate.partition_length,
                                meta.logical_sector_size,
                                candidate.fs_kind,
                                &target,
                                &mut writer,
                                &io_cancel,
                                |cur_written| {
                                    let now_ms = u64::try_from(started.elapsed().as_millis())
                                        .unwrap_or(u64::MAX);
                                    if throttler.should_emit(&file_label, false, now_ms) {
                                        let _ = emitter.emit(
                                            PART_SEARCH_EXPORT_PROGRESS_EVENT,
                                            PartSearchExportProgressEvent {
                                                op_id,
                                                disk_number,
                                                candidate_id: candidate_id_echo.clone(),
                                                phase: RecoveryOpPhase::Running,
                                                current_index: idx + 1,
                                                total_files,
                                                current_file_name: file_label.clone(),
                                                bytes_written: base_written
                                                    .saturating_add(cur_written),
                                                total_bytes,
                                                succeeded_count,
                                                failed_count,
                                                message: None,
                                            },
                                        );
                                    }
                                },
                            );

                            match stream_res {
                                Ok(report) => {
                                    if let Err(err) = flush_export_writer(writer) {
                                        let _ = fs::remove_file(crate::rules::to_fs_path(&saved_path));
                                        failed_count = failed_count.saturating_add(1);
                                        items.push(LiveExportItemReceipt {
                                            node_id: req_item.node_id,
                                            requested_path: req_item.relative_path.clone(),
                                            succeeded: false,
                                            saved_path: None,
                                            bytes_written: 0,
                                            partial_bad_bytes: 0,
                                            fixup_degraded: false,
                                            error: Some(format!("写入磁盘缓冲刷盘失败：{err}")),
                                        });
                                        continue;
                                    }
                                    if report.bad_bytes > 0 {
                                        partial_count = partial_count.saturating_add(1);
                                    }
                                    succeeded_count = succeeded_count.saturating_add(1);
                                    total_bytes_written =
                                        total_bytes_written.saturating_add(report.bytes_written);
                                    total_bad_bytes =
                                        total_bad_bytes.saturating_add(report.bad_bytes);
                                    items.push(LiveExportItemReceipt {
                                        node_id: req_item.node_id,
                                        requested_path: req_item.relative_path.clone(),
                                        succeeded: true,
                                        saved_path: Some(strip_verbatim_prefix_str(
                                            &saved_path.to_string_lossy(),
                                        )),
                                        bytes_written: report.bytes_written,
                                        partial_bad_bytes: report.bad_bytes,
                                        fixup_degraded: report.fixup_degraded,
                                        error: None,
                                    });
                                }
                                Err(ExtractError::Cancelled) => {
                                    drop(writer);
                                    let _ = fs::remove_file(crate::rules::to_fs_path(&saved_path));
                                    phase = RecoveryOpPhase::Cancelled;
                                    stop_reason = Some("已按用户请求取消应急导出".to_string());
                                    break;
                                }
                                Err(ExtractError::Disconnected(msg)) => {
                                    drop(writer);
                                    let _ = fs::remove_file(crate::rules::to_fs_path(&saved_path));
                                    phase = RecoveryOpPhase::Disconnected;
                                    stop_reason = Some(format!("导出期间物理盘断开：{msg}"));
                                    failed_count = failed_count.saturating_add(1);
                                    items.push(LiveExportItemReceipt {
                                        node_id: req_item.node_id,
                                        requested_path: req_item.relative_path.clone(),
                                        succeeded: false,
                                        saved_path: None,
                                        bytes_written: 0,
                                        partial_bad_bytes: 0,
                                        fixup_degraded: false,
                                        error: Some(msg),
                                    });
                                    break;
                                }
                                Err(other) => {
                                    drop(writer);
                                    let _ = fs::remove_file(crate::rules::to_fs_path(&saved_path));
                                    failed_count = failed_count.saturating_add(1);
                                    items.push(LiveExportItemReceipt {
                                        node_id: req_item.node_id,
                                        requested_path: req_item.relative_path.clone(),
                                        succeeded: false,
                                        saved_path: None,
                                        bytes_written: 0,
                                        partial_bad_bytes: 0,
                                        fixup_degraded: false,
                                        error: Some(other.to_string()),
                                    });
                                }
                            }
                        }

                        if phase == RecoveryOpPhase::Completed
                            && succeeded_count == 0
                            && failed_count > 0
                        {
                            phase = RecoveryOpPhase::Failed;
                        }

                        let cancelled = phase == RecoveryOpPhase::Cancelled;
                        let _ = emitter.emit(
                            PART_SEARCH_EXPORT_PROGRESS_EVENT,
                            PartSearchExportProgressEvent {
                                op_id,
                                disk_number,
                                candidate_id: candidate_id_echo.clone(),
                                phase,
                                current_index: items.len(),
                                total_files,
                                current_file_name: String::new(),
                                bytes_written: total_bytes_written,
                                total_bytes,
                                succeeded_count,
                                failed_count,
                                message: stop_reason.clone(),
                            },
                        );

                        Ok(PartSearchExportResult {
                            op_id,
                            disk_number,
                            candidate_id: candidate_id_echo,
                            dest_dir: dest_dir_echo,
                            phase,
                            total_requested: total_files,
                            succeeded_count,
                            partial_count,
                            failed_count,
                            cancelled,
                            total_bytes_written,
                            total_bad_bytes,
                            items,
                            stop_reason,
                        })
                    },
                )
                .map_err(|err| normalize_physical_disk_error(&session_mgr, disk_number, err))
        })
        .await;

        match join_res {
            Ok(res) => res,
            Err(join_err) => Err(format!("应急导出任务异常终止：{join_err}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery::part_search::types::{CandidateConfidence, PartSearchResult};
    use diskops_proto::PartitionStyle;

    fn sample_meta(disk_len: u64, sha_byte: char) -> PhysicalDiskOpenMeta {
        PhysicalDiskOpenMeta {
            disk_size_bytes: disk_len,
            logical_sector_size: 512,
            physical_sector_size: 4096,
            buffer_align_bytes: 4096,
            fingerprint: DiskFingerprint {
                serial_number: Some("SN-CMD-001".to_string()),
                disk_length_bytes: disk_len,
                partition_style: PartitionStyle::Gpt,
                disk_id: Some("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".to_string()),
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

    fn make_candidate(
        fs_kind: CandidateFsKind,
        writeback_eligibility: WritebackEligibility,
        conflict_group_id: Option<u32>,
    ) -> PartitionCandidate {
        PartitionCandidate {
            id: "cand-1".to_string(),
            starting_offset: 1_048_576,
            partition_length: 4 * 1_048_576,
            fs_kind,
            confidence: CandidateConfidence::High,
            writeback_eligibility,
            volume_label: None,
            conflict_group_id,
            backup_gpt_meta: None,
            warnings: Vec::new(),
        }
    }

    #[test]
    fn export_request_validation_rejects_empty_and_over_limit() {
        assert!(validate_live_export_requests(&[]).is_err());

        let one = LiveExportRequest {
            node_id: 24,
            relative_path: "docs/report.txt".to_string(),
            size: 128,
            no_fat_chain: false,
        };
        assert!(validate_live_export_requests(std::slice::from_ref(&one)).is_ok());

        let too_many = vec![one; MAX_LIVE_EXPORT_FILES + 1];
        assert!(validate_live_export_requests(&too_many).is_err());
    }

    #[test]
    fn sanitize_live_export_segments_blocks_traversal_and_reserved_names() {
        assert_eq!(
            sanitize_live_export_segments("../../etc/passwd").unwrap(),
            vec!["etc", "passwd"]
        );
        assert_eq!(
            sanitize_live_export_segments(r"C:\..\..\Windows\CON.txt").unwrap(),
            vec!["Windows", "_CON.txt"]
        );
        assert_eq!(
            sanitize_live_export_segments(r"\\?\D:\dir\a:b*c?.log").unwrap(),
            vec!["dir", "a_b_c_.log"]
        );
        for bad in ["", "   ", "/", "..", "../../", " . / .. / ... "] {
            assert!(
                sanitize_live_export_segments(bad).is_err(),
                "expected invalid path `{bad}` to be rejected"
            );
        }
    }

    #[test]
    fn disjoint_disk_guard_blocks_same_and_unknown_disks() {
        assert!(ensure_dest_disks_disjoint(1, &[]).is_err());
        assert!(ensure_dest_disks_disjoint(1, &[1]).is_err());
        assert!(ensure_dest_disks_disjoint(1, &[0, 1]).is_err());
        assert!(ensure_dest_disks_disjoint(1, &[0, 2]).is_ok());
    }

    #[test]
    fn candidate_access_guard_blocks_bitlocker_and_allows_readonly_export() {
        let protected = make_candidate(
            CandidateFsKind::BitLockerProtectedBoundary,
            WritebackEligibility::ProtectedBoundaryOnly("BitLocker".to_string()),
            None,
        );
        assert!(ensure_candidate_accessible_for_live_ops(&protected).is_err());

        let ro_export = make_candidate(
            CandidateFsKind::Ntfs,
            WritebackEligibility::ReadOnlyExportOnly("backup boot only".to_string()),
            None,
        );
        assert!(ensure_candidate_accessible_for_live_ops(&ro_export).is_ok());

        let eligible = make_candidate(
            CandidateFsKind::Exfat,
            WritebackEligibility::Eligible,
            Some(2),
        );
        assert!(ensure_candidate_accessible_for_live_ops(&eligible).is_ok());
    }

    #[test]
    fn progress_throttler_coalesces_same_stage_and_passes_transitions() {
        let mut t = PartSearchProgressThrottler::new(PART_SEARCH_PROGRESS_THROTTLE_MS);
        assert!(t.should_emit("quick", false, 0));
        assert!(!t.should_emit("quick", false, 50));
        assert!(!t.should_emit("quick", false, 119));
        assert!(t.should_emit("quick", false, 120));
        assert!(t.should_emit("deep", false, 125));
        assert!(t.should_emit("deep", true, 130));
    }

    #[test]
    fn normalize_error_invalidates_session_on_fingerprint_drift_and_preserves_idle() {
        let mgr = PartSearchSessionManager::new();
        let meta = sample_meta(16 * 1024 * 1024, 'f');
        let result = PartSearchResult {
            mode: SearchMode::Quick,
            tier0_backup_gpt_hit: false,
            ldm_detected: true,
            storage_spaces_detected: false,
            skipped_hit_ranges: true,
            cancelled: false,
            scanned_gaps: Vec::new(),
            candidates: vec![
                make_candidate(CandidateFsKind::Ntfs, WritebackEligibility::Eligible, Some(3)),
                make_candidate(CandidateFsKind::Fat32, WritebackEligibility::Eligible, Some(1)),
                make_candidate(CandidateFsKind::Exfat, WritebackEligibility::Eligible, Some(3)),
            ],
            warnings: Vec::new(),
        };
        let resp = build_scan_response(0, &meta, result.clone(), 1234);
        assert_eq!(resp.conflict_group_ids, vec![1, 3]);
        assert!(resp.ldm_detected);

        mgr.store_session(0, meta, result, 1234);
        let fp_err = normalize_physical_disk_error(
            &mgr,
            0,
            format!("wrapped {ERR_DISK_FINGERPRINT_CHANGED}: serial mismatch"),
        );
        assert!(fp_err.starts_with(ERR_DISK_FINGERPRINT_CHANGED));
        assert!(mgr.get_session(0).is_none());

        let idle_err = normalize_physical_disk_error(
            &mgr,
            0,
            format!("wrapped {ERR_WORKER_IDLE_DISCONNECTED}: pipe closed"),
        );
        assert!(idle_err.starts_with(ERR_WORKER_IDLE_DISCONNECTED));
    }
}
