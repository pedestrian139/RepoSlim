//! Isolated irreversible file shredder & free-space wiper module.
//!
//! Strictly separated from RepoSlim's default Recycle-Bin cleanup workflows.
//! Contains zero `mmap`, minimal RAII-guarded platform `unsafe`, handle-based TOCTOU/hardlink
//! protection, dynamic free-space reserve monitoring, and strictly redacted audit logging.

pub mod engine;
pub mod platform;
pub mod policy;
pub mod random;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use tauri::{Emitter, Manager};

use crate::audit::{self, AUDIT_LOG_FILENAME};

pub const SHREDDER_PROGRESS_EVENT: &str = "shredder-progress";
pub const OVERWRITE_BUF_BYTES: usize = 1_048_576; // 1 MiB
pub const WIPE_CHUNK_MAX_BYTES: u64 = 1_073_741_824; // 1 GiB (FAT32-safe < 4 GiB - 1)
pub const PROGRESS_THROTTLE_MS: u64 = 180;
pub const WIPE_DIR_PREFIX: &str = ".reposlim_wipe_";
pub const WIPE_MARKER_FILENAME: &str = ".reposlim_wipe_marker.json";
pub const WIPE_MARKER_MAGIC: &str = "REPOSLIM_FREE_SPACE_WIPE_V1";

/// Global managed state enforcing at most one active shred/wipe/leftover-cleanup job at a time.
#[derive(Clone, Default)]
pub struct ShredderState {
    pub running: Arc<AtomicBool>,
    pub cancel_flag: Arc<AtomicBool>,
    pub next_job_id: Arc<AtomicU64>,
    pub active_wipe_dir: Arc<Mutex<Option<PathBuf>>>,
}

impl ShredderState {
    /// Best-effort cleanup of an active free-space wipe temp dir when the window is destroyed.
    pub fn best_effort_cleanup_active_wipe_dir(&self) {
        self.cancel_flag.store(true, Ordering::SeqCst);
        let dir = self
            .active_wipe_dir
            .lock()
            .ok()
            .and_then(|g| g.clone());
        if let Some(target) = dir {
            let _ = engine::cleanup_leftover_dir_safe(&target);
        }
    }
}

/// RAII guard guaranteeing `running` resets even if a worker thread panics.
struct ShredderLifecycleGuard(Arc<AtomicBool>);

impl Drop for ShredderLifecycleGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShredPassMode {
    Zero1Pass,
    Random1Pass,
    ThreePass,
}

impl ShredPassMode {
    pub fn pass_bytes(self) -> &'static [Option<u8>] {
        match self {
            ShredPassMode::Zero1Pass => &[Some(0x00)],
            ShredPassMode::Random1Pass => &[None],
            ShredPassMode::ThreePass => &[Some(0x00), Some(0xFF), None],
        }
    }

    pub fn pass_count(self) -> usize {
        self.pass_bytes().len()
    }

    pub fn as_audit_str(self) -> &'static str {
        match self {
            ShredPassMode::Zero1Pass => "zero_1pass",
            ShredPassMode::Random1Pass => "random_1pass",
            ShredPassMode::ThreePass => "three_pass",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskMediaKind {
    SsdNvme,
    SsdSata,
    Hdd,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShredTaskKind {
    FileShred,
    FreeSpaceWipe,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShredPhase {
    Running,
    Completed,
    StoppedLowSpace,
    Cancelled,
    Failed,
}

impl ShredPhase {
    pub fn as_audit_str(self) -> &'static str {
        match self {
            ShredPhase::Running => "running",
            ShredPhase::Completed => "completed",
            ShredPhase::StoppedLowSpace => "stopped_low_space",
            ShredPhase::Cancelled => "cancelled",
            ShredPhase::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShredFileBlockReason {
    EmptyPath,
    NotFound,
    NotRegularFile,
    BlacklistedPath,
    ProtectedSystemPath,
    RepoSlimSelfPath,
    MigratedAppPath,
    ReparseOrSymlink,
    HardlinkDetected,
    CloudPlaceholder,
    SparseFile,
    SystemAttribute,
    AlternateDataStream,
    InspectError,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShredFilePreflightItem {
    pub path: String,
    pub display_path: String,
    pub size_bytes: u64,
    pub volume_label: Option<String>,
    pub drive_letter: Option<String>,
    pub media_kind: DiskMediaKind,
    pub is_system_drive: bool,
    pub allowed: bool,
    pub block_reason: Option<ShredFileBlockReason>,
    pub block_message: Option<String>,
    pub warnings: Vec<String>,
    pub link_count: Option<u32>,
    pub is_read_only: bool,
    pub is_compressed_or_encrypted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShredFilesPreflightResult {
    pub items: Vec<ShredFilePreflightItem>,
    pub allowed_count: usize,
    pub blocked_count: usize,
    pub total_allowed_bytes: u64,
    pub has_ssd_targets: bool,
    pub has_system_drive_targets: bool,
    pub has_unknown_media_targets: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShredFilesRequest {
    pub paths: Vec<String>,
    pub mode: ShredPassMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShredFileOutcome {
    pub path: String,
    pub size_bytes: u64,
    pub succeeded: bool,
    pub partially_overwritten: bool,
    pub skipped_cancelled: bool,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShredFilesReport {
    pub job_id: u64,
    pub mode: ShredPassMode,
    pub phase: ShredPhase,
    pub total_files: usize,
    pub succeeded_count: usize,
    pub failed_count: usize,
    pub cancelled_count: usize,
    pub shredded_bytes: u64,
    pub elapsed_ms: u64,
    pub audit_log_id: Option<String>,
    pub outcomes: Vec<ShredFileOutcome>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WipeVolumeInfo {
    pub volume_root: String,
    pub label: Option<String>,
    pub filesystem: Option<String>,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub reserve_bytes: u64,
    pub planned_write_bytes: u64,
    pub chunk_size_bytes: u64,
    pub estimated_chunks: u64,
    pub is_system_drive: bool,
    pub media_kind: DiskMediaKind,
    pub eligible: bool,
    pub ineligible_reason: Option<String>,
    pub warnings: Vec<String>,
    pub supports_root_write: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WipeLeftoverEntry {
    pub dir_path: String,
    pub volume_root: String,
    pub run_id: String,
    pub created_at_ms: u64,
    pub chunk_count: u64,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FreeSpaceWipePreflightResult {
    pub volumes: Vec<WipeVolumeInfo>,
    pub leftovers: Vec<WipeLeftoverEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FreeSpaceWipeRequest {
    pub volume_root: String,
    pub mode: ShredPassMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FreeSpaceWipeReport {
    pub job_id: u64,
    pub volume_root: String,
    pub mode: ShredPassMode,
    pub phase: ShredPhase,
    pub planned_bytes: u64,
    pub written_bytes: u64,
    pub chunks_created: u64,
    pub chunks_removed: u64,
    pub final_free_bytes: Option<u64>,
    pub elapsed_ms: u64,
    pub stop_reason: Option<String>,
    pub leftover_warning: Option<String>,
    pub audit_log_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WipeLeftoverCleanupResult {
    pub cleaned_dirs: usize,
    pub cleaned_files: u64,
    pub reclaimed_bytes: u64,
    pub skipped_entries: Vec<String>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShredderProgressEvent {
    pub job_id: u64,
    pub kind: ShredTaskKind,
    pub phase: ShredPhase,
    pub current_index: usize,
    pub total_items: usize,
    pub current_pass: usize,
    pub total_passes: usize,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub speed_bytes_per_sec: u64,
    pub elapsed_ms: u64,
    pub message: Option<String>,
}

fn resolve_app_data_dir(app: &tauri::AppHandle) -> Option<PathBuf> {
    app.path().app_data_dir().ok()
}

/// Read-only preflight inspection of candidate files for irreversible shredding.
#[tauri::command]
pub async fn preflight_shred_files(
    paths: Vec<String>,
    app: tauri::AppHandle,
) -> Result<ShredFilesPreflightResult, String> {
    let app_data = resolve_app_data_dir(&app);
    tauri::async_runtime::spawn_blocking(move || {
        engine::preflight_shred_files_core(&paths, app_data.as_deref())
    })
    .await
    .map_err(|e| format!("文件粉碎预检任务异常终止：{e}"))
}

/// Executes irreversible file shredding with redacted audit logging.
#[tauri::command]
pub async fn start_shred_files(
    request: ShredFilesRequest,
    app: tauri::AppHandle,
    state: tauri::State<'_, ShredderState>,
    disk_gate: tauri::State<'_, crate::disk_gate::DiskTaskGate>,
) -> Result<ShredFilesReport, String> {
    if request.paths.is_empty() {
        return Err("未选择任何待粉碎文件".to_string());
    }
    if state
        .running
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("已有文件粉碎或空闲空间擦除任务正在进行中，请先等待完成或取消".to_string());
    }
    state.cancel_flag.store(false, Ordering::SeqCst);
    let job_id = state.next_job_id.fetch_add(1, Ordering::SeqCst).saturating_add(1);
    let running = Arc::clone(&state.running);
    let cancel_flag = Arc::clone(&state.cancel_flag);
    let disk_gate_handle = disk_gate.inner().clone();
    let app_data = resolve_app_data_dir(&app);
    let emitter = app.clone();

    tauri::async_runtime::spawn_blocking(move || {
        let _guard = ShredderLifecycleGuard(running);
        let lock_keys = crate::disk_gate::resolve_keys_for_paths(&request.paths);
        let _disk_gate_guard = disk_gate_handle
            .try_acquire(
                lock_keys,
                crate::disk_gate::DiskTaskKind::ShredFiles,
                format!("{} 个目标文件", request.paths.len()),
            )
            .map_err(|e| e.to_string())?;
        let (mut report, drive_labels) = engine::shred_files_core(
            job_id,
            &request.paths,
            request.mode,
            app_data.as_deref(),
            &cancel_flag,
            |ev| {
                let _ = emitter.emit(SHREDDER_PROGRESS_EVENT, ev);
            },
        )?;

        if let Some(ref ad) = app_data {
            let entry = policy::build_redacted_file_shred_audit(
                engine::now_unix_ms_i64(),
                report.mode,
                &drive_labels,
                report.total_files,
                report.succeeded_count,
                report.failed_count,
                report.cancelled_count,
                report.shredded_bytes,
                report.phase,
            );
            let entry_id = entry.id.clone();
            if audit::append_audit_logs(&ad.join(AUDIT_LOG_FILENAME), vec![entry]).is_ok() {
                report.audit_log_id = Some(entry_id);
            }
        }
        Ok(report)
    })
    .await
    .map_err(|e| format!("文件粉碎任务异常终止：{e}"))?
}

/// Lists candidate volumes with bounded safety reserves and detects any crash leftovers.
#[tauri::command]
pub async fn preflight_free_space_wipe(
    app: tauri::AppHandle,
    state: tauri::State<'_, ShredderState>,
) -> Result<FreeSpaceWipePreflightResult, String> {
    let app_data = resolve_app_data_dir(&app);
    let active_dir = state
        .active_wipe_dir
        .lock()
        .ok()
        .and_then(|g| g.clone());

    tauri::async_runtime::spawn_blocking(move || {
        let raw_vols = platform::list_wipe_candidate_volumes(app_data.as_deref());
        let volumes = raw_vols
            .into_iter()
            .map(|v| {
                let plan =
                    policy::compute_free_space_plan(v.total_bytes, v.free_bytes, v.is_system_drive);
                WipeVolumeInfo {
                    volume_root: v.volume_root,
                    label: v.label,
                    filesystem: v.filesystem,
                    total_bytes: v.total_bytes,
                    free_bytes: v.free_bytes,
                    reserve_bytes: plan.reserve_bytes,
                    planned_write_bytes: plan.planned_write_bytes,
                    chunk_size_bytes: plan.chunk_size_bytes,
                    estimated_chunks: plan.estimated_chunks,
                    is_system_drive: v.is_system_drive,
                    media_kind: v.media_kind,
                    eligible: v.eligible,
                    ineligible_reason: v.ineligible_reason,
                    warnings: v.warnings,
                    supports_root_write: v.supports_root_write,
                }
            })
            .collect();

        let parents = engine::collect_all_leftover_parent_dirs(app_data.as_deref());
        let leftovers = engine::detect_leftovers_in_parents(&parents, active_dir.as_deref());
        FreeSpaceWipePreflightResult { volumes, leftovers }
    })
    .await
    .map_err(|e| format!("空闲空间擦除预检异常终止：{e}"))
}

/// Executes cancellable chunked free-space wiping with dynamic reserve monitoring and RAII cleanup.
#[tauri::command]
pub async fn start_free_space_wipe(
    request: FreeSpaceWipeRequest,
    app: tauri::AppHandle,
    state: tauri::State<'_, ShredderState>,
    disk_gate: tauri::State<'_, crate::disk_gate::DiskTaskGate>,
) -> Result<FreeSpaceWipeReport, String> {
    if state
        .running
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("已有文件粉碎或空闲空间擦除任务正在进行中，请先等待完成或取消".to_string());
    }
    state.cancel_flag.store(false, Ordering::SeqCst);
    let job_id = state.next_job_id.fetch_add(1, Ordering::SeqCst).saturating_add(1);
    let running = Arc::clone(&state.running);
    let cancel_flag = Arc::clone(&state.cancel_flag);
    let active_slot = Arc::clone(&state.active_wipe_dir);
    let disk_gate_handle = disk_gate.inner().clone();
    let app_data = resolve_app_data_dir(&app);
    let emitter = app.clone();

    tauri::async_runtime::spawn_blocking(move || {
        let _guard = ShredderLifecycleGuard(running);
        let lock_keys = crate::disk_gate::resolve_keys_for_paths(&[request.volume_root.as_str()]);
        let _disk_gate_guard = disk_gate_handle
            .try_acquire(
                lock_keys,
                crate::disk_gate::DiskTaskKind::FreeSpaceWipe,
                request.volume_root.clone(),
            )
            .map_err(|e| e.to_string())?;
        let requested_norm = policy::normalize_slashes_for_compare(&request.volume_root);
        let vols = platform::list_wipe_candidate_volumes(app_data.as_deref());
        let target = vols
            .into_iter()
            .find(|v| policy::normalize_slashes_for_compare(&v.volume_root) == requested_norm)
            .ok_or_else(|| "未找到指定的本地目标卷".to_string())?;
        if !target.eligible {
            return Err(target
                .ineligible_reason
                .unwrap_or_else(|| "该卷不支持空闲空间擦除".to_string()));
        }

        let candidates =
            platform::candidate_wipe_parent_dirs(&target.volume_root, app_data.as_deref());
        let mut probe = engine::OsFreeSpaceProbe::new(PathBuf::from(&target.volume_root));
        let mut report = engine::wipe_free_space_core(
            job_id,
            &target.volume_root,
            request.mode,
            target.total_bytes,
            target.free_bytes,
            target.is_system_drive,
            WIPE_CHUNK_MAX_BYTES,
            &candidates,
            Some(active_slot),
            &mut probe,
            &cancel_flag,
            |ev| {
                let _ = emitter.emit(SHREDDER_PROGRESS_EVENT, ev);
            },
        )?;

        if let Some(ref ad) = app_data {
            let entry = policy::build_redacted_free_space_audit(
                engine::now_unix_ms_i64(),
                &report.volume_root,
                report.mode,
                report.written_bytes,
                report.chunks_created,
                report.phase,
                report.leftover_warning.as_deref(),
            );
            let entry_id = entry.id.clone();
            if audit::append_audit_logs(&ad.join(AUDIT_LOG_FILENAME), vec![entry]).is_ok() {
                report.audit_log_id = Some(entry_id);
            }
        }
        Ok(report)
    })
    .await
    .map_err(|e| format!("空闲空间擦除任务异常终止：{e}"))?
}

/// Signals cooperative cancellation for the currently running shred/wipe job.
#[tauri::command]
pub fn cancel_shredder_task(state: tauri::State<'_, ShredderState>) -> Result<(), String> {
    state.cancel_flag.store(true, Ordering::SeqCst);
    Ok(())
}

/// Scans known same-volume probe directories for RepoSlim wipe leftover dirs.
#[tauri::command]
pub async fn detect_wipe_leftovers(
    app: tauri::AppHandle,
    state: tauri::State<'_, ShredderState>,
) -> Result<Vec<WipeLeftoverEntry>, String> {
    let app_data = resolve_app_data_dir(&app);
    let active_dir = state
        .active_wipe_dir
        .lock()
        .ok()
        .and_then(|g| g.clone());
    tauri::async_runtime::spawn_blocking(move || {
        let parents = engine::collect_all_leftover_parent_dirs(app_data.as_deref());
        engine::detect_leftovers_in_parents(&parents, active_dir.as_deref())
    })
    .await
    .map_err(|e| format!("检测擦除残留异常终止：{e}"))
}

/// Safely removes verified RepoSlim wipe leftover files (`chunk_XXXXXX.tmp` + marker) while
/// refusing to run concurrently with an active shred/wipe task.
#[tauri::command]
pub async fn cleanup_wipe_leftovers(
    app: tauri::AppHandle,
    state: tauri::State<'_, ShredderState>,
) -> Result<WipeLeftoverCleanupResult, String> {
    if state
        .running
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("当前有正在执行的粉碎或擦除任务，请完成后再清理残留".to_string());
    }
    let running = Arc::clone(&state.running);
    let app_data = resolve_app_data_dir(&app);
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = ShredderLifecycleGuard(running);
        let parents = engine::collect_all_leftover_parent_dirs(app_data.as_deref());
        let leftovers = engine::detect_leftovers_in_parents(&parents, None);
        let mut total = WipeLeftoverCleanupResult {
            cleaned_dirs: 0,
            cleaned_files: 0,
            reclaimed_bytes: 0,
            skipped_entries: Vec::new(),
            errors: Vec::new(),
        };
        for item in leftovers {
            let r = engine::cleanup_leftover_dir_safe(&PathBuf::from(&item.dir_path));
            total.cleaned_dirs += r.cleaned_dirs;
            total.cleaned_files = total.cleaned_files.saturating_add(r.cleaned_files);
            total.reclaimed_bytes = total.reclaimed_bytes.saturating_add(r.reclaimed_bytes);
            total.skipped_entries.extend(r.skipped_entries);
            total.errors.extend(r.errors);
        }
        total
    })
    .await
    .map_err(|e| format!("清理擦除残留异常终止：{e}"))
}
