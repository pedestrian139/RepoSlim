//! Pure cross-platform read-only data recovery core engine, Windows logical volume driver,
//! safe streaming exporter, XSS-hardened previewer, and Tauri IPC command layer.

pub mod export;
pub mod export_policy;
pub mod ntfs;
pub mod reader;
pub mod win_volume;

#[cfg(test)]
mod test_fixtures;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use tauri::{Emitter, Manager};

use export::{
    preflight_export_with_identities, run_export_with_reader, run_preview_with_reader,
    ExportFilesRequest, ExportFilesResult, ExportPreflightReport, ExportPreflightRequest,
    RecoveryExportProgress, RecoveryOpPhase, RecoveryPreviewResponse,
};
use export_policy::PreviewMode;
use ntfs::scanner::{
    scan_ntfs_volume_with_progress, NtfsScanOptions, NtfsScanSession, NtfsScanStats, RecoveryPage,
    RecoveryQuery, ScanError,
};
use win_volume::{
    inspect_path_volume_identity, list_recovery_volumes_impl, normalize_drive_letter_input,
    with_open_volume_for_io, with_open_volume_for_scan, RecoveryVolumeListResponse,
    VolumeIdentityInfo,
};
use crate::shredder::DiskMediaKind;

pub const RECOVERY_SCAN_PROGRESS_EVENT: &str = "recovery-scan-progress";
pub const RECOVERY_EXPORT_PROGRESS_EVENT: &str = "recovery-export-progress";

/// Compact active recovery session stored in managed state.
///
/// Invariants:
/// - Holds NO `$Bitmap` buffer (ephemeral bitmap is dropped inside `scan_ntfs_volume_with_progress`).
/// - Holds NO open OS volume handle (handles are strictly short-lived per operation).
pub struct RecoverySession {
    pub source_drive: char,
    pub source_identity: VolumeIdentityInfo,
    pub media_kind: DiskMediaKind,
    pub ntfs: NtfsScanSession,
}

/// Global managed state enforcing single active scan/export operation at a time.
#[derive(Clone, Default)]
pub struct RecoveryState {
    pub running: Arc<AtomicBool>,
    pub cancel_flag: Arc<AtomicBool>,
    pub next_op_id: Arc<AtomicU64>,
    pub session: Arc<Mutex<Option<RecoverySession>>>,
}

/// RAII guard guaranteeing `running` resets on return, cancel, error, or panic unwind.
struct RecoveryLifecycleGuard<F: FnOnce()> {
    running: Arc<AtomicBool>,
    on_panic: Option<F>,
}

impl<F: FnOnce()> RecoveryLifecycleGuard<F> {
    fn new(running: Arc<AtomicBool>, on_panic: F) -> Self {
        Self {
            running,
            on_panic: Some(on_panic),
        }
    }

    fn disarm(&mut self) {
        self.on_panic = None;
    }
}

impl<F: FnOnce()> Drop for RecoveryLifecycleGuard<F> {
    fn drop(&mut self) {
        self.running.store(false, Ordering::SeqCst);
        if let Some(cb) = self.on_panic.take() {
            cb();
        }
    }
}

/// Throttled progress snapshot emitted via `recovery-scan-progress`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryScanProgress {
    pub op_id: u64,
    pub drive_letter: String,
    pub phase: RecoveryOpPhase,
    pub total_records: u64,
    pub scanned_records: u64,
    pub deleted_files: usize,
    pub skipped_bad_chunks: u64,
    pub message: Option<String>,
}

/// Summary returned by `start_recovery_scan` (never serializes the full file list over IPC).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryScanSummary {
    pub op_id: u64,
    pub drive_letter: String,
    pub phase: RecoveryOpPhase,
    pub media_kind: DiskMediaKind,
    pub stats: NtfsScanStats,
    pub message: Option<String>,
}

/// Request payload for `start_recovery_scan`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartRecoveryScanRequest {
    pub drive_letter: String,
    #[serde(default)]
    pub probe_ssd_trim: Option<bool>,
}

/// Request payload for `preview_recovery_file`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreviewRecoveryFileRequest {
    pub frn: u64,
    pub mode: PreviewMode,
}

fn resolve_app_dirs(app: &tauri::AppHandle) -> (Option<PathBuf>, Option<PathBuf>) {
    let app_data = app.path().app_data_dir().ok();
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    (app_data, exe_dir)
}

#[tauri::command]
pub fn list_recovery_volumes() -> RecoveryVolumeListResponse {
    list_recovery_volumes_impl()
}

#[tauri::command]
pub async fn start_recovery_scan(
    request: StartRecoveryScanRequest,
    app: tauri::AppHandle,
    state: tauri::State<'_, RecoveryState>,
) -> Result<RecoveryScanSummary, String> {
    let drive_char = normalize_drive_letter_input(&request.drive_letter)?;
    let drive_label = format!("{drive_char}:");
    let drive_root = format!(r"{drive_char}:\");

    if state
        .running
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("已有数据恢复扫描或导出任务正在运行，请先取消或等待完成".to_string());
    }

    state.cancel_flag.store(false, Ordering::SeqCst);
    let op_id = state.next_op_id.fetch_add(1, Ordering::SeqCst).saturating_add(1);

    // Drop previous session before scanning to avoid holding 2x peak memory.
    if let Ok(mut guard) = state.session.lock() {
        *guard = None;
    }

    let running = Arc::clone(&state.running);
    let cancel_flag = Arc::clone(&state.cancel_flag);
    let session_slot = Arc::clone(&state.session);
    let emitter = app.clone();
    let panic_emitter = app.clone();
    let panic_drive = drive_label.clone();

    let join_res = tauri::async_runtime::spawn_blocking(move || {
        let mut guard = RecoveryLifecycleGuard::new(running, move || {
            let _ = panic_emitter.emit(
                RECOVERY_SCAN_PROGRESS_EVENT,
                RecoveryScanProgress {
                    op_id,
                    drive_letter: panic_drive,
                    phase: RecoveryOpPhase::Failed,
                    total_records: 0,
                    scanned_records: 0,
                    deleted_files: 0,
                    skipped_bad_chunks: 0,
                    message: Some("扫描线程异常终止，已自动释放状态".to_string()),
                },
            );
        });

        let source_identity = inspect_path_volume_identity(Path::new(&drive_root));
        let media_kind = crate::shredder::platform::detect_volume_media_kind(&drive_root);
        let is_ssd = matches!(media_kind, DiskMediaKind::SsdNvme | DiskMediaKind::SsdSata);
        let probe_ssd_trim = request.probe_ssd_trim.unwrap_or(is_ssd);

        let scan_cancel = Arc::clone(&cancel_flag);
        let prog_emitter = emitter.clone();
        let prog_drive = drive_label.clone();

        let scan_res = with_open_volume_for_scan(drive_char, cancel_flag, |reader, live_bitmap| {
            let opts = NtfsScanOptions {
                external_bitmap: live_bitmap,
                probe_ssd_trim,
                ..Default::default()
            };
            scan_ntfs_volume_with_progress(reader, &opts, &scan_cancel, |update| {
                let _ = prog_emitter.emit(
                    RECOVERY_SCAN_PROGRESS_EVENT,
                    RecoveryScanProgress {
                        op_id,
                        drive_letter: prog_drive.clone(),
                        phase: RecoveryOpPhase::Running,
                        total_records: update.total_records,
                        scanned_records: update.scanned_records,
                        deleted_files: update.deleted_files,
                        skipped_bad_chunks: update.skipped_bad_chunks,
                        message: None,
                    },
                );
            })
            .map_err(|err| match err {
                ScanError::Disconnected(msg) => format!("DISCONNECTED:{msg}"),
                other => other.to_string(),
            })
        });

        match scan_res {
            Ok(ntfs_session) => {
                let stats = ntfs_session.stats.clone();
                let phase = if stats.cancelled {
                    RecoveryOpPhase::Cancelled
                } else {
                    RecoveryOpPhase::Completed
                };
                let message = if stats.cancelled {
                    Some("已按用户请求取消扫描（保留已发现记录）".to_string())
                } else {
                    None
                };

                if let Ok(mut slot) = session_slot.lock() {
                    *slot = Some(RecoverySession {
                        source_drive: drive_char,
                        source_identity,
                        media_kind,
                        ntfs: ntfs_session,
                    });
                }

                let _ = emitter.emit(
                    RECOVERY_SCAN_PROGRESS_EVENT,
                    RecoveryScanProgress {
                        op_id,
                        drive_letter: drive_label.clone(),
                        phase,
                        total_records: stats.total_mft_records,
                        scanned_records: stats.scanned_records,
                        deleted_files: stats.deleted_files,
                        skipped_bad_chunks: stats.skipped_bad_chunks,
                        message: message.clone(),
                    },
                );

                guard.disarm();
                Ok(RecoveryScanSummary {
                    op_id,
                    drive_letter: drive_label,
                    phase,
                    media_kind,
                    stats,
                    message,
                })
            }
            Err(raw_err) => {
                let (phase, msg) = if let Some(stripped) = raw_err.strip_prefix("DISCONNECTED:") {
                    (RecoveryOpPhase::Disconnected, stripped.to_string())
                } else {
                    (RecoveryOpPhase::Failed, raw_err)
                };
                let _ = emitter.emit(
                    RECOVERY_SCAN_PROGRESS_EVENT,
                    RecoveryScanProgress {
                        op_id,
                        drive_letter: drive_label,
                        phase,
                        total_records: 0,
                        scanned_records: 0,
                        deleted_files: 0,
                        skipped_bad_chunks: 0,
                        message: Some(msg.clone()),
                    },
                );
                guard.disarm();
                Err(msg)
            }
        }
    })
    .await;

    match join_res {
        Ok(res) => res,
        Err(join_err) => Err(format!("数据恢复扫描任务异常终止：{join_err}")),
    }
}

#[tauri::command]
pub fn cancel_recovery_scan(state: tauri::State<'_, RecoveryState>) -> Result<(), String> {
    state.cancel_flag.store(true, Ordering::SeqCst);
    Ok(())
}

#[tauri::command]
pub fn clear_recovery_session(state: tauri::State<'_, RecoveryState>) -> Result<(), String> {
    if state.running.load(Ordering::SeqCst) {
        return Err("当前有扫描或导出任务正在运行，请先取消后再清理会话内存".to_string());
    }
    let mut slot = state
        .session
        .lock()
        .map_err(|_| "恢复会话状态锁异常".to_string())?;
    *slot = None;
    Ok(())
}

#[tauri::command]
pub fn query_recovery_entries(
    query: RecoveryQuery,
    state: tauri::State<'_, RecoveryState>,
) -> Result<RecoveryPage, String> {
    let slot = state
        .session
        .lock()
        .map_err(|_| "恢复会话状态锁异常".to_string())?;
    let Some(ref session) = *slot else {
        return Ok(RecoveryPage {
            total_matched: 0,
            offset: 0,
            limit: query.limit.clamp(1, 500),
            items: Vec::new(),
        });
    };
    Ok(session.ntfs.query_entries(&query))
}

#[tauri::command]
pub async fn preview_recovery_file(
    request: PreviewRecoveryFileRequest,
    state: tauri::State<'_, RecoveryState>,
) -> Result<RecoveryPreviewResponse, String> {
    let (source_drive, is_ssd, entry, mini_session) = {
        let slot = state
            .session
            .lock()
            .map_err(|_| "恢复会话状态锁异常".to_string())?;
        let Some(ref session) = *slot else {
            return Err("当前没有有效的扫描会话，请先扫描目标卷".to_string());
        };
        let Some(entry) = session
            .ntfs
            .entries
            .iter()
            .find(|e| e.frn == request.frn)
            .cloned()
        else {
            return Err("未在当前扫描结果中找到指定文件记录".to_string());
        };
        // Clone only the minimal BPB + MFT run descriptors (~KB), never the full entries list.
        let mini = NtfsScanSession {
            bpb: session.ntfs.bpb.clone(),
            mft_runs: session.ntfs.mft_runs.clone(),
            mft_real_size: session.ntfs.mft_real_size,
            entries: Vec::new(),
            stats: NtfsScanStats::default(),
        };
        let is_ssd = matches!(
            session.media_kind,
            DiskMediaKind::SsdNvme | DiskMediaKind::SsdSata
        );
        (session.source_drive, is_ssd, entry, mini)
    };

    let join_res = tauri::async_runtime::spawn_blocking(move || {
        let preview_cancel = Arc::new(AtomicBool::new(false));
        with_open_volume_for_io(source_drive, Arc::clone(&preview_cancel), |reader| {
            run_preview_with_reader(
                &mini_session,
                reader,
                &entry,
                request.mode,
                is_ssd,
                &preview_cancel,
            )
            .map_err(|e| e.to_string())
        })
    })
    .await;

    match join_res {
        Ok(res) => res,
        Err(join_err) => Err(format!("文件预览任务异常终止：{join_err}")),
    }
}

#[tauri::command]
pub async fn preflight_recovery_export(
    request: ExportPreflightRequest,
    app: tauri::AppHandle,
    state: tauri::State<'_, RecoveryState>,
) -> Result<ExportPreflightReport, String> {
    let (app_data_dir, exe_dir) = resolve_app_dirs(&app);
    let (source_identity, mini_session) = {
        let slot = state
            .session
            .lock()
            .map_err(|_| "恢复会话状态锁异常".to_string())?;
        let Some(ref session) = *slot else {
            return Err("当前没有有效的扫描会话，请先扫描目标卷".to_string());
        };
        let selected_set: std::collections::HashSet<u64> = request.frns.iter().copied().collect();
        let selected_entries = session
            .ntfs
            .entries
            .iter()
            .filter(|e| selected_set.contains(&e.frn))
            .cloned()
            .collect();
        let mini = NtfsScanSession {
            bpb: session.ntfs.bpb.clone(),
            mft_runs: session.ntfs.mft_runs.clone(),
            mft_real_size: session.ntfs.mft_real_size,
            entries: selected_entries,
            stats: NtfsScanStats::default(),
        };
        (session.source_identity.clone(), mini)
    };

    let join_res = tauri::async_runtime::spawn_blocking(move || {
        let target_vol = inspect_path_volume_identity(Path::new(request.target_dir.trim()));
        preflight_export_with_identities(
            &mini_session,
            &source_identity,
            &target_vol,
            &request.target_dir,
            &request.frns,
            app_data_dir.as_deref(),
            exe_dir.as_deref(),
        )
    })
    .await;

    match join_res {
        Ok(report) => Ok(report),
        Err(join_err) => Err(format!("导出预检任务异常终止：{join_err}")),
    }
}

#[tauri::command]
pub async fn export_recovery_files(
    request: ExportFilesRequest,
    app: tauri::AppHandle,
    state: tauri::State<'_, RecoveryState>,
) -> Result<ExportFilesResult, String> {
    if state
        .running
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("已有数据恢复扫描或导出任务正在运行，请先取消或等待完成".to_string());
    }

    state.cancel_flag.store(false, Ordering::SeqCst);
    let op_id = state.next_op_id.fetch_add(1, Ordering::SeqCst).saturating_add(1);
    let (app_data_dir, exe_dir) = resolve_app_dirs(&app);

    let (source_drive, source_identity, mini_session) = {
        let slot = match state.session.lock() {
            Ok(s) => s,
            Err(_) => {
                state.running.store(false, Ordering::SeqCst);
                return Err("恢复会话状态锁异常".to_string());
            }
        };
        let Some(ref session) = *slot else {
            state.running.store(false, Ordering::SeqCst);
            return Err("当前没有有效的扫描会话，请先扫描目标卷".to_string());
        };
        let selected_set: std::collections::HashSet<u64> = request.frns.iter().copied().collect();
        let selected_entries = session
            .ntfs
            .entries
            .iter()
            .filter(|e| selected_set.contains(&e.frn))
            .cloned()
            .collect();
        let mini = NtfsScanSession {
            bpb: session.ntfs.bpb.clone(),
            mft_runs: session.ntfs.mft_runs.clone(),
            mft_real_size: session.ntfs.mft_real_size,
            entries: selected_entries,
            stats: NtfsScanStats::default(),
        };
        (session.source_drive, session.source_identity.clone(), mini)
    };

    let running = Arc::clone(&state.running);
    let cancel_flag = Arc::clone(&state.cancel_flag);
    let emitter = app.clone();
    let panic_emitter = app.clone();

    let join_res = tauri::async_runtime::spawn_blocking(move || {
        let mut guard = RecoveryLifecycleGuard::new(running, move || {
            let _ = panic_emitter.emit(
                RECOVERY_EXPORT_PROGRESS_EVENT,
                RecoveryExportProgress {
                    op_id,
                    phase: RecoveryOpPhase::Failed,
                    current_index: 0,
                    total_files: 0,
                    current_file_name: String::new(),
                    bytes_written: 0,
                    total_bytes: 0,
                    succeeded_count: 0,
                    failed_count: 0,
                    message: Some("导出线程异常终止，已自动释放状态".to_string()),
                },
            );
        });

        let target_vol = inspect_path_volume_identity(Path::new(request.target_dir.trim()));
        let io_cancel = Arc::clone(&cancel_flag);
        let prog_emitter = emitter.clone();

        let res = with_open_volume_for_io(source_drive, cancel_flag, |reader| {
            Ok(run_export_with_reader(
                &mini_session,
                reader,
                &source_identity,
                &target_vol,
                &request,
                op_id,
                &io_cancel,
                app_data_dir.as_deref(),
                exe_dir.as_deref(),
                |progress| {
                    let _ = prog_emitter.emit(RECOVERY_EXPORT_PROGRESS_EVENT, progress);
                },
            ))
        });

        guard.disarm();
        res
    })
    .await;

    match join_res {
        Ok(res) => res,
        Err(join_err) => Err(format!("文件导出任务异常终止：{join_err}")),
    }
}
