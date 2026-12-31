//! Pure cross-platform read-only data recovery core engine, Windows logical volume driver,
//! safe streaming exporter, XSS-hardened previewer, and Tauri IPC command layer.

pub mod carving;
pub mod elevated_worker;
pub mod exfat;
pub mod export;
pub mod export_policy;
pub mod fat32;
pub mod image;
pub mod ntfs;
pub mod part_search;
pub mod reader;
pub mod recycle_bin;
pub mod win_disk;
pub mod win_volume;
pub mod worker_protocol;

#[cfg(test)]
mod test_fixtures;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use tauri::{Emitter, Manager};

use carving::scanner::{scan_carving_volume_with_progress, CarvingScanOptions, CarvingScanSession};
use elevated_worker::ElevatedWorkerManager;
use exfat::bpb::EXFAT_OEM_ID;
use exfat::scanner::{scan_exfat_volume_with_progress, ExfatScanSession};
use export::{
    preflight_export_with_source, run_export_with_source, run_preview_with_reader,
    ExportFilesRequest, ExportFilesResult, ExportPreflightReport, ExportPreflightRequest,
    RecoveryExportProgress, RecoveryOpPhase, RecoveryPreviewResponse, RecoverySessionBackend,
};
use export_policy::PreviewMode;
use fat32::bpb::Fat32Bpb;
use fat32::scanner::{scan_fat32_volume_with_progress, Fat32ScanSession};
use image::{
    detect_image_format, inspect_disk_image, open_image_partition_reader_at, ImageFormat,
    ImageScanSource, RecoveryImageInfo,
};
use ntfs::bpb::NTFS_OEM_ID;
use ntfs::scanner::{
    scan_ntfs_volume_with_progress, DeletedFileEntry, ExtractError, ExtractReport, NtfsScanOptions,
    NtfsScanSession, NtfsScanStats, RecoveryPage, RecoveryQuery, ScanError, VolumeBitmapView,
};
use reader::{read_exact_unaligned, VolumeReader};
use win_volume::{
    inspect_path_volume_identity, list_recovery_volumes_impl, normalize_drive_letter_input,
    with_open_volume_for_io, with_open_volume_for_scan, RecoveryVolumeListResponse,
    VolumeIdentityInfo,
};
use crate::shredder::DiskMediaKind;

pub const RECOVERY_SCAN_PROGRESS_EVENT: &str = "recovery-scan-progress";
pub const RECOVERY_EXPORT_PROGRESS_EVENT: &str = "recovery-export-progress";

/// Scan mode selecting metadata recovery (`Quick`) vs signature carving (`Deep`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryScanMode {
    #[default]
    Quick,
    Deep,
}

/// Unified recovery session backend supporting NTFS, exFAT, FAT32, and carving sessions.
pub enum RecoveryEngineSession {
    Ntfs(NtfsScanSession),
    Exfat(ExfatScanSession),
    Fat32(Fat32ScanSession),
    Carving(CarvingScanSession),
}

impl RecoveryEngineSession {
    pub fn file_system_name(&self) -> &'static str {
        match self {
            Self::Ntfs(_) => "NTFS",
            Self::Exfat(_) => "exFAT",
            Self::Fat32(_) => "FAT32",
            Self::Carving(s) => s.source_fs_hint,
        }
    }

    pub fn stats(&self) -> &NtfsScanStats {
        match self {
            Self::Ntfs(s) => &s.stats,
            Self::Exfat(s) => &s.stats,
            Self::Fat32(s) => &s.stats,
            Self::Carving(s) => &s.stats,
        }
    }

    pub fn query_entries(&self, query: &RecoveryQuery) -> RecoveryPage {
        match self {
            Self::Ntfs(s) => s.query_entries(query),
            Self::Exfat(s) => s.query_entries(query),
            Self::Fat32(s) => s.query_entries(query),
            Self::Carving(s) => s.query_entries(query),
        }
    }

    pub fn clone_minimal_for_frns(&self, frns: &[u64]) -> Self {
        match self {
            Self::Ntfs(s) => {
                let set: std::collections::HashSet<u64> = frns.iter().copied().collect();
                let entries = s
                    .entries
                    .iter()
                    .filter(|e| set.contains(&e.frn))
                    .cloned()
                    .collect();
                Self::Ntfs(NtfsScanSession {
                    bpb: s.bpb.clone(),
                    mft_runs: s.mft_runs.clone(),
                    mft_real_size: s.mft_real_size,
                    entries,
                    stats: NtfsScanStats::default(),
                    query_cache: ntfs::scanner::RecoveryQueryCache::default(),
                })
            }
            Self::Exfat(s) => Self::Exfat(s.clone_minimal_for_frns(frns)),
            Self::Fat32(s) => Self::Fat32(s.clone_minimal_for_frns(frns)),
            Self::Carving(s) => Self::Carving(s.clone_minimal_for_frns(frns)),
        }
    }
}

impl RecoverySessionBackend for RecoveryEngineSession {
    fn entries(&self) -> &[DeletedFileEntry] {
        match self {
            Self::Ntfs(s) => &s.entries,
            Self::Exfat(s) => &s.entries,
            Self::Fat32(s) => &s.entries,
            Self::Carving(s) => &s.entries,
        }
    }

    fn extract_entry_with_options<W: std::io::Write, F: FnMut(u64)>(
        &self,
        reader: &mut dyn VolumeReader,
        entry: &DeletedFileEntry,
        writer: &mut W,
        cancel_flag: &AtomicBool,
        max_bytes: Option<u64>,
        on_bytes_written: F,
    ) -> Result<ExtractReport, ExtractError> {
        match self {
            Self::Ntfs(s) => s.extract_entry_with_options(
                reader,
                entry,
                writer,
                cancel_flag,
                max_bytes,
                on_bytes_written,
            ),
            Self::Exfat(s) => s.extract_entry_with_options(
                reader,
                entry,
                writer,
                cancel_flag,
                max_bytes,
                on_bytes_written,
            ),
            Self::Fat32(s) => s.extract_entry_with_options(
                reader,
                entry,
                writer,
                cancel_flag,
                max_bytes,
                on_bytes_written,
            ),
            Self::Carving(s) => s.extract_entry_with_options(
                reader,
                entry,
                writer,
                cancel_flag,
                max_bytes,
                on_bytes_written,
            ),
        }
    }

    fn probe_entry_trim(
        &self,
        reader: &mut dyn VolumeReader,
        entry: &DeletedFileEntry,
    ) -> Result<Option<bool>, ExtractError> {
        match self {
            Self::Ntfs(s) => s.probe_entry_trim(reader, entry),
            Self::Exfat(s) => s.probe_entry_trim(reader, entry),
            Self::Fat32(s) => s.probe_entry_trim(reader, entry),
            Self::Carving(s) => s.probe_entry_trim(reader, entry),
        }
    }
}

/// Active data recovery source backing a [`RecoverySession`].
#[derive(Debug, Clone)]
pub enum RecoverySource {
    LiveVolume(char),
    ImagePartition {
        image_path: PathBuf,
        partition_index: usize,
        partition_offset: u64,
        partition_length: u64,
        sector_size: u32,
        format: ImageFormat,
    },
}

impl RecoverySource {
    pub fn source_image_path(&self) -> Option<&Path> {
        match self {
            Self::LiveVolume(_) => None,
            Self::ImagePartition { image_path, .. } => Some(image_path.as_path()),
        }
    }
}

/// Compact active recovery session stored in managed state.
///
/// Invariants:
/// - Holds NO `$Bitmap` / Allocation Bitmap buffer (ephemeral bitmap is dropped inside scanners).
/// - Holds NO open OS volume or image handle (handles are strictly short-lived per operation).
pub struct RecoverySession {
    pub source: RecoverySource,
    pub source_identity: VolumeIdentityInfo,
    pub media_kind: DiskMediaKind,
    pub engine: RecoveryEngineSession,
}

/// Global managed state enforcing single active scan/export operation at a time.
#[derive(Clone, Default)]
pub struct RecoveryState {
    pub running: Arc<AtomicBool>,
    pub cancel_flag: Arc<AtomicBool>,
    pub next_op_id: Arc<AtomicU64>,
    pub session: Arc<Mutex<Option<RecoverySession>>>,
    pub worker: Arc<ElevatedWorkerManager>,
}

impl RecoveryState {
    pub fn shutdown_recovery_worker(&self) {
        self.worker.shutdown_best_effort();
    }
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
    pub file_system: String,
    pub phase: RecoveryOpPhase,
    pub media_kind: DiskMediaKind,
    pub stats: NtfsScanStats,
    pub message: Option<String>,
}

/// Request payload for `start_recovery_scan`.
/// Specify either `drive_letter` (Windows live volume) OR `image_source` (offline disk image).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartRecoveryScanRequest {
    #[serde(default)]
    pub drive_letter: Option<String>,
    #[serde(default)]
    pub image_source: Option<ImageScanSource>,
    #[serde(default)]
    pub probe_ssd_trim: Option<bool>,
    #[serde(default)]
    pub scan_mode: RecoveryScanMode,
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

fn with_volume_for_scan<T, F>(
    worker: &ElevatedWorkerManager,
    drive_letter: char,
    cancel_flag: Arc<AtomicBool>,
    query_live_bitmap: bool,
    f: F,
) -> Result<T, String>
where
    F: FnOnce(&mut dyn VolumeReader, Option<VolumeBitmapView>) -> Result<T, String>,
{
    if crate::migrator::elevated::is_current_process_elevated() {
        with_open_volume_for_scan(drive_letter, cancel_flag, query_live_bitmap, f)
    } else {
        worker.with_remote_volume_for_scan(drive_letter, cancel_flag, query_live_bitmap, f)
    }
}

fn with_volume_for_io<T, F>(
    worker: &ElevatedWorkerManager,
    drive_letter: char,
    cancel_flag: Arc<AtomicBool>,
    f: F,
) -> Result<T, String>
where
    F: FnOnce(&mut dyn VolumeReader) -> Result<T, String>,
{
    if crate::migrator::elevated::is_current_process_elevated() {
        with_open_volume_for_io(drive_letter, cancel_flag, f)
    } else {
        worker.with_remote_volume_for_io(drive_letter, cancel_flag, f)
    }
}

fn with_source_for_scan<T, F>(
    worker: &ElevatedWorkerManager,
    source: &RecoverySource,
    cancel_flag: Arc<AtomicBool>,
    query_live_bitmap: bool,
    f: F,
) -> Result<T, String>
where
    F: FnOnce(&mut dyn VolumeReader, Option<VolumeBitmapView>) -> Result<T, String>,
{
    match source {
        RecoverySource::LiveVolume(drive_letter) => {
            with_volume_for_scan(worker, *drive_letter, cancel_flag, query_live_bitmap, f)
        }
        RecoverySource::ImagePartition {
            image_path,
            partition_offset,
            partition_length,
            sector_size,
            format,
            ..
        } => {
            // Strictly bypass ElevatedWorkerManager for offline disk images.
            let mut reader = open_image_partition_reader_at(
                image_path,
                *format,
                *partition_offset,
                *partition_length,
                *sector_size,
                Some(cancel_flag),
            )?;
            let res = f(&mut reader, None);
            drop(reader);
            res
        }
    }
}

fn with_source_for_io<T, F>(
    worker: &ElevatedWorkerManager,
    source: &RecoverySource,
    cancel_flag: Arc<AtomicBool>,
    f: F,
) -> Result<T, String>
where
    F: FnOnce(&mut dyn VolumeReader) -> Result<T, String>,
{
    match source {
        RecoverySource::LiveVolume(drive_letter) => {
            with_volume_for_io(worker, *drive_letter, cancel_flag, f)
        }
        RecoverySource::ImagePartition {
            image_path,
            partition_offset,
            partition_length,
            sector_size,
            format,
            ..
        } => {
            // Strictly bypass ElevatedWorkerManager for offline disk images.
            let mut reader = open_image_partition_reader_at(
                image_path,
                *format,
                *partition_offset,
                *partition_length,
                *sector_size,
                Some(cancel_flag),
            )?;
            let res = f(&mut reader);
            drop(reader);
            res
        }
    }
}

#[tauri::command]
pub fn list_recovery_volumes(state: tauri::State<'_, RecoveryState>) -> RecoveryVolumeListResponse {
    list_recovery_volumes_impl(state.worker.is_connected())
}

#[tauri::command]
pub async fn inspect_recovery_image(image_path: String) -> Result<RecoveryImageInfo, String> {
    let trimmed = image_path.trim().to_string();
    if trimmed.is_empty() {
        return Err("镜像文件路径不能为空".to_string());
    }
    let join_res =
        tauri::async_runtime::spawn_blocking(move || inspect_disk_image(Path::new(&trimmed))).await;
    match join_res {
        Ok(res) => res,
        Err(join_err) => Err(format!("读取镜像分区表任务异常终止：{join_err}")),
    }
}

#[tauri::command]
pub async fn start_recovery_scan(
    request: StartRecoveryScanRequest,
    app: tauri::AppHandle,
    state: tauri::State<'_, RecoveryState>,
    disk_gate: tauri::State<'_, crate::disk_gate::DiskTaskGate>,
) -> Result<RecoveryScanSummary, String> {
    let has_drive = request
        .drive_letter
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    let (source, drive_label, live_root, expect_ntfs) = match (has_drive, request.image_source) {
        (true, Some(_)) => {
            return Err("请仅选择一种恢复源（本地逻辑卷或离线磁盘镜像）".to_string());
        }
        (true, None) => {
            let raw = request.drive_letter.as_deref().unwrap_or_default();
            let drive_char = normalize_drive_letter_input(raw)?;
            let label = format!("{drive_char}:");
            let root = format!(r"{drive_char}:\");
            (RecoverySource::LiveVolume(drive_char), label, Some(root), true)
        }
        (false, Some(img)) => {
            let trimmed = img.image_path.trim();
            if trimmed.is_empty() {
                return Err("镜像文件路径不能为空".to_string());
            }
            let path = PathBuf::from(trimmed);
            let format = match img.format {
                Some(f) => f,
                None => detect_image_format(&path)?.0,
            };
            let sector_size = img.sector_size.unwrap_or(512);
            if !sector_size.is_power_of_two() || !(512..=4096).contains(&sector_size) {
                return Err(format!("无效的镜像扇区大小：{sector_size}"));
            }
            let file_label = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("镜像")
                .to_string();
            let label = format!("{file_label} #{}", img.partition_index + 1);
            (
                RecoverySource::ImagePartition {
                    image_path: path,
                    partition_index: img.partition_index,
                    partition_offset: img.partition_offset,
                    partition_length: img.partition_length,
                    sector_size,
                    format,
                },
                label,
                None,
                false,
            )
        }
        (false, None) => {
            return Err("请先选择本地逻辑卷或离线磁盘镜像分区".to_string());
        }
    };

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
    let worker = Arc::clone(&state.worker);
    let disk_gate_handle = disk_gate.inner().clone();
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

        let gate_keys = match &source {
            RecoverySource::LiveVolume(ch) => crate::disk_gate::resolve_keys_for_drive_letter(*ch),
            RecoverySource::ImagePartition { image_path, .. } => {
                crate::disk_gate::resolve_keys_for_paths(&[image_path.as_path()])
            }
        };
        let _disk_gate_guard = match disk_gate_handle.try_acquire(
            gate_keys,
            crate::disk_gate::DiskTaskKind::RecoveryScan,
            drive_label.clone(),
        ) {
            Ok(g) => g,
            Err(conflict) => {
                guard.disarm();
                return Err(conflict.to_string());
            }
        };

        let (source_identity, media_kind, probe_ssd_trim, query_live_bitmap) = match &live_root {
            Some(drive_root) => {
                let id = inspect_path_volume_identity(Path::new(drive_root));
                let mk = crate::shredder::platform::detect_volume_media_kind(drive_root);
                let is_ssd = matches!(mk, DiskMediaKind::SsdNvme | DiskMediaKind::SsdSata);
                let probe = request.probe_ssd_trim.unwrap_or(is_ssd);
                let q_bm = expect_ntfs
                    && id
                        .filesystem
                        .as_deref()
                        .is_none_or(|fs| fs.eq_ignore_ascii_case("NTFS"));
                (id, mk, probe, q_bm)
            }
            None => (
                VolumeIdentityInfo::default(),
                DiskMediaKind::Unknown,
                request.probe_ssd_trim.unwrap_or(false),
                false,
            ),
        };

        let scan_mode = request.scan_mode;
        let scan_cancel = Arc::clone(&cancel_flag);
        let prog_emitter = emitter.clone();
        let prog_drive = drive_label.clone();

        let scan_res = with_source_for_scan(
            &worker,
            &source,
            cancel_flag,
            query_live_bitmap,
            |reader, live_bitmap| {
                if scan_mode == RecoveryScanMode::Deep {
                    let opts = CarvingScanOptions {
                        base: NtfsScanOptions {
                            external_bitmap: live_bitmap,
                            probe_ssd_trim,
                            ..Default::default()
                        },
                        ..Default::default()
                    };
                    return scan_carving_volume_with_progress(
                        reader,
                        &opts,
                        &scan_cancel,
                        |update| {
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
                                    message: Some("深度签名扫描（按文件头尾签名识别）".to_string()),
                                },
                            );
                        },
                    )
                    .map(RecoveryEngineSession::Carving)
                    .map_err(|err| match err {
                        ScanError::Disconnected(msg) => format!("DISCONNECTED:{msg}"),
                        other => other.to_string(),
                    });
                }

                let mut boot = [0u8; 512];
                match read_exact_unaligned(reader, 0, &mut boot) {
                    Ok(()) => {}
                    Err(reader::ReadFault::Disconnected { message }) => {
                        return Err(format!("DISCONNECTED:{message}"));
                    }
                    Err(reader::ReadFault::Cancelled) => {
                        return Ok(RecoveryEngineSession::Ntfs(NtfsScanSession {
                            bpb: ntfs::bpb::NtfsBpb {
                                bytes_per_sector: 512,
                                sectors_per_cluster: 8,
                                bytes_per_cluster: 4096,
                                total_sectors: 0,
                                volume_size_bytes: 0,
                                total_clusters: 0,
                                mft_start_lcn: 0,
                                mft_mirror_start_lcn: 0,
                                mft_record_size: 1024,
                                index_record_size: 4096,
                                volume_serial: 0,
                            },
                            mft_runs: Vec::new(),
                            mft_real_size: 0,
                            entries: Vec::new(),
                            stats: NtfsScanStats {
                                cancelled: true,
                                ..Default::default()
                            },
                            query_cache: ntfs::scanner::RecoveryQueryCache::default(),
                        }));
                    }
                    Err(other) => return Err(other.to_string()),
                }

                let oem = &boot[3..11];
                if oem == NTFS_OEM_ID {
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
                    .map(RecoveryEngineSession::Ntfs)
                    .map_err(|err| match err {
                        ScanError::Disconnected(msg) => format!("DISCONNECTED:{msg}"),
                        other => other.to_string(),
                    })
                } else if oem == EXFAT_OEM_ID {
                    drop(live_bitmap);
                    let opts = NtfsScanOptions {
                        external_bitmap: None,
                        probe_ssd_trim,
                        ..Default::default()
                    };
                    scan_exfat_volume_with_progress(reader, &opts, &scan_cancel, |update| {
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
                    .map(RecoveryEngineSession::Exfat)
                    .map_err(|err| match err {
                        ScanError::Disconnected(msg) => format!("DISCONNECTED:{msg}"),
                        other => other.to_string(),
                    })
                } else if Fat32Bpb::parse(&boot).is_ok() {
                    drop(live_bitmap);
                    let opts = NtfsScanOptions {
                        external_bitmap: None,
                        probe_ssd_trim,
                        ..Default::default()
                    };
                    scan_fat32_volume_with_progress(reader, &opts, &scan_cancel, |update| {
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
                    .map(RecoveryEngineSession::Fat32)
                    .map_err(|err| match err {
                        ScanError::Disconnected(msg) => format!("DISCONNECTED:{msg}"),
                        other => other.to_string(),
                    })
                } else {
                    drop(live_bitmap);
                    Err("当前支持 NTFS、exFAT 与 FAT32 纯只读恢复引擎，该卷文件系统暂不支持".to_string())
                }
            },
        );

        match scan_res {
            Ok(engine_session) => {
                let file_system = engine_session.file_system_name().to_string();
                let stats = engine_session.stats().clone();
                let phase = if stats.cancelled {
                    RecoveryOpPhase::Cancelled
                } else {
                    RecoveryOpPhase::Completed
                };
                let message = if stats.cancelled {
                    Some("已按用户请求取消扫描（保留已发现记录）".to_string())
                } else if let RecoveryEngineSession::Carving(ref s) = engine_session {
                    let filter_desc = if s.stats.bitmap_used {
                        format!("已启用 {} 空闲区过滤", s.source_fs_hint)
                    } else {
                        "全盘盲扫（未启用空闲区过滤）".to_string()
                    };
                    let cap_desc = if s.truncated_by_cap {
                        "；已触及 100,000 条安全上限"
                    } else {
                        ""
                    };
                    Some(format!("深度签名扫描完成：{filter_desc}{cap_desc}"))
                } else {
                    None
                };

                if let Ok(mut slot) = session_slot.lock() {
                    *slot = Some(RecoverySession {
                        source,
                        source_identity,
                        media_kind,
                        engine: engine_session,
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
                    file_system,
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
    state.worker.signal_cancel();
    Ok(())
}

#[tauri::command]
pub fn release_recovery_worker(state: tauri::State<'_, RecoveryState>) -> Result<(), String> {
    if state.running.load(Ordering::SeqCst) {
        return Err("当前有扫描或导出任务正在运行，请先取消后再释放提权助手".to_string());
    }
    state.worker.release_worker()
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
    Ok(session.engine.query_entries(&query))
}

#[tauri::command]
pub async fn preview_recovery_file(
    request: PreviewRecoveryFileRequest,
    state: tauri::State<'_, RecoveryState>,
) -> Result<RecoveryPreviewResponse, String> {
    let (source, is_ssd, entry, mini_session) = {
        let slot = state
            .session
            .lock()
            .map_err(|_| "恢复会话状态锁异常".to_string())?;
        let Some(ref session) = *slot else {
            return Err("当前没有有效的扫描会话，请先扫描目标卷或离线镜像".to_string());
        };
        let Some(entry) = session
            .engine
            .entries()
            .iter()
            .find(|e| e.frn == request.frn)
            .cloned()
        else {
            return Err("未在当前扫描结果中找到指定文件记录".to_string());
        };
        // Clone only the minimal descriptors (~KB), never the full entries list.
        let mini = session.engine.clone_minimal_for_frns(&[request.frn]);
        let is_ssd = matches!(
            session.media_kind,
            DiskMediaKind::SsdNvme | DiskMediaKind::SsdSata
        );
        (session.source.clone(), is_ssd, entry, mini)
    };

    let worker = Arc::clone(&state.worker);
    let join_res = tauri::async_runtime::spawn_blocking(move || {
        let preview_cancel = Arc::new(AtomicBool::new(false));
        with_source_for_io(&worker, &source, Arc::clone(&preview_cancel), |reader| {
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
    let (source, source_identity, mini_session) = {
        let slot = state
            .session
            .lock()
            .map_err(|_| "恢复会话状态锁异常".to_string())?;
        let Some(ref session) = *slot else {
            return Err("当前没有有效的扫描会话，请先扫描目标卷或离线镜像".to_string());
        };
        let mini = session.engine.clone_minimal_for_frns(&request.frns);
        (session.source.clone(), session.source_identity.clone(), mini)
    };

    let join_res = tauri::async_runtime::spawn_blocking(move || {
        let target_vol = inspect_path_volume_identity(Path::new(request.target_dir.trim()));
        preflight_export_with_source(
            &mini_session,
            &source_identity,
            &target_vol,
            &request.target_dir,
            &request.frns,
            app_data_dir.as_deref(),
            exe_dir.as_deref(),
            source.source_image_path(),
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
    disk_gate: tauri::State<'_, crate::disk_gate::DiskTaskGate>,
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

    let (source, source_identity, mini_session) = {
        let slot = match state.session.lock() {
            Ok(s) => s,
            Err(_) => {
                state.running.store(false, Ordering::SeqCst);
                return Err("恢复会话状态锁异常".to_string());
            }
        };
        let Some(ref session) = *slot else {
            state.running.store(false, Ordering::SeqCst);
            return Err("当前没有有效的扫描会话，请先扫描目标卷或离线镜像".to_string());
        };
        let mini = session.engine.clone_minimal_for_frns(&request.frns);
        (session.source.clone(), session.source_identity.clone(), mini)
    };

    let running = Arc::clone(&state.running);
    let cancel_flag = Arc::clone(&state.cancel_flag);
    let worker = Arc::clone(&state.worker);
    let disk_gate_handle = disk_gate.inner().clone();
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

        let mut gate_keys = match &source {
            RecoverySource::LiveVolume(ch) => crate::disk_gate::resolve_keys_for_drive_letter(*ch),
            RecoverySource::ImagePartition { image_path, .. } => {
                crate::disk_gate::resolve_keys_for_paths(&[image_path.as_path()])
            }
        };
        gate_keys.extend(crate::disk_gate::resolve_keys_for_paths(&[
            request.target_dir.trim(),
        ]));
        let _disk_gate_guard = match disk_gate_handle.try_acquire(
            gate_keys,
            crate::disk_gate::DiskTaskKind::RecoveryExport,
            request.target_dir.trim().to_string(),
        ) {
            Ok(g) => g,
            Err(conflict) => {
                guard.disarm();
                return Err(conflict.to_string());
            }
        };

        let target_vol = inspect_path_volume_identity(Path::new(request.target_dir.trim()));
        let io_cancel = Arc::clone(&cancel_flag);
        let prog_emitter = emitter.clone();

        let res = with_source_for_io(&worker, &source, cancel_flag, |reader| {
            Ok(run_export_with_source(
                &mini_session,
                reader,
                &source_identity,
                &target_vol,
                &request,
                op_id,
                &io_cancel,
                app_data_dir.as_deref(),
                exe_dir.as_deref(),
                source.source_image_path(),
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
