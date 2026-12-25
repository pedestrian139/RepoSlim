//! Core file shredding, chunked free-space wiping with dynamic reserve checks,
//! RAII temp-dir cleanup guards, and safe leftover detection/removal.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::rules::path_norm::has_reparse_ancestor;
use crate::rules::{is_symlink_or_reparse, strip_verbatim_prefix, to_fs_path};

use super::platform::{
    candidate_wipe_parent_dirs, detect_volume_media_kind, extract_drive_letter_display,
    inspect_file_handle_attrs, open_file_for_shred_exclusive, query_volume_free_space,
    restore_readonly_attr, PlatformInspectError, WipeRuntimeGuards,
};
use super::policy::{
    compute_free_space_plan, compute_live_step_bytes, is_allowed_wipe_dir_file, is_disk_full_error,
    is_valid_wipe_chunk_name, recheck_interval_for_headroom, ShredPolicyContext,
};
use super::random::{random_hex_token, ChaCha20Stream};
use super::{
    DiskMediaKind, ShredFileBlockReason, ShredFileOutcome, ShredFilePreflightItem,
    ShredFilesPreflightResult, ShredFilesReport, ShredPassMode, ShredPhase, ShredTaskKind,
    ShredderProgressEvent, WipeLeftoverCleanupResult, WipeLeftoverEntry, FreeSpaceWipeReport,
    OVERWRITE_BUF_BYTES, PROGRESS_THROTTLE_MS, WIPE_DIR_PREFIX, WIPE_MARKER_FILENAME,
    WIPE_MARKER_MAGIC,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WipeMarkerPayload {
    pub magic: String,
    pub run_id: String,
    pub volume_root: String,
    pub created_at_ms: u64,
}

/// Abstract free-space probe so tests can deterministically simulate live shrinking free space
/// without touching real disk capacity.
pub trait FreeSpaceProbe {
    fn query_free_bytes(&mut self) -> Result<u64, String>;
}

/// Production probe backed by OS `GetDiskFreeSpaceExW` / `statvfs`.
pub struct OsFreeSpaceProbe {
    probe_path: PathBuf,
}

impl OsFreeSpaceProbe {
    pub fn new(probe_path: PathBuf) -> Self {
        Self { probe_path }
    }
}

impl FreeSpaceProbe for OsFreeSpaceProbe {
    fn query_free_bytes(&mut self) -> Result<u64, String> {
        query_volume_free_space(&self.probe_path).map(|(_, free)| free)
    }
}

/// RAII guard tracking the active wipe temp directory and chunk files.
/// On drop (normal return, cancel, low-space, IO error, or panic unwind), removes all tracked
/// regular files, the marker file, and the directory itself (never `remove_dir_all`), and clears
/// the shared `active_wipe_dir` slot.
pub struct WipeDirGuard {
    dir: PathBuf,
    chunks: Vec<PathBuf>,
    marker: PathBuf,
    active_slot: Option<Arc<Mutex<Option<PathBuf>>>>,
    removed_chunks: u64,
    cleaned_up: bool,
}

impl WipeDirGuard {
    pub fn new(
        dir: PathBuf,
        marker: PathBuf,
        active_slot: Option<Arc<Mutex<Option<PathBuf>>>>,
    ) -> Self {
        if let Some(ref slot) = active_slot {
            if let Ok(mut guard) = slot.lock() {
                *guard = Some(dir.clone());
            }
        }
        Self {
            dir,
            chunks: Vec::new(),
            marker,
            active_slot,
            removed_chunks: 0,
            cleaned_up: false,
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn register_chunk(&mut self, chunk_path: PathBuf) {
        self.chunks.push(chunk_path);
    }

    pub fn cleanup_now(&mut self) -> (u64, Option<String>) {
        if self.cleaned_up {
            return (self.removed_chunks, None);
        }
        self.cleaned_up = true;

        let mut errs = Vec::new();
        for chunk in self.chunks.drain(..) {
            if safe_unlink_regular(&chunk).is_ok() {
                self.removed_chunks = self.removed_chunks.saturating_add(1);
            } else if chunk.exists() {
                errs.push(format!(
                    "临时分片未移除：{}",
                    chunk.file_name().and_then(|n| n.to_str()).unwrap_or("chunk")
                ));
            }
        }
        if let Err(e) = safe_unlink_regular(&self.marker) {
            if self.marker.exists() {
                errs.push(format!("标记文件未移除：{e}"));
            }
        }
        if let Ok(meta) = fs::symlink_metadata(&self.dir) {
            if !is_symlink_or_reparse(&meta) && meta.is_dir() {
                if let Err(err) = fs::remove_dir(&self.dir) {
                    errs.push(format!("临时目录未移除：{err}"));
                }
            }
        }
        if let Some(ref slot) = self.active_slot {
            if let Ok(mut guard) = slot.lock() {
                if guard.as_ref() == Some(&self.dir) {
                    *guard = None;
                }
            }
        }

        let warning = if errs.is_empty() {
            None
        } else {
            Some(errs.join("；"))
        };
        (self.removed_chunks, warning)
    }
}

impl Drop for WipeDirGuard {
    fn drop(&mut self) {
        if !self.cleaned_up {
            let _ = self.cleanup_now();
        }
    }
}

fn safe_unlink_regular(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) || !meta.is_file() {
                return Err("目标非普通文件或为符号链接，跳过删除".to_string());
            }
            fs::remove_file(path).map_err(|e| format!("{e}"))
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("{err}")),
    }
}

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

pub fn now_unix_ms_i64() -> i64 {
    i64::try_from(now_unix_ms()).unwrap_or(i64::MAX)
}

/// Converts a user-selected path into an OS filesystem path WITHOUT stripping trailing
/// whitespace (critical on Windows where `normalize_windows_long_path_str` calls `trim()`
/// and Win32 APIs silently remap `report.txt ` to `report.txt` unless `\\?\`-prefixed).
fn to_exact_fs_path(raw: &str) -> PathBuf {
    #[cfg(not(windows))]
    {
        to_fs_path(Path::new(raw))
    }
    #[cfg(windows)]
    {
        let fs_path = to_fs_path(Path::new(raw));
        let trailing_ws_len = raw.len() - raw.trim_end().len();
        if trailing_ws_len > 0 {
            let suffix = &raw[raw.len() - trailing_ws_len..];
            if let Some(s) = fs_path.to_str() {
                if !s.ends_with(suffix) {
                    return PathBuf::from(format!("{s}{suffix}"));
                }
            }
        }
        fs_path
    }
}

fn dedup_raw_paths(raw_paths: &[String]) -> Vec<&str> {
    dedup_raw_paths_with_mode(raw_paths, cfg!(windows))
}

fn dedup_raw_paths_with_mode(raw_paths: &[String], windows_semantics: bool) -> Vec<&str> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::with_capacity(raw_paths.len());
    for raw in raw_paths {
        if raw.trim().is_empty() {
            continue;
        }
        let key = super::policy::dedup_key_for_path_with_mode(raw, windows_semantics);
        if seen.insert(key) {
            // Preserve the exact selected path (including trailing spaces); never trim().
            out.push(raw.as_str());
        }
    }
    out
}

/// Evaluates all candidate paths for file shredding without mutating disk state.
pub fn preflight_shred_files_core(
    raw_paths: &[String],
    app_data_dir: Option<&Path>,
) -> ShredFilesPreflightResult {
    let policy = ShredPolicyContext::new(app_data_dir);
    let deduped = dedup_raw_paths(raw_paths);
    let mut items = Vec::with_capacity(deduped.len());
    let mut allowed_count = 0usize;
    let mut blocked_count = 0usize;
    let mut total_allowed_bytes = 0u64;
    let mut has_ssd_targets = false;
    let mut has_system_drive_targets = false;
    let mut has_unknown_media_targets = false;

    for trimmed in deduped {
        let display_path = strip_verbatim_prefix(Path::new(trimmed))
            .to_string_lossy()
            .into_owned();
        let drive_letter = extract_drive_letter_display(Path::new(trimmed));
        let is_system_drive = is_path_on_system_drive(trimmed);
        let media_kind = drive_letter
            .as_deref()
            .map(|d| {
                #[cfg(windows)]
                {
                    detect_volume_media_kind(&format!("{d}\\"))
                }
                #[cfg(not(windows))]
                {
                    detect_volume_media_kind(d)
                }
            })
            .unwrap_or(DiskMediaKind::Unknown);

        if let Err((reason, msg)) = policy.check_path(trimmed) {
            blocked_count += 1;
            items.push(ShredFilePreflightItem {
                path: trimmed.to_string(),
                display_path,
                size_bytes: 0,
                volume_label: drive_letter.clone(),
                drive_letter,
                media_kind,
                is_system_drive,
                allowed: false,
                block_reason: Some(reason),
                block_message: Some(msg),
                warnings: Vec::new(),
                link_count: None,
                is_read_only: false,
                is_compressed_or_encrypted: false,
            });
            continue;
        }

        let fs_path = to_exact_fs_path(trimmed);
        match has_reparse_ancestor(&fs_path) {
            Ok(true) => {
                blocked_count += 1;
                items.push(ShredFilePreflightItem {
                    path: trimmed.to_string(),
                    display_path,
                    size_bytes: 0,
                    volume_label: drive_letter.clone(),
                    drive_letter,
                    media_kind,
                    is_system_drive,
                    allowed: false,
                    block_reason: Some(ShredFileBlockReason::ReparseOrSymlink),
                    block_message: Some("路径上级目录包含符号链接或目录联接，已拒绝".to_string()),
                    warnings: Vec::new(),
                    link_count: None,
                    is_read_only: false,
                    is_compressed_or_encrypted: false,
                });
                continue;
            }
            Ok(false) => {}
            Err(err) => {
                blocked_count += 1;
                items.push(ShredFilePreflightItem {
                    path: trimmed.to_string(),
                    display_path,
                    size_bytes: 0,
                    volume_label: drive_letter.clone(),
                    drive_letter,
                    media_kind,
                    is_system_drive,
                    allowed: false,
                    block_reason: Some(ShredFileBlockReason::InspectError),
                    block_message: Some(format!("校验路径链失败：{err}")),
                    warnings: Vec::new(),
                    link_count: None,
                    is_read_only: false,
                    is_compressed_or_encrypted: false,
                });
                continue;
            }
        }

        match inspect_file_handle_attrs(&fs_path) {
            Err(PlatformInspectError::NotFound(msg)) => {
                blocked_count += 1;
                items.push(ShredFilePreflightItem {
                    path: trimmed.to_string(),
                    display_path,
                    size_bytes: 0,
                    volume_label: drive_letter.clone(),
                    drive_letter,
                    media_kind,
                    is_system_drive,
                    allowed: false,
                    block_reason: Some(ShredFileBlockReason::NotFound),
                    block_message: Some(msg),
                    warnings: Vec::new(),
                    link_count: None,
                    is_read_only: false,
                    is_compressed_or_encrypted: false,
                });
            }
            Err(PlatformInspectError::Other(msg)) => {
                blocked_count += 1;
                items.push(ShredFilePreflightItem {
                    path: trimmed.to_string(),
                    display_path,
                    size_bytes: 0,
                    volume_label: drive_letter.clone(),
                    drive_letter,
                    media_kind,
                    is_system_drive,
                    allowed: false,
                    block_reason: Some(ShredFileBlockReason::InspectError),
                    block_message: Some(msg),
                    warnings: Vec::new(),
                    link_count: None,
                    is_read_only: false,
                    is_compressed_or_encrypted: false,
                });
            }
            Ok(info) => {
                if let Some((reason, msg)) = info.check_blocking_reason() {
                    blocked_count += 1;
                    items.push(ShredFilePreflightItem {
                        path: trimmed.to_string(),
                        display_path,
                        size_bytes: info.size_bytes,
                        volume_label: drive_letter.clone(),
                        drive_letter,
                        media_kind,
                        is_system_drive,
                        allowed: false,
                        block_reason: Some(reason),
                        block_message: Some(msg),
                        warnings: Vec::new(),
                        link_count: Some(info.link_count),
                        is_read_only: info.is_read_only,
                        is_compressed_or_encrypted: info.is_compressed_or_encrypted,
                    });
                } else {
                    let mut warnings = Vec::new();
                    if info.is_read_only {
                        warnings.push("只读文件：粉碎时将临时解除只读属性".to_string());
                    }
                    if info.is_compressed_or_encrypted {
                        warnings.push(
                            "文件启用了压缩/加密属性，覆写可能写入新物理块而不覆盖旧数据块".to_string(),
                        );
                    }
                    allowed_count += 1;
                    total_allowed_bytes = total_allowed_bytes.saturating_add(info.size_bytes);
                    if matches!(media_kind, DiskMediaKind::SsdNvme | DiskMediaKind::SsdSata) {
                        has_ssd_targets = true;
                    } else if media_kind == DiskMediaKind::Unknown {
                        has_unknown_media_targets = true;
                    }
                    if is_system_drive {
                        has_system_drive_targets = true;
                    }
                    items.push(ShredFilePreflightItem {
                        path: trimmed.to_string(),
                        display_path,
                        size_bytes: info.size_bytes,
                        volume_label: drive_letter.clone(),
                        drive_letter,
                        media_kind,
                        is_system_drive,
                        allowed: true,
                        block_reason: None,
                        block_message: None,
                        warnings,
                        link_count: Some(info.link_count),
                        is_read_only: info.is_read_only,
                        is_compressed_or_encrypted: info.is_compressed_or_encrypted,
                    });
                }
            }
        }
    }

    ShredFilesPreflightResult {
        items,
        allowed_count,
        blocked_count,
        total_allowed_bytes,
        has_ssd_targets,
        has_system_drive_targets,
        has_unknown_media_targets,
    }
}

fn is_path_on_system_drive(raw: &str) -> bool {
    #[cfg(windows)]
    {
        let stripped = super::policy::normalize_slashes_for_compare(raw);
        let sys = std::env::var("SystemDrive")
            .ok()
            .and_then(|s| s.trim().bytes().next())
            .map(|b| b.to_ascii_lowercase());
        if let (Some(sys_l), Some(first)) = (sys, stripped.bytes().next()) {
            stripped.as_bytes().get(1) == Some(&b':') && first == sys_l
        } else {
            false
        }
    }
    #[cfg(not(windows))]
    {
        raw.starts_with('/') && !raw.starts_with("/Volumes/")
    }
}

/// Renames `fs_path` inside the same parent directory to a short collision-free `.rs_xxxxxxxx.tmp`
/// name, then unlinks it. Falls back to unlinking `fs_path` directly if renaming fails.
fn rename_short_and_remove(fs_path: &Path) -> Result<(), String> {
    let parent = fs_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| "无法定位文件父目录".to_string())?;

    // Re-check target is still not a symlink/reparse point before rename/unlink.
    let meta = fs::symlink_metadata(fs_path).map_err(|e| format!("删除前复检失败：{e}"))?;
    if is_symlink_or_reparse(&meta) || !meta.is_file() {
        return Err("删除前复检发现目标非普通文件或变为符号链接，已中止".to_string());
    }

    let mut renamed_path: Option<PathBuf> = None;
    for _ in 0..8 {
        let candidate = parent.join(format!(".rs_{}.tmp", random_hex_token(4)));
        if fs::symlink_metadata(&candidate).is_ok() {
            continue;
        }
        match fs::rename(fs_path, &candidate) {
            Ok(()) => {
                renamed_path = Some(candidate);
                break;
            }
            Err(_) => {
                // Retry briefly for transient antivirus/indexer locks.
                std::thread::sleep(Duration::from_millis(25));
                if let Ok(()) = fs::rename(fs_path, &candidate) {
                    renamed_path = Some(candidate);
                    break;
                }
            }
        }
    }

    let target_to_unlink = renamed_path.as_deref().unwrap_or(fs_path);
    let mut last_err = None;
    for attempt in 0..3 {
        match fs::remove_file(target_to_unlink) {
            Ok(()) => return Ok(()),
            Err(err) => {
                last_err = Some(err);
                if attempt < 2 {
                    std::thread::sleep(Duration::from_millis(25));
                }
            }
        }
    }
    Err(format!(
        "移除文件失败：{}",
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "未知错误".to_string())
    ))
}

fn fill_overwrite_buffer(buf: &mut [u8], pass_byte: Option<u8>, rng: &mut ChaCha20Stream) {
    match pass_byte {
        Some(b) => buf.fill(b),
        None => rng.fill_bytes(buf),
    }
}

/// Overwrites an open exclusive file handle across all passes of `mode`, calls `sync_all()`
/// after each pass, truncates to 0 bytes + `sync_all()`.
/// Returns `Ok(bytes_written_last_pass)` or `Err((partially_overwritten, cancelled, message))`.
pub fn overwrite_open_file_handle<F>(
    file: &mut File,
    file_size: u64,
    mode: ShredPassMode,
    buf: &mut [u8],
    rng: &mut ChaCha20Stream,
    cancel_flag: &AtomicBool,
    mut on_chunk: F,
) -> Result<(), (bool, bool, String)>
where
    F: FnMut(usize /* pass_idx_1based */, usize /* total_passes */, u64 /* chunk_bytes */),
{
    let passes = mode.pass_bytes();
    let total_passes = passes.len();
    let mut wrote_any = false;

    for (idx, &pass_byte) in passes.iter().enumerate() {
        let pass_no = idx + 1;
        if cancel_flag.load(Ordering::SeqCst) {
            return Err((wrote_any, true, "任务已取消".to_string()));
        }
        if file_size > 0 {
            file.seek(SeekFrom::Start(0))
                .map_err(|e| (wrote_any, false, format!("文件定位失败：{e}")))?;

            if let Some(b) = pass_byte {
                buf.fill(b);
            }

            let mut remaining = file_size;
            while remaining > 0 {
                if cancel_flag.load(Ordering::SeqCst) {
                    let _ = file.sync_all();
                    return Err((
                        wrote_any,
                        true,
                        "已取消：该文件已部分覆写，原始内容已损坏，未继续删除后续文件".to_string(),
                    ));
                }
                let to_write = (remaining.min(buf.len() as u64)) as usize;
                if pass_byte.is_none() {
                    fill_overwrite_buffer(&mut buf[..to_write], None, rng);
                }
                file.write_all(&buf[..to_write])
                    .map_err(|e| (wrote_any, false, format!("覆写写入失败：{e}")))?;
                wrote_any = true;
                remaining = remaining.saturating_sub(to_write as u64);
                on_chunk(pass_no, total_passes, to_write as u64);
            }
        }
        file.flush()
            .map_err(|e| (wrote_any, false, format!("刷新缓冲失败：{e}")))?;
        file.sync_all()
            .map_err(|e| (wrote_any, false, format!("同步落盘失败：{e}")))?;
    }

    if file_size > 0 {
        file.set_len(0)
            .map_err(|e| (wrote_any, false, format!("截断文件失败：{e}")))?;
        file.sync_all()
            .map_err(|e| (wrote_any, false, format!("截断后同步失败：{e}")))?;
    }
    Ok(())
}

/// Executes file shredding for all requested paths with full policy re-verification,
/// exclusive handle checks, multi-pass overwrite, short random rename, and unlink.
pub fn shred_files_core<F>(
    job_id: u64,
    raw_paths: &[String],
    mode: ShredPassMode,
    app_data_dir: Option<&Path>,
    cancel_flag: &AtomicBool,
    mut on_progress: F,
) -> Result<(ShredFilesReport, Vec<Option<String>>), String>
where
    F: FnMut(&ShredderProgressEvent),
{
    let policy = ShredPolicyContext::new(app_data_dir);
    let mut rng = ChaCha20Stream::from_os_entropy()?;
    let mut buf = vec![0u8; OVERWRITE_BUF_BYTES];
    let start = Instant::now();
    let mut last_emit_ms = 0u64;

    let deduped = dedup_raw_paths(raw_paths);
    let total_files = deduped.len();
    let total_passes = mode.pass_count();
    let mut outcomes = Vec::with_capacity(total_files);
    let mut drive_labels = Vec::with_capacity(total_files);
    let mut succeeded_count = 0usize;
    let mut failed_count = 0usize;
    let mut cancelled_count = 0usize;
    let mut shredded_bytes = 0u64;
    let mut bytes_done_total = 0u64;
    let mut was_cancelled = false;

    // Rough estimate of total overwrite bytes across requested paths (best-effort, non-fatal).
    let mut estimated_total_bytes = 0u64;
    for trimmed in &deduped {
        if let Ok(info) = inspect_file_handle_attrs(&to_exact_fs_path(trimmed)) {
            if info.check_blocking_reason().is_none() {
                estimated_total_bytes = estimated_total_bytes
                    .saturating_add(info.size_bytes.saturating_mul(total_passes as u64));
            }
        }
    }

    on_progress(&ShredderProgressEvent {
        job_id,
        kind: ShredTaskKind::FileShred,
        phase: ShredPhase::Running,
        current_index: 0,
        total_items: total_files,
        current_pass: 0,
        total_passes,
        bytes_done: 0,
        bytes_total: estimated_total_bytes,
        speed_bytes_per_sec: 0,
        elapsed_ms: 0,
        message: Some("正在校验并准备粉碎…".to_string()),
    });

    for (idx, trimmed) in deduped.iter().copied().enumerate() {
        let display = strip_verbatim_prefix(Path::new(trimmed))
            .to_string_lossy()
            .into_owned();
        drive_labels.push(extract_drive_letter_display(Path::new(trimmed)));

        if cancel_flag.load(Ordering::SeqCst) || was_cancelled {
            was_cancelled = true;
            cancelled_count += 1;
            outcomes.push(ShredFileOutcome {
                path: display,
                size_bytes: 0,
                succeeded: false,
                partially_overwritten: false,
                skipped_cancelled: true,
                message: "已取消，未执行".to_string(),
            });
            continue;
        }

        if let Err((_, msg)) = policy.check_path(trimmed) {
            failed_count += 1;
            outcomes.push(ShredFileOutcome {
                path: display,
                size_bytes: 0,
                succeeded: false,
                partially_overwritten: false,
                skipped_cancelled: false,
                message: msg,
            });
            continue;
        }

        let fs_path = to_exact_fs_path(trimmed);
        match has_reparse_ancestor(&fs_path) {
            Ok(true) => {
                failed_count += 1;
                outcomes.push(ShredFileOutcome {
                    path: display,
                    size_bytes: 0,
                    succeeded: false,
                    partially_overwritten: false,
                    skipped_cancelled: false,
                    message: "路径上级目录包含符号链接或目录联接，已拒绝".to_string(),
                });
                continue;
            }
            Ok(false) => {}
            Err(err) => {
                failed_count += 1;
                outcomes.push(ShredFileOutcome {
                    path: display,
                    size_bytes: 0,
                    succeeded: false,
                    partially_overwritten: false,
                    skipped_cancelled: false,
                    message: format!("校验路径链失败：{err}"),
                });
                continue;
            }
        }

        let (mut file, info, cleared_readonly) = match open_file_for_shred_exclusive(&fs_path, true)
        {
            Ok(res) => res,
            Err(msg) => {
                failed_count += 1;
                outcomes.push(ShredFileOutcome {
                    path: display,
                    size_bytes: 0,
                    succeeded: false,
                    partially_overwritten: false,
                    skipped_cancelled: false,
                    message: msg,
                });
                continue;
            }
        };

        let file_size = info.size_bytes;
        let overwrite_res = overwrite_open_file_handle(
            &mut file,
            file_size,
            mode,
            &mut buf,
            &mut rng,
            cancel_flag,
            |pass_no, total_p, chunk_b| {
                bytes_done_total = bytes_done_total.saturating_add(chunk_b);
                let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                if elapsed_ms.saturating_sub(last_emit_ms) >= PROGRESS_THROTTLE_MS {
                    last_emit_ms = elapsed_ms;
                    let speed = bytes_done_total
                        .saturating_mul(1000)
                        .checked_div(elapsed_ms)
                        .unwrap_or(0);
                    on_progress(&ShredderProgressEvent {
                        job_id,
                        kind: ShredTaskKind::FileShred,
                        phase: ShredPhase::Running,
                        current_index: idx + 1,
                        total_items: total_files,
                        current_pass: pass_no,
                        total_passes: total_p,
                        bytes_done: bytes_done_total,
                        bytes_total: estimated_total_bytes.max(bytes_done_total),
                        speed_bytes_per_sec: speed,
                        elapsed_ms,
                        message: None,
                    });
                }
            },
        );

        // Drop exclusive handle BEFORE rename/remove (mandatory on Windows share_mode(0)).
        drop(file);

        match overwrite_res {
            Err((partial, cancelled, msg)) => {
                if !partial && cleared_readonly {
                    restore_readonly_attr(&fs_path);
                }
                if cancelled {
                    was_cancelled = true;
                    cancelled_count += 1;
                } else {
                    failed_count += 1;
                }
                outcomes.push(ShredFileOutcome {
                    path: display,
                    size_bytes: file_size,
                    succeeded: false,
                    partially_overwritten: partial,
                    skipped_cancelled: cancelled,
                    message: msg,
                });
            }
            Ok(()) => match rename_short_and_remove(&fs_path) {
                Ok(()) => {
                    succeeded_count += 1;
                    shredded_bytes = shredded_bytes.saturating_add(file_size);
                    outcomes.push(ShredFileOutcome {
                        path: display,
                        size_bytes: file_size,
                        succeeded: true,
                        partially_overwritten: false,
                        skipped_cancelled: false,
                        message: "已覆写落盘、重命名并移除".to_string(),
                    });
                }
                Err(msg) => {
                    failed_count += 1;
                    outcomes.push(ShredFileOutcome {
                        path: display,
                        size_bytes: file_size,
                        succeeded: false,
                        partially_overwritten: true,
                        skipped_cancelled: false,
                        message: format!("数据已覆写，但移除文件名失败：{msg}"),
                    });
                }
            },
        }
    }

    let phase = if was_cancelled {
        ShredPhase::Cancelled
    } else if succeeded_count == 0 && failed_count > 0 {
        ShredPhase::Failed
    } else {
        ShredPhase::Completed
    };

    let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let speed = bytes_done_total
        .saturating_mul(1000)
        .checked_div(elapsed_ms)
        .unwrap_or(0);

    on_progress(&ShredderProgressEvent {
        job_id,
        kind: ShredTaskKind::FileShred,
        phase,
        current_index: total_files,
        total_items: total_files,
        current_pass: total_passes,
        total_passes,
        bytes_done: bytes_done_total,
        bytes_total: bytes_done_total,
        speed_bytes_per_sec: speed,
        elapsed_ms,
        message: None,
    });

    Ok((
        ShredFilesReport {
            job_id,
            mode,
            phase,
            total_files,
            succeeded_count,
            failed_count,
            cancelled_count,
            shredded_bytes,
            elapsed_ms,
            audit_log_id: None,
            outcomes,
        },
        drive_labels,
    ))
}

/// Resolves and creates a unique `.reposlim_wipe_<run_id>` directory strictly inside one of
/// `candidate_parents` (all verified to reside on the exact target volume).
pub fn create_wipe_dir_in_candidates(
    candidate_parents: &[PathBuf],
    volume_root: &str,
) -> Result<(PathBuf, PathBuf, WipeMarkerPayload), String> {
    let run_id = format!("{}_{}", now_unix_ms(), random_hex_token(4));
    let dir_name = format!("{WIPE_DIR_PREFIX}{run_id}");
    let mut last_err = None;

    for parent in candidate_parents {
        if !parent.exists() {
            if let Err(err) = fs::create_dir_all(parent) {
                last_err = Some(format!("{}：{err}", parent.display()));
                continue;
            }
        }
        if let Ok(true) = has_reparse_ancestor(parent) {
            last_err = Some(format!("候选目录包含符号链接/联接：{}", parent.display()));
            continue;
        }
        let target_dir = parent.join(&dir_name);
        match fs::create_dir(&target_dir) {
            Ok(()) => {
                let marker_path = target_dir.join(WIPE_MARKER_FILENAME);
                let marker = WipeMarkerPayload {
                    magic: WIPE_MARKER_MAGIC.to_string(),
                    run_id: run_id.clone(),
                    volume_root: volume_root.to_string(),
                    created_at_ms: now_unix_ms(),
                };
                let json = serde_json::to_vec(&marker)
                    .map_err(|e| format!("序列化擦除标记失败：{e}"))?;
                let mut f = File::create(&marker_path).map_err(|e| {
                    let _ = fs::remove_dir(&target_dir);
                    format!("创建擦除标记文件失败：{e}")
                })?;
                if let Err(e) = f.write_all(&json).and_then(|()| f.sync_all()) {
                    drop(f);
                    let _ = fs::remove_file(&marker_path);
                    let _ = fs::remove_dir(&target_dir);
                    return Err(format!("写入擦除标记文件失败：{e}"));
                }
                return Ok((target_dir, marker_path, marker));
            }
            Err(err) => {
                last_err = Some(format!("{}：{err}", parent.display()));
            }
        }
    }

    Err(format!(
        "目标卷上未找到当前权限可写的临时目录（严禁跨卷写入）：{}",
        last_err.unwrap_or_else(|| "无可用候选目录".to_string())
    ))
}

/// Core chunked free-space wiping loop parameterized over [`FreeSpaceProbe`] and chunk size.
/// Guarantees dynamic reserve protection, graceful low-space/ENOSPC stop, and RAII cleanup on
/// normal completion, cancellation, I/O error, or panic unwind.
#[allow(clippy::too_many_arguments)]
pub fn wipe_free_space_core<P, F>(
    job_id: u64,
    volume_root: &str,
    mode: ShredPassMode,
    total_bytes: u64,
    initial_free_bytes: u64,
    is_system_drive: bool,
    chunk_max_bytes: u64,
    candidate_parents: &[PathBuf],
    active_slot: Option<Arc<Mutex<Option<PathBuf>>>>,
    probe: &mut P,
    cancel_flag: &AtomicBool,
    mut on_progress: F,
) -> Result<FreeSpaceWipeReport, String>
where
    P: FreeSpaceProbe,
    F: FnMut(&ShredderProgressEvent),
{
    let _guards = WipeRuntimeGuards::acquire();
    let plan = compute_free_space_plan(total_bytes, initial_free_bytes, is_system_drive);
    let effective_chunk_max = chunk_max_bytes.max(1);
    let start = Instant::now();

    if plan.planned_write_bytes == 0 {
        return Ok(FreeSpaceWipeReport {
            job_id,
            volume_root: volume_root.to_string(),
            mode,
            phase: ShredPhase::StoppedLowSpace,
            planned_bytes: 0,
            written_bytes: 0,
            chunks_created: 0,
            chunks_removed: 0,
            final_free_bytes: Some(initial_free_bytes),
            elapsed_ms: 0,
            stop_reason: Some("当前可用空间已低于或等于安全保留余量，无需擦除".to_string()),
            leftover_warning: None,
            audit_log_id: None,
        });
    }

    let (wipe_dir, marker_path, _marker) =
        create_wipe_dir_in_candidates(candidate_parents, volume_root)?;
    let mut dir_guard = WipeDirGuard::new(wipe_dir, marker_path, active_slot);

    let mut rng = ChaCha20Stream::from_os_entropy()?;
    let pass_byte = match mode {
        ShredPassMode::Zero1Pass => Some(0x00),
        // Free-space wipe uses 1 pass even if caller passes ThreePass, avoiding SSD wear spikes.
        ShredPassMode::Random1Pass | ShredPassMode::ThreePass => None,
    };
    let mut buf = vec![0u8; OVERWRITE_BUF_BYTES];
    if let Some(b) = pass_byte {
        buf.fill(b);
    }

    let mut written_bytes = 0u64;
    let mut chunks_created = 0u64;
    let mut last_emit_ms = 0u64;
    let mut final_phase = ShredPhase::Completed;
    let mut stop_reason: Option<String> = None;

    on_progress(&ShredderProgressEvent {
        job_id,
        kind: ShredTaskKind::FreeSpaceWipe,
        phase: ShredPhase::Running,
        current_index: 0,
        total_items: plan.planned_write_bytes.div_ceil(effective_chunk_max) as usize,
        current_pass: 1,
        total_passes: 1,
        bytes_done: 0,
        bytes_total: plan.planned_write_bytes,
        speed_bytes_per_sec: 0,
        elapsed_ms: 0,
        message: Some("正在按安全保留余量分片写入…".to_string()),
    });

    while written_bytes < plan.planned_write_bytes {
        if cancel_flag.load(Ordering::SeqCst) {
            final_phase = ShredPhase::Cancelled;
            stop_reason = Some("已取消空闲空间擦除，正在清理临时分片".to_string());
            break;
        }

        let mut live_free = match probe.query_free_bytes() {
            Ok(f) => f,
            Err(err) => {
                final_phase = ShredPhase::Failed;
                stop_reason = Some(format!("动态复查剩余空间失败，已安全中止：{err}"));
                break;
            }
        };
        if live_free <= plan.reserve_bytes {
            final_phase = ShredPhase::StoppedLowSpace;
            stop_reason = Some("实时剩余空间已触及安全保留余量，已提前收尾".to_string());
            break;
        }

        let chunk_idx = chunks_created;
        let chunk_path = dir_guard.dir().join(format!("chunk_{chunk_idx:06}.tmp"));
        let mut chunk_file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&chunk_path)
        {
            Ok(f) => f,
            Err(err) if is_disk_full_error(&err) => {
                final_phase = ShredPhase::StoppedLowSpace;
                stop_reason = Some("文件系统报告空间已满，已安全收尾并回收临时分片".to_string());
                break;
            }
            Err(err) => {
                final_phase = ShredPhase::Failed;
                stop_reason = Some(format!("创建临时分片失败：{err}"));
                break;
            }
        };
        dir_guard.register_chunk(chunk_path);
        chunks_created = chunks_created.saturating_add(1);

        let mut chunk_written = 0u64;
        let mut since_recheck = 0u64;
        let mut abort_outer = false;

        while chunk_written < effective_chunk_max && written_bytes < plan.planned_write_bytes {
            if cancel_flag.load(Ordering::SeqCst) {
                final_phase = ShredPhase::Cancelled;
                stop_reason = Some("已取消空闲空间擦除，正在清理临时分片".to_string());
                abort_outer = true;
                break;
            }

            let headroom = live_free.saturating_sub(plan.reserve_bytes);
            let interval = recheck_interval_for_headroom(headroom);
            if since_recheck >= interval {
                live_free = match probe.query_free_bytes() {
                    Ok(f) => f,
                    Err(err) => {
                        final_phase = ShredPhase::Failed;
                        stop_reason = Some(format!("动态复查剩余空间失败，已安全中止：{err}"));
                        abort_outer = true;
                        break;
                    }
                };
                since_recheck = 0;
            }

            let step = compute_live_step_bytes(
                live_free,
                plan.reserve_bytes,
                plan.planned_write_bytes.saturating_sub(written_bytes),
                effective_chunk_max.saturating_sub(chunk_written),
                buf.len(),
            );
            if step == 0 {
                final_phase = ShredPhase::StoppedLowSpace;
                stop_reason = Some("实时剩余空间已触及安全保留余量，已提前收尾".to_string());
                abort_outer = true;
                break;
            }

            if pass_byte.is_none() {
                rng.fill_bytes(&mut buf[..step]);
            }
            if let Err(err) = chunk_file.write_all(&buf[..step]) {
                if is_disk_full_error(&err) {
                    final_phase = ShredPhase::StoppedLowSpace;
                    stop_reason =
                        Some("文件系统报告空间已满，已安全收尾并回收临时分片".to_string());
                } else {
                    final_phase = ShredPhase::Failed;
                    stop_reason = Some(format!("写入临时分片失败：{err}"));
                }
                abort_outer = true;
                break;
            }

            let step_u64 = step as u64;
            chunk_written = chunk_written.saturating_add(step_u64);
            written_bytes = written_bytes.saturating_add(step_u64);
            since_recheck = since_recheck.saturating_add(step_u64);
            live_free = live_free.saturating_sub(step_u64);

            let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
            if elapsed_ms.saturating_sub(last_emit_ms) >= PROGRESS_THROTTLE_MS {
                last_emit_ms = elapsed_ms;
                let speed = written_bytes
                    .saturating_mul(1000)
                    .checked_div(elapsed_ms)
                    .unwrap_or(0);
                on_progress(&ShredderProgressEvent {
                    job_id,
                    kind: ShredTaskKind::FreeSpaceWipe,
                    phase: ShredPhase::Running,
                    current_index: chunks_created as usize,
                    total_items: plan.planned_write_bytes.div_ceil(effective_chunk_max) as usize,
                    current_pass: 1,
                    total_passes: 1,
                    bytes_done: written_bytes,
                    bytes_total: plan.planned_write_bytes,
                    speed_bytes_per_sec: speed,
                    elapsed_ms,
                    message: None,
                });
            }
        }

        let _ = chunk_file.flush();
        let _ = chunk_file.sync_all();
        drop(chunk_file);

        if abort_outer {
            break;
        }
    }

    let (chunks_removed, leftover_warning) = dir_guard.cleanup_now();
    let final_free_bytes = probe.query_free_bytes().ok();
    let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let speed = written_bytes
        .saturating_mul(1000)
        .checked_div(elapsed_ms)
        .unwrap_or(0);

    on_progress(&ShredderProgressEvent {
        job_id,
        kind: ShredTaskKind::FreeSpaceWipe,
        phase: final_phase,
        current_index: chunks_created as usize,
        total_items: plan.planned_write_bytes.div_ceil(effective_chunk_max) as usize,
        current_pass: 1,
        total_passes: 1,
        bytes_done: written_bytes,
        bytes_total: plan.planned_write_bytes,
        speed_bytes_per_sec: speed,
        elapsed_ms,
        message: stop_reason.clone(),
    });

    Ok(FreeSpaceWipeReport {
        job_id,
        volume_root: volume_root.to_string(),
        mode,
        phase: final_phase,
        planned_bytes: plan.planned_write_bytes,
        written_bytes,
        chunks_created,
        chunks_removed,
        final_free_bytes,
        elapsed_ms,
        stop_reason,
        leftover_warning,
        audit_log_id: None,
    })
}

fn read_verified_marker(dir: &Path) -> Option<WipeMarkerPayload> {
    let dir_meta = fs::symlink_metadata(dir).ok()?;
    if is_symlink_or_reparse(&dir_meta) || !dir_meta.is_dir() {
        return None;
    }
    if matches!(has_reparse_ancestor(dir), Ok(true) | Err(_)) {
        return None;
    }
    let marker_path = dir.join(WIPE_MARKER_FILENAME);
    let marker_meta = fs::symlink_metadata(&marker_path).ok()?;
    if is_symlink_or_reparse(&marker_meta) || !marker_meta.is_file() || marker_meta.len() > 8192 {
        return None;
    }
    let raw = fs::read_to_string(&marker_path).ok()?;
    let payload: WipeMarkerPayload = serde_json::from_str(&raw).ok()?;
    if payload.magic != WIPE_MARKER_MAGIC {
        return None;
    }
    Some(payload)
}

/// Scans `parent_dirs` for verified RepoSlim wipe leftover directories (`.reposlim_wipe_*`
/// containing a valid magic marker), excluding `active_dir` if a wipe is running.
pub fn detect_leftovers_in_parents(
    parent_dirs: &[PathBuf],
    active_dir: Option<&Path>,
) -> Vec<WipeLeftoverEntry> {
    let mut found = Vec::new();
    let mut seen_dirs = std::collections::HashSet::new();

    for parent in parent_dirs {
        let Ok(rd) = fs::read_dir(parent) else {
            continue;
        };
        for entry in rd.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if !name_str.starts_with(WIPE_DIR_PREFIX) {
                continue;
            }
            let dir_path = entry.path();
            if active_dir == Some(dir_path.as_path()) {
                continue;
            }
            let canon_key = super::policy::normalize_slashes_for_compare(
                &dir_path.to_string_lossy(),
            );
            if !seen_dirs.insert(canon_key) {
                continue;
            }
            let Some(marker) = read_verified_marker(&dir_path) else {
                continue;
            };
            let mut chunk_count = 0u64;
            let mut total_bytes = 0u64;
            if let Ok(children) = fs::read_dir(&dir_path) {
                for child in children.flatten() {
                    let cname = child.file_name();
                    let Some(cstr) = cname.to_str() else {
                        continue;
                    };
                    if !is_valid_wipe_chunk_name(cstr) {
                        continue;
                    }
                    if let Ok(meta) = fs::symlink_metadata(child.path()) {
                        if !is_symlink_or_reparse(&meta) && meta.is_file() {
                            chunk_count = chunk_count.saturating_add(1);
                            total_bytes = total_bytes.saturating_add(meta.len());
                        }
                    }
                }
            }
            found.push(WipeLeftoverEntry {
                dir_path: strip_verbatim_prefix(&dir_path).to_string_lossy().into_owned(),
                volume_root: marker.volume_root,
                run_id: marker.run_id,
                created_at_ms: marker.created_at_ms,
                chunk_count,
                total_bytes,
            });
        }
    }
    found
}

/// Safely cleans a single verified leftover directory by removing ONLY direct regular
/// non-reparse `chunk_XXXXXX.tmp` files and the marker file, then calling `fs::remove_dir`
/// (NEVER `remove_dir_all`). Foreign entries are skipped and reported.
pub fn cleanup_leftover_dir_safe(dir_path: &Path) -> WipeLeftoverCleanupResult {
    let mut res = WipeLeftoverCleanupResult {
        cleaned_dirs: 0,
        cleaned_files: 0,
        reclaimed_bytes: 0,
        skipped_entries: Vec::new(),
        errors: Vec::new(),
    };

    if read_verified_marker(dir_path).is_none() {
        res.errors.push(format!(
            "跳过未通过标记校验的目录：{}",
            strip_verbatim_prefix(dir_path).display()
        ));
        return res;
    }

    let entries = match fs::read_dir(dir_path) {
        Ok(rd) => rd,
        Err(err) => {
            res.errors.push(format!("读取残留目录失败：{err}"));
            return res;
        }
    };

    let mut had_foreign = false;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let child_path = entry.path();
        let Some(name_str) = name.to_str() else {
            had_foreign = true;
            res.skipped_entries.push("非 UTF-8 条目".to_string());
            continue;
        };
        if !is_allowed_wipe_dir_file(name_str) {
            had_foreign = true;
            res.skipped_entries.push(name_str.to_string());
            continue;
        }
        let meta = match fs::symlink_metadata(&child_path) {
            Ok(m) => m,
            Err(err) => {
                res.errors.push(format!("检查残留文件失败（{name_str}）：{err}"));
                continue;
            }
        };
        if is_symlink_or_reparse(&meta) || !meta.is_file() {
            had_foreign = true;
            res.skipped_entries.push(name_str.to_string());
            continue;
        }
        if is_valid_wipe_chunk_name(name_str) {
            let size = meta.len();
            match fs::remove_file(&child_path) {
                Ok(()) => {
                    res.cleaned_files = res.cleaned_files.saturating_add(1);
                    res.reclaimed_bytes = res.reclaimed_bytes.saturating_add(size);
                }
                Err(err) => {
                    res.errors.push(format!("移除残留文件失败（{name_str}）：{err}"));
                }
            }
        } else {
            // Defer removing `.reposlim_wipe_marker.json` until foreign entries are checked.
            continue;
        }
    }

    if !had_foreign && res.errors.is_empty() {
        let marker_path = dir_path.join(WIPE_MARKER_FILENAME);
        if let Err(err) = safe_unlink_regular(&marker_path) {
            if marker_path.exists() {
                res.errors.push(format!("移除标记文件失败：{err}"));
            }
        }
        if res.errors.is_empty() {
            match fs::remove_dir(dir_path) {
                Ok(()) => res.cleaned_dirs = 1,
                Err(err) => res.errors.push(format!("移除空残留目录失败：{err}")),
            }
        }
    } else if had_foreign {
        res.errors
            .push("目录内包含非 RepoSlim 擦除文件，已保留目录与标记以免误删用户数据".to_string());
    }

    res
}

/// Collects all known probe parent directories across eligible fixed drives + AppData + Temp.
pub fn collect_all_leftover_parent_dirs(app_data_dir: Option<&Path>) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    for vol in super::platform::list_wipe_candidate_volumes(app_data_dir) {
        if vol.eligible {
            for p in candidate_wipe_parent_dirs(&vol.volume_root, app_data_dir) {
                if !dirs.contains(&p) {
                    dirs.push(p);
                }
            }
        }
    }
    if let Some(ad) = app_data_dir {
        let scratch = ad.join("wipe_scratch");
        if !dirs.contains(&scratch) {
            dirs.push(scratch);
        }
    }
    let tmp = std::env::temp_dir();
    if !dirs.contains(&tmp) {
        dirs.push(tmp);
    }
    dirs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dedup_preserves_trailing_space_paths_without_mutating() {
        let input = vec![
            "/tmp/report.txt ".to_string(),
            "/tmp/report.txt".to_string(),
            "   ".to_string(),
            "".to_string(),
        ];
        for win in [false, true] {
            let out = dedup_raw_paths_with_mode(&input, win);
            assert_eq!(out, vec!["/tmp/report.txt ", "/tmp/report.txt"]);
        }
    }

    #[test]
    fn dedup_unix_mode_preserves_case_and_backslashes() {
        let unix_input = vec![
            "/tmp/Sample.bin".to_string(),
            "/tmp/sample.bin".to_string(),
            r"/tmp/a\b.txt".to_string(),
            "/tmp/a/b.txt".to_string(),
        ];
        let unix_out = dedup_raw_paths_with_mode(&unix_input, false);
        assert_eq!(unix_out.len(), 4);

        let win_input = vec![
            r"D:\Dir\Sample.bin".to_string(),
            "d:/dir/sample.bin".to_string(),
            r"\\?\D:\Dir\Sample.bin".to_string(),
        ];
        let win_out = dedup_raw_paths_with_mode(&win_input, true);
        assert_eq!(win_out, vec![r"D:\Dir\Sample.bin"]);
    }

    #[test]
    fn preflight_does_not_rewrite_trailing_space_path_to_sibling() {
        let tmp = tempfile::TempDir::new().unwrap();
        let sibling = tmp.path().join("report.txt");
        fs::write(&sibling, b"do-not-match").unwrap();
        let trailing = format!("{} ", sibling.to_string_lossy());
        let res = preflight_shred_files_core(std::slice::from_ref(&trailing), None);
        assert_eq!(res.items.len(), 1);
        assert_eq!(res.items[0].path, trailing);
        assert!(!res.items[0].allowed);
    }
}
