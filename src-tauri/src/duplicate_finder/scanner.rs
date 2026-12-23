//! 3-stage funnel duplicate file scanner:
//! 1. Exact byte size grouping + hardlink physical identity deduplication
//! 2. Head 4KB + middle 4KB + tail 4KB partial SHA-256 fingerprint (single-pass full hash <= 64KB)
//! 3. Parallel streaming full-file SHA-256 verification with reusable 256 KiB buffers

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Instant, UNIX_EPOCH};

use rayon::prelude::*;
use sha2::{Digest, Sha256};

use super::safety::{
    classify_duplicate_groups, is_runtime_component_ext, DuplicateSafetyTier, SoftwareDirContext,
};
use super::{
    comparable_path_key, hex_lower, is_allowed_scan_root, DuplicateFileEntry, DuplicateGroup,
    DuplicateScanPhase, DuplicateScanProgress, DuplicateScanRequest, DuplicateScanResult,
    ForbiddenContext, DEFAULT_MIN_SIZE_BYTES,
};
use crate::fs_browser;
use crate::migrator::path_is_same_or_descendant;
use crate::rules::path_norm::{entry_symlink_metadata, has_reparse_ancestor};
use crate::rules::{is_symlink_or_reparse, strip_verbatim_prefix, to_fs_path};

const PARTIAL_SAMPLE_BYTES: usize = 4096;
const SINGLE_PASS_FULL_HASH_MAX_BYTES: u64 = 64 * 1024;
const FULL_HASH_BUF_BYTES: usize = 256 * 1024;
const PROGRESS_THROTTLE_MS: u64 = 150;
const MAX_SCAN_DEPTH: usize = 256;

const DEFAULT_DEV_DIRS: &[&str] = &[".git", "node_modules", "target"];

/// Unique physical file identifier on the underlying volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct PhysicalFileId {
    pub(crate) volume_id: u64,
    pub(crate) file_id: u64,
}

/// Queries the underlying physical file identity so hardlinks pointing to the same data
/// are never misclassified as reclaimable duplicate files.
pub(crate) fn query_physical_file_id(fs_path: &Path) -> Option<PhysicalFileId> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE,
            FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
        };

        let wide: Vec<u16> = fs_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        // SAFETY: `wide` is NUL-terminated for the call; handle is always closed if valid.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return None;
        }

        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: `handle` is open and valid; `info` is properly aligned and initialized.
        let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
        unsafe {
            CloseHandle(handle);
        }
        if ok == 0 {
            return None;
        }

        let file_id = ((info.nFileIndexHigh as u64) << 32) | (info.nFileIndexLow as u64);
        if info.dwVolumeSerialNumber == 0 && file_id == 0 {
            return None;
        }
        Some(PhysicalFileId {
            volume_id: info.dwVolumeSerialNumber as u64,
            file_id,
        })
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::symlink_metadata(fs_path).ok()?;
        Some(PhysicalFileId {
            volume_id: meta.dev(),
            file_id: meta.ino(),
        })
    }
    #[cfg(all(not(windows), not(unix)))]
    {
        let _ = fs_path;
        None
    }
}

fn is_cloud_placeholder(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        crate::migrator::preflight::has_cloud_placeholder_attributes(meta.file_attributes())
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        false
    }
}

fn is_dev_dir_name(name: &str) -> bool {
    DEFAULT_DEV_DIRS
        .iter()
        .any(|d| name.eq_ignore_ascii_case(d))
}

fn normalize_ignore_extensions(raw: Option<&[String]>) -> HashSet<String> {
    raw.unwrap_or(&[])
        .iter()
        .map(|s| s.trim().trim_start_matches('.').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

fn normalize_ignore_dirs(raw: Option<&[String]>) -> HashSet<String> {
    raw.unwrap_or(&[])
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

fn file_extension_lower(path: &Path) -> String {
    path.extension()
        .and_then(|ext| ext.to_str())
        .map(|ext| ext.to_ascii_lowercase())
        .unwrap_or_default()
}

fn metadata_modified_ms(meta: &fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

fn open_sequential_read(fs_path: &Path) -> std::io::Result<File> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_SEQUENTIAL_SCAN;
        OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_SEQUENTIAL_SCAN)
            .open(fs_path)
    }
    #[cfg(not(windows))]
    {
        OpenOptions::new().read(true).open(fs_path)
    }
}

fn sha256_to_array(hasher: Sha256) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    out
}

struct PartialHashOutcome {
    partial: [u8; 32],
    full_hex: Option<String>,
}

/// Computes a fast head-4KB + middle-4KB + tail-4KB partial SHA-256 fingerprint.
/// For small/medium files (<= 64KB), reads the entire file once sequentially and computes
/// the exact full-file SHA-256 in a single pass so Stage 3 skips re-opening the file.
fn compute_partial_hash(
    fs_path: &Path,
    size_bytes: u64,
    single_pass_buf: &mut [u8],
) -> std::io::Result<PartialHashOutcome> {
    if size_bytes <= SINGLE_PASS_FULL_HASH_MAX_BYTES {
        let mut file = open_sequential_read(fs_path)?;
        let mut full_hasher = Sha256::new();
        loop {
            let n = file.read(single_pass_buf)?;
            if n == 0 {
                break;
            }
            full_hasher.update(&single_pass_buf[..n]);
        }
        let digest = sha256_to_array(full_hasher);
        Ok(PartialHashOutcome {
            partial: digest,
            full_hex: Some(hex_lower(&digest)),
        })
    } else {
        let mut file = File::open(fs_path)?;
        let mut partial_hasher = Sha256::new();
        partial_hasher.update(size_bytes.to_le_bytes());

        let mut sample = [0u8; PARTIAL_SAMPLE_BYTES];
        file.read_exact(&mut sample)?;
        partial_hasher.update(sample);

        let mid_offset = (size_bytes / 2).saturating_sub((PARTIAL_SAMPLE_BYTES / 2) as u64);
        file.seek(SeekFrom::Start(mid_offset))?;
        file.read_exact(&mut sample)?;
        partial_hasher.update(sample);

        let tail_offset = size_bytes - PARTIAL_SAMPLE_BYTES as u64;
        file.seek(SeekFrom::Start(tail_offset))?;
        file.read_exact(&mut sample)?;
        partial_hasher.update(sample);

        Ok(PartialHashOutcome {
            partial: sha256_to_array(partial_hasher),
            full_hex: None,
        })
    }
}

/// Streaming full-file SHA-256 helper reusing a caller-supplied read buffer.
fn compute_full_sha256_with_buf(
    fs_path: &Path,
    cancel_flag: Option<&AtomicBool>,
    buf: &mut [u8],
) -> std::io::Result<Option<String>> {
    let mut file = open_sequential_read(fs_path)?;
    let mut hasher = Sha256::new();

    loop {
        if let Some(flag) = cancel_flag {
            if flag.load(Ordering::Relaxed) {
                return Ok(None);
            }
        }
        let n = file.read(buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }

    Ok(Some(hex_lower(&sha256_to_array(hasher))))
}

/// Computes a streaming full-file SHA-256 hex digest, returning `Ok(None)` if cancelled mid-stream.
pub(crate) fn compute_full_sha256(
    fs_path: &Path,
    cancel_flag: Option<&AtomicBool>,
) -> std::io::Result<Option<String>> {
    let mut buf = vec![0u8; FULL_HASH_BUF_BYTES];
    compute_full_sha256_with_buf(fs_path, cancel_flag, &mut buf)
}

#[derive(Clone)]
struct CandidateFile {
    fs_path: PathBuf,
    size_bytes: u64,
    modified_ms: i64,
}

fn candidate_display_path(fs_path: &Path) -> String {
    strip_verbatim_prefix(fs_path)
        .to_string_lossy()
        .into_owned()
}

fn validate_and_dedup_roots(
    raw_roots: &[String],
    app_data_dir: Option<&Path>,
) -> Result<Vec<PathBuf>, String> {
    if raw_roots.is_empty() {
        return Err("请至少选择一个扫描目录".to_string());
    }

    let mut validated: Vec<PathBuf> = Vec::new();
    for raw in raw_roots {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resolved =
            if trimmed == "~" || trimmed.starts_with("~/") || trimmed.starts_with(r"~\") {
                fs_browser::resolve_user_path(trimmed)?
            } else {
                PathBuf::from(trimmed)
            };

        let fs_root = to_fs_path(&resolved);
        let display_root = strip_verbatim_prefix(&fs_root);

        if !is_allowed_scan_root(&fs_root, app_data_dir) {
            return Err(format!(
                "路径属于受保护的系统或敏感目录，禁止扫描：{}",
                display_root.display()
            ));
        }

        match has_reparse_ancestor(&fs_root) {
            Ok(true) => {
                return Err(format!(
                    "扫描根目录或其上级目录为符号链接/目录联接，已拒绝：{}",
                    display_root.display()
                ));
            }
            Ok(false) => {}
            Err(err) => {
                return Err(format!(
                    "无法校验扫描根目录（{}）：{err}",
                    display_root.display()
                ));
            }
        }

        let meta = fs::symlink_metadata(&fs_root).map_err(|err| {
            format!(
                "扫描根目录不存在或无法访问（{}）：{err}",
                display_root.display()
            )
        })?;
        if is_symlink_or_reparse(&meta) {
            return Err(format!(
                "扫描根目录为符号链接或目录联接，已拒绝：{}",
                display_root.display()
            ));
        }
        if !meta.is_dir() {
            return Err(format!(
                "扫描路径不是有效文件夹：{}",
                display_root.display()
            ));
        }

        validated.push(fs_root);
    }

    if validated.is_empty() {
        return Err("请至少选择一个有效扫描目录".to_string());
    }

    // Deduplicate identical or nested child roots so files are never scanned twice.
    validated.sort_by_key(|p| comparable_path_key(p).len());
    let mut deduped: Vec<PathBuf> = Vec::new();
    for root in validated {
        if deduped
            .iter()
            .any(|existing| path_is_same_or_descendant(&root, existing))
        {
            continue;
        }
        deduped.push(root);
    }

    Ok(deduped)
}

fn cancelled_result(
    roots: Vec<String>,
    scanned_files: u64,
    skipped_count: u64,
    hardlink_deduped_count: u64,
    started_at: Instant,
) -> DuplicateScanResult {
    DuplicateScanResult {
        roots,
        groups: Vec::new(),
        total_groups: 0,
        total_duplicate_files: 0,
        total_reclaimable_bytes: 0,
        scanned_files,
        skipped_count,
        hardlink_deduped_count,
        hidden_protected_groups: 0,
        cancelled: true,
        elapsed_ms: started_at.elapsed().as_millis() as u64,
    }
}

fn build_file_entry(cand: &CandidateFile) -> DuplicateFileEntry {
    let display_path = candidate_display_path(&cand.fs_path);
    let p = Path::new(&display_path);
    let name = p
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| display_path.clone());
    let parent_dir = p
        .parent()
        .map(|d| d.to_string_lossy().into_owned())
        .unwrap_or_default();
    let extension = file_extension_lower(p);

    DuplicateFileEntry {
        path: display_path,
        name,
        parent_dir,
        extension,
        size_bytes: cand.size_bytes,
        modified_ms: cand.modified_ms,
        safety_tier: DuplicateSafetyTier::Safe,
        safety_reason: None,
    }
}

struct TraversalContext<'a, F> {
    cancel_flag: &'a AtomicBool,
    forbidden: &'a ForbiddenContext,
    software_ctx: &'a SoftwareDirContext,
    min_size_bytes: u64,
    skip_dev_dirs: bool,
    skip_software_dirs: bool,
    ignore_exts: &'a HashSet<String>,
    ignore_dirs: &'a HashSet<String>,
    scanned_files: &'a AtomicU64,
    skipped_count: &'a AtomicU64,
    progress_gate: &'a Mutex<Instant>,
    progress_cb: &'a Mutex<&'a mut F>,
}

fn scan_dir_dup_par<F>(
    dir_path: &Path,
    depth: usize,
    ctx: &TraversalContext<'_, F>,
) -> Vec<CandidateFile>
where
    F: FnMut(DuplicateScanProgress) + Send,
{
    if ctx.cancel_flag.load(Ordering::Relaxed) {
        return Vec::new();
    }

    let entries = match fs::read_dir(dir_path) {
        Ok(iter) => iter,
        Err(_) => {
            ctx.skipped_count.fetch_add(1, Ordering::Relaxed);
            return Vec::new();
        }
    };

    let mut candidates = Vec::new();
    let mut subdirs = Vec::new();
    let mut local_scanned = 0u64;
    let mut local_skipped = 0u64;

    for entry_res in entries {
        if ctx.cancel_flag.load(Ordering::Relaxed) {
            break;
        }
        let entry = match entry_res {
            Ok(e) => e,
            Err(_) => {
                local_skipped += 1;
                continue;
            }
        };

        let meta = match entry_symlink_metadata(&entry) {
            Ok(m) => m,
            Err(_) => {
                local_skipped += 1;
                continue;
            }
        };

        if is_symlink_or_reparse(&meta) {
            local_skipped += 1;
            continue;
        }

        if meta.is_dir() {
            if depth >= MAX_SCAN_DEPTH {
                local_skipped += 1;
                continue;
            }
            let child_path = entry.path();
            if ctx.forbidden.is_forbidden_dir(&child_path) {
                local_skipped += 1;
                continue;
            }
            let dir_name = entry.file_name().to_string_lossy().into_owned();
            if ctx.skip_dev_dirs && is_dev_dir_name(&dir_name) {
                local_skipped += 1;
                continue;
            }
            if ctx.skip_software_dirs && ctx.software_ctx.should_skip_dir_on_scan(&child_path) {
                local_skipped += 1;
                continue;
            }
            if ctx.ignore_dirs.contains(&dir_name.to_ascii_lowercase()) {
                local_skipped += 1;
                continue;
            }
            subdirs.push(child_path);
            continue;
        }

        if !meta.is_file() {
            continue;
        }

        if is_cloud_placeholder(&meta) {
            local_skipped += 1;
            continue;
        }

        let file_name = entry.file_name();
        if ForbiddenContext::is_forbidden_file_name(&file_name) {
            local_skipped += 1;
            continue;
        }

        local_scanned += 1;
        let size = meta.len();
        if size == 0 || size < ctx.min_size_bytes {
            continue;
        }

        let child_path = entry.path();
        let ext_lower = file_extension_lower(&child_path);
        if ctx.skip_software_dirs && is_runtime_component_ext(&ext_lower) {
            local_skipped += 1;
            continue;
        }
        if !ctx.ignore_exts.is_empty() && ctx.ignore_exts.contains(&ext_lower) {
            continue;
        }

        if let Ok(mut last) = ctx.progress_gate.try_lock() {
            if last.elapsed().as_millis() as u64 >= PROGRESS_THROTTLE_MS {
                *last = Instant::now();
                let scanned_now = ctx
                    .scanned_files
                    .load(Ordering::Relaxed)
                    .saturating_add(local_scanned);
                let skipped_now = ctx
                    .skipped_count
                    .load(Ordering::Relaxed)
                    .saturating_add(local_skipped);
                if let Ok(mut cb) = ctx.progress_cb.try_lock() {
                    cb(DuplicateScanProgress {
                        phase: DuplicateScanPhase::Traversing,
                        scanned_files: scanned_now,
                        candidate_files: 0,
                        matched_groups: 0,
                        skipped_count: skipped_now,
                        current_path: candidate_display_path(&child_path),
                    });
                }
            }
        }

        candidates.push(CandidateFile {
            fs_path: child_path,
            size_bytes: size,
            modified_ms: metadata_modified_ms(&meta),
        });
    }

    if local_scanned > 0 {
        ctx.scanned_files.fetch_add(local_scanned, Ordering::Relaxed);
    }
    if local_skipped > 0 {
        ctx.skipped_count.fetch_add(local_skipped, Ordering::Relaxed);
    }

    if !subdirs.is_empty() && !ctx.cancel_flag.load(Ordering::Relaxed) {
        let mut sub_cands: Vec<CandidateFile> = if subdirs.len() == 1 {
            scan_dir_dup_par(&subdirs[0], depth + 1, ctx)
        } else {
            subdirs
                .into_par_iter()
                .flat_map(|sub| scan_dir_dup_par(&sub, depth + 1, ctx))
                .collect()
        };
        candidates.append(&mut sub_cands);
    }

    candidates
}

/// Runs the 3-stage duplicate scan across `request.roots` with optional progress callback.
pub fn scan_duplicate_files_with_progress<F>(
    request: &DuplicateScanRequest,
    cancel_flag: &AtomicBool,
    app_data_dir: Option<&Path>,
    mut on_progress: F,
) -> Result<DuplicateScanResult, String>
where
    F: FnMut(DuplicateScanProgress) + Send,
{
    let started_at = Instant::now();
    let roots = validate_and_dedup_roots(&request.roots, app_data_dir)?;
    let display_roots: Vec<String> = roots
        .iter()
        .map(|p| strip_verbatim_prefix(p).to_string_lossy().into_owned())
        .collect();

    let min_size_bytes = request.min_size_bytes.unwrap_or(DEFAULT_MIN_SIZE_BYTES);
    let skip_dev_dirs = request.skip_dev_dirs.unwrap_or(true);
    let skip_software_dirs = request.skip_software_dirs.unwrap_or(true);
    let ignore_exts = normalize_ignore_extensions(request.ignore_extensions.as_deref());
    let ignore_dirs = normalize_ignore_dirs(request.ignore_dirs.as_deref());
    let forbidden = ForbiddenContext::new(app_data_dir);
    let software_ctx = SoftwareDirContext::new(app_data_dir);

    let scanned_atomic = AtomicU64::new(0);
    let skipped_atomic = AtomicU64::new(0);
    let progress_gate = Mutex::new(Instant::now());
    let progress_cb = Mutex::new(&mut on_progress);

    // ------------------------------------------------------------------
    // Traversal + Stage 1: Parallel no-follow scan + exact byte size bucketing.
    // ------------------------------------------------------------------
    let t_ctx = TraversalContext {
        cancel_flag,
        forbidden: &forbidden,
        software_ctx: &software_ctx,
        min_size_bytes,
        skip_dev_dirs,
        skip_software_dirs,
        ignore_exts: &ignore_exts,
        ignore_dirs: &ignore_dirs,
        scanned_files: &scanned_atomic,
        skipped_count: &skipped_atomic,
        progress_gate: &progress_gate,
        progress_cb: &progress_cb,
    };

    let all_candidates: Vec<CandidateFile> = if roots.len() == 1 {
        scan_dir_dup_par(&roots[0], 0, &t_ctx)
    } else {
        roots
            .par_iter()
            .flat_map(|r| scan_dir_dup_par(r, 0, &t_ctx))
            .collect()
    };

    let scanned_files = scanned_atomic.load(Ordering::Relaxed);
    let skipped_count = skipped_atomic.load(Ordering::Relaxed);
    if cancel_flag.load(Ordering::Relaxed) {
        return Ok(cancelled_result(
            display_roots,
            scanned_files,
            skipped_count,
            0,
            started_at,
        ));
    }

    let mut size_buckets: HashMap<u64, Vec<CandidateFile>> = HashMap::new();
    for cand in all_candidates {
        size_buckets.entry(cand.size_bytes).or_default().push(cand);
    }

    // Drop unique sizes, then deduplicate path aliases and hardlinks in parallel across buckets.
    let candidate_buckets: Vec<Vec<CandidateFile>> = size_buckets
        .into_values()
        .filter(|b| b.len() >= 2)
        .collect();
    let hardlink_deduped_atomic = AtomicU64::new(0);
    let stage1_candidates: Vec<CandidateFile> = candidate_buckets
        .into_par_iter()
        .flat_map(|bucket| {
            let mut seen_paths: HashSet<String> = HashSet::with_capacity(bucket.len());
            let mut seen_phys: HashSet<PhysicalFileId> = HashSet::with_capacity(bucket.len());
            let mut unique_items: Vec<CandidateFile> = Vec::with_capacity(bucket.len());
            let mut local_dedup = 0u64;

            for item in bucket {
                let key = comparable_path_key(&item.fs_path);
                if !seen_paths.insert(key) {
                    continue;
                }
                if let Some(pid) = query_physical_file_id(&item.fs_path) {
                    if !seen_phys.insert(pid) {
                        local_dedup += 1;
                        continue;
                    }
                }
                unique_items.push(item);
            }

            if local_dedup > 0 {
                hardlink_deduped_atomic.fetch_add(local_dedup, Ordering::Relaxed);
            }
            if unique_items.len() >= 2 {
                unique_items
            } else {
                Vec::new()
            }
        })
        .collect();
    let hardlink_deduped_count = hardlink_deduped_atomic.load(Ordering::Relaxed);

    if cancel_flag.load(Ordering::Relaxed) {
        return Ok(cancelled_result(
            display_roots,
            scanned_files,
            skipped_count,
            hardlink_deduped_count,
            started_at,
        ));
    }

    // ------------------------------------------------------------------
    // Stage 2: Partial fingerprint (head 4KB + tail 4KB SHA-256; single-pass for <= 8KB).
    // ------------------------------------------------------------------
    let stage1_total = stage1_candidates.len() as u64;
    if let Ok(mut cb) = progress_cb.lock() {
        cb(DuplicateScanProgress {
            phase: DuplicateScanPhase::PartialHashing,
            scanned_files,
            candidate_files: stage1_total,
            matched_groups: 0,
            skipped_count,
            current_path: String::new(),
        });
    }

    let partial_results: Vec<Option<(PartialHashOutcome, CandidateFile)>> = stage1_candidates
        .into_par_iter()
        .map_init(
            || vec![0u8; SINGLE_PASS_FULL_HASH_MAX_BYTES as usize],
            |buf, cand| {
                if cancel_flag.load(Ordering::Relaxed) {
                    return None;
                }
                match compute_partial_hash(&cand.fs_path, cand.size_bytes, buf) {
                    Ok(outcome) => {
                        if let Ok(mut last) = progress_gate.try_lock() {
                            if last.elapsed().as_millis() as u64 >= PROGRESS_THROTTLE_MS {
                                *last = Instant::now();
                                if let Ok(mut cb) = progress_cb.try_lock() {
                                    cb(DuplicateScanProgress {
                                        phase: DuplicateScanPhase::PartialHashing,
                                        scanned_files,
                                        candidate_files: stage1_total,
                                        matched_groups: 0,
                                        skipped_count: skipped_atomic.load(Ordering::Relaxed),
                                        current_path: candidate_display_path(&cand.fs_path),
                                    });
                                }
                            }
                        }
                        Some((outcome, cand))
                    }
                    Err(_) => {
                        skipped_atomic.fetch_add(1, Ordering::Relaxed);
                        None
                    }
                }
            },
        )
        .collect();

    if cancel_flag.load(Ordering::Relaxed) {
        return Ok(cancelled_result(
            display_roots,
            scanned_files,
            skipped_atomic.load(Ordering::Relaxed),
            hardlink_deduped_count,
            started_at,
        ));
    }

    type PartialBucketMap = HashMap<(u64, [u8; 32]), Vec<(Option<String>, CandidateFile)>>;
    let mut partial_buckets: PartialBucketMap = HashMap::new();
    for (outcome, cand) in partial_results.into_iter().flatten() {
        partial_buckets
            .entry((cand.size_bytes, outcome.partial))
            .or_default()
            .push((outcome.full_hex, cand));
    }

    let mut stage2_candidates: Vec<(Option<String>, CandidateFile)> = Vec::new();
    for (_key, bucket) in partial_buckets {
        if bucket.len() >= 2 {
            stage2_candidates.extend(bucket);
        }
    }

    // ------------------------------------------------------------------
    // Stage 3: Full-file streaming SHA-256 verification (reuses single-pass small-file digests
    // and one 256 KiB sequential-read buffer per Rayon worker thread).
    // ------------------------------------------------------------------
    let stage2_total = stage2_candidates.len() as u64;
    if let Ok(mut cb) = progress_cb.lock() {
        cb(DuplicateScanProgress {
            phase: DuplicateScanPhase::FullHashing,
            scanned_files,
            candidate_files: stage2_total,
            matched_groups: 0,
            skipped_count: skipped_atomic.load(Ordering::Relaxed),
            current_path: String::new(),
        });
    }

    let mut full_results: Vec<(String, CandidateFile)> = Vec::with_capacity(stage2_candidates.len());
    let mut pending_full: Vec<CandidateFile> = Vec::new();
    for (precomputed_hash, cand) in stage2_candidates {
        if let Some(full_hash) = precomputed_hash {
            full_results.push((full_hash, cand));
        } else {
            pending_full.push(cand);
        }
    }

    if !pending_full.is_empty() && !cancel_flag.load(Ordering::Relaxed) {
        let computed: Vec<Option<(String, CandidateFile)>> = pending_full
            .into_par_iter()
            .map_init(
                || vec![0u8; FULL_HASH_BUF_BYTES],
                |buf, cand| {
                    if cancel_flag.load(Ordering::Relaxed) {
                        return None;
                    }
                    match compute_full_sha256_with_buf(&cand.fs_path, Some(cancel_flag), buf) {
                        Ok(Some(full_hash)) => {
                            if let Ok(mut last) = progress_gate.try_lock() {
                                if last.elapsed().as_millis() as u64 >= PROGRESS_THROTTLE_MS {
                                    *last = Instant::now();
                                    if let Ok(mut cb) = progress_cb.try_lock() {
                                        cb(DuplicateScanProgress {
                                            phase: DuplicateScanPhase::FullHashing,
                                            scanned_files,
                                            candidate_files: stage2_total,
                                            matched_groups: 0,
                                            skipped_count: skipped_atomic.load(Ordering::Relaxed),
                                            current_path: candidate_display_path(&cand.fs_path),
                                        });
                                    }
                                }
                            }
                            Some((full_hash, cand))
                        }
                        Ok(None) => None,
                        Err(_) => {
                            skipped_atomic.fetch_add(1, Ordering::Relaxed);
                            None
                        }
                    }
                },
            )
            .collect();
        full_results.extend(computed.into_iter().flatten());
    }

    let final_skipped = skipped_atomic.load(Ordering::Relaxed);
    if cancel_flag.load(Ordering::Relaxed) {
        return Ok(cancelled_result(
            display_roots,
            scanned_files,
            final_skipped,
            hardlink_deduped_count,
            started_at,
        ));
    }

    let mut final_buckets: HashMap<(u64, String), Vec<CandidateFile>> = HashMap::new();
    for (full_hash, cand) in full_results {
        final_buckets
            .entry((cand.size_bytes, full_hash))
            .or_default()
            .push(cand);
    }

    let mut groups: Vec<DuplicateGroup> = Vec::new();
    for ((size_bytes, full_hash), mut bucket) in final_buckets {
        if bucket.len() < 2 {
            continue;
        }
        bucket.sort_by(|a, b| {
            comparable_path_key(&a.fs_path)
                .cmp(&comparable_path_key(&b.fs_path))
                .then_with(|| a.fs_path.cmp(&b.fs_path))
        });
        let reclaimable_bytes = size_bytes.saturating_mul((bucket.len() as u64).saturating_sub(1));
        let short_hash = &full_hash[..full_hash.len().min(16)];
        let files = bucket.iter().map(build_file_entry).collect();
        groups.push(DuplicateGroup {
            id: format!("{size_bytes}-{short_hash}"),
            full_hash,
            size_bytes,
            reclaimable_bytes,
            safety_tier: DuplicateSafetyTier::Safe,
            files,
        });
    }

    // Defense Line 2 (always active even when `skip_software_dirs = false`):
    // classify every duplicate file & group with directory-cached software runtime probing.
    classify_duplicate_groups(&mut groups, &software_ctx);

    // Under default protection mode (`skip_software_dirs = true`), hide fully-Protected software
    // groups from results completely and exclude locked Protected entries in mixed groups from
    // reclaimable byte/file totals so projected savings are never inflated.
    let mut hidden_protected_groups: usize = 0;
    if skip_software_dirs {
        let mut visible_groups = Vec::with_capacity(groups.len());
        for mut group in groups {
            let non_protected_count = group
                .files
                .iter()
                .filter(|f| f.safety_tier != DuplicateSafetyTier::Protected)
                .count();
            if non_protected_count == 0 {
                hidden_protected_groups += 1;
                continue;
            }
            let reclaimable_copies = group
                .files
                .len()
                .saturating_sub(1)
                .min(non_protected_count);
            group.reclaimable_bytes = group
                .size_bytes
                .saturating_mul(reclaimable_copies as u64);
            visible_groups.push(group);
        }
        groups = visible_groups;
    }

    groups.sort_by(|a, b| {
        b.reclaimable_bytes
            .cmp(&a.reclaimable_bytes)
            .then_with(|| b.size_bytes.cmp(&a.size_bytes))
            .then_with(|| a.id.cmp(&b.id))
    });

    let total_groups = groups.len();
    let total_duplicate_files: usize = groups
        .iter()
        .map(|g| {
            let max_dup = g.files.len().saturating_sub(1);
            if skip_software_dirs {
                let non_protected = g
                    .files
                    .iter()
                    .filter(|f| f.safety_tier != DuplicateSafetyTier::Protected)
                    .count();
                max_dup.min(non_protected)
            } else {
                max_dup
            }
        })
        .sum();
    let total_reclaimable_bytes: u64 = groups.iter().map(|g| g.reclaimable_bytes).sum();

    if let Ok(mut cb) = progress_cb.lock() {
        cb(DuplicateScanProgress {
            phase: DuplicateScanPhase::Done,
            scanned_files,
            candidate_files: 0,
            matched_groups: total_groups,
            skipped_count: final_skipped,
            current_path: String::new(),
        });
    }

    Ok(DuplicateScanResult {
        roots: display_roots,
        groups,
        total_groups,
        total_duplicate_files,
        total_reclaimable_bytes,
        scanned_files,
        skipped_count: final_skipped,
        hardlink_deduped_count,
        hidden_protected_groups,
        cancelled: false,
        elapsed_ms: started_at.elapsed().as_millis() as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::tempdir;

    fn write_bytes(path: &Path, bytes: &[u8]) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        let mut f = File::create(path).unwrap();
        f.write_all(bytes).unwrap();
    }

    fn req_for(root: &Path) -> DuplicateScanRequest {
        DuplicateScanRequest {
            roots: vec![root.to_string_lossy().into_owned()],
            min_size_bytes: Some(1),
            skip_dev_dirs: Some(true),
            skip_software_dirs: Some(true),
            ignore_extensions: None,
            ignore_dirs: None,
        }
    }

    #[test]
    fn three_stage_funnel_detects_duplicates_and_sorts_by_reclaimable_bytes() {
        let dir = tempdir().unwrap();
        let small = vec![b'A'; 1024];
        let large = vec![b'B'; 4096];
        let unique = vec![b'C'; 2048];

        write_bytes(&dir.path().join("small_1.bin"), &small);
        write_bytes(&dir.path().join("sub/small_2.bin"), &small);
        write_bytes(&dir.path().join("large_1.bin"), &large);
        write_bytes(&dir.path().join("large_2.bin"), &large);
        write_bytes(&dir.path().join("large_3.bin"), &large);
        write_bytes(&dir.path().join("unique.bin"), &unique);
        write_bytes(&dir.path().join("empty.bin"), &[]);
        // Default dev dir skipped
        write_bytes(&dir.path().join("node_modules/pkg/large_copy.bin"), &large);
        // Protected .git dir skipped
        write_bytes(&dir.path().join(".git/objects/large_copy.bin"), &large);

        let cancel = AtomicBool::new(false);
        let res = scan_duplicate_files_with_progress(&req_for(dir.path()), &cancel, None, |_| {})
            .unwrap();

        assert!(!res.cancelled);
        assert_eq!(res.total_groups, 2);
        assert_eq!(res.total_duplicate_files, 3);
        assert_eq!(res.total_reclaimable_bytes, 4096 * 2 + 1024);
        assert_eq!(res.groups[0].size_bytes, 4096);
        assert_eq!(res.groups[0].files.len(), 3);
        assert_eq!(res.groups[1].size_bytes, 1024);
        assert_eq!(res.groups[1].files.len(), 2);
    }

    #[test]
    fn same_size_and_same_head_tail_with_different_middle_is_not_duplicate() {
        let dir = tempdir().unwrap();
        let mut a = vec![0x11u8; 20_000];
        let mut b = a.clone();
        // Keep first 4KB and last 4KB identical; flip a single byte in the middle.
        a[10_000] = 0xAA;
        b[10_000] = 0xBB;

        write_bytes(&dir.path().join("head_tail_a.bin"), &a);
        write_bytes(&dir.path().join("head_tail_b.bin"), &b);

        let cancel = AtomicBool::new(false);
        let res = scan_duplicate_files_with_progress(&req_for(dir.path()), &cancel, None, |_| {})
            .unwrap();

        assert!(
            res.groups.is_empty(),
            "stage 3 must reject files that differ in the middle"
        );
    }

    #[test]
    fn large_files_with_same_head_mid_tail_but_different_quarter_rejected_by_stage3() {
        let dir = tempdir().unwrap();
        let mut a = vec![0x22u8; 160 * 1024];
        let mut b = a.clone();
        // Keep head 4KB, middle 4KB, and tail 4KB identical; flip a byte at 1/4 offset.
        a[40 * 1024] = 0xAA;
        b[40 * 1024] = 0xBB;

        write_bytes(&dir.path().join("quarter_a.bin"), &a);
        write_bytes(&dir.path().join("quarter_b.bin"), &b);

        let cancel = AtomicBool::new(false);
        let res = scan_duplicate_files_with_progress(&req_for(dir.path()), &cancel, None, |_| {})
            .unwrap();

        assert!(
            res.groups.is_empty(),
            "stage 3 full SHA-256 must reject large files that match all 3 sample points"
        );
    }

    #[test]
    fn hardlinks_in_same_dir_are_not_reported_as_duplicates() {
        let dir = tempdir().unwrap();
        let data = vec![b'H'; 2048];
        let orig = dir.path().join("orig.bin");
        let link = dir.path().join("hardlink.bin");
        write_bytes(&orig, &data);
        fs::hard_link(&orig, &link).unwrap();

        let cancel = AtomicBool::new(false);
        let res = scan_duplicate_files_with_progress(&req_for(dir.path()), &cancel, None, |_| {})
            .unwrap();

        assert!(res.groups.is_empty(), "hardlink pair must not be duplicate");
        assert_eq!(res.hardlink_deduped_count, 1);

        // Adding a genuine separate copy yields exactly 1 group of 2 physical files.
        let copy = dir.path().join("real_copy.bin");
        write_bytes(&copy, &data);
        let res2 = scan_duplicate_files_with_progress(&req_for(dir.path()), &cancel, None, |_| {})
            .unwrap();
        assert_eq!(res2.total_groups, 1);
        assert_eq!(res2.groups[0].files.len(), 2);
        assert_eq!(res2.hardlink_deduped_count, 1);
    }

    #[test]
    fn symlinks_and_junctions_are_not_followed() {
        let root = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let scan_dir = root.path().join("scan");
        fs::create_dir_all(&scan_dir).unwrap();

        let data = vec![b'L'; 2048];
        write_bytes(&scan_dir.join("real.bin"), &data);
        write_bytes(&outside.path().join("external.bin"), &data);

        #[cfg(windows)]
        {
            junction::create(outside.path(), scan_dir.join("ext_junction")).unwrap();
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(outside.path(), scan_dir.join("ext_link")).unwrap();
            std::os::unix::fs::symlink(
                scan_dir.join("real.bin"),
                scan_dir.join("real_symlink.bin"),
            )
            .unwrap();
        }

        let cancel = AtomicBool::new(false);
        let res =
            scan_duplicate_files_with_progress(&req_for(&scan_dir), &cancel, None, |_| {}).unwrap();

        assert!(
            res.groups.is_empty(),
            "symlinks/junctions must not cause duplicate detection"
        );
        assert!(res.skipped_count >= 1);
    }

    #[test]
    fn skip_software_dirs_hides_protected_groups_and_excludes_locked_copies_from_reclaimable() {
        let dir = tempdir().unwrap();
        let dll_payload = vec![0x4Du8; 2048];
        let exe_payload = vec![0x5Au8; 3072];
        let portable_png = vec![0x77u8; 5120];
        let mixed_logo = vec![0x88u8; 6144];
        let photo_payload = vec![0xFFu8; 4096];

        // 1. Quark-style .asar + .dll + Steam libcef.dll (filtered at traversal)
        write_bytes(&dir.path().join("Quark/resources/app.asar"), &dll_payload);
        write_bytes(
            &dir.path().join("Quark/resources/app_asar.dll"),
            &dll_payload,
        );
        write_bytes(
            &dir.path().join("Steam/steamapps/common/app/libcef.dll"),
            &dll_payload,
        );

        // 2. Multi-entry distinct-name .exe launchers in a custom dir (reaches classifier -> hidden)
        write_bytes(&dir.path().join("CustomTex/bin/pdflatex.exe"), &exe_payload);
        write_bytes(&dir.path().join("CustomTex/bin/xelatex.exe"), &exe_payload);

        // 3. Portable software internal PNG duplicates (reaches classifier -> hidden)
        write_bytes(&dir.path().join("MyPortable/app.exe"), b"mz");
        write_bytes(&dir.path().join("MyPortable/core.dll"), b"dll");
        write_bytes(&dir.path().join("MyPortable/assets/bg.png"), &portable_png);
        write_bytes(&dir.path().join("MyPortable/backup/bg.png"), &portable_png);

        // 4. Mixed group: 2 Protected copies inside MyPortable + 1 Safe copy in Desktop
        // Only the 1 Safe copy is reclaimable (NOT 2!).
        write_bytes(&dir.path().join("MyPortable/a/logo.png"), &mixed_logo);
        write_bytes(&dir.path().join("MyPortable/b/logo.png"), &mixed_logo);
        write_bytes(&dir.path().join("Desktop/logo.png"), &mixed_logo);

        // 5. Pure Safe personal photo pair
        write_bytes(&dir.path().join("Downloads/IMG_001.jpg"), &photo_payload);
        write_bytes(&dir.path().join("Photos/封面备份.jpg"), &photo_payload);

        let cancel = AtomicBool::new(false);

        // Default skip_software_dirs = true:
        // - Fully Protected groups (multi-exe + portable internal png) are hidden & counted.
        // - Pure Safe photo pair & mixed group remain visible, with mixed group reclaimable = 1 copy.
        let res_filtered =
            scan_duplicate_files_with_progress(&req_for(dir.path()), &cancel, None, |_| {})
                .unwrap();
        assert_eq!(res_filtered.hidden_protected_groups, 2);
        assert_eq!(res_filtered.total_groups, 2);
        assert!(res_filtered
            .groups
            .iter()
            .all(|g| g.files.iter().any(|f| f.safety_tier != DuplicateSafetyTier::Protected)));
        assert_eq!(res_filtered.total_duplicate_files, 2); // 1 from mixed + 1 from photos
        assert_eq!(
            res_filtered.total_reclaimable_bytes,
            mixed_logo.len() as u64 + photo_payload.len() as u64
        );

        let mixed = res_filtered
            .groups
            .iter()
            .find(|g| g.size_bytes == mixed_logo.len() as u64)
            .expect("mixed group present");
        assert_eq!(mixed.reclaimable_bytes, mixed_logo.len() as u64);

        // With skip_software_dirs = false, all 5 groups appear and hidden_protected_groups == 0.
        let mut req_all = req_for(dir.path());
        req_all.skip_software_dirs = Some(false);
        let res_all =
            scan_duplicate_files_with_progress(&req_all, &cancel, None, |_| {}).unwrap();
        assert_eq!(res_all.hidden_protected_groups, 0);
        assert_eq!(res_all.total_groups, 5);
        let prog_group = res_all
            .groups
            .iter()
            .find(|g| g.size_bytes == 2048)
            .expect("program group present when protection disabled");
        assert_eq!(prog_group.safety_tier, DuplicateSafetyTier::Protected);
    }
}
