//! Safe streaming recovery exporter, preflight checks (Volume GUID same-volume detection,
//! FAT32 4 GiB limit, free-space reserve), and XSS-hardened bounded whitelist previewer.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use serde::{Deserialize, Serialize};

use super::carving::scanner::{
    extract_carved_file_to_writer_with_options, probe_carved_entry_trim_on_demand,
    CarvingScanSession,
};
use super::exfat::scanner::{
    extract_exfat_file_to_writer_with_options, probe_exfat_entry_trim_on_demand, ExfatScanSession,
};
use super::export_policy::{
    build_safe_preview, detect_raster_image_mime, is_blocked_preview_extension,
    sanitize_ascii_fallback_segment, sanitize_filename_segment, sanitize_relative_export_path,
    PreviewMode, PreviewPayload, MAX_EXPORT_SEGMENT_UTF16_UNITS, MAX_HEX_PREVIEW_BYTES,
    MAX_IMAGE_PREVIEW_BYTES, MAX_TEXT_PREVIEW_BYTES,
};
use super::fat32::scanner::{
    extract_fat32_file_to_writer_with_options, probe_fat32_entry_trim_on_demand, Fat32ScanSession,
};
use super::ntfs::scanner::{
    extract_file_to_writer_with_options, probe_entry_trim_on_demand, DeletedFileEntry,
    ExtractError, ExtractReport, NtfsScanSession,
};

/// Unified read-only backend trait implemented by NTFS, exFAT, FAT32, and `RecoveryEngineSession`.
pub trait RecoverySessionBackend {
    fn entries(&self) -> &[DeletedFileEntry];

    fn extract_entry_with_options<W: Write, F: FnMut(u64)>(
        &self,
        reader: &mut dyn VolumeReader,
        entry: &DeletedFileEntry,
        writer: &mut W,
        cancel_flag: &AtomicBool,
        max_bytes: Option<u64>,
        on_bytes_written: F,
    ) -> Result<ExtractReport, ExtractError>;

    fn probe_entry_trim(
        &self,
        reader: &mut dyn VolumeReader,
        entry: &DeletedFileEntry,
    ) -> Result<Option<bool>, ExtractError>;
}

impl RecoverySessionBackend for NtfsScanSession {
    fn entries(&self) -> &[DeletedFileEntry] {
        &self.entries
    }

    fn extract_entry_with_options<W: Write, F: FnMut(u64)>(
        &self,
        reader: &mut dyn VolumeReader,
        entry: &DeletedFileEntry,
        writer: &mut W,
        cancel_flag: &AtomicBool,
        max_bytes: Option<u64>,
        on_bytes_written: F,
    ) -> Result<ExtractReport, ExtractError> {
        extract_file_to_writer_with_options(
            self,
            reader,
            entry,
            writer,
            cancel_flag,
            max_bytes,
            on_bytes_written,
        )
    }

    fn probe_entry_trim(
        &self,
        reader: &mut dyn VolumeReader,
        entry: &DeletedFileEntry,
    ) -> Result<Option<bool>, ExtractError> {
        probe_entry_trim_on_demand(self, reader, entry)
    }
}

impl RecoverySessionBackend for ExfatScanSession {
    fn entries(&self) -> &[DeletedFileEntry] {
        &self.entries
    }

    fn extract_entry_with_options<W: Write, F: FnMut(u64)>(
        &self,
        reader: &mut dyn VolumeReader,
        entry: &DeletedFileEntry,
        writer: &mut W,
        cancel_flag: &AtomicBool,
        max_bytes: Option<u64>,
        on_bytes_written: F,
    ) -> Result<ExtractReport, ExtractError> {
        extract_exfat_file_to_writer_with_options(
            self,
            reader,
            entry,
            writer,
            cancel_flag,
            max_bytes,
            on_bytes_written,
        )
    }

    fn probe_entry_trim(
        &self,
        reader: &mut dyn VolumeReader,
        entry: &DeletedFileEntry,
    ) -> Result<Option<bool>, ExtractError> {
        probe_exfat_entry_trim_on_demand(self, reader, entry)
    }
}

impl RecoverySessionBackend for Fat32ScanSession {
    fn entries(&self) -> &[DeletedFileEntry] {
        &self.entries
    }

    fn extract_entry_with_options<W: Write, F: FnMut(u64)>(
        &self,
        reader: &mut dyn VolumeReader,
        entry: &DeletedFileEntry,
        writer: &mut W,
        cancel_flag: &AtomicBool,
        max_bytes: Option<u64>,
        on_bytes_written: F,
    ) -> Result<ExtractReport, ExtractError> {
        extract_fat32_file_to_writer_with_options(
            self,
            reader,
            entry,
            writer,
            cancel_flag,
            max_bytes,
            on_bytes_written,
        )
    }

    fn probe_entry_trim(
        &self,
        reader: &mut dyn VolumeReader,
        entry: &DeletedFileEntry,
    ) -> Result<Option<bool>, ExtractError> {
        probe_fat32_entry_trim_on_demand(self, reader, entry)
    }
}

impl RecoverySessionBackend for CarvingScanSession {
    fn entries(&self) -> &[DeletedFileEntry] {
        &self.entries
    }

    fn extract_entry_with_options<W: Write, F: FnMut(u64)>(
        &self,
        reader: &mut dyn VolumeReader,
        entry: &DeletedFileEntry,
        writer: &mut W,
        cancel_flag: &AtomicBool,
        max_bytes: Option<u64>,
        on_bytes_written: F,
    ) -> Result<ExtractReport, ExtractError> {
        extract_carved_file_to_writer_with_options(
            self,
            reader,
            entry,
            writer,
            cancel_flag,
            max_bytes,
            on_bytes_written,
        )
    }

    fn probe_entry_trim(
        &self,
        reader: &mut dyn VolumeReader,
        entry: &DeletedFileEntry,
    ) -> Result<Option<bool>, ExtractError> {
        probe_carved_entry_trim_on_demand(self, reader, entry)
    }
}
use super::reader::VolumeReader;
use super::win_volume::{is_same_volume_identity, VolumeIdentityInfo};
use crate::rules::blacklist::{is_blacklisted_with_home, user_home_dir};
use crate::rules::path_norm::has_reparse_ancestor;
use crate::rules::{strip_verbatim_prefix_str, to_fs_path};
use crate::shredder::policy::{is_bare_root_path, normalize_slashes_for_compare};

pub const FAT32_MAX_FILE_BYTES: u64 = 4_294_967_295; // 4 GiB - 1
pub const EXPORT_FREE_SPACE_RESERVE_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB
pub const EXPORT_PROGRESS_THROTTLE_MS: u64 = 180;
const MAX_COLLISION_ATTEMPTS: usize = 9_999;
/// Strictly below macOS APFS / Linux ext4 `NAME_MAX = 255` UTF-8 bytes after `_9999` suffixing.
const MAX_COLLISION_SEGMENT_UTF8_BYTES: usize = 250;

/// Determines whether exported files preserve recovered folder hierarchy or land flat.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportPathMode {
    PreserveStructure,
    Flatten,
}

/// Lifecycle phase emitted on scan/export progress events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryOpPhase {
    Running,
    Completed,
    Cancelled,
    Disconnected,
    Failed,
}

/// Request payload for `preflight_recovery_export`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportPreflightRequest {
    pub target_dir: String,
    pub frns: Vec<u64>,
}

/// Oversized file descriptor rejected when exporting to a FAT32 target volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Fat32OversizedItem {
    pub frn: u64,
    pub name: String,
    pub file_size: u64,
}

/// Preflight safety summary returned before executing an export batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportPreflightReport {
    pub can_proceed: bool,
    pub target_dir: String,
    pub target_filesystem: Option<String>,
    pub target_free_bytes: Option<u64>,
    pub selected_count: usize,
    pub total_logical_bytes: u64,
    pub required_bytes_with_reserve: u64,
    pub all_resident: bool,
    pub is_same_volume: bool,
    pub requires_same_volume_confirm: bool,
    pub same_volume_warning: Option<String>,
    pub fat32_oversized_items: Vec<Fat32OversizedItem>,
    pub blocking_reasons: Vec<String>,
    pub warnings: Vec<String>,
}

/// Request payload for `export_recovery_files`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportFilesRequest {
    pub target_dir: String,
    pub frns: Vec<u64>,
    pub path_mode: ExportPathMode,
    pub allow_same_volume: bool,
}

/// Per-item export failure descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportItemFailure {
    pub frn: u64,
    pub name: String,
    pub reason: String,
}

/// Per-item export success descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportedItemRecord {
    pub frn: u64,
    pub name: String,
    pub saved_path: String,
    pub bytes_written: u64,
    pub partial_bad_bytes: u64,
    pub fixup_degraded: bool,
}

/// Final summary returned by `export_recovery_files`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportFilesResult {
    pub phase: RecoveryOpPhase,
    pub target_dir: String,
    pub total_requested: usize,
    pub succeeded_count: usize,
    pub partial_count: usize,
    pub failed_count: usize,
    pub cancelled: bool,
    pub total_bytes_written: u64,
    pub total_bad_bytes: u64,
    pub exported_items: Vec<ExportedItemRecord>,
    pub failed_items: Vec<ExportItemFailure>,
    pub stop_reason: Option<String>,
}

/// Throttled progress snapshot emitted via `recovery-export-progress`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryExportProgress {
    pub op_id: u64,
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

/// Serializable safe preview payload sent to the frontend (XSS-hardened for `csp: null`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PreviewPayloadDto {
    Text { text: String, truncated: bool },
    Hex { bytes: Vec<u8>, truncated: bool },
    RasterImage { mime: String, data_base64: String },
    Blocked { reason: String },
}

/// Response returned by `preview_recovery_file`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryPreviewResponse {
    pub frn: u64,
    pub name: String,
    pub file_size: u64,
    pub bytes_read: u64,
    pub suspected_trim: Option<bool>,
    pub fixup_degraded: bool,
    pub payload: PreviewPayloadDto,
}

/// Pure RFC-4648 standard base64 encoder (zero extra dependencies).
pub fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0usize;
    while i + 3 <= input.len() {
        let n = (u32::from(input[i]) << 16)
            | (u32::from(input[i + 1]) << 8)
            | u32::from(input[i + 2]);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push(TABLE[(n & 0x3F) as usize] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = u32::from(input[i]) << 16;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push('=');
        out.push('=');
    } else if rem == 2 {
        let n = (u32::from(input[i]) << 16) | (u32::from(input[i + 1]) << 8);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push('=');
    }
    out
}

fn key_is_same_or_descendant(cand: &str, anc: &str) -> bool {
    if cand.is_empty() || anc.is_empty() {
        return false;
    }
    if cand == anc {
        return true;
    }
    if anc.ends_with('/') {
        cand.starts_with(anc)
    } else {
        cand.starts_with(anc) && cand.as_bytes().get(anc.len()) == Some(&b'/')
    }
}

fn path_keys_with_canonical(path: &Path) -> Vec<String> {
    let mut keys = Vec::with_capacity(2);
    let lex = normalize_slashes_for_compare(&to_fs_path(path).to_string_lossy());
    if !lex.is_empty() {
        keys.push(lex);
    }
    // Resolve macOS `/var` -> `/private/var` (and similar OS aliases) when the path exists.
    if let Ok(canon) = fs::canonicalize(path) {
        let canon_key = normalize_slashes_for_compare(&to_fs_path(&canon).to_string_lossy());
        if !canon_key.is_empty() && !keys.contains(&canon_key) {
            keys.push(canon_key);
        }
    }
    keys
}

fn any_key_is_same_or_descendant(cand_keys: &[String], anc_keys: &[String]) -> bool {
    cand_keys
        .iter()
        .any(|c| anc_keys.iter().any(|a| key_is_same_or_descendant(c, a)))
}

fn path_keys_resolving_ancestors(path: &Path) -> Vec<String> {
    let mut keys = path_keys_with_canonical(path);
    if !path.exists() {
        let mut ancestor = path.to_path_buf();
        let mut suffix_parts = Vec::new();
        while !ancestor.exists() {
            let Some(name) = ancestor.file_name() else {
                break;
            };
            let Some(parent) = ancestor.parent() else {
                break;
            };
            if parent == ancestor {
                break;
            }
            suffix_parts.push(name.to_os_string());
            ancestor = parent.to_path_buf();
        }
        if ancestor.exists() && !suffix_parts.is_empty() {
            if let Ok(mut resolved) = fs::canonicalize(&ancestor) {
                for part in suffix_parts.into_iter().rev() {
                    resolved.push(part);
                }
                let key = normalize_slashes_for_compare(&to_fs_path(&resolved).to_string_lossy());
                if !key.is_empty() && !keys.contains(&key) {
                    keys.push(key);
                }
            }
        }
    }
    keys
}

/// Validates the export destination directory against system blacklists, device namespaces,
/// reparse ancestors, bare roots, RepoSlim self directories, and an optional offline source image.
pub fn validate_export_target_dir_with_source(
    raw_target: &str,
    app_data_dir: Option<&Path>,
    exe_dir: Option<&Path>,
    source_image_path: Option<&Path>,
) -> Result<PathBuf, String> {
    let trimmed = raw_target.trim();
    if trimmed.is_empty() {
        return Err("导出目标目录不能为空".to_string());
    }
    if crate::rules::blacklist::is_blocked_windows_namespace(trimmed) {
        return Err("禁止导出到 Windows 设备或 NT 对象命名空间路径".to_string());
    }
    if is_bare_root_path(trimmed) {
        return Err("请选择具体子文件夹作为导出目录，不能直接选择盘符根目录".to_string());
    }

    let stripped = strip_verbatim_prefix_str(trimmed);
    let raw_p = Path::new(trimmed);
    let stripped_p = Path::new(&stripped);
    let home = user_home_dir();

    if is_blacklisted_with_home(raw_p, home.as_deref())
        || is_blacklisted_with_home(stripped_p, home.as_deref())
    {
        return Err("导出目录位于系统受保护目录或敏感路径内，请改选其他目录".to_string());
    }
    if crate::migrator::preflight::is_protected_system_path(raw_p)
        || crate::migrator::preflight::is_protected_system_path(stripped_p)
    {
        return Err("导出目录位于系统受保护目录内，请改选其他目录".to_string());
    }

    let cand_keys = path_keys_resolving_ancestors(Path::new(&stripped));
    if let Some(src_img) = source_image_path.filter(|p| !p.as_os_str().is_empty()) {
        let img_keys = path_keys_resolving_ancestors(src_img);
        if any_key_is_same_or_descendant(&cand_keys, &img_keys) {
            return Err("禁止将导出目标指向离线镜像文件自身，请改选其他目录".to_string());
        }
    }
    if let Some(ad) = app_data_dir.filter(|p| !p.as_os_str().is_empty()) {
        let ad_keys = path_keys_with_canonical(ad);
        if any_key_is_same_or_descendant(&cand_keys, &ad_keys) {
            return Err("禁止导出到 RepoSlim 应用数据目录内".to_string());
        }
    }
    if let Some(ed) = exe_dir.filter(|p| !p.as_os_str().is_empty()) {
        let ed_keys = path_keys_with_canonical(ed);
        if any_key_is_same_or_descendant(&cand_keys, &ed_keys) {
            return Err("禁止导出到 RepoSlim 程序安装目录内".to_string());
        }
    }

    let target_path = PathBuf::from(&stripped);
    let fs_target = to_fs_path(&target_path);
    match has_reparse_ancestor(&fs_target) {
        Ok(true) => {
            return Err("导出目录或其上级路径包含符号链接或目录联接，已拒绝".to_string());
        }
        Ok(false) => {}
        Err(err) => {
            return Err(format!("无法校验导出目标目录路径链：{err}"));
        }
    }

    if let Ok(meta) = fs::symlink_metadata(&fs_target) {
        if crate::rules::is_symlink_or_reparse(&meta) {
            return Err("导出目标是符号链接或目录联接，已拒绝".to_string());
        }
        if !meta.is_dir() {
            return Err("导出目标路径已存在且不是目录".to_string());
        }
    }

    Ok(target_path)
}

/// Validates the export destination directory against system blacklists, device namespaces,
/// reparse ancestors, bare roots, and RepoSlim self directories.
pub fn validate_export_target_dir(
    raw_target: &str,
    app_data_dir: Option<&Path>,
    exe_dir: Option<&Path>,
) -> Result<PathBuf, String> {
    validate_export_target_dir_with_source(raw_target, app_data_dir, exe_dir, None)
}

fn select_entries_by_frn<'a, S: RecoverySessionBackend>(
    session: &'a S,
    frns: &[u64],
) -> Vec<&'a DeletedFileEntry> {
    let entries = session.entries();
    let mut index_by_frn: HashMap<u64, usize> = HashMap::with_capacity(entries.len());
    for (idx, entry) in entries.iter().enumerate() {
        index_by_frn.entry(entry.frn).or_insert(idx);
    }
    let mut seen = HashSet::with_capacity(frns.len());
    let mut selected = Vec::new();
    for &frn in frns {
        if !seen.insert(frn) {
            continue;
        }
        if let Some(&idx) = index_by_frn.get(&frn) {
            selected.push(&entries[idx]);
        }
    }
    selected
}

/// Evaluates export safety with optional offline `source_image_path` awareness.
/// For offline images, exporting into a new subdirectory on the same host disk never triggers
/// a false `is_same_volume` warning, while targeting the image file itself is hard-blocked.
#[allow(clippy::too_many_arguments)]
pub fn preflight_export_with_source<S: RecoverySessionBackend>(
    session: &S,
    source_vol: &VolumeIdentityInfo,
    target_vol: &VolumeIdentityInfo,
    target_dir: &str,
    frns: &[u64],
    app_data_dir: Option<&Path>,
    exe_dir: Option<&Path>,
    source_image_path: Option<&Path>,
) -> ExportPreflightReport {
    let mut blocking_reasons = Vec::new();
    let mut warnings = Vec::new();
    let mut fat32_oversized_items = Vec::new();

    if let Err(msg) =
        validate_export_target_dir_with_source(target_dir, app_data_dir, exe_dir, source_image_path)
    {
        blocking_reasons.push(msg);
    }

    let selected = select_entries_by_frn(session, frns);
    if selected.is_empty() {
        blocking_reasons.push("未选中任何有效的文件记录".to_string());
    }

    let mut total_logical_bytes = 0u64;
    let mut all_resident = !selected.is_empty();
    let mut has_sparse = false;
    let mut has_uncertain_frag = false;
    let is_fat32 = target_vol
        .filesystem
        .as_deref()
        .is_some_and(|fs| fs.eq_ignore_ascii_case("FAT32"));

    for entry in &selected {
        if !entry.is_resident {
            all_resident = false;
        }
        if entry.is_sparse {
            has_sparse = true;
        }
        if entry.fragmentation_uncertain {
            has_uncertain_frag = true;
        }
        match total_logical_bytes.checked_add(entry.file_size) {
            Some(sum) => total_logical_bytes = sum,
            None => {
                total_logical_bytes = u64::MAX;
                blocking_reasons.push("选中文件总逻辑大小溢出".to_string());
            }
        }
        if is_fat32 && entry.file_size > FAT32_MAX_FILE_BYTES {
            fat32_oversized_items.push(Fat32OversizedItem {
                frn: entry.frn,
                name: entry.name.clone(),
                file_size: entry.file_size,
            });
        }
    }

    if !fat32_oversized_items.is_empty() {
        blocking_reasons.push(format!(
            "目标盘为 FAT32 文件系统，不支持导出超过 4 GiB 的单文件（共 {} 项超限）",
            fat32_oversized_items.len()
        ));
    }

    if has_sparse {
        warnings.push("所选文件包含稀疏文件，空间校验已按展开后的逻辑总大小计算".to_string());
    }
    if has_uncertain_frag {
        warnings.push(
            "所选文件中包含 FAT 链已清零或高 16 位簇号可能丢失的条目，已按首簇连续区间尽力估算导出（碎片不确定）"
                .to_string(),
        );
    }

    let required_bytes_with_reserve =
        total_logical_bytes.saturating_add(EXPORT_FREE_SPACE_RESERVE_BYTES);
    if let Some(free) = target_vol.free_bytes {
        if total_logical_bytes == u64::MAX || required_bytes_with_reserve > free {
            blocking_reasons.push(format!(
                "目标盘可用空间不足：预计需要 {} 字节（含 64 MiB 安全缓冲），当前可用 {} 字节",
                required_bytes_with_reserve, free
            ));
        }
    }

    // Offline image files are read-only containers; exporting to a new folder on the same host
    // disk does not overwrite deleted data inside the image.
    let is_same_volume = if source_image_path.is_some() {
        false
    } else {
        is_same_volume_identity(source_vol, target_vol)
    };
    let same_volume_warning = if is_same_volume {
        if all_resident {
            Some(
                "目标目录与源卷相同。当前所选均为 MFT 驻留小文件，覆盖风险相对较低，但仍建议尽量导出至其他盘符或 U 盘。"
                    .to_string(),
            )
        } else {
            Some(
                "高风险：目标目录与源卷相同，且包含非驻留文件！向同一分区写入数据极可能永久覆盖尚未恢复的其他文件，强烈建议改存至其他硬盘或 U 盘。"
                    .to_string(),
            )
        }
    } else {
        None
    };

    ExportPreflightReport {
        can_proceed: blocking_reasons.is_empty(),
        target_dir: target_dir.trim().to_string(),
        target_filesystem: target_vol.filesystem.clone(),
        target_free_bytes: target_vol.free_bytes,
        selected_count: selected.len(),
        total_logical_bytes,
        required_bytes_with_reserve,
        all_resident,
        is_same_volume,
        requires_same_volume_confirm: is_same_volume,
        same_volume_warning,
        fat32_oversized_items,
        blocking_reasons,
        warnings,
    }
}

/// Evaluates export safety (target directory, Volume GUID same-volume risk, FAT32 4 GiB limit,
/// and free-space reserve including sparse logical sizes) without touching disk contents.
pub fn preflight_export_with_identities<S: RecoverySessionBackend>(
    session: &S,
    source_vol: &VolumeIdentityInfo,
    target_vol: &VolumeIdentityInfo,
    target_dir: &str,
    frns: &[u64],
    app_data_dir: Option<&Path>,
    exe_dir: Option<&Path>,
) -> ExportPreflightReport {
    preflight_export_with_source(
        session,
        source_vol,
        target_vol,
        target_dir,
        frns,
        app_data_dir,
        exe_dir,
        None,
    )
}

fn append_collision_suffix(file_name: &str, idx: usize) -> String {
    let suffix = format!("_{idx}");
    let suffix_units = suffix.encode_utf16().count();
    let suffix_bytes = suffix.len();
    let (stem, ext) = match file_name.rfind('.') {
        Some(dot) if dot > 0 && dot + 1 < file_name.len() => {
            let candidate_ext = &file_name[dot..];
            let ext_units = candidate_ext.encode_utf16().count();
            if (2..=16).contains(&ext_units) && candidate_ext.len() <= 32 {
                (&file_name[..dot], candidate_ext)
            } else {
                (file_name, "")
            }
        }
        _ => (file_name, ""),
    };
    let ext_units = ext.encode_utf16().count();
    let ext_bytes = ext.len();
    let stem_utf16_budget = MAX_EXPORT_SEGMENT_UTF16_UNITS
        .saturating_sub(suffix_units)
        .saturating_sub(ext_units);
    let stem_utf8_budget = MAX_COLLISION_SEGMENT_UTF8_BYTES
        .saturating_sub(suffix_bytes)
        .saturating_sub(ext_bytes);
    let mut trimmed_stem = String::new();
    let mut used_utf16 = 0usize;
    let mut used_utf8 = 0usize;
    for ch in stem.chars() {
        let u16_len = ch.len_utf16();
        let u8_len = ch.len_utf8();
        if used_utf16 + u16_len > stem_utf16_budget || used_utf8 + u8_len > stem_utf8_budget {
            break;
        }
        trimmed_stem.push(ch);
        used_utf16 += u16_len;
        used_utf8 += u8_len;
    }
    if trimmed_stem.is_empty() {
        trimmed_stem.push_str("_f");
    }
    format!("{trimmed_stem}{suffix}{ext}")
}

fn is_illegal_byte_sequence_err(err: &std::io::Error) -> bool {
    // macOS/BSD EILSEQ = 92, Linux EILSEQ = 84.
    matches!(err.raw_os_error(), Some(92) | Some(84))
}

enum CreateExportAttempt {
    Ok((PathBuf, File)),
    IllegalByteSequence(String),
    Err(String),
}

fn try_create_unique_export_with_segments(
    target_root: &Path,
    segments: &[String],
) -> CreateExportAttempt {
    let (dir_segs, file_seg) = if segments.len() > 1 {
        (&segments[..segments.len() - 1], &segments[segments.len() - 1])
    } else {
        (&[][..], &segments[0])
    };

    let mut parent = target_root.to_path_buf();
    for seg in dir_segs {
        parent.push(seg);
    }
    // Defense-in-depth containment check against any unexpected path component escape.
    if !parent.starts_with(target_root) {
        return CreateExportAttempt::Err("导出路径越界，已拒绝创建文件".to_string());
    }

    let parent_fs = to_fs_path(&parent);
    if let Err(err) = fs::create_dir_all(&parent_fs) {
        let msg = format!("创建导出子目录失败：{err}");
        return if is_illegal_byte_sequence_err(&err) {
            CreateExportAttempt::IllegalByteSequence(msg)
        } else {
            CreateExportAttempt::Err(msg)
        };
    }

    for attempt in 0..=MAX_COLLISION_ATTEMPTS {
        let candidate_name = if attempt == 0 {
            file_seg.clone()
        } else {
            append_collision_suffix(file_seg, attempt)
        };
        let dest = parent.join(&candidate_name);
        if !dest.starts_with(target_root) {
            return CreateExportAttempt::Err("导出文件路径越界，已拒绝写入".to_string());
        }
        let dest_fs = to_fs_path(&dest);
        match OpenOptions::new().write(true).create_new(true).open(&dest_fs) {
            Ok(file) => return CreateExportAttempt::Ok((dest, file)),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
            Err(err) => {
                let msg = format!("创建导出文件失败：{err}");
                return if is_illegal_byte_sequence_err(&err) {
                    CreateExportAttempt::IllegalByteSequence(msg)
                } else {
                    CreateExportAttempt::Err(msg)
                };
            }
        }
    }

    CreateExportAttempt::Err("同名文件冲突次数过多，请更换空的导出目录".to_string())
}

/// Resolves sanitized path segments strictly inside `target_root`, creates parent folders,
/// and opens the target file with `create_new(true)` (appending `_1`, `_2`, ... on conflict).
/// Never overwrites any existing file.
///
/// On `EILSEQ` (macOS APFS rejecting unassigned BMP/Plane 1 code points), transparently retries
/// once with deterministic ASCII `_uXXXX` fallback segments.
pub(crate) fn create_unique_export_file_from_segments(
    target_root: &Path,
    segments: &[String],
) -> Result<(PathBuf, File), String> {
    match try_create_unique_export_with_segments(target_root, segments) {
        CreateExportAttempt::Ok(pair) => Ok(pair),
        CreateExportAttempt::Err(msg) => Err(msg),
        CreateExportAttempt::IllegalByteSequence(_) => {
            let ascii_segments: Vec<String> = segments
                .iter()
                .map(|seg| sanitize_ascii_fallback_segment(seg))
                .collect();
            match try_create_unique_export_with_segments(target_root, &ascii_segments) {
                CreateExportAttempt::Ok(pair) => Ok(pair),
                CreateExportAttempt::IllegalByteSequence(msg) | CreateExportAttempt::Err(msg) => {
                    Err(msg)
                }
            }
        }
    }
}

/// Resolves a sanitized destination path strictly inside `target_root`, creates parent folders,
/// and opens the target file with `create_new(true)` (appending `_1`, `_2`, ... on conflict).
/// Never overwrites any existing file.
///
/// On `EILSEQ` (macOS APFS rejecting unassigned BMP/Plane 1 code points), transparently retries
/// once with deterministic ASCII `_uXXXX` fallback segments.
pub fn create_unique_export_file(
    target_root: &Path,
    entry: &DeletedFileEntry,
    path_mode: ExportPathMode,
) -> Result<(PathBuf, File), String> {
    let segments = match path_mode {
        ExportPathMode::PreserveStructure => sanitize_relative_export_path(&entry.full_path),
        ExportPathMode::Flatten => vec![sanitize_filename_segment(&entry.name)],
    };

    create_unique_export_file_from_segments(target_root, &segments)
}

const FLUSH_TRANSIENT_BACKOFF_MS: [u64; 3] = [50, 100, 150];

fn is_transient_av_lock_error(err: &std::io::Error) -> bool {
    err.kind() == ErrorKind::PermissionDenied
        || matches!(err.raw_os_error(), Some(32) | Some(33)) // ERROR_SHARING_VIOLATION / LOCK_VIOLATION
}

fn flush_with_transient_retry<W: Write>(
    writer: &mut BufWriter<W>,
    backoff_ms: &[u64],
) -> std::io::Result<()> {
    let mut attempt = 0usize;
    loop {
        match writer.flush() {
            Ok(()) => return Ok(()),
            Err(err) if is_transient_av_lock_error(&err) && attempt < backoff_ms.len() => {
                let delay = backoff_ms[attempt];
                attempt += 1;
                if delay > 0 {
                    std::thread::sleep(std::time::Duration::from_millis(delay));
                }
            }
            Err(err) => return Err(err),
        }
    }
}

/// Flushes an export [`BufWriter`] with transient antivirus-lock backoff and consumes it.
pub(crate) fn flush_export_writer<W: Write>(mut writer: BufWriter<W>) -> std::io::Result<()> {
    match flush_with_transient_retry(&mut writer, &FLUSH_TRANSIENT_BACKOFF_MS) {
        Ok(()) => writer.into_inner().map(|_| ()).map_err(|e| e.into_error()),
        Err(err) => {
            drop(writer);
            Err(err)
        }
    }
}

/// Executes a batch streaming export with optional offline `source_image_path` protection.
#[allow(clippy::too_many_arguments)]
pub fn run_export_with_source<S: RecoverySessionBackend, F: FnMut(RecoveryExportProgress)>(
    session: &S,
    reader: &mut dyn VolumeReader,
    source_vol: &VolumeIdentityInfo,
    target_vol: &VolumeIdentityInfo,
    req: &ExportFilesRequest,
    op_id: u64,
    cancel_flag: &AtomicBool,
    app_data_dir: Option<&Path>,
    exe_dir: Option<&Path>,
    source_image_path: Option<&Path>,
    mut on_progress: F,
) -> ExportFilesResult {
    let preflight = preflight_export_with_source(
        session,
        source_vol,
        target_vol,
        &req.target_dir,
        &req.frns,
        app_data_dir,
        exe_dir,
        source_image_path,
    );

    if !preflight.can_proceed {
        let reason = preflight.blocking_reasons.join("；");
        on_progress(RecoveryExportProgress {
            op_id,
            phase: RecoveryOpPhase::Failed,
            current_index: 0,
            total_files: preflight.selected_count,
            current_file_name: String::new(),
            bytes_written: 0,
            total_bytes: preflight.total_logical_bytes,
            succeeded_count: 0,
            failed_count: preflight.selected_count,
            message: Some(reason.clone()),
        });
        return ExportFilesResult {
            phase: RecoveryOpPhase::Failed,
            target_dir: req.target_dir.clone(),
            total_requested: preflight.selected_count,
            succeeded_count: 0,
            partial_count: 0,
            failed_count: preflight.selected_count,
            cancelled: false,
            total_bytes_written: 0,
            total_bad_bytes: 0,
            exported_items: Vec::new(),
            failed_items: Vec::new(),
            stop_reason: Some(reason),
        };
    }

    if preflight.is_same_volume && !req.allow_same_volume {
        let reason = "目标目录与源卷相同，需用户显式确认高风险提示后才允许继续导出".to_string();
        on_progress(RecoveryExportProgress {
            op_id,
            phase: RecoveryOpPhase::Failed,
            current_index: 0,
            total_files: preflight.selected_count,
            current_file_name: String::new(),
            bytes_written: 0,
            total_bytes: preflight.total_logical_bytes,
            succeeded_count: 0,
            failed_count: preflight.selected_count,
            message: Some(reason.clone()),
        });
        return ExportFilesResult {
            phase: RecoveryOpPhase::Failed,
            target_dir: req.target_dir.clone(),
            total_requested: preflight.selected_count,
            succeeded_count: 0,
            partial_count: 0,
            failed_count: preflight.selected_count,
            cancelled: false,
            total_bytes_written: 0,
            total_bad_bytes: 0,
            exported_items: Vec::new(),
            failed_items: Vec::new(),
            stop_reason: Some(reason),
        };
    }

    let target_root = match validate_export_target_dir_with_source(
        &req.target_dir,
        app_data_dir,
        exe_dir,
        source_image_path,
    ) {
        Ok(p) => p,
        Err(reason) => {
            return ExportFilesResult {
                phase: RecoveryOpPhase::Failed,
                target_dir: req.target_dir.clone(),
                total_requested: preflight.selected_count,
                succeeded_count: 0,
                partial_count: 0,
                failed_count: preflight.selected_count,
                cancelled: false,
                total_bytes_written: 0,
                total_bad_bytes: 0,
                exported_items: Vec::new(),
                failed_items: Vec::new(),
                stop_reason: Some(reason),
            };
        }
    };

    let source_img_keys = source_image_path.map(path_keys_resolving_ancestors);
    let selected = select_entries_by_frn(session, &req.frns);
    let total_files = selected.len();
    let total_bytes = preflight.total_logical_bytes;
    let mut exported_items = Vec::new();
    let mut failed_items = Vec::new();
    let mut total_bytes_written = 0u64;
    let mut total_bad_bytes = 0u64;
    let mut partial_count = 0usize;
    let mut phase = RecoveryOpPhase::Completed;
    let mut stop_reason = None;
    let start = Instant::now();
    let mut last_emit_ms = 0u64;

    on_progress(RecoveryExportProgress {
        op_id,
        phase: RecoveryOpPhase::Running,
        current_index: 0,
        total_files,
        current_file_name: String::new(),
        bytes_written: 0,
        total_bytes,
        succeeded_count: 0,
        failed_count: 0,
        message: None,
    });

    for (idx, entry) in selected.iter().enumerate() {
        if cancel_flag.load(Ordering::SeqCst) {
            phase = RecoveryOpPhase::Cancelled;
            stop_reason = Some("已按用户请求取消导出".to_string());
            break;
        }

        let (dest_path, file) = match create_unique_export_file(&target_root, entry, req.path_mode)
        {
            Ok(pair) => pair,
            Err(reason) => {
                failed_items.push(ExportItemFailure {
                    frn: entry.frn,
                    name: entry.name.clone(),
                    reason,
                });
                continue;
            }
        };

        if let Some(ref img_keys) = source_img_keys {
            let dest_keys = path_keys_resolving_ancestors(&dest_path);
            if any_key_is_same_or_descendant(&dest_keys, img_keys) {
                drop(file);
                let _ = fs::remove_file(to_fs_path(&dest_path));
                failed_items.push(ExportItemFailure {
                    frn: entry.frn,
                    name: entry.name.clone(),
                    reason: "导出目标与离线源镜像文件冲突，已拦截".to_string(),
                });
                continue;
            }
        }

        let mut writer = BufWriter::with_capacity(256 * 1024, file);
        let base_written = total_bytes_written;
        let extract_res = session.extract_entry_with_options(
            reader,
            entry,
            &mut writer,
            cancel_flag,
            None,
            |cur_file_written| {
                let elapsed = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                if elapsed.saturating_sub(last_emit_ms) >= EXPORT_PROGRESS_THROTTLE_MS {
                    last_emit_ms = elapsed;
                    on_progress(RecoveryExportProgress {
                        op_id,
                        phase: RecoveryOpPhase::Running,
                        current_index: idx + 1,
                        total_files,
                        current_file_name: entry.name.clone(),
                        bytes_written: base_written.saturating_add(cur_file_written),
                        total_bytes,
                        succeeded_count: exported_items.len(),
                        failed_count: failed_items.len(),
                        message: None,
                    });
                }
            },
        );

        match extract_res {
            Ok(report) => {
                let flush_res = flush_export_writer(writer);
                if let Err(err) = flush_res {
                    let _ = fs::remove_file(to_fs_path(&dest_path));
                    failed_items.push(ExportItemFailure {
                        frn: entry.frn,
                        name: entry.name.clone(),
                        reason: format!("写入磁盘缓冲刷盘失败：{err}"),
                    });
                    continue;
                }
                if report.bad_bytes > 0 {
                    partial_count = partial_count.saturating_add(1);
                }
                total_bytes_written = total_bytes_written.saturating_add(report.bytes_written);
                total_bad_bytes = total_bad_bytes.saturating_add(report.bad_bytes);
                exported_items.push(ExportedItemRecord {
                    frn: entry.frn,
                    name: entry.name.clone(),
                    saved_path: strip_verbatim_prefix_str(&dest_path.to_string_lossy()),
                    bytes_written: report.bytes_written,
                    partial_bad_bytes: report.bad_bytes,
                    fixup_degraded: report.fixup_degraded,
                });
            }
            Err(ExtractError::Cancelled) => {
                drop(writer);
                let _ = fs::remove_file(to_fs_path(&dest_path));
                phase = RecoveryOpPhase::Cancelled;
                stop_reason = Some("已按用户请求取消导出".to_string());
                break;
            }
            Err(ExtractError::Disconnected(msg)) => {
                drop(writer);
                let _ = fs::remove_file(to_fs_path(&dest_path));
                phase = RecoveryOpPhase::Disconnected;
                stop_reason = Some(format!("导出期间源设备断开：{msg}"));
                failed_items.push(ExportItemFailure {
                    frn: entry.frn,
                    name: entry.name.clone(),
                    reason: msg,
                });
                break;
            }
            Err(other) => {
                drop(writer);
                let _ = fs::remove_file(to_fs_path(&dest_path));
                failed_items.push(ExportItemFailure {
                    frn: entry.frn,
                    name: entry.name.clone(),
                    reason: other.to_string(),
                });
            }
        }
    }

    let final_result = ExportFilesResult {
        phase,
        target_dir: strip_verbatim_prefix_str(&target_root.to_string_lossy()),
        total_requested: total_files,
        succeeded_count: exported_items.len(),
        partial_count,
        failed_count: failed_items.len(),
        cancelled: phase == RecoveryOpPhase::Cancelled,
        total_bytes_written,
        total_bad_bytes,
        exported_items,
        failed_items,
        stop_reason: stop_reason.clone(),
    };

    on_progress(RecoveryExportProgress {
        op_id,
        phase,
        current_index: total_files,
        total_files,
        current_file_name: String::new(),
        bytes_written: total_bytes_written,
        total_bytes,
        succeeded_count: final_result.succeeded_count,
        failed_count: final_result.failed_count,
        message: stop_reason,
    });

    final_result
}

/// Executes a batch streaming export using the supplied `VolumeReader`.
/// Enforces preflight checks, explicit `allow_same_volume`, `create_new` collision handling,
/// per-item error isolation, bad-sector partial retention, and throttled progress callbacks.
#[allow(clippy::too_many_arguments)]
pub fn run_export_with_reader<S: RecoverySessionBackend, F: FnMut(RecoveryExportProgress)>(
    session: &S,
    reader: &mut dyn VolumeReader,
    source_vol: &VolumeIdentityInfo,
    target_vol: &VolumeIdentityInfo,
    req: &ExportFilesRequest,
    op_id: u64,
    cancel_flag: &AtomicBool,
    app_data_dir: Option<&Path>,
    exe_dir: Option<&Path>,
    on_progress: F,
) -> ExportFilesResult {
    run_export_with_source(
        session,
        reader,
        source_vol,
        target_vol,
        req,
        op_id,
        cancel_flag,
        app_data_dir,
        exe_dir,
        None,
        on_progress,
    )
}

/// Strictly bounded whitelist preview reader.
///
/// Never reads more than `4 KiB` (Hex), `64 KiB` (Text), or `8 MiB` (Image/Auto raster),
/// and short-circuits blocked extensions (`SVG`/`HTML`/`PDF`/scripts) with **0 disk reads**.
pub fn run_preview_with_reader<S: RecoverySessionBackend>(
    session: &S,
    reader: &mut dyn VolumeReader,
    entry: &DeletedFileEntry,
    mode: PreviewMode,
    is_ssd: bool,
    cancel_flag: &AtomicBool,
) -> Result<RecoveryPreviewResponse, ExtractError> {
    if let Some(ext) = is_blocked_preview_extension(&entry.name) {
        return Ok(RecoveryPreviewResponse {
            frn: entry.frn,
            name: entry.name.clone(),
            file_size: entry.file_size,
            bytes_read: 0,
            suspected_trim: None,
            fixup_degraded: entry.fixup_degraded,
            payload: PreviewPayloadDto::Blocked {
                reason: format!("出于安全考虑，禁止在应用内预览 .{ext} 文件（仍可安全导出）"),
            },
        });
    }

    if mode == PreviewMode::Image && entry.file_size > MAX_IMAGE_PREVIEW_BYTES as u64 {
        return Ok(RecoveryPreviewResponse {
            frn: entry.frn,
            name: entry.name.clone(),
            file_size: entry.file_size,
            bytes_read: 0,
            suspected_trim: None,
            fixup_degraded: entry.fixup_degraded,
            payload: PreviewPayloadDto::Blocked {
                reason: format!(
                    "图片超过 {} MiB 安全预览上限（仍可安全导出）",
                    MAX_IMAGE_PREVIEW_BYTES / (1024 * 1024)
                ),
            },
        });
    }

    let initial_cap = match mode {
        PreviewMode::Hex => MAX_HEX_PREVIEW_BYTES as u64,
        PreviewMode::Text | PreviewMode::Auto => MAX_TEXT_PREVIEW_BYTES as u64,
        PreviewMode::Image => MAX_IMAGE_PREVIEW_BYTES as u64,
    };

    let mut data = Vec::new();
    let mut rep = session.extract_entry_with_options(
        reader,
        entry,
        &mut data,
        cancel_flag,
        Some(initial_cap),
        |_| {},
    )?;

    // In Auto mode, upgrade to full image read (<= 8 MiB) ONLY if the header matches raster magic.
    if mode == PreviewMode::Auto
        && entry.file_size <= MAX_IMAGE_PREVIEW_BYTES as u64
        && entry.file_size > data.len() as u64
        && detect_raster_image_mime(&data).is_some()
    {
        data.clear();
        rep = session.extract_entry_with_options(
            reader,
            entry,
            &mut data,
            cancel_flag,
            Some(MAX_IMAGE_PREVIEW_BYTES as u64),
            |_| {},
        )?;
    }

    let suspected_trim = if is_ssd {
        session.probe_entry_trim(reader, entry).ok().flatten()
    } else {
        None
    };

    let bytes_read = u64::try_from(data.len()).unwrap_or(u64::MAX);
    let payload = match build_safe_preview(&entry.name, &data, entry.file_size, mode) {
        PreviewPayload::Text { text, truncated } => PreviewPayloadDto::Text { text, truncated },
        PreviewPayload::Hex { bytes, truncated } => PreviewPayloadDto::Hex { bytes, truncated },
        PreviewPayload::RasterImage { mime, bytes } => PreviewPayloadDto::RasterImage {
            mime: mime.to_string(),
            data_base64: encode_base64(&bytes),
        },
        PreviewPayload::Blocked { reason } => PreviewPayloadDto::Blocked { reason },
    };

    Ok(RecoveryPreviewResponse {
        frn: entry.frn,
        name: entry.name.clone(),
        file_size: entry.file_size,
        bytes_read,
        suspected_trim,
        fixup_degraded: rep.fixup_degraded,
        payload,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery::ntfs::scanner::{DataEncoding, FileHealth};

    #[derive(Debug)]
    struct FlakyWriter {
        remaining_errors: usize,
        error_kind: ErrorKind,
        attempts: usize,
        data: Vec<u8>,
    }

    impl Write for FlakyWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.attempts += 1;
            if self.remaining_errors > 0 {
                self.remaining_errors -= 1;
                return Err(std::io::Error::new(self.error_kind, "simulated lock"));
            }
            self.data.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct DummyBackend {
        entries: Vec<DeletedFileEntry>,
    }

    impl RecoverySessionBackend for DummyBackend {
        fn entries(&self) -> &[DeletedFileEntry] {
            &self.entries
        }

        fn extract_entry_with_options<W: Write, F: FnMut(u64)>(
            &self,
            _reader: &mut dyn VolumeReader,
            _entry: &DeletedFileEntry,
            _writer: &mut W,
            _cancel_flag: &AtomicBool,
            _max_bytes: Option<u64>,
            _on_bytes_written: F,
        ) -> Result<ExtractReport, ExtractError> {
            unreachable!()
        }

        fn probe_entry_trim(
            &self,
            _reader: &mut dyn VolumeReader,
            _entry: &DeletedFileEntry,
        ) -> Result<Option<bool>, ExtractError> {
            unreachable!()
        }
    }

    fn make_entry(frn: u64, name: &str) -> DeletedFileEntry {
        DeletedFileEntry {
            frn,
            sequence_number: 1,
            file_size: 16,
            name: name.to_string(),
            full_path: format!(r"\{name}"),
            extension: String::new(),
            created_ms: None,
            modified_ms: None,
            is_resident: true,
            is_sparse: false,
            encoding: DataEncoding::Plain,
            health: FileHealth::Good,
            overlap_ratio: None,
            fixup_degraded: false,
            orphaned: false,
            from_recycle_bin: false,
            is_recycle_metadata: false,
            is_system_meta: false,
            fragmentation_uncertain: false,
        }
    }

    #[test]
    fn flush_transient_retry_succeeds_after_temporary_lock() {
        let writer = FlakyWriter {
            remaining_errors: 2,
            error_kind: ErrorKind::PermissionDenied,
            attempts: 0,
            data: Vec::new(),
        };
        let mut bw = BufWriter::with_capacity(64, writer);
        bw.write_all(b"recovered-bytes").unwrap();
        flush_with_transient_retry(&mut bw, &[0, 0, 0]).unwrap();
        let inner = bw.into_inner().unwrap();
        assert_eq!(inner.attempts, 3);
        assert_eq!(inner.data, b"recovered-bytes");
    }

    #[test]
    fn flush_transient_retry_fails_when_permission_denied_persists() {
        let writer = FlakyWriter {
            remaining_errors: 10,
            error_kind: ErrorKind::PermissionDenied,
            attempts: 0,
            data: Vec::new(),
        };
        let mut bw = BufWriter::with_capacity(64, writer);
        bw.write_all(b"must-not-succeed").unwrap();
        let err = flush_with_transient_retry(&mut bw, &[0, 0, 0]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
        assert_eq!(bw.get_ref().attempts, 4);
    }

    #[test]
    fn flush_non_transient_error_does_not_retry() {
        let writer = FlakyWriter {
            remaining_errors: 10,
            error_kind: ErrorKind::BrokenPipe,
            attempts: 0,
            data: Vec::new(),
        };
        let mut bw = BufWriter::with_capacity(64, writer);
        bw.write_all(b"broken").unwrap();
        let err = flush_with_transient_retry(&mut bw, &[0, 0, 0]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BrokenPipe);
        assert_eq!(bw.get_ref().attempts, 1);
    }

    #[test]
    fn select_entries_by_frn_preserves_order_and_deduplicates() {
        let backend = DummyBackend {
            entries: vec![
                make_entry(10, "a.txt"),
                make_entry(20, "b.txt"),
                make_entry(30, "c.txt"),
            ],
        };
        let selected = select_entries_by_frn(&backend, &[30, 10, 30, 999, 20]);
        let frns: Vec<u64> = selected.into_iter().map(|e| e.frn).collect();
        assert_eq!(frns, vec![30, 10, 20]);
    }
}
