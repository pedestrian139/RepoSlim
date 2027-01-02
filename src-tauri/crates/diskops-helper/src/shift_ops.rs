//! Stage 3B pure-Rust online locked right-shift engine, double-barrier `.rslim-shiftjournal`
//! crash-resume state machine, NTFS primary/backup VBR `HiddenSectors` patcher, and end-to-end
//! rebootless `C <- D` + sandwiched WinRE orchestrator.
//!
//! Compile-time isolation invariant:
//! Zero Win32 IOCTLs live here; all platform operations are abstracted behind
//! [`PartitionShiftBackend`] and [`WinReController`] so all 5 crash/resume boundaries are
//! deterministically unit-tested in memory against `MemoryBlockDevice` and `TempDir`.

use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use diskops_proto::{
    compute_shift_chunk_size, constant_time_eq, decode_and_verify_shift_journal,
    encode_shift_journal, evaluate_rollback_policy, sha256_hex,
    validate_shift_disk_serial_requirement, verify_snapshot_hardware_compat,
    DiskOpDiagnostics, DiskOpKind, DiskOpPlan, DiskOpPlanDraft, DiskOpReceipt,
    HelperBitLockerStatus, ProgressReporter, RollbackScope, ShiftJournalPhase, ShiftJournalRecord,
    ShiftOpResult, VerifiedShiftJournal, MAX_SHIFT_JOURNAL_BYTES, MIN_SHIFT_DISTANCE_BYTES,
    PLAN_VERSION, SHIFT_JOURNAL_FORMAT_VERSION,
};

use crate::block_device::{
    BitLockerProbeStatus, BlockDevice, ChunkCopyError, LiveDiskInspection, LiveVolumeInfo,
    RollbackPathResolver, VolumeLocker,
};
use crate::guards::{
    boot_sector_has_any_bitlocker_signature, run_preflight_guards_stage3b,
    validate_shift_geometry_bounds, ResumeJournalContext,
};
use crate::resize_ops::{
    execute_online_grow_with_pre_snapshot, execute_online_shrink_with_pre_snapshot,
    BackendIoError, VolumeResizeBackend,
};
use crate::snapshot_ops::{
    capture_metadata_snapshot, load_and_verify_snapshot_file, make_error_receipt, now_unix_ms,
    path_contains_symlink_or_reparse, persist_snapshot_atomically,
};

const MOUNT_POLL_MAX_ATTEMPTS: u32 = 100;
const MOUNT_POLL_INTERVAL_MS: u64 = 150;
const MOUNT_POLL_NUDGE_ATTEMPT: u32 = 14;

/// Outcome of updating a partition slot's `StartingOffset` in the partition table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartitionTableUpdateOutcome {
    Updated,
    /// Resume idempotency: slot already points to `new_starting_offset` with expected length.
    AlreadyAtTarget,
}

/// Platform abstraction for Stage 3B partition-table shift and post-shift mount-point recovery.
pub trait PartitionShiftBackend {
    fn update_partition_starting_offset(
        &mut self,
        partition_number: u32,
        expected_starting_offset: u64,
        expected_partition_length: u64,
        new_starting_offset: u64,
        new_hidden_sectors: u32,
    ) -> Result<PartitionTableUpdateOutcome, BackendIoError>;

    fn find_volume_at_offset(
        &mut self,
        disk_number: u32,
        starting_offset: u64,
        partition_length: u64,
    ) -> Result<Option<LiveVolumeInfo>, BackendIoError>;

    fn restore_mount_point(
        &mut self,
        volume_guid_path: &str,
        mount_point: &str,
        previous_volume_guid_path: Option<&str>,
    ) -> Result<(), BackendIoError>;

    /// Removes `mount_point` strictly if it currently resolves to `expected_volume_guid_path`.
    fn remove_mount_point_if_bound(
        &mut self,
        _expected_volume_guid_path: &str,
        _mount_point: &str,
    ) -> Result<(), BackendIoError> {
        Ok(())
    }

    fn sleep_ms(&self, ms: u64);
}

/// Tri-state result of querying host WinRE configuration via `reagentc /info`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WinReQueryStatus {
    /// WinRE is enabled and points to a concrete `(harddisk_number, partition_number)`.
    Active { disk: u32, partition: u32 },
    /// WinRE was positively identified as disabled (e.g. all-zero BCD GUID or explicit disabled label).
    Disabled,
    /// `reagentc /info` failed, returned unreadable encoding, or output could not be classified.
    Unknown(String),
}

/// Platform abstraction for inspecting, disabling, and re-enabling host WinRE via `reagentc.exe`.
pub trait WinReController {
    /// Queries host WinRE status with explicit tri-state classification.
    fn query_winre_status(&mut self) -> WinReQueryStatus;
    fn disable_winre(&mut self) -> Result<(), String>;
    fn enable_winre(&mut self) -> Result<(), String>;
}

/// Stub backend used by Stage 2 compatibility wrappers.
pub struct UnsupportedShiftBackend;

impl PartitionShiftBackend for UnsupportedShiftBackend {
    fn update_partition_starting_offset(
        &mut self,
        _partition_number: u32,
        _expected_starting_offset: u64,
        _expected_partition_length: u64,
        _new_starting_offset: u64,
        _new_hidden_sectors: u32,
    ) -> Result<PartitionTableUpdateOutcome, BackendIoError> {
        Err(BackendIoError::new(None, "当前调用路径未启用分区右移后端"))
    }

    fn find_volume_at_offset(
        &mut self,
        _disk_number: u32,
        _starting_offset: u64,
        _partition_length: u64,
    ) -> Result<Option<LiveVolumeInfo>, BackendIoError> {
        Ok(None)
    }

    fn restore_mount_point(
        &mut self,
        _volume_guid_path: &str,
        _mount_point: &str,
        _previous_volume_guid_path: Option<&str>,
    ) -> Result<(), BackendIoError> {
        Err(BackendIoError::new(None, "当前调用路径未启用挂载点恢复后端"))
    }

    fn sleep_ms(&self, _ms: u64) {}
}

/// No-op WinRE controller used by Stage 2 compatibility wrappers and isolated tests.
pub struct NoopWinReController;

impl WinReController for NoopWinReController {
    fn query_winre_status(&mut self) -> WinReQueryStatus {
        WinReQueryStatus::Disabled
    }

    fn disable_winre(&mut self) -> Result<(), String> {
        Err("当前调用路径禁止调用 reagentc /disable".to_string())
    }

    fn enable_winre(&mut self) -> Result<(), String> {
        Err("当前调用路径禁止调用 reagentc /enable".to_string())
    }
}

/// Decodes raw `reagentc` stdout bytes supporting UTF-16LE (with/without BOM), UTF-16BE (with BOM),
/// UTF-8 (with/without BOM), and OEM/single-byte fallback where ASCII structural markers stay intact.
pub fn decode_reagentc_output_bytes(raw: &[u8]) -> Result<String, String> {
    if raw.is_empty() {
        return Err("reagentc /info 输出为空".to_string());
    }
    if let Some(rest) = raw.strip_prefix(&[0xFF, 0xFE]) {
        return decode_utf16_pairs(rest, false);
    }
    if let Some(rest) = raw.strip_prefix(&[0xFE, 0xFF]) {
        return decode_utf16_pairs(rest, true);
    }
    if let Some(rest) = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        if rest.contains(&0) {
            return Err("reagentc /info UTF-8 输出包含异常 NUL 字节".to_string());
        }
        return Ok(String::from_utf8_lossy(rest).into_owned());
    }
    // BOM-less UTF-16LE heuristic: even byte count with >=25% ASCII UTF-16LE code units.
    if raw.len() >= 4 && raw.len().is_multiple_of(2) {
        let pairs = raw.len() / 2;
        let nul_hi = raw
            .as_chunks::<2>()
            .0
            .iter()
            .filter(|c| c[1] == 0 && c[0] != 0)
            .count();
        if nul_hi * 4 >= pairs {
            return decode_utf16_pairs(raw, false);
        }
    }
    if raw.contains(&0) {
        return Err("reagentc /info 输出包含无法识别的二进制/NUL 字节".to_string());
    }
    Ok(String::from_utf8_lossy(raw).into_owned())
}

fn decode_utf16_pairs(bytes: &[u8], big_endian: bool) -> Result<String, String> {
    if !bytes.len().is_multiple_of(2) {
        return Err("reagentc /info UTF-16 字节长度为奇数，输出被截断".to_string());
    }
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&[a, b]| {
            if big_endian {
                u16::from_be_bytes([a, b])
            } else {
                u16::from_le_bytes([a, b])
            }
        })
        .collect();
    String::from_utf16(&units).map_err(|_| "reagentc /info UTF-16 解码失败".to_string())
}

/// Locale-independent tri-state `reagentc /info` text parser.
pub fn parse_reagentc_info_status(output: &str) -> WinReQueryStatus {
    const ZERO_GUID: &str = "00000000-0000-0000-0000-000000000000";
    if output.trim().is_empty() {
        return WinReQueryStatus::Unknown("reagentc /info 输出为空白".to_string());
    }
    let lower = output.to_ascii_lowercase();
    if lower.contains(ZERO_GUID) {
        return WinReQueryStatus::Disabled;
    }

    let mut fallback: Option<(u32, u32)> = None;
    for line in lower.lines() {
        if let Some(pair) = extract_harddisk_partition_pair(line) {
            if line.contains("\\recovery\\") || line.contains("\\windowsre") {
                return WinReQueryStatus::Active {
                    disk: pair.0,
                    partition: pair.1,
                };
            }
            if fallback.is_none() {
                fallback = Some(pair);
            }
        }
    }
    if let Some((disk, partition)) = fallback {
        return WinReQueryStatus::Active { disk, partition };
    }
    if lower.contains("windows re") && (lower.contains("disabled") || output.contains("已禁用")) {
        return WinReQueryStatus::Disabled;
    }
    WinReQueryStatus::Unknown(
        "reagentc /info 输出无法识别为有效的 WinRE 启用或禁用状态".to_string(),
    )
}

/// Decodes raw `reagentc /info` bytes and parses them into [`WinReQueryStatus`].
pub fn parse_reagentc_info_bytes(raw: &[u8]) -> WinReQueryStatus {
    match decode_reagentc_output_bytes(raw) {
        Ok(text) => parse_reagentc_info_status(&text),
        Err(err) => WinReQueryStatus::Unknown(err),
    }
}

/// Compatibility helper returning `Some((disk, part))` only when WinRE is positively `Active`.
pub fn parse_reagentc_info_output(output: &str) -> Option<(u32, u32)> {
    match parse_reagentc_info_status(output) {
        WinReQueryStatus::Active { disk, partition } => Some((disk, partition)),
        WinReQueryStatus::Disabled | WinReQueryStatus::Unknown(_) => None,
    }
}

fn extract_harddisk_partition_pair(line_lower: &str) -> Option<(u32, u32)> {
    const PREFIX: &str = r"\\?\globalroot\device\harddisk";
    let idx = line_lower.find(PREFIX)?;
    let rest = &line_lower[idx + PREFIX.len()..];
    let (disk_str, after_disk) = rest.split_once(r"\partition")?;
    let disk_num: u32 = disk_str.parse().ok()?;
    let part_digits_len = after_disk
        .bytes()
        .take_while(|b| b.is_ascii_digit())
        .count();
    if part_digits_len == 0 {
        return None;
    }
    let part_num: u32 = after_disk[..part_digits_len].parse().ok()?;
    if part_num == 0 {
        return None;
    }
    Some((disk_num, part_num))
}

/// Computes `HiddenSectors` clamped to `u32::MAX` (for `> 2 TiB` partition starting LBAs).
pub fn compute_ntfs_hidden_sectors(starting_offset: u64, logical_sector_size: u32) -> u32 {
    let sec = u64::from(logical_sector_size.max(1));
    u32::try_from(starting_offset / sec).unwrap_or(u32::MAX)
}

/// Extracts the primary drive-letter root (e.g. `"D:\\"`) from volume mount points, if any.
pub fn extract_drive_letter_root(mount_points: &[String]) -> Option<String> {
    for mp in mount_points {
        let trimmed = mp.trim();
        let b = trimmed.as_bytes();
        if b.len() == 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/') {
            return Some(format!("{}:\\", (b[0] as char).to_ascii_uppercase()));
        }
        if b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
            return Some(format!("{}:\\", (b[0] as char).to_ascii_uppercase()));
        }
    }
    None
}

// ============================================================================
// Atomic `.rslim-shiftjournal` Persistence (Double-Barrier Barrier 2)
// ============================================================================

fn describe_existing_journal_conflict(target_path: &Path) -> String {
    if let Ok(existing) = load_and_verify_journal_file(target_path) {
        if !matches!(existing.record.phase, ShiftJournalPhase::Completed) {
            return format!(
                "目标续传日志路径已存在未完成的旧事务（op_id={}, 分区 #{}, 阶段 {:?}）：请先完成断点续传或更换新的日志文件名，已拒绝覆写 {}",
                existing.record.op_id,
                existing.record.partition_number,
                existing.record.phase,
                target_path.display()
            );
        }
        return format!(
            "目标续传日志路径已存在历史日志（op_id={}）：为防止覆写历史记录，请更换新的日志文件名：{}",
            existing.record.op_id,
            target_path.display()
        );
    }
    format!(
        "目标续传日志路径已存在文件，为防止覆写未完成事务日志已拒绝创建：{}",
        target_path.display()
    )
}

fn ensure_journal_path_available(path: &Path, label: &str) -> Result<(), (String, String)> {
    if path_contains_symlink_or_reparse(path)
        .map_err(|e| ("JOURNAL_PATH_INVALID".to_string(), format!("{label} 路径核验失败：{e}")))?
    {
        return Err((
            "ROLLBACK_POLICY_REJECTED".to_string(),
            format!("{label} 路径包含符号链接或 NTFS 重解析点，已拒绝"),
        ));
    }
    if fs::symlink_metadata(path).is_ok() {
        return Err((
            "JOURNAL_PATH_ALREADY_EXISTS".to_string(),
            describe_existing_journal_conflict(path),
        ));
    }
    Ok(())
}

fn journal_same_transaction(a: &ShiftJournalRecord, b: &ShiftJournalRecord) -> bool {
    a.op_id == b.op_id
        && a.target_disk_number == b.target_disk_number
        && a.serial_number == b.serial_number
        && a.partition_number == b.partition_number
        && a.old_starting_offset == b.old_starting_offset
        && a.new_starting_offset == b.new_starting_offset
        && a.partition_length == b.partition_length
        && constant_time_eq(a.snapshot_sha256.as_bytes(), b.snapshot_sha256.as_bytes())
}

fn write_and_verify_journal_temp(
    parent: &Path,
    file_name: &str,
    record: &ShiftJournalRecord,
) -> Result<(PathBuf, String), String> {
    let (encoded, expected_sha) =
        encode_shift_journal(record).map_err(|e| format!("编码续传日志失败：{e}"))?;
    let pid = std::process::id();
    let mut rand_bytes = [0u8; 8];
    getrandom::fill(&mut rand_bytes)
        .map_err(|e| format!("生成临时续传日志随机后缀失败：{e}"))?;
    let rand_hex = u64::from_le_bytes(rand_bytes);
    let tmp_path = parent.join(format!("{file_name}.rslim-jtmp-{pid}-{rand_hex:016x}"));

    let res = (|| -> Result<(), String> {
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create_new(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            opts.share_mode(0);
        }
        let mut file = opts
            .open(&tmp_path)
            .map_err(|e| format!("创建同目录临时续传日志失败：{e}"))?;
        file.write_all(&encoded)
            .map_err(|e| format!("写入临时续传日志失败：{e}"))?;
        file.sync_all()
            .map_err(|e| format!("刷新临时续传日志(FlushFileBuffers)失败：{e}"))?;

        file.seek(SeekFrom::Start(0))
            .map_err(|e| format!("回绕临时续传日志句柄失败：{e}"))?;
        let mut read_back = Vec::with_capacity(encoded.len());
        file.take((MAX_SHIFT_JOURNAL_BYTES as u64) + 1)
            .read_to_end(&mut read_back)
            .map_err(|e| format!("回读校验临时续传日志失败：{e}"))?;
        let actual_sha = sha256_hex(&read_back);
        if !constant_time_eq(actual_sha.as_bytes(), expected_sha.as_bytes()) {
            return Err("临时续传日志回读 SHA-256 校验失败".to_string());
        }
        decode_and_verify_shift_journal(&read_back)
            .map_err(|e| format!("临时续传日志回读解析校验失败：{e}"))?;
        Ok(())
    })();

    if let Err(err) = res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok((tmp_path, expected_sha))
}

/// Atomically creates a brand-new `.rslim-shiftjournal` for a fresh shift transaction,
/// strictly refusing to overwrite ANY existing file (especially an unfinished journal).
pub fn create_initial_journal_atomically(
    target_path: &Path,
    record: &ShiftJournalRecord,
) -> Result<String, String> {
    if path_contains_symlink_or_reparse(target_path)? {
        return Err("目标续传日志路径包含符号链接或 NTFS 重解析点，已拒绝落盘".to_string());
    }
    let parent = target_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| "续传日志路径缺少父目录".to_string())?;
    if !parent.exists() {
        return Err(format!("续传日志父目录不存在：{}", parent.display()));
    }
    if fs::symlink_metadata(target_path).is_ok() {
        return Err(describe_existing_journal_conflict(target_path));
    }
    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "续传日志文件名非法".to_string())?;
    let (tmp_path, expected_sha) = write_and_verify_journal_temp(parent, file_name, record)?;
    let move_res = (|| -> Result<(), String> {
        if path_contains_symlink_or_reparse(target_path)? {
            return Err("创建前检测到续传日志路径重解析点篡改，已中止".to_string());
        }
        rename_new_write_through(&tmp_path, target_path)
    })();
    if move_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    move_res.map(|()| expected_sha)
}

/// Atomically updates an existing `.rslim-shiftjournal` record belonging to the SAME transaction:
/// 1. Refuses symlinks / NTFS reparse points before creating temp file AND before replace.
/// 2. If `target_path` exists, verifies it decodes cleanly and matches `record`'s transaction
///    identity (`op_id`, disk, serial, partition, offsets, length, `snapshot_sha256`).
/// 3. Creates a unique temp file in the SAME directory (`create_new(true)` + `share_mode(0)`).
/// 4. Writes framed bytes + `sync_all()` (`FlushFileBuffers`) and readback-verifies SHA-256.
/// 5. Atomically replaces `target_path` via `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`.
pub fn persist_journal_atomically(
    target_path: &Path,
    record: &ShiftJournalRecord,
) -> Result<String, String> {
    if path_contains_symlink_or_reparse(target_path)? {
        return Err("目标续传日志路径包含符号链接或 NTFS 重解析点，已拒绝落盘".to_string());
    }
    let parent = target_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| "续传日志路径缺少父目录".to_string())?;
    if !parent.exists() {
        return Err(format!("续传日志父目录不存在：{}", parent.display()));
    }
    if fs::symlink_metadata(target_path).is_ok() {
        let existing = load_and_verify_journal_file(target_path).map_err(|e| {
            format!("拒绝覆写无法校验的现有续传日志（{e}）：{}", target_path.display())
        })?;
        if !journal_same_transaction(&existing.record, record) {
            return Err(format!(
                "续传日志事务身份不匹配（现有 op_id={} 分区 #{}，新记录 op_id={} 分区 #{}），已拒绝覆写",
                existing.record.op_id,
                existing.record.partition_number,
                record.op_id,
                record.partition_number
            ));
        }
    }

    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "续传日志文件名非法".to_string())?;
    let (tmp_path, expected_sha) = write_and_verify_journal_temp(parent, file_name, record)?;

    let write_res = (|| -> Result<(), String> {
        if path_contains_symlink_or_reparse(target_path)? {
            return Err("原子替换前检测到续传日志路径重解析点篡改，已中止".to_string());
        }
        rename_replace_write_through(&tmp_path, target_path)
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res.map(|()| expected_sha)
}

fn rename_new_write_through(from: &Path, to: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_WRITE_THROUGH};
        let from_w: Vec<u16> = from
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let to_w: Vec<u16> = to
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: Both paths are NUL-terminated UTF-16. Without MOVEFILE_REPLACE_EXISTING,
        // NTFS atomically refuses to overwrite any pre-existing journal file.
        let ok = unsafe { MoveFileExW(from_w.as_ptr(), to_w.as_ptr(), MOVEFILE_WRITE_THROUGH) };
        if ok == 0 {
            return Err(format!(
                "新建续传日志失败（目标可能已存在）：{}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        fs::hard_link(from, to)
            .map_err(|e| format!("新建续传日志失败（目标可能已存在）：{e}"))?;
        let _ = fs::remove_file(from);
        Ok(())
    }
}

fn rename_replace_write_through(from: &Path, to: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{
            MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
        };
        let from_w: Vec<u16> = from
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let to_w: Vec<u16> = to
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: Both paths are NUL-terminated UTF-16. Replacing existing journal checkpoint is
        // atomic and write-through on NTFS.
        let ok = unsafe {
            MoveFileExW(
                from_w.as_ptr(),
                to_w.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok == 0 {
            return Err(format!(
                "原子替换续传日志失败：{}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        fs::rename(from, to).map_err(|e| format!("原子替换续传日志失败：{e}"))
    }
}

/// Reads and verifies an existing `.rslim-shiftjournal` file refusing symlinks/reparse points.
pub fn load_and_verify_journal_file(path: &Path) -> Result<VerifiedShiftJournal, String> {
    if path_contains_symlink_or_reparse(path)? {
        return Err("续传日志路径包含符号链接或 NTFS 重解析点，已拒绝读取".to_string());
    }
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("无法访问续传日志 '{}'：{e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("续传日志路径不是普通文件：{}", path.display()));
    }
    if meta.len() > MAX_SHIFT_JOURNAL_BYTES as u64 {
        return Err(format!(
            "续传日志文件过大（{}B > {MAX_SHIFT_JOURNAL_BYTES}B）",
            meta.len()
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.share_mode(1); // FILE_SHARE_READ
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("打开续传日志失败：{e}"))?;
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take((MAX_SHIFT_JOURNAL_BYTES as u64) + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("读取续传日志失败：{e}"))?;
    decode_and_verify_shift_journal(&bytes).map_err(|e| e.to_string())
}

// ============================================================================
// NTFS Primary & Backup VBR `HiddenSectors` Patcher
// ============================================================================

fn is_ntfs_vbr(sector: &[u8], expected_bps: u32) -> bool {
    sector.len() >= 512
        && &sector[3..11] == b"NTFS    "
        && sector[510..512] == [0x55, 0xAA]
        && u32::from(u16::from_le_bytes([sector[11], sector[12]])) == expected_bps
}

/// Patches `HiddenSectors` (`0x1C..0x20`) on both primary and backup NTFS VBRs at
/// `new_starting_offset` and flushes the disk handle.
/// Returns `(primary_patched, backup_patched)`.
pub fn patch_ntfs_primary_and_backup_vbr<D: BlockDevice>(
    device: &mut D,
    new_starting_offset: u64,
    partition_length: u64,
    logical_sector_size: u32,
) -> Result<(bool, bool), String> {
    let sec_usize = logical_sector_size as usize;
    let sec_u64 = u64::from(logical_sector_size);
    let mut primary = vec![0u8; sec_usize];
    device.read_exact_at(new_starting_offset, &mut primary)?;

    if !is_ntfs_vbr(&primary, logical_sector_size) {
        return Ok((false, false));
    }

    let new_hidden = compute_ntfs_hidden_sectors(new_starting_offset, logical_sector_size);
    let hidden_le = new_hidden.to_le_bytes();
    let ntfs_total_sectors = u64::from_le_bytes(primary[0x28..0x30].try_into().unwrap());

    primary[0x1C..0x20].copy_from_slice(&hidden_le);
    device.write_exact_at(new_starting_offset, &primary)?;

    let mut backup_patched = false;
    if let Some(backup_rel) = ntfs_total_sectors.checked_mul(sec_u64) {
        if backup_rel >= sec_u64 {
            if let Some(backup_end_rel) = backup_rel.checked_add(sec_u64) {
                if backup_end_rel <= partition_length {
                    if let Some(backup_abs) = new_starting_offset.checked_add(backup_rel) {
                        let mut backup = vec![0u8; sec_usize];
                        if device.read_exact_at(backup_abs, &mut backup).is_ok()
                            && is_ntfs_vbr(&backup, logical_sector_size)
                        {
                            backup[0x1C..0x20].copy_from_slice(&hidden_le);
                            device.write_exact_at(backup_abs, &backup)?;
                            backup_patched = true;
                        }
                    }
                }
            }
        }
    }

    device.flush()?;
    Ok((true, backup_patched))
}

#[allow(clippy::too_many_arguments)]
fn make_shift_error_receipt(
    plan: &DiskOpPlan,
    stage: &str,
    error_code: &str,
    message: String,
    bitlocker_status: HelperBitLockerStatus,
    warnings: Vec<String>,
    diagnostics: Option<DiskOpDiagnostics>,
    snapshot_sha256: Option<String>,
    shift_result: Option<ShiftOpResult>,
) -> DiskOpReceipt {
    let mut r = make_error_receipt(
        plan,
        stage,
        error_code,
        message,
        bitlocker_status,
        warnings,
        diagnostics,
    );
    r.snapshot_sha256 = snapshot_sha256;
    r.shift_result = shift_result;
    r
}

fn check_path_policy<R: RollbackPathResolver>(
    plan: &DiskOpPlan,
    resolver: &R,
    path_str: &str,
    affected_volumes: &[LiveVolumeInfo],
    label: &str,
) -> Result<(), (String, String)> {
    let ctx = resolver
        .resolve_backup_path(Path::new(path_str), plan.target_disk_number, affected_volumes)
        .map_err(|e| {
            (
                "BACKUP_PATH_RESOLVE_FAILED".to_string(),
                format!("解析 {label} 路径失败：{e}"),
            )
        })?;
    evaluate_rollback_policy(plan.rollback_scope, &ctx)
        .map(|_| ())
        .map_err(|e| {
            (
                "ROLLBACK_POLICY_REJECTED".to_string(),
                format!("{label} 路径策略被拒绝：{e}"),
            )
        })
}

fn phase_label(phase: &ShiftJournalPhase) -> String {
    match phase {
        ShiftJournalPhase::CopyingData { .. } => "copying_data",
        ShiftJournalPhase::PatchingVbr => "patching_vbr",
        ShiftJournalPhase::UpdatingPartitionTable => "updating_partition_table",
        ShiftJournalPhase::RestoringMountPoints => "restoring_mount_points",
        ShiftJournalPhase::Completed => "completed",
    }
    .to_string()
}

// ============================================================================
// Core Double-Barrier Shift State Machine
// ============================================================================

struct ShiftExecInput<'a> {
    plan: &'a DiskOpPlan,
    journal_path: &'a Path,
    record: ShiftJournalRecord,
    live_target_volumes: Vec<LiveVolumeInfo>,
    fault_inject_abort_after_chunks: Option<u64>,
    bitlocker_status: HelperBitLockerStatus,
    warnings: Vec<String>,
    diagnostics: DiskOpDiagnostics,
    is_virtual_disk: bool,
    allow_unlocked_shift: bool,
    is_resume: bool,
    progress_base: f32,
    progress_span: f32,
}

#[allow(clippy::too_many_arguments)]
fn run_shift_state_machine<D, L, S>(
    mut input: ShiftExecInput<'_>,
    device: &mut D,
    locker: &mut L,
    shift_backend: &mut S,
    progress: &ProgressReporter,
) -> Result<(ShiftOpResult, Vec<String>), Box<DiskOpReceipt>>
where
    D: BlockDevice,
    L: VolumeLocker,
    S: PartitionShiftBackend,
{
    let plan = input.plan;
    let rec = &mut input.record;
    let snap_sha = rec.snapshot_sha256.clone();
    let journal_path_str = input.journal_path.to_string_lossy().into_owned();

    let total_chunks = rec.partition_length.div_ceil(rec.chunk_size_bytes);
    let mut chunks_moved_total = match rec.phase {
        ShiftJournalPhase::CopyingData {
            chunks_completed, ..
        } => chunks_completed,
        _ => total_chunks,
    };
    let mut primary_vbr_patched = false;
    let mut backup_vbr_patched = false;
    let mut mount_point_restored = false;
    let mut restored_drive_letter: Option<String> = None;

    let build_result = |r: &ShiftJournalRecord,
                        cm: u64,
                        pv: bool,
                        bv: bool,
                        mpr: bool,
                        rdl: Option<String>|
     -> ShiftOpResult {
        let bytes_moved = match r.phase {
            ShiftJournalPhase::CopyingData {
                remaining_bytes, ..
            } => r.partition_length.saturating_sub(remaining_bytes),
            _ => r.partition_length,
        };
        ShiftOpResult {
            partition_number: r.partition_number,
            old_starting_offset: r.old_starting_offset,
            new_starting_offset: r.new_starting_offset,
            partition_length: r.partition_length,
            shift_distance_bytes: r.shift_distance_bytes,
            chunk_size_bytes: r.chunk_size_bytes,
            chunks_moved: cm,
            total_chunks,
            bytes_moved,
            primary_vbr_patched: pv,
            backup_vbr_patched: bv,
            mount_point_restored: mpr,
            restored_drive_letter: rdl,
            winre_status: r.was_winre_partition.then(|| {
                if r.winre_disabled_by_us {
                    "disabled_for_shift".to_string()
                } else {
                    "shifted_inactive".to_string()
                }
            }),
            journal_path: journal_path_str.clone(),
            final_phase: phase_label(&r.phase),
            right_shrink_result: None,
            left_grow_result: None,
            winre_shift_result: None,
        }
    };

    // Determine whether we still need to hold the target volume lock (everything before
    // `RestoringMountPoints`).
    let needs_volume_lock = matches!(
        rec.phase,
        ShiftJournalPhase::CopyingData { .. }
            | ShiftJournalPhase::PatchingVbr
            | ShiftJournalPhase::UpdatingPartitionTable
    );

    let mut locked_token = if needs_volume_lock {
        if input.live_target_volumes.is_empty() {
            if !input.allow_unlocked_shift {
                return Err(Box::new(make_shift_error_receipt(
                    plan,
                    "lock_volume",
                    "TARGET_VOLUME_NOT_FOUND",
                    "普通目标分区未枚举到可锁定的联机卷，严禁跳过锁卷进入无锁物理搬移（零扇区写入）"
                        .to_string(),
                    input.bitlocker_status,
                    input.warnings,
                    Some(input.diagnostics),
                    Some(snap_sha),
                    None,
                )));
            }
            None
        } else {
            match locker.lock_and_dismount_all(&input.live_target_volumes) {
                Ok(tok) => Some(tok),
                Err(e) => {
                    return Err(Box::new(make_shift_error_receipt(
                        plan,
                        "lock_volume",
                        "TARGET_VOLUME_BUSY_CANNOT_LOCK",
                        format!(
                            "目标卷当前正被其他进程占用，无法完成 FSCTL_LOCK_VOLUME 锁卷（零扇区写入）：{e}"
                        ),
                        input.bitlocker_status,
                        input.warnings,
                        Some(input.diagnostics),
                        Some(snap_sha),
                        None,
                    )));
                }
            }
        }
    } else {
        None
    };

    // Re-verify final partition layout under lock before persisting journal or writing any sector.
    if needs_volume_lock {
        let allow_new_offset = matches!(rec.phase, ShiftJournalPhase::UpdatingPartitionTable);
        match device.query_live_layout_brief() {
            Ok((style, _disk_id, parts)) => {
                let slot_ok = style == rec.partition_style
                    && parts.iter().any(|p| {
                        p.partition_number == rec.partition_number
                            && p.partition_length == rec.partition_length
                            && (p.starting_offset == rec.old_starting_offset
                                || (allow_new_offset
                                    && p.starting_offset == rec.new_starting_offset))
                    });
                if !slot_ok {
                    drop(locked_token);
                    return Err(Box::new(make_shift_error_receipt(
                        plan,
                        "verify_layout",
                        "POST_LOCK_LAYOUT_DRIFT",
                        format!(
                            "锁卷后复核检测到分区表漂移（分区 #{} 预期 old=0x{:X}, len={}），已中止且零写入",
                            rec.partition_number, rec.old_starting_offset, rec.partition_length
                        ),
                        input.bitlocker_status,
                        input.warnings,
                        Some(input.diagnostics),
                        Some(snap_sha),
                        None,
                    )));
                }
            }
            Err(e) => {
                drop(locked_token);
                return Err(Box::new(make_shift_error_receipt(
                    plan,
                    "verify_layout",
                    "POST_LOCK_LAYOUT_DRIFT",
                    format!("锁卷后复核实时分区布局失败，已中止且零写入：{e}"),
                    input.bitlocker_status,
                    input.warnings,
                    Some(input.diagnostics),
                    Some(snap_sha),
                    None,
                )));
            }
        }
    }

    // Persist initial journal checkpoint BEFORE touching any disk sector.
    // Fresh shift tasks strictly refuse to overwrite any pre-existing journal file.
    let initial_journal_res = if input.is_resume {
        persist_journal_atomically(input.journal_path, rec)
    } else {
        create_initial_journal_atomically(input.journal_path, rec)
    };
    if let Err(e) = initial_journal_res {
        drop(locked_token);
        return Err(Box::new(make_shift_error_receipt(
            plan,
            "journal",
            "JOURNAL_PERSIST_FAILED",
            format!("写入初始断点续传日志失败（零扇区写入）：{e}"),
            input.bitlocker_status,
            input.warnings,
            Some(input.diagnostics),
            Some(snap_sha),
            None,
        )));
    }

    // 1. Reverse copy loop (`B <= D`) with strict per-chunk double-barrier Flush.
    if let ShiftJournalPhase::CopyingData {
        mut remaining_bytes,
        mut chunks_completed,
        total_chunks: jt_total,
    } = rec.phase.clone()
    {
        let mut scratch = Vec::new();
        while remaining_bytes > 0 {
            let chunk_len = remaining_bytes.min(rec.chunk_size_bytes);
            let rel_off = remaining_bytes - chunk_len;
            let src_off = rec.old_starting_offset + rel_off;
            let dst_off = rec.new_starting_offset + rel_off;
            let Ok(chunk_len_usize) = usize::try_from(chunk_len) else {
                drop(locked_token);
                return Err(Box::new(make_shift_error_receipt(
                    plan,
                    "copying_data",
                    "DISK_READ_FAILED",
                    format!("搬移块长度({chunk_len}B)超出 usize 范围"),
                    input.bitlocker_status,
                    input.warnings,
                    Some(input.diagnostics),
                    Some(snap_sha),
                    Some(build_result(rec, chunks_moved_total, false, false, false, None)),
                )));
            };

            match device.copy_chunk_exact(src_off, dst_off, chunk_len_usize, &mut scratch) {
                Ok(()) => {}
                Err(ChunkCopyError::Read(e)) => {
                    drop(locked_token);
                    return Err(Box::new(make_shift_error_receipt(
                        plan,
                        "copying_data",
                        "DISK_READ_FAILED",
                        format!("逆序读取源偏移 0x{src_off:X}（{chunk_len}B）失败：{e}"),
                        input.bitlocker_status,
                        input.warnings,
                        Some(input.diagnostics),
                        Some(snap_sha),
                        Some(build_result(rec, chunks_moved_total, false, false, false, None)),
                    )));
                }
                Err(ChunkCopyError::Write(e)) => {
                    drop(locked_token);
                    return Err(Box::new(make_shift_error_receipt(
                        plan,
                        "copying_data",
                        "DISK_WRITE_FAILED",
                        format!("逆序写入目标偏移 0x{dst_off:X}（{chunk_len}B）失败：{e}"),
                        input.bitlocker_status,
                        input.warnings,
                        Some(input.diagnostics),
                        Some(snap_sha),
                        Some(build_result(rec, chunks_moved_total, false, false, false, None)),
                    )));
                }
            }

            // Barrier 1: force data written to destination range onto persistent storage.
            if let Err(e) = device.flush() {
                drop(locked_token);
                return Err(Box::new(make_shift_error_receipt(
                    plan,
                    "copying_data",
                    "DISK_FLUSH_FAILED",
                    format!("Barrier 1 FlushFileBuffers(hDisk) 失败：{e}"),
                    input.bitlocker_status,
                    input.warnings,
                    Some(input.diagnostics),
                    Some(snap_sha),
                    Some(build_result(rec, chunks_moved_total, false, false, false, None)),
                )));
            }

            remaining_bytes = rel_off;
            chunks_completed += 1;
            chunks_moved_total = chunks_completed;
            rec.updated_at_unix_ms = now_unix_ms();
            rec.phase = ShiftJournalPhase::CopyingData {
                remaining_bytes,
                chunks_completed,
                total_chunks: jt_total,
            };

            // Barrier 2: atomically persist updated checkpoint after Barrier 1 succeeds.
            if let Err(e) = persist_journal_atomically(input.journal_path, rec) {
                drop(locked_token);
                return Err(Box::new(make_shift_error_receipt(
                    plan,
                    "copying_data",
                    "JOURNAL_PERSIST_FAILED",
                    format!("Barrier 2 原子更新续传日志失败：{e}"),
                    input.bitlocker_status,
                    input.warnings,
                    Some(input.diagnostics),
                    Some(snap_sha),
                    Some(build_result(rec, chunks_moved_total, false, false, false, None)),
                )));
            }

            let moved = rec.partition_length.saturating_sub(remaining_bytes);
            let frac = moved as f32 / rec.partition_length.max(1) as f32;
            let pct = input.progress_base + frac * (input.progress_span * 0.80);
            progress.report_chunks(
                "copying_data",
                pct,
                moved,
                rec.partition_length,
                chunks_completed,
                format!(
                    "分区 #{} 联机持锁右移搬迁中：{chunks_completed}/{jt_total} 块（剩余 {} B）",
                    rec.partition_number, remaining_bytes
                ),
            );

            // Controlled virtual-disk-only fault injection hook for Stage 3B crash-resume tests.
            if input.is_virtual_disk
                && plan.require_virtual_disk_only
                && input.fault_inject_abort_after_chunks == Some(chunks_completed)
            {
                drop(locked_token);
                return Err(Box::new(make_shift_error_receipt(
                    plan,
                    "copying_data",
                    "FAULT_INJECTED_MID_SHIFT_ABORT",
                    format!(
                        "已在第 {chunks_completed}/{jt_total} 块后触发受控故障注入中止（分区表未修改，续传日志已落盘）"
                    ),
                    input.bitlocker_status,
                    input.warnings,
                    Some(input.diagnostics),
                    Some(snap_sha),
                    Some(build_result(rec, chunks_moved_total, false, false, false, None)),
                )));
            }
        }

        // Advance cleanly to PatchingVbr once all chunks are flushed.
        rec.updated_at_unix_ms = now_unix_ms();
        rec.phase = ShiftJournalPhase::PatchingVbr;
        if let Err(e) = persist_journal_atomically(input.journal_path, rec) {
            drop(locked_token);
            return Err(Box::new(make_shift_error_receipt(
                plan,
                "patching_vbr",
                "JOURNAL_PERSIST_FAILED",
                format!("推进日志至 PatchingVbr 阶段失败：{e}"),
                input.bitlocker_status,
                input.warnings,
                Some(input.diagnostics),
                Some(snap_sha),
                Some(build_result(rec, chunks_moved_total, false, false, false, None)),
            )));
        }
    }

    // 2. Patch primary & backup NTFS VBR `HiddenSectors` at `new_starting_offset`.
    if rec.phase == ShiftJournalPhase::PatchingVbr {
        progress.report_chunks(
            "patching_vbr",
            input.progress_base + input.progress_span * 0.84,
            rec.partition_length,
            rec.partition_length,
            chunks_moved_total,
            "正在修补 NTFS 主备 VBR HiddenSectors 并持久化…",
        );
        match patch_ntfs_primary_and_backup_vbr(
            device,
            rec.new_starting_offset,
            rec.partition_length,
            rec.logical_sector_size,
        ) {
            Ok((p, b)) => {
                primary_vbr_patched = p;
                backup_vbr_patched = b;
            }
            Err(e) => {
                drop(locked_token);
                return Err(Box::new(make_shift_error_receipt(
                    plan,
                    "patching_vbr",
                    "VBR_PATCH_FAILED",
                    format!("修补 NTFS 主备 VBR 失败：{e}"),
                    input.bitlocker_status,
                    input.warnings,
                    Some(input.diagnostics),
                    Some(snap_sha),
                    Some(build_result(
                        rec,
                        chunks_moved_total,
                        primary_vbr_patched,
                        backup_vbr_patched,
                        false,
                        None,
                    )),
                )));
            }
        }
        rec.updated_at_unix_ms = now_unix_ms();
        rec.phase = ShiftJournalPhase::UpdatingPartitionTable;
        if let Err(e) = persist_journal_atomically(input.journal_path, rec) {
            drop(locked_token);
            return Err(Box::new(make_shift_error_receipt(
                plan,
                "updating_partition_table",
                "JOURNAL_PERSIST_FAILED",
                format!("推进日志至 UpdatingPartitionTable 阶段失败：{e}"),
                input.bitlocker_status,
                input.warnings,
                Some(input.diagnostics),
                Some(snap_sha),
                Some(build_result(
                    rec,
                    chunks_moved_total,
                    primary_vbr_patched,
                    backup_vbr_patched,
                    false,
                    None,
                )),
            )));
        }
    }

    // 3. Update partition table `StartingOffset` (and MBR `HiddenSectors`), preserving GPT fields verbatim.
    if rec.phase == ShiftJournalPhase::UpdatingPartitionTable {
        progress.report_chunks(
            "updating_partition_table",
            input.progress_base + input.progress_span * 0.90,
            rec.partition_length,
            rec.partition_length,
            chunks_moved_total,
            "正在原子更新分区表 StartingOffset…",
        );
        let new_hidden =
            compute_ntfs_hidden_sectors(rec.new_starting_offset, rec.logical_sector_size);
        match shift_backend.update_partition_starting_offset(
            rec.partition_number,
            rec.old_starting_offset,
            rec.partition_length,
            rec.new_starting_offset,
            new_hidden,
        ) {
            Ok(PartitionTableUpdateOutcome::Updated) => {}
            Ok(PartitionTableUpdateOutcome::AlreadyAtTarget) => {
                input.warnings.push(
                    "断点续传检测到分区表已指向目标偏移，已幂等跳过重复写表".to_string(),
                );
            }
            Err(e) => {
                drop(locked_token);
                return Err(Box::new(make_shift_error_receipt(
                    plan,
                    "updating_partition_table",
                    "PARTITION_TABLE_UPDATE_FAILED",
                    format!("更新分区表 StartingOffset 失败：{e}"),
                    input.bitlocker_status,
                    input.warnings,
                    Some(input.diagnostics),
                    Some(snap_sha),
                    Some(build_result(
                        rec,
                        chunks_moved_total,
                        primary_vbr_patched,
                        backup_vbr_patched,
                        false,
                        None,
                    )),
                )));
            }
        }
        if let Err(e) = device.flush() {
            drop(locked_token);
            return Err(Box::new(make_shift_error_receipt(
                plan,
                "updating_partition_table",
                "DISK_FLUSH_FAILED",
                format!("写表后 FlushFileBuffers(hDisk) 失败：{e}"),
                input.bitlocker_status,
                input.warnings,
                Some(input.diagnostics),
                Some(snap_sha),
                Some(build_result(
                    rec,
                    chunks_moved_total,
                    primary_vbr_patched,
                    backup_vbr_patched,
                    false,
                    None,
                )),
            )));
        }

        // Release target volume lock BEFORE refreshing partition properties.
        drop(locked_token.take());

        if let Err(e) = device.update_properties() {
            input
                .warnings
                .push(format!("IOCTL_DISK_UPDATE_PROPERTIES 返回告警：{e}"));
        }

        rec.updated_at_unix_ms = now_unix_ms();
        rec.phase = ShiftJournalPhase::RestoringMountPoints;
        if let Err(e) = persist_journal_atomically(input.journal_path, rec) {
            return Err(Box::new(make_shift_error_receipt(
                plan,
                "restoring_mount_points",
                "JOURNAL_PERSIST_FAILED",
                format!("推进日志至 RestoringMountPoints 阶段失败：{e}"),
                input.bitlocker_status,
                input.warnings,
                Some(input.diagnostics),
                Some(snap_sha),
                Some(build_result(
                    rec,
                    chunks_moved_total,
                    primary_vbr_patched,
                    backup_vbr_patched,
                    false,
                    None,
                )),
            )));
        }
    }

    // Ensure lock is definitely released before mount-point polling.
    drop(locked_token.take());

    // 4. Verify & restore drive letter and folder mount points (NEVER assign drive letter to WinRE).
    if rec.phase == ShiftJournalPhase::RestoringMountPoints {
        progress.report_chunks(
            "restoring_mount_points",
            input.progress_base + input.progress_span * 0.95,
            rec.partition_length,
            rec.partition_length,
            chunks_moved_total,
            "正在重枚举目标卷并核验恢复原盘符与挂载点…",
        );
        if !rec.was_winre_partition
            && (rec.original_drive_letter.is_some() || !rec.original_mount_points.is_empty())
        {
            let mut found_vol: Option<LiveVolumeInfo> = None;
            for attempt in 0..MOUNT_POLL_MAX_ATTEMPTS {
                if let Ok(Some(v)) = shift_backend.find_volume_at_offset(
                    rec.target_disk_number,
                    rec.new_starting_offset,
                    rec.partition_length,
                ) {
                    found_vol = Some(v);
                    break;
                }
                if attempt == MOUNT_POLL_NUDGE_ATTEMPT {
                    let _ = device.update_properties();
                }
                shift_backend.sleep_ms(MOUNT_POLL_INTERVAL_MS);
            }

            if let Some(new_vol) = found_vol {
                let mut targets = Vec::new();
                if let Some(ref dl) = rec.original_drive_letter {
                    targets.push(dl.clone());
                }
                for mp in &rec.original_mount_points {
                    if !targets.iter().any(|t| t.eq_ignore_ascii_case(mp)) {
                        targets.push(mp.clone());
                    }
                }
                for mp in targets {
                    let already_mounted = new_vol
                        .mount_points
                        .iter()
                        .any(|m| m.trim().eq_ignore_ascii_case(mp.trim()));
                    if !already_mounted {
                        if let Err(e) = shift_backend.restore_mount_point(
                            &new_vol.volume_guid_path,
                            &mp,
                            rec.original_volume_guid_path.as_deref(),
                        ) {
                            input
                                .warnings
                                .push(format!("恢复挂载点 {mp} 失败：{e}"));
                        } else {
                            mount_point_restored = true;
                            if extract_drive_letter_root(std::slice::from_ref(&mp)).is_some() {
                                restored_drive_letter = Some(mp.clone());
                            }
                        }
                    } else if extract_drive_letter_root(std::slice::from_ref(&mp)).is_some() {
                        restored_drive_letter = Some(mp.clone());
                    }
                }
            } else {
                input.warnings.push(
                    "分区右移成功，但超时未重枚举到新偏移卷，请人工核查磁盘管理中的盘符分配"
                        .to_string(),
                );
            }
        }

        rec.updated_at_unix_ms = now_unix_ms();
        rec.phase = ShiftJournalPhase::Completed;
        if let Err(e) = persist_journal_atomically(input.journal_path, rec) {
            input
                .warnings
                .push(format!("标记续传日志 Completed 失败（数据已就位）：{e}"));
        }
    }

    progress.report_chunks(
        "completed",
        input.progress_base + input.progress_span,
        rec.partition_length,
        rec.partition_length,
        chunks_moved_total,
        format!("分区 #{} 联机右移完成", rec.partition_number),
    );

    Ok((
        build_result(
            rec,
            chunks_moved_total,
            primary_vbr_patched,
            backup_vbr_patched,
            mount_point_restored,
            restored_drive_letter,
        ),
        input.warnings,
    ))
}

fn find_live_volumes_for_partition(
    live: &LiveDiskInspection,
    offset: u64,
) -> Vec<LiveVolumeInfo> {
    live.volumes
        .iter()
        .filter(|v| v.starting_offset == offset)
        .cloned()
        .collect()
}

fn capture_initial_snapshot<D: BlockDevice>(
    plan: &DiskOpPlan,
    device: &mut D,
    live: &LiveDiskInspection,
    backup_path: &Path,
) -> Result<String, String> {
    let (encoded, snapshot) = capture_metadata_snapshot(plan, device, live)?;
    persist_snapshot_atomically(backup_path, &encoded, &snapshot.file_sha256)?;
    Ok(snapshot.file_sha256)
}

// ============================================================================
// Public Stage 3B Execution Entrypoints
// ============================================================================

/// Executes `DiskOpKind::OnlineShiftPartitionRight`.
pub fn execute_online_shift_right<D, L, R, S, W>(
    plan: &DiskOpPlan,
    device: &mut D,
    locker: &mut L,
    resolver: &R,
    shift_backend: &mut S,
    winre_ctrl: &mut W,
    progress: &ProgressReporter,
) -> DiskOpReceipt
where
    D: BlockDevice,
    L: VolumeLocker,
    R: RollbackPathResolver,
    S: PartitionShiftBackend,
    W: WinReController,
{
    let DiskOpKind::OnlineShiftPartitionRight {
        partition_number,
        expected_starting_offset,
        expected_partition_length,
        new_starting_offset,
        journal_path,
        backup_path,
        allow_inactive_winre,
        fault_inject_abort_after_chunks,
    } = &plan.operation
    else {
        return make_error_receipt(
            plan,
            "dispatch",
            "INVALID_OPERATION",
            "内部调度错误：非 OnlineShiftPartitionRight 操作".to_string(),
            HelperBitLockerStatus::Unknown,
            Vec::new(),
            None,
        );
    };

    progress.report("preflight", 2.0, 0, *expected_partition_length, 0, "正在执行 Stage 3B 右移安全护栏预检…");
    let preflight = match run_preflight_guards_stage3b(plan, device, None) {
        Ok(outcome) => outcome,
        Err(rej) => {
            return make_error_receipt(
                plan,
                rej.stage,
                rej.error_code,
                rej.message,
                rej.bitlocker_status,
                Vec::new(),
                rej.diagnostics.map(|d| *d),
            );
        }
    };
    let live = preflight.live;
    let bitlocker_status = preflight.bitlocker_status;
    let warnings = preflight.warnings;
    let diagnostics = preflight.diagnostics;

    let target_vols = find_live_volumes_for_partition(&live, *expected_starting_offset);
    if let Err((code, msg)) = check_path_policy(plan, resolver, backup_path, &target_vols, "backup_path") {
        return make_shift_error_receipt(
            plan,
            "rollback_policy",
            &code,
            msg,
            bitlocker_status,
            warnings,
            Some(diagnostics),
            None,
            None,
        );
    }
    if let Err((code, msg)) = check_path_policy(plan, resolver, journal_path, &target_vols, "journal_path") {
        return make_shift_error_receipt(
            plan,
            "rollback_policy",
            &code,
            msg,
            bitlocker_status,
            warnings,
            Some(diagnostics),
            None,
            None,
        );
    }

    if let Err((code, msg)) = ensure_journal_path_available(Path::new(journal_path), "journal_path") {
        return make_shift_error_receipt(
            plan,
            "journal",
            &code,
            msg,
            bitlocker_status,
            warnings,
            Some(diagnostics),
            None,
            None,
        );
    }

    // Refuse moving an active or indeterminate host WinRE partition directly.
    if *allow_inactive_winre && !plan.require_virtual_disk_only {
        match winre_ctrl.query_winre_status() {
            WinReQueryStatus::Active { disk: wd, partition: wp }
                if wd == plan.target_disk_number && wp == *partition_number =>
            {
                return make_shift_error_receipt(
                    plan,
                    "winre",
                    "ACTIVE_WINRE_CANNOT_SHIFT",
                    "目标 WinRE 分区当前仍为宿主活动恢复环境，请使用 ReclaimRightPartitionToLeft 或先禁用 WinRE"
                        .to_string(),
                    bitlocker_status,
                    warnings,
                    Some(diagnostics),
                    None,
                    None,
                );
            }
            WinReQueryStatus::Unknown(reason) => {
                return make_shift_error_receipt(
                    plan,
                    "winre",
                    "WINRE_STATUS_UNKNOWN",
                    format!("无法确认宿主 WinRE 状态（{reason}），禁止直接移动可能处于活动状态的 WinRE 分区（零写入）"),
                    bitlocker_status,
                    warnings,
                    Some(diagnostics),
                    None,
                    None,
                );
            }
            WinReQueryStatus::Active { .. } | WinReQueryStatus::Disabled => {}
        }
    }

    let shift_dist = new_starting_offset - expected_starting_offset;
    let Some(chunk_size_bytes) =
        compute_shift_chunk_size(shift_dist, live.logical_sector_size)
    else {
        return make_shift_error_receipt(
            plan,
            "geometry",
            "INVALID_CHUNK_SIZE",
            "无法计算满足 B <= D 且扇区对齐的搬移块大小".to_string(),
            bitlocker_status,
            warnings,
            Some(diagnostics),
            None,
            None,
        );
    };

    // Fail-Fast snapshot capture before locking/modifying any sector.
    progress.report("creating_snapshot", 5.0, 0, *expected_partition_length, 0, "正在捕获并核验 .rslim-diskbak 元数据快照…");
    let snap_sha = match capture_initial_snapshot(plan, device, &live, Path::new(backup_path)) {
        Ok(s) => s,
        Err(e) => {
            return make_shift_error_receipt(
                plan,
                "snapshot",
                "AUTO_SNAPSHOT_FAILED",
                format!("自动元数据快照落盘失败（零扇区写入）：{e}"),
                bitlocker_status,
                warnings,
                Some(diagnostics),
                None,
                None,
            );
        }
    };

    let target_part = live
        .partitions
        .iter()
        .find(|p| p.partition_number == *partition_number);
    let was_winre = target_part.is_some_and(|p| {
        p.gpt_type_guid
            .as_deref()
            .is_some_and(|g| g.eq_ignore_ascii_case("de94bba4-06d1-4d40-a16a-bfd50179d6ac"))
            || p.mbr_type == Some(0x27)
    });
    let orig_vol = target_vols.first();
    let total_chunks = expected_partition_length.div_ceil(chunk_size_bytes);
    let now = now_unix_ms();

    let record = ShiftJournalRecord {
        format_version: SHIFT_JOURNAL_FORMAT_VERSION,
        created_at_unix_ms: now,
        updated_at_unix_ms: now,
        op_id: plan.op_id.clone(),
        target_disk_number: plan.target_disk_number,
        serial_number: live.fingerprint.serial_number.clone(),
        disk_length_bytes: live.fingerprint.disk_length_bytes,
        logical_sector_size: live.logical_sector_size,
        partition_style: live.fingerprint.partition_style,
        partition_number: *partition_number,
        old_starting_offset: *expected_starting_offset,
        new_starting_offset: *new_starting_offset,
        partition_length: *expected_partition_length,
        shift_distance_bytes: shift_dist,
        chunk_size_bytes,
        phase: ShiftJournalPhase::CopyingData {
            remaining_bytes: *expected_partition_length,
            chunks_completed: 0,
            total_chunks,
        },
        backup_path: backup_path.clone(),
        snapshot_sha256: snap_sha.clone(),
        original_volume_guid_path: orig_vol.map(|v| v.volume_guid_path.clone()),
        original_drive_letter: if was_winre {
            None
        } else {
            orig_vol.and_then(|v| extract_drive_letter_root(&v.mount_points))
        },
        original_mount_points: if was_winre {
            Vec::new()
        } else {
            orig_vol.map(|v| v.mount_points.clone()).unwrap_or_default()
        },
        was_winre_partition: was_winre,
        winre_disabled_by_us: false,
    };

    let is_virtual = live.is_virtual_disk;
    match run_shift_state_machine(
        ShiftExecInput {
            plan,
            journal_path: Path::new(journal_path),
            record,
            live_target_volumes: target_vols,
            fault_inject_abort_after_chunks: *fault_inject_abort_after_chunks,
            bitlocker_status,
            warnings,
            diagnostics: diagnostics.clone(),
            is_virtual_disk: is_virtual,
            allow_unlocked_shift: was_winre && *allow_inactive_winre,
            is_resume: false,
            progress_base: 8.0,
            progress_span: 92.0,
        },
        device,
        locker,
        shift_backend,
        progress,
    ) {
        Ok((shift_res, final_warnings)) => DiskOpReceipt {
            plan_version: PLAN_VERSION,
            op_id: plan.op_id.clone(),
            plan_sha256: plan.plan_sha256.clone(),
            ok: true,
            stage: "completed".to_string(),
            error_code: None,
            message: format!(
                "分区 #{} 联机持锁右移完成：0x{:X} -> 0x{:X}（D={}B, B={}B, 搬移 {} 块）",
                shift_res.partition_number,
                shift_res.old_starting_offset,
                shift_res.new_starting_offset,
                shift_res.shift_distance_bytes,
                shift_res.chunk_size_bytes,
                shift_res.chunks_moved
            ),
            warnings: final_warnings,
            bitlocker_status,
            snapshot_sha256: Some(snap_sha),
            snapshot_matches_live_layout: Some(false),
            restored_segment_count: None,
            verified_virtual_disk: Some(is_virtual),
            diagnostics: Some(diagnostics),
            resize_result: None,
            shift_result: Some(shift_res),
            convert_result: None,
        crud_result: None,
        rebuild_result: None,
        clone_result: None,
        },
        Err(err_receipt) => *err_receipt,
    }
}

/// Executes `DiskOpKind::ResumePartitionShift` using the verified `.rslim-shiftjournal` and
/// its linked `.rslim-diskbak` snapshot. If the journal recorded `winre_disabled_by_us == true`,
/// automatically re-enables host WinRE once resume completes.
pub fn execute_resume_partition_shift<D, L, R, S, W>(
    plan: &DiskOpPlan,
    device: &mut D,
    locker: &mut L,
    resolver: &R,
    shift_backend: &mut S,
    winre_ctrl: &mut W,
    progress: &ProgressReporter,
) -> DiskOpReceipt
where
    D: BlockDevice,
    L: VolumeLocker,
    R: RollbackPathResolver,
    S: PartitionShiftBackend,
    W: WinReController,
{
    let DiskOpKind::ResumePartitionShift {
        journal_path,
        expected_journal_sha256,
        backup_path,
    } = &plan.operation
    else {
        return make_error_receipt(
            plan,
            "dispatch",
            "INVALID_OPERATION",
            "内部调度错误：非 ResumePartitionShift 操作".to_string(),
            HelperBitLockerStatus::Unknown,
            Vec::new(),
            None,
        );
    };

    progress.report("preflight", 2.0, 0, 1, 0, "正在校验 .rslim-shiftjournal 与关联快照…");
    let journal: VerifiedShiftJournal = match load_and_verify_journal_file(Path::new(journal_path)) {
        Ok(j) => j,
        Err(e) => {
            return make_shift_error_receipt(
                plan,
                "resume",
                "JOURNAL_VERIFY_FAILED",
                format!("续传日志校验失败：{e}"),
                HelperBitLockerStatus::Unknown,
                Vec::new(),
                None,
                None,
                None,
            );
        }
    };
    if let Some(ref pinned) = expected_journal_sha256 {
        if !constant_time_eq(journal.journal_sha256.as_bytes(), pinned.as_bytes()) {
            return make_shift_error_receipt(
                plan,
                "resume",
                "JOURNAL_SHA256_MISMATCH",
                "续传日志 SHA-256 与 expected_journal_sha256 不一致，拒绝恢复".to_string(),
                HelperBitLockerStatus::Unknown,
                Vec::new(),
                None,
                None,
                None,
            );
        }
    }
    if !journal.record.backup_path.eq_ignore_ascii_case(backup_path) {
        return make_shift_error_receipt(
            plan,
            "resume",
            "JOURNAL_BACKUP_PATH_MISMATCH",
            "计划 backup_path 与续传日志记录的快照路径不一致".to_string(),
            HelperBitLockerStatus::Unknown,
            Vec::new(),
            None,
            None,
            None,
        );
    }

    let snapshot = match load_and_verify_snapshot_file(Path::new(backup_path)) {
        Ok(s) => s,
        Err(e) => {
            return make_shift_error_receipt(
                plan,
                "resume",
                "SNAPSHOT_VERIFY_FAILED",
                format!("关联快照校验失败：{e}"),
                HelperBitLockerStatus::Unknown,
                Vec::new(),
                None,
                None,
                None,
            );
        }
    };
    if !constant_time_eq(
        snapshot.file_sha256.as_bytes(),
        journal.record.snapshot_sha256.as_bytes(),
    ) {
        return make_shift_error_receipt(
            plan,
            "resume",
            "SNAPSHOT_FILE_HASH_MISMATCH",
            "关联快照 SHA-256 与续传日志记录不一致".to_string(),
            HelperBitLockerStatus::Unknown,
            Vec::new(),
            None,
            None,
            None,
        );
    }
    if let Err(e) = verify_snapshot_hardware_compat(
        &snapshot,
        device.logical_sector_size(),
        device.disk_length_bytes(),
        journal.record.serial_number.as_deref(),
    ) {
        return make_shift_error_receipt(
            plan,
            "resume",
            "SNAPSHOT_HARDWARE_MISMATCH",
            e.to_string(),
            HelperBitLockerStatus::Unknown,
            Vec::new(),
            None,
            None,
            None,
        );
    }

    let preflight = match run_preflight_guards_stage3b(
        plan,
        device,
        Some(ResumeJournalContext {
            journal: &journal,
            snapshot: &snapshot,
        }),
    ) {
        Ok(o) => o,
        Err(rej) => {
            return make_error_receipt(
                plan,
                rej.stage,
                rej.error_code,
                rej.message,
                rej.bitlocker_status,
                Vec::new(),
                rej.diagnostics.map(|d| *d),
            );
        }
    };
    let live = preflight.live;
    let bitlocker_status = preflight.bitlocker_status;
    let warnings = preflight.warnings;
    let diagnostics = preflight.diagnostics;

    let old_off = journal.record.old_starting_offset;
    let new_off = journal.record.new_starting_offset;
    let target_vols: Vec<LiveVolumeInfo> = live
        .volumes
        .iter()
        .filter(|v| v.starting_offset == old_off || v.starting_offset == new_off)
        .cloned()
        .collect();

    if let Err((code, msg)) = check_path_policy(plan, resolver, backup_path, &target_vols, "backup_path") {
        return make_shift_error_receipt(
            plan,
            "rollback_policy",
            &code,
            msg,
            bitlocker_status,
            warnings,
            Some(diagnostics),
            Some(snapshot.file_sha256),
            None,
        );
    }
    if let Err((code, msg)) = check_path_policy(plan, resolver, journal_path, &target_vols, "journal_path") {
        return make_shift_error_receipt(
            plan,
            "rollback_policy",
            &code,
            msg,
            bitlocker_status,
            warnings,
            Some(diagnostics),
            Some(snapshot.file_sha256),
            None,
        );
    }

    let is_virtual = live.is_virtual_disk;
    let snap_sha = snapshot.file_sha256.clone();
    let should_reenable_winre = journal.record.winre_disabled_by_us;
    let resume_prog = if should_reenable_winre {
        progress.scoped(5.0, 90.0, "restoring_mount_points")
    } else {
        progress.clone()
    };
    let (resume_base, resume_span) = if should_reenable_winre {
        (0.0, 100.0)
    } else {
        (5.0, 95.0)
    };
    match run_shift_state_machine(
        ShiftExecInput {
            plan,
            journal_path: Path::new(journal_path),
            record: journal.record,
            live_target_volumes: target_vols,
            fault_inject_abort_after_chunks: None,
            bitlocker_status,
            warnings,
            diagnostics: diagnostics.clone(),
            is_virtual_disk: is_virtual,
            allow_unlocked_shift: true,
            is_resume: true,
            progress_base: resume_base,
            progress_span: resume_span,
        },
        device,
        locker,
        shift_backend,
        &resume_prog,
    ) {
        Ok((mut shift_res, mut final_warnings)) => {
            if should_reenable_winre {
                progress.report_chunks(
                    "reenabling_winre",
                    97.0,
                    shift_res.partition_length,
                    shift_res.partition_length,
                    shift_res.chunks_moved,
                    "断点续传完成，正在重新启用本任务曾禁用的宿主 WinRE…",
                );
                match winre_ctrl.enable_winre() {
                    Ok(()) => {
                        shift_res.winre_status = Some("reenabled".to_string());
                    }
                    Err(e) => {
                        shift_res.winre_status = Some("disabled_shifted_reenable_failed".to_string());
                        final_warnings.push(format!(
                            "断点续传已完成，但 reagentc /enable 重新启用宿主 WinRE 失败（{e}）；请在管理员终端手动执行 reagentc /enable 并核查恢复环境状态"
                        ));
                    }
                }
                progress.report_chunks(
                    "completed",
                    100.0,
                    shift_res.partition_length,
                    shift_res.partition_length,
                    shift_res.chunks_moved,
                    "断点续传完成",
                );
            }
            DiskOpReceipt {
                plan_version: PLAN_VERSION,
                op_id: plan.op_id.clone(),
                plan_sha256: plan.plan_sha256.clone(),
                ok: true,
                stage: "completed".to_string(),
                error_code: None,
                message: format!(
                    "断点续传完成：分区 #{} 已恢复至 0x{:X}（最终阶段 {}）",
                    shift_res.partition_number, shift_res.new_starting_offset, shift_res.final_phase
                ),
                warnings: final_warnings,
                bitlocker_status,
                snapshot_sha256: Some(snap_sha),
                snapshot_matches_live_layout: Some(false),
                restored_segment_count: None,
                verified_virtual_disk: Some(is_virtual),
                diagnostics: Some(diagnostics),
                resize_result: None,
                shift_result: Some(shift_res),
                convert_result: None,
        crud_result: None,
        rebuild_result: None,
        clone_result: None,
            }
        }
        Err(err_receipt) => *err_receipt,
    }
}

fn try_reenable_winre_on_abort<W: WinReController>(
    winre_disabled_by_us: bool,
    winre_ctrl: &mut W,
    warnings: &mut Vec<String>,
) {
    if !winre_disabled_by_us {
        return;
    }
    if let Err(e) = winre_ctrl.enable_winre() {
        warnings.push(format!(
            "操作中止后尝试重新启用宿主 WinRE 失败（{e}）；请在管理员终端手动执行 reagentc /enable 并核查恢复环境状态"
        ));
    }
}

/// Executes end-to-end rebootless `C <- D` orchestration (`DiskOpKind::ReclaimRightPartitionToLeft`).
#[allow(clippy::too_many_arguments)]
pub fn execute_reclaim_right_to_left<D, L, R, V, S, W>(
    plan: &DiskOpPlan,
    device: &mut D,
    locker: &mut L,
    resolver: &R,
    resize_backend: &mut V,
    shift_backend: &mut S,
    winre_ctrl: &mut W,
    progress: &ProgressReporter,
) -> DiskOpReceipt
where
    D: BlockDevice,
    L: VolumeLocker,
    R: RollbackPathResolver,
    V: VolumeResizeBackend,
    S: PartitionShiftBackend,
    W: WinReController,
{
    let DiskOpKind::ReclaimRightPartitionToLeft {
        left_partition,
        right_partition,
        transfer_bytes,
        sandwiched_winre_partition,
        backup_path,
        journal_path,
        winre_journal_path,
    } = &plan.operation
    else {
        return make_error_receipt(
            plan,
            "dispatch",
            "INVALID_OPERATION",
            "内部调度错误：非 ReclaimRightPartitionToLeft 操作".to_string(),
            HelperBitLockerStatus::Unknown,
            Vec::new(),
            None,
        );
    };

    progress.report("preflight", 2.0, 0, *transfer_bytes, 0, "正在执行 C <- D 端到端安全护栏与拓扑预检…");
    let preflight = match run_preflight_guards_stage3b(plan, device, None) {
        Ok(o) => o,
        Err(rej) => {
            return make_error_receipt(
                plan,
                rej.stage,
                rej.error_code,
                rej.message,
                rej.bitlocker_status,
                Vec::new(),
                rej.diagnostics.map(|d| *d),
            );
        }
    };
    let live = preflight.live;
    let bitlocker_status = preflight.bitlocker_status;
    let mut warnings = preflight.warnings;
    let diagnostics = preflight.diagnostics;
    let is_virtual = live.is_virtual_disk;

    // Collect affected volumes (right partition + optional sandwiched WinRE; left partition stays online!).
    let right_vols =
        find_live_volumes_for_partition(&live, right_partition.expected_starting_offset);
    if right_vols.len() != 1 {
        return make_shift_error_receipt(
            plan,
            "preflight",
            "TARGET_VOLUME_NOT_FOUND",
            format!(
                "右侧目标分区预期对应唯一联机卷，实际枚举到 {} 个卷（零写入中止）",
                right_vols.len()
            ),
            bitlocker_status,
            warnings,
            Some(diagnostics),
            None,
            None,
        );
    }
    let expected_right_vol_guid = right_vols[0].volume_guid_path.clone();
    let winre_vols = sandwiched_winre_partition
        .as_ref()
        .map(|w| find_live_volumes_for_partition(&live, w.expected_starting_offset))
        .unwrap_or_default();
    let mut affected_vols = right_vols.clone();
    affected_vols.extend(winre_vols.iter().cloned());

    // Validate ALL metadata paths against affected volumes (self-store & reparse/Junction blocked).
    if let Err((code, msg)) = check_path_policy(plan, resolver, backup_path, &affected_vols, "backup_path") {
        return make_shift_error_receipt(
            plan,
            "rollback_policy",
            &code,
            msg,
            bitlocker_status,
            warnings,
            Some(diagnostics),
            None,
            None,
        );
    }
    if let Err((code, msg)) = check_path_policy(plan, resolver, journal_path, &affected_vols, "journal_path") {
        return make_shift_error_receipt(
            plan,
            "rollback_policy",
            &code,
            msg,
            bitlocker_status,
            warnings,
            Some(diagnostics),
            None,
            None,
        );
    }
    if let Some(ref wjp) = winre_journal_path {
        if let Err((code, msg)) =
            check_path_policy(plan, resolver, wjp, &affected_vols, "winre_journal_path")
        {
            return make_shift_error_receipt(
                plan,
                "rollback_policy",
                &code,
                msg,
                bitlocker_status,
                warnings,
                Some(diagnostics),
                None,
                None,
            );
        }
    }

    if let Err((code, msg)) = ensure_journal_path_available(Path::new(journal_path), "journal_path") {
        return make_shift_error_receipt(
            plan,
            "journal",
            &code,
            msg,
            bitlocker_status,
            warnings,
            Some(diagnostics),
            None,
            None,
        );
    }
    if let Some(ref wjp) = winre_journal_path {
        if let Err((code, msg)) =
            ensure_journal_path_available(Path::new(wjp), "winre_journal_path")
        {
            return make_shift_error_receipt(
                plan,
                "journal",
                &code,
                msg,
                bitlocker_status,
                warnings,
                Some(diagnostics),
                None,
                None,
            );
        }
    }

    // Fail-Fast transient lock probe BEFORE shrinking right partition or touching any sector!
    progress.report("probe_lock", 5.0, 0, *transfer_bytes, 0, "正在执行 Fail-Fast 目标卷瞬态探锁…");
    if let Err(e) = locker.probe_lock_unlock(&right_vols) {
        return make_shift_error_receipt(
            plan,
            "probe_lock",
            "TARGET_VOLUME_BUSY_CANNOT_LOCK",
            format!("右侧分区当前正被其他进程占用，已零写入提前中止（未缩容）：{e}"),
            bitlocker_status,
            warnings,
            Some(diagnostics),
            None,
            None,
        );
    }

    // Check host WinRE status ONLY when NOT in virtual-disk sandbox mode!
    let mut winre_is_host_active = false;
    if let Some(ref winre_loc) = sandwiched_winre_partition {
        if !plan.require_virtual_disk_only {
            match winre_ctrl.query_winre_status() {
                WinReQueryStatus::Active { disk: wd, partition: wp }
                    if wd == plan.target_disk_number && wp == winre_loc.partition_number =>
                {
                    winre_is_host_active = true;
                }
                WinReQueryStatus::Active { .. } | WinReQueryStatus::Disabled => {}
                WinReQueryStatus::Unknown(reason) => {
                    return make_shift_error_receipt(
                        plan,
                        "winre",
                        "WINRE_STATUS_UNKNOWN",
                        format!(
                            "无法确认宿主 WinRE 状态（{reason}），禁止移动可能处于活动状态的夹心 WinRE 分区（零写入）"
                        ),
                        bitlocker_status,
                        warnings,
                        Some(diagnostics),
                        None,
                        None,
                    );
                }
            }
        }
        if !winre_is_host_active && !winre_vols.is_empty() {
            if let Err(e) = locker.probe_lock_unlock(&winre_vols) {
                return make_shift_error_receipt(
                    plan,
                    "probe_lock",
                    "TARGET_VOLUME_BUSY_CANNOT_LOCK",
                    format!("夹心 WinRE 卷当前被占用，已零写入提前中止：{e}"),
                    bitlocker_status,
                    warnings,
                    Some(diagnostics),
                    None,
                    None,
                );
            }
        }
    }

    // Capture ONE initial `.rslim-diskbak` snapshot covering the entire pre-op disk layout.
    progress.report("creating_snapshot", 8.0, 0, *transfer_bytes, 0, "正在创建全流程初始 .rslim-diskbak 快照…");
    let snap_sha = match capture_initial_snapshot(plan, device, &live, Path::new(backup_path)) {
        Ok(s) => s,
        Err(e) => {
            return make_shift_error_receipt(
                plan,
                "snapshot",
                "AUTO_SNAPSHOT_FAILED",
                format!("初始元数据快照落盘失败（零写入中止）：{e}"),
                bitlocker_status,
                warnings,
                Some(diagnostics),
                None,
                None,
            );
        }
    };

    // Disable host WinRE ONLY if it matched this exact (disk, partition) and NOT virtual-disk-only.
    let mut winre_disabled_by_us = false;
    if winre_is_host_active {
        progress.report("disabling_winre", 10.0, 0, *transfer_bytes, 0, "正在临时关闭宿主活动 WinRE 以便安全右移…");
        if let Err(e) = winre_ctrl.disable_winre() {
            return make_shift_error_receipt(
                plan,
                "winre",
                "WINRE_DISABLE_FAILED",
                format!("reagentc /disable 失败，已零写入中止：{e}"),
                bitlocker_status,
                warnings,
                Some(diagnostics),
                Some(snap_sha),
                None,
            );
        }
        // Re-verify WinRE is now inactive.
        match winre_ctrl.query_winre_status() {
            WinReQueryStatus::Active { disk: wd, partition: wp }
                if sandwiched_winre_partition
                    .as_ref()
                    .is_some_and(|w| wd == plan.target_disk_number && wp == w.partition_number) =>
            {
                try_reenable_winre_on_abort(true, winre_ctrl, &mut warnings);
                return make_shift_error_receipt(
                    plan,
                    "winre",
                    "WINRE_DISABLE_FAILED",
                    "reagentc /disable 后复核仍指向目标夹心 WinRE 分区，已中止（零写入）".to_string(),
                    bitlocker_status,
                    warnings,
                    Some(diagnostics),
                    Some(snap_sha),
                    None,
                );
            }
            WinReQueryStatus::Active { .. } | WinReQueryStatus::Disabled => {
                winre_disabled_by_us = true;
            }
            WinReQueryStatus::Unknown(reason) => {
                try_reenable_winre_on_abort(true, winre_ctrl, &mut warnings);
                return make_shift_error_receipt(
                    plan,
                    "winre",
                    "WINRE_STATUS_UNKNOWN",
                    format!("reagentc /disable 后复核 WinRE 状态无法判定（{reason}），已中止（零写入）"),
                    bitlocker_status,
                    warnings,
                    Some(diagnostics),
                    Some(snap_sha),
                    None,
                );
            }
        }
    }

    // Step 1: Online right-shrink right partition (Stage 3A).
    let target_right_len = right_partition.expected_partition_length - *transfer_bytes;
    let shrink_plan = match DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: format!("{}_shrink", plan.op_id),
        target_disk_number: plan.target_disk_number,
        expected_fingerprint: live.fingerprint.clone(),
        operation: DiskOpKind::OnlineShrinkPartition {
            partition_number: right_partition.partition_number,
            expected_starting_offset: right_partition.expected_starting_offset,
            expected_partition_length: right_partition.expected_partition_length,
            target_partition_length: target_right_len,
            max_move_clusters_budget: None,
            allow_legacy_layout_fallback: false,
        },
        backup_path: Some(backup_path.clone()),
        expected_snapshot_sha256: Some(snap_sha.clone()),
        rollback_scope: RollbackScope::OnlinePartitionResize,
        require_virtual_disk_only: plan.require_virtual_disk_only,
    }) {
        Ok(p) => p,
        Err(e) => {
            if winre_disabled_by_us {
                try_reenable_winre_on_abort(winre_disabled_by_us, winre_ctrl, &mut warnings);
            }
            return make_shift_error_receipt(
                plan,
                "shrink_right",
                "INVALID_SUBPLAN",
                e.to_string(),
                bitlocker_status,
                warnings,
                Some(diagnostics),
                Some(snap_sha),
                None,
            );
        }
    };

    progress.report("shrinking_right", 12.0, 0, *transfer_bytes, 0, "Step 1/4：正在线右缩右侧分区…");
    let shrink_prog = progress.scoped(12.0, 18.0, "shrinking_right");
    let shrink_rcpt = execute_online_shrink_with_pre_snapshot(
        &shrink_plan,
        device,
        resolver,
        resize_backend,
        &shrink_prog,
        Some(&snap_sha),
    );
    warnings.extend(shrink_rcpt.warnings.clone());
    if !shrink_rcpt.ok {
        if winre_disabled_by_us {
            try_reenable_winre_on_abort(winre_disabled_by_us, winre_ctrl, &mut warnings);
        }
        return make_shift_error_receipt(
            plan,
            "shrinking_right",
            shrink_rcpt
                .error_code
                .as_deref()
                .unwrap_or("RIGHT_SHRINK_FAILED"),
            format!("Step 1 在线右缩失败：{}", shrink_rcpt.message),
            bitlocker_status,
            warnings,
            shrink_rcpt.diagnostics.or(Some(diagnostics)),
            Some(snap_sha),
            None,
        );
    }
    let Some(right_shrink_res) = shrink_rcpt.resize_result else {
        if winre_disabled_by_us {
            try_reenable_winre_on_abort(winre_disabled_by_us, winre_ctrl, &mut warnings);
        }
        return make_shift_error_receipt(
            plan,
            "shrinking_right",
            "MISSING_SHRINK_RESULT",
            "在线右缩未返回结构化结果".to_string(),
            bitlocker_status,
            warnings,
            Some(diagnostics),
            Some(snap_sha),
            None,
        );
    };

    let actual_right_len = right_shrink_res.partition_length_after;
    let actual_freed = right_partition
        .expected_partition_length
        .saturating_sub(actual_right_len);
    if actual_freed < MIN_SHIFT_DISTANCE_BYTES {
        if winre_disabled_by_us {
            try_reenable_winre_on_abort(winre_disabled_by_us, winre_ctrl, &mut warnings);
        }
        return make_shift_error_receipt(
            plan,
            "shrinking_right",
            "INSUFFICIENT_FREED_SPACE",
            format!("右缩实际腾出空间({actual_freed}B)小于最小右移距离 1 MiB"),
            bitlocker_status,
            warnings,
            Some(diagnostics),
            Some(snap_sha),
            None,
        );
    }

    // Step 1 post-shrink strict re-verification before ANY Step 2 physical shift write.
    let queried_right_len = match resize_backend.query_partition_length(right_partition.partition_number) {
        Ok(len) => len,
        Err(e) => {
            if winre_disabled_by_us {
                try_reenable_winre_on_abort(winre_disabled_by_us, winre_ctrl, &mut warnings);
            }
            return make_shift_error_receipt(
                plan,
                "shifting_right",
                "POST_SHRINK_LENGTH_QUERY_FAILED",
                format!("Step 1 缩容后查询右侧分区实时长度失败（零搬移写入）：{e}"),
                bitlocker_status,
                warnings,
                Some(diagnostics),
                Some(snap_sha),
                None,
            );
        }
    };
    if queried_right_len != actual_right_len {
        if winre_disabled_by_us {
            try_reenable_winre_on_abort(winre_disabled_by_us, winre_ctrl, &mut warnings);
        }
        return make_shift_error_receipt(
            plan,
            "shifting_right",
            "POST_SHRINK_PARTITION_DRIFT",
            format!(
                "Step 1 缩容后右侧分区实时长度({queried_right_len}B)与缩容回执({actual_right_len}B)不一致，已中止（零搬移写入）"
            ),
            bitlocker_status,
            warnings,
            Some(diagnostics),
            Some(snap_sha),
            None,
        );
    }

    // Re-query live inspection after Step 1 shrink so Step 2 sees fresh volume/partition metadata.
    let live_after_shrink = match device.query_live_inspection() {
        Ok(l) => l,
        Err(e) => {
            if winre_disabled_by_us {
                try_reenable_winre_on_abort(winre_disabled_by_us, winre_ctrl, &mut warnings);
            }
            return make_shift_error_receipt(
                plan,
                "shifting_right",
                "INSPECTION_FAILED",
                format!("Step 1 后重查磁盘失败：{e}"),
                bitlocker_status,
                warnings,
                Some(diagnostics),
                Some(snap_sha),
                None,
            );
        }
    };

    if validate_shift_disk_serial_requirement(
        live_after_shrink.fingerprint.serial_number.as_deref(),
        live_after_shrink.is_virtual_disk,
    )
    .is_err()
    {
        if winre_disabled_by_us {
            try_reenable_winre_on_abort(winre_disabled_by_us, winre_ctrl, &mut warnings);
        }
        return make_shift_error_receipt(
            plan,
            "shifting_right",
            "MISSING_SERIAL_ON_PHYSICAL_DISK",
            "Step 1 后复核发现非虚拟物理盘缺少硬件序列号，已中止（零搬移写入）".to_string(),
            bitlocker_status,
            warnings,
            Some(diagnostics),
            Some(snap_sha),
            None,
        );
    }

    let right_slot_valid = live_after_shrink.partitions.iter().any(|p| {
        p.partition_number == right_partition.partition_number
            && p.starting_offset == right_partition.expected_starting_offset
            && p.partition_length == actual_right_len
    });
    if !right_slot_valid {
        if winre_disabled_by_us {
            try_reenable_winre_on_abort(winre_disabled_by_us, winre_ctrl, &mut warnings);
        }
        return make_shift_error_receipt(
            plan,
            "shifting_right",
            "POST_SHRINK_PARTITION_DRIFT",
            format!(
                "Step 1 后分区表复核未找到匹配的右侧分区 #{}（offset=0x{:X}, len={}），已中止（零搬移写入）",
                right_partition.partition_number,
                right_partition.expected_starting_offset,
                actual_right_len
            ),
            bitlocker_status,
            warnings,
            Some(diagnostics),
            Some(snap_sha),
            None,
        );
    }

    // Step 2: Shift right partition right by `actual_freed` (double-barrier journal + VBR patch).
    let right_new_off = right_partition.expected_starting_offset + actual_freed;
    if let Err(rej) = validate_shift_geometry_bounds(
        &live_after_shrink,
        right_partition.partition_number,
        right_partition.expected_starting_offset,
        right_new_off,
        actual_right_len,
    ) {
        if winre_disabled_by_us {
            try_reenable_winre_on_abort(winre_disabled_by_us, winre_ctrl, &mut warnings);
        }
        return make_shift_error_receipt(
            plan,
            "shifting_right",
            rej.error_code,
            rej.message,
            bitlocker_status,
            warnings,
            Some(diagnostics),
            Some(snap_sha),
            None,
        );
    }

    let Some(right_chunk) =
        compute_shift_chunk_size(actual_freed, live_after_shrink.logical_sector_size)
    else {
        if winre_disabled_by_us {
            try_reenable_winre_on_abort(winre_disabled_by_us, winre_ctrl, &mut warnings);
        }
        return make_shift_error_receipt(
            plan,
            "shifting_right",
            "INVALID_CHUNK_SIZE",
            "Step 2 无法计算右移块大小".to_string(),
            bitlocker_status,
            warnings,
            Some(diagnostics),
            Some(snap_sha),
            None,
        );
    };
    let right_vols_fresh =
        find_live_volumes_for_partition(&live_after_shrink, right_partition.expected_starting_offset);
    if right_vols_fresh.is_empty() {
        if winre_disabled_by_us {
            try_reenable_winre_on_abort(winre_disabled_by_us, winre_ctrl, &mut warnings);
        }
        return make_shift_error_receipt(
            plan,
            "shifting_right",
            "POST_SHRINK_TARGET_VOLUME_MISSING",
            "Step 1 缩容后重枚举右侧目标卷为空，严禁跳过锁卷进入无锁搬移（零搬移写入）".to_string(),
            bitlocker_status,
            warnings,
            Some(diagnostics),
            Some(snap_sha),
            None,
        );
    }
    if right_vols_fresh.len() > 1 {
        if winre_disabled_by_us {
            try_reenable_winre_on_abort(winre_disabled_by_us, winre_ctrl, &mut warnings);
        }
        return make_shift_error_receipt(
            plan,
            "shifting_right",
            "POST_SHRINK_VOLUME_AMBIGUOUS",
            format!(
                "Step 1 缩容后右侧偏移 0x{:X} 匹配到 {} 个卷，拒绝继续搬移（零搬移写入）",
                right_partition.expected_starting_offset,
                right_vols_fresh.len()
            ),
            bitlocker_status,
            warnings,
            Some(diagnostics),
            Some(snap_sha),
            None,
        );
    }
    let fresh_vol = &right_vols_fresh[0];
    if !fresh_vol
        .volume_guid_path
        .eq_ignore_ascii_case(&expected_right_vol_guid)
    {
        if winre_disabled_by_us {
            try_reenable_winre_on_abort(winre_disabled_by_us, winre_ctrl, &mut warnings);
        }
        return make_shift_error_receipt(
            plan,
            "shifting_right",
            "POST_SHRINK_VOLUME_GUID_CHANGED",
            format!(
                "Step 1 缩容后目标卷 GUID 发生变化（原 {}，现 {}），已中止（零搬移写入）",
                expected_right_vol_guid, fresh_vol.volume_guid_path
            ),
            bitlocker_status,
            warnings,
            Some(diagnostics),
            Some(snap_sha),
            None,
        );
    }
    if fresh_vol.extent_count != 1
        || fresh_vol.extent_length == 0
        || fresh_vol.extent_length > actual_right_len
    {
        if winre_disabled_by_us {
            try_reenable_winre_on_abort(winre_disabled_by_us, winre_ctrl, &mut warnings);
        }
        return make_shift_error_receipt(
            plan,
            "shifting_right",
            "POST_SHRINK_VOLUME_EXTENT_INVALID",
            format!(
                "Step 1 缩容后目标卷盘区异常（extent_count={}, extent_length={}, partition_length={}），已中止（零搬移写入）",
                fresh_vol.extent_count, fresh_vol.extent_length, actual_right_len
            ),
            bitlocker_status,
            warnings,
            Some(diagnostics),
            Some(snap_sha),
            None,
        );
    }
    if fresh_vol.is_system_volume {
        if winre_disabled_by_us {
            try_reenable_winre_on_abort(winre_disabled_by_us, winre_ctrl, &mut warnings);
        }
        return make_shift_error_receipt(
            plan,
            "shifting_right",
            "ACTIVE_BOOT_PARTITION_BLOCKED",
            "Step 1 缩容后复核发现目标卷被标记为系统卷，已中止（零搬移写入）".to_string(),
            bitlocker_status,
            warnings,
            Some(diagnostics),
            Some(snap_sha),
            None,
        );
    }
    if !fresh_vol
        .filesystem
        .as_deref()
        .is_some_and(|fs| fs.eq_ignore_ascii_case("NTFS"))
    {
        if winre_disabled_by_us {
            try_reenable_winre_on_abort(winre_disabled_by_us, winre_ctrl, &mut warnings);
        }
        return make_shift_error_receipt(
            plan,
            "shifting_right",
            "POST_SHRINK_FILESYSTEM_CHANGED",
            format!(
                "Step 1 缩容后目标卷文件系统不再为 NTFS（现 {:?}），已中止（零搬移写入）",
                fresh_vol.filesystem
            ),
            bitlocker_status,
            warnings,
            Some(diagnostics),
            Some(snap_sha),
            None,
        );
    }
    // Re-verify BitLocker status (Layer 1 + Layer 2) before starting Step 2 physical shift.
    let sec_len = live_after_shrink.logical_sector_size as usize;
    let mut bl_violated = !live_after_shrink.wmi_available;
    let mut bl_detail = String::new();
    let mut boot_sec = vec![0u8; sec_len];
    match device.read_exact_at(right_partition.expected_starting_offset, &mut boot_sec) {
        Ok(()) => {
            if let Some(sig) = boot_sector_has_any_bitlocker_signature(&boot_sec) {
                bl_violated = true;
                bl_detail = format!("右侧分区引导扇区检测到 BitLocker 签名（{sig}）");
            }
        }
        Err(e) => {
            bl_violated = true;
            bl_detail = format!("读取右侧分区引导扇区失败：{e}");
        }
    }
    if !bl_violated {
        for v in &live_after_shrink.volumes {
            match v.bitlocker_probe {
                BitLockerProbeStatus::NotEncrypted => {}
                BitLockerProbeStatus::UnlistedInWmi => {
                    let mut v_sec = vec![0u8; sec_len];
                    if device.read_exact_at(v.starting_offset, &mut v_sec).is_err()
                        || boot_sector_has_any_bitlocker_signature(&v_sec).is_some()
                    {
                        bl_violated = true;
                        bl_detail = format!("卷 {} Layer 1 BitLocker 复核未通过", v.volume_guid_path);
                        break;
                    }
                }
                BitLockerProbeStatus::Locked
                | BitLockerProbeStatus::EncryptedOrActive
                | BitLockerProbeStatus::Unknown => {
                    bl_violated = true;
                    bl_detail = format!(
                        "卷 {} BitLocker 状态异常（{:?}）",
                        v.volume_guid_path, v.bitlocker_probe
                    );
                    break;
                }
            }
        }
    }
    if bl_violated {
        if winre_disabled_by_us {
            try_reenable_winre_on_abort(winre_disabled_by_us, winre_ctrl, &mut warnings);
        }
        return make_shift_error_receipt(
            plan,
            "shifting_right",
            "DISK_HAS_ENCRYPTED_VOLUME_SUSPEND_REQUIRED",
            format!(
                "Step 1 缩容后 BitLocker 复核未通过（{}），已中止（零搬移写入）",
                if bl_detail.is_empty() {
                    "WMI 不可用"
                } else {
                    &bl_detail
                }
            ),
            bitlocker_status,
            warnings,
            Some(diagnostics),
            Some(snap_sha),
            None,
        );
    }

    let right_orig_vol = right_vols_fresh.first();
    let now = now_unix_ms();
    let right_rec = ShiftJournalRecord {
        format_version: SHIFT_JOURNAL_FORMAT_VERSION,
        created_at_unix_ms: now,
        updated_at_unix_ms: now,
        op_id: format!("{}_shift_right", plan.op_id),
        target_disk_number: plan.target_disk_number,
        serial_number: live_after_shrink.fingerprint.serial_number.clone(),
        disk_length_bytes: live_after_shrink.fingerprint.disk_length_bytes,
        logical_sector_size: live_after_shrink.logical_sector_size,
        partition_style: live_after_shrink.fingerprint.partition_style,
        partition_number: right_partition.partition_number,
        old_starting_offset: right_partition.expected_starting_offset,
        new_starting_offset: right_new_off,
        partition_length: actual_right_len,
        shift_distance_bytes: actual_freed,
        chunk_size_bytes: right_chunk,
        phase: ShiftJournalPhase::CopyingData {
            remaining_bytes: actual_right_len,
            chunks_completed: 0,
            total_chunks: actual_right_len.div_ceil(right_chunk),
        },
        backup_path: backup_path.clone(),
        snapshot_sha256: snap_sha.clone(),
        original_volume_guid_path: right_orig_vol.map(|v| v.volume_guid_path.clone()),
        original_drive_letter: right_orig_vol
            .and_then(|v| extract_drive_letter_root(&v.mount_points)),
        original_mount_points: right_orig_vol
            .map(|v| v.mount_points.clone())
            .unwrap_or_default(),
        was_winre_partition: false,
        winre_disabled_by_us: false,
    };

    let shift_right_prog = progress.scoped(30.0, 38.0, "shifting_right");
    let (mut final_shift_res, w2) = match run_shift_state_machine(
        ShiftExecInput {
            plan,
            journal_path: Path::new(journal_path),
            record: right_rec,
            live_target_volumes: right_vols_fresh,
            fault_inject_abort_after_chunks: None,
            bitlocker_status,
            warnings,
            diagnostics: diagnostics.clone(),
            is_virtual_disk: is_virtual,
            allow_unlocked_shift: false,
            is_resume: false,
            progress_base: 0.0,
            progress_span: 100.0,
        },
        device,
        locker,
        shift_backend,
        &shift_right_prog,
    ) {
        Ok(pair) => pair,
        Err(mut err_receipt) => {
            try_reenable_winre_on_abort(winre_disabled_by_us, winre_ctrl, &mut err_receipt.warnings);
            return *err_receipt;
        }
    };
    warnings = w2;
    final_shift_res.right_shrink_result = Some(right_shrink_res);

    // Step 3 (optional): Shift sandwiched WinRE partition right by `actual_freed`.
    let mut winre_status_str: Option<String> = None;
    if let (Some(ref winre_loc), Some(ref wjp)) = (sandwiched_winre_partition, winre_journal_path) {
        let live_before_winre = match device.query_live_inspection() {
            Ok(l) => l,
            Err(e) => {
                if winre_disabled_by_us {
                    try_reenable_winre_on_abort(winre_disabled_by_us, winre_ctrl, &mut warnings);
                }
                return make_shift_error_receipt(
                    plan,
                    "shifting_winre",
                    "INSPECTION_FAILED",
                    format!("Step 3 前重查磁盘失败：{e}"),
                    bitlocker_status,
                    warnings,
                    Some(diagnostics),
                    Some(snap_sha),
                    Some(final_shift_res),
                );
            }
        };
        let winre_new_off = winre_loc.expected_starting_offset + actual_freed;
        let Some(winre_chunk) =
            compute_shift_chunk_size(actual_freed, live_before_winre.logical_sector_size)
        else {
            if winre_disabled_by_us {
                try_reenable_winre_on_abort(winre_disabled_by_us, winre_ctrl, &mut warnings);
            }
            return make_shift_error_receipt(
                plan,
                "shifting_winre",
                "INVALID_CHUNK_SIZE",
                "Step 3 无法计算 WinRE 右移块大小".to_string(),
                bitlocker_status,
                warnings,
                Some(diagnostics),
                Some(snap_sha),
                Some(final_shift_res),
            );
        };
        let wvols =
            find_live_volumes_for_partition(&live_before_winre, winre_loc.expected_starting_offset);
        let now_w = now_unix_ms();
        let winre_rec = ShiftJournalRecord {
            format_version: SHIFT_JOURNAL_FORMAT_VERSION,
            created_at_unix_ms: now_w,
            updated_at_unix_ms: now_w,
            op_id: format!("{}_shift_winre", plan.op_id),
            target_disk_number: plan.target_disk_number,
            serial_number: live_before_winre.fingerprint.serial_number.clone(),
            disk_length_bytes: live_before_winre.fingerprint.disk_length_bytes,
            logical_sector_size: live_before_winre.logical_sector_size,
            partition_style: live_before_winre.fingerprint.partition_style,
            partition_number: winre_loc.partition_number,
            old_starting_offset: winre_loc.expected_starting_offset,
            new_starting_offset: winre_new_off,
            partition_length: winre_loc.expected_partition_length,
            shift_distance_bytes: actual_freed,
            chunk_size_bytes: winre_chunk,
            phase: ShiftJournalPhase::CopyingData {
                remaining_bytes: winre_loc.expected_partition_length,
                chunks_completed: 0,
                total_chunks: winre_loc.expected_partition_length.div_ceil(winre_chunk),
            },
            backup_path: backup_path.clone(),
            snapshot_sha256: snap_sha.clone(),
            original_volume_guid_path: wvols.first().map(|v| v.volume_guid_path.clone()),
            original_drive_letter: None,
            original_mount_points: Vec::new(),
            was_winre_partition: true,
            winre_disabled_by_us,
        };
        let winre_shift_prog = progress.scoped(68.0, 16.0, "shifting_winre");
        let (winre_res, w3) = match run_shift_state_machine(
            ShiftExecInput {
                plan,
                journal_path: Path::new(wjp),
                record: winre_rec,
                live_target_volumes: wvols,
                fault_inject_abort_after_chunks: None,
                bitlocker_status,
                warnings,
                diagnostics: diagnostics.clone(),
                is_virtual_disk: is_virtual,
                allow_unlocked_shift: true,
                is_resume: false,
                progress_base: 0.0,
                progress_span: 100.0,
            },
            device,
            locker,
            shift_backend,
            &winre_shift_prog,
        ) {
            Ok(pair) => pair,
            Err(mut err_receipt) => {
                try_reenable_winre_on_abort(winre_disabled_by_us, winre_ctrl, &mut err_receipt.warnings);
                return *err_receipt;
            }
        };
        warnings = w3;
        final_shift_res.winre_shift_result = Some(Box::new(winre_res));
        winre_status_str = Some(if winre_disabled_by_us {
            "disabled_and_shifted".to_string()
        } else {
            "shifted_inactive_untouched_host_reagentc".to_string()
        });
    }

    // Step 4: Online right-grow left partition (e.g. `C:`, stays online and unlocked!).
    let live_before_grow = match device.query_live_inspection() {
        Ok(l) => l,
        Err(e) => {
            if winre_disabled_by_us {
                try_reenable_winre_on_abort(winre_disabled_by_us, winre_ctrl, &mut warnings);
            }
            return make_shift_error_receipt(
                plan,
                "growing_left",
                "INSPECTION_FAILED",
                format!("Step 4 前重查磁盘失败：{e}"),
                bitlocker_status,
                warnings,
                Some(diagnostics),
                Some(snap_sha),
                Some(final_shift_res),
            );
        }
    };
    let target_left_len = left_partition.expected_partition_length + actual_freed;
    let grow_plan = match DiskOpPlan::seal(DiskOpPlanDraft {
        op_id: format!("{}_grow_left", plan.op_id),
        target_disk_number: plan.target_disk_number,
        expected_fingerprint: live_before_grow.fingerprint,
        operation: DiskOpKind::OnlineGrowPartition {
            partition_number: left_partition.partition_number,
            expected_starting_offset: left_partition.expected_starting_offset,
            expected_partition_length: left_partition.expected_partition_length,
            target_partition_length: target_left_len,
        },
        backup_path: Some(backup_path.clone()),
        expected_snapshot_sha256: Some(snap_sha.clone()),
        rollback_scope: RollbackScope::OnlinePartitionResize,
        require_virtual_disk_only: plan.require_virtual_disk_only,
    }) {
        Ok(p) => p,
        Err(e) => {
            if winre_disabled_by_us {
                try_reenable_winre_on_abort(winre_disabled_by_us, winre_ctrl, &mut warnings);
            }
            return make_shift_error_receipt(
                plan,
                "growing_left",
                "INVALID_SUBPLAN",
                e.to_string(),
                bitlocker_status,
                warnings,
                Some(diagnostics),
                Some(snap_sha),
                Some(final_shift_res),
            );
        }
    };

    progress.report("growing_left", 85.0, 0, actual_freed, 0, "Step 4/4：正在联机右扩左侧接收分区…");
    let grow_prog = progress.scoped(85.0, 11.0, "growing_left");
    let grow_rcpt = execute_online_grow_with_pre_snapshot(
        &grow_plan,
        device,
        resolver,
        resize_backend,
        &grow_prog,
        Some(&snap_sha),
    );
    warnings.extend(grow_rcpt.warnings.clone());
    if !grow_rcpt.ok {
        if winre_disabled_by_us {
            try_reenable_winre_on_abort(winre_disabled_by_us, winre_ctrl, &mut warnings);
        }
        return make_shift_error_receipt(
            plan,
            "growing_left",
            grow_rcpt
                .error_code
                .as_deref()
                .unwrap_or("LEFT_GROW_FAILED"),
            format!("Step 4 在线右扩失败：{}", grow_rcpt.message),
            bitlocker_status,
            warnings,
            grow_rcpt.diagnostics.or(Some(diagnostics)),
            Some(snap_sha),
            Some(final_shift_res),
        );
    }
    final_shift_res.left_grow_result = grow_rcpt.resize_result;

    // Step 5: Re-enable host WinRE if we disabled it. NEVER roll back succeeded disk expansion on failure!
    if winre_disabled_by_us {
        progress.report("reenabling_winre", 97.0, actual_freed, actual_freed, 0, "正在重新启用宿主 WinRE…");
        match winre_ctrl.enable_winre() {
            Ok(()) => {
                winre_status_str = Some("reenabled".to_string());
            }
            Err(e) => {
                winre_status_str = Some("disabled_shifted_reenable_failed".to_string());
                warnings.push(format!(
                    "磁盘扩容已全部成功，但 reagentc /enable 重新启用宿主 WinRE 失败（{e}）；未执行回滚。请在管理员终端手动执行 reagentc /enable 并核查恢复环境状态"
                ));
            }
        }
    }
    final_shift_res.winre_status = winre_status_str;

    progress.report_chunks("completed", 100.0, actual_freed, actual_freed, final_shift_res.chunks_moved, "免重启 C <- D 全流程完成");

    DiskOpReceipt {
        plan_version: PLAN_VERSION,
        op_id: plan.op_id.clone(),
        plan_sha256: plan.plan_sha256.clone(),
        ok: true,
        stage: "completed".to_string(),
        error_code: None,
        message: format!(
            "免重启 C <- D 完成：已从分区 #{} 划拨 {actual_freed}B 给分区 #{}",
            right_partition.partition_number, left_partition.partition_number
        ),
        warnings,
        bitlocker_status,
        snapshot_sha256: Some(snap_sha),
        snapshot_matches_live_layout: Some(false),
        restored_segment_count: None,
        verified_virtual_disk: Some(is_virtual),
        diagnostics: Some(diagnostics),
        resize_result: None,
        shift_result: Some(final_shift_res),
        convert_result: None,
        crud_result: None,
        rebuild_result: None,
        clone_result: None,
    }
}

// ============================================================================
// Pure In-Memory Mocks for Isolated Stage 3B Testing
// ============================================================================

/// Fault injection points used exclusively by unit tests to simulate crashes at all 5 boundaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemoryWinReBehavior {
    Disabled,
    Active { disk: u32, part: u32 },
    FailDisable,
    EnableFailsAfterDisable { disk: u32, part: u32 },
    UnknownOutput(String),
}

/// Deterministic mock [`WinReController`] recording every query/disable/enable call.
pub struct MemoryWinReController {
    pub behavior: MemoryWinReBehavior,
    pub currently_active: Option<(u32, u32)>,
    pub trace: Arc<Mutex<Vec<String>>>,
}

impl MemoryWinReController {
    pub fn new(behavior: MemoryWinReBehavior, trace: Arc<Mutex<Vec<String>>>) -> Self {
        let currently_active = match behavior {
            MemoryWinReBehavior::Active { disk, part }
            | MemoryWinReBehavior::EnableFailsAfterDisable { disk, part } => Some((disk, part)),
            MemoryWinReBehavior::Disabled
            | MemoryWinReBehavior::FailDisable
            | MemoryWinReBehavior::UnknownOutput(_) => None,
        };
        Self {
            behavior,
            currently_active,
            trace,
        }
    }
}

impl WinReController for MemoryWinReController {
    fn query_winre_status(&mut self) -> WinReQueryStatus {
        self.trace
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push("winre_query".to_string());
        if let MemoryWinReBehavior::UnknownOutput(ref reason) = self.behavior {
            return WinReQueryStatus::Unknown(reason.clone());
        }
        match self.currently_active {
            Some((disk, partition)) => WinReQueryStatus::Active { disk, partition },
            None => WinReQueryStatus::Disabled,
        }
    }

    fn disable_winre(&mut self) -> Result<(), String> {
        self.trace
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push("winre_disable".to_string());
        if self.behavior == MemoryWinReBehavior::FailDisable {
            return Err("mock reagentc /disable failed".to_string());
        }
        self.currently_active = None;
        Ok(())
    }

    fn enable_winre(&mut self) -> Result<(), String> {
        self.trace
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push("winre_enable".to_string());
        if let MemoryWinReBehavior::EnableFailsAfterDisable { .. } = self.behavior {
            return Err("mock reagentc /enable failed".to_string());
        }
        if let MemoryWinReBehavior::Active { disk, part } = self.behavior {
            self.currently_active = Some((disk, part));
        }
        Ok(())
    }
}
