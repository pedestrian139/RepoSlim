//! Offline Windows OS repair, zero-NVRAM-pollution boot rebuild, and read-only
//! post-clone verification gate for `reposlim-diskops`.
//!
//! Architecture & safety invariants:
//! - Pure decision, parsing, path-validation, and file-cleanup logic lives in the
//!   cross-platform layer so macOS CI and Linux/Windows unit tests cover it directly.
//! - All Win32 registry (`RegLoadKeyW`/`RegUnLoadKeyW`), privilege, volume mount-point,
//!   and `bcdboot.exe`/`bcdedit.exe` invocations are strictly gated behind `#[cfg(windows)]`.
//! - Every Win32 API call checks its return value first and reads `GetLastError()` only
//!   on failure (plus the documented `AdjustTokenPrivileges` `ERROR_NOT_ALL_ASSIGNED` check).
//! - Child `HKEY` handles are RAII-scoped so every subkey is closed before `RegUnLoadKeyW`,
//!   guaranteeing zero leaked handles and immediate exclusive re-openability.
//! - Symlinks and Windows reparse points (junctions / mount points) are strictly rejected
//!   when touching target OS or ESP files to prevent escaping back to the host OS.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Backup filename used when neutralizing a cloned OS's offline WinRE configuration.
pub const WINRE_REAGENT_BACKUP_NAME: &str = "ReAgent.xml.reposlim-preclone.bak";

/// Volatile system files at the root of a cloned Windows OS volume that must be
/// removed offline so stale hibernation/paging state cannot trigger a boot BSOD.
pub const CLONED_VOLATILE_SYSTEM_FILES: &[&str] =
    &["hiberfil.sys", "pagefile.sys", "swapfile.sys"];

/// Target firmware boot mode for offline BCD/bootloader reconstruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TargetFirmware {
    Uefi,
    Bios,
}

/// Capabilities probed from `%SystemRoot%\System32\bcdboot.exe /?`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BcdBootCapabilities {
    pub supports_offline: bool,
    pub supports_bootex: bool,
    pub supports_preserve_p: bool,
    pub supports_preserve_d: bool,
}

/// Deterministic execution plan for `bcdboot.exe` ensuring zero host NVRAM pollution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BcdBootCommandPlan {
    pub firmware: TargetFirmware,
    pub args: Vec<String>,
    pub uses_offline_flag: bool,
    pub needs_nvram_diff_cleanup: bool,
}

/// Structured result of executing `bcdboot.exe` with zero-NVRAM-pollution guarantees.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BcdBootExecutionReport {
    pub plan: BcdBootCommandPlan,
    pub capabilities: BcdBootCapabilities,
    pub bcdboot_path: String,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub nvram_guids_before: Vec<String>,
    pub nvram_guids_after: Vec<String>,
    pub nvram_guids_rolled_back: Vec<String>,
    pub nvram_rollback_errors: Vec<String>,
}

/// Structured result of the post-clone offline read-only verification gate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflineVerifyReport {
    pub firmware: TargetFirmware,
    pub system_hive_path: String,
    pub system_hive_present: bool,
    pub system_hive_load_unload_ok: bool,
    pub checked_boot_files: Vec<String>,
    pub missing_boot_files: Vec<String>,
    pub passed: bool,
    pub failure_reason: Option<String>,
}

impl OfflineVerifyReport {
    /// Converts a failed verification report into an actionable error string.
    pub fn require_passed(&self) -> Result<(), String> {
        if self.passed {
            Ok(())
        } else {
            Err(self
                .failure_reason
                .clone()
                .unwrap_or_else(|| "offline target verification failed".to_string()))
        }
    }
}

// ---------------------------------------------------------------------------
// 1. Cross-platform pure decision & parsing functions
// ---------------------------------------------------------------------------

/// Parses `%SystemRoot%\System32\bcdboot.exe /?` help text to detect supported flags
/// using ASCII case-insensitive word-boundary matching.
pub fn detect_bcdboot_capabilities(help_output: &str) -> BcdBootCapabilities {
    BcdBootCapabilities {
        supports_offline: contains_cli_flag(help_output, "/offline"),
        supports_bootex: contains_cli_flag(help_output, "/bootex"),
        supports_preserve_p: contains_cli_flag(help_output, "/p"),
        supports_preserve_d: contains_cli_flag(help_output, "/d"),
    }
}

fn contains_cli_flag(text: &str, flag_lower: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    for (idx, _) in lower.match_indices(flag_lower) {
        let prev = lower[..idx].chars().next_back();
        let next = lower[idx + flag_lower.len()..].chars().next();
        let prev_ok = match prev {
            None => true,
            Some(c) => !c.is_ascii_alphanumeric() && !matches!(c, '/' | '\\' | '_' | '-'),
        };
        let next_ok = match next {
            None => true,
            Some(c) => !c.is_ascii_alphanumeric() && !matches!(c, '_' | '-' | '/'),
        };
        if prev_ok && next_ok {
            return true;
        }
    }
    false
}

/// Builds the exact `bcdboot.exe` argument vector and NVRAM rollback policy.
///
/// - UEFI + `/offline` (Win11 24H2+): `["<win>", "/s", "<esp>", "/f", "UEFI", "/offline"]`
///   with `needs_nvram_diff_cleanup = false`.
/// - UEFI without `/offline` (older Win10/11 fallback): `["<win>", "/s", "<esp>", "/f", "UEFI", "/p"]`
///   with `needs_nvram_diff_cleanup = true` so newly added firmware entries are diffed and deleted.
/// - BIOS MBR: `["<win>", "/s", "<boot>", "/f", "BIOS"]` with `needs_nvram_diff_cleanup = false`.
pub fn plan_bcdboot_args(
    firmware: TargetFirmware,
    target_windows_dir: &str,
    esp_or_boot_drive: &str,
    caps: &BcdBootCapabilities,
) -> BcdBootCommandPlan {
    let win_dir = target_windows_dir
        .trim()
        .trim_end_matches(['\\', '/'])
        .to_string();
    let boot_drive = esp_or_boot_drive
        .trim()
        .trim_end_matches(['\\', '/'])
        .to_string();

    match firmware {
        TargetFirmware::Uefi => {
            if caps.supports_offline {
                BcdBootCommandPlan {
                    firmware,
                    args: vec![
                        win_dir,
                        "/s".to_string(),
                        boot_drive,
                        "/f".to_string(),
                        "UEFI".to_string(),
                        "/offline".to_string(),
                    ],
                    uses_offline_flag: true,
                    needs_nvram_diff_cleanup: false,
                }
            } else {
                BcdBootCommandPlan {
                    firmware,
                    args: vec![
                        win_dir,
                        "/s".to_string(),
                        boot_drive,
                        "/f".to_string(),
                        "UEFI".to_string(),
                        "/p".to_string(),
                    ],
                    uses_offline_flag: false,
                    needs_nvram_diff_cleanup: true,
                }
            }
        }
        TargetFirmware::Bios => BcdBootCommandPlan {
            firmware,
            args: vec![
                win_dir,
                "/s".to_string(),
                boot_drive,
                "/f".to_string(),
                "BIOS".to_string(),
            ],
            uses_offline_flag: false,
            needs_nvram_diff_cleanup: false,
        },
    }
}

/// Extracts all unique `{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}` GUIDs from
/// `bcdedit /enum firmware` output (locale-independent), normalized to lowercase
/// and sorted deterministically.
pub fn extract_firmware_guids(bcdedit_enum_output: &str) -> Vec<String> {
    let bytes = bcdedit_enum_output.as_bytes();
    let mut found = BTreeSet::new();
    let mut i = 0usize;
    while i + 38 <= bytes.len() {
        if bytes[i] == b'{' && is_braced_guid(&bytes[i..i + 38]) {
            if let Ok(s) = std::str::from_utf8(&bytes[i..i + 38]) {
                found.insert(s.to_ascii_lowercase());
            }
            i += 38;
        } else {
            i += 1;
        }
    }
    found.into_iter().collect()
}

fn is_braced_guid(slice: &[u8]) -> bool {
    if slice.len() != 38 || slice[0] != b'{' || slice[37] != b'}' {
        return false;
    }
    for (idx, &b) in slice.iter().enumerate().take(37).skip(1) {
        let is_hyphen_pos = matches!(idx, 9 | 14 | 19 | 24);
        if is_hyphen_pos {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

/// Computes the exact set of firmware GUIDs present in `after` that were not
/// present in `before` (case-insensitive, deduplicated, deterministically sorted).
pub fn diff_added_firmware_guids(before: &[String], after: &[String]) -> Vec<String> {
    let before_set: BTreeSet<String> = before
        .iter()
        .map(|g| g.trim().to_ascii_lowercase())
        .filter(|g| is_braced_guid(g.as_bytes()))
        .collect();

    let mut added = BTreeSet::new();
    for guid in after {
        let norm = guid.trim().to_ascii_lowercase();
        if is_braced_guid(norm.as_bytes()) && !before_set.contains(&norm) {
            added.insert(norm);
        }
    }
    added.into_iter().collect()
}

/// Detects non-Microsoft multi-boot bootloader directories under `\EFI\`.
///
/// Standard Windows/system directories (`microsoft`, `boot`, `system volume information`)
/// and harmless OEM hardware firmware-capsule vendor directories are excluded. Known
/// multi-boot loaders (`ubuntu`, `grub`, `refind`, `fedora`, `debian`, `arch`, `opensuse`,
/// `clover`, `oc`, etc.) as well as any unrecognized non-vendor EFI subdirectory are
/// returned in deterministic sorted order for v1 multi-boot hard blocking.
pub fn detect_multi_boot_esp_entries(efi_subdir_names: &[String]) -> Vec<String> {
    const WINDOWS_AND_SYSTEM_DIRS: &[&str] =
        &["microsoft", "boot", "system volume information", "$recycle.bin"];

    const HARMLESS_OEM_FIRMWARE_DIRS: &[&str] = &[
        "dell",
        "hp",
        "hewlett-packard",
        "lenovo",
        "asus",
        "acer",
        "msi",
        "gigabyte",
        "intel",
        "insyde",
        "ami",
        "phoenix",
        "samsung",
        "huawei",
        "framework",
        "oem",
    ];

    const KNOWN_MULTIBOOT_DIRS: &[&str] = &[
        "ubuntu",
        "grub",
        "refind",
        "refit",
        "fedora",
        "debian",
        "arch",
        "opensuse",
        "suse",
        "clover",
        "oc",
        "opencore",
        "systemd",
        "manjaro",
        "gentoo",
        "nixos",
        "kali",
        "mint",
        "pop",
        "pop_os",
        "centos",
        "redhat",
        "rhel",
        "alpine",
        "freebsd",
        "netbsd",
        "openbsd",
        "apple",
        "linux",
        "limine",
        "ventoy",
    ];

    let mut seen_lower = BTreeSet::new();
    let mut flagged = Vec::new();

    for raw in efi_subdir_names {
        let trimmed = raw.trim().trim_matches(['\\', '/']);
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if WINDOWS_AND_SYSTEM_DIRS.contains(&lower.as_str()) {
            continue;
        }
        let is_known_multiboot = KNOWN_MULTIBOOT_DIRS.contains(&lower.as_str());
        if !is_known_multiboot && HARMLESS_OEM_FIRMWARE_DIRS.contains(&lower.as_str()) {
            continue;
        }
        if seen_lower.insert(lower) {
            flagged.push(trimmed.to_string());
        }
    }

    flagged.sort_by_key(|s| s.to_ascii_lowercase());
    flagged
}

/// Selects a free temporary drive letter scanning backwards from `Z` down to `D`,
/// unconditionally skipping `A..=C` and every letter occupied in either the standard
/// user session or the elevated admin session.
pub fn pick_safe_temp_drive_letter(
    user_occupied: &[String],
    admin_occupied: &[String],
) -> Option<char> {
    let mut occupied = [false; 26];
    // Never touch A, B, or C.
    occupied[0] = true;
    occupied[1] = true;
    occupied[2] = true;

    for entry in user_occupied.iter().chain(admin_occupied.iter()) {
        if let Some(letter) = extract_drive_letter(entry) {
            let idx = (letter as u8 - b'A') as usize;
            if idx < 26 {
                occupied[idx] = true;
            }
        }
    }

    ('D'..='Z')
        .rev()
        .find(|&ch| !occupied[(ch as u8 - b'A') as usize])
}

fn extract_drive_letter(entry: &str) -> Option<char> {
    let mut s = entry.trim();
    if let Some(rest) = s
        .strip_prefix(r"\\?\")
        .or_else(|| s.strip_prefix(r"\??\"))
    {
        s = rest;
    }
    let bytes = s.as_bytes();
    if bytes.len() == 1 && bytes[0].is_ascii_alphabetic() {
        return Some((bytes[0] as char).to_ascii_uppercase());
    }
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Some((bytes[0] as char).to_ascii_uppercase());
    }
    None
}

/// Validates and canonicalizes a Windows volume GUID path (`\\?\Volume{...}\`)
/// for use with `SetVolumeMountPointW`.
pub fn normalize_volume_guid_path(volume_guid_path: &str) -> Result<String, String> {
    let trimmed = volume_guid_path.trim().trim_end_matches('\\');
    let prefix = r"\\?\Volume";
    if trimmed.len() <= prefix.len()
        || !trimmed[..prefix.len()].eq_ignore_ascii_case(prefix)
    {
        return Err(format!(
            "invalid volume GUID path `{volume_guid_path}`: must start with `\\\\?\\Volume{{...}}`"
        ));
    }
    let guid_part = &trimmed[prefix.len()..];
    if !is_braced_guid(guid_part.as_bytes()) {
        return Err(format!(
            "invalid volume GUID path `{volume_guid_path}`: malformed GUID segment `{guid_part}`"
        ));
    }
    Ok(format!(r"\\?\Volume{guid_part}\"))
}

// ---------------------------------------------------------------------------
// 4. Target volatile files, WinRE offline reset & failure boot-file purge
//    (cross-platform with Windows attribute/reparse-point enforcement)
// ---------------------------------------------------------------------------

fn ensure_not_symlink_or_reparse_point(path: &Path) -> Result<fs::Metadata, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("failed to inspect metadata for `{}`: {e}", path.display()))?;
    if is_symlink_or_reparse_point(&meta) {
        return Err(format!(
            "refusing to traverse or modify symlink/reparse point `{}`",
            path.display()
        ));
    }
    Ok(meta)
}

fn is_symlink_or_reparse_point(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

fn clear_readonly_system_hidden_attributes(path: &Path) -> Result<(), String> {
    // Reject symlinks/reparse points before changing attributes.
    let meta = ensure_not_symlink_or_reparse_point(path)?;

    #[cfg(windows)]
    {
        let _ = meta;
        use windows_sys::Win32::Foundation::GetLastError;
        use windows_sys::Win32::Storage::FileSystem::{
            GetFileAttributesW, SetFileAttributesW, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL,
            FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_SYSTEM,
            INVALID_FILE_ATTRIBUTES,
        };
        let wide = path_to_wide_null(path);
        // SAFETY: `wide` is NUL-terminated UTF-16.
        let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
        if attrs == INVALID_FILE_ATTRIBUTES {
            // SAFETY: immediate call after GetFileAttributesW failure.
            let err = unsafe { GetLastError() };
            return Err(format!(
                "GetFileAttributesW failed for `{}` (win32 error {err})",
                path.display()
            ));
        }
        if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(format!(
                "refusing to modify attributes on reparse point `{}`",
                path.display()
            ));
        }
        let strip_mask = FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_HIDDEN;
        let cleared = attrs & !strip_mask;
        let next_attrs = if cleared == 0 {
            FILE_ATTRIBUTE_NORMAL
        } else {
            cleared
        };
        if next_attrs != attrs {
            // SAFETY: `wide` is NUL-terminated UTF-16.
            let ok = unsafe { SetFileAttributesW(wide.as_ptr(), next_attrs) };
            if ok == 0 {
                // SAFETY: immediate call after SetFileAttributesW failure.
                let err = unsafe { GetLastError() };
                return Err(format!(
                    "SetFileAttributesW failed for `{}` (win32 error {err})",
                    path.display()
                ));
            }
        }
        Ok(())
    }

    #[cfg(not(windows))]
    {
        let mut perms = meta.permissions();
        if perms.readonly() {
            perms.set_readonly(false);
            fs::set_permissions(path, perms)
                .map_err(|e| format!("failed to clear readonly on `{}`: {e}", path.display()))?;
        }
        Ok(())
    }
}

/// Resolves a relative path segment-by-segment under `base_dir` with case-insensitive
/// fallback (for POSIX tests) while strictly refusing any symlink or Windows reparse point.
fn resolve_safe_relative_path(base_dir: &Path, segments: &[&str]) -> Result<Option<PathBuf>, String> {
    let base_meta = match fs::symlink_metadata(base_dir) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(format!(
                "failed to inspect base directory `{}`: {e}",
                base_dir.display()
            ))
        }
    };
    if is_symlink_or_reparse_point(&base_meta) {
        return Err(format!(
            "refusing to traverse symlink/reparse point base `{}`",
            base_dir.display()
        ));
    }

    let mut current = base_dir.to_path_buf();
    for (idx, seg) in segments.iter().enumerate() {
        let exact = current.join(seg);
        let next = match fs::symlink_metadata(&exact) {
            Ok(meta) => {
                if is_symlink_or_reparse_point(&meta) {
                    return Err(format!(
                        "refusing to follow symlink/reparse point `{}`",
                        exact.display()
                    ));
                }
                exact
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                // Case-insensitive lookup for POSIX filesystems in cross-platform tests.
                let mut matched: Option<PathBuf> = None;
                let entries = fs::read_dir(&current).map_err(|re| {
                    format!("failed to read directory `{}`: {re}", current.display())
                })?;
                for entry in entries {
                    let entry = entry.map_err(|re| {
                        format!(
                            "failed to iterate directory `{}`: {re}",
                            current.display()
                        )
                    })?;
                    if let Some(name) = entry.file_name().to_str() {
                        if name.eq_ignore_ascii_case(seg) {
                            let candidate = entry.path();
                            let cmeta = fs::symlink_metadata(&candidate).map_err(|me| {
                                format!(
                                    "failed to inspect `{}`: {me}",
                                    candidate.display()
                                )
                            })?;
                            if is_symlink_or_reparse_point(&cmeta) {
                                return Err(format!(
                                    "refusing to follow symlink/reparse point `{}`",
                                    candidate.display()
                                ));
                            }
                            matched = Some(candidate);
                            break;
                        }
                    }
                }
                match matched {
                    Some(p) => p,
                    None => return Ok(None),
                }
            }
            Err(e) => {
                return Err(format!(
                    "failed to inspect `{}`: {e}",
                    exact.display()
                ))
            }
        };

        let is_last = idx + 1 == segments.len();
        if !is_last {
            let dir_meta = ensure_not_symlink_or_reparse_point(&next)?;
            if !dir_meta.is_dir() {
                return Ok(None);
            }
        }
        current = next;
    }

    Ok(Some(current))
}

/// Removes stale volatile system files (`hiberfil.sys`, `pagefile.sys`, `swapfile.sys`)
/// from the root of a cloned Windows OS volume after clearing read-only/system/hidden
/// attributes. Refuses symlinks and reparse points.
pub fn cleanup_cloned_volatile_system_files(target_os_root: &Path) -> Result<Vec<String>, String> {
    let root_meta = ensure_not_symlink_or_reparse_point(target_os_root)?;
    if !root_meta.is_dir() {
        return Err(format!(
            "target OS root `{}` is not a directory",
            target_os_root.display()
        ));
    }

    let mut removed = Vec::new();
    for file_name in CLONED_VOLATILE_SYSTEM_FILES {
        let Some(candidate) = resolve_safe_relative_path(target_os_root, &[file_name])? else {
            continue;
        };
        let meta = ensure_not_symlink_or_reparse_point(&candidate)?;
        if !meta.is_file() {
            return Err(format!(
                "refusing to remove non-regular volatile system path `{}`",
                candidate.display()
            ));
        }
        clear_readonly_system_hidden_attributes(&candidate)?;
        fs::remove_file(&candidate)
            .map_err(|e| format!("failed to delete `{}`: {e}", candidate.display()))?;
        removed.push((*file_name).to_string());
    }

    Ok(removed)
}

/// Safely neutralizes offline WinRE configuration by atomically renaming
/// `<target_windows_dir>\System32\Recovery\ReAgent.xml` to
/// `ReAgent.xml.reposlim-preclone.bak`.
///
/// Never touches host `reagentc` state and strictly rejects symlinks/reparse points
/// along every path component. Returning `Ok(true)` signals to callers to set
/// `winre_reset_required_reenable = true` so the UI instructs the user to run
/// `reagentc /enable` after booting the cloned disk.
pub fn reset_target_winre_xml(target_windows_dir: &Path) -> Result<bool, String> {
    let Some(reagent_path) =
        resolve_safe_relative_path(target_windows_dir, &["System32", "Recovery", "ReAgent.xml"])?
    else {
        return Ok(false);
    };

    let meta = ensure_not_symlink_or_reparse_point(&reagent_path)?;
    if !meta.is_file() {
        return Err(format!(
            "refusing to rename non-regular ReAgent.xml path `{}`",
            reagent_path.display()
        ));
    }

    let recovery_dir = reagent_path
        .parent()
        .ok_or_else(|| format!("missing parent directory for `{}`", reagent_path.display()))?;
    let backup_path = recovery_dir.join(WINRE_REAGENT_BACKUP_NAME);

    match fs::symlink_metadata(&backup_path) {
        Ok(backup_meta) => {
            if is_symlink_or_reparse_point(&backup_meta) || !backup_meta.is_file() {
                return Err(format!(
                    "refusing to overwrite unsafe existing backup path `{}`",
                    backup_path.display()
                ));
            }
            clear_readonly_system_hidden_attributes(&backup_path)?;
            fs::remove_file(&backup_path).map_err(|e| {
                format!(
                    "failed to remove previous backup `{}`: {e}",
                    backup_path.display()
                )
            })?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!(
                "failed to inspect backup path `{}`: {e}",
                backup_path.display()
            ))
        }
    }

    clear_readonly_system_hidden_attributes(&reagent_path)?;
    fs::rename(&reagent_path, &backup_path).map_err(|e| {
        format!(
            "failed to rename `{}` to `{}`: {e}",
            reagent_path.display(),
            backup_path.display()
        )
    })?;

    Ok(true)
}

/// Purges generated UEFI boot artifacts (`\EFI\Microsoft\Boot\BCD` and
/// `\EFI\BOOT\BOOTX64.EFI`) from the target ESP when a critical offline repair
/// step (such as clearing `MountedDevices`) fails, preventing accidental booting
/// of a half-repaired clone that would cause dual-disk drive-letter split-brain.
pub fn purge_esp_boot_files_on_failure(esp_root: &Path) -> Result<Vec<PathBuf>, String> {
    let root_meta = ensure_not_symlink_or_reparse_point(esp_root)?;
    if !root_meta.is_dir() {
        return Err(format!(
            "ESP root `{}` is not a directory",
            esp_root.display()
        ));
    }

    const PURGE_TARGETS: &[&[&str]] = &[
        &["EFI", "Microsoft", "Boot", "BCD"],
        &["EFI", "BOOT", "BOOTX64.EFI"],
    ];

    let mut removed = Vec::new();
    for segments in PURGE_TARGETS {
        let Some(target) = resolve_safe_relative_path(esp_root, segments)? else {
            continue;
        };
        let meta = ensure_not_symlink_or_reparse_point(&target)?;
        if !meta.is_file() {
            return Err(format!(
                "refusing to purge non-regular ESP boot path `{}`",
                target.display()
            ));
        }
        clear_readonly_system_hidden_attributes(&target)?;
        fs::remove_file(&target)
            .map_err(|e| format!("failed to purge ESP boot file `{}`: {e}", target.display()))?;
        removed.push(target);
    }

    Ok(removed)
}

// ---------------------------------------------------------------------------
// 6. Cross-platform boot-file & hive-presence verification helpers
// ---------------------------------------------------------------------------

/// Returns the required relative boot artifact paths for the given firmware mode.
pub fn expected_boot_relative_paths(firmware: TargetFirmware) -> &'static [&'static [&'static str]] {
    match firmware {
        TargetFirmware::Uefi => &[
            &["EFI", "Microsoft", "Boot", "BCD"],
            &["EFI", "Microsoft", "Boot", "bootmgfw.efi"],
            &["EFI", "BOOT", "BOOTX64.EFI"],
        ],
        TargetFirmware::Bios => &[&["Boot", "BCD"], &["bootmgr"]],
    }
}

/// Checks presence (non-empty regular files, no symlinks/reparse points) of the
/// expected target boot files and the target `\Windows\System32\config\SYSTEM` hive.
///
/// On Windows, callers should use [`verify_cloned_target_offline`] which additionally
/// performs a live `RegLoadKeyW` -> immediate `RegUnLoadKeyW` integrity probe on the
/// offline `SYSTEM` hive.
pub fn verify_cloned_target_files_offline(
    firmware: TargetFirmware,
    target_os_root: &Path,
    boot_or_esp_root: &Path,
) -> Result<(OfflineVerifyReport, Option<PathBuf>), String> {
    let resolved_hive = resolve_safe_relative_path(
        target_os_root,
        &["Windows", "System32", "config", "SYSTEM"],
    )?;

    let (system_hive_present, hive_path_buf, system_hive_path_str) = match resolved_hive {
        Some(p) => {
            let meta = ensure_not_symlink_or_reparse_point(&p)?;
            let ok = meta.is_file() && meta.len() > 0;
            let disp = p.to_string_lossy().to_string();
            (ok, if ok { Some(p) } else { None }, disp)
        }
        None => (
            false,
            None,
            target_os_root
                .join("Windows")
                .join("System32")
                .join("config")
                .join("SYSTEM")
                .to_string_lossy()
                .to_string(),
        ),
    };

    let mut checked_boot_files = Vec::new();
    let mut missing_boot_files = Vec::new();

    for segments in expected_boot_relative_paths(firmware) {
        let label = format!("\\{}", segments.join("\\"));
        checked_boot_files.push(label.clone());
        match resolve_safe_relative_path(boot_or_esp_root, segments)? {
            Some(p) => {
                let meta = ensure_not_symlink_or_reparse_point(&p)?;
                if !(meta.is_file() && meta.len() > 0) {
                    missing_boot_files.push(label);
                }
            }
            None => missing_boot_files.push(label),
        }
    }

    let mut failures = Vec::new();
    if !system_hive_present {
        failures.push(format!(
            "missing or empty offline SYSTEM hive at `{system_hive_path_str}`"
        ));
    }
    if !missing_boot_files.is_empty() {
        failures.push(format!(
            "missing required {:?} boot file(s): {}",
            firmware,
            missing_boot_files.join(", ")
        ));
    }

    let passed = failures.is_empty();
    let report = OfflineVerifyReport {
        firmware,
        system_hive_path: system_hive_path_str,
        system_hive_present,
        system_hive_load_unload_ok: false,
        checked_boot_files,
        missing_boot_files,
        passed,
        failure_reason: if passed {
            None
        } else {
            Some(failures.join("; "))
        },
    };

    Ok((report, hive_path_buf))
}

// ---------------------------------------------------------------------------
// Windows-only implementation: mount guard, registry hive editor, bcdboot
// executor, and live offline hive load/unload self-check gate
// ---------------------------------------------------------------------------

#[cfg(windows)]
fn str_to_wide_null(s: &str) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(windows)]
fn path_to_wide_null(p: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    p.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(windows)]
fn query_current_session_occupied_drives() -> Vec<String> {
    use windows_sys::Win32::Storage::FileSystem::GetLogicalDrives;
    // SAFETY: GetLogicalDrives takes no pointers and returns a bitmask (0 on failure).
    let mask = unsafe { GetLogicalDrives() };
    if mask == 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    for bit in 0..26u32 {
        if (mask & (1u32 << bit)) != 0 {
            let letter = (b'A' + bit as u8) as char;
            out.push(format!("{letter}:\\"));
        }
    }
    out
}

/// RAII guard that binds a free temporary drive letter (`Z`..=`D`) to a target
/// `\\?\Volume{GUID}\` via `SetVolumeMountPointW` and unconditionally removes it
/// via `DeleteVolumeMountPointW` on `Drop`.
#[cfg(windows)]
#[derive(Debug)]
pub struct TempVolumeDriveLetterGuard {
    drive_letter: char,
    mount_point: String,
    volume_guid_path: String,
    mounted: bool,
}

#[cfg(windows)]
impl TempVolumeDriveLetterGuard {
    /// Automatically picks a safe unused drive letter (merging `user_occupied`,
    /// `admin_occupied`, and the current elevated session's live `GetLogicalDrives`)
    /// and binds it to `volume_guid_path`.
    pub fn mount(
        volume_guid_path: &str,
        user_occupied: &[String],
        admin_occupied: &[String],
    ) -> Result<Self, String> {
        let mut combined_admin = admin_occupied.to_vec();
        combined_admin.extend(query_current_session_occupied_drives());

        let letter = pick_safe_temp_drive_letter(user_occupied, &combined_admin).ok_or_else(
            || "no free temporary drive letter available in D..=Z across user/admin sessions"
                .to_string(),
        )?;
        Self::mount_at(volume_guid_path, letter)
    }

    /// Binds an explicit drive letter (`D`..=`Z`) to `volume_guid_path`.
    pub fn mount_at(volume_guid_path: &str, drive_letter: char) -> Result<Self, String> {
        use windows_sys::Win32::Foundation::GetLastError;
        use windows_sys::Win32::Storage::FileSystem::SetVolumeMountPointW;

        let letter = drive_letter.to_ascii_uppercase();
        if !('D'..='Z').contains(&letter) {
            return Err(format!(
                "refusing temporary drive letter `{drive_letter}`: must be in D..=Z"
            ));
        }

        let normalized_vol = normalize_volume_guid_path(volume_guid_path)?;
        let mount_point = format!("{letter}:\\");
        let wide_mp = str_to_wide_null(&mount_point);
        let wide_vol = str_to_wide_null(&normalized_vol);

        // SAFETY: both pointers are NUL-terminated UTF-16 strings with trailing backslashes.
        let ok = unsafe { SetVolumeMountPointW(wide_mp.as_ptr(), wide_vol.as_ptr()) };
        if ok == 0 {
            // SAFETY: immediate call after SetVolumeMountPointW failure.
            let err = unsafe { GetLastError() };
            return Err(format!(
                "SetVolumeMountPointW(`{mount_point}` -> `{normalized_vol}`) failed (win32 error {err})"
            ));
        }

        Ok(Self {
            drive_letter: letter,
            mount_point,
            volume_guid_path: normalized_vol,
            mounted: true,
        })
    }

    pub fn drive_letter(&self) -> char {
        self.drive_letter
    }

    /// Returns `"Z:"` (without trailing backslash) suitable for `bcdboot /s Z:`.
    pub fn drive_spec(&self) -> String {
        format!("{}:", self.drive_letter)
    }

    /// Returns `"Z:\\"` root path.
    pub fn root_path(&self) -> PathBuf {
        PathBuf::from(&self.mount_point)
    }

    pub fn volume_guid_path(&self) -> &str {
        &self.volume_guid_path
    }

    /// Explicitly unmounts the temporary drive letter and surfaces any Win32 error.
    pub fn unmount(mut self) -> Result<(), String> {
        use windows_sys::Win32::Foundation::GetLastError;
        use windows_sys::Win32::Storage::FileSystem::DeleteVolumeMountPointW;

        if !self.mounted {
            return Ok(());
        }
        self.mounted = false;
        let wide_mp = str_to_wide_null(&self.mount_point);
        // SAFETY: `wide_mp` is NUL-terminated UTF-16.
        let ok = unsafe { DeleteVolumeMountPointW(wide_mp.as_ptr()) };
        if ok == 0 {
            // SAFETY: immediate call after DeleteVolumeMountPointW failure.
            let err = unsafe { GetLastError() };
            return Err(format!(
                "DeleteVolumeMountPointW(`{}`) failed (win32 error {err})",
                self.mount_point
            ));
        }
        Ok(())
    }
}

#[cfg(windows)]
impl Drop for TempVolumeDriveLetterGuard {
    fn drop(&mut self) {
        use windows_sys::Win32::Storage::FileSystem::DeleteVolumeMountPointW;
        if self.mounted {
            self.mounted = false;
            let wide_mp = str_to_wide_null(&self.mount_point);
            // SAFETY: `wide_mp` is NUL-terminated UTF-16.
            let _ = unsafe { DeleteVolumeMountPointW(wide_mp.as_ptr()) };
        }
    }
}

#[cfg(windows)]
struct OwnedWinHandle(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Drop for OwnedWinHandle {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::CloseHandle;
        if !self.0.is_null() {
            // SAFETY: handle was returned by OpenProcessToken and is owned exclusively.
            let _ = unsafe { CloseHandle(self.0) };
            self.0 = std::ptr::null_mut();
        }
    }
}

#[cfg(windows)]
struct OwnedRegKey(windows_sys::Win32::System::Registry::HKEY);

#[cfg(windows)]
impl OwnedRegKey {
    fn raw(&self) -> windows_sys::Win32::System::Registry::HKEY {
        self.0
    }
}

#[cfg(windows)]
impl Drop for OwnedRegKey {
    fn drop(&mut self) {
        use windows_sys::Win32::System::Registry::RegCloseKey;
        if !self.0.is_null() {
            // SAFETY: handle was opened via RegOpenKeyExW and is owned exclusively.
            let _ = unsafe { RegCloseKey(self.0) };
            self.0 = std::ptr::null_mut();
        }
    }
}

/// Enables `SeBackupPrivilege` and `SeRestorePrivilege` on the current process token.
///
/// Checks `AdjustTokenPrivileges` return boolean first and then verifies
/// `GetLastError() == ERROR_SUCCESS` so `ERROR_NOT_ALL_ASSIGNED` is never silently ignored.
#[cfg(windows)]
pub fn enable_backup_restore_privileges() -> Result<(), String> {
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_SUCCESS, LUID};
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut raw_token = std::ptr::null_mut();
    // SAFETY: GetCurrentProcess returns a pseudo-handle; raw_token is a valid out-pointer.
    let opened = unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut raw_token,
        )
    };
    if opened == 0 {
        // SAFETY: immediate call after OpenProcessToken failure.
        let err = unsafe { GetLastError() };
        return Err(format!("OpenProcessToken failed (win32 error {err})"));
    }
    let token = OwnedWinHandle(raw_token);

    for priv_name in ["SeBackupPrivilege", "SeRestorePrivilege"] {
        let wide_priv = str_to_wide_null(priv_name);
        let mut luid = LUID {
            LowPart: 0,
            HighPart: 0,
        };
        // SAFETY: `wide_priv` is NUL-terminated UTF-16; `luid` is a valid out-pointer.
        let looked_up = unsafe { LookupPrivilegeValueW(std::ptr::null(), wide_priv.as_ptr(), &mut luid) };
        if looked_up == 0 {
            // SAFETY: immediate call after LookupPrivilegeValueW failure.
            let err = unsafe { GetLastError() };
            return Err(format!(
                "LookupPrivilegeValueW(`{priv_name}`) failed (win32 error {err})"
            ));
        }

        let tp = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        // SAFETY: `token.0` is an open process token with TOKEN_ADJUST_PRIVILEGES;
        // `tp` is a properly initialized TOKEN_PRIVILEGES with PrivilegeCount == 1.
        let adjusted = unsafe {
            AdjustTokenPrivileges(
                token.0,
                0,
                &tp,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if adjusted == 0 {
            // SAFETY: immediate call after AdjustTokenPrivileges failure.
            let err = unsafe { GetLastError() };
            return Err(format!(
                "AdjustTokenPrivileges(`{priv_name}`) failed (win32 error {err})"
            ));
        }
        // AdjustTokenPrivileges returns TRUE even when ERROR_NOT_ALL_ASSIGNED (1300).
        // SAFETY: documented Win32 check immediately following AdjustTokenPrivileges TRUE.
        let post_err = unsafe { GetLastError() };
        if post_err != ERROR_SUCCESS {
            return Err(format!(
                "AdjustTokenPrivileges(`{priv_name}`) did not assign privilege (win32 error {post_err})"
            ));
        }
    }

    Ok(())
}

#[cfg(windows)]
fn generate_offline_hive_subkey_name() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(1);

    let pid = std::process::id();
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut rand_bytes = [0u8; 6];
    let _ = getrandom::fill(&mut rand_bytes);
    let mut hex = String::with_capacity(12);
    for b in rand_bytes {
        hex.push_str(&format!("{b:02x}"));
    }
    format!("RepoSlim_CloneOffline_{pid}_{seq}_{hex}")
}

/// RAII guard for an offline Windows `SYSTEM` registry hive mounted under
/// `HKEY_LOCAL_MACHINE\RepoSlim_CloneOffline_<pid>_<nonce>`.
///
/// Every method scopes its child `HKEY` handles in [`OwnedRegKey`] so all subkeys
/// are closed before returning, ensuring `RegUnLoadKeyW` succeeds cleanly with zero
/// leaked handles.
#[cfg(windows)]
#[derive(Debug)]
pub struct OfflineSystemHiveGuard {
    subkey_name: String,
    subkey_wide: Vec<u16>,
    loaded: bool,
}

#[cfg(windows)]
impl OfflineSystemHiveGuard {
    /// Enables `SeBackupPrivilege` + `SeRestorePrivilege` and mounts `system_hive_path`
    /// under a unique `HKLM\RepoSlim_CloneOffline_<pid>_<nonce>` key.
    pub fn load(system_hive_path: &Path) -> Result<Self, String> {
        use windows_sys::Win32::Foundation::ERROR_SUCCESS;
        use windows_sys::Win32::System::Registry::{RegLoadKeyW, HKEY_LOCAL_MACHINE};

        let meta = ensure_not_symlink_or_reparse_point(system_hive_path)?;
        if !meta.is_file() {
            return Err(format!(
                "offline SYSTEM hive `{}` is not a regular file",
                system_hive_path.display()
            ));
        }

        enable_backup_restore_privileges()?;

        let subkey_name = generate_offline_hive_subkey_name();
        let subkey_wide = str_to_wide_null(&subkey_name);
        let hive_wide = path_to_wide_null(system_hive_path);

        // SAFETY: both pointers are NUL-terminated UTF-16 strings.
        let status = unsafe {
            RegLoadKeyW(
                HKEY_LOCAL_MACHINE,
                subkey_wide.as_ptr(),
                hive_wide.as_ptr(),
            )
        };
        if status != ERROR_SUCCESS {
            return Err(format!(
                "RegLoadKeyW(`HKLM\\{subkey_name}`, `{}`) failed (win32 error {status})",
                system_hive_path.display()
            ));
        }

        Ok(Self {
            subkey_name,
            subkey_wide,
            loaded: true,
        })
    }

    pub fn subkey_name(&self) -> &str {
        &self.subkey_name
    }

    fn open_subkey(&self, rel_path: &str, access: u32) -> Result<Option<OwnedRegKey>, String> {
        use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
        use windows_sys::Win32::System::Registry::{RegOpenKeyExW, HKEY_LOCAL_MACHINE};

        let full = if rel_path.is_empty() {
            self.subkey_name.clone()
        } else {
            format!("{}\\{rel_path}", self.subkey_name)
        };
        let wide_full = str_to_wide_null(&full);
        let mut hkey = std::ptr::null_mut();
        // SAFETY: `wide_full` is NUL-terminated UTF-16; `hkey` is a valid out-pointer.
        let status = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                wide_full.as_ptr(),
                0,
                access,
                &mut hkey,
            )
        };
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if status != ERROR_SUCCESS {
            return Err(format!(
                "RegOpenKeyExW(`HKLM\\{full}`) failed (win32 error {status})"
            ));
        }
        Ok(Some(OwnedRegKey(hkey)))
    }

    fn query_dword(key: &OwnedRegKey, value_name: &str) -> Result<Option<u32>, String> {
        use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
        use windows_sys::Win32::System::Registry::{RegQueryValueExW, REG_DWORD};

        let wide_name = str_to_wide_null(value_name);
        let mut reg_type = 0u32;
        let mut data = [0u8; 4];
        let mut data_len = data.len() as u32;
        // SAFETY: `wide_name` is NUL-terminated UTF-16; `data` holds 4 writable bytes.
        let status = unsafe {
            RegQueryValueExW(
                key.raw(),
                wide_name.as_ptr(),
                std::ptr::null(),
                &mut reg_type,
                data.as_mut_ptr(),
                &mut data_len,
            )
        };
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if status != ERROR_SUCCESS {
            return Err(format!(
                "RegQueryValueExW(`{value_name}`) failed (win32 error {status})"
            ));
        }
        if reg_type != REG_DWORD || data_len != 4 {
            return Ok(None);
        }
        Ok(Some(u32::from_le_bytes(data)))
    }

    fn set_dword(key: &OwnedRegKey, value_name: &str, value: u32) -> Result<(), String> {
        use windows_sys::Win32::Foundation::ERROR_SUCCESS;
        use windows_sys::Win32::System::Registry::{RegSetValueExW, REG_DWORD};

        let wide_name = str_to_wide_null(value_name);
        let bytes = value.to_le_bytes();
        // SAFETY: `wide_name` is NUL-terminated UTF-16; `bytes` is a 4-byte REG_DWORD payload.
        let status = unsafe {
            RegSetValueExW(
                key.raw(),
                wide_name.as_ptr(),
                0,
                REG_DWORD,
                bytes.as_ptr(),
                bytes.len() as u32,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(format!(
                "RegSetValueExW(`{value_name}` = {value}) failed (win32 error {status})"
            ));
        }
        Ok(())
    }

    /// Resolves `Select\Current` to `ControlSet00N`, falling back to `ControlSet001`.
    fn resolve_current_control_set(&self) -> Result<String, String> {
        use windows_sys::Win32::System::Registry::KEY_QUERY_VALUE;

        let current_num = match self.open_subkey("Select", KEY_QUERY_VALUE)? {
            Some(select_key) => {
                let val = Self::query_dword(&select_key, "Current")?.unwrap_or(1);
                drop(select_key);
                if val == 0 {
                    1
                } else {
                    val
                }
            }
            None => 1,
        };
        Ok(format!("ControlSet{current_num:03}"))
    }

    /// Deletes all values under `MountedDevices` while preserving the `MountedDevices`
    /// key itself, then immediately closes the subkey handle.
    pub fn clear_mounted_devices(&self) -> Result<usize, String> {
        use windows_sys::Win32::Foundation::{
            ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS,
        };
        use windows_sys::Win32::System::Registry::{
            RegDeleteValueW, RegEnumValueW, KEY_QUERY_VALUE, KEY_SET_VALUE,
        };

        let Some(key) = self.open_subkey("MountedDevices", KEY_QUERY_VALUE | KEY_SET_VALUE)? else {
            return Ok(0);
        };

        let mut value_names: Vec<Vec<u16>> = Vec::new();
        let mut index = 0u32;
        let mut buf_cap = 512usize;

        loop {
            let mut name_buf = vec![0u16; buf_cap];
            let mut name_len = buf_cap as u32;
            // SAFETY: `name_buf` holds `buf_cap` writable u16 code units;
            // passing NULL for type/data retrieves only the value name.
            let status = unsafe {
                RegEnumValueW(
                    key.raw(),
                    index,
                    name_buf.as_mut_ptr(),
                    &mut name_len,
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };

            if status == ERROR_NO_MORE_ITEMS {
                break;
            }
            if status == ERROR_MORE_DATA {
                if buf_cap >= 32_768 {
                    return Err(format!(
                        "MountedDevices value name at index {index} exceeded 32768 UTF-16 chars"
                    ));
                }
                buf_cap = (buf_cap * 2).min(32_768);
                continue;
            }
            if status != ERROR_SUCCESS {
                return Err(format!(
                    "RegEnumValueW(MountedDevices, index={index}) failed (win32 error {status})"
                ));
            }

            let actual_len = (name_len as usize).min(name_buf.len());
            let mut wide_name = Vec::with_capacity(actual_len + 1);
            wide_name.extend_from_slice(&name_buf[..actual_len]);
            wide_name.push(0);
            value_names.push(wide_name);
            index += 1;
        }

        let mut deleted = 0usize;
        for wide_name in &value_names {
            // SAFETY: `wide_name` is NUL-terminated UTF-16.
            let status = unsafe { RegDeleteValueW(key.raw(), wide_name.as_ptr()) };
            if status == ERROR_SUCCESS {
                deleted += 1;
            } else if status != ERROR_FILE_NOT_FOUND {
                let display = String::from_utf16_lossy(&wide_name[..wide_name.len().saturating_sub(1)]);
                return Err(format!(
                    "RegDeleteValueW(MountedDevices\\`{display}`) failed (win32 error {status})"
                ));
            }
        }

        drop(key);
        Ok(deleted)
    }

    /// Ensures `stornvme` and `storahci` under `ControlSet00N\Services` have `Start = 0`
    /// (`REG_DWORD`) and deletes any `StartOverride\0` value to prevent `STOP 0x7B`
    /// (`INACCESSIBLE_BOOT_DEVICE`) when migrating across SATA/NVMe controllers.
    pub fn ensure_boot_storage_drivers(&self) -> Result<Vec<String>, String> {
        use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
        use windows_sys::Win32::System::Registry::{
            RegDeleteValueW, KEY_QUERY_VALUE, KEY_SET_VALUE,
        };

        let control_set = self.resolve_current_control_set()?;
        let mut adjustments = Vec::new();

        for driver in ["stornvme", "storahci"] {
            let service_rel = format!("{control_set}\\Services\\{driver}");
            if let Some(service_key) =
                self.open_subkey(&service_rel, KEY_QUERY_VALUE | KEY_SET_VALUE)?
            {
                let current_start = Self::query_dword(&service_key, "Start")?;
                if current_start != Some(0) {
                    Self::set_dword(&service_key, "Start", 0)?;
                    adjustments.push(format!(
                        "{service_rel}: Start {:?} -> 0",
                        current_start
                    ));
                }
                drop(service_key);
            } else {
                continue;
            }

            let override_rel = format!("{service_rel}\\StartOverride");
            if let Some(override_key) =
                self.open_subkey(&override_rel, KEY_QUERY_VALUE | KEY_SET_VALUE)?
            {
                let wide_zero = str_to_wide_null("0");
                // SAFETY: `wide_zero` is NUL-terminated UTF-16.
                let status = unsafe { RegDeleteValueW(override_key.raw(), wide_zero.as_ptr()) };
                drop(override_key);
                if status == ERROR_SUCCESS {
                    adjustments.push(format!("{override_rel}: deleted value `0`"));
                } else if status != ERROR_FILE_NOT_FOUND {
                    return Err(format!(
                        "RegDeleteValueW(`{override_rel}\\0`) failed (win32 error {status})"
                    ));
                }
            }
        }

        Ok(adjustments)
    }

    /// Sets `ControlSet00N\Control\Session Manager\Power\HiberbootEnabled` to `0` if
    /// present and non-zero, preventing fast-startup hibernation state on a cloned disk
    /// from causing a boot BSOD. Returns `Ok(true)` if the value was modified.
    pub fn disable_hiberboot_if_present(&self) -> Result<bool, String> {
        use windows_sys::Win32::System::Registry::{KEY_QUERY_VALUE, KEY_SET_VALUE};

        let control_set = self.resolve_current_control_set()?;
        let power_rel = format!("{control_set}\\Control\\Session Manager\\Power");
        let Some(power_key) = self.open_subkey(&power_rel, KEY_QUERY_VALUE | KEY_SET_VALUE)? else {
            return Ok(false);
        };

        let modified = match Self::query_dword(&power_key, "HiberbootEnabled")? {
            Some(val) if val != 0 => {
                Self::set_dword(&power_key, "HiberbootEnabled", 0)?;
                true
            }
            _ => false,
        };
        drop(power_key);
        Ok(modified)
    }

    /// Explicitly unloads the offline `SYSTEM` hive and surfaces any Win32 error.
    pub fn unload(mut self) -> Result<(), String> {
        use windows_sys::Win32::Foundation::ERROR_SUCCESS;
        use windows_sys::Win32::System::Registry::{RegUnLoadKeyW, HKEY_LOCAL_MACHINE};

        if !self.loaded {
            return Ok(());
        }
        self.loaded = false;
        // SAFETY: `self.subkey_wide` is NUL-terminated UTF-16 and all child HKEYs are closed.
        let status = unsafe { RegUnLoadKeyW(HKEY_LOCAL_MACHINE, self.subkey_wide.as_ptr()) };
        if status != ERROR_SUCCESS {
            return Err(format!(
                "RegUnLoadKeyW(`HKLM\\{}`) failed (win32 error {status})",
                self.subkey_name
            ));
        }
        Ok(())
    }
}

#[cfg(windows)]
impl Drop for OfflineSystemHiveGuard {
    fn drop(&mut self) {
        use windows_sys::Win32::System::Registry::{RegUnLoadKeyW, HKEY_LOCAL_MACHINE};
        if self.loaded {
            self.loaded = false;
            // SAFETY: `self.subkey_wide` is NUL-terminated UTF-16.
            let _ = unsafe { RegUnLoadKeyW(HKEY_LOCAL_MACHINE, self.subkey_wide.as_ptr()) };
        }
    }
}

// ---------------------------------------------------------------------------
// 5. Zero-NVRAM-pollution bcdboot executor (Windows-only)
// ---------------------------------------------------------------------------

#[cfg(windows)]
fn resolve_system32_tool(exe_name: &str) -> Result<PathBuf, String> {
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;

    let mut cap = 260usize;
    let win_dir = loop {
        let mut buf = vec![0u16; cap];
        // SAFETY: `buf` holds `cap` writable u16 code units.
        let len = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
        if len == 0 {
            // SAFETY: immediate call after GetSystemWindowsDirectoryW failure.
            let err = unsafe { GetLastError() };
            return Err(format!(
                "GetSystemWindowsDirectoryW failed (win32 error {err})"
            ));
        }
        if len >= cap {
            cap = len + 1;
            continue;
        }
        break String::from_utf16_lossy(&buf[..len]);
    };

    let tool_path = PathBuf::from(win_dir).join("System32").join(exe_name);
    let meta = ensure_not_symlink_or_reparse_point(&tool_path)?;
    if !meta.is_file() {
        return Err(format!(
            "System32 tool `{}` does not exist as a regular file",
            tool_path.display()
        ));
    }
    Ok(tool_path)
}

#[cfg(windows)]
fn run_hidden_system32_command(
    exe_path: &Path,
    args: &[&str],
) -> Result<(i32, String, String), String> {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

    let output = Command::new(exe_path)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("failed to spawn `{}`: {e}", exe_path.display()))?;

    let exit_code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    Ok((exit_code, stdout, stderr))
}

/// Executes `%SystemRoot%\System32\bcdboot.exe` with strict zero host NVRAM pollution:
///
/// 1. Probes `bcdboot.exe /?` for `/offline`, `/bootex`, `/p`, `/d`.
/// 2. Builds the exact command via [`plan_bcdboot_args`].
/// 3. If `/offline` is unavailable on UEFI, captures `bcdedit /enum firmware` before
///    and after running `bcdboot ... /p`, and unconditionally rolls back any newly added
///    firmware GUIDs via `bcdedit /delete {guid}` even if `bcdboot` fails.
#[cfg(windows)]
pub fn run_zero_nvram_bcdboot(
    firmware: TargetFirmware,
    target_windows_dir: &str,
    esp_or_boot_drive: &str,
) -> Result<BcdBootExecutionReport, String> {
    let bcdboot_path = resolve_system32_tool("bcdboot.exe")?;
    let bcdedit_path = resolve_system32_tool("bcdedit.exe")?;

    let (_, help_stdout, help_stderr) = run_hidden_system32_command(&bcdboot_path, &["/?"])?;
    let combined_help = format!("{help_stdout}\n{help_stderr}");
    let capabilities = detect_bcdboot_capabilities(&combined_help);
    let plan = plan_bcdboot_args(firmware, target_windows_dir, esp_or_boot_drive, &capabilities);

    let nvram_guids_before = if plan.needs_nvram_diff_cleanup {
        let (code, out, err) =
            run_hidden_system32_command(&bcdedit_path, &["/enum", "firmware"])?;
        if code != 0 {
            return Err(format!(
                "pre-bcdboot `bcdedit /enum firmware` failed (exit {code}): {}",
                if err.trim().is_empty() {
                    out.trim()
                } else {
                    err.trim()
                }
            ));
        }
        extract_firmware_guids(&out)
    } else {
        Vec::new()
    };

    let arg_refs: Vec<&str> = plan.args.iter().map(String::as_str).collect();
    let bcdboot_result = run_hidden_system32_command(&bcdboot_path, &arg_refs);

    let mut nvram_guids_after = Vec::new();
    let mut nvram_guids_rolled_back = Vec::new();
    let mut nvram_rollback_errors = Vec::new();

    if plan.needs_nvram_diff_cleanup {
        match run_hidden_system32_command(&bcdedit_path, &["/enum", "firmware"]) {
            Ok((0, after_out, _)) => {
                nvram_guids_after = extract_firmware_guids(&after_out);
                let added = diff_added_firmware_guids(&nvram_guids_before, &nvram_guids_after);
                for guid in added {
                    match run_hidden_system32_command(&bcdedit_path, &["/delete", &guid]) {
                        Ok((0, _, _)) => nvram_guids_rolled_back.push(guid),
                        Ok((del_code, del_out, del_err)) => nvram_rollback_errors.push(format!(
                            "bcdedit /delete {guid} failed (exit {del_code}): {}",
                            if del_err.trim().is_empty() {
                                del_out.trim()
                            } else {
                                del_err.trim()
                            }
                        )),
                        Err(e) => nvram_rollback_errors
                            .push(format!("bcdedit /delete {guid} spawn error: {e}")),
                    }
                }
            }
            Ok((code, out, err)) => nvram_rollback_errors.push(format!(
                "post-bcdboot `bcdedit /enum firmware` failed (exit {code}): {}",
                if err.trim().is_empty() {
                    out.trim()
                } else {
                    err.trim()
                }
            )),
            Err(e) => nvram_rollback_errors
                .push(format!("post-bcdboot `bcdedit /enum firmware` spawn error: {e}")),
        }
    }

    let (exit_code, stdout, stderr) = match bcdboot_result {
        Ok(res) => res,
        Err(spawn_err) => {
            if nvram_rollback_errors.is_empty() {
                return Err(spawn_err);
            }
            return Err(format!(
                "{spawn_err}; NVRAM rollback errors: {}",
                nvram_rollback_errors.join("; ")
            ));
        }
    };

    if !nvram_rollback_errors.is_empty() {
        return Err(format!(
            "NVRAM rollback failed after bcdboot (exit {exit_code}): {}",
            nvram_rollback_errors.join("; ")
        ));
    }

    if exit_code != 0 {
        let diag = if stderr.trim().is_empty() {
            stdout.trim()
        } else {
            stderr.trim()
        };
        return Err(format!(
            "bcdboot failed (exit {exit_code}, rolled_back_nvram={}): {diag}",
            nvram_guids_rolled_back.len()
        ));
    }

    Ok(BcdBootExecutionReport {
        plan,
        capabilities,
        bcdboot_path: bcdboot_path.to_string_lossy().to_string(),
        exit_code,
        stdout,
        stderr,
        nvram_guids_before,
        nvram_guids_after,
        nvram_guids_rolled_back,
        nvram_rollback_errors,
    })
}

// ---------------------------------------------------------------------------
// 6. Live offline read-only verification gate (Windows-only)
// ---------------------------------------------------------------------------

/// Runs the post-clone offline read-only verification gate:
///
/// 1. Verifies `<target_os_root>\Windows\System32\config\SYSTEM` exists and passes a
///    live `RegLoadKeyW` -> immediate `RegUnLoadKeyW` round-trip (proving the cloned
///    registry hive is structurally intact).
/// 2. Verifies required UEFI (`\EFI\Microsoft\Boot\BCD`, `\EFI\Microsoft\Boot\bootmgfw.efi`,
///    `\EFI\BOOT\BOOTX64.EFI`) or BIOS (`\Boot\BCD`, `\bootmgr`) boot artifacts exist and
///    are non-empty regular files.
#[cfg(windows)]
pub fn verify_cloned_target_offline(
    firmware: TargetFirmware,
    target_os_root: &Path,
    boot_or_esp_root: &Path,
) -> Result<OfflineVerifyReport, String> {
    let (mut report, hive_path_opt) =
        verify_cloned_target_files_offline(firmware, target_os_root, boot_or_esp_root)?;

    let mut failures = Vec::new();
    if let Some(existing) = report.failure_reason.take() {
        failures.push(existing);
    }

    if let Some(hive_path) = hive_path_opt {
        match OfflineSystemHiveGuard::load(&hive_path) {
            Ok(guard) => match guard.unload() {
                Ok(()) => {
                    report.system_hive_load_unload_ok = true;
                }
                Err(unload_err) => {
                    report.system_hive_load_unload_ok = false;
                    failures.push(format!("offline SYSTEM hive unload failed: {unload_err}"));
                }
            },
            Err(load_err) => {
                report.system_hive_load_unload_ok = false;
                failures.push(format!("offline SYSTEM hive load failed: {load_err}"));
            }
        }
    }

    report.passed =
        report.system_hive_present && report.system_hive_load_unload_ok && report.missing_boot_files.is_empty() && failures.is_empty();
    report.failure_reason = if failures.is_empty() {
        None
    } else {
        Some(failures.join("; "))
    };

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn bcdboot_capabilities_and_plan_win11_24h2_offline() {
        let win11_help = r#"
BCDBoot - Bcd boot file creation and repair tool.
  /s        Specifies an optional volume letter parameter.
  /f        Used with the /s command, specifies the firmware type.
  /p        Specifies that the Windows Boot Manager entry position should be preserved.
  /d        Specifies that the existing default windows boot entry should be preserved.
  /offline  Specifies that firmware NVRAM should not be modified.
  /bootex   Specifies to use the updated 2023 CA signed boot binaries.
"#;
        let caps = detect_bcdboot_capabilities(win11_help);
        assert!(caps.supports_offline);
        assert!(caps.supports_bootex);
        assert!(caps.supports_preserve_p);
        assert!(caps.supports_preserve_d);

        let plan = plan_bcdboot_args(TargetFirmware::Uefi, r"Z:\Windows\", r"Y:\", &caps);
        assert!(plan.uses_offline_flag);
        assert!(!plan.needs_nvram_diff_cleanup);
        assert_eq!(
            plan.args,
            vec!["Z:\\Windows", "/s", "Y:", "/f", "UEFI", "/offline"]
        );
    }

    #[test]
    fn bcdboot_capabilities_and_plan_legacy_win10_and_bios() {
        // Contains `/debug` and `/path` to verify word-boundary matching does not false-hit `/d` or `/p`
        let win10_help = r#"
BCDBoot - Bcd boot file creation and repair tool.
  /s        Specifies an optional volume letter parameter.
  /f        Specifies firmware type (UEFI, BIOS, ALL).
  /debug    Hypothetical non-matching flag.
  /p        Preserves boot order position.
"#;
        let caps = detect_bcdboot_capabilities(win10_help);
        assert!(!caps.supports_offline);
        assert!(!caps.supports_bootex);
        assert!(caps.supports_preserve_p);
        assert!(!caps.supports_preserve_d);

        let uefi_plan = plan_bcdboot_args(TargetFirmware::Uefi, r"Z:\Windows", "Y:", &caps);
        assert!(!uefi_plan.uses_offline_flag);
        assert!(uefi_plan.needs_nvram_diff_cleanup);
        assert_eq!(
            uefi_plan.args,
            vec!["Z:\\Windows", "/s", "Y:", "/f", "UEFI", "/p"]
        );

        let bios_plan = plan_bcdboot_args(TargetFirmware::Bios, r"Z:\Windows", "Z:", &caps);
        assert!(!bios_plan.uses_offline_flag);
        assert!(!bios_plan.needs_nvram_diff_cleanup);
        assert_eq!(bios_plan.args, vec!["Z:\\Windows", "/s", "Z:", "/f", "BIOS"]);
    }

    #[test]
    fn firmware_guid_extraction_and_diff_en_zh_mixed_case() {
        let before_zh = r#"
固件启动管理器
--------------
标识符                  {fwbootmgr}
displayorder            {bootmgr}
                        {A1B2C3D4-0001-0002-0003-112233445566}

固件应用程序 (101fffff)
-----------------------
标识符                  {a1b2c3d4-0001-0002-0003-112233445566}
description             UEFI: NVMe0
"#;
        let after_en = r#"
Firmware Boot Manager
---------------------
identifier              {fwbootmgr}
displayorder            {bootmgr}
                        {a1b2c3d4-0001-0002-0003-112233445566}
                        {DEADBEEF-CAFE-BABE-1234-ABCDEF012345}
                        {00112233-4455-6677-8899-AABBCCDDEEFF}

Firmware Application (101fffff)
-------------------------------
identifier              {DEADBEEF-CAFE-BABE-1234-ABCDEF012345}
description             Windows Boot Manager (Clone)
"#;

        let before = extract_firmware_guids(before_zh);
        assert_eq!(before, vec!["{a1b2c3d4-0001-0002-0003-112233445566}"]);

        // Zero-diff case
        assert!(diff_added_firmware_guids(&before, &before).is_empty());

        // Single & multiple added entries with case normalization
        let after = extract_firmware_guids(after_en);
        assert_eq!(
            after,
            vec![
                "{00112233-4455-6677-8899-aabbccddeeff}",
                "{a1b2c3d4-0001-0002-0003-112233445566}",
                "{deadbeef-cafe-babe-1234-abcdef012345}",
            ]
        );
        let added = diff_added_firmware_guids(&before, &after);
        assert_eq!(
            added,
            vec![
                "{00112233-4455-6677-8899-aabbccddeeff}",
                "{deadbeef-cafe-babe-1234-abcdef012345}",
            ]
        );
    }

    #[test]
    fn multi_boot_esp_entry_detection() {
        let pure_win = vec![
            "Microsoft".to_string(),
            "Boot".to_string(),
            "System Volume Information".to_string(),
            "Dell".to_string(),
        ];
        assert!(detect_multi_boot_esp_entries(&pure_win).is_empty());

        let dual_boot = vec![
            "Microsoft".to_string(),
            "Boot".to_string(),
            "ubuntu".to_string(),
            "GRUB".to_string(),
            "refind".to_string(),
            "custom-loader".to_string(),
        ];
        assert_eq!(
            detect_multi_boot_esp_entries(&dual_boot),
            vec!["custom-loader", "GRUB", "refind", "ubuntu"]
        );
    }

    #[test]
    fn pick_safe_temp_drive_letter_skips_abc_and_dual_sessions() {
        // Default empty -> Z
        assert_eq!(pick_safe_temp_drive_letter(&[], &[]), Some('Z'));

        // User holds Z:, admin holds Y:\ and x -> picks W
        let user = vec!["C:\\".to_string(), "Z:".to_string()];
        let admin = vec!["Y:\\".to_string(), r"\\?\x:".to_string()];
        assert_eq!(pick_safe_temp_drive_letter(&user, &admin), Some('W'));

        // All D..=Z occupied -> None (never falls back to A/B/C)
        let all_d_to_z: Vec<String> = ('D'..='Z').map(|c| format!("{c}:\\")).collect();
        assert_eq!(pick_safe_temp_drive_letter(&all_d_to_z, &[]), None);
    }

    #[test]
    fn winre_reset_volatile_cleanup_and_esp_failure_purge_roundtrip() {
        let tmp = TempDir::new().expect("tempdir");
        let os_root = tmp.path().join("os");
        let win_dir = os_root.join("Windows");
        let recovery_dir = win_dir.join("System32").join("Recovery");
        fs::create_dir_all(&recovery_dir).expect("create Recovery dir");

        // 1. Volatile system files cleanup
        fs::write(os_root.join("hiberfil.sys"), b"hiber").expect("write hiberfil");
        fs::write(os_root.join("pagefile.sys"), b"page").expect("write pagefile");
        let removed_volatile =
            cleanup_cloned_volatile_system_files(&os_root).expect("cleanup volatile");
        assert_eq!(removed_volatile, vec!["hiberfil.sys", "pagefile.sys"]);
        assert!(!os_root.join("hiberfil.sys").exists());
        assert!(!os_root.join("pagefile.sys").exists());

        // 2. WinRE ReAgent.xml atomic backup rename
        let reagent = recovery_dir.join("ReAgent.xml");
        fs::write(&reagent, b"<WindowsRE/>").expect("write ReAgent.xml");
        assert!(reset_target_winre_xml(&win_dir).expect("reset winre"));
        assert!(!reagent.exists());
        assert!(recovery_dir.join(WINRE_REAGENT_BACKUP_NAME).exists());
        // Idempotent second call when ReAgent.xml is already absent
        assert!(!reset_target_winre_xml(&win_dir).expect("second reset winre"));

        // 3. Offline file verification (UEFI) & failure ESP purge
        let esp_root = tmp.path().join("esp");
        let ms_boot = esp_root.join("EFI").join("Microsoft").join("Boot");
        let fallback_boot = esp_root.join("EFI").join("BOOT");
        let config_dir = win_dir.join("System32").join("config");
        fs::create_dir_all(&ms_boot).expect("create ms boot");
        fs::create_dir_all(&fallback_boot).expect("create fallback boot");
        fs::create_dir_all(&config_dir).expect("create config dir");

        fs::write(config_dir.join("SYSTEM"), b"regf-mock").expect("write SYSTEM");
        fs::write(ms_boot.join("BCD"), b"bcd-data").expect("write BCD");
        fs::write(ms_boot.join("bootmgfw.efi"), b"efi-mgr").expect("write bootmgfw");
        fs::write(fallback_boot.join("BOOTX64.EFI"), b"efi-fb").expect("write bootx64");

        let (verify_ok, hive_opt) =
            verify_cloned_target_files_offline(TargetFirmware::Uefi, &os_root, &esp_root)
                .expect("verify files");
        assert!(verify_ok.passed);
        assert!(hive_opt.is_some());
        assert!(verify_ok.missing_boot_files.is_empty());

        // Purge ESP boot files on failure
        let purged = purge_esp_boot_files_on_failure(&esp_root).expect("purge esp");
        assert_eq!(purged.len(), 2);
        assert!(!ms_boot.join("BCD").exists());
        assert!(!fallback_boot.join("BOOTX64.EFI").exists());
        // bootmgfw.efi remains, but BCD and BOOTX64.EFI are gone -> verification now fails
        let (verify_after_purge, _) =
            verify_cloned_target_files_offline(TargetFirmware::Uefi, &os_root, &esp_root)
                .expect("verify after purge");
        assert!(!verify_after_purge.passed);
        assert_eq!(verify_after_purge.missing_boot_files.len(), 2);
    }

    #[test]
    fn volume_guid_path_normalization() {
        let norm = normalize_volume_guid_path(
            r"\\?\Volume{12345678-1234-1234-1234-123456789abc}",
        )
        .expect("valid guid");
        assert_eq!(norm, r"\\?\Volume{12345678-1234-1234-1234-123456789abc}\");
        assert!(normalize_volume_guid_path(r"C:\").is_err());
        assert!(normalize_volume_guid_path(r"\\?\Volume{not-a-guid}\").is_err());
    }
}
