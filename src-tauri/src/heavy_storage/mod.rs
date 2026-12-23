pub mod chat_apps;
pub mod wsl;

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeavyStorageCategory {
    WslDocker,
    ChatOffice,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeavyStorageKind {
    WslDistro,
    DockerDesktop,
    WeChat,
    Qq,
    WeCom,
    DingTalk,
    Feishu,
    Telegram,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GovernanceMode {
    WslExportImport,
    DockerSettings,
    OfficialInApp,
    MigratorOrCache,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    SafeGuide,
    Caution,
    High,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WslMigrationPlan {
    pub distro_name: String,
    pub wsl_version: u32,
    pub vhdx_path: Option<String>,
    pub vhdx_bytes: u64,
    pub recommended_min_free_bytes: u64,
    pub default_target_dir: String,
    pub default_tar_path: String,
    pub commands: Vec<String>,
    pub default_user_hint: String,
    pub space_warning: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HeavyStorageItem {
    pub id: String,
    pub name: String,
    pub category: HeavyStorageCategory,
    pub kind: HeavyStorageKind,
    pub path: String,
    pub open_dir: String,
    pub drive_letter: Option<String>,
    pub on_system_drive: bool,
    pub size_bytes: u64,
    pub detection_source: String,
    pub governance_mode: GovernanceMode,
    pub risk_level: RiskLevel,
    pub guide_title: String,
    pub guide_steps: Vec<String>,
    pub warning_note: Option<String>,
    pub can_prefill_migrator: bool,
    pub wsl_plan: Option<WslMigrationPlan>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageDriveFreeSpace {
    pub drive: String,
    pub is_system_drive: bool,
    pub free_bytes: u64,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HeavyStorageReport {
    pub supported: bool,
    pub system_drive: Option<String>,
    pub drives: Vec<StorageDriveFreeSpace>,
    pub items: Vec<HeavyStorageItem>,
    pub scanned_at_ms: u64,
    pub duration_ms: u64,
}

impl HeavyStorageReport {
    pub fn unsupported() -> Self {
        Self {
            supported: false,
            system_drive: None,
            drives: Vec::new(),
            items: Vec::new(),
            scanned_at_ms: 0,
            duration_ms: 0,
        }
    }
}

/// Normalize Windows paths by trimming quotes, stripping `\\?\` / `//?/` prefixes,
/// standardizing drive-letter paths to uppercase drive + `\`, and trimming trailing
/// backslashes except on drive roots (e.g. `C:\`).
pub fn normalize_windows_path(raw: &str) -> String {
    let mut s = raw.trim().trim_matches('\0').trim().to_string();
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        s = s[1..s.len() - 1].trim().to_string();
    }

    if let Some(rest) = s
        .strip_prefix(r"\\?\UNC\")
        .or_else(|| s.strip_prefix(r"\\?\unc\"))
    {
        s = format!(r"\\{rest}");
    } else if let Some(rest) = s.strip_prefix(r"\\?\").or_else(|| s.strip_prefix("//?/")) {
        s = rest.to_string();
    }

    let bytes = s.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let drive = (bytes[0] as char).to_ascii_uppercase();
        let tail = s[2..].replace('/', "\\");
        let mut normalized = format!("{drive}:{tail}");
        while normalized.len() > 3 && normalized.ends_with('\\') {
            normalized.pop();
        }
        return normalized;
    }

    s
}

/// Extract normalized drive prefix like `"C:"` from a Windows path.
pub fn extract_drive_letter(path: &str) -> Option<String> {
    let normalized = normalize_windows_path(path);
    let bytes = normalized.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        Some(format!("{}:", (bytes[0] as char).to_ascii_uppercase()))
    } else {
        None
    }
}

/// Check whether `path` resides on `system_drive` (case-insensitive, handles `\\?\`).
pub fn is_on_system_drive(path: &str, system_drive: &str) -> bool {
    let Some(drive) = extract_drive_letter(path) else {
        return false;
    };
    let Some(sys) = extract_drive_letter(system_drive).or_else(|| {
        let trimmed = system_drive.trim().trim_end_matches(['\\', '/']);
        if trimmed.len() == 1 && trimmed.as_bytes()[0].is_ascii_alphabetic() {
            Some(format!("{}:", trimmed.to_ascii_uppercase()))
        } else {
            None
        }
    }) else {
        return false;
    };
    drive.eq_ignore_ascii_case(&sys)
}

pub fn format_bytes_human(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    if bytes == 0 {
        return "0 B".to_string();
    }
    let mut value = bytes as f64;
    let mut idx = 0usize;
    while value >= 1024.0 && idx < UNITS.len() - 1 {
        value /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{bytes} B")
    } else if value >= 100.0 {
        format!("{value:.1} {}", UNITS[idx])
    } else {
        format!("{value:.2} {}", UNITS[idx])
    }
}

pub fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// Apply `\\?\` extended-length prefix for deep Windows paths while keeping callers clean.
pub fn to_long_fs_path(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let raw = path.to_string_lossy();
        if raw.len() > 240 && !raw.starts_with(r"\\?\") {
            let normalized = normalize_windows_path(&raw);
            if let Some(unc_tail) = normalized.strip_prefix(r"\\") {
                return PathBuf::from(format!(r"\\?\UNC\{unc_tail}"));
            }
            if extract_drive_letter(&normalized).is_some() {
                return PathBuf::from(format!(r"\\?\{normalized}"));
            }
        }
    }
    path.to_path_buf()
}

pub fn symlink_meta_no_follow(path: &Path) -> std::io::Result<fs::Metadata> {
    fs::symlink_metadata(to_long_fs_path(path))
}

/// Iteratively compute disk usage for a file or directory without following symlinks or junctions.
pub fn calculate_path_size_no_follow(path: &Path) -> u64 {
    let Ok(root_meta) = symlink_meta_no_follow(path) else {
        return 0;
    };
    if is_symlink_or_reparse(&root_meta) {
        return 0;
    }
    if root_meta.is_file() {
        return root_meta.len();
    }
    if !root_meta.is_dir() {
        return 0;
    }

    let mut total: u64 = 0;
    let mut stack = vec![to_long_fs_path(path)];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let entry_path = to_long_fs_path(&entry.path());
            let Ok(meta) = fs::symlink_metadata(&entry_path) else {
                continue;
            };
            if is_symlink_or_reparse(&meta) {
                continue;
            }
            if meta.is_file() {
                total = total.saturating_add(meta.len());
            } else if meta.is_dir() {
                stack.push(entry_path);
            }
        }
    }
    total
}

/// Pick the non-system fixed drive with the largest free space.
pub fn pick_best_target_drive(drives: &[StorageDriveFreeSpace]) -> Option<&StorageDriveFreeSpace> {
    drives
        .iter()
        .filter(|d| !d.is_system_drive)
        .max_by_key(|d| d.free_bytes)
}

#[cfg(windows)]
pub(crate) fn read_hkcu_string(subkey: &str, value_name: &str) -> Option<String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ,
        REG_EXPAND_SZ, REG_SZ,
    };

    struct RegKeyGuard(HKEY);
    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }

    let subkey_wide: Vec<u16> = std::ffi::OsStr::new(subkey)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let value_wide: Vec<u16> = std::ffi::OsStr::new(value_name)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut hkey: HKEY = std::ptr::null_mut();
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey_wide.as_ptr(),
            0,
            KEY_READ,
            &mut hkey,
        )
    };
    if status != ERROR_SUCCESS || hkey.is_null() {
        return None;
    }
    let _guard = RegKeyGuard(hkey);

    let mut value_type: u32 = 0;
    let mut byte_len: u32 = 0;
    let size_status = unsafe {
        RegQueryValueExW(
            hkey,
            value_wide.as_ptr(),
            std::ptr::null_mut(),
            &mut value_type,
            std::ptr::null_mut(),
            &mut byte_len,
        )
    };
    if size_status != ERROR_SUCCESS || (value_type != REG_SZ && value_type != REG_EXPAND_SZ) {
        return None;
    }
    if byte_len == 0 {
        return Some(String::new());
    }

    let mut buf = vec![0u8; byte_len as usize];
    let read_status = unsafe {
        RegQueryValueExW(
            hkey,
            value_wide.as_ptr(),
            std::ptr::null_mut(),
            &mut value_type,
            buf.as_mut_ptr(),
            &mut byte_len,
        )
    };
    if read_status != ERROR_SUCCESS {
        return None;
    }

    let units: Vec<u16> = buf[..(byte_len as usize).min(buf.len())]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&chunk| u16::from_le_bytes(chunk))
        .collect();
    let end = units.iter().position(|&c| c == 0).unwrap_or(units.len());
    let raw = String::from_utf16_lossy(&units[..end]);
    if value_type == REG_EXPAND_SZ {
        Some(expand_basic_env_vars(&raw))
    } else {
        Some(raw)
    }
}

#[cfg(windows)]
pub(crate) fn expand_basic_env_vars(raw: &str) -> String {
    let mut out = raw.to_string();
    for var in ["USERPROFILE", "LOCALAPPDATA", "APPDATA", "PUBLIC", "SystemDrive"] {
        if let Ok(val) = std::env::var(var) {
            let needle = format!("%{var}%");
            if let Some(idx) = out.to_ascii_lowercase().find(&needle.to_ascii_lowercase()) {
                let end = idx + needle.len();
                out.replace_range(idx..end, &val);
            }
        }
    }
    out
}

#[cfg(windows)]
fn detect_system_drive() -> String {
    std::env::var("SystemDrive")
        .ok()
        .and_then(|v| extract_drive_letter(&v))
        .unwrap_or_else(|| "C:".to_string())
}

#[cfg(windows)]
fn list_fixed_drives_free_space(system_drive: &str) -> Vec<StorageDriveFreeSpace> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives,
    };

    const DRIVE_FIXED: u32 = 3;
    let mask = unsafe { GetLogicalDrives() };
    let mut drives = Vec::new();
    for i in 0..26u32 {
        if (mask & (1 << i)) == 0 {
            continue;
        }
        let letter = (b'A' + i as u8) as char;
        let drive = format!("{letter}:");
        let root = format!("{letter}:\\");
        let root_wide: Vec<u16> = std::ffi::OsStr::new(&root)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let dtype = unsafe { GetDriveTypeW(root_wide.as_ptr()) };
        if dtype != DRIVE_FIXED {
            continue;
        }
        let mut free_avail: u64 = 0;
        let mut total_bytes: u64 = 0;
        let mut total_free: u64 = 0;
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                root_wide.as_ptr(),
                &mut free_avail,
                &mut total_bytes,
                &mut total_free,
            )
        };
        if ok != 0 {
            drives.push(StorageDriveFreeSpace {
                is_system_drive: drive.eq_ignore_ascii_case(system_drive),
                drive,
                free_bytes: free_avail,
                total_bytes,
            });
        }
    }
    drives
}

#[cfg(windows)]
fn scan_windows_heavy_storage() -> HeavyStorageReport {
    let start = std::time::Instant::now();
    let system_drive = detect_system_drive();
    let drives = list_fixed_drives_free_space(&system_drive);

    let mut items = wsl::detect_wsl_and_docker(&system_drive, &drives);
    items.extend(chat_apps::detect_chat_apps(&system_drive));

    items.sort_by(|a, b| {
        (!a.on_system_drive)
            .cmp(&(!b.on_system_drive))
            .then_with(|| b.size_bytes.cmp(&a.size_bytes))
            .then_with(|| a.name.cmp(&b.name))
    });

    let scanned_at_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);

    HeavyStorageReport {
        supported: true,
        system_drive: Some(system_drive),
        drives,
        items,
        scanned_at_ms,
        duration_ms: start.elapsed().as_millis() as u64,
    }
}

#[tauri::command]
pub async fn scan_heavy_storage() -> Result<HeavyStorageReport, String> {
    #[cfg(windows)]
    {
        tauri::async_runtime::spawn_blocking(scan_windows_heavy_storage)
            .await
            .map_err(|e| format!("重型大户扫描任务异常: {e}"))
    }
    #[cfg(not(windows))]
    {
        Ok(HeavyStorageReport::unsupported())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_and_drive_detection() {
        assert_eq!(
            normalize_windows_path(r"\\?\c:\Users\Alice\AppData\Local\"),
            r"C:\Users\Alice\AppData\Local"
        );
        assert_eq!(normalize_windows_path(r"\\?\D:\"), r"D:\");
        assert_eq!(
            normalize_windows_path(r#""d:/WeChat Files/""#),
            r"D:\WeChat Files"
        );
        assert_eq!(extract_drive_letter(r"\\?\c:\wsl"), Some("C:".to_string()));
        assert!(is_on_system_drive(r"\\?\c:\wsl\ubuntu", "C:"));
        assert!(!is_on_system_drive(r"D:\wsl\ubuntu", "C:"));
    }

    #[cfg(windows)]
    #[test]
    fn test_calculate_path_size_skips_junction() {
        let root = tempfile::tempdir().expect("tempdir");
        let real_dir = root.path().join("real");
        let outside_dir = root.path().join("outside");
        fs::create_dir_all(&real_dir).unwrap();
        fs::create_dir_all(&outside_dir).unwrap();
        fs::write(real_dir.join("a.bin"), vec![1u8; 1024]).unwrap();
        fs::write(outside_dir.join("huge.bin"), vec![2u8; 16384]).unwrap();

        let junc = real_dir.join("linked");
        junction::create(&outside_dir, &junc).expect("create junction");

        assert_eq!(calculate_path_size_no_follow(&real_dir), 1024);
    }
}
