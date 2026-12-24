pub mod chat_apps;
pub mod vhdx;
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
    VhdxDisk,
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
pub struct HeavyStorageAdvice {
    pub id: String,
    pub name: String,
    pub category: HeavyStorageCategory,
    pub kind: HeavyStorageKind,
    pub matched_path: String,
    pub open_dir: String,
    pub drive_letter: Option<String>,
    pub on_system_drive: bool,
    pub governance_mode: GovernanceMode,
    pub risk_level: RiskLevel,
    pub badge_label: String,
    pub summary: String,
    pub migrator_hint: String,
    pub guide_title: String,
    pub guide_steps: Vec<String>,
    pub warning_note: Option<String>,
    pub can_prefill_migrator: bool,
    pub vhdx: Option<vhdx::VhdxMetadataInfo>,
    pub reclaim_guide: Option<vhdx::VhdxReclaimGuide>,
    pub wsl_plan: Option<WslMigrationPlan>,
    pub drives: Vec<StorageDriveFreeSpace>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedHeavyStoragePath {
    pub id: &'static str,
    pub kind: HeavyStorageKind,
    pub is_vhdx_file: bool,
    pub inferred_distro_name: Option<String>,
}

/// Normalize Windows/POSIX paths for cross-platform matching:
/// strip quotes, `\0`, `\\?\` / `//?/` prefixes, replace `\` with `/`, collapse repeated `/`
/// (preserving leading `//` for UNC paths), and trim trailing `/` except roots (`/` or `C:/`).
pub fn normalize_path_slashes(raw: &str) -> String {
    let mut s = raw.trim().trim_matches('\0').trim().to_string();
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        s = s[1..s.len() - 1].trim().to_string();
    }

    if let Some(rest) = s
        .strip_prefix(r"\\?\UNC\")
        .or_else(|| s.strip_prefix(r"\\?\unc\"))
    {
        s = format!("//{rest}");
    } else if let Some(rest) = s.strip_prefix(r"\\?\").or_else(|| s.strip_prefix("//?/")) {
        s = rest.to_string();
    }

    s = s.replace('\\', "/");
    let is_unc = s.starts_with("//") && !s.starts_with("///");
    let mut collapsed = String::with_capacity(s.len());
    let mut prev_slash = false;
    for ch in s.chars() {
        if ch == '/' {
            if !prev_slash {
                collapsed.push('/');
            }
            prev_slash = true;
        } else {
            collapsed.push(ch);
            prev_slash = false;
        }
    }
    if is_unc {
        collapsed.insert(0, '/');
    }

    let bytes = collapsed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let drive = (bytes[0] as char).to_ascii_uppercase();
        let tail = &collapsed[2..];
        let mut out = format!("{drive}:{tail}");
        while out.len() > 3 && out.ends_with('/') {
            out.pop();
        }
        return out;
    }

    while collapsed.len() > 1 && !(is_unc && collapsed.len() == 2) && collapsed.ends_with('/') {
        collapsed.pop();
    }
    collapsed
}

fn is_known_wsl_package_name(lower_pkg: &str) -> bool {
    lower_pkg.contains("ubuntu")
        || lower_pkg.contains("debian")
        || lower_pkg.contains("kali")
        || lower_pkg.contains("opensuse")
        || lower_pkg.contains("sles")
        || lower_pkg.contains("arch")
        || lower_pkg.contains("fedora")
        || lower_pkg.contains("alpine")
        || lower_pkg.contains("pengwin")
        || lower_pkg.contains("nix")
        || lower_pkg.starts_with("canonicalgrouplimited.")
        || lower_pkg.starts_with("thedebianproject.")
}

fn infer_wsl_distro_from_segments(segments: &[&str]) -> Option<String> {
    if let Some(pos) = segments.iter().position(|s| s.eq_ignore_ascii_case("packages")) {
        if let Some(pkg) = segments.get(pos + 1) {
            let lower = pkg.to_ascii_lowercase();
            if is_known_wsl_package_name(&lower) {
                let candidate = pkg
                    .split('_')
                    .next()
                    .unwrap_or(pkg)
                    .rsplit('.')
                    .next()
                    .unwrap_or(pkg)
                    .trim();
                if !candidate.is_empty() {
                    return Some(candidate.to_string());
                }
            }
        }
    }
    if let Some(last) = segments.last() {
        let lower = last.to_ascii_lowercase();
        let dir_seg = if lower.ends_with(".vhdx") {
            segments.len().checked_sub(2).and_then(|i| segments.get(i)).copied()
        } else {
            Some(*last)
        };
        if let Some(name) = dir_seg {
            let name_lower = name.to_ascii_lowercase();
            if !matches!(
                name_lower.as_str(),
                "localstate" | "wsl" | "wsl2" | "lxss" | "disk" | "data" | "main"
            ) {
                return Some(name.to_string());
            }
        }
    }
    None
}

/// Pure cross-platform matcher recognizing WSL2, Docker Desktop, generic `.vhdx`,
/// and common chat/office storage directories from path segments alone.
pub fn match_heavy_storage_path(raw_path: &str) -> Option<MatchedHeavyStoragePath> {
    let norm = normalize_path_slashes(raw_path);
    if norm.is_empty() {
        return None;
    }

    let segments: Vec<&str> = norm
        .split('/')
        .filter(|s| !s.is_empty() && !(s.len() == 2 && s.as_bytes()[1] == b':'))
        .collect();
    if segments.is_empty() {
        return None;
    }
    let lower: Vec<String> = segments.iter().map(|s| s.to_ascii_lowercase()).collect();
    let last = lower.last()?;
    let ancestors = &lower[..lower.len().saturating_sub(1)];

    // 1. Virtual disk images (.vhdx)
    if last.ends_with(".vhdx") {
        let is_docker_vhdx = last == "docker_data.vhdx"
            || lower.windows(2).any(|w| w[0] == "docker" && w[1] == "wsl")
            || ancestors
                .iter()
                .any(|s| s == "docker-desktop" || s == "docker-desktop-data" || s == "dockerdesktop");
        if is_docker_vhdx {
            return Some(MatchedHeavyStoragePath {
                id: "docker-desktop",
                kind: HeavyStorageKind::DockerDesktop,
                is_vhdx_file: true,
                inferred_distro_name: None,
            });
        }

        let has_wsl_pkg = lower
            .windows(3)
            .any(|w| w[0] == "packages" && is_known_wsl_package_name(&w[1]) && w[2] == "localstate");
        let is_wsl_vhdx = last == "ext4.vhdx"
            || has_wsl_pkg
            || ancestors.iter().any(|s| s == "wsl" || s == "wsl2" || s == "lxss");
        if is_wsl_vhdx {
            return Some(MatchedHeavyStoragePath {
                id: "wsl-distro",
                kind: HeavyStorageKind::WslDistro,
                is_vhdx_file: true,
                inferred_distro_name: infer_wsl_distro_from_segments(&segments),
            });
        }

        return Some(MatchedHeavyStoragePath {
            id: "vhdx-disk",
            kind: HeavyStorageKind::VhdxDisk,
            is_vhdx_file: true,
            inferred_distro_name: None,
        });
    }

    // 2. Docker Desktop WSL directory layout
    let is_docker_dir = lower.windows(2).any(|w| w[0] == "docker" && w[1] == "wsl")
        && lower
            .iter()
            .rposition(|s| s == "wsl")
            .is_some_and(|idx| idx + 1 >= lower.len() || (idx + 2 == lower.len() && matches!(lower[idx + 1].as_str(), "disk" | "data" | "main")));
    if is_docker_dir {
        return Some(MatchedHeavyStoragePath {
            id: "docker-desktop",
            kind: HeavyStorageKind::DockerDesktop,
            is_vhdx_file: false,
            inferred_distro_name: None,
        });
    }

    // 3. WSL distribution directory layout
    let has_wsl_pkg_dir = lower
        .windows(3)
        .any(|w| w[0] == "packages" && is_known_wsl_package_name(&w[1]) && w[2] == "localstate");
    if has_wsl_pkg_dir || lower.iter().any(|s| s == "lxss") {
        return Some(MatchedHeavyStoragePath {
            id: "wsl-distro",
            kind: HeavyStorageKind::WslDistro,
            is_vhdx_file: false,
            inferred_distro_name: infer_wsl_distro_from_segments(&segments),
        });
    }

    // 4. Chat / Office directories (exact segment rules to avoid false positives)
    if lower.iter().any(|s| s == "wechat files")
        || lower.windows(2).any(|w| w[0] == "tencent" && w[1] == "wechat")
    {
        return Some(MatchedHeavyStoragePath {
            id: "wechat-3x",
            kind: HeavyStorageKind::WeChat,
            is_vhdx_file: false,
            inferred_distro_name: None,
        });
    }

    if lower.iter().any(|s| s == "xwechat_files")
        || lower.windows(2).any(|w| w[0] == "tencent" && w[1] == "xwechat")
    {
        return Some(MatchedHeavyStoragePath {
            id: "wechat-4x",
            kind: HeavyStorageKind::WeChat,
            is_vhdx_file: false,
            inferred_distro_name: None,
        });
    }

    if lower.iter().any(|s| s == "tencent files")
        || lower
            .windows(2)
            .any(|w| w[0] == "tencent" && (w[1] == "qq" || w[1] == "qqnt"))
    {
        return Some(MatchedHeavyStoragePath {
            id: "qq-tencent-files",
            kind: HeavyStorageKind::Qq,
            is_vhdx_file: false,
            inferred_distro_name: None,
        });
    }

    if lower.iter().any(|s| s == "wxwork") {
        return Some(MatchedHeavyStoragePath {
            id: "wecom-wxwork",
            kind: HeavyStorageKind::WeCom,
            is_vhdx_file: false,
            inferred_distro_name: None,
        });
    }

    let is_dingtalk = lower.windows(2).any(|w| {
        matches!(
            w[0].as_str(),
            "roaming" | "local" | "documents" | "appdata" | "application support" | "alibaba"
        ) && w[1] == "dingtalk"
    }) || lower
        .iter()
        .any(|s| matches!(s.as_str(), "dingtalkfiles" | "dingtalk files" | "dingtalk_files"));
    if is_dingtalk {
        return Some(MatchedHeavyStoragePath {
            id: "dingtalk",
            kind: HeavyStorageKind::DingTalk,
            is_vhdx_file: false,
            inferred_distro_name: None,
        });
    }

    if lower.iter().any(|s| s == "larkshell") {
        return Some(MatchedHeavyStoragePath {
            id: "feishu-larkshell",
            kind: HeavyStorageKind::Feishu,
            is_vhdx_file: false,
            inferred_distro_name: None,
        });
    }

    let is_telegram = lower
        .windows(2)
        .any(|w| w[0] == "telegram desktop" && w[1] == "tdata")
        || lower.windows(2).any(|w| {
            matches!(
                w[0].as_str(),
                "roaming" | "local" | "appdata" | "application support"
            ) && w[1] == "telegram desktop"
        })
        || (lower.iter().any(|s| s == "tdata")
            && lower.iter().any(|s| s.contains("telegram")));
    if is_telegram {
        return Some(MatchedHeavyStoragePath {
            id: "telegram-tdata",
            kind: HeavyStorageKind::Telegram,
            is_vhdx_file: false,
            inferred_distro_name: None,
        });
    }

    None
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

pub use crate::rules::is_symlink_or_reparse;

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
    crate::rules::path_norm::measure_dir_tree_no_follow(path).0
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

fn probe_direct_vhdx_child(dir: &Path) -> Option<(PathBuf, HeavyStorageKind)> {
    let meta = symlink_meta_no_follow(dir).ok()?;
    if is_symlink_or_reparse(&meta) || !meta.is_dir() {
        return None;
    }
    for (rel, kind) in [
        ("disk/docker_data.vhdx", HeavyStorageKind::DockerDesktop),
        ("docker_data.vhdx", HeavyStorageKind::DockerDesktop),
        ("data/ext4.vhdx", HeavyStorageKind::DockerDesktop),
        ("main/ext4.vhdx", HeavyStorageKind::DockerDesktop),
        ("ext4.vhdx", HeavyStorageKind::WslDistro),
    ] {
        let candidate = dir.join(rel);
        if let Ok(cmeta) = symlink_meta_no_follow(&candidate) {
            if !is_symlink_or_reparse(&cmeta) && cmeta.is_file() {
                let resolved_kind = if rel == "ext4.vhdx" {
                    match_heavy_storage_path(&candidate.to_string_lossy())
                        .map(|m| m.kind)
                        .unwrap_or(kind)
                } else {
                    kind
                };
                return Some((candidate, resolved_kind));
            }
        }
    }
    None
}

#[cfg(windows)]
fn resolve_registry_wsl_match(raw_path: &str) -> Option<(wsl::WslDistroRecord, bool)> {
    let target = normalize_path_slashes(raw_path).to_ascii_lowercase();
    for rec in wsl::read_wsl_distros_from_registry() {
        let base_slash = normalize_path_slashes(&rec.base_path).to_ascii_lowercase();
        if !base_slash.is_empty() && (target == base_slash || target.starts_with(&format!("{base_slash}/"))) {
            let is_docker = wsl::is_docker_internal_distro(&rec.distro_name);
            return Some((rec, is_docker));
        }
    }
    None
}

/// On-demand read-only inspection for a single path (directory or `.vhdx` file).
/// Returns `None` when the path does not match WSL2, Docker Desktop, `.vhdx`, or chat/office patterns.
pub fn inspect_heavy_storage_path_sync(raw_path: &str) -> Option<HeavyStorageAdvice> {
    let cleaned = normalize_windows_path(raw_path);
    if cleaned.trim().is_empty() {
        return None;
    }
    let path_obj = PathBuf::from(&cleaned);

    #[cfg(windows)]
    let system_drive = detect_system_drive();
    #[cfg(not(windows))]
    let system_drive = "C:".to_string();

    #[cfg(windows)]
    let drives = list_fixed_drives_free_space(&system_drive);
    #[cfg(not(windows))]
    let drives: Vec<StorageDriveFreeSpace> = Vec::new();

    let mut matched = match_heavy_storage_path(&cleaned);

    #[cfg(windows)]
    let registry_distro: Option<(String, u32, String)> =
        if let Some((rec, is_docker)) = resolve_registry_wsl_match(&cleaned) {
            if is_docker {
                matched = Some(MatchedHeavyStoragePath {
                    id: "docker-desktop",
                    kind: HeavyStorageKind::DockerDesktop,
                    is_vhdx_file: cleaned.to_ascii_lowercase().ends_with(".vhdx"),
                    inferred_distro_name: None,
                });
                None
            } else {
                let reg = (rec.distro_name.clone(), rec.version, rec.base_path.clone());
                matched = Some(MatchedHeavyStoragePath {
                    id: "wsl-distro",
                    kind: HeavyStorageKind::WslDistro,
                    is_vhdx_file: cleaned.to_ascii_lowercase().ends_with(".vhdx"),
                    inferred_distro_name: Some(rec.distro_name),
                });
                Some(reg)
            }
        } else {
            None
        };
    #[cfg(not(windows))]
    let registry_distro: Option<(String, u32, String)> = None;

    #[cfg(windows)]
    if matched.is_none() {
        if let Some(chat_id) = chat_apps::match_configured_chat_app_path(&cleaned) {
            if let Some(meta) = chat_apps::chat_app_guide_meta(chat_id) {
                matched = Some(MatchedHeavyStoragePath {
                    id: meta.id,
                    kind: meta.kind,
                    is_vhdx_file: false,
                    inferred_distro_name: None,
                });
            }
        }
    }

    let mut direct_vhdx_path: Option<PathBuf> = None;
    if cleaned.to_ascii_lowercase().ends_with(".vhdx") {
        direct_vhdx_path = Some(path_obj.clone());
    } else if let Some((child_vhdx, child_kind)) = probe_direct_vhdx_child(&path_obj) {
        direct_vhdx_path = Some(child_vhdx);
        if matched.is_none() {
            matched = Some(MatchedHeavyStoragePath {
                id: match child_kind {
                    HeavyStorageKind::DockerDesktop => "docker-desktop",
                    HeavyStorageKind::WslDistro => "wsl-distro",
                    _ => "vhdx-disk",
                },
                kind: child_kind,
                is_vhdx_file: false,
                inferred_distro_name: infer_wsl_distro_from_segments(
                    &normalize_path_slashes(&cleaned)
                        .split('/')
                        .filter(|s| !s.is_empty() && !(s.len() == 2 && s.as_bytes()[1] == b':'))
                        .collect::<Vec<_>>(),
                ),
            });
        }
    }

    let matched = matched?;
    let drive_letter = extract_drive_letter(&cleaned);
    let on_system_drive = is_on_system_drive(&cleaned, &system_drive);
    let open_dir = if path_obj
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("vhdx"))
    {
        path_obj
            .parent()
            .map(|p| normalize_windows_path(&p.to_string_lossy()))
            .unwrap_or_else(|| cleaned.clone())
    } else {
        cleaned.clone()
    };

    match matched.kind {
        HeavyStorageKind::WslDistro => {
            let vhdx_target = direct_vhdx_path.or_else(|| {
                registry_distro
                    .as_ref()
                    .map(|(_, _, base)| PathBuf::from(base).join("ext4.vhdx"))
                    .filter(|p| p.exists())
            });
            let vhdx_info = vhdx_target.as_deref().and_then(vhdx::inspect_vhdx_file);
            let vhdx_path_str = vhdx_info
                .as_ref()
                .map(|i| i.vhdx_path.clone())
                .or_else(|| vhdx_target.as_ref().map(|p| normalize_windows_path(&p.to_string_lossy())))
                .unwrap_or_else(|| format!(r"{cleaned}\ext4.vhdx"));
            let vhdx_bytes = vhdx_info.as_ref().map(|i| i.actual_size_bytes).unwrap_or(0);
            let distro_name = registry_distro
                .as_ref()
                .map(|(n, _, _)| n.clone())
                .or(matched.inferred_distro_name)
                .unwrap_or_else(|| "<发行版名称>".to_string());
            let wsl_version = registry_distro.as_ref().map(|(_, v, _)| *v).unwrap_or(2);
            let reclaim_guide = Some(vhdx::build_vhdx_reclaim_guide(
                HeavyStorageKind::WslDistro,
                &vhdx_path_str,
            ));
            let wsl_plan = Some(wsl::build_wsl_migration_plan(
                &distro_name,
                wsl_version,
                vhdx_info.as_ref().map(|i| i.vhdx_path.clone()),
                vhdx_bytes,
                &drives,
            ));

            Some(HeavyStorageAdvice {
                id: format!("wsl-{}", distro_name.to_ascii_lowercase()),
                name: format!("WSL{wsl_version} · {distro_name}"),
                category: HeavyStorageCategory::WslDocker,
                kind: HeavyStorageKind::WslDistro,
                matched_path: cleaned,
                open_dir,
                drive_letter,
                on_system_drive,
                governance_mode: GovernanceMode::WslExportImport,
                risk_level: RiskLevel::Caution,
                badge_label: "WSL2 虚拟盘".to_string(),
                summary: "WSL2 使用动态扩展的 ext4.vhdx，删除内部文件后不会自动缩小宿主体积，可通过只读回收指引或导出/导入迁盘释放空间。".to_string(),
                migrator_hint: "检测到 WSL2 虚拟磁盘或发行版目录，严禁直接使用 NTFS 目录联接搬家；建议优先使用 wsl --export / wsl --import 迁移，或先执行 compact vdisk 回收空间。".to_string(),
                guide_title: "WSL2 安全导出/导入迁移方案（不自动执行 unregister）".to_string(),
                guide_steps: vec![
                    "先确认目标盘剩余空间至少为当前 ext4.vhdx 体积的 2 倍（导出包 + 导入镜像会同时短暂存在）。".to_string(),
                    "在下方核对目标目录后复制命令到 PowerShell / 终端按顺序手动执行。".to_string(),
                    "迁移完成后启动发行版并按提示恢复默认用户，确认数据完整后再手动删除 .tar 备份。".to_string(),
                ],
                warning_note: Some("RepoSlim 仅执行只读头解析与命令生成，绝不挂载/写入 .vhdx 或自动执行提权命令。".to_string()),
                can_prefill_migrator: false,
                vhdx: vhdx_info,
                reclaim_guide,
                wsl_plan,
                drives,
            })
        }
        HeavyStorageKind::DockerDesktop => {
            let vhdx_info = direct_vhdx_path.as_deref().and_then(vhdx::inspect_vhdx_file);
            let vhdx_path_str = vhdx_info
                .as_ref()
                .map(|i| i.vhdx_path.clone())
                .or_else(|| direct_vhdx_path.as_ref().map(|p| normalize_windows_path(&p.to_string_lossy())))
                .unwrap_or_else(|| format!(r"{cleaned}\disk\docker_data.vhdx"));
            let reclaim_guide = Some(vhdx::build_vhdx_reclaim_guide(
                HeavyStorageKind::DockerDesktop,
                &vhdx_path_str,
            ));

            Some(HeavyStorageAdvice {
                id: "docker-desktop".to_string(),
                name: "Docker Desktop 虚拟磁盘".to_string(),
                category: HeavyStorageCategory::WslDocker,
                kind: HeavyStorageKind::DockerDesktop,
                matched_path: cleaned,
                open_dir,
                drive_letter,
                on_system_drive,
                governance_mode: GovernanceMode::DockerSettings,
                risk_level: RiskLevel::SafeGuide,
                badge_label: "Docker 虚拟盘".to_string(),
                summary: "Docker Desktop 将镜像、容器与构建缓存存放在 VHDX 虚拟磁盘中，建议先清理无用资源再压缩或通过官方设置迁移路径。".to_string(),
                migrator_hint: "检测到 Docker Desktop 虚拟磁盘目录，不建议使用 NTFS 目录联接搬家；请在 Docker Desktop → Settings → Resources → Advanced → Disk image location 修改路径。".to_string(),
                guide_title: "Docker Desktop 官方设置内安全迁移".to_string(),
                guide_steps: vec![
                    "打开 Docker Desktop，点击右上角齿轮图标进入 Settings。".to_string(),
                    "依次打开 Resources → Advanced → Disk image location。".to_string(),
                    "点击 Browse 选择非系统盘（如 D:\\Docker\\wsl）作为新镜像目录，再点击 Apply & Restart。".to_string(),
                ],
                warning_note: Some("严禁直接移动 docker_data.vhdx / ext4.vhdx 或对 docker-desktop 内部发行版执行 wsl --unregister。".to_string()),
                can_prefill_migrator: false,
                vhdx: vhdx_info,
                reclaim_guide,
                wsl_plan: None,
                drives,
            })
        }
        HeavyStorageKind::VhdxDisk => {
            let vhdx_info = direct_vhdx_path.as_deref().and_then(vhdx::inspect_vhdx_file);
            let vhdx_path_str = vhdx_info
                .as_ref()
                .map(|i| i.vhdx_path.clone())
                .unwrap_or_else(|| cleaned.clone());
            let reclaim_guide = Some(vhdx::build_vhdx_reclaim_guide(
                HeavyStorageKind::VhdxDisk,
                &vhdx_path_str,
            ));

            Some(HeavyStorageAdvice {
                id: "vhdx-disk".to_string(),
                name: "VHDX 虚拟磁盘镜像".to_string(),
                category: HeavyStorageCategory::WslDocker,
                kind: HeavyStorageKind::VhdxDisk,
                matched_path: cleaned,
                open_dir,
                drive_letter,
                on_system_drive,
                governance_mode: GovernanceMode::OfficialInApp,
                risk_level: RiskLevel::Caution,
                badge_label: "VHDX 磁盘".to_string(),
                summary: "检测到虚拟磁盘镜像文件（.vhdx），请在关闭相关虚拟机或服务后再执行只读引导中的压缩命令。".to_string(),
                migrator_hint: "检测到包含 .vhdx 虚拟磁盘文件的目录，直接做 NTFS 联接迁移存在锁定与损坏风险；建议优先通过所属应用官方设置迁移或先停止服务。".to_string(),
                guide_title: "VHDX 安全处理建议".to_string(),
                guide_steps: vec![
                    "先确认没有 Hyper-V、WSL2、Docker 或虚拟机正在挂载此文件。".to_string(),
                    "如需回收空闲空间，请使用下方可复制的 diskpart 压缩步骤手动执行。".to_string(),
                ],
                warning_note: Some("RepoSlim 绝不挂载或写入 .vhdx 文件，也不会自动执行提权命令。".to_string()),
                can_prefill_migrator: false,
                vhdx: vhdx_info,
                reclaim_guide,
                wsl_plan: None,
                drives,
            })
        }
        _ => {
            let meta = chat_apps::chat_app_guide_meta(matched.id)?;
            Some(HeavyStorageAdvice {
                id: meta.id.to_string(),
                name: meta.name.to_string(),
                category: HeavyStorageCategory::ChatOffice,
                kind: meta.kind,
                matched_path: cleaned,
                open_dir,
                drive_letter,
                on_system_drive,
                governance_mode: meta.governance_mode,
                risk_level: meta.risk_level,
                badge_label: "聊天办公数据".to_string(),
                summary: meta.migrator_hint.to_string(),
                migrator_hint: meta.migrator_hint.to_string(),
                guide_title: meta.guide_title.to_string(),
                guide_steps: meta.guide_steps.iter().map(|s| (*s).to_string()).collect(),
                warning_note: Some(meta.warning_note.to_string()),
                can_prefill_migrator: meta.allow_migrator_prefill && on_system_drive,
                vhdx: None,
                reclaim_guide: None,
                wsl_plan: None,
                drives,
            })
        }
    }
}

#[tauri::command]
pub async fn inspect_heavy_storage_path(path: String) -> Result<Option<HeavyStorageAdvice>, String> {
    tauri::async_runtime::spawn_blocking(move || inspect_heavy_storage_path_sync(&path))
        .await
        .map_err(|e| format!("大体积目录只读识别任务异常: {e}"))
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

    #[test]
    fn test_normalize_path_slashes_cross_platform() {
        assert_eq!(
            normalize_path_slashes(r"\\?\c:\Users\Alice\WeChat Files\"),
            "C:/Users/Alice/WeChat Files"
        );
        assert_eq!(
            normalize_path_slashes(r#""d:\\WSL\\Ubuntu\\ext4.vhdx""#),
            "D:/WSL/Ubuntu/ext4.vhdx"
        );
        assert_eq!(normalize_path_slashes(r"\\?\D:\"), "D:/");
        assert_eq!(normalize_path_slashes("/Users/alice/Downloads/"), "/Users/alice/Downloads");
    }

    #[test]
    fn test_match_heavy_storage_path_positive_and_negative() {
        // WSL2
        let wsl_vhdx = match_heavy_storage_path(
            r"\\?\C:\Users\Alice\AppData\Local\Packages\CanonicalGroupLimited.Ubuntu_79rhkp1fndgsc\LocalState\ext4.vhdx",
        )
        .expect("wsl vhdx");
        assert_eq!(wsl_vhdx.kind, HeavyStorageKind::WslDistro);
        assert!(wsl_vhdx.is_vhdx_file);
        assert_eq!(wsl_vhdx.inferred_distro_name.as_deref(), Some("Ubuntu"));

        // Docker Desktop
        let docker_vhdx = match_heavy_storage_path(
            r"C:\Users\Alice\AppData\Local\Docker\wsl\disk\docker_data.vhdx",
        )
        .expect("docker vhdx");
        assert_eq!(docker_vhdx.kind, HeavyStorageKind::DockerDesktop);
        assert!(docker_vhdx.is_vhdx_file);

        let docker_dir = match_heavy_storage_path(r"D:\Docker\wsl").expect("docker dir");
        assert_eq!(docker_dir.kind, HeavyStorageKind::DockerDesktop);
        assert!(!docker_dir.is_vhdx_file);

        // Generic VHDX
        let other_vhdx = match_heavy_storage_path(r"E:\HyperV\win11.vhdx").expect("generic vhdx");
        assert_eq!(other_vhdx.kind, HeavyStorageKind::VhdxDisk);

        // Chat / Office
        assert_eq!(
            match_heavy_storage_path(r"C:\Users\Alice\Documents\WeChat Files").unwrap().kind,
            HeavyStorageKind::WeChat
        );
        assert_eq!(
            match_heavy_storage_path(r"D:\Chat\xwechat_files").unwrap().id,
            "wechat-4x"
        );
        assert_eq!(
            match_heavy_storage_path(r"C:\Users\Alice\Documents\Tencent Files").unwrap().kind,
            HeavyStorageKind::Qq
        );
        assert_eq!(
            match_heavy_storage_path(r"C:\Users\Alice\Documents\WXWork").unwrap().kind,
            HeavyStorageKind::WeCom
        );
        assert_eq!(
            match_heavy_storage_path(r"C:\Users\Alice\AppData\Roaming\DingTalk").unwrap().kind,
            HeavyStorageKind::DingTalk
        );
        assert_eq!(
            match_heavy_storage_path(r"C:\Users\Alice\AppData\Roaming\LarkShell").unwrap().kind,
            HeavyStorageKind::Feishu
        );
        assert_eq!(
            match_heavy_storage_path(r"C:\Users\Alice\AppData\Roaming\Telegram Desktop\tdata")
                .unwrap()
                .kind,
            HeavyStorageKind::Telegram
        );

        // Ordinary paths must NOT false-positive
        assert!(match_heavy_storage_path(r"C:\Projects\my-wechat-bot\src").is_none());
        assert!(match_heavy_storage_path(r"D:\Code\docker-demo").is_none());
        assert!(match_heavy_storage_path(r"C:\Program Files\Git").is_none());
        assert!(match_heavy_storage_path(r"D:\Games\Cyberpunk 2077").is_none());
        assert!(match_heavy_storage_path("/Users/alice/Projects/reposlim").is_none());
    }

    #[test]
    fn test_inspect_heavy_storage_path_sync_tempdir() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let normal_dir = tmp.path().join("ordinary-app");
        fs::create_dir_all(&normal_dir).unwrap();
        assert!(inspect_heavy_storage_path_sync(&normal_dir.to_string_lossy()).is_none());

        let wsl_dir = tmp.path().join("Ubuntu");
        fs::create_dir_all(&wsl_dir).unwrap();
        let vhdx_path = wsl_dir.join("ext4.vhdx");
        fs::write(&vhdx_path, vec![0u8; 1024]).unwrap();

        let advice =
            inspect_heavy_storage_path_sync(&wsl_dir.to_string_lossy()).expect("wsl advice");
        assert_eq!(advice.kind, HeavyStorageKind::WslDistro);
        assert!(advice.reclaim_guide.is_some());
        assert!(advice.wsl_plan.is_some());
        assert_eq!(advice.vhdx.as_ref().unwrap().actual_size_bytes, 1024);
        assert_eq!(
            advice.vhdx.as_ref().unwrap().status,
            vhdx::VhdxMetadataStatus::InvalidFormat
        );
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
