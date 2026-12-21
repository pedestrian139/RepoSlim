//! Dual-audience migration target scanner, custom directory inspector, and NTFS drive listing.
//!
//! - Common scanner (`scan_common_migration_targets`): social data (WeChat, QQ/QQNT, WXWork,
//!   DingTalk, Feishu), `%LOCALAPPDATA%\Programs` user apps, and Steam/Epic game libraries.
//! - Advanced scanner (`scan_advanced_migration_targets`): developer C-drive caches/toolchains
//!   and Win32 installed programs discovered from Windows Uninstall registry keys with strict
//!   dirty-path rejection, multi-app shared-directory detection, service-binary collision checks,
//!   and hardcoded security blocklists.
//! - Custom inspector (`inspect_custom_migration_target`): full safety & size audit for any
//!   user-selected local directory (portable / green apps).

#[cfg(any(windows, test))]
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
#[cfg(any(windows, test))]
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::migrator::journal::load_migrations;
#[cfg(any(windows, test))]
use crate::migrator::normalize_comparable_path;
use crate::migrator::preflight::{
    format_io_error_cn, is_common_container_path, is_protected_system_path,
    scan_source_tree_readonly_with_elevation,
};
use crate::migrator::{
    clean_display_path, path_is_same_or_descendant, paths_equal, strip_nt_and_verbatim_prefix,
    MigrationRecord,
};
use crate::rules::{is_symlink_or_reparse, strip_verbatim_prefix, to_fs_path};

/// Minimum directory size (10 MiB) kept as a legacy constant for callers referencing it.
#[allow(dead_code)]
pub const MIN_SCAN_CANDIDATE_BYTES: u64 = 10 * 1024 * 1024;

/// High-level audience / source classification for a migration candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum MigrationCategory {
    Social,
    UserApp,
    DevCache,
    SystemApp,
    Custom,
}

/// Orthogonal origin source of a discovered migration candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum MigrationSource {
    RegistryHklm64,
    RegistryHklm32,
    RegistryHkcu,
    UwpPackage,
    DevCacheSeed,
    Manual,
}

/// Orthogonal migration lifecycle / eligibility status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum MigrationStatus {
    Ready,
    OtherDrive,
    Linked,
    ExternalLink,
    Unlocated,
    UwpReadOnly,
    HardBlocked,
}

const EXTERNAL_LINK_BLOCK_REASON: &str = "该目录已是外部符号链接或 NTFS Junction，禁止重复迁移";
#[cfg(any(windows, test))]
const REGULAR_FILE_BLOCK_REASON: &str = "注册表指向普通文件，非有效软件目录";

/// Risk grading assigned by static security rules and filesystem inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum MigrationRiskLevel {
    Safe,
    Caution,
    HighRisk,
}

/// Candidate directory returned by unified or custom migration scans.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MigrationCandidate {
    pub id: String,
    pub name: String,
    pub category: MigrationCategory,
    pub source: MigrationSource,
    pub status: MigrationStatus,
    pub source_path: String,
    pub size_bytes: u64,
    pub estimated_size_bytes: u64,
    pub risk_level: MigrationRiskLevel,
    pub risk_reason: Option<String>,
    pub publisher: Option<String>,
    pub display_version: Option<String>,
    pub drive_letter: Option<String>,
    pub is_system_component: bool,
    pub requires_admin: bool,
    pub already_migrated: bool,
    pub block_reason: Option<String>,
    pub warning_note: Option<String>,
    pub suggested_target_subpath: String,
}

/// Local fixed NTFS drive available as a migration destination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DriveInfo {
    pub drive_letter: String,
    pub root_path: String,
    pub label: String,
    pub filesystem: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
}

/// Raw registry Uninstall entry parsed prior to pure security & path-cleaning evaluation.
#[cfg(any(windows, test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RawUninstallEntry {
    pub source: MigrationSource,
    pub display_name: String,
    pub display_version: Option<String>,
    pub publisher: Option<String>,
    pub install_location: Option<String>,
    pub display_icon: Option<String>,
    pub uninstall_string: Option<String>,
    pub estimated_size_bytes: u64,
    pub system_component: bool,
    pub parent_key_name: Option<String>,
    pub release_type: Option<String>,
}

/// Raw UWP/MSIX package entry read from `HKCU\...\AppModel\Repository\Packages`.
#[cfg(any(windows, test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RawUwpEntry {
    pub package_full_name: String,
    pub display_name: Option<String>,
    pub publisher: Option<String>,
    pub package_root_folder: Option<String>,
}

/// Non-following filesystem probe outcome for candidate path validation.
#[cfg(any(windows, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PathProbeKind {
    Directory,
    ReparsePoint,
    RegularFile,
    Missing,
}

#[cfg(any(windows, test))]
pub(crate) fn probe_path_kind_no_follow(path: &Path) -> PathProbeKind {
    match fs::symlink_metadata(to_fs_path(path)) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
                PathProbeKind::ReparsePoint
            } else if meta.is_dir() {
                PathProbeKind::Directory
            } else {
                PathProbeKind::RegularFile
            }
        }
        Err(_) => PathProbeKind::Missing,
    }
}

/// Outcome of resolving a registry entry's installation root directory.
#[cfg(any(windows, test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ResolvedInstallDir {
    /// Clean, trusted root directory.
    Clean(PathBuf),
    /// Derived from `DisplayIcon` / `UninstallString` into an ambiguous helper subdirectory
    /// (`bin`, `uninst`, `resources`, etc.) — flagged as `HighRisk` or `Unlocated` rather than dropped.
    AmbiguousSubdir(PathBuf),
    /// Package resides inside `WindowsApps` (UWP/MSIX read-only).
    WindowsApps(PathBuf),
    /// Resolved path points to a regular non-directory file (never eligible for migration).
    NotADirectory,
    /// Could not resolve any valid existing standalone directory (never silently dropped).
    Unlocated,
}

/// Pure evaluated metadata for a Win32 registry Uninstall entry (before live disk size probing).
#[cfg(any(windows, test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EvaluatedUninstallCandidate {
    pub source: MigrationSource,
    pub name: String,
    pub publisher: Option<String>,
    pub display_version: Option<String>,
    pub source_path: Option<PathBuf>,
    pub estimated_size_bytes: u64,
    pub status: MigrationStatus,
    pub risk_level: MigrationRiskLevel,
    pub risk_reason: Option<String>,
    pub is_system_component: bool,
    pub requires_admin: bool,
    pub already_migrated: bool,
    pub block_reason: Option<String>,
    pub warning_note: Option<String>,
}

#[cfg(any(windows, test))]
const AMBIGUOUS_SUBDIR_NAMES: &[&str] = &[
    "bin",
    "bin64",
    "bin32",
    "binaries",
    "app",
    "application",
    "release",
    "uninst",
    "uninstall",
    "update",
    "updater",
    "resources",
    "resource",
    "setup",
    "install",
    "installer",
    "redist",
    "common",
    "shared",
    "runtime",
    "lib",
    "libs",
    "x64",
    "x86",
    "win64",
    "win32",
    "program",
    "programs",
    "system32",
    "syswow64",
];

#[cfg(any(windows, test))]
const SYSTEM_HELPER_EXECUTABLES: &[&str] = &[
    "msiexec.exe",
    "rundll32.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "regsvr32.exe",
    "explorer.exe",
];

const ANTIVIRUS_KEYWORDS: &[&str] = &[
    "windows defender",
    "microsoft defender",
    "huorong",
    "火绒",
    "360safe",
    "360安全",
    "360杀毒",
    "360卫士",
    "360sd",
    "360",
    "qihoo",
    "奇虎",
    "qqpcmgr",
    "电脑管家",
    "kaspersky",
    "卡巴斯基",
    "mcafee",
    "迈克菲",
    "trellix",
    "norton",
    "诺顿",
    "bitdefender",
    "avast",
    "avg antivirus",
    "malwarebytes",
    "symantec",
    "crowdstrike",
    "sentinelone",
    "金山毒霸",
    "kingsoft antivirus",
];

/// Antivirus keywords matched on ASCII word/segment boundaries so words like
/// `Preset`, `Reset`, or `Charset` are never falsely flagged.
const ANTIVIRUS_WORD_BOUNDARY_KEYWORDS: &[&str] = &["eset"];

const ANTICHEAT_KEYWORDS: &[&str] = &[
    "riot vanguard",
    "vanguard",
    "easyanticheat",
    "easy anti-cheat",
    "battleye",
    "anticheatexpert",
    "anti-cheat expert",
    "tencent ace",
    "nprotect",
    "gameguard",
    "xigncode",
    "ricochet",
];

const DRIVER_KEYWORDS: &[&str] = &[
    "display driver",
    "graphics driver",
    "audio driver",
    "usb driver",
    "chipset",
    "realtek",
    "nvidia",
    "geforce",
    "amd software",
    "amd chipset",
    "radeon",
    "intel(r) graphics",
    "intel graphics",
    "intel(r) wireless",
    "intel(r) management engine",
    "vmware tools",
    "virtualbox guest additions",
    "wintun",
    "tap-windows",
    "npcap",
    "winpcap",
    "驱动",
];

const SHARED_RUNTIME_KEYWORDS: &[&str] = &[
    "microsoft .net",
    ".net runtime",
    ".net sdk",
    ".net framework",
    ".net desktop",
    ".net targeting",
    ".net host",
    "dotnet",
    "windowsdesktop",
    "visual c++",
    "vc++",
    "c++ redistributable",
    "epic online services",
    "windows sdk",
    "windows software development kit",
    "windows kits",
    "windows app sdk",
    "webview2",
    "vulkan runtime",
    "directx",
];

const HARDWARE_CONTROL_KEYWORDS: &[&str] = &[
    "control panel",
    "控制面板",
    "控制台",
    "armoury crate",
    "razer synapse",
    "icue",
    "msi center",
    "lenovo vantage",
];

const CAUTION_KEYWORDS: &[&str] = &[
    "steamapps",
    "epic games",
    "git for windows",
    "node.js",
    "nodejs",
    "conda",
    "anaconda",
    "miniconda",
    "docker",
    "android sdk",
    "ollama",
    "jetbrains",
    "updater",
    "rustup",
    "jdk",
    "go programming",
];

/// Lists all local fixed NTFS drives (`DRIVE_FIXED`) available on the current machine.
pub fn list_available_target_drives() -> Result<Vec<DriveInfo>, String> {
    #[cfg(windows)]
    {
        Ok(windows_platform::list_fixed_ntfs_drives())
    }
    #[cfg(not(windows))]
    {
        Ok(Vec::new())
    }
}

/// Returns registered Windows Service executable image paths for preflight risk checks.
#[cfg(windows)]
pub(crate) fn read_windows_service_image_paths_for_preflight() -> Vec<PathBuf> {
    windows_platform::read_windows_service_image_paths()
}

/// Unified native software scanner combining:
/// 1. `HKLM\...\Uninstall` (64-bit view)
/// 2. `HKLM\...\Uninstall` (32-bit view / WOW6432Node)
/// 3. `HKCU\...\Uninstall`
/// 4. `HKCU\Software\Classes\Local Settings\...\AppModel\Repository\Packages` (UWP read-only)
/// 5. Common social/user/game & dev-cache seeds
///
/// Metadata-only and fast: NEVER performs recursive directory size crawling in the main loop.
pub fn scan_all_migration_targets(app_data_dir: &Path) -> Result<Vec<MigrationCandidate>, String> {
    let ledger = load_migrations(app_data_dir).unwrap_or_default();

    #[cfg(windows)]
    {
        let service_paths = windows_platform::read_windows_service_image_paths();
        let sys_drive = system_drive_letter();
        let mut all_candidates = Vec::new();

        // 1-3. Win32 Uninstall registry entries (HKLM64, HKLM32, HKCU).
        let raw_entries = windows_platform::read_uninstall_registry_entries();
        let evaluated = evaluate_uninstall_entries_with_probe(
            raw_entries,
            &service_paths,
            &ledger,
            &sys_drive,
            probe_path_kind_no_follow,
        );
        for item in evaluated {
            if let Some(ref src_path) = item.source_path {
                if is_self_or_appdata_overlap(src_path, app_data_dir) {
                    continue;
                }
                let fs_path = to_fs_path(src_path);
                let meta_opt = fs::symlink_metadata(&fs_path).ok();
                let is_reparse = meta_opt.as_ref().is_some_and(is_symlink_or_reparse);
                let is_regular_file = meta_opt
                    .as_ref()
                    .is_some_and(|m| !is_symlink_or_reparse(m) && !m.is_dir());
                let ledger_record = find_exact_source_record(src_path, &ledger);
                let display_path = clean_display_path(src_path);
                let drive_letter = extract_windows_drive_letter(&display_path);

                let (status, final_source_path, size_bytes, block_reason, risk_level, risk_reason) =
                    if item.already_migrated {
                        (
                            MigrationStatus::Linked,
                            display_path.clone(),
                            ledger_record
                                .map(|r| r.total_bytes)
                                .unwrap_or(item.estimated_size_bytes),
                            None,
                            item.risk_level,
                            item.risk_reason,
                        )
                    } else if is_regular_file {
                        (
                            MigrationStatus::Unlocated,
                            String::new(),
                            item.estimated_size_bytes,
                            Some(REGULAR_FILE_BLOCK_REASON.to_string()),
                            MigrationRiskLevel::Safe,
                            None,
                        )
                    } else if item.status == MigrationStatus::UwpReadOnly {
                        (
                            MigrationStatus::UwpReadOnly,
                            display_path.clone(),
                            item.estimated_size_bytes,
                            item.block_reason,
                            item.risk_level,
                            item.risk_reason,
                        )
                    } else if item.status == MigrationStatus::HardBlocked {
                        (
                            MigrationStatus::HardBlocked,
                            display_path.clone(),
                            item.estimated_size_bytes,
                            item.block_reason,
                            item.risk_level,
                            item.risk_reason,
                        )
                    } else if item.status == MigrationStatus::ExternalLink || is_reparse {
                        (
                            MigrationStatus::ExternalLink,
                            display_path.clone(),
                            0,
                            item.block_reason
                                .or_else(|| Some(EXTERNAL_LINK_BLOCK_REASON.to_string())),
                            MigrationRiskLevel::Safe,
                            None,
                        )
                    } else {
                        (
                            item.status,
                            display_path.clone(),
                            item.estimated_size_bytes,
                            item.block_reason,
                            item.risk_level,
                            item.risk_reason,
                        )
                    };

                let category = if item.requires_admin {
                    MigrationCategory::SystemApp
                } else {
                    MigrationCategory::UserApp
                };
                let id_key = if item.is_system_component {
                    format!("syscomp:{display_path}")
                } else {
                    display_path
                };

                all_candidates.push(MigrationCandidate {
                    id: build_candidate_id(category, &id_key),
                    name: item.name.clone(),
                    category,
                    source: item.source,
                    status,
                    source_path: final_source_path,
                    size_bytes,
                    estimated_size_bytes: item.estimated_size_bytes,
                    risk_level,
                    risk_reason,
                    publisher: item.publisher,
                    display_version: item.display_version,
                    drive_letter: if status == MigrationStatus::Unlocated {
                        None
                    } else {
                        drive_letter
                    },
                    is_system_component: item.is_system_component,
                    requires_admin: if status == MigrationStatus::Unlocated {
                        false
                    } else {
                        item.requires_admin
                    },
                    already_migrated: item.already_migrated,
                    block_reason,
                    warning_note: item.warning_note,
                    suggested_target_subpath: build_suggested_subpath(&item.name, src_path),
                });
            } else {
                // Unlocated entry: keep visible instead of silently dropping!
                let id_key = format!(
                    "unlocated:{}|{}",
                    item.name.to_ascii_lowercase(),
                    item.display_version.as_deref().unwrap_or_default()
                );
                all_candidates.push(MigrationCandidate {
                    id: build_candidate_id(MigrationCategory::UserApp, &id_key),
                    name: item.name.clone(),
                    category: MigrationCategory::UserApp,
                    source: item.source,
                    status: MigrationStatus::Unlocated,
                    source_path: String::new(),
                    size_bytes: item.estimated_size_bytes,
                    estimated_size_bytes: item.estimated_size_bytes,
                    risk_level: item.risk_level,
                    risk_reason: item.risk_reason,
                    publisher: item.publisher,
                    display_version: item.display_version,
                    drive_letter: None,
                    is_system_component: item.is_system_component,
                    requires_admin: false,
                    already_migrated: false,
                    block_reason: item
                        .block_reason
                        .or_else(|| Some("注册表未提供有效的独立安装目录".to_string())),
                    warning_note: item.warning_note,
                    suggested_target_subpath: build_suggested_subpath(
                        &item.name,
                        Path::new(&item.name),
                    ),
                });
            }
        }

        // 4. UWP / Microsoft Store packages (read-only via HKCU AppModel Repository).
        for raw_uwp in windows_platform::read_uwp_repository_entries() {
            all_candidates.push(parse_uwp_package_entry(&raw_uwp));
        }

        // 5. Common social/user/game seeds & developer cache seeds (metadata-only, no recursive crawl).
        let mut seeds = windows_platform::collect_common_seeds();
        seeds.extend(windows_platform::collect_dev_cache_seeds());
        let seed_candidates =
            materialize_seeds_fast(seeds, &ledger, &service_paths, app_data_dir, &sys_drive);
        all_candidates.extend(seed_candidates);

        let mut merged = merge_and_dedup_candidates(all_candidates);
        sort_candidates(&mut merged);
        Ok(merged)
    }
    #[cfg(not(windows))]
    {
        let _ = ledger;
        Ok(Vec::new())
    }
}

/// Scans common migration targets (delegates to unified [`scan_all_migration_targets`]).
pub fn scan_common_migration_targets(
    app_data_dir: &Path,
) -> Result<Vec<MigrationCandidate>, String> {
    scan_all_migration_targets(app_data_dir)
}

/// Scans advanced migration targets (delegates to unified [`scan_all_migration_targets`]).
pub fn scan_advanced_migration_targets(
    app_data_dir: &Path,
) -> Result<Vec<MigrationCandidate>, String> {
    scan_all_migration_targets(app_data_dir)
}

/// Inspects an arbitrary user-selected local directory (portable / green software) and returns
/// a structured [`MigrationCandidate`] with full red-line safety checks and size computation.
pub fn inspect_custom_migration_target(
    path: &Path,
    app_data_dir: &Path,
) -> Result<MigrationCandidate, String> {
    let clean_path = strip_verbatim_prefix(path);
    let display_path = clean_display_path(&clean_path);
    if display_path.trim().is_empty() {
        return Err("目录路径不能为空".to_string());
    }

    let name = clean_path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| display_path.clone());

    let suggested_target_subpath = build_suggested_subpath(&name, &clean_path);
    let requires_admin = path_requires_admin(&clean_path);
    let drive_letter = extract_windows_drive_letter(&display_path);
    let ledger = load_migrations(app_data_dir).unwrap_or_default();

    let id = build_candidate_id(MigrationCategory::Custom, &display_path);

    // 1. Hard system & common container red lines (never crawl these).
    if path_contains_windowsapps(&clean_path) {
        return Ok(MigrationCandidate {
            id,
            name,
            category: MigrationCategory::Custom,
            source: MigrationSource::Manual,
            status: MigrationStatus::UwpReadOnly,
            source_path: display_path,
            size_bytes: 0,
            estimated_size_bytes: 0,
            risk_level: MigrationRiskLevel::HighRisk,
            risk_reason: Some("UWP / MSIX 应用商店目录（WindowsApps）".to_string()),
            publisher: None,
            display_version: None,
            drive_letter,
            is_system_component: false,
            requires_admin,
            already_migrated: false,
            block_reason: Some("UWP / MSIX 应用商店目录（WindowsApps），禁止迁移".to_string()),
            warning_note: Some("请在 Windows「设置 → 应用 → 已安装的应用」中移动此商店应用".to_string()),
            suggested_target_subpath,
        });
    }
    if is_protected_system_path(&clean_path) {
        return Ok(blocked_custom_candidate(
            id,
            name,
            display_path,
            drive_letter,
            0,
            requires_admin,
            suggested_target_subpath,
            "受保护的系统根目录或操作系统核心目录，禁止迁移".to_string(),
        ));
    }
    if is_common_container_path(&clean_path) {
        return Ok(blocked_custom_candidate(
            id,
            name,
            display_path,
            drive_letter,
            0,
            requires_admin,
            suggested_target_subpath,
            "系统公共容器目录禁止整体迁移，请选择其下具体软件子目录".to_string(),
        ));
    }
    if is_self_or_appdata_overlap(&clean_path, app_data_dir) {
        return Ok(blocked_custom_candidate(
            id,
            name,
            display_path,
            drive_letter,
            0,
            requires_admin,
            suggested_target_subpath,
            "所选目录与 RepoSlim 自身程序或数据目录重叠，禁止迁移".to_string(),
        ));
    }

    // 2. Check ledger status (already migrated vs parent/child nesting conflict).
    let (already_migrated, ledger_block) = check_ledger_conflict(&clean_path, &ledger);
    if already_migrated {
        let recorded_size = find_exact_source_record(&clean_path, &ledger)
            .map(|r| r.total_bytes)
            .unwrap_or(0);
        return Ok(MigrationCandidate {
            id,
            name,
            category: MigrationCategory::Custom,
            source: MigrationSource::Manual,
            status: MigrationStatus::Linked,
            source_path: display_path,
            size_bytes: recorded_size,
            estimated_size_bytes: recorded_size,
            risk_level: MigrationRiskLevel::Safe,
            risk_reason: None,
            publisher: None,
            display_version: None,
            drive_letter,
            is_system_component: false,
            requires_admin,
            already_migrated: true,
            block_reason: None,
            warning_note: Some("该目录已在迁移账本中完成搬家".to_string()),
            suggested_target_subpath,
        });
    }

    // 3. Inspect filesystem existence, directory type, and top-level reparse point.
    let fs_path = to_fs_path(&clean_path);
    let meta = fs::symlink_metadata(&fs_path)
        .map_err(|err| format!("无法访问所选目录 {display_path}：{}", format_io_error_cn(&err)))?;

    if is_symlink_or_reparse(&meta) {
        return Ok(MigrationCandidate {
            id,
            name,
            category: MigrationCategory::Custom,
            source: MigrationSource::Manual,
            status: MigrationStatus::ExternalLink,
            source_path: display_path,
            size_bytes: 0,
            estimated_size_bytes: 0,
            risk_level: MigrationRiskLevel::Safe,
            risk_reason: None,
            publisher: None,
            display_version: None,
            drive_letter,
            is_system_component: false,
            requires_admin,
            already_migrated: false,
            block_reason: Some(EXTERNAL_LINK_BLOCK_REASON.to_string()),
            warning_note: None,
            suggested_target_subpath,
        });
    }
    if !meta.is_dir() {
        return Err(format!("所选路径不是有效文件夹：{display_path}"));
    }

    if let Some(reason) = ledger_block {
        let size_bytes = compute_dir_size_readonly(&fs_path);
        return Ok(blocked_custom_candidate(
            id,
            name,
            display_path,
            drive_letter,
            size_bytes,
            requires_admin,
            suggested_target_subpath,
            reason,
        ));
    }

    // 4. Full read-only tree scan (size + nested reparse points + cloud placeholders + sparse/VHDX).
    let defer_elevation = cfg!(windows) && !crate::migrator::elevated::is_current_process_elevated();
    let mut preflight_issues = Vec::new();
    let (_file_count, size_bytes, restricted_path) =
        scan_source_tree_readonly_with_elevation(&fs_path, defer_elevation, &mut preflight_issues);

    if let Some(first_issue) = preflight_issues.first() {
        return Ok(blocked_custom_candidate(
            id,
            name,
            display_path,
            drive_letter,
            size_bytes,
            requires_admin,
            suggested_target_subpath,
            first_issue.message.clone(),
        ));
    }

    let requires_admin = requires_admin || restricted_path.is_some();

    // 5. Orthogonal risk grading (HighRisk remains user-overridable with explicit confirmation).
    #[cfg(windows)]
    let has_service = {
        let service_paths = windows_platform::read_windows_service_image_paths();
        has_service_binary_inside(&clean_path, &service_paths)
    };
    #[cfg(not(windows))]
    let has_service = false;

    let (mut risk_level, mut risk_reason) =
        classify_migration_risk(&name, None, &clean_path, has_service, false);

    let warning_note = if let Some(ref restricted) = restricted_path {
        if risk_level == MigrationRiskLevel::Safe {
            risk_level = MigrationRiskLevel::Caution;
            risk_reason = Some(format!(
                "检测到受权限保护的子目录（{restricted}），迁移时将自动请求管理员权限并重新执行完整安全校验"
            ));
        }
        Some(format!(
            "检测到受权限保护的子目录（{restricted}），迁移时将自动请求管理员权限并重新执行完整安全校验"
        ))
    } else if requires_admin {
        if risk_level == MigrationRiskLevel::Safe {
            risk_level = MigrationRiskLevel::Caution;
            risk_reason = Some("目录位于系统程序目录，迁移需要管理员权限".to_string());
        }
        Some("目录位于系统程序目录，迁移可能需要管理员权限".to_string())
    } else {
        risk_reason.clone()
    };

    Ok(MigrationCandidate {
        id,
        name,
        category: MigrationCategory::Custom,
        source: MigrationSource::Manual,
        status: MigrationStatus::Ready,
        source_path: display_path,
        size_bytes,
        estimated_size_bytes: size_bytes,
        risk_level,
        risk_reason,
        publisher: None,
        display_version: None,
        drive_letter,
        is_system_component: false,
        requires_admin,
        already_migrated: false,
        block_reason: None,
        warning_note,
        suggested_target_subpath,
    })
}

#[allow(clippy::too_many_arguments)]
fn blocked_custom_candidate(
    id: String,
    name: String,
    source_path: String,
    drive_letter: Option<String>,
    size_bytes: u64,
    requires_admin: bool,
    suggested_target_subpath: String,
    reason: String,
) -> MigrationCandidate {
    MigrationCandidate {
        id,
        name,
        category: MigrationCategory::Custom,
        source: MigrationSource::Manual,
        status: MigrationStatus::HardBlocked,
        source_path,
        size_bytes,
        estimated_size_bytes: size_bytes,
        risk_level: MigrationRiskLevel::HighRisk,
        risk_reason: Some(reason.clone()),
        publisher: None,
        display_version: None,
        drive_letter,
        is_system_component: false,
        requires_admin,
        already_migrated: false,
        block_reason: Some(reason),
        warning_note: None,
        suggested_target_subpath,
    }
}

/// Checks whether a Win32 Uninstall entry represents an OS component, patch, or update.
#[cfg(any(windows, test))]
pub(crate) fn is_entry_system_component(entry: &RawUninstallEntry) -> bool {
    if entry.system_component {
        return true;
    }
    if entry
        .parent_key_name
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        return true;
    }
    entry.release_type.as_deref().is_some_and(|rt| {
        matches!(
            rt.trim().to_ascii_lowercase().as_str(),
            "update" | "hotfix" | "security update"
        )
    })
}

/// Extracts uppercase Windows drive letter (e.g. `"C"`) from a path string.
pub(crate) fn extract_windows_drive_letter(path: &str) -> Option<String> {
    let stripped = crate::rules::strip_verbatim_prefix_str(path.trim());
    let bytes = stripped.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        Some((bytes[0] as char).to_ascii_uppercase().to_string())
    } else {
        None
    }
}

/// Returns the current Windows system drive letter (defaults to `"C"`).
#[cfg(windows)]
pub(crate) fn system_drive_letter() -> String {
    std::env::var("SystemDrive")
        .ok()
        .and_then(|s| extract_windows_drive_letter(&s))
        .unwrap_or_else(|| "C".to_string())
}

/// Returns `true` when `dir` is a drive root, protected OS folder, or broad shared container.
#[cfg(any(windows, test))]
pub(crate) fn is_broad_or_protected_dir(dir: &Path) -> bool {
    is_common_container_path(dir) || is_protected_system_path(dir)
}

/// Pure Win32 registry evaluation pipeline returning BOTH located and `Unlocated` entries
/// (never silently discarding entries whose install directory cannot be resolved).
#[cfg(test)]
pub(crate) fn evaluate_uninstall_entries(
    entries: Vec<RawUninstallEntry>,
    service_image_paths: &[PathBuf],
    ledger_records: &[MigrationRecord],
) -> Vec<EvaluatedUninstallCandidate> {
    evaluate_uninstall_entries_with_probe(entries, service_image_paths, ledger_records, "C", |_| {
        PathProbeKind::Directory
    })
}

#[cfg(any(windows, test))]
pub(crate) fn evaluate_uninstall_entries_with_probe<F>(
    entries: Vec<RawUninstallEntry>,
    service_image_paths: &[PathBuf],
    ledger_records: &[MigrationRecord],
    sys_drive: &str,
    path_probe: F,
) -> Vec<EvaluatedUninstallCandidate>
where
    F: Fn(&Path) -> PathProbeKind,
{
    struct Intermediate {
        entry: RawUninstallEntry,
        dir: PathBuf,
        norm_key: String,
        is_sys: bool,
        is_reparse: bool,
        ambiguous_subdir: bool,
        is_windows_apps: bool,
    }

    let mut intermediates = Vec::new();
    let mut unlocated = Vec::new();

    for entry in entries {
        if entry.display_name.trim().is_empty() {
            continue;
        }
        match resolve_uninstall_install_dir_with_probe(
            entry.install_location.as_deref(),
            entry.display_icon.as_deref(),
            entry.uninstall_string.as_deref(),
            &path_probe,
        ) {
            ResolvedInstallDir::Clean(dir) => {
                let norm_key = normalize_comparable_path(&dir);
                let is_sys = is_entry_system_component(&entry);
                let is_reparse = path_probe(&dir) == PathProbeKind::ReparsePoint;
                intermediates.push(Intermediate {
                    entry,
                    dir,
                    norm_key,
                    is_sys,
                    is_reparse,
                    ambiguous_subdir: false,
                    is_windows_apps: false,
                });
            }
            ResolvedInstallDir::AmbiguousSubdir(dir) => {
                let norm_key = normalize_comparable_path(&dir);
                let is_sys = is_entry_system_component(&entry);
                let is_reparse = path_probe(&dir) == PathProbeKind::ReparsePoint;
                intermediates.push(Intermediate {
                    entry,
                    dir,
                    norm_key,
                    is_sys,
                    is_reparse,
                    ambiguous_subdir: true,
                    is_windows_apps: false,
                });
            }
            ResolvedInstallDir::WindowsApps(dir) => {
                let norm_key = normalize_comparable_path(&dir);
                let is_sys = is_entry_system_component(&entry);
                intermediates.push(Intermediate {
                    entry,
                    dir,
                    norm_key,
                    is_sys,
                    is_reparse: false,
                    ambiguous_subdir: false,
                    is_windows_apps: true,
                });
            }
            ResolvedInstallDir::NotADirectory => {
                let is_sys = is_entry_system_component(&entry);
                unlocated.push(EvaluatedUninstallCandidate {
                    source: entry.source,
                    name: entry.display_name.trim().to_string(),
                    publisher: entry.publisher,
                    display_version: entry.display_version,
                    source_path: None,
                    estimated_size_bytes: entry.estimated_size_bytes,
                    status: MigrationStatus::Unlocated,
                    risk_level: MigrationRiskLevel::Safe,
                    risk_reason: None,
                    is_system_component: is_sys,
                    requires_admin: false,
                    already_migrated: false,
                    block_reason: Some(REGULAR_FILE_BLOCK_REASON.to_string()),
                    warning_note: None,
                });
            }
            ResolvedInstallDir::Unlocated => {
                let is_sys = is_entry_system_component(&entry);
                let (risk_level, risk_reason) = classify_migration_risk(
                    &entry.display_name,
                    entry.publisher.as_deref(),
                    Path::new(""),
                    false,
                    false,
                );
                unlocated.push(EvaluatedUninstallCandidate {
                    source: entry.source,
                    name: entry.display_name.trim().to_string(),
                    publisher: entry.publisher,
                    display_version: entry.display_version,
                    source_path: None,
                    estimated_size_bytes: entry.estimated_size_bytes,
                    status: MigrationStatus::Unlocated,
                    risk_level,
                    risk_reason,
                    is_system_component: is_sys,
                    requires_admin: false,
                    already_migrated: false,
                    block_reason: Some("注册表未提供有效的独立安装目录".to_string()),
                    warning_note: None,
                });
            }
        }
    }

    // Group by (is_system_component, normalized_path) so patches/hotfixes NEVER merge into normal apps.
    let mut grouped_map: HashMap<(bool, String), Vec<Intermediate>> = HashMap::new();
    for item in intermediates {
        grouped_map
            .entry((item.is_sys, item.norm_key.clone()))
            .or_default()
            .push(item);
    }

    let mut groups: Vec<Vec<Intermediate>> = grouped_map.into_values().collect();
    for group in &mut groups {
        group.sort_by(|a, b| a.entry.display_name.cmp(&b.entry.display_name));
    }

    let group_is_sys: Vec<bool> = groups.iter().map(|g| g[0].is_sys).collect();

    // Detect parent-child path containment across distinct NORMAL app groups (ignore system components).
    let mut parent_child_conflicts = vec![false; groups.len()];
    for i in 0..groups.len() {
        if group_is_sys[i] {
            continue;
        }
        for j in (i + 1)..groups.len() {
            if group_is_sys[j] {
                continue;
            }
            let dir_i = &groups[i][0].dir;
            let dir_j = &groups[j][0].dir;
            if path_is_same_or_descendant(dir_i, dir_j) || path_is_same_or_descendant(dir_j, dir_i)
            {
                let combined: Vec<&RawUninstallEntry> = groups[i]
                    .iter()
                    .chain(groups[j].iter())
                    .map(|g| &g.entry)
                    .collect();
                if has_distinct_shared_apps(&combined) {
                    parent_child_conflicts[i] = true;
                    parent_child_conflicts[j] = true;
                }
            }
        }
    }

    let mut evaluated = Vec::with_capacity(groups.len() + unlocated.len());
    for (idx, group) in groups.into_iter().enumerate() {
        let same_dir_shared =
            has_distinct_shared_apps(&group.iter().map(|g| &g.entry).collect::<Vec<_>>());
        let shared_conflict = same_dir_shared || parent_child_conflicts[idx];
        let all_system_component = group_is_sys[idx];
        let any_ambiguous = group.iter().any(|g| g.ambiguous_subdir);
        let any_reparse = group.iter().any(|g| g.is_reparse);
        let any_windows_apps =
            group.iter().any(|g| g.is_windows_apps) || path_contains_windowsapps(&group[0].dir);
        let rep = &group[0];

        let publisher = group
            .iter()
            .find_map(|g| g.entry.publisher.clone().filter(|s| !s.trim().is_empty()));
        let display_version = group
            .iter()
            .find_map(|g| g.entry.display_version.clone().filter(|s| !s.trim().is_empty()));
        let estimated_size_bytes = group
            .iter()
            .map(|g| g.entry.estimated_size_bytes)
            .max()
            .unwrap_or(0);
        let best_source = group
            .iter()
            .map(|g| g.entry.source)
            .min_by_key(|s| source_priority(*s))
            .unwrap_or(rep.entry.source);

        let has_service = has_service_binary_inside(&rep.dir, service_image_paths);
        let mut risk_level = MigrationRiskLevel::Safe;
        let mut risk_reason: Option<String> = None;

        for item in &group {
            let (cand_risk, cand_reason) = classify_migration_risk(
                &item.entry.display_name,
                item.entry.publisher.as_deref(),
                &item.dir,
                has_service,
                shared_conflict,
            );
            if risk_rank(cand_risk) > risk_rank(risk_level) {
                risk_level = cand_risk;
                risk_reason = cand_reason;
            } else if risk_reason.is_none() && cand_reason.is_some() {
                risk_reason = cand_reason;
            }
        }

        if any_ambiguous
            && !is_steam_common_game_dir(&rep.dir)
            && risk_rank(risk_level) < risk_rank(MigrationRiskLevel::HighRisk)
        {
            risk_level = MigrationRiskLevel::HighRisk;
            risk_reason = Some("目录结构不明确（来自子目录或版本号路径），迁移存在风险".to_string());
        }

        let (already_migrated, ledger_block) = check_ledger_conflict(&rep.dir, ledger_records);
        let requires_admin = path_requires_admin(&rep.dir);
        let dir_display = clean_display_path(&rep.dir);
        let drive_letter = extract_windows_drive_letter(&dir_display);
        let is_other_drive = drive_letter
            .as_deref()
            .is_some_and(|d| !d.eq_ignore_ascii_case(sys_drive));

        let (status, block_reason, warning_note) = if already_migrated {
            (MigrationStatus::Linked, None, None)
        } else if any_windows_apps {
            (
                MigrationStatus::UwpReadOnly,
                Some("商店应用（仅查看），不支持通过目录联接迁移".to_string()),
                Some("请在 Windows「设置 → 应用 → 已安装的应用」中移动此商店应用".to_string()),
            )
        } else if is_protected_system_path(&rep.dir) || is_common_container_path(&rep.dir) {
            (
                MigrationStatus::HardBlocked,
                Some("受保护的系统根目录或公共容器目录，禁止迁移".to_string()),
                None,
            )
        } else if any_reparse {
            risk_level = MigrationRiskLevel::Safe;
            risk_reason = None;
            (
                MigrationStatus::ExternalLink,
                Some(EXTERNAL_LINK_BLOCK_REASON.to_string()),
                None,
            )
        } else if let Some(lb) = ledger_block {
            (MigrationStatus::HardBlocked, Some(lb), None)
        } else if is_other_drive {
            (
                MigrationStatus::OtherDrive,
                None,
                risk_reason.clone(),
            )
        } else if requires_admin {
            if risk_level == MigrationRiskLevel::Safe {
                risk_level = MigrationRiskLevel::Caution;
                risk_reason = Some("位于系统程序目录，迁移需要管理员权限".to_string());
            }
            (
                MigrationStatus::Ready,
                None,
                Some("位于系统程序目录，迁移需要管理员权限".to_string()),
            )
        } else {
            (MigrationStatus::Ready, None, risk_reason.clone())
        };

        let display_name = if shared_conflict && group.len() > 1 {
            let names: Vec<&str> = group
                .iter()
                .take(2)
                .map(|g| g.entry.display_name.trim())
                .collect();
            format!("{} 等 {} 项", names.join(" / "), group.len())
        } else {
            rep.entry.display_name.trim().to_string()
        };

        evaluated.push(EvaluatedUninstallCandidate {
            source: best_source,
            name: display_name,
            publisher,
            display_version,
            source_path: Some(rep.dir.clone()),
            estimated_size_bytes,
            status,
            risk_level,
            risk_reason,
            is_system_component: all_system_component,
            requires_admin,
            already_migrated,
            block_reason,
            warning_note,
        });
    }

    evaluated.extend(unlocated);
    evaluated.sort_by(|a, b| a.name.cmp(&b.name));
    evaluated
}

/// Resolves a clean installation directory from Win32 Uninstall registry values.
/// Pure helper defaulting `path_probe` to `PathProbeKind::Directory` for cross-platform unit tests.
#[cfg(test)]
pub(crate) fn resolve_uninstall_install_dir(
    install_location: Option<&str>,
    display_icon: Option<&str>,
    uninstall_string: Option<&str>,
) -> ResolvedInstallDir {
    resolve_uninstall_install_dir_with_probe(
        install_location,
        display_icon,
        uninstall_string,
        |_| PathProbeKind::Directory,
    )
}

/// Resolves an installation directory in order:
/// 1. `InstallLocation`
/// 2. `DisplayIcon` (stripping quotes and `,0` / `,-1` icon index)
/// 3. `UninstallString` (stripping quotes and CLI switches)
///
/// Validates non-broad-root/protected and non-following path type via `path_probe`.
/// Never drops the caller's entry: returns [`ResolvedInstallDir::NotADirectory`] when pointing to
/// a regular file, or [`ResolvedInstallDir::Unlocated`] when unresolved.
#[cfg(any(windows, test))]
pub(crate) fn resolve_uninstall_install_dir_with_probe<F>(
    install_location: Option<&str>,
    display_icon: Option<&str>,
    uninstall_string: Option<&str>,
    path_probe: F,
) -> ResolvedInstallDir
where
    F: Fn(&Path) -> PathProbeKind,
{
    let mut saw_regular_file = false;

    // Priority 1: Explicit InstallLocation.
    if let Some(raw_loc) = install_location {
        if let Some(dir) = clean_directory_value(raw_loc) {
            match classify_resolved_dir(dir, &path_probe) {
                ResolvedInstallDir::NotADirectory => {
                    saw_regular_file = true;
                }
                ResolvedInstallDir::Unlocated => {}
                found => return found,
            }
        }
    }

    // Priority 2: Parent derivation from DisplayIcon, then UninstallString.
    for raw_exe in [display_icon, uninstall_string].into_iter().flatten() {
        let Some(exe_path) = extract_executable_path(raw_exe) else {
            continue;
        };
        let Some((parent, exe_name)) = split_executable_parent_and_name(&exe_path) else {
            continue;
        };
        if SYSTEM_HELPER_EXECUTABLES.contains(&exe_name.as_str()) {
            continue;
        }
        match classify_resolved_dir(parent, &path_probe) {
            ResolvedInstallDir::NotADirectory => {
                saw_regular_file = true;
                continue;
            }
            ResolvedInstallDir::Unlocated => continue,
            found => return found,
        }
    }

    if saw_regular_file {
        ResolvedInstallDir::NotADirectory
    } else {
        ResolvedInstallDir::Unlocated
    }
}

/// Splits an executable path into `(parent_dir, lowercase_file_name)` using both `\` and `/`
/// separators so Windows registry paths resolve identically on POSIX hosts (macOS CI).
#[cfg(any(windows, test))]
fn split_executable_parent_and_name(exe_path: &Path) -> Option<(PathBuf, String)> {
    let raw = exe_path.to_string_lossy();
    let trimmed = raw.trim_end_matches(['\\', '/']);
    let idx = trimmed.rfind(['\\', '/'])?;
    let parent_str = &trimmed[..idx];
    let file_name = &trimmed[idx + 1..];
    if parent_str.is_empty() || file_name.is_empty() {
        return None;
    }
    Some((PathBuf::from(parent_str), file_name.to_ascii_lowercase()))
}

#[cfg(any(windows, test))]
fn classify_resolved_dir<F>(dir: PathBuf, path_probe: &F) -> ResolvedInstallDir
where
    F: Fn(&Path) -> PathProbeKind,
{
    if path_contains_windowsapps(&dir) {
        return ResolvedInstallDir::WindowsApps(dir);
    }
    if is_broad_or_protected_dir(&dir) {
        return ResolvedInstallDir::Unlocated;
    }
    match path_probe(&dir) {
        PathProbeKind::Missing => return ResolvedInstallDir::Unlocated,
        PathProbeKind::RegularFile => return ResolvedInstallDir::NotADirectory,
        PathProbeKind::Directory | PathProbeKind::ReparsePoint => {}
    }
    if has_ambiguous_trailing_subdirs(&dir) {
        return ResolvedInstallDir::AmbiguousSubdir(dir);
    }
    ResolvedInstallDir::Clean(dir)
}

/// Returns `true` for a single-level Steam game directory matching `...\steamapps\common\<Game>`,
/// excluding `steamapps`, `steamapps\common`, and deeper subdirectories.
pub(crate) fn is_steam_common_game_dir(path: &Path) -> bool {
    let raw = strip_nt_and_verbatim_prefix(path)
        .to_string_lossy()
        .replace('/', r"\");
    let segs: Vec<&str> = raw.split('\\').filter(|s| !s.trim().is_empty()).collect();
    if segs.len() < 3 {
        return false;
    }
    segs[segs.len() - 3].eq_ignore_ascii_case("steamapps")
        && segs[segs.len() - 2].eq_ignore_ascii_case("common")
        && !segs[segs.len() - 1].trim().is_empty()
}

#[cfg(any(windows, test))]
fn has_ambiguous_trailing_subdirs(dir: &Path) -> bool {
    if is_steam_common_game_dir(dir) {
        return false;
    }
    let raw = strip_nt_and_verbatim_prefix(dir)
        .to_string_lossy()
        .replace('/', r"\");
    let trimmed = raw.trim_end_matches('\\');
    let segs: Vec<&str> = trimmed.split('\\').filter(|s| !s.is_empty()).collect();
    let Some(&last_seg) = segs.last() else {
        return false;
    };
    if is_ambiguous_subdir_segment(last_seg) {
        return true;
    }

    // Inspect the second-to-last segment unless that parent itself is a known common container
    // (such as `%LOCALAPPDATA%\Programs` in `...\Programs\Cursor`).
    if segs.len() >= 3 {
        let parent_seg = segs[segs.len() - 2];
        let parent_path = PathBuf::from(segs[..segs.len() - 1].join(r"\"));
        if !is_common_container_path(&parent_path) && is_ambiguous_subdir_segment(parent_seg) {
            return true;
        }
    }

    false
}

#[cfg(any(windows, test))]
fn is_ambiguous_subdir_segment(seg: &str) -> bool {
    let lower = seg.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    if AMBIGUOUS_SUBDIR_NAMES.contains(&lower.as_str()) {
        return true;
    }
    if lower.starts_with("app-") && lower.len() > 4 {
        return true;
    }
    is_version_like_segment(&lower)
}

#[cfg(any(windows, test))]
fn is_version_like_segment(lower: &str) -> bool {
    let candidate = lower.strip_prefix('v').unwrap_or(lower);
    if !candidate.contains('.') {
        return false;
    }
    let parts: Vec<&str> = candidate.split('.').collect();
    parts.len() >= 2
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()))
}

#[cfg(any(windows, test))]
fn clean_directory_value(raw: &str) -> Option<PathBuf> {
    let expanded = expand_env_vars(raw);
    let trimmed = expanded.trim().trim_matches('"').trim();
    if trimmed.is_empty() {
        return None;
    }
    let normalized = trimmed.trim_end_matches(['\\', '/']);
    if normalized.len() < 3 {
        return None;
    }
    // Must look like an absolute drive (`C:\...` or `C:/...`) or Unix path.
    let bytes = normalized.as_bytes();
    let is_win_drive = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/');
    let is_unix_abs = normalized.starts_with('/');
    if !is_win_drive && !is_unix_abs {
        return None;
    }
    Some(PathBuf::from(normalized))
}

/// Extracts the primary executable path from a Windows `DisplayIcon`, `UninstallString`, or
/// Windows Service `ImagePath` string (handling outer quotes before `\??\`/`\SystemRoot\`,
/// `,0` icon indices, and unquoted CLI arguments).
#[cfg(any(windows, test))]
pub(crate) fn extract_executable_path(raw: &str) -> Option<PathBuf> {
    let trimmed_raw = raw.trim();
    if trimmed_raw.is_empty() {
        return None;
    }

    // 1. Strip outer quotes FIRST so `"\??\C:\..."` and `"\SystemRoot\..."` expand cleanly.
    let (was_quoted, extracted) = if let Some(after_quote) = trimmed_raw.strip_prefix('"') {
        (
            true,
            after_quote.split('"').next().unwrap_or_default().trim(),
        )
    } else {
        (false, trimmed_raw)
    };
    if extracted.is_empty() {
        return None;
    }

    // 2. Expand NT object manager / Windows system prefixes and `%ENV%` placeholders.
    let mut s = extracted.to_string();
    if let Some(rest) = s.strip_prefix(r"\??\").or_else(|| s.strip_prefix(r"\\?\")) {
        s = rest.to_string();
    } else if s.len() >= 12 && s[..12].eq_ignore_ascii_case(r"\SystemRoot\") {
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        s = format!(r"{sys_root}\{}", &s[12..]);
    } else if s.len() >= 9 && s[..9].eq_ignore_ascii_case(r"System32\") {
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        s = format!(r"{sys_root}\{s}");
    }

    s = expand_env_vars(&s);
    let trimmed = s.trim();

    let candidate = if was_quoted {
        strip_icon_index(trimmed)
    } else {
        let before_comma = strip_icon_index(trimmed);
        extract_unquoted_binary_prefix(before_comma)
    };

    let candidate = strip_icon_index(candidate).trim().trim_matches('"');
    if candidate.is_empty() {
        return None;
    }

    let bytes = candidate.as_bytes();
    let is_abs = (bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/'))
        || candidate.starts_with('/');
    if !is_abs {
        return None;
    }

    Some(PathBuf::from(candidate))
}

#[cfg(any(windows, test))]
fn strip_icon_index(s: &str) -> &str {
    if let Some((head, tail)) = s.rsplit_once(',') {
        let tail_trimmed = tail.trim();
        if !tail_trimmed.is_empty()
            && tail_trimmed
                .trim_start_matches('-')
                .chars()
                .all(|c| c.is_ascii_digit())
        {
            return head.trim();
        }
    }
    s
}

#[cfg(any(windows, test))]
fn extract_unquoted_binary_prefix(s: &str) -> &str {
    let lower = s.to_ascii_lowercase();
    let mut best_match: Option<(usize, usize)> = None;
    for ext in [".exe", ".ico", ".dll", ".sys", ".bat", ".cmd", ".com"] {
        for (pos, _) in lower.match_indices(ext) {
            let end = pos + ext.len();
            let boundary_ok = s
                .as_bytes()
                .get(end)
                .is_none_or(|b| matches!(*b, b' ' | b'\t' | b',' | b'/' | b'-' | b'"'));
            if boundary_ok {
                match best_match {
                    Some((best_pos, _)) if pos >= best_pos => {}
                    _ => best_match = Some((pos, end)),
                }
            }
        }
    }
    if let Some((_, end)) = best_match {
        return &s[..end];
    }
    s.split_whitespace().next().unwrap_or(s)
}

#[cfg(any(windows, test))]
fn expand_env_vars(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after_start = &rest[start + 1..];
        if let Some(end) = after_start.find('%') {
            let var_name = &after_start[..end];
            if !var_name.is_empty()
                && var_name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '(' | ')' | ' '))
            {
                if let Ok(val) = std::env::var(var_name) {
                    out.push_str(&val);
                } else {
                    out.push('%');
                    out.push_str(var_name);
                    out.push('%');
                }
            } else {
                out.push('%');
                out.push_str(var_name);
                out.push('%');
            }
            rest = &after_start[end + 1..];
        } else {
            out.push_str(&rest[start..]);
            return out;
        }
    }
    out.push_str(rest);
    out
}

#[cfg(any(windows, test))]
fn has_distinct_shared_apps(entries: &[&RawUninstallEntry]) -> bool {
    if entries.len() < 2 {
        return false;
    }

    let first_name = normalize_app_token(&entries[0].display_name);
    let first_pub = entries[0]
        .publisher
        .as_deref()
        .map(normalize_app_token)
        .filter(|s| !s.is_empty());

    for other in &entries[1..] {
        let other_name = normalize_app_token(&other.display_name);
        if first_name == other_name {
            continue;
        }

        let same_publisher = match (
            &first_pub,
            other.publisher.as_deref().map(normalize_app_token),
        ) {
            (Some(a), Some(b)) if !b.is_empty() => a == &b,
            _ => false,
        };
        let related_name =
            first_name.starts_with(&other_name) || other_name.starts_with(&first_name);

        if !(same_publisher && related_name) {
            return true;
        }
    }

    false
}

#[cfg(any(windows, test))]
fn normalize_app_token(s: &str) -> String {
    s.trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_alphanumeric() || *c == ' ')
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(any(windows, test))]
pub(crate) fn has_service_binary_inside(dir: &Path, service_image_paths: &[PathBuf]) -> bool {
    service_image_paths
        .iter()
        .any(|svc| path_is_same_or_descendant(svc, dir))
}

/// Checks `candidate` against all persisted ledger records (`migrations.json`).
/// Returns `(already_migrated, block_reason)`.
pub(crate) fn check_ledger_conflict(
    candidate: &Path,
    ledger: &[MigrationRecord],
) -> (bool, Option<String>) {
    for rec in ledger {
        let rec_src = Path::new(&rec.source_path);
        if paths_equal(candidate, rec_src) {
            return (true, None);
        }
    }

    for rec in ledger {
        let rec_src = Path::new(&rec.source_path);
        let rec_dst = Path::new(&rec.target_path);

        if paths_equal(candidate, rec_dst) {
            return (
                false,
                Some("该目录是已迁移软件的目标存储目录，禁止重复迁移".to_string()),
            );
        }
        if path_is_same_or_descendant(candidate, rec_src)
            || path_is_same_or_descendant(rec_src, candidate)
            || path_is_same_or_descendant(candidate, rec_dst)
            || path_is_same_or_descendant(rec_dst, candidate)
        {
            return (
                false,
                Some("该目录的父级或子级已在迁移账本中，禁止嵌套迁移（防止套娃）".to_string()),
            );
        }
    }

    (false, None)
}

fn find_exact_source_record<'a>(
    candidate: &Path,
    ledger: &'a [MigrationRecord],
) -> Option<&'a MigrationRecord> {
    ledger
        .iter()
        .find(|rec| paths_equal(candidate, Path::new(&rec.source_path)))
}

/// Classifies a software directory or entry into orthogonal [`MigrationRiskLevel`] + reason.
pub(crate) fn classify_migration_risk(
    name: &str,
    publisher: Option<&str>,
    path: &Path,
    has_service_binary: bool,
    is_shared_dir: bool,
) -> (MigrationRiskLevel, Option<String>) {
    if let Some(reason) = match_high_risk_security_reason(name, publisher, path) {
        return (MigrationRiskLevel::HighRisk, Some(reason));
    }
    if has_service_binary {
        return (
            MigrationRiskLevel::HighRisk,
            Some("包含常驻 Windows 系统服务，强行迁移可能导致服务无法启动".to_string()),
        );
    }
    if is_shared_dir {
        return (
            MigrationRiskLevel::HighRisk,
            Some("多软件共享目录，整体迁移可能影响同目录下的其他程序".to_string()),
        );
    }

    let name_l = name.to_ascii_lowercase();
    let pub_l = publisher.unwrap_or_default().to_ascii_lowercase();
    let path_l = strip_nt_and_verbatim_prefix(path)
        .to_string_lossy()
        .to_ascii_lowercase();
    let haystack = format!("{name_l} {pub_l} {path_l}");

    if SHARED_RUNTIME_KEYWORDS.iter().any(|kw| haystack.contains(kw)) {
        return (
            MigrationRiskLevel::HighRisk,
            Some("共享运行库或系统 SDK 组件，强行迁移可能导致依赖程序崩溃或无法更新".to_string()),
        );
    }
    if contains_ascii_word(&name_l, "service")
        || contains_ascii_word(&name_l, "services")
        || HARDWARE_CONTROL_KEYWORDS
            .iter()
            .any(|kw| haystack.contains(kw))
    {
        return (
            MigrationRiskLevel::HighRisk,
            Some("硬件控制服务或控制台组件，强行迁移可能导致异常".to_string()),
        );
    }

    if is_steam_common_game_dir(path) || path_l.contains("steamapps") || name_l.contains("steamapps") {
        return (
            MigrationRiskLevel::Caution,
            Some("Steam 游戏建议优先使用 Steam 客户端自带的「移动安装文件夹」功能".to_string()),
        );
    }
    if path_l.contains("epic games") || name_l.contains("epic games") {
        return (
            MigrationRiskLevel::Caution,
            Some("Epic 游戏建议优先使用 Epic Games 启动器自带迁移方式".to_string()),
        );
    }
    if CAUTION_KEYWORDS.iter().any(|kw| haystack.contains(kw)) {
        return (
            MigrationRiskLevel::Caution,
            Some("包含命令行环境工具或后台更新器，迁移前请先退出相关进程".to_string()),
        );
    }

    (MigrationRiskLevel::Safe, None)
}

fn match_high_risk_security_reason(
    name: &str,
    publisher: Option<&str>,
    path: &Path,
) -> Option<String> {
    if path_contains_windowsapps(path) {
        return Some("UWP / MSIX 应用商店目录（WindowsApps）".to_string());
    }

    let haystack = format!(
        "{} {} {}",
        name.to_ascii_lowercase(),
        publisher.unwrap_or_default().to_ascii_lowercase(),
        strip_nt_and_verbatim_prefix(path)
            .to_string_lossy()
            .to_ascii_lowercase()
    );

    if ANTIVIRUS_KEYWORDS.iter().any(|kw| haystack.contains(kw))
        || ANTIVIRUS_WORD_BOUNDARY_KEYWORDS
            .iter()
            .any(|kw| contains_ascii_word(&haystack, kw))
    {
        return Some("安全防护或杀毒软件具备自保护机制，强行迁移可能失效或引发蓝屏".to_string());
    }
    if ANTICHEAT_KEYWORDS.iter().any(|kw| haystack.contains(kw)) {
        return Some("内核级反作弊组件，强行迁移可能导致游戏异常或系统故障".to_string());
    }
    if DRIVER_KEYWORDS.iter().any(|kw| haystack.contains(kw))
        || contains_ascii_word(&haystack, "driver")
    {
        return Some("显卡或硬件驱动组件，强行迁移可能导致驱动失效、花屏或蓝屏".to_string());
    }
    if is_sandboxed_chromium_browser(name, publisher, path) {
        return Some("浏览器本体依赖严格沙盒权限与自动更新，不建议直接迁移".to_string());
    }

    None
}

fn contains_ascii_word(haystack: &str, word: &str) -> bool {
    let bytes = haystack.as_bytes();
    for (pos, _) in haystack.match_indices(word) {
        let before_ok = pos == 0 || !bytes[pos - 1].is_ascii_alphanumeric();
        let end = pos + word.len();
        let after_ok = end >= bytes.len() || !bytes[end].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
    }
    false
}

fn has_segment_subsequence(segs: &[&str], pattern: &[&str]) -> bool {
    !pattern.is_empty() && segs.windows(pattern.len()).any(|window| window == pattern)
}

fn is_sandboxed_chromium_browser(name: &str, publisher: Option<&str>, path: &Path) -> bool {
    let name_l = name.trim().to_ascii_lowercase();
    let pub_l = publisher.unwrap_or_default().trim().to_ascii_lowercase();
    let path_l = strip_nt_and_verbatim_prefix(path)
        .to_string_lossy()
        .replace('/', r"\")
        .to_ascii_lowercase();
    let segs: Vec<&str> = path_l.split('\\').filter(|s| !s.is_empty()).collect();

    let is_chrome = name_l.contains("google chrome")
        || has_segment_subsequence(&segs, &["google", "chrome"])
        || has_segment_subsequence(&segs, &["google", "chrome beta"])
        || has_segment_subsequence(&segs, &["google", "chrome dev"])
        || has_segment_subsequence(&segs, &["google", "chrome sxs"]);

    let is_edge = name_l.contains("microsoft edge")
        || has_segment_subsequence(&segs, &["microsoft", "edge"])
        || has_segment_subsequence(&segs, &["microsoft", "edge beta"])
        || has_segment_subsequence(&segs, &["microsoft", "edge dev"])
        || has_segment_subsequence(&segs, &["microsoft", "edge sxs"])
        || has_segment_subsequence(&segs, &["microsoft", "edgecore"])
        || has_segment_subsequence(&segs, &["microsoft", "edgewebview"]);

    let is_brave = name_l == "brave"
        || name_l.starts_with("brave ")
        || name_l.contains("brave browser")
        || has_segment_subsequence(&segs, &["bravesoftware", "brave-browser"]);

    let is_opera = name_l == "opera"
        || name_l.starts_with("opera ")
        || name_l.contains("opera stable")
        || name_l.contains("opera gx")
        || name_l.contains("opera browser")
        || pub_l.contains("opera software")
        || has_segment_subsequence(&segs, &["programs", "opera"])
        || has_segment_subsequence(&segs, &["program files", "opera"])
        || has_segment_subsequence(&segs, &["program files (x86)", "opera"])
        || has_segment_subsequence(&segs, &["programs", "opera gx"])
        || has_segment_subsequence(&segs, &["program files", "opera gx"])
        || has_segment_subsequence(&segs, &["program files (x86)", "opera gx"]);

    is_chrome || is_edge || is_brave || is_opera
}

fn path_contains_windowsapps(path: &Path) -> bool {
    strip_verbatim_prefix(path)
        .to_string_lossy()
        .replace('/', r"\")
        .to_ascii_lowercase()
        .split('\\')
        .any(|seg| seg == "windowsapps")
}

fn path_requires_admin(path: &Path) -> bool {
    crate::migrator::elevated::path_requires_admin(path)
}

fn is_self_or_appdata_overlap(path: &Path, app_data_dir: &Path) -> bool {
    if !app_data_dir.as_os_str().is_empty()
        && (path_is_same_or_descendant(path, app_data_dir)
            || path_is_same_or_descendant(app_data_dir, path))
    {
        return true;
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            if !exe_dir.as_os_str().is_empty()
                && (path_is_same_or_descendant(path, exe_dir)
                    || path_is_same_or_descendant(exe_dir, path))
            {
                return true;
            }
        }
    }
    false
}

/// Computes recursive directory size without following symlinks or NTFS junctions.
pub(crate) fn compute_dir_size_readonly(root_fs: &Path) -> u64 {
    let mut stack = vec![root_fs.to_path_buf()];
    let mut total = 0u64;

    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry_res in entries {
            let Ok(entry) = entry_res else {
                continue;
            };
            let child_fs = to_fs_path(&entry.path());
            let Ok(meta) = fs::symlink_metadata(&child_fs) else {
                continue;
            };
            if is_symlink_or_reparse(&meta) {
                continue;
            }
            if meta.is_dir() {
                stack.push(child_fs);
            } else if meta.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }

    total
}

fn build_candidate_id(category: MigrationCategory, display_path: &str) -> String {
    let prefix = match category {
        MigrationCategory::Social => "social",
        MigrationCategory::UserApp => "user",
        MigrationCategory::DevCache => "dev",
        MigrationCategory::SystemApp => "sys",
        MigrationCategory::Custom => "custom",
    };
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in display_path.to_ascii_lowercase().as_bytes() {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{prefix}-{hash:016x}")
}

fn build_suggested_subpath(name: &str, source_path: &Path) -> String {
    let raw = source_path.to_string_lossy();
    let leaf = raw
        .trim_end_matches(['\\', '/'])
        .rsplit(['\\', '/'])
        .next()
        .filter(|s| {
            let t = s.trim();
            !t.is_empty()
                && !(t.len() == 2
                    && t.as_bytes()[0].is_ascii_alphabetic()
                    && t.as_bytes()[1] == b':')
        })
        .unwrap_or(name);
    let sanitized: String = leaf
        .trim()
        .chars()
        .map(|c| match c {
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' => '_',
            other => other,
        })
        .collect();
    let final_leaf = sanitized.trim_matches([' ', '.']);
    let folder = if final_leaf.is_empty() {
        "MigratedApp"
    } else {
        final_leaf
    };
    folder.to_string()
}

#[cfg(test)]
pub(crate) fn build_migration_target_path(
    target_parent: &Path,
    source_path: &Path,
    fallback_name: &str,
) -> PathBuf {
    let leaf = build_suggested_subpath(fallback_name, source_path);
    join_preserving_path_style(target_parent, &leaf)
}

#[cfg(any(windows, test))]
fn risk_rank(level: MigrationRiskLevel) -> u8 {
    match level {
        MigrationRiskLevel::Safe => 0,
        MigrationRiskLevel::Caution => 1,
        MigrationRiskLevel::HighRisk => 2,
    }
}

#[cfg(any(windows, test))]
fn source_priority(source: MigrationSource) -> u8 {
    match source {
        MigrationSource::RegistryHklm64 => 0,
        MigrationSource::RegistryHklm32 => 1,
        MigrationSource::RegistryHkcu => 2,
        MigrationSource::UwpPackage => 3,
        MigrationSource::Manual => 4,
        MigrationSource::DevCacheSeed => 5,
    }
}

#[cfg(any(windows, test))]
fn status_merge_priority(status: MigrationStatus) -> u8 {
    match status {
        MigrationStatus::Linked => 0,
        MigrationStatus::HardBlocked => 1,
        MigrationStatus::ExternalLink => 2,
        MigrationStatus::UwpReadOnly => 3,
        MigrationStatus::OtherDrive => 4,
        MigrationStatus::Ready => 5,
        MigrationStatus::Unlocated => 6,
    }
}

#[cfg(any(windows, test))]
fn status_sort_rank(c: &MigrationCandidate) -> u8 {
    match (c.status, c.risk_level) {
        (MigrationStatus::Ready, MigrationRiskLevel::Safe) => 0,
        (MigrationStatus::Ready, MigrationRiskLevel::Caution) => 1,
        (MigrationStatus::Ready, MigrationRiskLevel::HighRisk) => 2,
        (MigrationStatus::Linked, _) => 3,
        (MigrationStatus::OtherDrive, _) => 4,
        (MigrationStatus::ExternalLink, _) => 5,
        (MigrationStatus::UwpReadOnly, _) => 6,
        (MigrationStatus::Unlocated, _) => 7,
        (MigrationStatus::HardBlocked, _) => 8,
    }
}

#[cfg(any(windows, test))]
fn sort_candidates(items: &mut [MigrationCandidate]) {
    items.sort_by(|a, b| {
        let size_a = a.size_bytes.max(a.estimated_size_bytes);
        let size_b = b.size_bytes.max(b.estimated_size_bytes);
        status_sort_rank(a)
            .cmp(&status_sort_rank(b))
            .then_with(|| size_b.cmp(&size_a))
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
    });
}

/// Parses a raw UWP/MSIX package entry into a read-only [`MigrationCandidate`].
#[cfg(any(windows, test))]
pub(crate) fn parse_uwp_package_entry(raw: &RawUwpEntry) -> MigrationCandidate {
    let parts: Vec<&str> = raw.package_full_name.split('_').collect();
    let pkg_name = parts.first().copied().unwrap_or(&raw.package_full_name);
    let display_version = parts
        .get(1)
        .filter(|v| !v.trim().is_empty())
        .map(|v| (*v).to_string());

    let raw_display = raw.display_name.as_deref().map(str::trim).unwrap_or("");
    let is_resource_ref = raw_display.is_empty()
        || raw_display.starts_with("@{")
        || raw_display.to_ascii_lowercase().contains("ms-resource:");

    let name = if is_resource_ref {
        clean_uwp_package_name(pkg_name)
    } else {
        raw_display.to_string()
    };

    let pkg_lower = pkg_name.to_ascii_lowercase();
    let is_framework = [
        "microsoft.vclibs",
        "microsoft.net.native",
        "microsoft.ui.xaml",
        "microsoft.windowsappruntime",
        "microsoft.services.store",
        "microsoft.directx",
        "microsoft.advertising",
        "microsoft.winjs",
    ]
    .iter()
    .any(|prefix| pkg_lower.starts_with(prefix))
        || pkg_lower.ends_with(".framework");

    let display_path = raw
        .package_root_folder
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| clean_display_path(Path::new(s)))
        .unwrap_or_default();
    let drive_letter = if display_path.is_empty() {
        None
    } else {
        extract_windows_drive_letter(&display_path)
    };
    let id_key = if display_path.is_empty() {
        format!("uwp:{}", raw.package_full_name.to_ascii_lowercase())
    } else {
        display_path.clone()
    };

    MigrationCandidate {
        id: build_candidate_id(MigrationCategory::UserApp, &id_key),
        name,
        category: MigrationCategory::UserApp,
        source: MigrationSource::UwpPackage,
        status: MigrationStatus::UwpReadOnly,
        source_path: display_path,
        size_bytes: 0,
        estimated_size_bytes: 0,
        risk_level: MigrationRiskLevel::Safe,
        risk_reason: None,
        publisher: raw
            .publisher
            .clone()
            .filter(|s| !s.trim().is_empty() && !s.starts_with("CN=")),
        display_version,
        drive_letter,
        is_system_component: is_framework,
        requires_admin: false,
        already_migrated: false,
        block_reason: Some("商店应用（仅查看），不支持通过目录联接迁移".to_string()),
        warning_note: Some("请在 Windows「设置 → 应用 → 已安装的应用」中移动此商店应用".to_string()),
        suggested_target_subpath: build_suggested_subpath(pkg_name, Path::new(pkg_name)),
    }
}

#[cfg(any(windows, test))]
fn clean_uwp_package_name(pkg_name: &str) -> String {
    let trimmed = pkg_name.trim();
    for prefix in [
        "Microsoft.Windows.",
        "Microsoft.",
        "CanonicalGroupLimited.",
        "AppleInc.",
    ] {
        if let Some(rest) = trimmed
            .len()
            .checked_sub(prefix.len())
            .and_then(|_| trimmed.get(..prefix.len()))
            .filter(|head| head.eq_ignore_ascii_case(prefix))
            .map(|_| &trimmed[prefix.len()..])
        {
            if !rest.is_empty() {
                return rest.replace('.', " ");
            }
        }
    }
    trimmed.replace('.', " ")
}

/// Deduplicates and merges candidates from registry hives, UWP packages, and seed lists.
/// System components / patches (`is_system_component == true`) are strictly isolated from normal
/// software entries so a hotfix sharing the same install path never hijacks a normal app's name.
#[cfg(any(windows, test))]
pub(crate) fn merge_and_dedup_candidates(
    candidates: Vec<MigrationCandidate>,
) -> Vec<MigrationCandidate> {
    let mut by_path: HashMap<(bool, String), MigrationCandidate> = HashMap::new();
    let mut by_unlocated_key: HashMap<(bool, String), MigrationCandidate> = HashMap::new();

    for cand in candidates {
        let trimmed_path = cand.source_path.trim();
        if trimmed_path.is_empty() {
            let key = (
                cand.is_system_component,
                format!(
                    "{}|{}",
                    normalize_app_token(&cand.name),
                    cand.display_version
                        .as_deref()
                        .unwrap_or_default()
                        .trim()
                        .to_ascii_lowercase()
                ),
            );
            by_unlocated_key
                .entry(key)
                .and_modify(|existing| merge_candidate_into(existing, &cand))
                .or_insert(cand);
        } else {
            let key = (
                cand.is_system_component,
                normalize_comparable_path(Path::new(trimmed_path)),
            );
            by_path
                .entry(key)
                .and_modify(|existing| merge_candidate_into(existing, &cand))
                .or_insert(cand);
        }
    }

    let mut out: Vec<MigrationCandidate> = by_path
        .into_values()
        .chain(by_unlocated_key.into_values())
        .collect();
    sort_candidates(&mut out);
    out
}

#[cfg(any(windows, test))]
fn merge_candidate_into(dst: &mut MigrationCandidate, src: &MigrationCandidate) {
    // Prefer Registry source over seed for metadata completeness.
    let src_is_better_source = source_priority(src.source) < source_priority(dst.source);
    if src_is_better_source {
        dst.source = src.source;
        if !src.name.trim().is_empty() {
            dst.name = src.name.clone();
        }
    } else if dst.name.trim().is_empty() && !src.name.trim().is_empty() {
        dst.name = src.name.clone();
    } else if dst.name.contains(" (") && !src.name.contains(" (") && !src.name.trim().is_empty() {
        // Keep clean registry name over verbose seed label if both exist.
        dst.name = src.name.clone();
    }

    if dst.publisher.is_none() && src.publisher.is_some() {
        dst.publisher = src.publisher.clone();
    }
    if dst.display_version.is_none() && src.display_version.is_some() {
        dst.display_version = src.display_version.clone();
    }
    if dst.drive_letter.is_none() && src.drive_letter.is_some() {
        dst.drive_letter = src.drive_letter.clone();
    }
    if dst.warning_note.is_none() && src.warning_note.is_some() {
        dst.warning_note = src.warning_note.clone();
    }

    dst.estimated_size_bytes = dst.estimated_size_bytes.max(src.estimated_size_bytes);
    dst.size_bytes = dst.size_bytes.max(src.size_bytes);
    dst.requires_admin = dst.requires_admin || src.requires_admin;
    dst.already_migrated = dst.already_migrated || src.already_migrated;
    dst.is_system_component = dst.is_system_component && src.is_system_component;

    if risk_rank(src.risk_level) > risk_rank(dst.risk_level) {
        dst.risk_level = src.risk_level;
        dst.risk_reason = src.risk_reason.clone();
    } else if dst.risk_reason.is_none() && src.risk_reason.is_some() {
        dst.risk_reason = src.risk_reason.clone();
    }

    if status_merge_priority(src.status) < status_merge_priority(dst.status) {
        dst.status = src.status;
        if src.block_reason.is_some() {
            dst.block_reason = src.block_reason.clone();
        }
    } else if dst.block_reason.is_none() && src.block_reason.is_some() {
        dst.block_reason = src.block_reason.clone();
    }
}

#[cfg(any(windows, test))]
struct CandidateSeed {
    name: String,
    category: MigrationCategory,
    path: PathBuf,
    default_risk: MigrationRiskLevel,
    warning_note: Option<String>,
}

/// Fast metadata-only seed materialization (no recursive directory size crawl).
#[cfg(windows)]
fn materialize_seeds_fast(
    seeds: Vec<CandidateSeed>,
    ledger: &[MigrationRecord],
    service_paths: &[PathBuf],
    app_data_dir: &Path,
    sys_drive: &str,
) -> Vec<MigrationCandidate> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    for seed in seeds {
        if is_common_container_path(&seed.path)
            || is_protected_system_path(&seed.path)
            || is_self_or_appdata_overlap(&seed.path, app_data_dir)
        {
            continue;
        }
        let key = normalize_comparable_path(&seed.path);
        if !seen.insert(key) {
            continue;
        }

        let fs_path = to_fs_path(&seed.path);
        let Ok(meta) = fs::symlink_metadata(&fs_path) else {
            continue;
        };
        let is_reparse = is_symlink_or_reparse(&meta);
        if !meta.is_dir() && !is_reparse {
            continue;
        }

        let (already_migrated, ledger_block) = check_ledger_conflict(&seed.path, ledger);
        let requires_admin = path_requires_admin(&seed.path);
        let display_path = clean_display_path(&seed.path);
        let drive_letter = extract_windows_drive_letter(&display_path);
        let is_other_drive = drive_letter
            .as_deref()
            .is_some_and(|d| !d.eq_ignore_ascii_case(sys_drive));

        let has_service = has_service_binary_inside(&seed.path, service_paths);
        let (mut risk_level, mut risk_reason) =
            classify_migration_risk(&seed.name, None, &seed.path, has_service, false);
        if risk_rank(seed.default_risk) > risk_rank(risk_level) {
            risk_level = seed.default_risk;
            if risk_reason.is_none() {
                risk_reason = seed.warning_note.clone();
            }
        }

        let (status, size_bytes, block_reason) = if already_migrated {
            let bytes = find_exact_source_record(&seed.path, ledger)
                .map(|r| r.total_bytes)
                .unwrap_or(0);
            (MigrationStatus::Linked, bytes, None)
        } else if is_reparse {
            (
                MigrationStatus::ExternalLink,
                0,
                Some(EXTERNAL_LINK_BLOCK_REASON.to_string()),
            )
        } else if let Some(reason) = ledger_block {
            (MigrationStatus::HardBlocked, 0, Some(reason))
        } else if is_other_drive {
            (MigrationStatus::OtherDrive, 0, None)
        } else {
            (MigrationStatus::Ready, 0, None)
        };

        out.push(MigrationCandidate {
            id: build_candidate_id(seed.category, &display_path),
            name: seed.name.clone(),
            category: seed.category,
            source: MigrationSource::DevCacheSeed,
            status,
            source_path: display_path,
            size_bytes,
            estimated_size_bytes: size_bytes,
            risk_level,
            risk_reason,
            publisher: None,
            display_version: None,
            drive_letter,
            is_system_component: false,
            requires_admin,
            already_migrated,
            block_reason,
            warning_note: seed.warning_note,
            suggested_target_subpath: build_suggested_subpath(&seed.name, &seed.path),
        });
    }

    out
}

#[cfg(test)]
fn materialize_seeds(
    seeds: Vec<CandidateSeed>,
    ledger: &[MigrationRecord],
    service_paths: &[PathBuf],
    app_data_dir: &Path,
    min_bytes: u64,
) -> Vec<MigrationCandidate> {
    let mut deduped: Vec<CandidateSeed> = Vec::new();
    let mut seen = HashSet::new();
    for seed in seeds {
        if is_common_container_path(&seed.path)
            || is_protected_system_path(&seed.path)
            || is_self_or_appdata_overlap(&seed.path, app_data_dir)
        {
            continue;
        }
        let key = normalize_comparable_path(&seed.path);
        if seen.insert(key) {
            deduped.push(seed);
        }
    }

    let mut out: Vec<MigrationCandidate> = deduped
        .into_iter()
        .filter_map(|seed| {
            let fs_path = to_fs_path(&seed.path);
            let meta = fs::symlink_metadata(&fs_path).ok()?;
            let is_reparse = is_symlink_or_reparse(&meta);
            if !meta.is_dir() && !is_reparse {
                return None;
            }

            let (already_migrated, ledger_block) = check_ledger_conflict(&seed.path, ledger);
            let requires_admin = path_requires_admin(&seed.path);
            let display_path = clean_display_path(&seed.path);
            let drive_letter = extract_windows_drive_letter(&display_path);

            let (size_bytes, status, risk_level, risk_reason, block_reason) = if already_migrated {
                let bytes = find_exact_source_record(&seed.path, ledger)
                    .map(|r| r.total_bytes)
                    .unwrap_or(0);
                (
                    bytes,
                    MigrationStatus::Linked,
                    MigrationRiskLevel::Safe,
                    None,
                    None,
                )
            } else if is_reparse {
                (
                    0,
                    MigrationStatus::ExternalLink,
                    MigrationRiskLevel::Safe,
                    None,
                    Some(EXTERNAL_LINK_BLOCK_REASON.to_string()),
                )
            } else {
                let size = compute_dir_size_readonly(&fs_path);
                if size < min_bytes {
                    return None;
                }
                if let Some(reason) = ledger_block {
                    (
                        size,
                        MigrationStatus::HardBlocked,
                        MigrationRiskLevel::HighRisk,
                        Some(reason.clone()),
                        Some(reason),
                    )
                } else {
                    let has_service = has_service_binary_inside(&seed.path, service_paths);
                    let (mut risk, mut reason) =
                        classify_migration_risk(&seed.name, None, &seed.path, has_service, false);
                    if risk_rank(seed.default_risk) > risk_rank(risk) {
                        risk = seed.default_risk;
                        if reason.is_none() {
                            reason = seed.warning_note.clone();
                        }
                    }
                    (size, MigrationStatus::Ready, risk, reason, None)
                }
            };

            Some(MigrationCandidate {
                id: build_candidate_id(seed.category, &display_path),
                name: seed.name.clone(),
                category: seed.category,
                source: MigrationSource::DevCacheSeed,
                status,
                source_path: display_path,
                size_bytes,
                estimated_size_bytes: size_bytes,
                risk_level,
                risk_reason,
                publisher: None,
                display_version: None,
                drive_letter,
                is_system_component: false,
                requires_admin,
                already_migrated,
                block_reason,
                warning_note: seed.warning_note,
                suggested_target_subpath: build_suggested_subpath(&seed.name, &seed.path),
            })
        })
        .collect();

    sort_candidates(&mut out);
    out
}

/// Expands WeChat's `FileSavePath` convention (`MyDocument:` -> `<Documents>\WeChat Files`).
#[cfg(any(windows, test))]
pub(crate) fn expand_wechat_save_path(raw: &str, documents_dir: &Path) -> Option<PathBuf> {
    let trimmed = raw.trim().trim_matches('"');
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.eq_ignore_ascii_case("MyDocument:") {
        return Some(join_preserving_path_style(documents_dir, "WeChat Files"));
    }
    if let Some(tail) = trimmed
        .strip_prefix("MyDocument:")
        .or_else(|| trimmed.strip_prefix("mydocument:"))
    {
        let rel = tail.trim_start_matches(['\\', '/']);
        if rel.is_empty() {
            return Some(join_preserving_path_style(documents_dir, "WeChat Files"));
        }
        return Some(join_preserving_path_style(documents_dir, rel));
    }

    let base = PathBuf::from(trimmed);
    let nested = join_preserving_path_style(&base, "WeChat Files");
    if nested.is_dir() {
        Some(nested)
    } else {
        Some(base)
    }
}

#[cfg(any(windows, test))]
fn join_preserving_path_style(base: &Path, child: &str) -> PathBuf {
    let base_str = base.to_string_lossy();
    let bytes = base_str.as_bytes();
    let is_win = (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
        || base_str.contains('\\');
    if is_win {
        let base_clean = base_str.trim_end_matches(['\\', '/']);
        let child_clean = child.trim_start_matches(['\\', '/']).replace('/', r"\");
        PathBuf::from(format!(r"{base_clean}\{child_clean}"))
    } else {
        base.join(child)
    }
}

#[cfg(windows)]
mod windows_platform {
    use std::ffi::OsStr;
    use std::fs;
    use std::os::windows::ffi::OsStrExt;
    use std::path::PathBuf;

    use windows_sys::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
    use windows_sys::Win32::Storage::FileSystem::{
        GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW,
    };
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER,
        HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_DWORD, REG_EXPAND_SZ,
        REG_SZ,
    };

    use super::{
        expand_wechat_save_path, extract_executable_path, CandidateSeed, DriveInfo,
        MigrationCategory, MigrationRiskLevel, MigrationSource, RawUninstallEntry, RawUwpEntry,
    };

    const DRIVE_FIXED: u32 = 3;

    struct RegKeyGuard(HKEY);

    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = RegCloseKey(self.0);
                }
            }
        }
    }

    fn to_wide_null(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    fn from_wide_null(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    }

    fn open_reg_key(root: HKEY, subkey: &str, access: u32) -> Option<RegKeyGuard> {
        let wide_sub = to_wide_null(OsStr::new(subkey));
        let mut hkey: HKEY = std::ptr::null_mut();
        let rc = unsafe { RegOpenKeyExW(root, wide_sub.as_ptr(), 0, access, &mut hkey) };
        if rc == ERROR_SUCCESS && !hkey.is_null() {
            Some(RegKeyGuard(hkey))
        } else {
            None
        }
    }

    fn query_reg_string(hkey: HKEY, value_name: &str) -> Option<String> {
        let wide_name = to_wide_null(OsStr::new(value_name));
        let mut val_type: u32 = 0;
        let mut byte_len: u32 = 0;
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
                wide_name.as_ptr(),
                std::ptr::null(),
                &mut val_type,
                std::ptr::null_mut(),
                &mut byte_len,
            )
        };
        if rc != ERROR_SUCCESS || byte_len == 0 || (val_type != REG_SZ && val_type != REG_EXPAND_SZ)
        {
            return None;
        }

        let u16_len = (byte_len as usize).div_ceil(2);
        let mut buf = vec![0u16; u16_len];
        let mut actual_bytes = (buf.len() * 2) as u32;
        let rc2 = unsafe {
            RegQueryValueExW(
                hkey,
                wide_name.as_ptr(),
                std::ptr::null(),
                &mut val_type,
                buf.as_mut_ptr() as *mut u8,
                &mut actual_bytes,
            )
        };
        if rc2 != ERROR_SUCCESS {
            return None;
        }
        let s = from_wide_null(&buf);
        let trimmed = s.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    }

    fn query_reg_dword(hkey: HKEY, value_name: &str) -> Option<u32> {
        let wide_name = to_wide_null(OsStr::new(value_name));
        let mut val_type: u32 = 0;
        let mut data: u32 = 0;
        let mut byte_len: u32 = 4;
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
                wide_name.as_ptr(),
                std::ptr::null(),
                &mut val_type,
                (&mut data as *mut u32) as *mut u8,
                &mut byte_len,
            )
        };
        if rc == ERROR_SUCCESS && val_type == REG_DWORD {
            Some(data)
        } else {
            None
        }
    }

    fn enum_subkey_names(hkey: HKEY) -> Vec<String> {
        let mut names = Vec::new();
        let mut index = 0u32;
        let mut buf = [0u16; 512];

        loop {
            let mut len = buf.len() as u32;
            let rc = unsafe {
                RegEnumKeyExW(
                    hkey,
                    index,
                    buf.as_mut_ptr(),
                    &mut len,
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if rc == ERROR_NO_MORE_ITEMS {
                break;
            }
            if rc == ERROR_SUCCESS && len > 0 {
                names.push(String::from_utf16_lossy(&buf[..len as usize]));
            }
            index = index.saturating_add(1);
            if index > 50_000 {
                break;
            }
        }
        names
    }

    pub(super) fn list_fixed_ntfs_drives() -> Vec<DriveInfo> {
        let mask = unsafe { GetLogicalDrives() };
        let mut drives = Vec::new();

        for bit in 0..26u32 {
            if (mask & (1u32 << bit)) == 0 {
                continue;
            }
            let letter = (b'A' + bit as u8) as char;
            let root = format!(r"{letter}:\");
            let wide_root = to_wide_null(OsStr::new(&root));

            let drive_type = unsafe { GetDriveTypeW(wide_root.as_ptr()) };
            if drive_type != DRIVE_FIXED {
                continue;
            }

            let mut label_buf = [0u16; 128];
            let mut fs_buf = [0u16; 64];
            let vol_ok = unsafe {
                GetVolumeInformationW(
                    wide_root.as_ptr(),
                    label_buf.as_mut_ptr(),
                    label_buf.len() as u32,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    fs_buf.as_mut_ptr(),
                    fs_buf.len() as u32,
                )
            };
            if vol_ok == 0 {
                continue;
            }

            let filesystem = from_wide_null(&fs_buf);
            if !filesystem.eq_ignore_ascii_case("NTFS") {
                continue;
            }

            let mut free_bytes = 0u64;
            let mut total_bytes = 0u64;
            let space_ok = unsafe {
                GetDiskFreeSpaceExW(
                    wide_root.as_ptr(),
                    &mut free_bytes,
                    &mut total_bytes,
                    std::ptr::null_mut(),
                )
            };
            if space_ok == 0 {
                continue;
            }

            drives.push(DriveInfo {
                drive_letter: format!("{letter}:"),
                root_path: root,
                label: from_wide_null(&label_buf),
                filesystem,
                total_bytes,
                free_bytes,
            });
        }

        drives
    }

    fn user_profile_dir() -> Option<PathBuf> {
        std::env::var_os("USERPROFILE")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    }

    fn user_documents_dir() -> Option<PathBuf> {
        if let Some(key) = open_reg_key(
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
            KEY_READ,
        ) {
            if let Some(raw) = query_reg_string(key.0, "Personal") {
                let expanded = super::expand_env_vars(&raw);
                let path = PathBuf::from(expanded);
                if path.is_dir() {
                    return Some(path);
                }
            }
        }
        user_profile_dir().map(|home| home.join("Documents"))
    }

    pub(super) fn collect_common_seeds() -> Vec<CandidateSeed> {
        let mut seeds = Vec::new();
        let mut push = |name: &str, category, path: PathBuf, default_risk, note: Option<&str>| {
            seeds.push(CandidateSeed {
                name: name.into(),
                category,
                path,
                default_risk,
                warning_note: note.map(Into::into),
            });
        };
        let docs = user_documents_dir();
        let local_app_data = std::env::var_os("LOCALAPPDATA")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let roaming_app_data = std::env::var_os("APPDATA")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        const WECHAT_NOTE: Option<&str> = Some("迁移前请先完全退出微信客户端");
        const QQ_NOTE: Option<&str> = Some("迁移前请先完全退出 QQ 客户端");
        const FEISHU_NOTE: Option<&str> = Some("迁移前请先完全退出飞书客户端");
        const DING_NOTE: Option<&str> = Some("迁移前请先完全退出钉钉客户端");

        // 1. WeChat (Registry FileSavePath -> global config -> defaults), QQ / QQNT, and WXWork.
        if let Some(ref docs_dir) = docs {
            if let Some(key) = open_reg_key(HKEY_CURRENT_USER, r"Software\Tencent\WeChat", KEY_READ)
            {
                if let Some(p) = query_reg_string(key.0, "FileSavePath")
                    .and_then(|r| expand_wechat_save_path(&r, docs_dir))
                {
                    push(
                        "微信数据目录 (WeChat Files)",
                        MigrationCategory::Social,
                        p,
                        MigrationRiskLevel::Safe,
                        WECHAT_NOTE,
                    );
                }
            }
            if let Some(ref roaming) = roaming_app_data {
                let cfg = roaming
                    .join("Tencent")
                    .join("WeChat")
                    .join("All Users")
                    .join("config")
                    .join("3ebffe94.ini");
                if let Some(p) = fs::read_to_string(&cfg)
                    .ok()
                    .and_then(|c| expand_wechat_save_path(&c, docs_dir))
                {
                    push(
                        "微信数据目录 (WeChat Files)",
                        MigrationCategory::Social,
                        p,
                        MigrationRiskLevel::Safe,
                        WECHAT_NOTE,
                    );
                }
            }
            for (name, rel, note) in [
                ("微信数据目录 (WeChat Files)", "WeChat Files", WECHAT_NOTE),
                (
                    "微信 4.x 数据目录 (xwechat_files)",
                    "xwechat_files",
                    WECHAT_NOTE,
                ),
                (
                    "QQ / QQNT 数据目录 (Tencent Files)",
                    "Tencent Files",
                    QQ_NOTE,
                ),
                (
                    "企业微信数据目录 (WXWork)",
                    "WXWork",
                    Some("迁移前请先完全退出企业微信客户端"),
                ),
            ] {
                push(
                    name,
                    MigrationCategory::Social,
                    docs_dir.join(rel),
                    MigrationRiskLevel::Safe,
                    note,
                );
            }
        }

        // 2. QQ UserDataInfo.ini custom save path probe.
        if let Some(public_dir) = std::env::var_os("PUBLIC").filter(|v| !v.is_empty()) {
            let qq_ini = PathBuf::from(public_dir)
                .join("Documents")
                .join("Tencent")
                .join("QQ")
                .join("UserDataInfo.ini");
            if let Ok(content) = fs::read_to_string(&qq_ini) {
                for line in content.lines() {
                    if let Some((k, v)) = line.split_once('=') {
                        let val = v.trim();
                        if k.trim().eq_ignore_ascii_case("UserDataSavePath")
                            && !val.is_empty()
                            && !val.eq_ignore_ascii_case("default")
                        {
                            push(
                                "QQ 自定义数据目录",
                                MigrationCategory::Social,
                                PathBuf::from(val),
                                MigrationRiskLevel::Safe,
                                QQ_NOTE,
                            );
                        }
                    }
                }
            }
        }

        // 3. DingTalk, Feishu / Lark, and user-level apps under %LOCALAPPDATA%\Programs.
        if let Some(ref local) = local_app_data {
            for (name, rel, note) in [
                ("钉钉数据目录 (DingTalk)", "DingTalk", DING_NOTE),
                ("飞书数据目录 (Feishu)", "Feishu", FEISHU_NOTE),
                ("飞书国际版数据目录 (Lark)", "Lark", FEISHU_NOTE),
            ] {
                push(
                    name,
                    MigrationCategory::Social,
                    local.join(rel),
                    MigrationRiskLevel::Safe,
                    note,
                );
            }
            if let Ok(entries) = fs::read_dir(local.join("Programs")) {
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().to_string();
                    if !name.trim().is_empty()
                        && !name.eq_ignore_ascii_case("common")
                        && !name.eq_ignore_ascii_case("reposlim")
                    {
                        push(
                            &name,
                            MigrationCategory::UserApp,
                            entry.path(),
                            MigrationRiskLevel::Safe,
                            None,
                        );
                    }
                }
            }
        }

        if let Some(ref roaming) = roaming_app_data {
            push(
                "飞书缓存与数据 (LarkShell)",
                MigrationCategory::Social,
                roaming.join("LarkShell"),
                MigrationRiskLevel::Safe,
                FEISHU_NOTE,
            );
            push(
                "钉钉配置与数据 (DingTalk)",
                MigrationCategory::Social,
                roaming.join("DingTalk"),
                MigrationRiskLevel::Safe,
                DING_NOTE,
            );
        }

        // 4. Steam & Epic default game libraries (Caution).
        let mut steam_paths = vec![
            PathBuf::from(r"C:\Program Files (x86)\Steam\steamapps"),
            PathBuf::from(r"C:\Program Files\Steam\steamapps"),
        ];
        if let Some(key) = open_reg_key(HKEY_CURRENT_USER, r"Software\Valve\Steam", KEY_READ) {
            if let Some(steam_root) = query_reg_string(key.0, "SteamPath") {
                steam_paths.push(PathBuf::from(steam_root.replace('/', r"\")).join("steamapps"));
            }
        }
        for path in steam_paths {
            push(
                "Steam 游戏库 (steamapps)",
                MigrationCategory::UserApp,
                path,
                MigrationRiskLevel::Caution,
                Some("游戏本体亦可优先使用 Steam 原生「移动安装文件夹」功能"),
            );
        }
        for epic_path in [
            r"C:\Program Files\Epic Games",
            r"C:\Program Files (x86)\Epic Games",
        ] {
            push(
                "Epic Games 游戏库",
                MigrationCategory::UserApp,
                PathBuf::from(epic_path),
                MigrationRiskLevel::Caution,
                Some("游戏本体亦可优先使用 Epic Games 启动器原生迁移方式"),
            );
        }
        seeds
    }

    pub(super) fn collect_dev_cache_seeds() -> Vec<CandidateSeed> {
        let mut seeds = Vec::new();
        let mut push_all = |base: Option<PathBuf>, table: &[(&str, &[&str], Option<&str>)]| {
            let Some(ref root) = base else { return };
            for (name, parts, note) in table {
                let mut path = root.clone();
                for part in *parts {
                    path.push(part);
                }
                seeds.push(CandidateSeed {
                    name: (*name).into(),
                    category: MigrationCategory::DevCache,
                    path,
                    default_risk: MigrationRiskLevel::Safe,
                    warning_note: note.map(Into::into),
                });
            }
        };

        push_all(
            user_profile_dir(),
            &[
                ("Rust Cargo 缓存 (.cargo)", &[".cargo"], None),
                ("Rustup 工具链 (.rustup)", &[".rustup"], None),
                ("Gradle 缓存 (.gradle)", &[".gradle"], None),
                ("Maven 本地仓库 (.m2)", &[".m2"], None),
                ("Bun 全局缓存 (.bun)", &[".bun"], None),
                ("Conda 环境与缓存 (.conda)", &[".conda"], None),
                ("Anaconda3 环境", &["anaconda3"], None),
                ("Miniconda3 环境", &["miniconda3"], None),
                (
                    "Ollama 模型目录 (.ollama)",
                    &[".ollama"],
                    Some("迁移前请先停止 Ollama 服务"),
                ),
                ("HuggingFace 模型缓存", &[".cache", "huggingface"], None),
                (
                    "Android 模拟器镜像 (.android/avd)",
                    &[".android", "avd"],
                    Some("迁移前请先关闭 Android 模拟器"),
                ),
                (
                    "VS Code 插件目录 (.vscode/extensions)",
                    &[".vscode", "extensions"],
                    Some("迁移前请先关闭 VS Code"),
                ),
            ],
        );
        push_all(
            std::env::var_os("LOCALAPPDATA")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from),
            &[
                ("npm 全局缓存 (npm-cache)", &["npm-cache"], None),
                ("pnpm 全局存储 (pnpm/store)", &["pnpm", "store"], None),
                ("pnpm 全局存储 (pnpm-store)", &["pnpm-store"], None),
                ("Yarn 全局缓存", &["Yarn", "Cache"], None),
                ("pip 下载缓存", &["pip", "Cache"], None),
                ("uv 包缓存", &["uv", "cache"], None),
                ("Anaconda3 环境", &["anaconda3"], None),
                ("Miniconda3 环境", &["miniconda3"], None),
                (
                    "Android SDK",
                    &["Android", "Sdk"],
                    Some("迁移前请先关闭 Android Studio 及 adb 进程"),
                ),
                (
                    "JetBrains IDE 缓存",
                    &["JetBrains"],
                    Some("迁移前请先关闭所有 JetBrains IDE"),
                ),
            ],
        );
        push_all(
            std::env::var_os("APPDATA")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from),
            &[
                ("npm 全局缓存 (Roaming/npm-cache)", &["npm-cache"], None),
                (
                    "VS Code 缓存 (Code/Cache)",
                    &["Code", "Cache"],
                    Some("迁移前请先关闭 VS Code"),
                ),
                (
                    "VS Code 编译缓存 (Code/CachedData)",
                    &["Code", "CachedData"],
                    Some("迁移前请先关闭 VS Code"),
                ),
            ],
        );
        seeds
    }

    pub(super) fn read_uninstall_registry_entries() -> Vec<RawUninstallEntry> {
        let hives: &[(HKEY, &str, u32, MigrationSource)] = &[
            (
                HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                KEY_READ | KEY_WOW64_64KEY,
                MigrationSource::RegistryHklm64,
            ),
            (
                HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                KEY_READ | KEY_WOW64_32KEY,
                MigrationSource::RegistryHklm32,
            ),
            (
                HKEY_CURRENT_USER,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                KEY_READ,
                MigrationSource::RegistryHkcu,
            ),
        ];

        let mut entries = Vec::new();
        let mut _skipped_subkeys = 0usize;
        for &(root, subkey, access, source) in hives {
            let Some(parent_key) = open_reg_key(root, subkey, access) else {
                _skipped_subkeys = _skipped_subkeys.saturating_add(1);
                continue;
            };
            for child_name in enum_subkey_names(parent_key.0) {
                let Some(child_key) = open_reg_key(parent_key.0, &child_name, access) else {
                    _skipped_subkeys = _skipped_subkeys.saturating_add(1);
                    continue;
                };
                let Some(display_name) = query_reg_string(child_key.0, "DisplayName") else {
                    continue;
                };
                let display_version = query_reg_string(child_key.0, "DisplayVersion");
                let publisher = query_reg_string(child_key.0, "Publisher");
                let install_location = query_reg_string(child_key.0, "InstallLocation");
                let display_icon = query_reg_string(child_key.0, "DisplayIcon");
                let uninstall_string = query_reg_string(child_key.0, "UninstallString");
                let estimated_size_bytes = query_reg_dword(child_key.0, "EstimatedSize")
                    .map(|kb| (kb as u64).saturating_mul(1024))
                    .unwrap_or(0);
                let system_component = query_reg_dword(child_key.0, "SystemComponent") == Some(1);
                let parent_key_name = query_reg_string(child_key.0, "ParentKeyName");
                let release_type = query_reg_string(child_key.0, "ReleaseType");

                entries.push(RawUninstallEntry {
                    source,
                    display_name,
                    display_version,
                    publisher,
                    install_location,
                    display_icon,
                    uninstall_string,
                    estimated_size_bytes,
                    system_component,
                    parent_key_name,
                    release_type,
                });
            }
        }

        entries
    }

    pub(super) fn read_uwp_repository_entries() -> Vec<RawUwpEntry> {
        let mut entries = Vec::new();
        let mut _skipped_subkeys = 0usize;
        let Some(packages_key) = open_reg_key(
            HKEY_CURRENT_USER,
            r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages",
            KEY_READ,
        ) else {
            return entries;
        };

        for package_full_name in enum_subkey_names(packages_key.0) {
            let Some(pkg_key) = open_reg_key(packages_key.0, &package_full_name, KEY_READ) else {
                _skipped_subkeys = _skipped_subkeys.saturating_add(1);
                continue;
            };
            let display_name = query_reg_string(pkg_key.0, "DisplayName");
            let package_root_folder = query_reg_string(pkg_key.0, "PackageRootFolder");
            let publisher = query_reg_string(pkg_key.0, "Publisher");

            entries.push(RawUwpEntry {
                package_full_name,
                display_name,
                publisher,
                package_root_folder,
            });
        }

        entries
    }

    pub(super) fn read_windows_service_image_paths() -> Vec<PathBuf> {
        let mut paths = Vec::new();
        let Some(services_key) = open_reg_key(
            HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Services",
            KEY_READ | KEY_WOW64_64KEY,
        ) else {
            return paths;
        };

        for svc_name in enum_subkey_names(services_key.0) {
            let Some(svc_key) = open_reg_key(services_key.0, &svc_name, KEY_READ | KEY_WOW64_64KEY)
            else {
                continue;
            };
            if let Some(raw_image) = query_reg_string(svc_key.0, "ImagePath") {
                if let Some(exe_path) = extract_executable_path(&raw_image) {
                    paths.push(exe_path);
                }
            }
        }

        paths
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_record(source: &str, target: &str) -> MigrationRecord {
        MigrationRecord {
            id: "rec-1".to_string(),
            app_name: "Sample".to_string(),
            source_path: source.to_string(),
            target_path: target.to_string(),
            total_bytes: 50 * 1024 * 1024,
            total_files: 100,
            migrated_at: 1_700_000_000_000,
            requires_admin: false,
        }
    }

    fn make_entry(
        display_name: &str,
        publisher: Option<&str>,
        install_location: Option<&str>,
        display_icon: Option<&str>,
        uninstall_string: Option<&str>,
        system_component: bool,
    ) -> RawUninstallEntry {
        RawUninstallEntry {
            source: MigrationSource::RegistryHklm64,
            display_name: display_name.to_string(),
            display_version: None,
            publisher: publisher.map(str::to_string),
            install_location: install_location.map(str::to_string),
            display_icon: display_icon.map(str::to_string),
            uninstall_string: uninstall_string.map(str::to_string),
            estimated_size_bytes: 0,
            system_component,
            parent_key_name: None,
            release_type: None,
        }
    }

    #[test]
    fn rejects_ambiguous_subdirs_derived_from_display_icon_or_uninstall_string() {
        let bin_res = resolve_uninstall_install_dir(
            None,
            Some(r#""C:\Program Files\MyTool\bin\mytool.exe",0"#),
            None,
        );
        assert!(
            matches!(bin_res, ResolvedInstallDir::AmbiguousSubdir(_)),
            "expected AmbiguousSubdir for bin/, got {bin_res:?}"
        );

        let uninst_res = resolve_uninstall_install_dir(
            None,
            None,
            Some(r#""C:\Program Files\OtherApp\uninst\unins000.exe" /SILENT"#),
        );
        assert!(
            matches!(uninst_res, ResolvedInstallDir::AmbiguousSubdir(_)),
            "expected AmbiguousSubdir for uninst/, got {uninst_res:?}"
        );

        let evaluated = evaluate_uninstall_entries(
            vec![make_entry(
                "AmbiguousTool",
                Some("Acme"),
                None,
                Some(r"C:\Program Files\AmbiguousTool\bin\tool.exe,0"),
                None,
                false,
            )],
            &[],
            &[],
        );
        assert_eq!(evaluated.len(), 1);
        assert_eq!(evaluated[0].risk_level, MigrationRiskLevel::HighRisk);
        assert!(
            evaluated[0]
                .risk_reason
                .as_deref()
                .unwrap_or_default()
                .contains("目录结构不明确"),
            "unexpected reason: {:?}",
            evaluated[0].risk_reason
        );

        // Common container path must become Unlocated (never silently dropped).
        let container_res = resolve_uninstall_install_dir(Some(r"C:\Program Files"), None, None);
        assert_eq!(container_res, ResolvedInstallDir::Unlocated);
    }

    #[test]
    fn blocks_multi_app_shared_directory_collision() {
        let entries = vec![
            make_entry(
                "Alpha Studio",
                Some("Alpha Corp"),
                Some(r"C:\Program Files\SharedSuite"),
                None,
                None,
                false,
            ),
            make_entry(
                "Beta Toolkit",
                Some("Beta LLC"),
                Some(r"C:\Program Files\SharedSuite\"),
                None,
                None,
                false,
            ),
        ];

        let evaluated = evaluate_uninstall_entries(entries, &[], &[]);
        assert_eq!(evaluated.len(), 1);
        assert_eq!(evaluated[0].risk_level, MigrationRiskLevel::HighRisk);
        assert!(
            evaluated[0]
                .risk_reason
                .as_deref()
                .unwrap_or_default()
                .contains("多软件共享目录"),
            "expected shared directory conflict reason, got {:?}",
            evaluated[0].risk_reason
        );
    }

    #[test]
    fn blocks_apps_containing_registered_windows_service_binaries() {
        let entries = vec![make_entry(
            "MyDbServer",
            Some("DbVendor"),
            Some(r"C:\Program Files\MyDbServer"),
            None,
            None,
            false,
        )];
        let service_paths = vec![PathBuf::from(
            r"C:\Program Files\MyDbServer\bin\dbservice.exe",
        )];

        let evaluated = evaluate_uninstall_entries(entries, &service_paths, &[]);
        assert_eq!(evaluated.len(), 1);
        assert_eq!(evaluated[0].risk_level, MigrationRiskLevel::HighRisk);
        assert!(
            evaluated[0]
                .risk_reason
                .as_deref()
                .unwrap_or_default()
                .contains("常驻 Windows 系统服务"),
            "expected service risk reason, got {:?}",
            evaluated[0].risk_reason
        );
    }

    #[test]
    fn blocks_uwp_system_components_antivirus_and_anticheat() {
        let entries = vec![
            make_entry(
                "Store App",
                Some("Microsoft"),
                Some(r"C:\Program Files\WindowsApps\Contoso.App_1.0"),
                None,
                None,
                false,
            ),
            make_entry(
                "Core Component",
                Some("Microsoft"),
                Some(r"C:\Program Files\CoreComponent"),
                None,
                None,
                true,
            ),
            make_entry(
                "Huorong Internet Security",
                Some("Huorong"),
                Some(r"C:\Program Files\Huorong\Sysdiag"),
                None,
                None,
                false,
            ),
            make_entry(
                "Riot Vanguard",
                Some("Riot Games"),
                Some(r"C:\Program Files\Riot Vanguard"),
                None,
                None,
                false,
            ),
        ];

        let evaluated = evaluate_uninstall_entries(entries, &[], &[]);
        assert_eq!(evaluated.len(), 4);

        let store = evaluated.iter().find(|i| i.name == "Store App").unwrap();
        assert_eq!(store.status, MigrationStatus::UwpReadOnly);

        let sys_comp = evaluated.iter().find(|i| i.name == "Core Component").unwrap();
        assert!(sys_comp.is_system_component);

        let huorong = evaluated
            .iter()
            .find(|i| i.name == "Huorong Internet Security")
            .unwrap();
        assert_eq!(huorong.risk_level, MigrationRiskLevel::HighRisk);

        let vanguard = evaluated.iter().find(|i| i.name == "Riot Vanguard").unwrap();
        assert_eq!(vanguard.risk_level, MigrationRiskLevel::HighRisk);
    }

    #[test]
    fn ledger_conflict_marks_exact_match_as_migrated_and_blocks_parent_child_nesting() {
        let ledger = vec![sample_record(
            r"C:\Users\Alice\Documents\WeChat Files",
            r"D:\RepoSlim_Migrated\WeChat Files",
        )];

        // Exact source match -> already_migrated = true, not blocked.
        let (exact_migrated, exact_block) =
            check_ledger_conflict(Path::new(r"C:\Users\Alice\Documents\WeChat Files"), &ledger);
        assert!(exact_migrated);
        assert!(exact_block.is_none());

        // Child of migrated source -> blocked (anti-nesting).
        let (child_migrated, child_block) = check_ledger_conflict(
            Path::new(r"C:\Users\Alice\Documents\WeChat Files\wxid_123"),
            &ledger,
        );
        assert!(!child_migrated);
        assert!(child_block
            .as_deref()
            .unwrap_or_default()
            .contains("禁止嵌套迁移"));

        // Parent of migrated source -> blocked (anti-nesting).
        let (parent_migrated, parent_block) =
            check_ledger_conflict(Path::new(r"C:\Users\Alice\Documents"), &ledger);
        assert!(!parent_migrated);
        assert!(parent_block
            .as_deref()
            .unwrap_or_default()
            .contains("禁止嵌套迁移"));

        // Exact target match -> blocked.
        let (target_migrated, target_block) =
            check_ledger_conflict(Path::new(r"D:\RepoSlim_Migrated\WeChat Files"), &ledger);
        assert!(!target_migrated);
        assert!(target_block.is_some());

        // Unrelated directory -> allowed.
        let (other_migrated, other_block) = check_ledger_conflict(
            Path::new(r"C:\Users\Alice\Documents\Tencent Files"),
            &ledger,
        );
        assert!(!other_migrated);
        assert!(other_block.is_none());
    }

    #[test]
    fn expands_wechat_mydocument_prefix_correctly() {
        let docs = Path::new(r"C:\Users\Alice\Documents");
        assert_eq!(
            expand_wechat_save_path("MyDocument:", docs),
            Some(PathBuf::from(r"C:\Users\Alice\Documents\WeChat Files"))
        );
        assert_eq!(
            expand_wechat_save_path(r"MyDocument:\CustomWeChat", docs),
            Some(PathBuf::from(r"C:\Users\Alice\Documents\CustomWeChat"))
        );
    }

    #[test]
    fn blocks_sandboxed_chromium_browsers_chrome_and_edge() {
        let entries = vec![
            make_entry(
                "Google Chrome",
                Some("Google LLC"),
                Some(r"C:\Program Files\Google\Chrome\Application"),
                None,
                None,
                false,
            ),
            make_entry(
                "Microsoft Edge",
                Some("Microsoft Corporation"),
                Some(r"C:\Program Files (x86)\Microsoft\Edge\Application"),
                None,
                None,
                false,
            ),
            make_entry(
                "Brave",
                Some("Brave Software Inc"),
                Some(r"C:\Program Files\BraveSoftware\Brave-Browser\Application"),
                None,
                None,
                false,
            ),
            make_entry(
                "Opera Stable 112.0",
                Some("Opera Software"),
                Some(r"C:\Program Files\Opera"),
                None,
                None,
                false,
            ),
        ];

        let evaluated = evaluate_uninstall_entries(entries, &[], &[]);
        assert_eq!(evaluated.len(), 4);
        for item in &evaluated {
            assert_eq!(
                item.risk_level,
                MigrationRiskLevel::HighRisk,
                "expected browser {} to be HighRisk",
                item.name
            );
            assert!(
                item.risk_reason
                    .as_deref()
                    .unwrap_or_default()
                    .contains("浏览器本体依赖严格沙盒权限与自动更新"),
                "unexpected risk reason for {}: {:?}",
                item.name,
                item.risk_reason
            );
        }
    }

    #[test]
    fn browser_segment_and_eset_boundary_rules_block_exact_hits_without_false_positives() {
        // EdgeWebView and Chrome Beta WITHOUT trailing slash must be blocked.
        assert!(match_high_risk_security_reason(
            "WebView Runtime",
            None,
            Path::new(r"C:\Program Files (x86)\Microsoft\EdgeWebView"),
        )
        .is_some());
        assert!(match_high_risk_security_reason(
            "Beta Browser",
            None,
            Path::new(r"C:\Program Files\Google\Chrome Beta"),
        )
        .is_some());

        // ESET on word/segment boundary must be blocked.
        assert!(match_high_risk_security_reason(
            "ESET Endpoint Security",
            None,
            Path::new(r"C:\Program Files\ESET\ESET Security"),
        )
        .is_some());

        // Operator, brave-browser-v2, Preset/Reset/Charset must NOT be falsely blocked.
        assert!(match_high_risk_security_reason(
            "Operator",
            None,
            Path::new(r"C:\Users\Alice\AppData\Local\Programs\Operator"),
        )
        .is_none());
        assert!(match_high_risk_security_reason(
            "Custom Fork",
            None,
            Path::new(r"C:\Program Files\BraveSoftware\brave-browser-v2"),
        )
        .is_none());
        assert!(match_high_risk_security_reason(
            "Preset Manager",
            Some("Reset Audio Labs"),
            Path::new(r"C:\Program Files\CharsetStudio\Preset"),
        )
        .is_none());
    }

    #[test]
    fn materialize_seeds_enforces_service_paths_security_rules_and_appdata_exclusion() {
        let tmp = tempfile::TempDir::new().unwrap();
        let app_data = tmp.path().join("appdata");
        fs::create_dir_all(&app_data).unwrap();
        fs::write(app_data.join("self.dat"), b"1234567890").unwrap();

        let svc_dir = tmp.path().join("MyServiceApp");
        fs::create_dir_all(svc_dir.join("bin")).unwrap();
        fs::write(svc_dir.join("bin/daemon.exe"), b"1234567890").unwrap();

        let av_dir = tmp.path().join("ESET");
        fs::create_dir_all(&av_dir).unwrap();
        fs::write(av_dir.join("av.dat"), b"1234567890").unwrap();

        let seeds = vec![
            CandidateSeed {
                name: "MyServiceApp".to_string(),
                category: MigrationCategory::UserApp,
                path: svc_dir.clone(),
                default_risk: MigrationRiskLevel::Safe,
                warning_note: None,
            },
            CandidateSeed {
                name: "ESET Security".to_string(),
                category: MigrationCategory::UserApp,
                path: av_dir,
                default_risk: MigrationRiskLevel::Safe,
                warning_note: None,
            },
            CandidateSeed {
                name: "RepoSlimData".to_string(),
                category: MigrationCategory::UserApp,
                path: app_data.clone(),
                default_risk: MigrationRiskLevel::Safe,
                warning_note: None,
            },
        ];

        let service_paths = vec![svc_dir.join("bin/daemon.exe")];
        let results = materialize_seeds(seeds, &[], &service_paths, &app_data, 1);

        // AppData overlap must be skipped completely.
        assert_eq!(results.len(), 2);

        let svc_cand = results
            .iter()
            .find(|c| c.name == "MyServiceApp")
            .expect("service app candidate expected");
        assert_eq!(svc_cand.risk_level, MigrationRiskLevel::HighRisk);
        assert!(svc_cand
            .risk_reason
            .as_deref()
            .unwrap_or_default()
            .contains("常驻 Windows 系统服务"));

        let av_cand = results
            .iter()
            .find(|c| c.name == "ESET Security")
            .expect("AV candidate expected");
        assert_eq!(av_cand.risk_level, MigrationRiskLevel::HighRisk);
        assert!(av_cand
            .risk_reason
            .as_deref()
            .unwrap_or_default()
            .contains("杀毒软件"));
    }

    #[test]
    fn evaluates_mixed_ambiguous_group_parent_child_shared_conflict_and_exe_parsing() {
        // 1. Mixed group (one Clean via InstallLocation + one Ambiguous via DisplayIcon) -> HighRisk.
        let mixed = vec![
            make_entry(
                "SameApp",
                Some("Vendor"),
                Some(r"C:\Program Files\SameApp\bin"),
                None,
                None,
                false,
            ),
            make_entry(
                "SameApp",
                Some("Vendor"),
                None,
                Some(r"C:\Program Files\SameApp\bin\same.exe,0"),
                None,
                false,
            ),
        ];
        let eval_mixed = evaluate_uninstall_entries(mixed, &[], &[]);
        assert_eq!(eval_mixed.len(), 1);
        assert_eq!(eval_mixed[0].risk_level, MigrationRiskLevel::HighRisk);
        assert!(eval_mixed[0]
            .risk_reason
            .as_deref()
            .unwrap_or_default()
            .contains("目录结构不明确"));

        // 2. Parent-child distinct apps conflict (e.g. VendorSuite and VendorSuite\SubTool).
        let parent_child = vec![
            make_entry(
                "Alpha Suite",
                Some("Alpha Corp"),
                Some(r"C:\Program Files\SharedParent"),
                None,
                None,
                false,
            ),
            make_entry(
                "Beta Plugin",
                Some("Beta LLC"),
                Some(r"C:\Program Files\SharedParent\BetaPlugin"),
                None,
                None,
                false,
            ),
        ];
        let eval_pc = evaluate_uninstall_entries(parent_child, &[], &[]);
        assert_eq!(eval_pc.len(), 2);
        for item in &eval_pc {
            assert_eq!(item.risk_level, MigrationRiskLevel::HighRisk);
            assert!(item
                .risk_reason
                .as_deref()
                .unwrap_or_default()
                .contains("多软件共享目录"));
        }

        // 3. Quoted NT prefix, leftmost valid extension, and strict drive separator validation.
        assert_eq!(
            extract_executable_path(r#""\??\C:\Program Files\Svc\svc.exe" --run"#),
            Some(PathBuf::from(r"C:\Program Files\Svc\svc.exe"))
        );
        assert_eq!(
            extract_executable_path(r"C:\Tools\my.exe.dir\runner.dll /arg C:\Other\helper.exe"),
            Some(PathBuf::from(r"C:\Tools\my.exe.dir\runner.dll"))
        );
        assert_eq!(extract_executable_path("C:relative.exe"), None);

        // 4. Expanded ambiguous subdir checks (app-* and version numbers + InstallLocation).
        assert!(matches!(
            resolve_uninstall_install_dir(Some(r"C:\Program Files\MyApp\bin"), None, None),
            ResolvedInstallDir::AmbiguousSubdir(_)
        ));
        assert!(matches!(
            resolve_uninstall_install_dir(
                Some(r"C:\Users\Alice\AppData\Local\Discord\app-1.0.9"),
                None,
                None
            ),
            ResolvedInstallDir::AmbiguousSubdir(_)
        ));
        assert!(matches!(
            resolve_uninstall_install_dir(Some(r"C:\Program Files\MyApp\2.4.1\sub"), None, None),
            ResolvedInstallDir::AmbiguousSubdir(_)
        ));
        assert!(matches!(
            resolve_uninstall_install_dir(
                Some(r"C:\Users\Alice\AppData\Local\Programs\Cursor"),
                None,
                None,
            ),
            ResolvedInstallDir::Clean(_)
        ));
    }

    #[test]
    fn resolves_fallback_paths_and_retains_unlocated_and_system_components() {
        // DisplayIcon with quotes and icon index ,0
        assert_eq!(
            resolve_uninstall_install_dir(
                None,
                Some(r#""C:\Tools\Motrix\Motrix.exe",0"#),
                None
            ),
            ResolvedInstallDir::Clean(PathBuf::from(r"C:\Tools\Motrix"))
        );
        // UninstallString with CLI switches
        assert_eq!(
            resolve_uninstall_install_dir(
                None,
                None,
                Some(r#""C:\Apps\Telegram\unins000.exe" /S /uninstall"#)
            ),
            ResolvedInstallDir::Clean(PathBuf::from(r"C:\Apps\Telegram"))
        );
        // Broad root or missing directory -> Unlocated, NOT discarded
        let mut patch = make_entry(
            "KB5001234",
            Some("Microsoft"),
            Some(r"C:\Windows\System32"),
            None,
            None,
            false,
        );
        patch.parent_key_name = Some("Windows".to_string());
        patch.release_type = Some("Security Update".to_string());
        let evaluated = evaluate_uninstall_entries(vec![patch], &[], &[]);
        assert_eq!(evaluated.len(), 1);
        assert_eq!(evaluated[0].status, MigrationStatus::Unlocated);
        assert!(evaluated[0].is_system_component);
    }

    #[test]
    fn classifies_risk_levels_accurately() {
        for (name, publisher, path) in [
            ("NVIDIA Graphics Driver", Some("NVIDIA Corporation"), r"C:\Program Files\NVIDIA Corporation\Display"),
            ("360安全卫士", Some("360"), r"C:\Program Files (x86)\360\360Safe"),
            ("Microsoft .NET Runtime 8.0", Some("Microsoft"), r"C:\Program Files\dotnet"),
            ("Epic Online Services", Some("Epic Games"), r"C:\Program Files (x86)\Epic Games\Epic Online Services"),
        ] {
            let (risk, reason) = classify_migration_risk(name, publisher, Path::new(path), false, false);
            assert_eq!(risk, MigrationRiskLevel::HighRisk, "expected HighRisk for {name}");
            assert!(reason.is_some());
        }

        let (steam_risk, steam_reason) = classify_migration_risk(
            "Counter-Strike 2",
            Some("Valve"),
            Path::new(r"C:\Program Files (x86)\Steam\steamapps\common\Counter-Strike 2"),
            false,
            false,
        );
        assert_eq!(steam_risk, MigrationRiskLevel::Caution);
        assert!(steam_reason.unwrap_or_default().contains("Steam"));

        for (name, path) in [
            ("微信", r"C:\Users\Alice\Documents\WeChat Files"),
            ("Motrix", r"C:\Users\Alice\AppData\Local\Programs\Motrix"),
        ] {
            let (risk, reason) = classify_migration_risk(name, None, Path::new(path), false, false);
            assert_eq!(risk, MigrationRiskLevel::Safe, "expected Safe for {name}");
            assert!(reason.is_none());
        }
    }

    #[test]
    fn merges_and_deduplicates_registry_and_seed_entries() {
        let seed = MigrationCandidate {
            id: "seed-1".to_string(),
            name: "Motrix (seed)".to_string(),
            category: MigrationCategory::UserApp,
            source: MigrationSource::DevCacheSeed,
            status: MigrationStatus::Ready,
            source_path: r"C:\Users\Alice\AppData\Local\Programs\Motrix".to_string(),
            size_bytes: 0,
            estimated_size_bytes: 0,
            risk_level: MigrationRiskLevel::Safe,
            risk_reason: None,
            publisher: None,
            display_version: None,
            drive_letter: Some("C".to_string()),
            is_system_component: false,
            requires_admin: false,
            already_migrated: false,
            block_reason: None,
            warning_note: Some("退出后迁移".to_string()),
            suggested_target_subpath: r"RepoSlim_Migrated\Motrix".to_string(),
        };
        let reg = MigrationCandidate {
            id: "reg-1".to_string(),
            name: "Motrix".to_string(),
            category: MigrationCategory::UserApp,
            source: MigrationSource::RegistryHkcu,
            status: MigrationStatus::Ready,
            source_path: r"c:\users\alice\appdata\local\programs\motrix\".to_string(),
            size_bytes: 200 * 1024 * 1024,
            estimated_size_bytes: 200 * 1024 * 1024,
            risk_level: MigrationRiskLevel::Safe,
            risk_reason: None,
            publisher: Some("agalwood".to_string()),
            display_version: Some("1.8.19".to_string()),
            drive_letter: Some("C".to_string()),
            is_system_component: false,
            requires_admin: false,
            already_migrated: false,
            block_reason: None,
            warning_note: None,
            suggested_target_subpath: r"RepoSlim_Migrated\Motrix".to_string(),
        };

        let merged = merge_and_dedup_candidates(vec![seed, reg]);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].source, MigrationSource::RegistryHkcu);
        assert_eq!(merged[0].name, "Motrix");
        assert_eq!(merged[0].publisher.as_deref(), Some("agalwood"));
        assert_eq!(merged[0].display_version.as_deref(), Some("1.8.19"));
        assert_eq!(merged[0].estimated_size_bytes, 200 * 1024 * 1024);
        assert_eq!(merged[0].warning_note.as_deref(), Some("退出后迁移"));
    }

    #[test]
    fn parses_uwp_ms_resource_names_and_serializes_candidate_camel_case() {
        let uwp = parse_uwp_package_entry(&RawUwpEntry {
            package_full_name: "Microsoft.WindowsTerminal_1.20.11381.0_x64__8wekyb3d8bbwe"
                .to_string(),
            display_name: Some("@{Microsoft.WindowsTerminal_1.20.11381.0?ms-resource://AppName}".to_string()),
            publisher: Some("CN=Microsoft Corporation".to_string()),
            package_root_folder: Some(
                r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.20.11381.0_x64__8wekyb3d8bbwe"
                    .to_string(),
            ),
        });
        assert_eq!(uwp.source, MigrationSource::UwpPackage);
        assert_eq!(uwp.status, MigrationStatus::UwpReadOnly);
        assert_eq!(uwp.name, "WindowsTerminal");
        assert_eq!(uwp.display_version.as_deref(), Some("1.20.11381.0"));
        assert!(!uwp.is_system_component);

        let val = serde_json::to_value(&uwp).expect("MigrationCandidate should serialize");
        let obj = val.as_object().unwrap();
        assert_eq!(obj.get("source").and_then(|v| v.as_str()), Some("uwpPackage"));
        assert_eq!(obj.get("status").and_then(|v| v.as_str()), Some("uwpReadOnly"));
        assert!(obj.contains_key("estimatedSizeBytes"));
        assert!(obj.contains_key("riskLevel"));
        assert!(obj.contains_key("riskReason"));
        assert!(obj.contains_key("displayVersion"));
        assert!(obj.contains_key("driveLetter"));
        assert!(obj.contains_key("isSystemComponent"));
    }

    #[test]
    fn regular_file_install_location_becomes_unlocated_not_ready() {
        let tmp = tempfile::TempDir::new().unwrap();
        let file_path = tmp.path().join("not_a_dir.txt");
        fs::write(&file_path, b"not a directory").unwrap();

        let entry = make_entry(
            "Broken File Entry",
            Some("Test"),
            Some(&file_path.to_string_lossy()),
            None,
            None,
            false,
        );
        let evaluated = evaluate_uninstall_entries_with_probe(
            vec![entry],
            &[],
            &[],
            "C",
            probe_path_kind_no_follow,
        );
        assert_eq!(evaluated.len(), 1);
        assert_eq!(evaluated[0].status, MigrationStatus::Unlocated);
        assert_ne!(evaluated[0].status, MigrationStatus::Ready);
        assert!(
            evaluated[0]
                .block_reason
                .as_deref()
                .unwrap_or_default()
                .contains("普通文件"),
            "unexpected block_reason: {:?}",
            evaluated[0].block_reason
        );
    }

    #[test]
    fn isolates_system_component_hotfix_from_normal_app_on_same_path() {
        let normal = make_entry(
            ".NET SDK 8.0",
            Some("Microsoft"),
            Some(r"C:\Program Files\dotnet"),
            None,
            None,
            false,
        );
        let mut hotfix = make_entry(
            "Hidden Hotfix KB999",
            Some("Microsoft"),
            Some(r"C:\Program Files\dotnet\"),
            None,
            None,
            true,
        );
        hotfix.release_type = Some("Hotfix".to_string());

        let evaluated = evaluate_uninstall_entries(vec![hotfix, normal], &[], &[]);
        assert_eq!(evaluated.len(), 2, "normal app and system component must not merge");

        let sdk = evaluated.iter().find(|i| !i.is_system_component).unwrap();
        assert_eq!(sdk.name, ".NET SDK 8.0");
        assert!(
            !sdk.risk_reason.as_deref().unwrap_or_default().contains("多软件共享目录"),
            "hotfix must not trigger shared-dir conflict on normal app: {:?}",
            sdk.risk_reason
        );

        let patch = evaluated.iter().find(|i| i.is_system_component).unwrap();
        assert_eq!(patch.name, "Hidden Hotfix KB999");

        // Verify merge_and_dedup_candidates also keeps them separate.
        let base_cand = |name: &str, is_sys: bool| MigrationCandidate {
            id: format!("id-{name}"),
            name: name.to_string(),
            category: MigrationCategory::SystemApp,
            source: MigrationSource::RegistryHklm64,
            status: MigrationStatus::Ready,
            source_path: r"C:\Program Files\dotnet".to_string(),
            size_bytes: 0,
            estimated_size_bytes: 0,
            risk_level: MigrationRiskLevel::HighRisk,
            risk_reason: None,
            publisher: Some("Microsoft".to_string()),
            display_version: None,
            drive_letter: Some("C".to_string()),
            is_system_component: is_sys,
            requires_admin: true,
            already_migrated: false,
            block_reason: None,
            warning_note: None,
            suggested_target_subpath: "dotnet".to_string(),
        };
        let merged = merge_and_dedup_candidates(vec![
            base_cand("Hidden Hotfix KB999", true),
            base_cand(".NET SDK 8.0", false),
        ]);
        assert_eq!(merged.len(), 2);
        assert!(merged.iter().any(|c| !c.is_system_component && c.name == ".NET SDK 8.0"));
        assert!(merged.iter().any(|c| c.is_system_component && c.name == "Hidden Hotfix KB999"));
    }

    #[test]
    fn external_link_is_separated_from_hard_blocked_and_serializes_camel_case() {
        let json = serde_json::to_value(MigrationStatus::ExternalLink).unwrap();
        assert_eq!(json.as_str(), Some("externalLink"));

        let tmp = tempfile::TempDir::new().unwrap();
        let app_data = tmp.path().join("appdata");
        fs::create_dir_all(&app_data).unwrap();

        // System hard blacklist must remain HardBlocked.
        let sys_cand = inspect_custom_migration_target(Path::new(r"C:\Windows"), &app_data)
            .expect("inspect should return candidate");
        assert_eq!(sys_cand.status, MigrationStatus::HardBlocked);

        // External non-ledger link must be ExternalLink (never HardBlocked).
        let real_dir = tmp.path().join("real_app");
        fs::create_dir_all(&real_dir).unwrap();
        let link_dir = tmp.path().join("PreLinkedApp");
        #[cfg(windows)]
        crate::migrator::create_junction(&real_dir, &link_dir).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();

        let ext_cand = inspect_custom_migration_target(&link_dir, &app_data)
            .expect("inspect should return candidate");
        assert_eq!(ext_cand.status, MigrationStatus::ExternalLink);
        assert_ne!(ext_cand.status, MigrationStatus::HardBlocked);
        assert!(ext_cand
            .block_reason
            .as_deref()
            .unwrap_or_default()
            .contains("外部符号链接"));

        // Registry evaluation also reports ExternalLink when probe sees a reparse point.
        let reg_entry = make_entry(
            "PreLinkedApp",
            None,
            Some(r"C:\Apps\PreLinkedApp"),
            None,
            None,
            false,
        );
        let evaluated = evaluate_uninstall_entries_with_probe(
            vec![reg_entry],
            &[],
            &[],
            "C",
            |_| PathProbeKind::ReparsePoint,
        );
        assert_eq!(evaluated.len(), 1);
        assert_eq!(evaluated[0].status, MigrationStatus::ExternalLink);
    }

    #[test]
    fn steam_common_game_dir_prioritizes_caution_over_ambiguous_subdir_heuristic() {
        let entry = make_entry(
            "RepoSlim Mock Game",
            Some("Mock Studio"),
            Some(r"C:\Program Files (x86)\Steam\steamapps\common\RepoSlim Mock Game"),
            None,
            None,
            false,
        );
        let evaluated = evaluate_uninstall_entries(vec![entry], &[], &[]);
        assert_eq!(evaluated.len(), 1);
        assert_eq!(evaluated[0].risk_level, MigrationRiskLevel::Caution);
        assert!(
            evaluated[0]
                .risk_reason
                .as_deref()
                .unwrap_or_default()
                .contains("Steam"),
            "expected Steam caution hint, got {:?}",
            evaluated[0].risk_reason
        );

        // `steamapps\common` itself must NOT match the single-level game rule.
        assert!(!is_steam_common_game_dir(Path::new(
            r"C:\Program Files (x86)\Steam\steamapps\common"
        )));
        assert!(!is_steam_common_game_dir(Path::new(
            r"C:\Program Files (x86)\Steam\steamapps"
        )));
        assert!(is_steam_common_game_dir(Path::new(
            r"D:\SteamLibrary\STEAMAPPS\COMMON\RepoSlim Mock Game"
        )));
    }

    #[test]
    fn suggested_subpath_and_target_path_omit_wrapper_directory() {
        let sub = build_suggested_subpath("MyApp", Path::new(r"C:\Apps\MyApp"));
        assert_eq!(sub, "MyApp");
        assert!(!sub.contains("RepoSlim_Migrated"));
        assert!(!sub.contains("RepoSlim-Moved"));

        let target = build_migration_target_path(
            Path::new(r"D:\Apps"),
            Path::new(r"C:\Program Files\MyApp"),
            "MyApp",
        );
        assert_eq!(target, PathBuf::from(r"D:\Apps\MyApp"));
    }
}
