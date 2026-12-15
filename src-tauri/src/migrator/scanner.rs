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

#[cfg(any(windows, test))]
use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::migrator::journal::load_migrations;
use crate::migrator::preflight::{
    is_common_container_path, is_protected_system_path, scan_source_tree_readonly,
};
#[cfg(any(windows, test))]
use crate::migrator::normalize_comparable_path;
use crate::migrator::{
    clean_display_path, path_is_same_or_descendant, paths_equal,
    strip_nt_and_verbatim_prefix, MigrationRecord,
};
use crate::rules::{is_symlink_or_reparse, strip_verbatim_prefix, to_fs_path};

/// Minimum directory size (10 MiB) for non-migrated candidates returned by automatic scanners.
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

/// Risk grading assigned by static security rules and filesystem inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum MigrationRiskLevel {
    Safe,
    Caution,
    Blocked,
}

/// Candidate directory returned by common, advanced, or custom migration scans.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MigrationCandidate {
    pub id: String,
    pub name: String,
    pub category: MigrationCategory,
    pub source_path: String,
    pub size_bytes: u64,
    pub risk_level: MigrationRiskLevel,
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
    pub display_name: String,
    pub publisher: Option<String>,
    pub install_location: Option<String>,
    pub display_icon: Option<String>,
    pub uninstall_string: Option<String>,
    pub system_component: bool,
}

/// Outcome of resolving a registry entry's installation root directory.
#[cfg(any(windows, test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ResolvedInstallDir {
    /// Clean, trusted root directory.
    Clean(PathBuf),
    /// Derived from `DisplayIcon` / `UninstallString` into an ambiguous helper subdirectory
    /// (`bin`, `uninst`, `resources`, etc.) — must NOT be guessed or migrated partially.
    AmbiguousSubdir(PathBuf),
    /// Could not resolve any usable directory, or points to a blocked common container.
    Discarded,
}

/// Pure evaluated metadata for a Win32 registry Uninstall entry (before live disk size probing).
#[cfg(any(windows, test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EvaluatedUninstallCandidate {
    pub name: String,
    pub source_path: PathBuf,
    pub risk_level: MigrationRiskLevel,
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
    "360sd",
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
    "nvidia graphics",
    "nvidia physx",
    "nvidia frameview",
    "amd software",
    "amd chipset",
    "intel(r) graphics",
    "intel(r) wireless",
    "intel(r) management engine",
    "vmware tools",
    "virtualbox guest additions",
    "wintun",
    "tap-windows",
    "npcap",
    "winpcap",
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

/// Scans common user-facing migration targets (Page 1: Social apps, `%LOCALAPPDATA%\Programs`,
/// and Steam/Epic game libraries), prioritizing non-UAC user directories.
pub fn scan_common_migration_targets(
    app_data_dir: &Path,
) -> Result<Vec<MigrationCandidate>, String> {
    let ledger = load_migrations(app_data_dir).unwrap_or_default();

    #[cfg(windows)]
    {
        let service_paths = windows_platform::read_windows_service_image_paths();
        let seeds = windows_platform::collect_common_seeds();
        Ok(materialize_seeds(
            seeds,
            &ledger,
            &service_paths,
            app_data_dir,
            MIN_SCAN_CANDIDATE_BYTES,
        ))
    }
    #[cfg(not(windows))]
    {
        let _ = ledger;
        Ok(Vec::new())
    }
}

/// Scans advanced migration targets (Page 2: Developer C-drive caches/toolchains + installed
/// Win32 programs from registry with strict path & security filtering).
pub fn scan_advanced_migration_targets(
    app_data_dir: &Path,
) -> Result<Vec<MigrationCandidate>, String> {
    let ledger = load_migrations(app_data_dir).unwrap_or_default();

    #[cfg(windows)]
    {
        let mut results = Vec::new();
        let mut seen_paths: HashSet<String> = HashSet::new();

        // Read Windows Service ImagePaths once and apply across BOTH dev seeds and Win32 registry apps.
        let service_paths = windows_platform::read_windows_service_image_paths();

        // Part A: Developer C-drive caches/toolchains (non-UAC).
        let dev_seeds = windows_platform::collect_dev_cache_seeds();
        let dev_candidates = materialize_seeds(
            dev_seeds,
            &ledger,
            &service_paths,
            app_data_dir,
            MIN_SCAN_CANDIDATE_BYTES,
        );
        for cand in dev_candidates {
            seen_paths.insert(normalize_comparable_path(Path::new(&cand.source_path)));
            results.push(cand);
        }

        // Part B: Installed Win32 programs from registry + Windows Services cross-check.
        let raw_entries = windows_platform::read_uninstall_registry_entries();
        let evaluated = evaluate_uninstall_entries(raw_entries, &service_paths, &ledger);

        let win32_candidates: Vec<MigrationCandidate> = evaluated
            .into_par_iter()
            .filter_map(|item| {
                let norm_key = normalize_comparable_path(&item.source_path);
                if seen_paths.contains(&norm_key) {
                    return None;
                }
                if is_self_or_appdata_overlap(&item.source_path, app_data_dir) {
                    return None;
                }

                let fs_path = to_fs_path(&item.source_path);
                let meta = fs::symlink_metadata(&fs_path).ok()?;
                if !meta.is_dir() && !is_symlink_or_reparse(&meta) {
                    return None;
                }

                let ledger_record = find_exact_source_record(&item.source_path, &ledger);
                let is_reparse = is_symlink_or_reparse(&meta);

                let (size_bytes, risk_level, block_reason) = if item.already_migrated {
                    let bytes = ledger_record
                        .map(|r| r.total_bytes)
                        .unwrap_or(0);
                    (bytes, item.risk_level, item.block_reason)
                } else if is_reparse {
                    (
                        0,
                        MigrationRiskLevel::Blocked,
                        Some("该目录已是符号链接或 NTFS Junction，禁止重复迁移".to_string()),
                    )
                } else if item.risk_level == MigrationRiskLevel::Blocked {
                    // Avoid deep crawling protected/system/WindowsApps trees.
                    let size = if path_contains_windowsapps(&item.source_path) {
                        0
                    } else {
                        compute_dir_size_readonly(&fs_path)
                    };
                    (size, MigrationRiskLevel::Blocked, item.block_reason)
                } else {
                    let size = compute_dir_size_readonly(&fs_path);
                    if size < MIN_SCAN_CANDIDATE_BYTES {
                        return None;
                    }
                    (size, item.risk_level, item.block_reason)
                };

                let display_path = clean_display_path(&item.source_path);
                let category = if item.requires_admin {
                    MigrationCategory::SystemApp
                } else {
                    MigrationCategory::UserApp
                };

                Some(MigrationCandidate {
                    id: build_candidate_id(category, &display_path),
                    name: item.name.clone(),
                    category,
                    source_path: display_path,
                    size_bytes,
                    risk_level,
                    requires_admin: item.requires_admin,
                    already_migrated: item.already_migrated,
                    block_reason,
                    warning_note: item.warning_note,
                    suggested_target_subpath: build_suggested_subpath(
                        &item.name,
                        &item.source_path,
                    ),
                })
            })
            .collect();

        results.extend(win32_candidates);
        sort_candidates(&mut results);
        Ok(results)
    }
    #[cfg(not(windows))]
    {
        let _ = ledger;
        Ok(Vec::new())
    }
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
    let ledger = load_migrations(app_data_dir).unwrap_or_default();

    let id = build_candidate_id(MigrationCategory::Custom, &display_path);

    // 1. Hard system & common container red lines (never crawl these).
    if path_contains_windowsapps(&clean_path) {
        return Ok(blocked_custom_candidate(
            id,
            name,
            display_path,
            0,
            requires_admin,
            suggested_target_subpath,
            "UWP / MSIX 应用商店目录（WindowsApps），禁止迁移".to_string(),
        ));
    }
    if is_protected_system_path(&clean_path) {
        return Ok(blocked_custom_candidate(
            id,
            name,
            display_path,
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
            source_path: display_path,
            size_bytes: recorded_size,
            risk_level: MigrationRiskLevel::Safe,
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
        .map_err(|err| format!("无法访问所选目录 {display_path}: {err}"))?;

    if is_symlink_or_reparse(&meta) {
        return Ok(blocked_custom_candidate(
            id,
            name,
            display_path,
            0,
            requires_admin,
            suggested_target_subpath,
            "源目录本身已是符号链接或 NTFS Junction，禁止重复迁移".to_string(),
        ));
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
            size_bytes,
            requires_admin,
            suggested_target_subpath,
            reason,
        ));
    }

    // 4. High-risk security name/path checks (AV, anti-cheat).
    if let Some(reason) = match_high_risk_security_reason(&name, None, &clean_path) {
        let size_bytes = compute_dir_size_readonly(&fs_path);
        return Ok(blocked_custom_candidate(
            id,
            name,
            display_path,
            size_bytes,
            requires_admin,
            suggested_target_subpath,
            reason,
        ));
    }

    // 5. Windows Service binary collision check.
    #[cfg(windows)]
    {
        let service_paths = windows_platform::read_windows_service_image_paths();
        if has_service_binary_inside(&clean_path, &service_paths) {
            let size_bytes = compute_dir_size_readonly(&fs_path);
            return Ok(blocked_custom_candidate(
                id,
                name,
                display_path,
                size_bytes,
                requires_admin,
                suggested_target_subpath,
                "包含常驻系统服务，禁止迁移".to_string(),
            ));
        }
    }

    // 6. Full read-only tree scan (size + nested reparse points + cloud placeholders + sparse/VHDX).
    let mut preflight_issues = Vec::new();
    let (_file_count, size_bytes) = scan_source_tree_readonly(&fs_path, &mut preflight_issues);

    if let Some(first_issue) = preflight_issues.first() {
        return Ok(blocked_custom_candidate(
            id,
            name,
            display_path,
            size_bytes,
            requires_admin,
            suggested_target_subpath,
            first_issue.message.clone(),
        ));
    }

    let warning_note = if requires_admin {
        Some("目录位于系统程序目录，迁移可能需要管理员权限".to_string())
    } else {
        None
    };

    Ok(MigrationCandidate {
        id,
        name,
        category: MigrationCategory::Custom,
        source_path: display_path,
        size_bytes,
        risk_level: if requires_admin {
            MigrationRiskLevel::Caution
        } else {
            MigrationRiskLevel::Safe
        },
        requires_admin,
        already_migrated: false,
        block_reason: None,
        warning_note,
        suggested_target_subpath,
    })
}

fn blocked_custom_candidate(
    id: String,
    name: String,
    source_path: String,
    size_bytes: u64,
    requires_admin: bool,
    suggested_target_subpath: String,
    reason: String,
) -> MigrationCandidate {
    MigrationCandidate {
        id,
        name,
        category: MigrationCategory::Custom,
        source_path,
        size_bytes,
        risk_level: MigrationRiskLevel::Blocked,
        requires_admin,
        already_migrated: false,
        block_reason: Some(reason),
        warning_note: None,
        suggested_target_subpath,
    }
}

/// Pure Win32 registry evaluation pipeline:
/// - Resolves `InstallLocation` first, else conservatively derives parent of `DisplayIcon` /
///   `UninstallString` while rejecting ambiguous helper subdirectories (`bin`, `uninst`, etc.).
/// - Discards common container / OS root paths.
/// - Flags multi-app shared directories as `Blocked`.
/// - Cross-checks Windows Service `ImagePath` prefixes and flags matches as `Blocked`.
/// - Hard-blocks UWP/MSIX (`WindowsApps`), `SystemComponent == 1`, drivers, antivirus, and
///   kernel anti-cheat directories.
/// - Links against `migrations.json` ledger (exact match -> `already_migrated`, parent/child -> `Blocked`).
#[cfg(any(windows, test))]
pub(crate) fn evaluate_uninstall_entries(
    entries: Vec<RawUninstallEntry>,
    service_image_paths: &[PathBuf],
    ledger_records: &[MigrationRecord],
) -> Vec<EvaluatedUninstallCandidate> {
    struct Intermediate {
        entry: RawUninstallEntry,
        dir: PathBuf,
        norm_key: String,
        ambiguous_subdir: bool,
    }

    let mut intermediates = Vec::new();
    for entry in entries {
        if entry.display_name.trim().is_empty() {
            continue;
        }
        match resolve_uninstall_install_dir(
            entry.install_location.as_deref(),
            entry.display_icon.as_deref(),
            entry.uninstall_string.as_deref(),
        ) {
            ResolvedInstallDir::Clean(dir) => {
                let norm_key = normalize_comparable_path(&dir);
                intermediates.push(Intermediate {
                    entry,
                    dir,
                    norm_key,
                    ambiguous_subdir: false,
                });
            }
            ResolvedInstallDir::AmbiguousSubdir(dir) => {
                let norm_key = normalize_comparable_path(&dir);
                intermediates.push(Intermediate {
                    entry,
                    dir,
                    norm_key,
                    ambiguous_subdir: true,
                });
            }
            ResolvedInstallDir::Discarded => {}
        }
    }

    // Group by normalized directory path to detect multi-app shared directory collisions.
    let mut grouped_map: HashMap<String, Vec<Intermediate>> = HashMap::new();
    for item in intermediates {
        grouped_map.entry(item.norm_key.clone()).or_default().push(item);
    }

    let mut groups: Vec<Vec<Intermediate>> = grouped_map.into_values().collect();
    for group in &mut groups {
        group.sort_by(|a, b| a.entry.display_name.cmp(&b.entry.display_name));
    }

    // Detect parent-child path containment across distinct app groups (e.g. `VendorSuite` vs
    // `VendorSuite\OtherApp`), marking both sides as shared-directory conflicts.
    let mut parent_child_conflicts = vec![false; groups.len()];
    for i in 0..groups.len() {
        for j in (i + 1)..groups.len() {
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

    let mut evaluated = Vec::with_capacity(groups.len());
    for (idx, group) in groups.into_iter().enumerate() {
        let same_dir_shared =
            has_distinct_shared_apps(&group.iter().map(|g| &g.entry).collect::<Vec<_>>());
        let shared_conflict = same_dir_shared || parent_child_conflicts[idx];
        let any_system_component = group.iter().any(|g| g.entry.system_component);
        let any_ambiguous = group.iter().any(|g| g.ambiguous_subdir);
        let rep = &group[0];

        let mut block_reason: Option<String> = None;

        if path_contains_windowsapps(&rep.dir) {
            block_reason = Some("UWP / MSIX 应用商店目录（WindowsApps），禁止迁移".to_string());
        } else if any_system_component {
            block_reason = Some("Windows 系统组件（SystemComponent），禁止迁移".to_string());
        } else if shared_conflict {
            block_reason = Some("多软件共享目录，禁止整体迁移".to_string());
        } else if has_service_binary_inside(&rep.dir, service_image_paths) {
            block_reason = Some("包含常驻系统服务，禁止迁移".to_string());
        } else {
            for item in &group {
                if let Some(sec_reason) = match_high_risk_security_reason(
                    &item.entry.display_name,
                    item.entry.publisher.as_deref(),
                    &item.dir,
                ) {
                    block_reason = Some(sec_reason);
                    break;
                }
            }
            if block_reason.is_none() && any_ambiguous {
                block_reason = Some("目录结构不明确，暂不支持自动迁移".to_string());
            }
        }

        let (already_migrated, ledger_block) = check_ledger_conflict(&rep.dir, ledger_records);
        if !already_migrated && block_reason.is_none() {
            block_reason = ledger_block;
        }

        let requires_admin = path_requires_admin(&rep.dir);
        let (risk_level, warning_note) = if block_reason.is_some() {
            (MigrationRiskLevel::Blocked, None)
        } else if requires_admin {
            (
                MigrationRiskLevel::Caution,
                Some("位于系统程序目录，迁移需要管理员权限".to_string()),
            )
        } else {
            (MigrationRiskLevel::Safe, None)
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
            name: display_name,
            source_path: rep.dir.clone(),
            risk_level,
            requires_admin,
            already_migrated,
            block_reason,
            warning_note,
        });
    }

    evaluated.sort_by(|a, b| a.name.cmp(&b.name));
    evaluated
}

/// Resolves a clean installation directory from Win32 Uninstall registry values.
#[cfg(any(windows, test))]
pub(crate) fn resolve_uninstall_install_dir(
    install_location: Option<&str>,
    display_icon: Option<&str>,
    uninstall_string: Option<&str>,
) -> ResolvedInstallDir {
    // Priority 1: Explicit InstallLocation.
    if let Some(raw_loc) = install_location {
        if let Some(dir) = clean_directory_value(raw_loc) {
            return classify_resolved_dir(dir, false);
        }
    }

    // Priority 2: Conservative parent derivation from DisplayIcon or UninstallString.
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
        return classify_resolved_dir(parent, true);
    }

    ResolvedInstallDir::Discarded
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
fn classify_resolved_dir(dir: PathBuf, _derived_from_exe: bool) -> ResolvedInstallDir {
    // Preserve WindowsApps paths so they are explicitly surfaced as Blocked (UWP/MSIX) rather than silently dropped.
    if path_contains_windowsapps(&dir) {
        return ResolvedInstallDir::Clean(dir);
    }
    if is_common_container_path(&dir) || is_protected_system_path(&dir) {
        return ResolvedInstallDir::Discarded;
    }

    // Check trailing helper/version subdirectories on BOTH InstallLocation and exe-derived paths.
    if has_ambiguous_trailing_subdirs(&dir) {
        return ResolvedInstallDir::AmbiguousSubdir(dir);
    }

    ResolvedInstallDir::Clean(dir)
}

#[cfg(any(windows, test))]
fn has_ambiguous_trailing_subdirs(dir: &Path) -> bool {
    let raw = strip_nt_and_verbatim_prefix(dir)
        .to_string_lossy()
        .replace('/', r"\");
    let trimmed = raw.trim_end_matches('\\');
    let segs: Vec<&str> = trimmed
        .split('\\')
        .filter(|s| !s.is_empty())
        .collect();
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
        (true, after_quote.split('"').next().unwrap_or_default().trim())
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
            let boundary_ok = s.as_bytes().get(end).is_none_or(|b| {
                matches!(*b, b' ' | b'\t' | b',' | b'/' | b'-' | b'"')
            });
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

        let same_publisher = match (&first_pub, other.publisher.as_deref().map(normalize_app_token)) {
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

fn match_high_risk_security_reason(
    name: &str,
    publisher: Option<&str>,
    path: &Path,
) -> Option<String> {
    if path_contains_windowsapps(path) {
        return Some("UWP / MSIX 应用商店目录（WindowsApps），禁止迁移".to_string());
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
        return Some("安全防护或杀毒软件目录，禁止迁移".to_string());
    }
    if ANTICHEAT_KEYWORDS.iter().any(|kw| haystack.contains(kw)) {
        return Some("内核级反作弊组件目录，禁止迁移".to_string());
    }
    if DRIVER_KEYWORDS.iter().any(|kw| haystack.contains(kw)) {
        return Some("系统硬件驱动或虚拟化组件，禁止迁移".to_string());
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
    let leaf = source_path
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.trim().is_empty())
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
    format!(r"RepoSlim_Migrated\{folder}")
}

#[cfg(any(windows, test))]
fn sort_candidates(items: &mut [MigrationCandidate]) {
    items.sort_by(|a, b| {
        let rank = |c: &MigrationCandidate| -> u8 {
            match c.risk_level {
                MigrationRiskLevel::Safe => 0,
                MigrationRiskLevel::Caution => 1,
                MigrationRiskLevel::Blocked => 2,
            }
        };
        rank(a)
            .cmp(&rank(b))
            .then_with(|| b.size_bytes.cmp(&a.size_bytes))
            .then_with(|| a.name.cmp(&b.name))
    });
}

#[cfg(any(windows, test))]
struct CandidateSeed {
    name: String,
    category: MigrationCategory,
    path: PathBuf,
    default_risk: MigrationRiskLevel,
    warning_note: Option<String>,
}

#[cfg(any(windows, test))]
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
        .into_par_iter()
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

            let (size_bytes, risk_level, block_reason) = if already_migrated {
                let bytes = find_exact_source_record(&seed.path, ledger)
                    .map(|r| r.total_bytes)
                    .unwrap_or(0);
                (bytes, MigrationRiskLevel::Safe, None)
            } else if is_reparse {
                (
                    0,
                    MigrationRiskLevel::Blocked,
                    Some("该目录已是符号链接或 NTFS Junction，禁止重复迁移".to_string()),
                )
            } else {
                let size = compute_dir_size_readonly(&fs_path);
                if size < min_bytes {
                    return None;
                }
                if let Some(reason) = ledger_block {
                    (size, MigrationRiskLevel::Blocked, Some(reason))
                } else if has_service_binary_inside(&seed.path, service_paths) {
                    (
                        size,
                        MigrationRiskLevel::Blocked,
                        Some("包含常驻系统服务，禁止迁移".to_string()),
                    )
                } else if let Some(sec_reason) =
                    match_high_risk_security_reason(&seed.name, None, &seed.path)
                {
                    (size, MigrationRiskLevel::Blocked, Some(sec_reason))
                } else {
                    (size, seed.default_risk, None)
                }
            };

            Some(MigrationCandidate {
                id: build_candidate_id(seed.category, &display_path),
                name: seed.name.clone(),
                category: seed.category,
                source_path: display_path,
                size_bytes,
                risk_level,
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
        MigrationCategory, MigrationRiskLevel, RawUninstallEntry,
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
        let home = user_profile_dir();
        let docs = user_documents_dir();
        let local_app_data = std::env::var_os("LOCALAPPDATA")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let roaming_app_data = std::env::var_os("APPDATA")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);

        // 1. WeChat (Registry FileSavePath -> global config fallback -> default Documents folders).
        if let Some(ref docs_dir) = docs {
            if let Some(key) = open_reg_key(HKEY_CURRENT_USER, r"Software\Tencent\WeChat", KEY_READ)
            {
                if let Some(raw) = query_reg_string(key.0, "FileSavePath") {
                    if let Some(resolved) = expand_wechat_save_path(&raw, docs_dir) {
                        seeds.push(CandidateSeed {
                            name: "微信数据目录 (WeChat Files)".to_string(),
                            category: MigrationCategory::Social,
                            path: resolved,
                            default_risk: MigrationRiskLevel::Safe,
                            warning_note: Some("迁移前请先完全退出微信客户端".to_string()),
                        });
                    }
                }
            }

            if let Some(ref roaming) = roaming_app_data {
                let global_cfg = roaming
                    .join("Tencent")
                    .join("WeChat")
                    .join("All Users")
                    .join("config")
                    .join("3ebffe94.ini");
                if let Ok(content) = fs::read_to_string(&global_cfg) {
                    if let Some(resolved) = expand_wechat_save_path(&content, docs_dir) {
                        seeds.push(CandidateSeed {
                            name: "微信数据目录 (WeChat Files)".to_string(),
                            category: MigrationCategory::Social,
                            path: resolved,
                            default_risk: MigrationRiskLevel::Safe,
                            warning_note: Some("迁移前请先完全退出微信客户端".to_string()),
                        });
                    }
                }
            }

            seeds.push(CandidateSeed {
                name: "微信数据目录 (WeChat Files)".to_string(),
                category: MigrationCategory::Social,
                path: docs_dir.join("WeChat Files"),
                default_risk: MigrationRiskLevel::Safe,
                warning_note: Some("迁移前请先完全退出微信客户端".to_string()),
            });
            seeds.push(CandidateSeed {
                name: "微信 4.x 数据目录 (xwechat_files)".to_string(),
                category: MigrationCategory::Social,
                path: docs_dir.join("xwechat_files"),
                default_risk: MigrationRiskLevel::Safe,
                warning_note: Some("迁移前请先完全退出微信客户端".to_string()),
            });

            // 2. QQ / QQNT
            seeds.push(CandidateSeed {
                name: "QQ / QQNT 数据目录 (Tencent Files)".to_string(),
                category: MigrationCategory::Social,
                path: docs_dir.join("Tencent Files"),
                default_risk: MigrationRiskLevel::Safe,
                warning_note: Some("迁移前请先完全退出 QQ 客户端".to_string()),
            });

            // 3. Enterprise WeChat (WXWork)
            seeds.push(CandidateSeed {
                name: "企业微信数据目录 (WXWork)".to_string(),
                category: MigrationCategory::Social,
                path: docs_dir.join("WXWork"),
                default_risk: MigrationRiskLevel::Safe,
                warning_note: Some("迁移前请先完全退出企业微信客户端".to_string()),
            });
        }

        // QQ UserDataInfo.ini custom path probe.
        if let Some(public_dir) = std::env::var_os("PUBLIC").filter(|v| !v.is_empty()) {
            let qq_ini = PathBuf::from(public_dir)
                .join("Documents")
                .join("Tencent")
                .join("QQ")
                .join("UserDataInfo.ini");
            if let Ok(content) = fs::read_to_string(&qq_ini) {
                for line in content.lines() {
                    if let Some((k, v)) = line.split_once('=') {
                        if k.trim().eq_ignore_ascii_case("UserDataSavePath") {
                            let val = v.trim();
                            if !val.is_empty() && !val.eq_ignore_ascii_case("default") {
                                seeds.push(CandidateSeed {
                                    name: "QQ 自定义数据目录".to_string(),
                                    category: MigrationCategory::Social,
                                    path: PathBuf::from(val),
                                    default_risk: MigrationRiskLevel::Safe,
                                    warning_note: Some("迁移前请先完全退出 QQ 客户端".to_string()),
                                });
                            }
                        }
                    }
                }
            }
        }

        // DingTalk & Feishu / Lark
        if let Some(ref local) = local_app_data {
            seeds.push(CandidateSeed {
                name: "钉钉数据目录 (DingTalk)".to_string(),
                category: MigrationCategory::Social,
                path: local.join("DingTalk"),
                default_risk: MigrationRiskLevel::Safe,
                warning_note: Some("迁移前请先完全退出钉钉客户端".to_string()),
            });
            seeds.push(CandidateSeed {
                name: "飞书数据目录 (Feishu)".to_string(),
                category: MigrationCategory::Social,
                path: local.join("Feishu"),
                default_risk: MigrationRiskLevel::Safe,
                warning_note: Some("迁移前请先完全退出飞书客户端".to_string()),
            });
            seeds.push(CandidateSeed {
                name: "飞书国际版数据目录 (Lark)".to_string(),
                category: MigrationCategory::Social,
                path: local.join("Lark"),
                default_risk: MigrationRiskLevel::Safe,
                warning_note: Some("迁移前请先完全退出飞书客户端".to_string()),
            });

            // 4. User-level apps under %LOCALAPPDATA%\Programs
            let programs_dir = local.join("Programs");
            if let Ok(entries) = fs::read_dir(&programs_dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    let name = entry.file_name().to_string_lossy().to_string();
                    if name.trim().is_empty()
                        || name.eq_ignore_ascii_case("common")
                        || name.eq_ignore_ascii_case("reposlim")
                    {
                        continue;
                    }
                    seeds.push(CandidateSeed {
                        name,
                        category: MigrationCategory::UserApp,
                        path,
                        default_risk: MigrationRiskLevel::Safe,
                        warning_note: None,
                    });
                }
            }
        }

        if let Some(ref roaming) = roaming_app_data {
            seeds.push(CandidateSeed {
                name: "飞书缓存与数据 (LarkShell)".to_string(),
                category: MigrationCategory::Social,
                path: roaming.join("LarkShell"),
                default_risk: MigrationRiskLevel::Safe,
                warning_note: Some("迁移前请先完全退出飞书客户端".to_string()),
            });
            seeds.push(CandidateSeed {
                name: "钉钉配置与数据 (DingTalk)".to_string(),
                category: MigrationCategory::Social,
                path: roaming.join("DingTalk"),
                default_risk: MigrationRiskLevel::Safe,
                warning_note: Some("迁移前请先完全退出钉钉客户端".to_string()),
            });
        }

        // 5. Steam & Epic default game libraries (Caution).
        let mut steam_paths: Vec<PathBuf> = vec![
            PathBuf::from(r"C:\Program Files (x86)\Steam\steamapps"),
            PathBuf::from(r"C:\Program Files\Steam\steamapps"),
        ];
        if let Some(key) = open_reg_key(HKEY_CURRENT_USER, r"Software\Valve\Steam", KEY_READ) {
            if let Some(steam_root) = query_reg_string(key.0, "SteamPath") {
                steam_paths.push(PathBuf::from(steam_root.replace('/', r"\")).join("steamapps"));
            }
        }
        for path in steam_paths {
            seeds.push(CandidateSeed {
                name: "Steam 游戏库 (steamapps)".to_string(),
                category: MigrationCategory::UserApp,
                path,
                default_risk: MigrationRiskLevel::Caution,
                warning_note: Some(
                    "游戏本体亦可优先使用 Steam 原生「移动安装文件夹」功能".to_string(),
                ),
            });
        }

        for epic_path in [
            r"C:\Program Files\Epic Games",
            r"C:\Program Files (x86)\Epic Games",
        ] {
            seeds.push(CandidateSeed {
                name: "Epic Games 游戏库".to_string(),
                category: MigrationCategory::UserApp,
                path: PathBuf::from(epic_path),
                default_risk: MigrationRiskLevel::Caution,
                warning_note: Some(
                    "游戏本体亦可优先使用 Epic Games 启动器原生迁移方式".to_string(),
                ),
            });
        }

        let _ = home;
        seeds
    }

    pub(super) fn collect_dev_cache_seeds() -> Vec<CandidateSeed> {
        let mut seeds = Vec::new();
        let home = user_profile_dir();
        let local = std::env::var_os("LOCALAPPDATA")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let roaming = std::env::var_os("APPDATA")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);

        let mut push_dev = |name: &str, path: PathBuf, note: Option<&str>| {
            seeds.push(CandidateSeed {
                name: name.to_string(),
                category: MigrationCategory::DevCache,
                path,
                default_risk: MigrationRiskLevel::Safe,
                warning_note: note.map(str::to_string),
            });
        };

        if let Some(ref h) = home {
            push_dev("Rust Cargo 缓存 (.cargo)", h.join(".cargo"), None);
            push_dev("Rustup 工具链 (.rustup)", h.join(".rustup"), None);
            push_dev("Gradle 缓存 (.gradle)", h.join(".gradle"), None);
            push_dev("Maven 本地仓库 (.m2)", h.join(".m2"), None);
            push_dev("Bun 全局缓存 (.bun)", h.join(".bun"), None);
            push_dev("Conda 环境与缓存 (.conda)", h.join(".conda"), None);
            push_dev("Anaconda3 环境", h.join("anaconda3"), None);
            push_dev("Miniconda3 环境", h.join("miniconda3"), None);
            push_dev("Ollama 模型目录 (.ollama)", h.join(".ollama"), Some("迁移前请先停止 Ollama 服务"));
            push_dev(
                "HuggingFace 模型缓存",
                h.join(".cache").join("huggingface"),
                None,
            );
            push_dev(
                "Android 模拟器镜像 (.android/avd)",
                h.join(".android").join("avd"),
                Some("迁移前请先关闭 Android 模拟器"),
            );
            push_dev(
                "VS Code 插件目录 (.vscode/extensions)",
                h.join(".vscode").join("extensions"),
                Some("迁移前请先关闭 VS Code"),
            );
        }

        if let Some(ref l) = local {
            push_dev("npm 全局缓存 (npm-cache)", l.join("npm-cache"), None);
            push_dev("pnpm 全局存储 (pnpm/store)", l.join("pnpm").join("store"), None);
            push_dev("pnpm 全局存储 (pnpm-store)", l.join("pnpm-store"), None);
            push_dev("Yarn 全局缓存", l.join("Yarn").join("Cache"), None);
            push_dev("pip 下载缓存", l.join("pip").join("Cache"), None);
            push_dev("uv 包缓存", l.join("uv").join("cache"), None);
            push_dev("Anaconda3 环境", l.join("anaconda3"), None);
            push_dev("Miniconda3 环境", l.join("miniconda3"), None);
            push_dev(
                "Android SDK",
                l.join("Android").join("Sdk"),
                Some("迁移前请先关闭 Android Studio 及 adb 进程"),
            );
            push_dev(
                "JetBrains IDE 缓存",
                l.join("JetBrains"),
                Some("迁移前请先关闭所有 JetBrains IDE"),
            );
        }

        if let Some(ref r) = roaming {
            push_dev("npm 全局缓存 (Roaming/npm-cache)", r.join("npm-cache"), None);
            push_dev(
                "VS Code 缓存 (Code/Cache)",
                r.join("Code").join("Cache"),
                Some("迁移前请先关闭 VS Code"),
            );
            push_dev(
                "VS Code 编译缓存 (Code/CachedData)",
                r.join("Code").join("CachedData"),
                Some("迁移前请先关闭 VS Code"),
            );
        }

        seeds
    }

    pub(super) fn read_uninstall_registry_entries() -> Vec<RawUninstallEntry> {
        let hives: &[(HKEY, &str, u32)] = &[
            (
                HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                KEY_READ | KEY_WOW64_64KEY,
            ),
            (
                HKEY_LOCAL_MACHINE,
                r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
                KEY_READ | KEY_WOW64_32KEY,
            ),
            (
                HKEY_CURRENT_USER,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                KEY_READ,
            ),
        ];

        let mut entries = Vec::new();
        for &(root, subkey, access) in hives {
            let Some(parent_key) = open_reg_key(root, subkey, access) else {
                continue;
            };
            for child_name in enum_subkey_names(parent_key.0) {
                let Some(child_key) = open_reg_key(parent_key.0, &child_name, access) else {
                    continue;
                };
                let Some(display_name) = query_reg_string(child_key.0, "DisplayName") else {
                    continue;
                };
                let publisher = query_reg_string(child_key.0, "Publisher");
                let install_location = query_reg_string(child_key.0, "InstallLocation");
                let display_icon = query_reg_string(child_key.0, "DisplayIcon");
                let uninstall_string = query_reg_string(child_key.0, "UninstallString");
                let system_component = query_reg_dword(child_key.0, "SystemComponent") == Some(1);

                entries.push(RawUninstallEntry {
                    display_name,
                    publisher,
                    install_location,
                    display_icon,
                    uninstall_string,
                    system_component,
                });
            }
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
            vec![RawUninstallEntry {
                display_name: "AmbiguousTool".to_string(),
                publisher: Some("Acme".to_string()),
                install_location: None,
                display_icon: Some(r"C:\Program Files\AmbiguousTool\bin\tool.exe,0".to_string()),
                uninstall_string: None,
                system_component: false,
            }],
            &[],
            &[],
        );
        assert_eq!(evaluated.len(), 1);
        assert_eq!(evaluated[0].risk_level, MigrationRiskLevel::Blocked);
        assert!(
            evaluated[0]
                .block_reason
                .as_deref()
                .unwrap_or_default()
                .contains("目录结构不明确"),
            "unexpected reason: {:?}",
            evaluated[0].block_reason
        );

        // Common container path must be discarded completely.
        let container_res = resolve_uninstall_install_dir(Some(r"C:\Program Files"), None, None);
        assert_eq!(container_res, ResolvedInstallDir::Discarded);
    }

    #[test]
    fn blocks_multi_app_shared_directory_collision() {
        let entries = vec![
            RawUninstallEntry {
                display_name: "Alpha Studio".to_string(),
                publisher: Some("Alpha Corp".to_string()),
                install_location: Some(r"C:\Program Files\SharedSuite".to_string()),
                display_icon: None,
                uninstall_string: None,
                system_component: false,
            },
            RawUninstallEntry {
                display_name: "Beta Toolkit".to_string(),
                publisher: Some("Beta LLC".to_string()),
                install_location: Some(r"C:\Program Files\SharedSuite\".to_string()),
                display_icon: None,
                uninstall_string: None,
                system_component: false,
            },
        ];

        let evaluated = evaluate_uninstall_entries(entries, &[], &[]);
        assert_eq!(evaluated.len(), 1);
        assert_eq!(evaluated[0].risk_level, MigrationRiskLevel::Blocked);
        assert!(
            evaluated[0]
                .block_reason
                .as_deref()
                .unwrap_or_default()
                .contains("多软件共享目录"),
            "expected shared directory conflict reason, got {:?}",
            evaluated[0].block_reason
        );
    }

    #[test]
    fn blocks_apps_containing_registered_windows_service_binaries() {
        let entries = vec![RawUninstallEntry {
            display_name: "MyDbServer".to_string(),
            publisher: Some("DbVendor".to_string()),
            install_location: Some(r"C:\Program Files\MyDbServer".to_string()),
            display_icon: None,
            uninstall_string: None,
            system_component: false,
        }];
        let service_paths = vec![PathBuf::from(r"C:\Program Files\MyDbServer\bin\dbservice.exe")];

        let evaluated = evaluate_uninstall_entries(entries, &service_paths, &[]);
        assert_eq!(evaluated.len(), 1);
        assert_eq!(evaluated[0].risk_level, MigrationRiskLevel::Blocked);
        assert!(
            evaluated[0]
                .block_reason
                .as_deref()
                .unwrap_or_default()
                .contains("常驻系统服务"),
            "expected service block reason, got {:?}",
            evaluated[0].block_reason
        );
    }

    #[test]
    fn blocks_uwp_system_components_antivirus_and_anticheat() {
        let entries = vec![
            RawUninstallEntry {
                display_name: "Store App".to_string(),
                publisher: Some("Microsoft".to_string()),
                install_location: Some(r"C:\Program Files\WindowsApps\Contoso.App_1.0".to_string()),
                display_icon: None,
                uninstall_string: None,
                system_component: false,
            },
            RawUninstallEntry {
                display_name: "Core Component".to_string(),
                publisher: Some("Microsoft".to_string()),
                install_location: Some(r"C:\Program Files\CoreComponent".to_string()),
                display_icon: None,
                uninstall_string: None,
                system_component: true,
            },
            RawUninstallEntry {
                display_name: "Huorong Internet Security".to_string(),
                publisher: Some("Huorong".to_string()),
                install_location: Some(r"C:\Program Files\Huorong\Sysdiag".to_string()),
                display_icon: None,
                uninstall_string: None,
                system_component: false,
            },
            RawUninstallEntry {
                display_name: "Riot Vanguard".to_string(),
                publisher: Some("Riot Games".to_string()),
                install_location: Some(r"C:\Program Files\Riot Vanguard".to_string()),
                display_icon: None,
                uninstall_string: None,
                system_component: false,
            },
        ];

        let evaluated = evaluate_uninstall_entries(entries, &[], &[]);
        assert_eq!(evaluated.len(), 4);
        for item in &evaluated {
            assert_eq!(
                item.risk_level,
                MigrationRiskLevel::Blocked,
                "expected {} to be Blocked",
                item.name
            );
            assert!(item.block_reason.is_some());
        }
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
        let (other_migrated, other_block) =
            check_ledger_conflict(Path::new(r"C:\Users\Alice\Documents\Tencent Files"), &ledger);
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
            RawUninstallEntry {
                display_name: "Google Chrome".to_string(),
                publisher: Some("Google LLC".to_string()),
                install_location: Some(r"C:\Program Files\Google\Chrome\Application".to_string()),
                display_icon: None,
                uninstall_string: None,
                system_component: false,
            },
            RawUninstallEntry {
                display_name: "Microsoft Edge".to_string(),
                publisher: Some("Microsoft Corporation".to_string()),
                install_location: Some(
                    r"C:\Program Files (x86)\Microsoft\Edge\Application".to_string(),
                ),
                display_icon: None,
                uninstall_string: None,
                system_component: false,
            },
            RawUninstallEntry {
                display_name: "Brave".to_string(),
                publisher: Some("Brave Software Inc".to_string()),
                install_location: Some(
                    r"C:\Program Files\BraveSoftware\Brave-Browser\Application".to_string(),
                ),
                display_icon: None,
                uninstall_string: None,
                system_component: false,
            },
            RawUninstallEntry {
                display_name: "Opera Stable 112.0".to_string(),
                publisher: Some("Opera Software".to_string()),
                install_location: Some(r"C:\Program Files\Opera".to_string()),
                display_icon: None,
                uninstall_string: None,
                system_component: false,
            },
        ];

        let evaluated = evaluate_uninstall_entries(entries, &[], &[]);
        assert_eq!(evaluated.len(), 4);
        for item in &evaluated {
            assert_eq!(
                item.risk_level,
                MigrationRiskLevel::Blocked,
                "expected browser {} to be Blocked",
                item.name
            );
            assert!(
                item.block_reason
                    .as_deref()
                    .unwrap_or_default()
                    .contains("浏览器本体依赖严格沙盒权限与自动更新"),
                "unexpected block reason for {}: {:?}",
                item.name,
                item.block_reason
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
        assert_eq!(svc_cand.risk_level, MigrationRiskLevel::Blocked);
        assert!(svc_cand
            .block_reason
            .as_deref()
            .unwrap_or_default()
            .contains("常驻系统服务"));

        let av_cand = results
            .iter()
            .find(|c| c.name == "ESET Security")
            .expect("AV candidate expected");
        assert_eq!(av_cand.risk_level, MigrationRiskLevel::Blocked);
        assert!(av_cand
            .block_reason
            .as_deref()
            .unwrap_or_default()
            .contains("杀毒软件"));
    }

    #[test]
    fn evaluates_mixed_ambiguous_group_parent_child_shared_conflict_and_exe_parsing() {
        // 1. Mixed group (one Clean via InstallLocation + one Ambiguous via DisplayIcon) -> Blocked.
        let mixed = vec![
            RawUninstallEntry {
                display_name: "SameApp".to_string(),
                publisher: Some("Vendor".to_string()),
                install_location: Some(r"C:\Program Files\SameApp\bin".to_string()),
                display_icon: None,
                uninstall_string: None,
                system_component: false,
            },
            RawUninstallEntry {
                display_name: "SameApp".to_string(),
                publisher: Some("Vendor".to_string()),
                install_location: None,
                display_icon: Some(r"C:\Program Files\SameApp\bin\same.exe,0".to_string()),
                uninstall_string: None,
                system_component: false,
            },
        ];
        let eval_mixed = evaluate_uninstall_entries(mixed, &[], &[]);
        assert_eq!(eval_mixed.len(), 1);
        assert_eq!(eval_mixed[0].risk_level, MigrationRiskLevel::Blocked);
        assert!(eval_mixed[0]
            .block_reason
            .as_deref()
            .unwrap_or_default()
            .contains("目录结构不明确"));

        // 2. Parent-child distinct apps conflict (e.g. VendorSuite and VendorSuite\SubTool).
        let parent_child = vec![
            RawUninstallEntry {
                display_name: "Alpha Suite".to_string(),
                publisher: Some("Alpha Corp".to_string()),
                install_location: Some(r"C:\Program Files\SharedParent".to_string()),
                display_icon: None,
                uninstall_string: None,
                system_component: false,
            },
            RawUninstallEntry {
                display_name: "Beta Plugin".to_string(),
                publisher: Some("Beta LLC".to_string()),
                install_location: Some(r"C:\Program Files\SharedParent\BetaPlugin".to_string()),
                display_icon: None,
                uninstall_string: None,
                system_component: false,
            },
        ];
        let eval_pc = evaluate_uninstall_entries(parent_child, &[], &[]);
        assert_eq!(eval_pc.len(), 2);
        for item in &eval_pc {
            assert_eq!(item.risk_level, MigrationRiskLevel::Blocked);
            assert!(item
                .block_reason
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
            resolve_uninstall_install_dir(Some(r"C:\Users\Alice\AppData\Local\Discord\app-1.0.9"), None, None),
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
}
