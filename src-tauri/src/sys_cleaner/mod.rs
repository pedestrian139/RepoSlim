//! Windows-only beginner-friendly basic cleanup ("一键清理") module.
//!
//! Covers five categories:
//! - `temp`: `%TEMP%` regular files older than 24 hours (skipping recent/future/unreadable timestamps)
//! - `browser_cache`: Edge/Chrome (`Default`, `Profile *` -> `Cache`, `Code Cache`, `GPUCache`) and
//!   Firefox (`Profiles\*` -> `cache2`)
//! - `thumbnails`: `%LOCALAPPDATA%\Microsoft\Windows\Explorer\thumbcache_*.db` (direct children only)
//! - `dx_shader`: `%LOCALAPPDATA%\D3DSCache`
//! - `recycle_bin`: per-drive Windows Recycle Bin via `SHQueryRecycleBinW` / `SHEmptyRecycleBinW`
//!
//! Security guarantees:
//! - Zero external processes (`cmd.exe`, `powershell.exe`, `cleanmgr.exe`, etc. are never invoked).
//! - Drive linkage: items 1–4 resolve their actual drive from `%TEMP%` / `%LOCALAPPDATA%` and are
//!   skipped if they do not reside on the selected drive.
//! - Anti-traversal: `has_reparse_ancestor` and `is_symlink_or_reparse` are enforced at entry and
//!   prior to every single file deletion.

use serde::{Deserialize, Serialize};

/// Available local fixed drives on Windows and the recommended default drive.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FixedDrivesInfo {
    pub drives: Vec<String>,
    pub default_drive: Option<String>,
}

/// Scan metadata and size summary for a single basic cleanup category.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BasicCleanupItem {
    pub id: String,
    pub label: String,
    pub description: String,
    pub default_checked: bool,
    pub risk_note: Option<String>,
    pub available_on_drive: bool,
    pub resolved_drive: Option<String>,
    pub bytes: u64,
    pub file_count: u64,
    pub running_processes: Vec<String>,
    pub note: Option<String>,
}

/// Full scan report for a selected drive.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BasicCleanupScanResult {
    pub drive: String,
    pub items: Vec<BasicCleanupItem>,
}

/// Per-category execution summary returned by `run_basic_cleanup`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BasicCleanupItemRunResult {
    pub id: String,
    pub label: String,
    pub freed_bytes: u64,
    pub deleted_files: u64,
    pub skipped_files: u64,
    pub skipped_reason: Option<String>,
}

/// Aggregate execution summary returned by `run_basic_cleanup`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BasicCleanupRunResult {
    pub drive: String,
    pub freed_bytes: u64,
    pub deleted_files: u64,
    pub skipped_files: u64,
    pub items: Vec<BasicCleanupItemRunResult>,
}

/// Lists local fixed drives (`DRIVE_FIXED`) on Windows and resolves the default drive.
pub fn list_fixed_drives() -> Result<FixedDrivesInfo, String> {
    #[cfg(windows)]
    {
        Ok(win_api::list_fixed_drives_win())
    }
    #[cfg(not(windows))]
    {
        Ok(FixedDrivesInfo {
            drives: Vec::new(),
            default_drive: None,
        })
    }
}

/// Scans the five basic cleanup categories for the given canonical drive root (e.g. `C:\`).
pub fn scan_basic_cleanup(drive: String) -> Result<BasicCleanupScanResult, String> {
    #[cfg(windows)]
    {
        let normalized_drive = engine::validate_drive_root(&drive)?;
        let env = engine::BasicCleanupEnv::from_system();
        Ok(engine::scan_with_env(&normalized_drive, &env))
    }
    #[cfg(not(windows))]
    {
        let _ = drive;
        Ok(BasicCleanupScanResult {
            drive: String::new(),
            items: Vec::new(),
        })
    }
}

/// Executes cleanup for selected category IDs belonging to `drive`.
pub fn run_basic_cleanup(
    drive: String,
    item_ids: Vec<String>,
) -> Result<BasicCleanupRunResult, String> {
    #[cfg(windows)]
    {
        let normalized_drive = engine::validate_drive_root(&drive)?;
        let env = engine::BasicCleanupEnv::from_system();
        Ok(engine::run_with_env(&normalized_drive, &item_ids, &env))
    }
    #[cfg(not(windows))]
    {
        let _ = (drive, item_ids);
        Ok(BasicCleanupRunResult {
            drive: String::new(),
            freed_bytes: 0,
            deleted_files: 0,
            skipped_files: 0,
            items: Vec::new(),
        })
    }
}

#[cfg(any(windows, test))]
mod engine {
    use std::collections::HashSet;
    use std::io::ErrorKind;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, SystemTime};

    use crate::rules::path_norm::{has_reparse_ancestor, is_symlink_or_reparse, to_fs_path};

    use super::{
        BasicCleanupItem, BasicCleanupItemRunResult, BasicCleanupRunResult, BasicCleanupScanResult,
    };

    pub const ITEM_TEMP: &str = "temp";
    pub const ITEM_BROWSER_CACHE: &str = "browser_cache";
    pub const ITEM_THUMBNAILS: &str = "thumbnails";
    pub const ITEM_DX_SHADER: &str = "dx_shader";
    pub const ITEM_RECYCLE_BIN: &str = "recycle_bin";

    const TEMP_MIN_AGE: Duration = Duration::from_secs(24 * 60 * 60);

    const CHROMIUM_CACHE_SUBDIRS: &[&str] = &["Cache", "Code Cache", "GPUCache"];

    #[derive(Debug, Clone)]
    pub struct RecycleBinStatus {
        pub available: bool,
        pub bytes: u64,
        pub file_count: u64,
        pub note: Option<String>,
    }

    pub struct BasicCleanupEnv {
        pub temp_dir: Option<PathBuf>,
        pub local_app_data: Option<PathBuf>,
        pub now: SystemTime,
        pub running_browsers: Vec<String>,
        pub temp_drive_override: Option<String>,
        pub local_app_data_drive_override: Option<String>,
        pub recycle_bin_override: Option<RecycleBinStatus>,
    }

    impl BasicCleanupEnv {
        #[cfg(windows)]
        pub fn from_system() -> Self {
            Self {
                temp_dir: std::env::var_os("TEMP")
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from),
                local_app_data: std::env::var_os("LOCALAPPDATA")
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from),
                now: SystemTime::now(),
                running_browsers: super::win_api::detect_running_browsers(),
                temp_drive_override: None,
                local_app_data_drive_override: None,
                recycle_bin_override: None,
            }
        }

        fn resolved_temp_drive(&self) -> Option<String> {
            self.temp_drive_override
                .clone()
                .or_else(|| self.temp_dir.as_deref().and_then(extract_drive_root))
        }

        fn resolved_local_app_data_drive(&self) -> Option<String> {
            self.local_app_data_drive_override
                .clone()
                .or_else(|| self.local_app_data.as_deref().and_then(extract_drive_root))
        }
    }

    /// Validates that `drive` is in canonical Windows drive root form (`X:\`, case-insensitive letter).
    /// Uses `.chars()` exclusively so non-ASCII/UTF-8 inputs can never panic on byte boundaries.
    pub fn validate_drive_root(drive: &str) -> Result<String, String> {
        let trimmed = drive.trim();
        let mut chars = trimmed.chars();
        let Some(letter) = chars.next() else {
            return Err("RS-SCN-002: 盘符不能为空，请提供类似 C:\\ 的规范盘符".to_string());
        };
        let Some(colon) = chars.next() else {
            return Err(format!(
                "RS-SCN-002: 无效的盘符格式 \"{trimmed}\"，应为类似 C:\\ 的规范盘符"
            ));
        };
        let Some(slash) = chars.next() else {
            return Err(format!(
                "RS-SCN-002: 无效的盘符格式 \"{trimmed}\"，应为类似 C:\\ 的规范盘符"
            ));
        };
        if letter.is_ascii_alphabetic() && colon == ':' && slash == '\\' && chars.next().is_none() {
            Ok(format!("{}:\\", letter.to_ascii_uppercase()))
        } else {
            Err(format!(
                "RS-SCN-002: 无效的盘符格式 \"{trimmed}\"，应为类似 C:\\ 的规范盘符"
            ))
        }
    }

    /// Extracts canonical drive root (`X:\`) from a Windows path without fixed byte-index slicing.
    pub fn extract_drive_root(path: &Path) -> Option<String> {
        let raw = path.to_string_lossy();
        let stripped = raw
            .trim()
            .strip_prefix(r"\\?\")
            .or_else(|| raw.trim().strip_prefix("//?/"))
            .unwrap_or(raw.trim());
        let mut chars = stripped.chars();
        let letter = chars.next()?;
        let colon = chars.next()?;
        if letter.is_ascii_alphabetic() && colon == ':' {
            Some(format!("{}:\\", letter.to_ascii_uppercase()))
        } else {
            None
        }
    }

    fn drives_match(selected_drive: &str, resolved_drive: Option<&str>) -> bool {
        matches!(resolved_drive, Some(d) if d.eq_ignore_ascii_case(selected_drive))
    }

    fn starts_with_ignore_ascii_case(haystack: &str, prefix: &str) -> bool {
        haystack
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
    }

    fn is_chromium_profile_dir(name: &str) -> bool {
        name.eq_ignore_ascii_case("Default") || starts_with_ignore_ascii_case(name, "Profile ")
    }

    fn is_thumbcache_db(name: &str) -> bool {
        let lower = name.to_ascii_lowercase();
        lower.starts_with("thumbcache_") && lower.ends_with(".db")
    }

    fn is_temp_file_eligible(meta: &std::fs::Metadata, now: SystemTime) -> bool {
        let Ok(modified) = meta.modified() else {
            return false;
        };
        let Ok(age) = now.duration_since(modified) else {
            // Modification time is in the future relative to `now`.
            return false;
        };
        age >= TEMP_MIN_AGE
    }

    #[derive(Default)]
    struct FileStats {
        bytes: u64,
        file_count: u64,
    }

    #[derive(Default)]
    struct DeleteStats {
        freed_bytes: u64,
        deleted_files: u64,
        skipped_files: u64,
    }

    fn entry_is_safe_root(root: &Path) -> bool {
        let fs_root = to_fs_path(root);
        match std::fs::symlink_metadata(&fs_root) {
            Ok(meta) => {
                if !meta.is_dir() || is_symlink_or_reparse(&meta) {
                    return false;
                }
            }
            Err(_) => return false,
        }
        matches!(has_reparse_ancestor(root), Ok(false))
    }

    fn walk_regular_files<F>(root: &Path, mut on_file: F)
    where
        F: FnMut(&Path, &std::fs::Metadata),
    {
        if !entry_is_safe_root(root) {
            return;
        }

        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let fs_dir = to_fs_path(&dir);
            let Ok(entries) = std::fs::read_dir(&fs_dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let child = dir.join(entry.file_name());
                let fs_child = to_fs_path(&child);
                let Ok(meta) = std::fs::symlink_metadata(&fs_child) else {
                    continue;
                };
                if is_symlink_or_reparse(&meta) {
                    continue;
                }
                if meta.is_dir() {
                    stack.push(child);
                } else if meta.is_file() {
                    on_file(&child, &meta);
                }
            }
        }
    }

    fn safe_remove_regular_file(
        file_path: &Path,
        min_age_check: Option<SystemTime>,
        stats: &mut DeleteStats,
    ) {
        match has_reparse_ancestor(file_path) {
            Ok(false) => {}
            Ok(true) => return,
            Err(err) if err.kind() == ErrorKind::NotFound => return,
            Err(_) => {
                stats.skipped_files += 1;
                return;
            }
        }

        let fs_path = to_fs_path(file_path);
        let meta = match std::fs::symlink_metadata(&fs_path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => return,
            Err(_) => {
                stats.skipped_files += 1;
                return;
            }
        };

        if is_symlink_or_reparse(&meta) || !meta.is_file() {
            return;
        }
        if let Some(now) = min_age_check {
            if !is_temp_file_eligible(&meta, now) {
                return;
            }
        }

        let file_len = meta.len();
        match std::fs::remove_file(&fs_path) {
            Ok(()) => {
                stats.freed_bytes = stats.freed_bytes.saturating_add(file_len);
                stats.deleted_files += 1;
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(_) => {
                stats.skipped_files += 1;
            }
        }
    }

    fn discover_browser_cache_dirs(local_app_data: &Path) -> Vec<PathBuf> {
        let mut cache_dirs = Vec::new();

        // Edge & Chrome: `User Data\{Default, Profile *}\{Cache, Code Cache, GPUCache}`
        let chromium_bases = [
            local_app_data.join("Microsoft").join("Edge").join("User Data"),
            local_app_data.join("Google").join("Chrome").join("User Data"),
        ];
        for user_data in chromium_bases {
            if !entry_is_safe_root(&user_data) {
                continue;
            }
            let Ok(entries) = std::fs::read_dir(to_fs_path(&user_data)) else {
                continue;
            };
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(name_str) = name.to_str() else {
                    continue;
                };
                if !is_chromium_profile_dir(name_str) {
                    continue;
                }
                let profile_dir = user_data.join(&name);
                let Ok(meta) = std::fs::symlink_metadata(to_fs_path(&profile_dir)) else {
                    continue;
                };
                if !meta.is_dir() || is_symlink_or_reparse(&meta) {
                    continue;
                }
                for sub in CHROMIUM_CACHE_SUBDIRS {
                    let candidate = profile_dir.join(sub);
                    if entry_is_safe_root(&candidate) {
                        cache_dirs.push(candidate);
                    }
                }
            }
        }

        // Firefox: `Mozilla\Firefox\Profiles\*\cache2`
        let firefox_profiles = local_app_data
            .join("Mozilla")
            .join("Firefox")
            .join("Profiles");
        if entry_is_safe_root(&firefox_profiles) {
            if let Ok(entries) = std::fs::read_dir(to_fs_path(&firefox_profiles)) {
                for entry in entries.flatten() {
                    let profile_dir = firefox_profiles.join(entry.file_name());
                    let Ok(meta) = std::fs::symlink_metadata(to_fs_path(&profile_dir)) else {
                        continue;
                    };
                    if !meta.is_dir() || is_symlink_or_reparse(&meta) {
                        continue;
                    }
                    let cache2 = profile_dir.join("cache2");
                    if entry_is_safe_root(&cache2) {
                        cache_dirs.push(cache2);
                    }
                }
            }
        }

        cache_dirs
    }

    fn visit_thumbnail_files<F>(local_app_data: &Path, mut on_file: F)
    where
        F: FnMut(&Path, &std::fs::Metadata),
    {
        let explorer_dir = local_app_data
            .join("Microsoft")
            .join("Windows")
            .join("Explorer");
        if !entry_is_safe_root(&explorer_dir) {
            return;
        }
        let Ok(entries) = std::fs::read_dir(to_fs_path(&explorer_dir)) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if !is_thumbcache_db(name_str) {
                continue;
            }
            let file_path = explorer_dir.join(&name);
            let Ok(meta) = std::fs::symlink_metadata(to_fs_path(&file_path)) else {
                continue;
            };
            if is_symlink_or_reparse(&meta) || !meta.is_file() {
                continue;
            }
            on_file(&file_path, &meta);
        }
    }

    fn query_recycle_bin(drive: &str, env: &BasicCleanupEnv) -> RecycleBinStatus {
        if let Some(status) = &env.recycle_bin_override {
            return status.clone();
        }
        #[cfg(windows)]
        {
            super::win_api::query_recycle_bin_win(drive)
        }
        #[cfg(not(windows))]
        {
            let _ = drive;
            RecycleBinStatus {
                available: false,
                bytes: 0,
                file_count: 0,
                note: Some("仅支持 Windows 回收站".to_string()),
            }
        }
    }

    fn empty_recycle_bin(drive: &str, env: &BasicCleanupEnv) -> BasicCleanupItemRunResult {
        if env.recycle_bin_override.is_some() {
            return BasicCleanupItemRunResult {
                id: ITEM_RECYCLE_BIN.to_string(),
                label: "回收站".to_string(),
                freed_bytes: 0,
                deleted_files: 0,
                skipped_files: 0,
                skipped_reason: Some("测试模式未执行真实回收站清空".to_string()),
            };
        }
        #[cfg(windows)]
        {
            super::win_api::empty_recycle_bin_win(drive)
        }
        #[cfg(not(windows))]
        {
            let _ = drive;
            BasicCleanupItemRunResult {
                id: ITEM_RECYCLE_BIN.to_string(),
                label: "回收站".to_string(),
                freed_bytes: 0,
                deleted_files: 0,
                skipped_files: 0,
                skipped_reason: Some("仅支持 Windows 回收站".to_string()),
            }
        }
    }

    fn unavailable_note(resolved_drive: Option<&str>, missing_label: &str) -> Option<String> {
        match resolved_drive {
            Some(d) => Some(format!("当前位于 {d}")),
            None => Some(missing_label.to_string()),
        }
    }

    pub fn scan_with_env(drive: &str, env: &BasicCleanupEnv) -> BasicCleanupScanResult {
        let mut items = Vec::with_capacity(5);

        // 1. temp
        let temp_drive = env.resolved_temp_drive();
        if drives_match(drive, temp_drive.as_deref()) {
            let mut stats = FileStats::default();
            if let Some(temp_dir) = &env.temp_dir {
                walk_regular_files(temp_dir, |_path, meta| {
                    if is_temp_file_eligible(meta, env.now) {
                        stats.bytes = stats.bytes.saturating_add(meta.len());
                        stats.file_count += 1;
                    }
                });
            }
            items.push(BasicCleanupItem {
                id: ITEM_TEMP.to_string(),
                label: "用户临时文件".to_string(),
                description: "清理超过 24 小时的系统与软件临时文件，保留近期正在使用的文件"
                    .to_string(),
                default_checked: true,
                risk_note: None,
                available_on_drive: true,
                resolved_drive: temp_drive,
                bytes: stats.bytes,
                file_count: stats.file_count,
                running_processes: Vec::new(),
                note: None,
            });
        } else {
            items.push(BasicCleanupItem {
                id: ITEM_TEMP.to_string(),
                label: "用户临时文件".to_string(),
                description: "清理超过 24 小时的系统与软件临时文件，保留近期正在使用的文件"
                    .to_string(),
                default_checked: true,
                risk_note: None,
                available_on_drive: false,
                resolved_drive: temp_drive.clone(),
                bytes: 0,
                file_count: 0,
                running_processes: Vec::new(),
                note: unavailable_note(temp_drive.as_deref(), "未找到用户临时目录"),
            });
        }

        let local_drive = env.resolved_local_app_data_drive();
        let local_available = drives_match(drive, local_drive.as_deref());

        // 2. browser_cache
        if local_available {
            let mut stats = FileStats::default();
            if let Some(local_dir) = &env.local_app_data {
                for cache_dir in discover_browser_cache_dirs(local_dir) {
                    walk_regular_files(&cache_dir, |_path, meta| {
                        stats.bytes = stats.bytes.saturating_add(meta.len());
                        stats.file_count += 1;
                    });
                }
            }
            items.push(BasicCleanupItem {
                id: ITEM_BROWSER_CACHE.to_string(),
                label: "浏览器页面缓存".to_string(),
                description:
                    "清理 Edge、Chrome、Firefox 的网页与资源缓存，绝不触碰登录状态、密码与书签"
                        .to_string(),
                default_checked: true,
                risk_note: None,
                available_on_drive: true,
                resolved_drive: local_drive.clone(),
                bytes: stats.bytes,
                file_count: stats.file_count,
                running_processes: env.running_browsers.clone(),
                note: None,
            });
        } else {
            items.push(BasicCleanupItem {
                id: ITEM_BROWSER_CACHE.to_string(),
                label: "浏览器页面缓存".to_string(),
                description:
                    "清理 Edge、Chrome、Firefox 的网页与资源缓存，绝不触碰登录状态、密码与书签"
                        .to_string(),
                default_checked: true,
                risk_note: None,
                available_on_drive: false,
                resolved_drive: local_drive.clone(),
                bytes: 0,
                file_count: 0,
                running_processes: Vec::new(),
                note: unavailable_note(local_drive.as_deref(), "未找到本地应用数据目录"),
            });
        }

        // 3. thumbnails
        if local_available {
            let mut stats = FileStats::default();
            if let Some(local_dir) = &env.local_app_data {
                visit_thumbnail_files(local_dir, |_path, meta| {
                    stats.bytes = stats.bytes.saturating_add(meta.len());
                    stats.file_count += 1;
                });
            }
            items.push(BasicCleanupItem {
                id: ITEM_THUMBNAILS.to_string(),
                label: "缩略图缓存".to_string(),
                description: "清理资源管理器生成的图片与视频缩略图缓存，系统会按需自动重建"
                    .to_string(),
                default_checked: true,
                risk_note: None,
                available_on_drive: true,
                resolved_drive: local_drive.clone(),
                bytes: stats.bytes,
                file_count: stats.file_count,
                running_processes: Vec::new(),
                note: None,
            });
        } else {
            items.push(BasicCleanupItem {
                id: ITEM_THUMBNAILS.to_string(),
                label: "缩略图缓存".to_string(),
                description: "清理资源管理器生成的图片与视频缩略图缓存，系统会按需自动重建"
                    .to_string(),
                default_checked: true,
                risk_note: None,
                available_on_drive: false,
                resolved_drive: local_drive.clone(),
                bytes: 0,
                file_count: 0,
                running_processes: Vec::new(),
                note: unavailable_note(local_drive.as_deref(), "未找到本地应用数据目录"),
            });
        }

        // 4. dx_shader
        if local_available {
            let mut stats = FileStats::default();
            if let Some(local_dir) = &env.local_app_data {
                let d3ds_dir = local_dir.join("D3DSCache");
                walk_regular_files(&d3ds_dir, |_path, meta| {
                    stats.bytes = stats.bytes.saturating_add(meta.len());
                    stats.file_count += 1;
                });
            }
            items.push(BasicCleanupItem {
                id: ITEM_DX_SHADER.to_string(),
                label: "DirectX 着色器缓存".to_string(),
                description: "清理显卡与游戏生成的 DirectX 着色器预编译缓存".to_string(),
                default_checked: false,
                risk_note: Some("清理后游戏首次进入可能会重新编译着色器，短暂轻微卡顿。".to_string()),
                available_on_drive: true,
                resolved_drive: local_drive.clone(),
                bytes: stats.bytes,
                file_count: stats.file_count,
                running_processes: Vec::new(),
                note: None,
            });
        } else {
            items.push(BasicCleanupItem {
                id: ITEM_DX_SHADER.to_string(),
                label: "DirectX 着色器缓存".to_string(),
                description: "清理显卡与游戏生成的 DirectX 着色器预编译缓存".to_string(),
                default_checked: false,
                risk_note: Some("清理后游戏首次进入可能会重新编译着色器，短暂轻微卡顿。".to_string()),
                available_on_drive: false,
                resolved_drive: local_drive.clone(),
                bytes: 0,
                file_count: 0,
                running_processes: Vec::new(),
                note: unavailable_note(local_drive.as_deref(), "未找到本地应用数据目录"),
            });
        }

        // 5. recycle_bin
        let rb = query_recycle_bin(drive, env);
        items.push(BasicCleanupItem {
            id: ITEM_RECYCLE_BIN.to_string(),
            label: "回收站".to_string(),
            description: "清空当前所选盘符的 Windows 回收站".to_string(),
            default_checked: false,
            risk_note: Some("清空当前所选盘符的回收站后通常难以恢复。".to_string()),
            available_on_drive: rb.available,
            resolved_drive: Some(drive.to_string()),
            bytes: rb.bytes,
            file_count: rb.file_count,
            running_processes: Vec::new(),
            note: rb.note,
        });

        BasicCleanupScanResult {
            drive: drive.to_string(),
            items,
        }
    }

    pub fn run_with_env(
        drive: &str,
        item_ids: &[String],
        env: &BasicCleanupEnv,
    ) -> BasicCleanupRunResult {
        let requested: HashSet<&str> = item_ids.iter().map(String::as_str).collect();
        let mut results = Vec::new();

        let temp_drive = env.resolved_temp_drive();
        let local_drive = env.resolved_local_app_data_drive();
        let local_available = drives_match(drive, local_drive.as_deref());

        if requested.contains(ITEM_TEMP) {
            if drives_match(drive, temp_drive.as_deref()) {
                let mut stats = DeleteStats::default();
                if let Some(temp_dir) = &env.temp_dir {
                    let mut candidates = Vec::new();
                    walk_regular_files(temp_dir, |path, meta| {
                        if is_temp_file_eligible(meta, env.now) {
                            candidates.push(path.to_path_buf());
                        }
                    });
                    for file in candidates {
                        safe_remove_regular_file(&file, Some(env.now), &mut stats);
                    }
                }
                results.push(BasicCleanupItemRunResult {
                    id: ITEM_TEMP.to_string(),
                    label: "用户临时文件".to_string(),
                    freed_bytes: stats.freed_bytes,
                    deleted_files: stats.deleted_files,
                    skipped_files: stats.skipped_files,
                    skipped_reason: None,
                });
            } else {
                results.push(BasicCleanupItemRunResult {
                    id: ITEM_TEMP.to_string(),
                    label: "用户临时文件".to_string(),
                    freed_bytes: 0,
                    deleted_files: 0,
                    skipped_files: 0,
                    skipped_reason: unavailable_note(temp_drive.as_deref(), "未找到用户临时目录"),
                });
            }
        }

        if requested.contains(ITEM_BROWSER_CACHE) {
            if local_available {
                let mut stats = DeleteStats::default();
                if let Some(local_dir) = &env.local_app_data {
                    let mut candidates = Vec::new();
                    for cache_dir in discover_browser_cache_dirs(local_dir) {
                        walk_regular_files(&cache_dir, |path, _meta| {
                            candidates.push(path.to_path_buf());
                        });
                    }
                    for file in candidates {
                        safe_remove_regular_file(&file, None, &mut stats);
                    }
                }
                results.push(BasicCleanupItemRunResult {
                    id: ITEM_BROWSER_CACHE.to_string(),
                    label: "浏览器页面缓存".to_string(),
                    freed_bytes: stats.freed_bytes,
                    deleted_files: stats.deleted_files,
                    skipped_files: stats.skipped_files,
                    skipped_reason: None,
                });
            } else {
                results.push(BasicCleanupItemRunResult {
                    id: ITEM_BROWSER_CACHE.to_string(),
                    label: "浏览器页面缓存".to_string(),
                    freed_bytes: 0,
                    deleted_files: 0,
                    skipped_files: 0,
                    skipped_reason: unavailable_note(
                        local_drive.as_deref(),
                        "未找到本地应用数据目录",
                    ),
                });
            }
        }

        if requested.contains(ITEM_THUMBNAILS) {
            if local_available {
                let mut stats = DeleteStats::default();
                if let Some(local_dir) = &env.local_app_data {
                    let mut candidates = Vec::new();
                    visit_thumbnail_files(local_dir, |path, _meta| {
                        candidates.push(path.to_path_buf());
                    });
                    for file in candidates {
                        safe_remove_regular_file(&file, None, &mut stats);
                    }
                }
                results.push(BasicCleanupItemRunResult {
                    id: ITEM_THUMBNAILS.to_string(),
                    label: "缩略图缓存".to_string(),
                    freed_bytes: stats.freed_bytes,
                    deleted_files: stats.deleted_files,
                    skipped_files: stats.skipped_files,
                    skipped_reason: None,
                });
            } else {
                results.push(BasicCleanupItemRunResult {
                    id: ITEM_THUMBNAILS.to_string(),
                    label: "缩略图缓存".to_string(),
                    freed_bytes: 0,
                    deleted_files: 0,
                    skipped_files: 0,
                    skipped_reason: unavailable_note(
                        local_drive.as_deref(),
                        "未找到本地应用数据目录",
                    ),
                });
            }
        }

        if requested.contains(ITEM_DX_SHADER) {
            if local_available {
                let mut stats = DeleteStats::default();
                if let Some(local_dir) = &env.local_app_data {
                    let d3ds_dir = local_dir.join("D3DSCache");
                    let mut candidates = Vec::new();
                    walk_regular_files(&d3ds_dir, |path, _meta| {
                        candidates.push(path.to_path_buf());
                    });
                    for file in candidates {
                        safe_remove_regular_file(&file, None, &mut stats);
                    }
                }
                results.push(BasicCleanupItemRunResult {
                    id: ITEM_DX_SHADER.to_string(),
                    label: "DirectX 着色器缓存".to_string(),
                    freed_bytes: stats.freed_bytes,
                    deleted_files: stats.deleted_files,
                    skipped_files: stats.skipped_files,
                    skipped_reason: None,
                });
            } else {
                results.push(BasicCleanupItemRunResult {
                    id: ITEM_DX_SHADER.to_string(),
                    label: "DirectX 着色器缓存".to_string(),
                    freed_bytes: 0,
                    deleted_files: 0,
                    skipped_files: 0,
                    skipped_reason: unavailable_note(
                        local_drive.as_deref(),
                        "未找到本地应用数据目录",
                    ),
                });
            }
        }

        if requested.contains(ITEM_RECYCLE_BIN) {
            results.push(empty_recycle_bin(drive, env));
        }

        let freed_bytes = results
            .iter()
            .fold(0u64, |acc, r| acc.saturating_add(r.freed_bytes));
        let deleted_files = results
            .iter()
            .fold(0u64, |acc, r| acc.saturating_add(r.deleted_files));
        let skipped_files = results
            .iter()
            .fold(0u64, |acc, r| acc.saturating_add(r.skipped_files));

        BasicCleanupRunResult {
            drive: drive.to_string(),
            freed_bytes,
            deleted_files,
            skipped_files,
            items: results,
        }
    }
}

#[cfg(windows)]
mod win_api {
    use std::collections::BTreeSet;
    use std::mem::{size_of, zeroed};
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::UI::Shell::{
        SHEmptyRecycleBinW, SHQueryRecycleBinW, SHERB_NOCONFIRMATION, SHERB_NOPROGRESSUI,
        SHERB_NOSOUND, SHQUERYRBINFO,
    };

    use super::engine::{RecycleBinStatus, ITEM_RECYCLE_BIN};
    use super::{BasicCleanupItemRunResult, FixedDrivesInfo};

    const DRIVE_FIXED: u32 = 3;

    struct HandleGuard(HANDLE);

    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn normalize_system_drive_env(raw: &str) -> Option<String> {
        let mut chars = raw.trim().chars();
        let letter = chars.next()?;
        let colon = chars.next()?;
        if letter.is_ascii_alphabetic() && colon == ':' {
            Some(format!("{}:\\", letter.to_ascii_uppercase()))
        } else {
            None
        }
    }

    pub fn list_fixed_drives_win() -> FixedDrivesInfo {
        let mask = unsafe { GetLogicalDrives() };
        let mut drives = Vec::new();
        for bit in 0..26u32 {
            if (mask & (1u32 << bit)) == 0 {
                continue;
            }
            let letter = (b'A' + bit as u8) as char;
            let root = format!("{letter}:\\");
            let wide = to_wide_null(&root);
            let drive_type = unsafe { GetDriveTypeW(wide.as_ptr()) };
            if drive_type == DRIVE_FIXED {
                drives.push(root);
            }
        }

        let sys_drive = std::env::var("SystemDrive")
            .ok()
            .and_then(|v| normalize_system_drive_env(&v));

        let default_drive = sys_drive
            .and_then(|sd| {
                drives
                    .iter()
                    .find(|d| d.eq_ignore_ascii_case(&sd))
                    .cloned()
            })
            .or_else(|| {
                drives
                    .iter()
                    .find(|d| d.eq_ignore_ascii_case(r"C:\"))
                    .cloned()
            })
            .or_else(|| drives.first().cloned());

        FixedDrivesInfo {
            drives,
            default_drive,
        }
    }

    /// Detects running target browsers via ToolHelp32 process snapshot (never calls `OpenProcess`).
    pub fn detect_running_browsers() -> Vec<String> {
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snapshot.is_null() || snapshot == INVALID_HANDLE_VALUE {
            return Vec::new();
        }
        let _guard = HandleGuard(snapshot);

        let mut entry: PROCESSENTRY32W = unsafe { zeroed() };
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;

        let mut found = BTreeSet::new();
        let mut ok = unsafe { Process32FirstW(snapshot, &mut entry) };
        while ok != 0 {
            let len = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            let exe = String::from_utf16_lossy(&entry.szExeFile[..len]);
            if exe.eq_ignore_ascii_case("msedge.exe") {
                found.insert("msedge.exe".to_string());
            } else if exe.eq_ignore_ascii_case("chrome.exe") {
                found.insert("chrome.exe".to_string());
            } else if exe.eq_ignore_ascii_case("firefox.exe") {
                found.insert("firefox.exe".to_string());
            }
            ok = unsafe { Process32NextW(snapshot, &mut entry) };
        }

        found.into_iter().collect()
    }

    pub fn query_recycle_bin_win(drive: &str) -> RecycleBinStatus {
        let wide_root = to_wide_null(drive);
        let mut info = SHQUERYRBINFO {
            cbSize: size_of::<SHQUERYRBINFO>() as u32,
            i64Size: 0,
            i64NumItems: 0,
        };
        let hr = unsafe { SHQueryRecycleBinW(wide_root.as_ptr(), &mut info) };
        if hr == 0 {
            RecycleBinStatus {
                available: true,
                bytes: u64::try_from(info.i64Size).unwrap_or(0),
                file_count: u64::try_from(info.i64NumItems).unwrap_or(0),
                note: None,
            }
        } else {
            RecycleBinStatus {
                available: false,
                bytes: 0,
                file_count: 0,
                note: Some(format!(
                    "RS-SCN-003: 无法读取该盘回收站状态 (0x{:08X})",
                    hr as u32
                )),
            }
        }
    }

    pub fn empty_recycle_bin_win(drive: &str) -> BasicCleanupItemRunResult {
        let before = query_recycle_bin_win(drive);
        if !before.available {
            return BasicCleanupItemRunResult {
                id: ITEM_RECYCLE_BIN.to_string(),
                label: "回收站".to_string(),
                freed_bytes: 0,
                deleted_files: 0,
                skipped_files: 0,
                skipped_reason: before.note,
            };
        }
        if before.bytes == 0 && before.file_count == 0 {
            return BasicCleanupItemRunResult {
                id: ITEM_RECYCLE_BIN.to_string(),
                label: "回收站".to_string(),
                freed_bytes: 0,
                deleted_files: 0,
                skipped_files: 0,
                skipped_reason: None,
            };
        }

        let wide_root = to_wide_null(drive);
        let flags = SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND;
        let hr = unsafe { SHEmptyRecycleBinW(null_mut(), wide_root.as_ptr(), flags) };
        let after = query_recycle_bin_win(drive);

        if hr == 0 {
            let freed_bytes = before.bytes.saturating_sub(after.bytes);
            let deleted_files = before.file_count.saturating_sub(after.file_count);
            BasicCleanupItemRunResult {
                id: ITEM_RECYCLE_BIN.to_string(),
                label: "回收站".to_string(),
                freed_bytes,
                deleted_files,
                skipped_files: after.file_count,
                skipped_reason: None,
            }
        } else {
            let freed_bytes = if after.available {
                before.bytes.saturating_sub(after.bytes)
            } else {
                0
            };
            let deleted_files = if after.available {
                before.file_count.saturating_sub(after.file_count)
            } else {
                0
            };
            let remaining = if after.available {
                after.file_count.max(1)
            } else {
                before.file_count.max(1)
            };
            BasicCleanupItemRunResult {
                id: ITEM_RECYCLE_BIN.to_string(),
                label: "回收站".to_string(),
                freed_bytes,
                deleted_files,
                skipped_files: remaining,
                skipped_reason: Some(format!(
                    "RS-CLN-004: 清空回收站未完全成功 (0x{:08X})",
                    hr as u32
                )),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs::{self, File};
    use std::io::Write;
    use std::path::Path;
    use std::time::{Duration, SystemTime};

    use tempfile::TempDir;

    use super::engine::{
        extract_drive_root, run_with_env, scan_with_env, validate_drive_root, BasicCleanupEnv,
        RecycleBinStatus, ITEM_BROWSER_CACHE, ITEM_DX_SHADER, ITEM_RECYCLE_BIN, ITEM_TEMP,
        ITEM_THUMBNAILS,
    };

    fn write_bytes_with_mtime(path: &Path, content: &[u8], mtime: Option<SystemTime>) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        let mut f = File::create(path).unwrap();
        f.write_all(content).unwrap();
        f.flush().unwrap();
        if let Some(ts) = mtime {
            f.set_modified(ts).unwrap();
        }
    }

    fn mock_recycle_bin_empty() -> RecycleBinStatus {
        RecycleBinStatus {
            available: true,
            bytes: 0,
            file_count: 0,
            note: None,
        }
    }

    #[test]
    fn temp_filters_24h_window_and_future_timestamps() {
        let tmp = TempDir::new().unwrap();
        let temp_root = tmp.path().join("Temp");
        let now = SystemTime::now();

        let old_file = temp_root.join("old.tmp");
        let recent_file = temp_root.join("nested").join("recent.tmp");
        let future_file = temp_root.join("future.tmp");

        write_bytes_with_mtime(&old_file, &[b'a'; 120], Some(now - Duration::from_secs(26 * 3600)));
        write_bytes_with_mtime(&recent_file, &[b'b'; 80], Some(now - Duration::from_secs(2 * 3600)));
        write_bytes_with_mtime(&future_file, &[b'c'; 60], Some(now + Duration::from_secs(3600)));

        let env = BasicCleanupEnv {
            temp_dir: Some(temp_root),
            local_app_data: None,
            now,
            running_browsers: Vec::new(),
            temp_drive_override: Some(r"C:\".to_string()),
            local_app_data_drive_override: Some(r"C:\".to_string()),
            recycle_bin_override: Some(mock_recycle_bin_empty()),
        };

        let scan = scan_with_env(r"C:\", &env);
        let temp_item = scan.items.iter().find(|i| i.id == ITEM_TEMP).unwrap();
        assert!(temp_item.available_on_drive);
        assert_eq!(temp_item.bytes, 120);
        assert_eq!(temp_item.file_count, 1);

        let run = run_with_env(r"C:\", &[ITEM_TEMP.to_string()], &env);
        assert_eq!(run.freed_bytes, 120);
        assert_eq!(run.deleted_files, 1);
        assert_eq!(run.skipped_files, 0);
        assert!(!old_file.exists());
        assert!(recent_file.exists());
        assert!(future_file.exists());
    }

    #[test]
    fn browser_cache_discovers_multi_profiles_and_preserves_sensitive_data() {
        let tmp = TempDir::new().unwrap();
        let local = tmp.path().join("LocalAppData");

        // Edge Default + Profile 1
        let edge_default_cache = local.join("Microsoft/Edge/User Data/Default/Cache/c1.bin");
        let edge_default_cookies = local.join("Microsoft/Edge/User Data/Default/Cookies");
        let edge_p1_code_cache = local.join("Microsoft/Edge/User Data/Profile 1/Code Cache/js.bin");
        let edge_p1_history = local.join("Microsoft/Edge/User Data/Profile 1/History");
        // Chrome Default GPUCache + Bookmarks
        let chrome_gpu = local.join("Google/Chrome/User Data/Default/GPUCache/g1.bin");
        let chrome_bookmarks = local.join("Google/Chrome/User Data/Default/Bookmarks");
        // Firefox profile cache2 + places.sqlite
        let ff_cache = local.join("Mozilla/Firefox/Profiles/abc.default/cache2/entries/e1");
        let ff_places = local.join("Mozilla/Firefox/Profiles/abc.default/places.sqlite");

        write_bytes_with_mtime(&edge_default_cache, &[1; 100], None);
        write_bytes_with_mtime(&edge_default_cookies, &[2; 500], None);
        write_bytes_with_mtime(&edge_p1_code_cache, &[3; 200], None);
        write_bytes_with_mtime(&edge_p1_history, &[4; 600], None);
        write_bytes_with_mtime(&chrome_gpu, &[5; 300], None);
        write_bytes_with_mtime(&chrome_bookmarks, &[6; 700], None);
        write_bytes_with_mtime(&ff_cache, &[7; 400], None);
        write_bytes_with_mtime(&ff_places, &[8; 800], None);

        let env = BasicCleanupEnv {
            temp_dir: None,
            local_app_data: Some(local),
            now: SystemTime::now(),
            running_browsers: vec!["msedge.exe".to_string()],
            temp_drive_override: Some(r"C:\".to_string()),
            local_app_data_drive_override: Some(r"C:\".to_string()),
            recycle_bin_override: Some(mock_recycle_bin_empty()),
        };

        let scan = scan_with_env(r"C:\", &env);
        let item = scan.items.iter().find(|i| i.id == ITEM_BROWSER_CACHE).unwrap();
        assert!(item.available_on_drive);
        assert_eq!(item.bytes, 1000);
        assert_eq!(item.file_count, 4);
        assert_eq!(item.running_processes, vec!["msedge.exe".to_string()]);

        let run = run_with_env(r"C:\", &[ITEM_BROWSER_CACHE.to_string()], &env);
        assert_eq!(run.freed_bytes, 1000);
        assert_eq!(run.deleted_files, 4);
        assert!(!edge_default_cache.exists());
        assert!(!edge_p1_code_cache.exists());
        assert!(!chrome_gpu.exists());
        assert!(!ff_cache.exists());
        // Sensitive files must remain completely untouched!
        assert!(edge_default_cookies.exists());
        assert!(edge_p1_history.exists());
        assert!(chrome_bookmarks.exists());
        assert!(ff_places.exists());
    }

    #[test]
    fn thumbnails_match_thumbcache_db_case_insensitively_and_ignore_others() {
        let tmp = TempDir::new().unwrap();
        let local = tmp.path().join("LocalAppData");
        let explorer = local.join("Microsoft/Windows/Explorer");

        let t1 = explorer.join("thumbcache_256.db");
        let t2 = explorer.join("ThumbCache_IDX.DB");
        let other = explorer.join("iconcache_32.db");
        let nested = explorer.join("sub/thumbcache_96.db");

        write_bytes_with_mtime(&t1, &[1; 50], None);
        write_bytes_with_mtime(&t2, &[2; 75], None);
        write_bytes_with_mtime(&other, &[3; 999], None);
        write_bytes_with_mtime(&nested, &[4; 888], None);

        let env = BasicCleanupEnv {
            temp_dir: None,
            local_app_data: Some(local),
            now: SystemTime::now(),
            running_browsers: Vec::new(),
            temp_drive_override: Some(r"C:\".to_string()),
            local_app_data_drive_override: Some(r"C:\".to_string()),
            recycle_bin_override: Some(mock_recycle_bin_empty()),
        };

        let scan = scan_with_env(r"C:\", &env);
        let item = scan.items.iter().find(|i| i.id == ITEM_THUMBNAILS).unwrap();
        assert_eq!(item.bytes, 125);
        assert_eq!(item.file_count, 2);

        let run = run_with_env(r"C:\", &[ITEM_THUMBNAILS.to_string()], &env);
        assert_eq!(run.freed_bytes, 125);
        assert_eq!(run.deleted_files, 2);
        assert!(!t1.exists());
        assert!(!t2.exists());
        assert!(other.exists());
        assert!(nested.exists());
    }

    #[test]
    fn drive_mismatch_marks_unavailable_and_skips_deletion() {
        let tmp = TempDir::new().unwrap();
        let temp_root = tmp.path().join("Temp");
        let local = tmp.path().join("LocalAppData");
        let now = SystemTime::now();

        let old_temp = temp_root.join("old.tmp");
        let shader = local.join("D3DSCache/shader.bin");
        write_bytes_with_mtime(&old_temp, &[1; 100], Some(now - Duration::from_secs(48 * 3600)));
        write_bytes_with_mtime(&shader, &[2; 200], None);

        let env = BasicCleanupEnv {
            temp_dir: Some(temp_root),
            local_app_data: Some(local),
            now,
            running_browsers: Vec::new(),
            temp_drive_override: Some(r"C:\".to_string()),
            local_app_data_drive_override: Some(r"C:\".to_string()),
            recycle_bin_override: Some(mock_recycle_bin_empty()),
        };

        let scan = scan_with_env(r"D:\", &env);
        for id in [ITEM_TEMP, ITEM_BROWSER_CACHE, ITEM_THUMBNAILS, ITEM_DX_SHADER] {
            let item = scan.items.iter().find(|i| i.id == id).unwrap();
            assert!(!item.available_on_drive, "{id} should be unavailable on D:\\");
            assert_eq!(item.bytes, 0);
            assert_eq!(item.file_count, 0);
            assert_eq!(item.note.as_deref(), Some(r"当前位于 C:\"));
        }
        let rb = scan.items.iter().find(|i| i.id == ITEM_RECYCLE_BIN).unwrap();
        assert!(rb.available_on_drive);

        let run = run_with_env(
            r"D:\",
            &[ITEM_TEMP.to_string(), ITEM_DX_SHADER.to_string()],
            &env,
        );
        assert_eq!(run.freed_bytes, 0);
        assert_eq!(run.deleted_files, 0);
        assert!(old_temp.exists());
        assert!(shader.exists());
    }

    #[test]
    fn missing_directories_silently_return_zero() {
        let tmp = TempDir::new().unwrap();
        let env = BasicCleanupEnv {
            temp_dir: Some(tmp.path().join("does-not-exist-temp")),
            local_app_data: Some(tmp.path().join("does-not-exist-local")),
            now: SystemTime::now(),
            running_browsers: Vec::new(),
            temp_drive_override: Some(r"C:\".to_string()),
            local_app_data_drive_override: Some(r"C:\".to_string()),
            recycle_bin_override: Some(mock_recycle_bin_empty()),
        };

        let scan = scan_with_env(r"C:\", &env);
        assert_eq!(scan.items.len(), 5);
        for item in &scan.items {
            assert!(item.available_on_drive);
            assert_eq!(item.bytes, 0);
            assert_eq!(item.file_count, 0);
        }
    }

    #[test]
    fn drive_validation_and_utf8_paths_never_panic() {
        assert_eq!(validate_drive_root(r"c:\").unwrap(), r"C:\");
        assert!(validate_drive_root("C:").is_err());
        assert!(validate_drive_root(r"C:\Users").is_err());
        assert!(validate_drive_root("中文:\\").is_err());
        assert_eq!(
            extract_drive_root(Path::new(r"\\?\D:\中文目录\缓存")),
            Some(r"D:\".to_string())
        );
        assert_eq!(extract_drive_root(Path::new("中文无盘符")), None);
    }

    #[test]
    fn serde_outputs_use_camel_case_contract() {
        let drives_json = serde_json::to_value(super::FixedDrivesInfo {
            drives: vec![r"C:\".to_string(), r"D:\".to_string()],
            default_drive: Some(r"C:\".to_string()),
        })
        .unwrap();
        assert_eq!(drives_json["defaultDrive"], r"C:\");
        assert!(drives_json.get("default_drive").is_none());

        let scan_json = serde_json::to_value(super::BasicCleanupScanResult {
            drive: r"C:\".to_string(),
            items: vec![super::BasicCleanupItem {
                id: ITEM_TEMP.to_string(),
                label: "用户临时文件".to_string(),
                description: "desc".to_string(),
                default_checked: true,
                risk_note: Some("note".to_string()),
                available_on_drive: true,
                resolved_drive: Some(r"C:\".to_string()),
                bytes: 128,
                file_count: 2,
                running_processes: vec!["msedge.exe".to_string()],
                note: None,
            }],
        })
        .unwrap();
        let item_json = &scan_json["items"][0];
        assert_eq!(item_json["defaultChecked"], true);
        assert_eq!(item_json["riskNote"], "note");
        assert_eq!(item_json["availableOnDrive"], true);
        assert_eq!(item_json["resolvedDrive"], r"C:\");
        assert_eq!(item_json["fileCount"], 2);
        assert_eq!(item_json["runningProcesses"][0], "msedge.exe");
        assert!(item_json.get("default_checked").is_none());
        assert!(item_json.get("available_on_drive").is_none());

        let run_json = serde_json::to_value(super::BasicCleanupRunResult {
            drive: r"C:\".to_string(),
            freed_bytes: 1024,
            deleted_files: 3,
            skipped_files: 1,
            items: vec![super::BasicCleanupItemRunResult {
                id: ITEM_TEMP.to_string(),
                label: "用户临时文件".to_string(),
                freed_bytes: 1024,
                deleted_files: 3,
                skipped_files: 1,
                skipped_reason: Some("in use".to_string()),
            }],
        })
        .unwrap();
        assert_eq!(run_json["freedBytes"], 1024);
        assert_eq!(run_json["deletedFiles"], 3);
        assert_eq!(run_json["skippedFiles"], 1);
        assert!(run_json.get("freed_bytes").is_none());
        let run_item_json = &run_json["items"][0];
        assert_eq!(run_item_json["freedBytes"], 1024);
        assert_eq!(run_item_json["deletedFiles"], 3);
        assert_eq!(run_item_json["skippedFiles"], 1);
        assert_eq!(run_item_json["skippedReason"], "in use");
        assert!(run_item_json.get("skipped_reason").is_none());
    }

    #[cfg(windows)]
    #[test]
    fn reparse_ancestor_junction_is_skipped_on_windows() {
        let tmp = TempDir::new().unwrap();
        let real_parent = tmp.path().join("real_parent");
        let real_temp = real_parent.join("Temp");
        let real_file = real_temp.join("precious.tmp");
        let now = SystemTime::now();
        write_bytes_with_mtime(
            &real_file,
            &[9; 256],
            Some(now - Duration::from_secs(72 * 3600)),
        );

        let real_d3ds = real_parent.join("LocalAppData").join("D3DSCache");
        let real_shader = real_d3ds.join("shader.bin");
        write_bytes_with_mtime(&real_shader, &[7; 128], None);

        // Create an ancestor junction pointing to `real_parent`.
        let ancestor_junction = tmp.path().join("LinkParent");
        junction::create(&real_parent, &ancestor_junction).expect("create ancestor junction");

        let linked_temp = ancestor_junction.join("Temp");
        let linked_local = ancestor_junction.join("LocalAppData");
        let drive = extract_drive_root(&linked_local).expect("temp dir should have Windows drive");

        let env = BasicCleanupEnv {
            temp_dir: Some(linked_temp),
            local_app_data: Some(linked_local),
            now,
            running_browsers: Vec::new(),
            temp_drive_override: None,
            local_app_data_drive_override: None,
            recycle_bin_override: Some(mock_recycle_bin_empty()),
        };

        let scan = scan_with_env(&drive, &env);
        let temp_item = scan.items.iter().find(|i| i.id == ITEM_TEMP).unwrap();
        let dx_item = scan.items.iter().find(|i| i.id == ITEM_DX_SHADER).unwrap();
        assert_eq!(temp_item.bytes, 0);
        assert_eq!(dx_item.bytes, 0);

        let run = run_with_env(
            &drive,
            &[ITEM_TEMP.to_string(), ITEM_DX_SHADER.to_string()],
            &env,
        );
        assert_eq!(run.freed_bytes, 0);
        assert_eq!(run.deleted_files, 0);
        assert!(real_file.exists());
        assert!(real_shader.exists());

        let _ = fs::remove_dir(&ancestor_junction);
    }
}
