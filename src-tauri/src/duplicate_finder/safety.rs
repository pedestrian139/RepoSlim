//! Hybrid 3-tier safety classification and software-directory guardrails for the duplicate finder.
//!
//! Design goals:
//! - Zero auto-selection of program executables, libraries, app bundles, or assets inside
//!   installed/portable software runtime directories (Quark, Wallpaper Engine, MiKTeX, etc.).
//! - Zero over-defensiveness on personal folders (`Downloads`, `Desktop`, `Photos`, custom
//!   archives) even when they also contain standalone `.exe` installers or renamed personal copies.
//! - Directory-level probe caching (`HashMap`) with a 256-entry read cap so classification adds
//!   negligible overhead (~1 ms for typical duplicate result sets).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::{comparable_path_key, key_is_same_or_descendant, DuplicateFileEntry, DuplicateGroup};
use crate::rules::{to_fs_path, user_home_dir};

/// Maximum upward directory levels inspected when detecting portable/green software roots
/// (deep enough to reach Electron `Resources/` or Flutter `data/flutter_assets/...` roots).
const MAX_UPWARD_PROBE_DEPTH: usize = 8;

/// Hard cap on entries inspected per directory during software-runtime probing so huge folders
/// (e.g. tens of thousands of files) never cause latency spikes.
const MAX_PROBE_ENTRIES_PER_DIR: usize = 256;

/// Safety tier assigned to every duplicate file and summarized at the group level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DuplicateSafetyTier {
    /// Verified personal file outside software/runtime directories; eligible for Smart Select.
    #[default]
    Safe,
    /// Ambiguous file (e.g. standalone `.exe` installer or unknown/data extension); skipped by
    /// Smart Select, freely selectable manually.
    Caution,
    /// Program runtime component, file inside an installed/portable/migrated software directory,
    /// or multi-entry executable launcher; never auto-selected by Smart Select.
    Protected,
}

/// Pure runtime libraries, drivers, and compiled/packaged software artifacts.
/// Skipped during scan when `skip_software_dirs` is enabled, and ALWAYS `Protected` in results.
const RUNTIME_COMPONENT_EXTS: &[&str] = &[
    "dll", "sys", "drv", "ocx", "cpl", "ax", "tlb", "vxd", "bpl", "dpl", "so", "dylib",
    "framework", "pyd", "node", "asar", "pak", "jar", "war", "ear", "jmod", "class", "pyc", "pyo",
    "wasm", "winmd", "mui", "cat", "inf", "manifest", "rlib", "rmeta", "pdb", "lib", "a", "o",
    "obj", "nupkg", "vsix", "xcframework",
];

/// Native library extensions counted when probing whether a directory is a software runtime root.
const NATIVE_LIB_EXTS: &[&str] = &["dll", "so", "dylib", "pyd", "node", "ocx"];

/// Executable / script extensions that must never be auto-selected by Smart Select.
const EXECUTABLE_AND_SCRIPT_EXTS: &[&str] = &[
    "exe", "com", "scr", "bat", "cmd", "ps1", "vbs", "wsf", "msc", "lnk", "command", "sh", "zsh",
];

/// Broad personal-file extension list covering photos (incl. RAW), audio (incl. lossless), video,
/// office/ebooks, creative design sources, standard archives, and inert installer packages.
const SAFE_PERSONAL_EXTS: &[&str] = &[
    // Images & RAW camera formats
    "jpg", "jpeg", "png", "gif", "webp", "bmp", "tif", "tiff", "heic", "heif", "avif", "jxl",
    "svg", "ico", "tga", "raw", "cr2", "cr3", "nef", "nrw", "arw", "dng", "orf", "rw2", "raf",
    "pef", "srw", "x3f",
    // Video
    "mp4", "mkv", "mov", "avi", "wmv", "flv", "webm", "m4v", "mpg", "mpeg", "ts", "m2ts", "mts",
    "vob", "3gp", "3g2", "rmvb", "rm", "asf", "f4v", "ogv",
    // Audio & lossless
    "mp3", "flac", "wav", "aac", "m4a", "ogg", "opus", "wma", "aiff", "aif", "ape", "alac", "dsf",
    "dff", "mid", "midi", "mka", "wv",
    // Documents, office & e-books
    "pdf", "doc", "docx", "xls", "xlsx", "xlsm", "ppt", "pptx", "wps", "et", "dps", "odt", "ods",
    "odp", "rtf", "txt", "md", "markdown", "csv", "tsv", "epub", "mobi", "azw", "azw3", "djvu",
    "cbz", "cbr", "fb2", "pages", "numbers", "key", "xmind", "mm",
    // Creative & CAD design source files
    "psd", "psb", "ai", "eps", "xd", "fig", "sketch", "indd", "cdr", "xcf", "kra", "clip",
    "afdesign", "afphoto", "afpub", "prproj", "aep", "blend", "c4d", "max", "ma", "mb", "fbx",
    "stl", "3mf", "step", "stp", "dwg", "dxf",
    // Standard archives & optical images (excludes VM disk formats like .vhdx/.vmdk/.img)
    "zip", "rar", "7z", "tar", "gz", "tgz", "bz2", "tbz2", "xz", "txz", "zst", "lz4", "cab", "iso",
    // Inert installer packages (never executed in-place as BusyBox launchers or runtime DLLs)
    "msi", "msix", "appx", "dmg", "pkg", "deb", "rpm", "apk", "appimage", "ipa",
];

/// Strong single-file signatures that uniquely identify an application runtime directory.
const STRONG_RUNTIME_FILENAMES: &[&str] = &[
    "icudtl.dat",
    "v8_context_snapshot.bin",
    "snapshot_blob.bin",
    "resources.pak",
    "chrome_100_percent.pak",
    "unins000.exe",
    "unins001.exe",
    "uninstall.exe",
    "uninst.exe",
    "maintenancetool.exe",
];

/// Well-known personal root directory names where upward software probing MUST stop so mixed
/// downloads/desktop folders containing standalone `.exe` installers are never misclassified.
const PERSONAL_ROOT_NAMES: &[&str] = &[
    "downloads",
    "desktop",
    "documents",
    "pictures",
    "videos",
    "music",
    "onedrive",
    "下载",
    "桌面",
    "文档",
    "图片",
    "视频",
    "音乐",
];

/// Precomputed context for both scan-time software skipping and result-time safety classification.
pub struct SoftwareDirContext {
    migrated_dir_keys: Vec<String>,
    home_key: Option<String>,
    temp_key: String,
}

impl SoftwareDirContext {
    /// Builds context by read-only loading RepoSlim's migration ledger (if `app_data_dir` exists).
    pub fn new(app_data_dir: Option<&Path>) -> Self {
        let mut migrated_dir_keys = Vec::new();
        if let Some(dir) = app_data_dir {
            if let Ok(records) = crate::migrator::load_migrations(dir) {
                for rec in records {
                    for raw in [rec.target_path, rec.source_path] {
                        let trimmed = raw.trim();
                        if !trimmed.is_empty() {
                            migrated_dir_keys
                                .push(comparable_path_key(&to_fs_path(Path::new(trimmed))));
                        }
                    }
                }
            }
        }
        Self::from_explicit_migrated_dirs(migrated_dir_keys)
    }

    /// Test-friendly constructor accepting pre-normalized or raw migrated directory paths.
    pub fn from_migrated_paths<I, P>(paths: I) -> Self
    where
        I: IntoIterator<Item = P>,
        P: AsRef<Path>,
    {
        let keys = paths
            .into_iter()
            .map(|p| comparable_path_key(&to_fs_path(p.as_ref())))
            .collect();
        Self::from_explicit_migrated_dirs(keys)
    }

    fn from_explicit_migrated_dirs(mut migrated_dir_keys: Vec<String>) -> Self {
        migrated_dir_keys.sort();
        migrated_dir_keys.dedup();
        let home_key = user_home_dir().map(|h| comparable_path_key(&to_fs_path(&h)));
        let temp_key = comparable_path_key(&to_fs_path(&std::env::temp_dir()));
        Self {
            migrated_dir_keys,
            home_key,
            temp_key,
        }
    }

    /// Returns `true` if `path` lies inside a RepoSlim migrated application directory.
    pub fn is_in_migrated_app_dir(&self, path: &Path) -> bool {
        if self.migrated_dir_keys.is_empty() {
            return false;
        }
        let key = comparable_path_key(path);
        self.migrated_dir_keys
            .iter()
            .any(|m| key_is_same_or_descendant(&key, m))
    }

    /// Returns a human-readable reason if `path` matches a known software/game installation root
    /// or RepoSlim migrated app directory (pure path check, zero filesystem syscalls).
    pub fn known_software_dir_reason(&self, path: &Path) -> Option<&'static str> {
        if self.is_in_migrated_app_dir(path) {
            return Some("位于 RepoSlim 已迁移软件目录");
        }
        known_software_path_pattern(path)
    }

    /// Returns `true` when traversal should skip `dir_path` under `skip_software_dirs = true`.
    pub fn should_skip_dir_on_scan(&self, dir_path: &Path) -> bool {
        self.known_software_dir_reason(dir_path).is_some()
    }

    /// Returns `true` if `dir` is a boundary (drive root, filesystem root, user home, OS temp dir,
    /// AppData container root, or well-known personal root like `Downloads`/`Desktop`) where upward
    /// software probing stops so shared container folders never taint unrelated child directories.
    fn is_probe_boundary(&self, dir: &Path) -> bool {
        if dir.parent().is_none() {
            return true;
        }
        let key = comparable_path_key(dir);
        if self.home_key.as_deref() == Some(key.as_str()) || key == self.temp_key {
            return true;
        }
        let Some(name) = dir.file_name().and_then(|n| n.to_str()) else {
            return true;
        };
        let lower = name.to_ascii_lowercase();
        if matches!(lower.as_str(), "appdata" | "temp" | "tmp") {
            return true;
        }
        if matches!(lower.as_str(), "local" | "locallow" | "roaming")
            && dir
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .is_some_and(|p| p.eq_ignore_ascii_case("appdata"))
        {
            return true;
        }
        if !PERSONAL_ROOT_NAMES.contains(&lower.as_str()) {
            return false;
        }
        // Only treat well-known personal folder names as probe boundaries when they sit directly
        // under a drive root (`D:\Downloads`), directly under user home (`C:\Users\X\Downloads`),
        // or inside OneDrive (`C:\Users\X\OneDrive\Desktop`), NOT nested inside an app install.
        if let Some(parent) = dir.parent() {
            if parent.parent().is_none() {
                return true;
            }
            let parent_key = comparable_path_key(parent);
            if self.home_key.as_deref() == Some(parent_key.as_str()) {
                return true;
            }
            if let Some(p_name) = parent.file_name().and_then(|n| n.to_str()) {
                if p_name.eq_ignore_ascii_case("onedrive") {
                    return true;
                }
            }
        }
        false
    }
}

/// Returns `true` if `ext_lower` is a pure runtime library/component extension.
pub fn is_runtime_component_ext(ext_lower: &str) -> bool {
    RUNTIME_COMPONENT_EXTS.contains(&ext_lower)
}

/// Returns `true` if `ext_lower` is an executable or OS script extension.
pub fn is_executable_or_script_ext(ext_lower: &str) -> bool {
    EXECUTABLE_AND_SCRIPT_EXTS.contains(&ext_lower)
}

/// Returns `true` if `ext_lower` is in the broad safe personal-file extension set.
pub fn is_safe_personal_ext(ext_lower: &str) -> bool {
    SAFE_PERSONAL_EXTS.contains(&ext_lower)
}

/// Platform-independent path segment splitter that normalizes `\` to `/`, strips Windows
/// extended/device prefixes (`\\?\`, `//?/`, `\??\`, `\\.\`, `\\?\UNC\`) and drive letters,
/// and returns `(is_posix_root, lowercase_segments)` so Windows and macOS paths match identically
/// on every host OS.
fn normalized_path_segments(path: &Path) -> (bool, Vec<String>) {
    let raw = path.to_string_lossy();
    let unified = raw.trim().replace('\\', "/");
    if unified.is_empty() {
        return (false, Vec::new());
    }

    let lower = unified.to_ascii_lowercase();
    let (had_win_prefix, body) = if let Some(rest) = lower.strip_prefix("//?/unc/") {
        (true, rest)
    } else if let Some(rest) = lower
        .strip_prefix("//?/")
        .or_else(|| lower.strip_prefix("/??/"))
        .or_else(|| lower.strip_prefix("//./"))
    {
        (true, rest)
    } else {
        (false, lower.as_str())
    };

    let bytes = body.as_bytes();
    let has_drive_letter =
        bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    let is_unc = !had_win_prefix && body.starts_with("//");
    let is_posix_root = !had_win_prefix && !has_drive_letter && !is_unc && body.starts_with('/');

    let trimmed_body = if has_drive_letter {
        &body[2..]
    } else {
        body
    };

    let segments = trimmed_body
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .map(str::to_string)
        .collect();

    (is_posix_root, segments)
}

/// Pure path-segment matcher for known installed software, game library, and macOS bundle paths.
pub fn known_software_path_pattern(path: &Path) -> Option<&'static str> {
    let (is_posix_root, segments) = normalized_path_segments(path);
    if segments.is_empty() {
        return None;
    }

    for (idx, seg) in segments.iter().enumerate() {
        // Windows / cross-platform installed software & game roots
        if matches!(
            seg.as_str(),
            "program files"
                | "program files (x86)"
                | "programdata"
                | "windowsapps"
                | "reposlim-moved"
                | "movedapps"
                | "epic games"
                | "origin games"
                | "ea games"
                | "riot games"
                | "xboxgames"
                | "steamlibrary"
                | "flutter_assets"
        ) {
            return Some("位于系统或已安装软件目录");
        }

        // macOS application bundles (`*.app`) and `/Applications`
        if seg.ends_with(".app") || (is_posix_root && idx == 0 && seg == "applications") {
            return Some("位于应用程序包目录");
        }

        // Two-segment pairs
        if let Some(next) = segments.get(idx + 1) {
            if (seg == "steam" && next == "steamapps")
                || (seg == "gog galaxy" && next == "games")
                || (seg == "ubisoft game launcher" && next == "games")
                || (seg == "local" && matches!(next.as_str(), "programs" | "packages"))
                || (seg == "library"
                    && matches!(
                        next.as_str(),
                        "application support" | "containers" | "group containers" | "frameworks"
                    ))
            {
                return Some("位于已安装软件或游戏库目录");
            }
        }
    }

    None
}

/// Inspects a single directory (reading at most [`MAX_PROBE_ENTRIES_PER_DIR`] entries) for strong
/// software-runtime signatures without flagging ordinary personal folders that merely hold `.exe`
/// installers.
fn inspect_single_dir_runtime(dir: &Path) -> Option<&'static str> {
    let entries = fs::read_dir(to_fs_path(dir)).ok()?;
    let mut native_lib_count = 0usize;
    let mut exe_count = 0usize;

    for entry in entries.take(MAX_PROBE_ENTRIES_PER_DIR).flatten() {
        let name_os = entry.file_name();
        let Some(name_str) = name_os.to_str() else {
            continue;
        };
        let lower = name_str.to_ascii_lowercase();

        if STRONG_RUNTIME_FILENAMES.contains(&lower.as_str())
            || lower.ends_with(".asar")
            || lower.ends_with(".runtimeconfig.json")
            || lower.ends_with(".deps.json")
        {
            return Some("所在目录含软件运行包/卸载程序特征");
        }

        if let Some((_, ext)) = lower.rsplit_once('.') {
            if NATIVE_LIB_EXTS.contains(&ext) {
                native_lib_count += 1;
            } else if ext == "exe" {
                exe_count += 1;
            }
        }

        if native_lib_count >= 2 || (native_lib_count >= 1 && exe_count >= 1) {
            return Some("所在目录含运行库与可执行组件簇");
        }
    }

    None
}

/// Probes `dir` and up to [`MAX_UPWARD_PROBE_DEPTH`] non-boundary ancestors for software runtime
/// signatures, memoizing every checked directory in `dir_cache`.
fn probe_software_dir_cached(
    dir: &Path,
    ctx: &SoftwareDirContext,
    dir_cache: &mut HashMap<String, Option<&'static str>>,
) -> Option<&'static str> {
    if let Some(reason) = ctx.known_software_dir_reason(dir) {
        return Some(reason);
    }

    let mut cursor: Option<PathBuf> = Some(dir.to_path_buf());
    for _depth in 0..=MAX_UPWARD_PROBE_DEPTH {
        let Some(curr) = cursor else {
            break;
        };
        if ctx.is_probe_boundary(&curr) {
            break;
        }
        if let Some(reason) = ctx.known_software_dir_reason(&curr) {
            return Some(reason);
        }
        let key = comparable_path_key(&curr);
        let hit = if let Some(&cached) = dir_cache.get(&key) {
            cached
        } else {
            let detected = inspect_single_dir_runtime(&curr);
            dir_cache.insert(key, detected);
            detected
        };
        if hit.is_some() {
            return hit;
        }
        cursor = curr.parent().map(Path::to_path_buf);
    }

    None
}

/// Normalizes a filename stem by stripping common copy suffixes like `(1)`, `- Copy`, `_副本` so
/// `Setup.exe` and `Setup (1).exe` are recognized as copies of the same installer rather than
/// BusyBox-style distinct multi-entry executables (`pdflatex.exe` vs `xelatex.exe`).
fn normalized_copy_stem(name: &str) -> String {
    let stem = Path::new(name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(name)
        .trim()
        .to_ascii_lowercase();

    let mut cur = stem.as_str();
    loop {
        let trimmed = cur.trim_end();
        // Strip trailing ` (1)` / `(2)` numeric duplicate suffix.
        if let Some(without_close) = trimmed.strip_suffix(')') {
            if let Some(open_idx) = without_close.rfind('(') {
                let inside = without_close[open_idx + 1..].trim();
                if !inside.is_empty() && inside.bytes().all(|b| b.is_ascii_digit()) {
                    cur = without_close[..open_idx].trim_end_matches([' ', '-', '_']);
                    continue;
                }
            }
        }
        // Strip common copy suffixes (`- copy`, `_copy`, ` - 副本`, `_副本`, ` 副本`).
        let mut stripped = false;
        for suffix in ["- copy", "_copy", " copy", "- 副本", "_副本", " 副本"] {
            if let Some(rest) = trimmed.strip_suffix(suffix) {
                cur = rest.trim_end_matches([' ', '-', '_']);
                stripped = true;
                break;
            }
        }
        if !stripped {
            break;
        }
    }

    cur.to_string()
}

/// Classifies a single file entry (prior to group-level escalation).
fn classify_file_entry(
    file: &DuplicateFileEntry,
    ctx: &SoftwareDirContext,
    dir_cache: &mut HashMap<String, Option<&'static str>>,
) -> (DuplicateSafetyTier, Option<String>) {
    let ext = file.extension.as_str();

    // 1. Pure runtime components are always Protected, regardless of directory.
    if is_runtime_component_ext(ext) {
        return (
            DuplicateSafetyTier::Protected,
            Some(format!("程序运行库或组件文件（.{ext}）")),
        );
    }

    // 2. Directory-level check (known software roots, migrated ledger, or upward runtime probe).
    let parent_path = if file.parent_dir.is_empty() {
        Path::new(&file.path)
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new(&file.path))
    } else {
        Path::new(&file.parent_dir)
    };
    if !parent_path.as_os_str().is_empty() {
        if let Some(dir_reason) = probe_software_dir_cached(parent_path, ctx, dir_cache) {
            return (DuplicateSafetyTier::Protected, Some(dir_reason.to_string()));
        }
    }

    // 3. Executable/script files outside software dirs remain Caution (never auto-selected).
    if is_executable_or_script_ext(ext) {
        return (
            DuplicateSafetyTier::Caution,
            Some(format!("可执行文件或脚本（.{ext}），智能勾选默认跳过")),
        );
    }

    // 4. Broad personal file formats outside software dirs are Safe.
    if is_safe_personal_ext(ext) {
        return (DuplicateSafetyTier::Safe, None);
    }

    // 5. Unknown/data/config formats (e.g. .dat/.bin/.db/.json/.cfg or no extension) -> Caution.
    let reason = if ext.is_empty() {
        "无扩展名文件，智能勾选默认跳过".to_string()
    } else {
        format!("非典型个人文件类型（.{ext}），智能勾选默认跳过")
    };
    (DuplicateSafetyTier::Caution, Some(reason))
}

/// Classifies every file and group in-place using a shared directory probe cache.
///
/// Group-level escalation catches multi-entry BusyBox-style executables (`pdflatex.exe` vs
/// `xelatex.exe`) and cross-extension program pairs (`app.asar` vs `app_asar.dll`) without
/// penalizing renamed personal files (`IMG_001.jpg` vs `封面备份.jpg`).
pub fn classify_duplicate_groups(groups: &mut [DuplicateGroup], ctx: &SoftwareDirContext) {
    let mut dir_cache: HashMap<String, Option<&'static str>> = HashMap::new();

    for group in groups.iter_mut() {
        for file in &mut group.files {
            let (tier, reason) = classify_file_entry(file, ctx, &mut dir_cache);
            file.safety_tier = tier;
            file.safety_reason = reason;
        }

        // Group-level rule 1: Cross-extension mismatch involving any non-safe file
        // (e.g. `app.asar` + `app_asar.dll` or `foo.exe` + `foo.bin`) -> escalate whole group.
        let distinct_exts: HashSet<&str> =
            group.files.iter().map(|f| f.extension.as_str()).collect();
        let has_non_safe = group
            .files
            .iter()
            .any(|f| f.safety_tier != DuplicateSafetyTier::Safe);
        if distinct_exts.len() >= 2 && has_non_safe {
            for file in &mut group.files {
                if file.safety_tier != DuplicateSafetyTier::Protected {
                    file.safety_tier = DuplicateSafetyTier::Protected;
                    file.safety_reason =
                        Some("同组含异扩展名程序/数据副本，疑似软件兼容或校验文件".to_string());
                }
            }
        }

        // Group-level rule 2: Multiple distinct-stem executables in the same group
        // (e.g. MiKTeX's 42 BusyBox `.exe` launchers) -> escalate all executables to Protected.
        let exe_stems: HashSet<String> = group
            .files
            .iter()
            .filter(|f| is_executable_or_script_ext(f.extension.as_str()))
            .map(|f| normalized_copy_stem(&f.name))
            .collect();
        if exe_stems.len() >= 2 {
            for file in &mut group.files {
                if is_executable_or_script_ext(file.extension.as_str()) {
                    file.safety_tier = DuplicateSafetyTier::Protected;
                    file.safety_reason =
                        Some("同组含多个异名可执行文件，疑似多入口启动器".to_string());
                }
            }
        }

        // Group tier summarizes the highest caution/protection level present.
        group.safety_tier = group
            .files
            .iter()
            .map(|f| f.safety_tier)
            .max()
            .unwrap_or(DuplicateSafetyTier::Safe);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::tempdir;

    fn touch(path: &Path, bytes: &[u8]) {
        if let Some(p) = path.parent() {
            fs::create_dir_all(p).unwrap();
        }
        let mut f = fs::File::create(path).unwrap();
        f.write_all(bytes).unwrap();
    }

    fn make_entry(path: &Path) -> DuplicateFileEntry {
        let s = path.to_string_lossy().into_owned();
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let parent_dir = path
            .parent()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let extension = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .unwrap_or_default();
        DuplicateFileEntry {
            path: s,
            name,
            parent_dir,
            extension,
            size_bytes: 1024,
            modified_ms: 1_700_000_000_000,
            safety_tier: DuplicateSafetyTier::Safe,
            safety_reason: None,
        }
    }

    fn make_group(files: Vec<DuplicateFileEntry>) -> DuplicateGroup {
        DuplicateGroup {
            id: "g1".into(),
            full_hash: "a".repeat(64),
            size_bytes: 1024,
            reclaimable_bytes: 1024 * files.len().saturating_sub(1) as u64,
            safety_tier: DuplicateSafetyTier::Safe,
            files,
        }
    }

    #[test]
    fn protects_quark_wallpaper_engine_miktex_and_portable_app_assets() {
        let tmp = tempdir().unwrap();

        // 1. Quark anti-tamper pair: app.asar + app_asar.dll
        let quark_dir = tmp.path().join("Quark").join("resources");
        let q1 = quark_dir.join("app.asar");
        let q2 = quark_dir.join("app_asar.dll");
        touch(&q1, b"asar");
        touch(&q2, b"asar");

        // 2. Wallpaper Engine libcef.dll across Steam subdirs
        let wp1 = tmp
            .path()
            .join("Steam")
            .join("steamapps")
            .join("common")
            .join("wallpaper_engine")
            .join("bin")
            .join("libcef.dll");
        let wp2 = tmp
            .path()
            .join("Steam")
            .join("steamapps")
            .join("common")
            .join("wallpaper_engine")
            .join("distribution")
            .join("bin")
            .join("libcef.dll");
        touch(&wp1, b"cef");
        touch(&wp2, b"cef");

        // 3. MiKTeX BusyBox-style distinct-name .exe launchers (even outside MovedApps)
        let miktex_dir = tmp.path().join("custom_tex").join("bin");
        let mk1 = miktex_dir.join("pdflatex.exe");
        let mk2 = miktex_dir.join("xelatex.exe");
        let mk3 = miktex_dir.join("bibtex.exe");
        touch(&mk1, b"launcher");
        touch(&mk2, b"launcher");
        touch(&mk3, b"launcher");

        // 4. Portable software internal PNG asset (deeply nested under exe+dll runtime root)
        let portable = tmp.path().join("Tools").join("PortableEditor");
        touch(&portable.join("editor.exe"), b"exe");
        touch(&portable.join("core.dll"), b"dll");
        let asset1 = portable
            .join("resources")
            .join("assets")
            .join("ui")
            .join("themes")
            .join("dark")
            .join("bg.png");
        let asset2 = portable.join("backup").join("bg.png");
        touch(&asset1, b"png");
        touch(&asset2, b"png");

        let mut groups = vec![
            make_group(vec![make_entry(&q1), make_entry(&q2)]),
            make_group(vec![make_entry(&wp1), make_entry(&wp2)]),
            make_group(vec![make_entry(&mk1), make_entry(&mk2), make_entry(&mk3)]),
            make_group(vec![make_entry(&asset1), make_entry(&asset2)]),
        ];

        let ctx = SoftwareDirContext::new(None);
        classify_duplicate_groups(&mut groups, &ctx);

        for (idx, g) in groups.iter().enumerate() {
            assert_eq!(
                g.safety_tier,
                DuplicateSafetyTier::Protected,
                "case {idx} must be Protected"
            );
            assert!(
                g.files
                    .iter()
                    .all(|f| f.safety_tier == DuplicateSafetyTier::Protected),
                "all files in case {idx} must be Protected"
            );
        }
    }

    #[test]
    fn avoids_over_defense_on_downloads_with_installers_and_renamed_personal_files() {
        let tmp = tempdir().unwrap();

        // Mixed Downloads folder with multiple standalone .exe installers + personal files
        let downloads = tmp.path().join("Downloads");
        touch(&downloads.join("ChromeSetup.exe"), b"inst1");
        touch(&downloads.join("VSCodeSetup.exe"), b"inst2");
        touch(&downloads.join("GitSetup.exe"), b"inst3");

        let img1 = downloads.join("IMG_001.jpg");
        let img2 = tmp.path().join("Photos").join("封面备份.jpg");
        let raw1 = downloads.join("DSC_1001.cr3");
        let raw2 = downloads.join("DSC_1001 (1).cr3");
        let flac1 = downloads.join("track.flac");
        let flac2 = tmp.path().join("Music").join("track_backup.flac");
        let epub1 = downloads.join("book.epub");
        let epub2 = downloads.join("book - Copy.epub");
        let psd1 = downloads.join("poster.psd");
        let psd2 = tmp.path().join("Design").join("poster_v2.psd");
        let zip1 = downloads.join("archive.7z");
        let zip2 = downloads.join("archive (1).7z");

        for p in [
            &img1, &img2, &raw1, &raw2, &flac1, &flac2, &epub1, &epub2, &psd1, &psd2, &zip1, &zip2,
        ] {
            touch(p, b"personal-data");
        }

        // Duplicate standalone .exe installer copies -> Caution (not Protected, not Safe)
        let setup_a = downloads.join("AppSetup.exe");
        let setup_b = downloads.join("AppSetup (1).exe");
        touch(&setup_a, b"installer-payload");
        touch(&setup_b, b"installer-payload");

        let mut groups = vec![
            make_group(vec![make_entry(&img1), make_entry(&img2)]),
            make_group(vec![make_entry(&raw1), make_entry(&raw2)]),
            make_group(vec![make_entry(&flac1), make_entry(&flac2)]),
            make_group(vec![make_entry(&epub1), make_entry(&epub2)]),
            make_group(vec![make_entry(&psd1), make_entry(&psd2)]),
            make_group(vec![make_entry(&zip1), make_entry(&zip2)]),
            make_group(vec![make_entry(&setup_a), make_entry(&setup_b)]),
        ];

        let ctx = SoftwareDirContext::new(None);
        classify_duplicate_groups(&mut groups, &ctx);

        for (idx, g) in groups[..6].iter().enumerate() {
            assert_eq!(
                g.safety_tier,
                DuplicateSafetyTier::Safe,
                "personal group {idx} must remain Safe"
            );
            assert!(g
                .files
                .iter()
                .all(|f| f.safety_tier == DuplicateSafetyTier::Safe));
        }

        assert_eq!(groups[6].safety_tier, DuplicateSafetyTier::Caution);
        assert!(groups[6]
            .files
            .iter()
            .all(|f| f.safety_tier == DuplicateSafetyTier::Caution));
    }

    #[test]
    fn migrated_ledger_paths_are_protected_both_on_scan_and_classification() {
        let tmp = tempdir().unwrap();
        let moved_app = tmp.path().join("CustomTarget").join("MyTool");
        let f1 = moved_app.join("guide.pdf");
        let f2 = moved_app.join("backup").join("guide.pdf");
        touch(&f1, b"pdf");
        touch(&f2, b"pdf");

        let ctx = SoftwareDirContext::from_migrated_paths([&moved_app]);
        assert!(ctx.should_skip_dir_on_scan(&moved_app));

        let mut groups = vec![make_group(vec![make_entry(&f1), make_entry(&f2)])];
        classify_duplicate_groups(&mut groups, &ctx);
        assert_eq!(groups[0].safety_tier, DuplicateSafetyTier::Protected);
    }

    #[test]
    fn mixed_slash_and_backslash_software_paths_are_protected_on_every_os() {
        let cases = [
            (r"C:\Program Files\VendorApp", "a.exe", "exe"),
            (r"\\?\C:\Program Files (x86)\Tool", "helper.exe", "exe"),
            (r"//?/D:/Steam/steamapps/common/game", "a.png", "png"),
            (r"D:\Steam\steamapps\common\game", "a.png", "png"),
            (r"D:\MovedApps\MiKTeX\bin/x64", "pdflatex.exe", "exe"),
            ("/Applications/Foo.app/Contents/MacOS", "foo", ""),
            ("/Applications/Foo.app/Contents/Resources", "icon.png", "png"),
            ("/Users/dev/Library/Application Support/MyApp", "data.png", "png"),
        ];

        let ctx = SoftwareDirContext::new(None);
        for (parent, name, ext) in cases {
            assert!(
                known_software_path_pattern(Path::new(parent)).is_some(),
                "expected software pattern match for {parent}"
            );
            let sep = if parent.starts_with('/') && !parent.starts_with("//?/") {
                "/"
            } else {
                "\\"
            };
            let full = format!("{parent}{sep}{name}");
            let entry = DuplicateFileEntry {
                path: full,
                name: name.to_string(),
                parent_dir: parent.to_string(),
                extension: ext.to_string(),
                size_bytes: 4096,
                modified_ms: 1_700_000_000_000,
                safety_tier: DuplicateSafetyTier::Safe,
                safety_reason: None,
            };
            let mut groups = vec![make_group(vec![entry.clone(), entry])];
            classify_duplicate_groups(&mut groups, &ctx);
            assert_eq!(
                groups[0].safety_tier,
                DuplicateSafetyTier::Protected,
                "path {parent} / {name} must classify as Protected on every OS"
            );
        }

        // Non-software paths with mixed slashes must remain None in pattern matcher.
        assert!(known_software_path_pattern(Path::new(r"D:\Downloads\Holiday")).is_none());
        assert!(known_software_path_pattern(Path::new("/Users/dev/Downloads")).is_none());
    }
}
