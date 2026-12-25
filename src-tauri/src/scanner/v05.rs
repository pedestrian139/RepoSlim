//! v0.5 Beta project-aggregated workspace scanning, source activity calculation,
//! and in-memory scan session cache for safe cleanup re-verification.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use rayon::prelude::*;

use crate::ignored::is_project_ignored;
use crate::models::{ProjectGroup, ScanResult, SlimItem};
use crate::rules::path_norm::{entry_symlink_metadata, has_reparse_ancestor};
use crate::rules::registry::resolve_safe_relative;
use crate::rules::{
    is_blacklisted_with_home, is_symlink_or_reparse, strip_verbatim_prefix, to_fs_path,
    user_home_dir, Ecosystem,
};
use crate::scanner::{self, ScanError, ScanItem};

const MS_PER_DAY: i64 = 86_400_000;
const RECOMMENDED_INACTIVE_DAYS: u32 = 30;

/// Project-level manifest/anchor filenames or `/`-separated relative paths used for
/// fallback `project_root` resolution when no `.git` directory is found within `workspace_path`.
const PROJECT_ANCHOR_FILES: &[&str] = &[
    "Cargo.toml",
    "package.json",
    "pyproject.toml",
    "go.mod",
    "settings.gradle",
    "settings.gradle.kts",
    "build.gradle",
    "build.gradle.kts",
    "pom.xml",
    "requirements.txt",
    "setup.py",
    "setup.cfg",
    "Pipfile",
    "CMakeLists.txt",
    "pubspec.yaml",
    "Package.swift",
    "build.zig",
    "build.sbt",
    "mix.exs",
    "project.godot",
    "ProjectSettings/ProjectVersion.txt",
];

/// Wildcard project manifest extensions used for fallback `project_root` resolution.
const PROJECT_ANCHOR_EXTENSIONS: &[&str] = &["csproj", "fsproj", "vbproj", "uproject"];

/// Build/cache directory names excluded from source activity traversal.
const EXCLUDED_SOURCE_DIRS: &[&str] = &[
    "target",
    "node_modules",
    "dist",
    "build",
    "venv",
    "__pycache__",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".turbo",
    ".parcel-cache",
    ".angular",
    ".vite",
    ".venv",
    ".tox",
    ".nox",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".gradle",
    ".build",
    ".zig-cache",
    "zig-cache",
    "zig-out",
    "_build",
    "deps",
    ".dart_tool",
    "bin",
    "obj",
    "Library",
    "Temp",
    "Obj",
    "Logs",
    ".godot",
    "Intermediate",
    "DerivedDataCache",
];

/// Build/cache directory name prefixes excluded from source activity traversal.
const EXCLUDED_SOURCE_DIR_PREFIXES: &[&str] = &["cmake-build-"];

/// Manifest/config files that share source-like extensions but should not mask real source inactivity.
const EXCLUDED_CONFIG_FILENAMES: &[&str] = &[
    "build.gradle.kts",
    "settings.gradle.kts",
    "next.config.js",
    "next.config.mjs",
    "next.config.ts",
    "next.config.cjs",
];

/// File extensions treated as genuine developer source files for `source_active_days`.
const SOURCE_FILE_EXTENSIONS: &[&str] = &[
    "rs", "ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs", "vue", "svelte", "astro", "py",
    "pyi", "pyx", "go", "java", "kt", "scala", "groovy", "c", "h", "cc", "cpp", "cxx", "hpp",
    "hxx", "cs", "swift", "m", "mm", "rb", "php", "dart", "ex", "exs", "hs", "lua", "zig", "sh",
    "bash", "zsh", "ps1", "sql", "html", "htm", "css", "scss", "sass", "less", "proto", "graphql",
    "gql", "sol", "nim", "r", "jl", "clj", "cljs", "erl", "fs", "fsx", "ml", "mli", "gd", "vb",
];

/// Verified target metadata cached by `scan_workspace` for `clean_items` lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedSlimTarget {
    pub id: String,
    pub path: String,
    pub relative_path: String,
    pub project_name: String,
    pub project_root: String,
    pub category: String,
    pub size_bytes: u64,
    pub anchor_file: String,
    pub has_rust_release: bool,
}

/// Thread-safe Tauri state caching verified `item_id -> CachedSlimTarget` from the latest scan.
#[derive(Debug, Default, Clone)]
pub struct ScanSessionState {
    targets: Arc<Mutex<HashMap<String, CachedSlimTarget>>>,
}

impl ScanSessionState {
    /// Creates an empty scan session cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces the cached targets with the results of a newly completed scan.
    pub fn replace_all(&self, next: HashMap<String, CachedSlimTarget>) {
        let mut guard = self.targets.lock().unwrap_or_else(|e| e.into_inner());
        *guard = next;
    }

    /// Looks up cached target metadata by `item_id`.
    pub fn get(&self, item_id: &str) -> Option<CachedSlimTarget> {
        let guard = self.targets.lock().unwrap_or_else(|e| e.into_inner());
        guard.get(item_id).cloned()
    }

    /// Removes a cleaned target from the session cache to prevent duplicate deletion attempts.
    pub fn remove(&self, item_id: &str) -> Option<CachedSlimTarget> {
        let mut guard = self.targets.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(item_id)
    }

    /// Returns the number of cached targets.
    pub fn len(&self) -> usize {
        let guard = self.targets.lock().unwrap_or_else(|e| e.into_inner());
        guard.len()
    }

    /// Returns `true` when no targets are cached.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

struct ProjectAccumulator {
    root_path: PathBuf,
    items: Vec<(SlimItem, Ecosystem)>,
}

/// Scans `workspace_path`, aggregates verified T1 artifacts into [`ProjectGroup`]s,
/// computes source activity metrics, and returns the [`ScanResult`].
pub fn scan_workspace(workspace_path: &Path) -> Result<ScanResult, ScanError> {
    scan_workspace_with_ignored(workspace_path, &HashSet::new())
}

/// Scans `workspace_path` while filtering out any project matching `ignored_keys`.
pub fn scan_workspace_with_ignored(
    workspace_path: &Path,
    ignored_keys: &HashSet<String>,
) -> Result<ScanResult, ScanError> {
    scan_workspace_with_cache_and_ignored(workspace_path, ignored_keys).map(|(result, _)| result)
}

/// Scans `workspace_path` and returns both the [`ScanResult`] and the [`CachedSlimTarget`] map
/// for refreshing [`ScanSessionState`].
pub fn scan_workspace_with_cache(
    workspace_path: &Path,
) -> Result<(ScanResult, HashMap<String, CachedSlimTarget>), ScanError> {
    scan_workspace_with_cache_and_ignored(workspace_path, &HashSet::new())
}

/// Scans `workspace_path` while excluding projects matching `ignored_keys`, returning both the
/// [`ScanResult`] and a filtered [`CachedSlimTarget`] map with ignored items completely omitted.
pub fn scan_workspace_with_cache_and_ignored(
    workspace_path: &Path,
    ignored_keys: &HashSet<String>,
) -> Result<(ScanResult, HashMap<String, CachedSlimTarget>), ScanError> {
    let started = Instant::now();

    // Top-level defense-in-depth: inspect workspace_path and every existing ancestor from the
    // volume root using `symlink_metadata` so an NTFS junction/symlink at or above workspace_path
    // (e.g. `D:\Link\Project`) is never traversed.
    let ws_trimmed = scanner::strip_trailing_separators(workspace_path);
    let ws_fs = to_fs_path(&ws_trimmed);
    match has_reparse_ancestor(&ws_fs) {
        Ok(true) => {
            return Err(ScanError::SymlinkRoot(
                strip_verbatim_prefix(&ws_fs).display().to_string(),
            ));
        }
        Ok(false) => {}
        Err(err) => {
            return Err(ScanError::Io(format!(
                "{}: {err}",
                strip_verbatim_prefix(&ws_fs).display()
            )));
        }
    }

    let raw_scan = scanner::scan_directory(&ws_trimmed)?;
    let workspace_root = raw_scan.root_path;

    let mut groups: HashMap<String, ProjectAccumulator> = HashMap::new();
    let mut verified_clean_dirs: HashSet<PathBuf> = HashSet::new();
    let mut dir_marker_cache: HashMap<PathBuf, (bool, bool)> = HashMap::new();
    for item in raw_scan.items {
        if path_chain_has_reparse_point(&workspace_root, &item.path, &mut verified_clean_dirs) {
            continue;
        }
        let project_root = resolve_project_root(&item.path, &workspace_root, &mut dir_marker_cache);
        let group_key = path_identity_key(&project_root);
        let slim = build_slim_item(&item, &project_root);

        groups
            .entry(group_key)
            .or_insert_with(|| ProjectAccumulator {
                root_path: project_root,
                items: Vec::new(),
            })
            .items
            .push((slim, item.ecosystem));
    }

    let mut active_groups = Vec::with_capacity(groups.len());
    let mut ignored_project_count = 0usize;
    for (_, acc) in groups {
        let root_str = acc.root_path.display().to_string();
        if is_project_ignored(&root_str, ignored_keys) {
            ignored_project_count = ignored_project_count.saturating_add(1);
            continue;
        }
        active_groups.push(acc);
    }

    let now_ms = system_time_to_unix_ms(SystemTime::now()).unwrap_or(0);
    let home = user_home_dir();

    let built_groups: Vec<(ProjectGroup, Vec<CachedSlimTarget>)> = active_groups
        .into_par_iter()
        .map(|acc| build_project_group(acc, now_ms, home.as_deref()))
        .collect();

    let mut projects = Vec::with_capacity(built_groups.len());
    let mut cache = HashMap::new();
    let mut total_bloat_bytes = 0u64;
    let mut total_items = 0usize;

    for (group, targets) in built_groups {
        total_bloat_bytes = total_bloat_bytes.saturating_add(group.total_bloat_bytes);
        total_items = total_items.saturating_add(group.items.len());
        projects.push(group);
        for target in targets {
            cache.insert(target.id.clone(), target);
        }
    }

    projects.sort_by(|a, b| {
        b.total_bloat_bytes
            .cmp(&a.total_bloat_bytes)
            .then_with(|| a.root_path.cmp(&b.root_path))
    });

    let result = ScanResult {
        workspace_path: workspace_root.display().to_string(),
        projects,
        total_bloat_bytes,
        total_items,
        elapsed_ms: started.elapsed().as_millis() as u64,
        ignored_project_count,
    };

    Ok((result, cache))
}

fn path_chain_has_reparse_point(
    workspace_root: &Path,
    item_path: &Path,
    verified_clean_dirs: &mut HashSet<PathBuf>,
) -> bool {
    let root_clean = scanner::strip_trailing_separators(workspace_root);
    let item_clean = scanner::strip_trailing_separators(item_path);

    if !verified_clean_dirs.contains(&root_clean) {
        let root_meta = match std::fs::symlink_metadata(to_fs_path(&root_clean)) {
            Ok(m) => m,
            Err(_) => return true,
        };
        if is_symlink_or_reparse(&root_meta) {
            return true;
        }
        verified_clean_dirs.insert(root_clean.clone());
    }

    let root_comps: Vec<_> = root_clean.components().collect();
    let item_comps: Vec<_> = item_clean.components().collect();
    if item_comps.len() < root_comps.len()
        || !item_comps
            .iter()
            .zip(root_comps.iter())
            .all(|(a, b)| components_equal(a, b))
    {
        return true;
    }

    let root_len = root_comps.len();
    let mut cur = root_clean;
    for comp in &item_comps[root_len..] {
        cur.push(comp.as_os_str());
        if verified_clean_dirs.contains(&cur) {
            continue;
        }
        match std::fs::symlink_metadata(to_fs_path(&cur)) {
            Ok(meta) if is_symlink_or_reparse(&meta) => return true,
            Ok(_) => {
                verified_clean_dirs.insert(cur.clone());
            }
            Err(_) => return true,
        }
    }

    false
}

fn build_slim_item(item: &ScanItem, project_root: &Path) -> SlimItem {
    let abs_path = item.path.display().to_string();
    let relative_path = to_relative_slash_path(&item.path, project_root);
    let anchor_file = item
        .anchor_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| item.anchor_path.display().to_string());
    let has_rust_release = item.ecosystem == Ecosystem::Rust
        && item.rule_id == "rust-target"
        && has_non_symlink_release_dir(&item.path);

    SlimItem {
        id: stable_id("item", &path_identity_key(&item.path)),
        path: abs_path,
        relative_path,
        category: item.rule_id.clone(),
        size_bytes: item.size_bytes,
        anchor_file,
        has_rust_release,
    }
}

fn build_project_group(
    acc: ProjectAccumulator,
    now_ms: i64,
    home: Option<&Path>,
) -> (ProjectGroup, Vec<CachedSlimTarget>) {
    let root_path_str = acc.root_path.display().to_string();
    let project_name = acc
        .root_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| root_path_str.clone());
    let project_id = stable_id("proj", &path_identity_key(&acc.root_path));

    let mut tags = BTreeSet::new();
    let mut items = Vec::with_capacity(acc.items.len());
    let mut total_bloat_bytes = 0u64;

    for (slim, ecosystem) in acc.items {
        tags.insert(ecosystem_tag(ecosystem).to_string());
        total_bloat_bytes = total_bloat_bytes.saturating_add(slim.size_bytes);
        items.push(slim);
    }

    items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.relative_path.cmp(&b.relative_path))
    });

    let last_modified_ts = compute_latest_source_mtime(&acc.root_path, home);
    let source_active_days = last_modified_ts.map(|ts| {
        let diff_ms = now_ms.saturating_sub(ts).max(0);
        u32::try_from(diff_ms / MS_PER_DAY).unwrap_or(u32::MAX)
    });
    let recommended_to_clean = source_active_days
        .map(|days| days >= RECOMMENDED_INACTIVE_DAYS)
        .unwrap_or(false);

    let cached_targets = items
        .iter()
        .map(|item| CachedSlimTarget {
            id: item.id.clone(),
            path: item.path.clone(),
            relative_path: item.relative_path.clone(),
            project_name: project_name.clone(),
            project_root: root_path_str.clone(),
            category: item.category.clone(),
            size_bytes: item.size_bytes,
            anchor_file: item.anchor_file.clone(),
            has_rust_release: item.has_rust_release,
        })
        .collect();

    let group = ProjectGroup {
        id: project_id,
        name: project_name,
        root_path: root_path_str,
        source_active_days,
        last_modified_ts,
        tech_tags: tags.into_iter().collect(),
        total_bloat_bytes,
        items,
        recommended_to_clean,
    };

    (group, cached_targets)
}

/// Resolves the owning project root for `item_path` without ever stepping outside `workspace_root`:
/// 1. Nearest ancestor within `workspace_root` containing a real `.git` directory.
/// 2. Outermost ancestor within `workspace_root` containing a project anchor file.
/// 3. Direct parent directory (clamped to `workspace_root`).
fn resolve_project_root(
    item_path: &Path,
    workspace_root: &Path,
    dir_marker_cache: &mut HashMap<PathBuf, (bool, bool)>,
) -> PathBuf {
    if paths_equal(item_path, workspace_root) {
        return workspace_root.to_path_buf();
    }

    let Some(item_parent) = item_path.parent() else {
        return workspace_root.to_path_buf();
    };
    if !is_within_boundary(item_parent, workspace_root) {
        return workspace_root.to_path_buf();
    }

    let mut outermost_anchor: Option<PathBuf> = None;
    let mut current = Some(item_parent);

    while let Some(dir) = current {
        if !is_within_boundary(dir, workspace_root) {
            break;
        }
        let (has_git, has_anchor) = inspect_dir_markers_cached(dir, dir_marker_cache);
        if has_git {
            return dir.to_path_buf();
        }
        if has_anchor {
            outermost_anchor = Some(dir.to_path_buf());
        }
        if paths_equal(dir, workspace_root) {
            break;
        }
        current = dir.parent();
    }

    outermost_anchor.unwrap_or_else(|| item_parent.to_path_buf())
}

fn inspect_dir_markers_cached(
    dir: &Path,
    dir_marker_cache: &mut HashMap<PathBuf, (bool, bool)>,
) -> (bool, bool) {
    if let Some(&cached) = dir_marker_cache.get(dir) {
        return cached;
    }
    let has_git = has_real_git_dir(dir);
    // When `.git` is present, `resolve_project_root` returns immediately so skip anchor probing.
    let has_anchor = if has_git {
        false
    } else {
        has_project_anchor_file(dir)
    };
    let entry = (has_git, has_anchor);
    dir_marker_cache.insert(dir.to_path_buf(), entry);
    entry
}

fn has_real_git_dir(dir: &Path) -> bool {
    let git_fs = to_fs_path(&dir.join(".git"));
    match std::fs::symlink_metadata(&git_fs) {
        Ok(meta) => !is_symlink_or_reparse(&meta) && meta.is_dir(),
        Err(_) => false,
    }
}

fn has_project_anchor_file(dir: &Path) -> bool {
    let dir_fs = to_fs_path(dir);

    for rel in PROJECT_ANCHOR_FILES {
        if resolve_safe_relative(&dir_fs, rel, false).is_some() {
            return true;
        }
    }

    let Ok(entries) = std::fs::read_dir(&dir_fs) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
            continue;
        };
        let matches_ext = PROJECT_ANCHOR_EXTENSIONS
            .iter()
            .any(|wanted| ext.eq_ignore_ascii_case(wanted));
        if matches_ext {
            if let Ok(meta) = std::fs::symlink_metadata(&path) {
                if !is_symlink_or_reparse(&meta) && meta.file_type().is_file() {
                    return true;
                }
            }
        }
    }

    false
}

// Consistent with cleaner/v05.rs: on macOS APFS, cleaner matches target/release by (dev, ino)
// so case-insensitive `target/Release` is protected without misclassifying distinct case-sensitive dirs.
fn has_non_symlink_release_dir(target_dir: &Path) -> bool {
    let release_fs = to_fs_path(&target_dir.join("release"));
    match std::fs::symlink_metadata(&release_fs) {
        Ok(meta) => !is_symlink_or_reparse(&meta) && meta.is_dir(),
        Err(_) => false,
    }
}

fn excluded_source_dirs_set() -> &'static HashSet<String> {
    static SET: OnceLock<HashSet<String>> = OnceLock::new();
    SET.get_or_init(|| {
        EXCLUDED_SOURCE_DIRS
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect()
    })
}

fn source_file_extensions_set() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| SOURCE_FILE_EXTENSIONS.iter().copied().collect())
}

/// Traverses `project_root` (strictly skipping symlinks/junctions, blacklisted paths,
/// build directories, and hidden dot-directories) to find the latest source file `mtime`.
fn compute_latest_source_mtime(project_root: &Path, home: Option<&Path>) -> Option<i64> {
    let root_fs = to_fs_path(project_root);
    if is_blacklisted_with_home(&root_fs, home) {
        return None;
    }
    let meta = std::fs::symlink_metadata(&root_fs).ok()?;
    if is_symlink_or_reparse(&meta) || !meta.is_dir() {
        return None;
    }

    scan_source_dir_mtime(&root_fs, home).and_then(system_time_to_unix_ms)
}

fn scan_source_dir_mtime(dir_fs: &Path, home: Option<&Path>) -> Option<SystemTime> {
    let entries = std::fs::read_dir(dir_fs).ok()?;
    let mut latest: Option<SystemTime> = None;
    let mut subdirs = Vec::new();

    for entry in entries.flatten() {
        let meta = match entry_symlink_metadata(&entry) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if is_symlink_or_reparse(&meta) {
            continue;
        }

        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            continue;
        };

        if meta.is_dir() {
            if is_excluded_source_dir(name) {
                continue;
            }
            let child_fs = entry.path();
            if is_blacklisted_with_home(&child_fs, home) {
                continue;
            }
            subdirs.push(child_fs);
        } else if meta.is_file() && is_valid_source_file(name) {
            if let Ok(mtime) = meta.modified() {
                latest = Some(max_time(latest, mtime));
            }
        }
    }

    if subdirs.len() == 1 {
        if let Some(child_latest) = scan_source_dir_mtime(&subdirs[0], home) {
            latest = Some(max_time(latest, child_latest));
        }
    } else if subdirs.len() > 1 {
        let sub_latest = subdirs
            .into_par_iter()
            .filter_map(|sub| scan_source_dir_mtime(&sub, home))
            .reduce_with(|a, b| if a > b { a } else { b });
        if let Some(child_latest) = sub_latest {
            latest = Some(max_time(latest, child_latest));
        }
    }

    latest
}

fn max_time(current: Option<SystemTime>, candidate: SystemTime) -> SystemTime {
    match current {
        Some(prev) if prev > candidate => prev,
        _ => candidate,
    }
}

fn is_excluded_source_dir(name: &str) -> bool {
    name.starts_with('.')
        || excluded_source_dirs_set().contains(&name.to_ascii_lowercase())
        || EXCLUDED_SOURCE_DIR_PREFIXES.iter().any(|prefix| {
            name.as_bytes()
                .get(..prefix.len())
                .map(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
                .unwrap_or(false)
        })
}

fn is_valid_source_file(file_name: &str) -> bool {
    if file_name.starts_with('.') {
        return false;
    }
    if EXCLUDED_CONFIG_FILENAMES
        .iter()
        .any(|cfg| file_name.eq_ignore_ascii_case(cfg))
    {
        return false;
    }
    let Some(ext) = Path::new(file_name).extension().and_then(|e| e.to_str()) else {
        return false;
    };
    source_file_extensions_set().contains(ext.to_ascii_lowercase().as_str())
}

fn system_time_to_unix_ms(time: SystemTime) -> Option<i64> {
    let duration = time.duration_since(UNIX_EPOCH).ok()?;
    i64::try_from(duration.as_millis()).ok()
}

fn ecosystem_tag(ecosystem: Ecosystem) -> &'static str {
    ecosystem.as_tag()
}

fn to_relative_slash_path(item_path: &Path, project_root: &Path) -> String {
    if paths_equal(item_path, project_root) {
        return ".".to_string();
    }

    let item_comps: Vec<_> = item_path.components().collect();
    let root_comps: Vec<_> = project_root.components().collect();

    if item_comps.len() > root_comps.len()
        && item_comps
            .iter()
            .zip(root_comps.iter())
            .all(|(a, b)| components_equal(a, b))
    {
        let rel: Vec<String> = item_comps[root_comps.len()..]
            .iter()
            .filter_map(|c| match c {
                Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
                _ => None,
            })
            .collect();
        if !rel.is_empty() {
            return rel.join("/");
        }
    }

    strip_verbatim_prefix(item_path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn is_within_boundary(candidate: &Path, boundary: &Path) -> bool {
    let cand_comps: Vec<_> = candidate.components().collect();
    let bound_comps: Vec<_> = boundary.components().collect();

    cand_comps.len() >= bound_comps.len()
        && cand_comps
            .iter()
            .zip(bound_comps.iter())
            .all(|(a, b)| components_equal(a, b))
}

fn paths_equal(a: &Path, b: &Path) -> bool {
    let a_comps: Vec<_> = a.components().collect();
    let b_comps: Vec<_> = b.components().collect();

    a_comps.len() == b_comps.len()
        && a_comps
            .iter()
            .zip(b_comps.iter())
            .all(|(x, y)| components_equal(x, y))
}

fn components_equal(a: &Component<'_>, b: &Component<'_>) -> bool {
    #[cfg(windows)]
    {
        a.as_os_str()
            .to_string_lossy()
            .eq_ignore_ascii_case(&b.as_os_str().to_string_lossy())
    }
    #[cfg(not(windows))]
    {
        a.as_os_str() == b.as_os_str()
    }
}

fn path_identity_key(path: &Path) -> String {
    let clean = strip_verbatim_prefix(path).to_string_lossy().into_owned();
    #[cfg(windows)]
    {
        clean.replace('\\', "/").to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        clean
    }
}

/// Deterministic 128-bit FNV-1a hex identifier (avoids external UUID/hash dependencies).
fn stable_id(prefix: &str, key: &str) -> String {
    const FNV_OFFSET_BASIS: u128 = 0x6c62272e07bb0142_62b821756295c58d;
    const FNV_PRIME: u128 = 0x0000000001000000_000000000000013b;

    let mut hash = FNV_OFFSET_BASIS;
    for byte in key.as_bytes() {
        hash ^= u128::from(*byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    format!("{prefix}-{hash:032x}")
}

#[cfg(test)]
mod tests {
    use std::fs::{self, File};
    use std::time::Duration;

    use tempfile::TempDir;

    use super::*;

    fn write_bytes(path: &Path, data: &[u8]) {
        let fs_path = to_fs_path(path);
        if let Some(parent) = fs_path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&fs_path, data).unwrap();
    }

    fn set_mtime_days_ago(path: &Path, days: u64) {
        let fs_path = to_fs_path(path);
        let file = File::options().write(true).open(&fs_path).unwrap();
        let target_time = SystemTime::now() - Duration::from_secs(days * 86_400);
        file.set_modified(target_time).unwrap();
    }

    fn create_dir_link(target: &Path, link: &Path) {
        if let Some(parent) = link.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        #[cfg(windows)]
        {
            let link_win = link.to_string_lossy().replace('/', r"\");
            let target_win = target.to_string_lossy().replace('/', r"\");
            let status = std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(&link_win)
                .arg(&target_win)
                .output()
                .expect("failed to execute mklink /J");
            assert!(
                status.status.success(),
                "mklink /J failed: stdout={} stderr={}",
                String::from_utf8_lossy(&status.stdout),
                String::from_utf8_lossy(&status.stderr)
            );
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target, link).expect("failed to create unix dir symlink");
        }
    }

    #[test]
    fn aggregates_monorepo_items_by_git_root_and_respects_workspace_boundary() {
        let tmp = TempDir::new().unwrap();
        let outer = tmp.path();

        // Outer .git outside the scanned workspace must NEVER be crossed into.
        fs::create_dir_all(outer.join(".git")).unwrap();

        let workspace = outer.join("workspace");

        // Project 1: single .git root owning both root `node_modules` and `src-tauri/target`
        let repo = workspace.join("reposlim-demo");
        fs::create_dir_all(repo.join(".git")).unwrap();
        write_bytes(&repo.join("package.json"), br#"{"name":"reposlim-demo"}"#);
        write_bytes(&repo.join("src/App.tsx"), b"export const App = () => null;");
        write_bytes(&repo.join("node_modules/pkg/index.js"), &[b'n'; 1200]);

        write_bytes(
            &repo.join("src-tauri/Cargo.toml"),
            b"[package]\nname=\"demo\"\n",
        );
        write_bytes(&repo.join("src-tauri/src/main.rs"), b"fn main() {}");
        write_bytes(&repo.join("src-tauri/target/debug/app.exe"), &[b'r'; 4096]);
        fs::create_dir_all(repo.join("src-tauri/target/release")).unwrap();

        // Project 2: no .git inside workspace; must stop at `standalone` and NOT climb to `outer/.git`
        let standalone = workspace.join("standalone-rust");
        write_bytes(&standalone.join("Cargo.toml"), b"[package]\nname=\"s\"\n");
        write_bytes(&standalone.join("target/debug/s.bin"), &[b's'; 512]);

        let (scan, cache) =
            scan_workspace_with_cache(&workspace).expect("scan_workspace should succeed");

        assert_eq!(scan.projects.len(), 2);
        assert_eq!(scan.total_items, 3);
        assert_eq!(scan.total_bloat_bytes, 4096 + 1200 + 512);
        assert_eq!(cache.len(), 3);

        // Projects sorted descending by total_bloat_bytes: reposlim-demo (5296) > standalone-rust (512)
        let p0 = &scan.projects[0];
        assert_eq!(p0.name, "reposlim-demo");
        assert_eq!(
            path_identity_key(Path::new(&p0.root_path)),
            path_identity_key(&repo)
        );
        assert_eq!(p0.total_bloat_bytes, 4096 + 1200);
        assert_eq!(p0.tech_tags, vec!["node".to_string(), "rust".to_string()]);
        assert_eq!(p0.items.len(), 2);

        // Items sorted descending by size_bytes: src-tauri/target (4096) > node_modules (1200)
        assert_eq!(p0.items[0].relative_path, "src-tauri/target");
        assert_eq!(p0.items[0].category, "rust-target");
        assert_eq!(p0.items[0].anchor_file, "Cargo.toml");
        assert!(p0.items[0].has_rust_release);

        assert_eq!(p0.items[1].relative_path, "node_modules");
        assert_eq!(p0.items[1].category, "node-modules");
        assert_eq!(p0.items[1].anchor_file, "package.json");
        assert!(!p0.items[1].has_rust_release);

        // Cache must hold matching metadata for `clean_items` lookup
        let cached_rust = cache.get(&p0.items[0].id).expect("cached item must exist");
        assert_eq!(cached_rust.project_name, "reposlim-demo");
        assert!(cached_rust.has_rust_release);

        // Boundary check: standalone-rust did not escape workspace to outer/.git
        let p1 = &scan.projects[1];
        assert_eq!(p1.name, "standalone-rust");
        assert_eq!(
            path_identity_key(Path::new(&p1.root_path)),
            path_identity_key(&standalone)
        );
        // No source files in standalone-rust -> None and false
        assert_eq!(p1.source_active_days, None);
        assert_eq!(p1.last_modified_ts, None);
        assert!(!p1.recommended_to_clean);
    }

    #[test]
    fn source_activity_ignores_build_artifacts_and_tracks_only_real_source_files() {
        let tmp = TempDir::new().unwrap();
        let workspace = tmp.path();
        let project = workspace.join("stale-app");

        fs::create_dir_all(project.join(".git")).unwrap();
        write_bytes(&project.join("Cargo.toml"), b"[package]\nname=\"stale\"\n");
        write_bytes(&project.join("package.json"), br#"{"name":"stale"}"#);

        let src_file = project.join("src/main.rs");
        write_bytes(&src_file, b"fn main() {}");
        set_mtime_days_ago(&src_file, 45);

        let target_bin = project.join("target/debug/stale.exe");
        write_bytes(&target_bin, &[b't'; 1024]);
        let nm_js = project.join("node_modules/dep/index.js");
        write_bytes(&nm_js, b"module.exports = 1;");
        let dist_js = project.join("dist/bundle.js");
        write_bytes(&dist_js, b"console.log(1);");
        let hidden_file = project.join(".cache/fresh.rs");
        write_bytes(&hidden_file, b"// cached");

        let scan_stale = scan_workspace(workspace).expect("initial scan should succeed");
        assert_eq!(scan_stale.projects.len(), 1);
        let group_stale = &scan_stale.projects[0];
        let stale_days = group_stale
            .source_active_days
            .expect("source_active_days must be Some");
        assert!(
            stale_days >= 44,
            "expected >= 44 active days for 45-day-old source, got {stale_days}"
        );
        assert!(group_stale.last_modified_ts.is_some());
        assert!(group_stale.recommended_to_clean);

        // Touching files inside target/ and node_modules/ must NOT refresh source_active_days
        write_bytes(&target_bin, &[b'u'; 2048]);
        write_bytes(&nm_js, b"module.exports = 2;");
        let scan_after_artifact_touch =
            scan_workspace(workspace).expect("rescan after artifact edit should succeed");
        let days_after_artifact = scan_after_artifact_touch.projects[0]
            .source_active_days
            .unwrap();
        assert!(
            days_after_artifact >= 44,
            "artifact modification must not reset source_active_days, got {days_after_artifact}"
        );
        assert!(scan_after_artifact_touch.projects[0].recommended_to_clean);

        // Modifying the real source file refreshes source_active_days back to 0
        write_bytes(&src_file, b"fn main() { println!(\"fresh\"); }");
        let scan_fresh =
            scan_workspace(workspace).expect("rescan after source edit should succeed");
        let group_fresh = &scan_fresh.projects[0];
        assert_eq!(group_fresh.source_active_days, Some(0));
        assert!(!group_fresh.recommended_to_clean);
    }

    #[test]
    fn source_activity_and_rust_release_ignore_symlinks_and_junctions() {
        let tmp = TempDir::new().unwrap();
        let workspace = tmp.path().join("ws");
        let external = tmp.path().join("external");

        write_bytes(&external.join("fresh.rs"), b"fn ext() {}");

        let app = workspace.join("rust-proj");
        write_bytes(&app.join("Cargo.toml"), b"[package]\nname=\"r\"\n");
        let old_src = app.join("src/lib.rs");
        write_bytes(&old_src, b"pub fn f() {}");
        set_mtime_days_ago(&old_src, 35);

        write_bytes(&app.join("target/debug/lib.rlib"), &[1u8; 256]);
        // Symlinked `target/release` must NOT trigger `has_rust_release`
        let release_link = app.join("target/release");
        create_dir_link(&external, &release_link);
        // Symlinked source dir must NOT reset `source_active_days`
        let linked_src = app.join("linked-src");
        create_dir_link(&external, &linked_src);

        let scan = scan_workspace(&workspace).expect("scan should succeed");
        assert_eq!(scan.projects.len(), 1);
        let group = &scan.projects[0];
        assert!(!group.items[0].has_rust_release);
        assert!(group.source_active_days.unwrap() >= 34);
        assert!(group.recommended_to_clean);

        let _ = fs::remove_dir(&release_link);
        let _ = fs::remove_dir(&linked_src);
    }

    #[test]
    fn scan_workspace_with_ignored_filters_projects_and_purges_session_cache() {
        let tmp = TempDir::new().unwrap();
        let workspace = tmp.path();

        let ignored_app = workspace.join("ignored-app");
        write_bytes(&ignored_app.join("package.json"), br#"{"name":"ignored"}"#);
        write_bytes(&ignored_app.join("node_modules/pkg/a.js"), &[b'a'; 1000]);

        let ignored_group = workspace.join("ignored-group");
        let nested_ignored = ignored_group.join("sub-rust");
        write_bytes(&nested_ignored.join("Cargo.toml"), b"[package]\nname=\"n\"\n");
        write_bytes(&nested_ignored.join("target/debug/n.bin"), &[b'b'; 2000]);

        let kept_app = workspace.join("kept-app");
        write_bytes(&kept_app.join("Cargo.toml"), b"[package]\nname=\"kept\"\n");
        write_bytes(&kept_app.join("target/debug/kept.bin"), &[b'k'; 512]);

        // Unfiltered scan establishes the exact item IDs that must later be purged from cache.
        let (baseline, baseline_cache) = scan_workspace_with_cache(workspace).unwrap();
        assert_eq!(baseline.projects.len(), 3);
        assert_eq!(baseline_cache.len(), 3);

        let ignored_item_ids: Vec<String> = baseline
            .projects
            .iter()
            .filter(|p| p.name == "ignored-app" || p.name == "sub-rust")
            .flat_map(|p| p.items.iter().map(|i| i.id.clone()))
            .collect();
        assert_eq!(ignored_item_ids.len(), 2);

        let ignored_keys: HashSet<String> = [
            crate::ignored::ignored_path_key(&ignored_app.to_string_lossy()),
            crate::ignored::ignored_path_key(&ignored_group.to_string_lossy()),
        ]
        .into_iter()
        .collect();

        let (filtered, filtered_cache) =
            scan_workspace_with_cache_and_ignored(workspace, &ignored_keys).unwrap();
        let session = ScanSessionState::new();
        session.replace_all(filtered_cache);

        assert_eq!(filtered.ignored_project_count, 2);
        assert_eq!(filtered.projects.len(), 1);
        assert_eq!(filtered.projects[0].name, "kept-app");
        assert_eq!(filtered.total_items, 1);
        assert_eq!(filtered.total_bloat_bytes, 512);
        assert_eq!(session.len(), 1);

        for id in &ignored_item_ids {
            assert!(
                session.get(id).is_none(),
                "ignored item {id} must never remain in ScanSessionState"
            );
        }
        assert!(session.get(&filtered.projects[0].items[0].id).is_some());
    }

    #[test]
    fn unity_csproj_scan_produces_single_unity_obj_and_ignores_bin() {
        let tmp = TempDir::new().unwrap();
        let workspace = tmp.path();
        let unity = workspace.join("unity-game");

        write_bytes(
            &unity.join("ProjectSettings/ProjectVersion.txt"),
            b"m_EditorVersion: 2022.3.20f1\n",
        );
        fs::create_dir_all(unity.join("Assets")).unwrap();
        write_bytes(&unity.join("Assembly-CSharp.csproj"), b"<Project/>");
        write_bytes(&unity.join("Obj/Debug/temp.obj"), &[b'o'; 512]);
        write_bytes(&unity.join("bin/Debug/app.dll"), &[b'b'; 512]);

        let scan = scan_workspace(workspace).expect("scan should succeed");
        assert_eq!(scan.projects.len(), 1);
        let proj = &scan.projects[0];
        assert_eq!(proj.name, "unity-game");
        assert_eq!(proj.tech_tags, vec!["unity".to_string()]);
        assert_eq!(
            proj.items.len(),
            1,
            "Obj must match Unity once and bin must not be matched by .NET"
        );
        assert_eq!(proj.items[0].category, "unity-obj");
        assert_eq!(proj.items[0].relative_path, "Obj");
    }

    #[test]
    fn maven_and_scala_target_release_never_sets_has_rust_release() {
        let tmp = TempDir::new().unwrap();
        let workspace = tmp.path();

        let rust_app = workspace.join("rust-app");
        write_bytes(&rust_app.join("Cargo.toml"), b"[package]\nname=\"r\"\n");
        write_bytes(&rust_app.join("target/release/app.exe"), &[b'r'; 256]);

        let maven_app = workspace.join("maven-app");
        write_bytes(&maven_app.join("pom.xml"), b"<project/>");
        write_bytes(&maven_app.join("target/release/app.jar"), &[b'm'; 256]);

        let scala_app = workspace.join("scala-app");
        write_bytes(&scala_app.join("build.sbt"), b"name := \"s\"\n");
        write_bytes(&scala_app.join("target/release/app.jar"), &[b's'; 256]);

        let scan = scan_workspace(workspace).expect("scan should succeed");
        assert_eq!(scan.projects.len(), 3);

        for proj in &scan.projects {
            let item = &proj.items[0];
            match proj.name.as_str() {
                "rust-app" => {
                    assert_eq!(item.category, "rust-target");
                    assert!(item.has_rust_release);
                }
                "maven-app" => {
                    assert_eq!(item.category, "maven-target");
                    assert!(!item.has_rust_release);
                }
                "scala-app" => {
                    assert_eq!(item.category, "scala-target");
                    assert!(!item.has_rust_release);
                }
                other => panic!("unexpected project: {other}"),
            }
        }
    }

    #[test]
    fn source_activity_ignores_unity_library_dotnet_obj_and_cmake_build_dirs() {
        let tmp = TempDir::new().unwrap();
        let workspace = tmp.path();

        // 1. Unity: old source in Assets/Scripts, fresh generated .cs inside Library/
        let unity = workspace.join("stale-unity");
        write_bytes(
            &unity.join("ProjectSettings/ProjectVersion.txt"),
            b"m_EditorVersion: 2022.3\n",
        );
        let unity_src = unity.join("Assets/Scripts/Player.cs");
        write_bytes(&unity_src, b"public class Player {}");
        set_mtime_days_ago(&unity_src, 45);
        write_bytes(
            &unity.join("Library/ScriptAssemblies/Generated.cs"),
            b"// generated today",
        );

        // 2. .NET: old Program.cs, fresh generated .cs inside obj/ and bin/
        let dotnet = workspace.join("stale-dotnet");
        write_bytes(&dotnet.join("App.csproj"), b"<Project/>");
        let dotnet_src = dotnet.join("Program.cs");
        write_bytes(&dotnet_src, b"Console.WriteLine(1);");
        set_mtime_days_ago(&dotnet_src, 45);
        write_bytes(
            &dotnet.join("obj/Debug/net8.0/App.AssemblyInfo.cs"),
            b"// generated today",
        );
        write_bytes(&dotnet.join("bin/Debug/net8.0/out.cs"), b"// out today");

        // 3. CMake: old main.cpp, fresh generated .cpp inside cmake-build-debug/
        let cmake = workspace.join("stale-cmake");
        write_bytes(&cmake.join("CMakeLists.txt"), b"project(demo)\n");
        let cmake_src = cmake.join("src/main.cpp");
        write_bytes(&cmake_src, b"int main() { return 0; }");
        set_mtime_days_ago(&cmake_src, 45);
        write_bytes(&cmake.join("cmake-build-debug/CMakeCache.txt"), b"# cache");
        write_bytes(
            &cmake.join("cmake-build-debug/generated.cpp"),
            b"// generated today",
        );

        let scan = scan_workspace(workspace).expect("scan should succeed");
        assert_eq!(scan.projects.len(), 3);

        for proj in &scan.projects {
            let days = proj
                .source_active_days
                .unwrap_or_else(|| panic!("{} should have source_active_days", proj.name));
            assert!(
                days >= 44,
                "artifact files in {} must not refresh source_active_days, got {days}",
                proj.name
            );
            assert!(proj.recommended_to_clean);
        }
    }

    #[test]
    fn non_git_project_root_resolves_new_stack_anchors() {
        let tmp = TempDir::new().unwrap();
        let workspace = tmp.path();

        let unreal = workspace.join("ue-project");
        write_bytes(&unreal.join("MyGame.uproject"), b"{}");
        write_bytes(&unreal.join("Intermediate/build.tmp"), &[1u8; 64]);

        let flutter = workspace.join("flutter-app");
        write_bytes(&flutter.join("pubspec.yaml"), b"name: demo\n");
        write_bytes(&flutter.join(".dart_tool/package_config.json"), &[1u8; 64]);

        let scan = scan_workspace(workspace).expect("scan should succeed");
        assert_eq!(scan.projects.len(), 2);
        let names: BTreeSet<&str> = scan.projects.iter().map(|p| p.name.as_str()).collect();
        assert!(names.contains("ue-project"));
        assert!(names.contains("flutter-app"));
    }

    #[test]
    fn resolve_project_root_populates_and_reuses_ancestor_cache() {
        let tmp = TempDir::new().unwrap();
        let workspace = tmp.path();
        let repo = workspace.join("mono");
        fs::create_dir_all(repo.join(".git")).unwrap();
        let web_nm = repo.join("packages/web/node_modules");
        let api_target = repo.join("services/api/target");
        fs::create_dir_all(&web_nm).unwrap();
        fs::create_dir_all(&api_target).unwrap();

        let mut cache: HashMap<PathBuf, (bool, bool)> = HashMap::new();
        let root1 = resolve_project_root(&web_nm, workspace, &mut cache);
        assert_eq!(root1, repo);
        assert_eq!(cache.get(&repo), Some(&(true, false)));

        // Remove `.git` from disk (no anchor file exists) to prove the second artifact hits the cache.
        fs::remove_dir_all(repo.join(".git")).unwrap();
        let root2 = resolve_project_root(&api_target, workspace, &mut cache);
        assert_eq!(root2, repo);
    }

    #[cfg(windows)]
    #[test]
    fn v05_scan_blocks_top_level_migrated_junction_and_skips_subdir_junction() {
        let tmp = TempDir::new().unwrap();
        let migrated_target = tmp.path().join("migrated_drive_app");
        write_bytes(
            &migrated_target.join("package.json"),
            br#"{"name":"migrated-app"}"#,
        );
        write_bytes(
            &migrated_target.join("node_modules/pkg/index.js"),
            &[b'x'; 2048],
        );

        let workspace = tmp.path().join("workspace");
        fs::create_dir_all(&workspace).unwrap();

        // 1. Migrated project placed as a junction subdirectory inside workspace must be skipped.
        let sub_junction = workspace.join("migrated-proj");
        create_dir_link(&migrated_target, &sub_junction);

        let scan_ws = scan_workspace(&workspace).expect("workspace scan should succeed");
        assert!(
            scan_ws.projects.is_empty(),
            "junction subdir inside workspace must never be traversed"
        );
        assert_eq!(scan_ws.total_items, 0);

        // 2. Migrated junction passed directly as workspace root (without & with trailing `\`) must fail with SymlinkRoot.
        assert!(matches!(
            scan_workspace(&sub_junction),
            Err(ScanError::SymlinkRoot(_))
        ));
        let trailing = PathBuf::from(format!(r"{}\", sub_junction.display()));
        assert!(matches!(
            scan_workspace(&trailing),
            Err(ScanError::SymlinkRoot(_))
        ));

        let _ = fs::remove_dir(&sub_junction);
    }

    #[cfg(windows)]
    #[test]
    fn v05_scan_blocks_workspace_beneath_ancestor_junction() {
        let tmp = TempDir::new().unwrap();
        let real_container = tmp.path().join("real_container");
        let real_project = real_container.join("Project");
        write_bytes(
            &real_project.join("package.json"),
            br#"{"name":"linked-project"}"#,
        );
        write_bytes(
            &real_project.join("node_modules/pkg/index.js"),
            &[b'z'; 1024],
        );

        let link_dir = tmp.path().join("Link");
        create_dir_link(&real_container, &link_dir);

        // Scanning `...\Link\Project` where `Link` is a junction ancestor must be blocked.
        let via_ancestor_link = link_dir.join("Project");
        assert!(matches!(
            scan_workspace(&via_ancestor_link),
            Err(ScanError::SymlinkRoot(_))
        ));
        assert!(matches!(
            scanner::scan_directory(&via_ancestor_link),
            Err(ScanError::SymlinkRoot(_))
        ));

        let _ = fs::remove_dir(&link_dir);
    }
}
