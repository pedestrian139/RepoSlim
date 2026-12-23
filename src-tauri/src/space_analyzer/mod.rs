use rayon::prelude::*;
use serde::Serialize;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use crate::rules::path_norm::entry_symlink_metadata;
use crate::rules::{is_symlink_or_reparse, strip_verbatim_prefix_str, to_fs_path};

pub const SPACE_SCAN_PROGRESS_EVENT: &str = "space-scan-progress";
const TOP_FILES_LIMIT: usize = 100;
const PROGRESS_THROTTLE_MS: u64 = 180;
const MAX_SCAN_DEPTH: usize = 256;

/// Shared Tauri managed state for space analysis.
/// Holds the in-memory arena tree so large directory scans are never serialized wholesale over IPC.
#[derive(Clone, Default)]
pub struct SpaceAnalyzerState {
    pub cancel_flag: Arc<AtomicBool>,
    pub scanning: Arc<AtomicBool>,
    pub tree: Arc<Mutex<Option<SpaceScanTree>>>,
}

#[derive(Debug, Clone)]
pub struct SpaceNode {
    pub parent: Option<usize>,
    pub children: Vec<usize>,
    pub name: String,
    pub size: u64,
    pub file_count: u64,
    pub is_dir: bool,
    pub is_link: bool,
}

#[derive(Debug, Clone)]
pub struct SpaceScanTree {
    pub root_path: PathBuf,
    pub nodes: Vec<SpaceNode>,
    pub top_files: Vec<TopFileEntry>,
    pub skipped_count: u64,
    pub path_index: HashMap<String, usize>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SpaceScanProgress {
    pub scanned_files: u64,
    pub scanned_bytes: u64,
    pub skipped_count: u64,
    pub current_path: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SpaceScanSummary {
    pub root_path: String,
    pub total_size: u64,
    pub total_files: u64,
    pub skipped_count: u64,
    pub elapsed_ms: u64,
    pub cancelled: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SpaceBreadcrumb {
    pub name: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SpaceItemEntry {
    pub path: String,
    pub name: String,
    pub size: u64,
    pub file_count: u64,
    pub is_dir: bool,
    pub is_link: bool,
    pub is_protected: bool,
    pub can_trash: bool,
    pub can_migrate: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SpaceChildrenView {
    pub root_path: String,
    pub current_path: String,
    pub current_size: u64,
    pub current_file_count: u64,
    pub breadcrumbs: Vec<SpaceBreadcrumb>,
    pub items: Vec<SpaceItemEntry>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TopFileEntry {
    pub path: String,
    pub name: String,
    pub parent_path: String,
    pub size: u64,
    pub can_trash: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SpaceTrashResult {
    pub trashed_path: String,
    pub freed_bytes: u64,
    pub removed_files: u64,
    pub view: SpaceChildrenView,
}

struct ScanGuard(Arc<AtomicBool>);

impl Drop for ScanGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

struct RawNode {
    name: String,
    size: u64,
    file_count: u64,
    is_dir: bool,
    is_link: bool,
    children: Vec<RawNode>,
}

struct ScanContext<'a> {
    cancel_flag: &'a AtomicBool,
    scanned_files: AtomicU64,
    scanned_bytes: AtomicU64,
    skipped_count: AtomicU64,
    last_emit_ms: AtomicU64,
    start: Instant,
    on_progress: &'a (dyn Fn(SpaceScanProgress) + Sync),
}

impl<'a> ScanContext<'a> {
    fn is_cancelled(&self) -> bool {
        self.cancel_flag.load(Ordering::Relaxed)
    }

    fn maybe_emit_progress(&self, current_path: &Path) {
        let elapsed_ms = self.start.elapsed().as_millis() as u64;
        let prev = self.last_emit_ms.load(Ordering::Relaxed);
        if elapsed_ms.saturating_sub(prev) < PROGRESS_THROTTLE_MS {
            return;
        }
        if self
            .last_emit_ms
            .compare_exchange(prev, elapsed_ms, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            (self.on_progress)(SpaceScanProgress {
                scanned_files: self.scanned_files.load(Ordering::Relaxed),
                scanned_bytes: self.scanned_bytes.load(Ordering::Relaxed),
                skipped_count: self.skipped_count.load(Ordering::Relaxed),
                current_path: normalize_display_path(current_path),
            });
        }
    }
}

/// Strips Windows `\\?\` extended-length prefix for clean UI display.
pub fn strip_extended_prefix(raw: &str) -> String {
    strip_verbatim_prefix_str(raw)
}

/// Normalizes a path string for display (strips `\\?\`, fixes bare Windows drive like `C:` -> `C:\`).
pub fn normalize_display_path(path: &Path) -> String {
    let stripped = strip_extended_prefix(&path.to_string_lossy());
    #[cfg(windows)]
    {
        normalize_windows_display(&stripped)
    }
    #[cfg(not(windows))]
    {
        normalize_unix_display(&stripped)
    }
}

fn normalize_windows_display(raw: &str) -> String {
    let trimmed = raw.trim().replace('/', "\\");
    let stripped = strip_extended_prefix(&trimmed);
    let bytes = stripped.as_bytes();
    if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return format!("{}\\", stripped);
    }
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' {
        let no_trailing = stripped.trim_end_matches('\\');
        if no_trailing.len() == 2 {
            return format!("{no_trailing}\\");
        }
        return no_trailing.to_string();
    }
    stripped.trim_end_matches('\\').to_string()
}

#[cfg(any(not(windows), test))]
fn normalize_unix_display(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed == "/" {
        return "/".to_string();
    }
    let no_trailing = trimmed.trim_end_matches('/');
    if no_trailing.is_empty() && trimmed.starts_with('/') {
        "/".to_string()
    } else {
        no_trailing.to_string()
    }
}

/// Canonical comparable key for O(1) arena lookup and containment checks.
pub fn canonical_path_key(path: &Path) -> String {
    let raw = path.to_string_lossy();
    #[cfg(windows)]
    {
        normalize_windows_display(&raw).to_lowercase()
    }
    #[cfg(not(windows))]
    {
        normalize_unix_display(&raw)
    }
}

fn normalize_target_input(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("扫描路径不能为空".to_string());
    }
    #[cfg(windows)]
    let normalized = normalize_windows_display(trimmed);
    #[cfg(not(windows))]
    let normalized = normalize_unix_display(trimmed);

    Ok(PathBuf::from(normalized))
}

fn is_dir_metadata(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        if meta.file_type().is_dir() {
            return true;
        }
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
        (meta.file_attributes() & FILE_ATTRIBUTE_DIRECTORY) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_dir()
    }
}

fn display_node_name(path: &Path) -> String {
    if let Some(name) = path.file_name() {
        let s = name.to_string_lossy();
        if !s.is_empty() {
            return s.into_owned();
        }
    }
    normalize_display_path(path)
}

fn space_scan_pool() -> Result<&'static rayon::ThreadPool, String> {
    static POOL: OnceLock<Result<rayon::ThreadPool, String>> = OnceLock::new();
    let res = POOL.get_or_init(|| {
        let threads = std::thread::available_parallelism()
            .map(|n| n.get().clamp(2, 8))
            .unwrap_or(4);
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .stack_size(8 * 1024 * 1024)
            .build()
            .map_err(|err| format!("初始化空间扫描线程池失败：{err}"))
    });
    match res {
        Ok(pool) => Ok(pool),
        Err(err) => Err(err.clone()),
    }
}

fn current_user_home_env() -> Option<String> {
    #[cfg(windows)]
    {
        std::env::var("USERPROFILE").ok()
    }
    #[cfg(not(windows))]
    {
        std::env::var("HOME").ok()
    }
}

fn is_protected_path_with_env(path: &Path, user_home: Option<&str>) -> bool {
    let raw = path.to_string_lossy();
    #[cfg(windows)]
    {
        is_protected_path_windows(&raw, user_home)
    }
    #[cfg(not(windows))]
    {
        is_protected_path_macos(&raw, user_home)
    }
}

fn trim_win_segment(seg: &str) -> &str {
    if seg == "." || seg == ".." {
        seg
    } else {
        seg.trim_end_matches(['.', ' '])
    }
}

fn collapse_slash_segments(rest: &str, sep: char) -> String {
    let mut stack: Vec<&str> = Vec::new();
    for seg in rest.split(sep) {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            other => {
                let cleaned = trim_win_segment(other);
                if !cleaned.is_empty() {
                    stack.push(cleaned);
                }
            }
        }
    }
    let sep_str = if sep == '\\' { "\\" } else { "/" };
    stack.join(sep_str)
}

fn contains_sensitive_segment_any(raw: &str) -> bool {
    raw.split(['\\', '/']).any(|seg| {
        let trimmed = trim_win_segment(seg);
        trimmed.eq_ignore_ascii_case(".git")
            || trimmed.eq_ignore_ascii_case(".env")
            || trimmed.eq_ignore_ascii_case(".ssh")
    })
}

/// Pure Windows protected-path check (case-insensitive, handles `\\?\`, `\\.\`, `\??\`, UNC, and `/` separators).
pub fn is_protected_path_windows(path: &str, user_profile: Option<&str>) -> bool {
    let trimmed = path.trim();
    if crate::rules::blacklist::is_blocked_windows_namespace(trimmed) {
        return true;
    }

    // Check sensitive components (`.git`, `.env`, `.ssh`) on any path including UNC shares.
    if contains_sensitive_segment_any(trimmed) {
        return true;
    }

    let raw_key = normalize_windows_display(trimmed).to_lowercase();
    let bytes = raw_key.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return false;
    }

    let drive = &raw_key[..3]; // e.g. `c:\`
    let collapsed_rest = collapse_slash_segments(&raw_key[3..], '\\');
    let key = format!("{drive}{collapsed_rest}");

    // Drive root (e.g. `c:\`)
    if key.len() == 3 {
        return true;
    }

    let rest = &key[3..];
    for subtree in [
        "windows",
        "system volume information",
        "$recycle.bin",
        "recovery",
        r"program files\windowsapps",
        r"programdata\microsoft",
    ] {
        if rest == subtree
            || rest
                .strip_prefix(subtree)
                .is_some_and(|tail| tail.starts_with('\\'))
        {
            return true;
        }
    }

    let exact_protected = [
        format!("{drive}program files"),
        format!("{drive}program files (x86)"),
        format!("{drive}programdata"),
        format!("{drive}users"),
    ];
    if exact_protected.iter().any(|p| p == &key) {
        return true;
    }

    if let Some(profile) = user_profile {
        let profile_raw = normalize_windows_display(profile).to_lowercase();
        let pb = profile_raw.as_bytes();
        let profile_key =
            if pb.len() >= 3 && pb[0].is_ascii_alphabetic() && pb[1] == b':' && pb[2] == b'\\' {
                format!("{}{}", &profile_raw[..3], collapse_slash_segments(&profile_raw[3..], '\\'))
            } else {
                profile_raw
            };
        if !profile_key.is_empty() {
            let appdata_key = format!("{}\\appdata", profile_key.trim_end_matches('\\'));
            if key == profile_key || key == appdata_key {
                return true;
            }
        }
    }

    // Iron rule blacklist: never allow trashing/migrating `.git`, `.env`, `.ssh` or their contents.
    contains_sensitive_segment_any(&key)
}

/// Pure macOS / POSIX protected-path check (case-insensitive for APFS compatibility).
#[cfg(any(not(windows), test))]
pub fn is_protected_path_macos(path: &str, home_dir: Option<&str>) -> bool {
    let raw_key = normalize_unix_display(path);
    if raw_key.is_empty() {
        return false;
    }

    let lower = if let Some(rest) = raw_key.strip_prefix('/') {
        let collapsed = collapse_slash_segments(rest, '/');
        format!("/{collapsed}").to_ascii_lowercase()
    } else {
        raw_key.to_ascii_lowercase()
    };

    if lower == "/" {
        return true;
    }

    if lower == "/system"
        || lower.starts_with("/system/")
        || lower == "/usr"
        || lower.starts_with("/usr/")
        || lower == "/bin"
        || lower.starts_with("/bin/")
        || lower == "/sbin"
        || lower.starts_with("/sbin/")
        || lower == "/etc"
        || lower.starts_with("/etc/")
        || lower == "/private/etc"
        || lower.starts_with("/private/etc/")
    {
        return true;
    }

    if matches!(lower.as_str(), "/library" | "/applications" | "/users") {
        return true;
    }

    if let Some(home) = home_dir {
        let home_raw = normalize_unix_display(home);
        let home_key = if let Some(rest) = home_raw.strip_prefix('/') {
            format!("/{}", collapse_slash_segments(rest, '/')).to_ascii_lowercase()
        } else {
            home_raw.to_ascii_lowercase()
        };
        if !home_key.is_empty() && lower == home_key {
            return true;
        }
    }

    lower
        .split('/')
        .any(|seg| matches!(seg, ".git" | ".env" | ".ssh"))
}

/// Returns `true` if `path` is protected from both Move-to-Trash and Migration.
pub fn is_protected_path(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    #[cfg(windows)]
    {
        let profile = std::env::var("USERPROFILE").ok();
        is_protected_path_windows(&raw, profile.as_deref())
    }
    #[cfg(not(windows))]
    {
        let home = std::env::var("HOME").ok();
        is_protected_path_macos(&raw, home.as_deref())
    }
}

fn is_strictly_within_root(root_path: &Path, candidate_path: &Path) -> bool {
    let root_key = canonical_path_key(root_path);
    let cand_key = canonical_path_key(candidate_path);
    if root_key.is_empty() || cand_key.is_empty() || cand_key == root_key {
        return false;
    }

    #[cfg(windows)]
    let sep = '\\';
    #[cfg(not(windows))]
    let sep = '/';

    if root_key.ends_with(sep) {
        cand_key.starts_with(&root_key)
    } else {
        cand_key.starts_with(&format!("{root_key}{sep}"))
    }
}

fn scan_dir_raw(dir_path: PathBuf, depth: usize, ctx: &ScanContext<'_>) -> RawNode {
    let name = display_node_name(&dir_path);
    if ctx.is_cancelled() || depth >= MAX_SCAN_DEPTH {
        if depth >= MAX_SCAN_DEPTH {
            ctx.skipped_count.fetch_add(1, Ordering::Relaxed);
        }
        return RawNode {
            name,
            size: 0,
            file_count: 0,
            is_dir: true,
            is_link: false,
            children: Vec::new(),
        };
    }

    ctx.maybe_emit_progress(&dir_path);

    let fs_path = to_fs_path(&dir_path);
    let read_dir = match fs::read_dir(&fs_path) {
        Ok(rd) => rd,
        Err(_) => {
            ctx.skipped_count.fetch_add(1, Ordering::Relaxed);
            return RawNode {
                name,
                size: 0,
                file_count: 0,
                is_dir: true,
                is_link: false,
                children: Vec::new(),
            };
        }
    };

    let mut leaf_children: Vec<RawNode> = Vec::new();
    let mut subdirs: Vec<PathBuf> = Vec::new();

    for entry_res in read_dir {
        if ctx.is_cancelled() {
            break;
        }
        let entry = match entry_res {
            Ok(e) => e,
            Err(_) => {
                ctx.skipped_count.fetch_add(1, Ordering::Relaxed);
                continue;
            }
        };

        let child_name = entry.file_name().to_string_lossy().into_owned();

        // Zero-extra-syscall on Windows via cached WIN32_FIND_DATAW (never follows symlinks).
        let meta = match entry_symlink_metadata(&entry) {
            Ok(m) => m,
            Err(_) => {
                ctx.skipped_count.fetch_add(1, Ordering::Relaxed);
                continue;
            }
        };

        if is_symlink_or_reparse(&meta) {
            // Never follow symlinks or Windows NTFS junctions (reparse points).
            leaf_children.push(RawNode {
                name: child_name,
                size: 0,
                file_count: 0,
                is_dir: is_dir_metadata(&meta),
                is_link: true,
                children: Vec::new(),
            });
            continue;
        }

        if meta.file_type().is_dir() {
            subdirs.push(dir_path.join(&child_name));
        } else {
            let size = meta.len();
            ctx.scanned_files.fetch_add(1, Ordering::Relaxed);
            ctx.scanned_bytes.fetch_add(size, Ordering::Relaxed);
            ctx.maybe_emit_progress(&dir_path);
            leaf_children.push(RawNode {
                name: child_name,
                size,
                file_count: 1,
                is_dir: false,
                is_link: false,
                children: Vec::new(),
            });
        }
    }

    if !ctx.is_cancelled() && !subdirs.is_empty() {
        let mut dir_children = if subdirs.len() == 1 {
            vec![scan_dir_raw(subdirs.remove(0), depth + 1, ctx)]
        } else {
            subdirs
                .into_par_iter()
                .map(|sub| scan_dir_raw(sub, depth + 1, ctx))
                .collect()
        };
        leaf_children.append(&mut dir_children);
    }

    RawNode {
        name,
        size: 0,
        file_count: 0,
        is_dir: true,
        is_link: false,
        children: leaf_children,
    }
}

fn count_raw_nodes(raw: &RawNode) -> (usize, usize) {
    let mut nodes = 1usize;
    let mut dirs = usize::from(raw.is_dir);
    for child in &raw.children {
        let (cn, cd) = count_raw_nodes(child);
        nodes += cn;
        dirs += cd;
    }
    (nodes, dirs)
}

fn reconstruct_node_path(root_path: &Path, nodes: &[SpaceNode], idx: usize) -> PathBuf {
    let mut parts: Vec<&str> = Vec::new();
    let mut cursor = idx;
    while let Some(parent) = nodes[cursor].parent {
        parts.push(&nodes[cursor].name);
        cursor = parent;
    }
    let mut out = root_path.to_path_buf();
    for part in parts.into_iter().rev() {
        out.push(part);
    }
    out
}

fn flatten_into_arena(
    raw: RawNode,
    parent: Option<usize>,
    cur_path: &mut PathBuf,
    nodes: &mut Vec<SpaceNode>,
    path_index: &mut HashMap<String, usize>,
) -> usize {
    let idx = nodes.len();
    if raw.is_dir {
        let key = canonical_path_key(cur_path);
        path_index.insert(key, idx);
    }

    let child_count = raw.children.len();
    nodes.push(SpaceNode {
        parent,
        children: Vec::new(),
        name: raw.name,
        size: raw.size,
        file_count: raw.file_count,
        is_dir: raw.is_dir,
        is_link: raw.is_link,
    });

    if child_count > 0 {
        let mut child_indices = Vec::with_capacity(child_count);
        for child in raw.children {
            cur_path.push(&child.name);
            let c_idx = flatten_into_arena(child, Some(idx), cur_path, nodes, path_index);
            cur_path.pop();
            child_indices.push(c_idx);
        }
        nodes[idx].children = child_indices;
    }
    idx
}

/// Bottom-up aggregation of directory `size` and `file_count` in the arena.
/// Relies on the pre-order invariant `parent < child` maintained by `flatten_into_arena`.
pub fn aggregate_arena(nodes: &mut [SpaceNode]) {
    for idx in (0..nodes.len()).rev() {
        if nodes[idx].is_dir && !nodes[idx].is_link {
            let mut total_size: u64 = 0;
            let mut total_files: u64 = 0;
            for &child_idx in &nodes[idx].children {
                total_size = total_size.saturating_add(nodes[child_idx].size);
                total_files = total_files.saturating_add(nodes[child_idx].file_count);
            }
            nodes[idx].size = total_size;
            nodes[idx].file_count = total_files;
        }
    }
}

fn build_top_files(root_path: &Path, nodes: &[SpaceNode], limit: usize) -> Vec<TopFileEntry> {
    if limit == 0 {
        return Vec::new();
    }

    // Min-heap of `(size, idx)` keeping only the largest `limit` regular files so
    // path reconstruction & `normalize_display_path` run strictly on the final <= `limit` winners.
    let mut heap: BinaryHeap<Reverse<(u64, usize)>> = BinaryHeap::with_capacity(limit + 1);

    for (idx, node) in nodes.iter().enumerate() {
        if node.is_dir || node.is_link {
            continue;
        }
        if heap.len() < limit {
            heap.push(Reverse((node.size, idx)));
        } else if let Some(&Reverse((min_size, _))) = heap.peek() {
            if node.size <= min_size {
                continue;
            }
            heap.pop();
            heap.push(Reverse((node.size, idx)));
        }
    }

    let mut entries: Vec<(u64, String, PathBuf, usize)> = heap
        .into_iter()
        .map(|Reverse((size, idx))| {
            let full_path = reconstruct_node_path(root_path, nodes, idx);
            let display = normalize_display_path(&full_path);
            (size, display, full_path, idx)
        })
        .collect();
    entries.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

    let user_home = current_user_home_env();
    entries
        .into_iter()
        .map(|(size, display_path, full_path, idx)| {
            let node = &nodes[idx];
            let parent_path = full_path
                .parent()
                .map(normalize_display_path)
                .unwrap_or_default();
            let can_trash =
                !is_protected_path_with_env(&full_path, user_home.as_deref()) && !node.is_link;
            TopFileEntry {
                path: display_path,
                name: node.name.clone(),
                parent_path,
                size,
                can_trash,
            }
        })
        .collect()
}

impl SpaceScanTree {
    fn from_raw(root_path: PathBuf, raw: RawNode, skipped_count: u64) -> Self {
        let (total_nodes, total_dirs) = count_raw_nodes(&raw);
        let mut nodes = Vec::with_capacity(total_nodes);
        let mut path_index = HashMap::with_capacity(total_dirs);
        let mut cur_path = root_path.clone();
        flatten_into_arena(raw, None, &mut cur_path, &mut nodes, &mut path_index);
        aggregate_arena(&mut nodes);
        let top_files = build_top_files(&root_path, &nodes, TOP_FILES_LIMIT);
        Self {
            root_path,
            nodes,
            top_files,
            skipped_count,
            path_index,
        }
    }

    pub fn node_path(&self, idx: usize) -> PathBuf {
        reconstruct_node_path(&self.root_path, &self.nodes, idx)
    }

    pub fn build_children_view(&self, dir_idx: usize) -> Result<SpaceChildrenView, String> {
        let current = self
            .nodes
            .get(dir_idx)
            .ok_or_else(|| "目标目录节点不存在".to_string())?;
        if !current.is_dir {
            return Err("目标路径不是目录".to_string());
        }

        // Walk parent chain to build breadcrumbs from root -> current without storing full paths per node.
        let mut chain = Vec::new();
        let mut cursor = Some(dir_idx);
        while let Some(idx) = cursor {
            chain.push(idx);
            cursor = self.nodes[idx].parent;
        }
        chain.reverse();

        let mut breadcrumbs = Vec::with_capacity(chain.len());
        let mut cur_path = self.root_path.clone();
        for (pos, &idx) in chain.iter().enumerate() {
            let n = &self.nodes[idx];
            if pos > 0 {
                cur_path.push(&n.name);
            }
            breadcrumbs.push(SpaceBreadcrumb {
                name: n.name.clone(),
                path: normalize_display_path(&cur_path),
            });
        }

        let user_home = current_user_home_env();
        let mut items: Vec<SpaceItemEntry> = current
            .children
            .iter()
            .filter_map(|&c_idx| self.nodes.get(c_idx))
            .map(|child| {
                let child_path = cur_path.join(&child.name);
                let is_protected = is_protected_path_with_env(&child_path, user_home.as_deref());
                let can_trash = !is_protected && !child.is_link;
                let can_migrate =
                    cfg!(windows) && child.is_dir && !child.is_link && !is_protected;
                SpaceItemEntry {
                    path: normalize_display_path(&child_path),
                    name: child.name.clone(),
                    size: child.size,
                    file_count: child.file_count,
                    is_dir: child.is_dir,
                    is_link: child.is_link,
                    is_protected,
                    can_trash,
                    can_migrate,
                }
            })
            .collect();

        items.sort_by(|a, b| {
            b.size
                .cmp(&a.size)
                .then_with(|| b.is_dir.cmp(&a.is_dir))
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });

        Ok(SpaceChildrenView {
            root_path: normalize_display_path(&self.root_path),
            current_path: normalize_display_path(&cur_path),
            current_size: current.size,
            current_file_count: current.file_count,
            breadcrumbs,
            items,
        })
    }

    /// Resolves any scanned directory or file node index.
    /// Directories resolve in O(1) via `path_index`; files resolve via their indexed parent
    /// directory to keep `path_index` RAM footprint tiny on large drives.
    pub fn find_node_index(&self, target_path: &Path) -> Option<usize> {
        let key = canonical_path_key(target_path);
        if let Some(&idx) = self.path_index.get(&key) {
            return Some(idx);
        }
        let parent = target_path.parent()?;
        let parent_key = canonical_path_key(parent);
        let &parent_idx = self.path_index.get(&parent_key)?;
        let parent_path = self.node_path(parent_idx);
        self.nodes
            .get(parent_idx)?
            .children
            .iter()
            .copied()
            .find(|&c_idx| canonical_path_key(&parent_path.join(&self.nodes[c_idx].name)) == key)
    }

    /// Removes the subtree at `target_path`, deducts its size and file_count from all ancestors,
    /// prunes affected entries from `top_files`, and returns `(freed_bytes, removed_files, parent_idx)`.
    pub fn remove_subtree_by_path(
        &mut self,
        target_path: &Path,
    ) -> Result<(u64, u64, usize), String> {
        let node_idx = self
            .find_node_index(target_path)
            .ok_or_else(|| "目标节点不在当前扫描结果中".to_string())?;
        let parent_idx = self.nodes[node_idx]
            .parent
            .ok_or_else(|| "不允许移除扫描根目录本身".to_string())?;

        let freed_bytes = self.nodes[node_idx].size;
        let removed_files = self.nodes[node_idx].file_count;
        let start_path = self.node_path(node_idx);

        // Detach from immediate parent.
        self.nodes[parent_idx].children.retain(|&c| c != node_idx);

        // Deduct size & file_count along ancestor chain up to root.
        let mut cursor = Some(parent_idx);
        while let Some(anc_idx) = cursor {
            self.nodes[anc_idx].size = self.nodes[anc_idx].size.saturating_sub(freed_bytes);
            self.nodes[anc_idx].file_count =
                self.nodes[anc_idx].file_count.saturating_sub(removed_files);
            cursor = self.nodes[anc_idx].parent;
        }

        // Collect all indices in the removed subtree to purge path_index, top_files, and free strings.
        let mut stack = vec![(node_idx, start_path)];
        let mut removed_keys = HashSet::new();
        while let Some((curr, curr_path)) = stack.pop() {
            let k = canonical_path_key(&curr_path);
            if self.nodes[curr].is_dir {
                self.path_index.remove(&k);
            }
            removed_keys.insert(k);
            let children = std::mem::take(&mut self.nodes[curr].children);
            for c_idx in children {
                let c_path = curr_path.join(&self.nodes[c_idx].name);
                stack.push((c_idx, c_path));
            }
            self.nodes[curr].name = String::new();
        }

        self.top_files.retain(|entry| {
            let entry_key = canonical_path_key(Path::new(&entry.path));
            !removed_keys.contains(&entry_key)
        });

        Ok((freed_bytes, removed_files, parent_idx))
    }
}

fn validate_scan_root(target_path: &str) -> Result<PathBuf, String> {
    let root_path = normalize_target_input(target_path)?;
    let fs_root = to_fs_path(&root_path);
    match crate::rules::path_norm::has_reparse_ancestor(&fs_root) {
        Ok(true) => {
            return Err("目标目录或其上级目录是符号链接或目录联接，已禁止扫描".to_string());
        }
        Ok(false) => {}
        Err(err) => {
            return Err(format!("无法校验目标目录路径链「{}」：{err}", root_path.display()));
        }
    }
    let meta = fs::symlink_metadata(&fs_root)
        .map_err(|err| format!("无法访问目标目录「{}」：{err}", root_path.display()))?;

    if is_symlink_or_reparse(&meta) {
        return Err("目标目录是符号链接或目录联接，已禁止扫描".to_string());
    }
    if !meta.file_type().is_dir() {
        return Err("目标路径不是有效目录".to_string());
    }
    Ok(root_path)
}

/// Core synchronous scan entry point (runs inside `spawn_blocking` or unit tests).
pub fn scan_directory_tree<F>(
    target_path: &str,
    cancel_flag: &AtomicBool,
    on_progress: F,
) -> Result<(Option<SpaceScanTree>, SpaceScanSummary), String>
where
    F: Fn(SpaceScanProgress) + Sync,
{
    let root_path = validate_scan_root(target_path)?;

    let start = Instant::now();
    let ctx = ScanContext {
        cancel_flag,
        scanned_files: AtomicU64::new(0),
        scanned_bytes: AtomicU64::new(0),
        skipped_count: AtomicU64::new(0),
        last_emit_ms: AtomicU64::new(0),
        start,
        on_progress: &on_progress,
    };

    let pool = space_scan_pool()?;
    let raw = pool.install(|| scan_dir_raw(root_path.clone(), 0, &ctx));
    let cancelled = cancel_flag.load(Ordering::Relaxed);
    let elapsed_ms = start.elapsed().as_millis() as u64;
    let skipped_count = ctx.skipped_count.load(Ordering::Relaxed);

    if cancelled {
        let summary = SpaceScanSummary {
            root_path: normalize_display_path(&root_path),
            total_size: ctx.scanned_bytes.load(Ordering::Relaxed),
            total_files: ctx.scanned_files.load(Ordering::Relaxed),
            skipped_count,
            elapsed_ms,
            cancelled: true,
        };
        return Ok((None, summary));
    }

    let tree = SpaceScanTree::from_raw(root_path.clone(), raw, skipped_count);
    let total_size = tree.nodes.first().map(|n| n.size).unwrap_or(0);
    let total_files = tree.nodes.first().map(|n| n.file_count).unwrap_or(0);

    on_progress(SpaceScanProgress {
        scanned_files: total_files,
        scanned_bytes: total_size,
        skipped_count,
        current_path: normalize_display_path(&root_path),
    });

    let summary = SpaceScanSummary {
        root_path: normalize_display_path(&root_path),
        total_size,
        total_files,
        skipped_count,
        elapsed_ms,
        cancelled: false,
    };
    Ok((Some(tree), summary))
}

/// Runs a space scan and stores the resulting arena tree inside `SpaceAnalyzerState`.
pub fn run_space_scan_with_state<F>(
    state: &SpaceAnalyzerState,
    target_path: &str,
    on_progress: F,
) -> Result<SpaceScanSummary, String>
where
    F: Fn(SpaceScanProgress) + Sync,
{
    if state
        .scanning
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("已有空间扫描任务正在运行，请先取消或等待完成".to_string());
    }
    let _guard = ScanGuard(Arc::clone(&state.scanning));
    state.cancel_flag.store(false, Ordering::SeqCst);

    // Validate before releasing the previous arena tree so invalid input never clears existing results,
    // then drop the previous tree before scanning to avoid holding 2x-3x peak memory during re-scans.
    let _ = validate_scan_root(target_path)?;
    {
        let mut lock = state
            .tree
            .lock()
            .map_err(|_| "空间扫描状态锁异常".to_string())?;
        *lock = None;
    }

    let (maybe_tree, summary) = scan_directory_tree(target_path, &state.cancel_flag, on_progress)?;
    if let Some(tree) = maybe_tree {
        let mut lock = state
            .tree
            .lock()
            .map_err(|_| "空间扫描状态锁异常".to_string())?;
        *lock = Some(tree);
    }
    Ok(summary)
}

pub fn clear_scan_tree(state: &SpaceAnalyzerState) -> Result<(), String> {
    if state.scanning.load(Ordering::SeqCst) {
        return Err("空间扫描正在进行中，无法清空结果".to_string());
    }
    let mut lock = state
        .tree
        .lock()
        .map_err(|_| "空间扫描状态锁异常".to_string())?;
    *lock = None;
    Ok(())
}

pub fn cancel_scan(state: &SpaceAnalyzerState) {
    state.cancel_flag.store(true, Ordering::SeqCst);
}

pub fn get_children_view(
    state: &SpaceAnalyzerState,
    dir_path: Option<String>,
) -> Result<SpaceChildrenView, String> {
    let lock = state
        .tree
        .lock()
        .map_err(|_| "空间扫描状态锁异常".to_string())?;
    let tree = lock
        .as_ref()
        .ok_or_else(|| "尚未执行空间扫描，请先选择目录开始扫描".to_string())?;

    let target_idx = match dir_path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => 0,
        Some(raw) => {
            let p = normalize_target_input(raw)?;
            let key = canonical_path_key(&p);
            *tree
                .path_index
                .get(&key)
                .ok_or_else(|| format!("目录不在当前扫描结果中：{raw}"))?
        }
    };

    tree.build_children_view(target_idx)
}

pub fn get_top_files(state: &SpaceAnalyzerState) -> Result<Vec<TopFileEntry>, String> {
    let lock = state
        .tree
        .lock()
        .map_err(|_| "空间扫描状态锁异常".to_string())?;
    let tree = lock
        .as_ref()
        .ok_or_else(|| "尚未执行空间扫描，请先选择目录开始扫描".to_string())?;
    Ok(tree.top_files.clone())
}

/// Validates and moves a scanned item to the OS Recycle Bin / Trash, then updates the arena tree in-place.
pub fn trash_item(
    state: &SpaceAnalyzerState,
    path: String,
) -> Result<SpaceTrashResult, String> {
    let requested_path = normalize_target_input(&path)?;

    // Phase 1: Validate against in-memory tree under lock, then drop lock before disk I/O.
    let target_disk_path = {
        let lock = state
            .tree
            .lock()
            .map_err(|_| "空间扫描状态锁异常".to_string())?;
        let tree = lock
            .as_ref()
            .ok_or_else(|| "尚未执行空间扫描，无法执行删除".to_string())?;

        if !is_strictly_within_root(&tree.root_path, &requested_path) {
            return Err("目标路径不在当前扫描根目录范围内，已拒绝操作".to_string());
        }
        if is_protected_path(&requested_path) {
            return Err("该路径属于系统或用户受保护路径，禁止移入回收站".to_string());
        }

        let node_idx = tree
            .find_node_index(&requested_path)
            .ok_or_else(|| "目标项不在当前扫描结果中".to_string())?;
        let node = &tree.nodes[node_idx];
        if node.is_link {
            return Err("该项为符号链接或目录联接，已禁止移入回收站".to_string());
        }
        tree.node_path(node_idx)
    };

    // Phase 2: Re-verify on filesystem (TOCTOU guard) and move to Recycle Bin without external commands.
    let fs_target = to_fs_path(&target_disk_path);
    let meta = fs::symlink_metadata(&fs_target)
        .map_err(|err| format!("目标路径不存在或无法访问：{err}"))?;
    if is_symlink_or_reparse(&meta) {
        return Err("检测到目标已成为符号链接或目录联接，已中止移入回收站".to_string());
    }
    match crate::rules::path_norm::has_reparse_ancestor(&fs_target) {
        Ok(true) => {
            return Err("检测到目标路径链包含符号链接或目录联接，已中止移入回收站".to_string());
        }
        Ok(false) => {}
        Err(err) => {
            return Err(format!("移入回收站前校验路径链失败：{err}"));
        }
    }

    trash::delete(&target_disk_path)
        .map_err(|err| format!("移入回收站失败（文件可能正在被占用或权限不足）：{err}"))?;

    // Phase 3: Update arena tree, ancestor aggregates, and top_files in-place.
    let mut lock = state
        .tree
        .lock()
        .map_err(|_| "空间扫描状态锁异常".to_string())?;
    let tree = lock
        .as_mut()
        .ok_or_else(|| "扫描结果已被重置，请刷新".to_string())?;

    let (freed_bytes, removed_files, parent_idx) =
        tree.remove_subtree_by_path(&target_disk_path)?;
    let view = tree.build_children_view(parent_idx)?;

    Ok(SpaceTrashResult {
        trashed_path: normalize_display_path(&target_disk_path),
        freed_bytes,
        removed_files,
        view,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::TempDir;

    fn write_sized_file(path: &Path, size: usize) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        let mut f = fs::File::create(path).unwrap();
        f.write_all(&vec![b'a'; size]).unwrap();
    }

    #[test]
    fn protected_paths_block_windows_and_macos_system_roots() {
        let profile = Some(r"C:\Users\Alice");
        assert!(is_protected_path_windows(r"C:\", profile));
        assert!(is_protected_path_windows(r"d:", profile));
        assert!(is_protected_path_windows(r"c:\windows", profile));
        assert!(is_protected_path_windows(r"\\?\C:\Windows\System32", profile));
        assert!(is_protected_path_windows(r"C:/Program Files/", profile));
        assert!(is_protected_path_windows(r"C:\Program Files (x86)", profile));
        assert!(is_protected_path_windows(r"C:\ProgramData", profile));
        assert!(is_protected_path_windows(r"C:\Users", profile));
        assert!(is_protected_path_windows(r"c:\users\alice", profile));
        assert!(is_protected_path_windows(r"C:\Users\Alice\AppData", profile));
        assert!(is_protected_path_windows(r"D:\repo\.git", profile));

        // Non-protected subdirectories should remain actionable.
        assert!(!is_protected_path_windows(r"C:\Program Files\MyApp", profile));
        assert!(!is_protected_path_windows(
            r"C:\Users\Alice\AppData\Local\Cache",
            profile
        ));
        assert!(!is_protected_path_windows(r"D:\Projects\RepoSlim", profile));

        let home = Some("/Users/alice");
        assert!(is_protected_path_macos("/", home));
        assert!(is_protected_path_macos("/System", home));
        assert!(is_protected_path_macos("/System/Library", home));
        assert!(is_protected_path_macos("/Library", home));
        assert!(is_protected_path_macos("/Applications", home));
        assert!(is_protected_path_macos("/Users", home));
        assert!(is_protected_path_macos("/Users/alice/", home));
        assert!(is_protected_path_macos("/Users/alice/repo/.env", home));
        assert!(!is_protected_path_macos("/Users/alice/Downloads", home));
        assert!(!is_protected_path_macos("/Applications/Demo.app", home));
    }

    #[test]
    fn protected_paths_block_sensitive_descendants_case_variants_and_bypasses() {
        let profile = Some(r"C:\Users\Alice");
        assert!(is_protected_path_windows(r"D:\repo\.git\objects", profile));
        assert!(is_protected_path_windows(r"D:\repo\.git\HEAD", profile));
        assert!(is_protected_path_windows(r"C:\Users\Alice\.ssh\id_ed25519", profile));
        assert!(is_protected_path_windows(r"\\.\C:\Windows", profile));
        assert!(is_protected_path_windows(r"C:\Users\..\Windows", profile));
        assert!(is_protected_path_windows(r"\\?\GLOBALROOT\Device\HarddiskVolume3\Windows", profile));

        let home = Some("/Users/alice");
        assert!(is_protected_path_macos("/Users/alice/repo/.git/config", home));
        assert!(is_protected_path_macos("/Users/alice/.ssh/id_rsa", home));
        assert!(is_protected_path_macos("/system", home));
        assert!(is_protected_path_macos("/USR/bin", home));
        assert!(is_protected_path_macos("/library", home));
        assert!(is_protected_path_macos("/Users/alice/repo/.GIT", home));
        assert!(is_protected_path_macos("/Users/alice/../../System", home));
    }

    #[test]
    fn scan_and_trash_reject_paths_with_reparse_ancestor() {
        let tmp = TempDir::new().unwrap();
        let real_parent = tmp.path().join("real_parent");
        let sub = real_parent.join("sub");
        write_sized_file(&sub.join("data.bin"), 64);

        let link_parent = tmp.path().join("link_parent");
        #[cfg(windows)]
        {
            junction::create(&real_parent, &link_parent).unwrap();
        }
        #[cfg(not(windows))]
        {
            std::os::unix::fs::symlink(&real_parent, &link_parent).unwrap();
        }

        let via_link_sub = link_parent.join("sub");
        let cancel = AtomicBool::new(false);
        assert!(scan_directory_tree(&via_link_sub.to_string_lossy(), &cancel, |_| {}).is_err());

        // Exercise Phase 2 TOCTOU guard in trash_item: scan a real directory, then swap its
        // ancestor directory to a junction/symlink before calling trash_item.
        let moved_parent = tmp.path().join("moved_parent");
        let toctou_parent = tmp.path().join("toctou_parent");
        let toctou_sub = toctou_parent.join("sub");
        let toctou_file = toctou_sub.join("data.bin");
        write_sized_file(&toctou_file, 64);

        let state = SpaceAnalyzerState::default();
        run_space_scan_with_state(&state, &toctou_parent.to_string_lossy(), |_| {}).unwrap();

        fs::rename(&toctou_parent, &moved_parent).unwrap();
        #[cfg(windows)]
        {
            junction::create(&moved_parent, &toctou_parent).unwrap();
        }
        #[cfg(not(windows))]
        {
            std::os::unix::fs::symlink(&moved_parent, &toctou_parent).unwrap();
        }

        let err = trash_item(&state, toctou_file.to_string_lossy().into_owned())
            .expect_err("trash_item must refuse a file whose ancestor became a reparse point");
        assert!(
            err.contains("符号链接或目录联接"),
            "expected reparse-ancestor error, got: {err}"
        );
        assert!(moved_parent.join("sub").join("data.bin").exists());
        assert!(sub.join("data.bin").exists());

        let _ = fs::remove_dir(&toctou_parent);
        let _ = fs::remove_dir(&link_parent);
    }

    #[test]
    fn symlink_or_junction_is_not_followed_and_counts_zero_bytes() {
        let tmp = TempDir::new().unwrap();
        let external = TempDir::new().unwrap();
        write_sized_file(&external.path().join("huge.bin"), 4096);
        write_sized_file(&tmp.path().join("real").join("small.txt"), 128);

        let link_path = tmp.path().join("linked_dir");
        #[cfg(windows)]
        {
            junction::create(external.path(), &link_path).unwrap();
        }
        #[cfg(not(windows))]
        {
            std::os::unix::fs::symlink(external.path(), &link_path).unwrap();
        }

        let cancel = AtomicBool::new(false);
        let (tree_opt, summary) =
            scan_directory_tree(&tmp.path().to_string_lossy(), &cancel, |_| {}).unwrap();
        let tree = tree_opt.expect("tree should be built");

        assert!(!summary.cancelled);
        assert_eq!(summary.total_size, 128);
        assert_eq!(summary.total_files, 1);

        let root_view = tree.build_children_view(0).unwrap();
        let link_item = root_view
            .items
            .iter()
            .find(|i| i.name == "linked_dir")
            .expect("linked_dir entry should exist");
        assert!(link_item.is_link);
        assert_eq!(link_item.size, 0);
        assert_eq!(link_item.file_count, 0);
        assert!(!link_item.can_migrate);
        assert!(!link_item.can_trash);

        // Linked files must never leak into top_files.
        assert_eq!(tree.top_files.len(), 1);
        assert_eq!(tree.top_files[0].name, "small.txt");
    }

    #[test]
    fn arena_aggregates_and_deducts_ancestors_on_subtree_removal() {
        let tmp = TempDir::new().unwrap();
        write_sized_file(&tmp.path().join("a").join("b").join("f1.bin"), 300);
        write_sized_file(&tmp.path().join("a").join("b").join("f2.bin"), 700);
        write_sized_file(&tmp.path().join("a").join("keep.bin"), 200);
        write_sized_file(&tmp.path().join("root.bin"), 50);

        let cancel = AtomicBool::new(false);
        let (tree_opt, summary) =
            scan_directory_tree(&tmp.path().to_string_lossy(), &cancel, |_| {}).unwrap();
        let mut tree = tree_opt.unwrap();

        assert_eq!(summary.total_size, 1250);
        assert_eq!(summary.total_files, 4);

        let dir_b = tmp.path().join("a").join("b");
        let (freed, removed_files, parent_idx) = tree.remove_subtree_by_path(&dir_b).unwrap();
        assert_eq!(freed, 1000);
        assert_eq!(removed_files, 2);

        // Parent `a` and root should both be deducted cleanly.
        assert_eq!(tree.nodes[parent_idx].size, 200);
        assert_eq!(tree.nodes[parent_idx].file_count, 1);
        assert_eq!(tree.nodes[0].size, 250);
        assert_eq!(tree.nodes[0].file_count, 2);

        // Removed files must also be purged from top_files.
        let top_names: Vec<&str> = tree.top_files.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(top_names, vec!["keep.bin", "root.bin"]);

        // Updated view for parent `a` contains only `keep.bin`.
        let view = tree.build_children_view(parent_idx).unwrap();
        assert_eq!(view.items.len(), 1);
        assert_eq!(view.items[0].name, "keep.bin");
    }

    #[test]
    fn top_files_sorts_descending_and_truncates_at_100() {
        let tmp = TempDir::new().unwrap();
        for i in 1..=125usize {
            write_sized_file(&tmp.path().join(format!("file_{i:03}.dat")), i * 10);
        }

        let cancel = AtomicBool::new(false);
        let (tree_opt, _) =
            scan_directory_tree(&tmp.path().to_string_lossy(), &cancel, |_| {}).unwrap();
        let tree = tree_opt.unwrap();

        assert_eq!(tree.top_files.len(), 100);
        assert_eq!(tree.top_files[0].size, 1250);
        assert_eq!(tree.top_files[0].name, "file_125.dat");
        assert_eq!(tree.top_files[99].size, 260);
        assert_eq!(tree.top_files[99].name, "file_026.dat");
        assert!(tree
            .top_files
            .windows(2)
            .all(|w| w[0].size >= w[1].size));
    }

    #[test]
    fn top_files_breaks_size_ties_by_display_path_ascending_and_handles_zero_limit() {
        let root = SpaceNode {
            parent: None,
            children: vec![1, 2, 3],
            name: "tmp".to_string(),
            size: 2000,
            file_count: 3,
            is_dir: true,
            is_link: false,
        };
        let make_file = |name: &str, size: u64| SpaceNode {
            parent: Some(0),
            children: Vec::new(),
            name: name.to_string(),
            size,
            file_count: 1,
            is_dir: false,
            is_link: false,
        };
        let nodes = vec![
            root,
            make_file("z.bin", 500),
            make_file("a.bin", 500),
            make_file("m.bin", 1000),
        ];
        let root_path = Path::new("/tmp");

        assert!(build_top_files(root_path, &nodes, 0).is_empty());

        let top = build_top_files(root_path, &nodes, 3);
        let names: Vec<&str> = top.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["m.bin", "a.bin", "z.bin"]);
    }

    #[test]
    fn clear_scan_tree_releases_cached_arena_state() {
        let tmp = TempDir::new().unwrap();
        write_sized_file(&tmp.path().join("a.bin"), 128);
        let state = SpaceAnalyzerState::default();
        run_space_scan_with_state(&state, &tmp.path().to_string_lossy(), |_| {}).unwrap();
        assert!(state.tree.lock().unwrap().is_some());

        clear_scan_tree(&state).unwrap();
        assert!(state.tree.lock().unwrap().is_none());
        assert!(get_children_view(&state, None).is_err());
    }

    #[test]
    fn ipc_structs_serialize_with_camel_case_keys() {
        let progress = serde_json::to_value(SpaceScanProgress {
            scanned_files: 12,
            scanned_bytes: 4096,
            skipped_count: 1,
            current_path: "/tmp".to_string(),
        })
        .unwrap();
        assert!(progress.get("scannedFiles").is_some());
        assert!(progress.get("scannedBytes").is_some());
        assert!(progress.get("skippedCount").is_some());
        assert!(progress.get("currentPath").is_some());

        let summary = serde_json::to_value(SpaceScanSummary {
            root_path: "/tmp".to_string(),
            total_size: 4096,
            total_files: 12,
            skipped_count: 1,
            elapsed_ms: 42,
            cancelled: false,
        })
        .unwrap();
        assert!(summary.get("rootPath").is_some());
        assert!(summary.get("totalSize").is_some());
        assert!(summary.get("totalFiles").is_some());
        assert!(summary.get("skippedCount").is_some());
        assert!(summary.get("elapsedMs").is_some());
        assert!(summary.get("cancelled").is_some());

        let item = SpaceItemEntry {
            path: "/tmp/a".to_string(),
            name: "a".to_string(),
            size: 100,
            file_count: 2,
            is_dir: true,
            is_link: false,
            is_protected: false,
            can_trash: true,
            can_migrate: false,
        };
        let item_val = serde_json::to_value(&item).unwrap();
        assert!(item_val.get("fileCount").is_some());
        assert!(item_val.get("isDir").is_some());
        assert!(item_val.get("isLink").is_some());
        assert!(item_val.get("isProtected").is_some());
        assert!(item_val.get("canTrash").is_some());
        assert!(item_val.get("canMigrate").is_some());

        let view = SpaceChildrenView {
            root_path: "/tmp".to_string(),
            current_path: "/tmp".to_string(),
            current_size: 100,
            current_file_count: 2,
            breadcrumbs: vec![SpaceBreadcrumb {
                name: "tmp".to_string(),
                path: "/tmp".to_string(),
            }],
            items: vec![item],
        };
        let view_val = serde_json::to_value(&view).unwrap();
        assert!(view_val.get("rootPath").is_some());
        assert!(view_val.get("currentPath").is_some());
        assert!(view_val.get("currentSize").is_some());
        assert!(view_val.get("currentFileCount").is_some());
        assert!(view_val.get("breadcrumbs").is_some());
        assert!(view_val.get("items").is_some());

        let top = serde_json::to_value(TopFileEntry {
            path: "/tmp/big.bin".to_string(),
            name: "big.bin".to_string(),
            parent_path: "/tmp".to_string(),
            size: 9999,
            can_trash: true,
        })
        .unwrap();
        assert!(top.get("parentPath").is_some());
        assert!(top.get("canTrash").is_some());

        let trash_res = serde_json::to_value(SpaceTrashResult {
            trashed_path: "/tmp/a".to_string(),
            freed_bytes: 100,
            removed_files: 2,
            view,
        })
        .unwrap();
        assert!(trash_res.get("trashedPath").is_some());
        assert!(trash_res.get("freedBytes").is_some());
        assert!(trash_res.get("removedFiles").is_some());
        assert!(trash_res.get("view").is_some());
    }
}
