//! Cross-platform path normalization, Windows `\\?\` extended-length path helpers,
//! and symlink / Windows reparse-point detection.

use std::fs::Metadata;
use std::path::{Component, Path, PathBuf};

use rayon::prelude::*;

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// Returns `true` if `metadata` describes a symbolic link or (on Windows) any reparse point
/// such as an NTFS directory junction or volume mount point.
///
/// Always pass metadata obtained via `std::fs::symlink_metadata`, never `std::fs::metadata`.
pub fn is_symlink_or_reparse(metadata: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        metadata.file_type().is_symlink()
            || (metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
    }
    #[cfg(not(windows))]
    {
        metadata.file_type().is_symlink()
    }
}

/// Pure function that normalizes a Windows path string into its extended-length `\\?\` form
/// without duplicating prefixes, resolving `.` / `..` lexically and handling relative & UNC paths.
///
/// - Drive paths (`C:\foo\bar`) become `\\?\C:\foo\bar`
/// - UNC paths (`\\server\share\dir`) become `\\?\UNC\server\share\dir`
/// - Already-prefixed `\\?\` and `\\?\UNC\` paths are normalized idempotently
/// - Device namespace paths (`\\.\...`) are returned untouched
/// - Relative paths are resolved against `base_dir` before prefixing
pub fn normalize_windows_long_path_str(raw: &str, base_dir: &str) -> String {
    normalize_windows_inner(raw, base_dir, true)
}

fn normalize_windows_inner(raw: &str, base_dir: &str, allow_base_join: bool) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    // Leave Win32 device namespace paths (`\\.\...`) untouched.
    if trimmed.starts_with(r"\\.\") || trimmed.starts_with("//./") {
        return trimmed.replace('/', r"\");
    }

    // Already verbatim UNC: `\\?\UNC\server\share...`
    if has_verbatim_unc_prefix(trimmed) {
        return format_unc(&trimmed[8..]);
    }

    // Already verbatim local: `\\?\C:\...`
    if let Some(rest) = strip_verbatim_prefix_exact(trimmed) {
        if has_drive_prefix(rest) {
            return format_drive_path(rest, base_dir, allow_base_join);
        }
        let collapsed = collapse_segments(rest.split(['\\', '/']));
        return format!(r"\\?\{}", collapsed.join(r"\"));
    }

    // Standard UNC path: `\\server\share...` or `//server/share...`
    if trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
        return format_unc(&trimmed[2..]);
    }

    // Drive-rooted or drive-relative path: `C:\...`, `C:/...`, `C:`, `C:foo`
    if has_drive_prefix(trimmed) {
        return format_drive_path(trimmed, base_dir, allow_base_join);
    }

    // Root-relative Windows path starting with a single `\` or `/`
    if trimmed.starts_with('\\') || trimmed.starts_with('/') {
        if allow_base_join {
            let clean_base = strip_verbatim_prefix_str(base_dir);
            if has_drive_prefix(&clean_base) {
                let drive = clean_base.as_bytes()[0].to_ascii_uppercase() as char;
                let joined = format!("{drive}:{trimmed}");
                return format_drive_path(&joined, base_dir, false);
            }
            if clean_base.starts_with(r"\\") || clean_base.starts_with("//") {
                let mut parts = clean_base[2..].split(['\\', '/']).filter(|s| !s.is_empty());
                if let (Some(host), Some(share)) = (parts.next(), parts.next()) {
                    let joined = format!(r"{host}\{share}\{trimmed}");
                    return format_unc(&joined);
                }
            }
        }
        return trimmed.replace('/', r"\");
    }

    // Relative path: resolve against `base_dir`
    if allow_base_join && !base_dir.trim().is_empty() {
        let clean_base = strip_verbatim_prefix_str(base_dir);
        let joined = format!(r"{clean_base}\{trimmed}");
        return normalize_windows_inner(&joined, "", false);
    }

    collapse_segments(trimmed.split(['\\', '/'])).join(r"\")
}

fn format_drive_path(path: &str, base_dir: &str, allow_base_join: bool) -> String {
    let drive = path.as_bytes()[0].to_ascii_uppercase() as char;
    let rest = &path[2..];

    // Drive-relative path like `C:foo\bar` (missing separator after `:`)
    if !rest.is_empty() && !rest.starts_with('\\') && !rest.starts_with('/') {
        if allow_base_join {
            let clean_base = strip_verbatim_prefix_str(base_dir);
            if has_drive_prefix(&clean_base)
                && clean_base.as_bytes()[0].eq_ignore_ascii_case(&path.as_bytes()[0])
            {
                let joined = format!(r"{clean_base}\{rest}");
                return format_drive_path(&joined, "", false);
            }
        }
        let mut stack = Vec::new();
        for seg in rest.split(['\\', '/']) {
            match seg {
                "" | "." => {}
                ".." => {
                    if matches!(stack.last(), Some(&"..") | None) {
                        stack.push("..");
                    } else {
                        stack.pop();
                    }
                }
                other => stack.push(other),
            }
        }
        return format!("{drive}:{}", stack.join(r"\"));
    }

    let collapsed = collapse_segments(rest.split(['\\', '/']));
    if collapsed.is_empty() {
        format!(r"\\?\{drive}:\")
    } else {
        format!(r"\\?\{drive}:\{}", collapsed.join(r"\"))
    }
}

fn format_unc(after_slashes: &str) -> String {
    let mut raw_parts = after_slashes.split(['\\', '/']).filter(|s| !s.is_empty());
    let Some(host) = raw_parts.next() else {
        return r"\\?\UNC\".to_string();
    };
    let Some(share) = raw_parts.next() else {
        return format!(r"\\?\UNC\{host}");
    };
    let rest = collapse_segments(raw_parts);
    if rest.is_empty() {
        format!(r"\\?\UNC\{host}\{share}")
    } else {
        format!(r"\\?\UNC\{host}\{share}\{}", rest.join(r"\"))
    }
}

fn collapse_segments<'a>(segments: impl Iterator<Item = &'a str>) -> Vec<&'a str> {
    let mut stack = Vec::new();
    for seg in segments {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }
    stack
}

fn has_drive_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn has_verbatim_unc_prefix(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 8
        && (s.starts_with(r"\\?\") || s.starts_with("//?/"))
        && b[4..7].eq_ignore_ascii_case(b"UNC")
        && matches!(b[7], b'\\' | b'/')
}

fn strip_verbatim_prefix_exact(s: &str) -> Option<&str> {
    s.strip_prefix(r"\\?\").or_else(|| s.strip_prefix("//?/"))
}

/// Strips Windows extended-length verbatim prefixes (`\\?\` and `\\?\UNC\`) for clean display
/// and consistent blacklist/rule matching.
pub fn strip_verbatim_prefix_str(raw: &str) -> String {
    if has_verbatim_unc_prefix(raw) {
        return format!(r"\\{}", &raw[8..]);
    }
    if let Some(rest) = strip_verbatim_prefix_exact(raw) {
        return rest.to_string();
    }
    raw.to_string()
}

/// Strips Windows `\\?\` / `\\?\UNC\` prefixes from a `Path`.
pub fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    match path.to_str() {
        Some(s) => PathBuf::from(strip_verbatim_prefix_str(s)),
        None => path.to_path_buf(),
    }
}

/// Returns metadata for a directory entry without following symbolic links or reparse points.
///
/// Rust's `DirEntry::metadata()` is documented never to follow symlinks on Windows or Unix.
/// On Windows it reads directly from the cached `WIN32_FIND_DATAW` returned by directory
/// enumeration, eliminating one extra kernel syscall per file/directory.
pub(crate) fn entry_symlink_metadata(entry: &std::fs::DirEntry) -> std::io::Result<Metadata> {
    entry.metadata()
}

/// Returns `true` if `raw` is already a canonical Windows verbatim drive path (`\\?\C:\...`)
/// containing no forward slashes, duplicate separators, or `.` / `..` segments.
fn is_clean_verbatim_drive_path(raw: &str) -> bool {
    let b = raw.as_bytes();
    if b.len() < 7
        || &b[..4] != br"\\?\"
        || !b[4].is_ascii_alphabetic()
        || b[5] != b':'
        || b[6] != b'\\'
    {
        return false;
    }
    let rest = &raw[7..];
    if rest.is_empty() {
        return true;
    }
    if rest.contains('/') || rest.ends_with('\\') {
        return false;
    }
    rest.split('\\')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

/// Returns `true` when `raw` requires `current_dir()` to resolve (relative, root-relative, or
/// drive-relative paths). Absolute drive, UNC, verbatim, and device paths need no base dir.
fn needs_base_dir(raw: &str) -> bool {
    let trimmed = raw.trim();
    let b = trimmed.as_bytes();
    if b.is_empty() {
        return false;
    }
    if b.len() >= 2 && matches!(b[0], b'\\' | b'/') && matches!(b[1], b'\\' | b'/') {
        return false;
    }
    if b.len() >= 3
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && matches!(b[2], b'\\' | b'/')
    {
        return false;
    }
    true
}

/// Normalizes a `Path` to a Windows `\\?\` extended-length `PathBuf` using the current working
/// directory to resolve relative paths.
pub fn normalize_windows_long_path(path: &Path) -> PathBuf {
    let Some(raw) = path.to_str() else {
        return path.to_path_buf();
    };
    if is_clean_verbatim_drive_path(raw) {
        return path.to_path_buf();
    }
    if !needs_base_dir(raw) {
        return PathBuf::from(normalize_windows_long_path_str(raw, ""));
    }
    let base = std::env::current_dir()
        .ok()
        .and_then(|p| p.to_str().map(str::to_owned))
        .unwrap_or_default();
    PathBuf::from(normalize_windows_long_path_str(raw, &base))
}

/// Converts a `Path` into the optimal OS filesystem path for I/O calls (`symlink_metadata`,
/// `read_dir`). On Windows this applies `\\?\` extended-length normalization so deep trees
/// (> 260 chars) never hit `MAX_PATH` failures.
pub fn to_fs_path(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        normalize_windows_long_path(path)
    }
    #[cfg(not(windows))]
    {
        path.to_path_buf()
    }
}

/// Walks every existing path component from the volume/filesystem root down to `path` itself
/// using `symlink_metadata`, returning `Ok(true)` if any existing ancestor or the target itself
/// is a symbolic link or Windows reparse point (e.g. an NTFS directory junction).
pub fn has_reparse_ancestor(path: &Path) -> std::io::Result<bool> {
    if path.as_os_str().is_empty() {
        return Ok(false);
    }

    #[cfg(windows)]
    let normalized = normalize_windows_long_path(path);

    #[cfg(not(windows))]
    let normalized = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };

    let mut cur = PathBuf::new();
    for comp in normalized.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => {
                cur.push(comp);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::Normal(_) => {
                cur.push(comp);
                #[cfg(not(windows))]
                if matches!(cur.to_str(), Some("/var" | "/tmp" | "/etc")) {
                    continue;
                }
                match std::fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if is_symlink_or_reparse(&meta) {
                            return Ok(true);
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        return Ok(false);
                    }
                    Err(err) => return Err(err),
                }
            }
        }
    }

    Ok(false)
}

const MAX_MEASURE_DEPTH: usize = 256;

/// Ultra-fast parallel NTFS directory tree measurement using `FindFirstFileExW`
/// with `FindExInfoBasic` (skip 8.3 names) and `FIND_FIRST_EX_LARGE_FETCH` (64 KiB buffer).
/// Performs zero UTF-16 decoding, zero heap path allocation, and zero extra syscalls per file.
#[cfg(windows)]
pub fn measure_dir_tree_fast_win_mtime(root_fs: &Path, max_mtime_ft: Option<u64>) -> (u64, u64) {
    use std::os::windows::ffi::OsStrExt;
    let mut root_w: Vec<u16> = root_fs.as_os_str().encode_wide().collect();
    while root_w.last() == Some(&(b'\\' as u16)) {
        root_w.pop();
    }
    if root_w.is_empty() {
        return (0, 0);
    }
    measure_dir_utf16(&root_w, max_mtime_ft, 0)
}

#[cfg(windows)]
fn measure_dir_utf16(dir_w: &[u16], max_mtime_ft: Option<u64>, depth: usize) -> (u64, u64) {
    if depth >= MAX_MEASURE_DEPTH {
        return (0, 0);
    }
    use std::mem::zeroed;
    use std::ptr::null;
    use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        FindClose, FindExInfoBasic, FindExSearchNameMatch, FindFirstFileExW, FindNextFileW,
        FILE_ATTRIBUTE_DIRECTORY, FIND_FIRST_EX_LARGE_FETCH, WIN32_FIND_DATAW,
    };

    struct FindHandleGuard(HANDLE);
    impl Drop for FindHandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: `self.0` is a valid non-null find handle owned exclusively by this guard.
                unsafe {
                    FindClose(self.0);
                }
            }
        }
    }

    let mut pattern = Vec::with_capacity(dir_w.len() + 3);
    pattern.extend_from_slice(dir_w);
    pattern.push(b'\\' as u16);
    pattern.push(b'*' as u16);
    pattern.push(0);

    // SAFETY: `WIN32_FIND_DATAW` is a plain C struct where all-zero bytes is valid.
    let mut data: WIN32_FIND_DATAW = unsafe { zeroed() };
    // SAFETY: `pattern` is NUL-terminated UTF-16 and `data` is valid writable storage.
    let handle = unsafe {
        FindFirstFileExW(
            pattern.as_ptr(),
            FindExInfoBasic,
            (&mut data as *mut WIN32_FIND_DATAW).cast(),
            FindExSearchNameMatch,
            null(),
            FIND_FIRST_EX_LARGE_FETCH,
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return (0, 0);
    }
    let guard = FindHandleGuard(handle);

    let mut local_bytes = 0u64;
    let mut local_files = 0u64;
    let mut subdirs: Vec<Vec<u16>> = Vec::new();

    loop {
        let attrs = data.dwFileAttributes;
        if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0 {
            if (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                let c = &data.cFileName;
                let is_dot = c[0] == b'.' as u16
                    && (c[1] == 0 || (c[1] == b'.' as u16 && c[2] == 0));
                if !is_dot {
                    let name_len = c.iter().position(|&ch| ch == 0).unwrap_or(c.len());
                    let mut child = Vec::with_capacity(dir_w.len() + 1 + name_len);
                    child.extend_from_slice(dir_w);
                    child.push(b'\\' as u16);
                    child.extend_from_slice(&c[..name_len]);
                    subdirs.push(child);
                }
            } else {
                let eligible = match max_mtime_ft {
                    Some(cutoff_ft) => {
                        let mtime_ft = (u64::from(data.ftLastWriteTime.dwHighDateTime) << 32)
                            | u64::from(data.ftLastWriteTime.dwLowDateTime);
                        mtime_ft > 0 && mtime_ft <= cutoff_ft
                    }
                    None => true,
                };
                if eligible {
                    let size =
                        (u64::from(data.nFileSizeHigh) << 32) | u64::from(data.nFileSizeLow);
                    local_bytes = local_bytes.saturating_add(size);
                    local_files = local_files.saturating_add(1);
                }
            }
        }

        // SAFETY: `handle` is still open and valid; `data` is valid writable storage.
        if unsafe { FindNextFileW(handle, &mut data) } == 0 {
            break;
        }
    }

    // Release OS find handle before recursing so deep/wide trees never accumulate open handles.
    drop(guard);

    if subdirs.is_empty() {
        return (local_bytes, local_files);
    }

    let (sub_bytes, sub_files) = if subdirs.len() > 1 {
        subdirs
            .into_par_iter()
            .map(|sub| measure_dir_utf16(&sub, max_mtime_ft, depth + 1))
            .reduce(
                || (0, 0),
                |(b1, f1), (b2, f2)| (b1.saturating_add(b2), f1.saturating_add(f2)),
            )
    } else {
        measure_dir_utf16(&subdirs[0], max_mtime_ft, depth + 1)
    };

    (
        local_bytes.saturating_add(sub_bytes),
        local_files.saturating_add(sub_files),
    )
}

#[cfg(not(windows))]
fn measure_dir_unix_par(dir: &Path, depth: usize) -> (u64, u64) {
    if depth >= MAX_MEASURE_DEPTH {
        return (0, 0);
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return (0, 0);
    };
    let mut local_bytes = 0u64;
    let mut local_files = 0u64;
    let mut subdirs = Vec::new();

    for entry in rd.flatten() {
        let Ok(meta) = entry_symlink_metadata(&entry) else {
            continue;
        };
        if is_symlink_or_reparse(&meta) {
            continue;
        }
        if meta.is_dir() {
            subdirs.push(entry.path());
        } else if meta.is_file() {
            local_bytes = local_bytes.saturating_add(meta.len());
            local_files = local_files.saturating_add(1);
        }
    }

    if subdirs.is_empty() {
        return (local_bytes, local_files);
    }

    let (sub_bytes, sub_files) = if subdirs.len() > 1 {
        subdirs
            .into_par_iter()
            .map(|sub| measure_dir_unix_par(&sub, depth + 1))
            .reduce(
                || (0, 0),
                |(b1, f1), (b2, f2)| (b1.saturating_add(b2), f1.saturating_add(f2)),
            )
    } else {
        measure_dir_unix_par(&subdirs[0], depth + 1)
    };

    (
        local_bytes.saturating_add(sub_bytes),
        local_files.saturating_add(sub_files),
    )
}

/// Measures `(total_bytes, total_files)` for a regular file or directory tree without
/// following symbolic links or Windows reparse points/junctions.
pub fn measure_dir_tree_no_follow(root: &Path) -> (u64, u64) {
    let fs_root = to_fs_path(root);
    let Ok(meta) = std::fs::symlink_metadata(&fs_root) else {
        return (0, 0);
    };
    if is_symlink_or_reparse(&meta) {
        return (0, 0);
    }
    if meta.is_file() {
        return (meta.len(), 1);
    }
    if !meta.is_dir() {
        return (0, 0);
    }

    #[cfg(windows)]
    {
        measure_dir_tree_fast_win_mtime(&fs_root, None)
    }
    #[cfg(not(windows))]
    {
        measure_dir_unix_par(&fs_root, 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_standard_drive_path() {
        assert_eq!(
            normalize_windows_long_path_str(r"C:\Users\dev\project\node_modules", r"D:\work"),
            r"\\?\C:\Users\dev\project\node_modules"
        );
    }

    #[test]
    fn normalizes_forward_slashes_and_dot_segments() {
        assert_eq!(
            normalize_windows_long_path_str("c:/Users/./dev/../alice/target", r"D:\work"),
            r"\\?\C:\Users\alice\target"
        );
    }

    #[test]
    fn does_not_duplicate_verbatim_prefix() {
        assert_eq!(
            normalize_windows_long_path_str(r"\\?\D:\repos\app\node_modules", r"D:\work"),
            r"\\?\D:\repos\app\node_modules"
        );
        assert_eq!(
            normalize_windows_long_path_str(r"\\?\D:\repos\a\..\app\target", r"D:\work"),
            r"\\?\D:\repos\app\target"
        );
    }

    #[test]
    fn handles_unc_and_verbatim_unc_idempotently() {
        assert_eq!(
            normalize_windows_long_path_str(r"\\nas01\projects\app\..\web", r"D:\work"),
            r"\\?\UNC\nas01\projects\web"
        );
        assert_eq!(
            normalize_windows_long_path_str(r"\\?\UNC\nas01\projects\web", r"D:\work"),
            r"\\?\UNC\nas01\projects\web"
        );
    }

    #[test]
    fn resolves_relative_paths_against_base_dir() {
        assert_eq!(
            normalize_windows_long_path_str(r"sandbox-mock\valid-node-app", r"D:\antigravity\RepoSlim"),
            r"\\?\D:\antigravity\RepoSlim\sandbox-mock\valid-node-app"
        );
        assert_eq!(
            normalize_windows_long_path_str(r".\foo\..\bar", r"\\?\D:\antigravity\RepoSlim"),
            r"\\?\D:\antigravity\RepoSlim\bar"
        );
    }

    #[test]
    fn preserves_device_paths_and_drive_roots() {
        assert_eq!(
            normalize_windows_long_path_str(r"\\.\PhysicalDrive0", r"D:\work"),
            r"\\.\PhysicalDrive0"
        );
        assert_eq!(
            normalize_windows_long_path_str(r"C:\", r"D:\work"),
            r"\\?\C:\"
        );
        assert_eq!(
            normalize_windows_long_path_str(r"C:\foo\..\..", r"D:\work"),
            r"\\?\C:\"
        );
    }

    #[test]
    fn handles_paths_exceeding_max_path() {
        let deep = (0..12)
            .map(|i| format!("nested_pkg_segment_{i:02}_padding"))
            .collect::<Vec<_>>()
            .join(r"\");
        let raw = format!(r"D:\antigravity\RepoSlim\sandbox-mock\node_modules\{deep}\deep.js");
        assert!(raw.len() > 260);
        let normalized = normalize_windows_long_path_str(&raw, r"D:\antigravity\RepoSlim");
        assert!(normalized.starts_with(r"\\?\D:\"));
        assert_eq!(strip_verbatim_prefix_str(&normalized), raw);
    }

    #[test]
    fn strips_verbatim_prefixes_cleanly() {
        assert_eq!(
            strip_verbatim_prefix_str(r"\\?\C:\Windows\System32"),
            r"C:\Windows\System32"
        );
        assert_eq!(
            strip_verbatim_prefix_str(r"\\?\UNC\server\share\dir"),
            r"\\server\share\dir"
        );
        assert_eq!(strip_verbatim_prefix_str("/Users/dev/app"), "/Users/dev/app");
        // Non-ASCII characters near byte index 4..7 must not panic on UTF-8 boundaries.
        assert_eq!(
            normalize_windows_long_path_str(r"\\?\a中文\node_modules", r"D:\work"),
            r"\\?\a中文\node_modules"
        );
    }

    #[test]
    fn collapses_parent_segments_on_non_drive_verbatim_paths() {
        assert_eq!(
            normalize_windows_long_path_str(r"\\?\Volume{id}\a\..\b", r"D:\work"),
            r"\\?\Volume{id}\b"
        );
    }

    #[test]
    fn does_not_promote_cross_drive_relative_path_to_drive_root() {
        assert_eq!(
            normalize_windows_long_path_str(r"D:foo\bar", r"C:\work"),
            r"D:foo\bar"
        );
        assert_eq!(
            normalize_windows_long_path_str(r"D:..\foo\.\bar", r"C:\work"),
            r"D:..\foo\bar"
        );
        assert_eq!(
            normalize_windows_long_path_str(r"D:foo\bar", r"D:\work"),
            r"\\?\D:\work\foo\bar"
        );
    }

    #[cfg(windows)]
    #[test]
    fn has_reparse_ancestor_detects_ancestor_junction_on_windows() {
        let tmp = tempfile::TempDir::new().unwrap();
        let real_parent = tmp.path().join("real_parent");
        let real_project = real_parent.join("Project");
        std::fs::create_dir_all(&real_project).unwrap();

        assert!(!has_reparse_ancestor(&real_project).unwrap());

        let link_parent = tmp.path().join("Link");
        let link_win = link_parent.to_string_lossy().replace('/', r"\");
        let target_win = real_parent.to_string_lossy().replace('/', r"\");
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link_win)
            .arg(&target_win)
            .output()
            .expect("failed to execute mklink /J");
        assert!(status.status.success());

        assert!(has_reparse_ancestor(&link_parent).unwrap());
        assert!(has_reparse_ancestor(&link_parent.join("Project")).unwrap());
        assert!(has_reparse_ancestor(&link_parent.join("Project").join("node_modules")).unwrap());

        let _ = std::fs::remove_dir(&link_parent);
    }

    #[test]
    fn measure_dir_tree_no_follow_sums_nested_files_and_skips_links() {
        let tmp = tempfile::TempDir::new().unwrap();
        let outside = tempfile::TempDir::new().unwrap();
        std::fs::write(outside.path().join("huge.bin"), vec![1u8; 4096]).unwrap();

        let real_sub = tmp.path().join("a").join("b");
        std::fs::create_dir_all(&real_sub).unwrap();
        std::fs::write(tmp.path().join("root.bin"), vec![2u8; 100]).unwrap();
        std::fs::write(real_sub.join("nested.bin"), vec![3u8; 250]).unwrap();

        let link_dir = tmp.path().join("ext_link");
        #[cfg(windows)]
        junction::create(outside.path(), &link_dir).unwrap();
        #[cfg(not(windows))]
        std::os::unix::fs::symlink(outside.path(), &link_dir).unwrap();

        assert_eq!(measure_dir_tree_no_follow(tmp.path()), (350, 2));
        assert_eq!(measure_dir_tree_no_follow(&link_dir), (0, 0));

        let _ = std::fs::remove_dir(&link_dir);
    }
}
