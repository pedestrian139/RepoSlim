//! Hardcoded system and sensitive directory blacklist.
//! No cleaning rule may ever override or bypass these protections.

use std::path::{Path, PathBuf};

use super::path_norm::strip_verbatim_prefix_str;

/// Sensitive directory/file names blocked anywhere in a path (case-insensitive).
const SENSITIVE_COMPONENTS: &[&str] = &[".git", ".env", ".ssh"];

/// Hardcoded Windows system directories blocked at any drive root (case-insensitive),
/// including all of their descendants.
const WINDOWS_SYSTEM_DIRS: &[&str] = &[
    "windows",
    "program files",
    "program files (x86)",
    "programdata",
    "system volume information",
    "$recycle.bin",
    "recovery",
];

/// Hardcoded macOS / Unix system directories blocked at filesystem root,
/// including all of their descendants.
const UNIX_SYSTEM_DIRS: &[&str] = &[
    "system",
    "usr",
    "bin",
    "sbin",
    "etc",
    "library",
    "private/etc",
];

/// Resolves the current user's home directory from environment variables without external crates.
pub fn user_home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        if let Some(profile) = std::env::var_os("USERPROFILE") {
            if !profile.is_empty() {
                return Some(PathBuf::from(profile));
            }
        }
        if let (Some(drive), Some(path)) = (std::env::var_os("HOMEDRIVE"), std::env::var_os("HOMEPATH")) {
            let mut combined = drive;
            combined.push(path);
            if !combined.is_empty() {
                return Some(PathBuf::from(combined));
            }
        }
        None
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    }
}

/// Returns `true` if `path` hits any hardcoded blacklist entry (sensitive folders like
/// `.git`/`.env`/`.ssh`, Windows or macOS/Unix system roots, or the user home root itself).
pub fn is_blacklisted(path: &Path) -> bool {
    let home = user_home_dir();
    is_blacklisted_with_home(path, home.as_deref())
}

/// Deterministic variant of [`is_blacklisted`] accepting an explicit `home_dir` for testing.
pub fn is_blacklisted_with_home(path: &Path, home_dir: Option<&Path>) -> bool {
    let Some(raw) = path.to_str() else {
        // Unrepresentable UTF-8 paths: inspect raw OsStr components conservatively,
        // still blocking sensitive names, bare roots, and absolute system roots.
        return is_non_utf8_path_blacklisted(path);
    };

    let trimmed = raw.trim();
    if is_blocked_windows_namespace(trimmed) {
        return true;
    }

    // Zero-allocation fast path for clean drive-rooted Windows paths (`C:\...` or `\\?\C:\...`)
    // containing no `/`, duplicate `\`, or `.` / `..` segments.
    if let Some((drive_byte, rest)) = try_clean_windows_drive_path(trimmed) {
        if rest.split('\\').any(is_sensitive_component) {
            return true;
        }
        let rest_trimmed = rest.trim_end_matches('\\');
        if WINDOWS_SYSTEM_DIRS
            .iter()
            .any(|dir| matches_dir_or_descendant_ci(rest_trimmed, dir))
        {
            return true;
        }
        if let Some(home) = home_dir.and_then(|h| h.to_str()) {
            let home_trimmed = home.trim();
            if let Some((home_drive, home_rest)) = try_clean_windows_drive_path(home_trimmed) {
                return drive_byte.eq_ignore_ascii_case(&home_drive)
                    && rest_trimmed.eq_ignore_ascii_case(home_rest.trim_end_matches('\\'));
            }
            // Fall through to full lexical path only if `home_dir` is non-canonical.
        } else {
            return false;
        }
    }

    let norm = normalize_lexical_slash(trimmed);
    if norm.is_empty() {
        return false;
    }

    // 1. Sensitive components anywhere in the path (.git, .env, .ssh)
    if contains_sensitive_component(&norm) {
        return true;
    }

    // 2. Windows system roots (e.g. C:\Windows, C:\Program Files, C:\ProgramData)
    if is_windows_drive_path(&norm) {
        let after_drive = norm[3..].trim_end_matches('/').to_ascii_lowercase();
        if WINDOWS_SYSTEM_DIRS
            .iter()
            .any(|dir| matches_dir_or_descendant(&after_drive, dir))
        {
            return true;
        }
    }

    // 3. macOS / Unix system roots (/System, /usr, /bin, /sbin, /etc, /Library, and `/` itself)
    if norm.starts_with('/') && !norm.starts_with("//") {
        if norm == "/" {
            return true;
        }
        let after_root = norm[1..].trim_end_matches('/').to_ascii_lowercase();
        if UNIX_SYSTEM_DIRS
            .iter()
            .any(|dir| matches_dir_or_descendant(&after_root, dir))
        {
            return true;
        }
    }

    // 4. User home root itself (exact match only; project subdirectories under home remain allowed)
    if let Some(home) = home_dir.and_then(|h| h.to_str()) {
        let norm_home = normalize_lexical_slash(home);
        let home_trimmed = norm_home.trim_end_matches('/');
        if !home_trimmed.is_empty() {
            let candidate = if is_absolute_normalized(&norm) {
                norm
            } else if let Ok(cwd) = std::env::current_dir() {
                if let Some(cwd_str) = cwd.to_str() {
                    normalize_lexical_slash(&format!("{cwd_str}/{raw}"))
                } else {
                    norm
                }
            } else {
                norm
            };
            let cand_trimmed = candidate.trim_end_matches('/');
            let case_insensitive =
                cfg!(any(windows, target_os = "macos")) || is_windows_drive_path(home_trimmed);
            let is_home_root = if case_insensitive {
                cand_trimmed.eq_ignore_ascii_case(home_trimmed)
            } else {
                cand_trimmed == home_trimmed
            };
            if is_home_root {
                return true;
            }
        }
    }

    false
}

fn try_clean_windows_drive_path(trimmed: &str) -> Option<(u8, &str)> {
    let s = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
    let b = s.as_bytes();
    if b.len() < 3 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
        return None;
    }
    let rest = &s[3..];
    if rest.is_empty() {
        return Some((b[0], rest));
    }
    if rest.contains('/') {
        return None;
    }
    for seg in rest.trim_end_matches('\\').split('\\') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.ends_with('.') || seg.ends_with(' ') {
            return None;
        }
    }
    Some((b[0], rest))
}

fn trim_win_component(seg: &str) -> &str {
    if seg == "." || seg == ".." {
        seg
    } else {
        seg.trim_end_matches(['.', ' '])
    }
}

fn matches_dir_or_descendant_ci(rel: &str, prefix: &str) -> bool {
    let first = rel.split('\\').next().unwrap_or("");
    trim_win_component(first).eq_ignore_ascii_case(prefix)
}

pub(crate) fn is_blocked_windows_namespace(raw: &str) -> bool {
    let b = raw.as_bytes();
    if b.len() < 4 || !matches!(b[0], b'\\' | b'/') {
        return false;
    }
    // NT object namespace (`\??\...` or `/??/...`), e.g. `\??\C:\Windows`, `\??\GLOBALROOT\...`.
    if b[1] == b'?' && b[2] == b'?' && matches!(b[3], b'\\' | b'/') {
        return true;
    }
    if !matches!(b[1], b'\\' | b'/') {
        return false;
    }
    // Win32 device namespace (`\\.\...` or `//./...`).
    if b[2] == b'.' && matches!(b[3], b'\\' | b'/') {
        return true;
    }
    // Verbatim NT namespace bypasses (`\\?\GLOBALROOT...` and `\\?\Volume{...}`).
    if b[2] == b'?' && matches!(b[3], b'\\' | b'/') {
        let rest = &b[4..];
        if rest.len() >= 10
            && rest[..10].eq_ignore_ascii_case(b"GLOBALROOT")
            && rest
                .get(10)
                .is_none_or(|c| matches!(*c, b'\\' | b'/'))
        {
            return true;
        }
        if rest.len() >= 7 && rest[..7].eq_ignore_ascii_case(b"Volume{") {
            return true;
        }
    }
    false
}

fn is_sensitive_component(comp: &str) -> bool {
    let trimmed = trim_win_component(comp);
    SENSITIVE_COMPONENTS.iter().any(|blocked| {
        comp.eq_ignore_ascii_case(blocked) || trimmed.eq_ignore_ascii_case(blocked)
    })
}

fn is_non_utf8_path_blacklisted(path: &Path) -> bool {
    use std::path::Component;

    let mut has_root = false;
    let mut normals: Vec<&str> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => has_root = true,
            Component::CurDir | Component::ParentDir => {}
            Component::Normal(s) => {
                if let Some(text) = s.to_str() {
                    if is_sensitive_component(text) {
                        return true;
                    }
                    normals.push(text);
                } else {
                    normals.push("");
                }
            }
        }
    }
    if !has_root {
        return false;
    }
    if normals.is_empty() {
        return true;
    }
    let first = trim_win_component(normals[0]);
    if cfg!(windows)
        && WINDOWS_SYSTEM_DIRS
            .iter()
            .any(|dir| first.eq_ignore_ascii_case(dir))
    {
        return true;
    }
    if UNIX_SYSTEM_DIRS.iter().any(|dir| {
        if let Some((a, b)) = dir.split_once('/') {
            normals.len() >= 2
                && first.eq_ignore_ascii_case(a)
                && trim_win_component(normals[1]).eq_ignore_ascii_case(b)
        } else {
            first.eq_ignore_ascii_case(dir)
        }
    }) {
        return true;
    }
    false
}

fn contains_sensitive_component(norm: &str) -> bool {
    let slice = if is_windows_drive_path(norm) {
        &norm[3..]
    } else if let Some(rest) = norm.strip_prefix("//") {
        // Skip UNC `host/share` segments
        let mut split = rest.splitn(3, '/');
        let _host = split.next();
        let _share = split.next();
        split.next().unwrap_or("")
    } else {
        norm.trim_start_matches('/')
    };

    slice.split('/').any(is_sensitive_component)
}

fn matches_dir_or_descendant(lower_rel: &str, prefix: &str) -> bool {
    if prefix.contains('/') {
        return lower_rel == prefix
            || (lower_rel.starts_with(prefix)
                && lower_rel.as_bytes().get(prefix.len()) == Some(&b'/'));
    }
    let first = lower_rel.split('/').next().unwrap_or("");
    trim_win_component(first) == prefix
}

fn is_windows_drive_path(norm: &str) -> bool {
    let b = norm.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'/'
}

fn is_absolute_normalized(norm: &str) -> bool {
    norm.starts_with('/') || is_windows_drive_path(norm)
}

/// Converts any path string (including `\\?\` or `\\?\UNC\`) into a clean forward-slash lexical
/// path with `.` and `..` resolved so traversal tricks cannot bypass blacklist checks.
fn normalize_lexical_slash(raw: &str) -> String {
    let stripped = strip_verbatim_prefix_str(raw.trim());
    let unified = stripped.replace('\\', "/");

    if unified.is_empty() {
        return String::new();
    }

    // UNC path: `//host/share/...`
    if let Some(rest) = unified.strip_prefix("//") {
        let mut parts = rest.split('/').filter(|s| !s.is_empty());
        let Some(host) = parts.next() else {
            return "//".to_string();
        };
        let Some(share) = parts.next() else {
            return format!("//{host}");
        };
        let collapsed = collapse_lexical(parts, true);
        return if collapsed.is_empty() {
            format!("//{host}/{share}")
        } else {
            format!("//{host}/{share}/{}", collapsed.join("/"))
        };
    }

    // Windows drive path: `C:/...` or `C:`
    let bytes = unified.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let drive = (bytes[0] as char).to_ascii_lowercase();
        let rest = &unified[2..];
        let collapsed = collapse_lexical(rest.split('/'), true);
        return if collapsed.is_empty() {
            format!("{drive}:/")
        } else {
            format!("{drive}:/{}", collapsed.join("/"))
        };
    }

    // Unix absolute path: `/...`
    if let Some(rest) = unified.strip_prefix('/') {
        let collapsed = collapse_lexical(rest.split('/'), true);
        return if collapsed.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", collapsed.join("/"))
        };
    }

    // Relative path
    collapse_lexical(unified.split('/'), false).join("/")
}

fn collapse_lexical<'a>(segments: impl Iterator<Item = &'a str>, rooted: bool) -> Vec<&'a str> {
    let mut stack: Vec<&'a str> = Vec::new();
    for seg in segments {
        match seg {
            "" | "." => {}
            ".." => {
                if rooted {
                    stack.pop();
                } else if matches!(stack.last(), Some(&"..") | None) {
                    stack.push("..");
                } else {
                    stack.pop();
                }
            }
            other => {
                let cleaned = trim_win_component(other);
                if !cleaned.is_empty() {
                    stack.push(cleaned);
                }
            }
        }
    }
    stack
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_sensitive_directories_and_nested_children() {
        assert!(is_blacklisted_with_home(Path::new(r"D:\repo\.git"), None));
        assert!(is_blacklisted_with_home(
            Path::new(r"D:\repo\.git\node_modules"),
            None
        ));
        assert!(is_blacklisted_with_home(Path::new(r"D:\repo\.GIT\objects"), None));
        assert!(is_blacklisted_with_home(Path::new(r"D:\repo\.env"), None));
        assert!(is_blacklisted_with_home(Path::new(r"D:\repo\.ssh\id_ed25519"), None));
        assert!(is_blacklisted_with_home(Path::new("/work/app/.git/target"), None));
    }

    #[test]
    fn does_not_falsely_block_venv_or_similar_names() {
        assert!(!is_blacklisted_with_home(Path::new(r"D:\repo\.venv"), None));
        assert!(!is_blacklisted_with_home(Path::new(r"D:\repo\git-tools"), None));
        assert!(!is_blacklisted_with_home(Path::new(r"C:\windows-dev\node_modules"), None));
        assert!(!is_blacklisted_with_home(Path::new("/Users/dev/SystemDesign/target"), None));
    }

    #[test]
    fn blocks_windows_system_roots_case_insensitively_including_verbatim_prefix() {
        assert!(is_blacklisted_with_home(Path::new(r"C:\Windows"), None));
        assert!(is_blacklisted_with_home(Path::new(r"c:\windows\System32"), None));
        assert!(is_blacklisted_with_home(Path::new(r"\\?\C:\WINDOWS\Temp"), None));
        assert!(is_blacklisted_with_home(Path::new(r"C:\Program Files\Nodejs"), None));
        assert!(is_blacklisted_with_home(Path::new(r"C:\Program Files (x86)\App"), None));
        assert!(is_blacklisted_with_home(Path::new(r"\\?\C:\ProgramData\Docker"), None));
        // Traversal bypass attempt via `..`
        assert!(is_blacklisted_with_home(
            Path::new(r"C:\Users\..\Windows\System32"),
            None
        ));
    }

    #[test]
    fn blocks_macos_and_unix_system_roots() {
        assert!(is_blacklisted_with_home(Path::new("/"), None));
        assert!(is_blacklisted_with_home(Path::new("/System"), None));
        assert!(is_blacklisted_with_home(Path::new("/System/Library/CoreServices"), None));
        assert!(is_blacklisted_with_home(Path::new("/usr/local/lib"), None));
        assert!(is_blacklisted_with_home(Path::new("/bin"), None));
        assert!(is_blacklisted_with_home(Path::new("/sbin"), None));
        assert!(is_blacklisted_with_home(Path::new("/etc/hosts"), None));
        assert!(is_blacklisted_with_home(Path::new("/Library/Caches"), None));
    }

    #[test]
    fn blocks_user_home_root_itself_but_allows_subdirectories() {
        let win_home = Path::new(r"C:\Users\alice");
        assert!(is_blacklisted_with_home(Path::new(r"C:\Users\alice"), Some(win_home)));
        assert!(is_blacklisted_with_home(Path::new(r"C:\Users\ALICE\"), Some(win_home)));
        assert!(is_blacklisted_with_home(
            Path::new(r"\\?\C:\Users\alice\proj\.."),
            Some(win_home)
        ));
        assert!(!is_blacklisted_with_home(
            Path::new(r"C:\Users\alice\projects\demo\node_modules"),
            Some(win_home)
        ));

        let mac_home = Path::new("/Users/alice");
        assert!(is_blacklisted_with_home(Path::new("/Users/alice"), Some(mac_home)));
        assert!(is_blacklisted_with_home(Path::new("/Users/alice/"), Some(mac_home)));
        assert!(!is_blacklisted_with_home(
            Path::new("/Users/alice/projects/demo/target"),
            Some(mac_home)
        ));
    }

    #[test]
    fn blocks_win32_device_namespace_and_globalroot_bypasses() {
        assert!(is_blacklisted_with_home(Path::new(r"\\.\C:\Windows\System32"), None));
        assert!(is_blacklisted_with_home(
            Path::new(r"\\.\C:\Users\alice"),
            Some(Path::new(r"C:\Users\alice"))
        ));
        assert!(is_blacklisted_with_home(Path::new(r"\\.\.git\objects"), None));
        assert!(is_blacklisted_with_home(Path::new(r"\\.\PhysicalDrive0"), None));
        assert!(is_blacklisted_with_home(Path::new("//./C:/Program Files"), None));
        assert!(is_blacklisted_with_home(
            Path::new(r"\\?\GLOBALROOT\Device\HarddiskVolume3\Windows"),
            None
        ));
        assert!(is_blacklisted_with_home(
            Path::new(r"\\?\Volume{12345678-0000-0000-0000-000000000000}\Windows"),
            None
        ));
        assert!(!is_blacklisted_with_home(
            Path::new(r"\\?\D:\repos\app\node_modules"),
            None
        ));
        assert!(!is_blacklisted_with_home(
            Path::new(r"\\server\share\repo\node_modules"),
            None
        ));
    }
}
