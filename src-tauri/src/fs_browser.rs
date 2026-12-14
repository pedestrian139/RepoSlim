//! Lightweight non-recursive directory browser and OS file-manager launcher.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::models::{DirBrowseResult, DirEntryInfo};
use crate::rules::path_norm::{is_symlink_or_reparse, strip_verbatim_prefix_str, to_fs_path};

/// Maximum number of subdirectories returned in a single `list_subdirectories` call.
pub const MAX_SUBDIR_ENTRIES: usize = 200;

/// Detects the current user's home directory from environment variables.
pub fn detect_home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        if let Some(profile) = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
            return Some(PathBuf::from(profile));
        }
        if let (Some(drive), Some(path)) = (
            std::env::var_os("HOMEDRIVE").filter(|v| !v.is_empty()),
            std::env::var_os("HOMEPATH").filter(|v| !v.is_empty()),
        ) {
            let mut combined = drive;
            combined.push(path);
            return Some(PathBuf::from(combined));
        }
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    }
}

/// Expands a leading `~` or `~/...` (`~\...`) against `home`.
pub fn expand_tilde_with_home(raw: &str, home: Option<&Path>) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed == "~" {
        return home
            .map(Path::to_path_buf)
            .ok_or_else(|| "无法解析用户主目录 (~)".to_string());
    }
    if let Some(rest) = trimmed
        .strip_prefix("~/")
        .or_else(|| trimmed.strip_prefix(r"~\"))
    {
        let base = home.ok_or_else(|| "无法解析用户主目录 (~)".to_string())?;
        let rest = rest.trim_start_matches(['/', '\\']);
        return Ok(if rest.is_empty() {
            base.to_path_buf()
        } else {
            base.join(rest)
        });
    }
    Ok(PathBuf::from(trimmed))
}

fn normalize_bare_drive(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    if let Some(s) = path.to_str() {
        let b = s.as_bytes();
        if b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
            let drive = (b[0] as char).to_ascii_uppercase();
            return PathBuf::from(format!("{drive}:\\"));
        }
    }
    path
}

/// Resolves a user-supplied path string (supporting `~` expansion and bare Windows drives).
pub fn resolve_user_path(raw: &str) -> Result<PathBuf, String> {
    let expanded = expand_tilde_with_home(raw, detect_home_dir().as_deref())?;
    Ok(normalize_bare_drive(expanded))
}

fn is_system_noise_dir(name: &str) -> bool {
    name.eq_ignore_ascii_case("$RECYCLE.BIN")
        || name.eq_ignore_ascii_case("System Volume Information")
}

fn sort_entries_case_insensitive(entries: &mut [DirEntryInfo]) {
    entries.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then_with(|| a.name.cmp(&b.name))
    });
}

fn list_root_locations(home: Option<&Path>) -> Vec<DirEntryInfo> {
    #[cfg(windows)]
    {
        let _ = home;
        let mut roots = Vec::new();
        // Enumerate C–Z only to avoid waking or hanging on legacy A:/B: floppy drives.
        for letter in b'C'..=b'Z' {
            let ch = letter as char;
            let root = format!("{ch}:\\");
            if fs::metadata(&root).is_ok_and(|m| m.is_dir()) {
                roots.push(DirEntryInfo {
                    name: format!("{ch}:"),
                    path: root,
                });
            }
        }
        roots
    }
    #[cfg(not(windows))]
    {
        let mut roots = Vec::new();
        if let Some(home_path) = home {
            if fs::metadata(home_path).is_ok_and(|m| m.is_dir()) {
                roots.push(DirEntryInfo {
                    name: "~".to_string(),
                    path: strip_verbatim_prefix_str(&home_path.to_string_lossy()),
                });
            }
            for sub in ["Desktop", "Documents", "Downloads"] {
                let candidate = home_path.join(sub);
                if fs::metadata(&candidate).is_ok_and(|m| m.is_dir()) {
                    roots.push(DirEntryInfo {
                        name: sub.to_string(),
                        path: strip_verbatim_prefix_str(&candidate.to_string_lossy()),
                    });
                }
            }
        }

        if let Ok(volumes) = fs::read_dir("/Volumes") {
            let mut vol_entries = Vec::new();
            for entry_res in volumes {
                let Ok(entry) = entry_res else { continue };
                let Ok(ft) = entry.file_type() else { continue };
                if ft.is_symlink() || !ft.is_dir() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.is_empty() || name.starts_with('.') {
                    continue;
                }
                let entry_path = entry.path();
                if fs::symlink_metadata(&entry_path)
                    .is_ok_and(|m| !is_symlink_or_reparse(&m) && m.is_dir())
                {
                    vol_entries.push(DirEntryInfo {
                        name,
                        path: strip_verbatim_prefix_str(&entry_path.to_string_lossy()),
                    });
                }
            }
            sort_entries_case_insensitive(&mut vol_entries);
            roots.extend(vol_entries);
        }

        if fs::metadata("/").is_ok_and(|m| m.is_dir()) {
            roots.push(DirEntryInfo {
                name: "/".to_string(),
                path: "/".to_string(),
            });
        }
        roots
    }
}

/// Lists direct non-hidden, non-symlink subdirectories (or OS root locations when `path` is empty).
pub fn list_subdirectories(path: Option<&str>) -> Result<DirBrowseResult, String> {
    list_subdirectories_with_home(path, detect_home_dir().as_deref())
}

/// Same as [`list_subdirectories`], parameterized by `home` for deterministic unit testing.
pub fn list_subdirectories_with_home(
    path: Option<&str>,
    home: Option<&Path>,
) -> Result<DirBrowseResult, String> {
    let home_dir = home.map(|p| strip_verbatim_prefix_str(&p.to_string_lossy()));
    let raw = path.map(str::trim).unwrap_or("");
    if raw.is_empty() {
        return Ok(DirBrowseResult {
            resolved_path: String::new(),
            home_dir,
            entries: list_root_locations(home),
            truncated: false,
        });
    }

    let resolved = normalize_bare_drive(expand_tilde_with_home(raw, home)?);
    let display_resolved = strip_verbatim_prefix_str(&resolved.to_string_lossy());
    let fs_path = to_fs_path(&resolved);

    let meta = fs::metadata(&fs_path)
        .map_err(|err| format!("无法访问目录 \"{display_resolved}\": {err}"))?;
    if !meta.is_dir() {
        return Err(format!("路径不是目录: \"{display_resolved}\""));
    }

    let read_dir = fs::read_dir(&fs_path)
        .map_err(|err| format!("无法读取目录 \"{display_resolved}\": {err}"))?;

    let mut entries = Vec::new();
    for entry_res in read_dir {
        let Ok(entry) = entry_res else { continue };
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_symlink() || !ft.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.is_empty() || name.starts_with('.') || is_system_noise_dir(&name) {
            continue;
        }
        let entry_path = entry.path();
        let Ok(entry_meta) = fs::symlink_metadata(&entry_path) else {
            continue;
        };
        if is_symlink_or_reparse(&entry_meta) || !entry_meta.is_dir() {
            continue;
        }
        entries.push(DirEntryInfo {
            name,
            path: strip_verbatim_prefix_str(&entry_path.to_string_lossy()),
        });
    }

    sort_entries_case_insensitive(&mut entries);
    let truncated = entries.len() > MAX_SUBDIR_ENTRIES;
    if truncated {
        entries.truncate(MAX_SUBDIR_ENTRIES);
    }

    Ok(DirBrowseResult {
        resolved_path: display_resolved,
        home_dir,
        entries,
        truncated,
    })
}

/// Resolves `path` (with `~` expansion) to itself if it is an existing directory,
/// otherwise walks upward to the nearest existing ancestor directory.
pub fn resolve_existing_dir(path: Option<&str>) -> Option<String> {
    resolve_existing_dir_with_home(path, detect_home_dir().as_deref())
}

/// Same as [`resolve_existing_dir`], parameterized by `home` for deterministic unit testing.
pub fn resolve_existing_dir_with_home(path: Option<&str>, home: Option<&Path>) -> Option<String> {
    let trimmed = path.map(str::trim).filter(|s| !s.is_empty())?;
    let expanded = expand_tilde_with_home(trimmed, home).ok()?;
    let mut cur = normalize_bare_drive(expanded);

    loop {
        if fs::metadata(&to_fs_path(&cur)).is_ok_and(|m| m.is_dir()) {
            return Some(strip_verbatim_prefix_str(&cur.to_string_lossy()));
        }
        match cur.parent() {
            Some(parent) if parent != cur && !parent.as_os_str().is_empty() => {
                cur = parent.to_path_buf();
            }
            _ => return None,
        }
    }
}

fn resolve_file_manager_target_with_home(path: Option<&str>, home: Option<&Path>) -> Option<String> {
    if let Some(dir) = resolve_existing_dir_with_home(path, home) {
        return Some(dir);
    }
    #[cfg(target_os = "windows")]
    {
        let _ = home;
        None
    }
    #[cfg(not(target_os = "windows"))]
    {
        home.filter(|h| fs::metadata(h).is_ok_and(|m| m.is_dir()))
            .map(|h| strip_verbatim_prefix_str(&h.to_string_lossy()))
            .or_else(|| Some("/".to_string()))
    }
}

/// Opens `path` (or its nearest existing ancestor, or OS root/home) in the OS native file manager
/// without invoking a shell.
pub fn open_in_file_manager(path: Option<&str>) -> Result<(), String> {
    let target = resolve_file_manager_target_with_home(path, detect_home_dir().as_deref());
    spawn_file_manager(target.as_deref())
}

/// Ensures `dir` exists on disk and opens it in the OS native file manager without invoking a shell.
pub fn open_dir_ensuring_exists(dir: &Path) -> Result<(), String> {
    let target_fs = to_fs_path(dir);
    fs::create_dir_all(&target_fs).map_err(|err| format!("创建目录失败: {err}"))?;
    let display_path = strip_verbatim_prefix_str(&dir.to_string_lossy());
    spawn_file_manager(Some(display_path.as_str()))
}

fn spawn_file_manager(target: Option<&str>) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    let spawn_result = match target {
        Some(dir) => Command::new("explorer").arg(dir).spawn(),
        None => Command::new("explorer").spawn(),
    };

    #[cfg(target_os = "macos")]
    let spawn_result = Command::new("open")
        .arg(target.unwrap_or("/"))
        .spawn();

    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    let spawn_result = Command::new("xdg-open")
        .arg(target.unwrap_or("/"))
        .spawn();

    spawn_result
        .map(|_| ())
        .map_err(|err| format!("打开文件管理器失败: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "reposlim_fs_browser_{label}_{}_{}",
                std::process::id(),
                seq
            ));
            fs::create_dir_all(&dir).expect("create temp test dir");
            Self { path: dir }
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn lists_direct_subdirectories_sorted_and_filtered() {
        let temp = TempDirGuard::new("filter");
        fs::create_dir_all(temp.path.join("zeta/nested_child")).unwrap();
        fs::create_dir_all(temp.path.join("Alpha")).unwrap();
        fs::create_dir_all(temp.path.join("beta")).unwrap();
        fs::create_dir_all(temp.path.join(".git")).unwrap();
        fs::create_dir_all(temp.path.join(".hidden")).unwrap();
        fs::create_dir_all(temp.path.join("$RECYCLE.BIN")).unwrap();
        fs::create_dir_all(temp.path.join("System Volume Information")).unwrap();
        fs::write(temp.path.join("README.md"), b"hello").unwrap();

        let res =
            list_subdirectories_with_home(Some(&temp.path.to_string_lossy()), Some(&temp.path))
                .expect("should list subdirectories");

        assert!(!res.truncated);
        let names: Vec<&str> = res.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["Alpha", "beta", "zeta"]);
    }

    #[test]
    fn truncates_at_200_entries() {
        let temp = TempDirGuard::new("truncate");
        for i in 0..205 {
            fs::create_dir(temp.path.join(format!("dir_{i:03}"))).unwrap();
        }

        let res = list_subdirectories_with_home(Some(&temp.path.to_string_lossy()), None)
            .expect("should list and truncate");

        assert_eq!(res.entries.len(), MAX_SUBDIR_ENTRIES);
        assert!(res.truncated);
        assert_eq!(res.entries[0].name, "dir_000");
        assert_eq!(res.entries[199].name, "dir_199");
    }

    #[test]
    fn returns_error_for_missing_or_file_path() {
        let temp = TempDirGuard::new("errors");
        let missing = temp.path.join("does-not-exist");
        assert!(list_subdirectories_with_home(Some(&missing.to_string_lossy()), None).is_err());

        let file_path = temp.path.join("sample.txt");
        fs::write(&file_path, b"data").unwrap();
        assert!(list_subdirectories_with_home(Some(&file_path.to_string_lossy()), None).is_err());
    }

    #[test]
    fn expands_tilde_paths_against_home() {
        let temp = TempDirGuard::new("tilde");
        fs::create_dir_all(temp.path.join("Projects/repo-a")).unwrap();

        let home_res = list_subdirectories_with_home(Some("~"), Some(&temp.path))
            .expect("~ should resolve to mock home");
        assert_eq!(
            home_res.resolved_path,
            strip_verbatim_prefix_str(&temp.path.to_string_lossy())
        );
        assert_eq!(
            home_res.entries.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
            vec!["Projects"]
        );

        let sub_res = list_subdirectories_with_home(Some("~/Projects"), Some(&temp.path))
            .expect("~/Projects should resolve");
        assert_eq!(
            sub_res.entries.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
            vec!["repo-a"]
        );

        let backslash_res = list_subdirectories_with_home(Some(r"~\Projects"), Some(&temp.path))
            .expect(r"~\Projects should resolve");
        assert_eq!(backslash_res.entries.len(), 1);
        assert_eq!(backslash_res.entries[0].name, "repo-a");

        assert!(list_subdirectories_with_home(Some("~"), None).is_err());
    }

    #[test]
    fn empty_path_returns_os_roots() {
        let none_res = list_subdirectories(None).expect("None should return roots");
        assert!(none_res.resolved_path.is_empty());
        assert!(!none_res.truncated);

        let blank_res = list_subdirectories(Some("   ")).expect("blank should return roots");
        assert!(blank_res.resolved_path.is_empty());

        #[cfg(windows)]
        {
            assert!(!none_res.entries.is_empty());
            for entry in &none_res.entries {
                assert!(!entry.name.starts_with("A:") && !entry.name.starts_with("B:"));
                assert!(entry.path.ends_with(":\\"));
            }
        }
    }

    #[test]
    fn resolve_existing_dir_walks_up_to_nearest_ancestor() {
        let temp = TempDirGuard::new("resolve_existing");
        let existing_sub = temp.path.join("workspace/project");
        fs::create_dir_all(&existing_sub).unwrap();

        let expected_temp = strip_verbatim_prefix_str(&temp.path.to_string_lossy());
        let expected_sub = strip_verbatim_prefix_str(&existing_sub.to_string_lossy());

        // Existing directory returns itself.
        assert_eq!(
            resolve_existing_dir_with_home(Some(&expected_sub), Some(&temp.path)),
            Some(expected_sub.clone())
        );

        // Deep missing child walks up to nearest existing ancestor.
        let deep_missing = existing_sub.join("missing/nested/dir");
        assert_eq!(
            resolve_existing_dir_with_home(Some(&deep_missing.to_string_lossy()), Some(&temp.path)),
            Some(expected_sub.clone())
        );

        // Regular file walks up to its parent directory.
        let file_path = existing_sub.join("Cargo.toml");
        fs::write(&file_path, b"[package]").unwrap();
        assert_eq!(
            resolve_existing_dir_with_home(Some(&file_path.to_string_lossy()), Some(&temp.path)),
            Some(expected_sub)
        );

        // Tilde expansion & missing child fallback to home.
        assert_eq!(
            resolve_existing_dir_with_home(Some("~"), Some(&temp.path)),
            Some(expected_temp.clone())
        );
        assert_eq!(
            resolve_existing_dir_with_home(Some("~/does_not_exist/child"), Some(&temp.path)),
            Some(expected_temp)
        );

        // Empty / None / unresolved ~ return None.
        assert_eq!(resolve_existing_dir_with_home(None, Some(&temp.path)), None);
        assert_eq!(resolve_existing_dir_with_home(Some("   "), Some(&temp.path)), None);
        assert_eq!(resolve_existing_dir_with_home(Some("~"), None), None);
    }

    #[test]
    fn resolve_file_manager_target_falls_back_cleanly() {
        let temp = TempDirGuard::new("fm_target");
        let existing_sub = temp.path.join("repo");
        fs::create_dir_all(&existing_sub).unwrap();
        let expected_sub = strip_verbatim_prefix_str(&existing_sub.to_string_lossy());

        assert_eq!(
            resolve_file_manager_target_with_home(Some(&expected_sub), Some(&temp.path)),
            Some(expected_sub.clone())
        );
        assert_eq!(
            resolve_file_manager_target_with_home(
                Some(&existing_sub.join("missing").to_string_lossy()),
                Some(&temp.path)
            ),
            Some(expected_sub)
        );

        let empty_target = resolve_file_manager_target_with_home(None, Some(&temp.path));
        #[cfg(target_os = "windows")]
        assert_eq!(empty_target, None);
        #[cfg(not(target_os = "windows"))]
        assert_eq!(
            empty_target,
            Some(strip_verbatim_prefix_str(&temp.path.to_string_lossy()))
        );
    }

    #[test]
    fn dir_browse_result_serializes_to_camel_case() {
        let result = DirBrowseResult {
            resolved_path: "/Users/dev/Projects".to_string(),
            home_dir: Some("/Users/dev".to_string()),
            entries: vec![DirEntryInfo {
                name: "RepoSlim".to_string(),
                path: "/Users/dev/Projects/RepoSlim".to_string(),
            }],
            truncated: false,
        };

        let json = serde_json::to_value(&result).unwrap();
        assert_eq!(json["resolvedPath"], "/Users/dev/Projects");
        assert_eq!(json["homeDir"], "/Users/dev");
        assert_eq!(json["truncated"], false);
        assert_eq!(json["entries"][0]["name"], "RepoSlim");
        assert_eq!(json["entries"][0]["path"], "/Users/dev/Projects/RepoSlim");
    }
}
