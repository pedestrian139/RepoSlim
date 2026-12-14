//! Persistent project-ignore registry (`<AppData>/ignored_projects.json`) with atomic writes
//! and path-boundary prefix matching.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{ErrorKind, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::models::{IgnoreProjectInput, IgnoredProjectEntry};
use crate::rules::{strip_verbatim_prefix_str, to_fs_path};

/// Default filename inside Tauri's `app_data_dir()`.
pub const IGNORED_PROJECTS_FILENAME: &str = "ignored_projects.json";

static IGNORED_FILE_LOCK: Mutex<()> = Mutex::new(());
static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Normalizes a raw project path string into a cross-platform comparison key without touching
/// the filesystem (`fs::canonicalize` is intentionally avoided so deleted directories can still
/// be restored or removed).
pub fn ignored_path_key(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    let stripped = strip_verbatim_prefix_str(trimmed);
    let slashed = stripped.replace('\\', "/");

    let is_unc = slashed.starts_with("//") && slashed[2..].chars().any(|c| c != '/');
    let mut collapsed = String::with_capacity(slashed.len());
    let mut prev_slash = false;
    for (idx, ch) in slashed.char_indices() {
        if ch == '/' {
            if is_unc && idx < 2 {
                collapsed.push('/');
            } else if !prev_slash {
                collapsed.push('/');
            }
            prev_slash = true;
        } else {
            collapsed.push(ch);
            prev_slash = false;
        }
    }

    while collapsed.len() > 1 && collapsed.ends_with('/') {
        let bytes = collapsed.as_bytes();
        if bytes.len() == 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'/'
        {
            break;
        }
        collapsed.pop();
    }

    #[cfg(windows)]
    {
        collapsed.to_lowercase()
    }
    #[cfg(not(windows))]
    {
        collapsed
    }
}

/// Loads all permanently ignored project entries from `path`, sorted by `ignored_at` descending.
///
/// Returns `Ok(vec![])` when the file does not exist; returns `Err` when the file is unreadable
/// or contains invalid JSON.
pub fn load_ignored_from_file(path: &Path) -> Result<Vec<IgnoredProjectEntry>, String> {
    let _guard = IGNORED_FILE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    load_ignored_unlocked(&to_fs_path(path))
}

/// Loads normalized path keys from `path` for fast workspace filtering.
pub fn load_ignored_keys_from_file(path: &Path) -> Result<HashSet<String>, String> {
    let entries = load_ignored_from_file(path)?;
    Ok(entries
        .into_iter()
        .map(|entry| ignored_path_key(&entry.project_path))
        .filter(|key| !key.is_empty())
        .collect())
}

/// Adds or updates ignored projects in `path` atomically, deduplicated by [`ignored_path_key`],
/// and returns the resulting list sorted by `ignored_at` descending.
pub fn add_ignored_to_file(
    path: &Path,
    inputs: Vec<IgnoreProjectInput>,
) -> Result<Vec<IgnoredProjectEntry>, String> {
    let _guard = IGNORED_FILE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let target_fs = to_fs_path(path);

    let mut entries = load_ignored_unlocked(&target_fs)?;
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);
    let max_existing_ts = entries.iter().map(|e| e.ignored_at).max().unwrap_or(0);
    let ts = if entries.is_empty() {
        now_ms
    } else {
        now_ms.max(max_existing_ts.saturating_add(1))
    };

    for input in inputs {
        let trimmed_path = input.project_path.trim();
        let key = ignored_path_key(trimmed_path);
        if key.is_empty() {
            continue;
        }

        let clean_path = strip_verbatim_prefix_str(trimmed_path);
        let project_name = {
            let trimmed_name = input.project_name.trim();
            if trimmed_name.is_empty() {
                derive_project_name(&clean_path)
            } else {
                trimmed_name.to_string()
            }
        };

        if let Some(existing) = entries
            .iter_mut()
            .find(|entry| ignored_path_key(&entry.project_path) == key)
        {
            existing.project_name = project_name;
            existing.project_path = clean_path;
            existing.ignored_at = ts;
        } else {
            entries.push(IgnoredProjectEntry {
                project_name,
                project_path: clean_path,
                ignored_at: ts,
            });
        }
    }

    entries.sort_by(|a, b| b.ignored_at.cmp(&a.ignored_at));
    save_ignored_unlocked(&target_fs, &entries)?;
    Ok(entries)
}

/// Removes ignored projects matching `paths` (by [`ignored_path_key`]) atomically and returns
/// the remaining list sorted by `ignored_at` descending. Missing entries are skipped idempotently.
pub fn remove_ignored_from_file(
    path: &Path,
    paths: Vec<String>,
) -> Result<Vec<IgnoredProjectEntry>, String> {
    let _guard = IGNORED_FILE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let target_fs = to_fs_path(path);

    let mut entries = load_ignored_unlocked(&target_fs)?;
    let remove_keys: HashSet<String> = paths
        .into_iter()
        .map(|p| ignored_path_key(&p))
        .filter(|k| !k.is_empty())
        .collect();

    if !remove_keys.is_empty() {
        entries.retain(|entry| !remove_keys.contains(&ignored_path_key(&entry.project_path)));
    }

    entries.sort_by(|a, b| b.ignored_at.cmp(&a.ignored_at));
    save_ignored_unlocked(&target_fs, &entries)?;
    Ok(entries)
}

/// Returns `true` if `project_root` matches any entry in `ignored_keys` either exactly or as a
/// strict path-boundary descendant (e.g. `D:\app` matches `D:\app\sub` but never `D:\app-v2`).
pub fn is_project_ignored(project_root: &str, ignored_keys: &HashSet<String>) -> bool {
    if ignored_keys.is_empty() {
        return false;
    }
    let target_key = ignored_path_key(project_root);
    if target_key.is_empty() {
        return false;
    }
    if ignored_keys.contains(&target_key) {
        return true;
    }

    for raw_key in ignored_keys {
        let key = ignored_path_key(raw_key);
        if key.is_empty() {
            continue;
        }
        if target_key == key {
            return true;
        }
        if key.ends_with('/') {
            if target_key.starts_with(key.as_str()) {
                return true;
            }
        } else if let Some(rest) = target_key.strip_prefix(key.as_str()) {
            if rest.starts_with('/') {
                return true;
            }
        }
    }

    false
}

fn derive_project_name(clean_path: &str) -> String {
    clean_path
        .rsplit(['/', '\\'])
        .find(|seg| !seg.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| clean_path.to_string())
}

fn load_ignored_unlocked(target_fs: &Path) -> Result<Vec<IgnoredProjectEntry>, String> {
    let raw = match fs::read_to_string(target_fs) {
        Ok(content) => content,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(format!("failed to read ignored projects file: {err}")),
    };

    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }

    let mut entries = serde_json::from_str::<Vec<IgnoredProjectEntry>>(&raw)
        .map_err(|err| format!("failed to parse ignored projects JSON: {err}"))?;
    entries.sort_by(|a, b| b.ignored_at.cmp(&a.ignored_at));
    Ok(entries)
}

fn save_ignored_unlocked(target_fs: &Path, entries: &[IgnoredProjectEntry]) -> Result<(), String> {
    if let Some(parent) = target_fs.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|err| format!("failed to create ignored projects directory: {err}"))?;
        }
    }

    let payload = serde_json::to_vec_pretty(entries)
        .map_err(|err| format!("failed to serialize ignored projects: {err}"))?;
    atomic_write_bytes(target_fs, &payload)
}

fn atomic_write_bytes(target_fs: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = target_fs
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = target_fs
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(IGNORED_PROJECTS_FILENAME);

    let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));

    let write_res = (|| -> std::io::Result<()> {
        let mut file = File::create(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to write temporary ignored projects file: {err}"
        ));
    }

    if let Err(err) = fs::rename(&tmp_path, target_fs) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to replace ignored projects file atomically: {err}"
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn roundtrip_handles_missing_file_and_corrupted_json() {
        let tmp = TempDir::new().unwrap();
        let file_path = tmp.path().join("nested/data/ignored_projects.json");

        assert!(load_ignored_from_file(&file_path).unwrap().is_empty());

        let added = add_ignored_to_file(
            &file_path,
            vec![IgnoreProjectInput {
                project_name: "demo".to_string(),
                project_path: r"D:\workspace\demo".to_string(),
            }],
        )
        .unwrap();
        assert_eq!(added.len(), 1);
        assert_eq!(added[0].project_name, "demo");
        assert_eq!(added[0].project_path, r"D:\workspace\demo");
        assert!(added[0].ignored_at > 0);

        let loaded = load_ignored_from_file(&file_path).unwrap();
        assert_eq!(loaded, added);

        fs::write(&file_path, "{ broken json [").unwrap();
        let err = load_ignored_from_file(&file_path).unwrap_err();
        assert!(err.contains("parse"));
    }

    #[test]
    fn batch_add_deduplicates_variants_filters_empty_and_sorts_newest_first() {
        let tmp = TempDir::new().unwrap();
        let file_path = tmp.path().join("ignored_projects.json");

        let first = add_ignored_to_file(
            &file_path,
            vec![
                IgnoreProjectInput {
                    project_name: "blank".to_string(),
                    project_path: "   ".to_string(),
                },
                IgnoreProjectInput {
                    project_name: "Alpha".to_string(),
                    project_path: r"D:\work\Alpha\".to_string(),
                },
                IgnoreProjectInput {
                    project_name: "Beta".to_string(),
                    project_path: r"D:\work\Beta".to_string(),
                },
            ],
        )
        .unwrap();
        assert_eq!(first.len(), 2);

        // Re-adding Alpha with slash/prefix/case variant updates name & ignored_at and moves it to top.
        #[cfg(windows)]
        let variant_path = r"\\?\d:/work/alpha/";
        #[cfg(not(windows))]
        let variant_path = r"D:\work\Alpha/";

        let second = add_ignored_to_file(
            &file_path,
            vec![
                IgnoreProjectInput {
                    project_name: "Alpha Renamed".to_string(),
                    project_path: variant_path.to_string(),
                },
                IgnoreProjectInput {
                    project_name: "".to_string(),
                    project_path: "/repos/gamma/".to_string(),
                },
            ],
        )
        .unwrap();

        assert_eq!(second.len(), 3);
        assert_eq!(second[0].ignored_at, second[1].ignored_at);
        assert!(second[0].ignored_at > second[2].ignored_at);
        assert!(second
            .iter()
            .any(|e| e.project_name == "Alpha Renamed" && e.ignored_at == second[0].ignored_at));
        assert!(second.iter().any(|e| e.project_name == "gamma"));
    }

    #[test]
    fn batch_restore_removes_nonexistent_paths_and_skips_absent_idempotently() {
        let tmp = TempDir::new().unwrap();
        let file_path = tmp.path().join("ignored_projects.json");

        let missing_dir_a = tmp.path().join("already_deleted_a");
        let missing_dir_b = tmp.path().join("already_deleted_b");

        add_ignored_to_file(
            &file_path,
            vec![
                IgnoreProjectInput {
                    project_name: "gone-a".to_string(),
                    project_path: missing_dir_a.to_string_lossy().into_owned(),
                },
                IgnoreProjectInput {
                    project_name: "gone-b".to_string(),
                    project_path: missing_dir_b.to_string_lossy().into_owned(),
                },
            ],
        )
        .unwrap();

        let remaining = remove_ignored_from_file(
            &file_path,
            vec![
                format!("{}/", missing_dir_a.to_string_lossy()),
                r"D:\never\existed".to_string(),
            ],
        )
        .unwrap();

        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].project_name, "gone-b");

        let persisted = load_ignored_from_file(&file_path).unwrap();
        assert_eq!(persisted, remaining);
    }

    #[test]
    fn path_prefix_matching_enforces_strict_separator_boundary() {
        let ignored: HashSet<String> = [
            ignored_path_key("/workspace/foo"),
            ignored_path_key(r"D:\app"),
        ]
        .into_iter()
        .collect();

        assert!(is_project_ignored("/workspace/foo", &ignored));
        assert!(is_project_ignored("/workspace/foo/bar", &ignored));
        assert!(is_project_ignored("/workspace/foo/bar/baz", &ignored));
        assert!(!is_project_ignored("/workspace/foo-v2", &ignored));
        assert!(!is_project_ignored("/workspace/foobar", &ignored));

        assert!(is_project_ignored(r"D:\app\sub", &ignored));
        assert!(is_project_ignored(r"\\?\D:\app\sub", &ignored));
        assert!(!is_project_ignored(r"D:\app-v2", &ignored));
        assert!(!is_project_ignored(r"D:\app-v2\sub", &ignored));

        #[cfg(windows)]
        assert!(is_project_ignored("d:/app/nested", &ignored));

        let root_ignored: HashSet<String> = ["/".to_string()].into_iter().collect();
        assert!(is_project_ignored("/any/project", &root_ignored));
    }
}
