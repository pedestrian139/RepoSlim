//! Fail-closed Recycle-Bin-only duplicate file cleaner.
//!
//! Enforces 4 mandatory backend guardrails:
//! 1. Keep-at-least-one invariant (global across all groups in the request, fail-closed).
//! 2. Pre-delete TOCTOU re-verification (regular non-reparse file, C1-C7 blacklist, size & SHA-256).
//! 3. Recycle Bin only (`trash::delete` via `prepare_trash_path`); never calls `std::fs::remove_file`.
//! 4. Best-effort audit log persistence via `crate::audit::append_audit_logs`.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use super::scanner::{compute_full_sha256, query_physical_file_id, PhysicalFileId};
use super::{
    comparable_path_key, is_forbidden_path, TrashDuplicateFailure, TrashDuplicateGroupOutcome,
    TrashDuplicateGroupPayload, TrashDuplicateResult,
};
use crate::audit;
use crate::cleaner::prepare_trash_path;
use crate::models::{AuditLogEntry, AuditStatus, CleanMode};
use crate::rules::path_norm::has_reparse_ancestor;
use crate::rules::{is_symlink_or_reparse, strip_verbatim_prefix, to_fs_path};

static DUP_AUDIT_ID_SEQ: AtomicU64 = AtomicU64::new(0);

struct VerifiedFile {
    fs_path: PathBuf,
    display_path: String,
    key: String,
    physical_id: Option<PhysicalFileId>,
}

fn is_valid_sha256_hex(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
}

fn verify_candidate_file(
    raw_path: &str,
    expected_size_bytes: u64,
    expected_hash_lower: &str,
    app_data_dir: Option<&Path>,
) -> Result<VerifiedFile, String> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err("目标路径为空".to_string());
    }

    let fs_path = to_fs_path(Path::new(trimmed));
    let display_path = strip_verbatim_prefix(&fs_path)
        .to_string_lossy()
        .into_owned();

    if is_forbidden_path(&fs_path, app_data_dir) {
        return Err(format!("路径命中受保护禁区，已拒绝操作：{display_path}"));
    }

    match has_reparse_ancestor(&fs_path) {
        Ok(true) => {
            return Err(format!(
                "路径或其上级目录包含符号链接/目录联接，已拒绝操作：{display_path}"
            ));
        }
        Ok(false) => {}
        Err(err) => {
            return Err(format!("校验路径链失败（{display_path}）：{err}"));
        }
    }

    let meta = fs::symlink_metadata(&fs_path)
        .map_err(|err| format!("目标文件不存在或无法访问（{display_path}）：{err}"))?;
    if is_symlink_or_reparse(&meta) {
        return Err(format!("目标为符号链接或重解析点，已拒绝操作：{display_path}"));
    }
    if !meta.is_file() {
        return Err(format!("目标不是普通文件，已拒绝操作：{display_path}"));
    }
    if meta.len() != expected_size_bytes {
        return Err(format!(
            "文件大小已变化（预期 {expected_size_bytes} B，实际 {} B），已中止：{display_path}",
            meta.len()
        ));
    }

    let actual_hash = compute_full_sha256(&fs_path, None)
        .map_err(|err| format!("二次哈希校验读取失败（{display_path}）：{err}"))?
        .ok_or_else(|| format!("二次哈希校验被中断：{display_path}"))?;
    if actual_hash != expected_hash_lower {
        return Err(format!(
            "文件内容哈希与扫描结果不一致，疑似被修改，已中止：{display_path}"
        ));
    }

    Ok(VerifiedFile {
        key: comparable_path_key(&fs_path),
        physical_id: query_physical_file_id(&fs_path),
        fs_path,
        display_path,
    })
}

fn push_group_fail_closed(
    group: &TrashDuplicateGroupPayload,
    reason: String,
    failed_items: &mut Vec<TrashDuplicateFailure>,
    group_failed: &mut Vec<TrashDuplicateFailure>,
) {
    if group.delete_paths.is_empty() {
        let f = TrashDuplicateFailure {
            group_id: group.group_id.clone(),
            path: String::new(),
            reason,
        };
        group_failed.push(f.clone());
        failed_items.push(f);
        return;
    }

    for del_path in &group.delete_paths {
        let f = TrashDuplicateFailure {
            group_id: group.group_id.clone(),
            path: del_path.clone(),
            reason: reason.clone(),
        };
        group_failed.push(f.clone());
        failed_items.push(f);
    }
}

/// Core testable duplicate-group cleaner accepting an injectable Recycle Bin backend.
pub fn trash_duplicate_groups_with_trasher<F>(
    groups: &[TrashDuplicateGroupPayload],
    app_data_dir: Option<&Path>,
    audit_log_path: Option<&Path>,
    mut trash_fn: F,
) -> TrashDuplicateResult
where
    F: FnMut(&Path) -> Result<(), String>,
{
    let mut freed_bytes: u64 = 0;
    let mut succeeded_count: usize = 0;
    let mut trashed_paths: Vec<String> = Vec::new();
    let mut failed_items: Vec<TrashDuplicateFailure> = Vec::new();
    let mut group_outcomes: Vec<TrashDuplicateGroupOutcome> = Vec::new();

    let mut audit_cleaned_items: Vec<String> = Vec::new();
    let mut audit_kept_roots: Vec<String> = Vec::new();
    let mut audit_errors: Vec<String> = Vec::new();

    // Global delete set prevents cross-group mutual deletion from wiping every copy.
    // Normalize through `to_fs_path` to match `verify_candidate_file`.
    let global_delete_keys: HashSet<String> = groups
        .iter()
        .flat_map(|g| g.delete_paths.iter())
        .map(|p| p.trim())
        .filter(|p| !p.is_empty())
        .map(|p| comparable_path_key(&to_fs_path(Path::new(p))))
        .collect();

    for group in groups {
        let mut group_trashed: Vec<String> = Vec::new();
        let mut group_failed: Vec<TrashDuplicateFailure> = Vec::new();
        let mut group_freed: u64 = 0;

        if group.expected_size_bytes == 0 || !is_valid_sha256_hex(&group.expected_hash) {
            let reason = format!(
                "分组 {} 校验元数据无效（文件大小或哈希异常），已拒绝清理",
                group.group_id
            );
            audit_errors.push(reason.clone());
            push_group_fail_closed(group, reason, &mut failed_items, &mut group_failed);
            group_outcomes.push(TrashDuplicateGroupOutcome {
                group_id: group.group_id.clone(),
                trashed_paths: group_trashed,
                kept_baseline_path: None,
                freed_bytes: 0,
                failed_items: group_failed,
            });
            continue;
        }

        let expected_hash_lower = group.expected_hash.trim().to_ascii_lowercase();

        // Guard 1 (fail-closed): unless the caller explicitly sets per-group `allow_delete_all: true`
        // (with an empty `keep_paths` and non-empty `delete_paths`), prove at least one untouched
        // survivor exists outside global deletes.
        let mut verified_keep_keys: HashSet<String> = HashSet::new();
        let mut baseline: Option<VerifiedFile> = None;

        if group.allow_delete_all {
            if group.delete_paths.is_empty() || !group.keep_paths.is_empty() {
                let reason = "整组清空授权参数不一致（保留列表须为空且待删列表非空），已拒绝整组清理"
                    .to_string();
                audit_errors.push(format!("{}: {reason}", group.group_id));
                push_group_fail_closed(group, reason, &mut failed_items, &mut group_failed);
                group_outcomes.push(TrashDuplicateGroupOutcome {
                    group_id: group.group_id.clone(),
                    trashed_paths: group_trashed,
                    kept_baseline_path: None,
                    freed_bytes: 0,
                    failed_items: group_failed,
                });
                continue;
            }
        } else {
            let mut last_keep_err: Option<String> = None;

            for keep_raw in &group.keep_paths {
                let trimmed = keep_raw.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let keep_key = comparable_path_key(&to_fs_path(Path::new(trimmed)));
                if global_delete_keys.contains(&keep_key) {
                    last_keep_err = Some(format!("保留路径同时出现在待删列表中：{trimmed}"));
                    continue;
                }
                match verify_candidate_file(
                    trimmed,
                    group.expected_size_bytes,
                    &expected_hash_lower,
                    app_data_dir,
                ) {
                    Ok(v) => {
                        if global_delete_keys.contains(&v.key) {
                            last_keep_err =
                                Some(format!("保留路径同时出现在待删列表中：{trimmed}"));
                            continue;
                        }
                        verified_keep_keys.insert(v.key.clone());
                        if baseline.is_none() {
                            baseline = Some(v);
                        }
                    }
                    Err(err) => {
                        last_keep_err = Some(err);
                    }
                }
            }

            if baseline.is_none() {
                let detail = last_keep_err
                    .map(|e| format!("（{e}）"))
                    .unwrap_or_default();
                let reason = format!(
                    "至少保留 1 份铁律：未找到真实存在且未在删除列表中的同哈希保留副本，已拒绝整组清理{detail}"
                );
                audit_errors.push(format!("{}: {reason}", group.group_id));
                push_group_fail_closed(group, reason, &mut failed_items, &mut group_failed);
                group_outcomes.push(TrashDuplicateGroupOutcome {
                    group_id: group.group_id.clone(),
                    trashed_paths: group_trashed,
                    kept_baseline_path: None,
                    freed_bytes: 0,
                    failed_items: group_failed,
                });
                continue;
            }
        }

        let mut seen_group_deletes: HashSet<String> = HashSet::new();
        for del_raw in &group.delete_paths {
            let trimmed = del_raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let del_key = comparable_path_key(&to_fs_path(Path::new(trimmed)));
            if !seen_group_deletes.insert(del_key.clone()) {
                continue;
            }

            if baseline.as_ref().is_some_and(|b| del_key == b.key)
                || verified_keep_keys.contains(&del_key)
            {
                let reason = "该路径属于保留基准副本，已禁止移入回收站".to_string();
                let f = TrashDuplicateFailure {
                    group_id: group.group_id.clone(),
                    path: trimmed.to_string(),
                    reason: reason.clone(),
                };
                audit_errors.push(format!("{trimmed}: {reason}"));
                group_failed.push(f.clone());
                failed_items.push(f);
                continue;
            }

            // Guard 2: full pre-delete TOCTOU re-verification (blacklist, reparse, file type, size, hash).
            let verified_target = match verify_candidate_file(
                trimmed,
                group.expected_size_bytes,
                &expected_hash_lower,
                app_data_dir,
            ) {
                Ok(v) => v,
                Err(reason) => {
                    let f = TrashDuplicateFailure {
                        group_id: group.group_id.clone(),
                        path: trimmed.to_string(),
                        reason: reason.clone(),
                    };
                    audit_errors.push(format!("{trimmed}: {reason}"));
                    group_failed.push(f.clone());
                    failed_items.push(f);
                    continue;
                }
            };

            if baseline
                .as_ref()
                .is_some_and(|b| verified_target.key == b.key)
                || verified_keep_keys.contains(&verified_target.key)
            {
                let reason = "该路径属于保留基准副本，已禁止移入回收站".to_string();
                let f = TrashDuplicateFailure {
                    group_id: group.group_id.clone(),
                    path: verified_target.display_path.clone(),
                    reason: reason.clone(),
                };
                audit_errors.push(format!("{}: {reason}", verified_target.display_path));
                group_failed.push(f.clone());
                failed_items.push(f);
                continue;
            }
            if verified_target.key != del_key
                && !seen_group_deletes.insert(verified_target.key.clone())
            {
                continue;
            }

            if let Some(ref kept_baseline) = baseline {
                if let (Some(base_pid), Some(target_pid)) =
                    (kept_baseline.physical_id, verified_target.physical_id)
                {
                    if base_pid == target_pid {
                        let reason =
                            "目标与保留基准副本指向同一物理文件（硬链接），已跳过".to_string();
                        let f = TrashDuplicateFailure {
                            group_id: group.group_id.clone(),
                            path: verified_target.display_path.clone(),
                            reason: reason.clone(),
                        };
                        audit_errors.push(format!("{}: {reason}", verified_target.display_path));
                        group_failed.push(f.clone());
                        failed_items.push(f);
                        continue;
                    }
                }
            }

            // Guard 3: Recycle Bin only, stripping Windows verbatim prefix for Shell APIs.
            let trash_path = prepare_trash_path(&verified_target.fs_path);
            match trash_fn(&trash_path) {
                Ok(()) => {
                    succeeded_count = succeeded_count.saturating_add(1);
                    group_freed = group_freed.saturating_add(group.expected_size_bytes);
                    freed_bytes = freed_bytes.saturating_add(group.expected_size_bytes);
                    if let Some(ref kept_baseline) = baseline {
                        audit_cleaned_items.push(format!(
                            "{}（保留：{}）",
                            verified_target.display_path, kept_baseline.display_path
                        ));
                    } else {
                        audit_cleaned_items.push(format!(
                            "{}（整组清空至回收站）",
                            verified_target.display_path
                        ));
                    }
                    trashed_paths.push(verified_target.display_path.clone());
                    group_trashed.push(verified_target.display_path);
                }
                Err(reason) => {
                    let f = TrashDuplicateFailure {
                        group_id: group.group_id.clone(),
                        path: verified_target.display_path.clone(),
                        reason: reason.clone(),
                    };
                    audit_errors.push(format!("{}: {reason}", verified_target.display_path));
                    group_failed.push(f.clone());
                    failed_items.push(f);
                }
            }
        }

        if !group_trashed.is_empty() {
            if let Some(ref kept_baseline) = baseline {
                audit_kept_roots.push(kept_baseline.display_path.clone());
            }
        }

        group_outcomes.push(TrashDuplicateGroupOutcome {
            group_id: group.group_id.clone(),
            trashed_paths: group_trashed,
            kept_baseline_path: baseline.map(|b| b.display_path),
            freed_bytes: group_freed,
            failed_items: group_failed,
        });
    }

    // Guard 4: Best-effort audit log entry recording trashed copies, kept baseline, and freed bytes.
    let audit_log_id = persist_duplicate_audit_entry(
        audit_log_path,
        audit_kept_roots,
        audit_cleaned_items,
        freed_bytes,
        succeeded_count,
        audit_errors,
    );

    TrashDuplicateResult {
        freed_bytes,
        succeeded_count,
        trashed_paths,
        failed_items,
        group_outcomes,
        audit_log_id,
    }
}

/// Production entry point moving verified duplicates strictly to the OS Recycle Bin / Trash.
pub fn trash_duplicate_groups(
    groups: &[TrashDuplicateGroupPayload],
    app_data_dir: Option<&Path>,
    audit_log_path: Option<&Path>,
) -> TrashDuplicateResult {
    trash_duplicate_groups_with_trasher(groups, app_data_dir, audit_log_path, |path| {
        trash::delete(path)
            .map_err(|err| format!("移入回收站失败（文件可能正被占用或权限不足）：{err}"))
    })
}

fn persist_duplicate_audit_entry(
    audit_log_path: Option<&Path>,
    kept_baselines: Vec<String>,
    cleaned_items: Vec<String>,
    freed_bytes: u64,
    succeeded_count: usize,
    errors: Vec<String>,
) -> Option<String> {
    let path = audit_log_path?;
    if cleaned_items.is_empty() && errors.is_empty() {
        return None;
    }

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    let seq = DUP_AUDIT_ID_SEQ.fetch_add(1, Ordering::Relaxed);
    let id = format!("dup-{now_ms}-{seq}");

    let status = if errors.is_empty() {
        AuditStatus::Success
    } else if succeeded_count == 0 {
        AuditStatus::Failed
    } else {
        AuditStatus::Partial
    };

    let project_root = if kept_baselines.is_empty() {
        "重复文件安全清理".to_string()
    } else {
        kept_baselines.join(" | ")
    };

    let error_msg = if errors.is_empty() {
        None
    } else {
        Some(errors.join("；"))
    };

    let entry = AuditLogEntry {
        id: id.clone(),
        timestamp: now_ms,
        project_name: "重复文件清理".to_string(),
        project_root,
        cleaned_items,
        freed_bytes,
        mode: CleanMode::Recycle,
        status,
        error_msg,
    };

    match audit::append_audit_logs(path, vec![entry]) {
        Ok(()) => Some(id),
        Err(err) => {
            eprintln!("[RepoSlim] warning: failed to append duplicate cleanup audit log: {err}");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::tempdir;

    fn write_and_hash(path: &Path, data: &[u8]) -> String {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        let mut f = fs::File::create(path).unwrap();
        f.write_all(data).unwrap();
        drop(f);
        compute_full_sha256(path, None).unwrap().unwrap()
    }

    fn move_to_mock_trash(trash_root: &Path, path: &Path, seq: &AtomicU64) -> Result<(), String> {
        fs::create_dir_all(trash_root).map_err(|e| e.to_string())?;
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "item".to_string());
        let dst = trash_root.join(format!("{}-{name}", seq.fetch_add(1, Ordering::Relaxed)));
        fs::rename(path, dst).map_err(|e| e.to_string())
    }

    #[test]
    fn fail_closed_blocks_deleting_all_copies_and_cross_group_overlap() {
        let dir = tempdir().unwrap();
        let mock_trash = dir.path().join("trash");
        let a = dir.path().join("a.bin");
        let b = dir.path().join("b.bin");
        let data = vec![b'X'; 1024];
        let hash = write_and_hash(&a, &data);
        write_and_hash(&b, &data);
        let seq = AtomicU64::new(0);

        // Case 1: Empty keep_paths
        let empty_keep = vec![TrashDuplicateGroupPayload {
            group_id: "g1".to_string(),
            expected_size_bytes: data.len() as u64,
            expected_hash: hash.clone(),
            keep_paths: vec![],
            delete_paths: vec![
                a.to_string_lossy().into_owned(),
                b.to_string_lossy().into_owned(),
            ],
            allow_delete_all: false,
        }];
        let res1 = trash_duplicate_groups_with_trasher(&empty_keep, None, None, |p| {
            move_to_mock_trash(&mock_trash, p, &seq)
        });
        assert_eq!(res1.succeeded_count, 0);
        assert_eq!(res1.failed_items.len(), 2);
        assert!(a.exists() && b.exists());

        // Case 2: Cross-group mutual deletion attempting to wipe both copies
        let cross_wipe = vec![
            TrashDuplicateGroupPayload {
                group_id: "g1".to_string(),
                expected_size_bytes: data.len() as u64,
                expected_hash: hash.clone(),
                keep_paths: vec![a.to_string_lossy().into_owned()],
                delete_paths: vec![b.to_string_lossy().into_owned()],
                allow_delete_all: false,
            },
            TrashDuplicateGroupPayload {
                group_id: "g2".to_string(),
                expected_size_bytes: data.len() as u64,
                expected_hash: hash,
                keep_paths: vec![b.to_string_lossy().into_owned()],
                delete_paths: vec![a.to_string_lossy().into_owned()],
                allow_delete_all: false,
            },
        ];
        let res2 = trash_duplicate_groups_with_trasher(&cross_wipe, None, None, |p| {
            move_to_mock_trash(&mock_trash, p, &seq)
        });
        assert_eq!(res2.succeeded_count, 0);
        assert_eq!(res2.failed_items.len(), 2);
        assert!(a.exists() && b.exists());
    }

    #[test]
    fn blocks_c1_c7_forbidden_paths_and_records_audit_on_safe_trash() {
        let dir = tempdir().unwrap();
        let mock_trash = dir.path().join("trash");
        let audit_file = dir.path().join("audit_logs.json");
        let data = vec![b'Z'; 512];

        let keep = dir.path().join("keep.bin");
        let dup = dir.path().join("dup.bin");
        let git_secret = dir.path().join(".git").join("config");
        let env_secret = dir.path().join(".env");

        let hash = write_and_hash(&keep, &data);
        write_and_hash(&dup, &data);
        write_and_hash(&git_secret, &data);
        write_and_hash(&env_secret, &data);

        let seq = AtomicU64::new(0);
        let payload = vec![TrashDuplicateGroupPayload {
            group_id: "g-ok".to_string(),
            expected_size_bytes: data.len() as u64,
            expected_hash: hash,
            keep_paths: vec![keep.to_string_lossy().into_owned()],
            delete_paths: vec![
                dup.to_string_lossy().into_owned(),
                git_secret.to_string_lossy().into_owned(),
                env_secret.to_string_lossy().into_owned(),
                r"C:\Windows\System32\cmd.exe".to_string(),
                "/System/Library/CoreServices/Finder".to_string(),
                r"\\.\PhysicalDrive0".to_string(),
            ],
            allow_delete_all: false,
        }];

        let res =
            trash_duplicate_groups_with_trasher(&payload, None, Some(&audit_file), |p| {
                move_to_mock_trash(&mock_trash, p, &seq)
            });

        assert_eq!(res.succeeded_count, 1);
        assert_eq!(res.freed_bytes, data.len() as u64);
        assert!(!dup.exists(), "safe duplicate must be moved to mock trash");
        assert!(keep.exists(), "baseline survivor must remain intact");
        assert!(git_secret.exists(), ".git file must remain untouched");
        assert!(env_secret.exists(), ".env file must remain untouched");
        assert_eq!(res.failed_items.len(), 5);
        assert!(res.audit_log_id.is_some());

        let logs = audit::read_audit_logs(&audit_file, Some(10)).unwrap();
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].freed_bytes, data.len() as u64);
        assert_eq!(logs[0].mode, CleanMode::Recycle);
        assert_eq!(logs[0].status, AuditStatus::Partial);
        assert_eq!(logs[0].cleaned_items.len(), 1);
        assert!(logs[0].cleaned_items[0].contains("保留："));
    }

    #[test]
    fn explicit_allow_delete_all_trashes_all_verified_copies_while_still_blocking_forbidden_paths()
    {
        let dir = tempdir().unwrap();
        let mock_trash = dir.path().join("trash");
        let audit_file = dir.path().join("audit_logs.json");
        let data = vec![b'Q'; 512];

        let a = dir.path().join("copy_a.jpg");
        let b = dir.path().join("copy_b.jpg");
        let env_secret = dir.path().join(".env");
        let hash = write_and_hash(&a, &data);
        write_and_hash(&b, &data);
        write_and_hash(&env_secret, &data);

        let seq = AtomicU64::new(0);

        // Inconsistent payload (`allow_delete_all: true` + non-empty `keep_paths`) fails closed.
        let bad_payload = vec![TrashDuplicateGroupPayload {
            group_id: "g-bad".to_string(),
            expected_size_bytes: data.len() as u64,
            expected_hash: hash.clone(),
            keep_paths: vec![a.to_string_lossy().into_owned()],
            delete_paths: vec![b.to_string_lossy().into_owned()],
            allow_delete_all: true,
        }];
        let bad_res = trash_duplicate_groups_with_trasher(&bad_payload, None, None, |p| {
            move_to_mock_trash(&mock_trash, p, &seq)
        });
        assert_eq!(bad_res.succeeded_count, 0);
        assert!(a.exists() && b.exists());

        // Authorized full-group delete trashes both normal copies via Recycle Bin, while still
        // rejecting `.env` via C1-C7 blacklist.
        let ok_payload = vec![TrashDuplicateGroupPayload {
            group_id: "g-all".to_string(),
            expected_size_bytes: data.len() as u64,
            expected_hash: hash,
            keep_paths: vec![],
            delete_paths: vec![
                a.to_string_lossy().into_owned(),
                b.to_string_lossy().into_owned(),
                env_secret.to_string_lossy().into_owned(),
            ],
            allow_delete_all: true,
        }];
        let res = trash_duplicate_groups_with_trasher(
            &ok_payload,
            None,
            Some(&audit_file),
            |p| move_to_mock_trash(&mock_trash, p, &seq),
        );
        assert_eq!(res.succeeded_count, 2);
        assert_eq!(res.failed_items.len(), 1);
        assert!(!a.exists() && !b.exists());
        assert!(env_secret.exists(), ".env must still be protected");
        assert_eq!(res.group_outcomes[0].kept_baseline_path, None);

        let logs = audit::read_audit_logs(&audit_file, Some(10)).unwrap();
        assert_eq!(logs.len(), 1);
        assert!(logs[0]
            .cleaned_items
            .iter()
            .all(|line| line.contains("整组清空至回收站")));
    }
}
