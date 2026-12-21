//! Atomic snapshot ledger (`cli_paths_ledger.json`) and first-baseline protection.
//!
//! Guarantee: modifying a tool multiple times (`default -> D:\A -> E:\B`) always preserves the
//! original pre-RepoSlim baseline snapshot so rollback restores the true initial state.

use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::audit::atomic_write_bytes_with_retry;
use crate::cli_paths::env_win::RegEnvValue;
use crate::cli_paths::CliCarrierKind;
use crate::rules::to_fs_path;

pub const CLI_PATHS_LEDGER_FILENAME: &str = "cli_paths_ledger.json";
pub const CLI_PATHS_BACKUP_SUBDIR: &str = "backups/cli_paths";

static LEDGER_LOCK: Mutex<()> = Mutex::new(());

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigKeyBaseline {
    pub original_value: Option<String>,
    pub section_existed_before: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CliLedgerEntry {
    pub tool_id: String,
    pub carrier_kind: CliCarrierKind,
    pub config_file_path: Option<String>,
    pub file_existed_before: bool,
    pub backup_file_path: Option<String>,
    #[serde(default)]
    pub env_baselines: BTreeMap<String, Option<RegEnvValue>>,
    #[serde(default)]
    pub config_baselines: BTreeMap<String, ConfigKeyBaseline>,
    #[serde(default)]
    pub path_existed_before: Option<bool>,
    #[serde(default)]
    pub added_path_entries: Vec<String>,
    #[serde(default)]
    pub current_targets: BTreeMap<String, String>,
    pub first_applied_at: u64,
    pub updated_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CliPathsLedger {
    pub version: u32,
    #[serde(default)]
    pub entries: BTreeMap<String, CliLedgerEntry>,
}

impl Default for CliPathsLedger {
    fn default() -> Self {
        Self {
            version: 1,
            entries: BTreeMap::new(),
        }
    }
}

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn ledger_file_path(app_data_dir: &Path) -> PathBuf {
    app_data_dir.join(CLI_PATHS_LEDGER_FILENAME)
}

pub fn load_ledger(app_data_dir: &Path) -> Result<CliPathsLedger, String> {
    let _guard = LEDGER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = to_fs_path(&ledger_file_path(app_data_dir));
    let raw = match fs::read_to_string(&path) {
        Ok(content) => content,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(CliPathsLedger::default()),
        Err(err) => return Err(format!("读取命令路径账本失败：{err}")),
    };
    if raw.trim().is_empty() {
        return Ok(CliPathsLedger::default());
    }
    serde_json::from_str::<CliPathsLedger>(&raw)
        .map_err(|err| format!("命令路径账本 JSON 损坏，已停止写入：{err}"))
}

pub fn save_ledger(app_data_dir: &Path, ledger: &CliPathsLedger) -> Result<(), String> {
    let _guard = LEDGER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = to_fs_path(&ledger_file_path(app_data_dir));
    let mut payload = serde_json::to_vec_pretty(ledger)
        .map_err(|err| format!("序列化命令路径账本失败：{err}"))?;
    payload.push(b'\n');
    atomic_write_bytes_with_retry(&path, &payload, CLI_PATHS_LEDGER_FILENAME, 5, 100)
        .map_err(|err| format!("原子写入命令路径账本失败：{err}"))
}

/// Inserts or updates a ledger entry while strictly preserving the first pre-RepoSlim baseline.
///
/// - When `tool_id` already exists in `ledger`, existing `file_existed_before`, `backup_file_path`,
///   `first_applied_at`, `path_existed_before`, and already-recorded key baselines are NEVER overwritten.
/// - Newly touched keys (e.g. turning on WinGet `defaultInstallRoot` on a second edit) record their
///   initial baseline at the moment they are first modified.
pub fn upsert_ledger_entry_preserving_baseline(
    ledger: &mut CliPathsLedger,
    update: CliLedgerEntry,
) {
    if let Some(existing) = ledger.entries.get_mut(&update.tool_id) {
        existing.carrier_kind = update.carrier_kind;
        if existing.config_file_path.is_none() {
            existing.config_file_path = update.config_file_path;
        }
        if existing.backup_file_path.is_none() {
            existing.backup_file_path = update.backup_file_path;
        }
        if existing.path_existed_before.is_none() {
            existing.path_existed_before = update.path_existed_before;
        }
        for (k, v) in update.env_baselines {
            existing.env_baselines.entry(k).or_insert(v);
        }
        for (k, v) in update.config_baselines {
            existing.config_baselines.entry(k).or_insert(v);
        }
        for entry in update.added_path_entries {
            if !existing
                .added_path_entries
                .iter()
                .any(|p| p.eq_ignore_ascii_case(&entry))
            {
                existing.added_path_entries.push(entry);
            }
        }
        existing.current_targets = update.current_targets;
        existing.updated_at = update.updated_at;
    } else {
        ledger.entries.insert(update.tool_id.clone(), update);
    }
}

/// Creates a one-time emergency read-only backup of an existing config file inside
/// `<app_data_dir>/backups/cli_paths/`.
pub fn backup_config_file_once(
    app_data_dir: &Path,
    tool_id: &str,
    config_path: &Path,
) -> Result<Option<String>, String> {
    let src_fs = to_fs_path(config_path);
    let bytes = match fs::read(&src_fs) {
        Ok(b) => b,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("备份原配置文件失败（{}）：{err}", config_path.display())),
    };
    let backup_dir = app_data_dir.join(CLI_PATHS_BACKUP_SUBDIR);
    let backup_path = backup_dir.join(format!("{tool_id}_{}.bak", now_unix_ms()));
    let backup_fs = to_fs_path(&backup_path);
    atomic_write_bytes_with_retry(&backup_fs, &bytes, "cli_paths.bak", 3, 50)
        .map_err(|err| format!("写入配置文件备份失败：{err}"))?;
    Ok(Some(backup_path.to_string_lossy().to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli_paths::env_win::RegValueKind;

    #[test]
    fn multiple_modifications_preserve_original_baseline() {
        let mut ledger = CliPathsLedger::default();

        // First change: default (None) -> D:\A
        let mut first_env = BTreeMap::new();
        first_env.insert("PIP_CACHE_DIR".to_string(), None);
        let mut first_targets = BTreeMap::new();
        first_targets.insert("PIP_CACHE_DIR".to_string(), r"D:\A\pip".to_string());
        upsert_ledger_entry_preserving_baseline(
            &mut ledger,
            CliLedgerEntry {
                tool_id: "pip".to_string(),
                carrier_kind: CliCarrierKind::EnvVar,
                config_file_path: None,
                file_existed_before: false,
                backup_file_path: None,
                env_baselines: first_env,
                config_baselines: BTreeMap::new(),
                path_existed_before: None,
                added_path_entries: Vec::new(),
                current_targets: first_targets,
                first_applied_at: 100,
                updated_at: 100,
            },
        );

        // Second change: D:\A -> E:\B (baseline passed in reflects current D:\A, must be ignored!)
        let mut second_env = BTreeMap::new();
        second_env.insert(
            "PIP_CACHE_DIR".to_string(),
            Some(RegEnvValue {
                value: r"D:\A\pip".to_string(),
                kind: RegValueKind::Sz,
            }),
        );
        let mut second_targets = BTreeMap::new();
        second_targets.insert("PIP_CACHE_DIR".to_string(), r"E:\B\pip".to_string());
        upsert_ledger_entry_preserving_baseline(
            &mut ledger,
            CliLedgerEntry {
                tool_id: "pip".to_string(),
                carrier_kind: CliCarrierKind::EnvVar,
                config_file_path: None,
                file_existed_before: true,
                backup_file_path: Some("new.bak".to_string()),
                env_baselines: second_env,
                config_baselines: BTreeMap::new(),
                path_existed_before: None,
                added_path_entries: Vec::new(),
                current_targets: second_targets,
                first_applied_at: 200,
                updated_at: 200,
            },
        );

        let entry = ledger.entries.get("pip").expect("pip entry");
        assert_eq!(entry.env_baselines.get("PIP_CACHE_DIR"), Some(&None));
        assert_eq!(
            entry.current_targets.get("PIP_CACHE_DIR").map(String::as_str),
            Some(r"E:\B\pip")
        );
        assert_eq!(entry.first_applied_at, 100);
        assert_eq!(entry.updated_at, 200);
        assert!(!entry.file_existed_before);
    }

    #[test]
    fn existing_value_baseline_survives_subsequent_edits_and_adds_new_keys() {
        let mut ledger = CliPathsLedger::default();
        let mut cfg1 = BTreeMap::new();
        cfg1.insert(
            "downloadBehavior.defaultDownloadDirectory".to_string(),
            ConfigKeyBaseline {
                original_value: Some(r"C:\Initial\dl".to_string()),
                section_existed_before: true,
            },
        );
        upsert_ledger_entry_preserving_baseline(
            &mut ledger,
            CliLedgerEntry {
                tool_id: "winget".to_string(),
                carrier_kind: CliCarrierKind::JsoncFile,
                config_file_path: Some(r"C:\settings.json".to_string()),
                file_existed_before: true,
                backup_file_path: Some("orig.bak".to_string()),
                env_baselines: BTreeMap::new(),
                config_baselines: cfg1,
                path_existed_before: None,
                added_path_entries: Vec::new(),
                current_targets: BTreeMap::new(),
                first_applied_at: 10,
                updated_at: 10,
            },
        );

        let mut cfg2 = BTreeMap::new();
        cfg2.insert(
            "downloadBehavior.defaultDownloadDirectory".to_string(),
            ConfigKeyBaseline {
                original_value: Some(r"D:\A\winget\downloads".to_string()),
                section_existed_before: true,
            },
        );
        cfg2.insert(
            "installBehavior.defaultInstallRoot".to_string(),
            ConfigKeyBaseline {
                original_value: None,
                section_existed_before: false,
            },
        );
        upsert_ledger_entry_preserving_baseline(
            &mut ledger,
            CliLedgerEntry {
                tool_id: "winget".to_string(),
                carrier_kind: CliCarrierKind::JsoncFile,
                config_file_path: Some(r"C:\settings.json".to_string()),
                file_existed_before: true,
                backup_file_path: Some("second.bak".to_string()),
                env_baselines: BTreeMap::new(),
                config_baselines: cfg2,
                path_existed_before: None,
                added_path_entries: Vec::new(),
                current_targets: BTreeMap::new(),
                first_applied_at: 20,
                updated_at: 20,
            },
        );

        let entry = ledger.entries.get("winget").unwrap();
        assert_eq!(entry.backup_file_path.as_deref(), Some("orig.bak"));
        assert_eq!(
            entry
                .config_baselines
                .get("downloadBehavior.defaultDownloadDirectory")
                .and_then(|b| b.original_value.as_deref()),
            Some(r"C:\Initial\dl")
        );
        assert!(entry.config_baselines.contains_key("installBehavior.defaultInstallRoot"));
    }
}
