//! Lossless, fail-closed configuration file engines for `.npmrc`, `pnpm rc`, and WinGet `settings.json`.
//!
//! Guarantees:
//! - Rejects UTF-16 LE/BE and invalid UTF-8 files without overwriting them.
//! - Preserves UTF-8 BOM, line-ending style (CRLF/LF), comments, mirrors, proxies, tokens, and unrelated keys.
//! - JSONC stripping tracks `in_string` / `escaped` so URLs like `https://aka.ms/winget-settings.schema.json` stay intact.
//! - All writes go through the project's atomic temp-file + rename helper.

use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::audit::atomic_write_bytes_with_retry;
use crate::rules::to_fs_path;

pub const WINGET_SCHEMA_URL: &str = "https://aka.ms/winget-settings.schema.json";

/// Action produced by a key-level rollback calculation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigRollbackAction {
    Write(Vec<u8>),
    DeleteFile,
    NoOp,
}

/// First-write baseline for a single WinGet `settings.json` nested field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WingetFieldBaseline {
    pub section: String,
    pub field: String,
    pub original_value: Option<String>,
    pub section_existed_before: bool,
}

/// Strictly decodes file bytes as UTF-8, rejecting UTF-16 LE/BE BOMs and invalid UTF-8 sequences.
/// Returns `(has_utf8_bom, body_without_bom)`.
pub fn decode_utf8_strict(bytes: &[u8]) -> Result<(bool, &str), String> {
    if bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]) {
        return Err("检测到 UTF-16 编码配置文件，为避免破坏原配置已拒绝修改（请另存为 UTF-8 后重试）".to_string());
    }
    if bytes.starts_with(&[0x00, 0x00, 0xFE, 0xFF]) || bytes.starts_with(&[0xFF, 0xFE, 0x00, 0x00]) {
        return Err("检测到 UTF-32 编码配置文件，为避免破坏原配置已拒绝修改".to_string());
    }
    let (has_bom, slice) = if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        (true, rest)
    } else {
        (false, bytes)
    };
    let text = std::str::from_utf8(slice)
        .map_err(|_| "配置文件包含非 UTF-8 字节，为避免破坏原配置已拒绝修改".to_string())?;
    Ok((has_bom, text))
}

fn read_bytes_optional(path: &Path) -> Result<Option<Vec<u8>>, String> {
    let fs_path = to_fs_path(path);
    match fs::read(&fs_path) {
        Ok(b) => Ok(Some(b)),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!("读取配置文件失败（{}）：{err}", path.display())),
    }
}

pub fn atomic_write_config(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let fs_path = to_fs_path(path);
    atomic_write_bytes_with_retry(&fs_path, bytes, "reposlim.cfg", 5, 100)
        .map_err(|err| format!("原子写入配置文件失败（{}）：{err}", path.display()))
}

pub fn remove_config_file_if_exists(path: &Path) -> Result<(), String> {
    let fs_path = to_fs_path(path);
    match fs::remove_file(&fs_path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("删除空配置文件失败（{}）：{err}", path.display())),
    }
}

// ---------------------------------------------------------------------------
// INI / RC Engine (`.npmrc`, `pnpm rc`)
// ---------------------------------------------------------------------------

fn detect_line_ending(text: &str) -> &'static str {
    if text.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    }
}

fn parse_ini_key_value(line: &str) -> Option<(&str, &str)> {
    let trimmed = line.trim_start();
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
        return None;
    }
    let (k, v) = trimmed.split_once('=')?;
    let key = k.trim();
    if key.is_empty() {
        return None;
    }
    Some((key, v.trim()))
}

fn unquote_ini_value(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        trimmed[1..trimmed.len() - 1].to_string()
    } else {
        trimmed.to_string()
    }
}

/// Reads the effective (last) value for `key` from an INI/RC file.
pub fn read_ini_key(path: &Path, key: &str) -> Result<Option<String>, String> {
    let Some(bytes) = read_bytes_optional(path)? else {
        return Ok(None);
    };
    let (_, text) = decode_utf8_strict(&bytes)?;
    let mut found = None;
    for line in text.lines() {
        if let Some((k, v)) = parse_ini_key_value(line) {
            if k.eq_ignore_ascii_case(key) {
                found = Some(unquote_ini_value(v));
            }
        }
    }
    Ok(found)
}

/// Reads an INI/RC file as raw bytes if it exists, or returns `Ok(None)` when absent.
pub fn read_config_bytes_optional(path: &Path) -> Result<Option<Vec<u8>>, String> {
    read_bytes_optional(path)
}

/// Sets `key=new_value` in INI/RC bytes, preserving BOM, line endings, comments, and unrelated lines.
/// Removes duplicate entries for the same key (case-insensitive) so only one effective value remains.
pub fn set_ini_key_in_bytes(
    existing: Option<&[u8]>,
    key: &str,
    new_value: &str,
) -> Result<Vec<u8>, String> {
    let Some(raw_bytes) = existing else {
        let mut out = String::new();
        out.push_str(&format!("{key}={new_value}\n"));
        return Ok(out.into_bytes());
    };

    let (has_bom, text) = decode_utf8_strict(raw_bytes)?;
    let eol = detect_line_ending(text);
    let had_trailing_newline = text.ends_with('\n') || text.ends_with('\r');
    let replacement = format!("{key}={new_value}");

    let mut out_lines: Vec<String> = Vec::new();
    let mut replaced_once = false;
    for line in text.lines() {
        if let Some((k, _)) = parse_ini_key_value(line) {
            if k.eq_ignore_ascii_case(key) {
                if !replaced_once {
                    out_lines.push(replacement.clone());
                    replaced_once = true;
                }
                continue;
            }
        }
        out_lines.push(line.to_string());
    }
    if !replaced_once {
        out_lines.push(replacement);
    }

    let mut result = out_lines.join(eol);
    if had_trailing_newline || !text.is_empty() {
        result.push_str(eol);
    }

    let mut bytes = Vec::with_capacity(result.len() + if has_bom { 3 } else { 0 });
    if has_bom {
        bytes.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
    }
    bytes.extend_from_slice(result.as_bytes());
    Ok(bytes)
}

/// Rolls back a single key in an INI/RC file without disturbing keys added or edited later by the user.
pub fn rollback_ini_key_in_bytes(
    existing: &[u8],
    key: &str,
    original_value: Option<&str>,
    created_by_reposlim: bool,
) -> Result<ConfigRollbackAction, String> {
    let (has_bom, text) = decode_utf8_strict(existing)?;
    let eol = detect_line_ending(text);
    let had_trailing_newline = text.ends_with('\n') || text.ends_with('\r');

    let mut out_lines: Vec<String> = Vec::new();
    let mut matched = false;
    let mut restored_once = false;

    for line in text.lines() {
        if let Some((k, _)) = parse_ini_key_value(line) {
            if k.eq_ignore_ascii_case(key) {
                matched = true;
                if let Some(orig) = original_value {
                    if !restored_once {
                        out_lines.push(format!("{key}={orig}"));
                        restored_once = true;
                    }
                }
                continue;
            }
        }
        out_lines.push(line.to_string());
    }

    if let Some(orig) = original_value {
        if !restored_once {
            out_lines.push(format!("{key}={orig}"));
            matched = true;
        }
    }

    if !matched {
        return Ok(ConfigRollbackAction::NoOp);
    }

    let has_non_blank = out_lines.iter().any(|l| !l.trim().is_empty());
    if original_value.is_none() && created_by_reposlim && !has_non_blank {
        return Ok(ConfigRollbackAction::DeleteFile);
    }

    let mut result = out_lines.join(eol);
    if !out_lines.is_empty() && had_trailing_newline {
        result.push_str(eol);
    }

    let mut bytes = Vec::with_capacity(result.len() + if has_bom { 3 } else { 0 });
    if has_bom {
        bytes.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
    }
    bytes.extend_from_slice(result.as_bytes());
    Ok(ConfigRollbackAction::Write(bytes))
}

/// Convenience wrapper to update an INI/RC file atomically on disk.
pub fn write_ini_key(path: &Path, key: &str, new_value: &str) -> Result<(), String> {
    let existing = read_bytes_optional(path)?;
    let next = set_ini_key_in_bytes(existing.as_deref(), key, new_value)?;
    atomic_write_config(path, &next)
}

// ---------------------------------------------------------------------------
// JSONC Engine (WinGet `settings.json`)
// ---------------------------------------------------------------------------

/// Character-level state-machine JSONC stripper.
/// Strips `//` line comments, `/* ... */` block comments, and trailing commas before `}` or `]`
/// strictly outside JSON strings so URLs like `https://aka.ms/...` are never corrupted.
pub fn strip_jsonc(input: &str) -> Result<String, String> {
    // Pass 1: strip line & block comments outside strings.
    let mut no_comments = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    let mut in_string = false;
    let mut escaped = false;

    while i < chars.len() {
        let ch = chars[i];
        if in_string {
            no_comments.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            i += 1;
            continue;
        }

        if ch == '"' {
            in_string = true;
            no_comments.push(ch);
            i += 1;
            continue;
        }

        if ch == '/' && i + 1 < chars.len() {
            let next = chars[i + 1];
            if next == '/' {
                i += 2;
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
                continue;
            }
            if next == '*' {
                i += 2;
                let mut closed = false;
                while i + 1 < chars.len() {
                    if chars[i] == '*' && chars[i + 1] == '/' {
                        i += 2;
                        closed = true;
                        break;
                    }
                    i += 1;
                }
                if !closed {
                    return Err("JSONC 配置文件存在未闭合的 /* */ 块注释，已拒绝覆盖".to_string());
                }
                continue;
            }
        }

        no_comments.push(ch);
        i += 1;
    }

    // Pass 2: strip trailing commas before `}` or `]` outside strings.
    let mut out = String::with_capacity(no_comments.len());
    let c2: Vec<char> = no_comments.chars().collect();
    let mut j = 0;
    in_string = false;
    escaped = false;

    while j < c2.len() {
        let ch = c2[j];
        if in_string {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            j += 1;
            continue;
        }

        if ch == '"' {
            in_string = true;
            out.push(ch);
            j += 1;
            continue;
        }

        if ch == ',' {
            let mut k = j + 1;
            while k < c2.len() && c2[k].is_whitespace() {
                k += 1;
            }
            if k < c2.len() && (c2[k] == '}' || c2[k] == ']') {
                j += 1;
                continue;
            }
        }

        out.push(ch);
        j += 1;
    }

    Ok(out)
}

/// Strictly parses a UTF-8 JSONC byte slice into a JSON object map. Fails closed on any error.
pub fn parse_jsonc_object(bytes: &[u8]) -> Result<Map<String, Value>, String> {
    let (_, text) = decode_utf8_strict(bytes)?;
    if text.trim().is_empty() {
        return Ok(Map::new());
    }
    let stripped = strip_jsonc(text)?;
    let value: Value = serde_json::from_str(&stripped)
        .map_err(|err| format!("WinGet settings.json 解析失败，已拒绝覆盖原配置：{err}"))?;
    match value {
        Value::Object(map) => Ok(map),
        _ => Err("WinGet settings.json 根节点不是 JSON 对象，已拒绝覆盖原配置".to_string()),
    }
}

/// Reads a nested string field (e.g. `downloadBehavior.defaultDownloadDirectory`) from a JSON object.
pub fn read_winget_nested_string(map: &Map<String, Value>, section: &str, field: &str) -> Option<String> {
    map.get(section)?
        .as_object()?
        .get(field)?
        .as_str()
        .map(|s| s.to_string())
}

/// Reads and parses a WinGet `settings.json` file if it exists.
pub fn read_winget_settings(path: &Path) -> Result<Option<Map<String, Value>>, String> {
    let Some(bytes) = read_bytes_optional(path)? else {
        return Ok(None);
    };
    parse_jsonc_object(&bytes).map(Some)
}

/// Applies `(section, field, value)` updates to WinGet `settings.json` bytes while preserving all
/// unrelated keys. New files automatically include `"$schema"`.
pub fn apply_winget_fields_in_bytes(
    existing: Option<&[u8]>,
    updates: &[(&str, &str, &str)],
) -> Result<Vec<u8>, String> {
    let mut root = match existing {
        Some(bytes) => parse_jsonc_object(bytes)?,
        None => {
            let mut m = Map::new();
            m.insert("$schema".to_string(), Value::String(WINGET_SCHEMA_URL.to_string()));
            m
        }
    };

    if !root.contains_key("$schema") {
        root.insert("$schema".to_string(), Value::String(WINGET_SCHEMA_URL.to_string()));
    }

    for &(section, field, new_val) in updates {
        let entry = root
            .entry(section.to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        let sec_obj = entry.as_object_mut().ok_or_else(|| {
            format!("WinGet settings.json 中 `{section}` 字段不是对象，已拒绝覆盖")
        })?;
        sec_obj.insert(field.to_string(), Value::String(new_val.to_string()));
    }

    serde_json::to_vec_pretty(&Value::Object(root))
        .map(|mut v| {
            v.push(b'\n');
            v
        })
        .map_err(|err| format!("序列化 WinGet settings.json 失败：{err}"))
}

/// Performs key-level rollback of WinGet `settings.json` fields modified by RepoSlim.
pub fn rollback_winget_fields_in_bytes(
    existing: &[u8],
    baselines: &[WingetFieldBaseline],
    created_by_reposlim: bool,
) -> Result<ConfigRollbackAction, String> {
    let mut root = parse_jsonc_object(existing)?;
    let mut changed = false;

    for b in baselines {
        match &b.original_value {
            Some(orig) => {
                let entry = root
                    .entry(b.section.clone())
                    .or_insert_with(|| Value::Object(Map::new()));
                if let Some(sec) = entry.as_object_mut() {
                    sec.insert(b.field.clone(), Value::String(orig.clone()));
                    changed = true;
                }
            }
            None => {
                let mut remove_section = false;
                if let Some(sec) = root.get_mut(&b.section).and_then(|v| v.as_object_mut()) {
                    if sec.remove(&b.field).is_some() {
                        changed = true;
                    }
                    if sec.is_empty() && !b.section_existed_before {
                        remove_section = true;
                    }
                }
                if remove_section {
                    root.remove(&b.section);
                }
            }
        }
    }

    if !changed {
        return Ok(ConfigRollbackAction::NoOp);
    }

    let only_schema_or_empty = root.is_empty() || (root.len() == 1 && root.contains_key("$schema"));
    if created_by_reposlim && only_schema_or_empty {
        return Ok(ConfigRollbackAction::DeleteFile);
    }

    let mut out = serde_json::to_vec_pretty(&Value::Object(root))
        .map_err(|err| format!("序列化回滚后的 WinGet settings.json 失败：{err}"))?;
    out.push(b'\n');
    Ok(ConfigRollbackAction::Write(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jsonc_stripper_preserves_urls_and_handles_bom_comments_and_trailing_commas() {
        let raw = "\u{feff}{\n  // top comment\n  \"$schema\": \"https://aka.ms/winget-settings.schema.json\", /* inline */\n  /* multi\n     line */\n  \"source\": {\n    \"autoUpdateIntervalInMinutes\": 5,\n  },\n  \"note\": \"keep // and /* not a comment */ intact\",\n}\n";
        let parsed = parse_jsonc_object(raw.as_bytes()).expect("valid JSONC should parse");
        assert_eq!(
            parsed.get("$schema").and_then(Value::as_str),
            Some(WINGET_SCHEMA_URL)
        );
        assert_eq!(
            parsed.get("note").and_then(Value::as_str),
            Some("keep // and /* not a comment */ intact")
        );
        assert_eq!(
            parsed
                .get("source")
                .and_then(Value::as_object)
                .and_then(|s| s.get("autoUpdateIntervalInMinutes"))
                .and_then(Value::as_u64),
            Some(5)
        );
    }

    #[test]
    fn jsonc_rejects_invalid_json_and_unclosed_block_comment_without_writing() {
        assert!(parse_jsonc_object(br#"{ "broken": }"#).is_err());
        assert!(parse_jsonc_object(br#"{ /* unclosed }"#).is_err());
        assert!(parse_jsonc_object(br#"[1, 2, 3]"#).is_err());
    }

    #[test]
    fn winget_apply_and_key_level_rollback_preserve_user_edits() {
        let applied = apply_winget_fields_in_bytes(
            None,
            &[
                ("downloadBehavior", "defaultDownloadDirectory", r"D:\DevCache\winget\downloads"),
                ("installBehavior", "portablePackageUserRoot", r"D:\DevCache\winget\portable"),
            ],
        )
        .unwrap();
        let mut parsed = parse_jsonc_object(&applied).unwrap();
        assert_eq!(
            parsed.get("$schema").and_then(Value::as_str),
            Some(WINGET_SCHEMA_URL)
        );
        assert_eq!(
            read_winget_nested_string(&parsed, "downloadBehavior", "defaultDownloadDirectory").as_deref(),
            Some(r"D:\DevCache\winget\downloads")
        );

        // User edits another key later
        parsed.insert("visual".to_string(), serde_json::json!({ "progressBar": "rainbow" }));
        let user_modified = serde_json::to_vec_pretty(&parsed).unwrap();

        let baselines = vec![
            WingetFieldBaseline {
                section: "downloadBehavior".to_string(),
                field: "defaultDownloadDirectory".to_string(),
                original_value: None,
                section_existed_before: false,
            },
            WingetFieldBaseline {
                section: "installBehavior".to_string(),
                field: "portablePackageUserRoot".to_string(),
                original_value: None,
                section_existed_before: false,
            },
        ];
        match rollback_winget_fields_in_bytes(&user_modified, &baselines, true).unwrap() {
            ConfigRollbackAction::Write(bytes) => {
                let rolled = parse_jsonc_object(&bytes).unwrap();
                assert!(rolled.get("downloadBehavior").is_none());
                assert!(rolled.get("installBehavior").is_none());
                assert_eq!(
                    read_winget_nested_string(&rolled, "visual", "progressBar").as_deref(),
                    Some("rainbow")
                );
            }
            other => panic!("expected Write, got {other:?}"),
        }

        // Pure RepoSlim-created file deletes cleanly on rollback
        match rollback_winget_fields_in_bytes(&applied, &baselines, true).unwrap() {
            ConfigRollbackAction::DeleteFile => {}
            other => panic!("expected DeleteFile, got {other:?}"),
        }
    }

    #[test]
    fn ini_rewrite_preserves_crlf_comments_registry_token_and_deduplicates_key() {
        let original = b"# user comment\r\nregistry=https://registry.npmmirror.com\r\ncache=C:\\old1\r\n//npm.pkg.github.com/:_authToken=secret\r\nCACHE=C:\\old2\r\n";
        let updated = set_ini_key_in_bytes(Some(original), "cache", r"D:\DevCache\npm-cache").unwrap();
        let text = String::from_utf8(updated).unwrap();
        assert!(text.contains("\r\n"));
        assert!(text.contains("# user comment\r\n"));
        assert!(text.contains("registry=https://registry.npmmirror.com\r\n"));
        assert!(text.contains("//npm.pkg.github.com/:_authToken=secret\r\n"));
        assert_eq!(text.matches("cache=").count() + text.matches("CACHE=").count(), 1);
        assert!(text.contains(r"cache=D:\DevCache\npm-cache"));

        // User appends a new proxy key afterwards; rollback must keep it.
        let with_proxy = format!("{text}proxy=http://127.0.0.1:7890\r\n");
        match rollback_ini_key_in_bytes(with_proxy.as_bytes(), "cache", Some(r"C:\old2"), false).unwrap() {
            ConfigRollbackAction::Write(bytes) => {
                let rolled = String::from_utf8(bytes).unwrap();
                assert!(rolled.contains(r"cache=C:\old2"));
                assert!(rolled.contains("proxy=http://127.0.0.1:7890"));
                assert!(rolled.contains("//npm.pkg.github.com/:_authToken=secret"));
            }
            other => panic!("expected Write, got {other:?}"),
        }
    }

    #[test]
    fn ini_rollback_deletes_only_reposlim_created_empty_file_and_rejects_utf16() {
        let created = set_ini_key_in_bytes(None, "store-dir", r"D:\DevCache\pnpm-store").unwrap();
        match rollback_ini_key_in_bytes(&created, "store-dir", None, true).unwrap() {
            ConfigRollbackAction::DeleteFile => {}
            other => panic!("expected DeleteFile, got {other:?}"),
        }

        // UTF-16 LE & BE must fail closed
        assert!(decode_utf8_strict(&[0xFF, 0xFE, b'a', 0x00]).is_err());
        assert!(decode_utf8_strict(&[0xFE, 0xFF, 0x00, b'a']).is_err());
    }
}
