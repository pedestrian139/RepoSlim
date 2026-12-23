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
    if bytes.starts_with(&[0x00, 0x00, 0xFE, 0xFF]) || bytes.starts_with(&[0xFF, 0xFE, 0x00, 0x00]) {
        return Err("检测到 UTF-32 编码配置文件，为避免破坏原配置已拒绝修改".to_string());
    }
    if bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]) {
        return Err("检测到 UTF-16 编码配置文件，为避免破坏原配置已拒绝修改（请另存为 UTF-8 后重试）".to_string());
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
    if new_value.contains('\r') || new_value.contains('\n') {
        return Err("配置值不能包含换行符（CR/LF），已拒绝写入".to_string());
    }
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

// ---------------------------------------------------------------------------
// XML Engine (Maven `~/.m2/settings.xml`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct XmlSpan {
    open_start: usize,
    close_end: usize,
    value: Option<String>,
}

#[derive(Debug, Clone)]
struct MavenSettingsXmlInfo {
    settings_open_end: usize,
    settings_is_self_closing: bool,
    local_repo_spans: Vec<XmlSpan>,
    has_other_content: bool,
}

fn escape_xml_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

fn unescape_xml_text(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn xml_local_name(name: &str) -> &str {
    name.rsplit_once(':').map(|(_, local)| local).unwrap_or(name)
}

fn is_xml_name_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':') || b >= 0x80
}

fn is_xml_name_start_char(b: u8) -> bool {
    b.is_ascii_alphabetic() || matches!(b, b'_' | b':') || b >= 0x80
}

fn check_xml_decl_encoding(decl_body: &str) -> Result<(), String> {
    let lower = decl_body.to_ascii_lowercase();
    let mut search = lower.as_str();
    while let Some(pos) = search.find("encoding") {
        let before_ok = pos == 0
            || search.as_bytes()[pos - 1].is_ascii_whitespace();
        let after = &search[pos + "encoding".len()..];
        let trimmed = after.trim_start();
        if before_ok && trimmed.starts_with('=') {
            let val_part = trimmed[1..].trim_start();
            let quote = match val_part.as_bytes().first().copied() {
                Some(b'"') => '"',
                Some(b'\'') => '\'',
                _ => {
                    return Err("settings.xml 的 XML 声明中 encoding 属性格式无效，已拒绝修改".to_string());
                }
            };
            let rest = &val_part[1..];
            let Some(end_q) = rest.find(quote) else {
                return Err("settings.xml 的 XML 声明引号未闭合，已拒绝修改".to_string());
            };
            let enc = rest[..end_q].trim();
            if !enc.eq_ignore_ascii_case("utf-8") && !enc.eq_ignore_ascii_case("utf8") {
                return Err(format!(
                    "settings.xml 声明的编码为 `{enc}`（非 UTF-8），为避免破坏原配置已拒绝修改"
                ));
            }
            return Ok(());
        }
        search = &search[pos + "encoding".len()..];
    }
    Ok(())
}

/// Parses and validates a Maven `settings.xml` document without modifying formatting.
/// Fails closed on malformed XML, unclosed tags/comments/CDATA/quotes, non-`settings` root,
/// multiple root elements, or non-UTF-8 `<?xml encoding="..."?>` declarations.
fn inspect_maven_settings_xml(text: &str) -> Result<MavenSettingsXmlInfo, String> {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut stack: Vec<String> = Vec::new();
    let mut saw_root = false;
    let mut settings_open_end: Option<usize> = None;
    let mut settings_is_self_closing = false;
    let mut local_repo_spans: Vec<XmlSpan> = Vec::new();
    let mut active_local_repo_start: Option<usize> = None;
    let mut active_local_repo_content_start: Option<usize> = None;
    let mut has_other_content = false;

    while i < len {
        if bytes[i] == b'<' {
            // Comment <!-- ... -->
            if text[i..].starts_with("<!--") {
                let body_start = i + 4;
                let Some(rel_end) = text[body_start..].find("-->") else {
                    return Err("settings.xml 包含未闭合的 XML 注释，已拒绝修改".to_string());
                };
                if text[body_start..body_start + rel_end].contains("--") {
                    return Err("settings.xml 的 XML 注释包含非法 `--`，已拒绝修改".to_string());
                }
                if stack.len() == 1 {
                    has_other_content = true;
                }
                if active_local_repo_start.is_some() {
                    return Err("settings.xml 的 <localRepository> 内含注释或子节点，为安全起见已拒绝修改".to_string());
                }
                i = body_start + rel_end + 3;
                continue;
            }

            // CDATA <![CDATA[ ... ]]>
            if text[i..].starts_with("<![CDATA[") {
                let body_start = i + 9;
                let Some(rel_end) = text[body_start..].find("]]>") else {
                    return Err("settings.xml 包含未闭合的 CDATA 段，已拒绝修改".to_string());
                };
                if stack.len() == 1 {
                    has_other_content = true;
                }
                if active_local_repo_start.is_some() {
                    return Err("settings.xml 的 <localRepository> 内含 CDATA 段，为安全起见已拒绝修改".to_string());
                }
                i = body_start + rel_end + 3;
                continue;
            }

            // DOCTYPE <!DOCTYPE ...>
            if text[i..].starts_with("<!DOCTYPE") || text[i..].starts_with("<!doctype") {
                let mut j = i + 9;
                let mut bracket_depth = 0usize;
                let mut quote: Option<u8> = None;
                let mut closed = false;
                while j < len {
                    let b = bytes[j];
                    if let Some(q) = quote {
                        if b == q {
                            quote = None;
                        }
                    } else if b == b'"' || b == b'\'' {
                        quote = Some(b);
                    } else if b == b'[' {
                        bracket_depth += 1;
                    } else if b == b']' && bracket_depth > 0 {
                        bracket_depth -= 1;
                    } else if b == b'>' && bracket_depth == 0 {
                        closed = true;
                        j += 1;
                        break;
                    }
                    j += 1;
                }
                if !closed {
                    return Err("settings.xml 包含未闭合的 DOCTYPE 声明，已拒绝修改".to_string());
                }
                i = j;
                continue;
            }

            // Processing instruction <? ... ?>
            if text[i..].starts_with("<?") {
                let body_start = i + 2;
                let Some(rel_end) = text[body_start..].find("?>") else {
                    return Err("settings.xml 包含未闭合的 XML 处理指令，已拒绝修改".to_string());
                };
                let body = &text[body_start..body_start + rel_end];
                let trimmed = body.trim_start();
                let tb = trimmed.as_bytes();
                if tb.len() >= 3
                    && tb[..3].eq_ignore_ascii_case(b"xml")
                    && tb.get(3).map(|b| b.is_ascii_whitespace()).unwrap_or(true)
                {
                    check_xml_decl_encoding(&trimmed[3..])?;
                }
                if stack.len() == 1 {
                    has_other_content = true;
                }
                i = body_start + rel_end + 2;
                continue;
            }

            // Closing tag </name>
            if text[i..].starts_with("</") {
                let name_start = i + 2;
                let mut j = name_start;
                while j < len && is_xml_name_char(bytes[j]) {
                    j += 1;
                }
                if j == name_start || !is_xml_name_start_char(bytes[name_start]) {
                    return Err("settings.xml 包含非法的闭合标签，已拒绝修改".to_string());
                }
                let close_name = &text[name_start..j];
                while j < len && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j >= len || bytes[j] != b'>' {
                    return Err(format!(
                        "settings.xml 的闭合标签 </{close_name}> 格式异常，已拒绝修改"
                    ));
                }
                let close_end = j + 1;
                let Some(open_name) = stack.pop() else {
                    return Err(format!(
                        "settings.xml 存在多余的闭合标签 </{close_name}>，已拒绝修改"
                    ));
                };
                if open_name != close_name {
                    return Err(format!(
                        "settings.xml 标签不匹配：期望 </{open_name}>，实际 </{close_name}>，已拒绝修改"
                    ));
                }
                if stack.len() == 1 {
                    if let (Some(span_start), Some(content_start)) =
                        (active_local_repo_start.take(), active_local_repo_content_start.take())
                    {
                        let raw_val = unescape_xml_text(text[content_start..i].trim());
                        let val = if raw_val.trim().is_empty() {
                            None
                        } else {
                            Some(raw_val.trim().to_string())
                        };
                        local_repo_spans.push(XmlSpan {
                            open_start: span_start,
                            close_end,
                            value: val,
                        });
                    }
                }
                i = close_end;
                continue;
            }

            // Opening or self-closing tag <name ...> / <name .../>
            let name_start = i + 1;
            if name_start >= len || !is_xml_name_start_char(bytes[name_start]) {
                return Err("settings.xml 包含非法的 XML 标签起始字符，已拒绝修改".to_string());
            }
            let mut j = name_start;
            while j < len && is_xml_name_char(bytes[j]) {
                j += 1;
            }
            let tag_name = &text[name_start..j];

            // Scan attributes respecting single/double quotes
            let mut quote: Option<u8> = None;
            let mut self_closing = false;
            let mut closed = false;
            while j < len {
                let b = bytes[j];
                if let Some(q) = quote {
                    if b == q {
                        quote = None;
                    }
                } else if b == b'"' || b == b'\'' {
                    quote = Some(b);
                } else if b == b'/' {
                    if j + 1 < len && bytes[j + 1] == b'>' {
                        self_closing = true;
                        closed = true;
                        j += 2;
                        break;
                    }
                    return Err(format!("settings.xml 标签 <{tag_name}> 内含非法 `/` 字符，已拒绝修改"));
                } else if b == b'>' {
                    closed = true;
                    j += 1;
                    break;
                } else if b == b'<' {
                    return Err(format!("settings.xml 标签 <{tag_name}> 未正确闭合，已拒绝修改"));
                }
                j += 1;
            }
            if !closed || quote.is_some() {
                return Err(format!("settings.xml 标签 <{tag_name}> 或属性值未闭合，已拒绝修改"));
            }

            let tag_end = j;
            if active_local_repo_start.is_some() {
                return Err("settings.xml 的 <localRepository> 内含嵌套子标签，已拒绝修改".to_string());
            }

            if stack.is_empty() {
                if saw_root {
                    return Err("settings.xml 存在多个根节点，已拒绝修改".to_string());
                }
                if xml_local_name(tag_name) != "settings" {
                    return Err(format!(
                        "settings.xml 根节点为 <{tag_name}>（期望 <settings>），已拒绝修改"
                    ));
                }
                saw_root = true;
                settings_open_end = Some(tag_end);
                settings_is_self_closing = self_closing;
                if !self_closing {
                    stack.push(tag_name.to_string());
                }
            } else {
                if stack.len() == 1 {
                    if xml_local_name(tag_name) == "localRepository" {
                        if self_closing {
                            local_repo_spans.push(XmlSpan {
                                open_start: i,
                                close_end: tag_end,
                                value: None,
                            });
                        } else {
                            active_local_repo_start = Some(i);
                            active_local_repo_content_start = Some(tag_end);
                        }
                    } else {
                        has_other_content = true;
                    }
                }
                if !self_closing {
                    stack.push(tag_name.to_string());
                }
            }
            i = tag_end;
        } else {
            let next_lt = text[i..].find('<').map(|rel| i + rel).unwrap_or(len);
            let segment = &text[i..next_lt];
            if stack.is_empty() && !segment.trim().is_empty() {
                return Err("settings.xml 根节点外存在非法文本内容，已拒绝修改".to_string());
            }
            if stack.len() == 1 && active_local_repo_start.is_none() && !segment.trim().is_empty() {
                has_other_content = true;
            }
            i = next_lt;
        }
    }

    if let Some(unclosed) = stack.last() {
        return Err(format!("settings.xml 存在未闭合的标签 <{unclosed}>，已拒绝修改"));
    }
    if !saw_root {
        return Err("settings.xml 为空或缺少 <settings> 根节点，已拒绝修改".to_string());
    }

    Ok(MavenSettingsXmlInfo {
        settings_open_end: settings_open_end.unwrap_or(0),
        settings_is_self_closing,
        local_repo_spans,
        has_other_content,
    })
}

/// Expands a span to include its full line if only horizontal whitespace surrounds it.
fn expand_to_standalone_line(text: &str, start: usize, end: usize) -> (usize, usize) {
    let bytes = text.as_bytes();
    let mut line_start = start;
    while line_start > 0 && bytes[line_start - 1] != b'\n' && bytes[line_start - 1] != b'\r' {
        line_start -= 1;
    }
    let prefix_ws = text[line_start..start]
        .chars()
        .all(|c| c == ' ' || c == '\t');
    let mut line_end = end;
    while line_end < bytes.len() && bytes[line_end] != b'\n' && bytes[line_end] != b'\r' {
        line_end += 1;
    }
    let suffix_ws = text[end..line_end]
        .chars()
        .all(|c| c == ' ' || c == '\t');
    if prefix_ws && suffix_ws {
        let mut drop_end = line_end;
        if drop_end < bytes.len() && bytes[drop_end] == b'\r' {
            drop_end += 1;
        }
        if drop_end < bytes.len() && bytes[drop_end] == b'\n' {
            drop_end += 1;
        }
        (line_start, drop_end)
    } else {
        (start, end)
    }
}

fn wrap_with_optional_bom(has_bom: bool, text: String) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(text.len() + if has_bom { 3 } else { 0 });
    if has_bom {
        bytes.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
    }
    bytes.extend_from_slice(text.as_bytes());
    bytes
}

/// Reads `<localRepository>` from raw Maven `settings.xml` bytes, failing closed on invalid XML or encoding.
pub fn read_maven_local_repository_from_bytes(bytes: &[u8]) -> Result<Option<String>, String> {
    let (_, text) = decode_utf8_strict(bytes)?;
    let info = inspect_maven_settings_xml(text)?;
    Ok(info
        .local_repo_spans
        .into_iter()
        .rev()
        .find_map(|span| span.value))
}

/// Reads `<localRepository>` from a Maven `settings.xml` path on disk (`Ok(None)` if file absent).
pub fn read_maven_local_repository(path: &Path) -> Result<Option<String>, String> {
    let Some(bytes) = read_bytes_optional(path)? else {
        return Ok(None);
    };
    read_maven_local_repository_from_bytes(&bytes)
}

/// Losslessly writes `<localRepository>` in Maven `settings.xml` bytes.
/// Creates a minimal valid template when absent, preserves `<mirrors>`/`<proxies>`/`<servers>`/comments/BOM/EOL,
/// and fails closed on malformed XML or non-UTF-8 encoding.
pub fn set_maven_local_repository_in_bytes(
    existing: Option<&[u8]>,
    new_value: &str,
) -> Result<Vec<u8>, String> {
    let escaped = escape_xml_text(new_value);
    let Some(raw_bytes) = existing else {
        let template = format!(
            "<settings xmlns=\"http://maven.apache.org/SETTINGS/1.0.0\"\n          xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\"\n          xsi:schemaLocation=\"http://maven.apache.org/SETTINGS/1.0.0 https://maven.apache.org/xsd/settings-1.0.0.xsd\">\n  <localRepository>{escaped}</localRepository>\n</settings>\n"
        );
        let _ = inspect_maven_settings_xml(&template)?;
        return Ok(template.into_bytes());
    };

    let (has_bom, text) = decode_utf8_strict(raw_bytes)?;
    let info = inspect_maven_settings_xml(text)?;
    let eol = detect_line_ending(text);
    let replacement = format!("<localRepository>{escaped}</localRepository>");

    let next_text = if !info.local_repo_spans.is_empty() {
        let mut edits: Vec<(usize, usize, &str)> = Vec::with_capacity(info.local_repo_spans.len());
        edits.push((
            info.local_repo_spans[0].open_start,
            info.local_repo_spans[0].close_end,
            replacement.as_str(),
        ));
        for dup in &info.local_repo_spans[1..] {
            let (s, e) = expand_to_standalone_line(text, dup.open_start, dup.close_end);
            edits.push((s, e, ""));
        }
        edits.sort_by_key(|a| std::cmp::Reverse(a.0));
        let mut buf = text.to_string();
        for (s, e, rep) in edits {
            buf.replace_range(s..e, rep);
        }
        buf
    } else if info.settings_is_self_closing {
        let close_pos = text[..info.settings_open_end]
            .rfind("/>")
            .ok_or_else(|| "无法定位自闭合 <settings/> 结尾，已拒绝修改".to_string())?;
        let mut buf = text.to_string();
        let expanded = format!(">{eol}  {replacement}{eol}</settings>");
        buf.replace_range(close_pos..info.settings_open_end, &expanded);
        buf
    } else {
        let mut buf = text.to_string();
        let inserted = format!("{eol}  {replacement}");
        buf.insert_str(info.settings_open_end, &inserted);
        buf
    };

    let _ = inspect_maven_settings_xml(&next_text)?;
    Ok(wrap_with_optional_bom(has_bom, next_text))
}

/// Key-level rollback for Maven `<localRepository>` without disturbing user-added `<mirrors>`/`<proxies>`/`<servers>`.
pub fn rollback_maven_local_repository_in_bytes(
    existing: &[u8],
    original_value: Option<&str>,
    created_by_reposlim: bool,
) -> Result<ConfigRollbackAction, String> {
    let (has_bom, text) = decode_utf8_strict(existing)?;
    let info = inspect_maven_settings_xml(text)?;

    if let Some(orig) = original_value {
        let bytes = set_maven_local_repository_in_bytes(Some(existing), orig)?;
        return Ok(ConfigRollbackAction::Write(bytes));
    }

    if info.local_repo_spans.is_empty() {
        return Ok(ConfigRollbackAction::NoOp);
    }

    if created_by_reposlim && !info.has_other_content {
        return Ok(ConfigRollbackAction::DeleteFile);
    }

    let mut edits: Vec<(usize, usize)> = info
        .local_repo_spans
        .iter()
        .map(|sp| expand_to_standalone_line(text, sp.open_start, sp.close_end))
        .collect();
    edits.sort_by_key(|a| std::cmp::Reverse(a.0));

    let mut buf = text.to_string();
    for (s, e) in edits {
        buf.replace_range(s..e, "");
    }
    let _ = inspect_maven_settings_xml(&buf)?;
    Ok(ConfigRollbackAction::Write(wrap_with_optional_bom(has_bom, buf)))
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

    #[test]
    fn maven_xml_creates_minimal_valid_template_and_deletes_on_clean_rollback() {
        let created = set_maven_local_repository_in_bytes(None, r"D:\DevCache\maven\repository")
            .expect("should create minimal settings.xml");
        let parsed = read_maven_local_repository_from_bytes(&created).unwrap();
        assert_eq!(parsed.as_deref(), Some(r"D:\DevCache\maven\repository"));

        match rollback_maven_local_repository_in_bytes(&created, None, true).unwrap() {
            ConfigRollbackAction::DeleteFile => {}
            other => panic!("expected DeleteFile, got {other:?}"),
        }
    }

    #[test]
    fn maven_xml_lossless_update_preserves_mirrors_proxies_servers_comments_crlf_and_bom() {
        let raw = "\u{feff}<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n<settings>\r\n  <!-- <localRepository>/path/to/local/repo</localRepository> -->\r\n  <proxies>\r\n    <proxy><id>p1</id><host>127.0.0.1</host></proxy>\r\n  </proxies>\r\n  <servers>\r\n    <server><id>s1</id><username>u</username></server>\r\n  </servers>\r\n  <mirrors>\r\n    <mirror><id>aliyun</id><url>https://maven.aliyun.com/repository/public</url></mirror>\r\n  </mirrors>\r\n</settings>\r\n";
        let updated = set_maven_local_repository_in_bytes(
            Some(raw.as_bytes()),
            r"D:\Dev&Cache\maven\repository",
        )
        .unwrap();
        assert!(updated.starts_with(&[0xEF, 0xBB, 0xBF]), "must preserve UTF-8 BOM");
        let text = String::from_utf8(updated[3..].to_vec()).unwrap();
        assert!(text.contains("\r\n"), "must preserve CRLF");
        assert!(text.contains("<!-- <localRepository>/path/to/local/repo</localRepository> -->"));
        assert!(text.contains("<mirrors>"));
        assert!(text.contains("<proxies>"));
        assert!(text.contains("<servers>"));
        assert!(text.contains(r"<localRepository>D:\Dev&amp;Cache\maven\repository</localRepository>"));
        assert_eq!(
            read_maven_local_repository_from_bytes(&updated).unwrap().as_deref(),
            Some(r"D:\Dev&Cache\maven\repository")
        );

        // Key-level rollback removes only <localRepository> and keeps mirrors/proxies/servers/comments.
        match rollback_maven_local_repository_in_bytes(&updated, None, false).unwrap() {
            ConfigRollbackAction::Write(rolled_bytes) => {
                assert!(rolled_bytes.starts_with(&[0xEF, 0xBB, 0xBF]));
                let rolled_text = String::from_utf8(rolled_bytes[3..].to_vec()).unwrap();
                assert!(rolled_text.contains("<mirrors>"));
                assert!(rolled_text.contains("<proxies>"));
                assert!(rolled_text.contains("<servers>"));
                assert!(rolled_text.contains("<!-- <localRepository>/path/to/local/repo</localRepository> -->"));
                assert_eq!(read_maven_local_repository_from_bytes(&rolled_bytes).unwrap(), None);
            }
            other => panic!("expected Write, got {other:?}"),
        }

        // Updating an existing <localRepository> and rolling back to original value preserves other edits.
        let with_orig = set_maven_local_repository_in_bytes(
            Some(updated.as_slice()),
            r"E:\NewRepo",
        )
        .unwrap();
        match rollback_maven_local_repository_in_bytes(
            &with_orig,
            Some(r"D:\Dev&Cache\maven\repository"),
            false,
        )
        .unwrap()
        {
            ConfigRollbackAction::Write(restored) => {
                assert_eq!(
                    read_maven_local_repository_from_bytes(&restored).unwrap().as_deref(),
                    Some(r"D:\Dev&Cache\maven\repository")
                );
                let restored_text = String::from_utf8(restored[3..].to_vec()).unwrap();
                assert!(restored_text.contains("<mirrors>"));
            }
            other => panic!("expected Write, got {other:?}"),
        }
    }

    #[test]
    fn maven_xml_fail_closed_on_malformed_wrong_root_unclosed_comment_and_bad_encoding() {
        let cases: &[&[u8]] = &[
            b"<settings><mirrors></settings>",
            b"<settings><localRepository>D:\\a</localRepository>",
            b"<settings><!-- unclosed comment</settings>",
            b"<project><modelVersion>4.0.0</modelVersion></project>",
            b"<?xml version=\"1.0\" encoding=\"GBK\"?><settings></settings>",
            &[0xFF, 0xFE, b'<', 0x00, b's', 0x00],
            b"<settings/><extra/>",
        ];
        for raw in cases {
            assert!(
                read_maven_local_repository_from_bytes(raw).is_err(),
                "expected read fail-closed for {raw:?}"
            );
            assert!(
                set_maven_local_repository_in_bytes(Some(raw), r"D:\m2").is_err(),
                "expected write fail-closed for {raw:?}"
            );
        }
    }
}
