//! Pure cross-platform export path sanitization and strict preview whitelist decoding.

use serde::{Deserialize, Serialize};

use crate::rules::strip_verbatim_prefix_str;

pub const MAX_EXPORT_SEGMENT_UTF16_UNITS: usize = 200;
/// Leaves headroom for collision suffixes (`_9999`) under macOS APFS / Linux `NAME_MAX = 255`.
pub const MAX_EXPORT_SEGMENT_UTF8_BYTES: usize = 240;
pub const MAX_TEXT_PREVIEW_BYTES: usize = 64 * 1024;
pub const MAX_HEX_PREVIEW_BYTES: usize = 4 * 1024;
pub const MAX_IMAGE_PREVIEW_BYTES: usize = 8 * 1024 * 1024;

const FALLBACK_NAME: &str = "_unnamed";

const RESERVED_DEVICE_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

const BLOCKED_PREVIEW_EXTENSIONS: &[&str] = &[
    "svg", "svgz", "html", "htm", "xhtml", "mhtml", "mht", "pdf", "js", "mjs", "cjs", "hta",
    "vbs", "ps1", "bat", "cmd",
];

/// Returns `true` if `name` resolves to a Windows reserved device name (e.g., `CON`, `NUL.txt`,
/// `COM1.foo.bar`, `LPT9  `).
pub fn is_windows_reserved_device_name(name: &str) -> bool {
    let trimmed = name.trim_end_matches(['.', ' ']);
    if trimmed.is_empty() {
        return false;
    }
    let stem = trimmed.split('.').next().unwrap_or(trimmed).trim_end_matches(' ');
    RESERVED_DEVICE_NAMES
        .iter()
        .any(|reserved| stem.eq_ignore_ascii_case(reserved))
}

fn is_disallowed_filename_char(ch: char) -> bool {
    let code = ch as u32;
    code < 0x20
        || code == 0x7F
        || matches!(ch, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
        // C1 controls
        || (0x80..=0x9F).contains(&code)
        // Unicode non-characters
        || (0xFDD0..=0xFDEF).contains(&code)
        || (code & 0xFFFF) == 0xFFFE
        || (code & 0xFFFF) == 0xFFFF
        // Bidi Trojan override controls & BOM
        || (0x202A..=0x202E).contains(&code)
        || (0x2066..=0x2069).contains(&code)
        || code == 0xFEFF
        // Planes 2..16 (rejects unassigned code points like U+2EE5E on macOS APFS)
        || code >= 0x20000
}

fn truncate_segment_preserve_ext(s: &str, max_utf16: usize, max_utf8: usize) -> String {
    let current_utf16: usize = s.encode_utf16().count();
    if current_utf16 <= max_utf16 && s.len() <= max_utf8 {
        return s.to_string();
    }

    // Attempt to preserve a reasonably short extension (<= 16 UTF-16 units and <= 32 UTF-8 bytes).
    if let Some(dot_idx) = s.rfind('.') {
        if dot_idx > 0 {
            let ext = &s[dot_idx..];
            let ext_units = ext.encode_utf16().count();
            let ext_bytes = ext.len();
            if (2..=16).contains(&ext_units)
                && ext_bytes <= 32
                && ext_units < max_utf16
                && ext_bytes < max_utf8
            {
                let stem_utf16_budget = max_utf16 - ext_units;
                let stem_utf8_budget = max_utf8 - ext_bytes;
                let mut stem = String::new();
                let mut used_utf16 = 0usize;
                let mut used_utf8 = 0usize;
                for ch in s[..dot_idx].chars() {
                    let u16_len = ch.len_utf16();
                    let u8_len = ch.len_utf8();
                    if used_utf16 + u16_len > stem_utf16_budget
                        || used_utf8 + u8_len > stem_utf8_budget
                    {
                        break;
                    }
                    stem.push(ch);
                    used_utf16 += u16_len;
                    used_utf8 += u8_len;
                }
                if !stem.is_empty() {
                    return format!("{stem}{ext}");
                }
            }
        }
    }

    let mut out = String::new();
    let mut used_utf16 = 0usize;
    let mut used_utf8 = 0usize;
    for ch in s.chars() {
        let u16_len = ch.len_utf16();
        let u8_len = ch.len_utf8();
        if used_utf16 + u16_len > max_utf16 || used_utf8 + u8_len > max_utf8 {
            break;
        }
        out.push(ch);
        used_utf16 += u16_len;
        used_utf8 += u8_len;
    }
    out
}

/// Sanitizes a single path segment for safe cross-platform export (Windows + macOS).
///
/// Guarantees:
/// - No control chars or illegal Windows characters (including `:` ADS separator, `/`, `\`).
/// - Never `.` or `..` or empty.
/// - No trailing `.` or ASCII space.
/// - Never a Windows reserved device name (`CON`, `NUL.txt`, `COM1`..`COM9`, `LPT1`..`LPT9`).
/// - Length capped at [`MAX_EXPORT_SEGMENT_UTF16_UNITS`] UTF-16 code units AND
///   [`MAX_EXPORT_SEGMENT_UTF8_BYTES`] UTF-8 bytes.
pub fn sanitize_filename_segment(raw: &str) -> String {
    let replaced: String = raw
        .chars()
        .map(|ch| if is_disallowed_filename_char(ch) { '_' } else { ch })
        .collect();

    let mut cleaned = replaced.trim_end_matches(['.', ' ']).to_string();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        return FALLBACK_NAME.to_string();
    }

    if is_windows_reserved_device_name(&cleaned) {
        cleaned.insert(0, '_');
    }

    let truncated = truncate_segment_preserve_ext(
        &cleaned,
        MAX_EXPORT_SEGMENT_UTF16_UNITS,
        MAX_EXPORT_SEGMENT_UTF8_BYTES,
    );
    let mut final_name = truncated.trim_end_matches(['.', ' ']).to_string();
    if final_name.is_empty() || final_name == "." || final_name == ".." {
        return FALLBACK_NAME.to_string();
    }
    if is_windows_reserved_device_name(&final_name) {
        final_name.insert(0, '_');
        if final_name.encode_utf16().count() > MAX_EXPORT_SEGMENT_UTF16_UNITS
            || final_name.len() > MAX_EXPORT_SEGMENT_UTF8_BYTES
        {
            final_name = truncate_segment_preserve_ext(
                &final_name,
                MAX_EXPORT_SEGMENT_UTF16_UNITS,
                MAX_EXPORT_SEGMENT_UTF8_BYTES,
            );
            final_name = final_name.trim_end_matches(['.', ' ']).to_string();
            if final_name.is_empty() || final_name == "." || final_name == ".." {
                return FALLBACK_NAME.to_string();
            }
        }
    }
    final_name
}

/// Deterministic ASCII-only fallback used when the host filesystem (e.g. macOS APFS Unicode 9.0
/// validation) rejects a BMP/Plane 1 code point with `EILSEQ`.
pub fn sanitize_ascii_fallback_segment(seg: &str) -> String {
    let mut out = String::with_capacity(seg.len());
    for ch in seg.chars() {
        if ch.is_ascii() {
            out.push(ch);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut out, "_u{:04x}", ch as u32);
        }
    }
    sanitize_filename_segment(&out)
}

fn strip_leading_root_prefix(raw: &str) -> &str {
    let mut s = raw.trim();
    // Strip repeated drive / UNC / device prefixes before splitting segments.
    loop {
        if let Some(rest) = s.strip_prefix(r"\\.\").or_else(|| s.strip_prefix("//./")) {
            s = rest;
            continue;
        }
        if let Some(rest) = s.strip_prefix(r"\??\").or_else(|| s.strip_prefix("/??/")) {
            s = rest;
            continue;
        }
        if let Some(rest) = s.strip_prefix(r"\\?\").or_else(|| s.strip_prefix("//?/")) {
            s = rest;
            continue;
        }
        let b = s.as_bytes();
        if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
            s = &s[2..];
            continue;
        }
        if b.len() >= 4 && b[..3].eq_ignore_ascii_case(b"UNC") && matches!(b[3], b'\\' | b'/') {
            s = &s[4..];
            continue;
        }
        break;
    }
    s
}

/// Converts an untrusted original path from recovered metadata into a safe list of
/// relative directory/file segments suitable for joining under a user-chosen export root.
pub fn sanitize_relative_export_path(raw: &str) -> Vec<String> {
    let unprefixed = strip_verbatim_prefix_str(raw);
    let body = strip_leading_root_prefix(&unprefixed);
    let mut segments = Vec::new();
    for part in body.split(['\\', '/']) {
        let trimmed = part.trim();
        if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
            continue;
        }
        // Reject segments that consist solely of dots/spaces (e.g. `...` or ` . `).
        if trimmed.chars().all(|c| c == '.' || c == ' ') {
            continue;
        }
        segments.push(sanitize_filename_segment(trimmed));
    }
    if segments.is_empty() {
        vec![FALLBACK_NAME.to_string()]
    } else {
        segments
    }
}

/// Requested preview representation mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreviewMode {
    Auto,
    Text,
    Hex,
    Image,
}

/// Strictly typed preview payload preventing XSS under WebView2 (`csp: null`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreviewPayload {
    Text { text: String, truncated: bool },
    Hex { bytes: Vec<u8>, truncated: bool },
    RasterImage { mime: &'static str, bytes: Vec<u8> },
    Blocked { reason: String },
}

/// Validates raster image magic bytes strictly for the safe whitelist.
pub fn detect_raster_image_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() >= 8 && bytes[..8] == [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A] {
        return Some("image/png");
    }
    if bytes.len() >= 3 && bytes[..3] == [0xFF, 0xD8, 0xFF] {
        return Some("image/jpeg");
    }
    if bytes.len() >= 6 && (&bytes[..6] == b"GIF87a" || &bytes[..6] == b"GIF89a") {
        return Some("image/gif");
    }
    if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    if bytes.len() >= 14 && &bytes[..2] == b"BM" {
        return Some("image/bmp");
    }
    None
}

/// Returns the blocked extension name if `file_name` is an active/scriptable/PDF format
/// that must never be previewed in WebView2.
pub fn is_blocked_preview_extension(file_name: &str) -> Option<&'static str> {
    let trimmed = file_name.trim_end_matches(['.', ' ']);
    let (_, ext) = trimmed.rsplit_once('.')?;
    BLOCKED_PREVIEW_EXTENSIONS
        .iter()
        .copied()
        .find(|b| ext.eq_ignore_ascii_case(b))
}

fn has_blocked_extension(file_name: &str) -> Option<&'static str> {
    is_blocked_preview_extension(file_name)
}

fn decode_prefix_for_sniff(data: &[u8]) -> String {
    let sample_len = data.len().min(512);
    let slice = &data[..sample_len];
    if slice.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(&slice[3..]).into_owned();
    }
    if slice.starts_with(&[0xFF, 0xFE]) && slice.len() >= 4 {
        let units: Vec<u16> = slice[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if slice.starts_with(&[0xFE, 0xFF]) && slice.len() >= 4 {
        let units: Vec<u16> = slice[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    String::from_utf8_lossy(slice).into_owned()
}

fn sniff_blocked_active_content(data: &[u8]) -> Option<&'static str> {
    let head = decode_prefix_for_sniff(data);
    let trimmed = head.trim_start();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("<svg") {
        return Some("SVG 矢量内容可能包含可执行脚本");
    }
    if lower.starts_with("<!doctype html") || lower.starts_with("<html") {
        return Some("HTML 文档可能包含可执行脚本");
    }
    if lower.starts_with("<script") {
        return Some("脚本内容禁止在应用内预览");
    }
    if lower.starts_with("%pdf-") {
        return Some("PDF 文档禁止在应用内预览");
    }
    // Catch XML-prolog-prefixed SVGs (`<?xml ...?><svg`).
    if lower.starts_with("<?xml") && lower.contains("<svg") {
        return Some("XML/SVG 矢量内容可能包含可执行脚本");
    }
    None
}

fn decode_text_safe(data: &[u8], total_file_size: u64) -> Option<(String, bool)> {
    let truncated = total_file_size > data.len() as u64 || data.len() > MAX_TEXT_PREVIEW_BYTES;
    let slice = &data[..data.len().min(MAX_TEXT_PREVIEW_BYTES)];
    if slice.starts_with(&[0xEF, 0xBB, 0xBF]) {
        let body = &slice[3..];
        if body.contains(&0) {
            return None;
        }
        return Some((String::from_utf8_lossy(body).into_owned(), truncated));
    }
    if slice.starts_with(&[0xFF, 0xFE]) {
        let body = &slice[2..];
        let units: Vec<u16> = body
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return Some((String::from_utf16_lossy(&units), truncated));
    }
    if slice.starts_with(&[0xFE, 0xFF]) {
        let body = &slice[2..];
        let units: Vec<u16> = body
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return Some((String::from_utf16_lossy(&units), truncated));
    }
    // Reject likely binary blobs containing NUL bytes.
    if slice.contains(&0) {
        return None;
    }
    Some((String::from_utf8_lossy(slice).into_owned(), truncated))
}

fn build_hex_preview(data: &[u8], total_file_size: u64) -> PreviewPayload {
    let cap = data.len().min(MAX_HEX_PREVIEW_BYTES);
    let truncated = total_file_size > cap as u64;
    PreviewPayload::Hex {
        bytes: data[..cap].to_vec(),
        truncated,
    }
}

/// Validates and builds a safe preview payload strictly honoring the XSS-hardened whitelist.
///
/// Active/scriptable formats (`SVG`, `HTML`, `MHTML`, `PDF`, scripts) are hard-blocked by both
/// extension and content magic sniffing regardless of requested `mode`.
pub fn build_safe_preview(
    file_name: &str,
    data: &[u8],
    total_file_size: u64,
    mode: PreviewMode,
) -> PreviewPayload {
    if let Some(ext) = has_blocked_extension(file_name) {
        return PreviewPayload::Blocked {
            reason: format!("出于安全考虑，禁止在应用内预览 .{ext} 文件（仍可安全导出）"),
        };
    }
    if let Some(reason) = sniff_blocked_active_content(data) {
        return PreviewPayload::Blocked {
            reason: format!("{reason}（仍可安全导出）"),
        };
    }

    match mode {
        PreviewMode::Hex => build_hex_preview(data, total_file_size),
        PreviewMode::Image => {
            if total_file_size > MAX_IMAGE_PREVIEW_BYTES as u64
                || data.len() > MAX_IMAGE_PREVIEW_BYTES
            {
                return PreviewPayload::Blocked {
                    reason: format!(
                        "图片超过 {} MiB 安全预览上限（仍可安全导出）",
                        MAX_IMAGE_PREVIEW_BYTES / (1024 * 1024)
                    ),
                };
            }
            match detect_raster_image_mime(data) {
                Some(mime) => PreviewPayload::RasterImage {
                    mime,
                    bytes: data.to_vec(),
                },
                None => PreviewPayload::Blocked {
                    reason: "文件头未通过 PNG/JPEG/GIF/WebP/BMP 光栅图像魔数校验".to_string(),
                },
            }
        }
        PreviewMode::Text => match decode_text_safe(data, total_file_size) {
            Some((text, truncated)) => PreviewPayload::Text { text, truncated },
            None => PreviewPayload::Blocked {
                reason: "检测到二进制内容，无法作为纯文本预览，请切换 Hex 视图".to_string(),
            },
        },
        PreviewMode::Auto => {
            if let Some(mime) = detect_raster_image_mime(data) {
                if total_file_size <= MAX_IMAGE_PREVIEW_BYTES as u64
                    && data.len() <= MAX_IMAGE_PREVIEW_BYTES
                {
                    return PreviewPayload::RasterImage {
                        mime,
                        bytes: data.to_vec(),
                    };
                }
            }
            if let Some((text, truncated)) = decode_text_safe(data, total_file_size) {
                PreviewPayload::Text { text, truncated }
            } else {
                build_hex_preview(data, total_file_size)
            }
        }
    }
}
