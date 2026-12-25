//! Windows `$Recycle.Bin` `$I` (v1 Vista/7/8 and v2 Win10/11) metadata parser
//! and `$I`/`$R` pairing key classifier shared by NTFS and exFAT recovery engines.

use crate::recovery::ntfs::mft::ntfs_filetime_to_unix_ms;

const DOLLAR_I_V1_HEADER_LEN: usize = 24;
const DOLLAR_I_V1_FIXED_PATH_BYTES: usize = 520; // 260 UTF-16LE code units
const DOLLAR_I_V2_HEADER_LEN: usize = 28;
const MAX_RECYCLE_PATH_CHARS: usize = 32_768;

/// Metadata extracted from a `$Recycle.Bin` `$I<id>` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecycleBinMeta {
    pub original_path: String,
    pub original_size: u64,
    pub deleted_at_ms: Option<i64>,
}

/// Distinguishes `$I` metadata files from `$R` payload files/directories.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecycleEntryKind {
    Index,
    Payload,
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    let mut arr = [0u8; 8];
    arr.copy_from_slice(&buf[off..off + 8]);
    u64::from_le_bytes(arr)
}

fn decode_utf16le_nul_terminated(bytes: &[u8]) -> String {
    let mut units = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.as_chunks::<2>().0 {
        let u = u16::from_le_bytes([chunk[0], chunk[1]]);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    String::from_utf16_lossy(&units)
}

/// Parses a Windows `$Recycle.Bin` `$I` metadata payload (v1 or v2) with strict bounds checks.
pub fn parse_dollar_i(data: &[u8]) -> Option<RecycleBinMeta> {
    if data.len() < DOLLAR_I_V1_HEADER_LEN {
        return None;
    }
    let version = read_u64_le(data, 0);
    let original_size = read_u64_le(data, 8);
    let deleted_ft = read_u64_le(data, 16);
    let deleted_at_ms = ntfs_filetime_to_unix_ms(deleted_ft);

    let original_path = match version {
        1 => {
            if data.len() < DOLLAR_I_V1_HEADER_LEN + DOLLAR_I_V1_FIXED_PATH_BYTES {
                return None;
            }
            let path_bytes =
                &data[DOLLAR_I_V1_HEADER_LEN..DOLLAR_I_V1_HEADER_LEN + DOLLAR_I_V1_FIXED_PATH_BYTES];
            decode_utf16le_nul_terminated(path_bytes)
        }
        2 => {
            if data.len() < DOLLAR_I_V2_HEADER_LEN {
                return None;
            }
            let char_count = usize::try_from(read_u32_le(data, 24)).ok()?;
            if char_count == 0 || char_count > MAX_RECYCLE_PATH_CHARS {
                return None;
            }
            let byte_len = char_count.checked_mul(2)?;
            let end = DOLLAR_I_V2_HEADER_LEN.checked_add(byte_len)?;
            if end > data.len() {
                return None;
            }
            decode_utf16le_nul_terminated(&data[DOLLAR_I_V2_HEADER_LEN..end])
        }
        _ => return None,
    };

    let trimmed = original_path.trim().to_string();
    if trimmed.is_empty() {
        return None;
    }
    Some(RecycleBinMeta {
        original_path: trimmed,
        original_size,
        deleted_at_ms,
    })
}

/// Classifies a filename as `$I<suffix>` or `$R<suffix>` (case-insensitive) and returns
/// the lowercased pairing suffix key. Works identically for deleted files and directories.
pub fn classify_recycle_name(name: &str) -> Option<(RecycleEntryKind, String)> {
    let bytes = name.as_bytes();
    if bytes.len() < 3 || bytes[0] != b'$' {
        return None;
    }
    let kind = match bytes[1] {
        b'I' | b'i' => RecycleEntryKind::Index,
        b'R' | b'r' => RecycleEntryKind::Payload,
        _ => return None,
    };
    let suffix = &name[2..];
    if suffix.is_empty() {
        return None;
    }
    Some((kind, suffix.to_lowercase()))
}
