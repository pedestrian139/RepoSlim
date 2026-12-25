//! Pure zero-`unsafe` RFC/MS-XCA compatible NTFS LZNT1 compression unit decoder
//! (plus deterministic encoder helper for unit and property-based roundtrip tests).

use std::fmt;

pub const LZNT1_MAX_COMPRESSION_UNIT: u16 = 8;
pub const LZNT1_MAX_CU_BYTES: usize = 16 * 1024 * 1024;
pub const LZNT1_CHUNK_MAX_UNCOMPRESSED: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lznt1Error {
    CorruptedLznt1(&'static str),
    UnsupportedCompressionUnit { compression_unit: u16, cu_bytes: u64 },
}

impl fmt::Display for Lznt1Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CorruptedLznt1(reason) => write!(f, "LZNT1 压缩数据损坏：{reason}"),
            Self::UnsupportedCompressionUnit {
                compression_unit,
                cu_bytes,
            } => write!(
                f,
                "不支持的 NTFS 压缩单元配置（compression_unit={compression_unit}，单元字节数={cu_bytes}）"
            ),
        }
    }
}

impl std::error::Error for Lznt1Error {}

/// Validates an NTFS non-resident `$DATA` `compression_unit` shift value.
///
/// Returns `Ok(None)` when `compression_unit == 0` (treat as uncompressed).
/// Rejects `compression_unit > 8` or unit sizes exceeding `16 MiB` to block OOM bombs.
pub fn validate_compression_unit(
    compression_unit: u16,
    bytes_per_cluster: u32,
) -> Result<Option<(u64, usize)>, Lznt1Error> {
    if compression_unit == 0 {
        return Ok(None);
    }
    if compression_unit > LZNT1_MAX_COMPRESSION_UNIT {
        return Err(Lznt1Error::UnsupportedCompressionUnit {
            compression_unit,
            cu_bytes: 0,
        });
    }
    let cu_clusters = 1u64
        .checked_shl(u32::from(compression_unit))
        .ok_or(Lznt1Error::UnsupportedCompressionUnit {
            compression_unit,
            cu_bytes: 0,
        })?;
    let cu_bytes_u64 = cu_clusters
        .checked_mul(u64::from(bytes_per_cluster))
        .ok_or(Lznt1Error::UnsupportedCompressionUnit {
            compression_unit,
            cu_bytes: u64::MAX,
        })?;
    if cu_bytes_u64 == 0 || cu_bytes_u64 > LZNT1_MAX_CU_BYTES as u64 {
        return Err(Lznt1Error::UnsupportedCompressionUnit {
            compression_unit,
            cu_bytes: cu_bytes_u64,
        });
    }
    let cu_bytes = usize::try_from(cu_bytes_u64).map_err(|_| {
        Lznt1Error::UnsupportedCompressionUnit {
            compression_unit,
            cu_bytes: cu_bytes_u64,
        }
    })?;
    Ok(Some((cu_clusters, cu_bytes)))
}

#[inline]
fn lznt1_split_bits(pos: usize) -> (u32, u32) {
    debug_assert!((1..=LZNT1_CHUNK_MAX_UNCOMPRESSED).contains(&pos));
    // pos=1..=16 => 4 offset bits; 17..=32 => 5; ...; 2049..=4096 => 12.
    let offset_bits = (usize::BITS - (pos - 1).leading_zeros()).clamp(4, 12);
    (offset_bits, 16 - offset_bits)
}

/// Decodes a single NTFS LZNT1 compression unit (capped strictly at `cu_bytes`).
///
/// Guarantees:
/// - Zero `unsafe`.
/// - Zero panics on arbitrary malformed input.
/// - Per-chunk output strictly capped at 4096 bytes.
/// - Overlapping RLE copies (`displacement < length`) performed byte-by-byte.
pub fn decompress_lznt1_unit(compressed: &[u8], cu_bytes: usize) -> Result<Vec<u8>, Lznt1Error> {
    if cu_bytes > LZNT1_MAX_CU_BYTES {
        return Err(Lznt1Error::UnsupportedCompressionUnit {
            compression_unit: 0,
            cu_bytes: cu_bytes as u64,
        });
    }
    if cu_bytes == 0 || compressed.is_empty() {
        return Ok(Vec::new());
    }

    let mut out = Vec::with_capacity(cu_bytes.min(compressed.len().saturating_mul(2)));
    let mut chunk_out = Vec::with_capacity(LZNT1_CHUNK_MAX_UNCOMPRESSED);
    let mut in_pos = 0usize;

    while in_pos < compressed.len() {
        if in_pos + 2 > compressed.len() {
            if compressed[in_pos] == 0 {
                break;
            }
            return Err(Lznt1Error::CorruptedLznt1("截断的块头"));
        }

        let header = u16::from_le_bytes([compressed[in_pos], compressed[in_pos + 1]]);
        in_pos += 2;

        // Check end-of-unit terminator BEFORE checking `out.len() >= cu_bytes` so a trailing
        // 0x0000 after an exact `cu_bytes` CU terminates cleanly.
        if header == 0x0000 {
            break;
        }
        if (header & 0x7000) != 0x3000 {
            return Err(Lznt1Error::CorruptedLznt1("无效的 LZNT1 块签名"));
        }

        let chunk_len = usize::from(header & 0x0FFF) + 1;
        let is_compressed = (header & 0x8000) != 0;

        let chunk_end = in_pos
            .checked_add(chunk_len)
            .ok_or(Lznt1Error::CorruptedLznt1("块长度溢出"))?;
        if chunk_end > compressed.len() {
            return Err(Lznt1Error::CorruptedLznt1("压缩块数据被截断"));
        }
        let chunk_in = &compressed[in_pos..chunk_end];
        in_pos = chunk_end;

        if out.len() >= cu_bytes {
            return Err(Lznt1Error::CorruptedLznt1("解压输出超出压缩单元上限"));
        }

        if !is_compressed {
            let new_len = out
                .len()
                .checked_add(chunk_in.len())
                .ok_or(Lznt1Error::CorruptedLznt1("输出长度溢出"))?;
            if new_len > cu_bytes {
                return Err(Lznt1Error::CorruptedLznt1("未压缩块超出压缩单元上限"));
            }
            out.extend_from_slice(chunk_in);
            continue;
        }

        chunk_out.clear();
        let mut c_pos = 0usize;
        while c_pos < chunk_in.len() {
            let tag = chunk_in[c_pos];
            c_pos += 1;

            for bit in 0..8u8 {
                if c_pos >= chunk_in.len() {
                    break;
                }
                if (tag & (1u8 << bit)) == 0 {
                    if chunk_out.len() >= LZNT1_CHUNK_MAX_UNCOMPRESSED {
                        return Err(Lznt1Error::CorruptedLznt1("压缩块字面量超出 4096 字节上限"));
                    }
                    chunk_out.push(chunk_in[c_pos]);
                    c_pos += 1;
                } else {
                    if c_pos + 2 > chunk_in.len() {
                        return Err(Lznt1Error::CorruptedLznt1("复制令牌被截断"));
                    }
                    let token = u16::from_le_bytes([chunk_in[c_pos], chunk_in[c_pos + 1]]);
                    c_pos += 2;

                    let pos = chunk_out.len();
                    if pos == 0 || pos >= LZNT1_CHUNK_MAX_UNCOMPRESSED {
                        return Err(Lznt1Error::CorruptedLznt1("复制令牌位置非法"));
                    }
                    let (offset_bits, length_bits) = lznt1_split_bits(pos);
                    debug_assert_eq!(offset_bits + length_bits, 16);
                    let length_mask = (1u16 << length_bits) - 1;
                    let length = usize::from(token & length_mask) + 3;
                    let displacement = usize::from(token >> length_bits) + 1;

                    if displacement > pos {
                        return Err(Lznt1Error::CorruptedLznt1("复制回溯偏移越界"));
                    }
                    let target_len = pos
                        .checked_add(length)
                        .ok_or(Lznt1Error::CorruptedLznt1("复制目标长度溢出"))?;
                    if target_len > LZNT1_CHUNK_MAX_UNCOMPRESSED {
                        return Err(Lznt1Error::CorruptedLznt1("复制输出超出 4096 字节上限"));
                    }

                    // Mandatory byte-by-byte loop for overlapping RLE (displacement < length).
                    for _ in 0..length {
                        let b = chunk_out[chunk_out.len() - displacement];
                        chunk_out.push(b);
                    }
                }
            }
        }

        let new_len = out
            .len()
            .checked_add(chunk_out.len())
            .ok_or(Lznt1Error::CorruptedLznt1("输出长度溢出"))?;
        if new_len > cu_bytes {
            return Err(Lznt1Error::CorruptedLznt1("压缩单元输出超出声明上限"));
        }
        out.extend_from_slice(&chunk_out);
    }

    Ok(out)
}

/// Deterministic pure-Rust LZNT1 compressor (MS-XCA / NTFS format) used by synthetic
/// fixtures and property-based roundtrip verification.
pub fn compress_lznt1_unit(plain: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in plain.chunks(LZNT1_CHUNK_MAX_UNCOMPRESSED) {
        let mut encoded = Vec::with_capacity(chunk.len());
        let mut pos = 0usize;

        while pos < chunk.len() {
            let tag_idx = encoded.len();
            encoded.push(0u8);
            let mut tag = 0u8;

            for bit in 0..8u8 {
                if pos >= chunk.len() {
                    break;
                }
                let mut best_len = 0usize;
                let mut best_disp = 0usize;

                if pos > 0 && pos + 3 <= chunk.len() {
                    let (_offset_bits, length_bits) = lznt1_split_bits(pos);
                    let max_match = ((1usize << length_bits) + 2).min(chunk.len() - pos);
                    let max_disp = pos.min(LZNT1_CHUNK_MAX_UNCOMPRESSED);

                    // Prefer shortest displacement when tied to exercise overlapping RLE too.
                    for disp in 1..=max_disp {
                        let mut mlen = 0usize;
                        while mlen < max_match && chunk[pos + mlen] == chunk[pos + mlen - disp] {
                            mlen += 1;
                        }
                        if mlen >= 3 && mlen > best_len {
                            best_len = mlen;
                            best_disp = disp;
                            if best_len == max_match {
                                break;
                            }
                        }
                    }
                }

                if best_len >= 3 {
                    let (_offset_bits, length_bits) = lznt1_split_bits(pos);
                    let token = (((best_disp - 1) as u16) << length_bits)
                        | ((best_len - 3) as u16);
                    tag |= 1u8 << bit;
                    encoded.extend_from_slice(&token.to_le_bytes());
                    pos += best_len;
                } else {
                    encoded.push(chunk[pos]);
                    pos += 1;
                }
            }

            encoded[tag_idx] = tag;
        }

        if encoded.len() < chunk.len() && encoded.len() <= LZNT1_CHUNK_MAX_UNCOMPRESSED {
            let header = 0xB000u16 | ((encoded.len() - 1) as u16);
            out.extend_from_slice(&header.to_le_bytes());
            out.extend_from_slice(&encoded);
        } else {
            let header = 0x3000u16 | ((chunk.len() - 1) as u16);
            out.extend_from_slice(&header.to_le_bytes());
            out.extend_from_slice(chunk);
        }
    }

    out.extend_from_slice(&0x0000u16.to_le_bytes());
    out
}
