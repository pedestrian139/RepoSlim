//! Strictly read-only Fixed & Dynamic VHDX (`vhdxfile`) virtual disk reader.
//! Pure Rust CRC32C (Castagnoli), dual Header / Region Table selection, tolerant dirty-log
//! verification, interleaved BAT addressing, and hard rejection of differencing (`HasParent`).

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::ops::Range;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::recovery::reader::{ReadFault, VolumeReader};
use crate::rules::{is_symlink_or_reparse, to_fs_path};

pub const VHDX_FILE_SIGNATURE: &[u8; 8] = b"vhdxfile";
pub const VHDX_HEADER_SIGNATURE: &[u8; 4] = b"head";
pub const VHDX_REGION_SIGNATURE: &[u8; 4] = b"regi";
pub const VHDX_METADATA_SIGNATURE: &[u8; 8] = b"metadata";
pub const VHDX_LOG_ENTRY_SIGNATURE: &[u8; 4] = b"loge";

pub const VHDX_HEADER_1_OFFSET: u64 = 0x1_0000;
pub const VHDX_HEADER_2_OFFSET: u64 = 0x2_0000;
pub const VHDX_HEADER_SIZE: usize = 0x1000; // 4 KiB
pub const VHDX_REGION_TABLE_1_OFFSET: u64 = 0x3_0000;
pub const VHDX_REGION_TABLE_2_OFFSET: u64 = 0x4_0000;
pub const VHDX_REGION_TABLE_SIZE: usize = 0x1_0000; // 64 KiB
pub const VHDX_METADATA_TABLE_SIZE: usize = 0x1_0000; // 64 KiB
pub const VHDX_MIN_FILE_SIZE: u64 = 0x5_0000; // 320 KiB
pub const VHDX_MIN_REGION_OFFSET: u64 = 0x10_0000; // 1 MiB
pub const VHDX_ONE_MIB: u64 = 1024 * 1024;

pub const VHDX_MAX_REGION_ENTRIES: usize = 2047;
pub const VHDX_MAX_METADATA_ENTRIES: usize = 2047;
pub const VHDX_MAX_BAT_BYTES: u64 = 128 * 1024 * 1024;
pub const VHDX_MAX_METADATA_BYTES: u64 = 64 * 1024 * 1024;
pub const VHDX_MAX_LOG_SCAN_BYTES: u64 = 64 * 1024 * 1024;
pub const VHDX_MAX_LOG_ENTRY_BYTES: u32 = 1024 * 1024;
pub const VHDX_MIN_BLOCK_SIZE: u32 = 1024 * 1024;
pub const VHDX_MAX_BLOCK_SIZE: u32 = 256 * 1024 * 1024;

/// `[MS-VHDX]` BAT Region GUID: `2DC27766-F623-4200-9D64-115E9BFD4A08`.
pub const BAT_REGION_GUID: [u8; 16] = [
    0x66, 0x77, 0xC2, 0x2D, 0x23, 0xF6, 0x00, 0x42, 0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08,
];

/// `[MS-VHDX]` Metadata Region GUID: `8B7CA206-4790-4B9A-B8FE-575F050F886E`.
pub const METADATA_REGION_GUID: [u8; 16] = [
    0x06, 0xA2, 0x7C, 0x8B, 0x90, 0x47, 0x9A, 0x4B, 0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E,
];

/// `[MS-VHDX]` File Parameters GUID: `CAA16737-FA36-4D43-B3B6-33F0AA44E76B`.
pub const FILE_PARAMETERS_GUID: [u8; 16] = [
    0x37, 0x67, 0xA1, 0xCA, 0x36, 0xFA, 0x43, 0x4D, 0xB3, 0xB6, 0x33, 0xF0, 0xAA, 0x44, 0xE7, 0x6B,
];

/// `[MS-VHDX]` Virtual Disk Size GUID: `2FA54224-CD1B-4876-B211-5DBED83BF4B8`.
pub const VIRTUAL_DISK_SIZE_GUID: [u8; 16] = [
    0x24, 0x42, 0xA5, 0x2F, 0x1B, 0xCD, 0x76, 0x48, 0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4, 0xB8,
];

/// `[MS-VHDX]` Logical Sector Size GUID: `8141BF1D-A96F-4709-BA47-F233A8FAAB5F`.
pub const LOGICAL_SECTOR_SIZE_GUID: [u8; 16] = [
    0x1D, 0xBF, 0x41, 0x81, 0x6F, 0xA9, 0x09, 0x47, 0xBA, 0x47, 0xF2, 0x33, 0xA8, 0xFA, 0xAB, 0x5F,
];

const VHDX_FILE_PARAM_HAS_PARENT: u32 = 0x02;

const CRC32C_POLY_REVERSED: u32 = 0x82F6_3B78;

const CRC32C_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ CRC32C_POLY_REVERSED;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

/// Computes Castagnoli CRC-32C over `data` treating bytes in `skip` as zero.
pub fn crc32c_zeroing(data: &[u8], skip: Range<usize>) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for (idx, &byte) in data.iter().enumerate() {
        let b = if skip.contains(&idx) { 0 } else { byte };
        crc = CRC32C_TABLE[((crc ^ u32::from(b)) & 0xFF) as usize] ^ (crc >> 8);
    }
    !crc
}

/// Computes `[MS-VHDX]` ChunkRatio = `(2^23 * LogicalSectorSize) / BlockSize`.
pub fn vhdx_chunk_ratio(logical_sector_size: u32, block_size: u32) -> Option<u64> {
    if block_size == 0 || !block_size.is_power_of_two() {
        return None;
    }
    let ratio = (1u64 << 23)
        .checked_mul(u64::from(logical_sector_size))?
        .checked_div(u64::from(block_size))?;
    if ratio == 0 {
        None
    } else {
        Some(ratio)
    }
}

/// Computes the interleaved VHDX BAT entry index for logical payload block `pb_idx`.
pub fn vhdx_bat_index_for_payload_block(pb_idx: u64, chunk_ratio: u64) -> Option<u64> {
    if chunk_ratio == 0 {
        return None;
    }
    pb_idx.checked_add(pb_idx.checked_div(chunk_ratio)?)
}

fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let bytes: [u8; 2] = buf.get(off..off + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let bytes: [u8; 4] = buf.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let bytes: [u8; 8] = buf.get(off..off + 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

#[derive(Debug, Clone)]
struct VhdxHeader {
    sequence_number: u64,
    log_guid: [u8; 16],
    log_length: u32,
    log_offset: u64,
}

fn parse_vhdx_header(buf: &[u8; VHDX_HEADER_SIZE]) -> Option<VhdxHeader> {
    if &buf[0..4] != VHDX_HEADER_SIGNATURE {
        return None;
    }
    let stored_crc = read_u32_le(buf, 4)?;
    if crc32c_zeroing(buf, 4..8) != stored_crc {
        return None;
    }
    let version = read_u16_le(buf, 66)?;
    if version != 1 {
        return None;
    }
    let sequence_number = read_u64_le(buf, 8)?;
    let log_guid: [u8; 16] = buf[48..64].try_into().ok()?;
    let log_length = read_u32_le(buf, 68)?;
    let log_offset = read_u64_le(buf, 72)?;
    Some(VhdxHeader {
        sequence_number,
        log_guid,
        log_length,
        log_offset,
    })
}

fn read_wrapped_log_bytes<R: Read + Seek>(
    reader: &mut R,
    log_offset: u64,
    log_length: u64,
    rel_pos: u64,
    out: &mut [u8],
) -> Result<(), std::io::Error> {
    let mut done = 0usize;
    let mut cur_rel = rel_pos % log_length;
    while done < out.len() {
        let avail = usize::try_from((log_length - cur_rel).min((out.len() - done) as u64))
            .unwrap_or(out.len() - done);
        reader.seek(SeekFrom::Start(log_offset + cur_rel))?;
        reader.read_exact(&mut out[done..done + avail])?;
        done += avail;
        cur_rel = (cur_rel + avail as u64) % log_length;
    }
    Ok(())
}

/// Tolerant dirty-log check: only rejects when `log_guid != 0` AND a genuine CRC32C-valid
/// `"loge"` entry matching `log_guid` exists inside the log ring. All-zero or empty logs pass.
fn check_vhdx_dirty_log<R: Read + Seek>(
    reader: &mut R,
    file_len: u64,
    header: &VhdxHeader,
) -> Result<(), String> {
    if header.log_guid == [0u8; 16] {
        return Ok(());
    }
    let log_len = u64::from(header.log_length);
    if log_len < 4096
        || header.log_offset < VHDX_MIN_REGION_OFFSET
        || header
            .log_offset
            .checked_add(log_len)
            .is_none_or(|end| end > file_len)
    {
        return Ok(());
    }

    let scan_limit = log_len.min(VHDX_MAX_LOG_SCAN_BYTES);
    let mut page = [0u8; 4096];
    let mut rel = 0u64;
    while rel + 4096 <= scan_limit {
        if reader.seek(SeekFrom::Start(header.log_offset + rel)).is_err()
            || reader.read_exact(&mut page).is_err()
        {
            break;
        }
        if &page[0..4] == VHDX_LOG_ENTRY_SIGNATURE {
            let stored_crc = read_u32_le(&page, 4).unwrap_or(0);
            let entry_len = read_u32_le(&page, 8).unwrap_or(0);
            let seq_num = read_u64_le(&page, 16).unwrap_or(0);
            let guid_match = page.get(32..48) == Some(&header.log_guid[..]);
            if guid_match
                && seq_num > 0
                && entry_len >= 4096
                && entry_len.is_multiple_of(4096)
                && entry_len <= VHDX_MAX_LOG_ENTRY_BYTES
                && u64::from(entry_len) <= log_len
            {
                let mut entry_buf = vec![0u8; entry_len as usize];
                if read_wrapped_log_bytes(reader, header.log_offset, log_len, rel, &mut entry_buf)
                    .is_ok()
                    && crc32c_zeroing(&entry_buf, 4..8) == stored_crc
                {
                    return Err(
                        "检测到 VHDX 存在未回放的脏日志，请先在系统中正常挂载并安全卸载一次后再只读扫描"
                            .to_string(),
                    );
                }
            }
        }
        rel += 4096;
    }
    Ok(())
}

fn parse_region_table(buf: &[u8; VHDX_REGION_TABLE_SIZE]) -> Option<((u64, u32), (u64, u32))> {
    if &buf[0..4] != VHDX_REGION_SIGNATURE {
        return None;
    }
    let stored_crc = read_u32_le(buf, 4)?;
    if crc32c_zeroing(buf, 4..8) != stored_crc {
        return None;
    }
    let entry_count = read_u32_le(buf, 8)? as usize;
    if entry_count > VHDX_MAX_REGION_ENTRIES {
        return None;
    }

    let mut bat_region = None;
    let mut meta_region = None;
    for i in 0..entry_count {
        let base = 16usize.checked_add(i.checked_mul(32)?)?;
        let entry = buf.get(base..base + 32)?;
        let guid: [u8; 16] = entry[0..16].try_into().ok()?;
        let file_offset = read_u64_le(entry, 16)?;
        let length = read_u32_le(entry, 24)?;
        if guid == BAT_REGION_GUID {
            bat_region = Some((file_offset, length));
        } else if guid == METADATA_REGION_GUID {
            meta_region = Some((file_offset, length));
        }
    }
    Some((bat_region?, meta_region?))
}

/// Strictly read-only VHDX block reader implementing [`VolumeReader`].
pub struct VhdxReader<R = File> {
    inner: R,
    file_len: u64,
    virtual_disk_size: u64,
    logical_sector_size: u32,
    block_size: u64,
    chunk_ratio: u64,
    bat: Vec<u64>,
    cancel_flag: Option<Arc<AtomicBool>>,
}

impl VhdxReader<File> {
    /// Opens a `.vhdx` image strictly read-only (`OpenOptions::new().read(true)`).
    pub fn open(path: &Path, cancel_flag: Option<Arc<AtomicBool>>) -> Result<Self, String> {
        let fs_path = to_fs_path(path);
        let meta =
            fs::symlink_metadata(&fs_path).map_err(|e| format!("无法读取镜像文件信息：{e}"))?;
        if is_symlink_or_reparse(&meta) || !meta.is_file() {
            return Err("拒绝打开符号链接、目录联接或非普通镜像文件".to_string());
        }
        let file = OpenOptions::new()
            .read(true)
            .open(&fs_path)
            .map_err(|e| format!("以只读方式打开 VHDX 镜像失败：{e}"))?;
        Self::from_reader(file, meta.len(), cancel_flag)
    }
}

impl<R: Read + Seek> VhdxReader<R> {
    /// Constructs a read-only VHDX reader from any `Read + Seek` source (used by tests & fuzzers).
    pub fn from_reader(
        mut inner: R,
        file_len: u64,
        cancel_flag: Option<Arc<AtomicBool>>,
    ) -> Result<Self, String> {
        if file_len < VHDX_MIN_FILE_SIZE {
            return Err("VHDX 镜像文件过小，无法包含头部与区域表".to_string());
        }
        inner
            .seek(SeekFrom::Start(0))
            .map_err(|e| format!("定位 VHDX 文件头失败：{e}"))?;
        let mut magic = [0u8; 8];
        inner
            .read_exact(&mut magic)
            .map_err(|e| format!("读取 VHDX 文件标识失败：{e}"))?;
        if &magic != VHDX_FILE_SIGNATURE {
            return Err("无效的 VHDX 文件标识（缺少 vhdxfile）".to_string());
        }

        // Parse dual headers (64 KiB / 128 KiB) and pick valid header with highest SequenceNumber.
        let mut hdr1_buf = [0u8; VHDX_HEADER_SIZE];
        let mut hdr2_buf = [0u8; VHDX_HEADER_SIZE];
        inner
            .seek(SeekFrom::Start(VHDX_HEADER_1_OFFSET))
            .map_err(|e| format!("定位 VHDX Header 1 失败：{e}"))?;
        inner
            .read_exact(&mut hdr1_buf)
            .map_err(|e| format!("读取 VHDX Header 1 失败：{e}"))?;
        inner
            .seek(SeekFrom::Start(VHDX_HEADER_2_OFFSET))
            .map_err(|e| format!("定位 VHDX Header 2 失败：{e}"))?;
        inner
            .read_exact(&mut hdr2_buf)
            .map_err(|e| format!("读取 VHDX Header 2 失败：{e}"))?;

        let h1 = parse_vhdx_header(&hdr1_buf);
        let h2 = parse_vhdx_header(&hdr2_buf);
        let active_header = match (h1, h2) {
            (Some(a), Some(b)) => {
                if b.sequence_number >= a.sequence_number {
                    b
                } else {
                    a
                }
            }
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => {
                return Err("VHDX 双 Header 均无效或 CRC32C 校验失败".to_string());
            }
        };

        check_vhdx_dirty_log(&mut inner, file_len, &active_header)?;

        // Parse dual Region Tables (192 KiB / 256 KiB).
        let mut rt_buf = vec![0u8; VHDX_REGION_TABLE_SIZE];
        inner
            .seek(SeekFrom::Start(VHDX_REGION_TABLE_1_OFFSET))
            .map_err(|e| format!("定位 VHDX Region Table 1 失败：{e}"))?;
        inner
            .read_exact(&mut rt_buf)
            .map_err(|e| format!("读取 VHDX Region Table 1 失败：{e}"))?;
        let rt1_arr: &[u8; VHDX_REGION_TABLE_SIZE] = rt_buf
            .as_slice()
            .try_into()
            .map_err(|_| "Region Table 1 长度异常")?;
        let regions = match parse_region_table(rt1_arr) {
            Some(found) => found,
            None => {
                inner
                    .seek(SeekFrom::Start(VHDX_REGION_TABLE_2_OFFSET))
                    .map_err(|e| format!("定位 VHDX Region Table 2 失败：{e}"))?;
                inner
                    .read_exact(&mut rt_buf)
                    .map_err(|e| format!("读取 VHDX Region Table 2 失败：{e}"))?;
                let rt2_arr: &[u8; VHDX_REGION_TABLE_SIZE] = rt_buf
                    .as_slice()
                    .try_into()
                    .map_err(|_| "Region Table 2 长度异常")?;
                parse_region_table(rt2_arr)
                    .ok_or("VHDX 双 Region Table 均无效或缺少 BAT/Metadata 区域")?
            }
        };

        let ((bat_offset, bat_len_u32), (meta_offset, meta_len_u32)) = regions;
        let bat_len = u64::from(bat_len_u32);
        let meta_len = u64::from(meta_len_u32);

        if bat_offset < VHDX_MIN_REGION_OFFSET
            || bat_offset % VHDX_ONE_MIB != 0
            || bat_len == 0
            || bat_len % 8 != 0
            || bat_len > VHDX_MAX_BAT_BYTES
            || bat_offset
                .checked_add(bat_len)
                .is_none_or(|end| end > file_len)
        {
            return Err("VHDX BAT 区域偏移或大小非法/超出安全上限".to_string());
        }
        if meta_offset < VHDX_MIN_REGION_OFFSET
            || meta_offset % VHDX_ONE_MIB != 0
            || meta_len < VHDX_METADATA_TABLE_SIZE as u64
            || meta_len > VHDX_MAX_METADATA_BYTES
            || meta_offset
                .checked_add(meta_len)
                .is_none_or(|end| end > file_len)
        {
            return Err("VHDX Metadata 区域偏移或大小非法".to_string());
        }

        // Parse Metadata table (64 KiB header).
        let mut meta_buf = vec![0u8; VHDX_METADATA_TABLE_SIZE];
        inner
            .seek(SeekFrom::Start(meta_offset))
            .map_err(|e| format!("定位 VHDX Metadata 表失败：{e}"))?;
        inner
            .read_exact(&mut meta_buf)
            .map_err(|e| format!("读取 VHDX Metadata 表失败：{e}"))?;
        if &meta_buf[0..8] != VHDX_METADATA_SIGNATURE {
            return Err("无效的 VHDX Metadata 表签名".to_string());
        }
        let meta_count =
            read_u16_le(&meta_buf, 10).ok_or("VHDX Metadata 条目数异常")? as usize;
        if meta_count > VHDX_MAX_METADATA_ENTRIES {
            return Err("VHDX Metadata 条目数超出上限".to_string());
        }

        let mut file_params_loc = None;
        let mut disk_size_loc = None;
        let mut logical_sector_loc = None;

        for i in 0..meta_count {
            let base = 32usize
                .checked_add(i.checked_mul(32).ok_or("Metadata 偏移溢出")?)
                .ok_or("Metadata 偏移溢出")?;
            let entry = meta_buf
                .get(base..base + 32)
                .ok_or("Metadata 表项越界")?;
            let guid: [u8; 16] = entry[0..16].try_into().map_err(|_| "Metadata GUID 异常")?;
            let item_off = u64::from(read_u32_le(entry, 16).ok_or("Metadata item_off 异常")?);
            let item_len = u64::from(read_u32_le(entry, 20).ok_or("Metadata item_len 异常")?);
            if item_off < VHDX_METADATA_TABLE_SIZE as u64
                || item_off.checked_add(item_len).is_none_or(|end| end > meta_len)
            {
                continue;
            }
            if guid == FILE_PARAMETERS_GUID && item_len >= 8 {
                file_params_loc = Some(item_off);
            } else if guid == VIRTUAL_DISK_SIZE_GUID && item_len == 8 {
                disk_size_loc = Some(item_off);
            } else if guid == LOGICAL_SECTOR_SIZE_GUID && item_len == 4 {
                logical_sector_loc = Some(item_off);
            }
        }

        let fp_off = file_params_loc.ok_or("VHDX 缺少 File Parameters 元数据")?;
        let ds_off = disk_size_loc.ok_or("VHDX 缺少 Virtual Disk Size 元数据")?;
        let ls_off = logical_sector_loc.ok_or("VHDX 缺少 Logical Sector Size 元数据")?;

        let mut fp_buf = [0u8; 8];
        inner
            .seek(SeekFrom::Start(meta_offset + fp_off))
            .map_err(|e| format!("定位 File Parameters 失败：{e}"))?;
        inner
            .read_exact(&mut fp_buf)
            .map_err(|e| format!("读取 File Parameters 失败：{e}"))?;
        let block_size_u32 = read_u32_le(&fp_buf, 0).ok_or("BlockSize 字段异常")?;
        let fp_flags = read_u32_le(&fp_buf, 4).ok_or("FileParameters flags 异常")?;

        if (fp_flags & VHDX_FILE_PARAM_HAS_PARENT) != 0 {
            return Err(
                "出于安全考虑，暂不支持差异虚拟磁盘（Differencing VHDX），禁止自动跟随外部父镜像路径"
                    .to_string(),
            );
        }
        if !block_size_u32.is_power_of_two()
            || !(VHDX_MIN_BLOCK_SIZE..=VHDX_MAX_BLOCK_SIZE).contains(&block_size_u32)
        {
            return Err(format!(
                "不支持的 VHDX 块大小：{block_size_u32} 字节（要求 1 MiB..=256 MiB 且为 2 的幂）"
            ));
        }

        let mut ds_buf = [0u8; 8];
        inner
            .seek(SeekFrom::Start(meta_offset + ds_off))
            .map_err(|e| format!("定位 Virtual Disk Size 失败：{e}"))?;
        inner
            .read_exact(&mut ds_buf)
            .map_err(|e| format!("读取 Virtual Disk Size 失败：{e}"))?;
        let virtual_disk_size = u64::from_le_bytes(ds_buf);
        if virtual_disk_size == 0 {
            return Err("VHDX 虚拟磁盘大小为 0".to_string());
        }

        let mut ls_buf = [0u8; 4];
        inner
            .seek(SeekFrom::Start(meta_offset + ls_off))
            .map_err(|e| format!("定位 Logical Sector Size 失败：{e}"))?;
        inner
            .read_exact(&mut ls_buf)
            .map_err(|e| format!("读取 Logical Sector Size 失败：{e}"))?;
        let logical_sector_size = u32::from_le_bytes(ls_buf);
        if !matches!(logical_sector_size, 512 | 4096) {
            return Err(format!(
                "不支持的 VHDX 逻辑扇区大小：{logical_sector_size}（仅支持 512 或 4096）"
            ));
        }
        if virtual_disk_size % u64::from(logical_sector_size) != 0 {
            return Err("VHDX 虚拟磁盘大小未按逻辑扇区对齐".to_string());
        }

        let chunk_ratio = vhdx_chunk_ratio(logical_sector_size, block_size_u32)
            .ok_or("VHDX ChunkRatio 计算异常")?;

        let bat_len_usize = usize::try_from(bat_len).map_err(|_| "VHDX BAT 长度溢出")?;
        let mut raw_bat = vec![0u8; bat_len_usize];
        inner
            .seek(SeekFrom::Start(bat_offset))
            .map_err(|e| format!("定位 VHDX BAT 失败：{e}"))?;
        inner
            .read_exact(&mut raw_bat)
            .map_err(|e| format!("读取 VHDX BAT 失败：{e}"))?;
        let mut bat = Vec::with_capacity(bat_len_usize / 8);
        for chunk in raw_bat.as_chunks::<8>().0 {
            bat.push(u64::from_le_bytes([
                chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
            ]));
        }

        Ok(Self {
            inner,
            file_len,
            virtual_disk_size,
            logical_sector_size,
            block_size: u64::from(block_size_u32),
            chunk_ratio,
            bat,
            cancel_flag,
        })
    }
}

impl<R: Read + Seek> VolumeReader for VhdxReader<R> {
    fn volume_size(&self) -> u64 {
        self.virtual_disk_size
    }

    fn sector_size(&self) -> u32 {
        self.logical_sector_size
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, ReadFault> {
        if self
            .cancel_flag
            .as_ref()
            .is_some_and(|f| f.load(Ordering::SeqCst))
        {
            return Err(ReadFault::Cancelled);
        }
        let sector = u64::from(self.logical_sector_size);
        let len_u64 = u64::try_from(buf.len()).map_err(|_| ReadFault::OutOfBounds {
            offset,
            len: buf.len(),
            volume_size: self.virtual_disk_size,
        })?;
        if !offset.is_multiple_of(sector) || !len_u64.is_multiple_of(sector) {
            return Err(ReadFault::InvalidAlignment {
                offset,
                len: buf.len(),
                sector_size: self.logical_sector_size,
            });
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let end = offset.checked_add(len_u64).ok_or(ReadFault::OutOfBounds {
            offset,
            len: buf.len(),
            volume_size: self.virtual_disk_size,
        })?;
        if end > self.virtual_disk_size {
            return Err(ReadFault::OutOfBounds {
                offset,
                len: buf.len(),
                volume_size: self.virtual_disk_size,
            });
        }

        let mut done = 0usize;
        while done < buf.len() {
            if self
                .cancel_flag
                .as_ref()
                .is_some_and(|f| f.load(Ordering::SeqCst))
            {
                return Err(ReadFault::Cancelled);
            }
            let cur_off = offset + done as u64;
            let pb_idx = cur_off / self.block_size;
            let in_block = cur_off % self.block_size;
            let step = usize::try_from(
                (self.block_size - in_block).min((buf.len() - done) as u64),
            )
            .unwrap_or(buf.len() - done);

            let bat_idx = vhdx_bat_index_for_payload_block(pb_idx, self.chunk_ratio).ok_or(
                ReadFault::OutOfBounds {
                    offset: cur_off,
                    len: step,
                    volume_size: self.virtual_disk_size,
                },
            )?;
            let entry = usize::try_from(bat_idx)
                .ok()
                .and_then(|i| self.bat.get(i).copied())
                .unwrap_or(0);
            let state = entry & 0x07;

            match state {
                0..=3 => {
                    // NotPresent / Undefined / Zero / Unmapped
                    buf[done..done + step].fill(0);
                }
                6 => {
                    // FullyPresent
                    let phys_base = (entry >> 20)
                        .checked_mul(VHDX_ONE_MIB)
                        .ok_or(ReadFault::OutOfBounds {
                            offset: cur_off,
                            len: step,
                            volume_size: self.file_len,
                        })?;
                    let phys = phys_base.checked_add(in_block).ok_or(ReadFault::OutOfBounds {
                        offset: cur_off,
                        len: step,
                        volume_size: self.file_len,
                    })?;
                    let phys_end = phys.checked_add(step as u64).ok_or(ReadFault::OutOfBounds {
                        offset: phys,
                        len: step,
                        volume_size: self.file_len,
                    })?;
                    if phys_base < VHDX_MIN_REGION_OFFSET || phys_end > self.file_len {
                        return Err(ReadFault::OutOfBounds {
                            offset: phys,
                            len: step,
                            volume_size: self.file_len,
                        });
                    }
                    self.inner
                        .seek(SeekFrom::Start(phys))
                        .map_err(|e| ReadFault::MediaError {
                            offset: phys,
                            len: step,
                            message: e.to_string(),
                        })?;
                    self.inner
                        .read_exact(&mut buf[done..done + step])
                        .map_err(|e| ReadFault::MediaError {
                            offset: phys,
                            len: step,
                            message: e.to_string(),
                        })?;
                }
                7 => {
                    return Err(ReadFault::MediaError {
                        offset: cur_off,
                        len: step,
                        message: "不支持 VHDX PartiallyPresent（差异盘）块状态".to_string(),
                    });
                }
                other => {
                    return Err(ReadFault::MediaError {
                        offset: cur_off,
                        len: step,
                        message: format!("未知 VHDX BAT 块状态：{other}"),
                    });
                }
            }

            done += step;
        }

        Ok(buf.len())
    }
}
