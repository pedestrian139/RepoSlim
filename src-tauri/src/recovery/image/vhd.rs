//! Strictly read-only Fixed & Dynamic VHD (`conectix`) virtual disk reader.
//! Hard-rejects Differencing VHD (`disk_type = 4`) to prevent following external parent paths.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::ops::Range;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::recovery::reader::{ReadFault, VolumeReader};
use crate::rules::{is_symlink_or_reparse, to_fs_path};

pub const VHD_FOOTER_COOKIE: &[u8; 8] = b"conectix";
pub const VHD_DYNAMIC_COOKIE: &[u8; 8] = b"cxsparse";
pub const VHD_FOOTER_SIZE: usize = 512;
pub const VHD_DYNAMIC_HEADER_SIZE: usize = 1024;
pub const VHD_SECTOR_SIZE: u32 = 512;

pub const VHD_DISK_TYPE_FIXED: u32 = 2;
pub const VHD_DISK_TYPE_DYNAMIC: u32 = 3;
pub const VHD_DISK_TYPE_DIFFERENCING: u32 = 4;

pub const VHD_MIN_BLOCK_SIZE: u32 = 512 * 1024;
pub const VHD_MAX_BLOCK_SIZE: u32 = 64 * 1024 * 1024;
pub const VHD_MAX_BAT_BYTES: u64 = 64 * 1024 * 1024;
const VHD_BAT_UNUSED: u32 = 0xFFFF_FFFF;

fn read_u32_be(buf: &[u8], off: usize) -> Option<u32> {
    let bytes: [u8; 4] = buf.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_be_bytes(bytes))
}

fn read_u64_be(buf: &[u8], off: usize) -> Option<u64> {
    let bytes: [u8; 8] = buf.get(off..off + 8)?.try_into().ok()?;
    Some(u64::from_be_bytes(bytes))
}

/// Computes the VHD one's-complement checksum (summing bytes outside `skip_range`).
pub fn vhd_checksum(buf: &[u8], skip_range: Range<usize>) -> u32 {
    let mut sum = 0u32;
    for (idx, &b) in buf.iter().enumerate() {
        if !skip_range.contains(&idx) {
            sum = sum.wrapping_add(u32::from(b));
        }
    }
    !sum
}

/// Returns `true` when `footer` is a valid 512-byte VHD footer with `"conectix"` cookie and checksum.
pub fn has_valid_vhd_footer(footer: &[u8]) -> bool {
    if footer.len() != VHD_FOOTER_SIZE || &footer[0..8] != VHD_FOOTER_COOKIE {
        return false;
    }
    let Some(stored) = read_u32_be(footer, 64) else {
        return false;
    };
    vhd_checksum(footer, 64..68) == stored
}

struct DynamicVhdLayout {
    block_size: u64,
    bitmap_size: u64,
    bat: Vec<u32>,
    bitmap_cache: Option<(usize, Vec<u8>)>,
}

enum VhdKind {
    Fixed,
    Dynamic(DynamicVhdLayout),
}

/// Strictly read-only VHD block reader implementing [`VolumeReader`].
pub struct VhdReader<R = File> {
    inner: R,
    payload_limit: u64,
    virtual_size: u64,
    kind: VhdKind,
    cancel_flag: Option<Arc<AtomicBool>>,
}

impl VhdReader<File> {
    /// Opens a `.vhd` image strictly read-only (`OpenOptions::new().read(true)`).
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
            .map_err(|e| format!("以只读方式打开 VHD 镜像失败：{e}"))?;
        Self::from_reader(file, meta.len(), cancel_flag)
    }
}

impl<R: Read + Seek> VhdReader<R> {
    /// Constructs a read-only VHD reader from any `Read + Seek` source (used by tests & fuzzers).
    pub fn from_reader(
        mut inner: R,
        file_len: u64,
        cancel_flag: Option<Arc<AtomicBool>>,
    ) -> Result<Self, String> {
        if file_len < VHD_FOOTER_SIZE as u64 {
            return Err("VHD 镜像文件过小，不足 512 字节 Footer".to_string());
        }
        let payload_limit = file_len - VHD_FOOTER_SIZE as u64;
        inner
            .seek(SeekFrom::Start(payload_limit))
            .map_err(|e| format!("定位 VHD Footer 失败：{e}"))?;
        let mut footer = [0u8; VHD_FOOTER_SIZE];
        inner
            .read_exact(&mut footer)
            .map_err(|e| format!("读取 VHD Footer 失败：{e}"))?;

        if &footer[0..8] != VHD_FOOTER_COOKIE {
            return Err("无效的 VHD Footer 签名（缺少 conectix）".to_string());
        }
        let stored_crc = read_u32_be(&footer, 64).ok_or("VHD Footer 校验和字段异常")?;
        if vhd_checksum(&footer, 64..68) != stored_crc {
            return Err("VHD Footer 校验和不匹配，镜像可能已损坏".to_string());
        }

        let data_offset = read_u64_be(&footer, 16).ok_or("VHD DataOffset 字段异常")?;
        let current_size = read_u64_be(&footer, 48).ok_or("VHD CurrentSize 字段异常")?;
        let disk_type = read_u32_be(&footer, 60).ok_or("VHD DiskType 字段异常")?;
        if current_size == 0 {
            return Err("VHD 虚拟磁盘大小为 0，无法扫描".to_string());
        }

        match disk_type {
            VHD_DISK_TYPE_FIXED => {
                let virtual_size = current_size.min(payload_limit);
                if virtual_size == 0 {
                    return Err("Fixed VHD 有效数据区为空".to_string());
                }
                Ok(Self {
                    inner,
                    payload_limit,
                    virtual_size,
                    kind: VhdKind::Fixed,
                    cancel_flag,
                })
            }
            VHD_DISK_TYPE_DYNAMIC => {
                if data_offset == u64::MAX
                    || data_offset
                        .checked_add(VHD_DYNAMIC_HEADER_SIZE as u64)
                        .is_none_or(|end| end > payload_limit)
                {
                    return Err("Dynamic VHD 的 Dynamic Disk Header 偏移越界".to_string());
                }
                inner
                    .seek(SeekFrom::Start(data_offset))
                    .map_err(|e| format!("定位 VHD Dynamic Header 失败：{e}"))?;
                let mut dyn_hdr = [0u8; VHD_DYNAMIC_HEADER_SIZE];
                inner
                    .read_exact(&mut dyn_hdr)
                    .map_err(|e| format!("读取 VHD Dynamic Header 失败：{e}"))?;

                if &dyn_hdr[0..8] != VHD_DYNAMIC_COOKIE {
                    return Err("无效的 VHD Dynamic Header 签名（缺少 cxsparse）".to_string());
                }
                let dyn_crc = read_u32_be(&dyn_hdr, 36).ok_or("Dynamic Header 校验和字段异常")?;
                if vhd_checksum(&dyn_hdr, 36..40) != dyn_crc {
                    return Err("VHD Dynamic Header 校验和不匹配".to_string());
                }

                let table_offset = read_u64_be(&dyn_hdr, 16).ok_or("BAT TableOffset 字段异常")?;
                let max_table_entries =
                    read_u32_be(&dyn_hdr, 28).ok_or("BAT MaxTableEntries 字段异常")?;
                let block_size_u32 =
                    read_u32_be(&dyn_hdr, 32).ok_or("Dynamic VHD BlockSize 字段异常")?;

                if !block_size_u32.is_power_of_two()
                    || !(VHD_MIN_BLOCK_SIZE..=VHD_MAX_BLOCK_SIZE).contains(&block_size_u32)
                {
                    return Err(format!(
                        "不支持的 Dynamic VHD 块大小：{block_size_u32} 字节（要求 512 KiB..=64 MiB 且为 2 的幂）"
                    ));
                }
                if max_table_entries == 0 {
                    return Err("Dynamic VHD BAT 表项数为 0".to_string());
                }
                let bat_bytes = u64::from(max_table_entries)
                    .checked_mul(4)
                    .ok_or("Dynamic VHD BAT 大小溢出")?;
                if bat_bytes > VHD_MAX_BAT_BYTES {
                    return Err(format!(
                        "Dynamic VHD BAT 表超出 64 MiB 安全上限（{} 字节）",
                        bat_bytes
                    ));
                }
                if table_offset
                    .checked_add(bat_bytes)
                    .is_none_or(|end| end > payload_limit)
                {
                    return Err("Dynamic VHD BAT 表超出镜像文件边界".to_string());
                }

                inner
                    .seek(SeekFrom::Start(table_offset))
                    .map_err(|e| format!("定位 VHD BAT 失败：{e}"))?;
                let bat_len_usize =
                    usize::try_from(bat_bytes).map_err(|_| "Dynamic VHD BAT 长度溢出")?;
                let mut raw_bat = vec![0u8; bat_len_usize];
                inner
                    .read_exact(&mut raw_bat)
                    .map_err(|e| format!("读取 VHD BAT 失败：{e}"))?;

                let mut bat = Vec::with_capacity(max_table_entries as usize);
                for chunk in raw_bat.as_chunks::<4>().0 {
                    bat.push(u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
                }

                let sectors_per_block = block_size_u32 / VHD_SECTOR_SIZE;
                let raw_bitmap_bytes = sectors_per_block.div_ceil(8);
                let bitmap_size = u64::from(raw_bitmap_bytes.div_ceil(VHD_SECTOR_SIZE))
                    .checked_mul(u64::from(VHD_SECTOR_SIZE))
                    .ok_or("Dynamic VHD 扇区位图大小溢出")?;

                Ok(Self {
                    inner,
                    payload_limit,
                    virtual_size: current_size,
                    kind: VhdKind::Dynamic(DynamicVhdLayout {
                        block_size: u64::from(block_size_u32),
                        bitmap_size,
                        bat,
                        bitmap_cache: None,
                    }),
                    cancel_flag,
                })
            }
            VHD_DISK_TYPE_DIFFERENCING => Err(
                "出于安全考虑，暂不支持差异虚拟磁盘（Differencing VHD），禁止自动跟随外部父镜像路径"
                    .to_string(),
            ),
            other => Err(format!("不支持的 VHD 磁盘类型：{other}")),
        }
    }

    fn is_cancelled(&self) -> bool {
        self.cancel_flag
            .as_ref()
            .is_some_and(|f| f.load(Ordering::SeqCst))
    }

    fn read_exact_raw(&mut self, phys_off: u64, out: &mut [u8]) -> Result<(), ReadFault> {
        let len_u64 = u64::try_from(out.len()).map_err(|_| ReadFault::OutOfBounds {
            offset: phys_off,
            len: out.len(),
            volume_size: self.virtual_size,
        })?;
        let end = phys_off.checked_add(len_u64).ok_or(ReadFault::OutOfBounds {
            offset: phys_off,
            len: out.len(),
            volume_size: self.virtual_size,
        })?;
        if end > self.payload_limit {
            return Err(ReadFault::OutOfBounds {
                offset: phys_off,
                len: out.len(),
                volume_size: self.payload_limit,
            });
        }
        self.inner
            .seek(SeekFrom::Start(phys_off))
            .map_err(|e| ReadFault::MediaError {
                offset: phys_off,
                len: out.len(),
                message: e.to_string(),
            })?;
        self.inner
            .read_exact(out)
            .map_err(|e| ReadFault::MediaError {
                offset: phys_off,
                len: out.len(),
                message: e.to_string(),
            })
    }
}

impl<R: Read + Seek> VolumeReader for VhdReader<R> {
    fn volume_size(&self) -> u64 {
        self.virtual_size
    }

    fn sector_size(&self) -> u32 {
        VHD_SECTOR_SIZE
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, ReadFault> {
        if self.is_cancelled() {
            return Err(ReadFault::Cancelled);
        }
        let sector = u64::from(VHD_SECTOR_SIZE);
        let len_u64 = u64::try_from(buf.len()).map_err(|_| ReadFault::OutOfBounds {
            offset,
            len: buf.len(),
            volume_size: self.virtual_size,
        })?;
        if !offset.is_multiple_of(sector) || !len_u64.is_multiple_of(sector) {
            return Err(ReadFault::InvalidAlignment {
                offset,
                len: buf.len(),
                sector_size: VHD_SECTOR_SIZE,
            });
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let aligned_end = if self.virtual_size.is_multiple_of(sector) {
            self.virtual_size
        } else {
            self.virtual_size
                .checked_add(sector - (self.virtual_size % sector))
                .ok_or(ReadFault::OutOfBounds {
                    offset,
                    len: buf.len(),
                    volume_size: self.virtual_size,
                })?
        };
        let end = offset.checked_add(len_u64).ok_or(ReadFault::OutOfBounds {
            offset,
            len: buf.len(),
            volume_size: self.virtual_size,
        })?;
        if offset >= self.virtual_size || end > aligned_end {
            return Err(ReadFault::OutOfBounds {
                offset,
                len: buf.len(),
                volume_size: self.virtual_size,
            });
        }

        let valid_len = usize::try_from((self.virtual_size - offset).min(len_u64)).map_err(|_| {
            ReadFault::OutOfBounds {
                offset,
                len: buf.len(),
                volume_size: self.virtual_size,
            }
        })?;
        if valid_len < buf.len() {
            buf[valid_len..].fill(0);
        }

        match &mut self.kind {
            VhdKind::Fixed => {
                self.read_exact_raw(offset, &mut buf[..valid_len])?;
                Ok(valid_len)
            }
            VhdKind::Dynamic(layout) => {
                let block_size = layout.block_size;
                let bitmap_size = layout.bitmap_size;
                let payload_limit = self.payload_limit;
                let mut done = 0usize;

                while done < valid_len {
                    if self
                        .cancel_flag
                        .as_ref()
                        .is_some_and(|f| f.load(Ordering::SeqCst))
                    {
                        return Err(ReadFault::Cancelled);
                    }
                    let cur_off = offset + done as u64;
                    let block_idx_u64 = cur_off / block_size;
                    let in_block = cur_off % block_size;
                    let step = usize::try_from((block_size - in_block).min((valid_len - done) as u64))
                        .unwrap_or(valid_len - done);

                    let bat_entry = usize::try_from(block_idx_u64)
                        .ok()
                        .and_then(|idx| layout.bat.get(idx).copied())
                        .unwrap_or(VHD_BAT_UNUSED);

                    if bat_entry == VHD_BAT_UNUSED {
                        buf[done..done + step].fill(0);
                        done += step;
                        continue;
                    }

                    let block_idx = usize::try_from(block_idx_u64).map_err(|_| {
                        ReadFault::OutOfBounds {
                            offset: cur_off,
                            len: step,
                            volume_size: self.virtual_size,
                        }
                    })?;
                    let block_off = u64::from(bat_entry)
                        .checked_mul(sector)
                        .ok_or(ReadFault::OutOfBounds {
                            offset: cur_off,
                            len: step,
                            volume_size: payload_limit,
                        })?;
                    let data_base = block_off
                        .checked_add(bitmap_size)
                        .ok_or(ReadFault::OutOfBounds {
                            offset: cur_off,
                            len: step,
                            volume_size: payload_limit,
                        })?;
                    let block_end = data_base
                        .checked_add(block_size)
                        .ok_or(ReadFault::OutOfBounds {
                            offset: cur_off,
                            len: step,
                            volume_size: payload_limit,
                        })?;
                    if block_end > payload_limit {
                        return Err(ReadFault::OutOfBounds {
                            offset: block_off,
                            len: step,
                            volume_size: payload_limit,
                        });
                    }

                    let need_load = !matches!(&layout.bitmap_cache, Some((cached_idx, _)) if *cached_idx == block_idx);
                    if need_load {
                        let bm_len = usize::try_from(bitmap_size).map_err(|_| {
                            ReadFault::OutOfBounds {
                                offset: block_off,
                                len: 0,
                                volume_size: payload_limit,
                            }
                        })?;
                        let mut bm = vec![0u8; bm_len];
                        self.inner
                            .seek(SeekFrom::Start(block_off))
                            .map_err(|e| ReadFault::MediaError {
                                offset: block_off,
                                len: bm_len,
                                message: e.to_string(),
                            })?;
                        self.inner
                            .read_exact(&mut bm)
                            .map_err(|e| ReadFault::MediaError {
                                offset: block_off,
                                len: bm_len,
                                message: e.to_string(),
                            })?;
                        layout.bitmap_cache = Some((block_idx, bm));
                    }

                    let bitmap = match &layout.bitmap_cache {
                        Some((_, bm)) => bm.as_slice(),
                        None => return Err(ReadFault::MediaError {
                            offset: block_off,
                            len: step,
                            message: "VHD 扇区位图缓存异常".to_string(),
                        }),
                    };

                    // Coalesce contiguous allocated or unallocated sectors inside this block.
                    let start_sec = (in_block / sector) as usize;
                    let tail_rem = (in_block % sector) as usize;
                    let mut local_off = 0usize;
                    while local_off < step {
                        let abs_in_block = in_block + local_off as u64;
                        let sec_idx = (abs_in_block / sector) as usize;
                        let is_alloc = bitmap
                            .get(sec_idx / 8)
                            .is_some_and(|byte| (*byte & (0x80u8 >> (sec_idx % 8))) != 0);

                        let mut run_end = local_off;
                        while run_end < step {
                            let s_idx = ((in_block + run_end as u64) / sector) as usize;
                            let alloc = bitmap
                                .get(s_idx / 8)
                                .is_some_and(|byte| (*byte & (0x80u8 >> (s_idx % 8))) != 0);
                            if alloc != is_alloc {
                                break;
                            }
                            let to_sec_end = (sector - ((in_block + run_end as u64) % sector)) as usize;
                            run_end = (run_end + to_sec_end).min(step);
                        }
                        let _ = (start_sec, tail_rem);

                        let run_len = run_end - local_off;
                        if is_alloc {
                            let phys = data_base + abs_in_block;
                            self.inner
                                .seek(SeekFrom::Start(phys))
                                .map_err(|e| ReadFault::MediaError {
                                    offset: phys,
                                    len: run_len,
                                    message: e.to_string(),
                                })?;
                            self.inner
                                .read_exact(&mut buf[done + local_off..done + run_end])
                                .map_err(|e| ReadFault::MediaError {
                                    offset: phys,
                                    len: run_len,
                                    message: e.to_string(),
                                })?;
                        } else {
                            buf[done + local_off..done + run_end].fill(0);
                        }
                        local_off = run_end;
                    }

                    done += step;
                }

                Ok(valid_len)
            }
        }
    }
}
