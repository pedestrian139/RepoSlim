//! Cross-platform strictly read-only offline disk image & virtual disk engine
//! (`.img` / `.raw` / `.dd` / `.vhd` / `.vhdx`).
//!
//! Security invariants:
//! - Strictly `OpenOptions::new().read(true)` — zero write permissions, zero exclusive locks.
//! - File handles are strictly short-lived and closed immediately when each operation returns.
//! - Differencing VHD (`disk_type = 4`) and VHDX (`HasParent != 0`) are hard-rejected.
//! - `PartitionSliceReader` enforces hard `[base_offset, base_offset + partition_length)` bounds.

pub mod partition;
pub mod vhd;
pub mod vhdx;

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

pub use partition::{crc32_ieee, enumerate_partitions, probe_filesystem_at, ImagePartitionInfo};
use crate::recovery::reader::{read_exact_unaligned, ReadFault, VolumeReader};
use crate::rules::{is_symlink_or_reparse, strip_verbatim_prefix_str, to_fs_path};

/// Supported offline disk image / virtual disk container formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageFormat {
    Raw,
    Vhd,
    Vhdx,
}

/// Image metadata and enumerated partitions returned by `inspect_recovery_image`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryImageInfo {
    pub image_path: String,
    pub format: ImageFormat,
    pub file_size_bytes: u64,
    pub virtual_disk_size: u64,
    pub sector_size: u32,
    pub partitions: Vec<ImagePartitionInfo>,
}

/// Request selector for starting a scan against a partition inside an offline disk image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImageScanSource {
    pub image_path: String,
    pub partition_index: usize,
    pub partition_offset: u64,
    pub partition_length: u64,
    #[serde(default)]
    pub sector_size: Option<u32>,
    #[serde(default)]
    pub format: Option<ImageFormat>,
}

/// Short-lived strictly read-only file-backed [`VolumeReader`].
pub struct FileVolumeReader {
    file: Mutex<File>,
    file_len: u64,
    sector_size: u32,
    cancel_flag: Option<Arc<AtomicBool>>,
}

impl FileVolumeReader {
    /// Opens an image file strictly read-only without requesting write access or exclusive locks.
    pub fn open(
        path: &Path,
        sector_size: u32,
        cancel_flag: Option<Arc<AtomicBool>>,
    ) -> Result<Self, String> {
        if !sector_size.is_power_of_two() || !(512..=4096).contains(&sector_size) {
            return Err(format!("无效的镜像扇区大小：{sector_size}"));
        }
        let fs_path = to_fs_path(path);
        let meta =
            fs::symlink_metadata(&fs_path).map_err(|e| format!("无法读取镜像文件信息：{e}"))?;
        if is_symlink_or_reparse(&meta) || !meta.is_file() {
            return Err("拒绝打开符号链接、目录联接或非普通镜像文件".to_string());
        }
        let file = OpenOptions::new()
            .read(true)
            .open(&fs_path)
            .map_err(|e| format!("以只读方式打开镜像文件失败：{e}"))?;
        Ok(Self {
            file: Mutex::new(file),
            file_len: meta.len(),
            sector_size,
            cancel_flag,
        })
    }
}

impl VolumeReader for FileVolumeReader {
    fn volume_size(&self) -> u64 {
        self.file_len
    }

    fn sector_size(&self) -> u32 {
        self.sector_size
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, ReadFault> {
        if self
            .cancel_flag
            .as_ref()
            .is_some_and(|f| f.load(Ordering::SeqCst))
        {
            return Err(ReadFault::Cancelled);
        }
        let sector = u64::from(self.sector_size);
        let len_u64 = u64::try_from(buf.len()).map_err(|_| ReadFault::OutOfBounds {
            offset,
            len: buf.len(),
            volume_size: self.file_len,
        })?;
        if !offset.is_multiple_of(sector) || !len_u64.is_multiple_of(sector) {
            return Err(ReadFault::InvalidAlignment {
                offset,
                len: buf.len(),
                sector_size: self.sector_size,
            });
        }
        if buf.is_empty() {
            return Ok(0);
        }

        let aligned_end = if self.file_len.is_multiple_of(sector) {
            self.file_len
        } else {
            self.file_len
                .checked_add(sector - (self.file_len % sector))
                .ok_or(ReadFault::OutOfBounds {
                    offset,
                    len: buf.len(),
                    volume_size: self.file_len,
                })?
        };
        let end = offset.checked_add(len_u64).ok_or(ReadFault::OutOfBounds {
            offset,
            len: buf.len(),
            volume_size: self.file_len,
        })?;
        if offset >= self.file_len || end > aligned_end {
            return Err(ReadFault::OutOfBounds {
                offset,
                len: buf.len(),
                volume_size: self.file_len,
            });
        }

        let avail = usize::try_from((self.file_len - offset).min(len_u64)).map_err(|_| {
            ReadFault::OutOfBounds {
                offset,
                len: buf.len(),
                volume_size: self.file_len,
            }
        })?;
        let mut guard = self.file.lock().map_err(|_| ReadFault::MediaError {
            offset,
            len: avail,
            message: "只读镜像文件锁异常".to_string(),
        })?;
        guard
            .seek(SeekFrom::Start(offset))
            .map_err(|e| ReadFault::MediaError {
                offset,
                len: avail,
                message: e.to_string(),
            })?;
        let mut done = 0usize;
        while done < avail {
            let n = guard
                .read(&mut buf[done..avail])
                .map_err(|e| ReadFault::MediaError {
                    offset: offset + done as u64,
                    len: avail - done,
                    message: e.to_string(),
                })?;
            if n == 0 {
                break;
            }
            done += n;
        }
        if done < buf.len() {
            buf[done..].fill(0);
        }
        Ok(done)
    }
}

/// Hard-bounded partition window over an underlying [`VolumeReader`].
/// Never permits reading past `[base_offset, base_offset + partition_length)`.
pub struct PartitionSliceReader<R: VolumeReader> {
    inner: R,
    base_offset: u64,
    partition_length: u64,
    sector_size: u32,
}

impl<R: VolumeReader> PartitionSliceReader<R> {
    pub fn new(
        inner: R,
        base_offset: u64,
        partition_length: u64,
        sector_size: u32,
    ) -> Result<Self, String> {
        if !sector_size.is_power_of_two() || !(512..=4096).contains(&sector_size) {
            return Err(format!("无效的分区扇区大小：{sector_size}"));
        }
        let end = base_offset
            .checked_add(partition_length)
            .ok_or("分区偏移与长度溢出")?;
        if end > inner.volume_size() {
            return Err(format!(
                "分区范围越过镜像边界（{base_offset} + {partition_length} > {}）",
                inner.volume_size()
            ));
        }
        Ok(Self {
            inner,
            base_offset,
            partition_length,
            sector_size,
        })
    }
}

impl<R: VolumeReader> VolumeReader for PartitionSliceReader<R> {
    fn volume_size(&self) -> u64 {
        self.partition_length
    }

    fn sector_size(&self) -> u32 {
        self.sector_size
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, ReadFault> {
        let sector = u64::from(self.sector_size);
        let len_u64 = u64::try_from(buf.len()).map_err(|_| ReadFault::OutOfBounds {
            offset,
            len: buf.len(),
            volume_size: self.partition_length,
        })?;
        if !offset.is_multiple_of(sector) || !len_u64.is_multiple_of(sector) {
            return Err(ReadFault::InvalidAlignment {
                offset,
                len: buf.len(),
                sector_size: self.sector_size,
            });
        }
        if buf.is_empty() {
            return Ok(0);
        }

        let aligned_part_end = if self.partition_length.is_multiple_of(sector) {
            self.partition_length
        } else {
            self.partition_length
                .checked_add(sector - (self.partition_length % sector))
                .ok_or(ReadFault::OutOfBounds {
                    offset,
                    len: buf.len(),
                    volume_size: self.partition_length,
                })?
        };
        let end = offset.checked_add(len_u64).ok_or(ReadFault::OutOfBounds {
            offset,
            len: buf.len(),
            volume_size: self.partition_length,
        })?;
        if offset >= self.partition_length || end > aligned_part_end {
            return Err(ReadFault::OutOfBounds {
                offset,
                len: buf.len(),
                volume_size: self.partition_length,
            });
        }

        let valid_len =
            usize::try_from((self.partition_length - offset).min(len_u64)).map_err(|_| {
                ReadFault::OutOfBounds {
                    offset,
                    len: buf.len(),
                    volume_size: self.partition_length,
                }
            })?;
        let phys_offset = self
            .base_offset
            .checked_add(offset)
            .ok_or(ReadFault::OutOfBounds {
                offset,
                len: buf.len(),
                volume_size: self.partition_length,
            })?;

        let inner_sector = u64::from(self.inner.sector_size());
        if phys_offset.is_multiple_of(inner_sector)
            && valid_len == buf.len()
            && (buf.len() as u64).is_multiple_of(inner_sector)
        {
            return self.inner.read_at(phys_offset, buf);
        }

        read_exact_unaligned(&mut self.inner, phys_offset, &mut buf[..valid_len])?;
        if valid_len < buf.len() {
            buf[valid_len..].fill(0);
        }
        Ok(valid_len)
    }
}

/// Detects `Vhdx` / `Vhd` / `Raw` format strictly via read-only header/footer signatures.
pub fn detect_image_format(path: &Path) -> Result<(ImageFormat, u64), String> {
    let fs_path = to_fs_path(path);
    let meta = fs::symlink_metadata(&fs_path).map_err(|e| format!("无法读取镜像文件信息：{e}"))?;
    if is_symlink_or_reparse(&meta) || !meta.is_file() {
        return Err("拒绝打开符号链接、目录联接或非普通镜像文件".to_string());
    }
    let file_len = meta.len();
    let mut file = OpenOptions::new()
        .read(true)
        .open(&fs_path)
        .map_err(|e| format!("以只读方式打开镜像文件失败：{e}"))?;

    if file_len >= 8 {
        let mut head = [0u8; 8];
        file.read_exact(&mut head)
            .map_err(|e| format!("读取镜像文件头失败：{e}"))?;
        if &head == vhdx::VHDX_FILE_SIGNATURE {
            return Ok((ImageFormat::Vhdx, file_len));
        }
    }

    if file_len >= vhd::VHD_FOOTER_SIZE as u64 {
        file.seek(SeekFrom::Start(file_len - vhd::VHD_FOOTER_SIZE as u64))
            .map_err(|e| format!("定位镜像文件尾失败：{e}"))?;
        let mut tail = [0u8; vhd::VHD_FOOTER_SIZE];
        file.read_exact(&mut tail)
            .map_err(|e| format!("读取镜像文件尾失败：{e}"))?;
        let ext_is_vhd = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("vhd"));
        if vhd::has_valid_vhd_footer(&tail)
            || (&tail[0..8] == vhd::VHD_FOOTER_COOKIE && ext_is_vhd)
        {
            return Ok((ImageFormat::Vhd, file_len));
        }
    }

    Ok((ImageFormat::Raw, file_len))
}

/// Opens a disk-level strictly read-only [`VolumeReader`] for the specified container format.
pub fn open_disk_image_reader(
    path: &Path,
    format: ImageFormat,
    cancel_flag: Option<Arc<AtomicBool>>,
) -> Result<Box<dyn VolumeReader>, String> {
    match format {
        ImageFormat::Raw => {
            let reader = FileVolumeReader::open(path, 512, cancel_flag)?;
            Ok(Box::new(reader))
        }
        ImageFormat::Vhd => {
            let reader = vhd::VhdReader::open(path, cancel_flag)?;
            Ok(Box::new(reader))
        }
        ImageFormat::Vhdx => {
            let reader = vhdx::VhdxReader::open(path, cancel_flag)?;
            Ok(Box::new(reader))
        }
    }
}

/// Inspects an offline `.img` / `.raw` / `.dd` / `.vhd` / `.vhdx` image, enumerates partitions,
/// probes filesystems, and immediately drops the file handle before returning.
pub fn inspect_disk_image(path: &Path) -> Result<RecoveryImageInfo, String> {
    let (format, file_size_bytes) = detect_image_format(path)?;
    let mut reader = open_disk_image_reader(path, format, None)?;
    let virtual_disk_size = reader.volume_size();
    let (partitions, sector_size) = enumerate_partitions(&mut *reader);
    drop(reader);

    Ok(RecoveryImageInfo {
        image_path: strip_verbatim_prefix_str(&path.to_string_lossy()),
        format,
        file_size_bytes,
        virtual_disk_size,
        sector_size,
        partitions,
    })
}

/// Opens a hard-bounded read-only [`PartitionSliceReader`] for an explicit partition range.
pub fn open_image_partition_reader_at(
    path: &Path,
    format: ImageFormat,
    partition_offset: u64,
    partition_length: u64,
    sector_size: u32,
    cancel_flag: Option<Arc<AtomicBool>>,
) -> Result<PartitionSliceReader<Box<dyn VolumeReader>>, String> {
    let disk = open_disk_image_reader(path, format, cancel_flag)?;
    PartitionSliceReader::new(disk, partition_offset, partition_length, sector_size)
}

/// Opened partition reader bundle returned by [`open_image_partition_reader`].
pub type OpenedImagePartition = (
    PartitionSliceReader<Box<dyn VolumeReader>>,
    ImageFormat,
    ImagePartitionInfo,
);

/// Opens a hard-bounded read-only [`PartitionSliceReader`] by partition index.
pub fn open_image_partition_reader(
    path: &Path,
    partition_index: usize,
    cancel_flag: Option<Arc<AtomicBool>>,
) -> Result<OpenedImagePartition, String> {
    let info = inspect_disk_image(path)?;
    let part = info
        .partitions
        .into_iter()
        .find(|p| p.index == partition_index)
        .ok_or_else(|| format!("未在镜像中找到索引为 {partition_index} 的分区"))?;
    let reader = open_image_partition_reader_at(
        path,
        info.format,
        part.start_offset,
        part.length,
        info.sector_size,
        cancel_flag,
    )?;
    Ok((reader, info.format, part))
}
