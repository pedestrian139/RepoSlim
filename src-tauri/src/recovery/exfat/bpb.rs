//! exFAT Volume Boot Record (VBR) parser with strict checked arithmetic.

use std::fmt;

pub const EXFAT_OEM_ID: &[u8; 8] = b"EXFAT   ";
pub const EXFAT_MIN_CLUSTER: u32 = 2;
pub const EXFAT_MAX_CLUSTER_COUNT: u32 = 0xFFFF_FFF5;
pub const EXFAT_MAX_TOTAL_SHIFT: u8 = 25; // max 32 MiB per cluster

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExfatBpbError {
    TooShort(usize),
    InvalidSignature,
    InvalidBytesPerSectorShift(u8),
    InvalidClusterShift { sector_shift: u8, cluster_shift: u8 },
    InvalidNumberOfFats(u8),
    InvalidVolumeLength,
    InvalidFatLayout,
    InvalidClusterHeapLayout,
    InvalidClusterCount(u32),
    InvalidRootCluster(u32),
    Overflow(&'static str),
}

impl fmt::Display for ExfatBpbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort(n) => write!(f, "exFAT 引导扇区过短（{n} 字节，至少需要 512 字节）"),
            Self::InvalidSignature => write!(f, "未检测到 exFAT OEM 标识"),
            Self::InvalidBytesPerSectorShift(s) => write!(f, "无效的扇区字节移位：{s}"),
            Self::InvalidClusterShift {
                sector_shift,
                cluster_shift,
            } => write!(
                f,
                "无效的每簇扇区移位：sector_shift={sector_shift}, cluster_shift={cluster_shift}"
            ),
            Self::InvalidNumberOfFats(n) => write!(f, "无效的 FAT 表数量：{n}"),
            Self::InvalidVolumeLength => write!(f, "无效的 exFAT 卷总扇区数"),
            Self::InvalidFatLayout => write!(f, "exFAT FAT 区域布局非法"),
            Self::InvalidClusterHeapLayout => write!(f, "exFAT 簇堆区域超出卷边界"),
            Self::InvalidClusterCount(c) => write!(f, "无效的 exFAT 簇总数：{c}"),
            Self::InvalidRootCluster(c) => write!(f, "exFAT 根目录首簇越界：{c}"),
            Self::Overflow(ctx) => write!(f, "exFAT BPB 算术溢出：{ctx}"),
        }
    }
}

impl std::error::Error for ExfatBpbError {}

/// Parsed and validated exFAT VBR geometry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExfatBpb {
    pub bytes_per_sector_shift: u8,
    pub sectors_per_cluster_shift: u8,
    pub bytes_per_sector: u32,
    pub sectors_per_cluster: u32,
    pub bytes_per_cluster: u32,
    pub volume_length_sectors: u64,
    pub volume_size_bytes: u64,
    pub fat_offset_sectors: u32,
    pub fat_length_sectors: u32,
    pub cluster_heap_offset_sectors: u32,
    pub cluster_count: u32,
    pub first_cluster_of_root_dir: u32,
    pub volume_serial: u32,
    pub number_of_fats: u8,
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    let mut arr = [0u8; 8];
    arr.copy_from_slice(&buf[off..off + 8]);
    u64::from_le_bytes(arr)
}

impl ExfatBpb {
    pub fn parse(boot_sector: &[u8]) -> Result<Self, ExfatBpbError> {
        if boot_sector.len() < 512 {
            return Err(ExfatBpbError::TooShort(boot_sector.len()));
        }
        if &boot_sector[3..11] != EXFAT_OEM_ID {
            return Err(ExfatBpbError::InvalidSignature);
        }

        let volume_length_sectors = read_u64_le(boot_sector, 72);
        if volume_length_sectors == 0 {
            return Err(ExfatBpbError::InvalidVolumeLength);
        }

        let fat_offset_sectors = read_u32_le(boot_sector, 80);
        let fat_length_sectors = read_u32_le(boot_sector, 84);
        let cluster_heap_offset_sectors = read_u32_le(boot_sector, 88);
        let cluster_count = read_u32_le(boot_sector, 92);
        let first_cluster_of_root_dir = read_u32_le(boot_sector, 96);
        let volume_serial = read_u32_le(boot_sector, 100);
        let bytes_per_sector_shift = boot_sector[108];
        let sectors_per_cluster_shift = boot_sector[109];
        let number_of_fats = boot_sector[110];

        if !(9..=12).contains(&bytes_per_sector_shift) {
            return Err(ExfatBpbError::InvalidBytesPerSectorShift(
                bytes_per_sector_shift,
            ));
        }
        let total_shift = bytes_per_sector_shift
            .checked_add(sectors_per_cluster_shift)
            .ok_or(ExfatBpbError::InvalidClusterShift {
                sector_shift: bytes_per_sector_shift,
                cluster_shift: sectors_per_cluster_shift,
            })?;
        if total_shift > EXFAT_MAX_TOTAL_SHIFT {
            return Err(ExfatBpbError::InvalidClusterShift {
                sector_shift: bytes_per_sector_shift,
                cluster_shift: sectors_per_cluster_shift,
            });
        }
        if !(1..=2).contains(&number_of_fats) {
            return Err(ExfatBpbError::InvalidNumberOfFats(number_of_fats));
        }
        if cluster_count == 0 || cluster_count > EXFAT_MAX_CLUSTER_COUNT {
            return Err(ExfatBpbError::InvalidClusterCount(cluster_count));
        }

        let bytes_per_sector = 1u32
            .checked_shl(u32::from(bytes_per_sector_shift))
            .ok_or(ExfatBpbError::Overflow("bytes_per_sector"))?;
        let sectors_per_cluster = 1u32
            .checked_shl(u32::from(sectors_per_cluster_shift))
            .ok_or(ExfatBpbError::Overflow("sectors_per_cluster"))?;
        let bytes_per_cluster = 1u32
            .checked_shl(u32::from(total_shift))
            .ok_or(ExfatBpbError::Overflow("bytes_per_cluster"))?;
        let volume_size_bytes = volume_length_sectors
            .checked_mul(u64::from(bytes_per_sector))
            .ok_or(ExfatBpbError::Overflow("volume_size_bytes"))?;

        // Validate FAT region sits after the 24-sector VBR region and before cluster heap.
        if fat_offset_sectors < 24 || fat_length_sectors == 0 {
            return Err(ExfatBpbError::InvalidFatLayout);
        }
        let all_fats_sectors = u64::from(fat_length_sectors)
            .checked_mul(u64::from(number_of_fats))
            .ok_or(ExfatBpbError::Overflow("all_fats_sectors"))?;
        let fat_end_sectors = u64::from(fat_offset_sectors)
            .checked_add(all_fats_sectors)
            .ok_or(ExfatBpbError::Overflow("fat_end_sectors"))?;
        if fat_end_sectors > u64::from(cluster_heap_offset_sectors) {
            return Err(ExfatBpbError::InvalidFatLayout);
        }

        let heap_sectors = u64::from(cluster_count)
            .checked_mul(u64::from(sectors_per_cluster))
            .ok_or(ExfatBpbError::Overflow("heap_sectors"))?;
        let heap_end_sectors = u64::from(cluster_heap_offset_sectors)
            .checked_add(heap_sectors)
            .ok_or(ExfatBpbError::Overflow("heap_end_sectors"))?;
        if heap_end_sectors > volume_length_sectors {
            return Err(ExfatBpbError::InvalidClusterHeapLayout);
        }

        let max_cluster = cluster_count
            .checked_add(1)
            .ok_or(ExfatBpbError::Overflow("max_cluster"))?;
        if first_cluster_of_root_dir < EXFAT_MIN_CLUSTER || first_cluster_of_root_dir > max_cluster
        {
            return Err(ExfatBpbError::InvalidRootCluster(first_cluster_of_root_dir));
        }

        Ok(Self {
            bytes_per_sector_shift,
            sectors_per_cluster_shift,
            bytes_per_sector,
            sectors_per_cluster,
            bytes_per_cluster,
            volume_length_sectors,
            volume_size_bytes,
            fat_offset_sectors,
            fat_length_sectors,
            cluster_heap_offset_sectors,
            cluster_count,
            first_cluster_of_root_dir,
            volume_serial,
            number_of_fats,
        })
    }

    #[inline]
    pub fn max_cluster(&self) -> u32 {
        self.cluster_count.saturating_add(1)
    }

    #[inline]
    pub fn is_valid_cluster(&self, cluster: u32) -> bool {
        cluster >= EXFAT_MIN_CLUSTER && cluster <= self.max_cluster()
    }

    /// Converts an exFAT cluster index (`2..=cluster_count + 1`) to its byte offset on volume.
    pub fn cluster_to_byte_offset(&self, cluster: u32) -> Option<u64> {
        if !self.is_valid_cluster(cluster) {
            return None;
        }
        let heap_byte_off =
            u64::from(self.cluster_heap_offset_sectors).checked_mul(u64::from(self.bytes_per_sector))?;
        let rel = u64::from(cluster - EXFAT_MIN_CLUSTER);
        let cluster_off = rel.checked_mul(u64::from(self.bytes_per_cluster))?;
        let total = heap_byte_off.checked_add(cluster_off)?;
        if total >= self.volume_size_bytes {
            return None;
        }
        Some(total)
    }

    /// Byte offset of the 32-bit entry for `cluster` inside the primary FAT table.
    pub fn fat_entry_byte_offset(&self, cluster: u32) -> Option<u64> {
        if !self.is_valid_cluster(cluster) {
            return None;
        }
        let fat_base =
            u64::from(self.fat_offset_sectors).checked_mul(u64::from(self.bytes_per_sector))?;
        let fat_bytes =
            u64::from(self.fat_length_sectors).checked_mul(u64::from(self.bytes_per_sector))?;
        let entry_rel = u64::from(cluster).checked_mul(4)?;
        let entry_end = entry_rel.checked_add(4)?;
        if entry_end > fat_bytes {
            return None;
        }
        fat_base.checked_add(entry_rel)
    }
}
