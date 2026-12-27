//! Tolerant yet geometrically strict FAT32 BPB parser with checked arithmetic.

use std::fmt;

pub const FAT32_MIN_CLUSTER: u32 = 2;
pub const FAT32_MIN_CLUSTERS: u32 = 65_525;
pub const FAT32_MAX_CLUSTER_COUNT: u32 = 0x0FFF_FFF5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fat32ParseError {
    TooShort(usize),
    InvalidBytesPerSector(u16),
    InvalidSectorsPerCluster(u8),
    InvalidReservedSectors(u16),
    InvalidNumFats(u8),
    NonZeroRootEntCnt(u16),
    NonZeroFatSz16(u16),
    ZeroFatSz32,
    InvalidTotalSectors,
    NoDataRegion,
    NotFat32ClusterCount(u64),
    InvalidRootCluster(u32),
    Overflow(&'static str),
}

impl fmt::Display for Fat32ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort(n) => write!(f, "FAT32 引导扇区过短（{n} 字节，至少需要 512 字节）"),
            Self::InvalidBytesPerSector(v) => write!(f, "无效的 FAT32 每扇区字节数：{v}"),
            Self::InvalidSectorsPerCluster(v) => write!(f, "无效的 FAT32 每簇扇区数：{v}"),
            Self::InvalidReservedSectors(v) => write!(f, "无效的 FAT32 保留扇区数：{v}"),
            Self::InvalidNumFats(v) => write!(f, "无效的 FAT32 FAT 表数量：{v}"),
            Self::NonZeroRootEntCnt(v) => write!(f, "FAT32 root_ent_cnt 必须为 0（实际 {v}）"),
            Self::NonZeroFatSz16(v) => write!(f, "FAT32 fat_sz_16 必须为 0（实际 {v}）"),
            Self::ZeroFatSz32 => write!(f, "FAT32 fat_sz_32 不能为 0"),
            Self::InvalidTotalSectors => write!(f, "无效的 FAT32 总扇区数"),
            Self::NoDataRegion => write!(f, "FAT32 引导参数异常：不存在有效数据区"),
            Self::NotFat32ClusterCount(c) => {
                write!(f, "簇总数 {c} 不符合 FAT32 几何范围（至少 {FAT32_MIN_CLUSTERS}）")
            }
            Self::InvalidRootCluster(c) => write!(f, "FAT32 根目录首簇越界：{c}"),
            Self::Overflow(ctx) => write!(f, "FAT32 BPB 算术溢出：{ctx}"),
        }
    }
}

impl std::error::Error for Fat32ParseError {}

/// Parsed and geometrically validated FAT32 BPB.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fat32Bpb {
    pub bytes_per_sector: u16,
    pub sectors_per_cluster: u8,
    pub bytes_per_cluster: u32,
    pub reserved_sectors: u16,
    pub num_fats: u8,
    pub fat_sz_32: u32,
    pub total_sectors: u64,
    pub volume_size_bytes: u64,
    pub first_data_sector: u64,
    pub count_of_clusters: u32,
    pub root_cluster: u32,
    pub volume_serial: u32,
}

fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

impl Fat32Bpb {
    /// Parses a FAT32 boot sector using strictly geometric fields (no OEM/label/boot-sig checks).
    pub fn parse(boot_sector: &[u8]) -> Result<Self, Fat32ParseError> {
        if boot_sector.len() < 512 {
            return Err(Fat32ParseError::TooShort(boot_sector.len()));
        }

        let bytes_per_sector = read_u16_le(boot_sector, 11);
        if !matches!(bytes_per_sector, 512 | 1024 | 2048 | 4096) {
            return Err(Fat32ParseError::InvalidBytesPerSector(bytes_per_sector));
        }

        let sectors_per_cluster = boot_sector[13];
        if !sectors_per_cluster.is_power_of_two() || !(1..=128).contains(&sectors_per_cluster) {
            return Err(Fat32ParseError::InvalidSectorsPerCluster(
                sectors_per_cluster,
            ));
        }

        let reserved_sectors = read_u16_le(boot_sector, 14);
        if reserved_sectors < 1 {
            return Err(Fat32ParseError::InvalidReservedSectors(reserved_sectors));
        }

        let num_fats = boot_sector[16];
        if num_fats < 1 {
            return Err(Fat32ParseError::InvalidNumFats(num_fats));
        }

        let root_ent_cnt = read_u16_le(boot_sector, 17);
        if root_ent_cnt != 0 {
            return Err(Fat32ParseError::NonZeroRootEntCnt(root_ent_cnt));
        }

        let tot_sec_16 = read_u16_le(boot_sector, 19);
        let fat_sz_16 = read_u16_le(boot_sector, 22);
        if fat_sz_16 != 0 {
            return Err(Fat32ParseError::NonZeroFatSz16(fat_sz_16));
        }

        let tot_sec_32 = read_u32_le(boot_sector, 32);
        let fat_sz_32 = read_u32_le(boot_sector, 36);
        if fat_sz_32 == 0 {
            return Err(Fat32ParseError::ZeroFatSz32);
        }

        let root_cluster = read_u32_le(boot_sector, 44);
        let volume_serial = read_u32_le(boot_sector, 67);

        let total_sectors = if tot_sec_32 != 0 {
            u64::from(tot_sec_32)
        } else {
            u64::from(tot_sec_16)
        };
        if total_sectors == 0 {
            return Err(Fat32ParseError::InvalidTotalSectors);
        }

        let bps_u64 = u64::from(bytes_per_sector);
        let spc_u64 = u64::from(sectors_per_cluster);
        let bytes_per_cluster = u32::from(bytes_per_sector)
            .checked_mul(u32::from(sectors_per_cluster))
            .ok_or(Fat32ParseError::Overflow("bytes_per_cluster"))?;
        let volume_size_bytes = total_sectors
            .checked_mul(bps_u64)
            .ok_or(Fat32ParseError::Overflow("volume_size_bytes"))?;
        let _fat_bytes = u64::from(fat_sz_32)
            .checked_mul(bps_u64)
            .ok_or(Fat32ParseError::Overflow("fat_bytes"))?;
        let fat_sectors_total = u64::from(num_fats)
            .checked_mul(u64::from(fat_sz_32))
            .ok_or(Fat32ParseError::Overflow("fat_sectors_total"))?;
        let first_data_sector = u64::from(reserved_sectors)
            .checked_add(fat_sectors_total)
            .ok_or(Fat32ParseError::Overflow("first_data_sector"))?;

        if total_sectors <= first_data_sector {
            return Err(Fat32ParseError::NoDataRegion);
        }
        let data_sectors = total_sectors
            .checked_sub(first_data_sector)
            .ok_or(Fat32ParseError::Overflow("data_sectors"))?;
        let count_of_clusters_u64 = data_sectors / spc_u64;
        if count_of_clusters_u64 < u64::from(FAT32_MIN_CLUSTERS)
            || count_of_clusters_u64 > u64::from(FAT32_MAX_CLUSTER_COUNT)
        {
            return Err(Fat32ParseError::NotFat32ClusterCount(count_of_clusters_u64));
        }

        let count_of_clusters = count_of_clusters_u64 as u32;
        let max_cluster = count_of_clusters
            .checked_add(1)
            .ok_or(Fat32ParseError::Overflow("max_cluster"))?;
        if !(FAT32_MIN_CLUSTER..=max_cluster).contains(&root_cluster) {
            return Err(Fat32ParseError::InvalidRootCluster(root_cluster));
        }

        Ok(Self {
            bytes_per_sector,
            sectors_per_cluster,
            bytes_per_cluster,
            reserved_sectors,
            num_fats,
            fat_sz_32,
            total_sectors,
            volume_size_bytes,
            first_data_sector,
            count_of_clusters,
            root_cluster,
            volume_serial,
        })
    }

    #[inline]
    pub fn bytes_per_cluster(&self) -> u32 {
        self.bytes_per_cluster
    }

    #[inline]
    pub fn max_cluster(&self) -> u32 {
        self.count_of_clusters.saturating_add(1)
    }

    #[inline]
    pub fn is_valid_cluster(&self, cluster: u32) -> bool {
        cluster >= FAT32_MIN_CLUSTER && cluster <= self.max_cluster()
    }

    /// Converts a FAT32 cluster index (`2..=max_cluster`) to its byte offset on volume.
    pub fn cluster_to_byte_offset(&self, cluster: u32) -> Option<u64> {
        if !self.is_valid_cluster(cluster) {
            return None;
        }
        let data_base = self
            .first_data_sector
            .checked_mul(u64::from(self.bytes_per_sector))?;
        let rel = u64::from(cluster - FAT32_MIN_CLUSTER);
        let bpc = u64::from(self.bytes_per_cluster);
        let cluster_off = rel.checked_mul(bpc)?;
        let total = data_base.checked_add(cluster_off)?;
        let end = total.checked_add(bpc)?;
        if end > self.volume_size_bytes {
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
            u64::from(self.reserved_sectors).checked_mul(u64::from(self.bytes_per_sector))?;
        let fat_bytes = u64::from(self.fat_sz_32).checked_mul(u64::from(self.bytes_per_sector))?;
        let entry_rel = u64::from(cluster).checked_mul(4)?;
        let entry_end = entry_rel.checked_add(4)?;
        if entry_end > fat_bytes {
            return None;
        }
        fat_base.checked_add(entry_rel)
    }
}
