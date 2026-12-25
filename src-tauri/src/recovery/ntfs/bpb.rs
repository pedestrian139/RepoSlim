//! NTFS `$Boot` BIOS Parameter Block (BPB) parser with strict checked arithmetic.

use std::fmt;

pub const NTFS_OEM_ID: &[u8; 8] = b"NTFS    ";
pub const MAX_CLUSTER_SIZE_BYTES: u32 = 64 * 1024 * 1024;
pub const MIN_SECTOR_SIZE_BYTES: u16 = 512;
pub const MAX_SECTOR_SIZE_BYTES: u16 = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BpbError {
    TooShort(usize),
    InvalidSignature,
    InvalidSectorSize(u16),
    InvalidSectorsPerCluster(u8),
    InvalidClusterSize(u32),
    InvalidTotalSectors,
    InvalidMftStartLcn { lcn: u64, total_clusters: u64 },
    InvalidMftRecordSize(i8),
    InvalidIndexRecordSize(i8),
    Overflow(&'static str),
}

impl fmt::Display for BpbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort(n) => write!(f, "引导扇区过短（{n} 字节，至少需要 512 字节）"),
            Self::InvalidSignature => write!(f, "未检测到 NTFS OEM 标识"),
            Self::InvalidSectorSize(s) => write!(f, "无效的逻辑扇区大小：{s}"),
            Self::InvalidSectorsPerCluster(c) => write!(f, "无效的每簇扇区数：{c}"),
            Self::InvalidClusterSize(c) => write!(f, "无效的簇大小：{c}"),
            Self::InvalidTotalSectors => write!(f, "无效的卷总扇区数"),
            Self::InvalidMftStartLcn {
                lcn,
                total_clusters,
            } => write!(f, "$MFT 起始簇号越界（{lcn} >= {total_clusters}）"),
            Self::InvalidMftRecordSize(v) => write!(f, "无效的 MFT 记录大小编码：{v}"),
            Self::InvalidIndexRecordSize(v) => write!(f, "无效的索引记录大小编码：{v}"),
            Self::Overflow(ctx) => write!(f, "NTFS BPB 算术溢出：{ctx}"),
        }
    }
}

impl std::error::Error for BpbError {}

/// Parsed and validated NTFS BPB geometry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NtfsBpb {
    pub bytes_per_sector: u32,
    pub sectors_per_cluster: u32,
    pub bytes_per_cluster: u32,
    pub total_sectors: u64,
    pub volume_size_bytes: u64,
    pub total_clusters: u64,
    pub mft_start_lcn: u64,
    pub mft_mirror_start_lcn: u64,
    pub mft_record_size: u32,
    pub index_record_size: u32,
    pub volume_serial: u64,
}

fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    let mut arr = [0u8; 8];
    arr.copy_from_slice(&buf[off..off + 8]);
    u64::from_le_bytes(arr)
}

fn decode_sectors_per_cluster(raw: u8) -> Result<u32, BpbError> {
    if raw == 0 {
        return Err(BpbError::InvalidSectorsPerCluster(raw));
    }
    if raw <= 0x80 {
        let spc = u32::from(raw);
        if !spc.is_power_of_two() {
            return Err(BpbError::InvalidSectorsPerCluster(raw));
        }
        return Ok(spc);
    }
    // Windows NTFS supports large clusters (>= 256 sectors) encoded as negative i8.
    let signed = raw as i8;
    let shift = u32::from(signed.unsigned_abs());
    if shift > 20 {
        return Err(BpbError::InvalidSectorsPerCluster(raw));
    }
    1u32.checked_shl(shift)
        .ok_or(BpbError::InvalidSectorsPerCluster(raw))
}

fn decode_record_size(raw: i8, bytes_per_cluster: u32) -> Option<u32> {
    if raw < 0 {
        let shift = u32::from(raw.unsigned_abs());
        if shift > 30 {
            return None;
        }
        1u32.checked_shl(shift)
    } else if raw > 0 {
        (raw as u32).checked_mul(bytes_per_cluster)
    } else {
        None
    }
}

impl NtfsBpb {
    pub fn parse(boot_sector: &[u8]) -> Result<Self, BpbError> {
        if boot_sector.len() < 512 {
            return Err(BpbError::TooShort(boot_sector.len()));
        }
        if &boot_sector[3..11] != NTFS_OEM_ID {
            return Err(BpbError::InvalidSignature);
        }

        let bps_u16 = read_u16_le(boot_sector, 11);
        if !bps_u16.is_power_of_two()
            || !(MIN_SECTOR_SIZE_BYTES..=MAX_SECTOR_SIZE_BYTES).contains(&bps_u16)
        {
            return Err(BpbError::InvalidSectorSize(bps_u16));
        }
        let bytes_per_sector = u32::from(bps_u16);

        let sectors_per_cluster = decode_sectors_per_cluster(boot_sector[13])?;
        let bytes_per_cluster = bytes_per_sector
            .checked_mul(sectors_per_cluster)
            .ok_or(BpbError::Overflow("bytes_per_cluster"))?;
        if !bytes_per_cluster.is_power_of_two() || bytes_per_cluster > MAX_CLUSTER_SIZE_BYTES {
            return Err(BpbError::InvalidClusterSize(bytes_per_cluster));
        }

        let total_sectors = read_u64_le(boot_sector, 40);
        if total_sectors == 0 {
            return Err(BpbError::InvalidTotalSectors);
        }
        let volume_size_bytes = total_sectors
            .checked_mul(u64::from(bytes_per_sector))
            .ok_or(BpbError::Overflow("volume_size_bytes"))?;
        let total_clusters = total_sectors / u64::from(sectors_per_cluster);
        if total_clusters == 0 {
            return Err(BpbError::InvalidTotalSectors);
        }

        let mft_start_lcn = read_u64_le(boot_sector, 48);
        if mft_start_lcn >= total_clusters {
            return Err(BpbError::InvalidMftStartLcn {
                lcn: mft_start_lcn,
                total_clusters,
            });
        }
        let mft_mirror_start_lcn = read_u64_le(boot_sector, 56);

        let raw_mft_rec = boot_sector[64] as i8;
        let mft_record_size = decode_record_size(raw_mft_rec, bytes_per_cluster)
            .filter(|&sz| sz == 1024 || sz == 4096)
            .ok_or(BpbError::InvalidMftRecordSize(raw_mft_rec))?;

        let raw_idx_rec = boot_sector[68] as i8;
        let index_record_size = decode_record_size(raw_idx_rec, bytes_per_cluster)
            .filter(|&sz| sz.is_power_of_two() && (512..=MAX_CLUSTER_SIZE_BYTES).contains(&sz))
            .ok_or(BpbError::InvalidIndexRecordSize(raw_idx_rec))?;

        let volume_serial = read_u64_le(boot_sector, 72);

        Ok(Self {
            bytes_per_sector,
            sectors_per_cluster,
            bytes_per_cluster,
            total_sectors,
            volume_size_bytes,
            total_clusters,
            mft_start_lcn,
            mft_mirror_start_lcn,
            mft_record_size,
            index_record_size,
            volume_serial,
        })
    }

    pub fn lcn_to_byte_offset(&self, lcn: u64) -> Option<u64> {
        lcn.checked_mul(u64::from(self.bytes_per_cluster))
    }
}
