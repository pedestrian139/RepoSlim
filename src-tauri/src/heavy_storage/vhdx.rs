use super::{
    normalize_windows_path, symlink_meta_no_follow, to_long_fs_path, HeavyStorageKind,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

pub const VHDX_FILE_SIGNATURE: &[u8; 8] = b"vhdxfile";
pub const REGION_TABLE_SIGNATURE: &[u8; 4] = b"regi";
pub const METADATA_TABLE_SIGNATURE: &[u8; 8] = b"metadata";

pub const REGION_TABLE_1_OFFSET: u64 = 0x3_0000;
pub const REGION_TABLE_2_OFFSET: u64 = 0x4_0000;
pub const REGION_TABLE_SIZE: usize = 0x1_0000;
pub const METADATA_TABLE_SIZE: usize = 0x1_0000;

pub const MAX_REGION_ENTRIES: usize = 2047;
pub const MAX_METADATA_ENTRIES: usize = 2047;

pub const MIN_REGION_FILE_OFFSET: u64 = 0x10_0000;
pub const REGION_ALIGNMENT: u64 = 0x10_0000;
pub const MAX_METADATA_REGION_LEN: u32 = 64 * 1024 * 1024;

/// `[MS-VHDX]` Metadata Region GUID: `8B7CA206-4790-4B9A-B8FE-575F050F886E`.
pub const METADATA_REGION_GUID: [u8; 16] = [
    0x06, 0xA2, 0x7C, 0x8B, 0x90, 0x47, 0x9A, 0x4B, 0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88,
    0x6E,
];

/// `[MS-VHDX]` Virtual Disk Size metadata item GUID: `2FA54224-CD1B-4876-B211-5DBED83BF4B8`.
pub const VIRTUAL_DISK_SIZE_GUID: [u8; 16] = [
    0x24, 0x42, 0xA5, 0x2F, 0x1B, 0xCD, 0x76, 0x48, 0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4,
    0xB8,
];

const CRC32C_POLY_REVERSED: u32 = 0x82F6_3B78;

const CRC32C_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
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

/// Compute Castagnoli CRC-32C over a 64 KiB `[MS-VHDX]` region table with bytes `4..8` zeroed.
pub fn crc32c_region_table(table: &[u8; REGION_TABLE_SIZE]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for (idx, &byte) in table.iter().enumerate() {
        let b = if (4..8).contains(&idx) { 0 } else { byte };
        crc = CRC32C_TABLE[((crc ^ u32::from(b)) & 0xFF) as usize] ^ (crc >> 8);
    }
    !crc
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VhdxMetadataStatus {
    Parsed,
    Locked,
    InvalidFormat,
    ReadError,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VhdxMetadataInfo {
    pub vhdx_path: String,
    pub actual_size_bytes: u64,
    pub virtual_size_bytes: Option<u64>,
    pub status: VhdxMetadataStatus,
    pub status_note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VhdxReclaimGuide {
    pub title: String,
    pub steps: Vec<String>,
    pub commands: Vec<String>,
    pub optional_command: Option<String>,
    pub optional_note: Option<String>,
    pub disclaimer: String,
}

#[derive(Debug)]
pub enum VhdxParseError {
    Truncated,
    InvalidMagic,
    InvalidRegionTable,
    MissingMetadataRegion,
    InvalidMetadataTable,
    MissingVirtualDiskSize,
    OutOfBounds,
    InvalidVirtualDiskSize,
    Io(io::Error),
}

impl From<io::Error> for VhdxParseError {
    fn from(err: io::Error) -> Self {
        if err.kind() == io::ErrorKind::UnexpectedEof {
            Self::Truncated
        } else {
            Self::Io(err)
        }
    }
}

fn read_u32_le(slice: &[u8], offset: usize) -> Option<u32> {
    let bytes: [u8; 4] = slice.get(offset..offset + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn read_u16_le(slice: &[u8], offset: usize) -> Option<u16> {
    let bytes: [u8; 2] = slice.get(offset..offset + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

fn read_u64_le(slice: &[u8], offset: usize) -> Option<u64> {
    let bytes: [u8; 8] = slice.get(offset..offset + 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

fn parse_region_table_for_metadata(table: &[u8; REGION_TABLE_SIZE]) -> Result<(u64, u32), VhdxParseError> {
    if &table[0..4] != REGION_TABLE_SIGNATURE {
        return Err(VhdxParseError::InvalidRegionTable);
    }
    let stored_checksum = read_u32_le(table, 4).ok_or(VhdxParseError::InvalidRegionTable)?;
    if crc32c_region_table(table) != stored_checksum {
        return Err(VhdxParseError::InvalidRegionTable);
    }
    let entry_count = read_u32_le(table, 8).ok_or(VhdxParseError::InvalidRegionTable)? as usize;
    let reserved = read_u32_le(table, 12).ok_or(VhdxParseError::InvalidRegionTable)?;
    if entry_count > MAX_REGION_ENTRIES || reserved != 0 {
        return Err(VhdxParseError::InvalidRegionTable);
    }

    for i in 0..entry_count {
        let base = 16usize
            .checked_add(i.checked_mul(32).ok_or(VhdxParseError::OutOfBounds)?)
            .ok_or(VhdxParseError::OutOfBounds)?;
        let entry = table.get(base..base + 32).ok_or(VhdxParseError::OutOfBounds)?;
        if entry[0..16] == METADATA_REGION_GUID {
            let file_offset = read_u64_le(entry, 16).ok_or(VhdxParseError::InvalidRegionTable)?;
            let length = read_u32_le(entry, 24).ok_or(VhdxParseError::InvalidRegionTable)?;
            return Ok((file_offset, length));
        }
    }

    Err(VhdxParseError::MissingMetadataRegion)
}

/// Pure, strictly bounds-checked read-only parser for `[MS-VHDX]` Virtual Disk Size.
/// Reads at most ~128 KiB total via seeks and never loads the full image file.
pub fn parse_vhdx_virtual_size_from_reader<R: Read + Seek>(
    reader: &mut R,
    file_len: u64,
) -> Result<u64, VhdxParseError> {
    let min_table_1_end = REGION_TABLE_1_OFFSET
        .checked_add(REGION_TABLE_SIZE as u64)
        .ok_or(VhdxParseError::OutOfBounds)?;
    if file_len < min_table_1_end {
        return Err(VhdxParseError::Truncated);
    }

    reader.seek(SeekFrom::Start(0))?;
    let mut magic = [0u8; 8];
    reader.read_exact(&mut magic)?;
    if &magic != VHDX_FILE_SIGNATURE {
        return Err(VhdxParseError::InvalidMagic);
    }

    let mut table_buf = vec![0u8; REGION_TABLE_SIZE];
    reader.seek(SeekFrom::Start(REGION_TABLE_1_OFFSET))?;
    reader.read_exact(&mut table_buf)?;
    let table_1: &[u8; REGION_TABLE_SIZE] = table_buf
        .as_slice()
        .try_into()
        .map_err(|_| VhdxParseError::InvalidRegionTable)?;

    let first_attempt = parse_region_table_for_metadata(table_1);
    let (meta_offset, meta_len) = match first_attempt {
        Ok(found) => found,
        Err(first_err) => {
            let table_2_end = REGION_TABLE_2_OFFSET
                .checked_add(REGION_TABLE_SIZE as u64)
                .ok_or(VhdxParseError::OutOfBounds)?;
            if file_len < table_2_end {
                return Err(first_err);
            }
            reader.seek(SeekFrom::Start(REGION_TABLE_2_OFFSET))?;
            reader.read_exact(&mut table_buf)?;
            let table_2: &[u8; REGION_TABLE_SIZE] = table_buf
                .as_slice()
                .try_into()
                .map_err(|_| VhdxParseError::InvalidRegionTable)?;
            parse_region_table_for_metadata(table_2)?
        }
    };

    if meta_offset < MIN_REGION_FILE_OFFSET
        || meta_offset % REGION_ALIGNMENT != 0
        || meta_len < METADATA_TABLE_SIZE as u32
        || meta_len > MAX_METADATA_REGION_LEN
        || u64::from(meta_len) % REGION_ALIGNMENT != 0
    {
        return Err(VhdxParseError::OutOfBounds);
    }
    let meta_end = meta_offset
        .checked_add(u64::from(meta_len))
        .ok_or(VhdxParseError::OutOfBounds)?;
    if meta_end > file_len {
        return Err(VhdxParseError::OutOfBounds);
    }

    reader.seek(SeekFrom::Start(meta_offset))?;
    let mut meta_buf = vec![0u8; METADATA_TABLE_SIZE];
    reader.read_exact(&mut meta_buf)?;
    if &meta_buf[0..8] != METADATA_TABLE_SIGNATURE {
        return Err(VhdxParseError::InvalidMetadataTable);
    }
    let entry_count = read_u16_le(&meta_buf, 10).ok_or(VhdxParseError::InvalidMetadataTable)? as usize;
    if entry_count > MAX_METADATA_ENTRIES {
        return Err(VhdxParseError::InvalidMetadataTable);
    }

    let mut found_item: Option<(u32, u32)> = None;
    for i in 0..entry_count {
        let base = 32usize
            .checked_add(i.checked_mul(32).ok_or(VhdxParseError::OutOfBounds)?)
            .ok_or(VhdxParseError::OutOfBounds)?;
        let entry = meta_buf
            .get(base..base + 32)
            .ok_or(VhdxParseError::OutOfBounds)?;
        if entry[0..16] == VIRTUAL_DISK_SIZE_GUID {
            let item_offset = read_u32_le(entry, 16).ok_or(VhdxParseError::InvalidMetadataTable)?;
            let item_length = read_u32_le(entry, 20).ok_or(VhdxParseError::InvalidMetadataTable)?;
            found_item = Some((item_offset, item_length));
            break;
        }
    }

    let (item_offset, item_length) = found_item.ok_or(VhdxParseError::MissingVirtualDiskSize)?;
    if item_length != 8 || item_offset < METADATA_TABLE_SIZE as u32 {
        return Err(VhdxParseError::OutOfBounds);
    }
    let rel_end = u64::from(item_offset)
        .checked_add(8)
        .ok_or(VhdxParseError::OutOfBounds)?;
    if rel_end > u64::from(meta_len) {
        return Err(VhdxParseError::OutOfBounds);
    }

    let abs_pos = meta_offset
        .checked_add(u64::from(item_offset))
        .ok_or(VhdxParseError::OutOfBounds)?;
    let abs_end = abs_pos.checked_add(8).ok_or(VhdxParseError::OutOfBounds)?;
    if abs_end > file_len {
        return Err(VhdxParseError::OutOfBounds);
    }

    reader.seek(SeekFrom::Start(abs_pos))?;
    let mut size_bytes = [0u8; 8];
    reader.read_exact(&mut size_bytes)?;
    let virtual_size = u64::from_le_bytes(size_bytes);
    if virtual_size == 0 || virtual_size % 512 != 0 {
        return Err(VhdxParseError::InvalidVirtualDiskSize);
    }

    Ok(virtual_size)
}

/// Classify an open error for a `.vhdx` file. Win32 `32` (`ERROR_SHARING_VIOLATION`)
/// and `33` (`ERROR_LOCK_VIOLATION`) degrade gracefully to [`VhdxMetadataStatus::Locked`].
pub fn classify_vhdx_open_error(err: &io::Error) -> VhdxMetadataStatus {
    if matches!(err.raw_os_error(), Some(32 | 33)) {
        VhdxMetadataStatus::Locked
    } else {
        VhdxMetadataStatus::ReadError
    }
}

/// Read-only inspection of a local `.vhdx` file without following symlinks/junctions,
/// mounting, or opening with write access.
pub fn inspect_vhdx_file(path: &Path) -> Option<VhdxMetadataInfo> {
    let meta = symlink_meta_no_follow(path).ok()?;
    if super::is_symlink_or_reparse(&meta) || !meta.is_file() {
        return None;
    }

    let actual_size_bytes = meta.len();
    let display_path = normalize_windows_path(&path.to_string_lossy());
    let fs_path = to_long_fs_path(path);

    let mut file = match fs::OpenOptions::new().read(true).open(&fs_path) {
        Ok(f) => f,
        Err(err) => {
            let status = classify_vhdx_open_error(&err);
            let note = match status {
                VhdxMetadataStatus::Locked => {
                    "文件当前被 WSL2 / Docker 或虚拟机进程占用锁定，仅展示实际文件体积；如需读取逻辑容量并执行压缩，请先停止相关服务。".to_string()
                }
                _ => format!("无法以只读方式读取 VHDX 头部（{err}），仅展示实际文件体积。"),
            };
            return Some(VhdxMetadataInfo {
                vhdx_path: display_path,
                actual_size_bytes,
                virtual_size_bytes: None,
                status,
                status_note: Some(note),
            });
        }
    };

    match parse_vhdx_virtual_size_from_reader(&mut file, actual_size_bytes) {
        Ok(virtual_size_bytes) => Some(VhdxMetadataInfo {
            vhdx_path: display_path,
            actual_size_bytes,
            virtual_size_bytes: Some(virtual_size_bytes),
            status: VhdxMetadataStatus::Parsed,
            status_note: None,
        }),
        Err(err) => {
            let status_note = match err {
                VhdxParseError::Truncated => {
                    "文件过小或头部被截断，未解析到有效的 VHDX 元数据，仅展示实际文件体积。"
                        .to_string()
                }
                VhdxParseError::InvalidMagic => {
                    "文件魔数不匹配 vhdxfile，可能并非标准 VHDX 镜像，仅展示实际文件体积。"
                        .to_string()
                }
                VhdxParseError::Io(io_err) => {
                    let st = classify_vhdx_open_error(&io_err);
                    return Some(VhdxMetadataInfo {
                        vhdx_path: display_path,
                        actual_size_bytes,
                        virtual_size_bytes: None,
                        status: st,
                        status_note: Some(match st {
                            VhdxMetadataStatus::Locked => {
                                "文件读取时被其他进程锁定占用，仅展示实际文件体积。".to_string()
                            }
                            _ => format!("读取 VHDX 头部时发生 I/O 错误（{io_err}），仅展示实际文件体积。"),
                        }),
                    });
                }
                _ => "未能安全解析 VHDX 逻辑容量元数据，已降级为仅展示实际文件体积。".to_string(),
            };
            Some(VhdxMetadataInfo {
                vhdx_path: display_path,
                actual_size_bytes,
                virtual_size_bytes: None,
                status: VhdxMetadataStatus::InvalidFormat,
                status_note: Some(status_note),
            })
        }
    }
}

/// Sanitize a `.vhdx` path for safe inclusion inside `diskpart` / `Optimize-VHD` snippets.
pub fn quote_diskpart_path(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\0' && c != '"')
        .collect();
    normalize_windows_path(&cleaned)
}

const VHDX_DISCLAIMER: &str =
    "说明：RepoSlim 不直接读取正在运行的 Linux 文件系统内部可用空间，可通过 df -h / fstrim（例如在发行版内执行 sudo fstrim -av）自行确认。以下提权命令需由您自行复制到管理员终端执行，RepoSlim 绝不会自动执行。";

/// Build copyable, non-destructive space reclamation instructions for WSL2, Docker Desktop, or generic `.vhdx`.
pub fn build_vhdx_reclaim_guide(kind: HeavyStorageKind, vhdx_path: &str) -> VhdxReclaimGuide {
    let safe_path = quote_diskpart_path(vhdx_path);
    let optional_command = Some(format!(
        "Optimize-VHD -Path \"{safe_path}\" -Mode Full"
    ));
    let optional_note = Some(
        "可选：Windows 专业版 / 企业版且已启用 Hyper-V 模块时，可在管理员 PowerShell 中直接使用 Optimize-VHD 替代 diskpart。".to_string(),
    );

    match kind {
        HeavyStorageKind::WslDistro => VhdxReclaimGuide {
            title: "WSL2 ext4.vhdx 空间回收引导（兼容 Windows Home）".to_string(),
            steps: vec![
                "可选：先进入 WSL 发行版清理无用缓存，并按需执行 df -h 与 sudo fstrim -av 确认内部空间。".to_string(),
                "在 Windows 终端执行 wsl --shutdown，确保所有 WSL2 实例完全停止并释放文件锁。".to_string(),
                "以管理员身份打开 PowerShell 或命令提示符，运行 diskpart 并依次粘贴下方压缩命令。".to_string(),
                "压缩完成后输入 exit 退出 diskpart，下次启动 WSL 时会自动重新挂载该磁盘。".to_string(),
            ],
            commands: vec![
                "wsl --shutdown".to_string(),
                "diskpart".to_string(),
                format!("select vdisk file=\"{safe_path}\""),
                "attach vdisk readonly".to_string(),
                "compact vdisk".to_string(),
                "detach vdisk".to_string(),
                "exit".to_string(),
            ],
            optional_command,
            optional_note,
            disclaimer: VHDX_DISCLAIMER.to_string(),
        },
        HeavyStorageKind::DockerDesktop => VhdxReclaimGuide {
            title: "Docker Desktop 虚拟磁盘空间回收引导".to_string(),
            steps: vec![
                "在终端按需执行 docker system prune（会清理停止的容器、悬空镜像与构建缓存，不会删除仍在使用的卷）先释放内部空间。".to_string(),
                "从系统托盘完全退出 Docker Desktop，并执行 wsl --shutdown 确认后台已停止。".to_string(),
                "以管理员身份打开终端，运行 diskpart 并依次执行下方压缩命令（兼容 Windows Home）。".to_string(),
                "如仅希望迁出 C 盘，推荐直接在 Docker Desktop → Settings → Resources → Advanced → Disk image location 修改路径。".to_string(),
            ],
            commands: vec![
                "docker system prune".to_string(),
                "wsl --shutdown".to_string(),
                "diskpart".to_string(),
                format!("select vdisk file=\"{safe_path}\""),
                "attach vdisk readonly".to_string(),
                "compact vdisk".to_string(),
                "detach vdisk".to_string(),
                "exit".to_string(),
            ],
            optional_command,
            optional_note,
            disclaimer: VHDX_DISCLAIMER.to_string(),
        },
        _ => VhdxReclaimGuide {
            title: "VHDX 虚拟磁盘空间回收引导（只读指引）".to_string(),
            steps: vec![
                "先完全关闭占用该 .vhdx 文件的虚拟机、WSL 或后台服务。".to_string(),
                "以管理员身份打开终端，运行 diskpart 并依次执行下方压缩命令（兼容 Windows Home）。".to_string(),
                "压缩完成后输入 exit 退出 diskpart，再重新启动相关应用。".to_string(),
            ],
            commands: vec![
                "diskpart".to_string(),
                format!("select vdisk file=\"{safe_path}\""),
                "attach vdisk readonly".to_string(),
                "compact vdisk".to_string(),
                "detach vdisk".to_string(),
                "exit".to_string(),
            ],
            optional_command,
            optional_note,
            disclaimer: VHDX_DISCLAIMER.to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn build_synthetic_vhdx(virtual_size: u64) -> Vec<u8> {
        let mut buf = vec![0u8; 2 * 1024 * 1024]; // 2 MiB
        buf[0..8].copy_from_slice(VHDX_FILE_SIGNATURE);

        // Region Table 1 at 0x30000
        let mut regi = [0u8; REGION_TABLE_SIZE];
        regi[0..4].copy_from_slice(REGION_TABLE_SIGNATURE);
        regi[8..12].copy_from_slice(&1u32.to_le_bytes()); // entry_count = 1
        regi[12..16].copy_from_slice(&0u32.to_le_bytes()); // reserved = 0
        regi[16..32].copy_from_slice(&METADATA_REGION_GUID);
        regi[32..40].copy_from_slice(&0x10_0000u64.to_le_bytes()); // file_offset = 1 MiB
        regi[40..44].copy_from_slice(&0x10_0000u32.to_le_bytes()); // length = 1 MiB
        regi[44..48].copy_from_slice(&1u32.to_le_bytes()); // required = 1
        let crc = crc32c_region_table(&regi);
        regi[4..8].copy_from_slice(&crc.to_le_bytes());
        buf[REGION_TABLE_1_OFFSET as usize..REGION_TABLE_1_OFFSET as usize + REGION_TABLE_SIZE]
            .copy_from_slice(&regi);

        // Metadata region at 0x100000
        let meta_base = 0x10_0000usize;
        buf[meta_base..meta_base + 8].copy_from_slice(METADATA_TABLE_SIGNATURE);
        buf[meta_base + 10..meta_base + 12].copy_from_slice(&1u16.to_le_bytes()); // entry_count = 1
        buf[meta_base + 32..meta_base + 48].copy_from_slice(&VIRTUAL_DISK_SIZE_GUID);
        buf[meta_base + 48..meta_base + 52].copy_from_slice(&(METADATA_TABLE_SIZE as u32).to_le_bytes());
        buf[meta_base + 52..meta_base + 56].copy_from_slice(&8u32.to_le_bytes());
        buf[meta_base + METADATA_TABLE_SIZE..meta_base + METADATA_TABLE_SIZE + 8]
            .copy_from_slice(&virtual_size.to_le_bytes());

        buf
    }

    #[test]
    fn test_parse_valid_minimal_vhdx_and_inspect_file() {
        let virtual_size = 256u64 * 1024 * 1024 * 1024;
        let data = build_synthetic_vhdx(virtual_size);
        let mut cursor = Cursor::new(&data);
        assert_eq!(
            parse_vhdx_virtual_size_from_reader(&mut cursor, data.len() as u64).unwrap(),
            virtual_size
        );

        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("ext4.vhdx");
        fs::write(&path, &data).unwrap();
        let info = inspect_vhdx_file(&path).expect("info");
        assert_eq!(info.status, VhdxMetadataStatus::Parsed);
        assert_eq!(info.actual_size_bytes, data.len() as u64);
        assert_eq!(info.virtual_size_bytes, Some(virtual_size));
        assert!(info.status_note.is_none());
    }

    #[test]
    fn test_parse_falls_back_to_region_table_2() {
        let virtual_size = 64u64 * 1024 * 1024 * 1024;
        let mut data = build_synthetic_vhdx(virtual_size);
        let mut regi2 = [0u8; REGION_TABLE_SIZE];
        regi2.copy_from_slice(
            &data[REGION_TABLE_1_OFFSET as usize..REGION_TABLE_1_OFFSET as usize + REGION_TABLE_SIZE],
        );
        data[REGION_TABLE_2_OFFSET as usize..REGION_TABLE_2_OFFSET as usize + REGION_TABLE_SIZE]
            .copy_from_slice(&regi2);
        // Corrupt Table 1 CRC
        data[REGION_TABLE_1_OFFSET as usize + 4] ^= 0xFF;

        let mut cursor = Cursor::new(&data);
        assert_eq!(
            parse_vhdx_virtual_size_from_reader(&mut cursor, data.len() as u64).unwrap(),
            virtual_size
        );
    }

    #[test]
    fn test_parse_rejects_magic_truncation_and_bounds() {
        // Truncated buffers
        for len in [0usize, 8, 100 * 1024] {
            let buf = vec![0u8; len];
            let mut cursor = Cursor::new(&buf);
            assert!(matches!(
                parse_vhdx_virtual_size_from_reader(&mut cursor, buf.len() as u64),
                Err(VhdxParseError::Truncated)
            ));
        }

        // Wrong magic
        let mut bad_magic = build_synthetic_vhdx(1024 * 1024);
        bad_magic[0..8].copy_from_slice(b"notvhdx!");
        let mut cursor = Cursor::new(&bad_magic);
        assert!(matches!(
            parse_vhdx_virtual_size_from_reader(&mut cursor, bad_magic.len() as u64),
            Err(VhdxParseError::InvalidMagic)
        ));

        // Region entry_count > 2047
        let mut bad_count = build_synthetic_vhdx(1024 * 1024);
        let mut regi = [0u8; REGION_TABLE_SIZE];
        regi.copy_from_slice(
            &bad_count[REGION_TABLE_1_OFFSET as usize..REGION_TABLE_1_OFFSET as usize + REGION_TABLE_SIZE],
        );
        regi[8..12].copy_from_slice(&2048u32.to_le_bytes());
        let crc = crc32c_region_table(&regi);
        regi[4..8].copy_from_slice(&crc.to_le_bytes());
        bad_count[REGION_TABLE_1_OFFSET as usize..REGION_TABLE_1_OFFSET as usize + REGION_TABLE_SIZE]
            .copy_from_slice(&regi);
        let mut cursor = Cursor::new(&bad_count);
        assert!(matches!(
            parse_vhdx_virtual_size_from_reader(&mut cursor, bad_count.len() as u64),
            Err(VhdxParseError::InvalidRegionTable)
        ));

        // Overflow / out-of-bounds region file_offset
        let mut oob_region = build_synthetic_vhdx(1024 * 1024);
        let mut regi = [0u8; REGION_TABLE_SIZE];
        regi.copy_from_slice(
            &oob_region[REGION_TABLE_1_OFFSET as usize..REGION_TABLE_1_OFFSET as usize + REGION_TABLE_SIZE],
        );
        regi[32..40].copy_from_slice(&0xFFFF_FFFF_FFF0_0000u64.to_le_bytes());
        let crc = crc32c_region_table(&regi);
        regi[4..8].copy_from_slice(&crc.to_le_bytes());
        oob_region[REGION_TABLE_1_OFFSET as usize..REGION_TABLE_1_OFFSET as usize + REGION_TABLE_SIZE]
            .copy_from_slice(&regi);
        let mut cursor = Cursor::new(&oob_region);
        assert!(matches!(
            parse_vhdx_virtual_size_from_reader(&mut cursor, oob_region.len() as u64),
            Err(VhdxParseError::OutOfBounds)
        ));

        // Metadata item offset < 64KB
        let mut bad_item_off = build_synthetic_vhdx(1024 * 1024);
        bad_item_off[0x10_0000 + 48..0x10_0000 + 52].copy_from_slice(&128u32.to_le_bytes());
        let mut cursor = Cursor::new(&bad_item_off);
        assert!(matches!(
            parse_vhdx_virtual_size_from_reader(&mut cursor, bad_item_off.len() as u64),
            Err(VhdxParseError::OutOfBounds)
        ));

        // Metadata item length != 8
        let mut bad_item_len = build_synthetic_vhdx(1024 * 1024);
        bad_item_len[0x10_0000 + 52..0x10_0000 + 56].copy_from_slice(&16u32.to_le_bytes());
        let mut cursor = Cursor::new(&bad_item_len);
        assert!(matches!(
            parse_vhdx_virtual_size_from_reader(&mut cursor, bad_item_len.len() as u64),
            Err(VhdxParseError::OutOfBounds)
        ));

        // Metadata item offset + 8 > region_len
        let mut oob_item = build_synthetic_vhdx(1024 * 1024);
        oob_item[0x10_0000 + 48..0x10_0000 + 52].copy_from_slice(&0x000F_FFFBu32.to_le_bytes());
        let mut cursor = Cursor::new(&oob_item);
        assert!(matches!(
            parse_vhdx_virtual_size_from_reader(&mut cursor, oob_item.len() as u64),
            Err(VhdxParseError::OutOfBounds)
        ));

        // Invalid virtual size (0 and non-512 aligned)
        let zero_size = build_synthetic_vhdx(0);
        let mut cursor = Cursor::new(&zero_size);
        assert!(matches!(
            parse_vhdx_virtual_size_from_reader(&mut cursor, zero_size.len() as u64),
            Err(VhdxParseError::InvalidVirtualDiskSize)
        ));
        let unaligned_size = build_synthetic_vhdx(513);
        let mut cursor = Cursor::new(&unaligned_size);
        assert!(matches!(
            parse_vhdx_virtual_size_from_reader(&mut cursor, unaligned_size.len() as u64),
            Err(VhdxParseError::InvalidVirtualDiskSize)
        ));
    }

    #[test]
    fn test_classify_locked_error_and_reclaim_guides() {
        let sharing = io::Error::from_raw_os_error(32);
        let lock = io::Error::from_raw_os_error(33);
        let other = io::Error::new(io::ErrorKind::PermissionDenied, "denied");
        assert_eq!(classify_vhdx_open_error(&sharing), VhdxMetadataStatus::Locked);
        assert_eq!(classify_vhdx_open_error(&lock), VhdxMetadataStatus::Locked);
        assert_eq!(classify_vhdx_open_error(&other), VhdxMetadataStatus::ReadError);

        let wsl_guide = build_vhdx_reclaim_guide(
            HeavyStorageKind::WslDistro,
            r"\\?\C:\WSL\Ubuntu\ext4.vhdx",
        );
        assert!(wsl_guide.commands.contains(&"wsl --shutdown".to_string()));
        assert!(wsl_guide.commands.contains(&"compact vdisk".to_string()));
        assert!(wsl_guide
            .optional_command
            .as_deref()
            .unwrap()
            .contains("Optimize-VHD"));
        assert!(wsl_guide.disclaimer.contains("df -h"));
        assert!(wsl_guide.disclaimer.contains("fstrim"));

        let docker_guide = build_vhdx_reclaim_guide(
            HeavyStorageKind::DockerDesktop,
            r"C:\Users\Alice\AppData\Local\Docker\wsl\disk\docker_data.vhdx",
        );
        assert!(docker_guide.commands.contains(&"docker system prune".to_string()));
        assert!(docker_guide.commands.contains(&"wsl --shutdown".to_string()));
        assert!(docker_guide.commands.contains(&"compact vdisk".to_string()));
        assert!(docker_guide.disclaimer.contains("df -h"));
    }

    #[cfg(windows)]
    #[test]
    fn test_inspect_vhdx_degrades_gracefully_when_locked() {
        use std::os::windows::fs::OpenOptionsExt;

        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("locked.vhdx");
        let data = build_synthetic_vhdx(1024 * 1024 * 1024);
        fs::write(&path, &data).unwrap();

        let _exclusive = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&path)
            .expect("open exclusive");

        let info = inspect_vhdx_file(&path).expect("degraded info");
        assert_eq!(info.status, VhdxMetadataStatus::Locked);
        assert_eq!(info.actual_size_bytes, data.len() as u64);
        assert!(info.virtual_size_bytes.is_none());
        assert!(info.status_note.is_some());
    }
}
