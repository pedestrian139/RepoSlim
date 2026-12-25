//! NTFS MFT record parser, fixed-512B USA fixup, Data Run decoder, `$ATTRIBUTE_LIST`
//! extension resolver, and `$MFT` table loader.

use std::collections::{BTreeSet, HashMap};
use std::fmt;

use super::bpb::NtfsBpb;
use crate::recovery::reader::{read_exact_unaligned, ReadFault, VolumeReader};

/// NTFS Update Sequence Array (USA) fixup stride is ALWAYS 512 bytes regardless of
/// logical sector size (critical on 4Kn disks where `bytes_per_sector == 4096`).
pub const USA_STRIDE_BYTES: usize = 512;

pub const MAX_EXTENSION_RECORDS: usize = 64;
pub const MAX_DATA_RUNS_PER_FILE: usize = 65_536;
pub const MAX_ATTR_LIST_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_FILENAME_CHARS: usize = 4096;

pub const ATTR_STANDARD_INFORMATION: u32 = 0x10;
pub const ATTR_ATTRIBUTE_LIST: u32 = 0x20;
pub const ATTR_FILE_NAME: u32 = 0x30;
pub const ATTR_DATA: u32 = 0x80;
pub const ATTR_REPARSE_POINT: u32 = 0xC0;
pub const ATTR_END_MARKER: u32 = 0xFFFF_FFFF;

pub const MFT_FLAG_IN_USE: u16 = 0x0001;
pub const MFT_FLAG_DIRECTORY: u16 = 0x0002;

pub const ATTR_FLAG_COMPRESSED: u16 = 0x0001;
pub const ATTR_FLAG_ENCRYPTED: u16 = 0x4000;
pub const ATTR_FLAG_SPARSE: u16 = 0x8000;

pub const FILE_ATTR_ENCRYPTED: u32 = 0x4000;
pub const IO_REPARSE_TAG_WOF: u32 = 0x8000_0017;

pub const MFT_RECORD_MFT: u64 = 0;
pub const MFT_RECORD_ROOT_DIR: u64 = 5;
pub const MFT_RECORD_BITMAP: u64 = 6;
pub const FIRST_USER_MFT_RECORD: u64 = 24;

const NTFS_FILETIME_TO_UNIX_EPOCH_100NS: u64 = 116_444_736_000_000_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MftParseError {
    TooShort(usize),
    InvalidSignature,
    InvalidDataRun(&'static str),
    TooManyDataRuns,
    TooManyExtensions,
    AttrListTooLarge(u64),
    MissingMftData,
    ReadFailed(ReadFault),
}

impl fmt::Display for MftParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort(n) => write!(f, "MFT 记录过短：{n} 字节"),
            Self::InvalidSignature => write!(f, "无效的 MFT FILE 签名"),
            Self::InvalidDataRun(msg) => write!(f, "无效的 Data Run：{msg}"),
            Self::TooManyDataRuns => write!(f, "单文件 Data Run 数量超过安全上限"),
            Self::TooManyExtensions => write!(f, "单文件扩展记录数量超过安全上限"),
            Self::AttrListTooLarge(sz) => write!(f, "$ATTRIBUTE_LIST 超过安全上限：{sz} 字节"),
            Self::MissingMftData => write!(f, "$MFT 0 号记录缺少无名 $DATA 属性"),
            Self::ReadFailed(err) => write!(f, "读取 MFT 失败：{err}"),
        }
    }
}

impl std::error::Error for MftParseError {}

impl From<ReadFault> for MftParseError {
    fn from(err: ReadFault) -> Self {
        Self::ReadFailed(err)
    }
}

/// Converts NTFS FILETIME (100ns ticks since 1601-01-01 UTC) to Unix epoch milliseconds.
pub fn ntfs_filetime_to_unix_ms(ft: u64) -> Option<i64> {
    if ft == 0 {
        return None;
    }
    if ft >= NTFS_FILETIME_TO_UNIX_EPOCH_100NS {
        let delta_ms = (ft - NTFS_FILETIME_TO_UNIX_EPOCH_100NS) / 10_000;
        i64::try_from(delta_ms).ok()
    } else {
        let delta_ms = (NTFS_FILETIME_TO_UNIX_EPOCH_100NS - ft) / 10_000;
        i64::try_from(delta_ms).ok().and_then(|v| v.checked_neg())
    }
}

fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    let mut arr = [0u8; 8];
    arr.copy_from_slice(&buf[off..off + 8]);
    u64::from_le_bytes(arr)
}

fn decode_file_ref(val: u64) -> (u64, u16) {
    let frn = val & 0x0000_FFFF_FFFF_FFFF;
    let seq = (val >> 48) as u16;
    (frn, seq)
}

fn decode_utf16le(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

/// Applies NTFS USA fixup using a strictly FIXED 512-byte stride.
///
/// Returns `Ok(false)` if clean, `Ok(true)` if any sector's trailing 2 bytes mismatched or the
/// USA array was malformed (degraded mode — record bytes are preserved for best-effort recovery).
pub fn apply_usa_fixup(record: &mut [u8]) -> Result<bool, MftParseError> {
    if record.len() < 48 {
        return Err(MftParseError::TooShort(record.len()));
    }
    if &record[0..4] != b"FILE" {
        return Err(MftParseError::InvalidSignature);
    }

    let usa_offset = usize::from(read_u16_le(record, 4));
    let usa_count = usize::from(read_u16_le(record, 6));
    if usa_count < 2 || usa_offset < 42 {
        return Ok(true);
    }
    let usa_bytes = match usa_count.checked_mul(2) {
        Some(n) => n,
        None => return Ok(true),
    };
    let usa_end = match usa_offset.checked_add(usa_bytes) {
        Some(n) if n <= record.len() => n,
        _ => return Ok(true),
    };

    let usn = [record[usa_offset], record[usa_offset + 1]];
    let mut degraded = false;
    let entries = usa_count - 1;

    for i in 0..entries {
        let sector_end = match (i + 1).checked_mul(USA_STRIDE_BYTES) {
            Some(pos) if pos >= 2 && pos <= record.len() => pos,
            _ => {
                degraded = true;
                break;
            }
        };
        let fixup_pos = usa_offset + 2 + i * 2;
        if fixup_pos + 2 > usa_end {
            degraded = true;
            break;
        }
        let orig = [record[fixup_pos], record[fixup_pos + 1]];
        if record[sector_end - 2..sector_end] == usn {
            record[sector_end - 2] = orig[0];
            record[sector_end - 1] = orig[1];
        } else {
            // Preserve original bytes for best-effort recovery instead of dropping the record.
            degraded = true;
        }
    }

    Ok(degraded)
}

/// Decoded NTFS non-resident Data Run segment. `lcn == None` denotes a sparse (zero-filled) run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataRun {
    pub lcn: Option<u64>,
    pub cluster_count: u64,
}

/// Decodes NTFS mapping-pairs Data Run bytes with checked `i128` signed delta accumulation.
pub fn decode_data_runs(bytes: &[u8], max_runs: usize) -> Result<Vec<DataRun>, MftParseError> {
    let mut runs = Vec::new();
    let mut pos = 0usize;
    let mut current_lcn: i128 = 0;

    while pos < bytes.len() {
        let header = bytes[pos];
        if header == 0 {
            break;
        }
        pos += 1;

        let len_size = usize::from(header & 0x0F);
        let off_size = usize::from(header >> 4);
        if len_size == 0 || len_size > 8 || off_size > 8 {
            return Err(MftParseError::InvalidDataRun("长度/偏移字段字节数非法"));
        }
        let len_end = pos
            .checked_add(len_size)
            .ok_or(MftParseError::InvalidDataRun("偏移溢出"))?;
        let off_end = len_end
            .checked_add(off_size)
            .ok_or(MftParseError::InvalidDataRun("偏移溢出"))?;
        if off_end > bytes.len() {
            return Err(MftParseError::InvalidDataRun("mapping pairs 被截断"));
        }

        let mut len_buf = [0u8; 8];
        len_buf[..len_size].copy_from_slice(&bytes[pos..len_end]);
        let cluster_count = u64::from_le_bytes(len_buf);
        if cluster_count == 0 {
            return Err(MftParseError::InvalidDataRun("簇计数为 0"));
        }

        let lcn = if off_size == 0 {
            None
        } else {
            let mut off_buf = if bytes[off_end - 1] & 0x80 != 0 {
                [0xFFu8; 8]
            } else {
                [0u8; 8]
            };
            off_buf[..off_size].copy_from_slice(&bytes[len_end..off_end]);
            let delta = i64::from_le_bytes(off_buf);
            current_lcn = current_lcn
                .checked_add(i128::from(delta))
                .ok_or(MftParseError::InvalidDataRun("LCN 累加溢出"))?;
            if current_lcn < 0 {
                return Err(MftParseError::InvalidDataRun("LCN 为负数"));
            }
            let lcn_u64 = u64::try_from(current_lcn)
                .map_err(|_| MftParseError::InvalidDataRun("LCN 超出 u64 范围"))?;
            Some(lcn_u64)
        };

        if runs.len() >= max_runs {
            return Err(MftParseError::TooManyDataRuns);
        }
        runs.push(DataRun { lcn, cluster_count });
        pos = off_end;
    }

    Ok(runs)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandardInfo {
    pub created_ms: Option<i64>,
    pub modified_ms: Option<i64>,
    pub file_attributes: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileNameAttr {
    pub parent_frn: u64,
    pub parent_seq: u16,
    pub name: String,
    pub namespace: u8,
    pub created_ms: Option<i64>,
    pub modified_ms: Option<i64>,
    pub real_size: u64,
}

impl FileNameAttr {
    fn namespace_rank(&self) -> u8 {
        match self.namespace {
            3 => 3, // Win32 + DOS
            1 => 3, // Win32
            0 => 2, // POSIX
            2 => 1, // DOS 8.3
            _ => 0,
        }
    }
}

/// Picks the best `$FILE_NAME` attribute using `Win32+DOS == Win32 > POSIX > DOS`.
pub fn select_best_file_name(names: &[FileNameAttr]) -> Option<&FileNameAttr> {
    names
        .iter()
        .max_by_key(|f| (f.namespace_rank(), f.name.len()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NonResidentDataExtent {
    pub lowest_vcn: u64,
    pub highest_vcn: u64,
    pub allocated_size: u64,
    pub real_size: u64,
    pub initialized_size: u64,
    pub compression_unit: u16,
    pub flags: u16,
    pub runs: Vec<DataRun>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrimaryDataAttr {
    Resident { flags: u16, data: Vec<u8> },
    NonResident(NonResidentDataExtent),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttributeListSource {
    Resident(Vec<u8>),
    NonResident { real_size: u64, runs: Vec<DataRun> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttrListEntry {
    pub attr_type: u32,
    pub name_len: u8,
    pub start_vcn: u64,
    pub record_frn: u64,
    pub record_seq: u16,
}

/// Parses binary `$ATTRIBUTE_LIST (0x20)` entries with strict bounds checking.
pub fn parse_attribute_list_entries(bytes: &[u8]) -> Vec<AttrListEntry> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 26 <= bytes.len() {
        let attr_type = read_u32_le(bytes, pos);
        let entry_len = usize::from(read_u16_le(bytes, pos + 4));
        if entry_len < 26 {
            break;
        }
        let end = match pos.checked_add(entry_len) {
            Some(e) if e <= bytes.len() => e,
            _ => break,
        };
        let name_len = bytes[pos + 6];
        let start_vcn = read_u64_le(bytes, pos + 8);
        let (record_frn, record_seq) = decode_file_ref(read_u64_le(bytes, pos + 16));
        out.push(AttrListEntry {
            attr_type,
            name_len,
            start_vcn,
            record_frn,
            record_seq,
        });
        pos = end;
        if out.len() >= 4096 {
            break;
        }
    }
    out
}

/// Raw parsed single MFT record (before resolving `$ATTRIBUTE_LIST` extensions).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMftRecord {
    pub frn: u64,
    pub sequence_number: u16,
    pub flags: u16,
    pub base_record_frn: u64,
    pub base_record_seq: u16,
    pub fixup_degraded: bool,
    pub std_info: Option<StandardInfo>,
    pub file_names: Vec<FileNameAttr>,
    pub primary_data: Vec<PrimaryDataAttr>,
    pub data_mapping_corrupt: bool,
    pub corrupt_data_real_size: Option<u64>,
    pub attr_list: Option<AttributeListSource>,
    pub has_wof_stream: bool,
    pub has_wof_reparse: bool,
    pub has_any_reparse: bool,
}

impl ParsedMftRecord {
    pub fn is_in_use(&self) -> bool {
        (self.flags & MFT_FLAG_IN_USE) != 0
    }

    pub fn is_directory(&self) -> bool {
        (self.flags & MFT_FLAG_DIRECTORY) != 0
    }

    pub fn is_extension_record(&self) -> bool {
        self.base_record_frn != 0 || self.base_record_seq != 0
    }
}

/// Parses a single raw MFT record buffer (applies fixed-512B USA fixup on a local copy).
pub fn parse_mft_record_raw(raw: &[u8], frn: u64) -> Result<ParsedMftRecord, MftParseError> {
    if raw.len() < 48 {
        return Err(MftParseError::TooShort(raw.len()));
    }
    let mut buf = raw.to_vec();
    let fixup_degraded = apply_usa_fixup(&mut buf)?;

    let sequence_number = read_u16_le(&buf, 16);
    let flags = read_u16_le(&buf, 22);
    let first_attr_off = usize::from(read_u16_le(&buf, 20));
    let bytes_in_use = usize::try_from(read_u32_le(&buf, 24)).unwrap_or(buf.len());
    let (base_record_frn, base_record_seq) = decode_file_ref(read_u64_le(&buf, 32));

    let walk_limit = if bytes_in_use >= 48 && bytes_in_use <= buf.len() {
        bytes_in_use
    } else {
        buf.len()
    };

    let mut std_info = None;
    let mut file_names = Vec::new();
    let mut primary_data = Vec::new();
    let mut data_mapping_corrupt = false;
    let mut corrupt_data_real_size: Option<u64> = None;
    let mut attr_list = None;
    let mut has_wof_stream = false;
    let mut has_wof_reparse = false;
    let mut has_any_reparse = false;

    let mut pos = first_attr_off;
    while pos + 8 <= walk_limit {
        let attr_type = read_u32_le(&buf, pos);
        if attr_type == ATTR_END_MARKER {
            break;
        }
        let attr_len = usize::try_from(read_u32_le(&buf, pos + 4)).unwrap_or(0);
        if attr_len < 16 {
            break;
        }
        let attr_end = match pos.checked_add(attr_len) {
            Some(e) if e <= walk_limit => e,
            _ => break,
        };
        let attr = &buf[pos..attr_end];
        let non_resident = attr[8];
        let name_len = usize::from(attr[9]);
        let name_off = usize::from(read_u16_le(attr, 10));
        let attr_flags = read_u16_le(attr, 12);

        let attr_name = if name_len > 0 {
            let nbytes = name_len.checked_mul(2);
            match nbytes.and_then(|n| name_off.checked_add(n)) {
                Some(nend) if nend <= attr.len() => Some(decode_utf16le(&attr[name_off..nend])),
                _ => None,
            }
        } else {
            None
        };

        match attr_type {
            ATTR_STANDARD_INFORMATION if non_resident == 0 && attr.len() >= 24 => {
                let val_len = usize::try_from(read_u32_le(attr, 16)).unwrap_or(0);
                let val_off = usize::from(read_u16_le(attr, 20));
                if let Some(vend) = val_off.checked_add(val_len) {
                    if vend <= attr.len() && val_len >= 36 {
                        let v = &attr[val_off..vend];
                        std_info = Some(StandardInfo {
                            created_ms: ntfs_filetime_to_unix_ms(read_u64_le(v, 0)),
                            modified_ms: ntfs_filetime_to_unix_ms(read_u64_le(v, 8)),
                            file_attributes: read_u32_le(v, 32),
                        });
                    }
                }
            }
            ATTR_FILE_NAME if non_resident == 0 && attr.len() >= 24 => {
                let val_len = usize::try_from(read_u32_le(attr, 16)).unwrap_or(0);
                let val_off = usize::from(read_u16_le(attr, 20));
                if let Some(vend) = val_off.checked_add(val_len) {
                    if vend <= attr.len() && val_len >= 66 {
                        let v = &attr[val_off..vend];
                        let (parent_frn, parent_seq) = decode_file_ref(read_u64_le(v, 0));
                        let created_ms = ntfs_filetime_to_unix_ms(read_u64_le(v, 8));
                        let modified_ms = ntfs_filetime_to_unix_ms(read_u64_le(v, 16));
                        let real_size = read_u64_le(v, 48);
                        let fn_len = usize::from(v[64]);
                        let namespace = v[65];
                        if fn_len <= MAX_FILENAME_CHARS {
                            if let Some(name_end) = fn_len.checked_mul(2).and_then(|n| 66usize.checked_add(n)) {
                                if name_end <= v.len() {
                                    file_names.push(FileNameAttr {
                                        parent_frn,
                                        parent_seq,
                                        name: decode_utf16le(&v[66..name_end]),
                                        namespace,
                                        created_ms,
                                        modified_ms,
                                        real_size,
                                    });
                                }
                            }
                        }
                    }
                }
            }
            ATTR_DATA => {
                if name_len > 0 {
                    // Patch #3: NEVER treat named ADS (e.g. Zone.Identifier) as primary data.
                    if attr_name
                        .as_deref()
                        .is_some_and(|n| n.eq_ignore_ascii_case("WofCompressedData"))
                    {
                        has_wof_stream = true;
                    }
                } else if non_resident == 0 {
                    if attr.len() >= 24 {
                        let val_len = usize::try_from(read_u32_le(attr, 16)).unwrap_or(0);
                        let val_off = usize::from(read_u16_le(attr, 20));
                        match val_off.checked_add(val_len) {
                            Some(vend) if vend <= attr.len() => {
                                primary_data.push(PrimaryDataAttr::Resident {
                                    flags: attr_flags,
                                    data: attr[val_off..vend].to_vec(),
                                });
                            }
                            _ => {
                                data_mapping_corrupt = true;
                            }
                        }
                    } else {
                        data_mapping_corrupt = true;
                    }
                } else if non_resident != 0 {
                    if attr.len() >= 64 {
                        let lowest_vcn = read_u64_le(attr, 16);
                        let highest_vcn = read_u64_le(attr, 24);
                        let run_off = usize::from(read_u16_le(attr, 32));
                        let compression_unit = read_u16_le(attr, 34);
                        let allocated_size = read_u64_le(attr, 40);
                        let real_size = read_u64_le(attr, 48);
                        let initialized_size = read_u64_le(attr, 56);
                        if run_off < attr.len() {
                            match decode_data_runs(&attr[run_off..], MAX_DATA_RUNS_PER_FILE) {
                                Ok(runs) => {
                                    primary_data.push(PrimaryDataAttr::NonResident(
                                        NonResidentDataExtent {
                                            lowest_vcn,
                                            highest_vcn,
                                            allocated_size,
                                            real_size,
                                            initialized_size,
                                            compression_unit,
                                            flags: attr_flags,
                                            runs,
                                        },
                                    ));
                                }
                                Err(_) => {
                                    data_mapping_corrupt = true;
                                    corrupt_data_real_size =
                                        Some(corrupt_data_real_size.unwrap_or(0).max(real_size));
                                }
                            }
                        } else {
                            data_mapping_corrupt = true;
                            corrupt_data_real_size =
                                Some(corrupt_data_real_size.unwrap_or(0).max(real_size));
                        }
                    } else {
                        data_mapping_corrupt = true;
                    }
                }
            }
            ATTR_REPARSE_POINT if non_resident == 0 && attr.len() >= 24 => {
                has_any_reparse = true;
                let val_len = usize::try_from(read_u32_le(attr, 16)).unwrap_or(0);
                let val_off = usize::from(read_u16_le(attr, 20));
                if let Some(vend) = val_off.checked_add(val_len) {
                    if vend <= attr.len() && val_len >= 4 {
                        let tag = read_u32_le(attr, val_off);
                        if tag == IO_REPARSE_TAG_WOF {
                            has_wof_reparse = true;
                        }
                    }
                }
            }
            ATTR_ATTRIBUTE_LIST => {
                if non_resident == 0 && attr.len() >= 24 {
                    let val_len = usize::try_from(read_u32_le(attr, 16)).unwrap_or(0);
                    let val_off = usize::from(read_u16_le(attr, 20));
                    if let Some(vend) = val_off.checked_add(val_len) {
                        if vend <= attr.len() {
                            attr_list =
                                Some(AttributeListSource::Resident(attr[val_off..vend].to_vec()));
                        }
                    }
                } else if non_resident != 0 && attr.len() >= 64 {
                    let run_off = usize::from(read_u16_le(attr, 32));
                    let real_size = read_u64_le(attr, 48);
                    if run_off < attr.len() {
                        if let Ok(runs) = decode_data_runs(&attr[run_off..], MAX_DATA_RUNS_PER_FILE)
                        {
                            attr_list = Some(AttributeListSource::NonResident { real_size, runs });
                        }
                    }
                }
            }
            _ => {}
        }

        pos = attr_end;
    }

    Ok(ParsedMftRecord {
        frn,
        sequence_number,
        flags,
        base_record_frn,
        base_record_seq,
        fixup_degraded,
        std_info,
        file_names,
        primary_data,
        data_mapping_corrupt,
        corrupt_data_real_size,
        attr_list,
        has_wof_stream,
        has_wof_reparse,
        has_any_reparse,
    })
}

/// Maps a logical byte offset inside a Data Run sequence to `(volume_byte_offset_or_sparse, available_len)`.
pub fn map_runs_offset(
    runs: &[DataRun],
    bytes_per_cluster: u32,
    logical_offset: u64,
) -> Option<(Option<u64>, u64)> {
    let bpc = u64::from(bytes_per_cluster);
    if bpc == 0 {
        return None;
    }
    let mut cursor = 0u64;
    for run in runs {
        let run_bytes = run.cluster_count.checked_mul(bpc)?;
        let run_end = cursor.checked_add(run_bytes)?;
        if logical_offset < run_end {
            let within = logical_offset - cursor;
            let avail = run_end - logical_offset;
            let phys = match run.lcn {
                Some(lcn) => Some(lcn.checked_mul(bpc)?.checked_add(within)?),
                None => None,
            };
            return Some((phys, avail));
        }
        cursor = run_end;
    }
    None
}

/// Monotonic cursor over a `DataRun` slice for O(N + M) sequential extraction and CU slicing.
pub struct DataRunCursor<'a> {
    runs: &'a [DataRun],
    run_idx: usize,
    run_start_vcn: u64,
}

impl<'a> DataRunCursor<'a> {
    pub fn new(runs: &'a [DataRun]) -> Self {
        Self {
            runs,
            run_idx: 0,
            run_start_vcn: 0,
        }
    }

    /// Maps `logical_offset` to `(phys_offset_or_sparse, available_len)` advancing monotonically.
    pub fn map_offset(
        &mut self,
        bytes_per_cluster: u32,
        logical_offset: u64,
    ) -> Option<(Option<u64>, u64)> {
        let bpc = u64::from(bytes_per_cluster);
        if bpc == 0 {
            return None;
        }
        if self
            .run_start_vcn
            .checked_mul(bpc)
            .is_none_or(|start_bytes| logical_offset < start_bytes)
        {
            self.run_idx = 0;
            self.run_start_vcn = 0;
        }

        while let Some(run) = self.runs.get(self.run_idx) {
            let run_start_bytes = self.run_start_vcn.checked_mul(bpc)?;
            let run_bytes = run.cluster_count.checked_mul(bpc)?;
            let run_end_bytes = run_start_bytes.checked_add(run_bytes)?;
            if logical_offset < run_end_bytes {
                let within = logical_offset - run_start_bytes;
                let avail = run_end_bytes - logical_offset;
                let phys = match run.lcn {
                    Some(lcn) => Some(lcn.checked_mul(bpc)?.checked_add(within)?),
                    None => None,
                };
                return Some((phys, avail));
            }
            self.run_start_vcn = self.run_start_vcn.checked_add(run.cluster_count)?;
            self.run_idx += 1;
        }
        None
    }

    /// Slices `[start_vcn, start_vcn + count)` into `out`, advancing the internal cursor.
    pub fn slice_vcn_window(&mut self, start_vcn: u64, count: u64, out: &mut Vec<DataRun>) {
        out.clear();
        if count == 0 {
            return;
        }
        if start_vcn < self.run_start_vcn {
            self.run_idx = 0;
            self.run_start_vcn = 0;
        }
        let end_vcn = start_vcn.saturating_add(count);

        while let Some(run) = self.runs.get(self.run_idx) {
            let run_end = self.run_start_vcn.saturating_add(run.cluster_count);
            if run_end <= start_vcn {
                self.run_start_vcn = run_end;
                self.run_idx += 1;
                continue;
            }
            break;
        }

        let mut idx = self.run_idx;
        let mut cursor = self.run_start_vcn;
        while let Some(run) = self.runs.get(idx) {
            if cursor >= end_vcn {
                break;
            }
            let run_end = cursor.saturating_add(run.cluster_count);
            let s = start_vcn.max(cursor);
            let e = end_vcn.min(run_end);
            let take = e.saturating_sub(s);
            if take > 0 {
                let lcn = run.lcn.and_then(|base| base.checked_add(s - cursor));
                out.push(DataRun {
                    lcn,
                    cluster_count: take,
                });
            }
            cursor = run_end;
            idx += 1;
        }
    }
}

/// Reads a bounded non-resident attribute payload (such as `$ATTRIBUTE_LIST` or `$Bitmap`)
/// strictly rejecting sparse/overflowing runs or payloads exceeding `max_bytes`.
pub fn read_runs_into_vec(
    reader: &mut dyn VolumeReader,
    bpb: &NtfsBpb,
    runs: &[DataRun],
    real_size: u64,
    max_bytes: usize,
) -> Result<Vec<u8>, MftParseError> {
    let size_usize = usize::try_from(real_size)
        .map_err(|_| MftParseError::AttrListTooLarge(real_size))?;
    if size_usize > max_bytes {
        return Err(MftParseError::AttrListTooLarge(real_size));
    }
    let mut out = vec![0u8; size_usize];
    let mut cursor = DataRunCursor::new(runs);
    let mut pos = 0u64;
    while pos < real_size {
        let Some((phys_opt, avail)) = cursor.map_offset(bpb.bytes_per_cluster, pos) else {
            break;
        };
        let to_read = (real_size - pos).min(avail);
        let to_read_usize = usize::try_from(to_read)
            .map_err(|_| MftParseError::AttrListTooLarge(real_size))?;
        let dst_start = usize::try_from(pos)
            .map_err(|_| MftParseError::AttrListTooLarge(real_size))?;
        let dst_end = dst_start + to_read_usize;
        if let Some(phys_off) = phys_opt {
            read_exact_unaligned(reader, phys_off, &mut out[dst_start..dst_end])?;
        }
        pos += to_read;
    }
    Ok(out)
}

/// Loaded `$MFT` layout supporting fragmented (non-contiguous) `$MFT` Data Runs.
#[derive(Debug, Clone)]
pub struct MftTable {
    runs: Vec<DataRun>,
    real_size: u64,
    record_size: u32,
    bytes_per_cluster: u32,
    total_records: u64,
}

impl MftTable {
    pub fn from_runs(runs: Vec<DataRun>, real_size: u64, bpb: &NtfsBpb) -> Self {
        let total_records = real_size / u64::from(bpb.mft_record_size);
        Self {
            runs,
            real_size,
            record_size: bpb.mft_record_size,
            bytes_per_cluster: bpb.bytes_per_cluster,
            total_records,
        }
    }

    pub fn load(reader: &mut dyn VolumeReader, bpb: &NtfsBpb) -> Result<Self, MftParseError> {
        let rec0_off = bpb
            .lcn_to_byte_offset(bpb.mft_start_lcn)
            .ok_or(MftParseError::InvalidDataRun("$MFT 起始偏移溢出"))?;
        let rec_len = usize::try_from(bpb.mft_record_size)
            .map_err(|_| MftParseError::TooShort(0))?;
        let mut raw0 = vec![0u8; rec_len];
        read_exact_unaligned(reader, rec0_off, &mut raw0)?;
        let rec0 = parse_mft_record_raw(&raw0, MFT_RECORD_MFT)?;

        let mut extents: Vec<NonResidentDataExtent> = rec0
            .primary_data
            .iter()
            .filter_map(|d| match d {
                PrimaryDataAttr::NonResident(ext) => Some(ext.clone()),
                PrimaryDataAttr::Resident { .. } => None,
            })
            .collect();

        if extents.is_empty() {
            return Err(MftParseError::MissingMftData);
        }

        // Handle fragmented $MFT record 0 with an $ATTRIBUTE_LIST pointing to extension records.
        if let Some(ref list_src) = rec0.attr_list {
            let (init_runs, init_size) = stitch_non_resident_extents(&extents)?;
            let bootstrap = Self::from_runs(init_runs, init_size, bpb);
            let list_bytes = match list_src {
                AttributeListSource::Resident(bytes) => bytes.clone(),
                AttributeListSource::NonResident { real_size, runs } => {
                    read_runs_into_vec(reader, bpb, runs, *real_size, MAX_ATTR_LIST_BYTES)?
                }
            };
            let entries = parse_attribute_list_entries(&list_bytes);
            let mut seen = BTreeSet::new();
            for entry in entries {
                if entry.attr_type != ATTR_DATA || entry.name_len != 0 {
                    continue;
                }
                if entry.record_frn == MFT_RECORD_MFT {
                    continue;
                }
                if !seen.insert((entry.record_frn, entry.record_seq)) {
                    continue;
                }
                if seen.len() > MAX_EXTENSION_RECORDS {
                    return Err(MftParseError::TooManyExtensions);
                }
                if let Ok(ext_raw) = bootstrap.read_record(reader, entry.record_frn) {
                    if let Ok(ext_rec) = parse_mft_record_raw(&ext_raw, entry.record_frn) {
                        if ext_rec.sequence_number == entry.record_seq
                            && ext_rec.base_record_frn == MFT_RECORD_MFT
                            && ext_rec.base_record_seq == rec0.sequence_number
                        {
                            for d in ext_rec.primary_data {
                                if let PrimaryDataAttr::NonResident(ext) = d {
                                    extents.push(ext);
                                }
                            }
                        }
                    }
                }
            }
        }

        let (runs, real_size) = stitch_non_resident_extents(&extents)?;
        Ok(Self::from_runs(runs, real_size, bpb))
    }

    pub fn runs(&self) -> &[DataRun] {
        &self.runs
    }

    pub fn real_size(&self) -> u64 {
        self.real_size
    }

    pub fn record_size(&self) -> u32 {
        self.record_size
    }

    pub fn total_records(&self) -> u64 {
        self.total_records
    }

    /// Reads the raw MFT record at `frn`, correctly crossing Data Run boundaries if needed.
    pub fn read_record(&self, reader: &mut dyn VolumeReader, frn: u64) -> Result<Vec<u8>, ReadFault> {
        let rec_len_u64 = u64::from(self.record_size);
        let rec_len = usize::try_from(self.record_size).unwrap_or(1024);
        let logical_start = frn
            .checked_mul(rec_len_u64)
            .ok_or(ReadFault::OutOfBounds {
                offset: u64::MAX,
                len: rec_len,
                volume_size: self.real_size,
            })?;
        let logical_end = logical_start
            .checked_add(rec_len_u64)
            .ok_or(ReadFault::OutOfBounds {
                offset: logical_start,
                len: rec_len,
                volume_size: self.real_size,
            })?;
        if logical_end > self.real_size {
            return Err(ReadFault::OutOfBounds {
                offset: logical_start,
                len: rec_len,
                volume_size: self.real_size,
            });
        }

        let mut out = vec![0u8; rec_len];
        let mut copied = 0usize;
        while copied < rec_len {
            let cur_off = logical_start + copied as u64;
            let Some((phys_opt, avail)) = map_runs_offset(&self.runs, self.bytes_per_cluster, cur_off)
            else {
                return Err(ReadFault::OutOfBounds {
                    offset: cur_off,
                    len: rec_len - copied,
                    volume_size: self.real_size,
                });
            };
            let take = usize::try_from(((rec_len - copied) as u64).min(avail))
                .unwrap_or(rec_len - copied);
            if let Some(phys_off) = phys_opt {
                read_exact_unaligned(reader, phys_off, &mut out[copied..copied + take])?;
            }
            copied += take;
        }
        Ok(out)
    }
}

/// Stitches one or more non-resident unnamed `$DATA` extents ordered by `lowest_vcn`.
/// Only the extent starting at `lowest_vcn == 0` carries authoritative `real_size` and
/// `initialized_size` values on NTFS.
pub fn stitch_non_resident_extents(
    extents: &[NonResidentDataExtent],
) -> Result<(Vec<DataRun>, u64), MftParseError> {
    if extents.is_empty() {
        return Ok((Vec::new(), 0));
    }
    let mut sorted: Vec<&NonResidentDataExtent> = extents.iter().collect();
    sorted.sort_by_key(|e| e.lowest_vcn);

    let real_size = sorted
        .iter()
        .find(|e| e.lowest_vcn == 0)
        .map(|e| e.real_size)
        .unwrap_or(sorted[0].real_size);

    let mut merged = Vec::new();
    let mut expected_vcn = 0u64;
    for ext in sorted {
        if ext.lowest_vcn > expected_vcn {
            let gap = ext.lowest_vcn - expected_vcn;
            if merged.len() >= MAX_DATA_RUNS_PER_FILE {
                return Err(MftParseError::TooManyDataRuns);
            }
            merged.push(DataRun {
                lcn: None,
                cluster_count: gap,
            });
            expected_vcn = ext.lowest_vcn;
        }
        for &run in &ext.runs {
            if merged.len() >= MAX_DATA_RUNS_PER_FILE {
                return Err(MftParseError::TooManyDataRuns);
            }
            merged.push(run);
            expected_vcn = expected_vcn
                .checked_add(run.cluster_count)
                .ok_or(MftParseError::InvalidDataRun("VCN 累加溢出"))?;
        }
    }

    Ok((merged, real_size))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedData {
    Empty,
    /// Non-zero file whose unnamed `$DATA` attribute is missing or has a corrupt Runlist.
    MissingMapping,
    Resident(Vec<u8>),
    NonResident {
        runs: Vec<DataRun>,
        initialized_size: u64,
        compression_unit: u16,
    },
}

/// Complete resolved view of a base MFT record merged with verified extension records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedMftRecord {
    pub frn: u64,
    pub sequence_number: u16,
    pub flags: u16,
    pub fixup_degraded: bool,
    pub skipped_reused_extension: bool,
    pub best_file_name: Option<FileNameAttr>,
    pub created_ms: Option<i64>,
    pub modified_ms: Option<i64>,
    pub real_size: u64,
    pub data_flags: u16,
    pub is_encrypted: bool,
    pub is_compressed_lznt1: bool,
    pub is_sparse: bool,
    pub is_wof: bool,
    pub data: ResolvedData,
}

/// Resolves `$ATTRIBUTE_LIST` extensions (both resident and non-resident) with strict
/// extension `sequence_number` + `base_record_frn` + `base_record_seq` verification,
/// merges unnamed `$DATA` extents, and applies Patch #5 timestamp priority.
pub fn resolve_complete_record(
    mft: &MftTable,
    reader: &mut dyn VolumeReader,
    bpb: &NtfsBpb,
    base: ParsedMftRecord,
) -> Result<ResolvedMftRecord, MftParseError> {
    let mut fixup_degraded = base.fixup_degraded;
    let mut skipped_reused_extension = false;
    let mut std_info = base.std_info;
    let mut file_names = base.file_names;
    let mut primary_data = base.primary_data;
    let mut data_mapping_corrupt = base.data_mapping_corrupt;
    let mut corrupt_data_real_size = base.corrupt_data_real_size;
    let mut has_wof_stream = base.has_wof_stream;
    let mut has_wof_reparse = base.has_wof_reparse;

    if let Some(list_src) = base.attr_list {
        let list_bytes = match list_src {
            AttributeListSource::Resident(bytes) => bytes,
            AttributeListSource::NonResident { real_size, runs } => {
                read_runs_into_vec(reader, bpb, &runs, real_size, MAX_ATTR_LIST_BYTES)?
            }
        };
        let entries = parse_attribute_list_entries(&list_bytes);

        let mut ext_refs: HashMap<(u64, u16), ()> = HashMap::new();
        for entry in entries {
            if entry.record_frn == base.frn {
                continue;
            }
            if !ext_refs.contains_key(&(entry.record_frn, entry.record_seq)) {
                if ext_refs.len() >= MAX_EXTENSION_RECORDS {
                    return Err(MftParseError::TooManyExtensions);
                }
                ext_refs.insert((entry.record_frn, entry.record_seq), ());
            }
        }

        let mut sorted_refs: Vec<(u64, u16)> = ext_refs.into_keys().collect();
        sorted_refs.sort_unstable();

        for (ext_frn, expected_ext_seq) in sorted_refs {
            let ext_raw = match mft.read_record(reader, ext_frn) {
                Ok(r) => r,
                Err(ReadFault::Disconnected { message }) => {
                    return Err(MftParseError::ReadFailed(ReadFault::Disconnected {
                        message,
                    }));
                }
                Err(ReadFault::Cancelled) => {
                    return Err(MftParseError::ReadFailed(ReadFault::Cancelled));
                }
                Err(_) => {
                    fixup_degraded = true;
                    continue;
                }
            };
            let Ok(ext_rec) = parse_mft_record_raw(&ext_raw, ext_frn) else {
                fixup_degraded = true;
                continue;
            };
            // Hard guard against slot reuse in extension records.
            if ext_rec.sequence_number != expected_ext_seq
                || ext_rec.base_record_frn != base.frn
                || ext_rec.base_record_seq != base.sequence_number
            {
                skipped_reused_extension = true;
                continue;
            }
            if ext_rec.fixup_degraded {
                fixup_degraded = true;
            }
            if std_info.is_none() {
                std_info = ext_rec.std_info;
            }
            file_names.extend(ext_rec.file_names);
            primary_data.extend(ext_rec.primary_data);
            data_mapping_corrupt |= ext_rec.data_mapping_corrupt;
            if let Some(sz) = ext_rec.corrupt_data_real_size {
                corrupt_data_real_size = Some(corrupt_data_real_size.unwrap_or(0).max(sz));
            }
            has_wof_stream |= ext_rec.has_wof_stream;
            has_wof_reparse |= ext_rec.has_wof_reparse;
        }
    }

    let best_file_name = select_best_file_name(&file_names).cloned();

    // Patch #5: Prefer $STANDARD_INFORMATION timestamps; fall back to $FILE_NAME only when absent.
    let created_ms = std_info
        .as_ref()
        .and_then(|s| s.created_ms)
        .or_else(|| best_file_name.as_ref().and_then(|f| f.created_ms));
    let modified_ms = std_info
        .as_ref()
        .and_then(|s| s.modified_ms)
        .or_else(|| best_file_name.as_ref().and_then(|f| f.modified_ms));

    let std_encrypted = std_info
        .as_ref()
        .is_some_and(|s| (s.file_attributes & FILE_ATTR_ENCRYPTED) != 0);

    let mut resident_opt: Option<(u16, Vec<u8>)> = None;
    let mut non_res_extents: Vec<NonResidentDataExtent> = Vec::new();
    let mut data_flags = 0u16;

    for d in primary_data {
        match d {
            PrimaryDataAttr::Resident { flags, data } => {
                data_flags |= flags;
                if resident_opt.is_none() {
                    resident_opt = Some((flags, data));
                }
            }
            PrimaryDataAttr::NonResident(ext) => {
                data_flags |= ext.flags;
                non_res_extents.push(ext);
            }
        }
    }

    let (real_size, data) = if !non_res_extents.is_empty() {
        let mut sorted: Vec<&NonResidentDataExtent> = non_res_extents.iter().collect();
        sorted.sort_by_key(|e| e.lowest_vcn);
        let head = sorted
            .iter()
            .find(|e| e.lowest_vcn == 0)
            .copied()
            .unwrap_or(sorted[0]);
        let (runs, stitched_real_size) = stitch_non_resident_extents(&non_res_extents)?;
        let capped_real = stitched_real_size.min(bpb.volume_size_bytes);
        let init_size = head.initialized_size.min(capped_real);
        if data_mapping_corrupt || (init_size > 0 && runs.is_empty()) {
            (capped_real, ResolvedData::MissingMapping)
        } else {
            (
                capped_real,
                ResolvedData::NonResident {
                    runs,
                    initialized_size: init_size,
                    compression_unit: head.compression_unit,
                },
            )
        }
    } else if let Some((_, bytes)) = resident_opt {
        let sz = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        (sz, ResolvedData::Resident(bytes))
    } else {
        let fallback_sz = corrupt_data_real_size
            .filter(|&sz| sz > 0)
            .or_else(|| best_file_name.as_ref().map(|f| f.real_size))
            .unwrap_or(0)
            .min(bpb.volume_size_bytes);
        if fallback_sz == 0 && !data_mapping_corrupt {
            (0, ResolvedData::Empty)
        } else {
            (fallback_sz, ResolvedData::MissingMapping)
        }
    };

    let is_encrypted = std_encrypted || (data_flags & ATTR_FLAG_ENCRYPTED) != 0;
    let is_compressed_lznt1 = (data_flags & ATTR_FLAG_COMPRESSED) != 0;
    let is_sparse = (data_flags & ATTR_FLAG_SPARSE) != 0;
    let is_wof = has_wof_reparse || has_wof_stream;

    Ok(ResolvedMftRecord {
        frn: base.frn,
        sequence_number: base.sequence_number,
        flags: base.flags,
        fixup_degraded,
        skipped_reused_extension,
        best_file_name,
        created_ms,
        modified_ms,
        real_size,
        data_flags,
        is_encrypted,
        is_compressed_lznt1,
        is_sparse,
        is_wof,
        data,
    })
}
