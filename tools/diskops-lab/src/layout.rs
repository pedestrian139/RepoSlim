//! Raw `DRIVE_LAYOUT_INFORMATION_EX` byte-buffer reader/patcher and NTFS VBR patcher.
//!
//! Preserves exact raw bytes of all partition slots (including empty MBR slots and MBR
//! extended partition entries) when calling `IOCTL_DISK_SET_DRIVE_LAYOUT_EX`.

use std::ffi::c_void;
use std::mem::size_of;
use std::ptr::{null, null_mut};

use serde::{Deserialize, Serialize};

use crate::trace;
use crate::vhdx::SafeVirtualDiskHandle;
use crate::win32::{
    flush_handle, seek_and_read_exact, seek_and_write_exact, AlignedBuf, CreateDiskGpt,
    CreateDiskMbr, DeviceIoControl, DiskGrowPartition, Guid, Win32Error, DWORD, FALSE,
    IOCTL_DISK_CREATE_DISK, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, IOCTL_DISK_GROW_PARTITION,
    IOCTL_DISK_SET_DRIVE_LAYOUT_EX, PARTITION_STYLE_GPT, PARTITION_STYLE_MBR,
};

// Verified x64 offsets inside DRIVE_LAYOUT_INFORMATION_EX / PARTITION_INFORMATION_EX
pub const LAYOUT_HEADER_SIZE: usize = 48;
pub const PART_ENTRY_SIZE: usize = 144;

const OFF_LAYOUT_STYLE: usize = 0;
const OFF_LAYOUT_COUNT: usize = 4;

const OFF_PART_STYLE: usize = 0;
const OFF_PART_START: usize = 8;
const OFF_PART_LEN: usize = 16;
const OFF_PART_NUMBER: usize = 24;
const OFF_PART_REWRITE: usize = 28;
const OFF_MBR_TYPE: usize = 32;
const OFF_MBR_BOOT: usize = 33;
const OFF_MBR_RECOGNIZED: usize = 34;
const OFF_MBR_HIDDEN_SECTORS: usize = 36;
const OFF_GPT_TYPE_GUID: usize = 32;
const OFF_GPT_PART_GUID: usize = 48;
const OFF_GPT_ATTRS: usize = 64;
const OFF_GPT_NAME: usize = 72;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartitionSummary {
    pub slot_index: usize,
    pub style: u32,
    pub starting_offset: u64,
    pub partition_length: u64,
    pub partition_number: u32,
    pub rewrite_partition: bool,
    pub mbr_type: Option<u8>,
    pub mbr_hidden_sectors: Option<u32>,
    pub gpt_type_guid: Option<Guid>,
    pub gpt_part_guid: Option<Guid>,
    pub gpt_attributes: Option<u64>,
}

/// Raw byte-exact wrapper around `DRIVE_LAYOUT_INFORMATION_EX`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawDriveLayoutEx {
    bytes: Vec<u8>,
}

impl RawDriveLayoutEx {
    pub fn from_raw_bytes(bytes: Vec<u8>) -> Result<Self, String> {
        if bytes.len() < LAYOUT_HEADER_SIZE {
            return Err(format!(
                "DRIVE_LAYOUT_INFORMATION_EX too small: {} < {}",
                bytes.len(),
                LAYOUT_HEADER_SIZE
            ));
        }
        let count = read_u32_le(&bytes, OFF_LAYOUT_COUNT) as usize;
        let needed = LAYOUT_HEADER_SIZE
            .checked_add(count.checked_mul(PART_ENTRY_SIZE).ok_or("overflow")?)
            .ok_or("overflow")?;
        if bytes.len() < needed {
            return Err(format!(
                "DRIVE_LAYOUT_INFORMATION_EX truncated: len {} < required {} for {} entries",
                bytes.len(),
                needed,
                count
            ));
        }
        Ok(Self { bytes })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn partition_style(&self) -> u32 {
        read_u32_le(&self.bytes, OFF_LAYOUT_STYLE)
    }

    pub fn partition_count(&self) -> usize {
        read_u32_le(&self.bytes, OFF_LAYOUT_COUNT) as usize
    }

    pub fn entry(&self, slot_index: usize) -> Option<PartitionSummary> {
        if slot_index >= self.partition_count() {
            return None;
        }
        let base = LAYOUT_HEADER_SIZE + slot_index * PART_ENTRY_SIZE;
        let e = &self.bytes[base..base + PART_ENTRY_SIZE];
        let style = read_u32_le(e, OFF_PART_STYLE);
        let start = read_i64_le(e, OFF_PART_START).max(0) as u64;
        let len = read_i64_le(e, OFF_PART_LEN).max(0) as u64;
        let num = read_u32_le(e, OFF_PART_NUMBER);
        let rewrite = e[OFF_PART_REWRITE] != 0;

        let (mbr_type, mbr_hidden, gpt_type, gpt_part, gpt_attrs) = if style == PARTITION_STYLE_MBR {
            (
                Some(e[OFF_MBR_TYPE]),
                Some(read_u32_le(e, OFF_MBR_HIDDEN_SECTORS)),
                None,
                None,
                None,
            )
        } else if style == PARTITION_STYLE_GPT {
            (
                None,
                None,
                Some(Guid::from_le_bytes(&e[OFF_GPT_TYPE_GUID..OFF_GPT_TYPE_GUID + 16])),
                Some(Guid::from_le_bytes(&e[OFF_GPT_PART_GUID..OFF_GPT_PART_GUID + 16])),
                Some(read_u64_le(e, OFF_GPT_ATTRS)),
            )
        } else {
            (None, None, None, None, None)
        };

        Some(PartitionSummary {
            slot_index,
            style,
            starting_offset: start,
            partition_length: len,
            partition_number: num,
            rewrite_partition: rewrite,
            mbr_type,
            mbr_hidden_sectors: mbr_hidden,
            gpt_type_guid: gpt_type,
            gpt_part_guid: gpt_part,
            gpt_attributes: gpt_attrs,
        })
    }

    pub fn entries(&self) -> Vec<PartitionSummary> {
        (0..self.partition_count())
            .filter_map(|i| self.entry(i))
            .collect()
    }

    pub fn find_by_partition_number(&self, part_num: u32) -> Option<PartitionSummary> {
        self.entries()
            .into_iter()
            .find(|p| p.partition_number == part_num && p.partition_length > 0)
    }

    /// Clear `RewritePartition = FALSE` on EVERY slot (preserving all other bytes verbatim).
    pub fn clear_all_rewrite_flags(&mut self) {
        let count = self.partition_count();
        for i in 0..count {
            let base = LAYOUT_HEADER_SIZE + i * PART_ENTRY_SIZE;
            self.bytes[base + OFF_PART_REWRITE] = 0;
        }
    }

    /// In-place patch ONLY the target partition's `PartitionLength`, setting `RewritePartition = TRUE`
    /// exclusively on that slot and `FALSE` on all others. All empty slots, MBR extended slots, and
    /// neighboring partitions remain byte-for-byte intact.
    pub fn patch_partition_length_only(
        &mut self,
        partition_number: u32,
        new_length: u64,
    ) -> Result<usize, String> {
        let target_slot = self
            .find_by_partition_number(partition_number)
            .ok_or_else(|| format!("partition #{partition_number} not found in layout"))?
            .slot_index;

        self.clear_all_rewrite_flags();
        let base = LAYOUT_HEADER_SIZE + target_slot * PART_ENTRY_SIZE;
        write_i64_le(&mut self.bytes, base + OFF_PART_LEN, new_length as i64);
        self.bytes[base + OFF_PART_REWRITE] = 1;
        Ok(target_slot)
    }

    /// In-place patch ONLY the target partition's `StartingOffset` (and MBR `HiddenSectors` if MBR),
    /// setting `RewritePartition = TRUE` exclusively on that slot and `FALSE` on all others.
    pub fn patch_partition_offset_only(
        &mut self,
        partition_number: u32,
        new_starting_offset: u64,
        logical_sector_size: u32,
    ) -> Result<usize, String> {
        let target_slot = self
            .find_by_partition_number(partition_number)
            .ok_or_else(|| format!("partition #{partition_number} not found in layout"))?
            .slot_index;

        self.clear_all_rewrite_flags();
        let base = LAYOUT_HEADER_SIZE + target_slot * PART_ENTRY_SIZE;
        write_i64_le(
            &mut self.bytes,
            base + OFF_PART_START,
            new_starting_offset as i64,
        );
        self.bytes[base + OFF_PART_REWRITE] = 1;
        if self.partition_style() == PARTITION_STYLE_MBR {
            let hidden = new_starting_offset / u64::from(logical_sector_size);
            if hidden < u64::from(u32::MAX) {
                write_u32_le(
                    &mut self.bytes,
                    base + OFF_MBR_HIDDEN_SECTORS,
                    hidden as u32,
                );
            }
        }
        Ok(target_slot)
    }

    /// Build a fresh layout buffer inheriting the header returned by `IOCTL_DISK_GET_DRIVE_LAYOUT_EX`
    /// right after `IOCTL_DISK_CREATE_DISK`.
    pub fn with_fresh_partitions(&self, specs: &[NewPartitionSpec], logical_sector_size: u32) -> Result<Self, String> {
        let style = self.partition_style();
        let slot_count = if style == PARTITION_STYLE_MBR {
            // MBR requires PartitionCount to be a multiple of 4 (minimum 4 primary slots)
            specs.len().max(4).div_ceil(4) * 4
        } else {
            specs.len()
        };

        let total_len = LAYOUT_HEADER_SIZE + slot_count * PART_ENTRY_SIZE;
        let mut out = vec![0u8; total_len];
        out[..LAYOUT_HEADER_SIZE].copy_from_slice(&self.bytes[..LAYOUT_HEADER_SIZE]);
        write_u32_le(&mut out, OFF_LAYOUT_COUNT, slot_count as u32);

        for (i, spec) in specs.iter().enumerate() {
            let base = LAYOUT_HEADER_SIZE + i * PART_ENTRY_SIZE;
            write_u32_le(&mut out, base + OFF_PART_STYLE, style);
            write_i64_le(&mut out, base + OFF_PART_START, spec.starting_offset as i64);
            write_i64_le(&mut out, base + OFF_PART_LEN, spec.length as i64);
            write_u32_le(&mut out, base + OFF_PART_NUMBER, (i + 1) as u32);
            out[base + OFF_PART_REWRITE] = 1;

            if style == PARTITION_STYLE_MBR {
                out[base + OFF_MBR_TYPE] = 0x07; // IFS / NTFS
                out[base + OFF_MBR_BOOT] = 0;
                out[base + OFF_MBR_RECOGNIZED] = 1;
                let hidden = spec.starting_offset / u64::from(logical_sector_size);
                write_u32_le(
                    &mut out,
                    base + OFF_MBR_HIDDEN_SECTORS,
                    hidden.min(u64::from(u32::MAX)) as u32,
                );
            } else if style == PARTITION_STYLE_GPT {
                out[base + OFF_GPT_TYPE_GUID..base + OFF_GPT_TYPE_GUID + 16]
                    .copy_from_slice(&spec.gpt_type_guid.to_le_bytes());
                let part_id = Guid::new_v4();
                out[base + OFF_GPT_PART_GUID..base + OFF_GPT_PART_GUID + 16]
                    .copy_from_slice(&part_id.to_le_bytes());
                write_u64_le(&mut out, base + OFF_GPT_ATTRS, spec.gpt_attributes);
                let utf16: Vec<u16> = spec.name.encode_utf16().take(35).collect();
                for (j, unit) in utf16.iter().enumerate() {
                    let off = base + OFF_GPT_NAME + j * 2;
                    out[off..off + 2].copy_from_slice(&unit.to_le_bytes());
                }
            } else {
                return Err(format!("unsupported partition style {style}"));
            }
        }

        // Empty MBR slots keep style = MBR (0), length = 0, rewrite = 0.
        Self::from_raw_bytes(out)
    }
}

#[derive(Clone, Debug)]
pub struct NewPartitionSpec {
    pub starting_offset: u64,
    pub length: u64,
    pub gpt_type_guid: Guid,
    pub gpt_attributes: u64,
    pub name: String,
}

// ---------------------------------------------------------------------------
// IOCTL Wrappers (always require SafeVirtualDiskHandle)
// ---------------------------------------------------------------------------

pub fn create_disk(disk: &SafeVirtualDiskHandle, style: u32) -> Result<(), Win32Error> {
    let mut returned = 0u32;
    let ok = if style == PARTITION_STYLE_GPT {
        let param = CreateDiskGpt {
            partition_style: PARTITION_STYLE_GPT,
            disk_id: Guid::new_v4(),
            max_partition_count: 128,
        };
        unsafe {
            DeviceIoControl(
                disk.raw(),
                IOCTL_DISK_CREATE_DISK,
                (&param as *const CreateDiskGpt) as *const c_void,
                size_of::<CreateDiskGpt>() as DWORD,
                null_mut(),
                0,
                &mut returned,
                null_mut(),
            )
        }
    } else {
        let sig_guid = Guid::new_v4();
        let param = CreateDiskMbr {
            partition_style: PARTITION_STYLE_MBR,
            signature: sig_guid.data1 | 1,
            _pad: [0; 16],
        };
        unsafe {
            DeviceIoControl(
                disk.raw(),
                IOCTL_DISK_CREATE_DISK,
                (&param as *const CreateDiskMbr) as *const c_void,
                size_of::<CreateDiskMbr>() as DWORD,
                null_mut(),
                0,
                &mut returned,
                null_mut(),
            )
        }
    };
    if ok == FALSE {
        return Err(Win32Error::last(if style == PARTITION_STYLE_GPT {
            "IOCTL_DISK_CREATE_DISK(GPT)"
        } else {
            "IOCTL_DISK_CREATE_DISK(MBR)"
        }));
    }
    disk.update_properties()?;
    Ok(())
}

pub fn get_drive_layout_ex(disk: &SafeVirtualDiskHandle) -> Result<RawDriveLayoutEx, Win32Error> {
    // 64 KiB accommodates >450 GPT/MBR partition entries
    let mut buf = vec![0u8; 64 * 1024];
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            disk.raw(),
            IOCTL_DISK_GET_DRIVE_LAYOUT_EX,
            null(),
            0,
            buf.as_mut_ptr() as *mut c_void,
            buf.len() as DWORD,
            &mut returned,
            null_mut(),
        )
    };
    if ok == FALSE {
        return Err(Win32Error::last("IOCTL_DISK_GET_DRIVE_LAYOUT_EX"));
    }
    buf.truncate(returned as usize);
    RawDriveLayoutEx::from_raw_bytes(buf)
        .map_err(|msg| Win32Error::custom("RawDriveLayoutEx::from_raw_bytes", msg))
}

pub fn set_drive_layout_ex(
    disk: &SafeVirtualDiskHandle,
    layout: &RawDriveLayoutEx,
) -> Result<(), Win32Error> {
    trace::log(&format!(
        "PRE_SET_DRIVE_LAYOUT_EX disk={} style={} slots={}",
        disk.info().disk_number,
        layout.partition_style(),
        layout.partition_count()
    ));
    let bytes = layout.as_bytes();
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            disk.raw(),
            IOCTL_DISK_SET_DRIVE_LAYOUT_EX,
            bytes.as_ptr() as *const c_void,
            bytes.len() as DWORD,
            null_mut(),
            0,
            &mut returned,
            null_mut(),
        )
    };
    if ok == FALSE {
        let err = Win32Error::last("IOCTL_DISK_SET_DRIVE_LAYOUT_EX");
        trace::log(&format!(
            "POST_SET_DRIVE_LAYOUT_EX_ERR disk={} err={}({})",
            disk.info().disk_number, err.name, err.code
        ));
        return Err(err);
    }
    trace::log(&format!(
        "POST_SET_DRIVE_LAYOUT_EX_OK disk={}",
        disk.info().disk_number
    ));
    Ok(())
}

pub fn grow_partition(
    disk: &SafeVirtualDiskHandle,
    partition_number: u32,
    bytes_to_grow: i64,
) -> Result<(), Win32Error> {
    trace::log(&format!(
        "PRE_GROW_PARTITION disk={} part={partition_number} delta={bytes_to_grow}",
        disk.info().disk_number
    ));
    let param = DiskGrowPartition {
        partition_number,
        _pad: 0,
        bytes_to_grow,
    };
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            disk.raw(),
            IOCTL_DISK_GROW_PARTITION,
            (&param as *const DiskGrowPartition) as *const c_void,
            size_of::<DiskGrowPartition>() as DWORD,
            null_mut(),
            0,
            &mut returned,
            null_mut(),
        )
    };
    if ok == FALSE {
        let err = Win32Error::last(format!(
            "IOCTL_DISK_GROW_PARTITION(part={partition_number}, delta={bytes_to_grow})"
        ));
        trace::log(&format!(
            "POST_GROW_PARTITION_ERR disk={} part={partition_number} err={}({})",
            disk.info().disk_number, err.name, err.code
        ));
        return Err(err);
    }
    trace::log(&format!(
        "POST_GROW_PARTITION_OK disk={} part={partition_number}",
        disk.info().disk_number
    ));
    Ok(())
}

// ---------------------------------------------------------------------------
// NTFS VBR & Backup VBR `HiddenSectors` Patching
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VbrPatchOutcome {
    pub primary_patched: bool,
    pub backup_patched: bool,
    pub old_hidden_sectors: u32,
    pub new_hidden_sectors: Option<u32>,
    pub bytes_per_sector_bpb: u16,
}

/// Pure function patching `HiddenSectors` (offset 0x1C..0x20) in an NTFS VBR sector slice.
/// Returns `Ok((old_val, Some(new_val)))` if patched, or `Ok((old_val, None))` if `new_hidden >= u32::MAX`.
pub fn patch_ntfs_vbr_hidden_sectors_in_slice(
    sector: &mut [u8],
    new_starting_offset: u64,
    logical_sector_size: u32,
) -> Result<(u32, Option<u32>, u16), String> {
    if sector.len() < 512 {
        return Err(format!("sector slice too short: {}", sector.len()));
    }
    if &sector[3..11] != b"NTFS    " {
        return Err("sector does not carry 'NTFS    ' OEM signature".to_string());
    }
    let bps = u16::from_le_bytes([sector[0x0B], sector[0x0C]]);
    let effective_bps = if bps == 512 || bps == 4096 {
        u64::from(bps)
    } else {
        u64::from(logical_sector_size)
    };
    let old_hidden = read_u32_le(sector, 0x1C);
    let new_hidden_u64 = new_starting_offset / effective_bps;
    if new_hidden_u64 < u64::from(u32::MAX) {
        let new_hidden = new_hidden_u64 as u32;
        write_u32_le(sector, 0x1C, new_hidden);
        Ok((old_hidden, Some(new_hidden), bps))
    } else {
        Ok((old_hidden, None, bps))
    }
}

/// Synchronously update NTFS primary VBR (at `new_starting_offset`) and backup VBR
/// (at `new_starting_offset + partition_length - logical_sector_size`), followed by `FlushFileBuffers`.
pub fn patch_ntfs_vbr_and_backup_on_disk(
    disk: &SafeVirtualDiskHandle,
    new_starting_offset: u64,
    partition_length: u64,
    logical_sector_size: u32,
) -> Result<VbrPatchOutcome, Win32Error> {
    let io_unit = (logical_sector_size as usize).max(4096);
    let mut primary_buf = AlignedBuf::new(io_unit);
    seek_and_read_exact(disk.raw(), new_starting_offset, &mut primary_buf, io_unit)?;
    let (old_hidden, new_hidden, bps) = patch_ntfs_vbr_hidden_sectors_in_slice(
        primary_buf.as_mut_slice(),
        new_starting_offset,
        logical_sector_size,
    )
    .map_err(|e| Win32Error::custom("patch_ntfs_primary_vbr", e))?;

    let primary_patched = if new_hidden.is_some() {
        seek_and_write_exact(disk.raw(), new_starting_offset, &primary_buf, io_unit)?;
        true
    } else {
        false
    };

    // Backup VBR sits at the very last logical sector of the partition.
    // To satisfy FILE_FLAG_NO_BUFFERING on both 512e and 4Kn, read/write the 4096-aligned block
    // containing that last sector!
    let backup_sector_offset = new_starting_offset + partition_length - u64::from(logical_sector_size);
    let aligned_block_offset = (backup_sector_offset / io_unit as u64) * io_unit as u64;
    let in_block_offset = (backup_sector_offset - aligned_block_offset) as usize;

    let mut backup_buf = AlignedBuf::new(io_unit);
    seek_and_read_exact(disk.raw(), aligned_block_offset, &mut backup_buf, io_unit)?;
    let backup_slice = &mut backup_buf.as_mut_slice()[in_block_offset..in_block_offset + logical_sector_size as usize];
    let backup_patched = match patch_ntfs_vbr_hidden_sectors_in_slice(
        backup_slice,
        new_starting_offset,
        logical_sector_size,
    ) {
        Ok((_, Some(_), _)) => {
            seek_and_write_exact(disk.raw(), aligned_block_offset, &backup_buf, io_unit)?;
            true
        }
        Ok((_, None, _)) => false,
        Err(_) => false,
    };

    flush_handle(disk.raw())?;

    Ok(VbrPatchOutcome {
        primary_patched,
        backup_patched,
        old_hidden_sectors: old_hidden,
        new_hidden_sectors: new_hidden,
        bytes_per_sector_bpb: bps,
    })
}

// ---------------------------------------------------------------------------
// Little-endian byte helpers
// ---------------------------------------------------------------------------

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn read_i64_le(buf: &[u8], off: usize) -> i64 {
    i64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

fn write_u32_le(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn write_i64_le(buf: &mut [u8], off: usize, v: i64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn write_u64_le(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::win32::PARTITION_BASIC_DATA_GUID;

    fn make_synthetic_mbr_layout_with_extended_and_empty_slots() -> RawDriveLayoutEx {
        // 8 slots: P1 (primary NTFS), P2 (primary NTFS), slot 2 (extended 0x0F), slot 3 (empty),
        // slot 4 (logical NTFS), slots 5..7 (empty)
        let mut raw = vec![0u8; LAYOUT_HEADER_SIZE + 8 * PART_ENTRY_SIZE];
        write_u32_le(&mut raw, OFF_LAYOUT_STYLE, PARTITION_STYLE_MBR);
        write_u32_le(&mut raw, OFF_LAYOUT_COUNT, 8);
        write_u32_le(&mut raw, 8, 0xCAFE_BABE); // MBR Signature

        // Slot 0: P1 = 2 GiB @ 1 MiB
        let s0 = LAYOUT_HEADER_SIZE;
        write_u32_le(&mut raw, s0 + OFF_PART_STYLE, PARTITION_STYLE_MBR);
        write_i64_le(&mut raw, s0 + OFF_PART_START, 1024 * 1024);
        write_i64_le(&mut raw, s0 + OFF_PART_LEN, 2 * 1024 * 1024 * 1024);
        write_u32_le(&mut raw, s0 + OFF_PART_NUMBER, 1);
        raw[s0 + OFF_PART_REWRITE] = 0;
        raw[s0 + OFF_MBR_TYPE] = 0x07;
        raw[s0 + OFF_MBR_RECOGNIZED] = 1;
        write_u32_le(&mut raw, s0 + OFF_MBR_HIDDEN_SECTORS, 2048);

        // Slot 1: P2 = 1 GiB @ 2 GiB + 1 MiB
        let s1 = LAYOUT_HEADER_SIZE + PART_ENTRY_SIZE;
        write_u32_le(&mut raw, s1 + OFF_PART_STYLE, PARTITION_STYLE_MBR);
        write_i64_le(&mut raw, s1 + OFF_PART_START, 2 * 1024 * 1024 * 1024 + 1024 * 1024);
        write_i64_le(&mut raw, s1 + OFF_PART_LEN, 1024 * 1024 * 1024);
        write_u32_le(&mut raw, s1 + OFF_PART_NUMBER, 2);
        raw[s1 + OFF_PART_REWRITE] = 1; // intentionally dirty to verify patch clears it!
        raw[s1 + OFF_MBR_TYPE] = 0x07;
        raw[s1 + OFF_MBR_RECOGNIZED] = 1;
        write_u32_le(&mut raw, s1 + OFF_MBR_HIDDEN_SECTORS, 4_196_352);

        // Slot 2: Extended container (0x0F, PartitionNumber = 0)
        let s2 = LAYOUT_HEADER_SIZE + 2 * PART_ENTRY_SIZE;
        write_u32_le(&mut raw, s2 + OFF_PART_STYLE, PARTITION_STYLE_MBR);
        write_i64_le(&mut raw, s2 + OFF_PART_START, 3 * 1024 * 1024 * 1024 + 1024 * 1024);
        write_i64_le(&mut raw, s2 + OFF_PART_LEN, 512 * 1024 * 1024);
        write_u32_le(&mut raw, s2 + OFF_PART_NUMBER, 0);
        raw[s2 + OFF_MBR_TYPE] = 0x0F;

        // Slot 4: Logical drive (PartitionNumber = 3)
        let s4 = LAYOUT_HEADER_SIZE + 4 * PART_ENTRY_SIZE;
        write_u32_le(&mut raw, s4 + OFF_PART_STYLE, PARTITION_STYLE_MBR);
        write_i64_le(&mut raw, s4 + OFF_PART_START, 3 * 1024 * 1024 * 1024 + 2 * 1024 * 1024);
        write_i64_le(&mut raw, s4 + OFF_PART_LEN, 511 * 1024 * 1024);
        write_u32_le(&mut raw, s4 + OFF_PART_NUMBER, 3);
        raw[s4 + OFF_MBR_TYPE] = 0x07;
        raw[s4 + OFF_MBR_RECOGNIZED] = 1;

        RawDriveLayoutEx::from_raw_bytes(raw).unwrap()
    }

    #[test]
    fn raw_mbr_patch_preserves_empty_and_extended_slots_and_only_rewrites_target() {
        let orig = make_synthetic_mbr_layout_with_extended_and_empty_slots();
        let mut patched = orig.clone();
        let new_p1_len = 1536 * 1024 * 1024u64;
        let slot = patched.patch_partition_length_only(1, new_p1_len).unwrap();
        assert_eq!(slot, 0);
        assert_eq!(patched.partition_count(), 8);
        assert_eq!(patched.as_bytes().len(), orig.as_bytes().len());

        // Header untouched
        assert_eq!(&patched.as_bytes()[..LAYOUT_HEADER_SIZE], &orig.as_bytes()[..LAYOUT_HEADER_SIZE]);

        // P1 updated + RewritePartition = true
        let p1 = patched.entry(0).unwrap();
        assert_eq!(p1.partition_length, new_p1_len);
        assert!(p1.rewrite_partition);

        // P2 length/offset/MBR bytes preserved, RewritePartition cleared to false
        let p2 = patched.entry(1).unwrap();
        assert_eq!(p2.partition_length, 1024 * 1024 * 1024);
        assert!(!p2.rewrite_partition);

        // Extended slot 2, empty slot 3, logical slot 4, empty slots 5..7 preserved byte-for-byte!
        let s2 = LAYOUT_HEADER_SIZE + 2 * PART_ENTRY_SIZE;
        assert_eq!(&patched.as_bytes()[s2..], &orig.as_bytes()[s2..]);
    }

    #[test]
    fn raw_gpt_offset_patch_preserves_guids_and_neighboring_entries() {
        let mut header = vec![0u8; LAYOUT_HEADER_SIZE];
        write_u32_le(&mut header, OFF_LAYOUT_STYLE, PARTITION_STYLE_GPT);
        write_u32_le(&mut header, OFF_LAYOUT_COUNT, 0);
        let base = RawDriveLayoutEx::from_raw_bytes(header).unwrap();
        let specs = vec![
            NewPartitionSpec {
                starting_offset: 1024 * 1024,
                length: 2 * 1024 * 1024 * 1024,
                gpt_type_guid: PARTITION_BASIC_DATA_GUID,
                gpt_attributes: 0,
                name: "P1".to_string(),
            },
            NewPartitionSpec {
                starting_offset: 2 * 1024 * 1024 * 1024 + 1024 * 1024,
                length: 2 * 1024 * 1024 * 1024,
                gpt_type_guid: PARTITION_BASIC_DATA_GUID,
                gpt_attributes: 0,
                name: "P2".to_string(),
            },
        ];
        let orig = base.with_fresh_partitions(&specs, 512).unwrap();
        let orig_p2_guid = orig.entry(1).unwrap().gpt_part_guid;
        let mut shifted = orig.clone();
        let new_off = 2 * 1024 * 1024 * 1024 + 513 * 1024 * 1024;
        shifted.patch_partition_offset_only(2, new_off, 512).unwrap();

        assert!(!shifted.entry(0).unwrap().rewrite_partition);
        assert!(shifted.entry(1).unwrap().rewrite_partition);
        assert_eq!(shifted.entry(1).unwrap().starting_offset, new_off);
        assert_eq!(shifted.entry(1).unwrap().gpt_part_guid, orig_p2_guid);
    }

    #[test]
    fn ntfs_vbr_hidden_sectors_patch_handles_normal_and_overflow() {
        let mut vbr = vec![0u8; 512];
        vbr[3..11].copy_from_slice(b"NTFS    ");
        vbr[0x0B..0x0D].copy_from_slice(&512u16.to_le_bytes());
        write_u32_le(&mut vbr, 0x1C, 2048);

        let new_off = 256 * 1024 * 1024u64;
        let (old, new_val, bps) = patch_ntfs_vbr_hidden_sectors_in_slice(&mut vbr, new_off, 512).unwrap();
        assert_eq!(old, 2048);
        assert_eq!(new_val, Some((new_off / 512) as u32));
        assert_eq!(bps, 512);
        assert_eq!(read_u32_le(&vbr, 0x1C), (new_off / 512) as u32);

        // Overflow >= u32::MAX sectors (> 2 TiB on 512e) must NOT truncate
        let huge_off = (u64::from(u32::MAX) + 100) * 512;
        let (_, skipped, _) = patch_ntfs_vbr_hidden_sectors_in_slice(&mut vbr, huge_off, 512).unwrap();
        assert_eq!(skipped, None);
    }
}
