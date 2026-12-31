//! Cross-platform in-memory unit tests covering all 12 required verification categories.

use std::sync::atomic::AtomicBool;

use diskops_proto::PartitionStyle;

use super::backup_gpt::{
    detect_ldm_privhead_in_tail, probe_backup_gpt_and_ldm, GPT_BASIC_DATA_GUID,
    GPT_LDM_DATA_GUID, GPT_STORAGE_SPACES_GUID,
};
use super::live_browser::{
    apply_indx_usa_fixup, browse_candidate_directory, stream_candidate_file_to_writer,
    LiveFileReadTarget,
};
use crate::recovery::ntfs::scanner::ExtractError;
use super::scanner::{compute_exfat_boot_checksum, compute_unallocated_gaps, search_lost_partitions, ONE_MIB};
use super::types::{
    ByteRange, CandidateConfidence, CandidateFsKind, DiskSearchGeometry, SearchMode,
    WritebackEligibility,
};
use crate::recovery::fat32::scanner::fat32_short_name_checksum;
use crate::recovery::image::partition::crc32_ieee;
use crate::recovery::reader::SliceVolumeReader;

const SECTOR: usize = 512;

fn write_u16_le(buf: &mut [u8], off: usize, val: u16) {
    buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
}

fn write_u32_le(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

fn write_u64_le(buf: &mut [u8], off: usize, val: u64) {
    buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
}

fn encode_utf16le(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 2);
    for u in s.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

/// Applies valid USN/USA stamps onto a 1024-byte MFT record or 4096-byte INDX block.
fn stamp_usa(buf: &mut [u8], usa_offset: usize, usn: u16) {
    let sectors = buf.len() / 512;
    let usa_count = sectors + 1;
    write_u16_le(buf, 4, usa_offset as u16);
    write_u16_le(buf, 6, usa_count as u16);
    write_u16_le(buf, usa_offset, usn);
    for i in 0..sectors {
        let sector_end = (i + 1) * 512;
        let orig0 = buf[sector_end - 2];
        let orig1 = buf[sector_end - 1];
        buf[usa_offset + 2 + i * 2] = orig0;
        buf[usa_offset + 2 + i * 2 + 1] = orig1;
        write_u16_le(buf, sector_end - 2, usn);
    }
}

fn encode_single_run(lcn: u64, cluster_count: u64) -> Vec<u8> {
    let len_bytes = cluster_count.to_le_bytes();
    let len_sz = (8 - len_bytes.iter().rev().take_while(|&&b| b == 0).count()).max(1);
    let mut off_bytes = lcn.to_le_bytes();
    let mut off_sz = (8 - off_bytes.iter().rev().take_while(|&&b| b == 0).count()).max(1);
    if (off_bytes[off_sz - 1] & 0x80) != 0 && off_sz < 8 {
        off_sz += 1;
    }
    off_bytes[off_sz..].fill(0);
    let mut out = Vec::with_capacity(1 + len_sz + off_sz);
    out.push(((off_sz as u8) << 4) | (len_sz as u8));
    out.extend_from_slice(&len_bytes[..len_sz]);
    out.extend_from_slice(&off_bytes[..off_sz]);
    out.push(0x00);
    out
}

fn build_resident_attr(attr_type: u32, name: Option<&str>, payload: &[u8]) -> Vec<u8> {
    let name_bytes = name.map(encode_utf16le).unwrap_or_default();
    let name_len = name_bytes.len() / 2;
    let name_off = 24usize;
    let val_off = (name_off + name_bytes.len() + 7) & !7;
    let total_len = (val_off + payload.len() + 7) & !7;
    let mut attr = vec![0u8; total_len];
    write_u32_le(&mut attr, 0, attr_type);
    write_u32_le(&mut attr, 4, total_len as u32);
    attr[8] = 0; // resident
    attr[9] = name_len as u8;
    write_u16_le(&mut attr, 10, name_off as u16);
    write_u32_le(&mut attr, 16, payload.len() as u32);
    write_u16_le(&mut attr, 20, val_off as u16);
    attr[name_off..name_off + name_bytes.len()].copy_from_slice(&name_bytes);
    attr[val_off..val_off + payload.len()].copy_from_slice(payload);
    attr
}

fn build_non_resident_attr(
    attr_type: u32,
    name: Option<&str>,
    runs: &[u8],
    cluster_count: u64,
    real_size: u64,
) -> Vec<u8> {
    let name_bytes = name.map(encode_utf16le).unwrap_or_default();
    let name_len = name_bytes.len() / 2;
    let name_off = 64usize;
    let run_off = (name_off + name_bytes.len() + 7) & !7;
    let total_len = (run_off + runs.len() + 7) & !7;
    let mut attr = vec![0u8; total_len];
    write_u32_le(&mut attr, 0, attr_type);
    write_u32_le(&mut attr, 4, total_len as u32);
    attr[8] = 1; // non-resident
    attr[9] = name_len as u8;
    write_u16_le(&mut attr, 10, name_off as u16);
    write_u64_le(&mut attr, 16, 0); // lowest_vcn
    write_u64_le(&mut attr, 24, cluster_count.saturating_sub(1)); // highest_vcn
    write_u16_le(&mut attr, 32, run_off as u16);
    write_u64_le(&mut attr, 40, real_size); // allocated
    write_u64_le(&mut attr, 48, real_size); // real
    write_u64_le(&mut attr, 56, real_size); // initialized
    attr[name_off..name_off + name_bytes.len()].copy_from_slice(&name_bytes);
    attr[run_off..run_off + runs.len()].copy_from_slice(runs);
    attr
}

fn build_mft_record(frn: u64, flags: u16, attrs: &[Vec<u8>]) -> Vec<u8> {
    let mut rec = vec![0u8; 1024];
    rec[0..4].copy_from_slice(b"FILE");
    write_u16_le(&mut rec, 16, 1); // seq
    write_u16_le(&mut rec, 20, 56); // first attr offset
    write_u16_le(&mut rec, 22, flags);
    write_u32_le(&mut rec, 44, frn as u32);
    let mut pos = 56usize;
    for a in attrs {
        rec[pos..pos + a.len()].copy_from_slice(a);
        pos += a.len();
    }
    write_u32_le(&mut rec, pos, 0xFFFF_FFFF);
    pos += 4;
    write_u32_le(&mut rec, 24, pos as u32);
    stamp_usa(&mut rec, 48, 0x1234);
    rec
}

fn build_index_entry(frn: u64, parent_frn: u64, name: &str, is_dir: bool, size: u64) -> Vec<u8> {
    let name_bytes = encode_utf16le(name);
    let key_len = 66 + name_bytes.len();
    let entry_len = (16 + key_len + 7) & !7;
    let mut entry = vec![0u8; entry_len];
    let file_ref = (1u64 << 48) | frn;
    let parent_ref = (1u64 << 48) | parent_frn;
    write_u64_le(&mut entry, 0, file_ref);
    write_u16_le(&mut entry, 8, entry_len as u16);
    write_u16_le(&mut entry, 10, key_len as u16);
    write_u16_le(&mut entry, 12, 0); // flags
    write_u64_le(&mut entry, 16, parent_ref);
    write_u64_le(&mut entry, 16 + 16, 133_000_000_000_000_000); // modified FILETIME
    write_u64_le(&mut entry, 16 + 48, size);
    write_u32_le(&mut entry, 16 + 56, if is_dir { 0x1000_0000 } else { 0x20 });
    entry[16 + 64] = (name_bytes.len() / 2) as u8;
    entry[16 + 65] = 1; // Win32 namespace
    entry[16 + 66..16 + 66 + name_bytes.len()].copy_from_slice(&name_bytes);
    entry
}

fn build_index_end_entry() -> Vec<u8> {
    let mut entry = vec![0u8; 16];
    write_u16_le(&mut entry, 8, 16);
    write_u16_le(&mut entry, 12, 0x02); // INDEX_ENTRY_END
    entry
}

fn build_ntfs_boot_sector(
    bps: u16,
    spc: u8,
    total_sectors: u64,
    mft_lcn: u64,
    mirr_lcn: u64,
    serial: u64,
) -> [u8; 512] {
    let mut boot = [0u8; 512];
    boot[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
    boot[3..11].copy_from_slice(b"NTFS    ");
    write_u16_le(&mut boot, 11, bps);
    boot[13] = spc;
    write_u64_le(&mut boot, 40, total_sectors);
    write_u64_le(&mut boot, 48, mft_lcn);
    write_u64_le(&mut boot, 56, mirr_lcn);
    boot[64] = (-10i8) as u8; // 1024B MFT record
    boot[68] = (-12i8) as u8; // 4096B INDX block
    write_u64_le(&mut boot, 72, serial);
    boot[510..512].copy_from_slice(&[0x55, 0xAA]);
    boot
}

#[derive(Clone)]
struct NtfsFixtureOpts<'a> {
    start_off: usize,
    total_sectors: u64,
    backup_at_off: Option<usize>,
    serial: u64,
    label: &'a str,
    write_primary: bool,
    write_backup: bool,
    include_indx_alloc: bool,
    root_entries: Vec<(&'a str, u64, bool, u64)>,
    bps: u16,
}

/// Writes a valid synthetic NTFS volume (4096B clusters, 1024B MFT records) into `disk`.
fn write_synthetic_ntfs(disk: &mut [u8], opts: NtfsFixtureOpts<'_>) {
    let bps = opts.bps as usize;
    let spc = 4096 / bps;
    let bpc = 4096usize;
    let mft_lcn = 4u64;
    let mirr_lcn = 16u64;
    let indx_lcn = 24u64;
    let boot = build_ntfs_boot_sector(
        opts.bps,
        spc as u8,
        opts.total_sectors,
        mft_lcn,
        mirr_lcn,
        opts.serial,
    );
    if opts.write_primary {
        disk[opts.start_off..opts.start_off + 512].copy_from_slice(&boot);
    }
    if opts.write_backup {
        let bk_off = opts
            .backup_at_off
            .unwrap_or(opts.start_off + (opts.total_sectors as usize) * bps);
        disk[bk_off..bk_off + 512].copy_from_slice(&boot);
    }

    // MFT has 32 records (32 * 1024 = 32 KiB = 8 clusters).
    let mft_runs = encode_single_run(mft_lcn, 8);
    let mft_rec0 = build_mft_record(
        0,
        0x0001,
        &[build_non_resident_attr(0x80, None, &mft_runs, 8, 32 * 1024)],
    );
    let mft_base = opts.start_off + (mft_lcn as usize) * bpc;
    let mirr_base = opts.start_off + (mirr_lcn as usize) * bpc;
    disk[mft_base..mft_base + 1024].copy_from_slice(&mft_rec0);
    disk[mirr_base..mirr_base + 1024].copy_from_slice(&mft_rec0);

    // FRN 3: $Volume with $VOLUME_NAME (0x60).
    let vol_rec = build_mft_record(
        3,
        0x0001,
        &[build_resident_attr(0x60, None, &encode_utf16le(opts.label))],
    );
    disk[mft_base + 3 * 1024..mft_base + 4 * 1024].copy_from_slice(&vol_rec);

    // FRN 5: Root directory with $INDEX_ROOT (0x90) and optional $INDEX_ALLOCATION (0xA0).
    let mut root_payload = vec![0u8; 32];
    write_u32_le(&mut root_payload, 0, 0x30); // $FILE_NAME collation
    write_u32_le(&mut root_payload, 4, 1);
    write_u32_le(&mut root_payload, 8, 4096); // bytes per index record
    root_payload[12] = 1; // clusters per index record
    // INDEX_HEADER at offset 16
    write_u32_le(&mut root_payload, 16, 16); // entries_offset

    let mut entries_bytes = Vec::new();
    for (name, frn, is_dir, size) in &opts.root_entries {
        if !opts.include_indx_alloc || *frn == 24 {
            entries_bytes.extend_from_slice(&build_index_entry(*frn, 5, name, *is_dir, *size));
        }
    }
    entries_bytes.extend_from_slice(&build_index_end_entry());
    let idx_len = 16 + entries_bytes.len();
    write_u32_le(&mut root_payload, 16 + 4, idx_len as u32);
    write_u32_le(&mut root_payload, 16 + 8, idx_len as u32);
    write_u32_le(&mut root_payload, 16 + 12, if opts.include_indx_alloc { 1 } else { 0 });
    root_payload.extend_from_slice(&entries_bytes);

    let mut root_attrs = vec![build_resident_attr(0x90, Some("$I30"), &root_payload)];
    if opts.include_indx_alloc {
        let indx_runs = encode_single_run(indx_lcn, 1);
        root_attrs.push(build_non_resident_attr(
            0xA0,
            Some("$I30"),
            &indx_runs,
            1,
            4096,
        ));
        let mut indx = vec![0u8; 4096];
        indx[0..4].copy_from_slice(b"INDX");
        write_u64_le(&mut indx, 16, 0); // VCN 0
        let mut blk_entries = Vec::new();
        for (name, frn, is_dir, size) in &opts.root_entries {
            if *frn != 24 {
                blk_entries.extend_from_slice(&build_index_entry(*frn, 5, name, *is_dir, *size));
            }
        }
        blk_entries.extend_from_slice(&build_index_end_entry());
        write_u32_le(&mut indx, 24, 40); // entries_offset (starts at 24 + 40 = 64, after USA at 40..58)
        write_u32_le(&mut indx, 24 + 4, (40 + blk_entries.len()) as u32);
        write_u32_le(&mut indx, 24 + 8, (4096 - 24) as u32);
        indx[64..64 + blk_entries.len()].copy_from_slice(&blk_entries);
        stamp_usa(&mut indx, 40, 0x5678);
        let indx_off = opts.start_off + (indx_lcn as usize) * bpc;
        disk[indx_off..indx_off + 4096].copy_from_slice(&indx);
    }

    let root_rec = build_mft_record(5, 0x0003, &root_attrs);
    disk[mft_base + 5 * 1024..mft_base + 6 * 1024].copy_from_slice(&root_rec);
}

fn write_gpt_table(
    disk: &mut [u8],
    lba_size: usize,
    write_primary: bool,
    write_backup: bool,
    entries: &[([u8; 16], u64, u64, &str)],
) {
    let total_lbas = (disk.len() / lba_size) as u64;
    let last_lba = total_lbas - 1;
    let num_entries = 128usize;
    let entry_size = 128usize;
    let array_len = num_entries * entry_size;
    let array_sectors = (array_len / lba_size) as u64;

    let mut entry_buf = vec![0u8; array_len];
    for (i, (type_guid, first_lba, last_lba_e, name)) in entries.iter().enumerate() {
        let off = i * entry_size;
        entry_buf[off..off + 16].copy_from_slice(type_guid);
        entry_buf[off + 16..off + 32].copy_from_slice(&[i as u8 + 1; 16]);
        write_u64_le(&mut entry_buf, off + 32, *first_lba);
        write_u64_le(&mut entry_buf, off + 40, *last_lba_e);
        let utf16 = encode_utf16le(name);
        let copy_len = utf16.len().min(72);
        entry_buf[off + 56..off + 56 + copy_len].copy_from_slice(&utf16[..copy_len]);
    }
    let array_crc = crc32_ieee(&entry_buf);
    let first_usable = 2 + array_sectors;
    let last_usable = last_lba - 1 - array_sectors;

    if write_primary {
        let pri_arr_off = 2 * lba_size;
        disk[pri_arr_off..pri_arr_off + array_len].copy_from_slice(&entry_buf);
        let mut hdr = vec![0u8; lba_size];
        hdr[0..8].copy_from_slice(b"EFI PART");
        write_u32_le(&mut hdr, 8, 0x0001_0000);
        write_u32_le(&mut hdr, 12, 92);
        write_u64_le(&mut hdr, 24, 1);
        write_u64_le(&mut hdr, 32, last_lba);
        write_u64_le(&mut hdr, 40, first_usable);
        write_u64_le(&mut hdr, 48, last_usable);
        write_u64_le(&mut hdr, 72, 2);
        write_u32_le(&mut hdr, 80, num_entries as u32);
        write_u32_le(&mut hdr, 84, entry_size as u32);
        write_u32_le(&mut hdr, 88, array_crc);
        let hdr_crc = crc32_ieee(&hdr[..92]);
        write_u32_le(&mut hdr, 16, hdr_crc);
        disk[lba_size..lba_size * 2].copy_from_slice(&hdr);
    }

    if write_backup {
        let bk_arr_lba = last_lba - array_sectors;
        let bk_arr_off = (bk_arr_lba as usize) * lba_size;
        disk[bk_arr_off..bk_arr_off + array_len].copy_from_slice(&entry_buf);
        let mut hdr = vec![0u8; lba_size];
        hdr[0..8].copy_from_slice(b"EFI PART");
        write_u32_le(&mut hdr, 8, 0x0001_0000);
        write_u32_le(&mut hdr, 12, 92);
        write_u64_le(&mut hdr, 24, last_lba);
        write_u64_le(&mut hdr, 32, 1);
        write_u64_le(&mut hdr, 40, first_usable);
        write_u64_le(&mut hdr, 48, last_usable);
        write_u64_le(&mut hdr, 72, bk_arr_lba);
        write_u32_le(&mut hdr, 80, num_entries as u32);
        write_u32_le(&mut hdr, 84, entry_size as u32);
        write_u32_le(&mut hdr, 88, array_crc);
        let hdr_crc = crc32_ieee(&hdr[..92]);
        write_u32_le(&mut hdr, 16, hdr_crc);
        let bk_hdr_off = (last_lba as usize) * lba_size;
        disk[bk_hdr_off..bk_hdr_off + lba_size].copy_from_slice(&hdr);
    }
}

fn write_mbr_entry(disk: &mut [u8], slot: usize, part_type: u8, start_lba: u32, num_sectors: u32) {
    let base = 446 + slot * 16;
    disk[base + 4] = part_type;
    write_u32_le(disk, base + 8, start_lba);
    write_u32_le(disk, base + 12, num_sectors);
    disk[510] = 0x55;
    disk[511] = 0xAA;
}

fn write_synthetic_exfat(
    disk: &mut [u8],
    start_off: usize,
    part_offset_field: u64,
    volume_length_sectors: u64,
    label: &str,
    corrupt_checksum: bool,
    active_file: Option<(&str, u32, u64)>,
) {
    let mut region = vec![0u8; 12 * SECTOR];
    region[0..3].copy_from_slice(&[0xEB, 0x76, 0x90]);
    region[3..11].copy_from_slice(b"EXFAT   ");
    write_u64_le(&mut region, 64, part_offset_field);
    write_u64_le(&mut region, 72, volume_length_sectors);
    write_u32_le(&mut region, 80, 32); // fat_offset_sectors
    write_u32_le(&mut region, 84, 32); // fat_length_sectors
    write_u32_le(&mut region, 88, 64); // cluster_heap_offset_sectors
    let cluster_count = ((volume_length_sectors - 64) / 8) as u32;
    write_u32_le(&mut region, 92, cluster_count);
    write_u32_le(&mut region, 96, 2); // root cluster = 2
    write_u32_le(&mut region, 100, 0x1122_3344);
    region[108] = 9; // 512B sector
    region[109] = 3; // 8 sectors/cluster (4 KiB)
    region[110] = 1; // 1 FAT
    region[510..512].copy_from_slice(&[0x55, 0xAA]);

    let mut chk = compute_exfat_boot_checksum(&region[..11 * SECTOR]);
    if corrupt_checksum {
        chk ^= 0xDEAD_BEEF;
    }
    for slot in (11 * SECTOR..12 * SECTOR).step_by(4) {
        write_u32_le(&mut region, slot, chk);
    }
    disk[start_off..start_off + 12 * SECTOR].copy_from_slice(&region);
    // Write backup region at sectors 12..24.
    if !corrupt_checksum {
        disk[start_off + 12 * SECTOR..start_off + 24 * SECTOR].copy_from_slice(&region);
    }

    // FAT entries: root cluster 2 = EOC.
    let fat_off = start_off + 32 * SECTOR;
    write_u32_le(disk, fat_off + 2 * 4, 0xFFFF_FFFF);

    // Root dir at cluster 2 (heap offset 64 sectors).
    let root_off = start_off + 64 * SECTOR;
    // Volume label entry (0x83).
    disk[root_off] = 0x83;
    let lbl_utf16 = encode_utf16le(label);
    let lbl_chars = (lbl_utf16.len() / 2).min(11);
    disk[root_off + 1] = lbl_chars as u8;
    disk[root_off + 2..root_off + 2 + lbl_chars * 2].copy_from_slice(&lbl_utf16[..lbl_chars * 2]);

    if let Some((fname, f_clus, f_size)) = active_file {
        let base = root_off + 32;
        disk[base] = 0x85; // active file
        disk[base + 1] = 2; // 1 stream + 1 name
        write_u16_le(disk, base + 4, 0x0020); // archive
        let st = root_off + 64;
        disk[st] = 0xC0;
        disk[st + 1] = 0x03; // NoFatChain
        let name_utf16 = encode_utf16le(fname);
        disk[st + 3] = (name_utf16.len() / 2) as u8;
        write_u32_le(disk, st + 20, f_clus);
        write_u64_le(disk, st + 24, f_size);
        let nm = root_off + 96;
        disk[nm] = 0xC1;
        let copy_len = name_utf16.len().min(30);
        disk[nm + 2..nm + 2 + copy_len].copy_from_slice(&name_utf16[..copy_len]);
    }
}

struct Fat32FixtureOpts<'a> {
    start_off: usize,
    total_sectors: u32,
    fs_info_sec: u16,
    bk_boot_sec: u16,
    label: &'a str,
    valid_fat1_head: bool,
    active_lfn_file: Option<(&'a str, &'a [u8; 11], u32, u32)>,
}

fn write_synthetic_fat32(disk: &mut [u8], opts: Fat32FixtureOpts<'_>) {
    let mut boot = [0u8; 512];
    write_u16_le(&mut boot, 11, 512); // bps
    boot[13] = 1; // spc = 1
    write_u16_le(&mut boot, 14, 32); // reserved
    boot[16] = 2; // num_fats
    write_u16_le(&mut boot, 17, 0); // root_ent_cnt = 0
    boot[21] = 0xF8; // media descriptor
    write_u16_le(&mut boot, 22, 0); // fat_sz_16 = 0
    write_u32_le(&mut boot, 32, opts.total_sectors);
    let fat_sz_32 = 520u32; // plenty for >= 65525 clusters
    write_u32_le(&mut boot, 36, fat_sz_32);
    write_u32_le(&mut boot, 44, 2); // root cluster = 2
    write_u16_le(&mut boot, 48, opts.fs_info_sec);
    write_u16_le(&mut boot, 50, opts.bk_boot_sec);
    boot[66] = 0x29;
    write_u32_le(&mut boot, 67, 0xCAFE_BABE);
    let mut vol_lab = [b' '; 11];
    let lb = opts.label.as_bytes();
    vol_lab[..lb.len().min(11)].copy_from_slice(&lb[..lb.len().min(11)]);
    boot[71..82].copy_from_slice(&vol_lab);
    boot[510..512].copy_from_slice(&[0x55, 0xAA]);
    disk[opts.start_off..opts.start_off + 512].copy_from_slice(&boot);

    // FAT1 head.
    let fat1_off = opts.start_off + 32 * SECTOR;
    if opts.valid_fat1_head {
        disk[fat1_off..fat1_off + 4].copy_from_slice(&[0xF8, 0xFF, 0xFF, 0x0F]);
    } else {
        disk[fat1_off..fat1_off + 4].copy_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    }
    // Root cluster 2 EOC.
    write_u32_le(disk, fat1_off + 2 * 4, 0x0FFF_FFFF);

    let first_data_sector = 32usize + 2 * (fat_sz_32 as usize);
    let root_off = opts.start_off + first_data_sector * SECTOR;
    // Volume label entry.
    disk[root_off..root_off + 11].copy_from_slice(&vol_lab);
    disk[root_off + 11] = 0x08;

    // Deleted entry (must be ignored by live browser).
    disk[root_off + 32] = 0xE5;
    disk[root_off + 32 + 1..root_off + 32 + 11].copy_from_slice(b"ONE    TXT");

    if let Some((long_name, short_83, first_clus, size)) = opts.active_lfn_file {
        let chk = fat32_short_name_checksum(short_83);
        let lfn_slot = root_off + 64;
        disk[lfn_slot] = 0x41; // last & seq 1
        disk[lfn_slot + 11] = 0x0F;
        disk[lfn_slot + 13] = chk;
        let mut units = encode_utf16le(long_name);
        units.extend_from_slice(&[0x00, 0x00]);
        let offsets = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
        for (idx, off) in offsets.iter().enumerate() {
            if idx * 2 + 1 < units.len() {
                disk[lfn_slot + off] = units[idx * 2];
                disk[lfn_slot + off + 1] = units[idx * 2 + 1];
            } else {
                disk[lfn_slot + off] = 0xFF;
                disk[lfn_slot + off + 1] = 0xFF;
            }
        }
        let s_slot = root_off + 96;
        disk[s_slot..s_slot + 11].copy_from_slice(short_83);
        disk[s_slot + 11] = 0x20;
        write_u16_le(disk, s_slot + 20, (first_clus >> 16) as u16);
        write_u16_le(disk, s_slot + 26, (first_clus & 0xFFFF) as u16);
        write_u32_le(disk, s_slot + 28, size);
    }
}

#[test]
fn t01_backup_gpt_gates_and_ldm_detection() {
    let disk_size = 16 * ONE_MIB as usize;
    let mut disk = vec![0u8; disk_size];
    let part_start = ONE_MIB as usize;
    let part_sectors = 8 * 1024 * 2u64; // 8 MiB
    write_synthetic_ntfs(
        &mut disk,
        NtfsFixtureOpts {
            start_off: part_start,
            total_sectors: part_sectors - 1,
            backup_at_off: None,
            serial: 0xABCD_1234_5678_90EF,
            label: "BACKUPGPT",
            write_primary: true,
            write_backup: true,
            include_indx_alloc: false,
            root_entries: vec![],
            bps: 512,
        },
    );
    let first_lba = (part_start / SECTOR) as u64;
    let last_lba = first_lba + part_sectors - 1;
    write_gpt_table(
        &mut disk,
        SECTOR,
        false,
        true,
        &[(GPT_BASIC_DATA_GUID, first_lba, last_lba, "DataPart")],
    );

    // Case A: Corrupt primary GPT + intact backup GPT -> Tier 0 hit.
    let geo_raw = DiskSearchGeometry {
        disk_size_bytes: disk.len() as u64,
        logical_sector_size: 512,
        partition_style: PartitionStyle::Gpt,
        live_partitions: vec![],
        mbr_extended_containers: vec![],
        gpt_first_usable_lba: None,
        gpt_last_usable_lba: None,
    };
    let mut r = SliceVolumeReader::new(&disk, 512).unwrap();
    let res = probe_backup_gpt_and_ldm(&mut r, &geo_raw);
    assert!(res.tier0_available);
    assert_eq!(res.candidates.len(), 1);
    assert_eq!(res.candidates[0].fs_kind, CandidateFsKind::Ntfs);
    assert_eq!(res.candidates[0].volume_label.as_deref(), Some("BACKUPGPT"));

    // Case B: Non-empty live MBR + ancient leftover backup GPT -> MUST NOT trigger Tier 0.
    let mut mbr_disk = disk.clone();
    write_mbr_entry(&mut mbr_disk, 0, 0x07, 2048, 8192);
    let geo_mbr = DiskSearchGeometry {
        disk_size_bytes: mbr_disk.len() as u64,
        logical_sector_size: 512,
        partition_style: PartitionStyle::Mbr,
        live_partitions: vec![ByteRange::new(ONE_MIB, 5 * ONE_MIB)],
        mbr_extended_containers: vec![],
        gpt_first_usable_lba: None,
        gpt_last_usable_lba: None,
    };
    let mut r_mbr = SliceVolumeReader::new(&mbr_disk, 512).unwrap();
    let res_mbr = probe_backup_gpt_and_ldm(&mut r_mbr, &geo_mbr);
    assert!(!res_mbr.tier0_available);
    assert!(res_mbr.candidates.is_empty());

    // Case C: Tail 1 MiB contains LDM PRIVHEAD -> ldm_detected = true, Tier 0 blocked.
    let mut ldm_disk = disk.clone();
    let priv_off = ldm_disk.len() - 4096;
    ldm_disk[priv_off..priv_off + 8].copy_from_slice(b"PRIVHEAD");
    let mut r_ldm = SliceVolumeReader::new(&ldm_disk, 512).unwrap();
    assert!(detect_ldm_privhead_in_tail(&mut r_ldm, &geo_raw));
    let res_ldm = probe_backup_gpt_and_ldm(&mut r_ldm, &geo_raw);
    assert!(res_ldm.ldm_detected);
    assert!(!res_ldm.tier0_available);

    // Case D: LDM / Storage Spaces GPT type GUID -> blocked.
    let mut ss_disk = disk.clone();
    write_gpt_table(
        &mut ss_disk,
        SECTOR,
        false,
        true,
        &[
            (GPT_BASIC_DATA_GUID, first_lba, last_lba, "Data"),
            (GPT_STORAGE_SPACES_GUID, last_lba + 1, last_lba + 16, "Pool"),
        ],
    );
    let mut r_ss = SliceVolumeReader::new(&ss_disk, 512).unwrap();
    let res_ss = probe_backup_gpt_and_ldm(&mut r_ss, &geo_raw);
    assert!(res_ss.storage_spaces_detected);
    assert!(!res_ss.tier0_available);

    let mut ldm_guid_disk = disk;
    write_gpt_table(
        &mut ldm_guid_disk,
        SECTOR,
        false,
        true,
        &[(GPT_LDM_DATA_GUID, first_lba, last_lba, "LDM")],
    );
    let mut r_lg = SliceVolumeReader::new(&ldm_guid_disk, 512).unwrap();
    let res_lg = probe_backup_gpt_and_ldm(&mut r_lg, &geo_raw);
    assert!(res_lg.ldm_detected);
    assert!(!res_lg.tier0_available);
}

#[test]
fn t02_ntfs_total_sectors_plus_one_and_adjacent_guard() {
    let disk_size = 16 * ONE_MIB as usize;
    let mut disk = vec![0u8; disk_size];

    // Partition 1 at 1 MiB, total_sectors = 4096 (2 MiB), backup placed +128 KiB later (within 1 MiB window).
    let p1_start = ONE_MIB as usize;
    let p1_tot_sec = 4096u64;
    let p1_bk_off = p1_start + (p1_tot_sec as usize) * SECTOR + 128 * 1024;
    write_synthetic_ntfs(
        &mut disk,
        NtfsFixtureOpts {
            start_off: p1_start,
            total_sectors: p1_tot_sec,
            backup_at_off: Some(p1_bk_off),
            serial: 0x1111_1111_1111_1111,
            label: "PART1",
            write_primary: true,
            write_backup: true,
            include_indx_alloc: false,
            root_entries: vec![],
            bps: 512,
        },
    );

    // Adjacent Partition 2 right after P1's total_sectors + 1 with DIFFERENT serial.
    let p2_start = p1_start + ((p1_tot_sec as usize) + 1) * SECTOR;
    let p2_tot_sec = 4096u64;
    write_synthetic_ntfs(
        &mut disk,
        NtfsFixtureOpts {
            start_off: p2_start,
            total_sectors: p2_tot_sec,
            backup_at_off: None,
            serial: 0x2222_2222_2222_2222,
            label: "PART2",
            write_primary: true,
            write_backup: true,
            include_indx_alloc: false,
            root_entries: vec![],
            bps: 512,
        },
    );

    let geo = DiskSearchGeometry {
        disk_size_bytes: disk.len() as u64,
        logical_sector_size: 512,
        partition_style: PartitionStyle::Mbr,
        live_partitions: vec![],
        mbr_extended_containers: vec![],
        gpt_first_usable_lba: None,
        gpt_last_usable_lba: None,
    };
    let cancel = AtomicBool::new(false);
    let mut reader = SliceVolumeReader::new(&disk, 512).unwrap();
    let res = search_lost_partitions(&mut reader, &geo, SearchMode::Deep, &cancel, |_| {}).unwrap();

    let p1 = res
        .candidates
        .iter()
        .find(|c| c.starting_offset == p1_start as u64)
        .expect("must find P1");
    let expected_p1_len = (p1_bk_off - p1_start + SECTOR) as u64;
    assert_eq!(p1.partition_length, expected_p1_len);
    assert_eq!(p1.confidence, CandidateConfidence::High);
    assert!(p1.writeback_eligibility.is_eligible());

    let p2 = res
        .candidates
        .iter()
        .find(|c| c.starting_offset == p2_start as u64)
        .expect("must NOT swallow adjacent P2");
    assert_eq!(p2.partition_length, (p2_tot_sec + 1) * SECTOR as u64);
    assert_eq!(p2.volume_label.as_deref(), Some("PART2"));
}

#[test]
fn t03_ntfs_dead_primary_backup_only_read_only_export() {
    let disk_size = 12 * ONE_MIB as usize;
    let mut disk = vec![0u8; disk_size];
    let p_start = ONE_MIB as usize;
    let tot_sec = 4 * 1024 * 2u64 - 1; // exact 4 MiB - 1 sector
    write_synthetic_ntfs(
        &mut disk,
        NtfsFixtureOpts {
            start_off: p_start,
            total_sectors: tot_sec,
            backup_at_off: None,
            serial: 0x3333_4444_5555_6666,
            label: "ONLYBK",
            write_primary: false,
            write_backup: true,
            include_indx_alloc: false,
            root_entries: vec![],
            bps: 512,
        },
    );

    let geo = DiskSearchGeometry {
        disk_size_bytes: disk.len() as u64,
        logical_sector_size: 512,
        partition_style: PartitionStyle::Raw,
        live_partitions: vec![],
        mbr_extended_containers: vec![],
        gpt_first_usable_lba: None,
        gpt_last_usable_lba: None,
    };
    let cancel = AtomicBool::new(false);
    let mut reader = SliceVolumeReader::new(&disk, 512).unwrap();
    let res = search_lost_partitions(&mut reader, &geo, SearchMode::Quick, &cancel, |_| {}).unwrap();
    let cand = res
        .candidates
        .iter()
        .find(|c| c.fs_kind == CandidateFsKind::Ntfs)
        .expect("backup-only NTFS must be recovered");
    assert_eq!(cand.starting_offset, p_start as u64);
    assert_eq!(cand.partition_length, 4 * ONE_MIB);
    assert!(matches!(
        cand.writeback_eligibility,
        WritebackEligibility::ReadOnlyExportOnly(_)
    ));
}

#[test]
fn t04_quick_trailing_backup_and_deep_500m_wraps_200m() {
    // Part A: Quick mode checks B - S_d at 1 MiB boundary and sets skipped_hit_ranges = true.
    let small_size = 8 * ONE_MIB as usize;
    let mut small_disk = vec![0u8; small_size];
    write_synthetic_ntfs(
        &mut small_disk,
        NtfsFixtureOpts {
            start_off: ONE_MIB as usize,
            total_sectors: (4 * ONE_MIB / SECTOR as u64) - 1,
            backup_at_off: None,
            serial: 0xAAAA_BBBB_CCCC_DDDD,
            label: "QUICKBK",
            write_primary: false,
            write_backup: true,
            include_indx_alloc: false,
            root_entries: vec![],
            bps: 512,
        },
    );
    let geo_small = DiskSearchGeometry {
        disk_size_bytes: small_disk.len() as u64,
        logical_sector_size: 512,
        partition_style: PartitionStyle::Raw,
        live_partitions: vec![],
        mbr_extended_containers: vec![],
        gpt_first_usable_lba: None,
        gpt_last_usable_lba: None,
    };
    let cancel = AtomicBool::new(false);
    let mut r_small = SliceVolumeReader::new(&small_disk, 512).unwrap();
    let res_quick =
        search_lost_partitions(&mut r_small, &geo_small, SearchMode::Quick, &cancel, |_| {})
            .unwrap();
    assert!(res_quick.skipped_hit_ranges);
    assert!(res_quick
        .candidates
        .iter()
        .any(|c| c.starting_offset == ONE_MIB && c.partition_length == 4 * ONE_MIB));

    // Part B: Deep mode scans through old 500 MiB NTFS wrapping new 200 MiB NTFS without Smart Jump.
    let outer_start = ONE_MIB as usize;
    let outer_len = 500 * ONE_MIB as usize;
    let inner_start = 100 * ONE_MIB as usize;
    let inner_len = 200 * ONE_MIB as usize;
    let big_size = 504 * ONE_MIB as usize;
    let mut big_disk = vec![0u8; big_size];

    write_synthetic_ntfs(
        &mut big_disk,
        NtfsFixtureOpts {
            start_off: outer_start,
            total_sectors: (outer_len / SECTOR) as u64 - 1,
            backup_at_off: None,
            serial: 0x0500_0500_0500_0500,
            label: "OLD500M",
            write_primary: true,
            write_backup: true,
            include_indx_alloc: false,
            root_entries: vec![],
            bps: 512,
        },
    );
    write_synthetic_ntfs(
        &mut big_disk,
        NtfsFixtureOpts {
            start_off: inner_start,
            total_sectors: (inner_len / SECTOR) as u64 - 1,
            backup_at_off: None,
            serial: 0x0200_0200_0200_0200,
            label: "NEW200M",
            write_primary: true,
            write_backup: true,
            include_indx_alloc: false,
            root_entries: vec![],
            bps: 512,
        },
    );

    let geo_big = DiskSearchGeometry {
        disk_size_bytes: big_disk.len() as u64,
        logical_sector_size: 512,
        partition_style: PartitionStyle::Raw,
        live_partitions: vec![],
        mbr_extended_containers: vec![],
        gpt_first_usable_lba: None,
        gpt_last_usable_lba: None,
    };
    let mut r_big = SliceVolumeReader::new(&big_disk, 512).unwrap();
    let res_deep =
        search_lost_partitions(&mut r_big, &geo_big, SearchMode::Deep, &cancel, |_| {}).unwrap();
    assert!(!res_deep.skipped_hit_ranges);
    assert!(res_deep
        .candidates
        .iter()
        .any(|c| c.starting_offset == outer_start as u64 && c.partition_length == outer_len as u64));
    assert!(res_deep
        .candidates
        .iter()
        .any(|c| c.starting_offset == inner_start as u64 && c.partition_length == inner_len as u64));
}

#[test]
fn t05_exfat_offset_mismatch_ok_bad_checksum_rejected() {
    let disk_size = 16 * ONE_MIB as usize;
    let mut disk = vec![0u8; disk_size];

    // Valid exFAT at 1 MiB with mismatched PartitionOffset (cloned disk).
    write_synthetic_exfat(
        &mut disk,
        ONE_MIB as usize,
        999_999,
        8192,
        "CLONEDEX",
        false,
        None,
    );
    // Corrupt checksum exFAT at 8 MiB (must be rejected).
    write_synthetic_exfat(
        &mut disk,
        8 * ONE_MIB as usize,
        8 * ONE_MIB / SECTOR as u64,
        8192,
        "BADCHK",
        true,
        None,
    );

    let geo = DiskSearchGeometry {
        disk_size_bytes: disk.len() as u64,
        logical_sector_size: 512,
        partition_style: PartitionStyle::Raw,
        live_partitions: vec![],
        mbr_extended_containers: vec![],
        gpt_first_usable_lba: None,
        gpt_last_usable_lba: None,
    };
    let cancel = AtomicBool::new(false);
    let mut r = SliceVolumeReader::new(&disk, 512).unwrap();
    let res = search_lost_partitions(&mut r, &geo, SearchMode::Deep, &cancel, |_| {}).unwrap();
    let exfats: Vec<_> = res
        .candidates
        .iter()
        .filter(|c| c.fs_kind == CandidateFsKind::Exfat)
        .collect();
    assert_eq!(exfats.len(), 1);
    assert_eq!(exfats[0].starting_offset, ONE_MIB);
    assert_eq!(exfats[0].volume_label.as_deref(), Some("CLONEDEX"));
}

#[test]
fn t06_fat32_fake_sig_rejected_and_camera_card_accepted() {
    let part_sectors = 70_000u32; // > 65525 clusters (~34.2 MiB)
    let disk_size = 80 * ONE_MIB as usize;
    let mut disk = vec![0u8; disk_size];

    // Valid camera card FAT32 with BPB_FSInfo = 0xFFFF and BPB_BkBootSec = 0 at 1 MiB.
    write_synthetic_fat32(
        &mut disk,
        Fat32FixtureOpts {
            start_off: ONE_MIB as usize,
            total_sectors: part_sectors,
            fs_info_sec: 0xFFFF,
            bk_boot_sec: 0,
            label: "DCIMCARD",
            valid_fat1_head: true,
            active_lfn_file: None,
        },
    );
    // Fake FAT32 (bad FAT1 head) at 40 MiB -> must be rejected.
    write_synthetic_fat32(
        &mut disk,
        Fat32FixtureOpts {
            start_off: 40 * ONE_MIB as usize,
            total_sectors: part_sectors,
            fs_info_sec: 1,
            bk_boot_sec: 6,
            label: "FAKEFAT",
            valid_fat1_head: false,
            active_lfn_file: None,
        },
    );

    let geo = DiskSearchGeometry {
        disk_size_bytes: disk.len() as u64,
        logical_sector_size: 512,
        partition_style: PartitionStyle::Raw,
        live_partitions: vec![],
        mbr_extended_containers: vec![],
        gpt_first_usable_lba: None,
        gpt_last_usable_lba: None,
    };
    let cancel = AtomicBool::new(false);
    let mut r = SliceVolumeReader::new(&disk, 512).unwrap();
    let res = search_lost_partitions(&mut r, &geo, SearchMode::Quick, &cancel, |_| {}).unwrap();
    let fats: Vec<_> = res
        .candidates
        .iter()
        .filter(|c| c.fs_kind == CandidateFsKind::Fat32)
        .collect();
    assert_eq!(fats.len(), 1);
    assert_eq!(fats[0].starting_offset, ONE_MIB);
    assert_eq!(fats[0].volume_label.as_deref(), Some("DCIMCARD"));
    assert!(fats[0].writeback_eligibility.is_eligible());
}

#[test]
fn t07_sector_size_mismatch_4kn_blocks_writeback() {
    let disk_size = 12 * ONE_MIB as usize;
    let mut disk = vec![0u8; disk_size];
    write_synthetic_ntfs(
        &mut disk,
        NtfsFixtureOpts {
            start_off: ONE_MIB as usize,
            total_sectors: 4096,
            backup_at_off: None,
            serial: 0x7777_8888_9999_0000,
            label: "SEC512ON4K",
            write_primary: true,
            write_backup: true,
            include_indx_alloc: false,
            root_entries: vec![],
            bps: 512,
        },
    );
    let geo = DiskSearchGeometry {
        disk_size_bytes: disk.len() as u64,
        logical_sector_size: 4096,
        partition_style: PartitionStyle::Raw,
        live_partitions: vec![],
        mbr_extended_containers: vec![],
        gpt_first_usable_lba: None,
        gpt_last_usable_lba: None,
    };
    let cancel = AtomicBool::new(false);
    let mut r = SliceVolumeReader::new(&disk, 4096).unwrap();
    let res = search_lost_partitions(&mut r, &geo, SearchMode::Quick, &cancel, |_| {}).unwrap();
    assert_eq!(res.candidates.len(), 1);
    assert!(matches!(
        res.candidates[0].writeback_eligibility,
        WritebackEligibility::ReadOnlyExportOnly(_)
    ));
}

#[test]
fn t08_mbr_extended_container_subtracted_in_full() {
    let disk_size = 32 * ONE_MIB as usize;
    let mut disk = vec![0u8; disk_size];

    // Place a valid NTFS hidden INSIDE the extended container [8 MiB, 20 MiB).
    write_synthetic_ntfs(
        &mut disk,
        NtfsFixtureOpts {
            start_off: 10 * ONE_MIB as usize,
            total_sectors: 4096,
            backup_at_off: None,
            serial: 0xEEEE_0000_EEEE_0000,
            label: "INSIDEEBR",
            write_primary: true,
            write_backup: true,
            include_indx_alloc: false,
            root_entries: vec![],
            bps: 512,
        },
    );

    let geo = DiskSearchGeometry {
        disk_size_bytes: disk.len() as u64,
        logical_sector_size: 512,
        partition_style: PartitionStyle::Mbr,
        live_partitions: vec![ByteRange::new(ONE_MIB, 5 * ONE_MIB)],
        mbr_extended_containers: vec![ByteRange::new(8 * ONE_MIB, 20 * ONE_MIB)],
        gpt_first_usable_lba: None,
        gpt_last_usable_lba: None,
    };

    let gaps = compute_unallocated_gaps(&geo);
    assert_eq!(
        gaps,
        vec![
            ByteRange::new(0, ONE_MIB),
            ByteRange::new(5 * ONE_MIB, 8 * ONE_MIB),
            ByteRange::new(20 * ONE_MIB, 32 * ONE_MIB),
        ]
    );
    let cancel = AtomicBool::new(false);
    let mut r = SliceVolumeReader::new(&disk, 512).unwrap();
    let res = search_lost_partitions(&mut r, &geo, SearchMode::Deep, &cancel, |_| {}).unwrap();
    assert!(res.candidates.is_empty());
}

#[test]
fn t09_bitlocker_protected_boundary_blocks_overlap() {
    let disk_size = 16 * ONE_MIB as usize;
    let mut disk = vec![0u8; disk_size];

    // BitLocker volume at 1 MiB claiming 6 MiB length.
    let bl_off = ONE_MIB as usize;
    disk[bl_off + 3..bl_off + 11].copy_from_slice(b"-FVE-FS-");
    write_u16_le(&mut disk, bl_off + 11, 512);
    write_u64_le(&mut disk, bl_off + 40, (6 * ONE_MIB / 512) - 1);
    disk[bl_off + 510..bl_off + 512].copy_from_slice(&[0x55, 0xAA]);

    // Overlapping NTFS starting at 4 MiB.
    write_synthetic_ntfs(
        &mut disk,
        NtfsFixtureOpts {
            start_off: 4 * ONE_MIB as usize,
            total_sectors: 4096,
            backup_at_off: None,
            serial: 0xBBBB_1111_BBBB_1111,
            label: "OVERLAP",
            write_primary: true,
            write_backup: true,
            include_indx_alloc: false,
            root_entries: vec![],
            bps: 512,
        },
    );

    let geo = DiskSearchGeometry {
        disk_size_bytes: disk.len() as u64,
        logical_sector_size: 512,
        partition_style: PartitionStyle::Raw,
        live_partitions: vec![],
        mbr_extended_containers: vec![],
        gpt_first_usable_lba: None,
        gpt_last_usable_lba: None,
    };
    let cancel = AtomicBool::new(false);
    let mut r = SliceVolumeReader::new(&disk, 512).unwrap();
    let res = search_lost_partitions(&mut r, &geo, SearchMode::Deep, &cancel, |_| {}).unwrap();

    let bl = res
        .candidates
        .iter()
        .find(|c| c.fs_kind == CandidateFsKind::BitLockerProtectedBoundary)
        .expect("BitLocker boundary must be emitted");
    assert!(matches!(
        bl.writeback_eligibility,
        WritebackEligibility::ProtectedBoundaryOnly(_)
    ));
    let ntfs = res
        .candidates
        .iter()
        .find(|c| c.fs_kind == CandidateFsKind::Ntfs)
        .expect("NTFS candidate should be present");
    assert!(bl.conflict_group_id.is_some());
    assert_eq!(bl.conflict_group_id, ntfs.conflict_group_id);
    assert!(matches!(
        ntfs.writeback_eligibility,
        WritebackEligibility::ReadOnlyExportOnly(_)
    ));
}

#[test]
fn t10_nested_downgrade_conflict_group_and_gpt_bounds() {
    let disk_size = 24 * ONE_MIB as usize;
    let mut disk = vec![0u8; disk_size];

    // Outer High-confidence NTFS at [1 MiB, 9 MiB).
    write_synthetic_ntfs(
        &mut disk,
        NtfsFixtureOpts {
            start_off: ONE_MIB as usize,
            total_sectors: (8 * ONE_MIB / 512) - 1,
            backup_at_off: None,
            serial: 0x9999_0000_0000_0001,
            label: "OUTER",
            write_primary: true,
            write_backup: true,
            include_indx_alloc: false,
            root_entries: vec![],
            bps: 512,
        },
    );
    // Inner Medium-confidence (backup-only, dead primary) NTFS at [3 MiB, 6 MiB).
    write_synthetic_ntfs(
        &mut disk,
        NtfsFixtureOpts {
            start_off: 3 * ONE_MIB as usize,
            total_sectors: (3 * ONE_MIB / 512) - 1,
            backup_at_off: None,
            serial: 0x9999_0000_0000_0002,
            label: "INNER",
            write_primary: false,
            write_backup: true,
            include_indx_alloc: false,
            root_entries: vec![],
            bps: 512,
        },
    );

    // Two overlapping non-nested backup-only (equal Medium confidence) NTFS at [12, 16) and [14, 18).
    write_synthetic_ntfs(
        &mut disk,
        NtfsFixtureOpts {
            start_off: 12 * ONE_MIB as usize,
            total_sectors: (4 * ONE_MIB / 512) - 1,
            backup_at_off: None,
            serial: 0x9999_0000_0000_0003,
            label: "OV_A",
            write_primary: false,
            write_backup: true,
            include_indx_alloc: false,
            root_entries: vec![],
            bps: 512,
        },
    );
    write_synthetic_ntfs(
        &mut disk,
        NtfsFixtureOpts {
            start_off: 14 * ONE_MIB as usize,
            total_sectors: (4 * ONE_MIB / 512) - 1,
            backup_at_off: None,
            serial: 0x9999_0000_0000_0004,
            label: "OV_B",
            write_primary: false,
            write_backup: true,
            include_indx_alloc: false,
            root_entries: vec![],
            bps: 512,
        },
    );

    // Force GPT usable LBA upper bound so OV_B exceeds it (and test outer stays inside).
    let geo = DiskSearchGeometry {
        disk_size_bytes: disk.len() as u64,
        logical_sector_size: 512,
        partition_style: PartitionStyle::Gpt,
        live_partitions: vec![],
        mbr_extended_containers: vec![],
        gpt_first_usable_lba: Some(2048),
        gpt_last_usable_lba: Some((17 * ONE_MIB / 512) - 1),
    };
    let cancel = AtomicBool::new(false);
    let mut r = SliceVolumeReader::new(&disk, 512).unwrap();
    let res = search_lost_partitions(&mut r, &geo, SearchMode::Deep, &cancel, |_| {}).unwrap();

    let inner = res
        .candidates
        .iter()
        .find(|c| c.volume_label.as_deref() == Some("INNER"))
        .expect("INNER found");
    assert_eq!(inner.confidence, CandidateConfidence::SuspectedNestedImage);
    assert_eq!(inner.conflict_group_id, None);

    let ov_a = res
        .candidates
        .iter()
        .find(|c| c.volume_label.as_deref() == Some("OV_A"))
        .expect("OV_A found");
    let ov_b = res
        .candidates
        .iter()
        .find(|c| c.volume_label.as_deref() == Some("OV_B"))
        .expect("OV_B found");
    assert!(ov_a.conflict_group_id.is_some());
    assert_eq!(ov_a.conflict_group_id, ov_b.conflict_group_id);
    assert!(ov_b.warnings.iter().any(|w| w.contains("GPT 可用 LBA")));
}

#[test]
fn t11_ntfs_live_browser_and_malformed_index_guard() {
    let disk_size = 8 * ONE_MIB as usize;
    let mut disk = vec![0u8; disk_size];
    write_synthetic_ntfs(
        &mut disk,
        NtfsFixtureOpts {
            start_off: ONE_MIB as usize,
            total_sectors: (4 * ONE_MIB / 512) - 1,
            backup_at_off: None,
            serial: 0x4242_4242_4242_4242,
            label: "MYNTFS",
            write_primary: true,
            write_backup: true,
            include_indx_alloc: true,
            root_entries: vec![
                ("root_file.txt", 24, false, 1234),
                ("Docs", 25, true, 0),
                ("report.pdf", 26, false, 56789),
            ],
            bps: 512,
        },
    );

    let mut r = SliceVolumeReader::new(&disk, 512).unwrap();
    let listing = browse_candidate_directory(
        &mut r,
        ONE_MIB,
        4 * ONE_MIB,
        512,
        CandidateFsKind::Ntfs,
        None,
        false,
    )
    .unwrap();
    assert_eq!(listing.volume_label.as_deref(), Some("MYNTFS"));
    assert!(!listing.truncated);
    let names: Vec<&str> = listing.entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec!["Docs", "report.pdf", "root_file.txt"]);

    // Malformed entry_length == 0 inside INDX block must NOT panic or infinite-loop.
    let mut bad_disk = disk;
    let indx_off = ONE_MIB as usize + 24 * 4096;
    let mut bad_indx = vec![0u8; 4096];
    bad_indx[0..4].copy_from_slice(b"INDX");
    write_u32_le(&mut bad_indx, 24, 40);
    write_u32_le(&mut bad_indx, 24 + 4, 88);
    write_u32_le(&mut bad_indx, 24 + 8, 4096 - 24);
    // entry_length = 0 at offset 64 + 8
    write_u16_le(&mut bad_indx, 72, 0);
    stamp_usa(&mut bad_indx, 40, 0x9999);
    bad_disk[indx_off..indx_off + 4096].copy_from_slice(&bad_indx);

    let mut check_blk = bad_indx;
    assert!(apply_indx_usa_fixup(&mut check_blk));

    let mut r_bad = SliceVolumeReader::new(&bad_disk, 512).unwrap();
    let bad_listing = browse_candidate_directory(
        &mut r_bad,
        ONE_MIB,
        4 * ONE_MIB,
        512,
        CandidateFsKind::Ntfs,
        None,
        false,
    )
    .unwrap();
    assert!(bad_listing
        .warnings
        .iter()
        .any(|w| w.contains("entry_length < 16")));
}

#[test]
fn t12_exfat_and_fat32_live_browser_labels_and_active_entries() {
    // exFAT
    let ex_disk_size = 12 * ONE_MIB as usize;
    let mut ex_disk = vec![0u8; ex_disk_size];
    write_synthetic_exfat(
        &mut ex_disk,
        ONE_MIB as usize,
        ONE_MIB / 512,
        8192,
        "MYEXFAT",
        false,
        Some(("notes.md", 5, 420)),
    );
    let mut r_ex = SliceVolumeReader::new(&ex_disk, 512).unwrap();
    let ex_listing = browse_candidate_directory(
        &mut r_ex,
        ONE_MIB,
        8192 * 512,
        512,
        CandidateFsKind::Exfat,
        None,
        false,
    )
    .unwrap();
    assert_eq!(ex_listing.volume_label.as_deref(), Some("MYEXFAT"));
    assert_eq!(ex_listing.entries.len(), 1);
    assert_eq!(ex_listing.entries[0].name, "notes.md");
    assert_eq!(ex_listing.entries[0].size, 420);

    // FAT32
    let fat_sectors = 70_000u32;
    let fat_disk_size = 40 * ONE_MIB as usize;
    let mut fat_disk = vec![0u8; fat_disk_size];
    write_synthetic_fat32(
        &mut fat_disk,
        Fat32FixtureOpts {
            start_off: ONE_MIB as usize,
            total_sectors: fat_sectors,
            fs_info_sec: 0xFFFF,
            bk_boot_sec: 0,
            label: "MYFAT32",
            valid_fat1_head: true,
            active_lfn_file: Some(("photo.jpg", b"PHOTO~1 JPG", 10, 8192)),
        },
    );
    let mut r_fat = SliceVolumeReader::new(&fat_disk, 512).unwrap();
    let fat_listing = browse_candidate_directory(
        &mut r_fat,
        ONE_MIB,
        u64::from(fat_sectors) * 512,
        512,
        CandidateFsKind::Fat32,
        None,
        false,
    )
    .unwrap();
    assert_eq!(fat_listing.volume_label.as_deref(), Some("MYFAT32"));
    assert_eq!(fat_listing.entries.len(), 1);
    assert_eq!(fat_listing.entries[0].name, "photo.jpg");
    assert_eq!(fat_listing.entries[0].size, 8192);
}

#[test]
fn t13_ntfs_live_file_stream_resident_nonresident_and_backup_boot_fallback() {
    let disk_size = 8 * ONE_MIB as usize;
    let mut disk = vec![0u8; disk_size];
    let part_len = 4 * ONE_MIB;
    let total_sectors = (part_len / 512) - 1;
    write_synthetic_ntfs(
        &mut disk,
        NtfsFixtureOpts {
            start_off: ONE_MIB as usize,
            total_sectors,
            backup_at_off: None,
            serial: 0x5151_5151_5151_5151,
            label: "STREAMNTFS",
            write_primary: true,
            write_backup: true,
            include_indx_alloc: false,
            root_entries: vec![],
            bps: 512,
        },
    );

    let mft_base = ONE_MIB as usize + 4 * 4096;

    // FRN 20: resident $DATA file.
    let resident_payload = b"hello resident NTFS stream payload 12345!".to_vec();
    let res_rec = build_mft_record(
        20,
        0x0001,
        &[build_resident_attr(0x80, None, &resident_payload)],
    );
    disk[mft_base + 20 * 1024..mft_base + 21 * 1024].copy_from_slice(&res_rec);

    // FRN 21: non-resident fragmented $DATA (LCN 40 len 1, sparse len 1, LCN 30 len 1) with unaligned tail.
    let frag_runs = vec![
        // Run 1: LCN +40, len 1
        0x11,
        1,
        40,
        // Run 2: sparse, len 1
        0x01,
        1,
        // Run 3: delta LCN -10 (40 -> 30), len 1
        0x11,
        1,
        (-10i8) as u8,
        0x00,
    ];

    let logical_size = 2 * 4096 + 321;
    let nonres_rec = build_mft_record(
        21,
        0x0001,
        &[build_non_resident_attr(0x80, None, &frag_runs, 3, logical_size)],
    );
    disk[mft_base + 21 * 1024..mft_base + 22 * 1024].copy_from_slice(&nonres_rec);

    let mut expected_nonres = vec![0u8; logical_size as usize];
    for (i, b) in expected_nonres[..4096].iter_mut().enumerate() {
        *b = ((i * 7 + 13) & 0xFF) as u8;
    }
    // Middle cluster [4096..8192] is sparse zeros.
    for (i, b) in expected_nonres[8192..].iter_mut().enumerate() {
        *b = ((i * 11 + 29) & 0xFF) as u8;
    }
    let lcn40_off = ONE_MIB as usize + 40 * 4096;
    let lcn30_off = ONE_MIB as usize + 30 * 4096;
    disk[lcn40_off..lcn40_off + 4096].copy_from_slice(&expected_nonres[..4096]);
    disk[lcn30_off..lcn30_off + 321].copy_from_slice(&expected_nonres[8192..]);

    let cancel = AtomicBool::new(false);
    let mut reader = SliceVolumeReader::new(&disk, 512).unwrap();

    // 1. Resident read.
    let mut out_res = Vec::new();
    let rep_res = stream_candidate_file_to_writer(
        &mut reader,
        ONE_MIB,
        part_len,
        512,
        CandidateFsKind::Ntfs,
        &LiveFileReadTarget {
            node_id: 20,
            file_size: 0,
            no_fat_chain: false,
        },
        &mut out_res,
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(out_res, resident_payload);
    assert_eq!(rep_res.bytes_written, resident_payload.len() as u64);
    assert_eq!(rep_res.bad_bytes, 0);

    // 2. Non-resident fragmented + sparse read.
    let mut out_nonres = Vec::new();
    let rep_nonres = stream_candidate_file_to_writer(
        &mut reader,
        ONE_MIB,
        part_len,
        512,
        CandidateFsKind::Ntfs,
        &LiveFileReadTarget {
            node_id: 21,
            file_size: 0,
            no_fat_chain: false,
        },
        &mut out_nonres,
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(out_nonres, expected_nonres);
    assert_eq!(rep_nonres.bytes_written, logical_size);
    assert_eq!(rep_nonres.bad_bytes, 0);

    // 3. Directory FRN 5 must be rejected.
    let mut out_dir = Vec::new();
    assert!(stream_candidate_file_to_writer(
        &mut reader,
        ONE_MIB,
        part_len,
        512,
        CandidateFsKind::Ntfs,
        &LiveFileReadTarget {
            node_id: 5,
            file_size: 0,
            no_fat_chain: false,
        },
        &mut out_dir,
        &cancel,
        |_| {},
    )
    .is_err());

    // 4. Pre-cancelled token returns ExtractError::Cancelled.
    let cancelled = AtomicBool::new(true);
    let err = stream_candidate_file_to_writer(
        &mut reader,
        ONE_MIB,
        part_len,
        512,
        CandidateFsKind::Ntfs,
        &LiveFileReadTarget {
            node_id: 20,
            file_size: 0,
            no_fat_chain: false,
        },
        &mut out_dir,
        &cancelled,
        |_| {},
    )
    .unwrap_err();
    assert!(matches!(err, ExtractError::Cancelled));

    // 5. Damaged primary $Boot falls back to trailing backup $Boot losslessly.
    let mut damaged_disk = disk;
    damaged_disk[ONE_MIB as usize..ONE_MIB as usize + 512].fill(0);
    let mut bk_reader = SliceVolumeReader::new(&damaged_disk, 512).unwrap();
    let mut out_bk = Vec::new();
    stream_candidate_file_to_writer(
        &mut bk_reader,
        ONE_MIB,
        part_len,
        512,
        CandidateFsKind::Ntfs,
        &LiveFileReadTarget {
            node_id: 21,
            file_size: 0,
            no_fat_chain: false,
        },
        &mut out_bk,
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(out_bk, expected_nonres);
}

#[test]
fn t14_exfat_and_fat32_live_file_stream_chains_and_loop_guard() {
    let cancel = AtomicBool::new(false);

    // --- exFAT ---
    let ex_disk_size = 12 * ONE_MIB as usize;
    let ex_part_len = 8192 * 512u64;
    let mut ex_disk = vec![0u8; ex_disk_size];
    write_synthetic_exfat(
        &mut ex_disk,
        ONE_MIB as usize,
        ONE_MIB / 512,
        8192,
        "EXSTREAM",
        false,
        None,
    );
    let ex_fat_off = ONE_MIB as usize + 32 * SECTOR;
    let ex_heap_off = ONE_MIB as usize + 64 * SECTOR;
    let ex_bpc = 4096usize;

    // Fragmented chain: cluster 5 -> 8 -> EOC (size = 4096 + 500).
    write_u32_le(&mut ex_disk, ex_fat_off + 5 * 4, 8);
    write_u32_le(&mut ex_disk, ex_fat_off + 8 * 4, 0xFFFF_FFFF);
    let mut ex_expected = vec![0u8; ex_bpc + 500];
    for (i, b) in ex_expected.iter_mut().enumerate() {
        *b = ((i * 5 + 3) & 0xFF) as u8;
    }
    let ex_c5 = ex_heap_off + (5 - 2) * ex_bpc;
    let ex_c8 = ex_heap_off + (8 - 2) * ex_bpc;
    ex_disk[ex_c5..ex_c5 + ex_bpc].copy_from_slice(&ex_expected[..ex_bpc]);
    ex_disk[ex_c8..ex_c8 + 500].copy_from_slice(&ex_expected[ex_bpc..]);

    // Contiguous NoFatChain: clusters 12, 13.
    let mut ex_contig = vec![0u8; ex_bpc + 250];
    for (i, b) in ex_contig.iter_mut().enumerate() {
        *b = ((i * 9 + 1) & 0xFF) as u8;
    }
    let ex_c12 = ex_heap_off + (12 - 2) * ex_bpc;
    ex_disk[ex_c12..ex_c12 + ex_contig.len()].copy_from_slice(&ex_contig);

    // Cyclic FAT chain: cluster 20 -> 21 -> 20.
    write_u32_le(&mut ex_disk, ex_fat_off + 20 * 4, 21);
    write_u32_le(&mut ex_disk, ex_fat_off + 21 * 4, 20);

    let mut ex_reader = SliceVolumeReader::new(&ex_disk, 512).unwrap();
    let mut out = Vec::new();
    stream_candidate_file_to_writer(
        &mut ex_reader,
        ONE_MIB,
        ex_part_len,
        512,
        CandidateFsKind::Exfat,
        &LiveFileReadTarget {
            node_id: 5,
            file_size: ex_expected.len() as u64,
            no_fat_chain: false,
        },
        &mut out,
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(out, ex_expected);

    out.clear();
    stream_candidate_file_to_writer(
        &mut ex_reader,
        ONE_MIB,
        ex_part_len,
        512,
        CandidateFsKind::Exfat,
        &LiveFileReadTarget {
            node_id: 12,
            file_size: ex_contig.len() as u64,
            no_fat_chain: true,
        },
        &mut out,
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(out, ex_contig);

    // Loop must be rejected.
    out.clear();
    let ex_loop_err = stream_candidate_file_to_writer(
        &mut ex_reader,
        ONE_MIB,
        ex_part_len,
        512,
        CandidateFsKind::Exfat,
        &LiveFileReadTarget {
            node_id: 20,
            file_size: (4 * ex_bpc) as u64,
            no_fat_chain: false,
        },
        &mut out,
        &cancel,
        |_| {},
    )
    .unwrap_err();
    assert!(ex_loop_err.to_string().contains("环路"));

    // Oversized file exceeding partition boundary must be rejected.
    assert!(stream_candidate_file_to_writer(
        &mut ex_reader,
        ONE_MIB,
        ex_part_len,
        512,
        CandidateFsKind::Exfat,
        &LiveFileReadTarget {
            node_id: 5,
            file_size: ex_part_len + 1,
            no_fat_chain: false,
        },
        &mut out,
        &cancel,
        |_| {},
    )
    .is_err());

    // --- FAT32 ---
    let fat_sectors = 70_000u32;
    let fat_part_len = u64::from(fat_sectors) * 512;
    let fat_disk_size = 40 * ONE_MIB as usize;
    let mut fat_disk = vec![0u8; fat_disk_size];
    write_synthetic_fat32(
        &mut fat_disk,
        Fat32FixtureOpts {
            start_off: ONE_MIB as usize,
            total_sectors: fat_sectors,
            fs_info_sec: 0xFFFF,
            bk_boot_sec: 0,
            label: "FATSTREAM",
            valid_fat1_head: true,
            active_lfn_file: None,
        },
    );
    let fat1_off = ONE_MIB as usize + 32 * SECTOR;
    let fat_data_off = ONE_MIB as usize + (32 + 2 * 520) * SECTOR;

    // Fragmented chain: cluster 10 -> 14 -> 11 -> EOC (size = 2 * 512 + 123).
    write_u32_le(&mut fat_disk, fat1_off + 10 * 4, 14);
    write_u32_le(&mut fat_disk, fat1_off + 14 * 4, 11);
    write_u32_le(&mut fat_disk, fat1_off + 11 * 4, 0x0FFF_FFFF);
    let mut fat_expected = vec![0u8; 2 * SECTOR + 123];
    for (i, b) in fat_expected.iter_mut().enumerate() {
        *b = ((i * 13 + 7) & 0xFF) as u8;
    }
    let c10 = fat_data_off + (10 - 2) * SECTOR;
    let c14 = fat_data_off + (14 - 2) * SECTOR;
    let c11 = fat_data_off + (11 - 2) * SECTOR;
    fat_disk[c10..c10 + SECTOR].copy_from_slice(&fat_expected[..SECTOR]);
    fat_disk[c14..c14 + SECTOR].copy_from_slice(&fat_expected[SECTOR..2 * SECTOR]);
    fat_disk[c11..c11 + 123].copy_from_slice(&fat_expected[2 * SECTOR..]);

    // Self-loop: cluster 30 -> 30.
    write_u32_le(&mut fat_disk, fat1_off + 30 * 4, 30);
    // Two-node loop: cluster 32 -> 33 -> 32.
    write_u32_le(&mut fat_disk, fat1_off + 32 * 4, 33);
    write_u32_le(&mut fat_disk, fat1_off + 33 * 4, 32);

    let mut fat_reader = SliceVolumeReader::new(&fat_disk, 512).unwrap();
    out.clear();
    stream_candidate_file_to_writer(
        &mut fat_reader,
        ONE_MIB,
        fat_part_len,
        512,
        CandidateFsKind::Fat32,
        &LiveFileReadTarget {
            node_id: 10,
            file_size: fat_expected.len() as u64,
            no_fat_chain: false,
        },
        &mut out,
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(out, fat_expected);

    for loop_head in [30u64, 32u64] {
        out.clear();
        let err = stream_candidate_file_to_writer(
            &mut fat_reader,
            ONE_MIB,
            fat_part_len,
            512,
            CandidateFsKind::Fat32,
            &LiveFileReadTarget {
                node_id: loop_head,
                file_size: (4 * SECTOR) as u64,
                no_fat_chain: false,
            },
            &mut out,
            &cancel,
            |_| {},
        )
        .unwrap_err();
        assert!(err.to_string().contains("环路"));
    }

    // Oversized FAT32 file rejected.
    assert!(stream_candidate_file_to_writer(
        &mut fat_reader,
        ONE_MIB,
        fat_part_len,
        512,
        CandidateFsKind::Fat32,
        &LiveFileReadTarget {
            node_id: 10,
            file_size: fat_part_len + 1,
            no_fat_chain: false,
        },
        &mut out,
        &cancel,
        |_| {},
    )
    .is_err());
}
