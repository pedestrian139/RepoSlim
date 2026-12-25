//! Programmatic synthetic NTFS image builder & unit tests (zero real file deletion).

use std::sync::atomic::AtomicBool;

use super::export_policy::{
    build_safe_preview, is_windows_reserved_device_name, sanitize_filename_segment,
    sanitize_relative_export_path, PreviewMode, PreviewPayload,
};
use super::ntfs::bpb::NtfsBpb;
use super::ntfs::mft::{
    decode_data_runs, parse_mft_record_raw, ATTR_ATTRIBUTE_LIST, ATTR_DATA, ATTR_END_MARKER,
    ATTR_FILE_NAME, ATTR_FLAG_COMPRESSED, ATTR_FLAG_ENCRYPTED, ATTR_FLAG_SPARSE,
    ATTR_REPARSE_POINT, ATTR_STANDARD_INFORMATION, DataRun, FILE_ATTR_ENCRYPTED,
    IO_REPARSE_TAG_WOF, MFT_FLAG_DIRECTORY, MFT_FLAG_IN_USE, USA_STRIDE_BYTES,
};
use super::ntfs::recycle_bin::{classify_recycle_name, parse_dollar_i, RecycleEntryKind};
use super::ntfs::scanner::{
    extract_file_to_writer, probe_suspected_trim, scan_ntfs_volume, DataEncoding, ExtractError,
    FileHealth, NtfsScanOptions, RecoveryQuery, VolumeBitmapView, ORPHAN_VIRTUAL_DIR,
};
use crate::recovery::reader::{FaultInjectingReader, SliceVolumeReader};

fn encode_utf16le(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 2);
    for u in s.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

fn pack_file_ref(frn: u64, seq: u16) -> u64 {
    (frn & 0x0000_FFFF_FFFF_FFFF) | (u64::from(seq) << 48)
}

fn encode_signed_le(val: i64) -> Vec<u8> {
    let bytes = val.to_le_bytes();
    let mut len = 8usize;
    while len > 1 {
        let top = bytes[len - 1];
        let sign_bit = (bytes[len - 2] & 0x80) != 0;
        if (top == 0x00 && !sign_bit) || (top == 0xFF && sign_bit) {
            len -= 1;
        } else {
            break;
        }
    }
    bytes[..len].to_vec()
}

fn encode_unsigned_le(val: u64) -> Vec<u8> {
    let bytes = val.to_le_bytes();
    let mut len = 8usize;
    while len > 1 && bytes[len - 1] == 0 {
        len -= 1;
    }
    bytes[..len].to_vec()
}

pub(crate) fn encode_data_runs(runs: &[DataRun]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut prev_lcn: i64 = 0;
    for run in runs {
        let len_bytes = encode_unsigned_le(run.cluster_count);
        match run.lcn {
            None => {
                out.push(len_bytes.len() as u8);
                out.extend_from_slice(&len_bytes);
            }
            Some(lcn) => {
                let delta = (lcn as i64) - prev_lcn;
                let off_bytes = encode_signed_le(delta);
                out.push(((off_bytes.len() as u8) << 4) | (len_bytes.len() as u8));
                out.extend_from_slice(&len_bytes);
                out.extend_from_slice(&off_bytes);
                prev_lcn = lcn as i64;
            }
        }
    }
    out.push(0);
    out
}

fn align8(n: usize) -> usize {
    (n + 7) & !7
}

fn build_resident_attr(attr_type: u32, name: &str, flags: u16, value: &[u8]) -> Vec<u8> {
    let name_bytes = encode_utf16le(name);
    let name_units = name_bytes.len() / 2;
    let name_off = 24usize;
    let val_off = align8(name_off + name_bytes.len());
    let total_len = align8(val_off + value.len());
    let mut attr = vec![0u8; total_len];
    attr[0..4].copy_from_slice(&attr_type.to_le_bytes());
    attr[4..8].copy_from_slice(&(total_len as u32).to_le_bytes());
    attr[8] = 0; // resident
    attr[9] = name_units as u8;
    attr[10..12].copy_from_slice(&(name_off as u16).to_le_bytes());
    attr[12..14].copy_from_slice(&flags.to_le_bytes());
    attr[16..20].copy_from_slice(&(value.len() as u32).to_le_bytes());
    attr[20..22].copy_from_slice(&(val_off as u16).to_le_bytes());
    if !name_bytes.is_empty() {
        attr[name_off..name_off + name_bytes.len()].copy_from_slice(&name_bytes);
    }
    attr[val_off..val_off + value.len()].copy_from_slice(value);
    attr
}

#[allow(clippy::too_many_arguments)]
fn build_non_resident_attr(
    attr_type: u32,
    name: &str,
    flags: u16,
    lowest_vcn: u64,
    highest_vcn: u64,
    allocated_size: u64,
    real_size: u64,
    initialized_size: u64,
    runs: &[DataRun],
) -> Vec<u8> {
    let name_bytes = encode_utf16le(name);
    let name_units = name_bytes.len() / 2;
    let name_off = 64usize;
    let run_off = align8(name_off + name_bytes.len());
    let run_bytes = encode_data_runs(runs);
    let total_len = align8(run_off + run_bytes.len());
    let mut attr = vec![0u8; total_len];
    attr[0..4].copy_from_slice(&attr_type.to_le_bytes());
    attr[4..8].copy_from_slice(&(total_len as u32).to_le_bytes());
    attr[8] = 1; // non-resident
    attr[9] = name_units as u8;
    attr[10..12].copy_from_slice(&(name_off as u16).to_le_bytes());
    attr[12..14].copy_from_slice(&flags.to_le_bytes());
    attr[16..24].copy_from_slice(&lowest_vcn.to_le_bytes());
    attr[24..32].copy_from_slice(&highest_vcn.to_le_bytes());
    attr[32..34].copy_from_slice(&(run_off as u16).to_le_bytes());
    attr[40..48].copy_from_slice(&allocated_size.to_le_bytes());
    attr[48..56].copy_from_slice(&real_size.to_le_bytes());
    attr[56..64].copy_from_slice(&initialized_size.to_le_bytes());
    if !name_bytes.is_empty() {
        attr[name_off..name_off + name_bytes.len()].copy_from_slice(&name_bytes);
    }
    attr[run_off..run_off + run_bytes.len()].copy_from_slice(&run_bytes);
    attr
}

fn build_std_info(created_ft: u64, modified_ft: u64, file_attrs: u32) -> Vec<u8> {
    let mut v = vec![0u8; 48];
    v[0..8].copy_from_slice(&created_ft.to_le_bytes());
    v[8..16].copy_from_slice(&modified_ft.to_le_bytes());
    v[32..36].copy_from_slice(&file_attrs.to_le_bytes());
    build_resident_attr(ATTR_STANDARD_INFORMATION, "", 0, &v)
}

fn build_file_name(
    parent_frn: u64,
    parent_seq: u16,
    name: &str,
    namespace: u8,
    created_ft: u64,
    modified_ft: u64,
    real_size: u64,
) -> Vec<u8> {
    let name_bytes = encode_utf16le(name);
    let mut v = vec![0u8; 66 + name_bytes.len()];
    v[0..8].copy_from_slice(&pack_file_ref(parent_frn, parent_seq).to_le_bytes());
    v[8..16].copy_from_slice(&created_ft.to_le_bytes());
    v[16..24].copy_from_slice(&modified_ft.to_le_bytes());
    v[48..56].copy_from_slice(&real_size.to_le_bytes());
    v[64] = (name_bytes.len() / 2) as u8;
    v[65] = namespace;
    v[66..].copy_from_slice(&name_bytes);
    build_resident_attr(ATTR_FILE_NAME, "", 0, &v)
}

fn build_attr_list_entry(
    attr_type: u32,
    start_vcn: u64,
    record_frn: u64,
    record_seq: u16,
) -> Vec<u8> {
    let entry_len = 32usize;
    let mut e = vec![0u8; entry_len];
    e[0..4].copy_from_slice(&attr_type.to_le_bytes());
    e[4..6].copy_from_slice(&(entry_len as u16).to_le_bytes());
    e[6] = 0; // name_len
    e[7] = 26; // name_off
    e[8..16].copy_from_slice(&start_vcn.to_le_bytes());
    e[16..24].copy_from_slice(&pack_file_ref(record_frn, record_seq).to_le_bytes());
    e
}

pub(crate) fn build_mft_record(
    record_size: usize,
    seq: u16,
    flags: u16,
    base_frn: u64,
    base_seq: u16,
    attrs: &[Vec<u8>],
    corrupt_usa: bool,
) -> Vec<u8> {
    let mut rec = vec![0u8; record_size];
    rec[0..4].copy_from_slice(b"FILE");
    let usa_off = 48usize;
    let sectors = record_size / USA_STRIDE_BYTES;
    let usa_count = 1 + sectors;
    rec[4..6].copy_from_slice(&(usa_off as u16).to_le_bytes());
    rec[6..8].copy_from_slice(&(usa_count as u16).to_le_bytes());
    rec[16..18].copy_from_slice(&seq.to_le_bytes());
    let first_attr = align8(usa_off + usa_count * 2);
    rec[20..22].copy_from_slice(&(first_attr as u16).to_le_bytes());
    rec[22..24].copy_from_slice(&flags.to_le_bytes());
    rec[28..32].copy_from_slice(&(record_size as u32).to_le_bytes());
    rec[32..40].copy_from_slice(&pack_file_ref(base_frn, base_seq).to_le_bytes());

    let mut pos = first_attr;
    for a in attrs {
        assert!(pos + a.len() + 4 <= record_size, "MFT record overflow in fixture");
        rec[pos..pos + a.len()].copy_from_slice(a);
        pos += a.len();
    }
    rec[pos..pos + 4].copy_from_slice(&ATTR_END_MARKER.to_le_bytes());
    pos += 4;
    rec[24..28].copy_from_slice(&(pos as u32).to_le_bytes());

    // Apply proper fixed-512B USA fixup encoding (identical to real NTFS on both 512B and 4Kn).
    let usn: [u8; 2] = [0x37, 0x13];
    rec[usa_off..usa_off + 2].copy_from_slice(&usn);
    for i in 0..sectors {
        let end = (i + 1) * USA_STRIDE_BYTES;
        let orig = [rec[end - 2], rec[end - 1]];
        rec[usa_off + 2 + i * 2..usa_off + 4 + i * 2].copy_from_slice(&orig);
        if corrupt_usa && i == sectors - 1 {
            rec[end - 2] = 0xBA;
            rec[end - 1] = 0xAD;
        } else {
            rec[end - 2..end].copy_from_slice(&usn);
        }
    }
    rec
}

fn build_dollar_i_v1(orig_path: &str, orig_size: u64, deleted_ft: u64) -> Vec<u8> {
    let mut out = vec![0u8; 24 + 520];
    out[0..8].copy_from_slice(&1u64.to_le_bytes());
    out[8..16].copy_from_slice(&orig_size.to_le_bytes());
    out[16..24].copy_from_slice(&deleted_ft.to_le_bytes());
    let encoded = encode_utf16le(orig_path);
    let copy_len = encoded.len().min(518);
    out[24..24 + copy_len].copy_from_slice(&encoded[..copy_len]);
    out
}

fn build_dollar_i_v2(orig_path: &str, orig_size: u64, deleted_ft: u64) -> Vec<u8> {
    let encoded = encode_utf16le(orig_path);
    let char_count = (encoded.len() / 2) + 1;
    let mut out = vec![0u8; 28 + char_count * 2];
    out[0..8].copy_from_slice(&2u64.to_le_bytes());
    out[8..16].copy_from_slice(&orig_size.to_le_bytes());
    out[16..24].copy_from_slice(&deleted_ft.to_le_bytes());
    out[24..28].copy_from_slice(&(char_count as u32).to_le_bytes());
    out[28..28 + encoded.len()].copy_from_slice(&encoded);
    out
}

struct NtfsImageBuilder {
    bytes_per_cluster: u32,
    total_clusters: u64,
    mft_record_size: usize,
    mft_runs: Vec<DataRun>,
    volume: Vec<u8>,
}

impl NtfsImageBuilder {
    fn new(sector_size: u32, sectors_per_cluster: u32, total_clusters: u64, mft_runs: Vec<DataRun>) -> Self {
        let bytes_per_cluster = sector_size * sectors_per_cluster;
        let vol_bytes = (total_clusters * u64::from(bytes_per_cluster)) as usize;
        let mft_record_size = 1024usize;
        let mut volume = vec![0u8; vol_bytes];

        // Build NTFS BPB boot sector with negative clusters_per_mft_record = -10 (1024 bytes).
        volume[3..11].copy_from_slice(b"NTFS    ");
        volume[11..13].copy_from_slice(&(sector_size as u16).to_le_bytes());
        volume[13] = sectors_per_cluster as u8;
        let total_sectors = total_clusters * u64::from(sectors_per_cluster);
        volume[40..48].copy_from_slice(&total_sectors.to_le_bytes());
        let mft_start = mft_runs[0].lcn.expect("MFT start LCN must be allocated");
        volume[48..56].copy_from_slice(&mft_start.to_le_bytes());
        volume[56..64].copy_from_slice(&mft_start.to_le_bytes());
        volume[64] = (-10i8) as u8; // 2^10 = 1024
        volume[68] = (-12i8) as u8; // 2^12 = 4096 index record
        volume[72..80].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());

        let mut b = Self {
            bytes_per_cluster,
            total_clusters,
            mft_record_size,
            mft_runs,
            volume,
        };

        let mft_clusters: u64 = b.mft_runs.iter().map(|r| r.cluster_count).sum();
        let mft_bytes = mft_clusters * u64::from(bytes_per_cluster);
        let mft_data = build_non_resident_attr(
            ATTR_DATA,
            "",
            0,
            0,
            mft_clusters - 1,
            mft_bytes,
            mft_bytes,
            mft_bytes,
            &b.mft_runs.clone(),
        );
        let rec0 = build_mft_record(mft_record_size, 1, MFT_FLAG_IN_USE, 0, 0, &[mft_data], false);
        b.write_mft_record(0, &rec0);

        // Root dir record #5.
        let root_rec = build_mft_record(
            mft_record_size,
            5,
            MFT_FLAG_IN_USE | MFT_FLAG_DIRECTORY,
            0,
            0,
            &[build_file_name(5, 5, ".", 3, 0, 0, 0)],
            false,
        );
        b.write_mft_record(5, &root_rec);
        b
    }

    fn mft_logical_to_phys(&self, logical: u64) -> usize {
        let bpc = u64::from(self.bytes_per_cluster);
        let mut cursor = 0u64;
        for run in &self.mft_runs {
            let run_bytes = run.cluster_count * bpc;
            if logical < cursor + run_bytes {
                let lcn = run.lcn.expect("MFT run must be allocated");
                return (lcn * bpc + (logical - cursor)) as usize;
            }
            cursor += run_bytes;
        }
        panic!("MFT logical offset out of fixture bounds: {logical}");
    }

    fn write_mft_record(&mut self, frn: u64, rec: &[u8]) {
        assert_eq!(rec.len(), self.mft_record_size);
        let base_logical = frn * self.mft_record_size as u64;
        for (i, &byte) in rec.iter().enumerate() {
            let phys = self.mft_logical_to_phys(base_logical + i as u64);
            self.volume[phys] = byte;
        }
    }

    fn write_cluster(&mut self, lcn: u64, data: &[u8]) {
        let off = (lcn * u64::from(self.bytes_per_cluster)) as usize;
        self.volume[off..off + data.len()].copy_from_slice(data);
    }

    fn write_bitmap_record(&mut self, allocated_lcns: &[u64]) {
        let bitmap_bytes_len = (self.total_clusters as usize).div_ceil(8);
        let mut bm = vec![0u8; bitmap_bytes_len];
        for &lcn in allocated_lcns {
            bm[(lcn / 8) as usize] |= 1 << (lcn % 8);
        }
        let rec6 = build_mft_record(
            self.mft_record_size,
            1,
            MFT_FLAG_IN_USE,
            0,
            0,
            &[build_resident_attr(ATTR_DATA, "", 0, &bm)],
            false,
        );
        self.write_mft_record(6, &rec6);
    }
}

const FT_STD_CREATED: u64 = 133_500_000_000_000_000;
const FT_STD_MODIFIED: u64 = 133_600_000_000_000_000;
const FT_FN_CREATED: u64 = 133_100_000_000_000_000;
const FT_FN_MODIFIED: u64 = 133_200_000_000_000_000;

#[test]
fn ntfs_512b_and_4kn_fragmented_mft_with_patches() {
    for (sector_size, spc) in [(512u32, 8u32), (4096u32, 1u32)] {
        // Non-contiguous $MFT: clusters [2..6) and [20..24) => 32 KiB = 32 records (0..31).
        let mut builder = NtfsImageBuilder::new(
            sector_size,
            spc,
            64,
            vec![
                DataRun { lcn: Some(2), cluster_count: 4 },
                DataRun { lcn: Some(20), cluster_count: 4 },
            ],
        );

        // Cluster 30 allocated for file, cluster 31 marked busy in bitmap (partial overlap).
        let mut payload = vec![0x42u8; 4096];
        payload[..16].copy_from_slice(b"HELLO-NTFS-DATA!");
        builder.write_cluster(30, &payload);
        // Put 0xDEADBEEF garbage in cluster 31 tail beyond ValidDataLength.
        let mut tail_dirty = vec![0u8; 4096];
        for chunk in tail_dirty.as_chunks_mut::<4>().0 {
            chunk.copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        }
        builder.write_cluster(31, &tail_dirty);

        // Bitmap: cluster 30 FREE, cluster 31 ALLOCATED => 50% overlap (Partial).
        builder.write_bitmap_record(&[31]);

        // FRN 24: Deleted resident file with DOS + Win32 names, Zone.Identifier ADS, and
        // distinct $STANDARD_INFORMATION vs $FILE_NAME timestamps.
        let rec24 = build_mft_record(
            1024,
            7,
            0, // deleted file
            0,
            0,
            &[
                build_std_info(FT_STD_CREATED, FT_STD_MODIFIED, 0),
                build_file_name(5, 5, "SECRET~1.ENV", 2, FT_FN_CREATED, FT_FN_MODIFIED, 12),
                build_file_name(5, 5, ".env", 1, FT_FN_CREATED, FT_FN_MODIFIED, 12),
                build_resident_attr(ATTR_DATA, "", 0, b"API_KEY=real"),
                build_resident_attr(
                    ATTR_DATA,
                    "Zone.Identifier",
                    0,
                    b"[ZoneTransfer]\r\nZoneId=3",
                ),
            ],
            false,
        );
        builder.write_mft_record(24, &rec24);

        // FRN 25: Deleted non-resident file with ValidDataLength (4096) < RealSize (6000)
        // and intentionally corrupted USA fixup (degraded, MUST still be recoverable!).
        let rec25 = build_mft_record(
            1024,
            3,
            0,
            0,
            0,
            &[
                build_file_name(5, 5, "report.bin", 3, FT_FN_CREATED, FT_FN_MODIFIED, 6000),
                build_non_resident_attr(
                    ATTR_DATA,
                    "",
                    0,
                    0,
                    1,
                    8192,
                    6000,
                    4096, // ValidDataLength stops at 4096; bytes [4096..6000] MUST be zeroed!
                    &[DataRun { lcn: Some(30), cluster_count: 2 }],
                ),
            ],
            true, // corrupt USA!
        );
        builder.write_mft_record(25, &rec25);

        let mut reader = SliceVolumeReader::new(&builder.volume, sector_size).unwrap();
        let session = scan_ntfs_volume(&mut reader, &NtfsScanOptions::default(), &AtomicBool::new(false))
            .expect("scan must succeed on both 512B and 4Kn");
        assert_eq!(session.bpb.bytes_per_sector, sector_size);
        assert!(session.stats.bitmap_used);

        // Verify .env is NOT blacklisted and picked Win32 name + $STANDARD_INFORMATION timestamps.
        let page = session.query_entries(&RecoveryQuery::default());
        let env_entry = page.items.iter().find(|e| e.frn == 24).expect(".env must be visible");
        assert_eq!(env_entry.name, ".env");
        assert_eq!(env_entry.created_ms, super::ntfs::mft::ntfs_filetime_to_unix_ms(FT_STD_CREATED));
        assert_eq!(env_entry.modified_ms, super::ntfs::mft::ntfs_filetime_to_unix_ms(FT_STD_MODIFIED));

        // Extract .env and confirm Zone.Identifier ADS did NOT replace unnamed $DATA.
        let mut out_env = Vec::new();
        let rep_env = extract_file_to_writer(
            &session,
            &mut reader,
            env_entry,
            &mut out_env,
            &AtomicBool::new(false),
        )
        .unwrap();
        assert_eq!(out_env, b"API_KEY=real");
        assert_eq!(rep_env.bytes_written, 12);

        // Extract report.bin (corrupt USA degraded) and verify ValidDataLength zero-padding.
        let report_entry = page.items.iter().find(|e| e.frn == 25).expect("report.bin must be kept");
        assert!(report_entry.fixup_degraded);
        assert_eq!(report_entry.health, FileHealth::Partial);
        let mut out_rep = Vec::new();
        let rep_info = extract_file_to_writer(
            &session,
            &mut reader,
            report_entry,
            &mut out_rep,
            &AtomicBool::new(false),
        )
        .unwrap();
        assert!(rep_info.fixup_degraded);
        assert_eq!(out_rep.len(), 6000);
        assert_eq!(&out_rep[..16], b"HELLO-NTFS-DATA!");
        assert!(out_rep[4096..6000].iter().all(|&b| b == 0), "ValidDataLength tail must be zeroed");

        // Patch #1: mutate FRN 24 sequence_number to simulate slot reuse and assert RecordReused.
        let mut reused = builder.volume.clone();
        let mut b2 = NtfsImageBuilder {
            bytes_per_cluster: sector_size * spc,
            total_clusters: 64,
            mft_record_size: 1024,
            mft_runs: builder.mft_runs.clone(),
            volume: reused,
        };
        let rec24_reused = build_mft_record(1024, 8, MFT_FLAG_IN_USE, 0, 0, &[], false);
        b2.write_mft_record(24, &rec24_reused);
        reused = b2.volume;
        let mut reused_reader = SliceVolumeReader::new(&reused, sector_size).unwrap();
        let err = extract_file_to_writer(
            &session,
            &mut reused_reader,
            env_entry,
            &mut Vec::new(),
            &AtomicBool::new(false),
        )
        .unwrap_err();
        assert!(matches!(err, ExtractError::RecordReused { frn: 24, expected_seq: 7, actual_seq: 8, now_in_use: true }));
    }
}

#[test]
fn non_resident_attribute_list_and_reused_extension_guard() {
    let mut builder = NtfsImageBuilder::new(512, 8, 64, vec![DataRun { lcn: Some(2), cluster_count: 8 }]);
    // Cluster 10 holds non-resident $ATTRIBUTE_LIST payload; clusters 11 & 12 hold file data.
    let mut data_c1 = vec![0xAAu8; 4096];
    data_c1[..4].copy_from_slice(b"PART");
    let mut data_c2 = vec![0xBBu8; 4096];
    data_c2[..4].copy_from_slice(b"TWO!");
    builder.write_cluster(11, &data_c1);
    builder.write_cluster(12, &data_c2);

    // Extension record 26 holds VCN 1 (valid seq 9); extension record 27 has REUSED seq 99 (expected 4).
    let mut attr_list_bytes = Vec::new();
    attr_list_bytes.extend_from_slice(&build_attr_list_entry(ATTR_DATA, 0, 25, 2));
    attr_list_bytes.extend_from_slice(&build_attr_list_entry(ATTR_DATA, 1, 26, 9));
    attr_list_bytes.extend_from_slice(&build_attr_list_entry(ATTR_DATA, 2, 27, 4));
    builder.write_cluster(10, &attr_list_bytes);

    let base_rec = build_mft_record(
        1024,
        2,
        0,
        0,
        0,
        &[
            build_file_name(5, 5, "fragmented.dat", 3, 0, 0, 8192),
            build_non_resident_attr(
                ATTR_ATTRIBUTE_LIST,
                "",
                0,
                0,
                0,
                4096,
                attr_list_bytes.len() as u64,
                attr_list_bytes.len() as u64,
                &[DataRun { lcn: Some(10), cluster_count: 1 }],
            ),
            build_non_resident_attr(
                ATTR_DATA,
                "",
                0,
                0,
                0,
                4096,
                8192,
                8192,
                &[DataRun { lcn: Some(11), cluster_count: 1 }],
            ),
        ],
        false,
    );
    let ext_ok = build_mft_record(
        1024,
        9,
        0,
        25, // base FRN
        2,  // base seq
        &[build_non_resident_attr(
            ATTR_DATA,
            "",
            0,
            1,
            1,
            4096,
            0, // continuation extent carries 0 real_size on real NTFS
            0,
            &[DataRun { lcn: Some(12), cluster_count: 1 }],
        )],
        false,
    );
    let ext_reused = build_mft_record(
        1024,
        99, // mismatched sequence number!
        0,
        25,
        2,
        &[build_non_resident_attr(
            ATTR_DATA,
            "",
            0,
            2,
            2,
            4096,
            0,
            0,
            &[DataRun { lcn: Some(13), cluster_count: 1 }],
        )],
        false,
    );
    builder.write_cluster(13, &vec![0xCCu8; 4096]);
    builder.write_mft_record(25, &base_rec);
    builder.write_mft_record(26, &ext_ok);
    builder.write_mft_record(27, &ext_reused);

    let mut reader = SliceVolumeReader::new(&builder.volume, 512).unwrap();
    let session = scan_ntfs_volume(&mut reader, &NtfsScanOptions::default(), &AtomicBool::new(false)).unwrap();
    let entry = session.entries.iter().find(|e| e.frn == 25).unwrap();
    let mut out = Vec::new();
    let rep = extract_file_to_writer(&session, &mut reader, entry, &mut out, &AtomicBool::new(false)).unwrap();
    assert_eq!(rep.bytes_written, 8192);
    assert_eq!(&out[..4], b"PART");
    assert_eq!(&out[4096..4100], b"TWO!");
}

#[test]
fn sparse_runs_encoding_blocks_and_wof_detection() {
    let mut builder = NtfsImageBuilder::new(512, 8, 64, vec![DataRun { lcn: Some(2), cluster_count: 8 }]);
    builder.write_cluster(20, &vec![0x5Au8; 4096]);

    // FRN 24: Sparse run followed by allocated cluster (8192 bytes).
    let rec_sparse = build_mft_record(
        1024,
        1,
        0,
        0,
        0,
        &[
            build_file_name(5, 5, "sparse.bin", 3, 0, 0, 8192),
            build_non_resident_attr(
                ATTR_DATA,
                "",
                ATTR_FLAG_SPARSE,
                0,
                1,
                8192,
                8192,
                8192,
                &[
                    DataRun { lcn: None, cluster_count: 1 },
                    DataRun { lcn: Some(20), cluster_count: 1 },
                ],
            ),
        ],
        false,
    );
    // FRN 25: EFS encrypted file.
    let rec_efs = build_mft_record(
        1024,
        1,
        0,
        0,
        0,
        &[
            build_std_info(0, 0, FILE_ATTR_ENCRYPTED),
            build_file_name(5, 5, "secret.efs", 3, 0, 0, 10),
            build_resident_attr(ATTR_DATA, "", ATTR_FLAG_ENCRYPTED, b"ciphertext"),
        ],
        false,
    );
    // FRN 26: LZNT1 compressed file.
    let rec_lznt1 = build_mft_record(
        1024,
        1,
        0,
        0,
        0,
        &[
            build_file_name(5, 5, "packed.log", 3, 0, 0, 10),
            build_resident_attr(ATTR_DATA, "", ATTR_FLAG_COMPRESSED, b"compressed"),
        ],
        false,
    );
    // FRN 27: WOF compressed file with IO_REPARSE_TAG_WOF + WofCompressedData named stream.
    let rec_wof = build_mft_record(
        1024,
        1,
        0,
        0,
        0,
        &[
            build_file_name(5, 5, "notepad.exe", 3, 0, 0, 0),
            build_resident_attr(ATTR_REPARSE_POINT, "", 0, &IO_REPARSE_TAG_WOF.to_le_bytes()),
            build_resident_attr(ATTR_DATA, "WofCompressedData", 0, b"wofdata"),
        ],
        false,
    );
    builder.write_mft_record(24, &rec_sparse);
    builder.write_mft_record(25, &rec_efs);
    builder.write_mft_record(26, &rec_lznt1);
    builder.write_mft_record(27, &rec_wof);

    let mut reader = SliceVolumeReader::new(&builder.volume, 512).unwrap();
    let session = scan_ntfs_volume(&mut reader, &NtfsScanOptions::default(), &AtomicBool::new(false)).unwrap();

    // Sparse file extraction.
    let sparse_e = session.entries.iter().find(|e| e.frn == 24).unwrap();
    assert!(sparse_e.is_sparse);
    let mut out = Vec::new();
    extract_file_to_writer(&session, &mut reader, sparse_e, &mut out, &AtomicBool::new(false)).unwrap();
    assert!(out[..4096].iter().all(|&b| b == 0));
    assert!(out[4096..8192].iter().all(|&b| b == 0x5A));

    // Leading sparse run must NOT trigger false TRIM detection when allocated cluster is non-zero.
    let runs = vec![
        DataRun { lcn: None, cluster_count: 1 },
        DataRun { lcn: Some(20), cluster_count: 1 },
    ];
    assert!(!probe_suspected_trim(&mut reader, &session.bpb, &runs, 8192));

    // Zero-byte file must NOT trigger TRIM detection.
    assert!(!probe_suspected_trim(&mut reader, &session.bpb, &[], 0));

    // FRN 26 (resident ATTR_FLAG_COMPRESSED) now extracts directly; EFS & WOF remain blocked.
    let lz_e = session.entries.iter().find(|x| x.frn == 26).unwrap();
    assert_eq!(lz_e.encoding, DataEncoding::CompressedLznt1);
    let mut lz_out = Vec::new();
    extract_file_to_writer(&session, &mut reader, lz_e, &mut lz_out, &AtomicBool::new(false)).unwrap();
    assert_eq!(lz_out, b"compressed");

    for (frn, expected) in [
        (25, DataEncoding::EncryptedEfs),
        (27, DataEncoding::WofCompressed),
    ] {
        let e = session.entries.iter().find(|x| x.frn == frn).unwrap();
        assert_eq!(e.encoding, expected);
        let err = extract_file_to_writer(&session, &mut reader, e, &mut Vec::new(), &AtomicBool::new(false)).unwrap_err();
        assert_eq!(err, ExtractError::UnsupportedEncoding(expected));
    }
}

#[test]
fn recycle_bin_v1_v2_file_and_dir_restoration_and_cycles() {
    let mut builder = NtfsImageBuilder::new(512, 8, 64, vec![DataRun { lcn: Some(2), cluster_count: 10 }]);

    // Directory 24: Cycle A <-> B (24 -> 25 -> 24).
    let dir_a = build_mft_record(1024, 1, MFT_FLAG_IN_USE | MFT_FLAG_DIRECTORY, 0, 0, &[build_file_name(25, 1, "A", 3, 0, 0, 0)], false);
    let dir_b = build_mft_record(1024, 1, MFT_FLAG_IN_USE | MFT_FLAG_DIRECTORY, 0, 0, &[build_file_name(24, 1, "B", 3, 0, 0, 0)], false);
    // File 26 inside cycle dir A -> must become orphaned.
    let f_cycle = build_mft_record(1024, 1, 0, 0, 0, &[build_file_name(24, 1, "loop.txt", 3, 0, 0, 4), build_resident_attr(ATTR_DATA, "", 0, b"loop")], false);

    // $Recycle.Bin container dir 27.
    let bin_dir = build_mft_record(1024, 1, MFT_FLAG_IN_USE | MFT_FLAG_DIRECTORY, 0, 0, &[build_file_name(5, 5, "$Recycle.Bin", 3, 0, 0, 0)], false);
    // File pair v1: $I123.docx + $R123.docx.
    let i_v1 = build_mft_record(1024, 1, 0, 0, 0, &[build_file_name(27, 1, "$I123.docx", 3, 0, 0, 544), build_resident_attr(ATTR_DATA, "", 0, &build_dollar_i_v1(r"C:\Docs\contract.docx", 5, FT_STD_MODIFIED))], false);
    let r_v1 = build_mft_record(1024, 1, 0, 0, 0, &[build_file_name(27, 1, "$R123.docx", 3, 0, 0, 5), build_resident_attr(ATTR_DATA, "", 0, b"hello")], false);

    // Directory pair v2: $I999 + deleted dir $R999 + nested child file inside $R999\sub\notes.md.
    let i_v2 = build_mft_record(1024, 1, 0, 0, 0, &[build_file_name(27, 1, "$I999", 3, 0, 0, 80), build_resident_attr(ATTR_DATA, "", 0, &build_dollar_i_v2(r"C:\Projects\OldApp", 0, FT_STD_MODIFIED))], false);
    let r_dir = build_mft_record(1024, 2, MFT_FLAG_DIRECTORY, 0, 0, &[build_file_name(27, 1, "$R999", 3, 0, 0, 0)], false);
    let sub_dir = build_mft_record(1024, 3, MFT_FLAG_DIRECTORY, 0, 0, &[build_file_name(31, 2, "sub", 3, 0, 0, 0)], false);
    let child_file = build_mft_record(1024, 1, 0, 0, 0, &[build_file_name(32, 3, "notes.md", 3, 0, 0, 2), build_resident_attr(ATTR_DATA, "", 0, b"ok")], false);

    builder.write_mft_record(24, &dir_a);
    builder.write_mft_record(25, &dir_b);
    builder.write_mft_record(26, &f_cycle);
    builder.write_mft_record(27, &bin_dir);
    builder.write_mft_record(28, &i_v1);
    builder.write_mft_record(29, &r_v1);
    builder.write_mft_record(30, &i_v2);
    builder.write_mft_record(31, &r_dir);
    builder.write_mft_record(32, &sub_dir);
    builder.write_mft_record(33, &child_file);

    let mut reader = SliceVolumeReader::new(&builder.volume, 512).unwrap();
    let session = scan_ntfs_volume(&mut reader, &NtfsScanOptions::default(), &AtomicBool::new(false)).unwrap();
    let page = session.query_entries(&RecoveryQuery::default());

    // $I metadata files must be hidden by default.
    assert!(page.items.iter().all(|e| e.frn != 28 && e.frn != 30));

    // Single deleted file restored via v1.
    let f_v1 = page.items.iter().find(|e| e.frn == 29).unwrap();
    assert_eq!(f_v1.name, "contract.docx");
    assert_eq!(f_v1.full_path, r"C:\Docs\contract.docx");
    assert!(f_v1.from_recycle_bin);

    // Nested file inside deleted $R directory inherits v2 restored directory path!
    let f_child = page.items.iter().find(|e| e.frn == 33).unwrap();
    assert_eq!(f_child.name, "notes.md");
    assert_eq!(f_child.full_path, r"C:\Projects\OldApp\sub\notes.md");
    assert!(f_child.from_recycle_bin);

    // Cycle file becomes orphan without looping.
    let f_cyc = page.items.iter().find(|e| e.frn == 26).unwrap();
    assert!(f_cyc.orphaned);
    assert!(f_cyc.full_path.starts_with(ORPHAN_VIRTUAL_DIR));

    assert_eq!(session.stats.recycle_restored_dirs, 1);
    assert_eq!(session.stats.recycle_restored_files, 2);

    // Confirm recycle_bin_only backend filter returns strictly restored Recycle Bin entries.
    let rb_page = session.query_entries(&RecoveryQuery {
        recycle_bin_only: true,
        ..Default::default()
    });
    assert_eq!(rb_page.total_matched, 2);
    assert!(rb_page.items.iter().all(|e| e.from_recycle_bin));

    // Confirm classify helper handles case-insensitive prefixes.
    assert_eq!(classify_recycle_name("$iABC.txt"), Some((RecycleEntryKind::Index, "abc.txt".into())));
    assert_eq!(classify_recycle_name("$rDIR"), Some((RecycleEntryKind::Payload, "dir".into())));
    assert!(parse_dollar_i(&[1, 2, 3]).is_none());
}

#[test]
fn fault_injecting_sector_fallback_and_trim_probe() {
    let mut builder = NtfsImageBuilder::new(512, 8, 64, vec![DataRun { lcn: Some(2), cluster_count: 8 }]);
    // Cluster 15 (offset 61440..65536): fill with 0x77.
    let good_data = vec![0x77u8; 4096];
    builder.write_cluster(15, &good_data);
    // Cluster 16: all zeros to verify SSD TRIM probe flags SuspectedTrimmed without hiding.
    builder.write_cluster(16, &vec![0u8; 4096]);

    let rec24 = build_mft_record(
        1024,
        1,
        0,
        0,
        0,
        &[
            build_file_name(5, 5, "video.mp4", 3, 0, 0, 4096),
            build_non_resident_attr(ATTR_DATA, "", 0, 0, 0, 4096, 4096, 4096, &[DataRun { lcn: Some(15), cluster_count: 1 }]),
        ],
        false,
    );
    let rec25 = build_mft_record(
        1024,
        1,
        0,
        0,
        0,
        &[
            build_file_name(5, 5, "trimmed.bin", 3, 0, 0, 4096),
            build_non_resident_attr(ATTR_DATA, "", 0, 0, 0, 4096, 4096, 4096, &[DataRun { lcn: Some(16), cluster_count: 1 }]),
        ],
        false,
    );
    builder.write_mft_record(24, &rec24);
    builder.write_mft_record(25, &rec25);

    let inner = SliceVolumeReader::new(&builder.volume, 512).unwrap();
    let mut fault_reader = FaultInjectingReader::new(inner);
    // Inject single 512B bad sector inside cluster 15 (second sector: 61440 + 512 .. +1024).
    fault_reader.inject_media_fault(61_952..62_464);

    let opts = NtfsScanOptions {
        external_bitmap: VolumeBitmapView::from_bytes(vec![0u8; 8], 64),
        probe_ssd_trim: true,
        ..Default::default()
    };
    let session = scan_ntfs_volume(&mut fault_reader, &opts, &AtomicBool::new(false)).unwrap();
    let trim_e = session.entries.iter().find(|e| e.frn == 25).unwrap();
    assert_eq!(trim_e.health, FileHealth::SuspectedTrimmed);

    let vid_e = session.entries.iter().find(|e| e.frn == 24).unwrap();
    let mut out = Vec::new();
    let rep = extract_file_to_writer(&session, &mut fault_reader, vid_e, &mut out, &AtomicBool::new(false)).unwrap();
    assert_eq!(rep.bytes_written, 4096);
    assert_eq!(rep.bad_bytes, 512);
    assert!(out[..512].iter().all(|&b| b == 0x77));
    assert!(out[512..1024].iter().all(|&b| b == 0));
    assert!(out[1024..4096].iter().all(|&b| b == 0x77));

    // Confirm disconnect aborts cleanly.
    fault_reader.inject_disconnect_at(0);
    let err = scan_ntfs_volume(&mut fault_reader, &NtfsScanOptions::default(), &AtomicBool::new(false)).unwrap_err();
    assert!(matches!(err, super::ntfs::scanner::ScanError::Disconnected(_)));
}

#[test]
fn export_policy_sanitization_and_preview_whitelist() {
    assert!(is_windows_reserved_device_name("CON"));
    assert!(is_windows_reserved_device_name("nul.txt"));
    assert!(is_windows_reserved_device_name("COM1.foo.bar"));
    assert!(!is_windows_reserved_device_name("console.log"));

    assert_eq!(sanitize_filename_segment("CON"), "_CON");
    assert_eq!(sanitize_filename_segment("file:ads.txt"), "file_ads.txt");
    assert_eq!(sanitize_filename_segment("trail. . "), "trail");
    assert_eq!(sanitize_filename_segment(".."), "_unnamed");

    let rel = sanitize_relative_export_path(r"\\?\C:\Users\..\..\Windows\NUL.txt");
    assert_eq!(rel, vec!["Users", "Windows", "_NUL.txt"]);

    // Preview blocks SVG, HTML, PDF both by extension and by magic content.
    assert!(matches!(
        build_safe_preview("icon.svg", b"<svg></svg>", 11, PreviewMode::Auto),
        PreviewPayload::Blocked { .. }
    ));
    assert!(matches!(
        build_safe_preview("disguised.txt", b"  <!DOCTYPE html><script>alert(1)</script>", 42, PreviewMode::Auto),
        PreviewPayload::Blocked { .. }
    ));
    assert!(matches!(
        build_safe_preview("doc.dat", b"%PDF-1.7", 8, PreviewMode::Hex),
        PreviewPayload::Blocked { .. }
    ));

    // Allows PNG, plain text, and hex.
    let png = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0];
    assert!(matches!(
        build_safe_preview("pic.png", &png, png.len() as u64, PreviewMode::Auto),
        PreviewPayload::RasterImage { mime: "image/png", .. }
    ));
    assert!(matches!(
        build_safe_preview("notes.txt", b"hello world", 11, PreviewMode::Auto),
        PreviewPayload::Text { .. }
    ));
    assert!(matches!(
        build_safe_preview("blob.bin", &[0x00, 0x01, 0x02], 3, PreviewMode::Hex),
        PreviewPayload::Hex { .. }
    ));

    // Sanity check BPB/MFT/DataRun helpers used in tests.
    let mut boot = [0u8; 512];
    boot[3..11].copy_from_slice(b"NTFS    ");
    boot[11..13].copy_from_slice(&512u16.to_le_bytes());
    boot[13] = 8;
    boot[40..48].copy_from_slice(&1024u64.to_le_bytes());
    boot[48..56].copy_from_slice(&2u64.to_le_bytes());
    boot[64] = (-10i8) as u8;
    boot[68] = (-12i8) as u8;
    assert!(NtfsBpb::parse(&boot).is_ok());
    assert!(decode_data_runs(&[0x00], 16).unwrap().is_empty());
    assert!(parse_mft_record_raw(&[0u8; 10], 0).is_err());
}

struct CountingVolumeReader<R> {
    inner: R,
    bytes_read: u64,
}

impl<R: crate::recovery::reader::VolumeReader> CountingVolumeReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            bytes_read: 0,
        }
    }
}

impl<R: crate::recovery::reader::VolumeReader> crate::recovery::reader::VolumeReader
    for CountingVolumeReader<R>
{
    fn volume_size(&self) -> u64 {
        self.inner.volume_size()
    }

    fn sector_size(&self) -> u32 {
        self.inner.sector_size()
    }

    fn read_at(
        &mut self,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, crate::recovery::reader::ReadFault> {
        let n = self.inner.read_at(offset, buf)?;
        self.bytes_read = self.bytes_read.saturating_add(n as u64);
        Ok(n)
    }
}

#[test]
fn recycle_bin_scoping_prevents_cross_sid_pairing() {
    let mut builder = NtfsImageBuilder::new(512, 8, 64, vec![DataRun { lcn: Some(2), cluster_count: 10 }]);
    let bin_root = build_mft_record(1024, 1, MFT_FLAG_IN_USE | MFT_FLAG_DIRECTORY, 0, 0, &[build_file_name(5, 5, "$Recycle.Bin", 3, 0, 0, 0)], false);
    let sid_a = build_mft_record(1024, 1, MFT_FLAG_IN_USE | MFT_FLAG_DIRECTORY, 0, 0, &[build_file_name(24, 1, "S-1-5-21-AAA", 3, 0, 0, 0)], false);
    let sid_b = build_mft_record(1024, 2, MFT_FLAG_IN_USE | MFT_FLAG_DIRECTORY, 0, 0, &[build_file_name(24, 1, "S-1-5-21-BBB", 3, 0, 0, 0)], false);

    // Same short name $I123.txt / $R123.txt in SID A, and ONLY $R123.txt in SID B (must NOT pair with SID A's $I!).
    let i_a = build_mft_record(1024, 1, 0, 0, 0, &[build_file_name(25, 1, "$I123.txt", 3, 0, 0, 544), build_resident_attr(ATTR_DATA, "", 0, &build_dollar_i_v1(r"C:\UserA\secret.txt", 1, FT_STD_MODIFIED))], false);
    let r_a = build_mft_record(1024, 1, 0, 0, 0, &[build_file_name(25, 1, "$R123.txt", 3, 0, 0, 1), build_resident_attr(ATTR_DATA, "", 0, b"A")], false);
    let r_b = build_mft_record(1024, 1, 0, 0, 0, &[build_file_name(26, 2, "$R123.txt", 3, 0, 0, 1), build_resident_attr(ATTR_DATA, "", 0, b"B")], false);

    // Also test mismatched parent_seq inside same parent_frn (must NOT cross-pair).
    let r_b_stale_seq = build_mft_record(1024, 1, 0, 0, 0, &[build_file_name(25, 9, "$R123.txt", 3, 0, 0, 1), build_resident_attr(ATTR_DATA, "", 0, b"X")], false);

    builder.write_mft_record(24, &bin_root);
    builder.write_mft_record(25, &sid_a);
    builder.write_mft_record(26, &sid_b);
    builder.write_mft_record(27, &i_a);
    builder.write_mft_record(28, &r_a);
    builder.write_mft_record(29, &r_b);
    builder.write_mft_record(30, &r_b_stale_seq);

    let mut reader = SliceVolumeReader::new(&builder.volume, 512).unwrap();
    let session = scan_ntfs_volume(&mut reader, &NtfsScanOptions::default(), &AtomicBool::new(false)).unwrap();

    let e_a = session.entries.iter().find(|e| e.frn == 28).unwrap();
    assert_eq!(e_a.name, "secret.txt");
    assert!(e_a.from_recycle_bin);

    let e_b = session.entries.iter().find(|e| e.frn == 29).unwrap();
    assert_eq!(e_b.name, "$R123.txt");
    assert!(!e_b.from_recycle_bin);

    let e_stale = session.entries.iter().find(|e| e.frn == 30).unwrap();
    assert_eq!(e_stale.name, "$R123.txt");
    assert!(!e_stale.from_recycle_bin);
}

#[test]
fn volume_bitmap_buffer_parser_and_identity_precedence() {
    use super::win_volume::{
        is_same_volume_identity, normalize_drive_letter_input, parse_volume_bitmap_buffer,
        VolumeIdentityInfo,
    };

    assert_eq!(normalize_drive_letter_input("d").unwrap(), 'D');
    assert_eq!(normalize_drive_letter_input("E:").unwrap(), 'E');
    assert_eq!(normalize_drive_letter_input(r"f:\").unwrap(), 'F');
    assert_eq!(normalize_drive_letter_input(r"\\.\g:").unwrap(), 'G');
    assert!(normalize_drive_letter_input("C:\\foo").is_err());

    let mut raw = Vec::new();
    raw.extend_from_slice(&16i64.to_le_bytes()); // StartingLcn
    raw.extend_from_slice(&128i64.to_le_bytes()); // BitmapSize (bits/clusters)
    raw.extend_from_slice(&[0b1010_0101, 0xFF]);
    let (start, bits, data) = parse_volume_bitmap_buffer(&raw).unwrap();
    assert_eq!(start, 16);
    assert_eq!(bits, 128);
    assert_eq!(data, &[0b1010_0101, 0xFF]);

    assert!(parse_volume_bitmap_buffer(&[0u8; 8]).is_none());
    let mut neg = [0u8; 16];
    neg[0..8].copy_from_slice(&(-1i64).to_le_bytes());
    assert!(parse_volume_bitmap_buffer(&neg).is_none());

    // GUID takes precedence over matching serial/drive letter.
    let v1 = VolumeIdentityInfo {
        volume_guid: Some(r"\\?\Volume{1111}\".to_string()),
        volume_serial: Some(0x1234),
        drive_letter: Some("C:".to_string()),
        ..Default::default()
    };
    let v2_same_guid_diff_letter = VolumeIdentityInfo {
        volume_guid: Some(r"\\?\volume{1111}\".to_string()),
        volume_serial: Some(0x9999),
        drive_letter: Some("D:".to_string()),
        ..Default::default()
    };
    let v3_diff_guid_same_serial = VolumeIdentityInfo {
        volume_guid: Some(r"\\?\Volume{2222}\".to_string()),
        volume_serial: Some(0x1234),
        drive_letter: Some("C:".to_string()),
        ..Default::default()
    };
    assert!(is_same_volume_identity(&v1, &v2_same_guid_diff_letter));
    assert!(!is_same_volume_identity(&v1, &v3_diff_guid_same_serial));
}

#[test]
fn preview_truncation_reads_bounded_bytes_and_blocks_active_formats() {
    use super::export::{run_preview_with_reader, PreviewPayloadDto};

    // 320 clusters * 4096 B = 1.25 MiB volume; 1 MiB text file.
    let mut builder = NtfsImageBuilder::new(512, 8, 320, vec![DataRun { lcn: Some(2), cluster_count: 8 }]);
    let big_len = 256 * 4096usize; // 1 MiB
    let big_data = vec![b'A'; big_len];
    let data_off = 20 * 4096usize;
    builder.volume[data_off..data_off + big_len].copy_from_slice(&big_data);

    let rec_big = build_mft_record(
        1024,
        1,
        0,
        0,
        0,
        &[
            build_file_name(5, 5, "huge.log", 3, 0, 0, big_len as u64),
            build_non_resident_attr(
                ATTR_DATA,
                "",
                0,
                0,
                255,
                big_len as u64,
                big_len as u64,
                big_len as u64,
                &[DataRun { lcn: Some(20), cluster_count: 256 }],
            ),
        ],
        false,
    );
    let rec_svg = build_mft_record(
        1024,
        1,
        0,
        0,
        0,
        &[
            build_file_name(5, 5, "xss.svg", 3, 0, 0, 30),
            build_resident_attr(ATTR_DATA, "", 0, b"<svg onload=alert(1)></svg>"),
        ],
        false,
    );
    builder.write_mft_record(24, &rec_big);
    builder.write_mft_record(25, &rec_svg);

    let mut scan_r = SliceVolumeReader::new(&builder.volume, 512).unwrap();
    let session = scan_ntfs_volume(&mut scan_r, &NtfsScanOptions::default(), &AtomicBool::new(false)).unwrap();
    let big_e = session.entries.iter().find(|e| e.frn == 24).unwrap();
    let svg_e = session.entries.iter().find(|e| e.frn == 25).unwrap();

    // Auto/Text preview reads AT MOST 64 KiB payload (plus tiny MFT record header).
    let mut counting = CountingVolumeReader::new(SliceVolumeReader::new(&builder.volume, 512).unwrap());
    let resp = run_preview_with_reader(&session, &mut counting, big_e, PreviewMode::Auto, false, &AtomicBool::new(false)).unwrap();
    assert!(matches!(resp.payload, PreviewPayloadDto::Text { truncated: true, .. }));
    assert_eq!(resp.bytes_read, 64 * 1024);
    assert!(counting.bytes_read < 128 * 1024, "preview must never read full 1 MiB file, got {}", counting.bytes_read);

    // Hex preview reads AT MOST 4 KiB payload.
    let mut counting_hex = CountingVolumeReader::new(SliceVolumeReader::new(&builder.volume, 512).unwrap());
    let resp_hex = run_preview_with_reader(&session, &mut counting_hex, big_e, PreviewMode::Hex, false, &AtomicBool::new(false)).unwrap();
    assert!(matches!(resp_hex.payload, PreviewPayloadDto::Hex { truncated: true, .. }));
    assert_eq!(resp_hex.bytes_read, 4 * 1024);
    assert!(counting_hex.bytes_read < 32 * 1024);

    // SVG preview performs ZERO disk reads.
    let mut counting_svg = CountingVolumeReader::new(SliceVolumeReader::new(&builder.volume, 512).unwrap());
    let resp_svg = run_preview_with_reader(&session, &mut counting_svg, svg_e, PreviewMode::Auto, false, &AtomicBool::new(false)).unwrap();
    assert!(matches!(resp_svg.payload, PreviewPayloadDto::Blocked { .. }));
    assert_eq!(counting_svg.bytes_read, 0);
}

#[test]
fn export_tempdir_collision_same_volume_fat32_sparse_bad_sector_and_cancel() {
    use super::export::{
        preflight_export_with_identities, run_export_with_reader, ExportFilesRequest,
        ExportPathMode, RecoveryOpPhase, EXPORT_FREE_SPACE_RESERVE_BYTES, FAT32_MAX_FILE_BYTES,
    };
    use super::win_volume::VolumeIdentityInfo;

    let tmp = tempfile::TempDir::new().unwrap();
    let dest_dir = tmp.path().join("recovered");
    std::fs::create_dir_all(&dest_dir).unwrap();
    let existing = dest_dir.join("report.txt");
    std::fs::write(&existing, b"EXISTING-USER-DATA").unwrap();

    let mut builder = NtfsImageBuilder::new(512, 8, 64, vec![DataRun { lcn: Some(2), cluster_count: 8 }]);
    builder.write_cluster(20, &vec![0x33u8; 4096]);
    builder.write_cluster(21, &vec![0x77u8; 4096]);

    // FRN 24: normal report.txt (collides with existing file).
    let rec_txt = build_mft_record(1024, 1, 0, 0, 0, &[build_file_name(5, 5, "report.txt", 3, 0, 0, 10), build_resident_attr(ATTR_DATA, "", 0, b"NEW-DATA!!")], false);
    // FRN 25: sparse 8 KiB file (leading 4 KiB hole + 4 KiB 0x33).
    let rec_sparse = build_mft_record(
        1024,
        1,
        0,
        0,
        0,
        &[
            build_file_name(5, 5, "hole.bin", 3, 0, 0, 8192),
            build_non_resident_attr(
                ATTR_DATA,
                "",
                ATTR_FLAG_SPARSE,
                0,
                1,
                8192,
                8192,
                8192,
                &[
                    DataRun { lcn: None, cluster_count: 1 },
                    DataRun { lcn: Some(20), cluster_count: 1 },
                ],
            ),
        ],
        false,
    );
    // FRN 26: 4 KiB non-resident file hitting a single bad sector.
    let rec_bad = build_mft_record(
        1024,
        1,
        0,
        0,
        0,
        &[
            build_file_name(5, 5, "partial.bin", 3, 0, 0, 4096),
            build_non_resident_attr(
                ATTR_DATA,
                "",
                0,
                0,
                0,
                4096,
                4096,
                4096,
                &[DataRun { lcn: Some(21), cluster_count: 1 }],
            ),
        ],
        false,
    );
    builder.write_mft_record(24, &rec_txt);
    builder.write_mft_record(25, &rec_sparse);
    builder.write_mft_record(26, &rec_bad);

    let mut scan_r = SliceVolumeReader::new(&builder.volume, 512).unwrap();
    let session = scan_ntfs_volume(&mut scan_r, &NtfsScanOptions::default(), &AtomicBool::new(false)).unwrap();

    let src_vol = VolumeIdentityInfo {
        volume_guid: Some(r"\\?\Volume{SRC}\".to_string()),
        filesystem: Some("NTFS".to_string()),
        ..Default::default()
    };
    let dst_diff_vol = VolumeIdentityInfo {
        volume_guid: Some(r"\\?\Volume{DST}\".to_string()),
        filesystem: Some("NTFS".to_string()),
        free_bytes: Some(1024 * 1024 * 1024),
        ..Default::default()
    };
    let dest_str = dest_dir.to_string_lossy().into_owned();

    // 1. Same-volume guard blocks unless allow_same_volume = true (distinguishes resident vs non-resident).
    let pre_same_res = preflight_export_with_identities(&session, &src_vol, &src_vol, &dest_str, &[24], None, None);
    assert!(pre_same_res.is_same_volume && pre_same_res.all_resident && pre_same_res.requires_same_volume_confirm);
    let pre_same_nr = preflight_export_with_identities(&session, &src_vol, &src_vol, &dest_str, &[24, 25], None, None);
    assert!(pre_same_nr.is_same_volume && !pre_same_nr.all_resident);

    let blocked_res = run_export_with_reader(
        &session,
        &mut scan_r,
        &src_vol,
        &src_vol,
        &ExportFilesRequest {
            target_dir: dest_str.clone(),
            frns: vec![24],
            path_mode: ExportPathMode::Flatten,
            allow_same_volume: false,
        },
        1,
        &AtomicBool::new(false),
        None,
        None,
        |_| {},
    );
    assert_eq!(blocked_res.phase, RecoveryOpPhase::Failed);
    assert_eq!(std::fs::read(&existing).unwrap(), b"EXISTING-USER-DATA");

    // 2. FAT32 >4 GiB preflight block.
    let mut big_session = session.clone();
    big_session.entries.push(super::ntfs::scanner::DeletedFileEntry {
        frn: 99,
        sequence_number: 1,
        file_size: FAT32_MAX_FILE_BYTES + 1,
        name: "iso.img".to_string(),
        full_path: r"\iso.img".to_string(),
        extension: "img".to_string(),
        created_ms: None,
        modified_ms: None,
        is_resident: false,
        is_sparse: false,
        encoding: DataEncoding::Plain,
        health: FileHealth::Good,
        overlap_ratio: None,
        fixup_degraded: false,
        orphaned: false,
        from_recycle_bin: false,
        is_recycle_metadata: false,
        is_system_meta: false,
        fragmentation_uncertain: false,
    });
    let dst_fat32 = VolumeIdentityInfo {
        volume_guid: Some(r"\\?\Volume{FAT}\".to_string()),
        filesystem: Some("FAT32".to_string()),
        free_bytes: Some(10 * 1024 * 1024 * 1024),
        ..Default::default()
    };
    let pre_fat = preflight_export_with_identities(&big_session, &src_vol, &dst_fat32, &dest_str, &[99], None, None);
    assert!(!pre_fat.can_proceed);
    assert_eq!(pre_fat.fat32_oversized_items.len(), 1);

    // 3. Insufficient free-space preflight block (logical sparse size + 64 MiB reserve).
    let dst_tight = VolumeIdentityInfo {
        volume_guid: Some(r"\\?\Volume{LOW}\".to_string()),
        filesystem: Some("NTFS".to_string()),
        free_bytes: Some(EXPORT_FREE_SPACE_RESERVE_BYTES + 4096), // less than 8192 + 64 MiB
        ..Default::default()
    };
    let pre_low = preflight_export_with_identities(&session, &src_vol, &dst_tight, &dest_str, &[25], None, None);
    assert!(!pre_low.can_proceed);

    // 4. Actual export with bad sector, sparse hole, and duplicate collision rename.
    let inner = SliceVolumeReader::new(&builder.volume, 512).unwrap();
    let mut fault_r = FaultInjectingReader::new(inner);
    fault_r.inject_media_fault((21 * 4096)..(21 * 4096 + 512));

    let res = run_export_with_reader(
        &session,
        &mut fault_r,
        &src_vol,
        &dst_diff_vol,
        &ExportFilesRequest {
            target_dir: dest_str.clone(),
            frns: vec![24, 25, 26],
            path_mode: ExportPathMode::Flatten,
            allow_same_volume: false,
        },
        2,
        &AtomicBool::new(false),
        None,
        None,
        |_| {},
    );
    assert_eq!(res.phase, RecoveryOpPhase::Completed);
    assert_eq!(res.succeeded_count, 3);
    assert_eq!(res.partial_count, 1);
    assert_eq!(res.total_bad_bytes, 512);
    // Original file untouched; recovered file saved with _1 suffix.
    assert_eq!(std::fs::read(&existing).unwrap(), b"EXISTING-USER-DATA");
    assert_eq!(std::fs::read(dest_dir.join("report_1.txt")).unwrap(), b"NEW-DATA!!");
    // Sparse file exported with zero hole + intact data cluster.
    let sparse_out = std::fs::read(dest_dir.join("hole.bin")).unwrap();
    assert_eq!(sparse_out.len(), 8192);
    assert!(sparse_out[..4096].iter().all(|&b| b == 0));
    assert!(sparse_out[4096..].iter().all(|&b| b == 0x33));
    // Partial bad-sector file preserved with 512B zeroed and rest intact.
    let partial_out = std::fs::read(dest_dir.join("partial.bin")).unwrap();
    assert_eq!(partial_out.len(), 4096);
    assert!(partial_out[..512].iter().all(|&b| b == 0));
    assert!(partial_out[512..].iter().all(|&b| b == 0x77));

    // 5. Same-volume export succeeds when allow_same_volume = true (creates report_2.txt).
    let res_same_ok = run_export_with_reader(
        &session,
        &mut scan_r,
        &src_vol,
        &src_vol,
        &ExportFilesRequest {
            target_dir: dest_str.clone(),
            frns: vec![24],
            path_mode: ExportPathMode::Flatten,
            allow_same_volume: true,
        },
        3,
        &AtomicBool::new(false),
        None,
        None,
        |_| {},
    );
    assert_eq!(res_same_ok.phase, RecoveryOpPhase::Completed);
    assert_eq!(std::fs::read(dest_dir.join("report_2.txt")).unwrap(), b"NEW-DATA!!");

    // 6. Cancelled export stops cleanly and creates zero leftover files.
    let cancel_dir = tmp.path().join("cancelled");
    std::fs::create_dir_all(&cancel_dir).unwrap();
    let cancel_flag = AtomicBool::new(true);
    let res_cancel = run_export_with_reader(
        &session,
        &mut scan_r,
        &src_vol,
        &dst_diff_vol,
        &ExportFilesRequest {
            target_dir: cancel_dir.to_string_lossy().into_owned(),
            frns: vec![24, 25],
            path_mode: ExportPathMode::Flatten,
            allow_same_volume: false,
        },
        4,
        &cancel_flag,
        None,
        None,
        |_| {},
    );
    assert!(res_cancel.cancelled);
    assert_eq!(res_cancel.succeeded_count, 0);
    assert_eq!(std::fs::read_dir(&cancel_dir).unwrap().count(), 0);
}

#[test]
fn multibyte_unicode_segment_caps_utf8_and_collision_suffix() {
    use super::export::{create_unique_export_file, ExportPathMode};
    use super::export_policy::{MAX_EXPORT_SEGMENT_UTF16_UNITS, MAX_EXPORT_SEGMENT_UTF8_BYTES};
    use super::ntfs::scanner::DeletedFileEntry;

    for raw in [
        "汉".repeat(120),
        "🚀".repeat(120),
        format!("{}.txt", "汉".repeat(100)),
        format!("{}.{}", "🚀".repeat(60), "中".repeat(20)),
    ] {
        let sanitized = sanitize_filename_segment(&raw);
        assert!(sanitized.encode_utf16().count() <= MAX_EXPORT_SEGMENT_UTF16_UNITS);
        assert!(sanitized.len() <= MAX_EXPORT_SEGMENT_UTF8_BYTES);
    }

    let tmp = tempfile::TempDir::new().unwrap();
    let root = tmp.path().join("export_root");
    std::fs::create_dir_all(&root).unwrap();
    let long_cjk = "汉".repeat(120);
    let entry = DeletedFileEntry {
        frn: 24,
        sequence_number: 1,
        file_size: 5,
        name: long_cjk.clone(),
        full_path: format!(r"\{long_cjk}"),
        extension: String::new(),
        created_ms: None,
        modified_ms: None,
        is_resident: true,
        is_sparse: false,
        encoding: DataEncoding::Plain,
        health: FileHealth::Good,
        overlap_ratio: None,
        fixup_degraded: false,
        orphaned: false,
        from_recycle_bin: false,
        is_recycle_metadata: false,
        is_system_meta: false,
        fragmentation_uncertain: false,
    };
    let (p1, mut f1) = create_unique_export_file(&root, &entry, ExportPathMode::Flatten).unwrap();
    std::io::Write::write_all(&mut f1, b"FIRST").unwrap();
    drop(f1);
    let (p2, mut f2) = create_unique_export_file(&root, &entry, ExportPathMode::Flatten).unwrap();
    std::io::Write::write_all(&mut f2, b"SECND").unwrap();
    drop(f2);

    assert_ne!(p1, p2);
    assert!(p1.file_name().unwrap().to_string_lossy().len() <= 250);
    assert!(p2.file_name().unwrap().to_string_lossy().len() <= 250);
    assert_eq!(std::fs::read(&p1).unwrap(), b"FIRST");
    assert_eq!(std::fs::read(&p2).unwrap(), b"SECND");
}

#[test]
fn macos_apfs_unassigned_and_nonchar_unicode_sanitization_and_fallback() {
    use super::export::{create_unique_export_file, ExportPathMode};
    use super::export_policy::{
        sanitize_ascii_fallback_segment, MAX_EXPORT_SEGMENT_UTF16_UNITS,
        MAX_EXPORT_SEGMENT_UTF8_BYTES,
    };
    use super::ntfs::scanner::DeletedFileEntry;

    // Exact CI minimal failing input from macOS APFS EILSEQ (os error 92).
    assert_eq!(sanitize_filename_segment("\u{2ee5e}"), "_");
    assert_eq!(
        sanitize_relative_export_path("\u{2ee5e}/sub/\u{2ee5e}.txt"),
        vec!["_", "sub", "_.txt"]
    );

    // Non-characters, C1 controls, and Bidi RLO override are neutralized.
    assert_eq!(sanitize_filename_segment("a\u{fffe}b\u{ffff}c\u{fdd0}d"), "a_b_c_d");
    assert_eq!(sanitize_filename_segment("a\u{0085}b"), "a_b");
    assert_eq!(sanitize_filename_segment("photo\u{202e}gpj.exe"), "photo_gpj.exe");

    // Legitimate BMP CJK and Plane 1 Emoji filenames stay intact.
    assert_eq!(sanitize_filename_segment("毕业论文_2026.docx"), "毕业论文_2026.docx");
    assert_eq!(sanitize_filename_segment("🚀报告.txt"), "🚀报告.txt");

    // Deterministic ASCII fallback for BMP/Plane 1 code points rejected by APFS Unicode 9.0.
    let fb = sanitize_ascii_fallback_segment("\u{0378}");
    assert_eq!(fb, "_u0378");
    assert!(fb.is_ascii());
    assert!(fb.encode_utf16().count() <= MAX_EXPORT_SEGMENT_UTF16_UNITS);
    assert!(fb.len() <= MAX_EXPORT_SEGMENT_UTF8_BYTES);

    // Export regression on the exact CI failing path inside TempDir (no overwrite, no escape).
    let tmp = tempfile::TempDir::new().unwrap();
    let root = tmp.path().join("export_root");
    std::fs::create_dir_all(&root).unwrap();
    let entry = DeletedFileEntry {
        frn: 24,
        sequence_number: 1,
        file_size: 5,
        name: "\u{2ee5e}".to_string(),
        full_path: "\u{2ee5e}".to_string(),
        extension: String::new(),
        created_ms: None,
        modified_ms: None,
        is_resident: true,
        is_sparse: false,
        encoding: DataEncoding::Plain,
        health: FileHealth::Good,
        overlap_ratio: None,
        fixup_degraded: false,
        orphaned: false,
        from_recycle_bin: false,
        is_recycle_metadata: false,
        is_system_meta: false,
        fragmentation_uncertain: false,
    };
    let (p1, mut f1) =
        create_unique_export_file(&root, &entry, ExportPathMode::PreserveStructure).unwrap();
    std::io::Write::write_all(&mut f1, b"FIRST").unwrap();
    drop(f1);
    let (p2, mut f2) =
        create_unique_export_file(&root, &entry, ExportPathMode::PreserveStructure).unwrap();
    std::io::Write::write_all(&mut f2, b"SECND").unwrap();
    drop(f2);

    assert!(p1.starts_with(&root));
    assert!(p2.starts_with(&root));
    assert_ne!(p1, p2);
    assert_eq!(std::fs::read(&p1).unwrap(), b"FIRST");
    assert_eq!(std::fs::read(&p2).unwrap(), b"SECND");
}

// ---------------------------------------------------------------------------
// Batch 4 / Phase 1B Tests: NTFS LZNT1 Decompression & exFAT Recovery Engine
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn build_compressed_non_resident_attr(
    compression_unit: u16,
    allocated_size: u64,
    real_size: u64,
    initialized_size: u64,
    highest_vcn: u64,
    runs: &[DataRun],
) -> Vec<u8> {
    let mut attr = build_non_resident_attr(
        ATTR_DATA,
        "",
        ATTR_FLAG_COMPRESSED,
        0,
        highest_vcn,
        allocated_size,
        real_size,
        initialized_size,
        runs,
    );
    // Offset 0x22 (34) stores compression_unit shift (commonly 4 => 16 clusters).
    attr[34..36].copy_from_slice(&compression_unit.to_le_bytes());
    attr
}

#[test]
fn lznt1_decoder_overlapping_rle_cross_chunk_and_safety_guards() {
    use super::ntfs::lznt1::{
        compress_lznt1_unit, decompress_lznt1_unit, validate_compression_unit, Lznt1Error,
    };

    // CU validation guards against OOM bombs.
    assert_eq!(validate_compression_unit(0, 4096).unwrap(), None);
    assert_eq!(validate_compression_unit(4, 4096).unwrap(), Some((16, 65_536)));
    assert!(matches!(
        validate_compression_unit(9, 4096),
        Err(Lznt1Error::UnsupportedCompressionUnit { .. })
    ));
    assert!(matches!(
        validate_compression_unit(8, 128 * 1024), // 256 * 128 KiB = 32 MiB > 16 MiB
        Err(Lznt1Error::UnsupportedCompressionUnit { .. })
    ));
    assert!(matches!(
        decompress_lznt1_unit(&[], 17 * 1024 * 1024),
        Err(Lznt1Error::UnsupportedCompressionUnit { .. })
    ));

    // Overlapping RLE (displacement == 1) across 4096-byte chunk boundary.
    let mut rle_plain = Vec::with_capacity(8192 + 123);
    rle_plain.extend(std::iter::repeat_n(b'Z', 5000));
    rle_plain.extend(b"BOUNDARY-PATTERN-".iter().copied().cycle().take(3315));
    let comp = compress_lznt1_unit(&rle_plain);
    let dec = decompress_lznt1_unit(&comp, 16_384).unwrap();
    assert_eq!(dec, rle_plain);

    // Exact cu_bytes followed by trailing 0x0000 terminator must succeed.
    let exact_plain = vec![0x42u8; 4096];
    let exact_comp = compress_lznt1_unit(&exact_plain);
    assert_eq!(decompress_lznt1_unit(&exact_comp, 4096).unwrap(), exact_plain);

    // Malformed streams must return CorruptedLznt1 without panicking.
    // 1. Bad signature bits (0x1000 instead of 0x3000).
    let bad_sig = [0x01u8, 0x10, 0xAA, 0xBB];
    assert!(matches!(
        decompress_lznt1_unit(&bad_sig, 4096),
        Err(Lznt1Error::CorruptedLznt1(_))
    ));
    // 2. Copy token displacement > current_chunk.len().
    // Header: compressed chunk len=4 (0xB003), tag=0x03 (bit0 lit, bit1 copy), lit='A', token disp=5 (0x5000).
    let bad_disp = [0x03u8, 0xB0, 0x02, b'A', 0x00, 0x50];
    assert!(matches!(
        decompress_lznt1_unit(&bad_disp, 4096),
        Err(Lznt1Error::CorruptedLznt1(_))
    ));
    // 3. Truncated chunk data.
    let trunc = [0x10u8, 0xB0, 0x01, 0x02];
    assert!(matches!(
        decompress_lznt1_unit(&trunc, 4096),
        Err(Lznt1Error::CorruptedLznt1(_))
    ));
}

#[test]
fn ntfs_lznt1_end_to_end_multi_cu_preview_vdl_and_bad_cu_isolation() {
    use super::export::{run_preview_with_reader, PreviewPayloadDto};
    use super::ntfs::lznt1::compress_lznt1_unit;

    // 4096 B/cluster, compression_unit = 2 (4 clusters = 16 KiB per CU).
    // CU 0: compressed (2 alloc + 2 sparse) — highly repetitive ASCII text.
    // CU 1: all-sparse (4 sparse) — zero filled without disk reads.
    // CU 2: full-allocated (4 alloc, no sparse) — stored raw uncompressed.
    // CU 3: corrupted LZNT1 (1 alloc + 3 sparse) — degrades only this CU.
    // RealSize = 65_536, ValidDataLength = 60_000 (tail [60_000..65_536] forced zero).
    let bpc = 4096usize;
    let cu_bytes = 4 * bpc; // 16_384
    let mut builder =
        NtfsImageBuilder::new(512, 8, 64, vec![DataRun { lcn: Some(2), cluster_count: 8 }]);

    let cu0_plain: Vec<u8> = b"LZNT1-TEST-LINE-0123456789ABCDEF\n"
        .iter()
        .copied()
        .cycle()
        .take(cu_bytes)
        .collect();
    let cu0_comp = compress_lznt1_unit(&cu0_plain);
    assert!(cu0_comp.len() <= 2 * bpc, "CU0 must fit in 2 clusters");
    let mut cu0_disk = vec![0u8; 2 * bpc];
    cu0_disk[..cu0_comp.len()].copy_from_slice(&cu0_comp);
    builder.write_cluster(20, &cu0_disk[..bpc]);
    builder.write_cluster(21, &cu0_disk[bpc..]);

    let cu2_raw: Vec<u8> = (0..cu_bytes).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
    for i in 0..4usize {
        builder.write_cluster(24 + i as u64, &cu2_raw[i * bpc..(i + 1) * bpc]);
    }

    // Corrupt CU 3 at LCN 30 with invalid chunk signature.
    let mut bad_cu = vec![0xFFu8; bpc];
    bad_cu[0] = 0x05;
    bad_cu[1] = 0x10;
    builder.write_cluster(30, &bad_cu);

    let runs = vec![
        // CU 0: 2 alloc + 2 sparse
        DataRun { lcn: Some(20), cluster_count: 2 },
        DataRun { lcn: None, cluster_count: 2 },
        // CU 1: 4 sparse
        DataRun { lcn: None, cluster_count: 4 },
        // CU 2: 4 alloc (uncompressed)
        DataRun { lcn: Some(24), cluster_count: 4 },
        // CU 3: 1 alloc (corrupt) + 3 sparse
        DataRun { lcn: Some(30), cluster_count: 1 },
        DataRun { lcn: None, cluster_count: 3 },
    ];
    let real_size = (4 * cu_bytes) as u64; // 65_536
    let vdl = 60_000u64;

    let rec = build_mft_record(
        1024,
        1,
        0,
        0,
        0,
        &[
            build_file_name(5, 5, "packed.log", 3, 0, 0, real_size),
            build_compressed_non_resident_attr(2, real_size, real_size, vdl, 15, &runs),
        ],
        false,
    );
    builder.write_mft_record(24, &rec);

    let mut scan_r = SliceVolumeReader::new(&builder.volume, 512).unwrap();
    let session =
        scan_ntfs_volume(&mut scan_r, &NtfsScanOptions::default(), &AtomicBool::new(false))
            .unwrap();
    let e = session.entries.iter().find(|x| x.frn == 24).unwrap();
    assert_eq!(e.encoding, DataEncoding::CompressedLznt1);

    // Full extraction verifies all 4 CUs + VDL tail zeroing + bad-CU isolation.
    let mut out = Vec::new();
    let rep =
        extract_file_to_writer(&session, &mut scan_r, e, &mut out, &AtomicBool::new(false))
            .unwrap();
    assert_eq!(rep.bytes_written, real_size);
    assert_eq!(&out[..cu_bytes], &cu0_plain[..]);
    assert!(out[cu_bytes..2 * cu_bytes].iter().all(|&b| b == 0));
    assert_eq!(&out[2 * cu_bytes..3 * cu_bytes], &cu2_raw[..]);
    // CU 3 valid part (60_000 - 49_152 = 10_848 bytes) degraded to zeros and counted in bad_bytes.
    let expected_cu3_bad = vdl - (3 * cu_bytes as u64);
    assert_eq!(rep.bad_bytes, expected_cu3_bad);
    assert!(out[3 * cu_bytes..].iter().all(|&b| b == 0));

    // Preview truncation: 4 KiB hex preview reads only CU 0 (never CU 2 or CU 3).
    let mut counting =
        CountingVolumeReader::new(SliceVolumeReader::new(&builder.volume, 512).unwrap());
    let prev = run_preview_with_reader(
        &session,
        &mut counting,
        e,
        PreviewMode::Hex,
        false,
        &AtomicBool::new(false),
    )
    .unwrap();
    assert!(matches!(prev.payload, PreviewPayloadDto::Hex { truncated: true, .. }));
    assert_eq!(prev.bytes_read, 4096);
    assert!(
        counting.bytes_read < 24 * 1024,
        "preview should only read MFT + CU0, got {} bytes",
        counting.bytes_read
    );
}

struct ExfatImageBuilder {
    bytes_per_sector: u32,
    bytes_per_cluster: u32,
    fat_offset_sectors: u32,
    cluster_heap_offset_sectors: u32,
    cluster_count: u32,
    volume: Vec<u8>,
}

impl ExfatImageBuilder {
    fn new(sector_shift: u8, cluster_shift: u8, cluster_count: u32) -> Self {
        let bytes_per_sector = 1u32 << sector_shift;
        let sectors_per_cluster = 1u32 << cluster_shift;
        let bytes_per_cluster = bytes_per_sector * sectors_per_cluster;
        let fat_offset_sectors = 24u32;
        let fat_bytes_needed = (cluster_count + 2) * 4;
        let fat_length_sectors = fat_bytes_needed.div_ceil(bytes_per_sector).max(1);
        let cluster_heap_offset_sectors = fat_offset_sectors + fat_length_sectors;
        let volume_length_sectors =
            u64::from(cluster_heap_offset_sectors) + u64::from(cluster_count) * u64::from(sectors_per_cluster);
        let mut volume = vec![0u8; (volume_length_sectors * u64::from(bytes_per_sector)) as usize];

        volume[3..11].copy_from_slice(b"EXFAT   ");
        volume[72..80].copy_from_slice(&volume_length_sectors.to_le_bytes());
        volume[80..84].copy_from_slice(&fat_offset_sectors.to_le_bytes());
        volume[84..88].copy_from_slice(&fat_length_sectors.to_le_bytes());
        volume[88..92].copy_from_slice(&cluster_heap_offset_sectors.to_le_bytes());
        volume[92..96].copy_from_slice(&cluster_count.to_le_bytes());
        volume[96..100].copy_from_slice(&2u32.to_le_bytes()); // root dir cluster = 2
        volume[100..104].copy_from_slice(&0xAABB_CCDDu32.to_le_bytes());
        volume[108] = sector_shift;
        volume[109] = cluster_shift;
        volume[110] = 1; // number_of_fats

        let mut b = Self {
            bytes_per_sector,
            bytes_per_cluster,
            fat_offset_sectors,
            cluster_heap_offset_sectors,
            cluster_count,
            volume,
        };
        // Media descriptor + EOC for reserved clusters 0, 1, and root dir cluster 2.
        b.set_fat(0, 0xFFFF_FFF8);
        b.set_fat(1, 0xFFFF_FFFF);
        b.set_fat(2, 0xFFFF_FFFF);
        b
    }

    fn set_fat(&mut self, cluster: u32, value: u32) {
        let off = (u64::from(self.fat_offset_sectors) * u64::from(self.bytes_per_sector)
            + u64::from(cluster) * 4) as usize;
        self.volume[off..off + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn cluster_off(&self, cluster: u32) -> usize {
        assert!(cluster >= 2 && cluster <= self.cluster_count + 1);
        (u64::from(self.cluster_heap_offset_sectors) * u64::from(self.bytes_per_sector)
            + u64::from(cluster - 2) * u64::from(self.bytes_per_cluster)) as usize
    }

    fn write_cluster(&mut self, cluster: u32, data: &[u8]) {
        let off = self.cluster_off(cluster);
        let copy_len = data.len().min(self.bytes_per_cluster as usize);
        self.volume[off..off + copy_len].copy_from_slice(&data[..copy_len]);
    }

    fn write_bitmap_cluster(&mut self, bitmap_cluster: u32, allocated_clusters: &[u32]) {
        let bitmap_len = (self.cluster_count as usize).div_ceil(8);
        let mut bm = vec![0u8; bitmap_len];
        for &c in allocated_clusters {
            let idx = (c - 2) as usize;
            bm[idx / 8] |= 1 << (idx % 8);
        }
        self.write_cluster(bitmap_cluster, &bm);
        self.set_fat(bitmap_cluster, 0xFFFF_FFFF);
    }

    fn make_bitmap_entry(bitmap_cluster: u32, bitmap_len: u64) -> [u8; 32] {
        let mut e = [0u8; 32];
        e[0] = 0x81;
        e[1] = 0; // primary bitmap
        e[20..24].copy_from_slice(&bitmap_cluster.to_le_bytes());
        e[24..32].copy_from_slice(&bitmap_len.to_le_bytes());
        e
    }

    #[allow(clippy::too_many_arguments)]
    fn make_entry_set(
        deleted: bool,
        name: &str,
        attrs: u16,
        no_fat_chain: bool,
        first_cluster: u32,
        valid_len: u64,
        data_len: u64,
        _legacy_checksum: u16,
    ) -> Vec<[u8; 32]> {
        let utf16: Vec<u16> = name.encode_utf16().collect();
        let name_entries = utf16.len().div_ceil(15).max(1);
        let secondary_count = (1 + name_entries) as u8;
        let mut out = Vec::with_capacity(1 + secondary_count as usize);

        let mut primary = [0u8; 32];
        primary[0] = if deleted { 0x05 } else { 0x85 };
        primary[1] = secondary_count;
        primary[4..6].copy_from_slice(&attrs.to_le_bytes());
        // Valid DOS timestamp: 2024-05-01 12:30:00 UTC (+08:00 => +32 * 15min => 0x80 | 32 = 0xA0)
        let dos_ts: u32 = ((2024 - 1980) << 25) | (5 << 21) | (1 << 16) | (12 << 11) | (30 << 5);
        primary[8..12].copy_from_slice(&dos_ts.to_le_bytes());
        primary[12..16].copy_from_slice(&dos_ts.to_le_bytes());
        primary[20] = 50; // +500ms
        primary[21] = 50;
        primary[22] = 0xA0; // UTC+8
        primary[23] = 0xA0;
        out.push(primary);

        let mut stream = [0u8; 32];
        stream[0] = if deleted { 0x40 } else { 0xC0 };
        stream[1] = if no_fat_chain { 0x03 } else { 0x01 };
        stream[3] = utf16.len() as u8;
        stream[8..16].copy_from_slice(&valid_len.to_le_bytes());
        stream[20..24].copy_from_slice(&first_cluster.to_le_bytes());
        stream[24..32].copy_from_slice(&data_len.to_le_bytes());
        out.push(stream);

        for chunk in utf16.chunks(15) {
            let mut ne = [0u8; 32];
            ne[0] = if deleted { 0x41 } else { 0xC1 };
            for (i, &u) in chunk.iter().enumerate() {
                ne[2 + i * 2..4 + i * 2].copy_from_slice(&u.to_le_bytes());
            }
            out.push(ne);
        }
        // Real exFAT spec checksum computed with bit 7 set (matches Windows delete behavior).
        let checksum = super::exfat::scanner::compute_exfat_entry_set_checksum(&out, true);
        out[0][2..4].copy_from_slice(&checksum.to_le_bytes());
        out
    }

    fn write_dir_entries(&mut self, cluster: u32, entries: &[[u8; 32]]) {
        let mut buf = vec![0u8; self.bytes_per_cluster as usize];
        for (i, e) in entries.iter().enumerate() {
            let s = i * 32;
            buf[s..s + 32].copy_from_slice(e);
        }
        self.write_cluster(cluster, &buf);
    }
}

#[test]
fn exfat_512b_and_4kn_full_recovery_matrix() {
    use super::exfat::bpb::ExfatBpb;
    use super::exfat::scanner::{
        exfat_timestamp_to_unix_ms, extract_exfat_file_to_writer_with_options, scan_exfat_volume,
        EXFAT_ATTR_DIRECTORY,
    };
    use super::export::{
        preflight_export_with_identities, run_export_with_reader, ExportFilesRequest,
        ExportPathMode, RecoveryOpPhase,
    };
    use super::win_volume::VolumeIdentityInfo;

    // Test both 512B (shift=9, cluster_shift=3 => 4 KiB) and 4Kn (shift=12, cluster_shift=0 => 4 KiB).
    for (sector_shift, sector_size) in [(9u8, 512u32), (12u8, 4096u32)] {
        let cluster_shift = 12u8 - sector_shift;
        let mut b = ExfatImageBuilder::new(sector_shift, cluster_shift, 40);
        // Bitmap at cluster 3; mark cluster 2 (root), 3 (bitmap), and 25 (conflict test) allocated.
        b.write_bitmap_cluster(3, &[2, 3, 25]);

        // Cluster 4: deleted NoFatChain=1 file with VDL < DataLength and 0xDEADBEEF tail.
        let mut c4 = vec![0u8; 4096];
        c4[..12].copy_from_slice(b"EXFAT-PLAIN!");
        for w in c4[100..4096].as_chunks_mut::<4>().0 {
            w.copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        }
        b.write_cluster(4, &c4);

        // Cluster 5: single-cluster NoFatChain=0 file (deterministic location).
        b.write_cluster(5, b"SINGLE-CLUSTER");

        // Clusters 6 -> 10: multi-cluster NoFatChain=0 with intact non-contiguous FAT chain.
        b.write_cluster(6, &vec![b'A'; 4096]);
        b.write_cluster(10, &vec![b'B'; 4096]);
        b.set_fat(6, 10);
        b.set_fat(10, 0xFFFF_FFFF);

        // Clusters 12, 13: multi-cluster NoFatChain=0 with wiped FAT chain (must be fragmentation_uncertain=true!).
        b.write_cluster(12, &vec![b'C'; 4096]);
        b.write_cluster(13, &vec![b'D'; 4096]);
        b.set_fat(12, 0);
        b.set_fat(13, 0);

        // Cluster 15: deleted directory containing a 0x85 "fake in-use" child file (cluster 16)
        // and a nested active subfolder (cluster 17) containing another 0x85 file (cluster 18).
        b.write_cluster(16, b"FAKE-IN-USE");
        b.write_cluster(18, b"DEEP-CHILD");
        let mut dir15 = Vec::new();
        dir15.extend(ExfatImageBuilder::make_entry_set(false, "fake_active.txt", 0x20, true, 16, 11, 11, 0x1005));
        dir15.extend(ExfatImageBuilder::make_entry_set(false, "sub", EXFAT_ATTR_DIRECTORY, true, 17, 4096, 4096, 0x1006));
        b.write_dir_entries(15, &dir15);
        let dir17 = ExfatImageBuilder::make_entry_set(false, "deep.txt", 0x20, true, 18, 10, 10, 0x1007);
        b.write_dir_entries(17, &dir17);

        // Cluster 20: FAT loop directory (20 -> 21 -> 20) must never hang!
        b.set_fat(20, 21);
        b.set_fat(21, 20);
        b.write_dir_entries(20, &ExfatImageBuilder::make_entry_set(true, "loopfile.txt", 0x20, true, 22, 4, 4, 0x1008));
        b.write_cluster(22, b"LOOP");

        // Cluster 25: overwritten file (bitmap marks cluster 25 allocated).
        b.write_cluster(25, b"OVERWRITTEN!");

        // Cluster 30: $RECYCLE.BIN directory with $I12345 (cluster 31) and $R12345 (cluster 32).
        let dollar_i = build_dollar_i_v2(r"E:\Docs\lost_note.txt", 9, FT_STD_MODIFIED);
        b.write_cluster(31, &dollar_i);
        b.write_cluster(32, b"RESTORED!");
        let mut rbin = Vec::new();
        rbin.extend(ExfatImageBuilder::make_entry_set(false, "$I12345", 0x20, true, 31, dollar_i.len() as u64, dollar_i.len() as u64, 0x2001));
        rbin.extend(ExfatImageBuilder::make_entry_set(true, "$R12345", 0x20, true, 32, 9, 9, 0x2002));
        b.write_dir_entries(30, &rbin);

        // Cluster 35: all-zero file for TRIM probe + 0-byte file (must never trigger TRIM).
        b.write_cluster(35, &vec![0u8; 4096]);

        // Root directory entries.
        let mut root_entries = vec![ExfatImageBuilder::make_bitmap_entry(3, 5)];
        root_entries.extend(ExfatImageBuilder::make_entry_set(true, "vdl.bin", 0x20, true, 4, 100, 4096, 0x1001));
        root_entries.extend(ExfatImageBuilder::make_entry_set(true, "single.txt", 0x20, false, 5, 14, 14, 0x1002));
        root_entries.extend(ExfatImageBuilder::make_entry_set(true, "chained.bin", 0x20, false, 6, 8192, 8192, 0x1003));
        root_entries.extend(ExfatImageBuilder::make_entry_set(true, "broken.bin", 0x20, false, 12, 8192, 8192, 0x1004));
        root_entries.extend(ExfatImageBuilder::make_entry_set(true, "OldFolder", EXFAT_ATTR_DIRECTORY, true, 15, 4096, 4096, 0x1009));
        root_entries.extend(ExfatImageBuilder::make_entry_set(true, "LoopDir", EXFAT_ATTR_DIRECTORY, false, 20, 8192, 8192, 0x100A));
        root_entries.extend(ExfatImageBuilder::make_entry_set(true, "clash.txt", 0x20, true, 25, 12, 12, 0x100B));
        root_entries.extend(ExfatImageBuilder::make_entry_set(false, "$RECYCLE.BIN", EXFAT_ATTR_DIRECTORY, true, 30, 4096, 4096, 0x2000));
        root_entries.extend(ExfatImageBuilder::make_entry_set(true, "zeroed.bin", 0x20, true, 35, 4096, 4096, 0x3001));
        root_entries.extend(ExfatImageBuilder::make_entry_set(true, "empty.txt", 0x20, true, 0, 0, 0, 0x3002));
        b.write_dir_entries(2, &root_entries);

        // BPB parse check.
        let bpb = ExfatBpb::parse(&b.volume[..512]).unwrap();
        assert_eq!(bpb.bytes_per_sector, sector_size);
        assert_eq!(bpb.bytes_per_cluster, 4096);

        // Timestamp check (UTC+8 => 2024-05-01 04:30:00.500Z).
        let dos_ts: u32 = ((2024 - 1980) << 25) | (5 << 21) | (1 << 16) | (12 << 11) | (30 << 5);
        assert!(exfat_timestamp_to_unix_ms(dos_ts, 50, 0xA0).unwrap() > 1_700_000_000_000);

        let mut reader = SliceVolumeReader::new(&b.volume, sector_size).unwrap();
        let opts = NtfsScanOptions {
            probe_ssd_trim: true,
            ..Default::default()
        };
        let session = scan_exfat_volume(&mut reader, &opts, &AtomicBool::new(false)).unwrap();
        assert!(session.stats.bitmap_used);

        // vdl.bin: Good, fragmentation_uncertain=false, tail zeroed (no 0xDEADBEEF).
        let vdl_e = session.entries.iter().find(|e| e.name == "vdl.bin").unwrap();
        assert_eq!(vdl_e.health, FileHealth::Good);
        assert!(!vdl_e.fragmentation_uncertain);
        let mut vdl_out = Vec::new();
        extract_exfat_file_to_writer_with_options(&session, &mut reader, vdl_e, &mut vdl_out, &AtomicBool::new(false), None, |_| {}).unwrap();
        assert_eq!(&vdl_out[..12], b"EXFAT-PLAIN!");
        assert!(vdl_out[100..].iter().all(|&x| x == 0));

        // single.txt: NoFatChain=0 but single cluster => deterministic Good.
        let single_e = session.entries.iter().find(|e| e.name == "single.txt").unwrap();
        assert_eq!(single_e.health, FileHealth::Good);
        assert!(!single_e.fragmentation_uncertain);

        // chained.bin: intact non-contiguous FAT chain 6 -> 10.
        let chained_e = session.entries.iter().find(|e| e.name == "chained.bin").unwrap();
        assert_eq!(chained_e.health, FileHealth::Good);
        assert!(!chained_e.fragmentation_uncertain);
        let mut chained_out = Vec::new();
        extract_exfat_file_to_writer_with_options(&session, &mut reader, chained_e, &mut chained_out, &AtomicBool::new(false), None, |_| {}).unwrap();
        assert!(chained_out[..4096].iter().all(|&x| x == b'A'));
        assert!(chained_out[4096..].iter().all(|&x| x == b'B'));

        // broken.bin: multi-cluster FAT chain wiped => fragmentation_uncertain=true, NEVER Good.
        let broken_e = session.entries.iter().find(|e| e.name == "broken.bin").unwrap();
        assert!(broken_e.fragmentation_uncertain);
        assert_ne!(broken_e.health, FileHealth::Good);
        assert_eq!(broken_e.health, FileHealth::Partial);

        // Deleted folder recursion caught BOTH 0x85 fake in-use children.
        assert!(session.entries.iter().any(|e| e.name == "fake_active.txt"));
        assert!(session.entries.iter().any(|e| e.name == "deep.txt"));
        // LoopDir terminated cleanly and yielded loopfile.txt.
        assert!(session.entries.iter().any(|e| e.name == "loopfile.txt"));
        // Bitmap conflict flagged clash.txt as Overwritten.
        let clash_e = session.entries.iter().find(|e| e.name == "clash.txt").unwrap();
        assert_eq!(clash_e.health, FileHealth::Overwritten);

        // $RECYCLE.BIN restored lost_note.txt; $I12345 is hidden by default query.
        let rb_e = session.entries.iter().find(|e| e.name == "lost_note.txt").unwrap();
        assert!(rb_e.from_recycle_bin);
        assert_eq!(rb_e.full_path, r"E:\Docs\lost_note.txt");
        let page = session.query_entries(&RecoveryQuery::default());
        assert!(!page.items.iter().any(|e| e.name == "$I12345"));

        // TRIM probe flags zeroed.bin but NEVER empty.txt.
        let zeroed_e = session.entries.iter().find(|e| e.name == "zeroed.bin").unwrap();
        assert_eq!(zeroed_e.health, FileHealth::SuspectedTrimmed);
        let empty_e = session.entries.iter().find(|e| e.name == "empty.txt").unwrap();
        assert_ne!(empty_e.health, FileHealth::SuspectedTrimmed);

        // Preflight reports all_resident == false for exFAT + warns on fragmentation_uncertain.
        let tmp = tempfile::TempDir::new().unwrap();
        let dest = tmp.path().join("exfat_out");
        std::fs::create_dir_all(&dest).unwrap();
        let src_vol = VolumeIdentityInfo {
            volume_guid: Some(r"\\?\Volume{EXFAT_SRC}\".to_string()),
            filesystem: Some("exFAT".to_string()),
            ..Default::default()
        };
        let dst_vol = VolumeIdentityInfo {
            volume_guid: Some(r"\\?\Volume{EXFAT_DST}\".to_string()),
            filesystem: Some("NTFS".to_string()),
            free_bytes: Some(1024 * 1024 * 1024),
            ..Default::default()
        };
        let pre = preflight_export_with_identities(
            &session,
            &src_vol,
            &dst_vol,
            &dest.to_string_lossy(),
            &[single_e.frn, broken_e.frn],
            None,
            None,
        );
        assert!(!pre.all_resident);
        assert!(pre.warnings.iter().any(|w| w.contains("碎片不确定")));

        // Bad-sector fallback during TempDir export.
        let mut fault_r = FaultInjectingReader::new(SliceVolumeReader::new(&b.volume, sector_size).unwrap());
        let bad_off = b.cluster_off(6) as u64;
        fault_r.inject_media_fault(bad_off..bad_off + u64::from(sector_size));
        let exp_res = run_export_with_reader(
            &session,
            &mut fault_r,
            &src_vol,
            &dst_vol,
            &ExportFilesRequest {
                target_dir: dest.to_string_lossy().into_owned(),
                frns: vec![chained_e.frn],
                path_mode: ExportPathMode::Flatten,
                allow_same_volume: false,
            },
            1,
            &AtomicBool::new(false),
            None,
            None,
            |_| {},
        );
        assert_eq!(exp_res.phase, RecoveryOpPhase::Completed);
        assert_eq!(exp_res.succeeded_count, 1);
        assert_eq!(exp_res.total_bad_bytes, u64::from(sector_size));

        // Slot reuse guard: flip vdl.bin primary type 0x05 -> 0x85 => RecordReused.
        let mut reused_vol = b.volume.clone();
        let vdl_slot_off = session.locators[&vdl_e.frn].entry_disk_offset as usize;
        reused_vol[vdl_slot_off] = 0x85;
        let mut reused_r = SliceVolumeReader::new(&reused_vol, sector_size).unwrap();
        let reused_err = extract_exfat_file_to_writer_with_options(
            &session,
            &mut reused_r,
            vdl_e,
            &mut Vec::new(),
            &AtomicBool::new(false),
            None,
            |_| {},
        )
        .unwrap_err();
        assert!(matches!(reused_err, ExtractError::RecordReused { now_in_use: true, .. }));
    }
}

#[test]
fn exfat_deleted_dir_cluster_reused_by_live_dir_not_hijacked() {
    use super::exfat::scanner::{
        extract_exfat_file_to_writer_with_options, parse_exfat_dir_entries, scan_exfat_volume,
        EXFAT_ATTR_DIRECTORY,
    };

    // 512 B/sector, 4 KiB/cluster, 40 clusters.
    let mut b = ExfatImageBuilder::new(9, 3, 40);
    // Mark root (2), bitmap (3), reused $RECYCLE.BIN (10, 11), LiveDir (26) as allocated.
    b.write_bitmap_cluster(3, &[2, 3, 10, 11, 26]);

    // Cluster 10: originally deleted `CameraRoll`, now REUSED by active `$RECYCLE.BIN`.
    b.write_cluster(12, b"DESKTOP-INI-LIVE");
    b.write_cluster(13, b"LIVE-META-DATA");
    let mut dir10 = Vec::new();
    dir10.extend(ExfatImageBuilder::make_entry_set(
        false, "desktop.ini", 0x20, true, 12, 16, 16, 0,
    ));
    dir10.extend(ExfatImageBuilder::make_entry_set(
        false, "S-1-5-21-999", EXFAT_ATTR_DIRECTORY, true, 11, 4096, 4096, 0,
    ));
    b.write_dir_entries(10, &dir10);
    b.set_fat(10, 0xFFFF_FFFF);

    let dir11 = ExfatImageBuilder::make_entry_set(
        false, "live_meta.txt", 0x20, true, 13, 14, 14, 0,
    );
    b.write_dir_entries(11, &dir11);
    b.set_fat(11, 0xFFFF_FFFF);

    // Cluster 20: genuinely deleted `IntactDeleted` (NOT reused) containing 0x85 `photo.bin`.
    let photo_payload = b"INTACT-PHOTO-DATA";
    b.write_cluster(21, photo_payload);
    let dir20 = ExfatImageBuilder::make_entry_set(
        false, "photo.bin", 0x20, true, 21, photo_payload.len() as u64, photo_payload.len() as u64, 0,
    );
    b.write_dir_entries(20, &dir20);

    // Partial reuse: deleted `PartialReuse` spans clusters 25..=26 (NoFatChain=true),
    // cluster 25 is still unallocated (holds `kept.txt`), cluster 26 is reused by active `LiveDir`.
    b.write_cluster(27, b"KEPT-CHILD");
    b.write_cluster(28, b"SECRET-LIVE");
    let dir25 = ExfatImageBuilder::make_entry_set(false, "kept.txt", 0x20, true, 27, 10, 10, 0);
    b.write_dir_entries(25, &dir25);
    let dir26 = ExfatImageBuilder::make_entry_set(false, "secret_live.txt", 0x20, true, 28, 11, 11, 0);
    b.write_dir_entries(26, &dir26);
    b.set_fat(26, 0xFFFF_FFFF);

    // Root directory: deliberately place deleted `CameraRoll (0x05)` BEFORE active `$RECYCLE.BIN (0x85)`.
    let mut root_entries = vec![ExfatImageBuilder::make_bitmap_entry(3, 5)];
    root_entries.extend(ExfatImageBuilder::make_entry_set(
        true, "CameraRoll", EXFAT_ATTR_DIRECTORY, true, 10, 4096, 4096, 0,
    ));
    root_entries.extend(ExfatImageBuilder::make_entry_set(
        false, "$RECYCLE.BIN", EXFAT_ATTR_DIRECTORY, true, 10, 4096, 4096, 0,
    ));
    root_entries.extend(ExfatImageBuilder::make_entry_set(
        true, "IntactDeleted", EXFAT_ATTR_DIRECTORY, true, 20, 4096, 4096, 0,
    ));
    root_entries.extend(ExfatImageBuilder::make_entry_set(
        true, "PartialReuse", EXFAT_ATTR_DIRECTORY, true, 25, 8192, 8192, 0,
    ));
    root_entries.extend(ExfatImageBuilder::make_entry_set(
        false, "LiveDir", EXFAT_ATTR_DIRECTORY, true, 26, 4096, 4096, 0,
    ));
    b.write_dir_entries(2, &root_entries);

    let mut reader = SliceVolumeReader::new(&b.volume, 512).unwrap();
    let session =
        scan_exfat_volume(&mut reader, &NtfsScanOptions::default(), &AtomicBool::new(false))
            .unwrap();

    // Must NOT hijack any active file from `$RECYCLE.BIN`, `S-1-5-21-999`, or `LiveDir`.
    for forbidden in ["desktop.ini", "live_meta.txt", "secret_live.txt"] {
        assert!(
            !session.entries.iter().any(|e| e.name.eq_ignore_ascii_case(forbidden)),
            "live file {forbidden} must not be hijacked as deleted: {:?}",
            session.entries.iter().map(|e| &e.full_path).collect::<Vec<_>>()
        );
    }
    assert!(
        !session.entries.iter().any(|e| e.full_path.to_lowercase().contains("cameraroll")),
        "deleted CameraRoll must not steal reused cluster entries"
    );

    // IntactDeleted\photo.bin (0x85 fake in-use inside non-reused deleted dir) MUST recover 100%.
    let photo_e = session
        .entries
        .iter()
        .find(|e| e.full_path == r"\IntactDeleted\photo.bin")
        .expect("IntactDeleted\\photo.bin must be recovered");
    let mut out = Vec::new();
    extract_exfat_file_to_writer_with_options(
        &session,
        &mut reader,
        photo_e,
        &mut out,
        &AtomicBool::new(false),
        None,
        |_| {},
    )
    .unwrap();
    assert_eq!(out, photo_payload);

    // PartialReuse\kept.txt on non-reused cluster 25 MUST still recover.
    assert!(
        session.entries.iter().any(|e| e.full_path == r"\PartialReuse\kept.txt"),
        "non-reused cluster 25 inside PartialReuse must still be recovered"
    );

    // Structurally valid deleted entries are accepted even when SetChecksum drifted during
    // teardown; structurally invalid entries (e.g. bad secondary type or NUL in filename) are rejected.
    let valid_del: Vec<u8> = ExfatImageBuilder::make_entry_set(true, "win_del.txt", 0x20, true, 5, 1, 1, 0)
        .into_iter()
        .flatten()
        .collect();
    assert_eq!(parse_exfat_dir_entries(&valid_del).len(), 1);
    let mut drifted_del = valid_del.clone();
    drifted_del[2] ^= 0xFF;
    assert_eq!(parse_exfat_dir_entries(&drifted_del).len(), 1);
    let mut bad_secondary = valid_del.clone();
    bad_secondary[32] = 0x01; // invalid secondary entry type
    assert!(parse_exfat_dir_entries(&bad_secondary).is_empty());
    let mut nul_name = valid_del;
    nul_name[66] = 0; // NUL code unit in filename
    nul_name[67] = 0;
    assert!(parse_exfat_dir_entries(&nul_name).is_empty());
}

#[test]
fn exfat_duplicate_deleted_dir_names_nested_fat_cleared_and_vdl_zero() {
    use super::exfat::scanner::{
        extract_exfat_file_to_writer_with_options, scan_exfat_volume, EXFAT_ATTR_DIRECTORY,
    };

    // Reproduces real Windows `exfat.sys` R: VHDX layout:
    // - Root contains deleted `CameraRoll` #1 sharing cluster 10 with active `$RECYCLE.BIN` (`desktop.ini`).
    // - Root contains deleted `CameraRoll` #2 on independent cluster 15 (NoFatChain=0, FAT[15]=0, VDL=0,
    //   drifted SetChecksum) -> nested deleted `Trip2026` on cluster 16 (NoFatChain=0, FAT[16]=0, VDL=0)
    //   -> deleted `readme.txt` (cluster 17) & `photo.bin` (cluster 18).
    let mut b = ExfatImageBuilder::new(9, 3, 40);
    b.write_bitmap_cluster(3, &[2, 3, 10]);

    // Cluster 10: active `$RECYCLE.BIN` reusing `CameraRoll` #1's freed cluster.
    b.write_cluster(12, b"DESKTOP-INI-ACTIVE");
    b.write_dir_entries(
        10,
        &ExfatImageBuilder::make_entry_set(false, "desktop.ini", 0x20, true, 12, 18, 18, 0),
    );
    b.set_fat(10, 0xFFFF_FFFF);

    // Cluster 15: `CameraRoll` #2 (FAT cleared to 0) containing deleted `Trip2026` (NoFatChain=0, VDL=0).
    let mut trip_set = ExfatImageBuilder::make_entry_set(
        true,
        "Trip2026",
        EXFAT_ATTR_DIRECTORY,
        false,
        16,
        0,
        4096,
        0,
    );
    // Simulate metadata drift during teardown without recomputing SetChecksum.
    trip_set[0][2] ^= 0x5A;
    b.write_dir_entries(15, &trip_set);
    b.set_fat(15, 0);

    // Cluster 16: `Trip2026` (FAT cleared to 0) containing deleted `readme.txt` & `photo.bin`,
    // with a zeroed 32-byte gap slot between them.
    let readme_payload = b"TRIP-README-2026";
    let photo_payload = b"TRIP-PHOTO-BINARY";
    b.write_cluster(17, readme_payload);
    b.write_cluster(18, photo_payload);
    let mut dir16 = Vec::new();
    dir16.extend(ExfatImageBuilder::make_entry_set(
        true,
        "readme.txt",
        0x20,
        true,
        17,
        readme_payload.len() as u64,
        readme_payload.len() as u64,
        0,
    ));
    dir16.push([0u8; 32]); // cleared slot between entries
    dir16.extend(ExfatImageBuilder::make_entry_set(
        true,
        "photo.bin",
        0x20,
        true,
        18,
        photo_payload.len() as u64,
        photo_payload.len() as u64,
        0,
    ));
    b.write_dir_entries(16, &dir16);
    b.set_fat(16, 0);

    // Root entries: CameraRoll #1 (reused cluster 10) -> $RECYCLE.BIN (active cluster 10) ->
    // CameraRoll #2 (independent cluster 15, NoFatChain=0, VDL=0, drifted SetChecksum).
    let mut cam2_set = ExfatImageBuilder::make_entry_set(
        true,
        "CameraRoll",
        EXFAT_ATTR_DIRECTORY,
        false,
        15,
        0,
        4096,
        0,
    );
    cam2_set[0][2] ^= 0xA5;
    let mut root_entries = vec![ExfatImageBuilder::make_bitmap_entry(3, 5)];
    root_entries.extend(ExfatImageBuilder::make_entry_set(
        true,
        "CameraRoll",
        EXFAT_ATTR_DIRECTORY,
        false,
        10,
        0,
        4096,
        0,
    ));
    root_entries.extend(ExfatImageBuilder::make_entry_set(
        false,
        "$RECYCLE.BIN",
        EXFAT_ATTR_DIRECTORY,
        true,
        10,
        4096,
        4096,
        0,
    ));
    root_entries.extend(cam2_set);
    b.write_dir_entries(2, &root_entries);

    let mut reader = SliceVolumeReader::new(&b.volume, 512).unwrap();
    let session =
        scan_exfat_volume(&mut reader, &NtfsScanOptions::default(), &AtomicBool::new(false))
            .unwrap();

    // Must NEVER hijack `$RECYCLE.BIN\desktop.ini`.
    assert!(
        !session
            .entries
            .iter()
            .any(|e| e.name.eq_ignore_ascii_case("desktop.ini")),
        "active desktop.ini must never be hijacked: {:?}",
        session.entries.iter().map(|e| &e.full_path).collect::<Vec<_>>()
    );

    // Both nested deleted files under the second `CameraRoll\Trip2026` must be recovered intact.
    for (expected_path, expected_data) in [
        (r"\CameraRoll\Trip2026\readme.txt", readme_payload.as_slice()),
        (r"\CameraRoll\Trip2026\photo.bin", photo_payload.as_slice()),
    ] {
        let entry = session
            .entries
            .iter()
            .find(|e| e.full_path == expected_path)
            .unwrap_or_else(|| {
                panic!(
                    "expected {expected_path} to be recovered, got {:?}",
                    session.entries.iter().map(|e| &e.full_path).collect::<Vec<_>>()
                )
            });
        let mut out = Vec::new();
        extract_exfat_file_to_writer_with_options(
            &session,
            &mut reader,
            entry,
            &mut out,
            &AtomicBool::new(false),
            None,
            |_| {},
        )
        .unwrap();
        assert_eq!(out, expected_data);
    }
}

// =========================================================================
// Recovery Batch 5: Cross-Platform RemoteVolumeClient <-> Worker Loop Tests
// =========================================================================

type DuplexChannel =
    std::sync::Arc<(std::sync::Mutex<(std::collections::VecDeque<u8>, bool)>, std::sync::Condvar)>;

struct DuplexHalf {
    rx: DuplexChannel,
    tx: DuplexChannel,
}

impl std::io::Read for DuplexHalf {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let (lock, cvar) = &*self.rx;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        while guard.0.is_empty() && !guard.1 {
            guard = cvar.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
        if guard.0.is_empty() {
            return Ok(0);
        }
        let n = buf.len().min(guard.0.len());
        for slot in &mut buf[..n] {
            *slot = guard.0.pop_front().unwrap();
        }
        Ok(n)
    }
}

impl std::io::Write for DuplexHalf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let (lock, cvar) = &*self.tx;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        if guard.1 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "peer closed",
            ));
        }
        guard.0.extend(buf);
        cvar.notify_all();
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Drop for DuplexHalf {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.tx;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.1 = true;
        cvar.notify_all();
    }
}

fn memory_duplex_pair() -> (DuplexHalf, DuplexHalf) {
    let a = std::sync::Arc::new((
        std::sync::Mutex::new((std::collections::VecDeque::new(), false)),
        std::sync::Condvar::new(),
    ));
    let b = std::sync::Arc::new((
        std::sync::Mutex::new((std::collections::VecDeque::new(), false)),
        std::sync::Condvar::new(),
    ));
    (
        DuplexHalf {
            rx: std::sync::Arc::clone(&a),
            tx: std::sync::Arc::clone(&b),
        },
        DuplexHalf { rx: b, tx: a },
    )
}

struct TrackingVolume<R> {
    inner: R,
    live_bitmap: Option<VolumeBitmapView>,
    close_count: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl<R: crate::recovery::reader::VolumeReader> crate::recovery::reader::VolumeReader
    for TrackingVolume<R>
{
    fn volume_size(&self) -> u64 {
        self.inner.volume_size()
    }

    fn sector_size(&self) -> u32 {
        self.inner.sector_size()
    }

    fn read_at(
        &mut self,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, crate::recovery::reader::ReadFault> {
        self.inner.read_at(offset, buf)
    }
}

impl<R: crate::recovery::reader::VolumeReader>
    crate::recovery::worker_protocol::WorkerVolumeHandle for TrackingVolume<R>
{
    fn query_live_volume_bitmap(&mut self) -> Option<VolumeBitmapView> {
        self.live_bitmap.clone()
    }
}

impl<R> Drop for TrackingVolume<R> {
    fn drop(&mut self) {
        self.close_count
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

struct ImageMockOpener {
    data: std::sync::Arc<Vec<u8>>,
    sector_size: u32,
    live_bitmap: Option<VolumeBitmapView>,
    media_faults: Vec<std::ops::Range<u64>>,
    disconnect_at: Option<u64>,
    access_denied: bool,
    open_count: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    close_count: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl crate::recovery::worker_protocol::WorkerVolumeOpener for ImageMockOpener {
    type Volume = TrackingVolume<FaultInjectingReader<SliceVolumeReader<'static>>>;

    fn open_volume(
        &mut self,
        drive_letter: char,
        _cancel_flag: std::sync::Arc<AtomicBool>,
    ) -> Result<Self::Volume, crate::recovery::worker_protocol::WorkerOpenError> {
        if self.access_denied {
            return Err(
                crate::recovery::worker_protocol::WorkerOpenError::AccessDenied(format!(
                    "只读打开卷 {drive_letter}: 需要管理员权限。"
                )),
            );
        }
        self.open_count
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        // SAFETY-free leak avoided by cloning only inside test scope via Box::leak on tiny image.
        let leaked: &'static [u8] = Box::leak(self.data.as_ref().clone().into_boxed_slice());
        let slice_reader = SliceVolumeReader::new(leaked, self.sector_size).unwrap();
        let mut faulty = FaultInjectingReader::new(slice_reader);
        for r in &self.media_faults {
            faulty.inject_media_fault(r.clone());
        }
        if let Some(off) = self.disconnect_at {
            faulty.inject_disconnect_at(off);
        }
        Ok(TrackingVolume {
            inner: faulty,
            live_bitmap: self.live_bitmap.clone(),
            close_count: std::sync::Arc::clone(&self.close_count),
        })
    }
}

#[test]
fn remote_worker_proxy_ntfs_lznt1_4kn_and_exfat_e2e_scan_preview_export() {
    use sha2::{Digest, Sha256};
    use tempfile::TempDir;
    use super::exfat::scanner::{scan_exfat_volume_with_progress, EXFAT_ATTR_DIRECTORY};
    use super::export::{
        run_export_with_reader, run_preview_with_reader, ExportFilesRequest, ExportPathMode,
        RecoveryOpPhase, RecoverySessionBackend,
    };
    use super::ntfs::lznt1::compress_lznt1_unit;
    use super::ntfs::scanner::scan_ntfs_volume_with_progress;
    use super::win_volume::VolumeIdentityInfo;
    use super::worker_protocol::{serve_worker_loop, RemoteVolumeClient, RemoteVolumeReader};
    use super::RecoveryEngineSession;

    // 1) NTFS 4Kn volume with plain + LZNT1 compressed deleted files + live bitmap.
    // Clusters 1..=16 hold MFT (64 records of 1024 B = 64 KiB = 16 clusters of 4096 B).
    let mut ntfs = NtfsImageBuilder::new(
        4096,
        1,
        64,
        vec![DataRun {
            lcn: Some(1),
            cluster_count: 16,
        }],
    );
    let plain_data = b"PROXY-NTFS-PLAIN-PAYLOAD-4KN".to_vec();
    let lznt_plain = b"REPO_SLIM_LZNT1_PROXY_BLOCK_".repeat(300);
    let lznt_comp = compress_lznt1_unit(&lznt_plain);
    let comp_clusters = lznt_comp.len().div_ceil(4096) as u64;
    let cu_runs = vec![
        DataRun {
            lcn: Some(40),
            cluster_count: comp_clusters,
        },
        DataRun {
            lcn: None,
            cluster_count: 16 - comp_clusters,
        },
    ];
    ntfs.write_cluster(40, &lznt_comp);
    let plain_rec = build_mft_record(
        1024,
        2,
        0,
        0,
        0,
        &[
            build_std_info(0, 0, 0x20),
            build_file_name(5, 5, "plain.txt", 3, 0, 0, plain_data.len() as u64),
            build_resident_attr(ATTR_DATA, "", 0, &plain_data),
        ],
        false,
    );
    ntfs.write_mft_record(24, &plain_rec);

    let lznt_rec = build_mft_record(
        1024,
        3,
        0,
        0,
        0,
        &[
            build_std_info(0, 0, 0x20),
            build_file_name(5, 5, "comp.txt", 3, 0, 0, lznt_plain.len() as u64),
            build_compressed_non_resident_attr(
                4,
                comp_clusters * 4096,
                lznt_plain.len() as u64,
                lznt_plain.len() as u64,
                15,
                &cu_runs,
            ),
        ],
        false,
    );
    ntfs.write_mft_record(25, &lznt_rec);

    let opens = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let closes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (client_stream, server_stream) = memory_duplex_pair();
    let cancel_worker = std::sync::Arc::new(AtomicBool::new(false));
    let bm = VolumeBitmapView::from_bytes(vec![0u8; 8], 64).unwrap();
    let mut opener = ImageMockOpener {
        data: std::sync::Arc::new(ntfs.volume),
        sector_size: 4096,
        live_bitmap: Some(bm),
        media_faults: Vec::new(),
        disconnect_at: None,
        access_denied: false,
        open_count: std::sync::Arc::clone(&opens),
        close_count: std::sync::Arc::clone(&closes),
    };
    let srv_cancel = std::sync::Arc::clone(&cancel_worker);
    let server = std::thread::spawn(move || {
        let mut s = server_stream;
        serve_worker_loop(&mut s, &mut opener, srv_cancel)
    });

    let mut client = RemoteVolumeClient::new(client_stream);
    client.ping().unwrap();

    // Scan via RemoteVolumeReader.
    let session = {
        let mut remote =
            RemoteVolumeReader::open(&mut client, 'E', std::sync::Arc::new(AtomicBool::new(false)))
                .unwrap();
        let live_bm = remote.query_volume_bitmap().unwrap();
        assert!(live_bm.is_some());
        let opts = NtfsScanOptions {
            external_bitmap: live_bm,
            probe_ssd_trim: false,
            ..Default::default()
        };
        let s = scan_ntfs_volume_with_progress(
            &mut remote,
            &opts,
            &AtomicBool::new(false),
            |_| {},
        )
        .unwrap();
        RecoveryEngineSession::Ntfs(s)
    };
    assert_eq!(
        opens.load(std::sync::atomic::Ordering::SeqCst),
        closes.load(std::sync::atomic::Ordering::SeqCst)
    );

    // Preview + export via RemoteVolumeReader into TempDir.
    let tmp = TempDir::new().unwrap();
    let target_dir = tmp.path().join("ntfs_out");
    std::fs::create_dir_all(&target_dir).unwrap();
    let plain_entry = session
        .entries()
        .iter()
        .find(|e| e.name == "plain.txt")
        .unwrap()
        .clone();
    let comp_entry = session
        .entries()
        .iter()
        .find(|e| e.name == "comp.txt")
        .unwrap()
        .clone();

    let preview = {
        let mut remote =
            RemoteVolumeReader::open(&mut client, 'E', std::sync::Arc::new(AtomicBool::new(false)))
                .unwrap();
        run_preview_with_reader(
            &session,
            &mut remote,
            &plain_entry,
            PreviewMode::Text,
            false,
            &AtomicBool::new(false),
        )
        .unwrap()
    };
    match preview.payload {
        super::export::PreviewPayloadDto::Text { text, .. } => {
            assert_eq!(text.as_bytes(), plain_data.as_slice());
        }
        other => panic!("expected text preview, got {other:?}"),
    }

    let export_res = {
        let mut remote =
            RemoteVolumeReader::open(&mut client, 'E', std::sync::Arc::new(AtomicBool::new(false)))
                .unwrap();
        run_export_with_reader(
            &session,
            &mut remote,
            &VolumeIdentityInfo {
                drive_letter: Some("E:".to_string()),
                ..Default::default()
            },
            &VolumeIdentityInfo {
                drive_letter: Some("Z:".to_string()),
                filesystem: Some("NTFS".to_string()),
                free_bytes: Some(1024 * 1024 * 1024),
                total_bytes: Some(2 * 1024 * 1024 * 1024),
                ..Default::default()
            },
            &ExportFilesRequest {
                target_dir: target_dir.to_string_lossy().into_owned(),
                frns: vec![plain_entry.frn, comp_entry.frn],
                path_mode: ExportPathMode::Flatten,
                allow_same_volume: false,
            },
            1,
            &AtomicBool::new(false),
            None,
            None,
            |_| {},
        )
    };
    assert_eq!(export_res.phase, RecoveryOpPhase::Completed);
    assert_eq!(export_res.succeeded_count, 2);
    for rec in &export_res.exported_items {
        let bytes = std::fs::read(&rec.saved_path).unwrap();
        let expected = if rec.name == "plain.txt" {
            plain_data.as_slice()
        } else {
            lznt_plain.as_slice()
        };
        assert_eq!(Sha256::digest(&bytes), Sha256::digest(expected));
    }
    assert_eq!(
        opens.load(std::sync::atomic::Ordering::SeqCst),
        closes.load(std::sync::atomic::Ordering::SeqCst)
    );
    client.shutdown().unwrap();
    server.join().unwrap().unwrap();

    // 2) exFAT volume end-to-end through the same binary worker protocol.
    let mut exfat = ExfatImageBuilder::new(9, 3, 24);
    exfat.write_bitmap_cluster(3, &[2, 3]);
    let exfat_payload = b"PROXY-EXFAT-END-TO-END-CONTENT";
    exfat.write_cluster(8, exfat_payload);
    let mut root_set = vec![ExfatImageBuilder::make_bitmap_entry(3, 3)];
    root_set.extend(ExfatImageBuilder::make_entry_set(
        true,
        "notes.txt",
        0x20,
        true,
        8,
        exfat_payload.len() as u64,
        exfat_payload.len() as u64,
        0,
    ));
    root_set.extend(ExfatImageBuilder::make_entry_set(
        false,
        "KeepDir",
        EXFAT_ATTR_DIRECTORY,
        true,
        10,
        4096,
        4096,
        0,
    ));
    exfat.write_dir_entries(2, &root_set);

    let opens2 = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let closes2 = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (cs2, ss2) = memory_duplex_pair();
    let mut opener2 = ImageMockOpener {
        data: std::sync::Arc::new(exfat.volume),
        sector_size: 512,
        live_bitmap: None,
        media_faults: Vec::new(),
        disconnect_at: None,
        access_denied: false,
        open_count: std::sync::Arc::clone(&opens2),
        close_count: std::sync::Arc::clone(&closes2),
    };
    let server2 = std::thread::spawn(move || {
        let mut s = ss2;
        serve_worker_loop(
            &mut s,
            &mut opener2,
            std::sync::Arc::new(AtomicBool::new(false)),
        )
    });
    let mut client2 = RemoteVolumeClient::new(cs2);
    let ex_session = {
        let mut remote =
            RemoteVolumeReader::open(&mut client2, 'F', std::sync::Arc::new(AtomicBool::new(false)))
                .unwrap();
        RecoveryEngineSession::Exfat(
            scan_exfat_volume_with_progress(
                &mut remote,
                &NtfsScanOptions::default(),
                &AtomicBool::new(false),
                |_| {},
            )
            .unwrap(),
        )
    };
    let note_entry = ex_session
        .entries()
        .iter()
        .find(|e| e.name == "notes.txt")
        .unwrap()
        .clone();
    let ex_dir = tmp.path().join("exfat_out");
    std::fs::create_dir_all(&ex_dir).unwrap();
    let ex_export = {
        let mut remote =
            RemoteVolumeReader::open(&mut client2, 'F', std::sync::Arc::new(AtomicBool::new(false)))
                .unwrap();
        run_export_with_reader(
            &ex_session,
            &mut remote,
            &VolumeIdentityInfo {
                drive_letter: Some("F:".to_string()),
                ..Default::default()
            },
            &VolumeIdentityInfo {
                drive_letter: Some("Z:".to_string()),
                filesystem: Some("NTFS".to_string()),
                free_bytes: Some(1024 * 1024 * 1024),
                total_bytes: Some(2 * 1024 * 1024 * 1024),
                ..Default::default()
            },
            &ExportFilesRequest {
                target_dir: ex_dir.to_string_lossy().into_owned(),
                frns: vec![note_entry.frn],
                path_mode: ExportPathMode::Flatten,
                allow_same_volume: false,
            },
            2,
            &AtomicBool::new(false),
            None,
            None,
            |_| {},
        )
    };
    assert_eq!(ex_export.succeeded_count, 1);
    assert_eq!(
        std::fs::read(&ex_export.exported_items[0].saved_path).unwrap(),
        exfat_payload
    );
    assert_eq!(
        opens2.load(std::sync::atomic::Ordering::SeqCst),
        closes2.load(std::sync::atomic::Ordering::SeqCst)
    );
    client2.shutdown().unwrap();
    server2.join().unwrap().unwrap();
}

#[test]
fn remote_worker_proxy_fault_injection_bad_sector_and_disconnect() {
    use tempfile::TempDir;
    use super::export::{
        run_export_with_reader, ExportFilesRequest, ExportPathMode, RecoveryOpPhase,
        RecoverySessionBackend,
    };
    use super::ntfs::scanner::scan_ntfs_volume;
    use super::win_volume::VolumeIdentityInfo;
    use super::worker_protocol::{serve_worker_loop, RemoteVolumeClient, RemoteVolumeReader};
    use super::RecoveryEngineSession;

    // Clusters 1..=8 hold MFT (32 records of 1024 B = 32 KiB = 8 clusters of 4096 B).
    let mut img = NtfsImageBuilder::new(
        512,
        8,
        32,
        vec![DataRun {
            lcn: Some(1),
            cluster_count: 8,
        }],
    );
    let payload = vec![0x42u8; 4096];
    img.write_cluster(20, &payload);
    let rec = build_mft_record(
        1024,
        1,
        0,
        0,
        0,
        &[
            build_std_info(0, 0, 0x20),
            build_file_name(5, 5, "faulty.bin", 3, 0, 0, 4096),
            build_non_resident_attr(
                ATTR_DATA,
                "",
                0,
                0,
                0,
                4096,
                4096,
                4096,
                &[DataRun {
                    lcn: Some(20),
                    cluster_count: 1,
                }],
            ),
        ],
        false,
    );
    img.write_mft_record(24, &rec);

    // Bad sector at second 512-byte sector of cluster 20.
    let bad_off = 20u64 * 4096 + 512;
    let opens = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let closes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (cs, ss) = memory_duplex_pair();
    let mut opener = ImageMockOpener {
        data: std::sync::Arc::new(img.volume.clone()),
        sector_size: 512,
        live_bitmap: None,
        media_faults: std::iter::once(bad_off..bad_off + 512).collect(),
        disconnect_at: None,
        access_denied: false,
        open_count: std::sync::Arc::clone(&opens),
        close_count: std::sync::Arc::clone(&closes),
    };
    let srv = std::thread::spawn(move || {
        let mut s = ss;
        serve_worker_loop(&mut s, &mut opener, std::sync::Arc::new(AtomicBool::new(false)))
    });
    let mut client = RemoteVolumeClient::new(cs);
    let session = {
        let mut remote =
            RemoteVolumeReader::open(&mut client, 'G', std::sync::Arc::new(AtomicBool::new(false)))
                .unwrap();
        RecoveryEngineSession::Ntfs(
            scan_ntfs_volume(&mut remote, &NtfsScanOptions::default(), &AtomicBool::new(false))
                .unwrap(),
        )
    };
    let entry = session
        .entries()
        .iter()
        .find(|e| e.name == "faulty.bin")
        .unwrap()
        .clone();
    let tmp = TempDir::new().unwrap();
    let res = {
        let mut remote =
            RemoteVolumeReader::open(&mut client, 'G', std::sync::Arc::new(AtomicBool::new(false)))
                .unwrap();
        run_export_with_reader(
            &session,
            &mut remote,
            &VolumeIdentityInfo {
                drive_letter: Some("G:".to_string()),
                ..Default::default()
            },
            &VolumeIdentityInfo {
                drive_letter: Some("Z:".to_string()),
                filesystem: Some("NTFS".to_string()),
                free_bytes: Some(1024 * 1024 * 1024),
                total_bytes: Some(2 * 1024 * 1024 * 1024),
                ..Default::default()
            },
            &ExportFilesRequest {
                target_dir: tmp.path().to_string_lossy().into_owned(),
                frns: vec![entry.frn],
                path_mode: ExportPathMode::Flatten,
                allow_same_volume: false,
            },
            1,
            &AtomicBool::new(false),
            None,
            None,
            |_| {},
        )
    };
    assert_eq!(res.phase, RecoveryOpPhase::Completed);
    assert_eq!(res.partial_count, 1);
    assert_eq!(res.total_bad_bytes, 512);
    let exported = std::fs::read(&res.exported_items[0].saved_path).unwrap();
    assert_eq!(exported.len(), 4096);
    assert!(exported[..512].iter().all(|&b| b == 0x42));
    assert!(exported[512..1024].iter().all(|&b| b == 0));
    assert!(exported[1024..].iter().all(|&b| b == 0x42));
    assert_eq!(
        opens.load(std::sync::atomic::Ordering::SeqCst),
        closes.load(std::sync::atomic::Ordering::SeqCst)
    );
    client.shutdown().unwrap();
    srv.join().unwrap().unwrap();

    // Disconnect injection propagates cleanly and still closes volume handle.
    let opens2 = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let closes2 = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (cs2, ss2) = memory_duplex_pair();
    let mut opener2 = ImageMockOpener {
        data: std::sync::Arc::new(img.volume),
        sector_size: 512,
        live_bitmap: None,
        media_faults: Vec::new(),
        disconnect_at: Some(20u64 * 4096),
        access_denied: false,
        open_count: std::sync::Arc::clone(&opens2),
        close_count: std::sync::Arc::clone(&closes2),
    };
    let srv2 = std::thread::spawn(move || {
        let mut s = ss2;
        serve_worker_loop(&mut s, &mut opener2, std::sync::Arc::new(AtomicBool::new(false)))
    });
    let mut client2 = RemoteVolumeClient::new(cs2);
    let disc_res = {
        let mut remote =
            RemoteVolumeReader::open(&mut client2, 'G', std::sync::Arc::new(AtomicBool::new(false)))
                .unwrap();
        run_export_with_reader(
            &session,
            &mut remote,
            &VolumeIdentityInfo {
                drive_letter: Some("G:".to_string()),
                ..Default::default()
            },
            &VolumeIdentityInfo {
                drive_letter: Some("Z:".to_string()),
                filesystem: Some("NTFS".to_string()),
                free_bytes: Some(1024 * 1024 * 1024),
                total_bytes: Some(2 * 1024 * 1024 * 1024),
                ..Default::default()
            },
            &ExportFilesRequest {
                target_dir: tmp.path().to_string_lossy().into_owned(),
                frns: vec![entry.frn],
                path_mode: ExportPathMode::Flatten,
                allow_same_volume: false,
            },
            2,
            &AtomicBool::new(false),
            None,
            None,
            |_| {},
        )
    };
    assert_eq!(disc_res.phase, RecoveryOpPhase::Disconnected);
    assert_eq!(
        opens2.load(std::sync::atomic::Ordering::SeqCst),
        closes2.load(std::sync::atomic::Ordering::SeqCst)
    );
    client2.shutdown().unwrap();
    srv2.join().unwrap().unwrap();
}

#[test]
fn remote_worker_proxy_cancel_interrupts_blocking_read_and_closes_handle() {
    use super::reader::{ReadFault, VolumeReader};
    use super::worker_protocol::{
        serve_worker_loop, RemoteVolumeClient, RemoteVolumeReader, WorkerOpenError,
        WorkerVolumeHandle, WorkerVolumeOpener,
    };

    struct BlockingVolume {
        cancel_flag: std::sync::Arc<AtomicBool>,
        close_count: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl VolumeReader for BlockingVolume {
        fn volume_size(&self) -> u64 {
            4096
        }

        fn sector_size(&self) -> u32 {
            512
        }

        fn read_at(&mut self, _offset: u64, _buf: &mut [u8]) -> Result<usize, ReadFault> {
            let start = std::time::Instant::now();
            while start.elapsed() < std::time::Duration::from_secs(5) {
                if self.cancel_flag.load(std::sync::atomic::Ordering::SeqCst) {
                    return Err(ReadFault::Cancelled);
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Ok(512)
        }
    }

    impl WorkerVolumeHandle for BlockingVolume {}

    impl Drop for BlockingVolume {
        fn drop(&mut self) {
            self.close_count
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    struct BlockingOpener {
        open_count: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        close_count: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl WorkerVolumeOpener for BlockingOpener {
        type Volume = BlockingVolume;

        fn open_volume(
            &mut self,
            _drive_letter: char,
            cancel_flag: std::sync::Arc<AtomicBool>,
        ) -> Result<Self::Volume, WorkerOpenError> {
            self.open_count
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(BlockingVolume {
                cancel_flag,
                close_count: std::sync::Arc::clone(&self.close_count),
            })
        }
    }

    let opens = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let closes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let cancel = std::sync::Arc::new(AtomicBool::new(false));
    let (cs, ss) = memory_duplex_pair();
    let mut opener = BlockingOpener {
        open_count: std::sync::Arc::clone(&opens),
        close_count: std::sync::Arc::clone(&closes),
    };
    let srv_cancel = std::sync::Arc::clone(&cancel);
    let srv = std::thread::spawn(move || {
        let mut s = ss;
        serve_worker_loop(&mut s, &mut opener, srv_cancel)
    });

    let cancel_trigger = std::sync::Arc::clone(&cancel);
    let trigger = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(60));
        cancel_trigger.store(true, std::sync::atomic::Ordering::SeqCst);
    });

    let start = std::time::Instant::now();
    let mut client = RemoteVolumeClient::new(cs);
    let err = {
        let mut remote =
            RemoteVolumeReader::open(&mut client, 'H', std::sync::Arc::new(AtomicBool::new(false)))
                .unwrap();
        let mut buf = [0u8; 512];
        remote.read_at(0, &mut buf)
    };
    let elapsed = start.elapsed();
    trigger.join().unwrap();

    assert_eq!(err, Err(ReadFault::Cancelled));
    assert!(
        elapsed < std::time::Duration::from_millis(500),
        "expected cancellation < 500ms, took {elapsed:?}"
    );
    assert_eq!(
        opens.load(std::sync::atomic::Ordering::SeqCst),
        closes.load(std::sync::atomic::Ordering::SeqCst)
    );
    client.shutdown().unwrap();
    srv.join().unwrap().unwrap();
}

#[test]
fn remote_worker_proxy_access_denied_and_broken_pipe_handling() {
    use super::reader::{ReadFault, VolumeReader};
    use super::worker_protocol::{
        serve_worker_loop, ClientError, RemoteVolumeClient, RemoteVolumeReader,
    };

    let opens = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let closes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (cs, ss) = memory_duplex_pair();
    let mut opener = ImageMockOpener {
        data: std::sync::Arc::new(vec![0u8; 4096]),
        sector_size: 512,
        live_bitmap: None,
        media_faults: Vec::new(),
        disconnect_at: None,
        access_denied: true,
        open_count: std::sync::Arc::clone(&opens),
        close_count: std::sync::Arc::clone(&closes),
    };
    let srv = std::thread::spawn(move || {
        let mut s = ss;
        serve_worker_loop(&mut s, &mut opener, std::sync::Arc::new(AtomicBool::new(false)))
    });

    let mut client = RemoteVolumeClient::new(cs);
    let err = RemoteVolumeReader::open(&mut client, 'K', std::sync::Arc::new(AtomicBool::new(false)))
        .err()
        .expect("expected AccessDenied");
    assert!(matches!(err, ClientError::AccessDenied(msg) if msg.contains("需要管理员权限")));
    assert_eq!(opens.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(closes.load(std::sync::atomic::Ordering::SeqCst), 0);
    client.shutdown().unwrap();
    srv.join().unwrap().unwrap();

    // Server disappearing mid-session marks client broken and returns ReadFault::Disconnected.
    let (cs2, ss2) = memory_duplex_pair();
    let mut client2 = RemoteVolumeClient::new(cs2);
    drop(ss2);
    let mut buf = [0u8; 512];
    let disc = client2.read_at_chunk(0, &mut buf);
    assert!(matches!(disc, Err(ReadFault::Disconnected { .. })));
    assert!(client2.is_broken());
    let ping_after = client2.ping();
    assert!(matches!(ping_after, Err(ClientError::Disconnected(_))));
    // Sanity check VolumeReader trait object compatibility with broken client.
    let _ = <RemoteVolumeReader<'_, DuplexHalf> as VolumeReader>::sector_size;
}

#[test]
fn exfat_large_file_exceeding_65536_clusters_streams_intact_tail() {
    use super::exfat::scanner::{extract_exfat_file_to_writer_with_options, scan_exfat_volume};

    // 512 B/sector, 512 B/cluster, 65_600 clusters (~33.9 MiB).
    let mut b = ExfatImageBuilder::new(9, 0, 65_600);
    let tail_sentinel = b"PAST-65536-TAIL!";

    // 1. NoFatChain=1 file: 65_540 clusters (4..=65_543).
    let nfc_clusters = 65_540u32;
    let nfc_size = u64::from(nfc_clusters) * 512;
    b.write_cluster(4 + nfc_clusters - 1, tail_sentinel);

    // 2. NoFatChain=0 FAT-chained file: 65_538 clusters (4..=65_541) reusing the same payload region
    //    for compact RAM while exercising multi-batch FAT chain walking past 65_536 clusters.
    let fat_clusters = 65_538u32;
    let fat_size = u64::from(fat_clusters) * 512;
    let fat_tail_sentinel = b"FAT-CHAIN-TAIL!!";
    b.write_cluster(4 + fat_clusters - 1, fat_tail_sentinel);
    for c in 4..(4 + fat_clusters - 1) {
        b.set_fat(c, c + 1);
    }
    b.set_fat(4 + fat_clusters - 1, 0xFFFF_FFFF);

    let mut root_entries = Vec::new();
    root_entries.extend(ExfatImageBuilder::make_entry_set(
        true,
        "huge_nfc.bin",
        0x20,
        true,
        4,
        nfc_size,
        nfc_size,
        0,
    ));
    root_entries.extend(ExfatImageBuilder::make_entry_set(
        true,
        "huge_fat.bin",
        0x20,
        false,
        4,
        fat_size,
        fat_size,
        0,
    ));
    b.write_dir_entries(2, &root_entries);

    let mut reader = SliceVolumeReader::new(&b.volume, 512).unwrap();
    let session =
        scan_exfat_volume(&mut reader, &NtfsScanOptions::default(), &AtomicBool::new(false))
            .unwrap();

    // Streaming sink that retains only the last 512 bytes to keep test memory tiny.
    struct TailCapture(Vec<u8>);
    impl std::io::Write for TailCapture {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.extend_from_slice(buf);
            if self.0.len() > 512 {
                let drop_n = self.0.len() - 512;
                self.0.drain(..drop_n);
            }
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let nfc_entry = session.entries.iter().find(|e| e.name == "huge_nfc.bin").unwrap();
    assert_eq!(nfc_entry.health, FileHealth::Good);
    let mut nfc_sink = TailCapture(Vec::new());
    let nfc_rep = extract_exfat_file_to_writer_with_options(
        &session,
        &mut reader,
        nfc_entry,
        &mut nfc_sink,
        &AtomicBool::new(false),
        None,
        |_| {},
    )
    .unwrap();
    assert_eq!(nfc_rep.bytes_written, nfc_size);
    assert_eq!(nfc_rep.bad_bytes, 0);
    assert_eq!(&nfc_sink.0[..tail_sentinel.len()], tail_sentinel);

    let fat_entry = session.entries.iter().find(|e| e.name == "huge_fat.bin").unwrap();
    assert_eq!(fat_entry.health, FileHealth::Good);
    assert!(!fat_entry.fragmentation_uncertain);
    let mut fat_sink = TailCapture(Vec::new());
    let fat_rep = extract_exfat_file_to_writer_with_options(
        &session,
        &mut reader,
        fat_entry,
        &mut fat_sink,
        &AtomicBool::new(false),
        None,
        |_| {},
    )
    .unwrap();
    assert_eq!(fat_rep.bytes_written, fat_size);
    assert_eq!(fat_rep.bad_bytes, 0);
    assert_eq!(&fat_sink.0[..fat_tail_sentinel.len()], fat_tail_sentinel);
}

#[test]
fn exfat_truncated_chain_and_oob_clusters_report_partial_bad_bytes() {
    use super::exfat::scanner::{extract_exfat_file_to_writer_with_options, scan_exfat_volume};
    use super::export::{
        run_export_with_reader, ExportFilesRequest, ExportPathMode, RecoveryOpPhase,
    };
    use super::win_volume::VolumeIdentityInfo;

    let mut b = ExfatImageBuilder::new(9, 3, 24); // 4 KiB clusters, max valid cluster = 25
    b.write_bitmap_cluster(3, &[2, 3]);

    // (a) Premature EOC after 2 clusters (8192 bytes) with valid_len = 16384, data_len = 20480.
    b.write_cluster(4, &vec![0xAA; 4096]);
    b.write_cluster(5, &vec![0xBB; 4096]);
    b.set_fat(4, 5);
    b.set_fat(5, 0xFFFF_FFFF);

    // (b) Contiguous NoFatChain=1 file starting at cluster 24 (only 2 clusters remain: 24, 25),
    //     valid_len = 16384 (4 clusters), data_len = 20480 -> missing valid = 8192 bytes.
    b.write_cluster(24, &vec![0xCC; 4096]);
    b.write_cluster(25, &vec![0xDD; 4096]);

    // (c) Invalid first_cluster = 0 with valid_len = 4096.
    let mut root_entries = vec![ExfatImageBuilder::make_bitmap_entry(3, 3)];
    root_entries.extend(ExfatImageBuilder::make_entry_set(
        true,
        "trunc_chain.bin",
        0x20,
        false,
        4,
        16_384,
        20_480,
        0,
    ));
    root_entries.extend(ExfatImageBuilder::make_entry_set(
        true,
        "oob_nfc.bin",
        0x20,
        true,
        24,
        16_384,
        20_480,
        0,
    ));
    root_entries.extend(ExfatImageBuilder::make_entry_set(
        true,
        "bad_first.bin",
        0x20,
        true,
        0,
        4_096,
        4_096,
        0,
    ));
    b.write_dir_entries(2, &root_entries);

    let mut reader = SliceVolumeReader::new(&b.volume, 512).unwrap();
    let session =
        scan_exfat_volume(&mut reader, &NtfsScanOptions::default(), &AtomicBool::new(false))
            .unwrap();

    // (a) premature EOC
    let trunc_e = session.entries.iter().find(|e| e.name == "trunc_chain.bin").unwrap();
    assert_ne!(trunc_e.health, FileHealth::Good);
    let mut trunc_out = Vec::new();
    let trunc_rep = extract_exfat_file_to_writer_with_options(
        &session,
        &mut reader,
        trunc_e,
        &mut trunc_out,
        &AtomicBool::new(false),
        None,
        |_| {},
    )
    .unwrap();
    assert_eq!(trunc_rep.bytes_written, 20_480);
    assert_eq!(trunc_rep.bad_bytes, 8_192);
    assert!(trunc_out[8_192..].iter().all(|&x| x == 0));

    let tmp = tempfile::TempDir::new().unwrap();
    let src_vol = VolumeIdentityInfo {
        volume_guid: Some(r"\\?\Volume{EXFAT_TRUNC_SRC}\".to_string()),
        filesystem: Some("exFAT".to_string()),
        ..Default::default()
    };
    let dst_vol = VolumeIdentityInfo {
        volume_guid: Some(r"\\?\Volume{EXFAT_TRUNC_DST}\".to_string()),
        filesystem: Some("NTFS".to_string()),
        free_bytes: Some(1024 * 1024 * 1024),
        ..Default::default()
    };
    let exp = run_export_with_reader(
        &session,
        &mut reader,
        &src_vol,
        &dst_vol,
        &ExportFilesRequest {
            target_dir: tmp.path().to_string_lossy().into_owned(),
            frns: vec![trunc_e.frn],
            path_mode: ExportPathMode::Flatten,
            allow_same_volume: false,
        },
        1,
        &AtomicBool::new(false),
        None,
        None,
        |_| {},
    );
    assert_eq!(exp.phase, RecoveryOpPhase::Completed);
    assert_eq!(exp.partial_count, 1);
    assert_eq!(exp.exported_items[0].partial_bad_bytes, 8_192);

    // (b) OOB contiguous
    let oob_e = session.entries.iter().find(|e| e.name == "oob_nfc.bin").unwrap();
    assert_ne!(oob_e.health, FileHealth::Good);
    let mut oob_out = Vec::new();
    let oob_rep = extract_exfat_file_to_writer_with_options(
        &session,
        &mut reader,
        oob_e,
        &mut oob_out,
        &AtomicBool::new(false),
        None,
        |_| {},
    )
    .unwrap();
    assert_eq!(oob_rep.bytes_written, 20_480);
    assert_eq!(oob_rep.bad_bytes, 8_192);

    // (c) invalid first_cluster
    let bad_e = session.entries.iter().find(|e| e.name == "bad_first.bin").unwrap();
    assert_eq!(bad_e.health, FileHealth::Overwritten);
    let mut bad_out = Vec::new();
    let bad_rep = extract_exfat_file_to_writer_with_options(
        &session,
        &mut reader,
        bad_e,
        &mut bad_out,
        &AtomicBool::new(false),
        None,
        |_| {},
    )
    .unwrap();
    assert_eq!(bad_rep.bytes_written, 4_096);
    assert_eq!(bad_rep.bad_bytes, 4_096);
}

#[test]
fn ntfs_corrupt_data_runlist_and_missing_data_never_good_or_fake_success() {
    use super::export::{run_export_with_reader, ExportFilesRequest, ExportPathMode};
    use super::win_volume::VolumeIdentityInfo;

    let mut b = NtfsImageBuilder::new(512, 8, 64, vec![DataRun { lcn: Some(2), cluster_count: 10 }]);
    b.write_bitmap_record(&[2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);

    // Build a non-resident $DATA attribute with a truncated/malformed runlist:
    // header 0x44 expects 4+4=8 bytes, but only 2 bytes remain.
    let run_off = 64usize;
    let total_len = 72usize;
    let mut corrupt_data = vec![0u8; total_len];
    corrupt_data[0..4].copy_from_slice(&ATTR_DATA.to_le_bytes());
    corrupt_data[4..8].copy_from_slice(&(total_len as u32).to_le_bytes());
    corrupt_data[8] = 1; // non-resident
    corrupt_data[24..32].copy_from_slice(&1u64.to_le_bytes()); // highest_vcn
    corrupt_data[32..34].copy_from_slice(&(run_off as u16).to_le_bytes());
    corrupt_data[40..48].copy_from_slice(&8192u64.to_le_bytes());
    corrupt_data[48..56].copy_from_slice(&8192u64.to_le_bytes());
    corrupt_data[56..64].copy_from_slice(&8192u64.to_le_bytes());
    corrupt_data[run_off] = 0x44;
    corrupt_data[run_off + 1] = 0x01;
    corrupt_data[run_off + 2] = 0x00;

    // FRN 25: deleted file with non-zero $FILE_NAME + corrupt $DATA runlist.
    let rec_corrupt = build_mft_record(
        1024,
        1,
        0,
        0,
        0,
        &[
            build_std_info(FT_STD_CREATED, FT_STD_MODIFIED, 0x20),
            build_file_name(5, 5, "corrupt_runlist.bin", 3, FT_STD_CREATED, FT_STD_MODIFIED, 8192),
            corrupt_data,
        ],
        false,
    );
    b.write_mft_record(25, &rec_corrupt);

    // FRN 26: deleted file with non-zero $FILE_NAME and NO $DATA attribute at all.
    let rec_missing = build_mft_record(
        1024,
        1,
        0,
        0,
        0,
        &[
            build_std_info(FT_STD_CREATED, FT_STD_MODIFIED, 0x20),
            build_file_name(5, 5, "missing_data.bin", 3, FT_STD_CREATED, FT_STD_MODIFIED, 4096),
        ],
        false,
    );
    b.write_mft_record(26, &rec_missing);

    // FRN 27: genuine 0-byte deleted file (no $DATA, real_size == 0).
    let rec_empty = build_mft_record(
        1024,
        1,
        0,
        0,
        0,
        &[
            build_std_info(FT_STD_CREATED, FT_STD_MODIFIED, 0x20),
            build_file_name(5, 5, "true_empty.txt", 3, FT_STD_CREATED, FT_STD_MODIFIED, 0),
        ],
        false,
    );
    b.write_mft_record(27, &rec_empty);

    let mut reader = SliceVolumeReader::new(&b.volume, 512).unwrap();
    let session =
        scan_ntfs_volume(&mut reader, &NtfsScanOptions::default(), &AtomicBool::new(false))
            .unwrap();

    let tmp = tempfile::TempDir::new().unwrap();
    let src_vol = VolumeIdentityInfo {
        volume_guid: Some(r"\\?\Volume{NTFS_MISS_SRC}\".to_string()),
        filesystem: Some("NTFS".to_string()),
        ..Default::default()
    };
    let dst_vol = VolumeIdentityInfo {
        volume_guid: Some(r"\\?\Volume{NTFS_MISS_DST}\".to_string()),
        filesystem: Some("NTFS".to_string()),
        free_bytes: Some(1024 * 1024 * 1024),
        ..Default::default()
    };

    for name in ["corrupt_runlist.bin", "missing_data.bin"] {
        let entry = session.entries.iter().find(|e| e.name == name).unwrap();
        assert_eq!(entry.health, FileHealth::Overwritten);
        assert_ne!(entry.health, FileHealth::Good);
        let err = extract_file_to_writer(
            &session,
            &mut reader,
            entry,
            &mut Vec::new(),
            &AtomicBool::new(false),
        )
        .unwrap_err();
        assert_eq!(err, ExtractError::MissingDataMapping);

        let exp = run_export_with_reader(
            &session,
            &mut reader,
            &src_vol,
            &dst_vol,
            &ExportFilesRequest {
                target_dir: tmp.path().to_string_lossy().into_owned(),
                frns: vec![entry.frn],
                path_mode: ExportPathMode::Flatten,
                allow_same_volume: false,
            },
            1,
            &AtomicBool::new(false),
            None,
            None,
            |_| {},
        );
        assert_eq!(exp.succeeded_count, 0);
        assert_eq!(exp.failed_count, 1);
        assert!(!tmp.path().join(name).exists());
    }

    let empty_entry = session.entries.iter().find(|e| e.name == "true_empty.txt").unwrap();
    assert_eq!(empty_entry.health, FileHealth::Good);
    let mut empty_out = Vec::new();
    let rep = extract_file_to_writer(
        &session,
        &mut reader,
        empty_entry,
        &mut empty_out,
        &AtomicBool::new(false),
    )
    .unwrap();
    assert_eq!(rep.bytes_written, 0);
    assert!(empty_out.is_empty());
}

#[test]
fn data_run_cursor_matches_linear_lookup_across_sparse_and_fragmented_runs() {
    use super::ntfs::mft::{map_runs_offset, DataRunCursor};

    let runs = vec![
        DataRun { lcn: Some(10), cluster_count: 3 },
        DataRun { lcn: None, cluster_count: 2 },
        DataRun { lcn: Some(40), cluster_count: 5 },
        DataRun { lcn: None, cluster_count: 1 },
        DataRun { lcn: Some(100), cluster_count: 4 },
    ];
    let bpc = 4096u32;
    let total_bytes = 15u64 * u64::from(bpc);
    let mut cursor = DataRunCursor::new(&runs);

    let mut off = 0u64;
    while off <= total_bytes + 4096 {
        assert_eq!(
            cursor.map_offset(bpc, off),
            map_runs_offset(&runs, bpc, off),
            "mismatch at offset {off}"
        );
        off += 2048;
    }

    // Slice windows spanning sparse/allocated boundaries.
    let mut win_cursor = DataRunCursor::new(&runs);
    let mut out = Vec::new();
    win_cursor.slice_vcn_window(0, 4, &mut out);
    assert_eq!(
        out,
        vec![
            DataRun { lcn: Some(10), cluster_count: 3 },
            DataRun { lcn: None, cluster_count: 1 },
        ]
    );
    win_cursor.slice_vcn_window(4, 4, &mut out);
    assert_eq!(
        out,
        vec![
            DataRun { lcn: None, cluster_count: 1 },
            DataRun { lcn: Some(40), cluster_count: 3 },
        ]
    );
    win_cursor.slice_vcn_window(10, 10, &mut out);
    assert_eq!(
        out,
        vec![
            DataRun { lcn: None, cluster_count: 1 },
            DataRun { lcn: Some(100), cluster_count: 4 },
        ]
    );
}

#[test]
fn recovery_query_cache_paginates_consistently_and_invalidates_on_filter_change() {
    use super::ntfs::scanner::{
        query_entries_with_cache, DeletedFileEntry, RecoveryQueryCache, RecoverySortField,
        RecoverySortOrder,
    };

    let make = |frn: u64, name: &str, ext: &str, size: u64| DeletedFileEntry {
        frn,
        sequence_number: 1,
        file_size: size,
        name: name.to_string(),
        full_path: format!(r"\{name}"),
        extension: ext.to_string(),
        created_ms: None,
        modified_ms: Some(frn as i64 * 100),
        is_resident: false,
        is_sparse: false,
        encoding: DataEncoding::Plain,
        health: FileHealth::Good,
        overlap_ratio: None,
        fixup_degraded: false,
        orphaned: false,
        from_recycle_bin: false,
        is_recycle_metadata: false,
        is_system_meta: false,
        fragmentation_uncertain: false,
    };

    let entries = vec![
        make(30, "beta.txt", "txt", 300),
        make(10, "Alpha.log", "log", 100),
        make(20, "alpha.log", "log", 200),
        make(40, "gamma.txt", "txt", 400),
    ];
    let cache = RecoveryQueryCache::default();

    let mut q = RecoveryQuery {
        sort_by: RecoverySortField::Name,
        sort_order: RecoverySortOrder::Asc,
        limit: 2,
        offset: 0,
        ..Default::default()
    };
    let p0 = query_entries_with_cache(&entries, &cache, &q);
    assert_eq!(p0.total_matched, 4);
    assert_eq!(
        p0.items.iter().map(|e| e.frn).collect::<Vec<_>>(),
        vec![10, 20]
    );

    // Offset-only change reuses cache and preserves FRN secondary sort order.
    q.offset = 2;
    let p1 = query_entries_with_cache(&entries, &cache, &q);
    assert_eq!(
        p1.items.iter().map(|e| e.frn).collect::<Vec<_>>(),
        vec![30, 40]
    );

    // Filter change invalidates cache.
    q.offset = 0;
    q.extensions = Some(vec!["TXT".to_string()]);
    q.sort_by = RecoverySortField::Size;
    q.sort_order = RecoverySortOrder::Desc;
    let p2 = query_entries_with_cache(&entries, &cache, &q);
    assert_eq!(p2.total_matched, 2);
    assert_eq!(
        p2.items.iter().map(|e| e.frn).collect::<Vec<_>>(),
        vec![40, 30]
    );
}
