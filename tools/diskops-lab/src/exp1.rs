//! EXP-1: Resolve the 3 partition-shrink paths across (512e & 4Kn) x (MBR & GPT).
//!
//! - Path A: `FSCTL_SHRINK_VOLUME` (Prepare+Commit) -> `IOCTL_DISK_GROW_PARTITION(-512 MiB)`
//! - Path B: `FSCTL_SHRINK_VOLUME` (Prepare+Commit) -> raw `IOCTL_DISK_GET/SET_DRIVE_LAYOUT_EX`
//! - Path C: PowerShell `Resize-Partition` baseline (WMI `MSFT_Partition::Resize`)

use std::path::Path;
use std::time::Duration;

use serde_json::json;

use crate::layout::{
    create_disk, get_drive_layout_ex, grow_partition, set_drive_layout_ex, NewPartitionSpec,
    PartitionSummary,
};
use crate::report::{LabReport, SubCaseResult};
use crate::vhdx::{ManagedVhdx, VhdxSpec};
use crate::volume::{
    format_partition_ntfs, fsctl_shrink_volume, get_ntfs_volume_data, open_volume_rw,
    resize_partition_powershell, run_chkdsk_scan, verify_fixture_hashes, wait_for_volume,
    write_deterministic_fixture, FileHashEntry, VolumeInfo,
};
use crate::win32::{
    Win32Error, PARTITION_BASIC_DATA_GUID, PARTITION_STYLE_GPT, PARTITION_STYLE_MBR,
    SHRINK_COMMIT, SHRINK_PREPARE,
};

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;
const DISK_SIZE: u64 = 4 * GIB;
const P1_OFFSET: u64 = MIB;
const P1_SIZE: u64 = 2 * GIB;
const P2_OFFSET: u64 = P1_OFFSET + P1_SIZE;
const P2_SIZE: u64 = GIB;
const SHRINK_DELTA: u64 = 512 * MIB;

#[derive(Clone, Copy)]
struct DiskConfig {
    label: &'static str,
    style: u32,
    logical_sector: u32,
}

const CONFIGS: [DiskConfig; 4] = [
    DiskConfig {
        label: "MBR-512e",
        style: PARTITION_STYLE_MBR,
        logical_sector: 512,
    },
    DiskConfig {
        label: "GPT-512e",
        style: PARTITION_STYLE_GPT,
        logical_sector: 512,
    },
    DiskConfig {
        label: "GPT-4Kn",
        style: PARTITION_STYLE_GPT,
        logical_sector: 4096,
    },
    DiskConfig {
        label: "MBR-4Kn",
        style: PARTITION_STYLE_MBR,
        logical_sector: 4096,
    },
];

struct PreparedDisk {
    p1_vol: VolumeInfo,
    p1_hashes: Vec<FileHashEntry>,
    p2_hashes: Vec<FileHashEntry>,
    p2_initial_layout: PartitionSummary,
}

fn setup_two_partitions(vhdx: &ManagedVhdx, cfg: DiskConfig) -> Result<PreparedDisk, Win32Error> {
    let disk = vhdx.open_disk(false)?;
    create_disk(&disk, cfg.style)?;
    let empty_layout = get_drive_layout_ex(&disk)?;
    let specs = vec![
        NewPartitionSpec {
            starting_offset: P1_OFFSET,
            length: P1_SIZE,
            gpt_type_guid: PARTITION_BASIC_DATA_GUID,
            gpt_attributes: 0,
            name: "EXP1_P1".to_string(),
        },
        NewPartitionSpec {
            starting_offset: P2_OFFSET,
            length: P2_SIZE,
            gpt_type_guid: PARTITION_BASIC_DATA_GUID,
            gpt_attributes: 0,
            name: "EXP1_P2".to_string(),
        },
    ];
    let new_layout = empty_layout
        .with_fresh_partitions(&specs, cfg.logical_sector)
        .map_err(|e| Win32Error::custom("with_fresh_partitions", e))?;
    set_drive_layout_ex(&disk, &new_layout)?;
    disk.update_properties()?;

    let p2_initial_layout = get_drive_layout_ex(&disk)?
        .find_by_partition_number(2)
        .ok_or_else(|| Win32Error::custom("verify_init", "P2 missing after SET_DRIVE_LAYOUT_EX"))?;
    drop(disk);

    format_partition_ntfs(vhdx.disk_number(), 1, "EXP1_P1")?;
    format_partition_ntfs(vhdx.disk_number(), 2, "EXP1_P2")?;

    let p1_vol = wait_for_volume(vhdx.disk_number(), P1_OFFSET, Duration::from_secs(15))?;
    let p2_vol = wait_for_volume(vhdx.disk_number(), P2_OFFSET, Duration::from_secs(15))?;

    let p1_hashes = write_deterministic_fixture(p1_vol.fs_root(), 0xE101, 8, 1024 * 1024)?;
    let p2_hashes = write_deterministic_fixture(p2_vol.fs_root(), 0xE102, 8, 1024 * 1024)?;

    Ok(PreparedDisk {
        p1_vol,
        p1_hashes,
        p2_hashes,
        p2_initial_layout,
    })
}

fn shrink_ntfs_512m(p1_vol: &VolumeInfo) -> Result<(i64, i64), Win32Error> {
    let h = open_volume_rw(&p1_vol.device_path)?;
    let ntfs = get_ntfs_volume_data(h.raw())?;
    let delta_sectors = (SHRINK_DELTA / u64::from(ntfs.bytes_per_sector)) as i64;
    let target_sectors = ntfs.number_sectors - delta_sectors;
    fsctl_shrink_volume(h.raw(), SHRINK_PREPARE, target_sectors)?;
    fsctl_shrink_volume(h.raw(), SHRINK_COMMIT, 0)?;
    let after = get_ntfs_volume_data(h.raw())?;
    Ok((ntfs.number_sectors, after.number_sectors))
}

fn verify_post_shrink(
    vhdx: &ManagedVhdx,
    prep: &PreparedDisk,
) -> Result<(bool, u64, i32, i32, bool, bool), Win32Error> {
    let disk = vhdx.open_disk(false)?;
    let layout = get_drive_layout_ex(&disk)?;
    let p1_len = layout
        .find_by_partition_number(1)
        .map(|p| p.partition_length)
        .unwrap_or(0);
    let p2_after = layout.find_by_partition_number(2);
    let p2_intact = p2_after.as_ref().is_some_and(|p| {
        p.starting_offset == prep.p2_initial_layout.starting_offset
            && p.partition_length == prep.p2_initial_layout.partition_length
            && p.gpt_part_guid == prep.p2_initial_layout.gpt_part_guid
            && p.mbr_type == prep.p2_initial_layout.mbr_type
    });
    drop(disk);

    let p1_vol = wait_for_volume(vhdx.disk_number(), P1_OFFSET, Duration::from_secs(10))?;
    let p2_vol = wait_for_volume(vhdx.disk_number(), P2_OFFSET, Duration::from_secs(10))?;

    let chk1 = run_chkdsk_scan(&p1_vol.chkdsk_target())?;
    let chk2 = run_chkdsk_scan(&p2_vol.chkdsk_target())?;
    let h1 = verify_fixture_hashes(p1_vol.fs_root(), &prep.p1_hashes)?;
    let h2 = verify_fixture_hashes(p2_vol.fs_root(), &prep.p2_hashes)?;

    Ok((
        p2_intact,
        p1_len,
        chk1.exit_code,
        chk2.exit_code,
        h1.all_matched(),
        h2.all_matched(),
    ))
}

pub fn run_exp1(run_dir: &Path, keep_on_fail: bool, report: &mut LabReport) {
    for cfg in CONFIGS {
        eprintln!("[EXP-1] Running matrix config: {}", cfg.label);
        let spec = VhdxSpec {
            size_bytes: DISK_SIZE,
            logical_sector_size: cfg.logical_sector,
            physical_sector_size: 4096,
        };
        let mut vhdx = match ManagedVhdx::create_and_attach(
            run_dir,
            &format!("exp1_{}", cfg.label.to_lowercase()),
            spec,
            keep_on_fail,
        ) {
            Ok(v) => v,
            Err(e) => {
                report.push(SubCaseResult {
                    experiment: "EXP-1".to_string(),
                    case_id: format!("{}/create_vhdx", cfg.label),
                    status: "FAIL".to_string(),
                    win32_error: Some(format!("{} ({})", e.name, e.code)),
                    summary: format!("Failed to create/attach VHDX: {e}"),
                    details: json!({ "error": e }),
                });
                continue;
            }
        };

        // Probe disk initialization first (specifically captures MBR-4Kn kernel rejection)
        let init_probe = setup_two_partitions(&vhdx, cfg);
        let prep_a = match init_probe {
            Ok(p) => p,
            Err(e) => {
                let is_mbr_4kn = cfg.style == PARTITION_STYLE_MBR && cfg.logical_sector == 4096;
                if !is_mbr_4kn {
                    vhdx.mark_failed();
                }
                report.push(SubCaseResult {
                    experiment: "EXP-1".to_string(),
                    case_id: format!("{}/init", cfg.label),
                    status: if is_mbr_4kn {
                        "EXPECTED_ERR".to_string()
                    } else {
                        "FAIL".to_string()
                    },
                    win32_error: Some(format!("{} ({})", e.name, e.code)),
                    summary: format!("Disk/partition init rejected on {}: {e}", cfg.label),
                    details: json!({ "config": cfg.label, "error": e }),
                });
                continue;
            }
        };

        // --- Path A: FSCTL_SHRINK_VOLUME -> IOCTL_DISK_GROW_PARTITION(-512 MiB) ---
        {
            let fs_res = shrink_ntfs_512m(&prep_a.p1_vol);
            match fs_res {
                Err(e) => {
                    vhdx.mark_failed();
                    report.push(SubCaseResult {
                        experiment: "EXP-1".to_string(),
                        case_id: format!("{}/PathA_GrowNeg", cfg.label),
                        status: "FAIL".to_string(),
                        win32_error: Some(format!("{} ({})", e.name, e.code)),
                        summary: format!("FSCTL_SHRINK_VOLUME failed before Path A: {e}"),
                        details: json!({ "error": e }),
                    });
                }
                Ok((sec_before, sec_after)) => {
                    let grow_res = vhdx
                        .open_disk(false)
                        .and_then(|d| grow_partition(&d, 1, -(SHRINK_DELTA as i64)));
                    let verify = verify_post_shrink(&vhdx, &prep_a);
                    let (status, err_str, summary, grow_json) = match &grow_res {
                        Ok(()) => (
                            "INFO".to_string(),
                            Some("ERROR_SUCCESS (0)".to_string()),
                            "GROW_PARTITION(-512MiB) unexpectedly SUCCEEDED".to_string(),
                            json!({ "ok": true }),
                        ),
                        Err(e) => (
                            "EXPECTED_ERR".to_string(),
                            Some(format!("{} ({})", e.name, e.code)),
                            format!(
                                "GROW_PARTITION(-512MiB) returned {} ({})",
                                e.name, e.code
                            ),
                            json!({ "error": e }),
                        ),
                    };
                    let details = match verify {
                        Ok((p2_ok, p1_len, c1, c2, h1, h2)) => json!({
                            "ntfs_sectors_before": sec_before,
                            "ntfs_sectors_after": sec_after,
                            "grow_result": grow_json,
                            "p1_partition_len_after": p1_len,
                            "p2_intact": p2_ok,
                            "chkdsk_p1": c1,
                            "chkdsk_p2": c2,
                            "sha256_p1_ok": h1,
                            "sha256_p2_ok": h2,
                        }),
                        Err(ve) => json!({ "grow_result": grow_json, "verify_error": ve }),
                    };
                    report.push(SubCaseResult {
                        experiment: "EXP-1".to_string(),
                        case_id: format!("{}/PathA_GrowNeg", cfg.label),
                        status,
                        win32_error: err_str,
                        summary,
                        details,
                    });
                }
            }
        }

        // --- Path B: FSCTL_SHRINK_VOLUME -> raw GET/SET_DRIVE_LAYOUT_EX ---
        {
            match setup_two_partitions(&vhdx, cfg) {
                Err(e) => {
                    vhdx.mark_failed();
                    report.push(SubCaseResult {
                        experiment: "EXP-1".to_string(),
                        case_id: format!("{}/PathB_RawLayout", cfg.label),
                        status: "FAIL".to_string(),
                        win32_error: Some(format!("{} ({})", e.name, e.code)),
                        summary: format!("Re-init before Path B failed: {e}"),
                        details: json!({ "error": e }),
                    });
                }
                Ok(prep_b) => {
                    let res = (|| -> Result<(i64, i64, usize), Win32Error> {
                        let (s0, s1) = shrink_ntfs_512m(&prep_b.p1_vol)?;
                        let disk = vhdx.open_disk(false)?;
                        let mut raw_layout = get_drive_layout_ex(&disk)?;
                        let orig_slots = raw_layout.partition_count();
                        raw_layout
                            .patch_partition_length_only(1, P1_SIZE - SHRINK_DELTA)
                            .map_err(|m| Win32Error::custom("patch_partition_length_only", m))?;
                        set_drive_layout_ex(&disk, &raw_layout)?;
                        disk.update_properties()?;
                        Ok((s0, s1, orig_slots))
                    })();

                    match res {
                        Ok((s0, s1, orig_slots)) => {
                            match verify_post_shrink(&vhdx, &prep_b) {
                                Ok((p2_ok, p1_len, c1, c2, h1, h2)) => {
                                    let all_ok = p2_ok
                                        && p1_len == P1_SIZE - SHRINK_DELTA
                                        && c1 == 0
                                        && c2 == 0
                                        && h1
                                        && h2;
                                    if !all_ok {
                                        vhdx.mark_failed();
                                    }
                                    report.push(SubCaseResult {
                                        experiment: "EXP-1".to_string(),
                                        case_id: format!("{}/PathB_RawLayout", cfg.label),
                                        status: if all_ok { "PASS" } else { "FAIL" }.to_string(),
                                        win32_error: Some("ERROR_SUCCESS (0)".to_string()),
                                        summary: format!(
                                            "Raw SET_DRIVE_LAYOUT_EX: P1={}MiB, P2_intact={}, chkdsk=({},{}), sha256=({},{})",
                                            p1_len / MIB,
                                            p2_ok,
                                            c1,
                                            c2,
                                            h1,
                                            h2
                                        ),
                                        details: json!({
                                            "ntfs_sectors_before": s0,
                                            "ntfs_sectors_after": s1,
                                            "raw_slot_count_preserved": orig_slots,
                                            "p1_partition_len_after": p1_len,
                                            "p2_intact": p2_ok,
                                            "chkdsk_p1": c1,
                                            "chkdsk_p2": c2,
                                            "sha256_p1_ok": h1,
                                            "sha256_p2_ok": h2,
                                        }),
                                    });
                                }
                                Err(ve) => {
                                    vhdx.mark_failed();
                                    report.push(SubCaseResult {
                                        experiment: "EXP-1".to_string(),
                                        case_id: format!("{}/PathB_RawLayout", cfg.label),
                                        status: "FAIL".to_string(),
                                        win32_error: Some(format!("{} ({})", ve.name, ve.code)),
                                        summary: format!("Post-shrink verification failed: {ve}"),
                                        details: json!({ "verify_error": ve }),
                                    });
                                }
                            }
                        }
                        Err(e) => {
                            vhdx.mark_failed();
                            report.push(SubCaseResult {
                                experiment: "EXP-1".to_string(),
                                case_id: format!("{}/PathB_RawLayout", cfg.label),
                                status: "FAIL".to_string(),
                                win32_error: Some(format!("{} ({})", e.name, e.code)),
                                summary: format!("Path B failed: {e}"),
                                details: json!({ "error": e }),
                            });
                        }
                    }
                }
            }
        }

        // --- Path C: PowerShell Resize-Partition baseline ---
        {
            match setup_two_partitions(&vhdx, cfg) {
                Err(e) => {
                    vhdx.mark_failed();
                    report.push(SubCaseResult {
                        experiment: "EXP-1".to_string(),
                        case_id: format!("{}/PathC_ResizePartition", cfg.label),
                        status: "FAIL".to_string(),
                        win32_error: Some(format!("{} ({})", e.name, e.code)),
                        summary: format!("Re-init before Path C failed: {e}"),
                        details: json!({ "error": e }),
                    });
                }
                Ok(prep_c) => {
                    let cmd = resize_partition_powershell(
                        vhdx.disk_number(),
                        1,
                        P1_SIZE - SHRINK_DELTA,
                    );
                    match cmd {
                        Ok(out) if out.exit_code == 0 => {
                            match verify_post_shrink(&vhdx, &prep_c) {
                                Ok((p2_ok, p1_len, c1, c2, h1, h2)) => {
                                    let all_ok = p2_ok
                                        && p1_len == P1_SIZE - SHRINK_DELTA
                                        && c1 == 0
                                        && c2 == 0
                                        && h1
                                        && h2;
                                    if !all_ok {
                                        vhdx.mark_failed();
                                    }
                                    report.push(SubCaseResult {
                                        experiment: "EXP-1".to_string(),
                                        case_id: format!("{}/PathC_ResizePartition", cfg.label),
                                        status: if all_ok { "PASS" } else { "FAIL" }.to_string(),
                                        win32_error: Some("EXIT_0".to_string()),
                                        summary: format!(
                                            "Resize-Partition: P1={}MiB, P2_intact={}, chkdsk=({},{}), sha256=({},{})",
                                            p1_len / MIB,
                                            p2_ok,
                                            c1,
                                            c2,
                                            h1,
                                            h2
                                        ),
                                        details: json!({
                                            "cmd": out,
                                            "p1_partition_len_after": p1_len,
                                            "p2_intact": p2_ok,
                                            "chkdsk_p1": c1,
                                            "chkdsk_p2": c2,
                                            "sha256_p1_ok": h1,
                                            "sha256_p2_ok": h2,
                                        }),
                                    });
                                }
                                Err(ve) => {
                                    vhdx.mark_failed();
                                    report.push(SubCaseResult {
                                        experiment: "EXP-1".to_string(),
                                        case_id: format!("{}/PathC_ResizePartition", cfg.label),
                                        status: "FAIL".to_string(),
                                        win32_error: Some(format!("{} ({})", ve.name, ve.code)),
                                        summary: format!("Post-Resize-Partition verify failed: {ve}"),
                                        details: json!({ "verify_error": ve }),
                                    });
                                }
                            }
                        }
                        Ok(out) => {
                            vhdx.mark_failed();
                            report.push(SubCaseResult {
                                experiment: "EXP-1".to_string(),
                                case_id: format!("{}/PathC_ResizePartition", cfg.label),
                                status: "FAIL".to_string(),
                                win32_error: Some(format!("PWSH_EXIT_{}", out.exit_code)),
                                summary: format!("Resize-Partition failed: {}", out.stderr),
                                details: json!({ "cmd": out }),
                            });
                        }
                        Err(e) => {
                            vhdx.mark_failed();
                            report.push(SubCaseResult {
                                experiment: "EXP-1".to_string(),
                                case_id: format!("{}/PathC_ResizePartition", cfg.label),
                                status: "FAIL".to_string(),
                                win32_error: Some(format!("{} ({})", e.name, e.code)),
                                summary: format!("Resize-Partition spawn error: {e}"),
                                details: json!({ "error": e }),
                            });
                        }
                    }
                }
            }
        }
    }
}
