//! EXP-2: `FSCTL_SHRINK_VOLUME` parameter semantics, race/tail-occupied error codes,
//! `FSCTL_MOVE_FILE` tail evacuation, and `ShrinkAbort` vs `CloseHandle` freeze release.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::json;

use crate::layout::{create_disk, get_drive_layout_ex, set_drive_layout_ex, NewPartitionSpec};
use crate::report::{LabReport, SubCaseResult};
use crate::vhdx::{ManagedVhdx, VhdxSpec};
use crate::volume::{
    format_partition_ntfs, fsctl_shrink_volume, get_file_retrieval_pointers, get_ntfs_volume_data,
    get_volume_bitmap, open_volume_rw, relocate_file_below_lcn, run_chkdsk_scan,
    verify_fixture_hashes, wait_for_volume, FileHashEntry,
};
use crate::win32::{
    hex_encode, to_wide_null, CreateFileW, OwnedHandle, Win32Error, ERROR_DISK_FULL,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    PARTITION_BASIC_DATA_GUID, PARTITION_STYLE_GPT, SHRINK_ABORT, SHRINK_COMMIT, SHRINK_PREPARE,
    SYNCHRONIZE,
};
use sha2::{Digest, Sha256};

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;
const DISK_SIZE: u64 = 4 * GIB;
const PART_OFFSET: u64 = MIB;
const PART_SIZE: u64 = 3584 * MIB; // 3.5 GiB

fn write_filler_file(path: &Path, size_bytes: usize, seed: u8) -> Result<String, Win32Error> {
    let mut f = File::create(path)
        .map_err(|e| Win32Error::from_code(format!("create({})", path.display()), e.raw_os_error().unwrap_or(0) as u32))?;
    let mut buf = vec![seed; 1024 * 1024];
    let mut hasher = Sha256::new();
    let mut rem = size_bytes;
    let mut block_idx = 0u8;
    while rem > 0 {
        let n = rem.min(buf.len());
        buf[0] = block_idx;
        if let Err(e) = f.write_all(&buf[..n]) {
            let code = e.raw_os_error().unwrap_or(0) as u32;
            return Err(Win32Error::from_code(
                format!("write({})", path.display()),
                code,
            ));
        }
        hasher.update(&buf[..n]);
        rem -= n;
        block_idx = block_idx.wrapping_add(1);
    }
    if let Err(e) = f.sync_all() {
        let code = e.raw_os_error().unwrap_or(0) as u32;
        return Err(Win32Error::from_code("sync_all", code));
    }
    Ok(hex_encode(&hasher.finalize()))
}

fn file_has_clusters_at_or_above(path: &Path, cutoff_lcn: i64) -> Result<bool, Win32Error> {
    let wide = to_wide_null(&path.to_string_lossy());
    let h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    let owned = OwnedHandle::from_raw(h)?;
    let exts = get_file_retrieval_pointers(owned.raw())?;
    Ok(exts.iter().any(|e| e.lcn + e.cluster_count > cutoff_lcn))
}

pub fn run_exp2(run_dir: &Path, keep_on_fail: bool, report: &mut LabReport) {
    eprintln!("[EXP-2] Running FSCTL_SHRINK_VOLUME semantics & MOVE_FILE experiment");
    let spec = VhdxSpec {
        size_bytes: DISK_SIZE,
        logical_sector_size: 512,
        physical_sector_size: 4096,
    };
    let mut vhdx = match ManagedVhdx::create_and_attach(run_dir, "exp2_gpt_512e", spec, keep_on_fail)
    {
        Ok(v) => v,
        Err(e) => {
            report.push(SubCaseResult {
                experiment: "EXP-2".to_string(),
                case_id: "setup".to_string(),
                status: "FAIL".to_string(),
                win32_error: Some(format!("{} ({})", e.name, e.code)),
                summary: format!("Failed to create VHDX: {e}"),
                details: json!({ "error": e }),
            });
            return;
        }
    };

    let setup = (|| -> Result<_, Win32Error> {
        let disk = vhdx.open_disk(false)?;
        create_disk(&disk, PARTITION_STYLE_GPT)?;
        let base = get_drive_layout_ex(&disk)?;
        let layout = base
            .with_fresh_partitions(
                &[NewPartitionSpec {
                    starting_offset: PART_OFFSET,
                    length: PART_SIZE,
                    gpt_type_guid: PARTITION_BASIC_DATA_GUID,
                    gpt_attributes: 0,
                    name: "EXP2_VOL".to_string(),
                }],
                512,
            )
            .map_err(|m| Win32Error::custom("with_fresh_partitions", m))?;
        set_drive_layout_ex(&disk, &layout)?;
        disk.update_properties()?;
        drop(disk);

        format_partition_ntfs(vhdx.disk_number(), 1, "EXP2_VOL")?;
        let vol = wait_for_volume(vhdx.disk_number(), PART_OFFSET, Duration::from_secs(15))?;
        Ok(vol)
    })();

    let vol = match setup {
        Ok(v) => v,
        Err(e) => {
            vhdx.mark_failed();
            report.push(SubCaseResult {
                experiment: "EXP-2".to_string(),
                case_id: "setup".to_string(),
                status: "FAIL".to_string(),
                win32_error: Some(format!("{} ({})", e.name, e.code)),
                summary: format!("EXP-2 setup failed: {e}"),
                details: json!({ "error": e }),
            });
            return;
        }
    };

    // Inspect clean NTFS geometry & highest system metadata cluster
    let (ntfs, cutoff_lcn, target_sectors, baseline_highest_lcn) = {
        let h = match open_volume_rw(&vol.device_path) {
            Ok(h) => h,
            Err(e) => {
                vhdx.mark_failed();
                report.push(SubCaseResult {
                    experiment: "EXP-2".to_string(),
                    case_id: "setup_ntfs_info".to_string(),
                    status: "FAIL".to_string(),
                    win32_error: Some(format!("{} ({})", e.name, e.code)),
                    summary: format!("Failed to open volume: {e}"),
                    details: json!({ "error": e }),
                });
                return;
            }
        };
        let ntfs = match get_ntfs_volume_data(h.raw()) {
            Ok(d) => d,
            Err(e) => {
                vhdx.mark_failed();
                report.push(SubCaseResult {
                    experiment: "EXP-2".to_string(),
                    case_id: "setup_ntfs_info".to_string(),
                    status: "FAIL".to_string(),
                    win32_error: Some(format!("{} ({})", e.name, e.code)),
                    summary: format!("FSCTL_GET_NTFS_VOLUME_DATA failed: {e}"),
                    details: json!({ "error": e }),
                });
                return;
            }
        };
        let bmp = match get_volume_bitmap(h.raw()) {
            Ok(b) => b,
            Err(e) => {
                vhdx.mark_failed();
                report.push(SubCaseResult {
                    experiment: "EXP-2".to_string(),
                    case_id: "setup_bitmap".to_string(),
                    status: "FAIL".to_string(),
                    win32_error: Some(format!("{} ({})", e.name, e.code)),
                    summary: format!("FSCTL_GET_VOLUME_BITMAP failed: {e}"),
                    details: json!({ "error": e }),
                });
                return;
            }
        };
        let baseline_highest = bmp.highest_allocated_cluster().unwrap_or(0);
        let shrink_clusters = (512 * MIB / u64::from(ntfs.bytes_per_cluster)) as i64;
        let default_cutoff = ntfs.total_clusters - shrink_clusters;
        // Keep cutoff strictly above immovable fresh-format system metadata clusters
        let cutoff = default_cutoff.max(baseline_highest + 2048);
        let sectors_per_cluster = i64::from(ntfs.bytes_per_cluster / ntfs.bytes_per_sector);
        let target_sec = cutoff * sectors_per_cluster;
        (ntfs, cutoff, target_sec, baseline_highest)
    };

    // Manufacture tail-occupied clusters: fill ~92% of volume in 32 MiB files, then delete front files
    let work_dir = Path::new(vol.fs_root()).join("exp2_files");
    if let Err(e) = fs::create_dir_all(&work_dir) {
        vhdx.mark_failed();
        report.push(SubCaseResult {
            experiment: "EXP-2".to_string(),
            case_id: "setup_tail".to_string(),
            status: "FAIL".to_string(),
            win32_error: None,
            summary: format!("create_dir_all failed: {e}"),
            details: json!({}),
        });
        return;
    }

    let file_sz = 32 * MIB as usize;
    let mut created_files: Vec<(PathBuf, String, String)> = Vec::new();
    for idx in 0..108usize {
        let rel = format!("exp2_files\\chunk_{idx:03}.bin");
        let full = Path::new(vol.fs_root()).join(&rel);
        match write_filler_file(&full, file_sz, (idx as u8).wrapping_mul(17)) {
            Ok(hash) => created_files.push((full, rel, hash)),
            Err(e) if e.code == ERROR_DISK_FULL => break,
            Err(_) => break,
        }
        // Check if we already placed files into the tail zone
        if idx >= 85 {
            if let Ok(h) = open_volume_rw(&vol.device_path) {
                if let Ok(bmp) = get_volume_bitmap(h.raw()) {
                    if bmp.count_allocated_at_or_above(cutoff_lcn) >= 16384 {
                        break;
                    }
                }
            }
        }
    }

    // Delete front-only files to leave ample free space < cutoff_lcn while keeping tail files
    let mut tail_files: Vec<(PathBuf, FileHashEntry)> = Vec::new();
    for (path, rel, hash) in created_files {
        let in_tail = file_has_clusters_at_or_above(&path, cutoff_lcn).unwrap_or(false);
        if in_tail {
            tail_files.push((
                path,
                FileHashEntry {
                    rel_path: rel,
                    size_bytes: file_sz,
                    sha256: hash,
                },
            ));
        } else {
            let _ = fs::remove_file(&path);
        }
    }

    let tail_clusters_initial = open_volume_rw(&vol.device_path)
        .and_then(|h| get_volume_bitmap(h.raw()))
        .map(|b| b.count_allocated_at_or_above(cutoff_lcn))
        .unwrap_or(-1);

    // -----------------------------------------------------------------------
    // 2A: ShrinkPrepare(NewNumberOfSectors = target) vs (NewNumberOfSectors = 0)
    // -----------------------------------------------------------------------
    {
        let res_target = (|| -> Result<(), Win32Error> {
            let h = open_volume_rw(&vol.device_path)?;
            let r = fsctl_shrink_volume(h.raw(), SHRINK_PREPARE, target_sectors);
            if r.is_ok() {
                let _ = fsctl_shrink_volume(h.raw(), SHRINK_ABORT, 0);
            }
            r
        })();

        let res_zero = (|| -> Result<(), Win32Error> {
            let h = open_volume_rw(&vol.device_path)?;
            let r = fsctl_shrink_volume(h.raw(), SHRINK_PREPARE, 0);
            if r.is_ok() {
                let _ = fsctl_shrink_volume(h.raw(), SHRINK_ABORT, 0);
            }
            r
        })();

        let target_str = match &res_target {
            Ok(()) => "OK (0)".to_string(),
            Err(e) => format!("{} ({})", e.name, e.code),
        };
        let zero_str = match &res_zero {
            Ok(()) => "OK (0)".to_string(),
            Err(e) => format!("{} ({})", e.name, e.code),
        };
        report.push(SubCaseResult {
            experiment: "EXP-2".to_string(),
            case_id: "2A_PrepareParam".to_string(),
            status: if res_target.is_ok() { "PASS" } else { "FAIL" }.to_string(),
            win32_error: Some(format!("target={target_str}; zero={zero_str}")),
            summary: format!(
                "ShrinkPrepare(target={target_sectors})={target_str} | ShrinkPrepare(0)={zero_str}"
            ),
            details: json!({
                "total_sectors": ntfs.number_sectors,
                "total_clusters": ntfs.total_clusters,
                "baseline_highest_system_lcn": baseline_highest_lcn,
                "cutoff_lcn": cutoff_lcn,
                "target_sectors": target_sectors,
                "tail_files_count": tail_files.len(),
                "tail_clusters_initial": tail_clusters_initial,
                "prepare_target_result": res_target.err(),
                "prepare_zero_result": res_zero.err(),
            }),
        });
    }

    // -----------------------------------------------------------------------
    // 2B: Direct ShrinkCommit with occupied tail clusters (without MOVE_FILE)
    //     + 2D: Unfreezing tail via explicit ShrinkAbort vs CloseHandle
    // -----------------------------------------------------------------------
    let mut case_2d_result: Option<SubCaseResult> = None;
    {
        match open_volume_rw(&vol.device_path) {
            Err(e) => {
                vhdx.mark_failed();
                report.push(SubCaseResult {
                    experiment: "EXP-2".to_string(),
                    case_id: "2B_CommitUnmovedTail".to_string(),
                    status: "FAIL".to_string(),
                    win32_error: Some(format!("{} ({})", e.name, e.code)),
                    summary: format!("Failed to open volume for 2B: {e}"),
                    details: json!({ "error": e }),
                });
            }
            Ok(h_2b) => {
                let prep_r = fsctl_shrink_volume(h_2b.raw(), SHRINK_PREPARE, target_sectors);
                let commit_r = match prep_r {
                    Ok(()) => fsctl_shrink_volume(h_2b.raw(), SHRINK_COMMIT, 0),
                    Err(e) => Err(e),
                };
                match &commit_r {
                    Err(e) => {
                        report.push(SubCaseResult {
                            experiment: "EXP-2".to_string(),
                            case_id: "2B_CommitUnmovedTail".to_string(),
                            status: "EXPECTED_ERR".to_string(),
                            win32_error: Some(format!("{} ({})", e.name, e.code)),
                            summary: format!(
                                "ShrinkCommit with {} tail clusters returned {} ({})",
                                tail_clusters_initial, e.name, e.code
                            ),
                            details: json!({
                                "tail_clusters_initial": tail_clusters_initial,
                                "commit_error": e,
                            }),
                        });
                    }
                    Ok(()) => {
                        report.push(SubCaseResult {
                            experiment: "EXP-2".to_string(),
                            case_id: "2B_CommitUnmovedTail".to_string(),
                            status: "FAIL".to_string(),
                            win32_error: Some("ERROR_SUCCESS (0)".to_string()),
                            summary: "ShrinkCommit unexpectedly succeeded despite occupied tail clusters".to_string(),
                            details: json!({ "tail_clusters_initial": tail_clusters_initial }),
                        });
                    }
                }

                // --- 2D-1: Verify freeze & explicit ShrinkAbort unfreezes tail ---
                // Calculate free space strictly below cutoff_lcn so we can allocate a probe
                // that overflows the front zone and MUST tap the tail zone to succeed.
                let free_below_bytes: u64 = get_volume_bitmap(h_2b.raw())
                    .map(|b| {
                        let free_c: i64 = b
                            .find_free_runs_below(cutoff_lcn)
                            .iter()
                            .map(|(_, l)| *l)
                            .sum();
                        (free_c.max(0) as u64) * u64::from(ntfs.bytes_per_cluster)
                    })
                    .unwrap_or(0);

                // Helper to allocate a series of 64 MiB probe files exceeding free_below_bytes
                let probe_dir = Path::new(vol.fs_root()).join("exp2_probe");
                let _ = fs::create_dir_all(&probe_dir);
                let target_probe_bytes = free_below_bytes + 128 * MIB;
                let try_fill_beyond_cutoff = |tag: &str| -> Result<u64, Win32Error> {
                    let mut written = 0u64;
                    let mut idx = 0usize;
                    let step = 64 * MIB as usize;
                    while written < target_probe_bytes {
                        let p = probe_dir.join(format!("{tag}_{idx:03}.tmp"));
                        let this_sz = (target_probe_bytes - written).min(step as u64) as usize;
                        write_filler_file(&p, this_sz, 0x5A)?;
                        written += this_sz as u64;
                        idx += 1;
                    }
                    Ok(written)
                };
                let cleanup_probes = || {
                    if let Ok(rd) = fs::read_dir(&probe_dir) {
                        for e in rd.flatten() {
                            let _ = fs::remove_file(e.path());
                        }
                    }
                };

                let frozen_err_before_abort = try_fill_beyond_cutoff("frozen1").err();
                cleanup_probes();

                let abort_call = fsctl_shrink_volume(h_2b.raw(), SHRINK_ABORT, 0);
                let after_abort = try_fill_beyond_cutoff("after_abort");
                cleanup_probes();
                drop(h_2b);

                // --- 2D-2: Verify CloseHandle without ShrinkAbort also unfreezes tail ---
                let (frozen_err_before_close, after_close) = match open_volume_rw(&vol.device_path)
                {
                    Ok(h_close) => {
                        let _ = fsctl_shrink_volume(h_close.raw(), SHRINK_PREPARE, target_sectors);
                        let ferr = try_fill_beyond_cutoff("frozen2").err();
                        cleanup_probes();
                        drop(h_close); // Direct CloseHandle without ShrinkAbort!
                        let aclose = try_fill_beyond_cutoff("after_close");
                        cleanup_probes();
                        (ferr, aclose)
                    }
                    Err(e) => (Some(e.clone()), Err(e)),
                };
                let _ = fs::remove_dir_all(&probe_dir);

                let both_unfroze = abort_call.is_ok() && after_abort.is_ok() && after_close.is_ok();
                if !both_unfroze {
                    vhdx.mark_failed();
                }
                case_2d_result = Some(SubCaseResult {
                    experiment: "EXP-2".to_string(),
                    case_id: "2D_UnfreezeAbortVsClose".to_string(),
                    status: if both_unfroze { "PASS" } else { "FAIL" }.to_string(),
                    win32_error: Some(format!(
                        "frozen1={}; frozen2={}",
                        frozen_err_before_abort
                            .as_ref()
                            .map(|e| format!("{}({})", e.name, e.code))
                            .unwrap_or_else(|| "NONE".into()),
                        frozen_err_before_close
                            .as_ref()
                            .map(|e| format!("{}({})", e.name, e.code))
                            .unwrap_or_else(|| "NONE".into()),
                    )),
                    summary: format!(
                        "ShrinkAbort unfreeze={}, CloseHandle unfreeze={} (probe={}MiB > free_front={}MiB)",
                        after_abort.is_ok(),
                        after_close.is_ok(),
                        target_probe_bytes / MIB,
                        free_below_bytes / MIB
                    ),
                    details: json!({
                        "free_below_cutoff_bytes": free_below_bytes,
                        "probe_bytes": target_probe_bytes,
                        "frozen_before_abort_err": frozen_err_before_abort,
                        "abort_call_err": abort_call.err(),
                        "after_abort_ok": after_abort.is_ok(),
                        "after_abort_err": after_abort.err(),
                        "frozen_before_close_err": frozen_err_before_close,
                        "after_close_ok": after_close.is_ok(),
                        "after_close_err": after_close.err(),
                    }),
                });
            }
        }
    }

    // -----------------------------------------------------------------------
    // 2C: FSCTL_MOVE_FILE relocate tail files below cutoff_lcn + ShrinkCommit
    // -----------------------------------------------------------------------
    {
        let res_2c = (|| -> Result<serde_json::Value, Win32Error> {
            let h = open_volume_rw(&vol.device_path)?;
            fsctl_shrink_volume(h.raw(), SHRINK_PREPARE, target_sectors)?;
            let bmp = get_volume_bitmap(h.raw())?;
            let tail_before = bmp.count_allocated_at_or_above(cutoff_lcn);
            let mut free_runs = bmp.find_free_runs_below(cutoff_lcn);

            let mut total_moved_clusters = 0usize;
            for (path, _) in &tail_files {
                total_moved_clusters +=
                    relocate_file_below_lcn(h.raw(), path, cutoff_lcn, &mut free_runs)?;
            }

            let bmp_after = get_volume_bitmap(h.raw())?;
            let tail_after = bmp_after.count_allocated_at_or_above(cutoff_lcn);
            fsctl_shrink_volume(h.raw(), SHRINK_COMMIT, 0)?;
            let ntfs_after = get_ntfs_volume_data(h.raw())?;
            drop(h);

            let expected: Vec<FileHashEntry> =
                tail_files.iter().map(|(_, entry)| entry.clone()).collect();
            let hash_res = verify_fixture_hashes(vol.fs_root(), &expected)?;
            let chkdsk = run_chkdsk_scan(&vol.chkdsk_target())?;

            Ok(json!({
                "tail_clusters_before": tail_before,
                "tail_clusters_after_move": tail_after,
                "clusters_moved": total_moved_clusters,
                "sectors_before": ntfs.number_sectors,
                "sectors_after": ntfs_after.number_sectors,
                "target_sectors": target_sectors,
                "sha256_all_matched": hash_res.all_matched(),
                "chkdsk_exit_code": chkdsk.exit_code,
            }))
        })();

        match res_2c {
            Ok(details) => {
                let sha_ok = details["sha256_all_matched"].as_bool().unwrap_or(false);
                let chk_ok = details["chkdsk_exit_code"].as_i64() == Some(0);
                let ok = sha_ok && chk_ok;
                if !ok {
                    vhdx.mark_failed();
                }
                report.push(SubCaseResult {
                    experiment: "EXP-2".to_string(),
                    case_id: "2C_MoveFileAndCommit".to_string(),
                    status: if ok { "PASS" } else { "FAIL" }.to_string(),
                    win32_error: Some("ERROR_SUCCESS (0)".to_string()),
                    summary: format!(
                        "Moved {} clusters, tail {}->{}, ShrinkCommit OK, sectors {}->{}, sha256={}, chkdsk={}",
                        details["clusters_moved"],
                        details["tail_clusters_before"],
                        details["tail_clusters_after_move"],
                        details["sectors_before"],
                        details["sectors_after"],
                        sha_ok,
                        details["chkdsk_exit_code"]
                    ),
                    details,
                });
            }
            Err(e) => {
                vhdx.mark_failed();
                report.push(SubCaseResult {
                    experiment: "EXP-2".to_string(),
                    case_id: "2C_MoveFileAndCommit".to_string(),
                    status: "FAIL".to_string(),
                    win32_error: Some(format!("{} ({})", e.name, e.code)),
                    summary: format!("2C MoveFile + Commit failed: {e}"),
                    details: json!({ "error": e }),
                });
            }
        }
    }

    if let Some(r2d) = case_2d_result {
        report.push(r2d);
    }
}
