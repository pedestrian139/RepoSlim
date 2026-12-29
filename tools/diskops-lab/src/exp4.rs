//! EXP-4: Double-barrier High->Low right-shift + real 50% `TerminateProcess` crash injection,
//! Checkpoint Journal SHA-256 resume, VBR/Backup-VBR `HiddenSectors` update, and
//! GPT vs MBR drive letter preservation & deterministic mount-point restoration.

use std::fs;
use std::path::{Path, PathBuf};
use std::ptr::null;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::json;

use crate::layout::{
    create_disk, get_drive_layout_ex, patch_ntfs_vbr_and_backup_on_disk, set_drive_layout_ex,
    NewPartitionSpec,
};
use crate::report::{LabReport, SubCaseResult};
use crate::shift::{execute_shift_with_journal, plan_shift_batches, ShiftDirection};
use crate::vhdx::{assert_in_sandbox, ManagedVhdx, SafeVirtualDiskHandle, VhdxSpec};
use crate::volume::{
    assign_drive_letter, format_partition_ntfs, get_volume_mount_points, pick_free_drive_letter,
    remove_mount_point, run_chkdsk_scan, verify_fixture_hashes, wait_for_volume,
    write_deterministic_fixture, LockedDismountedVolume,
};
use crate::win32::{
    to_wide_null, CloseHandle, CreateProcessW, GetExitCodeProcess, ProcessInformation,
    StartupInfoW, TerminateProcess, WaitForSingleObject, Win32Error, FALSE,
    PARTITION_BASIC_DATA_GUID, PARTITION_STYLE_GPT, PARTITION_STYLE_MBR, WAIT_OBJECT_0,
};

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;
const DISK_SIZE: u64 = 8 * GIB;
const P1_OFF: u64 = MIB;
const P1_LEN: u64 = 2 * GIB;
const P2_OFF: u64 = P1_OFF + P1_LEN;
const P2_LEN: u64 = 2 * GIB;
const SHIFT_DELTA: u64 = 512 * MIB;
const BATCH_SIZE: usize = 16 * MIB as usize;

#[derive(Clone, Debug)]
pub struct WorkerShiftArgs {
    pub disk_path: String,
    pub expected_size: u64,
    pub src_offset: u64,
    pub length: u64,
    pub shift_delta: u64,
    pub batch_size: usize,
    pub sector_size: u32,
    pub journal_path: PathBuf,
    pub pause_after_percent: u32,
    pub ready_signal_path: PathBuf,
}

/// Entry point executed inside the child worker process spawned for crash injection.
/// Still enforces Gate 1 (sandbox journal/signal) and Gate 3 (`SafeVirtualDiskHandle::open_verified`).
pub fn run_worker_shift(args: &WorkerShiftArgs) -> Result<(), Win32Error> {
    assert_in_sandbox(&args.journal_path);
    assert_in_sandbox(&args.ready_signal_path);

    let mut disk = SafeVirtualDiskHandle::open_verified(&args.disk_path, args.expected_size, true)?;
    let batches = plan_shift_batches(
        args.src_offset,
        args.length,
        args.shift_delta,
        args.batch_size,
        args.sector_size,
        ShiftDirection::RightHighToLow,
    )
    .map_err(|m| Win32Error::custom("worker plan_shift_batches", m))?;

    let _stats = execute_shift_with_journal(
        &mut disk,
        &batches,
        args.batch_size,
        Some(&args.journal_path),
        Some(args.pause_after_percent),
        Some(&args.ready_signal_path),
    )?;
    Ok(())
}

fn spawn_and_kill_worker_at_50pct(
    physical_path: &str,
    expected_size: u64,
    journal_path: &Path,
    signal_path: &Path,
) -> Result<(u32, String), Win32Error> {
    if signal_path.exists() {
        let _ = fs::remove_file(signal_path);
    }
    let exe = std::env::current_exe()
        .map_err(|e| Win32Error::custom("current_exe", e.to_string()))?;
    let cmd_str = format!(
        "\"{}\" --worker-shift --disk \"{}\" --expected-size {} --src-offset {} --length {} --shift-delta {} --batch-size {} --sector-size 512 --journal \"{}\" --pause-after-percent 50 --ready-signal \"{}\"",
        exe.display(),
        physical_path,
        expected_size,
        P2_OFF,
        P2_LEN,
        SHIFT_DELTA,
        BATCH_SIZE,
        journal_path.display(),
        signal_path.display()
    );
    let mut wide_cmd = to_wide_null(&cmd_str);
    let si = StartupInfoW::default();
    let mut pi = ProcessInformation::default();

    let ok = unsafe {
        CreateProcessW(
            null(),
            wide_cmd.as_mut_ptr(),
            null(),
            null(),
            FALSE,
            0,
            null(),
            null(),
            &si,
            &mut pi,
        )
    };
    if ok == FALSE {
        return Err(Win32Error::last("CreateProcessW(worker-shift)"));
    }

    let pid = pi.dw_process_id;
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut signal_text = String::new();
    let mut reached_50 = false;

    while Instant::now() < deadline {
        if signal_path.exists() {
            signal_text = fs::read_to_string(signal_path).unwrap_or_default().trim().to_string();
            reached_50 = true;
            break;
        }
        let wait_rc = unsafe { WaitForSingleObject(pi.h_process, 50) };
        if wait_rc == WAIT_OBJECT_0 {
            let mut exit_code = 0u32;
            unsafe {
                GetExitCodeProcess(pi.h_process, &mut exit_code);
                CloseHandle(pi.h_thread);
                CloseHandle(pi.h_process);
            }
            return Err(Win32Error::custom(
                "worker-shift",
                format!("child worker (pid={pid}) exited prematurely with code {exit_code} before reaching 50%"),
            ));
        }
    }

    if !reached_50 {
        unsafe {
            TerminateProcess(pi.h_process, 0xDEAD_BEEF);
            WaitForSingleObject(pi.h_process, 5000);
            CloseHandle(pi.h_thread);
            CloseHandle(pi.h_process);
        }
        return Err(Win32Error::custom(
            "worker-shift",
            format!("timed out waiting for worker (pid={pid}) to reach 50%"),
        ));
    }

    // Real forced process kill simulating instantaneous power failure!
    let kill_ok = unsafe { TerminateProcess(pi.h_process, 0xC000_013A) };
    if kill_ok == FALSE {
        let err = Win32Error::last("TerminateProcess");
        unsafe {
            CloseHandle(pi.h_thread);
            CloseHandle(pi.h_process);
        }
        return Err(err);
    }
    unsafe {
        WaitForSingleObject(pi.h_process, 5000);
        CloseHandle(pi.h_thread);
        CloseHandle(pi.h_process);
    }

    Ok((pid, signal_text))
}

fn run_exp4_single(
    label: &str,
    style: u32,
    run_dir: &Path,
    keep_on_fail: bool,
    report: &mut LabReport,
) {
    eprintln!("[EXP-4] Running crash-resume + drive-letter test on {label}");
    let spec = VhdxSpec {
        size_bytes: DISK_SIZE,
        logical_sector_size: 512,
        physical_sector_size: 4096,
    };
    let mut vhdx = match ManagedVhdx::create_and_attach(
        run_dir,
        &format!("exp4_{}", label.to_lowercase()),
        spec,
        keep_on_fail,
    ) {
        Ok(v) => v,
        Err(e) => {
            report.push(SubCaseResult {
                experiment: "EXP-4".to_string(),
                case_id: format!("{label}/CrashResumeAndLetter"),
                status: "FAIL".to_string(),
                win32_error: Some(format!("{} ({})", e.name, e.code)),
                summary: format!("VHDX creation failed: {e}"),
                details: json!({ "error": e }),
            });
            return;
        }
    };

    let p2_new_off = P2_OFF + SHIFT_DELTA;
    let journal_path = run_dir.join(format!("exp4_{}_journal.jsonl", label.to_lowercase()));
    let signal_path = run_dir.join(format!("exp4_{}_ready50.sig", label.to_lowercase()));

    let outcome = (|| -> Result<serde_json::Value, Win32Error> {
        // 1. Initialize disk + create P1 (2 GiB) & P2 (2 GiB)
        {
            let disk = vhdx.open_disk(false)?;
            create_disk(&disk, style)?;
            let base = get_drive_layout_ex(&disk)?;
            let layout = base
                .with_fresh_partitions(
                    &[
                        NewPartitionSpec {
                            starting_offset: P1_OFF,
                            length: P1_LEN,
                            gpt_type_guid: PARTITION_BASIC_DATA_GUID,
                            gpt_attributes: 0,
                            name: "EXP4_P1".to_string(),
                        },
                        NewPartitionSpec {
                            starting_offset: P2_OFF,
                            length: P2_LEN,
                            gpt_type_guid: PARTITION_BASIC_DATA_GUID,
                            gpt_attributes: 0,
                            name: "EXP4_P2".to_string(),
                        },
                    ],
                    512,
                )
                .map_err(|m| Win32Error::custom("with_fresh_partitions", m))?;
            set_drive_layout_ex(&disk, &layout)?;
            disk.update_properties()?;
        }

        format_partition_ntfs(vhdx.disk_number(), 1, "EXP4_P1")?;
        format_partition_ntfs(vhdx.disk_number(), 2, "EXP4_P2")?;
        let mut p2_vol = wait_for_volume(vhdx.disk_number(), P2_OFF, Duration::from_secs(15))?;

        // Ensure P2 has an explicit drive letter so we can measure GPT vs MBR preservation
        let orig_letter = if let Some(ch) = p2_vol.first_drive_letter() {
            ch
        } else {
            let free = pick_free_drive_letter()
                .ok_or_else(|| Win32Error::custom("pick_free_drive_letter", "no free drive letters"))?;
            assign_drive_letter(free, &p2_vol.volume_guid_path)?;
            p2_vol.mount_points = get_volume_mount_points(&p2_vol.volume_guid_path).unwrap_or_default();
            free
        };
        let orig_mount = format!("{orig_letter}:\\");

        // Write 64 MiB deterministic file tree (32 files x 2 MiB)
        let p2_hashes =
            write_deterministic_fixture(p2_vol.fs_root(), 0x4004, 32, 2 * MIB as usize)?;

        // 2. Lock + Flush + Dismount P2 in parent (held open across child TerminateProcess!)
        let p2_lock = LockedDismountedVolume::lock_and_dismount(&p2_vol.device_path)?;

        // 3. Spawn child worker and TerminateProcess at 50%
        let (killed_pid, kill_signal) = spawn_and_kill_worker_at_50pct(
            vhdx.physical_path(),
            DISK_SIZE,
            &journal_path,
            &signal_path,
        )?;

        // 4. Resume from Checkpoint Journal (verifies SHA-256 of last committed dest_k!)
        let mut disk = vhdx.open_disk(true)?;
        let batches = plan_shift_batches(
            P2_OFF,
            P2_LEN,
            SHIFT_DELTA,
            BATCH_SIZE,
            512,
            ShiftDirection::RightHighToLow,
        )
        .map_err(|m| Win32Error::custom("plan_shift_batches", m))?;
        let resume_stats = execute_shift_with_journal(
            &mut disk,
            &batches,
            BATCH_SIZE,
            Some(&journal_path),
            None,
            None,
        )?;

        // 5. Update NTFS Primary VBR + Backup VBR HiddenSectors -> FlushFileBuffers
        let vbr_patch = patch_ntfs_vbr_and_backup_on_disk(&disk, p2_new_off, P2_LEN, 512)?;

        // 6. Patch raw DRIVE_LAYOUT_INFORMATION_EX (StartingOffset + MBR HiddenSectors)
        let mut raw_layout = get_drive_layout_ex(&disk)?;
        raw_layout
            .patch_partition_offset_only(2, p2_new_off, 512)
            .map_err(|m| Win32Error::custom("patch_partition_offset_only", m))?;
        set_drive_layout_ex(&disk, &raw_layout)?;

        // 7. Release volume lock & trigger kernel PnP volume refresh
        p2_lock.release();
        disk.update_properties()?;
        drop(disk);

        // Give Windows Volume Manager a moment to mount & assign/preserve drive letters
        thread::sleep(Duration::from_millis(800));
        let p2_after = wait_for_volume(vhdx.disk_number(), p2_new_off, Duration::from_secs(15))?;
        let mps_immediately_after =
            get_volume_mount_points(&p2_after.volume_guid_path).unwrap_or_default();
        let auto_preserved = mps_immediately_after
            .iter()
            .any(|m| m.eq_ignore_ascii_case(&orig_mount));

        // 8. If drive letter drifted or disappeared (expected on MBR), restore via (DiskNumber, NewStartingOffset)
        let mut restore_attempted = false;
        let mut restore_ok = auto_preserved;
        let mut restore_err: Option<Win32Error> = None;
        if !auto_preserved {
            restore_attempted = true;
            for drifted in &mps_immediately_after {
                let _ = remove_mount_point(drifted);
            }
            let _ = remove_mount_point(&orig_mount);
            match assign_drive_letter(orig_letter, &p2_after.volume_guid_path) {
                Ok(()) => {
                    let after_restore =
                        get_volume_mount_points(&p2_after.volume_guid_path).unwrap_or_default();
                    restore_ok = after_restore
                        .iter()
                        .any(|m| m.eq_ignore_ascii_case(&orig_mount));
                }
                Err(e) => {
                    restore_err = Some(e);
                    restore_ok = false;
                }
            }
        }
        let final_mps = get_volume_mount_points(&p2_after.volume_guid_path).unwrap_or_default();

        // 9. Verify chkdsk /scan + 100% SHA-256 via restored drive letter (or volume GUID)
        let verify_root = if restore_ok {
            orig_mount.clone()
        } else {
            p2_after.fs_root().to_string()
        };
        let chkdsk_target = if restore_ok {
            format!("{orig_letter}:")
        } else {
            p2_after.chkdsk_target()
        };
        let chk = run_chkdsk_scan(&chkdsk_target)?;
        let hashes = verify_fixture_hashes(&verify_root, &p2_hashes)?;

        // Clean up temporary mount point before VHDX detach
        for mp in &final_mps {
            let _ = remove_mount_point(mp);
        }

        Ok(json!({
            "disk_style": label,
            "killed_worker_pid": killed_pid,
            "kill_signal": kill_signal,
            "resume_stats": resume_stats,
            "vbr_patch": vbr_patch,
            "orig_drive_letter": orig_mount,
            "mount_points_immediately_after_shift": mps_immediately_after,
            "drive_letter_auto_preserved": auto_preserved,
            "drive_letter_restore_attempted": restore_attempted,
            "drive_letter_restored_ok": restore_ok,
            "drive_letter_restore_err": restore_err,
            "final_mount_points": final_mps,
            "chkdsk_exit_code": chk.exit_code,
            "sha256_all_matched": hashes.all_matched(),
            "sha256_matched_count": hashes.matched_files,
            "sha256_total_count": hashes.total_files,
        }))
    })();

    match outcome {
        Ok(details) => {
            let resume_verified = details["resume_stats"]["resume_hash_verified"].as_bool() == Some(true);
            let chk_ok = details["chkdsk_exit_code"].as_i64() == Some(0);
            let sha_ok = details["sha256_all_matched"].as_bool() == Some(true);
            let letter_ok = details["drive_letter_restored_ok"].as_bool() == Some(true);
            let all_ok = resume_verified && chk_ok && sha_ok && letter_ok;
            if !all_ok {
                vhdx.mark_failed();
            }
            report.push(SubCaseResult {
                experiment: "EXP-4".to_string(),
                case_id: format!("{label}/CrashResumeAndLetter"),
                status: if all_ok { "PASS" } else { "FAIL" }.to_string(),
                win32_error: Some("ERROR_SUCCESS (0)".to_string()),
                summary: format!(
                    "Killed at 50% -> resumed from batch {:?} (hash_ok={resume_verified}); chkdsk={}, sha256={}/{}; letter auto_preserved={}, final_ok={letter_ok}",
                    details["resume_stats"]["resumed_from_batch"],
                    details["chkdsk_exit_code"],
                    details["sha256_matched_count"],
                    details["sha256_total_count"],
                    details["drive_letter_auto_preserved"],
                ),
                details,
            });
        }
        Err(e) => {
            vhdx.mark_failed();
            report.push(SubCaseResult {
                experiment: "EXP-4".to_string(),
                case_id: format!("{label}/CrashResumeAndLetter"),
                status: "FAIL".to_string(),
                win32_error: Some(format!("{} ({})", e.name, e.code)),
                summary: format!("EXP-4 ({label}) failed: {e}"),
                details: json!({ "error": e }),
            });
        }
    }
}

pub fn run_exp4(run_dir: &Path, keep_on_fail: bool, report: &mut LabReport) {
    run_exp4_single("GPT-512e", PARTITION_STYLE_GPT, run_dir, keep_on_fail, report);
    run_exp4_single("MBR-512e", PARTITION_STYLE_MBR, run_dir, keep_on_fail, report);
}
