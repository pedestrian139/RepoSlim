//! Stage 3B real-machine VHDX acceptance test cases (CASE-1 .. CASE-6).
//!
//! Safety guarantees:
//! - Every VHDX, diskpart script, snapshot, journal, and junction lives strictly under
//!   `C:\Temp\reposlim_stage3b_verify\<run_id>\`.
//! - Every plan is sealed via `pipe_client::seal_virtual_only_plan` (`require_virtual_disk_only = true`).
//! - Zero calls to host `reagentc /disable` or `/enable`, zero `DISK_ATTRIBUTE_OFFLINE`, zero `fveapi`.

use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use diskops_proto::{
    decode_and_verify_shift_journal, DiskOpKind, PartitionLocator, RollbackScope, ShiftJournalPhase,
};
use serde_json::json;

use crate::pipe_client::{run_helper_streaming, seal_virtual_only_plan};
use crate::report::{CaseResult, VerifyReport};
use crate::trace;
use crate::vhdx::{
    assert_in_sandbox, inspect_disk_readonly, list_volumes_on_disk, read_disk_bytes_readonly,
    run_chkdsk_scan, run_pwsh, verify_fixture_hashes, wait_for_volume, write_deterministic_file,
    write_deterministic_fixture, ManagedVhdx, VhdxSpec,
};

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;
const GPT_WINRE_GUID_LOWER: &str = "de94bba4-06d1-4d40-a16a-bfd50179d6ac";

fn run_diskpart(run_dir: &Path, label: &str, script: &str) -> Result<(), String> {
    let script_path = run_dir.join(format!("diskpart_{label}.txt"));
    assert_in_sandbox(&script_path);
    fs::write(&script_path, script.replace('\n', "\r\n"))
        .map_err(|e| format!("write diskpart script: {e}"))?;
    let output = Command::new("diskpart.exe")
        .args(["/s", &script_path.to_string_lossy()])
        .output()
        .map_err(|e| format!("spawn diskpart.exe: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "diskpart({label}) failed ({:?}): {}\n{}",
            output.status.code(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(())
}

fn finish_case(
    report: &mut VerifyReport,
    vhdx: &mut ManagedVhdx,
    case_id: &str,
    title: &str,
    started: Instant,
    outcome: Result<(String, serde_json::Value), (String, serde_json::Value)>,
) {
    let (status, summary, details) = match outcome {
        Ok((s, d)) => ("PASS".to_string(), s, d),
        Err((s, d)) => {
            vhdx.mark_failed();
            ("FAIL".to_string(), s, d)
        }
    };
    report.push(CaseResult {
        case_id: case_id.to_string(),
        title: title.to_string(),
        status,
        elapsed_ms: started.elapsed().as_millis() as u64,
        summary,
        details,
    });
}

fn read_vbr_hidden_sectors(disk_number: u32, start_off: u64, sec: u32) -> Result<(u32, u32), String> {
    let pri = read_disk_bytes_readonly(disk_number, start_off, sec as usize)?;
    if pri.len() < 512 || &pri[3..11] != b"NTFS    " {
        return Err(format!("primary VBR at 0x{start_off:X} is not NTFS"));
    }
    let pri_hidden = u32::from_le_bytes(pri[0x1C..0x20].try_into().unwrap());
    let total_secs = u64::from_le_bytes(pri[0x28..0x30].try_into().unwrap());
    let bkp_off = start_off + total_secs * u64::from(sec);
    let bkp = read_disk_bytes_readonly(disk_number, bkp_off, sec as usize)?;
    if bkp.len() < 512 || &bkp[3..11] != b"NTFS    " {
        return Err(format!("backup VBR at 0x{bkp_off:X} is not NTFS"));
    }
    let bkp_hidden = u32::from_le_bytes(bkp[0x1C..0x20].try_into().unwrap());
    Ok((pri_hidden, bkp_hidden))
}

fn find_unmounted_or_drive_root(disk_number: u32, starting_offset: u64) -> Result<(String, crate::vhdx::VolumeInfo), String> {
    let vol = wait_for_volume(disk_number, starting_offset, Duration::from_secs(15))?;
    let root = vol
        .primary_drive_letter()
        .unwrap_or_else(|| vol.volume_guid_path.clone());
    Ok((root, vol))
}

fn check_chkdsk(target: &str) -> Result<(), String> {
    let res = run_chkdsk_scan(target)?;
    if res.exit_code != 0 {
        return Err(format!("chkdsk {target} /scan exit={}: {}", res.exit_code, res.stdout));
    }
    Ok(())
}

// ============================================================================
// CASE-1: GPT-512e End-to-End Rebootless C <- D (P1 Live Open Handle Online)
// ============================================================================
pub fn run_case1(run_dir: &Path, helper_path: &Path, keep_on_fail: bool, report: &mut VerifyReport) {
    let started = Instant::now();
    let case_id = "CASE-1";
    let title = "GPT-512e 端到端免重启 C <- D (P1 全程活句柄在线)";
    trace::log("CASE1_START");

    let spec = VhdxSpec {
        size_bytes: 4 * GIB,
        logical_sector_size: 512,
        physical_sector_size: 4096,
    };
    let mut vhdx = match ManagedVhdx::create_and_attach(run_dir, "case1_gpt512e", spec, keep_on_fail) {
        Ok(v) => v,
        Err(e) => {
            report.push(CaseResult {
                case_id: case_id.to_string(),
                title: title.to_string(),
                status: "FAIL".to_string(),
                elapsed_ms: started.elapsed().as_millis() as u64,
                summary: format!("VHDX attach failed: {e}"),
                details: json!({}),
            });
            return;
        }
    };

    let outcome = (|| -> Result<(String, serde_json::Value), (String, serde_json::Value)> {
        let disk = vhdx.disk_number();
        let dp = format!(
            "select disk {disk}\n\
             clean\n\
             convert gpt\n\
             create partition primary size=1228\n\
             format fs=ntfs quick label=SIM_C\n\
             assign\n\
             create partition primary size=2252\n\
             format fs=ntfs quick label=SIM_D\n\
             assign\n"
        );
        run_diskpart(run_dir, "case1", &dp).map_err(|e| (e, json!({})))?;
        let info = inspect_disk_readonly(disk).map_err(|e| (e, json!({})))?;
        let data_parts: Vec<_> = info
            .partitions
            .iter()
            .filter(|p| p.gpt_type_guid.as_deref() == Some("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7"))
            .cloned()
            .collect();
        if data_parts.len() != 2 {
            return Err((format!("expected 2 Basic Data partitions, got {}", data_parts.len()), json!({})));
        }
        let p1 = data_parts[0].clone();
        let p2 = data_parts[1].clone();
        let (p1_root, p1_vol) = find_unmounted_or_drive_root(disk, p1.starting_offset).map_err(|e| (e, json!({})))?;
        let (p2_root, p2_vol) = find_unmounted_or_drive_root(disk, p2.starting_offset).map_err(|e| (e, json!({})))?;
        let p2_orig_letter = p2_vol.primary_drive_letter();

        let p1_files = write_deterministic_fixture(&p1_root, "sim_c", 0xC101, 4, 2 * 1024 * 1024)
            .map_err(|e| (e, json!({})))?;
        let p2_files = write_deterministic_fixture(&p2_root, "sim_d", 0xD101, 16, 4 * 1024 * 1024)
            .map_err(|e| (e, json!({})))?;

        // Keep an OPEN read/write handle on P1 throughout the entire C <- D operation!
        let live_file_path = Path::new(&p1_root).join("sim_c\\live_handle.txt");
        let mut live_handle = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&live_file_path)
            .map_err(|e| (format!("open live handle on P1: {e}"), json!({})))?;
        live_handle.write_all(b"BEFORE_RECLAIM:").map_err(|e| (e.to_string(), json!({})))?;
        live_handle.sync_all().map_err(|e| (e.to_string(), json!({})))?;

        let transfer_bytes = 768 * MIB;
        let bak_path = run_dir.join("case1.rslim-diskbak");
        let jrn_path = run_dir.join("case1_d.rslim-shiftjournal");
        let plan = seal_virtual_only_plan(
            "stage3b_case1".to_string(),
            disk,
            info.fingerprint,
            DiskOpKind::ReclaimRightPartitionToLeft {
                left_partition: PartitionLocator {
                    partition_number: p1.partition_number,
                    expected_starting_offset: p1.starting_offset,
                    expected_partition_length: p1.partition_length,
                },
                right_partition: PartitionLocator {
                    partition_number: p2.partition_number,
                    expected_starting_offset: p2.starting_offset,
                    expected_partition_length: p2.partition_length,
                },
                transfer_bytes,
                sandwiched_winre_partition: None,
                backup_path: bak_path.to_string_lossy().into_owned(),
                journal_path: jrn_path.to_string_lossy().into_owned(),
                winre_journal_path: None,
            },
            None,
            RollbackScope::NonSystemPartitionShift,
        )
        .map_err(|e| (e, json!({})))?;

        let exec = run_helper_streaming(helper_path, &plan).map_err(|e| (e, json!({})))?;
        if !exec.receipt.ok {
            return Err((
                format!("helper failed [{:?}]: {}", exec.receipt.error_code, exec.receipt.message),
                json!({ "receipt": exec.receipt }),
            ));
        }

        // Verify P1 live handle stayed valid and writable without closing!
        live_handle.write_all(b"AFTER_RECLAIM").map_err(|e| (format!("live handle write failed: {e}"), json!({})))?;
        live_handle.sync_all().map_err(|e| (e.to_string(), json!({})))?;
        live_handle.seek(SeekFrom::Start(0)).map_err(|e| (e.to_string(), json!({})))?;
        let mut live_content = String::new();
        live_handle.read_to_string(&mut live_content).map_err(|e| (e.to_string(), json!({})))?;
        drop(live_handle);
        if live_content != "BEFORE_RECLAIM:AFTER_RECLAIM" {
            return Err((format!("live handle content corrupted: {live_content}"), json!({})));
        }

        let after = inspect_disk_readonly(disk).map_err(|e| (e, json!({})))?;
        let p1_after = after.partitions.iter().find(|p| p.partition_number == p1.partition_number).unwrap();
        let p2_after = after.partitions.iter().find(|p| p.partition_number == p2.partition_number).unwrap();
        let (p1_root_a, p1_vol_a) = find_unmounted_or_drive_root(disk, p1_after.starting_offset).map_err(|e| (e, json!({})))?;
        let (p2_root_a, p2_vol_a) = find_unmounted_or_drive_root(disk, p2_after.starting_offset).map_err(|e| (e, json!({})))?;
        if p2_vol_a.primary_drive_letter() != p2_orig_letter {
            return Err((
                format!("P2 drive letter changed: {:?} -> {:?}", p2_orig_letter, p2_vol_a.primary_drive_letter()),
                json!({}),
            ));
        }
        check_chkdsk(&p1_vol_a.chkdsk_target()).map_err(|e| (e, json!({})))?;
        check_chkdsk(&p2_vol_a.chkdsk_target()).map_err(|e| (e, json!({})))?;
        let h1 = verify_fixture_hashes(&p1_root_a, &p1_files);
        let h2 = verify_fixture_hashes(&p2_root_a, &p2_files);
        if !h1.all_matched() || !h2.all_matched() {
            return Err(("SHA-256 mismatch after reclaim".to_string(), json!({ "p1": h1, "p2": h2 })));
        }
        let _ = p1_vol;
        Ok((
            format!(
                "P1 +{} MiB (live handle OK), P2 letter {:?} preserved, progress={} frames, chkdsk=0, SHA-256 100%",
                (p1_after.partition_length - p1.partition_length) / MIB,
                p2_orig_letter,
                exec.progress_events.len()
            ),
            json!({
                "snapshot_exists": bak_path.exists(),
                "p1_after": p1_after,
                "p2_after": p2_after,
                "receipt": exec.receipt
            }),
        ))
    })();

    finish_case(report, &mut vhdx, case_id, title, started, outcome);
}

// ============================================================================
// CASE-2: GPT-4Kn Overlapping Right-Shift (D=128 MiB < P2=1.5 GiB, B=16 MiB)
// ============================================================================
pub fn run_case2(run_dir: &Path, helper_path: &Path, keep_on_fail: bool, report: &mut VerifyReport) {
    let started = Instant::now();
    let case_id = "CASE-2";
    let title = "GPT-4Kn 重叠右移 (B<=D) 与主备 VBR 修补";
    trace::log("CASE2_START");

    let spec = VhdxSpec {
        size_bytes: 4 * GIB,
        logical_sector_size: 4096,
        physical_sector_size: 4096,
    };
    let mut vhdx = match ManagedVhdx::create_and_attach(run_dir, "case2_gpt4kn", spec, keep_on_fail) {
        Ok(v) => v,
        Err(e) => {
            report.push(CaseResult {
                case_id: case_id.to_string(),
                title: title.to_string(),
                status: "FAIL".to_string(),
                elapsed_ms: started.elapsed().as_millis() as u64,
                summary: format!("VHDX attach failed: {e}"),
                details: json!({}),
            });
            return;
        }
    };

    let outcome = (|| -> Result<(String, serde_json::Value), (String, serde_json::Value)> {
        let disk = vhdx.disk_number();
        let dp = format!(
            "select disk {disk}\n\
             clean\n\
             convert gpt\n\
             create partition primary size=1024\n\
             format fs=ntfs quick label=P1_4K\n\
             assign\n\
             create partition primary offset=1180672 size=1536\n\
             format fs=ntfs quick label=P2_4K\n\
             assign\n"
        );
        run_diskpart(run_dir, "case2", &dp).map_err(|e| (e, json!({})))?;
        let info = inspect_disk_readonly(disk).map_err(|e| (e, json!({})))?;
        let data_parts: Vec<_> = info
            .partitions
            .iter()
            .filter(|p| p.gpt_type_guid.as_deref() == Some("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7"))
            .cloned()
            .collect();
        let p2 = data_parts.get(1).cloned().ok_or_else(|| ("missing P2".to_string(), json!({})))?;
        let (p2_root, p2_vol) = find_unmounted_or_drive_root(disk, p2.starting_offset).map_err(|e| (e, json!({})))?;
        let p2_orig_letter = p2_vol.primary_drive_letter();

        let files = write_deterministic_fixture(&p2_root, "overlap4k", 0x4C02, 32, 8 * 1024 * 1024)
            .map_err(|e| (e, json!({})))?;
        let shift_d = 128 * MIB;
        let new_off = p2.starting_offset + shift_d;
        let bak_path = run_dir.join("case2.rslim-diskbak");
        let jrn_path = run_dir.join("case2.rslim-shiftjournal");

        let plan = seal_virtual_only_plan(
            "stage3b_case2".to_string(),
            disk,
            info.fingerprint,
            DiskOpKind::OnlineShiftPartitionRight {
                partition_number: p2.partition_number,
                expected_starting_offset: p2.starting_offset,
                expected_partition_length: p2.partition_length,
                new_starting_offset: new_off,
                journal_path: jrn_path.to_string_lossy().into_owned(),
                backup_path: bak_path.to_string_lossy().into_owned(),
                allow_inactive_winre: false,
                fault_inject_abort_after_chunks: None,
            },
            None,
            RollbackScope::NonSystemPartitionShift,
        )
        .map_err(|e| (e, json!({})))?;

        let exec = run_helper_streaming(helper_path, &plan).map_err(|e| (e, json!({})))?;
        if !exec.receipt.ok {
            return Err((format!("helper failed: {}", exec.receipt.message), json!({ "receipt": exec.receipt })));
        }

        let (pri_h, bkp_h) = read_vbr_hidden_sectors(disk, new_off, 4096).map_err(|e| (e, json!({})))?;
        let expected_h = (new_off / 4096) as u32;
        if pri_h != expected_h || bkp_h != expected_h {
            return Err((
                format!("4Kn VBR HiddenSectors mismatch: pri={pri_h}, bkp={bkp_h}, expected={expected_h}"),
                json!({}),
            ));
        }
        let (p2_root_a, p2_vol_a) = find_unmounted_or_drive_root(disk, new_off).map_err(|e| (e, json!({})))?;
        if p2_vol_a.primary_drive_letter() != p2_orig_letter {
            return Err(("P2 drive letter changed on 4Kn shift".to_string(), json!({})));
        }
        check_chkdsk(&p2_vol_a.chkdsk_target()).map_err(|e| (e, json!({})))?;
        let hv = verify_fixture_hashes(&p2_root_a, &files);
        if !hv.all_matched() {
            return Err(("SHA-256 mismatch on 4Kn shift".to_string(), json!({ "hashes": hv })));
        }
        Ok((
            format!("4Kn D=128MiB B=16MiB pri/bkp HiddenSectors={expected_h}, letter {:?}, chkdsk=0, SHA-256 100%", p2_orig_letter),
            json!({ "receipt": exec.receipt, "hashes": hv }),
        ))
    })();

    finish_case(report, &mut vhdx, case_id, title, started, outcome);
}

// ============================================================================
// CASE-3: Fault-Inject Mid-Shift Abort -> ResumePartitionShift Closed Loop
// ============================================================================
pub fn run_case3(run_dir: &Path, helper_path: &Path, keep_on_fail: bool, report: &mut VerifyReport) {
    let started = Instant::now();
    let case_id = "CASE-3";
    let title = "中途强中止 -> .rslim-shiftjournal 断点续传闭环";
    trace::log("CASE3_START");

    let spec = VhdxSpec {
        size_bytes: 4 * GIB,
        logical_sector_size: 512,
        physical_sector_size: 4096,
    };
    let mut vhdx = match ManagedVhdx::create_and_attach(run_dir, "case3_resume", spec, keep_on_fail) {
        Ok(v) => v,
        Err(e) => {
            report.push(CaseResult {
                case_id: case_id.to_string(),
                title: title.to_string(),
                status: "FAIL".to_string(),
                elapsed_ms: started.elapsed().as_millis() as u64,
                summary: format!("VHDX attach failed: {e}"),
                details: json!({}),
            });
            return;
        }
    };

    let outcome = (|| -> Result<(String, serde_json::Value), (String, serde_json::Value)> {
        let disk = vhdx.disk_number();
        let dp = format!(
            "select disk {disk}\n\
             clean\n\
             convert gpt\n\
             create partition primary size=1024\n\
             format fs=ntfs quick label=P1_RES\n\
             assign\n\
             create partition primary offset=1115136 size=1024\n\
             format fs=ntfs quick label=P2_RES\n\
             assign\n"
        );
        run_diskpart(run_dir, "case3", &dp).map_err(|e| (e, json!({})))?;
        let info = inspect_disk_readonly(disk).map_err(|e| (e, json!({})))?;
        let data_parts: Vec<_> = info
            .partitions
            .iter()
            .filter(|p| p.gpt_type_guid.as_deref() == Some("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7"))
            .cloned()
            .collect();
        let p2 = data_parts.get(1).cloned().ok_or_else(|| ("missing P2".to_string(), json!({})))?;
        let (p2_root, _p2_vol) = find_unmounted_or_drive_root(disk, p2.starting_offset).map_err(|e| (e, json!({})))?;
        let files = write_deterministic_fixture(&p2_root, "resume_data", 0x3303, 16, 4 * 1024 * 1024)
            .map_err(|e| (e, json!({})))?;

        let new_off = p2.starting_offset + 64 * MIB;
        let bak_path = run_dir.join("case3.rslim-diskbak");
        let jrn_path = run_dir.join("case3.rslim-shiftjournal");

        // 1. Trigger controlled abort after 20 chunks
        let abort_plan = seal_virtual_only_plan(
            "stage3b_case3_abort".to_string(),
            disk,
            info.fingerprint,
            DiskOpKind::OnlineShiftPartitionRight {
                partition_number: p2.partition_number,
                expected_starting_offset: p2.starting_offset,
                expected_partition_length: p2.partition_length,
                new_starting_offset: new_off,
                journal_path: jrn_path.to_string_lossy().into_owned(),
                backup_path: bak_path.to_string_lossy().into_owned(),
                allow_inactive_winre: false,
                fault_inject_abort_after_chunks: Some(20),
            },
            None,
            RollbackScope::NonSystemPartitionShift,
        )
        .map_err(|e| (e, json!({})))?;
        let abort_exec = run_helper_streaming(helper_path, &abort_plan).map_err(|e| (e, json!({})))?;
        if abort_exec.receipt.error_code.as_deref() != Some("FAULT_INJECTED_MID_SHIFT_ABORT") {
            return Err((
                format!("expected FAULT_INJECTED_MID_SHIFT_ABORT, got {:?}", abort_exec.receipt.error_code),
                json!({ "receipt": abort_exec.receipt }),
            ));
        }

        let jbytes = fs::read(&jrn_path).map_err(|e| (e.to_string(), json!({})))?;
        let jver = decode_and_verify_shift_journal(&jbytes).map_err(|e| (e.to_string(), json!({})))?;
        match jver.record.phase {
            ShiftJournalPhase::CopyingData { chunks_completed: 20, .. } => {}
            other => return Err((format!("expected chunks_completed=20, got {other:?}"), json!({}))),
        }
        let mid_info = inspect_disk_readonly(disk).map_err(|e| (e, json!({})))?;
        let mid_p2 = mid_info.partitions.iter().find(|p| p.partition_number == p2.partition_number).unwrap();
        if mid_p2.starting_offset != p2.starting_offset {
            return Err(("partition table must remain at old offset on mid-shift abort".to_string(), json!({})));
        }

        // 2. Resume cleanly from journal
        let resume_plan = seal_virtual_only_plan(
            "stage3b_case3_resume".to_string(),
            disk,
            mid_info.fingerprint,
            DiskOpKind::ResumePartitionShift {
                journal_path: jrn_path.to_string_lossy().into_owned(),
                expected_journal_sha256: Some(jver.journal_sha256.clone()),
                backup_path: bak_path.to_string_lossy().into_owned(),
            },
            None,
            RollbackScope::NonSystemPartitionShift,
        )
        .map_err(|e| (e, json!({})))?;
        let res_exec = run_helper_streaming(helper_path, &resume_plan).map_err(|e| (e, json!({})))?;
        if !res_exec.receipt.ok {
            return Err((format!("resume failed: {}", res_exec.receipt.message), json!({ "receipt": res_exec.receipt })));
        }
        let (p2_root_a, p2_vol_a) = find_unmounted_or_drive_root(disk, new_off).map_err(|e| (e, json!({})))?;
        check_chkdsk(&p2_vol_a.chkdsk_target()).map_err(|e| (e, json!({})))?;
        let hv = verify_fixture_hashes(&p2_root_a, &files);
        if !hv.all_matched() {
            return Err(("SHA-256 mismatch after resume".to_string(), json!({ "hashes": hv })));
        }
        Ok((
            "Aborted cleanly at chunk 20 (table untouched) -> resumed to 100%, chkdsk=0, SHA-256 100%".to_string(),
            json!({ "abort_receipt": abort_exec.receipt, "resume_receipt": res_exec.receipt }),
        ))
    })();

    finish_case(report, &mut vhdx, case_id, title, started, outcome);
}

// ============================================================================
// CASE-4: MBR-512e Overlapping Right-Shift + Explicit Drive Letter Restore
// ============================================================================
pub fn run_case4(run_dir: &Path, helper_path: &Path, keep_on_fail: bool, report: &mut VerifyReport) {
    let started = Instant::now();
    let case_id = "CASE-4";
    let title = "MBR-512e 重叠右移与盘符显式恢复";
    trace::log("CASE4_START");

    let spec = VhdxSpec {
        size_bytes: 4 * GIB,
        logical_sector_size: 512,
        physical_sector_size: 512,
    };
    let mut vhdx = match ManagedVhdx::create_and_attach(run_dir, "case4_mbr512e", spec, keep_on_fail) {
        Ok(v) => v,
        Err(e) => {
            report.push(CaseResult {
                case_id: case_id.to_string(),
                title: title.to_string(),
                status: "FAIL".to_string(),
                elapsed_ms: started.elapsed().as_millis() as u64,
                summary: format!("VHDX attach failed: {e}"),
                details: json!({}),
            });
            return;
        }
    };

    let outcome = (|| -> Result<(String, serde_json::Value), (String, serde_json::Value)> {
        let disk = vhdx.disk_number();
        let dp = format!(
            "select disk {disk}\n\
             clean\n\
             convert mbr\n\
             create partition primary size=1024\n\
             format fs=ntfs quick label=P1_MBR\n\
             assign\n\
             create partition primary offset=1180672 size=1536\n\
             format fs=ntfs quick label=P2_MBR\n\
             assign\n"
        );
        run_diskpart(run_dir, "case4", &dp).map_err(|e| (e, json!({})))?;
        let info = inspect_disk_readonly(disk).map_err(|e| (e, json!({})))?;
        let p2 = info.partitions.iter().find(|p| p.partition_number == 2).cloned()
            .ok_or_else(|| ("missing MBR P2".to_string(), json!({})))?;
        let (p2_root, p2_vol) = find_unmounted_or_drive_root(disk, p2.starting_offset).map_err(|e| (e, json!({})))?;
        let orig_letter = p2_vol.primary_drive_letter();

        let files = write_deterministic_fixture(&p2_root, "mbr_data", 0x4404, 16, 4 * 1024 * 1024)
            .map_err(|e| (e, json!({})))?;
        let new_off = p2.starting_offset + 128 * MIB;
        let bak_path = run_dir.join("case4.rslim-diskbak");
        let jrn_path = run_dir.join("case4.rslim-shiftjournal");

        let plan = seal_virtual_only_plan(
            "stage3b_case4".to_string(),
            disk,
            info.fingerprint,
            DiskOpKind::OnlineShiftPartitionRight {
                partition_number: p2.partition_number,
                expected_starting_offset: p2.starting_offset,
                expected_partition_length: p2.partition_length,
                new_starting_offset: new_off,
                journal_path: jrn_path.to_string_lossy().into_owned(),
                backup_path: bak_path.to_string_lossy().into_owned(),
                allow_inactive_winre: false,
                fault_inject_abort_after_chunks: None,
            },
            None,
            RollbackScope::NonSystemPartitionShift,
        )
        .map_err(|e| (e, json!({})))?;
        let exec = run_helper_streaming(helper_path, &plan).map_err(|e| (e, json!({})))?;
        if !exec.receipt.ok {
            return Err((format!("helper failed: {}", exec.receipt.message), json!({ "receipt": exec.receipt })));
        }

        let after = inspect_disk_readonly(disk).map_err(|e| (e, json!({})))?;
        let p2_a = after.partitions.iter().find(|p| p.partition_number == 2).unwrap();
        let expected_h = (new_off / 512) as u32;
        if p2_a.starting_offset != new_off || p2_a.mbr_hidden_sectors != Some(expected_h) {
            return Err((format!("MBR table mismatch: {p2_a:?}, expected hidden={expected_h}"), json!({})));
        }
        let (p2_root_a, p2_vol_a) = find_unmounted_or_drive_root(disk, new_off).map_err(|e| (e, json!({})))?;
        if p2_vol_a.primary_drive_letter() != orig_letter {
            return Err((
                format!("MBR drive letter not restored: {:?} -> {:?}", orig_letter, p2_vol_a.primary_drive_letter()),
                json!({}),
            ));
        }
        check_chkdsk(&p2_vol_a.chkdsk_target()).map_err(|e| (e, json!({})))?;
        let hv = verify_fixture_hashes(&p2_root_a, &files);
        if !hv.all_matched() {
            return Err(("SHA-256 mismatch on MBR shift".to_string(), json!({ "hashes": hv })));
        }
        Ok((
            format!("MBR offset=0x{new_off:X} HiddenSectors={expected_h} letter {:?} restored, chkdsk=0, SHA-256 100%", orig_letter),
            json!({ "receipt": exec.receipt, "p2_after": p2_a }),
        ))
    })();

    finish_case(report, &mut vhdx, case_id, title, started, outcome);
}

// ============================================================================
// CASE-5: Sandwiched WinRE Shift + C <- D Closed Loop (Zero Host reagentc Touch)
// ============================================================================
pub fn run_case5(run_dir: &Path, helper_path: &Path, keep_on_fail: bool, report: &mut VerifyReport) {
    let started = Instant::now();
    let case_id = "CASE-5";
    let title = "夹心 WinRE 右移 + C <- D 闭环 (绝不触碰宿主 reagentc)";
    trace::log("CASE5_START");

    let spec = VhdxSpec {
        size_bytes: 4 * GIB,
        logical_sector_size: 512,
        physical_sector_size: 4096,
    };
    let mut vhdx = match ManagedVhdx::create_and_attach(run_dir, "case5_winre", spec, keep_on_fail) {
        Ok(v) => v,
        Err(e) => {
            report.push(CaseResult {
                case_id: case_id.to_string(),
                title: title.to_string(),
                status: "FAIL".to_string(),
                elapsed_ms: started.elapsed().as_millis() as u64,
                summary: format!("VHDX attach failed: {e}"),
                details: json!({}),
            });
            return;
        }
    };

    let outcome = (|| -> Result<(String, serde_json::Value), (String, serde_json::Value)> {
        let disk = vhdx.disk_number();
        // Format WinRE with temporary letter to write mock Winre.wim, then remove letter and stamp GUID + attrs!
        let dp_setup = format!(
            "select disk {disk}\n\
             clean\n\
             convert gpt\n\
             create partition primary size=1024\n\
             format fs=ntfs quick label=P1_SYS\n\
             assign\n\
             create partition primary size=512\n\
             format fs=ntfs quick label=WINRE_SIM\n\
             assign\n\
             create partition primary size=1843\n\
             format fs=ntfs quick label=P2_DAT\n\
             assign\n"
        );
        run_diskpart(run_dir, "case5_setup", &dp_setup).map_err(|e| (e, json!({})))?;
        let info0 = inspect_disk_readonly(disk).map_err(|e| (e, json!({})))?;
        let data0: Vec<_> = info0
            .partitions
            .iter()
            .filter(|p| p.gpt_type_guid.as_deref() == Some("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7"))
            .cloned()
            .collect();
        if data0.len() != 3 {
            return Err((format!("expected 3 partitions, got {}", data0.len()), json!({})));
        }
        let (p1_root, _) = find_unmounted_or_drive_root(disk, data0[0].starting_offset).map_err(|e| (e, json!({})))?;
        let (w_root, _) = find_unmounted_or_drive_root(disk, data0[1].starting_offset).map_err(|e| (e, json!({})))?;
        let (p2_root, _) = find_unmounted_or_drive_root(disk, data0[2].starting_offset).map_err(|e| (e, json!({})))?;

        let p1_files = write_deterministic_fixture(&p1_root, "sim_c", 0x5101, 4, 2 * 1024 * 1024).map_err(|e| (e, json!({})))?;
        let wim_path = Path::new(&w_root).join("Recovery\\WindowsRE\\Winre.wim");
        let wim_sha = write_deterministic_file(&wim_path, 16 * 1024 * 1024, 0x5202).map_err(|e| (e, json!({})))?;
        let p2_files = write_deterministic_fixture(&p2_root, "sim_d", 0x5303, 12, 4 * 1024 * 1024).map_err(|e| (e, json!({})))?;

        // Convert middle partition into authentic letterless WinRE GPT partition with PlatformRequired=0x1
        let dp_winre = format!(
            "select disk {disk}\n\
             select partition {}\n\
             remove\n\
             set id={GPT_WINRE_GUID_LOWER}\n\
             gpt attributes=0x0000000000000001\n",
            data0[1].partition_number
        );
        run_diskpart(run_dir, "case5_winre_tag", &dp_winre).map_err(|e| (e, json!({})))?;

        let info = inspect_disk_readonly(disk).map_err(|e| (e, json!({})))?;
        let p1 = info.partitions.iter().find(|p| p.partition_number == data0[0].partition_number).unwrap().clone();
        let winre_p = info.partitions.iter().find(|p| p.partition_number == data0[1].partition_number).unwrap().clone();
        let p2 = info.partitions.iter().find(|p| p.partition_number == data0[2].partition_number).unwrap().clone();

        let bak_path = run_dir.join("case5.rslim-diskbak");
        let jrn_d = run_dir.join("case5_d.rslim-shiftjournal");
        let jrn_w = run_dir.join("case5_winre.rslim-shiftjournal");

        let plan = seal_virtual_only_plan(
            "stage3b_case5".to_string(),
            disk,
            info.fingerprint,
            DiskOpKind::ReclaimRightPartitionToLeft {
                left_partition: PartitionLocator {
                    partition_number: p1.partition_number,
                    expected_starting_offset: p1.starting_offset,
                    expected_partition_length: p1.partition_length,
                },
                right_partition: PartitionLocator {
                    partition_number: p2.partition_number,
                    expected_starting_offset: p2.starting_offset,
                    expected_partition_length: p2.partition_length,
                },
                transfer_bytes: 512 * MIB,
                sandwiched_winre_partition: Some(PartitionLocator {
                    partition_number: winre_p.partition_number,
                    expected_starting_offset: winre_p.starting_offset,
                    expected_partition_length: winre_p.partition_length,
                }),
                backup_path: bak_path.to_string_lossy().into_owned(),
                journal_path: jrn_d.to_string_lossy().into_owned(),
                winre_journal_path: Some(jrn_w.to_string_lossy().into_owned()),
            },
            None,
            RollbackScope::NonSystemPartitionShift,
        )
        .map_err(|e| (e, json!({})))?;
        let exec = run_helper_streaming(helper_path, &plan).map_err(|e| (e, json!({})))?;
        if !exec.receipt.ok {
            return Err((format!("helper failed: {}", exec.receipt.message), json!({ "receipt": exec.receipt })));
        }

        let after = inspect_disk_readonly(disk).map_err(|e| (e, json!({})))?;
        let w_a = after.partitions.iter().find(|p| p.partition_number == winre_p.partition_number).unwrap();
        if w_a.gpt_type_guid.as_deref() != Some(GPT_WINRE_GUID_LOWER) || (w_a.gpt_attributes & 0x1) == 0 {
            return Err((format!("WinRE metadata lost: {w_a:?}"), json!({})));
        }
        let w_vol = wait_for_volume(disk, w_a.starting_offset, Duration::from_secs(15)).map_err(|e| (e, json!({})))?;
        if w_vol.primary_drive_letter().is_some() {
            return Err((format!("WinRE unexpectedly gained drive letter: {:?}", w_vol.mount_points), json!({})));
        }
        let (p1_root_a, p1_vol_a) = find_unmounted_or_drive_root(disk, p1.starting_offset).map_err(|e| (e, json!({})))?;
        let p2_a = after.partitions.iter().find(|p| p.partition_number == p2.partition_number).unwrap();
        let (p2_root_a, p2_vol_a) = find_unmounted_or_drive_root(disk, p2_a.starting_offset).map_err(|e| (e, json!({})))?;

        check_chkdsk(&p1_vol_a.chkdsk_target()).map_err(|e| (e, json!({})))?;
        check_chkdsk(&w_vol.chkdsk_target()).map_err(|e| (e, json!({})))?;
        check_chkdsk(&p2_vol_a.chkdsk_target()).map_err(|e| (e, json!({})))?;

        let h1 = verify_fixture_hashes(&p1_root_a, &p1_files);
        let hw = verify_fixture_hashes(
            &w_vol.volume_guid_path,
            &[crate::vhdx::FileHashEntry {
                rel_path: "Recovery\\WindowsRE\\Winre.wim".to_string(),
                size_bytes: 16 * 1024 * 1024,
                sha256: wim_sha,
            }],
        );
        let h2 = verify_fixture_hashes(&p2_root_a, &p2_files);
        if !h1.all_matched() || !hw.all_matched() || !h2.all_matched() {
            return Err(("SHA-256 mismatch in CASE-5".to_string(), json!({ "p1": h1, "winre": hw, "p2": h2 })));
        }
        Ok((
            "P1 +512MiB, WinRE shifted intact (GUID/Attrs=0x1/letterless/Winre.wim SHA-256), 3-vol chkdsk=0".to_string(),
            json!({ "winre_after": w_a, "receipt": exec.receipt }),
        ))
    })();

    finish_case(report, &mut vhdx, case_id, title, started, outcome);
}

// ============================================================================
// CASE-6: Busy Volume Fail-Fast + Self-Journal / Junction / OOB Hard Blocks
// ============================================================================
pub fn run_case6(run_dir: &Path, helper_path: &Path, keep_on_fail: bool, report: &mut VerifyReport) {
    let started = Instant::now();
    let case_id = "CASE-6";
    let title = "忙卷 Fail-Fast 零写入 + Journal 自存/Junction/越界硬拦截";
    trace::log("CASE6_START");

    let spec = VhdxSpec {
        size_bytes: 4 * GIB,
        logical_sector_size: 512,
        physical_sector_size: 4096,
    };
    let mut vhdx = match ManagedVhdx::create_and_attach(run_dir, "case6_guards", spec, keep_on_fail) {
        Ok(v) => v,
        Err(e) => {
            report.push(CaseResult {
                case_id: case_id.to_string(),
                title: title.to_string(),
                status: "FAIL".to_string(),
                elapsed_ms: started.elapsed().as_millis() as u64,
                summary: format!("VHDX attach failed: {e}"),
                details: json!({}),
            });
            return;
        }
    };

    let outcome = (|| -> Result<(String, serde_json::Value), (String, serde_json::Value)> {
        let disk = vhdx.disk_number();
        let dp = format!(
            "select disk {disk}\n\
             clean\n\
             convert gpt\n\
             create partition primary size=1024\n\
             format fs=ntfs quick label=P1_GRD\n\
             assign\n\
             create partition primary size=2048\n\
             format fs=ntfs quick label=P2_GRD\n\
             assign\n"
        );
        run_diskpart(run_dir, "case6", &dp).map_err(|e| (e, json!({})))?;
        let info = inspect_disk_readonly(disk).map_err(|e| (e, json!({})))?;
        let data_parts: Vec<_> = info
            .partitions
            .iter()
            .filter(|p| p.gpt_type_guid.as_deref() == Some("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7"))
            .cloned()
            .collect();
        let p1 = data_parts[0].clone();
        let p2 = data_parts[1].clone();
        let (p2_root, p2_vol) = find_unmounted_or_drive_root(disk, p2.starting_offset).map_err(|e| (e, json!({})))?;

        // 1. Busy P2 exclusive handle -> TARGET_VOLUME_BUSY_CANNOT_LOCK (zero shrink!)
        let busy_file_path = Path::new(&p2_root).join("busy_lock.bin");
        let _busy_guard = {
            use std::os::windows::fs::OpenOptionsExt;
            OpenOptions::new()
                .create(true)
                .truncate(true)
                .read(true)
                .write(true)
                .share_mode(0)
                .open(&busy_file_path)
                .map_err(|e| (format!("open busy handle on P2: {e}"), json!({})))?
        };
        let bak_ok = run_dir.join("case6.rslim-diskbak");
        let jrn_ok = run_dir.join("case6.rslim-shiftjournal");
        let busy_plan = seal_virtual_only_plan(
            "stage3b_case6_busy".to_string(),
            disk,
            info.fingerprint.clone(),
            DiskOpKind::ReclaimRightPartitionToLeft {
                left_partition: PartitionLocator {
                    partition_number: p1.partition_number,
                    expected_starting_offset: p1.starting_offset,
                    expected_partition_length: p1.partition_length,
                },
                right_partition: PartitionLocator {
                    partition_number: p2.partition_number,
                    expected_starting_offset: p2.starting_offset,
                    expected_partition_length: p2.partition_length,
                },
                transfer_bytes: 256 * MIB,
                sandwiched_winre_partition: None,
                backup_path: bak_ok.to_string_lossy().into_owned(),
                journal_path: jrn_ok.to_string_lossy().into_owned(),
                winre_journal_path: None,
            },
            None,
            RollbackScope::NonSystemPartitionShift,
        )
        .map_err(|e| (e, json!({})))?;
        let r_busy = run_helper_streaming(helper_path, &busy_plan).map_err(|e| (e, json!({})))?;
        if r_busy.receipt.error_code.as_deref() != Some("TARGET_VOLUME_BUSY_CANNOT_LOCK") {
            return Err((format!("expected TARGET_VOLUME_BUSY_CANNOT_LOCK, got {:?}", r_busy.receipt.error_code), json!({ "r": r_busy.receipt })));
        }
        drop(_busy_guard);
        let p2_check = inspect_disk_readonly(disk).map_err(|e| (e, json!({})))?;
        let p2_len_after = p2_check.partitions.iter().find(|p| p.partition_number == p2.partition_number).unwrap().partition_length;
        if p2_len_after != p2.partition_length {
            return Err(("P2 length changed despite busy-lock rejection!".to_string(), json!({})));
        }

        // 2. Self-stored journal on P2 -> ROLLBACK_POLICY_REJECTED
        let self_jrn = Path::new(&p2_root).join("self.rslim-shiftjournal");
        let self_plan = seal_virtual_only_plan(
            "stage3b_case6_self".to_string(),
            disk,
            info.fingerprint.clone(),
            DiskOpKind::OnlineShiftPartitionRight {
                partition_number: p2.partition_number,
                expected_starting_offset: p2.starting_offset,
                expected_partition_length: p2.partition_length,
                new_starting_offset: p2.starting_offset + 64 * MIB,
                journal_path: self_jrn.to_string_lossy().into_owned(),
                backup_path: bak_ok.to_string_lossy().into_owned(),
                allow_inactive_winre: false,
                fault_inject_abort_after_chunks: None,
            },
            None,
            RollbackScope::NonSystemPartitionShift,
        )
        .map_err(|e| (e, json!({})))?;
        let r_self = run_helper_streaming(helper_path, &self_plan).map_err(|e| (e, json!({})))?;
        if r_self.receipt.error_code.as_deref() != Some("ROLLBACK_POLICY_REJECTED") {
            return Err((format!("expected ROLLBACK_POLICY_REJECTED (self), got {:?}", r_self.receipt.error_code), json!({ "r": r_self.receipt })));
        }

        // 3. NTFS Junction pointing to P2 -> ROLLBACK_POLICY_REJECTED
        let junc_dir = run_dir.join("junc_to_p2");
        assert_in_sandbox(&junc_dir);
        let mk_junc = run_pwsh(&format!(
            "New-Item -ItemType Junction -Path '{}' -Target '{}' -Force | Out-Null",
            junc_dir.display(),
            p2_root.trim_end_matches('\\')
        ))
        .map_err(|e| (e, json!({})))?;
        if mk_junc.exit_code != 0 {
            return Err((format!("create junction failed: {}", mk_junc.stderr), json!({})));
        }
        let junc_plan = seal_virtual_only_plan(
            "stage3b_case6_junc".to_string(),
            disk,
            info.fingerprint.clone(),
            DiskOpKind::OnlineShiftPartitionRight {
                partition_number: p2.partition_number,
                expected_starting_offset: p2.starting_offset,
                expected_partition_length: p2.partition_length,
                new_starting_offset: p2.starting_offset + 64 * MIB,
                journal_path: junc_dir.join("j.rslim-shiftjournal").to_string_lossy().into_owned(),
                backup_path: bak_ok.to_string_lossy().into_owned(),
                allow_inactive_winre: false,
                fault_inject_abort_after_chunks: None,
            },
            None,
            RollbackScope::NonSystemPartitionShift,
        )
        .map_err(|e| (e, json!({})))?;
        let r_junc = run_helper_streaming(helper_path, &junc_plan).map_err(|e| (e, json!({})))?;
        let _ = fs::remove_dir(&junc_dir);
        if r_junc.receipt.error_code.as_deref() != Some("ROLLBACK_POLICY_REJECTED") {
            return Err((format!("expected ROLLBACK_POLICY_REJECTED (junction), got {:?}", r_junc.receipt.error_code), json!({ "r": r_junc.receipt })));
        }

        // 4a. Protocol layer rejects shift past disk_length_bytes without spawning helper.
        let proto_oob_off = p2.starting_offset + 1536 * MIB;
        let proto_oob_err = match seal_virtual_only_plan(
            "stage3b_case6_proto_oob".to_string(),
            disk,
            info.fingerprint.clone(),
            DiskOpKind::OnlineShiftPartitionRight {
                partition_number: p2.partition_number,
                expected_starting_offset: p2.starting_offset,
                expected_partition_length: p2.partition_length,
                new_starting_offset: proto_oob_off,
                journal_path: jrn_ok.to_string_lossy().into_owned(),
                backup_path: bak_ok.to_string_lossy().into_owned(),
                allow_inactive_winre: false,
                fault_inject_abort_after_chunks: None,
            },
            None,
            RollbackScope::NonSystemPartitionShift,
        ) {
            Ok(_) => {
                return Err((
                    format!(
                        "protocol layer failed to reject shift past disk capacity (new_end={} > disk_len={})",
                        proto_oob_off.saturating_add(p2.partition_length),
                        info.fingerprint.disk_length_bytes
                    ),
                    json!({}),
                ));
            }
            Err(e) => e,
        };

        // 4b. Helper layer rejects shift inside backup GPT header/entries (new_end == disk_length_bytes > gpt_ceiling).
        let sec_u64 = u64::from(info.logical_sector_size);
        let last_usable_lba = info
            .gpt_last_usable_lba
            .ok_or_else(|| ("missing GPT LastUsableLba on CASE-6 disk".to_string(), json!({})))?;
        let gpt_ceiling = (last_usable_lba + 1) * sec_u64;
        let gpt_oob_off = info
            .fingerprint
            .disk_length_bytes
            .checked_sub(p2.partition_length)
            .ok_or_else(|| ("P2 length exceeds disk capacity".to_string(), json!({})))?;
        let gpt_oob_end = gpt_oob_off + p2.partition_length;
        if gpt_oob_off <= p2.starting_offset
            || gpt_oob_off - p2.starting_offset < MIB
            || !gpt_oob_off.is_multiple_of(sec_u64)
            || gpt_oob_end != info.fingerprint.disk_length_bytes
            || gpt_oob_end <= gpt_ceiling
        {
            return Err((
                format!(
                    "invalid CASE-6 GPT OOB geometry: start=0x{:X}, oob_off=0x{gpt_oob_off:X}, end=0x{gpt_oob_end:X}, gpt_ceiling=0x{gpt_ceiling:X}, disk_len=0x{:X}",
                    p2.starting_offset, info.fingerprint.disk_length_bytes
                ),
                json!({}),
            ));
        }

        let gpt_oob_plan = seal_virtual_only_plan(
            "stage3b_case6_gpt_oob".to_string(),
            disk,
            info.fingerprint.clone(),
            DiskOpKind::OnlineShiftPartitionRight {
                partition_number: p2.partition_number,
                expected_starting_offset: p2.starting_offset,
                expected_partition_length: p2.partition_length,
                new_starting_offset: gpt_oob_off,
                journal_path: jrn_ok.to_string_lossy().into_owned(),
                backup_path: bak_ok.to_string_lossy().into_owned(),
                allow_inactive_winre: false,
                fault_inject_abort_after_chunks: None,
            },
            None,
            RollbackScope::NonSystemPartitionShift,
        )
        .map_err(|e| (format!("expected backup-GPT OOB plan to pass proto seal: {e}"), json!({})))?;
        let r_oob = run_helper_streaming(helper_path, &gpt_oob_plan).map_err(|e| (e, json!({})))?;
        if r_oob.receipt.ok
            || !matches!(
                r_oob.receipt.error_code.as_deref(),
                Some("SHIFT_OUT_OF_BOUNDS" | "GPT_BACKUP_HEADER_BOUNDARY_EXCEEDED")
            )
        {
            return Err((
                format!(
                    "expected SHIFT_OUT_OF_BOUNDS or GPT_BACKUP_HEADER_BOUNDARY_EXCEEDED, got ok={} code={:?}",
                    r_oob.receipt.ok, r_oob.receipt.error_code
                ),
                json!({ "r": r_oob.receipt }),
            ));
        }

        let after_info = inspect_disk_readonly(disk).map_err(|e| (e, json!({})))?;
        if after_info.fingerprint != info.fingerprint || bak_ok.exists() || jrn_ok.exists() {
            return Err((
                "CASE-6 OOB rejection left unexpected disk or metadata writes".to_string(),
                json!({
                    "fingerprint_unchanged": after_info.fingerprint == info.fingerprint,
                    "bak_exists": bak_ok.exists(),
                    "jrn_exists": jrn_ok.exists()
                }),
            ));
        }
        check_chkdsk(&p2_vol.chkdsk_target()).map_err(|e| (e, json!({})))?;
        let _ = list_volumes_on_disk(disk);
        Ok((
            format!(
                "All 5 hard blocks verified: BUSY_LOCK (zero shrink), self-journal, junction, proto_oob rejected, helper_gpt_oob={:?} (zero writes, chkdsk=0)",
                r_oob.receipt.error_code
            ),
            json!({
                "busy": r_busy.receipt.error_code,
                "self": r_self.receipt.error_code,
                "junction": r_junc.receipt.error_code,
                "proto_oob_err": proto_oob_err,
                "helper_gpt_oob": r_oob.receipt.error_code,
                "gpt_ceiling": gpt_ceiling,
                "gpt_oob_end": gpt_oob_end,
                "chkdsk_exit_code": 0
            }),
        ))
    })();

    finish_case(report, &mut vhdx, case_id, title, started, outcome);
}
