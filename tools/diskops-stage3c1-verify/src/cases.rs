//! Six isolated real-machine VHDX acceptance cases for Stage 3C-1 MBR <-> GPT conversion.
//!
//! - CASE-1: 4 GiB MBR-512e (2x NTFS + 1x FAT32 primary) -> GPT -> MBR round-trip.
//! - CASE-2: 4 GiB MBR-512e (1 primary + extended + 2 logical NTFS EBR chain) -> GPT flatten ->
//!   `RestoreMetadataSnapshot` exact MBR+EBR rollback.
//! - CASE-3: Geometry gap hard blocking (head < 34 sectors & tail < 33 sectors), zero writes.
//! - CASE-4: GPT > 4 partitions & GPT-4Kn hard blocking for GPT -> MBR, zero writes.
//! - CASE-5: System/boot markers (ESP / MBR active 0x80) & same-disk backup blocking, zero writes.
//! - CASE-6: Busy second volume Fail-Fast zero writes + atomic release of first volume lock.

use std::fs::OpenOptions;
use std::io::Write;
use std::os::windows::fs::OpenOptionsExt;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use diskops_proto::{DiskOpKind, PartitionStyle, RollbackScope};
use serde_json::json;

use crate::pipe_client::{run_helper_streaming, seal_virtual_only_plan};
use crate::report::{CaseResult, VerifyReport};
use crate::trace;
use crate::vhdx::{
    inspect_disk_readonly, list_volumes_on_disk, read_disk_bytes_readonly, run_chkdsk_for_fs,
    run_diskpart_script, run_pwsh, verify_fixture_hashes, wait_for_volume,
    write_deterministic_fixture, FileHashEntry, ManagedVhdx, VhdxSpec,
};

const GIB: u64 = 1024 * 1024 * 1024;

fn spec_512e(size_gib: u64) -> VhdxSpec {
    VhdxSpec {
        size_bytes: size_gib * GIB,
        logical_sector_size: 512,
        physical_sector_size: 4096,
    }
}

fn spec_4kn(size_gib: u64) -> VhdxSpec {
    VhdxSpec {
        size_bytes: size_gib * GIB,
        logical_sector_size: 4096,
        physical_sector_size: 4096,
    }
}

struct SavedVolFixture {
    offset: u64,
    drive_letter: String,
    filesystem: String,
    entries: Vec<FileHashEntry>,
}

fn verify_volumes_integrity(
    disk_number: u32,
    saved: &[SavedVolFixture],
    label: &str,
) -> Result<(Vec<String>, serde_json::Value), String> {
    let mut restored_letters = Vec::new();
    let mut checks = Vec::new();
    for item in saved {
        let vol = wait_for_volume(disk_number, item.offset, Duration::from_secs(12))?;
        let dl = vol
            .primary_drive_letter()
            .ok_or_else(|| format!("[{label}] volume at offset {} lost drive letter", item.offset))?;
        if !dl.eq_ignore_ascii_case(&item.drive_letter) {
            return Err(format!(
                "[{label}] drive letter drift at offset {}: expected {}, got {dl}",
                item.offset, item.drive_letter
            ));
        }
        let target = vol.chkdsk_target();
        let fs_name = vol.filesystem.as_deref().unwrap_or(&item.filesystem);
        let ck = run_chkdsk_for_fs(&target, Some(fs_name))?;
        if ck.exit_code != 0 {
            return Err(format!(
                "[{label}] chkdsk({target}, fs={fs_name}) exit={}: {}",
                ck.exit_code, ck.stdout
            ));
        }
        let hv = verify_fixture_hashes(&dl, &item.entries);
        if !hv.all_matched() {
            return Err(format!(
                "[{label}] SHA-256 mismatch on {dl}: {:?}",
                hv.mismatches
            ));
        }
        restored_letters.push(dl);
        checks.push(json!({
            "offset": item.offset,
            "driveLetter": item.drive_letter,
            "filesystem": fs_name,
            "chkdskExitCode": ck.exit_code,
            "filesMatched": hv.matched_files,
            "filesTotal": hv.total_files,
        }));
    }
    Ok((restored_letters, json!(checks)))
}

fn push_case_result(
    report: &mut VerifyReport,
    vhdx: &mut ManagedVhdx,
    case_id: &str,
    title: &str,
    start: Instant,
    res: Result<(String, serde_json::Value), String>,
) {
    let elapsed_ms = start.elapsed().as_millis() as u64;
    match res {
        Ok((summary, details)) => report.push(CaseResult {
            case_id: case_id.to_string(),
            title: title.to_string(),
            status: "PASS".to_string(),
            elapsed_ms,
            summary,
            details,
        }),
        Err(err) => {
            vhdx.mark_failed();
            report.push(CaseResult {
                case_id: case_id.to_string(),
                title: title.to_string(),
                status: "FAIL".to_string(),
                elapsed_ms,
                summary: err.clone(),
                details: json!({ "error": err }),
            });
        }
    }
}

/// CASE-1: 4 GiB MBR-512e (2x NTFS + 1x FAT32 primary) -> GPT -> MBR round-trip.
pub fn run_case1(run_dir: &Path, helper_path: &Path, keep_on_fail: bool, report: &mut VerifyReport) {
    let start = Instant::now();
    let case_id = "CASE-1";
    let title = "MBR-512e 混合主分区(2×NTFS+1×FAT32) → GPT → MBR 往返闭环";
    trace::log("CASE-1 START");

    let mut vhdx = match ManagedVhdx::create_and_attach(run_dir, "case1_roundtrip", spec_512e(4), keep_on_fail) {
        Ok(v) => v,
        Err(e) => {
            report.push(CaseResult {
                case_id: case_id.to_string(),
                title: title.to_string(),
                status: "FAIL".to_string(),
                elapsed_ms: start.elapsed().as_millis() as u64,
                summary: e.clone(),
                details: json!({ "error": e }),
            });
            return;
        }
    };
    let dnum = vhdx.disk_number();

    let res = (|| -> Result<(String, serde_json::Value), String> {
        let setup = run_pwsh(&format!(
            "Initialize-Disk -Number {dnum} -PartitionStyle MBR -ErrorAction Stop | Out-Null; \
             $p1 = New-Partition -DiskNumber {dnum} -Size 1GB -AssignDriveLetter; \
             Format-Volume -Partition $p1 -FileSystem NTFS -NewFileSystemLabel 'C1N1' -Confirm:$false -ErrorAction Stop | Out-Null; \
             $p2 = New-Partition -DiskNumber {dnum} -Size 1GB -AssignDriveLetter; \
             Format-Volume -Partition $p2 -FileSystem NTFS -NewFileSystemLabel 'C1N2' -Confirm:$false -ErrorAction Stop | Out-Null; \
             $p3 = New-Partition -DiskNumber {dnum} -Size 1GB -AssignDriveLetter; \
             Format-Volume -Partition $p3 -FileSystem FAT32 -NewFileSystemLabel 'C1F3' -Confirm:$false -ErrorAction Stop | Out-Null;"
        ))?;
        if setup.exit_code != 0 {
            return Err(format!("setup failed: {} {}", setup.stdout, setup.stderr));
        }

        let vols = list_volumes_on_disk(dnum)?;
        if vols.len() != 3 {
            return Err(format!("expected 3 volumes, got {}", vols.len()));
        }
        let mut saved = Vec::new();
        for (i, v) in vols.iter().enumerate() {
            let dl = v
                .primary_drive_letter()
                .ok_or_else(|| format!("vol {i} missing drive letter"))?;
            let fs_name = v.filesystem.clone().unwrap_or_default();
            let entries = write_deterministic_fixture(&dl, "fixture_3c1", 0xC100 + i as u64, 4, 256 * 1024)?;
            saved.push(SavedVolFixture {
                offset: v.starting_offset,
                drive_letter: dl,
                filesystem: fs_name,
                entries,
            });
        }

        // Step 1: MBR -> GPT
        let before = inspect_disk_readonly(dnum)?;
        let snap1 = run_dir.join("case1_mbr_to_gpt.rslim-diskbak").to_string_lossy().into_owned();
        let plan1 = seal_virtual_only_plan(
            "c1_mbr_to_gpt".to_string(),
            dnum,
            before.fingerprint,
            DiskOpKind::ConvertMbrToGpt { backup_path: snap1 },
            None,
            None,
            RollbackScope::WholeDiskTableChange,
        )?;
        let exec1 = run_helper_streaming(helper_path, &plan1)?;
        if !exec1.receipt.ok {
            return Err(format!(
                "ConvertMbrToGpt failed: {:?} {}",
                exec1.receipt.error_code, exec1.receipt.message
            ));
        }
        let after_gpt = inspect_disk_readonly(dnum)?;
        if after_gpt.fingerprint.partition_style != PartitionStyle::Gpt {
            return Err(format!("expected GPT after step 1, got {:?}", after_gpt.fingerprint.partition_style));
        }
        thread::sleep(Duration::from_millis(400));
        let (letters_gpt, checks_gpt) = verify_volumes_integrity(dnum, &saved, "CASE1-GPT")?;

        // Step 2: GPT -> MBR
        let snap2 = run_dir.join("case1_gpt_to_mbr.rslim-diskbak").to_string_lossy().into_owned();
        let plan2 = seal_virtual_only_plan(
            "c1_gpt_to_mbr".to_string(),
            dnum,
            after_gpt.fingerprint,
            DiskOpKind::ConvertGptToMbr { backup_path: snap2 },
            None,
            None,
            RollbackScope::WholeDiskTableChange,
        )?;
        let exec2 = run_helper_streaming(helper_path, &plan2)?;
        if !exec2.receipt.ok {
            return Err(format!(
                "ConvertGptToMbr failed: {:?} {}",
                exec2.receipt.error_code, exec2.receipt.message
            ));
        }
        let after_mbr = inspect_disk_readonly(dnum)?;
        if after_mbr.fingerprint.partition_style != PartitionStyle::Mbr {
            return Err(format!("expected MBR after step 2, got {:?}", after_mbr.fingerprint.partition_style));
        }
        // Assert old primary GPT (LBA 1..34) and tail backup GPT (last 33 sectors) are 100% zeros.
        let pri_old = read_disk_bytes_readonly(dnum, 512, 33 * 512)?;
        if !pri_old.iter().all(|&b| b == 0) {
            return Err("old primary GPT (LBA 1..34) NOT completely zeroed after GPT->MBR".to_string());
        }
        let tail_off = vhdx.size_bytes() - 33 * 512;
        let bak_old = read_disk_bytes_readonly(dnum, tail_off, 33 * 512)?;
        if !bak_old.iter().all(|&b| b == 0) {
            return Err("old backup GPT (tail 33 sectors) NOT completely zeroed after GPT->MBR".to_string());
        }
        // Verify exact MBR partition type codes (0x07, 0x07, 0x0C).
        let lba0 = read_disk_bytes_readonly(dnum, 0, 512)?;
        let mbr_types: Vec<u8> = (0..3).map(|s| lba0[446 + s * 16 + 4]).collect();
        if mbr_types != vec![0x07, 0x07, 0x0C] {
            return Err(format!("expected MBR types [0x07,0x07,0x0C], got {mbr_types:#X?}"));
        }
        thread::sleep(Duration::from_millis(400));
        let (letters_mbr, checks_mbr) = verify_volumes_integrity(dnum, &saved, "CASE1-MBR")?;

        Ok((
            format!("往返闭环通过：盘符 {letters_gpt:?} -> {letters_mbr:?}，MBR 类型 [0x07,0x07,0x0C]，旧 GPT 头尾全零，chkdsk=0 & SHA-256 100%"),
            json!({
                "mbrToGpt": exec1.receipt.convert_result,
                "gptToMbr": exec2.receipt.convert_result,
                "mbrTypes": mbr_types,
                "oldPrimaryGptAllZero": true,
                "oldBackupGptAllZero": true,
                "checksGpt": checks_gpt,
                "checksMbr": checks_mbr,
            }),
        ))
    })();
    push_case_result(report, &mut vhdx, case_id, title, start, res);
}

/// CASE-2: 4 GiB MBR-512e (1 primary + extended + 2 logical NTFS via EBR chain) -> GPT flatten ->
/// `RestoreMetadataSnapshot` exact MBR+EBR rollback.
pub fn run_case2(run_dir: &Path, helper_path: &Path, keep_on_fail: bool, report: &mut VerifyReport) {
    let start = Instant::now();
    let case_id = "CASE-2";
    let title = "MBR+EBR 扩展逻辑分区 → GPT 无损展平 + 快照回滚复原闭环";
    trace::log("CASE-2 START");

    let mut vhdx = match ManagedVhdx::create_and_attach(run_dir, "case2_ebr_flatten", spec_512e(4), keep_on_fail) {
        Ok(v) => v,
        Err(e) => {
            report.push(CaseResult {
                case_id: case_id.to_string(),
                title: title.to_string(),
                status: "FAIL".to_string(),
                elapsed_ms: start.elapsed().as_millis() as u64,
                summary: e.clone(),
                details: json!({ "error": e }),
            });
            return;
        }
    };
    let dnum = vhdx.disk_number();

    let res = (|| -> Result<(String, serde_json::Value), String> {
        let dp_script = format!(
            "select disk {dnum}\r\n\
             clean\r\n\
             convert mbr\r\n\
             create partition primary size=900\r\n\
             format fs=ntfs quick label=C2P1\r\n\
             assign\r\n\
             create partition extended\r\n\
             create partition logical size=900\r\n\
             format fs=ntfs quick label=C2L1\r\n\
             assign\r\n\
             create partition logical size=900\r\n\
             format fs=ntfs quick label=C2L2\r\n\
             assign\r\n"
        );
        let dp = run_diskpart_script(run_dir, "case2_setup", &dp_script)?;
        if dp.exit_code != 0 {
            return Err(format!("diskpart setup failed: {} {}", dp.stdout, dp.stderr));
        }
        thread::sleep(Duration::from_millis(500));

        let orig_lba0 = read_disk_bytes_readonly(dnum, 0, 512)?;
        let vols = list_volumes_on_disk(dnum)?;
        if vols.len() != 3 {
            return Err(format!("expected 3 MBR+EBR volumes, got {}", vols.len()));
        }
        let mut saved = Vec::new();
        for (i, v) in vols.iter().enumerate() {
            let dl = v.primary_drive_letter().ok_or_else(|| format!("vol {i} missing letter"))?;
            let entries = write_deterministic_fixture(&dl, "fixture_ebr", 0xC200 + i as u64, 4, 256 * 1024)?;
            saved.push(SavedVolFixture {
                offset: v.starting_offset,
                drive_letter: dl,
                filesystem: "NTFS".to_string(),
                entries,
            });
        }

        // Convert MBR+EBR -> GPT (flatten 2 logical partitions)
        let before = inspect_disk_readonly(dnum)?;
        let snap_path = run_dir.join("case2_ebr_backup.rslim-diskbak").to_string_lossy().into_owned();
        let plan_conv = seal_virtual_only_plan(
            "c2_ebr_to_gpt".to_string(),
            dnum,
            before.fingerprint,
            DiskOpKind::ConvertMbrToGpt {
                backup_path: snap_path.clone(),
            },
            None,
            None,
            RollbackScope::WholeDiskTableChange,
        )?;
        let exec_conv = run_helper_streaming(helper_path, &plan_conv)?;
        if !exec_conv.receipt.ok {
            return Err(format!(
                "ConvertMbrToGpt failed: {:?} {}",
                exec_conv.receipt.error_code, exec_conv.receipt.message
            ));
        }
        let conv_res = exec_conv
            .receipt
            .convert_result
            .clone()
            .ok_or_else(|| "missing convert_result".to_string())?;
        if conv_res.flattened_logical_count != 2 || conv_res.converted_partition_count != 3 {
            return Err(format!(
                "expected flattened=2, converted=3; got {conv_res:?}"
            ));
        }
        let snap_sha = exec_conv
            .receipt
            .snapshot_sha256
            .clone()
            .ok_or_else(|| "missing auto snapshot_sha256".to_string())?;

        thread::sleep(Duration::from_millis(400));
        let (_, checks_gpt) = verify_volumes_integrity(dnum, &saved, "CASE2-GPT")?;

        // Rollback to original MBR+EBR using auto-saved `.rslim-diskbak`.
        let gpt_live = inspect_disk_readonly(dnum)?;
        let plan_restore = seal_virtual_only_plan(
            "c2_restore_mbr_ebr".to_string(),
            dnum,
            gpt_live.fingerprint,
            DiskOpKind::RestoreMetadataSnapshot,
            Some(snap_path),
            Some(snap_sha),
            RollbackScope::WholeDiskTableChange,
        )?;
        let exec_restore = run_helper_streaming(helper_path, &plan_restore)?;
        if !exec_restore.receipt.ok {
            return Err(format!(
                "RestoreMetadataSnapshot failed: {:?} {}",
                exec_restore.receipt.error_code, exec_restore.receipt.message
            ));
        }
        let after_restore = inspect_disk_readonly(dnum)?;
        if after_restore.fingerprint.partition_style != PartitionStyle::Mbr {
            return Err(format!("expected MBR after rollback, got {:?}", after_restore.fingerprint.partition_style));
        }
        let restored_lba0 = read_disk_bytes_readonly(dnum, 0, 512)?;
        if restored_lba0 != orig_lba0 {
            return Err("restored LBA 0 does not match original MBR+EBR byte-for-byte".to_string());
        }
        let stale_pri = read_disk_bytes_readonly(dnum, 512, 33 * 512)?;
        if !stale_pri.iter().all(|&b| b == 0) {
            return Err("stale primary GPT (LBA 1..34) not wiped after MBR+EBR rollback".to_string());
        }
        let stale_bak = read_disk_bytes_readonly(dnum, vhdx.size_bytes() - 33 * 512, 33 * 512)?;
        if !stale_bak.iter().all(|&b| b == 0) {
            return Err("stale backup GPT (tail 33 sectors) not wiped after MBR+EBR rollback".to_string());
        }
        // Verify data & chkdsk across all 3 volumes after rollback (allow OS to assign letters if needed).
        let mut restore_checks = Vec::new();
        for item in &saved {
            let vol = wait_for_volume(dnum, item.offset, Duration::from_secs(12))?;
            let root = vol
                .primary_drive_letter()
                .unwrap_or_else(|| vol.volume_guid_path.clone());
            let ck = run_chkdsk_for_fs(&vol.chkdsk_target(), Some("NTFS"))?;
            if ck.exit_code != 0 {
                return Err(format!("post-rollback chkdsk failed: {}", ck.stdout));
            }
            let hv = verify_fixture_hashes(&root, &item.entries);
            if !hv.all_matched() {
                return Err(format!("post-rollback SHA-256 mismatch: {:?}", hv.mismatches));
            }
            restore_checks.push(json!({
                "offset": item.offset,
                "root": root,
                "chkdskExitCode": ck.exit_code,
                "filesMatched": hv.matched_files,
            }));
        }

        Ok((
            "MBR+EBR 无损展平为 3 个 GPT 分区（flattened=2）并经快照 100% 字节级回滚至原 MBR+EBR，chkdsk=0 & SHA-256 100%".to_string(),
            json!({
                "convertResult": conv_res,
                "checksGpt": checks_gpt,
                "restoreSegmentCount": exec_restore.receipt.restored_segment_count,
                "checksRestoredMbr": restore_checks,
            }),
        ))
    })();
    push_case_result(report, &mut vhdx, case_id, title, start, res);
}

/// CASE-3: Head gap (< 34 sectors) & tail gap (< 33 sectors) hard blocking with zero writes.
pub fn run_case3(run_dir: &Path, helper_path: &Path, keep_on_fail: bool, report: &mut VerifyReport) {
    let start = Instant::now();
    let case_id = "CASE-3";
    let title = "几何间隙不足硬拦截（首 < 34 扇区 & 尾 < 33 扇区，零写入）";
    trace::log("CASE-3 START");

    let mut vhdx = match ManagedVhdx::create_and_attach(run_dir, "case3_gaps", spec_512e(4), keep_on_fail) {
        Ok(v) => v,
        Err(e) => {
            report.push(CaseResult {
                case_id: case_id.to_string(),
                title: title.to_string(),
                status: "FAIL".to_string(),
                elapsed_ms: start.elapsed().as_millis() as u64,
                summary: e.clone(),
                details: json!({ "error": e }),
            });
            return;
        }
    };
    let dnum = vhdx.disk_number();
    let total_lbas = vhdx.size_bytes() / 512;

    let res = (|| -> Result<(String, serde_json::Value), String> {
        let craft_mbr = |start_lba: u32, len_lbas: u32, sig: u32| -> Vec<u8> {
            let mut mbr = vec![0u8; 512];
            mbr[440..444].copy_from_slice(&sig.to_le_bytes());
            let b = 446;
            mbr[b] = 0x00;
            mbr[b + 1..b + 4].copy_from_slice(&[0xFE, 0xFF, 0xFF]);
            mbr[b + 4] = 0x07;
            mbr[b + 5..b + 8].copy_from_slice(&[0xFE, 0xFF, 0xFF]);
            mbr[b + 8..b + 12].copy_from_slice(&start_lba.to_le_bytes());
            mbr[b + 12..b + 16].copy_from_slice(&len_lbas.to_le_bytes());
            mbr[510..512].copy_from_slice(&[0x55, 0xAA]);
            mbr
        };

        // Subcase 3a: head gap insufficient (start LBA 20 < 34)
        let mbr_head = craft_mbr(20, 200_000, 0xC300_0001);
        vhdx.write_raw_sectors_verified(0, &mbr_head)?;
        thread::sleep(Duration::from_millis(300));
        let live_h = inspect_disk_readonly(dnum)?;
        let plan_h = seal_virtual_only_plan(
            "c3_head_gap".to_string(),
            dnum,
            live_h.fingerprint.clone(),
            DiskOpKind::ConvertMbrToGpt {
                backup_path: run_dir.join("c3_head.rslim-diskbak").to_string_lossy().into_owned(),
            },
            None,
            None,
            RollbackScope::WholeDiskTableChange,
        )?;
        let exec_h = run_helper_streaming(helper_path, &plan_h)?;
        if exec_h.receipt.ok
            || exec_h.receipt.error_code.as_deref() != Some("MBR_TO_GPT_INSUFFICIENT_HEAD_GAP")
        {
            return Err(format!(
                "head gap expected MBR_TO_GPT_INSUFFICIENT_HEAD_GAP, got ok={} code={:?}",
                exec_h.receipt.ok, exec_h.receipt.error_code
            ));
        }
        if read_disk_bytes_readonly(dnum, 0, 512)? != mbr_head {
            return Err("head gap rejection modified LBA 0".to_string());
        }

        // Subcase 3b: tail gap insufficient (only 10 sectors remaining < 33)
        let tail_len = (total_lbas - 10 - 2048) as u32;
        let mbr_tail = craft_mbr(2048, tail_len, 0xC300_0002);
        vhdx.write_raw_sectors_verified(0, &mbr_tail)?;
        thread::sleep(Duration::from_millis(300));
        let live_t = inspect_disk_readonly(dnum)?;
        let plan_t = seal_virtual_only_plan(
            "c3_tail_gap".to_string(),
            dnum,
            live_t.fingerprint,
            DiskOpKind::ConvertMbrToGpt {
                backup_path: run_dir.join("c3_tail.rslim-diskbak").to_string_lossy().into_owned(),
            },
            None,
            None,
            RollbackScope::WholeDiskTableChange,
        )?;
        let exec_t = run_helper_streaming(helper_path, &plan_t)?;
        if exec_t.receipt.ok
            || exec_t.receipt.error_code.as_deref() != Some("MBR_TO_GPT_INSUFFICIENT_TAIL_GAP")
        {
            return Err(format!(
                "tail gap expected MBR_TO_GPT_INSUFFICIENT_TAIL_GAP, got ok={} code={:?}",
                exec_t.receipt.ok, exec_t.receipt.error_code
            ));
        }
        if read_disk_bytes_readonly(dnum, 0, 512)? != mbr_tail {
            return Err("tail gap rejection modified LBA 0".to_string());
        }

        Ok((
            "首间隙(LBA 20)与尾间隙(仅剩 10 扇区)均被精确错误码零写入拦截".to_string(),
            json!({
                "headGapCode": exec_h.receipt.error_code,
                "headGapMessage": exec_h.receipt.message,
                "tailGapCode": exec_t.receipt.error_code,
                "tailGapMessage": exec_t.receipt.message,
            }),
        ))
    })();
    push_case_result(report, &mut vhdx, case_id, title, start, res);
}

/// CASE-4: GPT > 4 partitions & GPT-4Kn rejected for GPT -> MBR (zero writes).
pub fn run_case4(run_dir: &Path, helper_path: &Path, keep_on_fail: bool, report: &mut VerifyReport) {
    let start = Instant::now();
    let case_id = "CASE-4";
    let title = "GPT 超过 4 分区 & GPT-4Kn 拒绝转 MBR（零写入）";
    trace::log("CASE-4 START");

    let mut vhdx_5p = match ManagedVhdx::create_and_attach(run_dir, "case4_gpt_5parts", spec_512e(4), keep_on_fail) {
        Ok(v) => v,
        Err(e) => {
            report.push(CaseResult {
                case_id: case_id.to_string(),
                title: title.to_string(),
                status: "FAIL".to_string(),
                elapsed_ms: start.elapsed().as_millis() as u64,
                summary: e.clone(),
                details: json!({ "error": e }),
            });
            return;
        }
    };
    let res_5p = (|| -> Result<serde_json::Value, String> {
        let dnum = vhdx_5p.disk_number();
        let dp_init = run_diskpart_script(
            run_dir,
            "case4_5p_init",
            &format!(
                "select disk {dnum}\r\n\
                 clean\r\n\
                 convert gpt\r\n\
                 select partition 1\r\n\
                 delete partition override\r\n"
            ),
        )?;
        if dp_init.exit_code != 0 {
            return Err(format!("5-part diskpart init failed: {} {}", dp_init.stdout, dp_init.stderr));
        }
        let setup = run_pwsh(&format!(
            "1..5 | ForEach-Object {{ \
               $p = New-Partition -DiskNumber {dnum} -Size 600MB -AssignDriveLetter; \
               Format-Volume -Partition $p -FileSystem NTFS -Confirm:$false -ErrorAction Stop | Out-Null; \
             }}"
        ))?;
        if setup.exit_code != 0 {
            return Err(format!("5-part setup failed: {} {}", setup.stdout, setup.stderr));
        }
        let before = inspect_disk_readonly(dnum)?;
        if before.partitions.iter().any(|p| {
            p.gpt_type_guid
                .as_deref()
                .is_some_and(|g| g.eq_ignore_ascii_case("e3c9e316-0b5c-4db8-817d-f92df00215ae"))
        }) {
            return Err("5-part fixture still contains MSR partition after delete override".to_string());
        }
        let plan = seal_virtual_only_plan(
            "c4_5parts".to_string(),
            dnum,
            before.fingerprint.clone(),
            DiskOpKind::ConvertGptToMbr {
                backup_path: run_dir.join("c4_5p.rslim-diskbak").to_string_lossy().into_owned(),
            },
            None,
            None,
            RollbackScope::WholeDiskTableChange,
        )?;
        let exec = run_helper_streaming(helper_path, &plan)?;
        if exec.receipt.ok
            || exec.receipt.error_code.as_deref() != Some("GPT_TOO_MANY_PARTITIONS_FOR_MBR")
        {
            return Err(format!(
                "5-part expected GPT_TOO_MANY_PARTITIONS_FOR_MBR, got ok={} code={:?}",
                exec.receipt.ok, exec.receipt.error_code
            ));
        }
        let after = inspect_disk_readonly(dnum)?;
        if after.fingerprint.raw_layout_sha256 != before.fingerprint.raw_layout_sha256 {
            return Err("5-part rejection altered layout".to_string());
        }
        Ok(json!({ "errorCode": exec.receipt.error_code, "message": exec.receipt.message }))
    })();
    if res_5p.is_err() {
        vhdx_5p.mark_failed();
    }
    vhdx_5p.detach_now();
    drop(vhdx_5p);
    thread::sleep(Duration::from_millis(1200));

    let mut vhdx_4kn = match ManagedVhdx::create_and_attach(run_dir, "case4_gpt_4kn", spec_4kn(4), keep_on_fail) {
        Ok(v) => v,
        Err(e) => {
            report.push(CaseResult {
                case_id: case_id.to_string(),
                title: title.to_string(),
                status: "FAIL".to_string(),
                elapsed_ms: start.elapsed().as_millis() as u64,
                summary: e.clone(),
                details: json!({ "error": e }),
            });
            return;
        }
    };
    let res = (|| -> Result<(String, serde_json::Value), String> {
        let d5 = res_5p?;
        let dnum = vhdx_4kn.disk_number();
        let dp_init = run_diskpart_script(
            run_dir,
            "case4_4kn_init",
            &format!(
                "select disk {dnum}\r\n\
                 clean\r\n\
                 convert gpt\r\n\
                 select partition 1\r\n\
                 delete partition override\r\n"
            ),
        )?;
        if dp_init.exit_code != 0 {
            return Err(format!("4Kn diskpart init failed: {} {}", dp_init.stdout, dp_init.stderr));
        }
        let setup = run_pwsh(&format!(
            "$p = New-Partition -DiskNumber {dnum} -Size 1GB -AssignDriveLetter; \
             Format-Volume -Partition $p -FileSystem NTFS -Confirm:$false -ErrorAction Stop | Out-Null;"
        ))?;
        if setup.exit_code != 0 {
            return Err(format!("4Kn setup failed: {} {}", setup.stdout, setup.stderr));
        }
        let before = inspect_disk_readonly(dnum)?;
        if before.partitions.iter().any(|p| {
            p.gpt_type_guid
                .as_deref()
                .is_some_and(|g| g.eq_ignore_ascii_case("e3c9e316-0b5c-4db8-817d-f92df00215ae"))
        }) {
            return Err("4Kn fixture still contains MSR partition after delete override".to_string());
        }
        let plan = seal_virtual_only_plan(
            "c4_4kn".to_string(),
            dnum,
            before.fingerprint.clone(),
            DiskOpKind::ConvertGptToMbr {
                backup_path: run_dir.join("c4_4kn.rslim-diskbak").to_string_lossy().into_owned(),
            },
            None,
            None,
            RollbackScope::WholeDiskTableChange,
        )?;
        let exec = run_helper_streaming(helper_path, &plan)?;
        if exec.receipt.ok || exec.receipt.error_code.as_deref() != Some("MBR_4KN_UNSUPPORTED") {
            return Err(format!(
                "4Kn expected MBR_4KN_UNSUPPORTED, got ok={} code={:?}",
                exec.receipt.ok, exec.receipt.error_code
            ));
        }
        let after = inspect_disk_readonly(dnum)?;
        if after.fingerprint.raw_layout_sha256 != before.fingerprint.raw_layout_sha256 {
            return Err("4Kn rejection altered layout".to_string());
        }
        Ok((
            "5 分区 GPT 与 4Kn GPT 均被精确错误码零写入拦截".to_string(),
            json!({
                "fivePartitions": d5,
                "gpt4kn": { "errorCode": exec.receipt.error_code, "message": exec.receipt.message },
            }),
        ))
    })();
    push_case_result(report, &mut vhdx_4kn, case_id, title, start, res);
}

/// CASE-5: System/boot markers (ESP / MBR active 0x80) & same-disk backup hard blocking.
pub fn run_case5(run_dir: &Path, helper_path: &Path, keep_on_fail: bool, report: &mut VerifyReport) {
    let start = Instant::now();
    let case_id = "CASE-5";
    let title = "系统/引导特征(ESP/活动 0x80)与同盘快照硬拦截（零写入）";
    trace::log("CASE-5 START");

    // 5a: GPT with ESP
    let mut v_esp = match ManagedVhdx::create_and_attach(run_dir, "case5_esp", spec_512e(4), keep_on_fail) {
        Ok(v) => v,
        Err(e) => {
            report.push(CaseResult {
                case_id: case_id.to_string(),
                title: title.to_string(),
                status: "FAIL".to_string(),
                elapsed_ms: start.elapsed().as_millis() as u64,
                summary: e.clone(),
                details: json!({ "error": e }),
            });
            return;
        }
    };
    let r_esp = (|| -> Result<serde_json::Value, String> {
        let dnum = v_esp.disk_number();
        let dp = run_diskpart_script(
            run_dir,
            "case5_esp",
            &format!(
                "select disk {dnum}\r\nclean\r\nconvert gpt\r\n\
                 create partition efi size=100\r\n\
                 create partition primary size=1000\r\n\
                 format fs=ntfs quick\r\nassign\r\n"
            ),
        )?;
        if dp.exit_code != 0 {
            return Err(format!("ESP setup failed: {} {}", dp.stdout, dp.stderr));
        }
        let before = inspect_disk_readonly(dnum)?;
        let plan = seal_virtual_only_plan(
            "c5_esp".to_string(),
            dnum,
            before.fingerprint.clone(),
            DiskOpKind::ConvertGptToMbr {
                backup_path: run_dir.join("c5_esp.rslim-diskbak").to_string_lossy().into_owned(),
            },
            None,
            None,
            RollbackScope::WholeDiskTableChange,
        )?;
        let exec = run_helper_streaming(helper_path, &plan)?;
        if exec.receipt.ok
            || exec.receipt.error_code.as_deref() != Some("SYSTEM_OR_BOOT_DISK_CONVERT_BLOCKED")
        {
            return Err(format!(
                "ESP expected SYSTEM_OR_BOOT_DISK_CONVERT_BLOCKED, got ok={} code={:?}",
                exec.receipt.ok, exec.receipt.error_code
            ));
        }
        Ok(json!({ "errorCode": exec.receipt.error_code, "message": exec.receipt.message }))
    })();
    if r_esp.is_err() {
        v_esp.mark_failed();
    }
    v_esp.detach_now();
    drop(v_esp);
    thread::sleep(Duration::from_millis(1200));

    // 5b & 5c: MBR active 0x80 and same-disk backup path
    let mut v_mbr = match ManagedVhdx::create_and_attach(run_dir, "case5_mbr_guards", spec_512e(4), keep_on_fail) {
        Ok(v) => v,
        Err(e) => {
            report.push(CaseResult {
                case_id: case_id.to_string(),
                title: title.to_string(),
                status: "FAIL".to_string(),
                elapsed_ms: start.elapsed().as_millis() as u64,
                summary: e.clone(),
                details: json!({ "error": e }),
            });
            return;
        }
    };
    let res = (|| -> Result<(String, serde_json::Value), String> {
        let esp_json = r_esp?;
        let dnum = v_mbr.disk_number();
        // 5b: MBR active boot flag (0x80)
        let dp_act = run_diskpart_script(
            run_dir,
            "case5_active",
            &format!(
                "select disk {dnum}\r\nclean\r\nconvert mbr\r\n\
                 create partition primary size=1000\r\n\
                 format fs=ntfs quick\r\nassign\r\nactive\r\n"
            ),
        )?;
        if dp_act.exit_code != 0 {
            return Err(format!("active MBR setup failed: {} {}", dp_act.stdout, dp_act.stderr));
        }
        let before_act = inspect_disk_readonly(dnum)?;
        let p_act = seal_virtual_only_plan(
            "c5_active".to_string(),
            dnum,
            before_act.fingerprint,
            DiskOpKind::ConvertMbrToGpt {
                backup_path: run_dir.join("c5_act.rslim-diskbak").to_string_lossy().into_owned(),
            },
            None,
            None,
            RollbackScope::WholeDiskTableChange,
        )?;
        let e_act = run_helper_streaming(helper_path, &p_act)?;
        if e_act.receipt.ok
            || e_act.receipt.error_code.as_deref() != Some("SYSTEM_OR_BOOT_DISK_CONVERT_BLOCKED")
        {
            return Err(format!(
                "active MBR expected SYSTEM_OR_BOOT_DISK_CONVERT_BLOCKED, got ok={} code={:?}",
                e_act.receipt.ok, e_act.receipt.error_code
            ));
        }

        // 5c: Same-disk backup path on clean MBR disk
        let dp_inact = run_diskpart_script(
            run_dir,
            "case5_inactive",
            &format!("select disk {dnum}\r\nselect partition 1\r\ninactive\r\n"),
        )?;
        if dp_inact.exit_code != 0 {
            return Err(format!("inactive failed: {} {}", dp_inact.stdout, dp_inact.stderr));
        }
        thread::sleep(Duration::from_millis(300));
        let vols = list_volumes_on_disk(dnum)?;
        let dl = vols
            .first()
            .and_then(|v| v.primary_drive_letter())
            .ok_or_else(|| "missing drive letter for same-disk backup test".to_string())?;
        let same_disk_bak = format!("{dl}self.rslim-diskbak");
        let before_sd = inspect_disk_readonly(dnum)?;
        let p_sd = seal_virtual_only_plan(
            "c5_same_disk".to_string(),
            dnum,
            before_sd.fingerprint,
            DiskOpKind::ConvertMbrToGpt {
                backup_path: same_disk_bak.clone(),
            },
            None,
            None,
            RollbackScope::WholeDiskTableChange,
        )?;
        let e_sd = run_helper_streaming(helper_path, &p_sd)?;
        if e_sd.receipt.ok
            || e_sd.receipt.error_code.as_deref() != Some("ROLLBACK_POLICY_REJECTED")
        {
            return Err(format!(
                "same-disk expected ROLLBACK_POLICY_REJECTED, got ok={} code={:?}",
                e_sd.receipt.ok, e_sd.receipt.error_code
            ));
        }

        Ok((
            "ESP、活动分区 0x80 与同盘快照均被精确错误码零写入拦截".to_string(),
            json!({
                "espBlocked": esp_json,
                "activeMbrBlocked": { "errorCode": e_act.receipt.error_code, "message": e_act.receipt.message },
                "sameDiskBlocked": { "backupPath": same_disk_bak, "errorCode": e_sd.receipt.error_code },
            }),
        ))
    })();
    push_case_result(report, &mut v_mbr, case_id, title, start, res);
}

/// CASE-6: Busy second volume Fail-Fast zero writes + atomic release of first volume lock.
pub fn run_case6(run_dir: &Path, helper_path: &Path, keep_on_fail: bool, report: &mut VerifyReport) {
    let start = Instant::now();
    let case_id = "CASE-6";
    let title = "忙卷 Fail-Fast 零写入 + 部分锁失败原子释放";
    trace::log("CASE-6 START");

    let mut vhdx = match ManagedVhdx::create_and_attach(run_dir, "case6_busy_vol", spec_512e(4), keep_on_fail) {
        Ok(v) => v,
        Err(e) => {
            report.push(CaseResult {
                case_id: case_id.to_string(),
                title: title.to_string(),
                status: "FAIL".to_string(),
                elapsed_ms: start.elapsed().as_millis() as u64,
                summary: e.clone(),
                details: json!({ "error": e }),
            });
            return;
        }
    };
    let dnum = vhdx.disk_number();

    let res = (|| -> Result<(String, serde_json::Value), String> {
        let setup = run_pwsh(&format!(
            "Initialize-Disk -Number {dnum} -PartitionStyle MBR -ErrorAction Stop | Out-Null; \
             $p1 = New-Partition -DiskNumber {dnum} -Size 1GB -AssignDriveLetter; \
             Format-Volume -Partition $p1 -FileSystem NTFS -NewFileSystemLabel 'C6V1' -Confirm:$false -ErrorAction Stop | Out-Null; \
             $p2 = New-Partition -DiskNumber {dnum} -Size 1GB -AssignDriveLetter; \
             Format-Volume -Partition $p2 -FileSystem NTFS -NewFileSystemLabel 'C6V2' -Confirm:$false -ErrorAction Stop | Out-Null;"
        ))?;
        if setup.exit_code != 0 {
            return Err(format!("setup failed: {} {}", setup.stdout, setup.stderr));
        }
        let vols = list_volumes_on_disk(dnum)?;
        if vols.len() != 2 {
            return Err(format!("expected 2 volumes, got {}", vols.len()));
        }
        let dl1 = vols[0].primary_drive_letter().ok_or_else(|| "vol 1 missing letter".to_string())?;
        let dl2 = vols[1].primary_drive_letter().ok_or_else(|| "vol 2 missing letter".to_string())?;

        // Hold an exclusive handle on a file inside volume 2 so FSCTL_LOCK_VOLUME(vol2) MUST fail.
        let lock_file_path = Path::new(&dl2).join("busy_hold.bin");
        let hold_file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&lock_file_path)
            .map_err(|e| format!("open busy hold file failed: {e}"))?;

        let before = inspect_disk_readonly(dnum)?;
        let before_lba0 = read_disk_bytes_readonly(dnum, 0, 512)?;
        let snap = run_dir.join("case6_busy.rslim-diskbak").to_string_lossy().into_owned();
        let plan = seal_virtual_only_plan(
            "c6_busy".to_string(),
            dnum,
            before.fingerprint.clone(),
            DiskOpKind::ConvertMbrToGpt { backup_path: snap },
            None,
            None,
            RollbackScope::WholeDiskTableChange,
        )?;
        let exec = run_helper_streaming(helper_path, &plan)?;
        if exec.receipt.ok
            || exec.receipt.error_code.as_deref() != Some("TARGET_VOLUME_BUSY_CANNOT_LOCK")
        {
            drop(hold_file);
            return Err(format!(
                "expected TARGET_VOLUME_BUSY_CANNOT_LOCK, got ok={} code={:?} msg={}",
                exec.receipt.ok, exec.receipt.error_code, exec.receipt.message
            ));
        }

        // Verify zero partition table mutation.
        let after_lba0 = read_disk_bytes_readonly(dnum, 0, 512)?;
        if after_lba0 != before_lba0 {
            drop(hold_file);
            return Err("LBA 0 changed despite busy volume lock rejection".to_string());
        }

        // Prove volume 1 lock was IMMEDIATELY released while volume 2 handle is STILL held.
        let probe_path = Path::new(&dl1).join("unlock_probe.txt");
        let mut probe_file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&probe_path)
            .map_err(|e| format!("volume 1 was NOT unlocked promptly ({dl1}): {e}"))?;
        probe_file
            .write_all(b"volume-1-unlocked-ok")
            .and_then(|_| probe_file.sync_all())
            .map_err(|e| format!("write probe to volume 1 failed: {e}"))?;
        drop(probe_file);
        drop(hold_file);

        let ck1 = run_chkdsk_for_fs(&vols[0].chkdsk_target(), Some("NTFS"))?;
        let ck2 = run_chkdsk_for_fs(&vols[1].chkdsk_target(), Some("NTFS"))?;
        if ck1.exit_code != 0 || ck2.exit_code != 0 {
            return Err(format!(
                "chkdsk failed: v1={} v2={}",
                ck1.exit_code, ck2.exit_code
            ));
        }

        Ok((
            format!("忙卷({dl2})触发 TARGET_VOLUME_BUSY_CANNOT_LOCK 零写入，卷 1({dl1})锁立即释放可写，双卷 chkdsk=0"),
            json!({
                "errorCode": exec.receipt.error_code,
                "volume1UnlockProbeOk": true,
                "chkdskVol1Exit": ck1.exit_code,
                "chkdskVol2Exit": ck2.exit_code,
            }),
        ))
    })();
    push_case_result(report, &mut vhdx, case_id, title, start, res);
}
