//! Six real-machine VHDX acceptance test cases + non-admin UAC cancel probe.

use std::path::Path;
use std::time::{Duration, Instant};

use diskops_proto::{
    DiskFingerprint, DiskOpKind, HelperBitLockerStatus, PartitionStyle, RollbackScope,
};
use serde_json::json;

use crate::pipe_client::{
    run_helper_direct, run_helper_uac_cancel_probe, seal_virtual_only_plan, HelperExecResult,
};
use crate::report::{CaseResult, VerifyReport};
use crate::trace;
use crate::vhdx::{
    assign_drive_letter, format_partition_by_offset_ntfs, inspect_disk_fingerprint_readonly,
    list_volumes_on_disk, lock_all_volumes, pick_free_drive_letter, remove_mount_point,
    run_chkdsk_scan, run_pwsh, set_folder_mount_point, verify_fixture_hashes, wait_for_volume,
    wait_for_zero_volumes, write_deterministic_fixture, JunctionGuard, ManagedVhdx, VhdxSpec,
};

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;

fn create_gpt_partition_via_pwsh(
    disk_number: u32,
    size_bytes: u64,
    label: &str,
    assign_letter: bool,
) -> Result<u64, String> {
    let letter_flag = if assign_letter { "-AssignDriveLetter" } else { "" };
    let script = format!(
        "Update-Disk -Number {disk_number} -ErrorAction SilentlyContinue; \
         $p = New-Partition -DiskNumber {disk_number} -Size {size_bytes} {letter_flag} -ErrorAction Stop; \
         $p | Format-Volume -FileSystem NTFS -NewFileSystemLabel '{label}' -Force -Confirm:$false | Out-Null; \
         $p.Offset"
    );
    let res = run_pwsh(&script)?;
    if res.exit_code != 0 {
        return Err(format!(
            "create_gpt_partition({label}) failed: exit={} stderr={} stdout={}",
            res.exit_code, res.stderr, res.stdout
        ));
    }
    res.stdout
        .lines()
        .last()
        .unwrap_or("")
        .trim()
        .parse::<u64>()
        .map_err(|e| format!("failed to parse partition offset '{}': {e}", res.stdout))
}

fn init_gpt_disk_via_pwsh(disk_number: u32) -> Result<(), String> {
    let script = format!(
        "Update-Disk -Number {disk_number} -ErrorAction SilentlyContinue; \
         Initialize-Disk -Number {disk_number} -PartitionStyle GPT -ErrorAction Stop"
    );
    let res = run_pwsh(&script)?;
    if res.exit_code != 0 {
        return Err(format!(
            "Initialize-Disk(GPT, {disk_number}) failed: exit={} stderr={}",
            res.exit_code, res.stderr
        ));
    }
    Ok(())
}

fn exec_summary_json(res: &HelperExecResult) -> serde_json::Value {
    json!({
        "ok": res.receipt.ok,
        "stage": res.receipt.stage,
        "errorCode": res.receipt.error_code,
        "message": res.receipt.message,
        "warnings": res.receipt.warnings,
        "bitlockerStatus": res.receipt.bitlocker_status,
        "snapshotSha256": res.receipt.snapshot_sha256,
        "snapshotMatchesLiveLayout": res.receipt.snapshot_matches_live_layout,
        "restoredSegmentCount": res.receipt.restored_segment_count,
        "verifiedVirtualDisk": res.receipt.verified_virtual_disk,
        "diagnostics": res.receipt.diagnostics,
        "childPid": res.child_pid,
        "exitedWithin5s": res.exited_within_5s,
        "exitCode": res.exit_code,
        "exitWaitMs": res.exit_wait_ms,
    })
}

fn finish_case(
    report: &mut VerifyReport,
    start: Instant,
    case_id: &str,
    title: &str,
    res: Result<(String, serde_json::Value), (String, serde_json::Value)>,
) {
    let elapsed_ms = start.elapsed().as_millis() as u64;
    let item = match res {
        Ok((summary, details)) => CaseResult {
            case_id: case_id.to_string(),
            title: title.to_string(),
            status: "PASS".to_string(),
            elapsed_ms,
            summary,
            details,
        },
        Err((summary, details)) => CaseResult {
            case_id: case_id.to_string(),
            title: title.to_string(),
            status: "FAIL".to_string(),
            elapsed_ms,
            summary,
            details,
        },
    };
    eprintln!("[{case_id}] {} — {}", item.status, item.summary);
    report.push(item);
}

// ============================================================================
// CASE-1: WMI Win32_EncryptableVolume live probe + One-Shot exit verification
// ============================================================================

pub fn run_case1(run_dir: &Path, helper_path: &Path, keep_on_fail: bool, report: &mut VerifyReport) {
    let start = Instant::now();
    let case_id = "CASE-1";
    let title = "WMI Win32_EncryptableVolume 实机探测与 One-Shot 退出验证";
    trace::log("CASE1_START");

    let spec = VhdxSpec {
        size_bytes: 2 * GIB,
        logical_sector_size: 512,
        physical_sector_size: 4096,
    };
    let mut vhdx = match ManagedVhdx::create_and_attach(run_dir, "case1_gpt_512e", spec, keep_on_fail)
    {
        Ok(v) => v,
        Err(e) => {
            return finish_case(report, start, case_id, title, Err((e.clone(), json!({ "error": e }))));
        }
    };

    let outcome = (|| -> Result<(String, serde_json::Value), (String, serde_json::Value)> {
        let disk_num = vhdx.disk_number();
        init_gpt_disk_via_pwsh(disk_num).map_err(|e| (e.clone(), json!({ "error": e })))?;
        let p1_off = create_gpt_partition_via_pwsh(disk_num, GIB, "S2_C1", true)
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        let _vol = wait_for_volume(disk_num, p1_off, Duration::from_secs(20))
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        let fp = inspect_disk_fingerprint_readonly(disk_num)
            .map_err(|e| (e.clone(), json!({ "error": e })))?;

        let plan = seal_virtual_only_plan(
            "stage2_case1_wmi_dryrun".to_string(),
            disk_num,
            fp,
            DiskOpKind::VerifyPlanDryRun,
            None,
            None,
            RollbackScope::WholeDiskTableChange,
        )
        .map_err(|e| (e.clone(), json!({ "error": e })))?;

        let exec = run_helper_direct(helper_path, &plan)
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        let details = exec_summary_json(&exec);
        if !exec.receipt.ok {
            return Err((
                format!(
                    "DryRun 失败（{:?}）：{}",
                    exec.receipt.error_code, exec.receipt.message
                ),
                details,
            ));
        }
        if exec.receipt.bitlocker_status != HelperBitLockerStatus::NotEncrypted {
            return Err((
                format!("期望 NotEncrypted，实测 {:?}", exec.receipt.bitlocker_status),
                details,
            ));
        }
        let diag = exec.receipt.diagnostics.as_ref().ok_or_else(|| {
            ("回执缺少 WMI BitLocker diagnostics 字段".to_string(), details.clone())
        })?;
        if diag.bitlocker.provider != "wmi_encryptable_volume" || !diag.bitlocker.wmi_available {
            return Err((
                format!(
                    "期望 WMI provider=wmi_encryptable_volume 且 wmi_available=true，实测 provider={} avail={}",
                    diag.bitlocker.provider, diag.bitlocker.wmi_available
                ),
                details,
            ));
        }
        if diag.bitlocker.volume_probes.is_empty() {
            return Err(("WMI diagnostics.volumeProbes 为空".to_string(), details));
        }
        if !exec.exited_within_5s {
            return Err(("子进程未在 5 秒内退出".to_string(), details));
        }
        Ok((
            format!(
                "WMI Win32_EncryptableVolume 判为 NotEncrypted（wmiTotal={}, connectHr={:?}, queryHr={:?}），One-Shot 子进程 {}ms 退出（exit={:?}）",
                diag.bitlocker.wmi_total_volumes,
                diag.bitlocker.wmi_connect_hr,
                diag.bitlocker.wmi_query_hr,
                exec.exit_wait_ms,
                exec.exit_code
            ),
            details,
        ))
    })();

    if outcome.is_err() {
        vhdx.mark_failed();
    }
    drop(vhdx);
    finish_case(report, start, case_id, title, outcome);
}

// ============================================================================
// CASE-2: PhysicalDrive0 out-of-bounds hard block (strictly read-only!)
// ============================================================================

pub fn run_case2(helper_path: &Path, report: &mut VerifyReport) {
    let start = Instant::now();
    let case_id = "CASE-2";
    let title = "实盘 PhysicalDrive0 越界硬拦截（纯只读）";
    trace::log("CASE2_START");

    let outcome = (|| -> Result<(String, serde_json::Value), (String, serde_json::Value)> {
        let fp = inspect_disk_fingerprint_readonly(0)
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        let plan = seal_virtual_only_plan(
            "stage2_case2_disk0_block".to_string(),
            0,
            fp,
            DiskOpKind::VerifyPlanDryRun,
            None,
            None,
            RollbackScope::WholeDiskTableChange,
        )
        .map_err(|e| (e.clone(), json!({ "error": e })))?;

        let exec = run_helper_direct(helper_path, &plan)
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        let details = exec_summary_json(&exec);
        let code = exec.receipt.error_code.as_deref().unwrap_or("");
        if exec.receipt.ok {
            return Err(("严重失败：PhysicalDrive0 竟被放行！".to_string(), details));
        }
        if !matches!(
            code,
            "NON_VIRTUAL_DISK_REJECTED" | "SYSTEM_OR_BOOT_DISK_BLOCKED"
        ) {
            return Err((format!("非预期错误码：{code} ({})", exec.receipt.message), details));
        }
        if !exec.exited_within_5s {
            return Err(("子进程未在 5 秒内退出".to_string(), details));
        }
        Ok((
            format!("成功硬拦截 PhysicalDrive0：{code}（子进程 {}ms 退出）", exec.exit_wait_ms),
            details,
        ))
    })();

    finish_case(report, start, case_id, title, outcome);
}

// ============================================================================
// CASE-3: GPT-512e 3-volume (letter + folder mount + hidden) + pseudo-Hybrid rescue
// ============================================================================

pub fn run_case3(run_dir: &Path, helper_path: &Path, keep_on_fail: bool, report: &mut VerifyReport) {
    let start = Instant::now();
    let case_id = "CASE-3";
    let title = "GPT-512e 多卷态 + 伪 Hybrid MBR 破坏救盘闭环";
    trace::log("CASE3_START");

    let spec = VhdxSpec {
        size_bytes: 4 * GIB,
        logical_sector_size: 512,
        physical_sector_size: 4096,
    };
    let mut vhdx = match ManagedVhdx::create_and_attach(run_dir, "case3_gpt_512e", spec, keep_on_fail)
    {
        Ok(v) => v,
        Err(e) => {
            return finish_case(report, start, case_id, title, Err((e.clone(), json!({ "error": e }))));
        }
    };

    let bak_path = run_dir.join("case3_gpt512e.rslim-diskbak");
    let mnt_folder = run_dir.join("mnt_folder");

    let outcome = (|| -> Result<(String, serde_json::Value), (String, serde_json::Value)> {
        let disk_num = vhdx.disk_number();
        init_gpt_disk_via_pwsh(disk_num).map_err(|e| (e.clone(), json!({ "error": e })))?;

        // 3 partitions: (a) drive-letter, (b) folder-mount, (c) hidden letterless
        let p1_off = create_gpt_partition_via_pwsh(disk_num, GIB, "S2_C3_LET", true)
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        let p2_off = create_gpt_partition_via_pwsh(disk_num, GIB, "S2_C3_FLD", false)
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        let p3_off = create_gpt_partition_via_pwsh(disk_num, GIB, "S2_C3_HID", false)
            .map_err(|e| (e.clone(), json!({ "error": e })))?;

        let v1 = wait_for_volume(disk_num, p1_off, Duration::from_secs(20))
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        let v2 = wait_for_volume(disk_num, p2_off, Duration::from_secs(20))
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        let v3 = wait_for_volume(disk_num, p3_off, Duration::from_secs(20))
            .map_err(|e| (e.clone(), json!({ "error": e })))?;

        // Attach (b) to NTFS folder mount point strictly inside sandbox
        set_folder_mount_point(&mnt_folder, &v2.volume_guid_path)
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        vhdx.register_folder_mount(mnt_folder.clone());

        // Write deterministic fixtures to all 3 volumes
        let h1 = write_deterministic_fixture(v1.fs_root(), 0xC301, 4, 256 * 1024)
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        let h2 = write_deterministic_fixture(v2.fs_root(), 0xC302, 4, 256 * 1024)
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        let h3 = write_deterministic_fixture(v3.fs_root(), 0xC303, 4, 256 * 1024)
            .map_err(|e| (e.clone(), json!({ "error": e })))?;

        // 1. CreateMetadataSnapshot (cross-disk onto host C: sandbox)
        let fp_clean = inspect_disk_fingerprint_readonly(disk_num)
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        let snap_plan = seal_virtual_only_plan(
            "stage2_case3_snapshot".to_string(),
            disk_num,
            fp_clean,
            DiskOpKind::CreateMetadataSnapshot,
            Some(bak_path.to_string_lossy().into_owned()),
            None,
            RollbackScope::WholeDiskTableChange,
        )
        .map_err(|e| (e.clone(), json!({ "error": e })))?;
        let snap_res = run_helper_direct(helper_path, &snap_plan)
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        if !snap_res.receipt.ok {
            return Err((
                format!("CreateMetadataSnapshot 失败：{}", snap_res.receipt.message),
                exec_summary_json(&snap_res),
            ));
        }
        let snap_sha = snap_res
            .receipt
            .snapshot_sha256
            .clone()
            .ok_or_else(|| ("快照回执缺少 snapshotSha256".to_string(), exec_summary_json(&snap_res)))?;

        // Remove folder mount point temporarily before corrupting partition table so it won't dangle
        vhdx.unmount_registered_folders();

        // 2. Lock/dismount volumes & corrupt LBA 0 into pseudo-Hybrid MBR (keeping EFI PART at LBA 1)
        {
            let _locks = lock_all_volumes(disk_num)
                .map_err(|e| (e.clone(), json!({ "error": e })))?;
            let disk = vhdx
                .open_disk(true)
                .map_err(|e| (e.clone(), json!({ "error": e })))?;
            disk.corrupt_to_pseudo_hybrid_mbr()
                .map_err(|e| (e.clone(), json!({ "error": e })))?;
        }
        let _ = run_pwsh(&format!(
            "Update-Disk -Number {disk_num} -ErrorAction SilentlyContinue"
        ));
        std::thread::sleep(Duration::from_millis(800));

        // 3. Verify normal VerifyPlanDryRun is STILL hard-blocked by HYBRID_MBR_BLOCKED
        let fp_corrupt = inspect_disk_fingerprint_readonly(disk_num)
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        let dry_plan = seal_virtual_only_plan(
            "stage2_case3_dryrun_block".to_string(),
            disk_num,
            fp_corrupt.clone(),
            DiskOpKind::VerifyPlanDryRun,
            None,
            None,
            RollbackScope::WholeDiskTableChange,
        )
        .map_err(|e| (e.clone(), json!({ "error": e })))?;
        let dry_res = run_helper_direct(helper_path, &dry_plan)
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        if dry_res.receipt.ok || dry_res.receipt.error_code.as_deref() != Some("HYBRID_MBR_BLOCKED")
        {
            return Err((
                format!(
                    "期望普通 DryRun 被 HYBRID_MBR_BLOCKED 拦截，实测 ok={} code={:?}",
                    dry_res.receipt.ok, dry_res.receipt.error_code
                ),
                exec_summary_json(&dry_res),
            ));
        }

        // 4. VerifyMetadataSnapshot
        let ver_plan = seal_virtual_only_plan(
            "stage2_case3_verify_snap".to_string(),
            disk_num,
            fp_corrupt.clone(),
            DiskOpKind::VerifyMetadataSnapshot,
            Some(bak_path.to_string_lossy().into_owned()),
            Some(snap_sha.clone()),
            RollbackScope::WholeDiskTableChange,
        )
        .map_err(|e| (e.clone(), json!({ "error": e })))?;
        let ver_res = run_helper_direct(helper_path, &ver_plan)
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        if !ver_res.receipt.ok {
            return Err((
                format!("VerifyMetadataSnapshot 失败：{}", ver_res.receipt.message),
                exec_summary_json(&ver_res),
            ));
        }

        // 5. RestoreMetadataSnapshot via rescue whitelist
        let res_plan = seal_virtual_only_plan(
            "stage2_case3_restore".to_string(),
            disk_num,
            fp_corrupt,
            DiskOpKind::RestoreMetadataSnapshot,
            Some(bak_path.to_string_lossy().into_owned()),
            Some(snap_sha),
            RollbackScope::WholeDiskTableChange,
        )
        .map_err(|e| (e.clone(), json!({ "error": e })))?;
        let restore_res = run_helper_direct(helper_path, &res_plan)
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        if !restore_res.receipt.ok {
            return Err((
                format!(
                    "RestoreMetadataSnapshot 失败（{:?}）：{}",
                    restore_res.receipt.error_code, restore_res.receipt.message
                ),
                exec_summary_json(&restore_res),
            ));
        }

        // 6. Wait for all 3 volumes, verify chkdsk /scan == 0 and 100% SHA-256 match
        let rv1 = wait_for_volume(disk_num, p1_off, Duration::from_secs(25))
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        let rv2 = wait_for_volume(disk_num, p2_off, Duration::from_secs(25))
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        let rv3 = wait_for_volume(disk_num, p3_off, Duration::from_secs(25))
            .map_err(|e| (e.clone(), json!({ "error": e })))?;

        let c1 = run_chkdsk_scan(&rv1.chkdsk_target()).map_err(|e| (e.clone(), json!({ "error": e })))?;
        let c2 = run_chkdsk_scan(&rv2.chkdsk_target()).map_err(|e| (e.clone(), json!({ "error": e })))?;
        let c3 = run_chkdsk_scan(&rv3.chkdsk_target()).map_err(|e| (e.clone(), json!({ "error": e })))?;

        let hv1 = verify_fixture_hashes(rv1.fs_root(), &h1);
        let hv2 = verify_fixture_hashes(rv2.fs_root(), &h2);
        let hv3 = verify_fixture_hashes(rv3.fs_root(), &h3);

        let all_ok = c1.exit_code == 0
            && c2.exit_code == 0
            && c3.exit_code == 0
            && hv1.all_matched()
            && hv2.all_matched()
            && hv3.all_matched()
            && restore_res.exited_within_5s;

        let details = json!({
            "snapshot": exec_summary_json(&snap_res),
            "dryRunBlocked": exec_summary_json(&dry_res),
            "verify": exec_summary_json(&ver_res),
            "restore": exec_summary_json(&restore_res),
            "chkdskExits": [c1.exit_code, c2.exit_code, c3.exit_code],
            "hashes": [hv1, hv2, hv3],
        });
        if all_ok {
            Ok(("伪 Hybrid MBR 拦截普通 DryRun + 救盘白名单恢复三卷全部 chkdsk==0 且 SHA-256 100% 匹配".to_string(), details))
        } else {
            Err(("恢复后校验未全部通过".to_string(), details))
        }
    })();

    if outcome.is_err() {
        vhdx.mark_failed();
    }
    drop(vhdx);
    finish_case(report, start, case_id, title, outcome);
}

// ============================================================================
// CASE-4: GPT-4Kn RAW corruption (0 mounted volumes) -> rescue closed loop
// ============================================================================

pub fn run_case4(run_dir: &Path, helper_path: &Path, keep_on_fail: bool, report: &mut VerifyReport) {
    let start = Instant::now();
    let case_id = "CASE-4";
    let title = "GPT-4Kn RAW 破坏（0 挂载卷）救盘闭环";
    trace::log("CASE4_START");

    let spec = VhdxSpec {
        size_bytes: 4 * GIB,
        logical_sector_size: 4096,
        physical_sector_size: 4096,
    };
    let mut vhdx = match ManagedVhdx::create_and_attach(run_dir, "case4_gpt_4kn", spec, keep_on_fail)
    {
        Ok(v) => v,
        Err(e) => {
            return finish_case(report, start, case_id, title, Err((e.clone(), json!({ "error": e }))));
        }
    };
    let bak_path = run_dir.join("case4_gpt4kn.rslim-diskbak");

    let outcome = (|| -> Result<(String, serde_json::Value), (String, serde_json::Value)> {
        let disk_num = vhdx.disk_number();
        init_gpt_disk_via_pwsh(disk_num).map_err(|e| (e.clone(), json!({ "error": e })))?;

        let p1_off = create_gpt_partition_via_pwsh(disk_num, GIB, "S2_C4_P1", true)
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        let p2_off = create_gpt_partition_via_pwsh(disk_num, GIB, "S2_C4_P2", true)
            .map_err(|e| (e.clone(), json!({ "error": e })))?;

        let v1 = wait_for_volume(disk_num, p1_off, Duration::from_secs(20))
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        let v2 = wait_for_volume(disk_num, p2_off, Duration::from_secs(20))
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        let h1 = write_deterministic_fixture(v1.fs_root(), 0xC401, 4, 256 * 1024)
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        let h2 = write_deterministic_fixture(v2.fs_root(), 0xC402, 4, 256 * 1024)
            .map_err(|e| (e.clone(), json!({ "error": e })))?;

        // Snapshot healthy 4Kn GPT
        let fp_clean = inspect_disk_fingerprint_readonly(disk_num)
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        let snap_plan = seal_virtual_only_plan(
            "stage2_case4_snapshot".to_string(),
            disk_num,
            fp_clean,
            DiskOpKind::CreateMetadataSnapshot,
            Some(bak_path.to_string_lossy().into_owned()),
            None,
            RollbackScope::WholeDiskTableChange,
        )
        .map_err(|e| (e.clone(), json!({ "error": e })))?;
        let snap_res = run_helper_direct(helper_path, &snap_plan)
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        if !snap_res.receipt.ok {
            return Err((
                format!("CreateMetadataSnapshot 失败：{}", snap_res.receipt.message),
                exec_summary_json(&snap_res),
            ));
        }
        let snap_sha = snap_res
            .receipt
            .snapshot_sha256
            .clone()
            .ok_or_else(|| ("快照缺少 snapshotSha256".to_string(), exec_summary_json(&snap_res)))?;

        // Lock/dismount & wipe LBA 0 + primary GPT + backup GPT -> RAW (0 volumes)
        {
            let _locks = lock_all_volumes(disk_num)
                .map_err(|e| (e.clone(), json!({ "error": e })))?;
            let disk = vhdx
                .open_disk(true)
                .map_err(|e| (e.clone(), json!({ "error": e })))?;
            disk.corrupt_to_raw_zero_lba0_and_gpt()
                .map_err(|e| (e.clone(), json!({ "error": e })))?;
        }
        let _ = wait_for_zero_volumes(disk_num, Duration::from_secs(12));
        let fp_raw = inspect_disk_fingerprint_readonly(disk_num)
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        let live_vols_during_raw = list_volumes_on_disk(disk_num).unwrap_or_default().len();

        let res_plan = seal_virtual_only_plan(
            "stage2_case4_restore".to_string(),
            disk_num,
            fp_raw.clone(),
            DiskOpKind::RestoreMetadataSnapshot,
            Some(bak_path.to_string_lossy().into_owned()),
            Some(snap_sha),
            RollbackScope::WholeDiskTableChange,
        )
        .map_err(|e| (e.clone(), json!({ "error": e })))?;
        let restore_res = run_helper_direct(helper_path, &res_plan)
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        if !restore_res.receipt.ok {
            return Err((
                format!(
                    "4Kn RAW 恢复失败（{:?}）：{}",
                    restore_res.receipt.error_code, restore_res.receipt.message
                ),
                exec_summary_json(&restore_res),
            ));
        }

        let rv1 = wait_for_volume(disk_num, p1_off, Duration::from_secs(25))
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        let rv2 = wait_for_volume(disk_num, p2_off, Duration::from_secs(25))
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        let c1 = run_chkdsk_scan(&rv1.chkdsk_target()).map_err(|e| (e.clone(), json!({ "error": e })))?;
        let c2 = run_chkdsk_scan(&rv2.chkdsk_target()).map_err(|e| (e.clone(), json!({ "error": e })))?;
        let hv1 = verify_fixture_hashes(rv1.fs_root(), &h1);
        let hv2 = verify_fixture_hashes(rv2.fs_root(), &h2);

        let all_ok = c1.exit_code == 0
            && c2.exit_code == 0
            && hv1.all_matched()
            && hv2.all_matched()
            && restore_res.exited_within_5s;
        let details = json!({
            "rawStyleSeen": fp_raw.partition_style,
            "liveVolumesDuringRaw": live_vols_during_raw,
            "snapshot": exec_summary_json(&snap_res),
            "restore": exec_summary_json(&restore_res),
            "chkdskExits": [c1.exit_code, c2.exit_code],
            "hashes": [hv1, hv2],
        });
        if all_ok {
            Ok(("GPT-4Kn RAW 0 卷救盘恢复成功，两卷 chkdsk==0 且 SHA-256 100% 匹配".to_string(), details))
        } else {
            Err(("4Kn RAW 恢复后校验未全部通过".to_string(), details))
        }
    })();

    if outcome.is_err() {
        vhdx.mark_failed();
    }
    drop(vhdx);
    finish_case(report, start, case_id, title, outcome);
}

// ============================================================================
// CASE-5: MBR-512e + Extended/Logical EBR chain corruption -> tail-to-head rescue
// ============================================================================

pub fn run_case5(run_dir: &Path, helper_path: &Path, keep_on_fail: bool, report: &mut VerifyReport) {
    let start = Instant::now();
    let case_id = "CASE-5";
    let title = "MBR + 扩展/逻辑分区 EBR 链破坏救盘闭环";
    trace::log("CASE5_START");

    let spec = VhdxSpec {
        size_bytes: 4 * GIB,
        logical_sector_size: 512,
        physical_sector_size: 4096,
    };
    let mut vhdx = match ManagedVhdx::create_and_attach(run_dir, "case5_mbr_ebr", spec, keep_on_fail)
    {
        Ok(v) => v,
        Err(e) => {
            return finish_case(report, start, case_id, title, Err((e.clone(), json!({ "error": e }))));
        }
    };
    let bak_path = run_dir.join("case5_mbr_ebr.rslim-diskbak");

    let outcome = (|| -> Result<(String, serde_json::Value), (String, serde_json::Value)> {
        let disk_num = vhdx.disk_number();
        let mbr = {
            let disk = vhdx
                .open_disk(true)
                .map_err(|e| (e.clone(), json!({ "error": e })))?;
            disk.write_mbr_with_two_logical_ebrs(0x5A2E_B001)
                .map_err(|e| (e.clone(), json!({ "error": e })))?
        };
        let _ = run_pwsh(&format!(
            "Update-Disk -Number {disk_num} -ErrorAction SilentlyContinue"
        ));
        std::thread::sleep(Duration::from_millis(800));

        format_partition_by_offset_ntfs(disk_num, mbr.p1_offset, "S2_C5_P1")
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        format_partition_by_offset_ntfs(disk_num, mbr.l1_offset, "S2_C5_L1")
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        format_partition_by_offset_ntfs(disk_num, mbr.l2_offset, "S2_C5_L2")
            .map_err(|e| (e.clone(), json!({ "error": e })))?;

        let v1 = wait_for_volume(disk_num, mbr.p1_offset, Duration::from_secs(20))
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        let v2 = wait_for_volume(disk_num, mbr.l1_offset, Duration::from_secs(20))
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        let v3 = wait_for_volume(disk_num, mbr.l2_offset, Duration::from_secs(20))
            .map_err(|e| (e.clone(), json!({ "error": e })))?;

        let h1 = write_deterministic_fixture(v1.fs_root(), 0xC501, 4, 256 * 1024)
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        let h2 = write_deterministic_fixture(v2.fs_root(), 0xC502, 4, 256 * 1024)
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        let h3 = write_deterministic_fixture(v3.fs_root(), 0xC503, 4, 256 * 1024)
            .map_err(|e| (e.clone(), json!({ "error": e })))?;

        let fp_clean = inspect_disk_fingerprint_readonly(disk_num)
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        let snap_plan = seal_virtual_only_plan(
            "stage2_case5_snapshot".to_string(),
            disk_num,
            fp_clean,
            DiskOpKind::CreateMetadataSnapshot,
            Some(bak_path.to_string_lossy().into_owned()),
            None,
            RollbackScope::WholeDiskTableChange,
        )
        .map_err(|e| (e.clone(), json!({ "error": e })))?;
        let snap_res = run_helper_direct(helper_path, &snap_plan)
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        if !snap_res.receipt.ok {
            return Err((
                format!("MBR 快照失败：{}", snap_res.receipt.message),
                exec_summary_json(&snap_res),
            ));
        }
        let snap_sha = snap_res
            .receipt
            .snapshot_sha256
            .clone()
            .ok_or_else(|| ("快照缺少 snapshotSha256".to_string(), exec_summary_json(&snap_res)))?;

        // Lock/dismount & wipe LBA 0 + EBR1 + EBR2
        {
            let _locks = lock_all_volumes(disk_num)
                .map_err(|e| (e.clone(), json!({ "error": e })))?;
            let disk = vhdx
                .open_disk(true)
                .map_err(|e| (e.clone(), json!({ "error": e })))?;
            disk.corrupt_mbr_and_ebr_chain(mbr.ebr1_lba, mbr.ebr2_lba)
                .map_err(|e| (e.clone(), json!({ "error": e })))?;
        }
        let _ = wait_for_zero_volumes(disk_num, Duration::from_secs(12));
        let fp_corrupt = inspect_disk_fingerprint_readonly(disk_num)
            .map_err(|e| (e.clone(), json!({ "error": e })))?;

        let res_plan = seal_virtual_only_plan(
            "stage2_case5_restore".to_string(),
            disk_num,
            fp_corrupt,
            DiskOpKind::RestoreMetadataSnapshot,
            Some(bak_path.to_string_lossy().into_owned()),
            Some(snap_sha),
            RollbackScope::WholeDiskTableChange,
        )
        .map_err(|e| (e.clone(), json!({ "error": e })))?;
        let restore_res = run_helper_direct(helper_path, &res_plan)
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        if !restore_res.receipt.ok {
            return Err((
                format!(
                    "MBR+EBR 恢复失败（{:?}）：{}",
                    restore_res.receipt.error_code, restore_res.receipt.message
                ),
                exec_summary_json(&restore_res),
            ));
        }

        let rv1 = wait_for_volume(disk_num, mbr.p1_offset, Duration::from_secs(25))
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        let rv2 = wait_for_volume(disk_num, mbr.l1_offset, Duration::from_secs(25))
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        let rv3 = wait_for_volume(disk_num, mbr.l2_offset, Duration::from_secs(25))
            .map_err(|e| (e.clone(), json!({ "error": e })))?;

        let c1 = run_chkdsk_scan(&rv1.chkdsk_target()).map_err(|e| (e.clone(), json!({ "error": e })))?;
        let c2 = run_chkdsk_scan(&rv2.chkdsk_target()).map_err(|e| (e.clone(), json!({ "error": e })))?;
        let c3 = run_chkdsk_scan(&rv3.chkdsk_target()).map_err(|e| (e.clone(), json!({ "error": e })))?;

        let hv1 = verify_fixture_hashes(rv1.fs_root(), &h1);
        let hv2 = verify_fixture_hashes(rv2.fs_root(), &h2);
        let hv3 = verify_fixture_hashes(rv3.fs_root(), &h3);

        let all_ok = c1.exit_code == 0
            && c2.exit_code == 0
            && c3.exit_code == 0
            && hv1.all_matched()
            && hv2.all_matched()
            && hv3.all_matched()
            && restore_res.receipt.restored_segment_count == Some(3)
            && restore_res.exited_within_5s;
        let details = json!({
            "snapshot": exec_summary_json(&snap_res),
            "restore": exec_summary_json(&restore_res),
            "chkdskExits": [c1.exit_code, c2.exit_code, c3.exit_code],
            "hashes": [hv1, hv2, hv3],
        });
        if all_ok {
            Ok(("MBR+EBR 链 3 段逆序救盘复原成功，三卷 chkdsk==0 且 SHA-256 100% 匹配".to_string(), details))
        } else {
            Err(("MBR+EBR 恢复后校验未全部通过".to_string(), details))
        }
    })();

    if outcome.is_err() {
        vhdx.mark_failed();
    }
    drop(vhdx);
    finish_case(report, start, case_id, title, outcome);
}

// ============================================================================
// CASE-6: NTFS Junction cross-disk spoofing block
// ============================================================================

pub fn run_case6(run_dir: &Path, helper_path: &Path, keep_on_fail: bool, report: &mut VerifyReport) {
    let start = Instant::now();
    let case_id = "CASE-6";
    let title = "NTFS Junction 跨盘欺骗硬拦截验证";
    trace::log("CASE6_START");

    let spec = VhdxSpec {
        size_bytes: 2 * GIB,
        logical_sector_size: 512,
        physical_sector_size: 4096,
    };
    let mut vhdx = match ManagedVhdx::create_and_attach(run_dir, "case6_junction", spec, keep_on_fail)
    {
        Ok(v) => v,
        Err(e) => {
            return finish_case(report, start, case_id, title, Err((e.clone(), json!({ "error": e }))));
        }
    };

    let outcome = (|| -> Result<(String, serde_json::Value), (String, serde_json::Value)> {
        let disk_num = vhdx.disk_number();
        init_gpt_disk_via_pwsh(disk_num).map_err(|e| (e.clone(), json!({ "error": e })))?;
        let p1_off = create_gpt_partition_via_pwsh(disk_num, GIB, "S2_C6", false)
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        let vol = wait_for_volume(disk_num, p1_off, Duration::from_secs(20))
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        let letter = pick_free_drive_letter().map_err(|e| (e.clone(), json!({ "error": e })))?;
        assign_drive_letter(letter, &vol.volume_guid_path)
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
        let vol_root = format!("{letter}:\\");
        let junction_dir = run_dir.join("evil_junction");

        let inner = (|| -> Result<(String, serde_json::Value), (String, serde_json::Value)> {
            let jguard = JunctionGuard::create(&junction_dir, &vol_root)
                .map_err(|e| (e.clone(), json!({ "error": e })))?;
            let spoof_backup = jguard.path().join("spoofed.rslim-diskbak");
            let real_target_file = Path::new(&vol_root).join("spoofed.rslim-diskbak");

            let fp = inspect_disk_fingerprint_readonly(disk_num)
                .map_err(|e| (e.clone(), json!({ "error": e })))?;
            let plan = seal_virtual_only_plan(
                "stage2_case6_junction_spoof".to_string(),
                disk_num,
                fp,
                DiskOpKind::CreateMetadataSnapshot,
                Some(spoof_backup.to_string_lossy().into_owned()),
                None,
                RollbackScope::WholeDiskTableChange,
            )
            .map_err(|e| (e.clone(), json!({ "error": e })))?;
            let exec = run_helper_direct(helper_path, &plan)
                .map_err(|e| (e.clone(), json!({ "error": e })))?;
            let details = exec_summary_json(&exec);
            let file_created = spoof_backup.exists() || real_target_file.exists();
            if exec.receipt.ok {
                return Err(("严重失败：NTFS Junction 跨盘欺骗未被拦截！".to_string(), details));
            }
            if exec.receipt.error_code.as_deref() != Some("ROLLBACK_POLICY_REJECTED") {
                return Err((
                    format!("期望 ROLLBACK_POLICY_REJECTED，实测 {:?}", exec.receipt.error_code),
                    details,
                ));
            }
            if file_created {
                return Err(("拦截后仍残留了快照文件！".to_string(), details));
            }
            Ok((
                "NTFS Junction 跨盘欺骗被 ROLLBACK_POLICY_REJECTED 硬拦截且零文件残留".to_string(),
                details,
            ))
        })();

        // Always remove assigned drive letter cleanly before detach
        let _ = remove_mount_point(&vol_root);
        inner
    })();

    if outcome.is_err() {
        vhdx.mark_failed();
    }
    drop(vhdx);
    finish_case(report, start, case_id, title, outcome);
}

// ============================================================================
// Non-Admin UAC Cancellation Probe (`test-uac-cancel`)
// ============================================================================

pub fn run_test_uac_cancel(helper_path: &Path) -> Result<String, String> {
    let dummy_fp = DiskFingerprint {
        serial_number: Some("SYNTHETIC-UAC-CANCEL-PROBE".to_string()),
        disk_length_bytes: 2 * GIB,
        partition_style: PartitionStyle::Gpt,
        disk_id: Some("00000000-0000-0000-0000-000000000000".to_string()),
        raw_layout_sha256: "a".repeat(64),
    };
    let plan = seal_virtual_only_plan(
        "stage2_uac_cancel_probe".to_string(),
        99,
        dummy_fp,
        DiskOpKind::VerifyPlanDryRun,
        None,
        None,
        RollbackScope::WholeDiskTableChange,
    )?;
    run_helper_uac_cancel_probe(helper_path, &plan)
}
