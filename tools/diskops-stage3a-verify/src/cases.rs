//! Five Stage 3A real-machine VHDX acceptance test cases.

use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use diskops_proto::{DiskOpKind, RollbackScope};
use serde_json::json;

use crate::pipe_client::{run_helper_streaming, seal_virtual_only_plan};
use crate::report::{CaseResult, VerifyReport};
use crate::trace;
use crate::vhdx::{
    inspect_disk_readonly, run_chkdsk_scan, run_pwsh, verify_fixture_hashes, wait_for_volume,
    write_deterministic_file, write_deterministic_fixture, FileHashEntry, ManagedVhdx, VhdxSpec,
};

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;

fn init_and_partition_two(
    disk_number: u32,
    style: &str,
    p1_size: u64,
    p2_size: u64,
    label1: &str,
    label2: &str,
) -> Result<(u64, u64), String> {
    let script = format!(
        "Update-Disk -Number {disk_number} -ErrorAction SilentlyContinue; \
         Initialize-Disk -Number {disk_number} -PartitionStyle {style} -ErrorAction Stop; \
         $p1 = New-Partition -DiskNumber {disk_number} -Size {p1_size} -AssignDriveLetter -ErrorAction Stop; \
         $p1 | Format-Volume -FileSystem NTFS -NewFileSystemLabel '{label1}' -Force -Confirm:$false | Out-Null; \
         $p2 = New-Partition -DiskNumber {disk_number} -Size {p2_size} -AssignDriveLetter -ErrorAction Stop; \
         $p2 | Format-Volume -FileSystem NTFS -NewFileSystemLabel '{label2}' -Force -Confirm:$false | Out-Null; \
         \"$($p1.Offset),$($p2.Offset)\""
    );
    let res = run_pwsh(&script)?;
    if res.exit_code != 0 {
        return Err(format!(
            "init_and_partition_two({style}) failed: exit={} stderr={} stdout={}",
            res.exit_code, res.stderr, res.stdout
        ));
    }
    let last = res.stdout.lines().last().unwrap_or("").trim();
    let (a, b) = last
        .split_once(',')
        .ok_or_else(|| format!("unexpected offset output: {last}"))?;
    let p1_off = a.trim().parse::<u64>().map_err(|e| e.to_string())?;
    let p2_off = b.trim().parse::<u64>().map_err(|e| e.to_string())?;
    Ok((p1_off, p2_off))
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

fn run_shrink_grow_roundtrip(
    run_dir: &Path,
    helper_path: &Path,
    label: &str,
    style: &str,
    logical_sector_size: u32,
    keep_on_fail: bool,
    force_tail_fill: bool,
) -> Result<(String, serde_json::Value), (String, serde_json::Value)> {
    let spec = VhdxSpec {
        size_bytes: 4 * GIB,
        logical_sector_size,
        physical_sector_size: 4096,
    };
    let mut vhdx = ManagedVhdx::create_and_attach(run_dir, label, spec, keep_on_fail)
        .map_err(|e| (e.clone(), json!({ "error": e })))?;
    let disk_num = vhdx.disk_number();

    let res = (|| -> Result<(String, serde_json::Value), String> {
        let p1_init_len = 2560 * MIB; // 2.5 GiB
        let p1_target_len = 1536 * MIB; // 1.5 GiB
        let p2_len = GIB;
        let (p1_off, p2_off) = init_and_partition_two(
            disk_num,
            style,
            p1_init_len,
            p2_len,
            "S3A_P1",
            "S3A_P2",
        )?;

        let p1_vol = wait_for_volume(disk_num, p1_off, Duration::from_secs(15))?;
        let p2_vol = wait_for_volume(disk_num, p2_off, Duration::from_secs(15))?;

        let mut p1_hashes: Vec<FileHashEntry> =
            write_deterministic_fixture(&p1_vol.volume_guid_path, "s3a_p1_base", 0x3A01, 6, (4 * MIB) as usize)?;
        let p2_hashes =
            write_deterministic_fixture(&p2_vol.volume_guid_path, "s3a_p2_base", 0x3A02, 6, (4 * MIB) as usize)?;

        // Manufacture occupied tail clusters beyond 1.5 GiB to exercise real FSCTL_MOVE_FILE.
        if force_tail_fill {
            let chunk_size = (64 * MIB) as usize;
            let mut created = Vec::new();
            for idx in 0..34usize {
                let rel = format!("s3a_tail\\chunk_{idx:02}.bin");
                let full = Path::new(&p1_vol.volume_guid_path).join(&rel);
                match write_deterministic_file(&full, chunk_size, 0x3A99 + idx as u64) {
                    Ok(sha) => created.push((full, rel, sha)),
                    Err(_) => break,
                }
            }
            // Keep only the last 4 chunks (placed into tail area) and remove front chunks so
            // free space < cutoff easily accommodates relocation.
            let keep_from = created.len().saturating_sub(4);
            for (i, (full, rel, sha)) in created.into_iter().enumerate() {
                if i < keep_from {
                    let _ = fs::remove_file(&full);
                } else {
                    p1_hashes.push(FileHashEntry {
                        rel_path: rel,
                        size_bytes: chunk_size,
                        sha256: sha,
                    });
                }
            }
        }

        let insp_before = inspect_disk_readonly(disk_num)?;
        let p1_meta = insp_before
            .partitions
            .iter()
            .find(|p| p.starting_offset == p1_off)
            .ok_or_else(|| "P1 missing in layout".to_string())?;
        let shrink_bak = run_dir.join(format!("{label}_shrink.rslim-diskbak"));
        let shrink_plan = seal_virtual_only_plan(
            format!("{label}_shrink"),
            disk_num,
            insp_before.fingerprint.clone(),
            DiskOpKind::OnlineShrinkPartition {
                partition_number: p1_meta.partition_number,
                expected_starting_offset: p1_meta.starting_offset,
                expected_partition_length: p1_meta.partition_length,
                target_partition_length: p1_target_len,
                max_move_clusters_budget: None,
                allow_legacy_layout_fallback: false,
            },
            Some(shrink_bak.to_string_lossy().into_owned()),
            RollbackScope::OnlinePartitionResize,
        )?;

        let shrink_res = run_helper_streaming(helper_path, &shrink_plan)?;
        if !shrink_res.receipt.ok {
            return Err(format!(
                "online shrink failed: {:?} — {}",
                shrink_res.receipt.error_code, shrink_res.receipt.message
            ));
        }
        if !shrink_res.exited_within_5s || shrink_res.exit_code != Some(0) {
            return Err(format!(
                "helper did not exit cleanly after shrink: exited_5s={} code={:?}",
                shrink_res.exited_within_5s, shrink_res.exit_code
            ));
        }
        if !shrink_bak.exists() {
            return Err("auto snapshot .rslim-diskbak was not created during shrink".to_string());
        }
        if shrink_res.progress_events.is_empty() {
            return Err("expected >= 1 streaming Progress frame during shrink".to_string());
        }

        let chk1_s = run_chkdsk_scan(&p1_vol.chkdsk_target())?;
        let chk2_s = run_chkdsk_scan(&p2_vol.chkdsk_target())?;
        let h1_s = verify_fixture_hashes(&p1_vol.volume_guid_path, &p1_hashes);
        let h2_s = verify_fixture_hashes(&p2_vol.volume_guid_path, &p2_hashes);
        if chk1_s.exit_code != 0 || chk2_s.exit_code != 0 || !h1_s.all_matched() || !h2_s.all_matched() {
            return Err(format!(
                "post-shrink verification failed: chkdsk=({}, {}) sha=({}, {})",
                chk1_s.exit_code,
                chk2_s.exit_code,
                h1_s.all_matched(),
                h2_s.all_matched()
            ));
        }

        // Now grow P1 right back to 2.5 GiB.
        let insp_mid = inspect_disk_readonly(disk_num)?;
        let p1_mid = insp_mid
            .partitions
            .iter()
            .find(|p| p.starting_offset == p1_off)
            .ok_or_else(|| "P1 missing after shrink".to_string())?;
        let grow_bak = run_dir.join(format!("{label}_grow.rslim-diskbak"));
        let grow_plan = seal_virtual_only_plan(
            format!("{label}_grow"),
            disk_num,
            insp_mid.fingerprint.clone(),
            DiskOpKind::OnlineGrowPartition {
                partition_number: p1_mid.partition_number,
                expected_starting_offset: p1_mid.starting_offset,
                expected_partition_length: p1_mid.partition_length,
                target_partition_length: p1_meta.partition_length,
            },
            Some(grow_bak.to_string_lossy().into_owned()),
            RollbackScope::OnlinePartitionResize,
        )?;
        let grow_res = run_helper_streaming(helper_path, &grow_plan)?;
        if !grow_res.receipt.ok {
            return Err(format!(
                "online grow failed: {:?} — {}",
                grow_res.receipt.error_code, grow_res.receipt.message
            ));
        }
        let chk1_g = run_chkdsk_scan(&p1_vol.chkdsk_target())?;
        let chk2_g = run_chkdsk_scan(&p2_vol.chkdsk_target())?;
        let h1_g = verify_fixture_hashes(&p1_vol.volume_guid_path, &p1_hashes);
        let h2_g = verify_fixture_hashes(&p2_vol.volume_guid_path, &p2_hashes);
        if chk1_g.exit_code != 0 || chk2_g.exit_code != 0 || !h1_g.all_matched() || !h2_g.all_matched() {
            return Err(format!(
                "post-grow verification failed: chkdsk=({}, {}) sha=({}, {})",
                chk1_g.exit_code,
                chk2_g.exit_code,
                h1_g.all_matched(),
                h2_g.all_matched()
            ));
        }

        let moved = shrink_res
            .receipt
            .resize_result
            .as_ref()
            .map(|r| r.moved_clusters)
            .unwrap_or(0);
        let shrink_path = shrink_res
            .receipt
            .resize_result
            .as_ref()
            .map(|r| format!("{:?}", r.shrink_path))
            .unwrap_or_default();
        Ok((
            format!(
                "{style}/{logical_sector_size}B shrink->grow OK, progress_frames={}, moved_clusters={moved}, path={shrink_path}, chkdsk=0, SHA256 100%",
                shrink_res.progress_events.len()
            ),
            json!({
                "style": style,
                "logicalSectorSize": insp_before.logical_sector_size,
                "gptLastUsableLba": insp_before.gpt_last_usable_lba,
                "shrinkChildPid": shrink_res.child_pid,
                "shrinkExitWaitMs": shrink_res.exit_wait_ms,
                "growChildPid": grow_res.child_pid,
                "growExitWaitMs": grow_res.exit_wait_ms,
                "shrinkProgressCount": shrink_res.progress_events.len(),
                "growProgressCount": grow_res.progress_events.len(),
                "shrinkReceipt": shrink_res.receipt,
                "growReceipt": grow_res.receipt,
            }),
        ))
    })();

    if res.is_err() {
        vhdx.mark_failed();
    }
    res.map_err(|e| (e.clone(), json!({ "error": e })))
}

pub fn run_case1(run_dir: &Path, helper_path: &Path, keep_on_fail: bool, report: &mut VerifyReport) {
    let start = Instant::now();
    trace::log("CASE1_START");
    let res = run_shrink_grow_roundtrip(run_dir, helper_path, "case1_gpt_512e", "GPT", 512, keep_on_fail, true);
    finish_case(report, start, "CASE-1", "GPT-512e 在线搬尾右缩 → 右扩闭环", res);
}

pub fn run_case2(run_dir: &Path, helper_path: &Path, keep_on_fail: bool, report: &mut VerifyReport) {
    let start = Instant::now();
    trace::log("CASE2_START");
    let res = run_shrink_grow_roundtrip(run_dir, helper_path, "case2_gpt_4kn", "GPT", 4096, keep_on_fail, true);
    finish_case(report, start, "CASE-2", "GPT-4Kn 在线右缩 → 右扩闭环", res);
}

pub fn run_case3(run_dir: &Path, helper_path: &Path, keep_on_fail: bool, report: &mut VerifyReport) {
    let start = Instant::now();
    trace::log("CASE3_START");
    let res = run_shrink_grow_roundtrip(run_dir, helper_path, "case3_mbr_512e", "MBR", 512, keep_on_fail, false);
    finish_case(report, start, "CASE-3", "MBR-512e 主分区在线右缩 → 右扩闭环", res);
}

pub fn run_case4(run_dir: &Path, helper_path: &Path, keep_on_fail: bool, report: &mut VerifyReport) {
    let start = Instant::now();
    let case_id = "CASE-4";
    let title = "过小目标/不可搬空尾区中止与 ShrinkAbort 解冻验证";
    trace::log("CASE4_START");

    let spec = VhdxSpec {
        size_bytes: 4 * GIB,
        logical_sector_size: 512,
        physical_sector_size: 4096,
    };
    let mut vhdx = match ManagedVhdx::create_and_attach(run_dir, "case4_abort_unfreeze", spec, keep_on_fail) {
        Ok(v) => v,
        Err(e) => return finish_case(report, start, case_id, title, Err((e.clone(), json!({ "error": e })))),
    };
    let disk_num = vhdx.disk_number();

    let res = (|| -> Result<(String, serde_json::Value), String> {
        let (p1_off, _) = init_and_partition_two(disk_num, "GPT", 2560 * MIB, GIB, "S3A_C4_1", "S3A_C4_2")?;
        let p1_vol = wait_for_volume(disk_num, p1_off, Duration::from_secs(15))?;
        let hashes = write_deterministic_fixture(&p1_vol.volume_guid_path, "c4_data", 0x3A04, 24, (64 * MIB) as usize)?;

        let insp = inspect_disk_readonly(disk_num)?;
        let p1_meta = insp
            .partitions
            .iter()
            .find(|p| p.starting_offset == p1_off)
            .ok_or_else(|| "P1 missing".to_string())?;
        let bak = run_dir.join("case4_abort.rslim-diskbak");
        let plan = seal_virtual_only_plan(
            "case4_shrink_too_small".to_string(),
            disk_num,
            insp.fingerprint.clone(),
            DiskOpKind::OnlineShrinkPartition {
                partition_number: p1_meta.partition_number,
                expected_starting_offset: p1_meta.starting_offset,
                expected_partition_length: p1_meta.partition_length,
                target_partition_length: GIB, // < 1.5 GiB written data!
                max_move_clusters_budget: None,
                allow_legacy_layout_fallback: false,
            },
            Some(bak.to_string_lossy().into_owned()),
            RollbackScope::OnlinePartitionResize,
        )?;

        let r = run_helper_streaming(helper_path, &plan)?;
        let err_code = r.receipt.error_code.as_deref().unwrap_or("");
        if r.receipt.ok
            || !matches!(
                err_code,
                "INSUFFICIENT_FREE_SPACE" | "SHRINK_BLOCKED_BY_IMMOVABLE_TAIL"
            )
        {
            return Err(format!("expected clean shrink abort, got ok={} err={err_code}", r.receipt.ok));
        }

        // Verify partition length unchanged & write 512 MiB probe to prove ShrinkAbort unfroze tail!
        let insp_after = inspect_disk_readonly(disk_num)?;
        let p1_after = insp_after
            .partitions
            .iter()
            .find(|p| p.starting_offset == p1_off)
            .ok_or_else(|| "P1 missing after abort".to_string())?;
        if p1_after.partition_length != p1_meta.partition_length {
            return Err("partition length changed despite aborted shrink!".to_string());
        }
        let probe_path = Path::new(&p1_vol.volume_guid_path).join("c4_unfreeze_probe.bin");
        write_deterministic_file(&probe_path, (512 * MIB) as usize, 0x3A44)?;
        let _ = fs::remove_file(&probe_path);

        let chk = run_chkdsk_scan(&p1_vol.chkdsk_target())?;
        let hv = verify_fixture_hashes(&p1_vol.volume_guid_path, &hashes);
        if chk.exit_code != 0 || !hv.all_matched() {
            return Err(format!("post-abort integrity check failed: chkdsk={} sha={}", chk.exit_code, hv.all_matched()));
        }

        Ok((
            format!("Clean abort ({err_code}), tail unfrozen (512 MiB write OK), chkdsk=0, SHA256 100%"),
            json!({ "receipt": r.receipt }),
        ))
    })();
    if res.is_err() {
        vhdx.mark_failed();
    }
    finish_case(report, start, case_id, title, res.map_err(|e| (e.clone(), json!({ "error": e }))));
}

pub fn run_case5(run_dir: &Path, helper_path: &Path, keep_on_fail: bool, report: &mut VerifyReport) {
    let start = Instant::now();
    let case_id = "CASE-5";
    let title = "越界碰撞（邻分区 / GPT LastUsableLba）与目标盘自存快照硬拦截";
    trace::log("CASE5_START");

    let spec = VhdxSpec {
        size_bytes: 4 * GIB,
        logical_sector_size: 512,
        physical_sector_size: 4096,
    };
    let mut vhdx = match ManagedVhdx::create_and_attach(run_dir, "case5_guardrails", spec, keep_on_fail) {
        Ok(v) => v,
        Err(e) => return finish_case(report, start, case_id, title, Err((e.clone(), json!({ "error": e })))),
    };
    let disk_num = vhdx.disk_number();

    let res = (|| -> Result<(String, serde_json::Value), String> {
        let (p1_off, p2_off) = init_and_partition_two(disk_num, "GPT", 2560 * MIB, GIB, "S3A_C5_1", "S3A_C5_2")?;
        let p1_vol = wait_for_volume(disk_num, p1_off, Duration::from_secs(15))?;
        let insp = inspect_disk_readonly(disk_num)?;
        let p1 = insp.partitions.iter().find(|p| p.starting_offset == p1_off).ok_or("P1 missing")?;
        let p2 = insp.partitions.iter().find(|p| p.starting_offset == p2_off).ok_or("P2 missing")?;

        // (a) Grow P1 into P2
        let bak_a = run_dir.join("case5_a.rslim-diskbak");
        let plan_a = seal_virtual_only_plan(
            "case5_collide_p2".to_string(),
            disk_num,
            insp.fingerprint.clone(),
            DiskOpKind::OnlineGrowPartition {
                partition_number: p1.partition_number,
                expected_starting_offset: p1.starting_offset,
                expected_partition_length: p1.partition_length,
                target_partition_length: p1.partition_length + 512 * MIB,
            },
            Some(bak_a.to_string_lossy().into_owned()),
            RollbackScope::OnlinePartitionResize,
        )?;
        let ra = run_helper_streaming(helper_path, &plan_a)?;
        if ra.receipt.ok || ra.receipt.error_code.as_deref() != Some("GROW_BOUNDARY_COLLISION") {
            return Err(format!("expected GROW_BOUNDARY_COLLISION, got {:?}", ra.receipt.error_code));
        }

        // (b) Grow P2 past GPT LastUsableLba (staying strictly <= disk_length_bytes so helper checks GPT boundary)
        let bak_b = run_dir.join("case5_b.rslim-diskbak");
        let target_p2_len = insp.fingerprint.disk_length_bytes - p2.starting_offset;
        let plan_b = seal_virtual_only_plan(
            "case5_gpt_backup".to_string(),
            disk_num,
            insp.fingerprint.clone(),
            DiskOpKind::OnlineGrowPartition {
                partition_number: p2.partition_number,
                expected_starting_offset: p2.starting_offset,
                expected_partition_length: p2.partition_length,
                target_partition_length: target_p2_len,
            },
            Some(bak_b.to_string_lossy().into_owned()),
            RollbackScope::OnlinePartitionResize,
        )?;
        let rb = run_helper_streaming(helper_path, &plan_b)?;
        if rb.receipt.ok
            || rb.receipt.error_code.as_deref() != Some("GPT_BACKUP_HEADER_BOUNDARY_EXCEEDED")
        {
            return Err(format!(
                "expected GPT_BACKUP_HEADER_BOUNDARY_EXCEEDED, got {:?}",
                rb.receipt.error_code
            ));
        }

        // (c) Self-backup on target partition P1 itself
        let self_bak = Path::new(&p1_vol.volume_guid_path).join("self.rslim-diskbak");
        let mp_letter = p1_vol
            .mount_points
            .first()
            .cloned()
            .unwrap_or_else(|| p1_vol.volume_guid_path.clone());
        let self_bak_str = format!("{}self.rslim-diskbak", mp_letter);
        let plan_c = seal_virtual_only_plan(
            "case5_self_backup".to_string(),
            disk_num,
            insp.fingerprint.clone(),
            DiskOpKind::OnlineShrinkPartition {
                partition_number: p1.partition_number,
                expected_starting_offset: p1.starting_offset,
                expected_partition_length: p1.partition_length,
                target_partition_length: 1536 * MIB,
                max_move_clusters_budget: None,
                allow_legacy_layout_fallback: false,
            },
            Some(self_bak_str),
            RollbackScope::OnlinePartitionResize,
        )?;
        let rc = run_helper_streaming(helper_path, &plan_c)?;
        if rc.receipt.ok || rc.receipt.error_code.as_deref() != Some("ROLLBACK_POLICY_REJECTED") {
            return Err(format!(
                "expected ROLLBACK_POLICY_REJECTED, got {:?}",
                rc.receipt.error_code
            ));
        }
        if self_bak.exists() || bak_a.exists() || bak_b.exists() {
            return Err("snapshot file must NOT be written when guardrails reject!".to_string());
        }

        let chk = run_chkdsk_scan(&p1_vol.chkdsk_target())?;
        if chk.exit_code != 0 {
            return Err(format!("chkdsk failed after guard rejections: {}", chk.exit_code));
        }
        Ok((
            "All 3 hard guardrails blocked (GROW_BOUNDARY_COLLISION, GPT_BACKUP_HEADER_BOUNDARY_EXCEEDED, ROLLBACK_POLICY_REJECTED), zero writes, chkdsk=0".to_string(),
            json!({
                "gptLastUsableLba": insp.gpt_last_usable_lba,
                "a": ra.receipt.error_code,
                "b": rb.receipt.error_code,
                "c": rc.receipt.error_code,
            }),
        ))
    })();
    if res.is_err() {
        vhdx.mark_failed();
    }
    finish_case(report, start, case_id, title, res.map_err(|e| (e.clone(), json!({ "error": e }))));
}
