//! EXP-3:
//! - 3A: Online P1 (continuous I/O worker) + Lock/Dismount P2 + raw PhysicalDrive write & shift.
//! - 3B: `DISK_ATTRIBUTE_OFFLINE` raw PhysicalDrive write boundary comparison.
//! - 3C: Sandwiched letterless hidden partition (`P_hidden`, WinRE style) right-shift + live P1 grow.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use serde_json::json;

use crate::layout::{
    create_disk, get_drive_layout_ex, grow_partition, patch_ntfs_vbr_and_backup_on_disk,
    set_drive_layout_ex, NewPartitionSpec,
};
use crate::report::{LabReport, SubCaseResult};
use crate::shift::{execute_shift_with_journal, plan_shift_batches, ShiftDirection};
use crate::trace;
use crate::vhdx::{ManagedVhdx, VhdxSpec};
use crate::volume::{
    format_partition_ntfs, fsctl_extend_volume, get_ntfs_volume_data, get_volume_mount_points,
    list_volumes_on_disk, open_volume_rw, remove_mount_point, run_chkdsk_scan,
    verify_fixture_hashes, wait_for_volume, write_deterministic_fixture, LockedDismountedVolume,
};
use crate::win32::{
    flush_handle, seek_and_read_exact, seek_and_write_exact, sha256_hex, AlignedBuf, Win32Error,
    GPT_ATTRIBUTE_PLATFORM_REQUIRED, GPT_BASIC_DATA_ATTRIBUTE_NO_DRIVE_LETTER,
    PARTITION_BASIC_DATA_GUID, PARTITION_STYLE_GPT, PARTITION_WINRE_GUID,
};

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;

struct OnlineP1Monitor {
    stop: Arc<AtomicBool>,
    ops: Arc<AtomicU64>,
    errors: Arc<Mutex<Vec<String>>>,
    handle: Option<JoinHandle<()>>,
}

impl OnlineP1Monitor {
    fn start(p1_root: String) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let ops = Arc::new(AtomicU64::new(0));
        let errors = Arc::new(Mutex::new(Vec::new()));

        let s_stop = Arc::clone(&stop);
        let s_ops = Arc::clone(&ops);
        let s_err = Arc::clone(&errors);

        let handle = thread::spawn(move || {
            let file_path = Path::new(&p1_root).join("online_p1_heartbeat.bin");
            let mut seq = 0u64;
            while !s_stop.load(Ordering::Relaxed) {
                seq += 1;
                let payload = format!("REPOSLIM_P1_ONLINE_TICK_{seq:012}_PAYLOAD_DATA").repeat(256);
                let expected_hash = sha256_hex(payload.as_bytes());

                let step_res = (|| -> Result<(), String> {
                    let mut f = File::create(&file_path).map_err(|e| format!("create: {e}"))?;
                    f.write_all(payload.as_bytes())
                        .map_err(|e| format!("write: {e}"))?;
                    f.sync_all().map_err(|e| format!("sync: {e}"))?;
                    drop(f);

                    let mut rf = File::open(&file_path).map_err(|e| format!("open: {e}"))?;
                    let mut back = Vec::new();
                    rf.read_to_end(&mut back)
                        .map_err(|e| format!("read: {e}"))?;
                    let got_hash = sha256_hex(&back);
                    if got_hash != expected_hash {
                        return Err(format!("hash mismatch: {got_hash} != {expected_hash}"));
                    }
                    Ok(())
                })();

                match step_res {
                    Ok(()) => {
                        s_ops.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(msg) => {
                        if let Ok(mut guard) = s_err.lock() {
                            if guard.len() < 20 {
                                guard.push(format!("tick {seq}: {msg}"));
                            }
                        }
                    }
                }
                thread::sleep(Duration::from_millis(15));
            }
            let _ = fs::remove_file(&file_path);
        });

        Self {
            stop,
            ops,
            errors,
            handle: Some(handle),
        }
    }

    fn finish(mut self) -> (u64, Vec<String>) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        let ops = self.ops.load(Ordering::Relaxed);
        let errs = self.errors.lock().map(|g| g.clone()).unwrap_or_default();
        (ops, errs)
    }
}

// ---------------------------------------------------------------------------
// 3A: Online P1 + Lock/Dismount P2 + Raw PhysicalDrive Shift
//     (Never calls DISK_ATTRIBUTE_OFFLINE; closes all handles before VHDX detach)
// ---------------------------------------------------------------------------

pub fn run_exp3a(run_dir: &Path, keep_on_fail: bool, report: &mut LabReport) {
    trace::log("EXP3A_START");
    eprintln!("[EXP-3A] Running online P1 + locked P2 raw PhysicalDrive write test");
    let spec = VhdxSpec {
        size_bytes: 8 * GIB,
        logical_sector_size: 512,
        physical_sector_size: 4096,
    };
    let mut vhdx = match ManagedVhdx::create_and_attach(run_dir, "exp3a_gpt_512e", spec, keep_on_fail)
    {
        Ok(v) => v,
        Err(e) => {
            report.push(SubCaseResult {
                experiment: "EXP-3".to_string(),
                case_id: "3A_OnlineP1_LockedP2RawWrite".to_string(),
                status: "FAIL".to_string(),
                win32_error: Some(format!("{} ({})", e.name, e.code)),
                summary: format!("VHDX creation failed: {e}"),
                details: json!({ "error": e }),
            });
            return;
        }
    };

    let p1_off = MIB;
    let p1_len = 2 * GIB;
    let p2_off = p1_off + p1_len;
    let p2_len = 2 * GIB;
    let shift_delta = 256 * MIB;
    let p2_new_off = p2_off + shift_delta;

    let setup = (|| -> Result<_, Win32Error> {
        let disk = vhdx.open_disk(false)?;
        create_disk(&disk, PARTITION_STYLE_GPT)?;
        let base = get_drive_layout_ex(&disk)?;
        let layout = base
            .with_fresh_partitions(
                &[
                    NewPartitionSpec {
                        starting_offset: p1_off,
                        length: p1_len,
                        gpt_type_guid: PARTITION_BASIC_DATA_GUID,
                        gpt_attributes: 0,
                        name: "EXP3A_P1_ONLINE".to_string(),
                    },
                    NewPartitionSpec {
                        starting_offset: p2_off,
                        length: p2_len,
                        gpt_type_guid: PARTITION_BASIC_DATA_GUID,
                        gpt_attributes: 0,
                        name: "EXP3A_P2_MOVE".to_string(),
                    },
                ],
                512,
            )
            .map_err(|m| Win32Error::custom("with_fresh_partitions", m))?;
        set_drive_layout_ex(&disk, &layout)?;
        disk.update_properties()?;
        drop(disk);

        format_partition_ntfs(vhdx.disk_number(), 1, "EXP3A_P1")?;
        format_partition_ntfs(vhdx.disk_number(), 2, "EXP3A_P2")?;
        let p1_vol = wait_for_volume(vhdx.disk_number(), p1_off, Duration::from_secs(15))?;
        let p2_vol = wait_for_volume(vhdx.disk_number(), p2_off, Duration::from_secs(15))?;

        let p1_hashes = write_deterministic_fixture(p1_vol.fs_root(), 0x3A01, 8, 1024 * 1024)?;
        let p2_hashes = write_deterministic_fixture(p2_vol.fs_root(), 0x3A02, 16, 1024 * 1024)?;
        Ok((p1_vol, p2_vol, p1_hashes, p2_hashes))
    })();

    let (p1_vol, p2_vol, p1_hashes, p2_hashes) = match setup {
        Ok(x) => x,
        Err(e) => {
            vhdx.mark_failed();
            report.push(SubCaseResult {
                experiment: "EXP-3".to_string(),
                case_id: "3A_OnlineP1_LockedP2RawWrite".to_string(),
                status: "FAIL".to_string(),
                win32_error: Some(format!("{} ({})", e.name, e.code)),
                summary: format!("3A setup failed: {e}"),
                details: json!({ "error": e }),
            });
            return;
        }
    };

    // Keep P1 actively online with continuous read/write/verify background thread
    let monitor = OnlineP1Monitor::start(p1_vol.fs_root().to_string());
    thread::sleep(Duration::from_millis(100));

    // Lock + Flush + Dismount ONLY P2, then raw-write shift P2 + update layout
    let op_res = (|| -> Result<serde_json::Value, Win32Error> {
        let p2_lock = LockedDismountedVolume::lock_and_dismount(&p2_vol.device_path)?;
        let mut disk = vhdx.open_disk(true)?;
        let batches = plan_shift_batches(
            p2_off,
            p2_len,
            shift_delta,
            16 * MIB as usize,
            512,
            ShiftDirection::RightHighToLow,
        )
        .map_err(|m| Win32Error::custom("plan_shift_batches", m))?;
        let shift_stats =
            execute_shift_with_journal(&mut disk, &batches, 16 * MIB as usize, None, None, None)?;
        let vbr_res = patch_ntfs_vbr_and_backup_on_disk(&disk, p2_new_off, p2_len, 512)?;

        let mut raw_layout = get_drive_layout_ex(&disk)?;
        raw_layout
            .patch_partition_offset_only(2, p2_new_off, 512)
            .map_err(|m| Win32Error::custom("patch_partition_offset_only", m))?;
        set_drive_layout_ex(&disk, &raw_layout)?;
        p2_lock.release();
        disk.update_properties()?;
        drop(disk);
        trace::log("EXP3A_HANDLES_CLOSED_PRE_VERIFY");

        let p2_after = wait_for_volume(vhdx.disk_number(), p2_new_off, Duration::from_secs(15))?;
        let chk1 = run_chkdsk_scan(&p1_vol.chkdsk_target())?;
        let chk2 = run_chkdsk_scan(&p2_after.chkdsk_target())?;
        let h1 = verify_fixture_hashes(p1_vol.fs_root(), &p1_hashes)?;
        let h2 = verify_fixture_hashes(p2_after.fs_root(), &p2_hashes)?;

        Ok(json!({
            "shift_stats": shift_stats,
            "vbr_patch": vbr_res,
            "chkdsk_p1": chk1.exit_code,
            "chkdsk_p2": chk2.exit_code,
            "sha256_p1_ok": h1.all_matched(),
            "sha256_p2_ok": h2.all_matched(),
        }))
    })();

    let (p1_ops, p1_io_errors) = monitor.finish();
    trace::log(&format!(
        "EXP3A_MONITOR_STOPPED ops={p1_ops} errs={}",
        p1_io_errors.len()
    ));

    match op_res {
        Ok(mut details) => {
            details["p1_online_ops"] = json!(p1_ops);
            details["p1_online_io_errors"] = json!(p1_io_errors);
            let ok = p1_io_errors.is_empty()
                && details["chkdsk_p1"].as_i64() == Some(0)
                && details["chkdsk_p2"].as_i64() == Some(0)
                && details["sha256_p1_ok"].as_bool() == Some(true)
                && details["sha256_p2_ok"].as_bool() == Some(true);
            if !ok {
                vhdx.mark_failed();
            }
            report.push(SubCaseResult {
                experiment: "EXP-3".to_string(),
                case_id: "3A_OnlineP1_LockedP2RawWrite".to_string(),
                status: if ok { "PASS" } else { "FAIL" }.to_string(),
                win32_error: Some("ERROR_SUCCESS (0)".to_string()),
                summary: format!(
                    "Raw PhysicalDrive shift of locked P2 SUCCEEDED while P1 stayed online ({p1_ops} ops, {} P1 I/O errs); chkdsk=({},{}), sha256=({},{})",
                    p1_io_errors.len(),
                    details["chkdsk_p1"],
                    details["chkdsk_p2"],
                    details["sha256_p1_ok"],
                    details["sha256_p2_ok"],
                ),
                details,
            });
        }
        Err(e) => {
            vhdx.mark_failed();
            report.push(SubCaseResult {
                experiment: "EXP-3".to_string(),
                case_id: "3A_OnlineP1_LockedP2RawWrite".to_string(),
                status: "FAIL".to_string(),
                win32_error: Some(format!("{} ({})", e.name, e.code)),
                summary: format!(
                    "Raw PhysicalDrive write while P1 online failed: {} ({}); P1 ops={}, P1 errs={}",
                    e.name,
                    e.code,
                    p1_ops,
                    p1_io_errors.len()
                ),
                details: json!({
                    "error": e,
                    "p1_online_ops": p1_ops,
                    "p1_online_io_errors": p1_io_errors,
                }),
            });
        }
    }
}

// ---------------------------------------------------------------------------
// 3B: DISK_ATTRIBUTE_OFFLINE raw write probe (ISOLATED — requires --i-know-this-may-bsod)
//
// Handle lifecycle fix:
// - Phase 1 (ONLINE + LOCK & DISMOUNT): close disk handle and release ALL volume lock handles
//   strictly BEFORE calling IOCTL_DISK_SET_DISK_ATTRIBUTES(DISK_ATTRIBUTE_OFFLINE), avoiding
//   pinned open volume handles / FSCTL_UNLOCK_VOLUME against an offlined PDO.
// - Phase 2 (OFFLINE): open PhysicalDrive with ZERO volume handles open -> set_offline(true)
//   -> raw write probe -> set_offline(false) -> close disk -> brief PnP settle -> detach VHDX.
// ---------------------------------------------------------------------------

pub fn run_exp3b(run_dir: &Path, keep_on_fail: bool, report: &mut LabReport) {
    trace::log("EXP3B_START (ISOLATED_OFFLINE_PROBE)");
    eprintln!("[EXP-3B] Running isolated ONLINE vs OFFLINE raw PhysicalDrive write boundary probe");
    let spec = VhdxSpec {
        size_bytes: GIB,
        logical_sector_size: 512,
        physical_sector_size: 4096,
    };
    let mut vhdx = match ManagedVhdx::create_and_attach(run_dir, "exp3b_offline", spec, keep_on_fail)
    {
        Ok(v) => v,
        Err(e) => {
            report.push(SubCaseResult {
                experiment: "EXP-3".to_string(),
                case_id: "3B_OfflineRawWrite".to_string(),
                status: "FAIL".to_string(),
                win32_error: Some(format!("{} ({})", e.name, e.code)),
                summary: format!("VHDX creation failed: {e}"),
                details: json!({ "error": e }),
            });
            return;
        }
    };

    let p1_off = MIB;
    let p1_len = 512 * MIB;
    let unalloc_off = 600 * MIB;

    let setup = (|| -> Result<(), Win32Error> {
        let disk = vhdx.open_disk(false)?;
        create_disk(&disk, PARTITION_STYLE_GPT)?;
        let base = get_drive_layout_ex(&disk)?;
        let layout = base
            .with_fresh_partitions(
                &[NewPartitionSpec {
                    starting_offset: p1_off,
                    length: p1_len,
                    gpt_type_guid: PARTITION_BASIC_DATA_GUID,
                    gpt_attributes: 0,
                    name: "EXP3B_P1".to_string(),
                }],
                512,
            )
            .map_err(|m| Win32Error::custom("with_fresh_partitions", m))?;
        set_drive_layout_ex(&disk, &layout)?;
        disk.update_properties()?;
        drop(disk);

        format_partition_ntfs(vhdx.disk_number(), 1, "EXP3B_P1")?;
        let _ = wait_for_volume(vhdx.disk_number(), p1_off, Duration::from_secs(15))?;
        Ok(())
    })();

    if let Err(e) = setup {
        vhdx.mark_failed();
        report.push(SubCaseResult {
            experiment: "EXP-3".to_string(),
            case_id: "3B_OfflineRawWrite".to_string(),
            status: "FAIL".to_string(),
            win32_error: Some(format!("{} ({})", e.name, e.code)),
            summary: format!("3B setup failed: {e}"),
            details: json!({ "error": e }),
        });
        return;
    }

    // Phase 1: ONLINE + all volumes locked & dismounted
    let (part_buf, unalloc_buf, online_part_write, online_unalloc_write) = {
        let vols = list_volumes_on_disk(vhdx.disk_number()).unwrap_or_default();
        let mut locks = Vec::new();
        for v in &vols {
            match LockedDismountedVolume::lock_and_dismount(&v.device_path) {
                Ok(l) => locks.push(l),
                Err(e) => {
                    drop(locks);
                    vhdx.mark_failed();
                    report.push(SubCaseResult {
                        experiment: "EXP-3".to_string(),
                        case_id: "3B_OfflineRawWrite".to_string(),
                        status: "FAIL".to_string(),
                        win32_error: Some(format!("{} ({})", e.name, e.code)),
                        summary: format!("Failed to lock/dismount volume {}: {e}", v.device_path),
                        details: json!({ "error": e }),
                    });
                    return;
                }
            }
        }

        let disk = match vhdx.open_disk(true) {
            Ok(d) => d,
            Err(e) => {
                for l in locks {
                    l.release();
                }
                vhdx.mark_failed();
                report.push(SubCaseResult {
                    experiment: "EXP-3".to_string(),
                    case_id: "3B_OfflineRawWrite".to_string(),
                    status: "FAIL".to_string(),
                    win32_error: Some(format!("{} ({})", e.name, e.code)),
                    summary: format!("Failed to open raw disk: {e}"),
                    details: json!({ "error": e }),
                });
                return;
            }
        };

        let mut part_buf = AlignedBuf::new(4096);
        let mut unalloc_buf = AlignedBuf::new(4096);
        let _ = seek_and_read_exact(disk.raw(), p1_off, &mut part_buf, 4096);
        let _ = seek_and_read_exact(disk.raw(), unalloc_off, &mut unalloc_buf, 4096);

        trace::log("EXP3B_PHASE1_ONLINE_WRITE_PART");
        let online_part_write = seek_and_write_exact(disk.raw(), p1_off, &part_buf, 4096)
            .and_then(|()| flush_handle(disk.raw()));
        trace::log("EXP3B_PHASE1_ONLINE_WRITE_UNALLOC");
        let online_unalloc_write = seek_and_write_exact(disk.raw(), unalloc_off, &unalloc_buf, 4096)
            .and_then(|()| flush_handle(disk.raw()));

        // Strictly close PhysicalDrive handle AND release/close ALL volume lock handles
        // BEFORE invoking IOCTL_DISK_SET_DISK_ATTRIBUTES(DISK_ATTRIBUTE_OFFLINE)!
        drop(disk);
        for l in locks {
            l.release();
        }
        trace::log("EXP3B_PHASE1_ALL_HANDLES_CLOSED");
        (part_buf, unalloc_buf, online_part_write, online_unalloc_write)
    };

    // Brief settle after releasing volume locks before offlining the virtual disk
    thread::sleep(Duration::from_millis(200));

    // Phase 2: Set DISK_ATTRIBUTE_OFFLINE (Persist=FALSE) with ZERO volume handles open
    let (set_offline_res, offline_part_write, offline_unalloc_write) = {
        let disk = match vhdx.open_disk(true) {
            Ok(d) => d,
            Err(e) => {
                vhdx.mark_failed();
                report.push(SubCaseResult {
                    experiment: "EXP-3".to_string(),
                    case_id: "3B_OfflineRawWrite".to_string(),
                    status: "FAIL".to_string(),
                    win32_error: Some(format!("{} ({})", e.name, e.code)),
                    summary: format!("Failed to re-open raw disk for Phase 2 OFFLINE: {e}"),
                    details: json!({ "error": e }),
                });
                return;
            }
        };

        let set_offline_res = disk.set_offline(true);
        trace::log("EXP3B_PHASE2_OFFLINE_WRITE_PART");
        let offline_part_write = seek_and_write_exact(disk.raw(), p1_off, &part_buf, 4096)
            .and_then(|()| flush_handle(disk.raw()));
        trace::log("EXP3B_PHASE2_OFFLINE_WRITE_UNALLOC");
        let offline_unalloc_write = seek_and_write_exact(disk.raw(), unalloc_off, &unalloc_buf, 4096)
            .and_then(|()| flush_handle(disk.raw()));

        let _ = disk.set_offline(false);
        drop(disk);
        trace::log("EXP3B_PHASE2_DISK_HANDLE_CLOSED");
        (set_offline_res, offline_part_write, offline_unalloc_write)
    };

    // Allow storage stack PnP online transition to settle before ManagedVhdx::drop -> DetachVirtualDisk
    thread::sleep(Duration::from_millis(300));
    vhdx.detach_now();

    let fmt_r = |r: &Result<(), Win32Error>| match r {
        Ok(()) => "OK (0)".to_string(),
        Err(e) => format!("{} ({})", e.name, e.code),
    };

    report.push(SubCaseResult {
        experiment: "EXP-3".to_string(),
        case_id: "3B_OfflineRawWrite".to_string(),
        status: "INFO".to_string(),
        win32_error: Some(format!(
            "ONLINE[part={}, unalloc={}] | OFFLINE[set={}, part={}, unalloc={}]",
            fmt_r(&online_part_write),
            fmt_r(&online_unalloc_write),
            fmt_r(&set_offline_res),
            fmt_r(&offline_part_write),
            fmt_r(&offline_unalloc_write),
        )),
        summary: format!(
            "ONLINE+LockDismount: part={}, unalloc={} | OFFLINE: part={}, unalloc={}",
            fmt_r(&online_part_write),
            fmt_r(&online_unalloc_write),
            fmt_r(&offline_part_write),
            fmt_r(&offline_unalloc_write),
        ),
        details: json!({
            "online_part_write_err": online_part_write.err(),
            "online_unalloc_write_err": online_unalloc_write.err(),
            "set_offline_err": set_offline_res.err(),
            "offline_part_write_err": offline_part_write.err(),
            "offline_unalloc_write_err": offline_unalloc_write.err(),
        }),
    });
}

// ---------------------------------------------------------------------------
// 3C: Sandwiched letterless P_hidden right-shift + live P1 grow
//     (Never calls DISK_ATTRIBUTE_OFFLINE; closes all handles before VHDX detach)
// ---------------------------------------------------------------------------

pub fn run_exp3c(run_dir: &Path, keep_on_fail: bool, report: &mut LabReport) {
    trace::log("EXP3C_START");
    eprintln!("[EXP-3C] Running sandwiched letterless P_hidden shift + live P1 grow test");
    let spec = VhdxSpec {
        size_bytes: 8 * GIB,
        logical_sector_size: 512,
        physical_sector_size: 4096,
    };
    let mut vhdx = match ManagedVhdx::create_and_attach(run_dir, "exp3c_sandwich", spec, keep_on_fail)
    {
        Ok(v) => v,
        Err(e) => {
            report.push(SubCaseResult {
                experiment: "EXP-3".to_string(),
                case_id: "3C_HiddenSandwichAndGrowP1".to_string(),
                status: "FAIL".to_string(),
                win32_error: Some(format!("{} ({})", e.name, e.code)),
                summary: format!("VHDX creation failed: {e}"),
                details: json!({ "error": e }),
            });
            return;
        }
    };

    let p1_off = MIB;
    let p1_len = 2 * GIB;
    let ph_off = p1_off + p1_len;
    let ph_len = 512 * MIB;
    let p2_off = ph_off + ph_len;
    let p2_len = 2 * GIB;

    let shift_delta = 512 * MIB;
    let p2_new_off = p2_off + shift_delta;
    let ph_new_off = ph_off + shift_delta;
    let p1_new_len = p1_len + shift_delta;

    let setup = (|| -> Result<_, Win32Error> {
        let disk = vhdx.open_disk(false)?;
        create_disk(&disk, PARTITION_STYLE_GPT)?;
        let base = get_drive_layout_ex(&disk)?;
        let layout = base
            .with_fresh_partitions(
                &[
                    NewPartitionSpec {
                        starting_offset: p1_off,
                        length: p1_len,
                        gpt_type_guid: PARTITION_BASIC_DATA_GUID,
                        gpt_attributes: 0,
                        name: "EXP3C_P1".to_string(),
                    },
                    NewPartitionSpec {
                        starting_offset: ph_off,
                        length: ph_len,
                        gpt_type_guid: PARTITION_WINRE_GUID,
                        gpt_attributes: GPT_ATTRIBUTE_PLATFORM_REQUIRED
                            | GPT_BASIC_DATA_ATTRIBUTE_NO_DRIVE_LETTER,
                        name: "WinRE_Sim".to_string(),
                    },
                    NewPartitionSpec {
                        starting_offset: p2_off,
                        length: p2_len,
                        gpt_type_guid: PARTITION_BASIC_DATA_GUID,
                        gpt_attributes: 0,
                        name: "EXP3C_P2".to_string(),
                    },
                ],
                512,
            )
            .map_err(|m| Win32Error::custom("with_fresh_partitions", m))?;
        set_drive_layout_ex(&disk, &layout)?;
        disk.update_properties()?;
        drop(disk);

        format_partition_ntfs(vhdx.disk_number(), 1, "EXP3C_P1")?;
        format_partition_ntfs(vhdx.disk_number(), 2, "WinRE_Sim")?;
        format_partition_ntfs(vhdx.disk_number(), 3, "EXP3C_P2")?;

        let p1_vol = wait_for_volume(vhdx.disk_number(), p1_off, Duration::from_secs(15))?;
        let ph_vol = wait_for_volume(vhdx.disk_number(), ph_off, Duration::from_secs(15))?;
        let p2_vol = wait_for_volume(vhdx.disk_number(), p2_off, Duration::from_secs(15))?;

        // Guarantee P_hidden has NO drive letter
        for mp in get_volume_mount_points(&ph_vol.volume_guid_path).unwrap_or_default() {
            let _ = remove_mount_point(&mp);
        }
        let ph_mps = get_volume_mount_points(&ph_vol.volume_guid_path).unwrap_or_default();

        let p1_hashes = write_deterministic_fixture(p1_vol.fs_root(), 0x3C01, 8, 1024 * 1024)?;
        let ph_hashes = write_deterministic_fixture(ph_vol.fs_root(), 0x3C02, 8, 512 * 1024)?;
        let p2_hashes = write_deterministic_fixture(p2_vol.fs_root(), 0x3C03, 12, 1024 * 1024)?;

        Ok((p1_vol, ph_vol, p2_vol, ph_mps, p1_hashes, ph_hashes, p2_hashes))
    })();

    let (p1_vol, ph_vol, p2_vol, ph_mps_before, p1_hashes, ph_hashes, p2_hashes) = match setup {
        Ok(x) => x,
        Err(e) => {
            vhdx.mark_failed();
            report.push(SubCaseResult {
                experiment: "EXP-3".to_string(),
                case_id: "3C_HiddenSandwichAndGrowP1".to_string(),
                status: "FAIL".to_string(),
                win32_error: Some(format!("{} ({})", e.name, e.code)),
                summary: format!("3C setup failed: {e}"),
                details: json!({ "error": e }),
            });
            return;
        }
    };

    // Start live P1 background I/O thread
    let monitor = OnlineP1Monitor::start(p1_vol.fs_root().to_string());
    thread::sleep(Duration::from_millis(100));

    let op_res = (|| -> Result<serde_json::Value, Win32Error> {
        // Step 1: Right-shift P2 (part #3) by 512 MiB
        {
            let lock_p2 = LockedDismountedVolume::lock_and_dismount(&p2_vol.device_path)?;
            let mut disk = vhdx.open_disk(true)?;
            let batches = plan_shift_batches(
                p2_off,
                p2_len,
                shift_delta,
                16 * MIB as usize,
                512,
                ShiftDirection::RightHighToLow,
            )
            .map_err(|m| Win32Error::custom("plan_shift(P2)", m))?;
            execute_shift_with_journal(&mut disk, &batches, 16 * MIB as usize, None, None, None)?;
            patch_ntfs_vbr_and_backup_on_disk(&disk, p2_new_off, p2_len, 512)?;
            let mut layout = get_drive_layout_ex(&disk)?;
            layout
                .patch_partition_offset_only(3, p2_new_off, 512)
                .map_err(|m| Win32Error::custom("patch_offset(P2)", m))?;
            set_drive_layout_ex(&disk, &layout)?;
            lock_p2.release();
            disk.update_properties()?;
            drop(disk);
            trace::log("EXP3C_STEP1_P2_SHIFT_DONE");
        }

        // Step 2: Right-shift letterless P_hidden (part #2) by 512 MiB
        {
            let lock_ph = LockedDismountedVolume::lock_and_dismount(&ph_vol.device_path)?;
            let mut disk = vhdx.open_disk(true)?;
            let batches = plan_shift_batches(
                ph_off,
                ph_len,
                shift_delta,
                16 * MIB as usize,
                512,
                ShiftDirection::RightHighToLow,
            )
            .map_err(|m| Win32Error::custom("plan_shift(P_hidden)", m))?;
            execute_shift_with_journal(&mut disk, &batches, 16 * MIB as usize, None, None, None)?;
            patch_ntfs_vbr_and_backup_on_disk(&disk, ph_new_off, ph_len, 512)?;
            let mut layout = get_drive_layout_ex(&disk)?;
            layout
                .patch_partition_offset_only(2, ph_new_off, 512)
                .map_err(|m| Win32Error::custom("patch_offset(P_hidden)", m))?;
            set_drive_layout_ex(&disk, &layout)?;
            lock_ph.release();
            disk.update_properties()?;
            drop(disk);
            trace::log("EXP3C_STEP2_PHIDDEN_SHIFT_DONE");
        }

        // Step 3: Live grow P1 (part #1) by +512 MiB while P1 monitor is STILL running!
        let (p1_sectors_before, p1_sectors_after, p1_part_len_after) = {
            let disk = vhdx.open_disk(false)?;
            grow_partition(&disk, 1, shift_delta as i64)?;
            disk.update_properties()?;
            let p1_len_now = get_drive_layout_ex(&disk)?
                .find_by_partition_number(1)
                .map(|p| p.partition_length)
                .unwrap_or(0);
            drop(disk);

            let h_p1 = open_volume_rw(&p1_vol.device_path)?;
            let before = get_ntfs_volume_data(h_p1.raw())?;
            let new_ntfs_sectors = (p1_new_len / u64::from(before.bytes_per_sector)) as i64 - 1;
            fsctl_extend_volume(h_p1.raw(), new_ntfs_sectors)?;
            let after = get_ntfs_volume_data(h_p1.raw())?;
            (before.number_sectors, after.number_sectors, p1_len_now)
        };

        // Verify all 3 volumes after shift + live grow
        let ph_after = wait_for_volume(vhdx.disk_number(), ph_new_off, Duration::from_secs(15))?;
        let p2_after = wait_for_volume(vhdx.disk_number(), p2_new_off, Duration::from_secs(15))?;

        let chk1 = run_chkdsk_scan(&p1_vol.chkdsk_target())?;
        let chkh = run_chkdsk_scan(&ph_after.chkdsk_target())?;
        let chk2 = run_chkdsk_scan(&p2_after.chkdsk_target())?;

        let h1 = verify_fixture_hashes(p1_vol.fs_root(), &p1_hashes)?;
        let hh = verify_fixture_hashes(ph_after.fs_root(), &ph_hashes)?;
        let h2 = verify_fixture_hashes(p2_after.fs_root(), &p2_hashes)?;

        Ok(json!({
            "p_hidden_mount_points_before": ph_mps_before,
            "p1_part_len_after": p1_part_len_after,
            "p1_sectors_before": p1_sectors_before,
            "p1_sectors_after": p1_sectors_after,
            "chkdsk_p1": chk1.exit_code,
            "chkdsk_p_hidden": chkh.exit_code,
            "chkdsk_p2": chk2.exit_code,
            "sha256_p1_ok": h1.all_matched(),
            "sha256_p_hidden_ok": hh.all_matched(),
            "sha256_p2_ok": h2.all_matched(),
        }))
    })();

    let (p1_ops, p1_io_errors) = monitor.finish();
    trace::log(&format!(
        "EXP3C_MONITOR_STOPPED ops={p1_ops} errs={}",
        p1_io_errors.len()
    ));

    match op_res {
        Ok(mut details) => {
            details["p1_online_ops"] = json!(p1_ops);
            details["p1_online_io_errors"] = json!(p1_io_errors);
            let ok = p1_io_errors.is_empty()
                && details["p1_part_len_after"].as_u64() == Some(p1_new_len)
                && details["chkdsk_p1"].as_i64() == Some(0)
                && details["chkdsk_p_hidden"].as_i64() == Some(0)
                && details["chkdsk_p2"].as_i64() == Some(0)
                && details["sha256_p1_ok"].as_bool() == Some(true)
                && details["sha256_p_hidden_ok"].as_bool() == Some(true)
                && details["sha256_p2_ok"].as_bool() == Some(true);
            if !ok {
                vhdx.mark_failed();
            }
            report.push(SubCaseResult {
                experiment: "EXP-3".to_string(),
                case_id: "3C_HiddenSandwichAndGrowP1".to_string(),
                status: if ok { "PASS" } else { "FAIL" }.to_string(),
                win32_error: Some("ERROR_SUCCESS (0)".to_string()),
                summary: format!(
                    "Shifted P2 & letterless P_hidden + live-grew P1 to {}MiB ({p1_ops} P1 ops, {} errs); chkdsk=({},{},{}), sha256=({},{},{})",
                    details["p1_part_len_after"].as_u64().unwrap_or(0) / MIB,
                    p1_io_errors.len(),
                    details["chkdsk_p1"],
                    details["chkdsk_p_hidden"],
                    details["chkdsk_p2"],
                    details["sha256_p1_ok"],
                    details["sha256_p_hidden_ok"],
                    details["sha256_p2_ok"],
                ),
                details,
            });
        }
        Err(e) => {
            vhdx.mark_failed();
            report.push(SubCaseResult {
                experiment: "EXP-3".to_string(),
                case_id: "3C_HiddenSandwichAndGrowP1".to_string(),
                status: "FAIL".to_string(),
                win32_error: Some(format!("{} ({})", e.name, e.code)),
                summary: format!(
                    "3C failed: {} ({}); P1 ops={}, P1 errs={}",
                    e.name,
                    e.code,
                    p1_ops,
                    p1_io_errors.len()
                ),
                details: json!({
                    "error": e,
                    "p1_online_ops": p1_ops,
                    "p1_online_io_errors": p1_io_errors,
                }),
            });
        }
    }
}
