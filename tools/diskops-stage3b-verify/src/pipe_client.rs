//! Hardened streaming Named Pipe client for Stage 3B real-machine VHDX verification.
//!
//! Security guarantees:
//! - `seal_virtual_only_plan` unconditionally hardcodes `require_virtual_disk_only: true`.
//! - Collects all streaming `DiskOpProgress` / heartbeat frames via `run_client_streaming`.
//! - Verifies client PID, 128-bit session nonce, receipt integrity, and helper exit <= 5s.

use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::ptr;
use std::time::Instant;

use diskops_proto::{
    run_client_streaming, DiskFingerprint, DiskOpKind, DiskOpPlan, DiskOpPlanDraft, DiskOpProgress,
    DiskOpReceipt, RollbackScope, IPC_HANDSHAKE_TIMEOUT_MS, IPC_HEARTBEAT_TIMEOUT_MS,
    PIPE_NAME_PREFIX,
};
use windows_sys::Win32::Foundation::{
    GetLastError, LocalFree, BOOL, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_NO_DATA,
    ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
    WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::Storage::FileSystem::{
    ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateProcessW, GetExitCodeProcess, ResetEvent, WaitForMultipleObjects,
    WaitForSingleObject, CREATE_NO_WINDOW, PROCESS_INFORMATION, STARTUPINFOW,
};

use crate::trace;
use crate::vhdx::{path_to_wide_null, to_wide_null, OwnedHandle};

#[link(name = "kernel32")]
extern "system" {
    fn GetNamedPipeClientProcessId(pipe: HANDLE, client_process_id: *mut u32) -> BOOL;
}

const PIPE_BUFFER_BYTES: u32 = 65_536;
const DISKOPS_IPC_SDDL: &str = "D:(A;;GA;;;OW)(A;;GA;;;BA)";
pub const ONESHOT_EXIT_TIMEOUT_MS: u32 = 5_000;

/// Single authorized plan builder for Stage 3B verifier: ALWAYS locks `require_virtual_disk_only = true`.
pub fn seal_virtual_only_plan(
    op_id: String,
    target_disk_number: u32,
    expected_fingerprint: DiskFingerprint,
    operation: DiskOpKind,
    backup_path: Option<String>,
    rollback_scope: RollbackScope,
) -> Result<DiskOpPlan, String> {
    DiskOpPlan::seal(DiskOpPlanDraft {
        op_id,
        target_disk_number,
        expected_fingerprint,
        operation,
        backup_path,
        expected_snapshot_sha256: None,
        rollback_scope,
        require_virtual_disk_only: true,
    })
    .map_err(|e| e.to_string())
}

pub fn resolve_helper_path(explicit: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        return validate_helper_file(p);
    }
    let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
    let mut candidates = vec![cwd
        .join("src-tauri")
        .join("target")
        .join("release")
        .join("reposlim-diskops.exe")];
    if let Ok(exe) = std::env::current_exe() {
        if let Some(repo_root) = exe.ancestors().nth(5) {
            candidates.push(
                repo_root
                    .join("src-tauri")
                    .join("target")
                    .join("release")
                    .join("reposlim-diskops.exe"),
            );
        }
        if let Some(exe_dir) = exe.parent() {
            candidates.push(exe_dir.join("reposlim-diskops.exe"));
        }
    }
    for c in &candidates {
        if c.exists() {
            return validate_helper_file(c);
        }
    }
    Err(format!(
        "could not locate reposlim-diskops.exe (checked: {candidates:?}); pass --helper-path"
    ))
}

fn validate_helper_file(path: &Path) -> Result<PathBuf, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("cannot access helper path '{}': {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("refusing symlink helper path: {}", path.display()));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if (meta.file_attributes() & 0x0400) != 0 {
            return Err(format!(
                "refusing reparse-point helper path: {}",
                path.display()
            ));
        }
    }
    if !meta.is_file() {
        return Err(format!("helper path is not a regular file: {}", path.display()));
    }
    Ok(path.to_path_buf())
}

struct SecurityDescriptorGuard(PSECURITY_DESCRIPTOR);

impl Drop for SecurityDescriptorGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}

fn random_hex_128() -> Result<String, String> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|e| format!("getrandom failed: {e}"))?;
    let mut out = String::with_capacity(32);
    for byte in b {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    Ok(out)
}

fn create_server_pipe(pipe_name: &str) -> Result<OwnedHandle, String> {
    let sddl_w = to_wide_null(DISKOPS_IPC_SDDL);
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: NUL-terminated SDDL; freed by guard.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            ptr::null_mut(),
        )
    } == 0
        || sd.is_null()
    {
        return Err("ConvertStringSecurityDescriptorToSecurityDescriptorW failed".to_string());
    }
    let sd_guard = SecurityDescriptorGuard(sd);
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd_guard.0,
        bInheritHandle: 0,
    };
    let w = to_wide_null(pipe_name);
    // SAFETY: hardened single-instance local-only named pipe.
    let raw = unsafe {
        CreateNamedPipeW(
            w.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            PIPE_BUFFER_BYTES,
            PIPE_BUFFER_BYTES,
            0,
            &sa,
        )
    };
    OwnedHandle::from_raw(raw).ok_or_else(|| {
        // SAFETY: immediate call after failure.
        format!("CreateNamedPipeW failed: Win32 {}", unsafe { GetLastError() })
    })
}

fn create_manual_reset_event() -> Result<OwnedHandle, String> {
    // SAFETY: unnamed manual-reset event.
    let raw = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    OwnedHandle::from_raw(raw).ok_or_else(|| "CreateEventW failed".to_string())
}

fn wait_overlapped_pipe(
    pipe: HANDLE,
    io_event: HANDLE,
    child_proc: HANDLE,
    ov: &OVERLAPPED,
    timeout_ms: u32,
) -> Result<u32, u32> {
    let handles = [io_event, child_proc];
    // SAFETY: both handles remain valid throughout the wait.
    let wait = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, timeout_ms) };
    if wait == WAIT_OBJECT_0 {
        let mut transferred = 0u32;
        // SAFETY: io_event signaled; ov still on stack.
        if unsafe { GetOverlappedResult(pipe, ov, &mut transferred, 0) } != 0 {
            return Ok(transferred);
        }
        // SAFETY: immediate call after failure.
        return Err(unsafe { GetLastError() });
    }
    // SAFETY: mandatory CancelIoEx + blocking drain before unwinding stack frame.
    unsafe {
        CancelIoEx(pipe, ov);
    }
    let mut drained = 0u32;
    // SAFETY: bWait = 1 ensures kernel releases ov and buffer.
    if unsafe { GetOverlappedResult(pipe, ov, &mut drained, 1) } != 0 {
        Ok(drained)
    } else if wait == WAIT_OBJECT_0 + 1 {
        Err(ERROR_BROKEN_PIPE)
    } else if wait == WAIT_TIMEOUT {
        Err(WAIT_TIMEOUT)
    } else {
        // SAFETY: immediate call after failure.
        Err(unsafe { GetLastError() })
    }
}

fn format_child_exit_suffix(child_proc: HANDLE) -> String {
    // SAFETY: valid process handle.
    let wait = unsafe { WaitForSingleObject(child_proc, 2_000) };
    if wait != WAIT_OBJECT_0 {
        return String::new();
    }
    let mut code = 0u32;
    // SAFETY: valid exited process handle.
    if unsafe { GetExitCodeProcess(child_proc, &mut code) } != 0 {
        format!(" (child_exit_code=0x{code:08X} / {code})")
    } else {
        String::new()
    }
}

fn connect_pipe_overlapped(pipe: HANDLE, io_event: HANDLE, child_proc: HANDLE) -> Result<(), String> {
    // SAFETY: valid manual-reset event.
    unsafe {
        ResetEvent(io_event);
    }
    // SAFETY: OVERLAPPED is POD.
    let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
    ov.hEvent = io_event;
    // SAFETY: pipe opened with FILE_FLAG_OVERLAPPED.
    if unsafe { ConnectNamedPipe(pipe, &mut ov) } != 0 {
        return Ok(());
    }
    // SAFETY: immediate call after failure.
    let err = unsafe { GetLastError() };
    if err == ERROR_PIPE_CONNECTED {
        return Ok(());
    }
    if err != ERROR_IO_PENDING {
        return Err(format!("ConnectNamedPipe failed: Win32 {err}"));
    }
    match wait_overlapped_pipe(pipe, io_event, child_proc, &ov, IPC_HANDSHAKE_TIMEOUT_MS) {
        Ok(_) => Ok(()),
        Err(ERROR_BROKEN_PIPE) => Err(format!(
            "helper exited before handshake{}",
            format_child_exit_suffix(child_proc)
        )),
        Err(WAIT_TIMEOUT) => Err("helper handshake timed out (30s)".to_string()),
        Err(code) => Err(format!("ConnectNamedPipe wait error: Win32 {code}")),
    }
}

struct OverlappedServerPipe {
    pipe: OwnedHandle,
    io_event: OwnedHandle,
    child_proc: OwnedHandle,
    timeout_ms: u32,
}

impl Drop for OverlappedServerPipe {
    fn drop(&mut self) {
        if !self.pipe.raw().is_null() && self.pipe.raw() != INVALID_HANDLE_VALUE {
            // SAFETY: disconnect before handle close.
            unsafe {
                DisconnectNamedPipe(self.pipe.raw());
            }
        }
    }
}

impl Read for OverlappedServerPipe {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        // SAFETY: valid manual-reset event.
        unsafe {
            ResetEvent(self.io_event.raw());
        }
        // SAFETY: OVERLAPPED is POD.
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = self.io_event.raw();
        let mut done = 0u32;
        // SAFETY: overlapped pipe; buf lives until completion or blocking drain.
        let ok = unsafe {
            ReadFile(
                self.pipe.raw(),
                buf.as_mut_ptr(),
                buf.len().min(u32::MAX as usize) as u32,
                &mut done,
                &mut ov,
            )
        };
        if ok != 0 {
            return Ok(done as usize);
        }
        // SAFETY: immediate call after failure.
        let err = unsafe { GetLastError() };
        if matches!(err, ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_PIPE_NOT_CONNECTED) {
            return Ok(0);
        }
        if err != ERROR_IO_PENDING {
            return Err(io::Error::from_raw_os_error(err as i32));
        }
        match wait_overlapped_pipe(
            self.pipe.raw(),
            self.io_event.raw(),
            self.child_proc.raw(),
            &ov,
            self.timeout_ms,
        ) {
            Ok(n) => Ok(n as usize),
            Err(ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_PIPE_NOT_CONNECTED) => Ok(0),
            Err(WAIT_TIMEOUT) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "IPC heartbeat/receipt silence timeout (60s)",
            )),
            Err(code) => Err(io::Error::from_raw_os_error(code as i32)),
        }
    }
}

impl Write for OverlappedServerPipe {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        // SAFETY: valid manual-reset event.
        unsafe {
            ResetEvent(self.io_event.raw());
        }
        // SAFETY: OVERLAPPED is POD.
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = self.io_event.raw();
        let mut done = 0u32;
        // SAFETY: overlapped pipe; buf lives until completion or blocking drain.
        let ok = unsafe {
            WriteFile(
                self.pipe.raw(),
                buf.as_ptr(),
                buf.len().min(u32::MAX as usize) as u32,
                &mut done,
                &mut ov,
            )
        };
        if ok != 0 {
            return Ok(done as usize);
        }
        // SAFETY: immediate call after failure.
        let err = unsafe { GetLastError() };
        if err != ERROR_IO_PENDING {
            return Err(io::Error::from_raw_os_error(err as i32));
        }
        match wait_overlapped_pipe(
            self.pipe.raw(),
            self.io_event.raw(),
            self.child_proc.raw(),
            &ov,
            self.timeout_ms,
        ) {
            Ok(n) => Ok(n as usize),
            Err(WAIT_TIMEOUT) => Err(io::Error::new(io::ErrorKind::TimedOut, "IPC write timeout")),
            Err(code) => Err(io::Error::from_raw_os_error(code as i32)),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[allow(dead_code)]
pub struct HelperExecResult {
    pub receipt: DiskOpReceipt,
    pub progress_events: Vec<DiskOpProgress>,
    pub child_pid: u32,
    pub exited_within_5s: bool,
    pub exit_code: Option<u32>,
    pub exit_wait_ms: u64,
}

fn spawn_helper_direct(
    helper_path: &Path,
    parent_pid: u32,
    pipe_name: &str,
    session_nonce: &str,
) -> Result<(OwnedHandle, u32), String> {
    let exe_w = path_to_wide_null(helper_path);
    let mut cmdline_w = to_wide_null(&format!(
        "\"{}\" --parent-pid {parent_pid} --pipe \"{pipe_name}\" --nonce {session_nonce}",
        helper_path.display()
    ));
    // SAFETY: POD structs.
    let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
    si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: exe_w and mutable cmdline_w outlive CreateProcessW.
    if unsafe {
        CreateProcessW(
            exe_w.as_ptr(),
            cmdline_w.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            CREATE_NO_WINDOW,
            ptr::null(),
            ptr::null(),
            &si,
            &mut pi,
        )
    } == 0
    {
        // SAFETY: immediate call after failure.
        return Err(format!("CreateProcessW(helper) failed: Win32 {}", unsafe {
            GetLastError()
        }));
    }
    let _thread = OwnedHandle::from_raw(pi.hThread);
    let proc_handle =
        OwnedHandle::from_raw(pi.hProcess).ok_or_else(|| "missing helper hProcess".to_string())?;
    Ok((proc_handle, pi.dwProcessId))
}

fn exchange_streaming_with_parent_pid<S: Read + Write>(
    stream: &mut S,
    parent_pid: u32,
    session_nonce: &str,
    plan: &DiskOpPlan,
) -> Result<(DiskOpReceipt, Vec<DiskOpProgress>), String> {
    let mut progress_events = Vec::new();
    let receipt = run_client_streaming(stream, parent_pid, session_nonce, plan, |p| {
        if !p.is_heartbeat_only {
            trace::log(&format!(
                "PROGRESS stage={} pct={:.1} moved={} msg={}",
                p.stage, p.percent, p.processed_bytes, p.message
            ));
        }
        progress_events.push(p);
    })
    .map_err(|e| format!("run_client_streaming failed: {e}"))?;
    Ok((receipt, progress_events))
}

pub fn run_helper_streaming(helper_path: &Path, plan: &DiskOpPlan) -> Result<HelperExecResult, String> {
    assert!(
        plan.require_virtual_disk_only,
        "VERIFIER INVARIANT VIOLATION: require_virtual_disk_only MUST be true!"
    );
    plan.verify_integrity().map_err(|e| e.to_string())?;

    let parent_pid = std::process::id();
    let pipe_rand = random_hex_128()?;
    let session_nonce = random_hex_128()?;
    let pipe_name = format!("{PIPE_NAME_PREFIX}{parent_pid}_{pipe_rand}");

    let pipe_handle = create_server_pipe(&pipe_name)?;
    let io_event = create_manual_reset_event()?;
    trace::log(&format!(
        "PRE_SPAWN_HELPER op_id={} disk={}",
        plan.op_id, plan.target_disk_number
    ));
    let (proc_handle, child_pid) =
        spawn_helper_direct(helper_path, parent_pid, &pipe_name, &session_nonce)?;

    connect_pipe_overlapped(pipe_handle.raw(), io_event.raw(), proc_handle.raw())?;

    let mut client_pid = 0u32;
    // SAFETY: connected server pipe handle.
    if unsafe { GetNamedPipeClientProcessId(pipe_handle.raw(), &mut client_pid) } == 0
        || client_pid != child_pid
    {
        // SAFETY: disconnect unauthorized process immediately.
        unsafe {
            DisconnectNamedPipe(pipe_handle.raw());
        }
        return Err(format!(
            "pipe client PID mismatch: expected {child_pid}, got {client_pid}"
        ));
    }

    let mut stream = OverlappedServerPipe {
        pipe: pipe_handle,
        io_event,
        child_proc: proc_handle,
        timeout_ms: IPC_HEARTBEAT_TIMEOUT_MS,
    };

    let (receipt, progress_events) =
        exchange_streaming_with_parent_pid(&mut stream, parent_pid, &session_nonce, plan)?;

    let child_handle = stream.child_proc.raw();
    let wait_start = Instant::now();
    // SAFETY: wait up to 5s for strict One-Shot exit.
    let wait_rc = unsafe { WaitForSingleObject(child_handle, ONESHOT_EXIT_TIMEOUT_MS) };
    let exit_wait_ms = wait_start.elapsed().as_millis() as u64;
    let exited_within_5s = wait_rc == WAIT_OBJECT_0;
    let exit_code = if exited_within_5s {
        let mut c = 0u32;
        // SAFETY: exited process handle.
        if unsafe { GetExitCodeProcess(child_handle, &mut c) } != 0 {
            Some(c)
        } else {
            None
        }
    } else {
        None
    };

    trace::log(&format!(
        "HELPER_DONE op_id={} ok={} code={:?} progress_count={} exit_wait_ms={}",
        plan.op_id, receipt.ok, receipt.error_code, progress_events.len(), exit_wait_ms
    ));
    Ok(HelperExecResult {
        receipt,
        progress_events,
        child_pid,
        exited_within_5s,
        exit_code,
        exit_wait_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_virtual_only_plan_forces_sandbox_lock() {
        let gib = 1024 * 1024 * 1024u64;
        let mib = 1024 * 1024u64;
        let fp = DiskFingerprint {
            serial_number: Some("VHDX-UNIT".to_string()),
            disk_length_bytes: 4 * gib,
            partition_style: diskops_proto::PartitionStyle::Gpt,
            disk_id: Some("11111111-2222-3333-4444-555555555555".to_string()),
            raw_layout_sha256: "a".repeat(64),
        };
        let plan = seal_virtual_only_plan(
            "unit_shift".to_string(),
            9,
            fp,
            DiskOpKind::OnlineShiftPartitionRight {
                partition_number: 2,
                expected_starting_offset: gib,
                expected_partition_length: gib,
                new_starting_offset: gib + 64 * mib,
                journal_path: r"C:\Temp\reposlim_stage3b_verify\run\a.rslim-shiftjournal".to_string(),
                backup_path: r"C:\Temp\reposlim_stage3b_verify\run\a.rslim-diskbak".to_string(),
                allow_inactive_winre: false,
                fault_inject_abort_after_chunks: Some(2),
            },
            None,
            RollbackScope::NonSystemPartitionShift,
        )
        .expect("seal succeeds");
        assert!(plan.require_virtual_disk_only);
    }

    type DuplexChan = std::sync::Arc<(
        std::sync::Mutex<(std::collections::VecDeque<u8>, bool)>,
        std::sync::Condvar,
    )>;

    struct DuplexStream {
        rx: DuplexChan,
        tx: DuplexChan,
    }

    impl Drop for DuplexStream {
        fn drop(&mut self) {
            let (lock, cv) = &*self.tx;
            if let Ok(mut g) = lock.lock() {
                g.1 = true;
                cv.notify_all();
            }
        }
    }

    impl Read for DuplexStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let (lock, cv) = &*self.rx;
            let mut g = lock.lock().unwrap();
            while g.0.is_empty() && !g.1 {
                g = cv.wait(g).unwrap();
            }
            let n = buf.len().min(g.0.len());
            for slot in &mut buf[..n] {
                *slot = g.0.pop_front().unwrap();
            }
            Ok(n)
        }
    }

    impl Write for DuplexStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let (lock, cv) = &*self.tx;
            let mut g = lock.lock().unwrap();
            g.0.extend(buf);
            cv.notify_all();
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn duplex_pair() -> (DuplexStream, DuplexStream) {
        let a = std::sync::Arc::new((
            std::sync::Mutex::new((std::collections::VecDeque::new(), false)),
            std::sync::Condvar::new(),
        ));
        let b = std::sync::Arc::new((
            std::sync::Mutex::new((std::collections::VecDeque::new(), false)),
            std::sync::Condvar::new(),
        ));
        (
            DuplexStream {
                rx: std::sync::Arc::clone(&a),
                tx: std::sync::Arc::clone(&b),
            },
            DuplexStream { rx: b, tx: a },
        )
    }

    #[test]
    fn streaming_handshake_uses_parent_pid_distinct_from_child_pid() {
        use diskops_proto::{
            run_helper_streaming_with_interval, HelperBitLockerStatus, PartitionStyle, PLAN_VERSION,
        };
        use std::time::Duration;

        let parent_pid = 16072u32;
        let child_pid = 24891u32;
        assert_ne!(parent_pid, child_pid);
        let nonce = "0123456789abcdef0123456789abcdef";
        let fp = DiskFingerprint {
            serial_number: Some("VHDX-PID-TEST".to_string()),
            disk_length_bytes: 4 * 1024 * 1024 * 1024u64,
            partition_style: PartitionStyle::Gpt,
            disk_id: Some("11111111-2222-3333-4444-555555555555".to_string()),
            raw_layout_sha256: "a".repeat(64),
        };
        let plan = seal_virtual_only_plan(
            "pid_regression".to_string(),
            9,
            fp,
            DiskOpKind::VerifyPlanDryRun,
            None,
            RollbackScope::WholeDiskTableChange,
        )
        .expect("seal succeeds");

        // Positive case: passing parent_pid (16072) succeeds when helper echoes parent_pid.
        let (mut client_ok, mut helper_ok) = duplex_pair();
        let h_ok = std::thread::spawn(move || {
            run_helper_streaming_with_interval(
                &mut helper_ok,
                parent_pid,
                child_pid,
                nonce,
                Duration::from_millis(200),
                |p, reporter| {
                    reporter.report("preflight", 50.0, 1, 2, 1, "checking");
                    DiskOpReceipt {
                        plan_version: PLAN_VERSION,
                        op_id: p.op_id.clone(),
                        plan_sha256: p.plan_sha256.clone(),
                        ok: true,
                        stage: "completed".to_string(),
                        error_code: None,
                        message: "ok".to_string(),
                        warnings: Vec::new(),
                        bitlocker_status: HelperBitLockerStatus::NotEncrypted,
                        snapshot_sha256: None,
                        snapshot_matches_live_layout: None,
                        restored_segment_count: None,
                        verified_virtual_disk: Some(true),
                        diagnostics: None,
                        resize_result: None,
                        shift_result: None,
                        convert_result: None,
                    }
                },
            )
        });
        let (receipt, progress) =
            exchange_streaming_with_parent_pid(&mut client_ok, parent_pid, nonce, &plan)
                .expect("handshake with parent_pid must succeed");
        assert!(receipt.ok);
        assert!(progress.iter().any(|p| p.stage == "preflight"));
        h_ok.join().expect("helper join").expect("helper ok");

        // Negative case: mistakenly passing child_pid (24891) fails with PID mismatch.
        let (mut client_bad, mut helper_bad) = duplex_pair();
        let h_bad = std::thread::spawn(move || {
            run_helper_streaming_with_interval(
                &mut helper_bad,
                parent_pid,
                child_pid,
                nonce,
                Duration::from_millis(200),
                |_, _| panic!("helper must not execute when client rejects handshake"),
            )
        });
        let err = exchange_streaming_with_parent_pid(&mut client_bad, child_pid, nonce, &plan)
            .expect_err("mistakenly passing child_pid must fail");
        assert!(
            err.contains(&child_pid.to_string()) && err.contains(&parent_pid.to_string()),
            "unexpected error message: {err}"
        );
        drop(client_bad);
        let _ = h_bad.join();
    }
}
