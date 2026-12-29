//! Hardened streaming Named Pipe client for Stage 3A real-machine VHDX verification.
//!
//! Security guarantees:
//! - `seal_virtual_only_plan` unconditionally hardcodes `require_virtual_disk_only: true`.
//! - Collects all streaming `DiskOpProgress` / heartbeat frames via `run_client_streaming`
//!   with 60s heartbeat silence timeout (`IPC_HEARTBEAT_TIMEOUT_MS`).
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

/// Single authorized plan builder for Stage 3A verifier: ALWAYS locks `require_virtual_disk_only = true`.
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

    let mut progress_events = Vec::new();
    let receipt = match run_client_streaming(&mut stream, parent_pid, &session_nonce, plan, |p| {
        trace::log(&format!(
            "PROGRESS op_id={} seq={} hb={} stage={} pct={:.1} moved={} msg={}",
            p.op_id, p.heartbeat_seq, p.is_heartbeat_only, p.stage, p.percent, p.moved_clusters, p.message
        ));
        progress_events.push(p);
    }) {
        Ok(r) => r,
        Err(e) => {
            let suffix = format_child_exit_suffix(stream.child_proc.raw());
            return Err(format!("{e}{suffix}"));
        }
    };

    let wait_start = Instant::now();
    // SAFETY: valid server pipe handle.
    unsafe {
        DisconnectNamedPipe(stream.pipe.raw());
    }
    // SAFETY: valid child process handle.
    let wait_rc = unsafe { WaitForSingleObject(stream.child_proc.raw(), ONESHOT_EXIT_TIMEOUT_MS) };
    let exit_wait_ms = wait_start.elapsed().as_millis() as u64;
    let exited_within_5s = wait_rc == WAIT_OBJECT_0;
    let exit_code = if exited_within_5s {
        let mut code = 0u32;
        // SAFETY: valid exited process handle.
        (unsafe { GetExitCodeProcess(stream.child_proc.raw(), &mut code) } != 0).then_some(code)
    } else {
        None
    };

    trace::log(&format!(
        "POST_HELPER op_id={} ok={} err={:?} progress_count={} exited_5s={exited_within_5s} exit_code={exit_code:?}",
        plan.op_id, receipt.ok, receipt.error_code, progress_events.len()
    ));

    drop(stream);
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
    use diskops_proto::PartitionStyle;

    #[test]
    fn seal_virtual_only_plan_hardcodes_sandbox_flag() {
        let fp = DiskFingerprint {
            serial_number: Some("SN-TEST".to_string()),
            disk_length_bytes: 4 * 1024 * 1024 * 1024,
            partition_style: PartitionStyle::Gpt,
            disk_id: None,
            raw_layout_sha256: "a".repeat(64),
        };
        let plan = seal_virtual_only_plan(
            "s3a_unit".to_string(),
            9,
            fp,
            DiskOpKind::OnlineShrinkPartition {
                partition_number: 1,
                expected_starting_offset: 1024 * 1024,
                expected_partition_length: 2 * 1024 * 1024 * 1024,
                target_partition_length: 1024 * 1024 * 1024,
                max_move_clusters_budget: None,
                allow_legacy_layout_fallback: false,
            },
            Some(r"C:\Temp\reposlim_stage3a_verify\test.rslim-diskbak".to_string()),
            RollbackScope::OnlinePartitionResize,
        )
        .expect("seal succeeds");
        assert!(plan.require_virtual_disk_only);
        plan.verify_integrity().expect("integrity valid");
    }

    #[test]
    fn validate_helper_file_rejects_missing_and_accepts_regular() {
        let tmp = std::env::temp_dir().join(format!(
            "reposlim_stage3a_verify_helper_test_{}.exe",
            std::process::id()
        ));
        assert!(validate_helper_file(&tmp).is_err());
        fs::write(&tmp, b"stub").expect("write stub");
        assert!(validate_helper_file(&tmp).is_ok());
        let _ = fs::remove_file(&tmp);
    }
}
