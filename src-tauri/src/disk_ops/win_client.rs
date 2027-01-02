//! Windows-only One-Shot UAC launcher & hardened Named Pipe server for `reposlim-diskops.exe`.
//!
//! Compile-time physical isolation:
//! - Strictly ZERO `GENERIC_WRITE` tokens, ZERO physical disk handles, ZERO disk write IOCTLs.
//! - Uses `PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED`,
//!   `PIPE_REJECT_REMOTE_CLIENTS`, and DACL `D:(A;;GA;;;OW)(A;;GA;;;BA)`.
//! - Hard verifies `GetNamedPipeClientProcessId == child_pid` and 128-bit `session_nonce`.

use std::io::{self, Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;
use std::sync::Arc;

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, BOOL, ERROR_ALREADY_EXISTS, ERROR_BROKEN_PIPE,
    ERROR_CANCELLED, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_PIPE_CONNECTED,
    ERROR_PIPE_NOT_CONNECTED, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::Storage::FileSystem::{
    GetLogicalDrives, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED,
    PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetExitCodeProcess, ResetEvent, SetEvent, WaitForMultipleObjects,
    WaitForSingleObject, INFINITE,
};
use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

use diskops_proto::{
    run_client_streaming_with_cancel, DiskOpPlan, DiskOpProgress, DiskOpReceipt,
    CANCEL_EVENT_NAME_PREFIX, IPC_HANDSHAKE_TIMEOUT_MS, IPC_HEARTBEAT_TIMEOUT_MS, PIPE_NAME_PREFIX,
};

use crate::disk_gate::DiskTaskGuard;
use crate::disk_ops::{ActiveDiskOpCancelRegistry, ERR_IPC_DISCONNECTED_HELPER_RUNNING};
use crate::migrator::elevated::USER_CANCELLED_UAC_CODE;
use crate::rules::strip_verbatim_prefix;

#[link(name = "kernel32")]
extern "system" {
    fn GetNamedPipeClientProcessId(pipe: HANDLE, client_process_id: *mut u32) -> BOOL;
    fn GetProcessId(process: HANDLE) -> u32;
}

const PIPE_BUFFER_BYTES: u32 = 65_536;
/// Restricts Named Pipe strictly to owner (OW) and Built-in Administrators (BA).
const DISKOPS_IPC_SDDL: &str = "D:(A;;GA;;;OW)(A;;GA;;;BA)";

struct OwnedHandle(HANDLE);

// SAFETY: Exclusively owns a Win32 kernel handle (process handle transferred to reaper thread).
unsafe impl Send for OwnedHandle {}

impl OwnedHandle {
    fn from_raw(raw: HANDLE) -> Option<Self> {
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(Self(raw))
        }
    }

    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: Exclusively owned kernel handle.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

struct SecurityDescriptorGuard(PSECURITY_DESCRIPTOR);

impl Drop for SecurityDescriptorGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}

fn to_wide_null(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn path_to_wide_null(path: &Path) -> Vec<u16> {
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn generate_random_hex_128() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|e| format!("生成 128-bit 安全随机数失败：{e}"))?;
    let mut hex = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    Ok(hex)
}

fn build_restricted_sd() -> Result<SecurityDescriptorGuard, String> {
    let sddl_w = to_wide_null(DISKOPS_IPC_SDDL);
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: sddl_w is NUL-terminated; sd is freed by SecurityDescriptorGuard::drop.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            ptr::null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        return Err(format!(
            "创建写盘助手管道安全描述符失败：{}",
            io::Error::last_os_error()
        ));
    }
    Ok(SecurityDescriptorGuard(sd))
}

fn create_server_pipe(pipe_name: &str) -> Result<OwnedHandle, String> {
    let sd = build_restricted_sd()?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };
    let wide_name = to_wide_null(pipe_name);
    // SAFETY: wide_name is NUL-terminated; sd lives across CreateNamedPipeW.
    // Single-instance first-pipe-instance enforced; remote clients rejected.
    let raw = unsafe {
        CreateNamedPipeW(
            wide_name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            PIPE_BUFFER_BYTES,
            PIPE_BUFFER_BYTES,
            0,
            &sa,
        )
    };
    OwnedHandle::from_raw(raw)
        .ok_or_else(|| format!("创建写盘助手硬化命名管道失败：{}", io::Error::last_os_error()))
}

fn create_manual_reset_event() -> Result<OwnedHandle, String> {
    // SAFETY: unnamed manual-reset event, initially non-signaled.
    let raw = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    OwnedHandle::from_raw(raw)
        .ok_or_else(|| format!("创建异步管道事件失败：{}", io::Error::last_os_error()))
}

fn sanitize_op_id_for_event_name(op_id: &str) -> String {
    let sanitized: String = op_id
        .chars()
        .take(48)
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
                ch
            } else {
                '_'
            }
        })
        .collect();
    if sanitized.is_empty() {
        "op".to_string()
    } else {
        sanitized
    }
}

/// RAII owner of a Windows manual-reset Named Event (`Local\RepoSlim_DiskOps_Cancel_<pid>_<op>_<nonce>`)
/// protected by `DISKOPS_IPC_SDDL` for out-of-band cooperative cancellation without touching the
/// half-duplex Named Pipe frame engine.
pub(crate) struct CancelEventGuard {
    handle: OwnedHandle,
    event_name: String,
}

// SAFETY: Win32 Event handles support concurrent `SetEvent` calls safely; `CloseHandle` runs
// exclusively once inside `OwnedHandle::drop` when the final reference drops.
unsafe impl Sync for CancelEventGuard {}

impl CancelEventGuard {
    pub(crate) fn create(op_id: &str) -> Result<Self, String> {
        let parent_pid = std::process::id();
        let nonce = generate_random_hex_128()?;
        let op_sanitized = sanitize_op_id_for_event_name(op_id);
        let event_name = format!("{CANCEL_EVENT_NAME_PREFIX}{parent_pid}_{op_sanitized}_{nonce}");
        let sd = build_restricted_sd()?;
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: 0,
        };
        let wide_name = to_wide_null(&event_name);
        // SAFETY: wide_name is NUL-terminated; sa/sd outlive CreateEventW.
        // bManualReset = 1 (manual-reset), bInitialState = 0 (initially non-signaled).
        let raw = unsafe { CreateEventW(&sa, 1, 0, wide_name.as_ptr()) };
        let Some(handle) = OwnedHandle::from_raw(raw) else {
            return Err(format!(
                "创建带外取消命名事件失败：{}",
                io::Error::last_os_error()
            ));
        };
        // SAFETY: immediate check after CreateEventW to reject event-name squatting.
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            return Err(format!(
                "带外取消命名事件已意外存在，拒绝复用：{event_name}"
            ));
        }
        Ok(Self { handle, event_name })
    }

    pub(crate) fn event_name(&self) -> &str {
        &self.event_name
    }

    pub(crate) fn signal(&self) -> Result<(), String> {
        // SAFETY: handle is a valid manual-reset Event exclusively owned by this guard.
        if unsafe { SetEvent(self.handle.raw()) } == 0 {
            return Err(format!(
                "触发带外取消事件 SetEvent 失败：{}",
                io::Error::last_os_error()
            ));
        }
        Ok(())
    }
}

fn wait_overlapped_pipe(
    pipe: HANDLE,
    io_event: HANDLE,
    child_proc: HANDLE,
    ov: &OVERLAPPED,
    timeout_ms: u32,
) -> Result<u32, u32> {
    let handles = [io_event, child_proc];
    // SAFETY: both handles are valid and live for the entire wait.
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
    // Mandatory CancelIoEx + blocking GetOverlappedResult drain before stack frame unwinds.
    // SAFETY: pipe and ov are valid on this stack frame.
    unsafe {
        CancelIoEx(pipe, ov);
    }
    let mut drained = 0u32;
    // SAFETY: bWait = 1 guarantees kernel releases `ov` and caller buffer.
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

fn probe_child_exit_code(child_proc: HANDLE) -> Option<u32> {
    // Wait briefly so Windows records the exact exit/exception code (e.g. 0xC0000005).
    // SAFETY: child_proc is a valid owned process handle.
    let wait = unsafe { WaitForSingleObject(child_proc, 2_000) };
    if wait != WAIT_OBJECT_0 {
        return None;
    }
    let mut code = 0u32;
    // SAFETY: valid exited process handle and writable u32.
    (unsafe { GetExitCodeProcess(child_proc, &mut code) } != 0).then_some(code)
}

fn format_child_exit_suffix(child_proc: HANDLE) -> String {
    match probe_child_exit_code(child_proc) {
        Some(code) => format!("（child_exit_code=0x{code:08X} / {code}）"),
        None => String::new(),
    }
}

fn connect_pipe_overlapped(
    pipe: HANDLE,
    io_event: HANDLE,
    child_proc: HANDLE,
) -> Result<(), String> {
    // SAFETY: valid manual-reset event.
    unsafe {
        ResetEvent(io_event);
    }
    // SAFETY: OVERLAPPED is POD.
    let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
    ov.hEvent = io_event;

    // SAFETY: pipe opened with FILE_FLAG_OVERLAPPED; ov lives until drain completes.
    let ok = unsafe { ConnectNamedPipe(pipe, &mut ov) };
    if ok != 0 {
        return Ok(());
    }
    // SAFETY: immediate call after failure.
    let err = unsafe { GetLastError() };
    if err == ERROR_PIPE_CONNECTED {
        return Ok(());
    }
    if err != ERROR_IO_PENDING {
        return Err(format!("等待写盘助手连接失败（Win32 错误码 {err}）"));
    }
    match wait_overlapped_pipe(pipe, io_event, child_proc, &ov, IPC_HANDSHAKE_TIMEOUT_MS) {
        Ok(_) => Ok(()),
        Err(ERROR_BROKEN_PIPE) => Err(format!(
            "写盘助手在建立安全握手前已退出{}",
            format_child_exit_suffix(child_proc)
        )),
        Err(WAIT_TIMEOUT) => Err("等待写盘助手握手超时（30s），已中止".to_string()),
        Err(code) => Err(format!("等待写盘助手连接异常（Win32 错误码 {code}）")),
    }
}

struct ServerPipeGuard(OwnedHandle);

impl ServerPipeGuard {
    fn raw(&self) -> HANDLE {
        self.0.raw()
    }
}

impl Drop for ServerPipeGuard {
    fn drop(&mut self) {
        if !self.0.raw().is_null() && self.0.raw() != INVALID_HANDLE_VALUE {
            // SAFETY: cleanly disconnect server pipe before OwnedHandle closes it.
            unsafe {
                DisconnectNamedPipe(self.0.raw());
            }
        }
    }
}

struct OverlappedServerPipe {
    pipe: ServerPipeGuard,
    io_event: OwnedHandle,
    child_proc: OwnedHandle,
    timeout_ms: u32,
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
        if matches!(
            err,
            ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_PIPE_NOT_CONNECTED
        ) {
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
                "等待写盘助手心跳/回执超时（60s 无响应）",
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
            Err(WAIT_TIMEOUT) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "写入写盘助手计划超时",
            )),
            Err(code) => Err(io::Error::from_raw_os_error(code as i32)),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn spawn_oneshot_helper_uac(
    helper_path: &Path,
    parent_pid: u32,
    pipe_name: &str,
    session_nonce: &str,
) -> Result<(OwnedHandle, u32), String> {
    let exe_clean = strip_verbatim_prefix(helper_path);
    let params = format!(
        "--parent-pid {parent_pid} --pipe \"{pipe_name}\" --nonce {session_nonce}"
    );
    let verb_w = to_wide_null("runas");
    let exe_w = path_to_wide_null(&exe_clean);
    let params_w = to_wide_null(&params);

    // SAFETY: SHELLEXECUTEINFOW is POD.
    let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = verb_w.as_ptr();
    sei.lpFile = exe_w.as_ptr();
    sei.lpParameters = params_w.as_ptr();
    sei.nShow = SW_HIDE;

    // SAFETY: wide string buffers outlive ShellExecuteExW.
    let ok = unsafe { ShellExecuteExW(&mut sei) };
    if ok == 0 {
        // SAFETY: immediate call after failure.
        let err = unsafe { GetLastError() };
        if err == ERROR_CANCELLED {
            return Err(format!(
                "{USER_CANCELLED_UAC_CODE}: 用户取消了 UAC 提权授权，未启动写盘助手"
            ));
        }
        return Err(format!("拉起写盘助手失败（Win32 错误码 {err}）"));
    }

    let Some(proc_handle) = OwnedHandle::from_raw(sei.hProcess) else {
        return Err("系统未返回写盘助手进程句柄，已中止执行".to_string());
    };
    // SAFETY: proc_handle is valid and opened by ShellExecuteExW.
    let child_pid = unsafe { GetProcessId(proc_handle.raw()) };
    if child_pid == 0 {
        return Err("无法读取写盘助手进程 PID，已中止执行".to_string());
    }
    Ok((proc_handle, child_pid))
}

/// Executes one sealed [`DiskOpPlan`] via a fresh One-Shot UAC `reposlim-diskops.exe` process,
/// forwarding live `Progress` / heartbeat frames to `on_progress` and resetting the 60s silence
/// timeout on every valid frame.
///
/// On IPC disconnect before a terminal receipt arrives:
/// - NEVER calls `TerminateProcess` against the elevated helper.
/// - Waits up to 5s to confirm whether the helper has already exited.
/// - If still running, moves `(child_proc, lease)` into a detached reaper thread that releases
///   `DiskTaskGuard` only after the helper terminates, and returns `IPC_DISCONNECTED_HELPER_STILL_RUNNING`.
pub(super) fn run_oneshot_elevated_helper_streaming<F>(
    helper_path: &Path,
    plan: &DiskOpPlan,
    lease: DiskTaskGuard,
    cancel_registry: Option<&ActiveDiskOpCancelRegistry>,
    on_progress: F,
) -> Result<DiskOpReceipt, String>
where
    F: FnMut(DiskOpProgress),
{
    plan.verify_integrity().map_err(|e| e.to_string())?;

    let cancel_guard = Arc::new(CancelEventGuard::create(&plan.op_id)?);
    let cancel_guard_cb = Arc::clone(&cancel_guard);
    let _cancel_registration = cancel_registry.map(|registry| {
        registry.register(plan.op_id.clone(), move || cancel_guard_cb.signal())
    });
    let cancel_event_name = Some(cancel_guard.event_name().to_string());

    let parent_pid = std::process::id();
    let pipe_rand = generate_random_hex_128()?;
    let session_nonce = generate_random_hex_128()?;
    let pipe_name = format!("{PIPE_NAME_PREFIX}{parent_pid}_{pipe_rand}");

    let pipe_handle = create_server_pipe(&pipe_name)?;
    let io_event = create_manual_reset_event()?;

    let (proc_handle, child_pid) =
        spawn_oneshot_helper_uac(helper_path, parent_pid, &pipe_name, &session_nonce)?;

    connect_pipe_overlapped(pipe_handle.raw(), io_event.raw(), proc_handle.raw())?;

    // Hard client PID verification prevents any local rogue process from hijacking the pipe.
    let mut client_pid = 0u32;
    // SAFETY: pipe_handle is connected and valid.
    let got_pid = unsafe { GetNamedPipeClientProcessId(pipe_handle.raw(), &mut client_pid) };
    if got_pid == 0 || client_pid != child_pid {
        // SAFETY: immediately disconnect unauthorized client.
        unsafe {
            DisconnectNamedPipe(pipe_handle.raw());
        }
        return Err("写盘助手进程 PID 校验失败，已立即断开管道".to_string());
    }

    let mut stream = OverlappedServerPipe {
        pipe: ServerPipeGuard(pipe_handle),
        io_event,
        child_proc: proc_handle,
        // 60s heartbeat silence timeout; each valid Progress frame resets the read wait.
        timeout_ms: IPC_HEARTBEAT_TIMEOUT_MS,
    };

    let receipt = match run_client_streaming_with_cancel(
        &mut stream,
        parent_pid,
        &session_nonce,
        plan,
        cancel_event_name,
        on_progress,
    ) {
            Ok(r) => r,
            Err(e) => {
                // Tear down pipe/event handles cleanly while retaining `child_proc` (NEVER TerminateProcess).
                let OverlappedServerPipe {
                    pipe,
                    io_event,
                    child_proc,
                    ..
                } = stream;
                drop(pipe);
                drop(io_event);

                // SAFETY: child_proc is exclusively owned and valid.
                let wait = unsafe { WaitForSingleObject(child_proc.raw(), 5_000) };
                if wait == WAIT_OBJECT_0 {
                    let mut code = 0u32;
                    // SAFETY: process has signaled exit.
                    let suffix = if unsafe { GetExitCodeProcess(child_proc.raw(), &mut code) } != 0 {
                        format!("（写盘助手进程已退出，child_exit_code=0x{code:08X} / {code}）")
                    } else {
                        "（写盘助手进程已退出）".to_string()
                    };
                    drop(child_proc);
                    drop(lease);
                    return Err(format!("{e}{suffix}"));
                }

                // Helper may still be writing in the background: hold `lease` until it exits.
                let _ = std::thread::Builder::new()
                    .name(format!("diskops-reap-{child_pid}"))
                    .spawn(move || {
                        // SAFETY: reaper owns `child_proc` until WaitForSingleObject returns.
                        unsafe {
                            WaitForSingleObject(child_proc.raw(), INFINITE);
                        }
                        drop(child_proc);
                        drop(lease);
                    });

                return Err(format!(
                    "{ERR_IPC_DISCONNECTED_HELPER_RUNNING}: 连接中断，提权助手(PID {child_pid})可能仍在后台运行（{e}）；请勿重复发起写盘，等待磁盘活动结束后刷新核对"
                ));
            }
        };

    // Wait up to 10s so the one-shot helper finishes clean handle teardown before DiskTaskGate drops.
    // SAFETY: child_proc handle is valid until stream drops.
    unsafe {
        WaitForSingleObject(stream.child_proc.raw(), 10_000);
    }
    drop(stream);
    drop(lease);
    Ok(receipt)
}

/// Queries drive letters currently mapped in the non-elevated main-process user session
/// via `GetLogicalDrives()` for Split-Token dual-session conflict checks.
pub fn query_user_session_drive_letters() -> Vec<String> {
    // SAFETY: GetLogicalDrives takes no arguments and returns a 26-bit drive bitmask.
    let mask = unsafe { GetLogicalDrives() };
    let mut letters = Vec::new();
    for (i, ch) in (b'A'..=b'Z').enumerate() {
        if (mask & (1u32 << i)) != 0 {
            letters.push(format!("{}:", ch as char));
        }
    }
    letters
}

/// Convenience wrapper discarding `Progress` frames and returning only the terminal receipt.
#[allow(dead_code)]
pub(super) fn run_oneshot_elevated_helper(
    helper_path: &Path,
    plan: &DiskOpPlan,
    lease: DiskTaskGuard,
) -> Result<DiskOpReceipt, String> {
    run_oneshot_elevated_helper_streaming(helper_path, plan, lease, None, |_| {})
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Storage::FileSystem::SYNCHRONIZE;
    use windows_sys::Win32::System::Threading::OpenEventW;

    #[test]
    fn c0_cancel_event_guard_named_event_open_signal_and_registry_raii() {
        let registry = ActiveDiskOpCancelRegistry::new();
        let guard = Arc::new(
            CancelEventGuard::create("op/c0:win_event").expect("create named cancel event"),
        );
        let name = guard.event_name().to_string();
        assert!(
            diskops_proto::is_valid_cancel_event_name(&name),
            "generated event name must satisfy protocol validator: {name}"
        );
        assert!(name.contains(&format!("_{}_", std::process::id())));
        assert!(name.contains("op_c0_win_event"));

        let wide = to_wide_null(&name);
        // SAFETY: wide is NUL-terminated; opens the live named event created above with SYNCHRONIZE.
        let opened_raw = unsafe { OpenEventW(SYNCHRONIZE, 0, wide.as_ptr()) };
        let opened = OwnedHandle::from_raw(opened_raw)
            .expect("OpenEventW(SYNCHRONIZE) must succeed in same process");

        // Initially non-signaled.
        // SAFETY: opened is a valid owned Event handle; timeout 0 is non-blocking.
        assert_eq!(unsafe { WaitForSingleObject(opened.raw(), 0) }, WAIT_TIMEOUT);

        let guard_for_cb = Arc::clone(&guard);
        let reg = registry.register("op-c0-live", move || guard_for_cb.signal());
        assert_eq!(registry.active_count(), 1);

        // Triggering through registry must invoke SetEvent and flip wait state to WAIT_OBJECT_0.
        assert_eq!(registry.cancel("op-c0-live"), Ok(true));
        // SAFETY: opened is a valid owned Event handle; manual-reset event remains signaled.
        assert_eq!(unsafe { WaitForSingleObject(opened.raw(), 0) }, WAIT_OBJECT_0);
        // Manual-reset event stays signaled on repeated polls.
        assert_eq!(unsafe { WaitForSingleObject(opened.raw(), 0) }, WAIT_OBJECT_0);

        // Dropping RAII registration removes op_id cleanly.
        drop(reg);
        assert_eq!(registry.active_count(), 0);
        assert_eq!(registry.cancel("op-c0-live"), Ok(false));

        drop(opened);
        drop(guard);
    }
}
