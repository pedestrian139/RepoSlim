//! On-demand headless UAC read-only elevation worker for RepoSlim data recovery.
//!
//! Security & lifecycle invariants:
//! - Main process creates a CSPRNG-named single-instance duplex Named Pipe and manual-reset
//!   cancel Event with SDDL `D:(A;;GA;;;OW)(A;;GA;;;BA)` and `PIPE_REJECT_REMOTE_CLIENTS`.
//! - Parent spawns itself with `ShellExecuteExW("runas")` and `RECOVERY_WORKER_ARG`;
//!   `main.rs` intercepts the flag strictly before Tauri / WebView2 initialization.
//! - Bidirectional PID hard verification (`GetNamedPipeClientProcessId` on parent,
//!   `GetNamedPipeServerProcessId` on worker) prevents local pipe hijacking.
//! - Worker spawns a parent-death watchdog (`OpenProcess(SYNCHRONIZE, ...)`), runs strictly
//!   read-only `WinVolumeReader` (`GENERIC_READ`), contains zero write-to-disk logic, and
//!   releases `\\.\X:` immediately via `Drop` on every `CloseVolume`.
//! - All IPC calls on the parent side are strictly serialized under `conn` mutex while
//!   `signal_cancel()` touches only the lightweight `cancel_bridge` mutex for instant abort.

use std::ffi::OsString;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use diskops_proto::DiskFingerprint;

use crate::recovery::ntfs::scanner::VolumeBitmapView;
use crate::recovery::reader::VolumeReader;
use crate::recovery::worker_protocol::PhysicalDiskOpenMeta;

/// CLI flag intercepted at the very top of `main.rs` before initializing Tauri/WebView2.
pub const RECOVERY_WORKER_ARG: &str = "--recovery-elevated-worker";

/// Headless worker entry invoked directly from `main.rs`.
pub fn run_worker_from_cli(args: &[OsString]) -> i32 {
    imp::run_worker_from_cli(args)
}

/// Manages the lifecycle of an optional on-demand elevated read-only recovery worker.
#[derive(Default)]
pub struct ElevatedWorkerManager {
    inner: imp::ManagerInner,
}

impl ElevatedWorkerManager {
    /// Lock-free connected check safe to call while a scan/export holds the pipe lock.
    pub fn is_connected(&self) -> bool {
        self.inner.is_connected()
    }

    /// Signals real-time cooperative cancellation without waiting for the pipe mutex.
    pub fn signal_cancel(&self) {
        self.inner.signal_cancel();
    }

    /// Gracefully shuts down the elevated worker and releases all handles.
    pub fn release_worker(&self) -> Result<(), String> {
        self.inner.release_worker()
    }

    /// Best-effort shutdown called from `WindowEvent::Destroyed` (never deadlocks UI thread).
    pub fn shutdown_best_effort(&self) {
        self.inner.shutdown_best_effort();
    }

    /// Opens a volume on the elevated worker, optionally fetches live bitmap, executes `f`,
    /// and immediately closes the remote `\\.\X:` handle via RAII on return, error, or panic.
    pub fn with_remote_volume_for_scan<T, F>(
        &self,
        drive_letter: char,
        cancel_flag: Arc<AtomicBool>,
        query_live_bitmap: bool,
        f: F,
    ) -> Result<T, String>
    where
        F: FnOnce(&mut dyn VolumeReader, Option<VolumeBitmapView>) -> Result<T, String>,
    {
        self.inner
            .with_remote_volume_for_scan(drive_letter, cancel_flag, query_live_bitmap, f)
    }

    /// Opens a volume on the elevated worker for preview/export I/O and immediately closes the
    /// remote `\\.\X:` handle via RAII on return, error, or panic.
    pub fn with_remote_volume_for_io<T, F>(
        &self,
        drive_letter: char,
        cancel_flag: Arc<AtomicBool>,
        f: F,
    ) -> Result<T, String>
    where
        F: FnOnce(&mut dyn VolumeReader) -> Result<T, String>,
    {
        self.inner
            .with_remote_volume_for_io(drive_letter, cancel_flag, f)
    }

    /// Short-lease read-only access to `\\.\PhysicalDriveN`: reuses a local handle when the
    /// current process is already elevated, otherwise borrows the handle from the elevated worker,
    /// verifies optional `expected_fingerprint` to block TOCTOU drift on open/reconnect, and
    /// immediately releases the handle via RAII on return, error, or panic.
    pub fn with_remote_physical_disk<T, F>(
        &self,
        disk_number: u32,
        expected_fingerprint: Option<&DiskFingerprint>,
        cancel_flag: Arc<AtomicBool>,
        f: F,
    ) -> Result<T, String>
    where
        F: FnOnce(&mut dyn VolumeReader, &PhysicalDiskOpenMeta) -> Result<T, String>,
    {
        self.inner
            .with_remote_physical_disk(disk_number, expected_fingerprint, cancel_flag, f)
    }
}

#[cfg(windows)]
mod imp {
    use std::ffi::OsString;
    use std::io::{self, Read, Write};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, BOOL, ERROR_ALREADY_EXISTS, ERROR_BROKEN_PIPE,
        ERROR_CANCELLED, ERROR_INVALID_PARAMETER, ERROR_IO_PENDING, ERROR_NO_DATA,
        ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED, GENERIC_READ,
        GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED,
        OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows_sys::Win32::System::Threading::{
        CreateEventW, ResetEvent, SetEvent, WaitForMultipleObjects, WaitForSingleObject, INFINITE,
    };
    use windows_sys::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    use diskops_proto::DiskFingerprint;

    use super::RECOVERY_WORKER_ARG;
    use crate::migrator::elevated::{is_current_process_elevated, USER_CANCELLED_UAC_CODE};
    use crate::recovery::ntfs::scanner::VolumeBitmapView;
    use crate::recovery::reader::VolumeReader;
    use crate::recovery::win_disk::{with_open_physical_disk, WinPhysicalDiskReader};
    use crate::recovery::win_volume::{
        SleepInhibitGuard, ThreadPriorityGuard, WinVolumeReader,
    };
    use crate::recovery::worker_protocol::{
        serve_worker_loop, ClientError, PhysicalDiskOpenMeta, ProtocolError,
        RemotePhysicalDiskReader, RemoteVolumeClient, RemoteVolumeReader, WorkerOpenError,
        WorkerVolumeHandle, WorkerVolumeOpener, ERR_WORKER_IDLE_DISCONNECTED,
    };
    use crate::rules::strip_verbatim_prefix;

    // Local declarations avoid depending on extra windows-sys feature flags.
    #[link(name = "kernel32")]
    extern "system" {
        fn GetNamedPipeClientProcessId(pipe: HANDLE, client_process_id: *mut u32) -> BOOL;
        fn GetNamedPipeServerProcessId(pipe: HANDLE, server_process_id: *mut u32) -> BOOL;
        fn WaitNamedPipeW(lp_named_pipe_name: *const u16, n_time_out: u32) -> BOOL;
        fn GetProcessId(process: HANDLE) -> u32;
        fn GetExitCodeProcess(hprocess: HANDLE, lpexitcode: *mut u32) -> BOOL;
        fn OpenProcess(desired_access: u32, inherit_handle: BOOL, process_id: u32) -> HANDLE;
        fn OpenEventW(desired_access: u32, inherit_handle: BOOL, lp_name: *const u16) -> HANDLE;
    }

    const SYNCHRONIZE_ACCESS: u32 = 0x0010_0000;
    const PIPE_BUFFER_BYTES: u32 = 262_144;
    const CONNECT_TIMEOUT_MS: u32 = 15_000;
    const WORKER_IDLE_TIMEOUT_MS: u32 = 15 * 60 * 1000;
    const WORKER_EXIT_IDLE_TIMEOUT: u32 = 10;
    const STILL_ACTIVE: u32 = 259;
    const PIPE_NAME_PREFIX: &str = r"\\.\pipe\RepoSlim_Recovery_";
    const CANCEL_EVENT_PREFIX: &str = r"Local\RepoSlim_RecCancel_";
    /// Restricts IPC pipe and cancel event strictly to owner and Built-in Administrators
    /// (compatible with standard UAC and Over-the-Shoulder elevation; rejects Everyone/remote).
    const RECOVERY_IPC_SDDL: &str = "D:(A;;GA;;;OW)(A;;GA;;;BA)";

    /// Exclusively owned Win32 handle safe to move across threads when synchronized by Mutex.
    struct SendHandle(HANDLE);

    // SAFETY: Each SendHandle uniquely owns a kernel handle and only exposes synchronized operations
    // (WaitForSingleObject/SetEvent/ResetEvent are thread-safe kernel calls on event handles).
    unsafe impl Send for SendHandle {}
    unsafe impl Sync for SendHandle {}

    impl SendHandle {
        fn raw(&self) -> HANDLE {
            self.0
        }

        fn clone_none_invalid(raw: HANDLE) -> Option<Self> {
            if raw.is_null() || raw == INVALID_HANDLE_VALUE {
                None
            } else {
                Some(Self(raw))
            }
        }
    }

    impl Drop for SendHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: Exclusively owned valid kernel handle.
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

    fn path_to_wide_null(path: &std::path::Path) -> Vec<u16> {
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn generate_random_hex_128() -> Result<String, String> {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).map_err(|e| format!("生成安全随机通道标识失败：{e}"))?;
        let mut hex = String::with_capacity(32);
        for b in bytes {
            use std::fmt::Write as _;
            let _ = write!(hex, "{b:02x}");
        }
        Ok(hex)
    }

    fn is_valid_ipc_suffix(name: &str, prefix: &str) -> bool {
        let Some(suffix) = name.strip_prefix(prefix) else {
            return false;
        };
        let Some((pid_part, rand_part)) = suffix.split_once('_') else {
            return false;
        };
        !pid_part.is_empty()
            && pid_part.bytes().all(|b| b.is_ascii_digit())
            && rand_part.len() == 32
            && rand_part.bytes().all(|b| b.is_ascii_hexdigit())
    }

    fn build_restricted_sd() -> Result<SecurityDescriptorGuard, String> {
        let sddl_wide = to_wide_null(RECOVERY_IPC_SDDL);
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: sddl_wide is NUL-terminated; sd is freed by SecurityDescriptorGuard::drop.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(format!(
                "创建只读提权助手安全描述符失败：{}",
                io::Error::last_os_error()
            ));
        }
        Ok(SecurityDescriptorGuard(sd))
    }

    fn create_manual_reset_event_unnamed() -> Result<SendHandle, String> {
        // SAFETY: unnamed manual-reset event, initially non-signaled.
        let raw = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        SendHandle::clone_none_invalid(raw)
            .ok_or_else(|| format!("创建异步 IPC 事件失败：{}", io::Error::last_os_error()))
    }

    fn create_named_cancel_event(name: &str) -> Result<SendHandle, String> {
        let sd = build_restricted_sd()?;
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: 0,
        };
        let wide_name = to_wide_null(name);
        // SAFETY: wide_name is NUL-terminated; sd stays alive across CreateEventW.
        let raw = unsafe { CreateEventW(&sa, 1, 0, wide_name.as_ptr()) };
        let Some(handle) = SendHandle::clone_none_invalid(raw) else {
            return Err(format!(
                "创建只读提权取消事件失败：{}",
                io::Error::last_os_error()
            ));
        };
        // SAFETY: immediate call after CreateEventW on same thread.
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            return Err("检测到同名取消事件已存在，出于安全考虑已中止启动".to_string());
        }
        Ok(handle)
    }

    fn create_server_pipe(pipe_name: &str) -> Result<SendHandle, String> {
        let sd = build_restricted_sd()?;
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: 0,
        };
        let wide_name = to_wide_null(pipe_name);
        // SAFETY: wide_name is NUL-terminated; sd stays alive across CreateNamedPipeW.
        // Single instance, duplex byte pipe, first instance enforced, remote clients rejected.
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
        SendHandle::clone_none_invalid(raw)
            .ok_or_else(|| format!("创建只读提权助手命名管道失败：{}", io::Error::last_os_error()))
    }

    /// Waits on an overlapped pipe operation racing against optional peer termination and timeout.
    /// Always calls `CancelIoEx` + blocking `GetOverlappedResult(..., 1)` before returning on any
    /// non-signaled path so stack `OVERLAPPED` and caller buffers are never touched after drop.
    fn wait_overlapped_pipe(
        pipe: HANDLE,
        io_event: HANDLE,
        peer_process: Option<HANDLE>,
        ov: &OVERLAPPED,
        timeout_ms: u32,
    ) -> Result<u32, u32> {
        let wait = if let Some(proc_h) = peer_process {
            let handles = [io_event, proc_h];
            // SAFETY: both handles are valid and live for the duration of this call.
            unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, timeout_ms) }
        } else {
            // SAFETY: io_event is valid and exclusively owned by the caller.
            unsafe { WaitForSingleObject(io_event, timeout_ms) }
        };

        if wait == WAIT_OBJECT_0 {
            let mut transferred: u32 = 0;
            // SAFETY: io_event is signaled; ov is still on stack.
            let ok = unsafe { GetOverlappedResult(pipe, ov, &mut transferred, 0) };
            return if ok != 0 {
                Ok(transferred)
            } else {
                // SAFETY: immediate call after GetOverlappedResult failure.
                Err(unsafe { GetLastError() })
            };
        }

        // Peer exited, timed out, or wait failed: mandatory cancel + blocking IRP drain.
        // SAFETY: pipe and ov are valid on this stack frame.
        unsafe {
            CancelIoEx(pipe, ov);
        }
        let mut drained: u32 = 0;
        // SAFETY: bWait = 1 guarantees kernel releases `ov` and caller buffer before returning.
        let drain_ok = unsafe { GetOverlappedResult(pipe, ov, &mut drained, 1) };
        if drain_ok != 0 {
            Ok(drained)
        } else if wait == WAIT_OBJECT_0 + 1 {
            Err(ERROR_BROKEN_PIPE)
        } else if wait == WAIT_TIMEOUT {
            Err(WAIT_TIMEOUT)
        } else {
            // SAFETY: immediate call after GetOverlappedResult failure.
            Err(unsafe { GetLastError() })
        }
    }

    fn connect_pipe_overlapped(
        pipe: HANDLE,
        io_event: HANDLE,
        proc_handle: HANDLE,
    ) -> Result<(), String> {
        // SAFETY: io_event is a valid manual-reset event.
        unsafe {
            ResetEvent(io_event);
        }
        // SAFETY: OVERLAPPED is POD and zero-initialized.
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = io_event;

        // SAFETY: pipe was created with FILE_FLAG_OVERLAPPED; ov lives until drain completes.
        let ok = unsafe { ConnectNamedPipe(pipe, &mut ov) };
        if ok != 0 {
            return Ok(());
        }
        // SAFETY: immediate call after ConnectNamedPipe returned 0.
        let err = unsafe { GetLastError() };
        if err == ERROR_PIPE_CONNECTED {
            return Ok(());
        }
        if err != ERROR_IO_PENDING {
            return Err(format!("等待只读提权助手连接失败（Win32 错误码 {err}）"));
        }
        match wait_overlapped_pipe(pipe, io_event, Some(proc_handle), &ov, CONNECT_TIMEOUT_MS) {
            Ok(_) => Ok(()),
            Err(ERROR_BROKEN_PIPE) => {
                Err("只读提权助手在建立安全连接前已退出，请重试".to_string())
            }
            Err(WAIT_TIMEOUT) => Err("等待只读提权助手连接超时，请重试".to_string()),
            Err(code) => Err(format!("只读提权助手连接异常（Win32 错误码 {code}）")),
        }
    }

    /// Overlapped duplex Named Pipe adapter implementing `Read + Write` for `worker_protocol`.
    struct OverlappedPipeStream {
        pipe: SendHandle,
        io_event: SendHandle,
        peer_process: Option<SendHandle>,
        is_server: bool,
        io_timeout_ms: u32,
    }

    impl OverlappedPipeStream {
        fn peer_exit_code(&self) -> Option<u32> {
            let proc_h = self.peer_process.as_ref()?.raw();
            let mut code: u32 = 0;
            // SAFETY: proc_h is a valid owned process handle from ShellExecuteExW.
            let ok = unsafe { GetExitCodeProcess(proc_h, &mut code) };
            (ok != 0 && code != STILL_ACTIVE).then_some(code)
        }
    }

    impl Drop for OverlappedPipeStream {
        fn drop(&mut self) {
            if self.is_server && !self.pipe.raw().is_null() && self.pipe.raw() != INVALID_HANDLE_VALUE
            {
                // SAFETY: disconnects the client cleanly before CloseHandle runs in SendHandle::drop.
                unsafe {
                    DisconnectNamedPipe(self.pipe.raw());
                }
            }
        }
    }

    impl Read for OverlappedPipeStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let want = buf.len().min(u32::MAX as usize) as u32;
            // SAFETY: io_event is a valid manual-reset event exclusively owned by this stream.
            unsafe {
                ResetEvent(self.io_event.raw());
            }
            // SAFETY: OVERLAPPED is POD and zero-initialized.
            let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
            ov.hEvent = self.io_event.raw();
            let mut done: u32 = 0;

            // SAFETY: pipe is overlapped; buf lives until immediate return or blocking drain.
            let ok = unsafe {
                ReadFile(self.pipe.raw(), buf.as_mut_ptr(), want, &mut done, &mut ov)
            };
            if ok != 0 {
                return Ok(done as usize);
            }
            // SAFETY: immediate call after ReadFile returned 0.
            let err = unsafe { GetLastError() };
            if err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA || err == ERROR_PIPE_NOT_CONNECTED {
                return Ok(0);
            }
            if err != ERROR_IO_PENDING {
                return Err(io::Error::from_raw_os_error(err as i32));
            }
            match wait_overlapped_pipe(
                self.pipe.raw(),
                self.io_event.raw(),
                self.peer_process.as_ref().map(SendHandle::raw),
                &ov,
                self.io_timeout_ms,
            ) {
                Ok(n) => Ok(n as usize),
                Err(ERROR_BROKEN_PIPE) | Err(ERROR_NO_DATA) | Err(ERROR_PIPE_NOT_CONNECTED) => {
                    Ok(0)
                }
                Err(WAIT_TIMEOUT) => Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "只读提权助手空闲超时",
                )),
                Err(code) => Err(io::Error::from_raw_os_error(code as i32)),
            }
        }
    }

    impl Write for OverlappedPipeStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let send_len = buf.len().min(u32::MAX as usize) as u32;
            // SAFETY: io_event is a valid manual-reset event exclusively owned by this stream.
            unsafe {
                ResetEvent(self.io_event.raw());
            }
            // SAFETY: OVERLAPPED is POD and zero-initialized.
            let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
            ov.hEvent = self.io_event.raw();
            let mut done: u32 = 0;

            // SAFETY: pipe is overlapped; buf lives until immediate return or blocking drain.
            let ok = unsafe {
                WriteFile(self.pipe.raw(), buf.as_ptr(), send_len, &mut done, &mut ov)
            };
            if ok != 0 {
                return Ok(done as usize);
            }
            // SAFETY: immediate call after WriteFile returned 0.
            let err = unsafe { GetLastError() };
            if err != ERROR_IO_PENDING {
                return Err(io::Error::from_raw_os_error(err as i32));
            }
            match wait_overlapped_pipe(
                self.pipe.raw(),
                self.io_event.raw(),
                self.peer_process.as_ref().map(SendHandle::raw),
                &ov,
                CONNECT_TIMEOUT_MS,
            ) {
                Ok(n) => Ok(n as usize),
                Err(WAIT_TIMEOUT) => Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "写入只读提权助手管道超时",
                )),
                Err(code) => Err(io::Error::from_raw_os_error(code as i32)),
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct ActiveWorkerConn {
        client: RemoteVolumeClient<OverlappedPipeStream>,
        cancel_event_raw: Arc<CancelEventHandle>,
        last_active_at: Instant,
    }

    struct CancelEventHandle(SendHandle);

    impl CancelEventHandle {
        fn reset(&self) {
            // SAFETY: exclusively owned valid manual-reset event handle.
            unsafe {
                ResetEvent(self.0.raw());
            }
        }

        fn signal(&self) {
            // SAFETY: exclusively owned valid manual-reset event handle.
            unsafe {
                SetEvent(self.0.raw());
            }
        }
    }

    #[derive(Default)]
    pub(super) struct ManagerInner {
        connected: AtomicBool,
        cancel_bridge: Mutex<Option<Arc<CancelEventHandle>>>,
        conn: Mutex<Option<ActiveWorkerConn>>,
    }

    fn spawn_elevated_recovery_worker(
        parent_pid: u32,
        pipe_name: &str,
        cancel_event_name: &str,
    ) -> Result<(SendHandle, u32), String> {
        let exe_path = std::env::current_exe()
            .map_err(|err| format!("无法获取当前程序路径以启动只读提权助手：{err}"))?;
        let exe_clean = strip_verbatim_prefix(&exe_path);
        let params = format!(
            "{RECOVERY_WORKER_ARG} {parent_pid} \"{pipe_name}\" \"{cancel_event_name}\""
        );

        let verb_wide = to_wide_null("runas");
        let exe_wide = path_to_wide_null(&exe_clean);
        let params_wide = to_wide_null(&params);

        // SAFETY: SHELLEXECUTEINFOW is POD and zero-initialized.
        let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
        sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        sei.fMask = SEE_MASK_NOCLOSEPROCESS;
        sei.lpVerb = verb_wide.as_ptr();
        sei.lpFile = exe_wide.as_ptr();
        sei.lpParameters = params_wide.as_ptr();
        sei.nShow = SW_HIDE;

        // SAFETY: wide buffers live throughout ShellExecuteExW.
        let ok = unsafe { ShellExecuteExW(&mut sei) };
        if ok == 0 {
            // SAFETY: immediate call after ShellExecuteExW failure.
            let err_code = unsafe { GetLastError() };
            if err_code == ERROR_CANCELLED {
                return Err(format!(
                    "{USER_CANCELLED_UAC_CODE}: 已取消管理员只读授权，未对磁盘执行读取或扫描"
                ));
            }
            return Err(format!(
                "启动只读提权助手失败（Win32 错误码 {err_code}）"
            ));
        }

        let Some(proc_handle) = SendHandle::clone_none_invalid(sei.hProcess) else {
            return Err("系统未返回只读提权助手进程句柄，已中止连接".to_string());
        };
        // SAFETY: proc_handle is valid and opened with process query rights by ShellExecuteExW.
        let child_pid = unsafe { GetProcessId(proc_handle.raw()) };
        if child_pid == 0 {
            return Err("无法校验只读提权助手进程 ID，已中止连接".to_string());
        }
        Ok((proc_handle, child_pid))
    }

    impl ManagerInner {
        pub(super) fn is_connected(&self) -> bool {
            self.connected.load(Ordering::Acquire)
        }

        pub(super) fn signal_cancel(&self) {
            if let Ok(guard) = self.cancel_bridge.lock() {
                if let Some(ref ev) = *guard {
                    ev.signal();
                }
            }
        }

        fn clear_disconnected_locked(&self, slot: &mut Option<ActiveWorkerConn>) {
            *slot = None;
            if let Ok(mut bridge) = self.cancel_bridge.lock() {
                *bridge = None;
            }
            self.connected.store(false, Ordering::Release);
        }

        fn ensure_connected_locked<'a>(
            &'a self,
            slot: &'a mut Option<ActiveWorkerConn>,
        ) -> Result<&'a mut ActiveWorkerConn, String> {
            if slot.is_some() {
                let (alive, is_idle_exit) = if let Some(active) = slot.as_mut() {
                    if active.client.ping().is_ok() {
                        active.last_active_at = Instant::now();
                        (true, false)
                    } else {
                        let idle = active.client.stream_ref().peer_exit_code()
                            == Some(WORKER_EXIT_IDLE_TIMEOUT)
                            || active.last_active_at.elapsed()
                                >= Duration::from_millis(u64::from(WORKER_IDLE_TIMEOUT_MS));
                        (false, idle)
                    }
                } else {
                    (false, false)
                };
                if alive {
                    return slot
                        .as_mut()
                        .ok_or_else(|| "只读提权助手状态异常".to_string());
                }
                self.clear_disconnected_locked(slot);
                if is_idle_exit {
                    return Err(format!(
                        "{ERR_WORKER_IDLE_DISCONNECTED}: 只读提权助手因 15 分钟空闲已自动退出并释放句柄，请重试以重新建立连接"
                    ));
                }
                return Err(
                    "只读提权助手连接已断开，已自动清理失效连接。请再次点击操作以重新请求 UAC 只读授权。"
                        .to_string(),
                );
            }

            let parent_pid = std::process::id();
            let rand_hex = generate_random_hex_128()?;
            let pipe_name = format!("{PIPE_NAME_PREFIX}{parent_pid}_{rand_hex}");
            let cancel_event_name = format!("{CANCEL_EVENT_PREFIX}{parent_pid}_{rand_hex}");

            let pipe_handle = create_server_pipe(&pipe_name)?;
            let io_event = create_manual_reset_event_unnamed()?;
            let cancel_event = Arc::new(CancelEventHandle(create_named_cancel_event(
                &cancel_event_name,
            )?));

            let (proc_handle, child_pid) =
                spawn_elevated_recovery_worker(parent_pid, &pipe_name, &cancel_event_name)?;

            connect_pipe_overlapped(pipe_handle.raw(), io_event.raw(), proc_handle.raw())?;

            // Hard PID check prevents any local rogue process from racing the named pipe.
            let mut client_pid: u32 = 0;
            // SAFETY: pipe_handle is connected and valid.
            let got_pid = unsafe { GetNamedPipeClientProcessId(pipe_handle.raw(), &mut client_pid) };
            if got_pid == 0 || client_pid != child_pid {
                // SAFETY: immediate disconnect on unauthorized client.
                unsafe {
                    DisconnectNamedPipe(pipe_handle.raw());
                }
                return Err("只读提权助手进程身份校验失败，已立即断开连接".to_string());
            }

            let stream = OverlappedPipeStream {
                pipe: pipe_handle,
                io_event,
                peer_process: Some(proc_handle),
                is_server: true,
                io_timeout_ms: WORKER_IDLE_TIMEOUT_MS,
            };
            let mut client = RemoteVolumeClient::new(stream);
            client.ping().map_err(|e| e.to_string())?;

            if let Ok(mut bridge) = self.cancel_bridge.lock() {
                *bridge = Some(Arc::clone(&cancel_event));
            }
            self.connected.store(true, Ordering::Release);
            *slot = Some(ActiveWorkerConn {
                client,
                cancel_event_raw: cancel_event,
                last_active_at: Instant::now(),
            });
            slot.as_mut()
                .ok_or_else(|| "只读提权助手初始化状态异常".to_string())
        }

        pub(super) fn release_worker(&self) -> Result<(), String> {
            self.signal_cancel();
            let mut slot = self
                .conn
                .lock()
                .map_err(|_| "只读提权助手状态锁异常".to_string())?;
            if let Some(mut active) = slot.take() {
                let _ = active.client.shutdown();
            }
            if let Ok(mut bridge) = self.cancel_bridge.lock() {
                *bridge = None;
            }
            self.connected.store(false, Ordering::Release);
            Ok(())
        }

        pub(super) fn shutdown_best_effort(&self) {
            self.signal_cancel();
            if let Ok(mut slot) = self.conn.try_lock() {
                if let Some(mut active) = slot.take() {
                    let _ = active.client.shutdown();
                }
                if let Ok(mut bridge) = self.cancel_bridge.lock() {
                    *bridge = None;
                }
                self.connected.store(false, Ordering::Release);
            }
        }

        pub(super) fn with_remote_volume_for_scan<T, F>(
            &self,
            drive_letter: char,
            cancel_flag: Arc<AtomicBool>,
            query_live_bitmap: bool,
            f: F,
        ) -> Result<T, String>
        where
            F: FnOnce(&mut dyn VolumeReader, Option<VolumeBitmapView>) -> Result<T, String>,
        {
            let _sleep_guard = SleepInhibitGuard::acquire();
            let _prio_guard = ThreadPriorityGuard::lower();
            let mut slot = self
                .conn
                .lock()
                .map_err(|_| "只读提权助手状态锁异常".to_string())?;
            let active = self.ensure_connected_locked(&mut slot)?;
            active.cancel_event_raw.reset();

            let result = {
                let mut reader = RemoteVolumeReader::open(
                    &mut active.client,
                    drive_letter,
                    Arc::clone(&cancel_flag),
                )
                .map_err(map_client_err)?;
                let live_bitmap = if query_live_bitmap {
                    reader.query_volume_bitmap().ok().flatten()
                } else {
                    None
                };
                f(&mut reader, live_bitmap)
                // `reader` drops here and sends CloseVolume immediately.
            };
            active.cancel_event_raw.reset();
            if active.client.is_broken() {
                self.clear_disconnected_locked(&mut slot);
            } else {
                active.last_active_at = Instant::now();
            }
            result
        }

        pub(super) fn with_remote_volume_for_io<T, F>(
            &self,
            drive_letter: char,
            cancel_flag: Arc<AtomicBool>,
            f: F,
        ) -> Result<T, String>
        where
            F: FnOnce(&mut dyn VolumeReader) -> Result<T, String>,
        {
            let mut slot = self
                .conn
                .lock()
                .map_err(|_| "只读提权助手状态锁异常".to_string())?;
            let active = self.ensure_connected_locked(&mut slot)?;
            active.cancel_event_raw.reset();

            let result = {
                let mut reader = RemoteVolumeReader::open(
                    &mut active.client,
                    drive_letter,
                    Arc::clone(&cancel_flag),
                )
                .map_err(map_client_err)?;
                f(&mut reader)
                // `reader` drops here and sends CloseVolume immediately.
            };
            active.cancel_event_raw.reset();
            if active.client.is_broken() {
                self.clear_disconnected_locked(&mut slot);
            } else {
                active.last_active_at = Instant::now();
            }
            result
        }

        pub(super) fn with_remote_physical_disk<T, F>(
            &self,
            disk_number: u32,
            expected_fingerprint: Option<&DiskFingerprint>,
            cancel_flag: Arc<AtomicBool>,
            f: F,
        ) -> Result<T, String>
        where
            F: FnOnce(&mut dyn VolumeReader, &PhysicalDiskOpenMeta) -> Result<T, String>,
        {
            // Local elevated fallback: skip redundant UAC elevation when already admin.
            if is_current_process_elevated() {
                return with_open_physical_disk(disk_number, expected_fingerprint, cancel_flag, f);
            }

            let _sleep_guard = SleepInhibitGuard::acquire();
            let mut slot = self
                .conn
                .lock()
                .map_err(|_| "只读提权助手状态锁异常".to_string())?;
            let active = self.ensure_connected_locked(&mut slot)?;
            active.cancel_event_raw.reset();

            let result = match RemotePhysicalDiskReader::open(
                &mut active.client,
                disk_number,
                expected_fingerprint,
                Arc::clone(&cancel_flag),
            ) {
                Ok(mut reader) => {
                    let meta = reader.meta().clone();
                    f(&mut reader, &meta)
                    // `reader` drops here and sends CloseVolume immediately.
                }
                Err(err) => Err(map_client_err(err)),
            };
            active.cancel_event_raw.reset();
            if active.client.is_broken() {
                self.clear_disconnected_locked(&mut slot);
            } else {
                active.last_active_at = Instant::now();
            }
            result
        }
    }

    fn map_client_err(err: ClientError) -> String {
        match err {
            ClientError::WorkerIdleDisconnected(msg) => {
                if msg.starts_with(ERR_WORKER_IDLE_DISCONNECTED) {
                    msg
                } else {
                    format!("{ERR_WORKER_IDLE_DISCONNECTED}: {msg}")
                }
            }
            ClientError::FingerprintChanged { message, .. } => message,
            ClientError::Disconnected(msg) => format!("DISCONNECTED:{msg}"),
            other => other.to_string(),
        }
    }

    impl WorkerVolumeHandle for WinVolumeReader {
        fn buffer_align_bytes(&self) -> u32 {
            WinVolumeReader::buffer_align_bytes(self)
        }

        fn query_live_volume_bitmap(&mut self) -> Option<VolumeBitmapView> {
            WinVolumeReader::query_live_volume_bitmap(self)
        }
    }

    struct WinVolumeOpener {
        cancel_event_raw: Arc<CancelEventHandle>,
    }

    impl WorkerVolumeOpener for WinVolumeOpener {
        type Volume = WinVolumeReader;

        fn open_volume(
            &mut self,
            drive_letter: char,
            cancel_flag: Arc<AtomicBool>,
        ) -> Result<Self::Volume, WorkerOpenError> {
            // Sync flag to current event state so a prior cancelled op never poisons the new one.
            // SAFETY: valid cancel event handle owned by worker.
            let signaled =
                unsafe { WaitForSingleObject(self.cancel_event_raw.0.raw(), 0) } == WAIT_OBJECT_0;
            cancel_flag.store(signaled, Ordering::SeqCst);

            WinVolumeReader::open_checked(drive_letter, cancel_flag).map_err(|err| {
                if err.access_denied {
                    WorkerOpenError::AccessDenied(err.message)
                } else {
                    WorkerOpenError::Io(err.message)
                }
            })
        }

        fn open_physical_disk(
            &mut self,
            disk_number: u32,
            cancel_flag: Arc<AtomicBool>,
        ) -> Result<(Box<dyn VolumeReader>, PhysicalDiskOpenMeta), WorkerOpenError> {
            // Sync flag to current event state so a prior cancelled op never poisons the new one.
            // SAFETY: valid cancel event handle owned by worker.
            let signaled =
                unsafe { WaitForSingleObject(self.cancel_event_raw.0.raw(), 0) } == WAIT_OBJECT_0;
            cancel_flag.store(signaled, Ordering::SeqCst);

            let reader = WinPhysicalDiskReader::open_checked(disk_number, cancel_flag).map_err(
                |err| {
                    if err.access_denied {
                        WorkerOpenError::AccessDenied(err.message)
                    } else {
                        WorkerOpenError::Io(err.message)
                    }
                },
            )?;
            let meta = reader
                .query_physical_disk_metadata()
                .map_err(WorkerOpenError::Io)?;
            Ok((Box::new(reader), meta))
        }
    }

    fn connect_worker_client_pipe(pipe_name: &str) -> Result<SendHandle, u32> {
        let wide_name = to_wide_null(pipe_name);
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            // SAFETY: wide_name is NUL-terminated; opens existing duplex overlapped pipe.
            let raw = unsafe {
                CreateFileW(
                    wide_name.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED,
                    ptr::null_mut(),
                )
            };
            if let Some(handle) = SendHandle::clone_none_invalid(raw) {
                return Ok(handle);
            }
            // SAFETY: immediate call after CreateFileW failure.
            let err = unsafe { GetLastError() };
            if Instant::now() >= deadline {
                return Err(err);
            }
            if err == ERROR_PIPE_BUSY {
                // SAFETY: waits briefly for the server pipe instance to become available.
                unsafe {
                    WaitNamedPipeW(wide_name.as_ptr(), 200);
                }
            } else {
                thread::sleep(Duration::from_millis(40));
            }
        }
    }

    pub(super) fn run_worker_from_cli(args: &[OsString]) -> i32 {
        if args.len() != 3 {
            return 2;
        }
        let Ok(parent_pid) = args[0].to_string_lossy().parse::<u32>() else {
            return 2;
        };
        if parent_pid == 0 {
            return 2;
        }
        let pipe_name = args[1].to_string_lossy().into_owned();
        let cancel_event_name = args[2].to_string_lossy().into_owned();
        if !is_valid_ipc_suffix(&pipe_name, PIPE_NAME_PREFIX)
            || !is_valid_ipc_suffix(&cancel_event_name, CANCEL_EVENT_PREFIX)
        {
            return 2;
        }

        let Ok(pipe_handle) = connect_worker_client_pipe(&pipe_name) else {
            return 3;
        };

        // Hard server PID check ensures we never serve commands from an impersonating process.
        let mut server_pid: u32 = 0;
        // SAFETY: pipe_handle is connected and valid.
        let got_server =
            unsafe { GetNamedPipeServerProcessId(pipe_handle.raw(), &mut server_pid) };
        if got_server == 0 || server_pid != parent_pid {
            return 4;
        }

        let cancel_wide = to_wide_null(&cancel_event_name);
        // SAFETY: cancel_wide is NUL-terminated; requests SYNCHRONIZE only.
        let cancel_raw = unsafe { OpenEventW(SYNCHRONIZE_ACCESS, 0, cancel_wide.as_ptr()) };
        let Some(cancel_event_handle) = SendHandle::clone_none_invalid(cancel_raw) else {
            return 5;
        };
        let cancel_event = Arc::new(CancelEventHandle(cancel_event_handle));

        let Ok(io_event) = create_manual_reset_event_unnamed() else {
            return 6;
        };
        let Ok(stop_event_raw) = create_manual_reset_event_unnamed() else {
            return 6;
        };
        let stop_event = Arc::new(CancelEventHandle(stop_event_raw));
        let worker_cancel_flag = Arc::new(AtomicBool::new(false));

        // Parent-death watchdog: exits cleanly if parent crashes or terminates abruptly.
        // SAFETY: OpenProcess requests SYNCHRONIZE only.
        let parent_raw = unsafe { OpenProcess(SYNCHRONIZE_ACCESS, 0, parent_pid) };
        let watchdog_handle = if let Some(parent_proc) = SendHandle::clone_none_invalid(parent_raw) {
            let stop_for_wd = Arc::clone(&stop_event);
            let flag_for_wd = Arc::clone(&worker_cancel_flag);
            Some(thread::spawn(move || {
                let handles = [parent_proc.raw(), stop_for_wd.0.raw()];
                // SAFETY: both handles stay alive until WaitForMultipleObjects returns.
                let wait = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
                if wait == WAIT_OBJECT_0 {
                    flag_for_wd.store(true, Ordering::SeqCst);
                    // Allow in-flight IRP drain before hard exit.
                    // SAFETY: stop_for_wd handle is valid.
                    unsafe {
                        WaitForSingleObject(stop_for_wd.0.raw(), 2000);
                    }
                    std::process::exit(0);
                }
            }))
        } else {
            // SAFETY: immediate call after OpenProcess returned null.
            let err = unsafe { GetLastError() };
            if err == ERROR_INVALID_PARAMETER {
                // Parent process has already exited.
                return 0;
            }
            // Note: under cross-user Over-the-Shoulder UAC, ERROR_ACCESS_DENIED can occur;
            // rely on ERROR_BROKEN_PIPE and 15-minute idle timeout in that case.
            None
        };

        // Cancel-bridge thread: 0% CPU while idle, wakes instantly on parent SetEvent.
        let cancel_for_thread = Arc::clone(&cancel_event);
        let stop_for_cancel = Arc::clone(&stop_event);
        let flag_for_cancel = Arc::clone(&worker_cancel_flag);
        let cancel_thread = thread::spawn(move || loop {
            let handles = [cancel_for_thread.0.raw(), stop_for_cancel.0.raw()];
            // SAFETY: both handles remain alive via Arc.
            let wait = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
            if wait == WAIT_OBJECT_0 {
                flag_for_cancel.store(true, Ordering::SeqCst);
                loop {
                    // SAFETY: wait 50ms on stop_event to avoid spinning while manual-reset event stays set.
                    if unsafe { WaitForSingleObject(stop_for_cancel.0.raw(), 50) } == WAIT_OBJECT_0 {
                        return;
                    }
                    // SAFETY: zero-timeout check whether parent has reset cancel_event.
                    if unsafe { WaitForSingleObject(cancel_for_thread.0.raw(), 0) }
                        != WAIT_OBJECT_0
                    {
                        break;
                    }
                }
            } else {
                break;
            }
        });

        let mut pipe_stream = OverlappedPipeStream {
            pipe: pipe_handle,
            io_event,
            peer_process: None,
            is_server: false,
            io_timeout_ms: WORKER_IDLE_TIMEOUT_MS,
        };
        let mut opener = WinVolumeOpener {
            cancel_event_raw: Arc::clone(&cancel_event),
        };

        let loop_res =
            serve_worker_loop(&mut pipe_stream, &mut opener, Arc::clone(&worker_cancel_flag));

        stop_event.signal();
        drop(pipe_stream);
        let _ = cancel_thread.join();
        if let Some(wd) = watchdog_handle {
            let _ = wd.join();
        }
        if matches!(loop_res, Err(ProtocolError::IdleTimeout)) {
            WORKER_EXIT_IDLE_TIMEOUT as i32
        } else {
            0
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use std::ffi::OsString;
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;

    use diskops_proto::DiskFingerprint;

    use crate::recovery::ntfs::scanner::VolumeBitmapView;
    use crate::recovery::reader::VolumeReader;
    use crate::recovery::worker_protocol::PhysicalDiskOpenMeta;

    #[derive(Default)]
    pub(super) struct ManagerInner;

    impl ManagerInner {
        pub(super) fn is_connected(&self) -> bool {
            false
        }

        pub(super) fn signal_cancel(&self) {}

        pub(super) fn release_worker(&self) -> Result<(), String> {
            Ok(())
        }

        pub(super) fn shutdown_best_effort(&self) {}

        pub(super) fn with_remote_volume_for_scan<T, F>(
            &self,
            _drive_letter: char,
            _cancel_flag: Arc<AtomicBool>,
            _query_live_bitmap: bool,
            _f: F,
        ) -> Result<T, String>
        where
            F: FnOnce(&mut dyn VolumeReader, Option<VolumeBitmapView>) -> Result<T, String>,
        {
            Err("当前平台暂不支持原生只读 NTFS / exFAT 逻辑卷扫描".to_string())
        }

        pub(super) fn with_remote_volume_for_io<T, F>(
            &self,
            _drive_letter: char,
            _cancel_flag: Arc<AtomicBool>,
            _f: F,
        ) -> Result<T, String>
        where
            F: FnOnce(&mut dyn VolumeReader) -> Result<T, String>,
        {
            Err("当前平台暂不支持原生只读 NTFS / exFAT 逻辑卷读取".to_string())
        }

        pub(super) fn with_remote_physical_disk<T, F>(
            &self,
            _disk_number: u32,
            _expected_fingerprint: Option<&DiskFingerprint>,
            _cancel_flag: Arc<AtomicBool>,
            _f: F,
        ) -> Result<T, String>
        where
            F: FnOnce(&mut dyn VolumeReader, &PhysicalDiskOpenMeta) -> Result<T, String>,
        {
            Err("当前平台暂不支持原生只读物理磁盘访问".to_string())
        }
    }

    pub(super) fn run_worker_from_cli(_args: &[OsString]) -> i32 {
        1
    }
}
