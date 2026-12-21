//! On-demand UAC self-re-exec elevated worker (`RepoSlim.exe --elevated-worker <job.json>`),
//! unidirectional Named Pipe real-time progress streaming, cancel-flag polling,
//! and pure Win32 `Program Files` ACL hardening.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::migrator::engine::RestoreReport;
use crate::migrator::journal::{
    validate_journal_suffix_invariants, MigrationJournal, RecoveryReport,
};
use crate::migrator::preflight::{
    canonicalize_path_for_blacklist, is_common_container_path, is_protected_system_path,
};
use crate::migrator::scanner::MigrationCategory;
use crate::migrator::{
    clean_display_path, path_is_same_or_descendant, MigrationProgress, MigrationRecord,
    MigratorError,
};

/// CLI flag intercepted at the very top of `main.rs` before initializing Tauri/WebView2.
pub const ELEVATED_WORKER_ARG: &str = "--elevated-worker";

/// Machine-readable marker returned when the user declines the Windows UAC prompt (`ERROR_CANCELLED`).
pub const USER_CANCELLED_UAC_CODE: &str = "USER_CANCELLED_UAC";

/// SDDL applied to migrated `Program Files` target directories:
/// `SYSTEM` & `Administrators` Full Control, `Users`, `ALL APPLICATION PACKAGES (AC)`, and
/// `ALL RESTRICTED APPLICATION PACKAGES (S-1-15-2-2)` Read & Execute, with protected inheritance.
pub const PROGRAM_FILES_HARDENED_SDDL: &str =
    "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;OICI;0x1200a9;;;AC)(A;OICI;0x1200a9;;;S-1-15-2-2)";

/// Narrow-privilege action allowlist executable by the elevated worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum ElevatedAction {
    Migrate {
        source_path: String,
        target_path: String,
        name: String,
        #[serde(default)]
        category: Option<MigrationCategory>,
        harden_acl: bool,
        #[serde(default)]
        allow_high_risk: bool,
    },
    Restore {
        record: MigrationRecord,
    },
    RecoverJournal,
    RemoveDanglingJunction {
        source_path: String,
    },
}

/// Job specification written to an isolated temporary JSON file and passed to the elevated worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ElevatedJob {
    pub pipe_name: String,
    pub cancel_flag_path: String,
    pub app_data_dir: String,
    pub action: ElevatedAction,
}

/// Structured success payload returned by the elevated worker in its final JSON-Lines frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum ElevatedJobResult {
    Migrated {
        record: MigrationRecord,
    },
    Restored {
        report: RestoreReport,
    },
    RecoveredJournal {
        report: Option<RecoveryReport>,
        #[serde(default)]
        completed_record: Option<MigrationRecord>,
        #[serde(default)]
        removed_record_id: Option<String>,
    },
    RemovedDanglingJunction,
}

/// Single JSON-Lines message pushed by the elevated worker to the parent process over Named Pipe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum WorkerMessage {
    Progress {
        progress: MigrationProgress,
    },
    Finished {
        ok: bool,
        #[serde(default)]
        result: Option<ElevatedJobResult>,
        #[serde(default)]
        error: Option<String>,
    },
}

/// Serializes a [`WorkerMessage`] into a single newline-delimited JSON frame.
pub fn encode_worker_message(msg: &WorkerMessage) -> Result<String, String> {
    let mut line = serde_json::to_string(msg)
        .map_err(|err| format!("failed to serialize worker message: {err}"))?;
    line.push('\n');
    Ok(line)
}

/// Parses a single JSON-Lines frame received from the elevated worker.
pub fn parse_worker_message(line: &str) -> Result<WorkerMessage, String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Err("empty worker message line".to_string());
    }
    serde_json::from_str::<WorkerMessage>(trimmed)
        .map_err(|err| format!("invalid worker message frame: {err}"))
}

/// Returns `true` when `error_message` represents a user-declined Windows UAC prompt.
pub fn is_user_cancelled_uac_error(error_message: &str) -> bool {
    error_message.contains(USER_CANCELLED_UAC_CODE)
}

/// Returns `true` when `path` resides under `Program Files` or `Program Files (x86)` on any drive.
pub fn is_program_files_path(path: &Path) -> bool {
    let lower = canonicalize_path_for_blacklist(path);
    let trimmed = lower.trim_end_matches('\\');
    let bytes = trimmed.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return false;
    }
    let rest = &trimmed[2..];
    rest == r"\program files"
        || rest.starts_with(r"\program files\")
        || rest == r"\program files (x86)"
        || rest.starts_with(r"\program files (x86)\")
}

/// Returns `true` when mutating `path` requires Windows administrator elevation
/// (`Program Files`, `Program Files (x86)`, or `ProgramData`).
pub fn path_requires_admin(path: &Path) -> bool {
    if is_program_files_path(path) {
        return true;
    }
    let lower = canonicalize_path_for_blacklist(path);
    let trimmed = lower.trim_end_matches('\\');
    let bytes = trimmed.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return false;
    }
    let rest = &trimmed[2..];
    rest == r"\programdata" || rest.starts_with(r"\programdata\")
}

/// Returns `true` if the current process already holds an elevated Windows administrator token.
pub fn is_current_process_elevated() -> bool {
    #[cfg(windows)]
    {
        win32::is_current_process_elevated()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Hardens target directory ACLs to match native `Program Files` permissions using pure Win32 APIs.
pub fn harden_program_files_acl(target: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        win32::harden_program_files_acl(target)
    }
    #[cfg(not(windows))]
    {
        let _ = target;
        Ok(())
    }
}

/// Spawns a headless elevated copy of the current executable via `ShellExecuteExW("runas")`,
/// streams real-time [`MigrationProgress`] over an inbound Named Pipe, supports cooperative
/// cancellation via a cancel-flag file, and waits for process exit without deadlocking.
pub fn run_elevated_job<F>(
    app_data_dir: &Path,
    action: ElevatedAction,
    active_cancel_flag_slot: &Arc<Mutex<Option<PathBuf>>>,
    on_progress: F,
) -> Result<ElevatedJobResult, MigratorError>
where
    F: FnMut(MigrationProgress),
{
    #[cfg(windows)]
    {
        win32::run_elevated_job(app_data_dir, action, active_cancel_flag_slot, on_progress)
    }
    #[cfg(not(windows))]
    {
        let _ = (app_data_dir, action, active_cancel_flag_slot, on_progress);
        Err(MigratorError::UnsupportedPlatform(
            "UAC elevated migration worker is only supported on Windows".to_string(),
        ))
    }
}

/// Zero-trust path guard enforced by the elevated worker before touching any directory.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn validate_worker_path_safety(
    path: &Path,
    role: &str,
    app_data_dir: &Path,
) -> Result<(), String> {
    if is_protected_system_path(path) {
        return Err(format!(
            "{role} path points to a protected system directory: {}",
            clean_display_path(path)
        ));
    }
    if is_common_container_path(path) {
        return Err(format!(
            "{role} path points to a common container directory: {}",
            clean_display_path(path)
        ));
    }
    if path_is_same_or_descendant(path, app_data_dir)
        || path_is_same_or_descendant(app_data_dir, path)
    {
        return Err(format!(
            "{role} path overlaps with RepoSlim AppData directory: {}",
            clean_display_path(path)
        ));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            if !exe_dir.as_os_str().is_empty()
                && (path_is_same_or_descendant(path, exe_dir)
                    || path_is_same_or_descendant(exe_dir, path))
            {
                return Err(format!(
                    "{role} path overlaps with RepoSlim executable directory: {}",
                    clean_display_path(path)
                ));
            }
        }
    }
    Ok(())
}

/// Zero-trust validation for an incomplete WAL journal prior to elevated recovery.
/// Enforces safety checks on ALL path fields (`source`, `target`, `staging`, `backup`, `restore`)
/// as well as strict canonical suffix invariants so tampered journals always fail closed.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn validate_worker_journal(
    journal: &MigrationJournal,
    app_data_dir: &Path,
) -> Result<(), String> {
    validate_journal_suffix_invariants(journal).map_err(|err| err.to_string())?;
    validate_worker_path_safety(Path::new(&journal.source_path), "journal source", app_data_dir)?;
    validate_worker_path_safety(Path::new(&journal.target_path), "journal target", app_data_dir)?;
    validate_worker_path_safety(
        Path::new(&journal.staging_path),
        "journal staging",
        app_data_dir,
    )?;
    validate_worker_path_safety(Path::new(&journal.backup_path), "journal backup", app_data_dir)?;
    if let Some(ref restore_path) = journal.restore_path {
        validate_worker_path_safety(Path::new(restore_path), "journal restore", app_data_dir)?;
    }
    Ok(())
}

/// Headless entrypoint invoked directly from `main.rs` when `--elevated-worker <job_path>` is passed.
pub fn run_worker_from_cli(job_path: &Path) -> i32 {
    #[cfg(windows)]
    {
        win32::run_worker_from_cli(job_path)
    }
    #[cfg(not(windows))]
    {
        let _ = job_path;
        1
    }
}

#[cfg(windows)]
mod win32 {
    use std::ffi::c_void;
    use std::fs::{self, File, OpenOptions};
    use std::io::{ErrorKind, Write};
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::ptr;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::Duration;

    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, BOOL, ERROR_CANCELLED, ERROR_IO_PENDING,
        ERROR_PIPE_CONNECTED, ERROR_SUCCESS, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW,
        SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetSecurityDescriptorDacl, GetTokenInformation, TokenElevation, ACL,
        DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        SECURITY_ATTRIBUTES, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        ReadFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_INBOUND,
    };
    use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows_sys::Win32::System::Threading::{
        CreateEventW, GetCurrentProcess, GetExitCodeProcess, OpenProcessToken, ResetEvent,
        WaitForMultipleObjects, WaitForSingleObject, INFINITE,
    };
    use windows_sys::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    use super::{
        encode_worker_message, is_program_files_path, parse_worker_message,
        validate_worker_journal, validate_worker_path_safety, ElevatedAction, ElevatedJob,
        ElevatedJobResult, WorkerMessage, ELEVATED_WORKER_ARG, PROGRAM_FILES_HARDENED_SDDL,
    };
    use crate::migrator::engine::{migrate_directory, restore_migrated_record_direct};
    use crate::migrator::journal::{
        inspect_migration_health, load_migrations, read_journal,
        recover_incomplete_journal_for_worker, MigrationHealthStatus,
    };
    use crate::migrator::{
        clean_display_path, current_unix_ms, paths_equal, remove_junction_only, MigrationOptions,
        MigrationProgress, MigrationRequest, MigratorError,
    };
    use crate::rules::{is_symlink_or_reparse, strip_verbatim_prefix, to_fs_path};

    static JOB_SEQ: AtomicU64 = AtomicU64::new(0);

    /// Pipe DACL granting full access to SYSTEM, Built-in Administrators (including over-the-shoulder
    /// UAC elevation), and the creating user owner, while blocking unrelated local users.
    const PIPE_SECURITY_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)";

    struct LocalFreeGuard(PSECURITY_DESCRIPTOR);

    impl Drop for LocalFreeGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    struct HandleGuard(HANDLE);

    impl HandleGuard {
        fn raw(&self) -> HANDLE {
            self.0
        }
    }

    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct TempFileCleanupGuard {
        job_path: PathBuf,
        cancel_flag_path: PathBuf,
        cancel_slot: Arc<Mutex<Option<PathBuf>>>,
    }

    impl Drop for TempFileCleanupGuard {
        fn drop(&mut self) {
            {
                let mut guard = self.cancel_slot.lock().unwrap_or_else(|e| e.into_inner());
                *guard = None;
            }
            let _ = fs::remove_file(to_fs_path(&self.job_path));
            let _ = fs::remove_file(to_fs_path(&self.cancel_flag_path));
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

    pub(super) fn is_current_process_elevated() -> bool {
        unsafe {
            let mut token: HANDLE = ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut ret_len: u32 = 0;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                (&mut elevation as *mut TOKEN_ELEVATION).cast::<c_void>(),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret_len,
            );
            CloseHandle(token);
            ok != 0 && elevation.TokenIsElevated != 0
        }
    }

    pub(super) fn harden_program_files_acl(target: &Path) -> Result<(), String> {
        let sddl_wide = to_wide_null(PROGRAM_FILES_HARDENED_SDDL);
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();

        let converted = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            )
        };
        if converted == 0 || sd.is_null() {
            return Err(format!(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let _sd_guard = LocalFreeGuard(sd);

        let mut dacl_present: BOOL = 0;
        let mut dacl_ptr: *mut ACL = ptr::null_mut();
        let mut dacl_defaulted: BOOL = 0;
        let got_dacl = unsafe {
            GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl_ptr, &mut dacl_defaulted)
        };
        if got_dacl == 0 || dacl_present == 0 || dacl_ptr.is_null() {
            return Err(format!(
                "GetSecurityDescriptorDacl failed: {}",
                std::io::Error::last_os_error()
            ));
        }

        let target_fs = to_fs_path(target);
        let target_wide = path_to_wide_null(&target_fs);
        let status = unsafe {
            SetNamedSecurityInfoW(
                target_wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl_ptr.cast_const(),
                ptr::null_mut(),
            )
        };
        if status != ERROR_SUCCESS {
            return Err(format!(
                "SetNamedSecurityInfoW failed for {} with Win32 error {status}",
                clean_display_path(target)
            ));
        }

        Ok(())
    }

    fn create_inbound_pipe(pipe_name: &str) -> Result<HandleGuard, MigratorError> {
        let pipe_wide = to_wide_null(pipe_name);
        let sddl_wide = to_wide_null(PIPE_SECURITY_SDDL);
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();

        let converted = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            )
        };
        if converted == 0 || sd.is_null() {
            return Err(MigratorError::Io {
                context: "ConvertStringSecurityDescriptorToSecurityDescriptorW failed for named pipe"
                    .to_string(),
                message: std::io::Error::last_os_error().to_string(),
            });
        }
        let _sd_guard = LocalFreeGuard(sd);

        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };

        let handle = unsafe {
            CreateNamedPipeW(
                pipe_wide.as_ptr(),
                PIPE_ACCESS_INBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                0,
                65536,
                0,
                &sa,
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(MigratorError::Io {
                context: "CreateNamedPipeW failed".to_string(),
                message: std::io::Error::last_os_error().to_string(),
            });
        }
        Ok(HandleGuard(handle))
    }

    fn create_manual_reset_event() -> Result<HandleGuard, MigratorError> {
        let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if event.is_null() || event == INVALID_HANDLE_VALUE {
            return Err(MigratorError::Io {
                context: "CreateEventW failed for overlapped named pipe".to_string(),
                message: std::io::Error::last_os_error().to_string(),
            });
        }
        Ok(HandleGuard(event))
    }

    /// Waits for an overlapped pipe operation (`io_event`) racing against worker termination
    /// (`proc_handle`). If the worker terminates before the I/O finishes, cancels the pending
    /// overlapped IRP via `CancelIoEx` and waits for cancellation completion before returning so
    /// the caller's stack `OVERLAPPED` is never accessed after drop.
    fn wait_overlapped_or_process(
        pipe: HANDLE,
        io_event: HANDLE,
        proc_handle: HANDLE,
        ov: &OVERLAPPED,
        grace_ms_after_exit: u32,
    ) -> Result<u32, u32> {
        let handles = [io_event, proc_handle];
        let wait = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
        if wait == WAIT_OBJECT_0 {
            let mut transferred: u32 = 0;
            let ok = unsafe { GetOverlappedResult(pipe, ov, &mut transferred, 0) };
            return if ok != 0 {
                Ok(transferred)
            } else {
                Err(unsafe { GetLastError() })
            };
        }

        if wait == WAIT_OBJECT_0 + 1 && grace_ms_after_exit > 0 {
            let grace = unsafe { WaitForSingleObject(io_event, grace_ms_after_exit) };
            if grace == WAIT_OBJECT_0 {
                let mut transferred: u32 = 0;
                let ok = unsafe { GetOverlappedResult(pipe, ov, &mut transferred, 0) };
                return if ok != 0 {
                    Ok(transferred)
                } else {
                    Err(unsafe { GetLastError() })
                };
            }
        }

        unsafe {
            CancelIoEx(pipe, ov);
        }
        let mut transferred: u32 = 0;
        let ok = unsafe { GetOverlappedResult(pipe, ov, &mut transferred, 1) };
        if ok != 0 {
            Ok(transferred)
        } else {
            Err(unsafe { GetLastError() })
        }
    }

    fn connect_pipe_overlapped(pipe: HANDLE, io_event: HANDLE, proc_handle: HANDLE) -> bool {
        unsafe {
            ResetEvent(io_event);
        }
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = io_event;

        let ok = unsafe { ConnectNamedPipe(pipe, &mut ov) };
        if ok != 0 {
            return true;
        }
        let err = unsafe { GetLastError() };
        if err == ERROR_PIPE_CONNECTED {
            return true;
        }
        if err != ERROR_IO_PENDING {
            return false;
        }
        wait_overlapped_or_process(pipe, io_event, proc_handle, &ov, 0).is_ok()
    }

    fn dispatch_worker_line<F>(
        line: &str,
        on_progress: &mut F,
        finished: &mut Option<(bool, Option<ElevatedJobResult>, Option<String>)>,
    ) where
        F: FnMut(MigrationProgress),
    {
        if let Ok(msg) = parse_worker_message(line) {
            match msg {
                WorkerMessage::Progress { progress } => on_progress(progress),
                WorkerMessage::Finished { ok, result, error } => {
                    *finished = Some((ok, result, error));
                }
            }
        }
    }

    fn spawn_elevated_worker(job_path: &Path) -> Result<HANDLE, MigratorError> {
        let exe_path = std::env::current_exe().map_err(|err| MigratorError::Io {
            context: "failed to resolve current executable path".to_string(),
            message: err.to_string(),
        })?;
        let exe_clean = strip_verbatim_prefix(&exe_path);
        let job_clean = strip_verbatim_prefix(job_path);
        let params = format!("{ELEVATED_WORKER_ARG} \"{}\"", job_clean.to_string_lossy());

        let verb_wide = to_wide_null("runas");
        let exe_wide = path_to_wide_null(&exe_clean);
        let params_wide = to_wide_null(&params);

        let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
        sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        sei.fMask = SEE_MASK_NOCLOSEPROCESS;
        sei.lpVerb = verb_wide.as_ptr();
        sei.lpFile = exe_wide.as_ptr();
        sei.lpParameters = params_wide.as_ptr();
        sei.nShow = SW_HIDE;

        let ok = unsafe { ShellExecuteExW(&mut sei) };
        if ok == 0 {
            let err_code = unsafe { GetLastError() };
            if err_code == ERROR_CANCELLED {
                return Err(MigratorError::UserCancelledUac);
            }
            return Err(MigratorError::Io {
                context: "ShellExecuteExW(runas) failed".to_string(),
                message: format!("Win32 error {err_code}"),
            });
        }

        if sei.hProcess.is_null() || sei.hProcess == INVALID_HANDLE_VALUE {
            return Err(MigratorError::Io {
                context: "ShellExecuteExW(runas) returned no process handle".to_string(),
                message: "elevated worker process handle unavailable".to_string(),
            });
        }
        Ok(sei.hProcess)
    }

    pub(super) fn run_elevated_job<F>(
        app_data_dir: &Path,
        action: ElevatedAction,
        active_cancel_flag_slot: &Arc<Mutex<Option<PathBuf>>>,
        mut on_progress: F,
    ) -> Result<ElevatedJobResult, MigratorError>
    where
        F: FnMut(MigrationProgress),
    {
        fs::create_dir_all(to_fs_path(app_data_dir)).map_err(|err| MigratorError::Io {
            context: format!(
                "failed to prepare AppData directory {}",
                clean_display_path(app_data_dir)
            ),
            message: err.to_string(),
        })?;

        let seq = JOB_SEQ.fetch_add(1, Ordering::Relaxed);
        let token = format!("{}-{}-{seq}", current_unix_ms(), std::process::id());
        let pipe_name = format!(r"\\.\pipe\reposlim-mig-{token}");
        let job_path = app_data_dir.join(format!(".reposlim-elevated-job-{token}.json"));
        let cancel_flag_path = app_data_dir.join(format!(".reposlim-elevated-cancel-{token}.flag"));

        let job = ElevatedJob {
            pipe_name: pipe_name.clone(),
            cancel_flag_path: clean_display_path(&cancel_flag_path),
            app_data_dir: clean_display_path(app_data_dir),
            action,
        };

        let _cleanup_guard = TempFileCleanupGuard {
            job_path: job_path.clone(),
            cancel_flag_path: cancel_flag_path.clone(),
            cancel_slot: Arc::clone(active_cancel_flag_slot),
        };

        let payload = serde_json::to_vec_pretty(&job).map_err(|err| MigratorError::Io {
            context: "failed to serialize elevated worker job".to_string(),
            message: err.to_string(),
        })?;
        fs::write(to_fs_path(&job_path), &payload).map_err(|err| MigratorError::Io {
            context: format!(
                "failed to write elevated job file {}",
                clean_display_path(&job_path)
            ),
            message: err.to_string(),
        })?;

        {
            let mut slot = active_cancel_flag_slot
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *slot = Some(cancel_flag_path.clone());
        }

        let pipe_handle = create_inbound_pipe(&pipe_name)?;
        let io_event = create_manual_reset_event()?;
        let proc_handle = HandleGuard(spawn_elevated_worker(&job_path)?);

        let mut finished: Option<(bool, Option<ElevatedJobResult>, Option<String>)> = None;

        if connect_pipe_overlapped(pipe_handle.raw(), io_event.raw(), proc_handle.raw()) {
            let mut pending: Vec<u8> = Vec::new();
            let mut chunk = [0u8; 4096];

            loop {
                unsafe {
                    ResetEvent(io_event.raw());
                }
                let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
                ov.hEvent = io_event.raw();
                let mut bytes_read: u32 = 0;

                let ok = unsafe {
                    ReadFile(
                        pipe_handle.raw(),
                        chunk.as_mut_ptr(),
                        chunk.len() as u32,
                        &mut bytes_read,
                        &mut ov,
                    )
                };
                if ok == 0 {
                    let err = unsafe { GetLastError() };
                    if err == ERROR_IO_PENDING {
                        match wait_overlapped_or_process(
                            pipe_handle.raw(),
                            io_event.raw(),
                            proc_handle.raw(),
                            &ov,
                            200,
                        ) {
                            Ok(n) => bytes_read = n,
                            Err(_) => break,
                        }
                    } else {
                        break;
                    }
                }

                if bytes_read == 0 {
                    break;
                }

                pending.extend_from_slice(&chunk[..bytes_read as usize]);
                while let Some(pos) = pending.iter().position(|&b| b == b'\n') {
                    let line_bytes: Vec<u8> = pending.drain(..=pos).collect();
                    let line = String::from_utf8_lossy(&line_bytes);
                    dispatch_worker_line(&line, &mut on_progress, &mut finished);
                }
            }

            if !pending.is_empty() {
                let trailing = String::from_utf8_lossy(&pending);
                dispatch_worker_line(&trailing, &mut on_progress, &mut finished);
            }

            unsafe {
                DisconnectNamedPipe(pipe_handle.raw());
            }
        }

        unsafe {
            WaitForSingleObject(proc_handle.raw(), INFINITE);
        }
        let mut exit_code: u32 = 1;
        unsafe {
            GetExitCodeProcess(proc_handle.raw(), &mut exit_code);
        }

        match finished {
            Some((true, Some(result), _)) => Ok(result),
            Some((false, _, Some(err_msg))) => Err(MigratorError::Io {
                context: "管理员迁移进程执行失败".to_string(),
                message: err_msg,
            }),
            Some((false, _, None)) => Err(MigratorError::Io {
                context: "管理员迁移进程执行失败".to_string(),
                message: format!("子进程异常退出（退出码 {exit_code}）"),
            }),
            Some((true, None, _)) => Err(MigratorError::Io {
                context: "管理员迁移进程协议异常".to_string(),
                message: "子进程未返回迁移结果".to_string(),
            }),
            None => Err(MigratorError::Io {
                context: "管理员迁移进程意外退出".to_string(),
                message: format!("子进程未发送结果即已退出（退出码 {exit_code}）"),
            }),
        }
    }

    fn open_worker_pipe(pipe_name: &str) -> Result<File, String> {
        let mut last_err = String::new();
        for _ in 0..40 {
            match OpenOptions::new().write(true).open(pipe_name) {
                Ok(file) => return Ok(file),
                Err(err) => {
                    last_err = err.to_string();
                    thread::sleep(Duration::from_millis(50));
                }
            }
        }
        Err(format!("failed to connect to pipe {pipe_name}: {last_err}"))
    }

    fn send_pipe_message(pipe: &mut File, msg: &WorkerMessage) {
        if let Ok(line) = encode_worker_message(msg) {
            let _ = pipe.write_all(line.as_bytes());
            let _ = pipe.flush();
        }
    }

    fn validate_app_data_dir_real(app_data_dir: &Path) -> Result<(), String> {
        if app_data_dir.as_os_str().is_empty() || !app_data_dir.is_absolute() {
            return Err("app_data_dir must be a non-empty absolute path".to_string());
        }
        let fs_dir = to_fs_path(app_data_dir);
        let meta = fs::symlink_metadata(&fs_dir).map_err(|err| {
            format!(
                "failed to inspect app_data_dir {}: {err}",
                clean_display_path(app_data_dir)
            )
        })?;
        if is_symlink_or_reparse(&meta) {
            return Err(format!(
                "app_data_dir must not be a symlink or reparse point: {}",
                clean_display_path(app_data_dir)
            ));
        }
        if !meta.is_dir() {
            return Err(format!(
                "app_data_dir is not a directory: {}",
                clean_display_path(app_data_dir)
            ));
        }
        Ok(())
    }

    pub(super) fn run_worker_from_cli(job_path: &Path) -> i32 {
        let raw = match fs::read_to_string(to_fs_path(job_path)) {
            Ok(content) => content,
            Err(_) => return 2,
        };
        let job: ElevatedJob = match serde_json::from_str(&raw) {
            Ok(parsed) => parsed,
            Err(_) => return 2,
        };

        let mut pipe = match open_worker_pipe(&job.pipe_name) {
            Ok(p) => p,
            Err(_) => return 3,
        };

        let app_data_dir = PathBuf::from(&job.app_data_dir);
        if let Err(err) = validate_app_data_dir_real(&app_data_dir) {
            send_pipe_message(
                &mut pipe,
                &WorkerMessage::Finished {
                    ok: false,
                    result: None,
                    error: Some(err),
                },
            );
            return 1;
        }

        let cancel_flag = Arc::new(AtomicBool::new(false));
        let poller_stop = Arc::new(AtomicBool::new(false));
        let cancel_path = PathBuf::from(&job.cancel_flag_path);

        let cancel_for_poller = Arc::clone(&cancel_flag);
        let stop_for_poller = Arc::clone(&poller_stop);
        let poller = thread::spawn(move || {
            let fs_cancel = to_fs_path(&cancel_path);
            while !stop_for_poller.load(Ordering::Acquire) {
                if fs::symlink_metadata(&fs_cancel).is_ok() {
                    cancel_for_poller.store(true, Ordering::SeqCst);
                    break;
                }
                thread::sleep(Duration::from_millis(100));
            }
        });

        let exec_res = execute_worker_action(&job.action, &app_data_dir, &cancel_flag, &mut pipe);

        poller_stop.store(true, Ordering::Release);
        let _ = poller.join();

        match exec_res {
            Ok(result) => {
                send_pipe_message(
                    &mut pipe,
                    &WorkerMessage::Finished {
                        ok: true,
                        result: Some(result),
                        error: None,
                    },
                );
                0
            }
            Err(err) => {
                send_pipe_message(
                    &mut pipe,
                    &WorkerMessage::Finished {
                        ok: false,
                        result: None,
                        error: Some(err),
                    },
                );
                1
            }
        }
    }

    fn execute_worker_action(
        action: &ElevatedAction,
        app_data_dir: &Path,
        cancel_flag: &AtomicBool,
        pipe: &mut File,
    ) -> Result<ElevatedJobResult, String> {
        match action {
            ElevatedAction::Migrate {
                source_path,
                target_path,
                name,
                category: _,
                harden_acl,
                allow_high_risk,
            } => {
                let src = PathBuf::from(source_path);
                let dst = PathBuf::from(target_path);
                let should_harden = *harden_acl || is_program_files_path(&src);
                let req = MigrationRequest {
                    app_name: name.clone(),
                    source_path: src,
                    target_path: dst,
                    app_data_dir: app_data_dir.to_path_buf(),
                    requires_admin: true,
                    allow_high_risk: *allow_high_risk,
                    options: MigrationOptions {
                        skip_ledger_write: true,
                        harden_program_files_acl: should_harden,
                        ..MigrationOptions::default()
                    },
                };

                // `migrate_directory` runs the full Layer 1 `run_preflight` independently before
                // copying a single byte.
                let record = migrate_directory(&req, cancel_flag, |progress| {
                    send_pipe_message(pipe, &WorkerMessage::Progress { progress });
                })
                .map_err(|err| err.to_string())?;

                Ok(ElevatedJobResult::Migrated { record })
            }
            ElevatedAction::Restore { record } => {
                let src = PathBuf::from(&record.source_path);
                let dst = PathBuf::from(&record.target_path);
                validate_worker_path_safety(&src, "restore source", app_data_dir)?;
                validate_worker_path_safety(&dst, "restore target", app_data_dir)?;

                // Zero-trust check: confirm the requested record matches the persisted ledger.
                let ledger = load_migrations(app_data_dir).map_err(|err| err.to_string())?;
                let matched = ledger
                    .into_iter()
                    .find(|item| {
                        item.id == record.id
                            && paths_equal(Path::new(&item.source_path), &src)
                            && paths_equal(Path::new(&item.target_path), &dst)
                    })
                    .ok_or_else(|| {
                        format!(
                            "restore record {} does not match persisted ledger",
                            record.id
                        )
                    })?;

                let options = MigrationOptions {
                    skip_ledger_write: true,
                    ..MigrationOptions::default()
                };
                let report = restore_migrated_record_direct(
                    matched,
                    app_data_dir,
                    options,
                    cancel_flag,
                    |progress| {
                        send_pipe_message(pipe, &WorkerMessage::Progress { progress });
                    },
                )
                .map_err(|err| err.to_string())?;

                Ok(ElevatedJobResult::Restored { report })
            }
            ElevatedAction::RecoverJournal => {
                // Single-read recovery: parse once under lock, validate every journal path & suffix
                // invariant before any filesystem mutation, and keep journal until parent commits.
                let recovered = recover_incomplete_journal_for_worker(app_data_dir, |journal| {
                    validate_worker_journal(journal, app_data_dir)
                })
                .map_err(|err| err.to_string())?;
                let (report, completed_record, removed_record_id) = match recovered {
                    Some((rep, ledger_op)) => (
                        Some(rep),
                        ledger_op.upsert_record,
                        ledger_op.remove_record_id,
                    ),
                    None => (None, None, None),
                };
                Ok(ElevatedJobResult::RecoveredJournal {
                    report,
                    completed_record,
                    removed_record_id,
                })
            }
            ElevatedAction::RemoveDanglingJunction { source_path } => {
                if let Some(existing) = read_journal(app_data_dir).map_err(|err| err.to_string())? {
                    return Err(format!(
                        "incomplete migration journal found (tx_id={}); run crash recovery first",
                        existing.tx_id
                    ));
                }

                let src = PathBuf::from(source_path);
                validate_worker_path_safety(&src, "dangling junction", app_data_dir)?;

                // Zero-trust check: source must correspond to an unhealthy ledger entry.
                let health =
                    inspect_migration_health(app_data_dir).map_err(|err| err.to_string())?;
                let matched = health
                    .into_iter()
                    .find(|item| paths_equal(Path::new(&item.record.source_path), &src))
                    .ok_or_else(|| {
                        format!(
                            "refusing to unlink path not tracked in migrations ledger: {}",
                            clean_display_path(&src)
                        )
                    })?;
                if matched.status == MigrationHealthStatus::Healthy {
                    return Err("refusing to unlink a healthy migration junction".to_string());
                }

                let fs_src = to_fs_path(&src);
                match fs::symlink_metadata(&fs_src) {
                    Ok(meta) => {
                        if !is_symlink_or_reparse(&meta) {
                            return Err(format!(
                                "refusing to unlink non-reparse path: {}",
                                clean_display_path(&src)
                            ));
                        }
                        remove_junction_only(&src).map_err(|err| err.to_string())?;
                    }
                    Err(err) if err.kind() == ErrorKind::NotFound => {}
                    Err(err) => {
                        return Err(format!(
                            "failed to inspect dangling junction {}: {err}",
                            clean_display_path(&src)
                        ));
                    }
                }
                Ok(ElevatedJobResult::RemovedDanglingJunction)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrator::MigrationPhase;

    #[test]
    fn elevated_job_serialization_roundtrip_covers_all_narrow_actions() {
        let jobs = vec![
            ElevatedJob {
                pipe_name: r"\\.\pipe\reposlim-mig-test-1".to_string(),
                cancel_flag_path: r"C:\Users\Alice\AppData\Roaming\RepoSlim\cancel.flag"
                    .to_string(),
                app_data_dir: r"C:\Users\Alice\AppData\Roaming\RepoSlim".to_string(),
                action: ElevatedAction::Migrate {
                    source_path: r"C:\Program Files\SampleApp".to_string(),
                    target_path: r"D:\RepoSlim-Moved\SampleApp".to_string(),
                    name: "SampleApp".to_string(),
                    category: Some(MigrationCategory::SystemApp),
                    harden_acl: true,
                    allow_high_risk: false,
                },
            },
            ElevatedJob {
                pipe_name: r"\\.\pipe\reposlim-mig-test-2".to_string(),
                cancel_flag_path: r"C:\Users\Alice\AppData\Roaming\RepoSlim\cancel2.flag"
                    .to_string(),
                app_data_dir: r"C:\Users\Alice\AppData\Roaming\RepoSlim".to_string(),
                action: ElevatedAction::Restore {
                    record: MigrationRecord {
                        id: "mig-42".to_string(),
                        app_name: "SampleApp".to_string(),
                        source_path: r"C:\Program Files\SampleApp".to_string(),
                        target_path: r"D:\RepoSlim-Moved\SampleApp".to_string(),
                        total_bytes: 1024,
                        total_files: 8,
                        migrated_at: 1_700_000_000_000,
                        requires_admin: true,
                    },
                },
            },
            ElevatedJob {
                pipe_name: r"\\.\pipe\reposlim-mig-test-3".to_string(),
                cancel_flag_path: r"C:\Users\Alice\AppData\Roaming\RepoSlim\cancel3.flag"
                    .to_string(),
                app_data_dir: r"C:\Users\Alice\AppData\Roaming\RepoSlim".to_string(),
                action: ElevatedAction::RecoverJournal,
            },
            ElevatedJob {
                pipe_name: r"\\.\pipe\reposlim-mig-test-4".to_string(),
                cancel_flag_path: r"C:\Users\Alice\AppData\Roaming\RepoSlim\cancel4.flag"
                    .to_string(),
                app_data_dir: r"C:\Users\Alice\AppData\Roaming\RepoSlim".to_string(),
                action: ElevatedAction::RemoveDanglingJunction {
                    source_path: r"C:\Program Files (x86)\OldApp".to_string(),
                },
            },
        ];

        for job in jobs {
            let json = serde_json::to_string(&job).expect("ElevatedJob should serialize");
            let decoded: ElevatedJob =
                serde_json::from_str(&json).expect("ElevatedJob should deserialize");
            assert_eq!(decoded, job);
        }
    }

    #[test]
    fn worker_message_json_lines_framing_parses_progress_and_finished_frames() {
        let progress_msg = WorkerMessage::Progress {
            progress: MigrationProgress {
                phase: MigrationPhase::Copying,
                copied_bytes: 4096,
                total_bytes: 8192,
                copied_files: 2,
                total_files: 4,
                current_file: r"C:\Program Files\Demo\app.exe".to_string(),
            },
        };
        let encoded_progress = encode_worker_message(&progress_msg).unwrap();
        assert!(encoded_progress.ends_with('\n'));
        assert_eq!(encoded_progress.lines().count(), 1);
        assert_eq!(parse_worker_message(&encoded_progress).unwrap(), progress_msg);

        let finished_msg = WorkerMessage::Finished {
            ok: true,
            result: Some(ElevatedJobResult::RemovedDanglingJunction),
            error: None,
        };
        let encoded_finished = encode_worker_message(&finished_msg).unwrap();
        assert_eq!(parse_worker_message(&encoded_finished).unwrap(), finished_msg);

        assert!(parse_worker_message("   ").is_err());
        assert!(parse_worker_message("{not-json").is_err());
    }

    #[test]
    fn program_files_path_detection_handles_case_x86_and_non_admin_paths() {
        assert!(path_requires_admin(Path::new(r"C:\Program Files\MyApp")));
        assert!(path_requires_admin(Path::new(r"c:\program files\myapp")));
        assert!(path_requires_admin(Path::new(
            r"C:\Program Files (x86)\LegacyApp"
        )));
        assert!(path_requires_admin(Path::new(
            r"\\?\C:\PROGRAM FILES (X86)\Vendor\Tool"
        )));
        assert!(path_requires_admin(Path::new(
            r"D:/Program Files/CustomSuite"
        )));
        assert!(is_program_files_path(Path::new(
            r"C:\Program Files (x86)\LegacyApp"
        )));
        assert!(!is_program_files_path(Path::new(r"C:\ProgramData\Vendor")));
        assert!(path_requires_admin(Path::new(r"C:\ProgramData\Vendor")));

        assert!(!path_requires_admin(Path::new(
            r"C:\Users\Alice\AppData\Local\Programs\Cursor"
        )));
        assert!(!path_requires_admin(Path::new(
            r"C:\Program Files_Portable\Tool"
        )));
        assert!(!path_requires_admin(Path::new(r"D:\Games\MyGame")));
        assert!(is_program_files_path(Path::new(r"C:\Users\..\Program Files\MyApp")));
        assert!(path_requires_admin(Path::new(r"C:\Users\..\Program Files\MyApp")));
        assert!(path_requires_admin(Path::new(r"C:\Temp\..\ProgramData\Vendor")));
    }

    #[test]
    fn recognizes_user_cancelled_uac_error_marker() {
        let err = MigratorError::UserCancelledUac;
        let rendered = err.to_string();
        assert!(is_user_cancelled_uac_error(&rendered));
        assert!(is_user_cancelled_uac_error(USER_CANCELLED_UAC_CODE));
        assert!(!is_user_cancelled_uac_error("permission denied"));
    }

    #[test]
    fn program_files_sddl_includes_app_container_packages() {
        assert!(PROGRAM_FILES_HARDENED_SDDL.contains("(A;OICI;0x1200a9;;;AC)"));
        assert!(PROGRAM_FILES_HARDENED_SDDL.contains("(A;OICI;0x1200a9;;;S-1-15-2-2)"));
    }

    #[test]
    fn validate_worker_journal_rejects_tampered_auxiliary_paths_and_accepts_canonical() {
        use crate::migrator::journal::JournalStage;
        use crate::migrator::{
            append_path_suffix, BACKUP_DIR_SUFFIX, RESTORE_DIR_SUFFIX, STAGING_DIR_SUFFIX,
        };

        let app_data = PathBuf::from(r"C:\Users\Alice\AppData\Roaming\RepoSlim");
        let src = PathBuf::from(r"C:\Program Files\DemoApp");
        let dst = PathBuf::from(r"D:\RepoSlim-Moved\DemoApp");
        let valid = MigrationJournal {
            tx_id: "tx-valid".to_string(),
            app_name: "DemoApp".to_string(),
            source_path: clean_display_path(&src),
            target_path: clean_display_path(&dst),
            staging_path: clean_display_path(&append_path_suffix(&dst, STAGING_DIR_SUFFIX)),
            backup_path: clean_display_path(&append_path_suffix(&src, BACKUP_DIR_SUFFIX)),
            restore_path: None,
            stage: JournalStage::Copying,
            started_at: 1_700_000_000_000,
            total_files: 1,
            total_bytes: 16,
            requires_admin: true,
        };
        assert!(validate_worker_journal(&valid, &app_data).is_ok());

        let mut bad_staging = valid.clone();
        bad_staging.staging_path = r"C:\Windows\System32\drivers".to_string();
        assert!(validate_worker_journal(&bad_staging, &app_data).is_err());

        let mut bad_backup = valid.clone();
        bad_backup.backup_path = r"C:\Users\Attacker\Payload".to_string();
        assert!(validate_worker_journal(&bad_backup, &app_data).is_err());

        let mut missing_restore = valid.clone();
        missing_restore.stage = JournalStage::RestoringSwapping;
        missing_restore.restore_path = None;
        assert!(validate_worker_journal(&missing_restore, &app_data).is_err());

        let mut valid_restore = valid;
        valid_restore.stage = JournalStage::RestoringSwapping;
        valid_restore.restore_path =
            Some(clean_display_path(&append_path_suffix(&src, RESTORE_DIR_SUFFIX)));
        assert!(validate_worker_journal(&valid_restore, &app_data).is_ok());
    }
}
