//! Process lock detection (Windows Restart Manager) and two-stage safe process closing.
//!
//! - Stage 1 (`force == false`): enumerates top-level windows for allowed PIDs and posts
//!   `WM_CLOSE`, waiting up to 5 seconds for graceful exit.
//! - Stage 2 (`force == true`): explicitly confirmed force termination via
//!   `OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE)` + `TerminateProcess`.
//! - Never spawns shell binaries (`taskkill`, `cmd.exe`, `powershell`).

use std::path::Path;

use serde::{Deserialize, Serialize};

/// A process holding open file handles inside a candidate migration directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LockingProcess {
    pub pid: u32,
    pub name: String,
    pub exe_path: Option<String>,
    pub can_close: bool,
    pub block_reason: Option<String>,
}

/// Result of a graceful (`force == false`) or forced (`force == true`) close attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloseProcessReport {
    pub closed_pids: Vec<u32>,
    pub still_running: Vec<LockingProcess>,
    pub blocked: Vec<LockingProcess>,
}

const EXPLORER_BLOCK_REASON: &str = "文件资源管理器正在打开此目录，请手动关闭对应文件夹窗口";
const SELF_PROCESS_BLOCK_REASON: &str = "当前 RepoSlim 进程自身，禁止关闭";
const SYSTEM_CORE_BLOCK_REASON: &str = "Windows 系统核心进程，禁止自动关闭";
const SECURITY_CORE_BLOCK_REASON: &str = "安全防护或杀毒软件核心进程，禁止自动关闭";

const SYSTEM_CORE_PROCESS_NAMES: &[&str] = &[
    "system",
    "system idle process",
    "registry",
    "smss",
    "csrss",
    "wininit",
    "services",
    "lsass",
    "lsm",
    "winlogon",
    "svchost",
    "dwm",
    "sihost",
    "ctfmon",
    "fontdrvhost",
    "conhost",
    "runtimebroker",
    "taskhostw",
    "searchindexer",
    "searchhost",
    "searchapp",
    "audiodg",
    "spoolsv",
    "msiexec",
    "trustedinstaller",
    "tiworker",
    "wmiprvse",
    "ntoskrnl",
    "memory compression",
];

const SECURITY_CORE_PROCESS_NAMES: &[&str] = &[
    // Windows Defender
    "msmpeng",
    "mpdefendercoreservice",
    "nissrv",
    "securityhealthservice",
    "securityhealthsystray",
    "sensecncproxy",
    "mssense",
    // 火绒 (Huorong)
    "hipsdaemon",
    "hipstray",
    "usysdiag",
    "hrserv",
    // 360
    "360tray",
    "360sd",
    "zhudongfangyu",
    "360rp",
    "360safe",
    // 腾讯电脑管家
    "qqpctray",
    "qqpcrtp",
    "qqpcrealtime",
    // Kaspersky
    "avp",
    "avpui",
    "kavfs",
    // McAfee / Trellix
    "mcshield",
    "mfevtps",
    "mfemms",
    // ESET / Bitdefender / Avast / AVG / Norton / CrowdStrike / SentinelOne
    "ekrn",
    "egui",
    "bdagent",
    "vsserv",
    "avastsvc",
    "avgsvc",
    "nortonsecurity",
    "csfalconservice",
    "sentinelagent",
];

/// Evaluates whether a process may be closed automatically under the hardcoded safety allowlist.
///
/// Always checks both `process_name` and the executable filename derived from `exe_path`, as well
/// as `pid == current_pid` and system PIDs (`0`, `4`).
pub fn evaluate_process_close_policy(
    pid: u32,
    process_name: &str,
    exe_path: Option<&str>,
    current_pid: u32,
) -> (bool, Option<String>) {
    if pid == current_pid {
        return (false, Some(SELF_PROCESS_BLOCK_REASON.to_string()));
    }
    if pid == 0 || pid == 4 {
        return (false, Some(SYSTEM_CORE_BLOCK_REASON.to_string()));
    }

    let mut normalized_names = Vec::with_capacity(2);
    if let Some(stem) = normalize_process_stem(process_name) {
        normalized_names.push(stem);
    }
    if let Some(path) = exe_path {
        if let Some(file_name) = extract_filename(path) {
            if let Some(stem) = normalize_process_stem(file_name) {
                if !normalized_names.contains(&stem) {
                    normalized_names.push(stem);
                }
            }
        }
    }

    for name in &normalized_names {
        if matches!(
            name.as_str(),
            "explorer" | "windows explorer" | "文件资源管理器"
        ) {
            return (false, Some(EXPLORER_BLOCK_REASON.to_string()));
        }
    }

    for name in &normalized_names {
        if SYSTEM_CORE_PROCESS_NAMES.contains(&name.as_str()) {
            return (false, Some(SYSTEM_CORE_BLOCK_REASON.to_string()));
        }
    }

    for name in &normalized_names {
        if SECURITY_CORE_PROCESS_NAMES.contains(&name.as_str()) {
            return (false, Some(SECURITY_CORE_BLOCK_REASON.to_string()));
        }
    }

    (true, None)
}

fn normalize_process_stem(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower).trim();
    if stem.is_empty() {
        None
    } else {
        Some(stem.to_string())
    }
}

fn extract_filename(path: &str) -> Option<&str> {
    path.trim()
        .rsplit(['\\', '/'])
        .find(|segment| !segment.is_empty())
}

/// Detects processes holding open handles to key executable / database files inside `dir`.
pub fn detect_locking_processes(dir: &Path) -> Result<Vec<LockingProcess>, String> {
    #[cfg(windows)]
    {
        windows_impl::detect_locking_processes_windows(dir)
    }
    #[cfg(not(windows))]
    {
        let _ = dir;
        Ok(Vec::new())
    }
}

/// Attempts to close the specified PIDs in two stages after re-verifying every PID against the
/// hardcoded unclosable process allowlist.
///
/// - `force == false`: posts `WM_CLOSE` to top-level windows and waits up to 5 seconds.
/// - `force == true`: terminates allowed processes with minimal `PROCESS_TERMINATE | SYNCHRONIZE`
///   access rights and waits briefly for exit.
pub fn close_locking_processes(pids: Vec<u32>, force: bool) -> Result<CloseProcessReport, String> {
    #[cfg(windows)]
    {
        windows_impl::close_locking_processes_windows(pids, force)
    }
    #[cfg(not(windows))]
    {
        let _ = (pids, force);
        Err("进程锁关闭功能仅支持 Windows 平台".to_string())
    }
}

#[cfg(windows)]
mod windows_impl {
    use std::collections::{HashMap, HashSet, VecDeque};
    use std::ffi::OsStr;
    use std::fs;
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::{
        CloseHandle, BOOL, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, ERROR_MORE_DATA,
        ERROR_SUCCESS, HANDLE, HWND, LPARAM, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::System::RestartManager::{
        RmEndSession, RmGetList, RmRegisterResources, RmStartSession, CCH_RM_SESSION_KEY,
        RM_PROCESS_INFO,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcessId, OpenProcess, QueryFullProcessImageNameW, TerminateProcess,
        WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
        PROCESS_TERMINATE,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindowThreadProcessId, PostMessageW, WM_CLOSE,
    };

    use super::{
        evaluate_process_close_policy, extract_filename, CloseProcessReport, LockingProcess,
    };
    use crate::rules::{is_symlink_or_reparse, strip_verbatim_prefix, to_fs_path};

    const MAX_RM_SAMPLE_FILES: usize = 256;
    const MAX_SCAN_ENTRIES: usize = 10_000;
    const GRACEFUL_CLOSE_TIMEOUT: Duration = Duration::from_secs(5);
    const FORCE_CLOSE_WAIT_MS: u32 = 3_000;

    const PRIORITY_EXTENSIONS: &[&str] = &[
        "exe", "dll", "db", "sqlite", "sqlite3", "ldb", "wal", "shm", "dat", "pak", "asar", "node",
        "pyd", "jar", "log",
    ];

    struct RmSessionGuard {
        handle: u32,
    }

    impl Drop for RmSessionGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = RmEndSession(self.handle);
            }
        }
    }

    struct WinHandleGuard(HANDLE);

    impl WinHandleGuard {
        fn open(desired_access: u32, pid: u32) -> Result<Self, u32> {
            let handle = unsafe { OpenProcess(desired_access, 0, pid) };
            if handle.is_null() {
                Err(std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(0) as u32)
            } else {
                Ok(Self(handle))
            }
        }

        fn raw(&self) -> HANDLE {
            self.0
        }
    }

    impl Drop for WinHandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    fn to_wide_null(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    fn from_wide_null(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    }

    fn is_priority_extension(path: &Path) -> bool {
        path.extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| {
                PRIORITY_EXTENSIONS
                    .iter()
                    .any(|cand| ext.eq_ignore_ascii_case(cand))
            })
    }

    /// Breadth-first collects up to 256 representative files (prioritizing `.exe`/`.dll`/`.db`/`.sqlite`/`.ldb`)
    /// without following symlinks or NTFS junctions.
    fn collect_lock_sample_files(dir: &Path) -> Vec<PathBuf> {
        let fs_root = to_fs_path(dir);
        let Ok(root_meta) = fs::symlink_metadata(&fs_root) else {
            return Vec::new();
        };
        if is_symlink_or_reparse(&root_meta) || !root_meta.is_dir() {
            return Vec::new();
        }

        let mut queue = VecDeque::new();
        queue.push_back(fs_root);

        let mut priority = Vec::with_capacity(MAX_RM_SAMPLE_FILES);
        let mut fallback = Vec::with_capacity(32);
        let mut visited = 0usize;

        while let Some(current_dir) = queue.pop_front() {
            if priority.len() >= MAX_RM_SAMPLE_FILES || visited >= MAX_SCAN_ENTRIES {
                break;
            }
            let Ok(entries) = fs::read_dir(&current_dir) else {
                continue;
            };
            for entry_res in entries {
                if priority.len() >= MAX_RM_SAMPLE_FILES || visited >= MAX_SCAN_ENTRIES {
                    break;
                }
                let Ok(entry) = entry_res else {
                    continue;
                };
                visited += 1;

                let child_fs = to_fs_path(&entry.path());
                let Ok(meta) = fs::symlink_metadata(&child_fs) else {
                    continue;
                };
                if is_symlink_or_reparse(&meta) {
                    continue;
                }
                if meta.is_dir() {
                    queue.push_back(child_fs);
                } else if meta.is_file() {
                    let clean = strip_verbatim_prefix(&child_fs);
                    let rm_path = if clean.as_os_str().len() > 240 {
                        child_fs
                    } else {
                        clean
                    };
                    if is_priority_extension(&rm_path) {
                        priority.push(rm_path);
                    } else if fallback.len() < 32 {
                        fallback.push(rm_path);
                    }
                }
            }
        }

        if priority.len() < 16 {
            let remaining = MAX_RM_SAMPLE_FILES.saturating_sub(priority.len());
            priority.extend(fallback.into_iter().take(remaining));
        }

        priority
    }

    fn query_process_image_path(pid: u32) -> Result<Option<String>, u32> {
        let handle = WinHandleGuard::open(PROCESS_QUERY_LIMITED_INFORMATION, pid)?;
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = unsafe { QueryFullProcessImageNameW(handle.raw(), 0, buf.as_mut_ptr(), &mut len) };
        if ok != 0 && len > 0 {
            Ok(Some(String::from_utf16_lossy(&buf[..len as usize])))
        } else {
            Ok(None)
        }
    }

    pub(super) fn detect_locking_processes_windows(
        dir: &Path,
    ) -> Result<Vec<LockingProcess>, String> {
        let sample_files = collect_lock_sample_files(dir);
        if sample_files.is_empty() {
            return Ok(Vec::new());
        }

        let mut session_handle: u32 = 0;
        let mut session_key = [0u16; (CCH_RM_SESSION_KEY as usize) + 1];
        let start_rc =
            unsafe { RmStartSession(&mut session_handle, 0, session_key.as_mut_ptr()) };
        if start_rc != ERROR_SUCCESS {
            return Err(format!("RmStartSession failed with error code {start_rc}"));
        }
        let _guard = RmSessionGuard {
            handle: session_handle,
        };

        let wide_paths: Vec<Vec<u16>> = sample_files
            .iter()
            .map(|p| to_wide_null(p.as_os_str()))
            .collect();
        let path_ptrs: Vec<*const u16> = wide_paths.iter().map(|w| w.as_ptr()).collect();

        let reg_rc = unsafe {
            RmRegisterResources(
                session_handle,
                path_ptrs.len() as u32,
                path_ptrs.as_ptr(),
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
            )
        };
        if reg_rc != ERROR_SUCCESS {
            return Err(format!(
                "RmRegisterResources failed with error code {reg_rc}"
            ));
        }

        let mut reboot_reasons: u32 = 0;
        let mut proc_info_needed: u32 = 0;
        let mut proc_info_count: u32 = 0;
        let mut affected: Vec<RM_PROCESS_INFO> = Vec::new();

        for _ in 0..4 {
            let rc = unsafe {
                RmGetList(
                    session_handle,
                    &mut proc_info_needed,
                    &mut proc_info_count,
                    if affected.is_empty() {
                        std::ptr::null_mut()
                    } else {
                        affected.as_mut_ptr()
                    },
                    &mut reboot_reasons,
                )
            };

            if rc == ERROR_SUCCESS {
                affected.truncate(proc_info_count as usize);
                break;
            }
            if rc == ERROR_MORE_DATA {
                let target_len = (proc_info_needed as usize).saturating_add(8);
                affected.resize_with(target_len, || unsafe { std::mem::zeroed() });
                proc_info_count = target_len as u32;
                continue;
            }
            return Err(format!("RmGetList failed with error code {rc}"));
        }

        let current_pid = unsafe { GetCurrentProcessId() };
        let mut by_pid: HashMap<u32, LockingProcess> = HashMap::new();

        for info in &affected {
            let pid = info.Process.dwProcessId;
            if by_pid.contains_key(&pid) {
                continue;
            }

            let rm_name = from_wide_null(&info.strAppName);
            let exe_path = query_process_image_path(pid).ok().flatten();
            let display_name = if !rm_name.trim().is_empty() {
                rm_name.trim().to_string()
            } else if let Some(ref p) = exe_path {
                extract_filename(p)
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("PID {pid}"))
            } else {
                format!("PID {pid}")
            };

            let (can_close, block_reason) = evaluate_process_close_policy(
                pid,
                &display_name,
                exe_path.as_deref(),
                current_pid,
            );

            by_pid.insert(
                pid,
                LockingProcess {
                    pid,
                    name: display_name,
                    exe_path,
                    can_close,
                    block_reason,
                },
            );
        }

        let mut results: Vec<LockingProcess> = by_pid.into_values().collect();
        results.sort_by(|a, b| a.can_close.cmp(&b.can_close).then(a.pid.cmp(&b.pid)));
        Ok(results)
    }

    struct EnumCloseContext {
        target_pids: HashSet<u32>,
    }

    unsafe extern "system" fn enum_windows_close_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let ctx = &*(lparam as *const EnumCloseContext);
        let mut win_pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, &mut win_pid);
        if win_pid != 0 && ctx.target_pids.contains(&win_pid) {
            let _ = PostMessageW(hwnd, WM_CLOSE, 0, 0);
        }
        1
    }

    pub(super) fn close_locking_processes_windows(
        pids: Vec<u32>,
        force: bool,
    ) -> Result<CloseProcessReport, String> {
        let current_pid = unsafe { GetCurrentProcessId() };
        let mut seen = HashSet::new();
        let mut unique_pids = Vec::new();
        for pid in pids {
            if seen.insert(pid) {
                unique_pids.push(pid);
            }
        }

        let mut closed_pids = Vec::new();
        let mut still_running = Vec::new();
        let mut blocked = Vec::new();
        let mut allowed: Vec<LockingProcess> = Vec::new();

        // Re-verify every PID live against the OS and hardcoded allowlist; never trust frontend input.
        for pid in unique_pids {
            if pid == current_pid || pid == 0 || pid == 4 {
                let name = if pid == current_pid {
                    "RepoSlim".to_string()
                } else {
                    "System".to_string()
                };
                let (_, reason) = evaluate_process_close_policy(pid, &name, None, current_pid);
                blocked.push(LockingProcess {
                    pid,
                    name,
                    exe_path: None,
                    can_close: false,
                    block_reason: reason,
                });
                continue;
            }

            let exe_path = match query_process_image_path(pid) {
                Ok(path) => path,
                Err(code) if code == ERROR_INVALID_PARAMETER => {
                    // Process already exited.
                    closed_pids.push(pid);
                    continue;
                }
                Err(code) if code == ERROR_ACCESS_DENIED => {
                    blocked.push(LockingProcess {
                        pid,
                        name: format!("PID {pid}"),
                        exe_path: None,
                        can_close: false,
                        block_reason: Some(
                            "无权限访问该进程（可能是系统或管理员进程），请手动关闭".to_string(),
                        ),
                    });
                    continue;
                }
                Err(_) => {
                    // Unable to confirm identity safely; refuse to blindly kill.
                    blocked.push(LockingProcess {
                        pid,
                        name: format!("PID {pid}"),
                        exe_path: None,
                        can_close: false,
                        block_reason: Some(
                            "无法验证该进程身份，为保证安全已拦截自动关闭，请手动关闭".to_string(),
                        ),
                    });
                    continue;
                }
            };

            let name = exe_path
                .as_deref()
                .and_then(extract_filename)
                .map(str::to_owned)
                .unwrap_or_else(|| format!("PID {pid}"));

            let (can_close, block_reason) =
                evaluate_process_close_policy(pid, &name, exe_path.as_deref(), current_pid);

            let entry = LockingProcess {
                pid,
                name,
                exe_path,
                can_close,
                block_reason,
            };

            if !can_close {
                blocked.push(entry);
            } else {
                allowed.push(entry);
            }
        }

        if allowed.is_empty() {
            return Ok(CloseProcessReport {
                closed_pids,
                still_running,
                blocked,
            });
        }

        if !force {
            // Stage 1: graceful WM_CLOSE to all top-level windows owned by allowed PIDs.
            let ctx = EnumCloseContext {
                target_pids: allowed.iter().map(|p| p.pid).collect(),
            };
            unsafe {
                let _ = EnumWindows(
                    Some(enum_windows_close_cb),
                    &ctx as *const EnumCloseContext as LPARAM,
                );
            }

            let deadline = Instant::now() + GRACEFUL_CLOSE_TIMEOUT;
            for mut proc_entry in allowed {
                match WinHandleGuard::open(PROCESS_SYNCHRONIZE, proc_entry.pid) {
                    Ok(handle) => {
                        let remaining = deadline
                            .saturating_duration_since(Instant::now())
                            .as_millis()
                            .min(u32::MAX as u128) as u32;
                        let wait_rc = unsafe { WaitForSingleObject(handle.raw(), remaining) };
                        if wait_rc == WAIT_OBJECT_0 {
                            closed_pids.push(proc_entry.pid);
                        } else {
                            proc_entry.block_reason = Some(
                                "进程尚未退出（可能最小化到系统托盘或正在保存数据），请手动退出或确认强制结束"
                                    .to_string(),
                            );
                            still_running.push(proc_entry);
                        }
                    }
                    Err(code) if code == ERROR_INVALID_PARAMETER => {
                        closed_pids.push(proc_entry.pid);
                    }
                    Err(_) => {
                        proc_entry.block_reason = Some(
                            "无法监听该进程退出状态，请确认进程是否已关闭".to_string(),
                        );
                        still_running.push(proc_entry);
                    }
                }
            }
        } else {
            // Stage 2: explicitly confirmed forced termination using minimal permissions.
            for mut proc_entry in allowed {
                match WinHandleGuard::open(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, proc_entry.pid)
                {
                    Ok(handle) => {
                        let term_ok = unsafe { TerminateProcess(handle.raw(), 1) };
                        if term_ok == 0 {
                            proc_entry.block_reason = Some(format!(
                                "强制结束失败（{}），请手动关闭该进程",
                                std::io::Error::last_os_error()
                            ));
                            still_running.push(proc_entry);
                            continue;
                        }
                        let wait_rc =
                            unsafe { WaitForSingleObject(handle.raw(), FORCE_CLOSE_WAIT_MS) };
                        if wait_rc == WAIT_OBJECT_0 {
                            closed_pids.push(proc_entry.pid);
                        } else {
                            proc_entry.block_reason = Some(
                                "进程在等待超时后仍未完全退出，请稍后重试或手动结束".to_string(),
                            );
                            still_running.push(proc_entry);
                        }
                    }
                    Err(code) if code == ERROR_INVALID_PARAMETER => {
                        closed_pids.push(proc_entry.pid);
                    }
                    Err(_) => {
                        proc_entry.block_reason = Some(
                            "权限不足，无法强制结束该进程，请以管理员身份或手动关闭".to_string(),
                        );
                        still_running.push(proc_entry);
                    }
                }
            }
        }

        Ok(CloseProcessReport {
            closed_pids,
            still_running,
            blocked,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unclosable_allowlist_blocks_explorer_system_av_and_self_pid() {
        let current_pid = std::process::id();

        // explorer.exe must be blocked with the dedicated folder window message.
        let (can_close_exp, reason_exp) = evaluate_process_close_policy(
            1234,
            "Windows Explorer",
            Some(r"C:\Windows\explorer.exe"),
            current_pid,
        );
        assert!(!can_close_exp);
        let reason_exp = reason_exp.expect("explorer must carry a block reason");
        assert!(
            reason_exp.contains("文件资源管理器") && reason_exp.contains("文件夹窗口"),
            "unexpected explorer block reason: {reason_exp}"
        );

        // svchost.exe must be blocked.
        let (can_close_svc, reason_svc) = evaluate_process_close_policy(
            2000,
            "svchost.exe",
            Some(r"C:\Windows\System32\svchost.exe"),
            current_pid,
        );
        assert!(!can_close_svc);
        assert!(reason_svc.is_some());

        // MsMpEng.exe (Windows Defender) must be blocked.
        let (can_close_av, reason_av) = evaluate_process_close_policy(
            3000,
            "MsMpEng.exe",
            Some(r"C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe"),
            current_pid,
        );
        assert!(!can_close_av);
        assert!(reason_av.is_some());

        // Current RepoSlim process PID must NEVER be closable even if passed an arbitrary name.
        let (can_close_self, reason_self) = evaluate_process_close_policy(
            current_pid,
            "WeChat.exe",
            Some(r"C:\Program Files\RepoSlim\reposlim.exe"),
            current_pid,
        );
        assert!(!can_close_self);
        assert!(reason_self.unwrap_or_default().contains("RepoSlim"));

        // Normal user app process should be allowed to close.
        let (can_close_app, reason_app) = evaluate_process_close_policy(
            9999,
            "WeChat.exe",
            Some(r"C:\Program Files\Tencent\WeChat\WeChat.exe"),
            current_pid,
        );
        assert!(can_close_app);
        assert!(reason_app.is_none());
    }
}
