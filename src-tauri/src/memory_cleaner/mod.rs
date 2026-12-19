//! Windows-only no-UAC memory release (working-set trim) module.
//! Never spawns external commands and never requests `PROCESS_ALL_ACCESS`.

use std::collections::HashSet;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Core Windows system processes that must never be trimmed.
pub const BUILTIN_PROTECTED_PROCESSES: &[&str] = &[
    "system",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "winlogon.exe",
    "dwm.exe",
    "fontdrvhost.exe",
    "memory compression",
    "audiodg.exe",
    "svchost.exe",
];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemorySnapshot {
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub available_bytes: u64,
    pub system_cache_bytes: u64,
    pub usage_percent: f64,
    pub supported: bool,
}

/// Tauri event emitted after each settled-wait memory sample during `trim_memory`.
pub const MEMORY_TRIM_PROGRESS_EVENT: &str = "memory-trim-progress";

/// Adaptive dual-track settling parameters after trimming background working sets.
/// - `idle_quiet_ticks`: 4 * 250ms = 1.0s fast exit when no meaningful release occurs.
/// - `active_quiet_ticks`: 6 * 250ms = 1.5s quiet confirmation after release to ride out
///   Windows' 1s `KeBalanceSetManager` / Modified Page Writer flush cycles.
/// - `rebound_step_bytes` + `rebound_drop_bytes`: require sustained per-tick pullback so
///   brief ±8-15 MiB desktop jitter cannot prematurely trigger rebound exit mid-flush.
pub const SETTLE_POLL_INTERVAL_MS: u64 = 250;
pub const SETTLE_MAX_SAMPLES: usize = 32;
pub const SETTLE_NEW_LOW_THRESHOLD_BYTES: u64 = 4 * 1024 * 1024;
pub const SETTLE_EFFECTIVE_RELEASE_BYTES: u64 = 16 * 1024 * 1024;
pub const SETTLE_REBOUND_STEP_BYTES: u64 = 4 * 1024 * 1024;
pub const SETTLE_REBOUND_DROP_BYTES: u64 = 16 * 1024 * 1024;
pub const SETTLE_MIN_TICKS_REBOUND: usize = 4;
pub const SETTLE_REBOUND_STREAK_TARGET: usize = 3;
pub const SETTLE_IDLE_QUIET_TICKS: usize = 4;
pub const SETTLE_ACTIVE_QUIET_TICKS: usize = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettleConfig {
    pub poll_interval: Duration,
    pub max_samples: usize,
    pub new_low_threshold_bytes: u64,
    pub effective_release_bytes: u64,
    pub rebound_step_bytes: u64,
    pub rebound_drop_bytes: u64,
    pub min_ticks_rebound: usize,
    pub rebound_streak_target: usize,
    pub idle_quiet_ticks: usize,
    pub active_quiet_ticks: usize,
}

impl Default for SettleConfig {
    fn default() -> Self {
        Self {
            poll_interval: Duration::from_millis(SETTLE_POLL_INTERVAL_MS),
            max_samples: SETTLE_MAX_SAMPLES,
            new_low_threshold_bytes: SETTLE_NEW_LOW_THRESHOLD_BYTES,
            effective_release_bytes: SETTLE_EFFECTIVE_RELEASE_BYTES,
            rebound_step_bytes: SETTLE_REBOUND_STEP_BYTES,
            rebound_drop_bytes: SETTLE_REBOUND_DROP_BYTES,
            min_ticks_rebound: SETTLE_MIN_TICKS_REBOUND,
            rebound_streak_target: SETTLE_REBOUND_STREAK_TARGET,
            idle_quiet_ticks: SETTLE_IDLE_QUIET_TICKS,
            active_quiet_ticks: SETTLE_ACTIVE_QUIET_TICKS,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryTrimResult {
    pub before_used_bytes: u64,
    pub after_used_bytes: u64,
    pub before_available_bytes: u64,
    pub after_available_bytes: u64,
    pub total_bytes: u64,
    pub freed_bytes: u64,
    pub trimmed_process_count: u32,
    pub skipped_process_count: u32,
    pub protected_process_count: u32,
    pub after_snapshot: MemorySnapshot,
}

/// Normalizes a process name for case-insensitive matching with or without `.exe`.
pub fn normalize_process_name(raw: &str) -> Option<String> {
    let lower = raw.trim().to_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower).trim();
    if stem.is_empty() {
        None
    } else {
        Some(stem.to_string())
    }
}

/// Builds the combined protected process set from built-in core names and user entries.
pub fn build_protected_name_set(user_protected: &[String]) -> HashSet<String> {
    let mut set = HashSet::new();
    for name in BUILTIN_PROTECTED_PROCESSES {
        if let Some(norm) = normalize_process_name(name) {
            set.insert(norm);
        }
    }
    for name in user_protected {
        if let Some(norm) = normalize_process_name(name) {
            set.insert(norm);
        }
    }
    set
}

/// Checks whether a process name matches any entry in `protected_set`.
pub fn is_protected_process_name(process_name: &str, protected_set: &HashSet<String>) -> bool {
    normalize_process_name(process_name).is_some_and(|norm| protected_set.contains(&norm))
}

/// Computes reclaimed bytes without underflowing if available memory decreased.
pub fn compute_freed_bytes(before_available_bytes: u64, after_available_bytes: u64) -> u64 {
    after_available_bytes.saturating_sub(before_available_bytes)
}

/// Polls memory snapshots with dual-track exit (quiet plateau or rebound after effective release)
/// and emits every sample via `on_progress`.
pub fn wait_for_settled_snapshot<F, S, P>(
    before_available_bytes: u64,
    config: SettleConfig,
    mut sample_fn: F,
    mut sleep_fn: S,
    mut on_progress: P,
) -> Result<MemorySnapshot, String>
where
    F: FnMut() -> Result<MemorySnapshot, String>,
    S: FnMut(Duration),
    P: FnMut(&MemorySnapshot),
{
    let max_samples = config.max_samples.max(1);
    let mut best_available = before_available_bytes;
    let mut prev_available = before_available_bytes;
    let mut quiet_streak = 0_usize;
    let mut rebound_streak = 0_usize;
    let mut tick = 0_usize;

    loop {
        tick += 1;
        if !config.poll_interval.is_zero() {
            sleep_fn(config.poll_interval);
        }

        let curr = sample_fn()?;
        on_progress(&curr);

        if curr.available_bytes >= best_available.saturating_add(config.new_low_threshold_bytes) {
            best_available = curr.available_bytes;
            quiet_streak = 0;
            rebound_streak = 0;
        } else {
            quiet_streak += 1;
            let step_drop = prev_available.saturating_sub(curr.available_bytes);
            let pullback = best_available.saturating_sub(curr.available_bytes);
            if step_drop >= config.rebound_step_bytes && pullback >= config.rebound_drop_bytes {
                rebound_streak += 1;
            } else {
                rebound_streak = 0;
            }
        }
        prev_available = curr.available_bytes;

        let has_effective_release =
            best_available >= before_available_bytes.saturating_add(config.effective_release_bytes);
        let required_quiet = if has_effective_release {
            config.active_quiet_ticks
        } else {
            config.idle_quiet_ticks
        };

        let rebound_exit = tick >= config.min_ticks_rebound
            && has_effective_release
            && rebound_streak >= config.rebound_streak_target;
        let quiet_exit = tick >= required_quiet && quiet_streak >= required_quiet;
        let cap_exit = tick >= max_samples;

        if rebound_exit || quiet_exit || cap_exit {
            return Ok(curr);
        }
    }
}

#[cfg(windows)]
mod platform {
    use std::mem::size_of;

    use tauri::{AppHandle, Emitter};
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Memory::SetProcessWorkingSetSizeEx;
    use windows_sys::Win32::System::ProcessStatus::{GetPerformanceInfo, PERFORMANCE_INFORMATION};
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_QUOTA,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetForegroundWindow, GetWindowThreadProcessId,
    };

    use super::{
        build_protected_name_set, compute_freed_bytes, is_protected_process_name,
        wait_for_settled_snapshot, MemorySnapshot, MemoryTrimResult, SettleConfig,
        MEMORY_TRIM_PROGRESS_EVENT,
    };

    struct OwnedHandle(HANDLE);

    impl OwnedHandle {
        fn new(handle: HANDLE) -> Option<Self> {
            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                None
            } else {
                Some(Self(handle))
            }
        }

        fn as_raw(&self) -> HANDLE {
            self.0
        }
    }

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }

    fn get_foreground_pid() -> Option<u32> {
        unsafe {
            let hwnd = GetForegroundWindow();
            if hwnd.is_null() {
                return None;
            }
            let mut pid: u32 = 0;
            GetWindowThreadProcessId(hwnd, &mut pid);
            if pid == 0 {
                None
            } else {
                Some(pid)
            }
        }
    }

    fn decode_exe_name(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    }

    pub fn get_memory_snapshot() -> Result<MemorySnapshot, String> {
        let mut status: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
        status.dwLength = size_of::<MEMORYSTATUSEX>() as u32;

        let ok = unsafe { GlobalMemoryStatusEx(&mut status) };
        if ok == 0 {
            return Err("无法读取系统物理内存状态 (GlobalMemoryStatusEx 失败)".to_string());
        }

        let total_bytes = status.ullTotalPhys;
        let available_bytes = status.ullAvailPhys.min(total_bytes);
        let used_bytes = total_bytes.saturating_sub(available_bytes);
        let usage_percent = if total_bytes > 0 {
            (((used_bytes as f64 / total_bytes as f64) * 1000.0).round() / 10.0).clamp(0.0, 100.0)
        } else {
            f64::from(status.dwMemoryLoad)
        };

        let mut perf: PERFORMANCE_INFORMATION = unsafe { std::mem::zeroed() };
        perf.cb = size_of::<PERFORMANCE_INFORMATION>() as u32;
        let system_cache_bytes = unsafe {
            if GetPerformanceInfo(&mut perf, perf.cb) != 0 {
                (perf.SystemCache as u64).saturating_mul(perf.PageSize as u64)
            } else {
                0
            }
        };

        Ok(MemorySnapshot {
            total_bytes,
            used_bytes,
            available_bytes,
            system_cache_bytes,
            usage_percent,
            supported: true,
        })
    }

    pub fn trim_memory(
        protected_processes: Vec<String>,
        app: &AppHandle,
    ) -> Result<MemoryTrimResult, String> {
        let before = get_memory_snapshot()?;
        let self_pid = std::process::id();
        let foreground_pid = get_foreground_pid();
        let protected_names = build_protected_name_set(&protected_processes);

        let mut trimmed_process_count: u32 = 0;
        let mut skipped_process_count: u32 = 0;
        let mut protected_process_count: u32 = 0;

        {
            let snapshot = OwnedHandle::new(unsafe {
                CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
            })
            .ok_or_else(|| "无法创建进程快照 (CreateToolhelp32Snapshot 失败)".to_string())?;

            let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
            entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;

            let mut has_entry = unsafe { Process32FirstW(snapshot.as_raw(), &mut entry) } != 0;
            while has_entry {
                let pid = entry.th32ProcessID;
                let exe_name = decode_exe_name(&entry.szExeFile);

                if pid == 0
                    || pid == 4
                    || pid == self_pid
                    || foreground_pid == Some(pid)
                    || is_protected_process_name(&exe_name, &protected_names)
                {
                    protected_process_count = protected_process_count.saturating_add(1);
                } else {
                    let proc_handle = OwnedHandle::new(unsafe {
                        OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_QUOTA, 0, pid)
                    });
                    match proc_handle {
                        Some(handle) => {
                            let ok = unsafe {
                                SetProcessWorkingSetSizeEx(
                                    handle.as_raw(),
                                    usize::MAX,
                                    usize::MAX,
                                    0,
                                )
                            };
                            if ok != 0 {
                                trimmed_process_count = trimmed_process_count.saturating_add(1);
                            } else {
                                skipped_process_count = skipped_process_count.saturating_add(1);
                            }
                        }
                        None => {
                            skipped_process_count = skipped_process_count.saturating_add(1);
                        }
                    }
                }

                has_entry = unsafe { Process32NextW(snapshot.as_raw(), &mut entry) } != 0;
            }
        }

        let after = wait_for_settled_snapshot(
            before.available_bytes,
            SettleConfig::default(),
            get_memory_snapshot,
            std::thread::sleep,
            |snap| {
                let _ = app.emit(MEMORY_TRIM_PROGRESS_EVENT, snap);
            },
        )?;
        let freed_bytes = compute_freed_bytes(before.available_bytes, after.available_bytes);

        Ok(MemoryTrimResult {
            before_used_bytes: before.used_bytes,
            after_used_bytes: after.used_bytes,
            before_available_bytes: before.available_bytes,
            after_available_bytes: after.available_bytes,
            total_bytes: after.total_bytes,
            freed_bytes,
            trimmed_process_count,
            skipped_process_count,
            protected_process_count,
            after_snapshot: after,
        })
    }
}

#[cfg(not(windows))]
mod platform {
    use super::{MemorySnapshot, MemoryTrimResult};

    pub fn get_memory_snapshot() -> Result<MemorySnapshot, String> {
        Ok(MemorySnapshot {
            total_bytes: 0,
            used_bytes: 0,
            available_bytes: 0,
            system_cache_bytes: 0,
            usage_percent: 0.0,
            supported: false,
        })
    }

    pub fn trim_memory(
        _protected_processes: Vec<String>,
        _app: &tauri::AppHandle,
    ) -> Result<MemoryTrimResult, String> {
        Err("RS-MEM-UNSUPPORTED: 内存释放功能仅支持 Windows 平台".to_string())
    }
}

pub fn get_memory_snapshot() -> Result<MemorySnapshot, String> {
    platform::get_memory_snapshot()
}

pub fn trim_memory(
    protected_processes: Vec<String>,
    app: &tauri::AppHandle,
) -> Result<MemoryTrimResult, String> {
    platform::trim_memory(protected_processes, app)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_process_name_handles_case_whitespace_and_exe_suffix() {
        assert_eq!(normalize_process_name("  JavaW.EXE "), Some("javaw".to_string()));
        assert_eq!(normalize_process_name("javaw"), Some("javaw".to_string()));
        assert_eq!(
            normalize_process_name("  Memory Compression  "),
            Some("memory compression".to_string())
        );
        assert_eq!(normalize_process_name("   "), None);
        assert_eq!(normalize_process_name(".exe"), None);
        assert_eq!(normalize_process_name("  .EXE  "), None);
    }

    #[test]
    fn protected_name_matching_covers_builtin_and_user_entries() {
        let user = vec![
            "  JavaW.EXE ".to_string(),
            "obs64".to_string(),
            "   ".to_string(),
        ];
        let set = build_protected_name_set(&user);

        assert!(is_protected_process_name("DWM.EXE", &set));
        assert!(is_protected_process_name("svchost", &set));
        assert!(is_protected_process_name("Memory Compression", &set));
        assert!(is_protected_process_name("System", &set));
        assert!(is_protected_process_name("Registry", &set));
        assert!(is_protected_process_name("javaw.exe", &set));
        assert!(is_protected_process_name("JAVAW", &set));
        assert!(is_protected_process_name("obs64.exe", &set));
        assert!(!is_protected_process_name("notepad.exe", &set));
        assert!(!is_protected_process_name("   ", &set));
    }

    #[test]
    fn compute_freed_bytes_saturates_to_zero_when_available_decreases() {
        assert_eq!(compute_freed_bytes(1000, 1500), 500);
        assert_eq!(compute_freed_bytes(1000, 1000), 0);
        assert_eq!(compute_freed_bytes(1500, 1000), 0);
    }

    #[test]
    fn serde_json_serialization_uses_camel_case_for_all_fields() {
        let snapshot = MemorySnapshot {
            total_bytes: 16_000,
            used_bytes: 8_000,
            available_bytes: 8_000,
            system_cache_bytes: 2_000,
            usage_percent: 50.0,
            supported: true,
        };
        let snapshot_json = serde_json::to_value(&snapshot).expect("snapshot should serialize");
        let snapshot_obj = snapshot_json
            .as_object()
            .expect("snapshot JSON should be an object");
        assert_eq!(snapshot_obj.len(), 6);
        assert_eq!(snapshot_obj.get("totalBytes"), Some(&serde_json::json!(16_000)));
        assert_eq!(snapshot_obj.get("usedBytes"), Some(&serde_json::json!(8_000)));
        assert_eq!(
            snapshot_obj.get("availableBytes"),
            Some(&serde_json::json!(8_000))
        );
        assert_eq!(
            snapshot_obj.get("systemCacheBytes"),
            Some(&serde_json::json!(2_000))
        );
        assert_eq!(snapshot_obj.get("usagePercent"), Some(&serde_json::json!(50.0)));
        assert_eq!(snapshot_obj.get("supported"), Some(&serde_json::json!(true)));

        let after_snapshot = MemorySnapshot {
            total_bytes: 16_000,
            used_bytes: 7_000,
            available_bytes: 9_000,
            system_cache_bytes: 2_500,
            usage_percent: 43.8,
            supported: true,
        };
        let result = MemoryTrimResult {
            before_used_bytes: 10_000,
            after_used_bytes: 7_000,
            before_available_bytes: 6_000,
            after_available_bytes: 9_000,
            total_bytes: 16_000,
            freed_bytes: 3_000,
            trimmed_process_count: 12,
            skipped_process_count: 5,
            protected_process_count: 20,
            after_snapshot,
        };
        let result_json = serde_json::to_value(&result).expect("trim result should serialize");
        let result_obj = result_json
            .as_object()
            .expect("trim result JSON should be an object");
        assert_eq!(result_obj.len(), 10);
        assert_eq!(
            result_obj.get("beforeUsedBytes"),
            Some(&serde_json::json!(10_000))
        );
        assert_eq!(
            result_obj.get("afterUsedBytes"),
            Some(&serde_json::json!(7_000))
        );
        assert_eq!(
            result_obj.get("beforeAvailableBytes"),
            Some(&serde_json::json!(6_000))
        );
        assert_eq!(
            result_obj.get("afterAvailableBytes"),
            Some(&serde_json::json!(9_000))
        );
        assert_eq!(result_obj.get("totalBytes"), Some(&serde_json::json!(16_000)));
        assert_eq!(result_obj.get("freedBytes"), Some(&serde_json::json!(3_000)));
        assert_eq!(
            result_obj.get("trimmedProcessCount"),
            Some(&serde_json::json!(12))
        );
        assert_eq!(
            result_obj.get("skippedProcessCount"),
            Some(&serde_json::json!(5))
        );
        assert_eq!(
            result_obj.get("protectedProcessCount"),
            Some(&serde_json::json!(20))
        );
        let after_obj = result_obj
            .get("afterSnapshot")
            .and_then(|v| v.as_object())
            .expect("afterSnapshot should be a nested object");
        assert_eq!(after_obj.len(), 6);
        assert_eq!(after_obj.get("totalBytes"), Some(&serde_json::json!(16_000)));
        assert_eq!(after_obj.get("usedBytes"), Some(&serde_json::json!(7_000)));
        assert_eq!(
            after_obj.get("availableBytes"),
            Some(&serde_json::json!(9_000))
        );
        assert_eq!(
            after_obj.get("systemCacheBytes"),
            Some(&serde_json::json!(2_500))
        );
        assert_eq!(after_obj.get("usagePercent"), Some(&serde_json::json!(43.8)));
        assert_eq!(after_obj.get("supported"), Some(&serde_json::json!(true)));
    }

    fn mock_snapshot(available_mib: u64) -> MemorySnapshot {
        let mib = 1024 * 1024;
        let total_bytes = 16_384 * mib;
        let available_bytes = available_mib * mib;
        let used_bytes = total_bytes.saturating_sub(available_bytes);
        MemorySnapshot {
            total_bytes,
            used_bytes,
            available_bytes,
            system_cache_bytes: 0,
            usage_percent: (used_bytes as f64 / total_bytes as f64) * 100.0,
            supported: true,
        }
    }

    #[test]
    fn wait_for_settled_snapshot_idle_exits_at_tick_4() {
        let mib = 1024 * 1024;
        let seq = [8000_u64, 8002, 8001, 8000, 8000];
        let mut idx = 0;
        let mut sleeps = Vec::new();
        let mut emitted = Vec::new();

        let settled = wait_for_settled_snapshot(
            8000 * mib,
            SettleConfig::default(),
            || {
                let s = mock_snapshot(seq[idx]);
                idx += 1;
                Ok(s)
            },
            |d| sleeps.push(d),
            |s| emitted.push(s.available_bytes),
        )
        .expect("idle curve should settle");

        assert_eq!(idx, 4);
        assert_eq!(emitted.len(), 4);
        assert_eq!(settled.available_bytes, 8000 * mib);
        assert_eq!(sleeps.iter().sum::<Duration>(), Duration::from_millis(1000));
    }

    #[test]
    fn wait_for_settled_snapshot_multi_wave_survives_1s_gap_then_settles() {
        let mib = 1024 * 1024;
        // Tick 1 frees clean pages (+300 MiB); ticks 2-5 pause for 1.0s while Windows Modified
        // Page Writer wakes; tick 6 lands +500 MiB wave 2; ticks 7-12 settle for 1.5s.
        let seq = [
            8300_u64, 8301, 8300, 8302, 8301, 8800, 8801, 8802, 8800, 8801, 8802, 8801, 8801,
        ];
        let mut idx = 0;
        let mut sleeps = Vec::new();
        let mut emitted = Vec::new();

        let settled = wait_for_settled_snapshot(
            8000 * mib,
            SettleConfig::default(),
            || {
                let s = mock_snapshot(seq[idx]);
                idx += 1;
                Ok(s)
            },
            |d| sleeps.push(d),
            |s| emitted.push(s.available_bytes),
        )
        .expect("multi-wave curve should survive 1s inter-wave gap");

        assert_eq!(idx, 12);
        assert_eq!(emitted.len(), 12);
        assert_eq!(settled.available_bytes, 8801 * mib);
        assert_eq!(sleeps.iter().sum::<Duration>(), Duration::from_millis(3000));
    }

    #[test]
    fn wait_for_settled_snapshot_slow_trickle_does_not_exit_early() {
        let mib = 1024 * 1024;
        // Tick 1 drops +200 MiB, ticks 2-11 trickle +2 MiB/tick (8 MiB/s), ticks 12-17 flatten.
        let seq = [
            8200_u64, 8202, 8204, 8206, 8208, 8210, 8212, 8214, 8216, 8218, 8220, 8220, 8220,
            8220, 8220, 8220, 8220, 8220,
        ];
        let mut idx = 0;
        let mut sleeps = Vec::new();

        let settled = wait_for_settled_snapshot(
            8000 * mib,
            SettleConfig::default(),
            || {
                let s = mock_snapshot(seq[idx]);
                idx += 1;
                Ok(s)
            },
            |d| sleeps.push(d),
            |_| {},
        )
        .expect("slow trickle should finish before exiting");

        assert_eq!(idx, 17);
        assert_eq!(settled.available_bytes, 8220 * mib);
        assert_eq!(sleeps.iter().sum::<Duration>(), Duration::from_millis(4250));
    }

    #[test]
    fn wait_for_settled_snapshot_ignores_brief_jitter_during_release() {
        let mib = 1024 * 1024;
        // Tick 1 frees +500 MiB; ticks 2-3 have -9 MiB and -1 MiB background jitter (must NOT
        // falsely trigger rebound exit); tick 4 lands +400 MiB wave 2; ticks 5-10 settle.
        let seq = [
            8500_u64, 8491, 8490, 8900, 8900, 8900, 8900, 8900, 8900, 8900, 8900,
        ];
        let mut idx = 0;
        let mut sleeps = Vec::new();

        let settled = wait_for_settled_snapshot(
            8000 * mib,
            SettleConfig::default(),
            || {
                let s = mock_snapshot(seq[idx]);
                idx += 1;
                Ok(s)
            },
            |d| sleeps.push(d),
            |_| {},
        )
        .expect("jitter should not abort wave 2");

        assert_eq!(idx, 10);
        assert_eq!(settled.available_bytes, 8900 * mib);
        assert_eq!(sleeps.iter().sum::<Duration>(), Duration::from_millis(2500));
    }

    #[test]
    fn wait_for_settled_snapshot_deep_v_rebound_exits_before_quiet_window() {
        let mib = 1024 * 1024;
        // Ticks 1-2 release +800 MiB; ticks 3-5 rebound down >=4 MiB/tick with >=16 MiB pullback
        // (rebound_streak == 3 exits at tick 5 instead of waiting for 6 quiet ticks at tick 8).
        let seq = [8400_u64, 8800, 8780, 8750, 8720, 8690];
        let mut idx = 0;
        let mut sleeps = Vec::new();
        let mut emitted = Vec::new();

        let settled = wait_for_settled_snapshot(
            8000 * mib,
            SettleConfig::default(),
            || {
                let s = mock_snapshot(seq[idx]);
                idx += 1;
                Ok(s)
            },
            |d| sleeps.push(d),
            |s| emitted.push(s.available_bytes),
        )
        .expect("deep-V rebound should exit early");

        assert_eq!(idx, 5);
        assert_eq!(emitted.len(), 5);
        assert_eq!(settled.available_bytes, 8720 * mib);
        assert_eq!(sleeps.iter().sum::<Duration>(), Duration::from_millis(1250));
    }

    #[test]
    fn wait_for_settled_snapshot_continuous_drain_hits_hard_cap_32() {
        let mib = 1024 * 1024;
        let mut step = 0_u64;
        let mut sleeps = Vec::new();
        let mut emitted = Vec::new();

        let settled = wait_for_settled_snapshot(
            8000 * mib,
            SettleConfig::default(),
            || {
                step += 1;
                Ok(mock_snapshot(8000 + step * 20))
            },
            |d| sleeps.push(d),
            |s| emitted.push(s.available_bytes),
        )
        .expect("continuous drain should hit hard cap");

        assert_eq!(step, 32);
        assert_eq!(emitted.len(), 32);
        assert_eq!(settled.available_bytes, (8000 + 32 * 20) * mib);
        assert_eq!(sleeps.iter().sum::<Duration>(), Duration::from_millis(8000));
    }

    #[cfg(windows)]
    #[test]
    fn windows_memory_snapshot_reads_positive_physical_memory() {
        let snapshot = get_memory_snapshot().expect("snapshot should succeed on Windows");
        assert!(snapshot.supported);
        assert!(snapshot.total_bytes > 0);
        assert_eq!(
            snapshot.used_bytes + snapshot.available_bytes,
            snapshot.total_bytes
        );
        assert!((0.0..=100.0).contains(&snapshot.usage_percent));
    }
}
