//! Windows user environment variable (`HKCU\Environment`) engine and cross-platform `PATH` helpers.
//!
//! Security guarantees:
//! - Never writes to `HKLM` (read-only lookup for effective-value diagnostics only).
//! - Never spawns external processes (`setx`, `reg.exe`, `cmd`, `powershell`).
//! - Uses native Win32 Registry APIs on Windows and zero-warning stubs on non-Windows targets.

use serde::{Deserialize, Serialize};

/// Registry value encoding for Windows environment variables.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RegValueKind {
    Sz,
    ExpandSz,
}

/// Snapshot of a single Windows registry environment variable value and its original type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegEnvValue {
    pub value: String,
    pub kind: RegValueKind,
}

/// Outcome of adding an absolute directory entry to `HKCU\Environment\Path`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathMutationOutcome {
    pub path_value_existed_before: bool,
    pub added: bool,
}

/// Registry hive source of a persistent Windows environment variable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersistentEnvSource {
    Hkcu,
    Hklm,
}

impl PersistentEnvSource {
    pub fn label_cn(self) -> &'static str {
        match self {
            Self::Hkcu => "用户环境变量 (HKCU)",
            Self::Hklm => "系统环境变量 (HKLM)",
        }
    }
}

/// Non-empty persistent environment variable resolved strictly from Windows registry (HKCU -> HKLM).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistentEnvValue {
    pub value: String,
    pub source: PersistentEnvSource,
}

/// Normalizes a `PATH` entry for case-insensitive, slash-normalized, trailing-slash-free comparison.
/// Preserves a bare drive root such as `C:\` as `c:\`.
pub fn normalize_path_entry_key(entry: &str) -> String {
    let trimmed = entry.trim().replace('/', r"\");
    if trimmed.is_empty() {
        return String::new();
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let rest = trimmed[2..].trim_end_matches('\\');
        if rest.is_empty() {
            return format!(r"{}:\", (bytes[0] as char).to_ascii_lowercase());
        }
        return format!(r"{}:{}", (bytes[0] as char).to_ascii_lowercase(), rest.to_ascii_lowercase());
    }
    trimmed.trim_end_matches('\\').to_ascii_lowercase()
}

/// Appends a concrete absolute directory path to a semicolon-separated `PATH` value if not already
/// present (case-insensitive + trailing-slash normalized). Also strips empty segments / `;;`.
///
/// Returns `(new_path_value, added)`.
pub fn upsert_path_entry(existing: Option<&str>, new_entry: &str) -> (String, bool) {
    let clean_new = new_entry.trim().replace('/', r"\");
    let clean_new_trimmed = {
        let b = clean_new.as_bytes();
        if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
            let rest = clean_new[2..].trim_end_matches('\\');
            if rest.is_empty() {
                format!(r"{}:\", (b[0] as char).to_ascii_uppercase())
            } else {
                format!(r"{}:{rest}", (b[0] as char).to_ascii_uppercase())
            }
        } else {
            clean_new.trim_end_matches('\\').to_string()
        }
    };

    let target_key = normalize_path_entry_key(&clean_new_trimmed);
    let mut parts: Vec<String> = Vec::new();
    let mut already_present = false;

    if let Some(raw) = existing {
        for seg in raw.split(';') {
            let s = seg.trim();
            if s.is_empty() {
                continue;
            }
            if !target_key.is_empty() && normalize_path_entry_key(s) == target_key {
                already_present = true;
            }
            parts.push(s.to_string());
        }
    }

    if !already_present && !clean_new_trimmed.is_empty() {
        parts.push(clean_new_trimmed);
        (parts.join(";"), true)
    } else {
        (parts.join(";"), false)
    }
}

/// Removes all segments matching `target_entry` (case-insensitive + trailing-slash normalized) from
/// a semicolon-separated `PATH` value, collapsing empty segments and duplicate `;;`.
///
/// Returns `(remaining_path_or_none, removed)`.
pub fn remove_path_entry(existing: Option<&str>, target_entry: &str) -> (Option<String>, bool) {
    let target_key = normalize_path_entry_key(target_entry);
    let Some(raw) = existing else {
        return (None, false);
    };

    let mut parts: Vec<String> = Vec::new();
    let mut removed = false;
    for seg in raw.split(';') {
        let s = seg.trim();
        if s.is_empty() {
            continue;
        }
        if !target_key.is_empty() && normalize_path_entry_key(s) == target_key {
            removed = true;
            continue;
        }
        parts.push(s.to_string());
    }

    if parts.is_empty() {
        (None, removed)
    } else {
        (Some(parts.join(";")), removed)
    }
}

/// Reads an environment variable from `HKCU\Environment`.
#[cfg(windows)]
pub fn read_hkcu_env(name: &str) -> Result<Option<RegEnvValue>, String> {
    win32::read_env_value(win32::Hive::Hkcu, name)
}

#[cfg(not(windows))]
pub fn read_hkcu_env(name: &str) -> Result<Option<RegEnvValue>, String> {
    let _ = name;
    Ok(None)
}

/// Reads an environment variable from `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment`
/// strictly in read-only mode (`KEY_READ`).
#[cfg(windows)]
pub fn read_hklm_env(name: &str) -> Result<Option<RegEnvValue>, String> {
    win32::read_env_value(win32::Hive::Hklm, name)
}

#[cfg(not(windows))]
pub fn read_hklm_env(name: &str) -> Result<Option<RegEnvValue>, String> {
    let _ = name;
    Ok(None)
}

/// Reads a persistent environment variable strictly from Windows registry (`HKCU` first, then
/// read-only `HKLM`), ignoring empty or whitespace-only values and never falling back to process
/// `std::env::var`.
pub fn read_persistent_env(name: &str) -> Option<PersistentEnvValue> {
    read_persistent_env_with(
        name,
        |k| read_hkcu_env(k).ok().flatten().map(|v| v.value),
        |k| read_hklm_env(k).ok().flatten().map(|v| v.value),
    )
}

/// Pure testable helper for [`read_persistent_env`] accepting injectable HKCU/HKLM lookup closures.
pub fn read_persistent_env_with<F, G>(
    name: &str,
    read_hkcu: F,
    read_hklm: G,
) -> Option<PersistentEnvValue>
where
    F: FnOnce(&str) -> Option<String>,
    G: FnOnce(&str) -> Option<String>,
{
    if let Some(val) = read_hkcu(name).filter(|v| !v.trim().is_empty()) {
        return Some(PersistentEnvValue {
            value: val,
            source: PersistentEnvSource::Hkcu,
        });
    }
    if let Some(val) = read_hklm(name).filter(|v| !v.trim().is_empty()) {
        return Some(PersistentEnvValue {
            value: val,
            source: PersistentEnvSource::Hklm,
        });
    }
    None
}

/// Writes an environment variable to `HKCU\Environment`, preserving the requested registry value type.
#[cfg(windows)]
pub fn write_hkcu_env(name: &str, value: &str, kind: RegValueKind) -> Result<(), String> {
    win32::write_hkcu_value(name, value, kind)
}

#[cfg(not(windows))]
pub fn write_hkcu_env(name: &str, value: &str, kind: RegValueKind) -> Result<(), String> {
    let _ = (name, value, kind);
    Err("当前平台不支持修改 Windows 用户环境变量".to_string())
}

/// Deletes an environment variable from `HKCU\Environment`. Missing values return `Ok(())`.
#[cfg(windows)]
pub fn delete_hkcu_env(name: &str) -> Result<(), String> {
    win32::delete_hkcu_value(name)
}

#[cfg(not(windows))]
pub fn delete_hkcu_env(name: &str) -> Result<(), String> {
    let _ = name;
    Err("当前平台不支持修改 Windows 用户环境变量".to_string())
}

/// Ensures `abs_dir` is present in `HKCU\Environment\Path`.
/// Creates `HKCU\Environment\Path` as `REG_EXPAND_SZ` when it did not previously exist.
#[cfg(windows)]
pub fn upsert_hkcu_path_entry(abs_dir: &str) -> Result<PathMutationOutcome, String> {
    let existing = read_hkcu_env("Path")?;
    let path_value_existed_before = existing.is_some();
    let kind = existing.as_ref().map(|v| v.kind).unwrap_or(RegValueKind::ExpandSz);
    let (next_val, added) = upsert_path_entry(existing.as_ref().map(|v| v.value.as_str()), abs_dir);
    if added || !path_value_existed_before {
        write_hkcu_env("Path", &next_val, kind)?;
    }
    Ok(PathMutationOutcome {
        path_value_existed_before,
        added,
    })
}

#[cfg(not(windows))]
pub fn upsert_hkcu_path_entry(abs_dir: &str) -> Result<PathMutationOutcome, String> {
    let _ = abs_dir;
    Err("当前平台不支持修改 Windows 用户 PATH".to_string())
}

/// Removes `abs_dir` from `HKCU\Environment\Path` if present.
/// When the resulting value is empty and `delete_if_empty` is true, deletes the `Path` registry value.
#[cfg(windows)]
pub fn remove_hkcu_path_entry(abs_dir: &str, delete_if_empty: bool) -> Result<bool, String> {
    let Some(existing) = read_hkcu_env("Path")? else {
        return Ok(false);
    };
    let (next_opt, removed) = remove_path_entry(Some(&existing.value), abs_dir);
    if !removed {
        return Ok(false);
    }
    match next_opt {
        Some(next_val) => {
            write_hkcu_env("Path", &next_val, existing.kind)?;
        }
        None if delete_if_empty => {
            delete_hkcu_env("Path")?;
        }
        None => {
            write_hkcu_env("Path", "", existing.kind)?;
        }
    }
    Ok(true)
}

#[cfg(not(windows))]
pub fn remove_hkcu_path_entry(abs_dir: &str, delete_if_empty: bool) -> Result<bool, String> {
    let _ = (abs_dir, delete_if_empty);
    Ok(false)
}

/// Broadcasts `WM_SETTINGCHANGE` (`"Environment"`) once with a 2500ms timeout so newly opened
/// shells and responsive apps observe registry environment changes.
#[cfg(windows)]
pub fn broadcast_environment_change() {
    win32::broadcast_env_setting_change();
}

#[cfg(not(windows))]
pub fn broadcast_environment_change() {}

#[cfg(windows)]
mod win32 {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY,
        HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, REG_EXPAND_SZ, REG_SZ,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SendMessageTimeoutW, HWND_BROADCAST, SMTO_ABORTIFHUNG, WM_SETTINGCHANGE,
    };

    use super::{RegEnvValue, RegValueKind};

    const HKCU_ENV_SUBKEY: &str = r"Environment";
    const HKLM_ENV_SUBKEY: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";

    #[derive(Clone, Copy)]
    pub(super) enum Hive {
        Hkcu,
        Hklm,
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    struct RegKeyGuard(HKEY);
    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    RegCloseKey(self.0);
                }
            }
        }
    }

    fn open_env_key(hive: Hive, access: u32) -> Result<Option<RegKeyGuard>, String> {
        let (root, subkey) = match hive {
            Hive::Hkcu => (HKEY_CURRENT_USER, HKCU_ENV_SUBKEY),
            Hive::Hklm => (HKEY_LOCAL_MACHINE, HKLM_ENV_SUBKEY),
        };
        let wide_subkey = to_wide_null(subkey);
        let mut hkey: HKEY = ptr::null_mut();
        let status = unsafe { RegOpenKeyExW(root, wide_subkey.as_ptr(), 0, access, &mut hkey) };
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if status != ERROR_SUCCESS {
            return Err(format!("打开注册表环境变量键失败（错误码 {status}）"));
        }
        Ok(Some(RegKeyGuard(hkey)))
    }

    pub(super) fn read_env_value(hive: Hive, name: &str) -> Result<Option<RegEnvValue>, String> {
        let Some(key) = open_env_key(hive, KEY_READ)? else {
            return Ok(None);
        };
        let wide_name = to_wide_null(name);
        let mut val_type: u32 = 0;
        let mut data_len: u32 = 0;

        let first = unsafe {
            RegQueryValueExW(
                key.0,
                wide_name.as_ptr(),
                ptr::null(),
                &mut val_type,
                ptr::null_mut(),
                &mut data_len,
            )
        };
        if first == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if first != ERROR_SUCCESS && first != ERROR_MORE_DATA {
            return Err(format!("读取环境变量 {name} 失败（错误码 {first}）"));
        }
        if val_type != REG_SZ && val_type != REG_EXPAND_SZ {
            return Ok(None);
        }

        let mut buf = vec![0u8; (data_len as usize).saturating_add(2)];
        let mut actual_len = buf.len() as u32;
        let second = unsafe {
            RegQueryValueExW(
                key.0,
                wide_name.as_ptr(),
                ptr::null(),
                &mut val_type,
                buf.as_mut_ptr(),
                &mut actual_len,
            )
        };
        if second == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if second != ERROR_SUCCESS {
            return Err(format!("读取环境变量 {name} 数据失败（错误码 {second}）"));
        }

        let u16_count = (actual_len as usize) / 2;
        let mut wide: Vec<u16> = Vec::with_capacity(u16_count);
        for i in 0..u16_count {
            wide.push(u16::from_le_bytes([buf[i * 2], buf[i * 2 + 1]]));
        }
        while wide.last() == Some(&0) {
            wide.pop();
        }
        let value = String::from_utf16_lossy(&wide);
        let kind = if val_type == REG_EXPAND_SZ {
            RegValueKind::ExpandSz
        } else {
            RegValueKind::Sz
        };
        Ok(Some(RegEnvValue { value, kind }))
    }

    pub(super) fn write_hkcu_value(
        name: &str,
        value: &str,
        kind: RegValueKind,
    ) -> Result<(), String> {
        let key = open_env_key(Hive::Hkcu, KEY_SET_VALUE)?
            .ok_or_else(|| "无法打开 HKCU\\Environment 注册表键".to_string())?;
        let wide_name = to_wide_null(name);
        let wide_val = to_wide_null(value);
        let byte_slice: Vec<u8> = wide_val.iter().flat_map(|u| u.to_le_bytes()).collect();
        let reg_type = match kind {
            RegValueKind::Sz => REG_SZ,
            RegValueKind::ExpandSz => REG_EXPAND_SZ,
        };
        let status = unsafe {
            RegSetValueExW(
                key.0,
                wide_name.as_ptr(),
                0,
                reg_type,
                byte_slice.as_ptr(),
                byte_slice.len() as u32,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(format!("写入用户环境变量 {name} 失败（错误码 {status}）"));
        }
        Ok(())
    }

    pub(super) fn delete_hkcu_value(name: &str) -> Result<(), String> {
        let Some(key) = open_env_key(Hive::Hkcu, KEY_SET_VALUE)? else {
            return Ok(());
        };
        let wide_name = to_wide_null(name);
        let status = unsafe { RegDeleteValueW(key.0, wide_name.as_ptr()) };
        if status != ERROR_SUCCESS && status != ERROR_FILE_NOT_FOUND {
            return Err(format!("删除用户环境变量 {name} 失败（错误码 {status}）"));
        }
        Ok(())
    }

    pub(super) fn broadcast_env_setting_change() {
        let wide_env = to_wide_null("Environment");
        let mut result: usize = 0;
        unsafe {
            let _ = SendMessageTimeoutW(
                HWND_BROADCAST,
                WM_SETTINGCHANGE,
                0,
                wide_env.as_ptr() as isize,
                SMTO_ABORTIFHUNG,
                2500,
                &mut result,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_upsert_deduplicates_case_and_trailing_slash_and_handles_empty() {
        let (p1, added1) = upsert_path_entry(None, r"D:\DevCache\cargo\bin");
        assert!(added1);
        assert_eq!(p1, r"D:\DevCache\cargo\bin");

        let (p2, added2) = upsert_path_entry(Some(r"d:\devcache\cargo\bin\"), r"D:\DevCache\cargo\bin");
        assert!(!added2);
        assert_eq!(p2, r"d:\devcache\cargo\bin\");

        let (p3, added3) = upsert_path_entry(
            Some(r"C:\Tools;;D:\Existing\bin;"),
            r"D:\DevCache\cargo\bin",
        );
        assert!(added3);
        assert_eq!(p3, r"C:\Tools;D:\Existing\bin;D:\DevCache\cargo\bin");
    }

    #[test]
    fn path_remove_cleans_empty_segments_and_preserves_other_entries() {
        let (rem1, removed1) = remove_path_entry(
            Some(r"C:\Tools;;d:\devcache\cargo\bin\;D:\Keep\bin;;"),
            r"D:\DevCache\cargo\bin",
        );
        assert!(removed1);
        assert_eq!(rem1.as_deref(), Some(r"C:\Tools;D:\Keep\bin"));

        let (rem2, removed2) = remove_path_entry(
            Some(r"D:\DevCache\cargo\bin"),
            r"d:\devcache\cargo\bin\",
        );
        assert!(removed2);
        assert_eq!(rem2, None);

        let (rem3, removed3) = remove_path_entry(Some(r"C:\Tools;D:\Keep"), r"D:\Missing");
        assert!(!removed3);
        assert_eq!(rem3.as_deref(), Some(r"C:\Tools;D:\Keep"));
    }

    #[test]
    fn persistent_env_lookup_prefers_hkcu_ignores_blank_and_falls_back_to_hklm() {
        let hkcu_hit = read_persistent_env_with(
            "PIP_CACHE_DIR",
            |_| Some(r"D:\UserPip".to_string()),
            |_| Some(r"E:\SysPip".to_string()),
        );
        assert_eq!(
            hkcu_hit,
            Some(PersistentEnvValue {
                value: r"D:\UserPip".to_string(),
                source: PersistentEnvSource::Hkcu,
            })
        );

        let blank_hkcu_hklm_hit = read_persistent_env_with(
            "PIP_CACHE_DIR",
            |_| Some("   ".to_string()),
            |_| Some(r"E:\SysPip".to_string()),
        );
        assert_eq!(
            blank_hkcu_hklm_hit,
            Some(PersistentEnvValue {
                value: r"E:\SysPip".to_string(),
                source: PersistentEnvSource::Hklm,
            })
        );

        let both_empty = read_persistent_env_with("NPM_CONFIG_CACHE", |_| None, |_| Some("".to_string()));
        assert_eq!(both_empty, None);
    }
}
