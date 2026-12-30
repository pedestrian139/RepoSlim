use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UpdateRuntimeInfo {
    pub mode: String,
    pub exe_path: String,
    pub exe_dir: String,
    pub exe_name: String,
    pub writable: bool,
    pub writable_error: Option<String>,
}

#[cfg(windows)]
pub use windows_impl::{
    cleanup_stale_old_files, cleanup_stale_old_files_for_exe, detect_windows_install_mode,
    nsis_installer_dir_arg,
};

#[tauri::command]
pub fn get_update_runtime_info() -> Result<UpdateRuntimeInfo, String> {
    #[cfg(windows)]
    {
        windows_impl::detect_windows_install_mode()
    }
    #[cfg(not(windows))]
    {
        let exe_path = std::env::current_exe().unwrap_or_default();
        let exe_dir = exe_path
            .parent()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let exe_name = exe_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        Ok(UpdateRuntimeInfo {
            mode: "non_windows".to_string(),
            exe_path: exe_path.to_string_lossy().into_owned(),
            exe_dir,
            exe_name,
            writable: true,
            writable_error: None,
        })
    }
}

#[cfg(windows)]
mod windows_impl {
    use super::UpdateRuntimeInfo;
    use std::ffi::{OsStr, OsString};
    use std::fs;
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::time::Duration;
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
        KEY_READ, REG_EXPAND_SZ, REG_SZ,
    };

    pub(super) fn strip_verbatim_prefix(path: &Path) -> PathBuf {
        crate::rules::strip_verbatim_prefix(path)
    }

    fn normalize_dir_for_compare(path: &Path) -> String {
        let clean = strip_verbatim_prefix(path)
            .to_string_lossy()
            .replace('/', r"\");
        let trimmed = clean.trim_end_matches('\\');
        let normalized = if trimmed.len() == 2 && trimmed.as_bytes()[1] == b':' {
            format!(r"{trimmed}\")
        } else {
            trimmed.to_string()
        };
        normalized.to_ascii_lowercase()
    }

    pub(super) fn format_nsis_dir_arg(exe_dir: &Path) -> Option<OsString> {
        let clean = strip_verbatim_prefix(exe_dir);
        let raw = clean.to_string_lossy();
        let trimmed = raw.trim().trim_end_matches(['\\', '/']);
        if trimmed.is_empty()
            || trimmed.contains('"')
            || trimmed.contains('\r')
            || trimmed.contains('\n')
        {
            return None;
        }
        let dir_str = if trimmed.len() == 2 && trimmed.as_bytes()[1] == b':' {
            format!(r"{trimmed}\")
        } else {
            trimmed.to_string()
        };
        Some(OsString::from(format!("/D={dir_str}")))
    }

    pub fn nsis_installer_dir_arg() -> Option<OsString> {
        let info = detect_windows_install_mode().ok()?;
        if info.mode == "installed_nsis" {
            format_nsis_dir_arg(Path::new(&info.exe_dir))
        } else {
            None
        }
    }

    fn to_wide_null(value: &str) -> Vec<u16> {
        OsStr::new(value)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn read_registry_string(root: HKEY, subkey: &str, value_name: Option<&str>) -> Option<String> {
        let subkey_wide = to_wide_null(subkey);
        let mut hkey: HKEY = std::ptr::null_mut();
        // SAFETY: `subkey_wide` is NUL-terminated UTF-16 and `hkey` is a valid out-pointer.
        let open_status =
            unsafe { RegOpenKeyExW(root, subkey_wide.as_ptr(), 0, KEY_READ, &mut hkey) };
        if open_status != ERROR_SUCCESS || hkey.is_null() {
            return None;
        }

        let value_wide = value_name.map(to_wide_null);
        let value_ptr = value_wide.as_ref().map_or(std::ptr::null(), Vec::as_ptr);

        let mut value_type: u32 = 0;
        let mut byte_len: u32 = 0;
        // SAFETY: Querying required byte length with null data buffer.
        let size_status = unsafe {
            RegQueryValueExW(
                hkey,
                value_ptr,
                std::ptr::null(),
                &mut value_type,
                std::ptr::null_mut(),
                &mut byte_len,
            )
        };

        let result = if size_status == ERROR_SUCCESS
            && byte_len > 0
            && (value_type == REG_SZ || value_type == REG_EXPAND_SZ)
        {
            let mut buf = vec![0u16; (byte_len as usize).div_ceil(2)];
            let mut actual_len = (buf.len() * 2) as u32;
            // SAFETY: `buf` provides `actual_len` writable bytes and `hkey` is valid.
            let read_status = unsafe {
                RegQueryValueExW(
                    hkey,
                    value_ptr,
                    std::ptr::null(),
                    &mut value_type,
                    buf.as_mut_ptr().cast::<u8>(),
                    &mut actual_len,
                )
            };
            if read_status == ERROR_SUCCESS {
                let u16_len = (actual_len as usize) / 2;
                let slice = &buf[..u16_len.min(buf.len())];
                let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
                let text = String::from_utf16_lossy(&slice[..end]).trim().to_string();
                if text.is_empty() {
                    None
                } else {
                    Some(text)
                }
            } else {
                None
            }
        } else {
            None
        };

        // SAFETY: `hkey` was successfully opened by `RegOpenKeyExW` above.
        unsafe {
            RegCloseKey(hkey);
        }
        result
    }

    fn query_nsis_install_locations() -> Vec<PathBuf> {
        let candidates: [(HKEY, &str, Option<&str>); 5] = [
            (
                HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Uninstall\RepoSlim",
                Some("InstallLocation"),
            ),
            (
                HKEY_LOCAL_MACHINE,
                r"Software\Microsoft\Windows\CurrentVersion\Uninstall\RepoSlim",
                Some("InstallLocation"),
            ),
            (
                HKEY_LOCAL_MACHINE,
                r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\RepoSlim",
                Some("InstallLocation"),
            ),
            (HKEY_CURRENT_USER, r"Software\RepoSlim", None),
            (HKEY_LOCAL_MACHINE, r"Software\RepoSlim", None),
        ];

        let mut locations = Vec::new();
        for (root, subkey, value_name) in candidates {
            if let Some(loc) = read_registry_string(root, subkey, value_name) {
                locations.push(PathBuf::from(loc));
            }
        }
        locations
    }

    pub(super) fn detect_windows_install_mode_for_exe(
        exe_path: &Path,
        registry_install_locations: &[PathBuf],
    ) -> Result<UpdateRuntimeInfo, String> {
        let clean_exe = strip_verbatim_prefix(exe_path);
        let exe_dir = clean_exe
            .parent()
            .ok_or_else(|| "无法解析当前可执行文件所在目录".to_string())?
            .to_path_buf();
        let exe_name = clean_exe
            .file_name()
            .ok_or_else(|| "无法解析当前可执行文件名".to_string())?
            .to_string_lossy()
            .into_owned();

        let normalized_exe_dir = normalize_dir_for_compare(&exe_dir);
        let has_uninstaller = exe_dir.join("uninstall.exe").is_file();
        let matches_registry = registry_install_locations
            .iter()
            .any(|loc| normalize_dir_for_compare(loc) == normalized_exe_dir);

        let mode = if has_uninstaller || matches_registry {
            "installed_nsis"
        } else {
            "portable"
        };

        Ok(UpdateRuntimeInfo {
            mode: mode.to_string(),
            exe_path: clean_exe.to_string_lossy().into_owned(),
            exe_dir: exe_dir.to_string_lossy().into_owned(),
            exe_name,
            writable: true,
            writable_error: None,
        })
    }

    pub fn detect_windows_install_mode() -> Result<UpdateRuntimeInfo, String> {
        let current_exe =
            std::env::current_exe().map_err(|err| format!("获取当前程序路径失败：{err}"))?;
        let registry_locations = query_nsis_install_locations();
        detect_windows_install_mode_for_exe(&current_exe, &registry_locations)
    }

    pub(super) fn cleanup_stale_old_files_in_dir(
        dir: &Path,
        expected_exe_name: &str,
    ) -> (usize, usize) {
        let trimmed_exe = expected_exe_name.trim();
        if trimmed_exe.is_empty() {
            return (0, 0);
        }
        let expected_old = format!("{trimmed_exe}.old").to_ascii_lowercase();
        let Ok(entries) = fs::read_dir(dir) else {
            return (0, 0);
        };
        let mut removed = 0usize;
        let mut failed = 0usize;

        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if crate::rules::is_symlink_or_reparse(&meta) || !meta.is_file() {
                continue;
            }
            let is_expected_old = path
                .file_name()
                .map(|n| n.to_string_lossy().to_ascii_lowercase() == expected_old)
                .unwrap_or(false);
            if !is_expected_old {
                continue;
            }
            match fs::remove_file(&path) {
                Ok(()) => removed += 1,
                Err(_) => failed += 1,
            }
        }

        (removed, failed)
    }

    pub fn cleanup_stale_old_files_for_exe(dir: &Path, expected_exe_name: &str) -> (usize, usize) {
        cleanup_stale_old_files_in_dir(dir, expected_exe_name)
    }

    pub fn cleanup_stale_old_files() {
        let Ok(current_exe) = std::env::current_exe() else {
            return;
        };
        let clean_exe = strip_verbatim_prefix(&current_exe);
        let Some(exe_dir) = clean_exe.parent().map(Path::to_path_buf) else {
            return;
        };
        let Some(exe_name) = clean_exe
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
        else {
            return;
        };

        let (_, remaining) = cleanup_stale_old_files_in_dir(&exe_dir, &exe_name);
        if remaining > 0 {
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(1500));
                let _ = cleanup_stale_old_files_in_dir(&exe_dir, &exe_name);
            });
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::windows_impl::{
        cleanup_stale_old_files_in_dir, detect_windows_install_mode_for_exe, format_nsis_dir_arg,
    };
    use std::ffi::OsStr;
    use std::fs;
    use std::path::{Path, PathBuf};

    #[test]
    fn detect_mode_identifies_nsis_via_uninstall_exe_and_registry_and_portable_otherwise() {
        let nsis_dir = tempfile::tempdir().unwrap();
        let nsis_exe = nsis_dir.path().join("RepoSlim.exe");
        fs::write(&nsis_exe, b"exe").unwrap();
        fs::write(nsis_dir.path().join("uninstall.exe"), b"unins").unwrap();
        let info = detect_windows_install_mode_for_exe(&nsis_exe, &[]).unwrap();
        assert_eq!(info.mode, "installed_nsis");
        assert_eq!(info.exe_name, "RepoSlim.exe");
        assert!(info.writable);

        let reg_dir = tempfile::tempdir().unwrap();
        let reg_exe = reg_dir.path().join("RepoSlim.exe");
        fs::write(&reg_exe, b"exe").unwrap();
        let verbatim_reg_loc = PathBuf::from(format!(
            r"\\?\{}\",
            reg_dir.path().to_string_lossy().to_ascii_uppercase()
        ));
        let info = detect_windows_install_mode_for_exe(&reg_exe, &[verbatim_reg_loc]).unwrap();
        assert_eq!(info.mode, "installed_nsis");

        let portable_dir = tempfile::tempdir().unwrap();
        let portable_exe = portable_dir.path().join("RepoSlim_portable.exe");
        fs::write(&portable_exe, b"exe").unwrap();
        let info = detect_windows_install_mode_for_exe(&portable_exe, &[]).unwrap();
        assert_eq!(info.mode, "portable");
        assert_eq!(info.exe_name, "RepoSlim_portable.exe");
        assert!(info.writable);
    }

    #[test]
    fn format_nsis_dir_arg_strips_verbatim_prefix_trailing_slash_and_keeps_spaces_unquoted() {
        let arg = format_nsis_dir_arg(Path::new(r"\\?\D:\My Apps\RepoSlim\")).unwrap();
        assert_eq!(arg, OsStr::new(r"/D=D:\My Apps\RepoSlim"));

        let root_arg = format_nsis_dir_arg(Path::new(r"D:\")).unwrap();
        assert_eq!(root_arg, OsStr::new(r"/D=D:\"));

        assert!(format_nsis_dir_arg(Path::new(r#"D:\Bad"Path"#)).is_none());
    }

    #[test]
    fn cleanup_stale_old_files_removes_only_regular_old_files_and_ignores_others() {
        let dir = tempfile::tempdir().unwrap();
        let old_exe = dir.path().join("RepoSlim.exe.old");
        let old_upper = dir.path().join("backup.OLD");
        let keep_exe = dir.path().join("RepoSlim.exe");
        let old_subdir = dir.path().join("folder.old");

        fs::write(&old_exe, b"old1").unwrap();
        fs::write(&old_upper, b"old2").unwrap();
        fs::write(&keep_exe, b"current").unwrap();
        fs::create_dir(&old_subdir).unwrap();

        let (removed, failed) = cleanup_stale_old_files_in_dir(dir.path(), "RepoSlim.exe");
        assert_eq!(removed, 1);
        assert_eq!(failed, 0);
        assert!(!old_exe.exists());
        assert!(old_upper.exists(), "unrelated .OLD file must never be deleted");
        assert!(keep_exe.exists());
        assert!(old_subdir.is_dir());
    }
}
