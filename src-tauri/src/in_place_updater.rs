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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PortableUpdateInfo {
    pub current_version: String,
    pub version: String,
    pub date: Option<String>,
    pub body: Option<String>,
    pub url: String,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "event", content = "data")]
pub enum PortableDownloadEvent {
    #[serde(rename_all = "camelCase")]
    Started { content_length: Option<u64> },
    #[serde(rename_all = "camelCase")]
    Progress { chunk_length: usize },
    Finished,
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

#[tauri::command]
pub async fn check_portable_update(
    app: tauri::AppHandle,
) -> Result<Option<PortableUpdateInfo>, String> {
    #[cfg(windows)]
    {
        windows_impl::check_portable_update_impl(app).await
    }
    #[cfg(not(windows))]
    {
        let _ = app;
        Ok(None)
    }
}

#[tauri::command]
pub async fn install_portable_update(
    app: tauri::AppHandle,
    update: PortableUpdateInfo,
    on_event: tauri::ipc::Channel<PortableDownloadEvent>,
) -> Result<(), String> {
    #[cfg(windows)]
    {
        windows_impl::install_portable_update_impl(app, update, on_event).await
    }
    #[cfg(not(windows))]
    {
        let _ = (app, update, on_event);
        Err("Portable in-place update is only supported on Windows".to_string())
    }
}

#[cfg(windows)]
mod windows_impl {
    use super::{PortableDownloadEvent, PortableUpdateInfo, UpdateRuntimeInfo};
    use base64::Engine as _;
    use futures_util::StreamExt;
    use minisign_verify::{PublicKey, Signature};
    use semver::Version;
    use serde::Deserialize;
    use std::ffi::{OsStr, OsString};
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use tauri::ipc::Channel;
    use url::Url;
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
        KEY_READ, REG_EXPAND_SZ, REG_SZ,
    };

    const DEFAULT_PORTABLE_MANIFEST_URL: &str =
        "https://github.com/pedestrian139/RepoSlim/releases/latest/download/portable-latest.json";
    const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
    const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(300);

    #[derive(Debug, Deserialize)]
    struct PortableManifest {
        version: String,
        pub_date: Option<String>,
        notes: Option<String>,
        url: String,
        signature: String,
    }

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

    pub(super) fn probe_dir_writable(dir: &Path) -> Result<(), String> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let probe_name = format!(".reposlim-write-probe-{}-{nanos}.tmp", std::process::id());
        let probe_path = dir.join(probe_name);

        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&probe_path)
            .map_err(|err| err.to_string())?;
        drop(file);
        let _ = fs::remove_file(&probe_path);
        Ok(())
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

        let (writable, writable_error) = match probe_dir_writable(&exe_dir) {
            Ok(()) => (true, None),
            Err(err) => (false, Some(err)),
        };

        Ok(UpdateRuntimeInfo {
            mode: mode.to_string(),
            exe_path: clean_exe.to_string_lossy().into_owned(),
            exe_dir: exe_dir.to_string_lossy().into_owned(),
            exe_name,
            writable,
            writable_error,
        })
    }

    pub fn detect_windows_install_mode() -> Result<UpdateRuntimeInfo, String> {
        let current_exe =
            std::env::current_exe().map_err(|err| format!("获取当前程序路径失败：{err}"))?;
        let registry_locations = query_nsis_install_locations();
        detect_windows_install_mode_for_exe(&current_exe, &registry_locations)
    }

    pub(super) fn ensure_portable_writable(info: &UpdateRuntimeInfo) -> Result<(), String> {
        if info.mode != "portable" {
            return Err("当前运行形态不是 Windows 便携版，已中止便携版热替换流程。".to_string());
        }
        if !info.writable {
            let reason = info
                .writable_error
                .as_deref()
                .unwrap_or("directory is read-only or protected");
            return Err(format!(
                "PORTABLE_DIR_NOT_WRITABLE: 当前目录不可写（{}），请将便携版移出受保护目录（如 Program Files）或以管理员身份运行后重试。({reason})",
                info.exe_dir
            ));
        }
        Ok(())
    }

    fn read_updater_config(app: &tauri::AppHandle) -> Result<(String, String), String> {
        let updater_cfg = app
            .config()
            .plugins
            .0
            .get("updater")
            .ok_or_else(|| "updater pubkey missing: plugins.updater 未配置".to_string())?;

        let pubkey = updater_cfg
            .get("pubkey")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or_default()
            .to_string();
        if pubkey.is_empty() || pubkey.contains("REPLACE_WITH_TAURI_UPDATER_PUBKEY") {
            return Err("updater pubkey missing: 更新签名公钥尚未配置".to_string());
        }

        let endpoint = updater_cfg
            .get("endpoints")
            .and_then(|v| v.as_array())
            .and_then(|arr| arr.first())
            .and_then(|v| v.as_str())
            .map(|first| {
                if let Some(prefix) = first.strip_suffix("/latest.json") {
                    format!("{prefix}/portable-latest.json")
                } else if let Some((base, query)) = first.split_once('?') {
                    if let Some(prefix) = base.strip_suffix("/latest.json") {
                        format!("{prefix}/portable-latest.json?{query}")
                    } else {
                        DEFAULT_PORTABLE_MANIFEST_URL.to_string()
                    }
                } else {
                    DEFAULT_PORTABLE_MANIFEST_URL.to_string()
                }
            })
            .unwrap_or_else(|| DEFAULT_PORTABLE_MANIFEST_URL.to_string());

        Ok((pubkey, endpoint))
    }

    fn build_http_client(timeout: Duration) -> Result<reqwest::Client, String> {
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            // Reuse the `ring` provider already locked by `tauri-plugin-updater`.
            #[allow(deprecated)]
            let _ = rustls::crypto::ring::default_provider().install_default();
        }
        reqwest::Client::builder()
            .user_agent(format!("RepoSlim/{}", env!("CARGO_PKG_VERSION")))
            .connect_timeout(REQUEST_TIMEOUT)
            .timeout(timeout)
            .build()
            .map_err(|err| format!("创建网络请求客户端失败：{err}"))
    }

    fn validate_https_url(raw: &str, label: &str) -> Result<Url, String> {
        let parsed = Url::parse(raw.trim()).map_err(|err| format!("{label} URL 无效：{err}"))?;
        if parsed.scheme() != "https" {
            return Err(format!("{label} 必须使用 HTTPS 协议：{raw}"));
        }
        Ok(parsed)
    }

    pub(super) async fn check_portable_update_impl(
        app: tauri::AppHandle,
    ) -> Result<Option<PortableUpdateInfo>, String> {
        let (_, endpoint) = read_updater_config(&app)?;
        let endpoint_url = validate_https_url(&endpoint, "便携版更新清单")?;
        let client = build_http_client(REQUEST_TIMEOUT)?;

        let response = client
            .get(endpoint_url)
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|err| format!("error sending request for url ({endpoint}): {err}"))?;

        if !response.status().is_success() {
            return Err(format!(
                "Could not fetch a valid release JSON from the remote (HTTP status {}): {endpoint}",
                response.status().as_u16()
            ));
        }

        let manifest: PortableManifest = response
            .json()
            .await
            .map_err(|err| format!("invalid updater manifest JSON from {endpoint}: {err}"))?;

        let current_version = app.package_info().version.clone();
        let remote_version = Version::parse(manifest.version.trim().trim_start_matches('v'))
            .map_err(|err| format!("invalid updater version '{}': {err}", manifest.version))?;

        if remote_version <= current_version {
            return Ok(None);
        }

        validate_https_url(&manifest.url, "便携版更新包")?;
        let signature = manifest.signature.trim().to_string();
        if signature.is_empty() {
            return Err("invalid updater manifest: 缺少便携版更新包 signature".to_string());
        }

        Ok(Some(PortableUpdateInfo {
            current_version: current_version.to_string(),
            version: remote_version.to_string(),
            date: manifest.pub_date,
            body: manifest.notes,
            url: manifest.url.trim().to_string(),
            signature,
        }))
    }

    fn decode_maybe_base64_utf8(input: &str, label: &str) -> Result<String, String> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(format!("{label} is empty"));
        }
        if trimmed.starts_with("untrusted comment:") {
            return Ok(trimmed.to_string());
        }
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(trimmed)
            .map_err(|err| format!("invalid base64 for {label}: {err}"))?;
        String::from_utf8(decoded).map_err(|err| format!("invalid UTF-8 for {label}: {err}"))
    }

    fn extract_signed_version(trusted_comment: &str) -> Option<&str> {
        trusted_comment
            .split('\t')
            .find_map(|field| field.strip_prefix("version:"))
    }

    pub(super) fn verify_minisign_bytes(
        data: &[u8],
        signature_str: &str,
        pubkey_str: &str,
        expected_version: Option<&str>,
    ) -> Result<(), String> {
        let decoded_pubkey = decode_maybe_base64_utf8(pubkey_str, "minisign pubkey")?;
        let public_key = PublicKey::decode(&decoded_pubkey)
            .map_err(|err| format!("minisign pubkey decode failed: {err}"))?;

        let decoded_sig = decode_maybe_base64_utf8(signature_str, "minisign signature")?;
        let signature = Signature::decode(&decoded_sig)
            .map_err(|err| format!("minisign signature decode failed: {err}"))?;

        public_key
            .verify(data, &signature, true)
            .map_err(|err| format!("minisign signature verification failed: {err}"))?;

        if let Some(expected_ver) = expected_version {
            let signed_ver = extract_signed_version(signature.trusted_comment())
                .ok_or_else(|| "minisign signature missing trusted version metadata".to_string())?;
            let matches = match (
                Version::parse(signed_ver.trim().trim_start_matches('v')),
                Version::parse(expected_ver.trim().trim_start_matches('v')),
            ) {
                (Ok(s), Ok(e)) => s == e,
                _ => signed_ver.trim() == expected_ver.trim(),
            };
            if !matches {
                return Err(format!(
                    "minisign signature version mismatch: signed '{signed_ver}', expected '{expected_ver}'"
                ));
            }
        }

        Ok(())
    }

    pub(super) fn verify_minisign_file(
        tmp_path: &Path,
        signature_str: &str,
        pubkey_str: &str,
        expected_version: Option<&str>,
    ) -> Result<(), String> {
        let outcome = fs::read(tmp_path)
            .map_err(|err| format!("读取待验签更新文件失败：{err}"))
            .and_then(|bytes| {
                verify_minisign_bytes(&bytes, signature_str, pubkey_str, expected_version)
            });

        if let Err(err) = outcome {
            let _ = fs::remove_file(tmp_path);
            return Err(format!("minisign signature verification failed: {err}"));
        }

        Ok(())
    }

    fn make_temp_update_path(exe_dir: &Path, exe_name: &str) -> PathBuf {
        exe_dir.join(format!(".{exe_name}.update.tmp"))
    }

    fn make_old_exe_path(current_exe: &Path) -> PathBuf {
        let mut os = current_exe.as_os_str().to_os_string();
        os.push(".old");
        PathBuf::from(os)
    }

    pub(super) fn atomic_replace_with<F>(
        current_exe: &Path,
        staged_tmp: &Path,
        old_path: &Path,
        mut rename_fn: F,
    ) -> Result<(), String>
    where
        F: FnMut(&Path, &Path) -> std::io::Result<()>,
    {
        match fs::symlink_metadata(staged_tmp) {
            Ok(meta) if meta.is_file() => {}
            Ok(_) => {
                let _ = fs::remove_file(staged_tmp);
                return Err("待替换临时文件不是普通文件，已中止替换。".to_string());
            }
            Err(err) => {
                return Err(format!("待替换临时文件不存在或无法读取：{err}"));
            }
        }

        if fs::symlink_metadata(old_path).is_ok() {
            if let Err(err) = fs::remove_file(old_path) {
                let _ = fs::remove_file(staged_tmp);
                return Err(format!(
                    "清理遗留旧版本文件 {} 失败：{err}",
                    old_path.display()
                ));
            }
        }

        if let Err(err) = rename_fn(current_exe, old_path) {
            let _ = fs::remove_file(staged_tmp);
            return Err(format!(
                "重命名当前可执行文件至 {} 失败：{err}",
                old_path.display()
            ));
        }

        if let Err(err) = rename_fn(staged_tmp, current_exe) {
            let rollback = rename_fn(old_path, current_exe);
            let _ = fs::remove_file(staged_tmp);
            return match rollback {
                Ok(()) => Err(format!("写入新版本文件失败，已自动回滚至原程序：{err}")),
                Err(rb_err) => Err(format!(
                    "写入新版本文件失败（{err}），且回滚 {} 失败（{rb_err}）",
                    old_path.display()
                )),
            };
        }

        Ok(())
    }

    pub(super) fn atomic_replace_executable(
        current_exe: &Path,
        staged_tmp: &Path,
    ) -> Result<PathBuf, String> {
        let old_path = make_old_exe_path(current_exe);
        atomic_replace_with(current_exe, staged_tmp, &old_path, |from, to| {
            fs::rename(from, to)
        })?;
        Ok(old_path)
    }

    pub(super) async fn install_portable_update_impl(
        app: tauri::AppHandle,
        update: PortableUpdateInfo,
        on_event: Channel<PortableDownloadEvent>,
    ) -> Result<(), String> {
        let (pubkey, _) = read_updater_config(&app)?;
        let info = detect_windows_install_mode()?;
        ensure_portable_writable(&info)?;

        let current_version = app.package_info().version.clone();
        let remote_version = Version::parse(update.version.trim().trim_start_matches('v'))
            .map_err(|err| format!("invalid updater version '{}': {err}", update.version))?;
        if remote_version <= current_version {
            return Err(format!(
                "拒绝降级或同版本覆盖安装：目标版本 {remote_version} <= 当前版本 {current_version}"
            ));
        }

        let download_url = validate_https_url(&update.url, "便携版更新包")?;
        if update.signature.trim().is_empty() {
            return Err("minisign signature missing: 更新包缺少签名信息，已中止安装。".to_string());
        }

        let current_exe = PathBuf::from(&info.exe_path);
        let exe_dir = PathBuf::from(&info.exe_dir);
        let tmp_path = make_temp_update_path(&exe_dir, &info.exe_name);
        let _ = fs::remove_file(&tmp_path);

        let client = build_http_client(DOWNLOAD_TIMEOUT)?;
        let response = client
            .get(download_url)
            .header(reqwest::header::ACCEPT, "application/octet-stream")
            .send()
            .await
            .map_err(|err| format!("error sending request for url ({}): {err}", update.url))?;

        if !response.status().is_success() {
            return Err(format!(
                "Download request failed with HTTP status {} for {}",
                response.status().as_u16(),
                update.url
            ));
        }

        let content_length = response
            .headers()
            .get(reqwest::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());

        let mut file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
        {
            Ok(f) => f,
            Err(err) => {
                return Err(format!(
                    "PORTABLE_DIR_NOT_WRITABLE: 无法创建更新临时文件 {}：{err}",
                    tmp_path.display()
                ));
            }
        };

        let _ = on_event.send(PortableDownloadEvent::Started { content_length });
        let mut total_written: u64 = 0;
        let mut stream = response.bytes_stream();
        let download_res: Result<(), String> = async {
            while let Some(chunk_res) = stream.next().await {
                let chunk = chunk_res.map_err(|err| format!("下载更新包流中断：{err}"))?;
                file.write_all(&chunk)
                    .map_err(|err| format!("写入更新临时文件失败：{err}"))?;
                total_written += chunk.len() as u64;
                let _ = on_event.send(PortableDownloadEvent::Progress {
                    chunk_length: chunk.len(),
                });
            }
            file.flush()
                .map_err(|err| format!("刷新更新临时文件缓冲区失败：{err}"))?;
            file.sync_all()
                .map_err(|err| format!("同步更新临时文件到磁盘失败：{err}"))?;
            Ok(())
        }
        .await;

        drop(file);
        if let Err(err) = download_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
        if total_written == 0 {
            let _ = fs::remove_file(&tmp_path);
            return Err("下载到的便携版更新包为空，已中止安装。".to_string());
        }

        let _ = on_event.send(PortableDownloadEvent::Finished);

        verify_minisign_file(&tmp_path, &update.signature, &pubkey, Some(&update.version))?;
        atomic_replace_executable(&current_exe, &tmp_path)?;

        Command::new(&current_exe)
            .current_dir(&exe_dir)
            .spawn()
            .map_err(|err| format!("已替换程序，但启动新版进程失败：{err}"))?;

        let app_handle = app.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            app_handle.exit(0);
        });

        Ok(())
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
        atomic_replace_executable, atomic_replace_with, cleanup_stale_old_files_in_dir,
        detect_windows_install_mode_for_exe, ensure_portable_writable, format_nsis_dir_arg,
        probe_dir_writable, verify_minisign_bytes, verify_minisign_file,
    };
    use super::UpdateRuntimeInfo;
    use base64::Engine as _;
    use std::ffi::OsStr;
    use std::fs;
    use std::path::{Path, PathBuf};

    // Valid test vectors from tauri-plugin-updater / minisign-verify for payload b"test".
    const VERSIONED_PUBLIC_KEY: &str = "untrusted comment: minisign public key: A49EF4746FA6E6D7\nRWTX5qZvdPSepDGWg2bz8n6ArQnBMwgQK1geVosorcbLzcunD+KJ+cYe";
    const VERSIONED_SIGNATURE: &str = "untrusted comment: signature from tauri secret key\nRUTX5qZvdPSepPF2zsjvP/L/TQtBLRnWRvaq+4omK1UEugtQp/USrGiI1v762sDy3id3aor7bRC9ETyeot6lMHHrWoZ5hjUM1Qc=\ntrusted comment: timestamp:1791649051\tfile:payload\tversion:2.0.0\nDDq2CLOEl5cQmC2eJRHlnZPVViOZsu1CjpPKQoei4A/XBfkDqGO0B+QMrcrHgEQ5qV3mne75tdFWhJpqUXh9AA==";

    const UNVERSIONED_PUBLIC_KEY: &str = "untrusted comment: minisign public key E7620F1842B4E81F\nRWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3";
    const UNVERSIONED_SIGNATURE: &str = "untrusted comment: signature from minisign secret key\nRUQf6LRCGA9i559r3g7V1qNyJDApGip8MfqcadIgT9CuhV3EMhHoN1mGTkUidF/z7SrlQgXdy8ofjb7bNJJylDOocrCo8KLzZwo=\ntrusted comment: timestamp:1633700835\tfile:test\tprehashed\nwLMDjy9FLAuxZ3q4NlEvkgtyhrr0gtTu6KC4KBJdITbbOeAi1zBIYo0v4iTgt8jJpIidRJnp94ABQkJAgAooBQ==";

    fn b64(raw: &str) -> String {
        base64::engine::general_purpose::STANDARD.encode(raw)
    }

    #[test]
    fn minisign_verify_accepts_valid_tauri_base64_and_raw_signatures() {
        verify_minisign_bytes(
            b"test",
            &b64(VERSIONED_SIGNATURE),
            &b64(VERSIONED_PUBLIC_KEY),
            Some("v2.0.0"),
        )
        .expect("versioned base64 signature should pass");

        verify_minisign_bytes(
            b"test",
            UNVERSIONED_SIGNATURE,
            UNVERSIONED_PUBLIC_KEY,
            None,
        )
        .expect("raw unversioned signature should pass");
    }

    #[test]
    fn minisign_verify_rejects_tampered_file_wrong_key_bad_sig_and_version_mismatch_and_deletes_tmp()
    {
        let dir = tempfile::tempdir().unwrap();

        let tampered = dir.path().join(".RepoSlim.exe.update.tmp");
        fs::write(&tampered, b"tampered").unwrap();
        let err = verify_minisign_file(
            &tampered,
            &b64(VERSIONED_SIGNATURE),
            &b64(VERSIONED_PUBLIC_KEY),
            Some("2.0.0"),
        )
        .unwrap_err();
        assert!(err.contains("signature"));
        assert!(!tampered.exists(), "tampered tmp file must be deleted");

        let wrong_key_file = dir.path().join(".wrong-key.tmp");
        fs::write(&wrong_key_file, b"test").unwrap();
        assert!(verify_minisign_file(
            &wrong_key_file,
            &b64(VERSIONED_SIGNATURE),
            &b64(UNVERSIONED_PUBLIC_KEY),
            Some("2.0.0"),
        )
        .is_err());
        assert!(
            !wrong_key_file.exists(),
            "tmp file must be deleted on wrong key"
        );

        let bad_sig_file = dir.path().join(".bad-sig.tmp");
        fs::write(&bad_sig_file, b"test").unwrap();
        assert!(verify_minisign_file(
            &bad_sig_file,
            "not-a-valid-signature",
            &b64(VERSIONED_PUBLIC_KEY),
            Some("2.0.0"),
        )
        .is_err());
        assert!(
            !bad_sig_file.exists(),
            "tmp file must be deleted on invalid signature"
        );

        let mismatch_file = dir.path().join(".ver-mismatch.tmp");
        fs::write(&mismatch_file, b"test").unwrap();
        let err = verify_minisign_file(
            &mismatch_file,
            &b64(VERSIONED_SIGNATURE),
            &b64(VERSIONED_PUBLIC_KEY),
            Some("3.0.0"),
        )
        .unwrap_err();
        assert!(err.contains("version mismatch"));
        assert!(
            !mismatch_file.exists(),
            "tmp file must be deleted on signed version mismatch"
        );
    }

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
    fn atomic_replace_swaps_in_place_and_replaces_stale_old_file() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("RepoSlim.exe");
        let tmp = dir.path().join(".RepoSlim.exe.update.tmp");
        let stale_old = dir.path().join("RepoSlim.exe.old");

        fs::write(&exe, b"v1-binary").unwrap();
        fs::write(&tmp, b"v2-binary").unwrap();
        fs::write(&stale_old, b"v0-stale").unwrap();

        let old_path = atomic_replace_executable(&exe, &tmp).unwrap();
        assert_eq!(old_path, stale_old);
        assert_eq!(fs::read(&exe).unwrap(), b"v2-binary");
        assert_eq!(fs::read(&old_path).unwrap(), b"v1-binary");
        assert!(!tmp.exists());
    }

    #[test]
    fn atomic_replace_rolls_back_and_deletes_tmp_when_second_rename_fails() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("RepoSlim.exe");
        let tmp = dir.path().join(".RepoSlim.exe.update.tmp");
        let old = dir.path().join("RepoSlim.exe.old");

        fs::write(&exe, b"v1-original").unwrap();
        fs::write(&tmp, b"v2-broken").unwrap();

        let mut call_count = 0usize;
        let err = atomic_replace_with(&exe, &tmp, &old, |from, to| {
            call_count += 1;
            if call_count == 2 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "simulated rename failure",
                ));
            }
            fs::rename(from, to)
        })
        .unwrap_err();

        assert!(err.contains("已自动回滚"));
        assert_eq!(fs::read(&exe).unwrap(), b"v1-original");
        assert!(!old.exists());
        assert!(!tmp.exists());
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

    #[test]
    fn probe_dir_writable_and_preflight_blocks_unwritable_portable_dir() {
        let dir = tempfile::tempdir().unwrap();
        probe_dir_writable(dir.path()).unwrap();
        let remaining: Vec<_> = fs::read_dir(dir.path()).unwrap().collect();
        assert!(remaining.is_empty(), "write probe file must be removed");

        let nonexistent = dir.path().join("does-not-exist");
        assert!(probe_dir_writable(&nonexistent).is_err());

        let readonly_info = UpdateRuntimeInfo {
            mode: "portable".to_string(),
            exe_path: r"C:\Program Files\RepoSlim\RepoSlim.exe".to_string(),
            exe_dir: r"C:\Program Files\RepoSlim".to_string(),
            exe_name: "RepoSlim.exe".to_string(),
            writable: false,
            writable_error: Some("Access is denied".to_string()),
        };
        let err = ensure_portable_writable(&readonly_info).unwrap_err();
        assert!(err.starts_with("PORTABLE_DIR_NOT_WRITABLE:"));
        assert!(err.contains("Program Files"));
    }
}
