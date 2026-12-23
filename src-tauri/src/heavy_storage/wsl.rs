use super::{
    calculate_path_size_no_follow, extract_drive_letter, format_bytes_human, is_on_system_drive,
    is_symlink_or_reparse, normalize_windows_path, pick_best_target_drive, symlink_meta_no_follow,
    GovernanceMode, HeavyStorageCategory, HeavyStorageItem, HeavyStorageKind, RiskLevel,
    StorageDriveFreeSpace, WslMigrationPlan,
};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WslDistroRecord {
    pub distro_name: String,
    pub version: u32,
    pub base_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WslDiskResolution {
    pub disk_path: String,
    pub vhdx_path: Option<String>,
    pub size_bytes: u64,
}

pub fn is_docker_internal_distro(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower == "docker-desktop" || lower == "docker-desktop-data"
}

/// Locate `ext4.vhdx` (WSL2) or `rootfs` (WSL1) without following symlinks/junctions.
pub fn resolve_wsl_disk_info(base_path: &Path, version: u32) -> WslDiskResolution {
    let base_norm = normalize_windows_path(&base_path.to_string_lossy());
    let base = PathBuf::from(&base_norm);

    if version == 2 {
        let vhdx = base.join("ext4.vhdx");
        if let Ok(meta) = symlink_meta_no_follow(&vhdx) {
            if !is_symlink_or_reparse(&meta) && meta.is_file() {
                let vhdx_str = normalize_windows_path(&vhdx.to_string_lossy());
                return WslDiskResolution {
                    disk_path: vhdx_str.clone(),
                    vhdx_path: Some(vhdx_str),
                    size_bytes: meta.len(),
                };
            }
        }
        if base_norm.to_ascii_lowercase().ends_with(".vhdx") {
            if let Ok(meta) = symlink_meta_no_follow(&base) {
                if !is_symlink_or_reparse(&meta) && meta.is_file() {
                    return WslDiskResolution {
                        disk_path: base_norm.clone(),
                        vhdx_path: Some(base_norm),
                        size_bytes: meta.len(),
                    };
                }
            }
        }
    } else {
        let rootfs = base.join("rootfs");
        if let Ok(meta) = symlink_meta_no_follow(&rootfs) {
            if !is_symlink_or_reparse(&meta) && meta.is_dir() {
                let rootfs_str = normalize_windows_path(&rootfs.to_string_lossy());
                return WslDiskResolution {
                    disk_path: rootfs_str,
                    vhdx_path: None,
                    size_bytes: calculate_path_size_no_follow(&rootfs),
                };
            }
        }
    }

    WslDiskResolution {
        disk_path: base_norm,
        vhdx_path: None,
        size_bytes: calculate_path_size_no_follow(&base),
    }
}

/// Safely quote a single PowerShell / cmd-friendly WSL CLI argument.
/// Strips control characters (`\r`, `\n`, `\0`) to prevent command splitting/injection
/// and trims trailing non-root backslashes so `"D:\WSL\"` never escapes the closing quote.
pub fn quote_wsl_arg(raw: &str) -> String {
    let mut cleaned: String = raw
        .chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\0')
        .collect();
    cleaned = cleaned.trim().to_string();

    let is_win_drive_root = |s: &str| {
        let b = s.as_bytes();
        b.len() == 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\'
    };
    while cleaned.ends_with('\\') && !is_win_drive_root(&cleaned) {
        cleaned.pop();
    }
    if cleaned.is_empty() {
        return "\"\"".to_string();
    }

    let needs_quote = cleaned.chars().any(|c| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\''
                    | '$'
                    | '`'
                    | '&'
                    | '|'
                    | ';'
                    | '('
                    | ')'
                    | '<'
                    | '>'
                    | '%'
                    | '^'
                    | '!'
                    | ','
            )
    });
    if !needs_quote {
        return cleaned;
    }

    let escaped = cleaned
        .replace('`', "``")
        .replace('$', "`$")
        .replace('"', "\\\"");
    format!("\"{escaped}\"")
}

fn sanitize_folder_slug(name: &str) -> String {
    let slug: String = name
        .chars()
        .filter(|&c| !c.is_control())
        .map(|c| {
            if matches!(c, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|') {
                '_'
            } else {
                c
            }
        })
        .collect();
    let trimmed = slug.trim().trim_matches('.');
    if trimmed.is_empty() {
        "distro".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Evaluate whether `target_drive` has at least `2 * vhdx_bytes` free space.
pub fn evaluate_migration_space(
    vhdx_bytes: u64,
    target_drive: Option<&StorageDriveFreeSpace>,
) -> (u64, Option<String>) {
    let required = vhdx_bytes.saturating_mul(2);
    let Some(drive) = target_drive else {
        return (
            required,
            Some(
                "未检测到可用的非系统数据盘，请先准备目标盘并确保可用空间至少为当前虚拟磁盘体积的 2 倍。"
                    .to_string(),
            ),
        );
    };
    if drive.free_bytes < required {
        return (
            required,
            Some(format!(
                "目标盘 {} 当前可用空间不足：建议至少预留 2 倍 vhdx 空间（需要 {}，当前可用 {}），请先清理空间或更换更大容量的分区。",
                drive.drive,
                format_bytes_human(required),
                format_bytes_human(drive.free_bytes)
            )),
        );
    }
    (required, None)
}

pub fn build_wsl_migration_plan(
    distro_name: &str,
    wsl_version: u32,
    vhdx_path: Option<String>,
    vhdx_bytes: u64,
    drives: &[StorageDriveFreeSpace],
) -> WslMigrationPlan {
    let best_drive = pick_best_target_drive(drives);
    let target_root = best_drive.map(|d| d.drive.as_str()).unwrap_or("D:");
    let safe_slug = sanitize_folder_slug(distro_name);
    let default_target_dir = format!(r"{target_root}\WSL\{safe_slug}");
    let default_tar_path = format!(r"{target_root}\WSL\{safe_slug}-backup.tar");

    let q_distro = quote_wsl_arg(distro_name);
    let q_target = quote_wsl_arg(&default_target_dir);
    let q_tar = quote_wsl_arg(&default_tar_path);

    let commands = vec![
        "wsl --shutdown".to_string(),
        format!("wsl --export {q_distro} {q_tar}"),
        format!("wsl --unregister {q_distro}"),
        format!("wsl --import {q_distro} {q_target} {q_tar} --version 2"),
    ];

    let (recommended_min_free_bytes, space_warning) =
        evaluate_migration_space(vhdx_bytes, best_drive);

    let default_user_hint = format!(
        "迁移后 WSL 默认会以 root 登录。启动发行版后请在 /etc/wsl.conf 添加 [user] 与 default=<你的用户名>，保存后执行 wsl --shutdown 即可恢复默认用户。确认一切正常后再手动删除备份文件 {default_tar_path}。"
    );

    WslMigrationPlan {
        distro_name: distro_name.to_string(),
        wsl_version,
        vhdx_path,
        vhdx_bytes,
        recommended_min_free_bytes,
        default_target_dir,
        default_tar_path,
        commands,
        default_user_hint,
        space_warning,
    }
}

/// Detect Docker Desktop VHDX files across candidate directories without following symlinks.
pub fn detect_docker_desktop_in_dirs(
    candidate_roots: &[PathBuf],
    system_drive: &str,
) -> Option<HeavyStorageItem> {
    let known_rel_paths = [
        r"disk\docker_data.vhdx",
        r"data\ext4.vhdx",
        r"main\ext4.vhdx",
        r"ext4.vhdx",
        r"docker_data.vhdx",
    ];

    let mut seen_files: HashSet<String> = HashSet::new();
    let mut found_files: Vec<(String, u64)> = Vec::new();
    let mut primary_dir: Option<String> = None;

    let mut record_file = |file_path: &Path| {
        let norm = normalize_windows_path(&file_path.to_string_lossy());
        let key = norm.to_ascii_lowercase();
        if !seen_files.insert(key) {
            return;
        }
        if let Ok(meta) = symlink_meta_no_follow(file_path) {
            if !is_symlink_or_reparse(&meta) && meta.is_file() {
                found_files.push((norm, meta.len()));
            }
        }
    };

    for root in candidate_roots {
        let root_norm = normalize_windows_path(&root.to_string_lossy());
        let root_path = PathBuf::from(&root_norm);
        let Ok(root_meta) = symlink_meta_no_follow(&root_path) else {
            continue;
        };
        if is_symlink_or_reparse(&root_meta) {
            continue;
        }
        if root_meta.is_file() && root_norm.to_ascii_lowercase().ends_with(".vhdx") {
            record_file(&root_path);
            if primary_dir.is_none() {
                primary_dir = root_path
                    .parent()
                    .map(|p| normalize_windows_path(&p.to_string_lossy()));
            }
            continue;
        }
        if !root_meta.is_dir() {
            continue;
        }

        for rel in &known_rel_paths {
            let candidate = root_path.join(rel);
            if let Ok(meta) = symlink_meta_no_follow(&candidate) {
                if !is_symlink_or_reparse(&meta) && meta.is_file() {
                    record_file(&candidate);
                    if primary_dir.is_none() {
                        primary_dir = Some(root_norm.clone());
                    }
                }
            }
        }

        // Shallow scan (depth <= 2) for custom Docker Desktop subdir layouts.
        if let Ok(entries) = fs::read_dir(&root_path) {
            for entry in entries.flatten() {
                let p = entry.path();
                let Ok(meta) = symlink_meta_no_follow(&p) else {
                    continue;
                };
                if is_symlink_or_reparse(&meta) {
                    continue;
                }
                if meta.is_file()
                    && p.extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("vhdx"))
                {
                    record_file(&p);
                    if primary_dir.is_none() {
                        primary_dir = Some(root_norm.clone());
                    }
                } else if meta.is_dir() {
                    if let Ok(sub_entries) = fs::read_dir(&p) {
                        for sub in sub_entries.flatten() {
                            let sp = sub.path();
                            if sp
                                .extension()
                                .and_then(|e| e.to_str())
                                .is_some_and(|e| e.eq_ignore_ascii_case("vhdx"))
                            {
                                record_file(&sp);
                                if primary_dir.is_none() {
                                    primary_dir = Some(root_norm.clone());
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if found_files.is_empty() {
        return None;
    }

    found_files.sort_by_key(|a| std::cmp::Reverse(a.1));
    let total_bytes = found_files
        .iter()
        .fold(0u64, |acc, (_, sz)| acc.saturating_add(*sz));
    let primary_path = found_files[0].0.clone();
    let open_dir = Path::new(&primary_path)
        .parent()
        .map(|p| normalize_windows_path(&p.to_string_lossy()))
        .or(primary_dir)
        .unwrap_or_else(|| primary_path.clone());
    let any_on_sys = found_files
        .iter()
        .any(|(p, _)| is_on_system_drive(p, system_drive));
    let drive_letter = extract_drive_letter(&primary_path);

    Some(HeavyStorageItem {
        id: "docker-desktop".to_string(),
        name: format!("Docker Desktop 虚拟磁盘（{} 个镜像文件）", found_files.len()),
        category: HeavyStorageCategory::WslDocker,
        kind: HeavyStorageKind::DockerDesktop,
        path: primary_path,
        open_dir,
        drive_letter,
        on_system_drive: any_on_sys,
        size_bytes: total_bytes,
        detection_source: "Docker WSL 目录 / 内部发行版".to_string(),
        governance_mode: GovernanceMode::DockerSettings,
        risk_level: RiskLevel::SafeGuide,
        guide_title: "Docker Desktop 官方设置内安全迁移".to_string(),
        guide_steps: vec![
            "打开 Docker Desktop，点击右上角齿轮图标进入 Settings。".to_string(),
            "依次打开 Resources → Advanced → Disk image location。".to_string(),
            "点击 Browse 选择非系统盘（如 D:\\Docker\\wsl）作为新镜像目录，再点击 Apply & Restart。".to_string(),
            "等待 Docker Desktop 自动完成数据迁移与重启；如仅需瘦身可先在终端按需执行 docker system prune。".to_string(),
        ],
        warning_note: Some(
            "严禁直接移动 docker_data.vhdx / ext4.vhdx 或对 docker-desktop 内部发行版执行 wsl --unregister，以免容器与数据卷损坏。"
                .to_string(),
        ),
        can_prefill_migrator: false,
        wsl_plan: None,
    })
}

#[cfg(windows)]
fn read_wsl_distros_from_registry() -> Vec<WslDistroRecord> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, KEY_READ,
    };

    struct RegKeyGuard(HKEY);
    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }

    fn read_dword(hkey: HKEY, name: &str) -> Option<u32> {
        use windows_sys::Win32::System::Registry::{RegQueryValueExW, REG_DWORD};
        let wide: Vec<u16> = std::ffi::OsStr::new(name)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut value_type: u32 = 0;
        let mut data: u32 = 0;
        let mut byte_len: u32 = std::mem::size_of::<u32>() as u32;
        let status = unsafe {
            RegQueryValueExW(
                hkey,
                wide.as_ptr(),
                std::ptr::null_mut(),
                &mut value_type,
                (&mut data as *mut u32).cast::<u8>(),
                &mut byte_len,
            )
        };
        if status == ERROR_SUCCESS && value_type == REG_DWORD {
            Some(data)
        } else {
            None
        }
    }

    let root_path = r"Software\Microsoft\Windows\CurrentVersion\Lxss";
    let root_wide: Vec<u16> = std::ffi::OsStr::new(root_path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut root_key: HKEY = std::ptr::null_mut();
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            root_wide.as_ptr(),
            0,
            KEY_READ,
            &mut root_key,
        )
    };
    if status != ERROR_SUCCESS || root_key.is_null() {
        return Vec::new();
    }
    let _root_guard = RegKeyGuard(root_key);

    let mut records = Vec::new();
    let mut index: u32 = 0;
    loop {
        let mut name_buf = [0u16; 256];
        let mut name_len = name_buf.len() as u32;
        let enum_status = unsafe {
            RegEnumKeyExW(
                root_key,
                index,
                name_buf.as_mut_ptr(),
                &mut name_len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if enum_status == ERROR_NO_MORE_ITEMS {
            break;
        }
        index += 1;
        if enum_status != ERROR_SUCCESS {
            continue;
        }

        let sub_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        let full_sub = format!(r"{root_path}\{sub_name}");
        let sub_wide: Vec<u16> = std::ffi::OsStr::new(&full_sub)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut sub_key: HKEY = std::ptr::null_mut();
        let open_status = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                sub_wide.as_ptr(),
                0,
                KEY_READ,
                &mut sub_key,
            )
        };
        if open_status != ERROR_SUCCESS || sub_key.is_null() {
            continue;
        }
        let _sub_guard = RegKeyGuard(sub_key);

        let Some(distro_name) = super::read_hkcu_string(&full_sub, "DistributionName")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Some(base_path) = super::read_hkcu_string(&full_sub, "BasePath")
            .map(|s| normalize_windows_path(&s))
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let version = read_dword(sub_key, "Version").unwrap_or(1);

        records.push(WslDistroRecord {
            distro_name,
            version,
            base_path,
        });
    }

    records
}

#[cfg(windows)]
pub(crate) fn detect_wsl_and_docker(
    system_drive: &str,
    drives: &[StorageDriveFreeSpace],
) -> Vec<HeavyStorageItem> {
    let mut items = Vec::new();
    let mut docker_roots: Vec<PathBuf> = Vec::new();

    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        docker_roots.push(PathBuf::from(local_app_data).join("Docker").join("wsl"));
    }

    for rec in read_wsl_distros_from_registry() {
        if is_docker_internal_distro(&rec.distro_name) {
            docker_roots.push(PathBuf::from(&rec.base_path));
            continue;
        }
        let base = PathBuf::from(&rec.base_path);
        if symlink_meta_no_follow(&base).is_err() {
            continue;
        }

        let disk = resolve_wsl_disk_info(&base, rec.version);
        let on_sys = is_on_system_drive(&disk.disk_path, system_drive);
        let drive_letter = extract_drive_letter(&disk.disk_path);
        let open_dir = if disk.vhdx_path.is_some() {
            Path::new(&disk.disk_path)
                .parent()
                .map(|p| normalize_windows_path(&p.to_string_lossy()))
                .unwrap_or_else(|| rec.base_path.clone())
        } else {
            rec.base_path.clone()
        };

        let wsl_plan = if rec.version == 2 && on_sys {
            Some(build_wsl_migration_plan(
                &rec.distro_name,
                rec.version,
                disk.vhdx_path.clone(),
                disk.size_bytes,
                drives,
            ))
        } else {
            None
        };

        let (guide_title, guide_steps, risk_level) = if rec.version == 2 && on_sys {
            (
                "生成安全导出/导入命令清单（不自动执行 unregister）".to_string(),
                vec![
                    "先确认目标盘剩余空间至少为当前 ext4.vhdx 体积的 2 倍（导出包 + 导入镜像会同时短暂存在）。"
                        .to_string(),
                    "在下方展开并核对目标盘目录，一键复制命令到 PowerShell / 终端按顺序执行。"
                        .to_string(),
                    "迁移完成后启动发行版并按提示恢复默认用户，确认数据完整后再手动删除 .tar 备份。"
                        .to_string(),
                ],
                RiskLevel::Caution,
            )
        } else if rec.version == 2 {
            (
                "已位于非系统盘".to_string(),
                vec![
                    "当前 WSL2 虚拟磁盘已不在系统盘，无需紧急迁移。".to_string(),
                    "如需回收内部空闲空间，可在 WSL 内清理无用文件后按需压缩 VHDX。".to_string(),
                ],
                RiskLevel::SafeGuide,
            )
        } else {
            (
                "WSL1 发行版（rootfs 目录）".to_string(),
                vec![
                    "WSL1 直接使用 NTFS 目录存储 rootfs，建议先在终端执行 wsl --export / wsl --import 迁移至目标盘。"
                        .to_string(),
                    "切勿直接移动 BasePath 目录或手工删除文件，以免 Linux 扩展属性丢失。".to_string(),
                ],
                RiskLevel::Caution,
            )
        };

        items.push(HeavyStorageItem {
            id: format!("wsl-{}", sanitize_folder_slug(&rec.distro_name).to_ascii_lowercase()),
            name: format!("WSL{} · {}", rec.version, rec.distro_name),
            category: HeavyStorageCategory::WslDocker,
            kind: HeavyStorageKind::WslDistro,
            path: disk.disk_path,
            open_dir,
            drive_letter,
            on_system_drive: on_sys,
            size_bytes: disk.size_bytes,
            detection_source: "Win32 Registry (Lxss)".to_string(),
            governance_mode: if wsl_plan.is_some() {
                GovernanceMode::WslExportImport
            } else {
                GovernanceMode::OfficialInApp
            },
            risk_level,
            guide_title,
            guide_steps,
            warning_note: Some(
                "RepoSlim 仅生成只读核验与可复制命令清单，绝不代执行破坏性的 wsl --unregister 或直接搬运 ext4.vhdx。"
                    .to_string(),
            ),
            can_prefill_migrator: false,
            wsl_plan,
        });
    }

    if let Some(docker_item) = detect_docker_desktop_in_dirs(&docker_roots, system_drive) {
        items.push(docker_item);
    }

    items
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_wsl_base_path_extended_prefix() {
        let raw = r"\\?\C:\Users\Alice\AppData\Local\Packages\Ubuntu\LocalState\";
        assert_eq!(
            normalize_windows_path(raw),
            r"C:\Users\Alice\AppData\Local\Packages\Ubuntu\LocalState"
        );
        assert!(is_on_system_drive(raw, "C:"));
        assert!(!is_on_system_drive(r"\\?\D:\WSL\Ubuntu", "C:"));
    }

    #[test]
    fn test_resolve_wsl2_ext4_vhdx_and_wsl1_rootfs() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let wsl2_dir = tmp.path().join("ubuntu22");
        fs::create_dir_all(&wsl2_dir).unwrap();
        let vhdx = wsl2_dir.join("ext4.vhdx");
        fs::write(&vhdx, vec![0u8; 4096]).unwrap();

        let res2 = resolve_wsl_disk_info(&wsl2_dir, 2);
        assert!(res2.vhdx_path.is_some());
        assert_eq!(res2.size_bytes, 4096);

        let wsl1_dir = tmp.path().join("debian1");
        let rootfs = wsl1_dir.join("rootfs");
        fs::create_dir_all(&rootfs).unwrap();
        fs::write(rootfs.join("init"), vec![1u8; 1500]).unwrap();

        let res1 = resolve_wsl_disk_info(&wsl1_dir, 1);
        assert!(res1.vhdx_path.is_none());
        assert_eq!(res1.size_bytes, 1500);
    }

    #[test]
    fn test_evaluate_migration_space_warnings() {
        let small_drive = StorageDriveFreeSpace {
            drive: "D:".to_string(),
            is_system_drive: false,
            free_bytes: 15 * 1024 * 1024 * 1024,
            total_bytes: 100 * 1024 * 1024 * 1024,
        };
        let big_drive = StorageDriveFreeSpace {
            drive: "E:".to_string(),
            is_system_drive: false,
            free_bytes: 30 * 1024 * 1024 * 1024,
            total_bytes: 200 * 1024 * 1024 * 1024,
        };
        let vhdx = 10 * 1024 * 1024 * 1024;

        let (req_small, warn_small) = evaluate_migration_space(vhdx, Some(&small_drive));
        assert_eq!(req_small, 2 * vhdx);
        assert!(warn_small.unwrap().contains("不足"));

        let (req_big, warn_big) = evaluate_migration_space(vhdx, Some(&big_drive));
        assert_eq!(req_big, 2 * vhdx);
        assert!(warn_big.is_none());

        let (_, warn_none) = evaluate_migration_space(vhdx, None);
        assert!(warn_none.unwrap().contains("未检测到"));
    }

    #[test]
    fn test_wsl_migration_command_escaping() {
        assert_eq!(quote_wsl_arg("Ubuntu-22.04"), "Ubuntu-22.04");
        assert_eq!(quote_wsl_arg(r"D:\WSL\My Distro\"), r#""D:\WSL\My Distro""#);
        assert_eq!(quote_wsl_arg("dev$box\r\n--bad"), r#""dev`$box--bad""#);
        assert_eq!(quote_wsl_arg("Ubuntu (Work)"), r#""Ubuntu (Work)""#);

        let drives = vec![StorageDriveFreeSpace {
            drive: "D:".to_string(),
            is_system_drive: false,
            free_bytes: 100 * 1024 * 1024 * 1024,
            total_bytes: 500 * 1024 * 1024 * 1024,
        }];
        let plan = build_wsl_migration_plan("Ubuntu (Work)", 2, None, 1024, &drives);
        assert_eq!(plan.commands[0], "wsl --shutdown");
        assert!(plan.commands[1].starts_with(r#"wsl --export "Ubuntu (Work)" "#));
        assert_eq!(plan.commands[2], r#"wsl --unregister "Ubuntu (Work)""#);
        assert!(plan.commands[3].contains("--version 2"));
    }

    #[test]
    fn test_docker_desktop_vhdx_detection_in_tempdir() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let docker_root = tmp.path().join("Docker").join("wsl");
        fs::create_dir_all(docker_root.join("disk")).unwrap();
        fs::create_dir_all(docker_root.join("data")).unwrap();
        fs::write(docker_root.join("disk").join("docker_data.vhdx"), vec![1u8; 2048]).unwrap();
        fs::write(docker_root.join("data").join("ext4.vhdx"), vec![2u8; 1024]).unwrap();

        let item = detect_docker_desktop_in_dirs(&[docker_root], "C:").expect("docker detected");
        assert_eq!(item.kind, HeavyStorageKind::DockerDesktop);
        assert_eq!(item.size_bytes, 3072);
        assert!(!item.can_prefill_migrator);
        assert!(item
            .guide_steps
            .iter()
            .any(|s| s.contains("Disk image location")));
    }
}
