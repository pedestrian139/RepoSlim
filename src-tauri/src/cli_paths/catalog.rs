//! Built-in catalog of 17 CLI download & cache path tools, zero-subprocess local detection,
//! override conflict diagnostics, and NTFS junction/symlink-migrated recognition.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::cli_paths::config_files;
use crate::cli_paths::env_win;
use crate::cli_paths::ledger::CliPathsLedger;
use crate::cli_paths::{
    CliCarrierKind, CliEffectiveTiming, CliKeyCurrentState, CliToolGroup, CliToolStatus,
    CliToolStatusItem, CliValueSource,
};
use crate::rules::path_norm::{has_reparse_ancestor, is_symlink_or_reparse};
use crate::rules::to_fs_path;

/// Key definition within a tool specification.
#[derive(Debug, Clone, Copy)]
pub enum ToolKeyKind {
    EnvVar { name: &'static str },
    IniKey { key: &'static str },
    WingetJson { section: &'static str, field: &'static str },
    MavenXml { tag: &'static str },
}

#[derive(Debug, Clone, Copy)]
pub struct ToolKeySpec {
    pub id: &'static str,
    pub label: &'static str,
    pub display_key: &'static str,
    pub kind: ToolKeyKind,
    pub target_subdir: &'static str,
    pub optional_flag: Option<&'static str>,
}

#[derive(Debug, Clone, Copy)]
pub struct ToolSpec {
    pub id: &'static str,
    pub name: &'static str,
    pub group: CliToolGroup,
    pub carrier_kind: CliCarrierKind,
    pub effective_timing: CliEffectiveTiming,
    pub exe_names: &'static [&'static str],
    pub keys: &'static [ToolKeySpec],
    pub override_env_vars: &'static [&'static str],
    pub updates_cargo_path: bool,
    pub base_notes: &'static [&'static str],
    pub risk_note: Option<&'static str>,
}

pub const TOOL_SPECS: &[ToolSpec] = &[
    // A. Safe pure-cache group (default checked when detected & on system drive)
    ToolSpec {
        id: "npm_cache",
        name: "npm / npx",
        group: CliToolGroup::SafeCache,
        carrier_kind: CliCarrierKind::IniFile,
        effective_timing: CliEffectiveTiming::ImmediateConfigFile,
        exe_names: &["npm.cmd", "npm.exe", "npm", "npx.cmd", "npx"],
        keys: &[ToolKeySpec {
            id: "cache",
            label: "npm 缓存目录",
            display_key: "cache",
            kind: ToolKeyKind::IniKey { key: "cache" },
            target_subdir: "npm-cache",
            optional_flag: None,
        }],
        override_env_vars: &["NPM_CONFIG_CACHE"],
        updates_cargo_path: false,
        base_notes: &["仅修改 ~/.npmrc 的 cache=，绝不改动 prefix=，避免与 nvm-windows/fnm/volta 冲突。"],
        risk_note: None,
    },
    ToolSpec {
        id: "winget",
        name: "WinGet 下载与便携目录",
        group: CliToolGroup::SafeCache,
        carrier_kind: CliCarrierKind::JsoncFile,
        effective_timing: CliEffectiveTiming::ImmediateConfigFile,
        exe_names: &["winget.exe"],
        keys: &[
            ToolKeySpec {
                id: "downloadBehavior.defaultDownloadDirectory",
                label: "默认下载目录",
                display_key: "downloadBehavior.defaultDownloadDirectory",
                kind: ToolKeyKind::WingetJson {
                    section: "downloadBehavior",
                    field: "defaultDownloadDirectory",
                },
                target_subdir: r"winget\downloads",
                optional_flag: None,
            },
            ToolKeySpec {
                id: "installBehavior.portablePackageUserRoot",
                label: "便携包用户根目录",
                display_key: "installBehavior.portablePackageUserRoot",
                kind: ToolKeyKind::WingetJson {
                    section: "installBehavior",
                    field: "portablePackageUserRoot",
                },
                target_subdir: r"winget\portable",
                optional_flag: None,
            },
            ToolKeySpec {
                id: "installBehavior.defaultInstallRoot",
                label: "默认安装根目录（可选）",
                display_key: "installBehavior.defaultInstallRoot",
                kind: ToolKeyKind::WingetJson {
                    section: "installBehavior",
                    field: "defaultInstallRoot",
                },
                target_subdir: r"winget\apps",
                optional_flag: Some("includeInstallRoot"),
            },
        ],
        override_env_vars: &[],
        updates_cargo_path: false,
        base_notes: &[
            "winget install 临时解包目录仍走 %TEMP%\\WinGet，不篡改全局 TEMP，残留可去「一键清理」处理。",
            "可选「默认安装根目录」仅对支持自定义安装路径的安装器生效。",
        ],
        risk_note: None,
    },
    ToolSpec {
        id: "pnpm",
        name: "pnpm",
        group: CliToolGroup::SafeCache,
        carrier_kind: CliCarrierKind::IniFile,
        effective_timing: CliEffectiveTiming::ImmediateConfigFile,
        exe_names: &["pnpm.cmd", "pnpm.exe", "pnpm"],
        keys: &[ToolKeySpec {
            id: "store-dir",
            label: "pnpm 全局 store 目录",
            display_key: "store-dir",
            kind: ToolKeyKind::IniKey { key: "store-dir" },
            target_subdir: "pnpm-store",
            optional_flag: None,
        }],
        override_env_vars: &["npm_config_store_dir"],
        updates_cargo_path: false,
        base_notes: &["store-dir 与项目代码同盘可保留硬链接性能与零额外拷贝优势。"],
        risk_note: None,
    },
    ToolSpec {
        id: "yarn",
        name: "Yarn",
        group: CliToolGroup::SafeCache,
        carrier_kind: CliCarrierKind::EnvVar,
        effective_timing: CliEffectiveTiming::RestartTerminal,
        exe_names: &["yarn.cmd", "yarn.exe", "yarn"],
        keys: &[
            ToolKeySpec {
                id: "YARN_CACHE_FOLDER",
                label: "Yarn v1 缓存目录",
                display_key: "YARN_CACHE_FOLDER",
                kind: ToolKeyKind::EnvVar {
                    name: "YARN_CACHE_FOLDER",
                },
                target_subdir: r"yarn\cache",
                optional_flag: None,
            },
            ToolKeySpec {
                id: "YARN_GLOBAL_FOLDER",
                label: "Yarn v2+/Berry 全局目录",
                display_key: "YARN_GLOBAL_FOLDER",
                kind: ToolKeyKind::EnvVar {
                    name: "YARN_GLOBAL_FOLDER",
                },
                target_subdir: r"yarn\global",
                optional_flag: None,
            },
        ],
        override_env_vars: &[],
        updates_cargo_path: false,
        base_notes: &["cache 与 global 两个目录已自动分离，兼容 Yarn v1 与 v2+/Berry，避免结构冲突。"],
        risk_note: None,
    },
    ToolSpec {
        id: "pip",
        name: "pip",
        group: CliToolGroup::SafeCache,
        carrier_kind: CliCarrierKind::EnvVar,
        effective_timing: CliEffectiveTiming::RestartTerminal,
        exe_names: &["pip.exe", "pip3.exe", "pip", "pip3"],
        keys: &[ToolKeySpec {
            id: "PIP_CACHE_DIR",
            label: "pip 下载缓存",
            display_key: "PIP_CACHE_DIR",
            kind: ToolKeyKind::EnvVar {
                name: "PIP_CACHE_DIR",
            },
            target_subdir: "pip",
            optional_flag: None,
        }],
        override_env_vars: &[],
        updates_cargo_path: false,
        base_notes: &[],
        risk_note: None,
    },
    ToolSpec {
        id: "uv",
        name: "uv",
        group: CliToolGroup::SafeCache,
        carrier_kind: CliCarrierKind::EnvVar,
        effective_timing: CliEffectiveTiming::RestartTerminal,
        exe_names: &["uv.exe", "uv"],
        keys: &[ToolKeySpec {
            id: "UV_CACHE_DIR",
            label: "uv 包缓存目录",
            display_key: "UV_CACHE_DIR",
            kind: ToolKeyKind::EnvVar {
                name: "UV_CACHE_DIR",
            },
            target_subdir: "uv",
            optional_flag: None,
        }],
        override_env_vars: &[],
        updates_cargo_path: false,
        base_notes: &["仅改动 UV_CACHE_DIR，绝不改动 UV_PYTHON_INSTALL_DIR 以免破坏已有 .venv；跨盘会退化硬链接。"],
        risk_note: None,
    },
    ToolSpec {
        id: "go",
        name: "Go",
        group: CliToolGroup::SafeCache,
        carrier_kind: CliCarrierKind::EnvVar,
        effective_timing: CliEffectiveTiming::RestartTerminal,
        exe_names: &["go.exe", "go"],
        keys: &[
            ToolKeySpec {
                id: "GOMODCACHE",
                label: "Go 模块缓存",
                display_key: "GOMODCACHE",
                kind: ToolKeyKind::EnvVar { name: "GOMODCACHE" },
                target_subdir: r"go\pkg\mod",
                optional_flag: None,
            },
            ToolKeySpec {
                id: "GOCACHE",
                label: "Go 构建缓存",
                display_key: "GOCACHE",
                kind: ToolKeyKind::EnvVar { name: "GOCACHE" },
                target_subdir: r"go\build-cache",
                optional_flag: None,
            },
        ],
        override_env_vars: &[],
        updates_cargo_path: false,
        base_notes: &["不改动 GOPATH；后续若执行 go env -w 修改这两项，会被系统环境变量覆盖。"],
        risk_note: None,
    },
    ToolSpec {
        id: "nuget",
        name: "NuGet",
        group: CliToolGroup::SafeCache,
        carrier_kind: CliCarrierKind::EnvVar,
        effective_timing: CliEffectiveTiming::RestartTerminal,
        exe_names: &["dotnet.exe", "nuget.exe", "dotnet"],
        keys: &[ToolKeySpec {
            id: "NUGET_PACKAGES",
            label: "NuGet 全局包目录",
            display_key: "NUGET_PACKAGES",
            kind: ToolKeyKind::EnvVar {
                name: "NUGET_PACKAGES",
            },
            target_subdir: "nuget",
            optional_flag: None,
        }],
        override_env_vars: &[],
        updates_cargo_path: false,
        base_notes: &[],
        risk_note: None,
    },
    ToolSpec {
        id: "huggingface",
        name: "Hugging Face",
        group: CliToolGroup::SafeCache,
        carrier_kind: CliCarrierKind::EnvVar,
        effective_timing: CliEffectiveTiming::RestartTerminal,
        exe_names: &["huggingface-cli.exe", "hf.exe"],
        keys: &[ToolKeySpec {
            id: "HF_HOME",
            label: "HF 模型与缓存根目录",
            display_key: "HF_HOME",
            kind: ToolKeyKind::EnvVar { name: "HF_HOME" },
            target_subdir: "huggingface",
            optional_flag: None,
        }],
        override_env_vars: &["HUGGINGFACE_HUB_CACHE", "TRANSFORMERS_CACHE"],
        updates_cargo_path: false,
        base_notes: &[],
        risk_note: None,
    },
    ToolSpec {
        id: "conda",
        name: "Conda / Mamba",
        group: CliToolGroup::SafeCache,
        carrier_kind: CliCarrierKind::EnvVar,
        effective_timing: CliEffectiveTiming::RestartTerminal,
        exe_names: &["conda.exe", "conda.bat", "mamba.exe", "micromamba.exe", "conda", "mamba"],
        keys: &[ToolKeySpec {
            id: "CONDA_PKGS_DIRS",
            label: "Conda 包下载缓存目录",
            display_key: "CONDA_PKGS_DIRS",
            kind: ToolKeyKind::EnvVar {
                name: "CONDA_PKGS_DIRS",
            },
            target_subdir: r"conda\pkgs",
            optional_flag: None,
        }],
        override_env_vars: &[],
        updates_cargo_path: false,
        base_notes: &["仅改道包下载缓存目录 CONDA_PKGS_DIRS，绝不改动已有 conda 环境目录（envs）。"],
        risk_note: None,
    },
    ToolSpec {
        id: "flutter_pub",
        name: "Flutter / Dart Pub",
        group: CliToolGroup::SafeCache,
        carrier_kind: CliCarrierKind::EnvVar,
        effective_timing: CliEffectiveTiming::RestartTerminal,
        exe_names: &["flutter.bat", "flutter.exe", "dart.exe", "dart.bat", "flutter", "dart"],
        keys: &[ToolKeySpec {
            id: "PUB_CACHE",
            label: "Pub 依赖包缓存目录",
            display_key: "PUB_CACHE",
            kind: ToolKeyKind::EnvVar { name: "PUB_CACHE" },
            target_subdir: "pub-cache",
            optional_flag: None,
        }],
        override_env_vars: &[],
        updates_cargo_path: false,
        base_notes: &["修改 PUB_CACHE 后，Flutter 与 Dart 均会统一将 pub 依赖缓存写入新目录。"],
        risk_note: None,
    },
    ToolSpec {
        id: "bun",
        name: "Bun",
        group: CliToolGroup::SafeCache,
        carrier_kind: CliCarrierKind::EnvVar,
        effective_timing: CliEffectiveTiming::RestartTerminal,
        exe_names: &["bun.exe", "bunx.exe", "bun", "bunx"],
        keys: &[ToolKeySpec {
            id: "BUN_INSTALL_CACHE_DIR",
            label: "Bun 包缓存目录",
            display_key: "BUN_INSTALL_CACHE_DIR",
            kind: ToolKeyKind::EnvVar {
                name: "BUN_INSTALL_CACHE_DIR",
            },
            target_subdir: r"bun\cache",
            optional_flag: None,
        }],
        override_env_vars: &[],
        updates_cargo_path: false,
        base_notes: &["仅改道 BUN_INSTALL_CACHE_DIR 包缓存，不改动 BUN_INSTALL 二进制安装目录。"],
        risk_note: None,
    },
    // B. Advanced / stateful group (default unchecked, explicit side-effect notes)
    ToolSpec {
        id: "cargo_rustup",
        name: "Cargo / Rustup",
        group: CliToolGroup::AdvancedStateful,
        carrier_kind: CliCarrierKind::EnvVar,
        effective_timing: CliEffectiveTiming::RestartTerminal,
        exe_names: &["cargo.exe", "rustup.exe", "rustc.exe", "cargo", "rustup"],
        keys: &[
            ToolKeySpec {
                id: "CARGO_HOME",
                label: "Cargo 主目录",
                display_key: "CARGO_HOME",
                kind: ToolKeyKind::EnvVar { name: "CARGO_HOME" },
                target_subdir: "cargo",
                optional_flag: None,
            },
            ToolKeySpec {
                id: "RUSTUP_HOME",
                label: "Rustup 工具链目录",
                display_key: "RUSTUP_HOME",
                kind: ToolKeyKind::EnvVar { name: "RUSTUP_HOME" },
                target_subdir: "rustup",
                optional_flag: None,
            },
        ],
        override_env_vars: &[],
        updates_cargo_path: true,
        base_notes: &["改道时会自动将 <新 CARGO_HOME>\\bin 具体绝对路径同步进用户 PATH（不写入 %CARGO_HOME% 占位符）。"],
        risk_note: Some("包含已安装工具链与二进制文件；已有工具链时直接改变量会导致新终端找不到旧工具链。"),
    },
    ToolSpec {
        id: "gradle",
        name: "Gradle",
        group: CliToolGroup::AdvancedStateful,
        carrier_kind: CliCarrierKind::EnvVar,
        effective_timing: CliEffectiveTiming::RestartTerminal,
        exe_names: &["gradle.bat", "gradle.exe", "gradle"],
        keys: &[ToolKeySpec {
            id: "GRADLE_USER_HOME",
            label: "Gradle 用户主目录",
            display_key: "GRADLE_USER_HOME",
            kind: ToolKeyKind::EnvVar {
                name: "GRADLE_USER_HOME",
            },
            target_subdir: "gradle",
            optional_flag: None,
        }],
        override_env_vars: &[],
        updates_cargo_path: false,
        base_notes: &[],
        risk_note: Some("原 ~/.gradle/gradle.properties 需手动拷入新目录，修改后需重启 Gradle Daemon。"),
    },
    ToolSpec {
        id: "ollama",
        name: "Ollama",
        group: CliToolGroup::AdvancedStateful,
        carrier_kind: CliCarrierKind::EnvVar,
        effective_timing: CliEffectiveTiming::RestartAppService,
        exe_names: &["ollama.exe", "ollama"],
        keys: &[ToolKeySpec {
            id: "OLLAMA_MODELS",
            label: "Ollama 模型存储目录",
            display_key: "OLLAMA_MODELS",
            kind: ToolKeyKind::EnvVar {
                name: "OLLAMA_MODELS",
            },
            target_subdir: "ollama",
            optional_flag: None,
        }],
        override_env_vars: &[],
        updates_cargo_path: false,
        base_notes: &[],
        risk_note: Some("已有模型不会自动搬移，修改后需重启 Ollama 后台托盘服务才会生效。"),
    },
    ToolSpec {
        id: "maven",
        name: "Maven",
        group: CliToolGroup::AdvancedStateful,
        carrier_kind: CliCarrierKind::XmlFile,
        effective_timing: CliEffectiveTiming::ImmediateConfigFile,
        exe_names: &["mvn.cmd", "mvn.bat", "mvn.exe", "mvn"],
        keys: &[ToolKeySpec {
            id: "localRepository",
            label: "Maven 本地仓库目录",
            display_key: "<localRepository>",
            kind: ToolKeyKind::MavenXml {
                tag: "localRepository",
            },
            target_subdir: r"maven\repository",
            optional_flag: None,
        }],
        override_env_vars: &[],
        updates_cargo_path: false,
        base_notes: &["不改动 M2_HOME；仅无损读写 ~/.m2/settings.xml 的 <localRepository>，完整保留 <mirrors>/<proxies>/<servers> 及注释。"],
        risk_note: Some("已有本地构件不会自动搬移，切换后首次构建可能重新拉取依赖，且 IDE 若手动覆盖过仓库路径需同步检查。"),
    },
    ToolSpec {
        id: "android_avd",
        name: "Android AVD / 缓存",
        group: CliToolGroup::AdvancedStateful,
        carrier_kind: CliCarrierKind::EnvVar,
        effective_timing: CliEffectiveTiming::RestartTerminal,
        exe_names: &["emulator.exe", "adb.exe", "avdmanager.bat", "emulator", "adb"],
        keys: &[ToolKeySpec {
            id: "ANDROID_AVD_HOME",
            label: "Android 模拟器镜像目录",
            display_key: "ANDROID_AVD_HOME",
            kind: ToolKeyKind::EnvVar {
                name: "ANDROID_AVD_HOME",
            },
            target_subdir: r"android\avd",
            optional_flag: None,
        }],
        override_env_vars: &[],
        updates_cargo_path: false,
        base_notes: &["专门改道体积极大的模拟器镜像目录 ANDROID_AVD_HOME，绝不强制修改 ANDROID_HOME 以免破坏现有 Gradle / Android Studio 配置。"],
        risk_note: Some("已有旧 AVD 虚拟设备（含 .ini 与 .avd）需手动迁移或重建，修改后需重启 Android Studio / 终端才会生效。"),
    },
];

pub fn find_tool_spec(tool_id: &str) -> Option<&'static ToolSpec> {
    TOOL_SPECS.iter().find(|s| s.id == tool_id)
}

pub fn system_drive_letter() -> String {
    #[cfg(windows)]
    {
        std::env::var("SystemDrive")
            .ok()
            .and_then(|s| s.trim().chars().next())
            .filter(|c| c.is_ascii_alphabetic())
            .map(|c| c.to_ascii_uppercase().to_string())
            .unwrap_or_else(|| "C".to_string())
    }
    #[cfg(not(windows))]
    {
        "C".to_string()
    }
}

pub fn extract_drive_letter(path: &str) -> Option<char> {
    let trimmed = path.trim().strip_prefix(r"\\?\").unwrap_or(path.trim());
    let b = trimmed.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        Some((b[0] as char).to_ascii_uppercase())
    } else {
        None
    }
}

pub fn is_on_system_drive(path: &str, sys_drive: &str) -> bool {
    let Some(sys_ch) = sys_drive.chars().next().map(|c| c.to_ascii_uppercase()) else {
        return false;
    };
    extract_drive_letter(path) == Some(sys_ch)
}

pub fn resolve_user_home() -> PathBuf {
    crate::rules::user_home_dir().unwrap_or_else(|| PathBuf::from(r"C:\Users\Default"))
}

pub fn resolve_local_app_data(home: &Path) -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join("AppData").join("Local"))
}

/// Resolves the carrier config file path for file-backed tools.
pub fn resolve_config_file_path(spec: &ToolSpec, home: &Path, local_app_data: &Path) -> Option<PathBuf> {
    match spec.id {
        "npm_cache" => Some(home.join(".npmrc")),
        "pnpm" => {
            if let Some(xdg) = env_win::read_persistent_env("XDG_CONFIG_HOME") {
                Some(PathBuf::from(xdg.value).join("pnpm").join("rc"))
            } else {
                Some(local_app_data.join("pnpm").join("config").join("rc"))
            }
        }
        "winget" => {
            let store_state_dir = local_app_data
                .join("Packages")
                .join("Microsoft.DesktopAppInstaller_8wekyb3d8bbwe")
                .join("LocalState");
            if store_state_dir.is_dir() {
                Some(store_state_dir.join("settings.json"))
            } else {
                Some(
                    local_app_data
                        .join("Microsoft")
                        .join("WinGet")
                        .join("Settings")
                        .join("settings.json"),
                )
            }
        }
        "maven" => Some(home.join(".m2").join("settings.xml")),
        _ => None,
    }
}

/// Returns the default directory for a specific tool key when neither user config nor env var sets it.
pub fn default_path_for_key(
    tool_id: &str,
    key_id: &str,
    home: &Path,
    local_app_data: &Path,
) -> Option<PathBuf> {
    let p = match (tool_id, key_id) {
        ("npm_cache", "cache") => local_app_data.join("npm-cache"),
        ("winget", "downloadBehavior.defaultDownloadDirectory") => {
            home.join("Downloads")
        }
        ("winget", "installBehavior.portablePackageUserRoot") => {
            local_app_data.join("Microsoft").join("WinGet").join("Packages")
        }
        ("winget", "installBehavior.defaultInstallRoot") => {
            local_app_data.join("Programs")
        }
        ("pnpm", "store-dir") => local_app_data.join("pnpm").join("store"),
        ("yarn", "YARN_CACHE_FOLDER") => local_app_data.join("Yarn").join("Cache"),
        ("yarn", "YARN_GLOBAL_FOLDER") => local_app_data.join("Yarn").join("Data").join("global"),
        ("pip", "PIP_CACHE_DIR") => local_app_data.join("pip").join("Cache"),
        ("uv", "UV_CACHE_DIR") => local_app_data.join("uv").join("cache"),
        ("go", "GOMODCACHE") => home.join("go").join("pkg").join("mod"),
        ("go", "GOCACHE") => local_app_data.join("go-build"),
        ("nuget", "NUGET_PACKAGES") => home.join(".nuget").join("packages"),
        ("huggingface", "HF_HOME") => home.join(".cache").join("huggingface"),
        ("cargo_rustup", "CARGO_HOME") => home.join(".cargo"),
        ("cargo_rustup", "RUSTUP_HOME") => home.join(".rustup"),
        ("gradle", "GRADLE_USER_HOME") => home.join(".gradle"),
        ("ollama", "OLLAMA_MODELS") => home.join(".ollama").join("models"),
        ("conda", "CONDA_PKGS_DIRS") => home.join(".conda").join("pkgs"),
        ("flutter_pub", "PUB_CACHE") => local_app_data.join("Pub").join("Cache"),
        ("bun", "BUN_INSTALL_CACHE_DIR") => home.join(".bun").join("install").join("cache"),
        ("maven", "localRepository") => home.join(".m2").join("repository"),
        ("android_avd", "ANDROID_AVD_HOME") => home.join(".android").join("avd"),
        _ => return None,
    };
    Some(p)
}

/// Checks whether a directory exists and contains at least one entry without following symlinks.
fn dir_has_entries(path: &Path) -> bool {
    let fs_path = to_fs_path(path);
    match fs::read_dir(&fs_path) {
        Ok(mut rd) => rd.next().is_some(),
        Err(_) => false,
    }
}

/// Returns true if `path` itself or any existing ancestor is a symlink / NTFS junction / reparse point.
/// Fails closed (returns `true`) if inspecting the path chain fails with a non-NotFound I/O error.
pub fn is_junction_or_reparse_path(path: &Path) -> bool {
    let fs_path = to_fs_path(path);
    match fs::symlink_metadata(&fs_path) {
        Ok(meta) if is_symlink_or_reparse(&meta) => return true,
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return true,
    }
    has_reparse_ancestor(path).unwrap_or(true)
}

/// Scans `PATH` directories in-process (zero external commands) to build a lowercase executable set.
pub fn collect_path_executables() -> HashSet<String> {
    let mut found = HashSet::new();
    let Some(path_os) = std::env::var_os("PATH") else {
        return found;
    };
    for dir in std::env::split_paths(&path_os) {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let name = entry.file_name();
            if let Some(s) = name.to_str() {
                found.insert(s.to_ascii_lowercase());
            }
        }
    }
    found
}

/// Reads the current effective value and source for a single key specification.
pub fn read_key_state(
    spec: &ToolSpec,
    key_spec: &ToolKeySpec,
    config_path: Option<&Path>,
    winget_map: Option<&serde_json::Map<String, serde_json::Value>>,
    home: &Path,
    local_app_data: &Path,
) -> (Option<String>, CliValueSource, Option<String>) {
    read_key_state_with(
        spec,
        key_spec,
        config_path,
        winget_map,
        home,
        local_app_data,
        env_win::read_persistent_env,
    )
}

/// Injectable variant of [`read_key_state`] that resolves environment variables strictly from the
/// supplied persistent-registry lookup closure (never from process `std::env::var`).
pub fn read_key_state_with<F>(
    spec: &ToolSpec,
    key_spec: &ToolKeySpec,
    config_path: Option<&Path>,
    winget_map: Option<&serde_json::Map<String, serde_json::Value>>,
    home: &Path,
    local_app_data: &Path,
    mut lookup_persistent_env: F,
) -> (Option<String>, CliValueSource, Option<String>)
where
    F: FnMut(&str) -> Option<env_win::PersistentEnvValue>,
{
    let default_path = default_path_for_key(spec.id, key_spec.id, home, local_app_data)
        .map(|p| p.to_string_lossy().to_string());

    let (raw_val, source) = match key_spec.kind {
        ToolKeyKind::EnvVar { name } => match lookup_persistent_env(name) {
            Some(found) => {
                let src = match found.source {
                    env_win::PersistentEnvSource::Hkcu => CliValueSource::Hkcu,
                    env_win::PersistentEnvSource::Hklm => CliValueSource::Hklm,
                };
                (Some(found.value), src)
            }
            None => (default_path.clone(), CliValueSource::Default),
        },
        ToolKeyKind::IniKey { key } => {
            let from_file = config_path
                .and_then(|p| config_files::read_ini_key(p, key).ok())
                .flatten();
            if from_file.is_some() {
                (from_file, CliValueSource::ConfigFile)
            } else {
                (default_path.clone(), CliValueSource::Default)
            }
        }
        ToolKeyKind::WingetJson { section, field } => {
            let from_json =
                winget_map.and_then(|m| config_files::read_winget_nested_string(m, section, field));
            if from_json.is_some() {
                (from_json, CliValueSource::ConfigFile)
            } else {
                (default_path.clone(), CliValueSource::Default)
            }
        }
        ToolKeyKind::MavenXml { .. } => {
            let from_xml = config_path
                .and_then(|p| config_files::read_maven_local_repository(p).ok())
                .flatten();
            if from_xml.is_some() {
                (from_xml, CliValueSource::ConfigFile)
            } else {
                (default_path.clone(), CliValueSource::Default)
            }
        }
    };

    (raw_val, source, default_path)
}

/// Collects override conflict warnings strictly from persistent Windows registry env vars (HKCU -> HKLM).
pub fn collect_override_env_warnings(spec: &ToolSpec) -> Vec<String> {
    collect_override_env_warnings_with(spec, env_win::read_persistent_env)
}

/// Injectable variant of [`collect_override_env_warnings`] for deterministic unit testing.
pub fn collect_override_env_warnings_with<F>(spec: &ToolSpec, mut lookup_persistent_env: F) -> Vec<String>
where
    F: FnMut(&str) -> Option<env_win::PersistentEnvValue>,
{
    let mut warnings = Vec::new();
    for &env_name in spec.override_env_vars {
        if let Some(found) = lookup_persistent_env(env_name) {
            let source_label = found.source.label_cn();
            warnings.push(format!(
                "检测到持久化{source_label} {env_name}={}，其优先级高于当前配置，改道后如未生效请检查该变量。",
                found.value
            ));
        }
    }
    warnings
}

/// Evaluates the live status of all 17 catalog tools without recursively measuring directory sizes.
pub fn scan_all_tools(ledger: &CliPathsLedger) -> Vec<CliToolStatusItem> {
    let home = resolve_user_home();
    let local_app_data = resolve_local_app_data(&home);
    let sys_drive = system_drive_letter();
    let path_exes = collect_path_executables();

    TOOL_SPECS
        .iter()
        .map(|spec| {
            let config_path = resolve_config_file_path(spec, &home, &local_app_data);
            let mut warnings: Vec<String> = Vec::new();
            let winget_map = if spec.carrier_kind == CliCarrierKind::JsoncFile {
                match config_path.as_deref().map(config_files::read_winget_settings) {
                    Some(Ok(m)) => m,
                    Some(Err(err)) => {
                        warnings.push(err);
                        None
                    }
                    None => None,
                }
            } else {
                None
            };
            if spec.carrier_kind == CliCarrierKind::XmlFile {
                if let Some(Err(err)) = config_path
                    .as_deref()
                    .map(config_files::read_maven_local_repository)
                {
                    warnings.push(err);
                }
            }

            let mut key_states: Vec<CliKeyCurrentState> = Vec::with_capacity(spec.keys.len());
            let mut any_non_default_configured = false;
            let mut any_default_dir_exists = false;
            let mut any_effective_on_sys_drive = false;
            let mut any_junction_migrated = false;
            let mut all_required_off_sys_drive = true;
            let mut primary_effective_path: Option<String> = None;
            let mut primary_source = CliValueSource::Default;
            let mut old_default_path: Option<String> = None;
            let mut old_default_exists = false;

            for key_spec in spec.keys {
                let (effective_val, source, default_path) = read_key_state(
                    spec,
                    key_spec,
                    config_path.as_deref(),
                    winget_map.as_ref(),
                    &home,
                    &local_app_data,
                );

                if source != CliValueSource::Default {
                    any_non_default_configured = true;
                }

                let is_optional = key_spec.optional_flag.is_some();
                let default_exists = default_path
                    .as_deref()
                    .map(|p| Path::new(p).exists())
                    .unwrap_or(false);
                if default_exists {
                    any_default_dir_exists = true;
                }

                if primary_effective_path.is_none() && !is_optional {
                    primary_effective_path = effective_val.clone();
                    primary_source = source;
                }

                let mut is_junction = false;
                if let Some(ref eff) = effective_val {
                    if !is_optional && is_on_system_drive(eff, &sys_drive) {
                        any_effective_on_sys_drive = true;
                        all_required_off_sys_drive = false;
                        if is_junction_or_reparse_path(Path::new(eff)) {
                            any_junction_migrated = true;
                        }
                    }
                } else if !is_optional {
                    all_required_off_sys_drive = false;
                }

                if let Some(ref eff) = effective_val {
                    if is_on_system_drive(eff, &sys_drive) && is_junction_or_reparse_path(Path::new(eff)) {
                        is_junction = true;
                    }
                }

                if !is_optional && source != CliValueSource::Default {
                    if let Some(ref def_p) = default_path {
                        if effective_val
                            .as_deref()
                            .map(|e| !e.eq_ignore_ascii_case(def_p))
                            .unwrap_or(false)
                            && Path::new(def_p).exists()
                            && !is_junction_or_reparse_path(Path::new(def_p))
                            && old_default_path.is_none()
                        {
                            old_default_path = Some(def_p.clone());
                            old_default_exists = true;
                        }
                    }
                }

                key_states.push(CliKeyCurrentState {
                    key_id: key_spec.id.to_string(),
                    label: key_spec.label.to_string(),
                    display_key: key_spec.display_key.to_string(),
                    effective_value: effective_val,
                    default_value: default_path,
                    source,
                    target_subdir: key_spec.target_subdir.to_string(),
                    optional_flag: key_spec.optional_flag.map(str::to_string),
                    is_junction_migrated: is_junction,
                });
            }

            let exe_found = spec
                .exe_names
                .iter()
                .any(|exe| path_exes.contains(&exe.to_ascii_lowercase()));
            let config_exists = config_path
                .as_deref()
                .map(|p| p.exists())
                .unwrap_or(false);
            let managed_by_reposlim = ledger.entries.contains_key(spec.id);

            let detected = exe_found
                || config_exists
                || any_default_dir_exists
                || any_non_default_configured
                || managed_by_reposlim;

            // Cargo existing toolchains strong warning
            let has_existing_toolchains = if spec.id == "cargo_rustup" {
                let tc_dir = home.join(".rustup").join("toolchains");
                let has_tc = dir_has_entries(&tc_dir);
                if has_tc {
                    warnings.push(
                        "检测到 ~/.rustup/toolchains 非空：已有 Rust 工具链建议优先切回「全部软件」做无损目录联接，直接改环境变量会导致新终端找不到已有工具链。"
                            .to_string(),
                    );
                }
                has_tc
            } else {
                false
            };

            warnings.extend(collect_override_env_warnings(spec));

            let status = if !detected {
                CliToolStatus::NotDetected
            } else if any_junction_migrated && any_effective_on_sys_drive {
                CliToolStatus::JunctionMigrated
            } else if all_required_off_sys_drive && primary_effective_path.is_some() {
                CliToolStatus::RedirectedOffSystemDrive
            } else {
                CliToolStatus::OnSystemDrive
            };

            let notes = spec.base_notes.iter().map(|s| s.to_string()).collect();

            let ledger_entry = ledger.entries.get(spec.id);
            let can_trash_old_default = old_default_exists
                && crate::cli_paths::old_cache_cleaner::is_tool_old_cache_trashable(
                    spec,
                    ledger_entry,
                    primary_effective_path.as_deref(),
                    primary_source,
                    old_default_path.as_deref(),
                    &home,
                    &local_app_data,
                );

            CliToolStatusItem {
                id: spec.id.to_string(),
                name: spec.name.to_string(),
                group: spec.group,
                status,
                carrier_kind: spec.carrier_kind,
                carrier_path: config_path.map(|p| p.to_string_lossy().to_string()),
                effective_timing: spec.effective_timing,
                detected,
                primary_effective_path,
                primary_source,
                old_default_path,
                old_default_exists,
                can_trash_old_default,
                can_rollback: managed_by_reposlim,
                has_existing_toolchains,
                updates_path_env: spec.updates_cargo_path,
                keys: key_states,
                notes,
                risk_note: spec.risk_note.map(str::to_string),
                warnings,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli_paths::env_win::{PersistentEnvSource, PersistentEnvValue};

    #[test]
    fn override_warnings_stay_empty_when_persistent_registry_has_no_values() {
        for tool_id in ["npm_cache", "pnpm", "huggingface"] {
            let spec = find_tool_spec(tool_id).expect("tool spec");
            let warnings = collect_override_env_warnings_with(spec, |_| None);
            assert!(
                warnings.is_empty(),
                "expected no override warning for {tool_id} when persistent registry is empty, got {warnings:?}"
            );
        }
    }

    #[test]
    fn override_warnings_report_true_hkcu_and_hklm_sources_when_present() {
        let npm_spec = find_tool_spec("npm_cache").unwrap();
        let npm_warns = collect_override_env_warnings_with(npm_spec, |name| {
            if name.eq_ignore_ascii_case("NPM_CONFIG_CACHE") {
                Some(PersistentEnvValue {
                    value: r"D:\CustomNpm".to_string(),
                    source: PersistentEnvSource::Hkcu,
                })
            } else {
                None
            }
        });
        assert_eq!(npm_warns.len(), 1);
        assert!(npm_warns[0].contains("HKCU"));
        assert!(npm_warns[0].contains("NPM_CONFIG_CACHE"));
        assert!(npm_warns[0].contains(r"D:\CustomNpm"));

        let pnpm_spec = find_tool_spec("pnpm").unwrap();
        let pnpm_warns = collect_override_env_warnings_with(pnpm_spec, |name| {
            if name.eq_ignore_ascii_case("npm_config_store_dir") {
                Some(PersistentEnvValue {
                    value: r"E:\SysPnpm".to_string(),
                    source: PersistentEnvSource::Hklm,
                })
            } else {
                None
            }
        });
        assert_eq!(pnpm_warns.len(), 1);
        assert!(pnpm_warns[0].contains("HKLM"));
        assert!(pnpm_warns[0].contains("npm_config_store_dir"));

        let hf_spec = find_tool_spec("huggingface").unwrap();
        let hf_warns = collect_override_env_warnings_with(hf_spec, |name| {
            if name.eq_ignore_ascii_case("HUGGINGFACE_HUB_CACHE") {
                Some(PersistentEnvValue {
                    value: r"D:\HfHub".to_string(),
                    source: PersistentEnvSource::Hkcu,
                })
            } else {
                None
            }
        });
        assert_eq!(hf_warns.len(), 1);
        assert!(hf_warns[0].contains("HKCU"));
        assert!(hf_warns[0].contains("HUGGINGFACE_HUB_CACHE"));
    }

    #[test]
    fn env_tool_key_state_uses_persistent_registry_source_and_falls_back_to_default() {
        let pip_spec = find_tool_spec("pip").unwrap();
        let key_spec = &pip_spec.keys[0];
        let home = Path::new(r"C:\Users\dev");
        let local = Path::new(r"C:\Users\dev\AppData\Local");

        let (val_default, src_default, _) =
            read_key_state_with(pip_spec, key_spec, None, None, home, local, |_| None);
        assert_eq!(src_default, CliValueSource::Default);
        let expected_default = local.join("pip").join("Cache");
        assert_eq!(
            val_default.as_deref(),
            Some(expected_default.to_string_lossy().as_ref())
        );

        let (val_hklm, src_hklm, _) =
            read_key_state_with(pip_spec, key_spec, None, None, home, local, |name| {
                if name == "PIP_CACHE_DIR" {
                    Some(PersistentEnvValue {
                        value: r"E:\GlobalPip".to_string(),
                        source: PersistentEnvSource::Hklm,
                    })
                } else {
                    None
                }
            });
        assert_eq!(src_hklm, CliValueSource::Hklm);
        assert_eq!(val_hklm.as_deref(), Some(r"E:\GlobalPip"));
    }

    #[test]
    fn phase2_catalog_tools_have_expected_groups_carriers_and_default_paths() {
        let home = Path::new("home_mock");
        let local = home.join("AppData").join("Local");

        let expected: &[(&str, CliToolGroup, CliCarrierKind, &str, PathBuf)] = &[
            (
                "conda",
                CliToolGroup::SafeCache,
                CliCarrierKind::EnvVar,
                "CONDA_PKGS_DIRS",
                home.join(".conda").join("pkgs"),
            ),
            (
                "flutter_pub",
                CliToolGroup::SafeCache,
                CliCarrierKind::EnvVar,
                "PUB_CACHE",
                local.join("Pub").join("Cache"),
            ),
            (
                "bun",
                CliToolGroup::SafeCache,
                CliCarrierKind::EnvVar,
                "BUN_INSTALL_CACHE_DIR",
                home.join(".bun").join("install").join("cache"),
            ),
            (
                "maven",
                CliToolGroup::AdvancedStateful,
                CliCarrierKind::XmlFile,
                "localRepository",
                home.join(".m2").join("repository"),
            ),
            (
                "android_avd",
                CliToolGroup::AdvancedStateful,
                CliCarrierKind::EnvVar,
                "ANDROID_AVD_HOME",
                home.join(".android").join("avd"),
            ),
        ];

        for (id, group, carrier, key_id, expected_path) in expected {
            let spec = find_tool_spec(id).unwrap_or_else(|| panic!("missing tool {id}"));
            assert_eq!(spec.group, *group, "unexpected group for {id}");
            assert_eq!(spec.carrier_kind, *carrier, "unexpected carrier for {id}");
            let got = default_path_for_key(id, key_id, home, &local);
            assert_eq!(got.as_deref(), Some(expected_path.as_path()), "unexpected default path for {id}");
        }

        let maven_spec = find_tool_spec("maven").unwrap();
        assert_eq!(
            resolve_config_file_path(maven_spec, home, &local),
            Some(home.join(".m2").join("settings.xml"))
        );
    }
}
