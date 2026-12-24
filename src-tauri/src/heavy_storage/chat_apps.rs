use super::{
    calculate_path_size_no_follow, extract_drive_letter, is_on_system_drive, is_symlink_or_reparse,
    normalize_windows_path, symlink_meta_no_follow, GovernanceMode, HeavyStorageCategory,
    HeavyStorageItem, HeavyStorageKind, RiskLevel,
};
#[cfg(windows)]
use super::normalize_path_slashes;
use rayon::prelude::*;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct ChatEnvPaths {
    pub user_profile: PathBuf,
    pub documents_dir: PathBuf,
    pub appdata_dir: PathBuf,
    pub local_appdata_dir: PathBuf,
    pub public_docs_dir: Option<PathBuf>,
    pub wechat_reg_path: Option<String>,
    pub wecom_reg_path: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct ChatAppGuideMeta {
    pub id: &'static str,
    pub name: &'static str,
    pub kind: HeavyStorageKind,
    pub governance_mode: GovernanceMode,
    pub risk_level: RiskLevel,
    pub guide_title: &'static str,
    pub guide_steps: &'static [&'static str],
    pub warning_note: &'static str,
    pub migrator_hint: &'static str,
    pub allow_migrator_prefill: bool,
}

pub(crate) fn chat_app_guide_meta(id: &str) -> Option<ChatAppGuideMeta> {
    match id {
        "wechat-3x" => Some(ChatAppGuideMeta {
            id: "wechat-3x",
            name: "微信 (WeChat Files)",
            kind: HeavyStorageKind::WeChat,
            governance_mode: GovernanceMode::OfficialInApp,
            risk_level: RiskLevel::SafeGuide,
            guide_title: "微信客户端内置无损迁移",
            guide_steps: &[
                "打开微信 PC 版 → 左下角菜单「≡」→ 设置 → 文件管理。",
                "点击「更改」选择非系统盘目录（如 D:\\WeChatFiles）。",
                "等待微信自动搬运聊天记录并重启客户端，避免直接手动拖拽文件夹。",
            ],
            warning_note: "请勿在微信运行期间强杀进程或直接移动 WeChat Files 目录。",
            migrator_hint: "检测到微信数据目录（WeChat Files），建议优先在微信「设置 → 文件管理」中修改存储路径，由客户端无损迁移；若确需目录联接搬家，请先完全退出微信。",
            allow_migrator_prefill: false,
        }),
        "wechat-4x" => Some(ChatAppGuideMeta {
            id: "wechat-4x",
            name: "微信 4.x (xwechat_files)",
            kind: HeavyStorageKind::WeChat,
            governance_mode: GovernanceMode::OfficialInApp,
            risk_level: RiskLevel::SafeGuide,
            guide_title: "微信 4.x 客户端内置迁移",
            guide_steps: &[
                "打开微信 4.x → 左下角菜单「≡」→ 设置 → 账号与存储。",
                "在存储位置点击「更改」选择非系统盘目标文件夹。",
                "可在同一页面使用「存储空间管理」清理历史视频与大文件缓存。",
            ],
            warning_note: "新旧版本目录可能并存，请在确认无旧记录依赖后再清理。",
            migrator_hint: "检测到微信 4.x 数据目录（xwechat_files），建议优先在微信「设置 → 账号与存储」中修改存储位置，避免直接移动导致索引异常。",
            allow_migrator_prefill: false,
        }),
        "qq-tencent-files" => Some(ChatAppGuideMeta {
            id: "qq-tencent-files",
            name: "QQ / QQNT (Tencent Files)",
            kind: HeavyStorageKind::Qq,
            governance_mode: GovernanceMode::OfficialInApp,
            risk_level: RiskLevel::SafeGuide,
            guide_title: "QQ 客户端内置更改文件目录",
            guide_steps: &[
                "打开 QQ / QQNT → 左下角菜单 → 设置 → 存储管理（旧版为「文件管理」）。",
                "点击「更改」选择非系统盘目录，由 QQ 自动完成数据搬迁。",
                "可同步点击「清理」释放临时图片与群文件缓存。",
            ],
            warning_note: "请先等待 QQ 客户端内置迁移完成，切勿直接强杀进程。",
            migrator_hint: "检测到 QQ 数据目录（Tencent Files），建议优先在 QQ「设置 → 存储管理」中更改文件目录，不建议直接做 NTFS 联接迁移。",
            allow_migrator_prefill: false,
        }),
        "wecom-wxwork" => Some(ChatAppGuideMeta {
            id: "wecom-wxwork",
            name: "企业微信 (WXWork)",
            kind: HeavyStorageKind::WeCom,
            governance_mode: GovernanceMode::OfficialInApp,
            risk_level: RiskLevel::SafeGuide,
            guide_title: "企业微信内置更改存储位置",
            guide_steps: &[
                "打开企业微信 → 左下角菜单 → 设置 → 文档/文件管理。",
                "点击「更改」将文件存储位置迁移到非系统盘目录。",
                "必要时在「通用 → 存储空间」中按时间段清理群聊缓存。",
            ],
            warning_note: "企业数据可能含重要工作文档，请优先使用官方设置内迁移。",
            migrator_hint: "检测到企业微信数据目录（WXWork），建议优先在企业微信「设置 → 文档/文件管理」中更改存储位置，避免工作文档受损。",
            allow_migrator_prefill: false,
        }),
        "dingtalk" => Some(ChatAppGuideMeta {
            id: "dingtalk",
            name: "钉钉 (DingTalk)",
            kind: HeavyStorageKind::DingTalk,
            governance_mode: GovernanceMode::OfficialInApp,
            risk_level: RiskLevel::Caution,
            guide_title: "钉钉缓存与文件目录治理",
            guide_steps: &[
                "打开钉钉 → 头像 → 设置 → 通用 / 文件接收，修改默认文件保存目录至非系统盘。",
                "在设置 → 存储管理中优先清理图片、视频及历史缓存。",
                "如整个 AppData\\DingTalk 仍过大，请先完全退出钉钉后再评估目录迁移。",
            ],
            warning_note: "钉钉运行期间会占用本地 SQLite 数据库文件，禁止在线移动。",
            migrator_hint: "检测到钉钉数据目录，建议优先在钉钉设置中清理缓存并修改默认文件保存目录；如需搬家，请先完全退出钉钉进程。",
            allow_migrator_prefill: false,
        }),
        "feishu-larkshell" => Some(ChatAppGuideMeta {
            id: "feishu-larkshell",
            name: "飞书 (LarkShell)",
            kind: HeavyStorageKind::Feishu,
            governance_mode: GovernanceMode::OfficialInApp,
            risk_level: RiskLevel::Caution,
            guide_title: "飞书存储空间与缓存清理",
            guide_steps: &[
                "打开飞书 → 左上角头像 → 设置 → 通用 → 存储空间。",
                "优先清理缓存数据，并在「文件」设置中将默认下载目录改为非系统盘。",
                "如需迁移完整数据目录，请先完全退出飞书客户端后再操作。",
            ],
            warning_note: "LarkShell 内含加密消息索引与离线文档缓存，请优先在飞书内清理。",
            migrator_hint: "检测到飞书数据目录（LarkShell），建议优先在飞书「设置 → 通用 → 存储空间」中清理缓存并调整下载路径。",
            allow_migrator_prefill: false,
        }),
        "telegram-tdata" => Some(ChatAppGuideMeta {
            id: "telegram-tdata",
            name: "Telegram Desktop (tdata)",
            kind: HeavyStorageKind::Telegram,
            governance_mode: GovernanceMode::MigratorOrCache,
            risk_level: RiskLevel::Caution,
            guide_title: "缓存清理优先，或完全退出后使用软件搬家",
            guide_steps: &[
                "建议先打开 Telegram → Settings → Advanced → Manage local storage，清理本地媒体缓存（云端消息不会丢失）。",
                "若仍需将 tdata 整体迁出 C 盘，请先完全退出 Telegram，再使用 RepoSlim「软件搬家」并保持登录态核验。",
            ],
            warning_note: "tdata 包含当前设备登录会话密钥，严禁在运行中强行移动或误删。",
            migrator_hint: "检测到 Telegram 数据目录（tdata），建议先在客户端内清理本地媒体缓存；如需整体搬家，请先完全退出 Telegram 并保留会话备份。",
            allow_migrator_prefill: true,
        }),
        _ => None,
    }
}

fn push_meta_candidate(
    candidates: &mut Vec<PendingChatCandidate>,
    id: &str,
    path: PathBuf,
    detection_source: String,
) {
    if let Some(meta) = chat_app_guide_meta(id) {
        candidates.push(PendingChatCandidate {
            id: meta.id.to_string(),
            name: meta.name.to_string(),
            kind: meta.kind,
            path,
            detection_source,
            governance_mode: meta.governance_mode,
            risk_level: meta.risk_level,
            guide_title: meta.guide_title.to_string(),
            guide_steps: meta.guide_steps.iter().map(|s| (*s).to_string()).collect(),
            warning_note: Some(meta.warning_note.to_string()),
            allow_migrator_prefill: meta.allow_migrator_prefill,
        });
    }
}

struct PendingChatCandidate {
    id: String,
    name: String,
    kind: HeavyStorageKind,
    path: PathBuf,
    detection_source: String,
    governance_mode: GovernanceMode,
    risk_level: RiskLevel,
    guide_title: String,
    guide_steps: Vec<String>,
    warning_note: Option<String>,
    allow_migrator_prefill: bool,
}

pub fn decode_config_bytes(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_be_bytes(c))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    let slice = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    String::from_utf8_lossy(slice).into_owned()
}

fn read_config_text(path: &Path) -> Option<String> {
    let meta = symlink_meta_no_follow(path).ok()?;
    if is_symlink_or_reparse(&meta) || !meta.is_file() || meta.len() > 1024 * 1024 {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    Some(decode_config_bytes(&bytes))
}

fn resolve_folder_with_optional_child(raw: &str, child_name: &str) -> Option<PathBuf> {
    let norm = normalize_windows_path(raw);
    if norm.is_empty() {
        return None;
    }
    let base = PathBuf::from(&norm);
    if norm
        .to_ascii_lowercase()
        .ends_with(&child_name.to_ascii_lowercase())
    {
        return Some(base);
    }
    let nested = base.join(child_name);
    if dir_exists_no_follow(&nested) {
        Some(nested)
    } else {
        Some(base)
    }
}

/// Parse WeChat 3.x `%APPDATA%\Tencent\WeChat\All Users\config\3ebffe94.ini`.
pub fn parse_wechat_3ebffe94_ini(content: &str, documents_dir: &Path) -> Option<PathBuf> {
    let first = content
        .trim_start_matches('\u{feff}')
        .lines()
        .map(|l| l.trim().trim_matches('\0').trim())
        .find(|l| !l.is_empty())?;

    if first.eq_ignore_ascii_case("MyDocument:") || first.eq_ignore_ascii_case("MyDocument") {
        return Some(documents_dir.join("WeChat Files"));
    }

    resolve_folder_with_optional_child(first, "WeChat Files")
}

/// Parse WeChat 4.x (`xwechat_files`) config text (supports `MyDocument:`, plain path,
/// `key=value`, or JSON-like `"file_save_path": "..."` entries).
pub fn parse_wechat_4_config(content: &str, documents_dir: &Path) -> Option<PathBuf> {
    let cleaned = content.trim_start_matches('\u{feff}').replace('\0', "");
    for line in cleaned.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.eq_ignore_ascii_case("MyDocument:") || trimmed.eq_ignore_ascii_case("MyDocument")
        {
            return Some(documents_dir.join("xwechat_files"));
        }
        if let Some((_, rhs)) = trimmed.split_once('=') {
            let val = rhs.trim().trim_matches('"');
            if val.eq_ignore_ascii_case("MyDocument:") {
                return Some(documents_dir.join("xwechat_files"));
            }
            if extract_drive_letter(val).is_some() {
                return resolve_folder_with_optional_child(val, "xwechat_files");
            }
        }
        if let Some(pos) = trimmed.find(":\\") {
            if pos >= 1 {
                let start = pos - 1;
                let ch = trimmed.as_bytes()[start];
                if ch.is_ascii_alphabetic() {
                    let tail = &trimmed[start..];
                    let end = tail
                        .find(['"', '\'', ',', '}'])
                        .unwrap_or(tail.len());
                    let candidate = tail[..end].replace("\\\\", "\\");
                    return resolve_folder_with_optional_child(&candidate, "xwechat_files");
                }
            }
        }
        if extract_drive_letter(trimmed).is_some() {
            return resolve_folder_with_optional_child(trimmed, "xwechat_files");
        }
    }
    None
}

/// Parse QQ / QQNT `UserDataInfo.ini`.
pub fn parse_qq_userdata_info_ini(content: &str, documents_dir: &Path) -> Option<PathBuf> {
    let mut save_type: Option<String> = None;
    let mut save_path: Option<String> = None;

    for raw_line in content.trim_start_matches('\u{feff}').lines() {
        let line = raw_line.trim().trim_matches('\0');
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') || line.starts_with('[')
        {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if key.eq_ignore_ascii_case("UserDataSavePathType") {
            save_type = Some(val.to_string());
        } else if key.eq_ignore_ascii_case("UserDataSavePath") {
            save_path = Some(val.to_string());
        }
    }

    match save_type.as_deref() {
        Some("2") => save_path
            .as_deref()
            .filter(|p| !p.trim().is_empty())
            .and_then(|p| resolve_folder_with_optional_child(p, "Tencent Files")),
        Some("1") => Some(documents_dir.join("Tencent Files")),
        _ => save_path
            .as_deref()
            .filter(|p| extract_drive_letter(p).is_some())
            .and_then(|p| resolve_folder_with_optional_child(p, "Tencent Files")),
    }
}

fn dir_exists_no_follow(path: &Path) -> bool {
    symlink_meta_no_follow(path)
        .map(|m| !is_symlink_or_reparse(&m) && m.is_dir())
        .unwrap_or(false)
}

pub fn detect_chat_apps_with_env(env: &ChatEnvPaths, system_drive: &str) -> Vec<HeavyStorageItem> {
    let mut candidates: Vec<PendingChatCandidate> = Vec::new();

    // 1. WeChat 3.x
    let wechat_ini = env
        .appdata_dir
        .join("Tencent")
        .join("WeChat")
        .join("All Users")
        .join("config")
        .join("3ebffe94.ini");
    let (wechat_path, wechat_src) = if let Some(p) = read_config_text(&wechat_ini)
        .and_then(|txt| parse_wechat_3ebffe94_ini(&txt, &env.documents_dir))
    {
        (p, "3ebffe94.ini 配置文件".to_string())
    } else if let Some(reg) = env
        .wechat_reg_path
        .as_deref()
        .and_then(|r| resolve_folder_with_optional_child(r, "WeChat Files"))
    {
        (reg, "注册表 FileSavePath".to_string())
    } else {
        (
            env.documents_dir.join("WeChat Files"),
            "默认文档目录回退".to_string(),
        )
    };
    push_meta_candidate(&mut candidates, "wechat-3x", wechat_path, wechat_src);

    // 2. WeChat 4.x (xwechat_files)
    let xwechat_cfg_candidates = [
        env.appdata_dir
            .join("Tencent")
            .join("xwechat")
            .join("config")
            .join("global_config"),
        env.appdata_dir
            .join("Tencent")
            .join("xwechat")
            .join("All Users")
            .join("config")
            .join("3ebffe94.ini"),
    ];
    let (xwechat_path, xwechat_src) = xwechat_cfg_candidates
        .iter()
        .find_map(|cfg| {
            read_config_text(cfg)
                .and_then(|txt| parse_wechat_4_config(&txt, &env.documents_dir))
                .map(|p| (p, "WeChat 4.x 配置文件".to_string()))
        })
        .unwrap_or_else(|| {
            (
                env.documents_dir.join("xwechat_files"),
                "默认文档目录回退 (xwechat_files)".to_string(),
            )
        });
    push_meta_candidate(&mut candidates, "wechat-4x", xwechat_path, xwechat_src);

    // 3. QQ / QQNT
    let mut qq_ini_paths = Vec::new();
    if let Some(public_docs) = &env.public_docs_dir {
        qq_ini_paths.push(
            public_docs
                .join("Tencent")
                .join("QQ")
                .join("UserDataInfo.ini"),
        );
    }
    qq_ini_paths.push(env.appdata_dir.join("Tencent").join("QQ").join("UserDataInfo.ini"));
    let (qq_path, qq_src) = qq_ini_paths
        .iter()
        .find_map(|ini| {
            read_config_text(ini)
                .and_then(|txt| parse_qq_userdata_info_ini(&txt, &env.documents_dir))
                .map(|p| (p, "UserDataInfo.ini 配置文件".to_string()))
        })
        .unwrap_or_else(|| {
            (
                env.documents_dir.join("Tencent Files"),
                "默认文档目录回退".to_string(),
            )
        });
    push_meta_candidate(&mut candidates, "qq-tencent-files", qq_path, qq_src);

    // 4. WeCom (企业微信)
    let (wecom_path, wecom_src) = if let Some(reg) = env
        .wecom_reg_path
        .as_deref()
        .and_then(|r| resolve_folder_with_optional_child(r, "WXWork"))
    {
        (reg, "注册表 DataLocationPath".to_string())
    } else if dir_exists_no_follow(&env.documents_dir.join("WXWork")) {
        (
            env.documents_dir.join("WXWork"),
            "标准文档目录 (WXWork)".to_string(),
        )
    } else {
        (
            env.appdata_dir.join("Tencent").join("WXWork"),
            "标准 AppData 目录 (WXWork)".to_string(),
        )
    };
    push_meta_candidate(&mut candidates, "wecom-wxwork", wecom_path, wecom_src);

    // 5. DingTalk (钉钉)
    let dingtalk_appdata = env.appdata_dir.join("DingTalk");
    let dingtalk_docs = env.documents_dir.join("DingTalk");
    let (dt_path, dt_src) = if dir_exists_no_follow(&dingtalk_appdata) {
        (dingtalk_appdata, "标准 AppData 目录".to_string())
    } else {
        (dingtalk_docs, "标准文档目录".to_string())
    };
    push_meta_candidate(&mut candidates, "dingtalk", dt_path, dt_src);

    // 6. Feishu / Lark (飞书)
    let feishu_appdata = env.appdata_dir.join("LarkShell");
    let feishu_local = env.local_appdata_dir.join("LarkShell");
    let (feishu_path, feishu_src) = if dir_exists_no_follow(&feishu_appdata) {
        (feishu_appdata, "标准 AppData 目录 (LarkShell)".to_string())
    } else {
        (feishu_local, "标准 LocalAppData 目录 (LarkShell)".to_string())
    };
    push_meta_candidate(&mut candidates, "feishu-larkshell", feishu_path, feishu_src);

    // 7. Telegram Desktop (tdata)
    push_meta_candidate(
        &mut candidates,
        "telegram-tdata",
        env.appdata_dir.join("Telegram Desktop").join("tdata"),
        "标准 AppData\\Telegram Desktop\\tdata".to_string(),
    );

    // Deduplicate existing non-symlink directories before computing sizes concurrently.
    let mut seen: HashSet<String> = HashSet::new();
    let existing: Vec<PendingChatCandidate> = candidates
        .into_iter()
        .filter(|c| dir_exists_no_follow(&c.path))
        .filter(|c| {
            let key = normalize_windows_path(&c.path.to_string_lossy()).to_ascii_lowercase();
            seen.insert(key)
        })
        .collect();

    existing
        .into_par_iter()
        .map(|c| {
            let norm_path = normalize_windows_path(&c.path.to_string_lossy());
            let drive_letter = extract_drive_letter(&norm_path);
            let on_sys = is_on_system_drive(&norm_path, system_drive);
            let size_bytes = calculate_path_size_no_follow(&c.path);
            let can_prefill_migrator = c.allow_migrator_prefill && on_sys;
            HeavyStorageItem {
                id: c.id,
                name: c.name,
                category: HeavyStorageCategory::ChatOffice,
                kind: c.kind,
                open_dir: norm_path.clone(),
                path: norm_path,
                drive_letter,
                on_system_drive: on_sys,
                size_bytes,
                detection_source: c.detection_source,
                governance_mode: c.governance_mode,
                risk_level: c.risk_level,
                guide_title: c.guide_title,
                guide_steps: c.guide_steps,
                warning_note: c.warning_note,
                can_prefill_migrator,
                wsl_plan: None,
            }
        })
        .collect()
}

#[cfg(windows)]
fn is_same_or_child_slash_path(target_slash: &str, base_slash: &str) -> bool {
    let t = target_slash.to_ascii_lowercase();
    let b = base_slash.to_ascii_lowercase();
    if b.is_empty() {
        return false;
    }
    t == b || t.starts_with(&format!("{b}/"))
}

/// Read-only check whether `raw_path` equals or lies inside a configured Windows chat/office data directory
/// (without computing directory sizes).
#[cfg(windows)]
pub(crate) fn match_configured_chat_app_path(raw_path: &str) -> Option<&'static str> {
    let target = normalize_path_slashes(raw_path);
    if target.is_empty() {
        return None;
    }

    let user_profile = std::env::var("USERPROFILE")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(r"C:\Users\Default"));
    let documents_dir = super::read_hkcu_string(
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
        "Personal",
    )
    .map(|s| normalize_windows_path(&super::expand_basic_env_vars(&s)))
    .filter(|s| !s.is_empty())
    .map(PathBuf::from)
    .unwrap_or_else(|| user_profile.join("Documents"));
    let appdata_dir = std::env::var("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| user_profile.join("AppData").join("Roaming"));
    let public_docs_dir = std::env::var("PUBLIC")
        .ok()
        .map(|p| PathBuf::from(p).join("Documents"));

    let mut configured: Vec<(&'static str, PathBuf)> = Vec::new();

    // WeChat 3.x
    let wechat_ini = appdata_dir
        .join("Tencent")
        .join("WeChat")
        .join("All Users")
        .join("config")
        .join("3ebffe94.ini");
    if let Some(p) = read_config_text(&wechat_ini)
        .and_then(|txt| parse_wechat_3ebffe94_ini(&txt, &documents_dir))
    {
        configured.push(("wechat-3x", p));
    } else if let Some(reg) = super::read_hkcu_string(r"Software\Tencent\WeChat", "FileSavePath")
        .as_deref()
        .and_then(|r| resolve_folder_with_optional_child(r, "WeChat Files"))
    {
        configured.push(("wechat-3x", reg));
    }

    // WeChat 4.x
    for cfg in [
        appdata_dir
            .join("Tencent")
            .join("xwechat")
            .join("config")
            .join("global_config"),
        appdata_dir
            .join("Tencent")
            .join("xwechat")
            .join("All Users")
            .join("config")
            .join("3ebffe94.ini"),
    ] {
        if let Some(p) =
            read_config_text(&cfg).and_then(|txt| parse_wechat_4_config(&txt, &documents_dir))
        {
            configured.push(("wechat-4x", p));
            break;
        }
    }

    // QQ / QQNT
    let mut qq_ini_paths = Vec::new();
    if let Some(public_docs) = public_docs_dir {
        qq_ini_paths.push(public_docs.join("Tencent").join("QQ").join("UserDataInfo.ini"));
    }
    qq_ini_paths.push(appdata_dir.join("Tencent").join("QQ").join("UserDataInfo.ini"));
    for ini in qq_ini_paths {
        if let Some(p) =
            read_config_text(&ini).and_then(|txt| parse_qq_userdata_info_ini(&txt, &documents_dir))
        {
            configured.push(("qq-tencent-files", p));
            break;
        }
    }

    // WeCom
    if let Some(reg) = super::read_hkcu_string(r"Software\Tencent\WXWork", "DataLocationPath")
        .as_deref()
        .and_then(|r| resolve_folder_with_optional_child(r, "WXWork"))
    {
        configured.push(("wecom-wxwork", reg));
    }

    for (id, path) in configured {
        let base = normalize_path_slashes(&path.to_string_lossy());
        if is_same_or_child_slash_path(&target, &base) {
            return Some(id);
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_wechat_3ebffe94_mydocument_and_bom() {
        let docs = Path::new(r"C:\Users\Alice\Documents");
        let with_bom = "\u{feff}MyDocument:\r\n";
        assert_eq!(
            parse_wechat_3ebffe94_ini(with_bom, docs),
            Some(docs.join("WeChat Files"))
        );
    }

    #[test]
    fn test_parse_wechat_3ebffe94_custom_path() {
        let docs = Path::new(r"C:\Users\Alice\Documents");
        assert_eq!(
            parse_wechat_3ebffe94_ini(r"\\?\d:\ChatData\WeChat Files\", docs),
            Some(PathBuf::from(r"D:\ChatData\WeChat Files"))
        );
        let tmp = tempfile::tempdir().expect("tempdir");
        let custom_root = tmp.path().join("WeChatRoot");
        let nested = custom_root.join("WeChat Files");
        fs::create_dir_all(&nested).unwrap();
        assert_eq!(
            parse_wechat_3ebffe94_ini(&custom_root.to_string_lossy(), docs),
            Some(nested)
        );
    }

    #[test]
    fn test_parse_qq_userdata_info_ini() {
        let docs = Path::new(r"C:\Users\Alice\Documents");
        let default_ini = "[UserDataSet]\r\nUserDataSavePathType=1\r\nUserDataSavePath=C:\\Old\r\n";
        assert_eq!(
            parse_qq_userdata_info_ini(default_ini, docs),
            Some(docs.join("Tencent Files"))
        );

        let custom_ini =
            "[UserDataSet]\r\nUserDataSavePathType=2\r\nUserDataSavePath=E:\\QQData\\Tencent Files\r\n";
        assert_eq!(
            parse_qq_userdata_info_ini(custom_ini, docs),
            Some(PathBuf::from(r"E:\QQData\Tencent Files"))
        );
    }

    #[test]
    fn test_detect_chat_apps_with_temp_env() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let user_profile = tmp.path().join("Users").join("Alice");
        let docs = user_profile.join("Documents");
        let appdata = user_profile.join("AppData").join("Roaming");
        let local_appdata = user_profile.join("AppData").join("Local");
        let public_docs = tmp.path().join("Public").join("Documents");

        let custom_wechat = tmp.path().join("CustomWeChat").join("WeChat Files");
        fs::create_dir_all(&custom_wechat).unwrap();
        fs::write(custom_wechat.join("db.dat"), vec![1u8; 2048]).unwrap();

        let wechat_cfg = appdata
            .join("Tencent")
            .join("WeChat")
            .join("All Users")
            .join("config")
            .join("3ebffe94.ini");
        fs::create_dir_all(wechat_cfg.parent().unwrap()).unwrap();
        fs::write(&wechat_cfg, custom_wechat.to_string_lossy().as_bytes()).unwrap();

        let tg_tdata = appdata.join("Telegram Desktop").join("tdata");
        fs::create_dir_all(&tg_tdata).unwrap();
        fs::write(tg_tdata.join("cache.bin"), vec![2u8; 512]).unwrap();

        let env = ChatEnvPaths {
            user_profile,
            documents_dir: docs,
            appdata_dir: appdata,
            local_appdata_dir: local_appdata,
            public_docs_dir: Some(public_docs),
            wechat_reg_path: None,
            wecom_reg_path: None,
        };
        let sys_drive = extract_drive_letter(&tmp.path().to_string_lossy())
            .unwrap_or_else(|| "C:".to_string());
        let found = detect_chat_apps_with_env(&env, &sys_drive);

        let wc = found.iter().find(|i| i.id == "wechat-3x").expect("wechat");
        assert_eq!(wc.size_bytes, 2048);
        assert_eq!(wc.governance_mode, GovernanceMode::OfficialInApp);
        assert!(!wc.can_prefill_migrator);
        assert!(wc.detection_source.contains("3ebffe94.ini"));

        let tg = found.iter().find(|i| i.id == "telegram-tdata").expect("telegram");
        assert_eq!(tg.size_bytes, 512);
        assert_eq!(tg.governance_mode, GovernanceMode::MigratorOrCache);
    }
}
