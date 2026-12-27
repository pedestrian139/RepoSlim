<div align="center">
  <img src="src-tauri/icons/128x128.png" width="96" height="96" alt="RepoSlim Logo" />
  <h1>RepoSlim</h1>
  <p><strong>轻量、安全、按项目聚合的本地开发缓存清理工具</strong></p>
  <p>基于 Rust + Tauri v2 构建。一键识别吃灰项目中的 <code>node_modules</code>、<code>target</code>、<code>.venv</code> 等构建产物，在严格安全边界内释放数十 GB 磁盘空间。</p>

  <p>
    <a href="https://github.com/pedestrian139/RepoSlim/releases">
      <img src="https://img.shields.io/github/v/release/pedestrian139/RepoSlim?include_prereleases&color=F05232&label=Release" alt="Latest Release" />
    </a>
    <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20macOS-0067C0" alt="Platform" />
    <img src="https://img.shields.io/badge/Core-Rust%20%2B%20Tauri%20v2-F05232" alt="Rust + Tauri v2" />
    <img src="https://img.shields.io/badge/UI-React%20%2B%20TypeScript-3178C6" alt="React + TypeScript" />
  </p>

  <h3>
    <a href="https://github.com/pedestrian139/RepoSlim/releases">👉 前往 Releases 下载最新版</a>
  </h3>
</div>

---

## 📦 快速下载（给所有用户）

无需配置环境，前往 [**GitHub Releases**](https://github.com/pedestrian139/RepoSlim/releases) 的 **Assets** 区域按系统下载即可：

| 系统 | 推荐文件 | 固定最新直链 | 适用场景 |
| :--- | :--- | :--- | :--- |
| **Windows（便携版）** | `RepoSlim.exe` | [下载 `RepoSlim.exe`](https://github.com/pedestrian139/RepoSlim/releases/latest/download/RepoSlim.exe) | 单文件免安装，双击直接运行，支持验签原子热替换原地更新 |
| **macOS（通用版）** | `RepoSlim.dmg` | [下载 `RepoSlim.dmg`](https://github.com/pedestrian139/RepoSlim/releases/latest/download/RepoSlim.dmg) | Apple Silicon (M 系列) 与 Intel 通用，拖入应用程序即可 |

> 说明：Release Assets 中的 `latest.json`、`portable-latest.json`、`.app.tar.gz` 与 `.sig` 均为应用内自动更新元数据/签名文件，普通用户只需下载 `RepoSlim.exe` 或 `RepoSlim.dmg`。

<details>
<summary>💡 首次启动弹出「未知发布者 / 无法验证开发者」提示？（点此展开解决方法）</summary>

本项目为个人免费开源软件，暂未购买商业代码签名证书，系统首次运行会弹出安全提示：

- **Windows**：在 SmartScreen 提示框点击 **「更多信息」** → **「仍要运行」**。
- **macOS**：若提示「已损坏」或「无法验证开发者」，在终端执行一次以下命令解除隔离属性：
  ```bash
  xattr -cr /Applications/RepoSlim.app
  ```
</details>

### 3 步清理吃灰项目
1. 选择你的代码工作区目录（如 `D:\Projects` 或 `~/Code`）并点击 **开始扫描**。
2. 点击 **「智能勾选 30 天未活跃」**，或按项目 / 按体积手动勾选目标缓存。
3. 在 **Dry-Run 确认弹窗**中核对清单，默认**移入系统回收站**完成清理（随时可撤回）。

---

## 🖼️ 界面预览

> 建议替换为深色/浅色主界面实机截图（例如存放于 `docs/assets/preview.png`）

<!-- ![RepoSlim 主界面](docs/assets/preview.png) -->

---

## ⚙️ 核心机制与工程设计（给开发者）

清理工具的核心门槛不在于“删得快”，而在于**零误报、防穿透、不破坏可用产物与过程可追溯**。RepoSlim 在引擎层做了以下针对性设计：

### 1. 15 大技术栈 T1 清理规则与 IDE 矢量图标 UI
- **40 条强锚点规则**：覆盖 Node.js/前端、Rust、Python、Java（Gradle/Maven）、C/C++（CMake）、C#/.NET、Swift、Zig、Scala、Elixir、Flutter、Unity、Godot、Unreal 等 15 大技术栈，仅在同级或约定位置存在合法项目锚点时命中，杜绝仅凭文件夹名误删。
- **紧凑技术栈胶囊**：项目卡片采用 Antigravity 风格紧凑 IDE 矢量图标胶囊展示技术栈与产物类别，信息密度高且视觉克制。

### 2. 项目聚合与真实源码活跃度算法
- **防越界向上溯源 (`ProjectGroup`)**：对每个命中的构建目录向上追溯所属项目根路径，**严格锁定溯源边界不超过用户传入的 `workspace_path`**——优先匹配最近的 `.git` 目录，无 `.git` 时回退至工作区内包含项目锚点文件的最外层目录，将混合仓库（如 Tauri 根目录 `node_modules` + `src-tauri/target`）自动归并至同一张卡片。
- **抗干扰活跃度统计 (`sourceActiveDays`)**：计算项目活跃天数时跳过 `.git`、`target`、`node_modules`、`dist`、`build`、`.next`、`.venv` 等生成目录与隐藏缓存，不跟随符号链接，仅取真实源码文件的最新 `mtime`，避免构建或索引行为刷新项目活跃时间。

### 3. 纵深安全边界
| 防御维度 | 实现方式 |
| :--- | :--- |
| **T1 强锚点校验** | 仅当同级目录存在对应项目锚点（如 `package.json`、`Cargo.toml`、`pyproject.toml` / `pyvenv.cfg` 等）时才识别为合法目标，无锚点同名目录零误报。 |
| **IPC 防任意路径注入** | 扫描结果在后端通过 `ScanSessionState`（`Arc<Mutex<HashMap<...>>>`）缓存 `item_id -> 校验后元数据`。`clean_items` 仅接受 `item_id` 反查，**不信任前端传入的任意路径字符串**，且删除前再次执行安全边界复核。 |
| **防软链 / Junction 穿透** | 扫描与删除全程检测元数据，绝不跟随符号链接与 Windows NTFS Junction，防止递归删除穿透至外部真实数据目录。 |
| **系统禁区与权限容错** | 内置系统核心目录与磁盘根目录黑名单；Windows 下兼容长路径与只读文件属性剥离；单个条目因进程占用失败时记录至 `failedItems`，不中断批量清理流程。 |
| **强制 Dry-Run 与回收站默认** | 默认采用系统回收站模式；无论回收站或彻底删除，UI 层均强制经过 Dry-Run 确认弹窗并锁定并发重复提交。 |

### 4. Windows 专属「软件搬家」统一工作台与「命令路径」
- **统一工作台与全量原生扫描**：顶栏平级收敛为 `全部软件` | `已迁移` | `命令路径`（macOS 端保持专注代码构建产物清理），并保留「手动选择目录」与「空间分析 → 去搬家」联动。基于零外部命令的 Win32 注册表（`HKLM` 64/32 位 + `HKCU` `Uninstall`）、UWP/Store 只读包枚举与开发缓存种子去重合并，支持独立显隐底层组件/补丁（`SystemComponent=1`）。
- **风险分层与强制搬家闸门**：按 `可迁移` / `谨慎迁移` / `不建议迁移` / `外部链接` / `系统禁区` 正交分级；高风险条目配备「强制搬家」警告与免责声明勾选闸门（后端 `allowHighRisk` 强校验），C1–C7 系统黑名单与重解析点防线不可绕过。
- **5 层迁移安全防线**：
  1. **静态红线预检**：拦截系统目录、公共容器、重解析点（Symlink/Junction）、云盘占位符、虚拟磁盘、Windows 服务关联目录及强沙盒浏览器数据目录。
  2. **进程占用检测与温和关闭**：基于 Windows Restart Manager 识别锁文件进程，支持两段式温和关闭后再执行迁移。
  3. **WAL 原子事务与崩溃恢复**：全流程写入预写日志（WAL）状态机，异常中断后启动自检并引导恢复或回滚。
  4. **NTFS Junction 无损跨盘迁移与一键回迁**：跨分区复制并校验完成后，在原路径建立 NTFS Junction 保持应用透明可用，直接落盘至 `<目标目录>\<原软件名>` 并支持随时一键回迁还原。
  5. **按需 UAC 提权与 ACL 收紧**：主进程始终以普通权限运行；仅在涉及受保护目录（如 `Program Files` 或深层 ACL 拒绝）时通过单二进制自拉起按需 UAC 提权通道重跑预检并收紧目标目录 ACL，全程零外部壳命令。
- **已迁移「健康巡检与安全修复」**：原生只读巡检已迁移账本的 6 种状态（健康 / 磁盘离线 / 目标缺失 / 联接缺失 / 分裂高危 / 指向不一致）；受 C1–C7 禁区保护支持联接缺失零拷贝重建、目标重绑定与失效记录清理（绝不删除普通目录），分裂高危态严禁自动覆盖，仅提供双目录对比与打开核对入口。
- **「命令路径」一站式 CLI 缓存改道、键级回滚与旧缓存安全回收**：覆盖 **17 项工具链**——纯缓存安全组（默认勾选：`npm/npx`、`WinGet`、`pnpm`、`Yarn`、`pip`、`uv`、`Go`、`NuGet`、`Hugging Face`、`Conda / Mamba`、`Flutter / Dart Pub`、`Bun`）与进阶/有状态组（默认不勾选：`Cargo/Rustup`、`Gradle`、`Ollama`、`Maven`、`Android AVD`）。全程零外部命令写入 `HKCU\Environment`（只读探测 `HKLM`）与无损 INI/RC、JSONC、Maven `settings.xml` 配置文件，提供透明 Diff 预览、首次基线快照账本（`cli_paths_ledger.json`）与键级精准一键还原；已改道的纯缓存安全组支持通过 5 重后端护栏将旧缓存一键**移入回收站**并写入审计日志（绝不物理硬删）。

### 5. 结构化错误码与设置页速查
- 后端扫描、迁移与提权链路统一返回结构化错误码（`RS-MIG-*` / `RS-UAC-*` / `RS-SCN-*`），前端提供友好中文提示与可折叠技术详情，并在「设置 → 数据与关于」内置完整错误码速查表，便于快速定位问题。

### 6. Rust `target/release` 细粒度保护 (`keepRustRelease`)
- 扫描阶段检测 Rust `target/` 下是否存在非软链的 `release` 子目录（`hasRustRelease`）。
- 开启保护后清理 `target/` 时，**不删除 `target` 根目录**，而是遍历其直接子项，跳过 `release`（Windows 下大小写不敏感匹配），仅清理 `debug`、`incremental`、`doc` 等中间产物，保住耗时的 Release 编译成果。

### 7. 原子化本地审计日志
- 每次清理按项目汇总生成 `AuditLogEntry`（记录状态 `success / partial / failed`、释放字节数、Unix 毫秒时间戳及明细），写入系统 AppData 目录下的 `audit_logs.json`。
- 采用**同目录临时文件写入 + `rename` 覆盖**的原子策略，防止异常中断写坏 JSON；自动按时间倒序截断保留最新 **200 条**，且日志 I/O 异常仅输出警告，不阻塞或覆盖清理主流程。

### 8. 双端原生适配与性能取舍
- 启动时调用 `get_runtime_os` 在 `<html>` 挂载 `data-os="windows" | "macos"`，90% 组件共用 + 10% CSS 令牌差异：
  - **Windows (Fluent 2)**：采用纯色多层层级（主动规避在 Win10 下易引发拖窗掉帧的 Acrylic 模糊），启动钩子切换无边框沉浸顶栏并绘制原生比例控制键。
  - **macOS (Apple HIG)**：采用 `titleBarStyle: "Overlay"` 保留原生圆角与红黄绿交通灯，融合半透明质感侧边栏与胶囊选中态。

### 9. 空间清理工作台、重复文件清理、硬盘体检、文件粉碎、数据恢复与原地更新
- **空间清理工作台（一键清理 / 开发缓存 / 空间分析）**：Windows 侧边栏整合空间清理、重复文件、软件搬家、硬盘体检、数据恢复、内存释放、文件粉碎与清理日志（macOS 自动精简为空间清理、重复文件、数据恢复、文件粉碎与清理日志）；「空间清理」内以子标签整合「一键清理」（Windows 专属）、「开发缓存」与多线程「空间分析」（不跟随软链与 NTFS Junction，支持目录占比下钻、大文件 Top 100、受保护路径拦截、二次确认移入回收站、一键清空内存缓存及 Windows 端「去搬家」路径联动）。撤掉独立「大户治理」页签，将 WSL2 / Docker / 聊天办公重型目录探测与纯只读 VHDX 元数据解析及空间回收指引（`diskpart` / `Optimize-VHD` / `docker system prune`）按需整合至「空间分析」与「软件搬家」。
- **纯只读「数据恢复」（Windows 本地逻辑卷 + Windows / macOS 离线镜像）**：Windows 端支持 NTFS、exFAT 与 FAT32 逻辑卷（含 RAW / 格式化卷深度签名扫描）只读扫描与导出——NTFS 支持 MFT 解析、LZNT1 压缩文件自动解压与 `$RECYCLE.BIN`（`$I` / `$R`）原名还原；exFAT 与 FAT32 支持嵌套已删文件夹恢复、两阶段遍历防在用簇复用劫持（FAT32 另支持 LFN / `0x05` / `NTRes` 与 O(1) 流式簇游标 + Brent 判环）与碎片不确定诚实降级提示。深度签名扫描（Deep Scan）支持 JPEG、PNG、GIF、WebP、PDF、ZIP / Office、7z、MP4 / MOV、SQLite 共 9 类结构化定界并自动复用 NTFS / exFAT / FAT32 位图屏蔽活文件。**离线磁盘镜像与虚拟磁盘只读直读**（Windows / macOS 双端免 UAC 原生可用）纯 Rust 零依赖解析 `.img` / `.raw` / `.dd` 与 Fixed/Dynamic `.vhd` / `.vhdx`（硬拒绝 Differencing 差异盘与含未回放脏日志的 VHDX），自动枚举 MBR/EBR、GPT（512B/4Kn）及裸分区，操作结束即刻释放句柄不锁文件，补齐 Unix `libc::statvfs` 空间预检并拦截写回镜像自身。本地卷内置免重启无头 UAC 只读提权助手（零写盘原语、SDDL + 双向 PID 校验 Named Pipe、父进程退出自动销毁），并提供白名单只读预览、防覆写导出与坏道补零 / SSD TRIM 提示。
- **重复文件查找与安全清理（Windows / macOS）**：采用 3 级漏斗哈希引擎（体积分桶 + 硬链接物理节点去重 → 首中尾三点采样与 64 KiB 单次全量读 → 硬件加速流式 SHA-256）；默认保护模式自动隐藏受保护的软件/运行库重复组并锁定混合组内的软件条目，智能勾选默认每组保留 1 份，手动勾选支持按需全删整组，全部清理统一仅移入系统回收站并记录审计日志。
- **硬盘 S.M.A.R.T. 健康体检、分区与只读延迟扫描（Windows 专属）**：通过原生只读 Win32 IOCTL 探测 NVMe / SATA 物理硬盘健康度、剩余寿命、实时温度、通电时长、TBW 与媒体错误/坏扇区计数，自动关联盘符并在「软件搬家」选择目标盘时提供健康预警，非管理员权限下优雅降级提示。新增只读 GPT/MBR 分区布局、`StorageAccessAlignmentProperty` 4K 对齐校验与 `FSCTL_IS_VOLUME_DIRTY` 卷脏位检查（仅提供 `chkdsk X:` 只读排查指引），以及可取消的只读坏道 / 慢扇区延迟扫描（快速 400 点抽样 / 全盘顺序扫描、固定 400 格最差优先级延迟热力图、设备断开中止与连续错误熔断，并如实区分 SSD 温控/活跃系统盘负载与物理坏道）。
- **独立隔离的「文件粉碎与空闲空间擦除」（Windows / macOS）**：与默认回收站流程完全隔离；支持 1 遍全零 / 1 遍随机（RFC 8439 ChaCha20）/ 3 遍覆写与短名重命名移除，严格复用 C1–C7 黑名单与迁移账本并拦截目录、重解析点、多硬链接、云占位及稀疏文件，审计日志全程脱敏不记录明文路径。空闲空间擦除支持 `<= 1 GiB` FAT32 兼容分片、同卷安全回退、有界动态余量监控、RAII 自动清理与断电残留检测恢复，并通过 `StorageDeviceSeekPenaltyProperty` 免管理员识别 SSD/HDD 并给出如实提示。
- **一键清理按盘符筛选与毫秒级扫描**：Windows 扫描引擎采用原生 `FindFirstFileExW`（`FIND_FIRST_EX_LARGE_FETCH`）与 Rayon 全并发实现，一次全盘扫描后纯前端按盘符即时筛选（隐藏无关项、所见即所清），回收站支持全盘汇总与单盘精准清空。
- **应用内原目录原地更新（零静默联网 + Ed25519 签名）**：无后台静默联网请求，仅在用户手动触发时检查更新。Windows 仅发布便携版 `RepoSlim.exe`（通过 `portable-latest.json` 与 `RepoSlim.exe.sig` 进行 Ed25519 / minisign 验签与防降级校验，零脚本原子热替换保留原目录与原文件名，启动静默清理 `.old`，不可写目录自动拦截提示）；macOS 保留 Universal `.app.tar.gz` + `latest.json` 自动更新链路；弹窗支持可折叠查看原始错误详情与 GitHub 公开直链手动下载兜底。

---

## 🏗️ 项目架构与 IPC 契约

```text
RepoSlim/
├── docs/
│   └── CONTRACT_v0.5.md            # 前后端冻结接口与双端视觉契约
├── src/                            # React + TypeScript + Tailwind 前端
│   ├── types/contract.ts           # 与 Rust models.rs 1:1 对齐的类型定义
│   ├── lib/                        # Tauri IPC 封装、技术栈着色、格式化工具
│   └── components/                 # 模块化视图（ScanView / ProjectCard / DryRunModal / AuditLogsView 等）
└── src-tauri/src/                  # Rust + Tauri v2 核心引擎
    ├── models.rs                   # 统一序列化数据模型（camelCase）
    ├── rules/                      # T1 锚点规则表、系统黑名单、路径规范化
    ├── scanner/v05.rs              # 并发扫描、项目聚合、源码活跃度与 ScanSessionState
    ├── cleaner/v05.rs              # 安全复核、keepRustRelease 细粒度清理与部分失败隔离
    ├── audit.rs                    # AppData JSON 审计日志原子读写
    └── commands/mod.rs             # Tauri IPC 命令入口
```

### 核心 IPC Commands
- `scan_workspace(path: String) -> ScanResult`：并发扫描、项目聚合、计算源码活跃度并刷新后端会话缓存。
- `clean_items(request: CleanRequest) -> CleanReport`：反查缓存 ID、二次安全复核、执行清理（支持 `keepRustRelease`）并写入审计日志。
- `get_audit_logs(limit?: number) -> AuditLogEntry[]`：读取本地历史审计记录。
- `get_runtime_os() -> "windows" | "macos" | "linux"`：返回运行时平台标识供 UI 主题适配。
- `get_rules()`：返回内置 T1 扫描锚点规则清单。

---

## 🛠️ 本地开发与测试

**环境要求**：Node.js 20+、Rust Stable 工具链、Tauri v2 平台依赖。

```bash
# 1. 安装前端依赖
npm install

# 2. 启动桌面开发模式（热重载）
npm run tauri dev

# 3. 运行前端核心逻辑单元测试（Vitest）
npm test

# 4. 前端类型检查与生产构建
npm run build

# 5. Rust Clippy 零告警静态检查
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings

# 6. 运行 Rust 后端单元测试与安全边界测试
cargo test --manifest-path src-tauri/Cargo.toml

# 7. 构建本地安装包
npm run tauri build
```

> CI 门禁：项目已配置 Windows / macOS 双端 GitHub Actions 工作流，每次提交自动运行 Vitest 前端单测、前端构建、Clippy `-D warnings` 零告警检查及 Rust 全量测试。

---

## 🗺️ 更新日志与贡献

完整版本变更记录请查阅 [CHANGELOG.md](CHANGELOG.md)。欢迎提 [**Issue**](https://github.com/pedestrian139/RepoSlim/issues) 或 PR：
- 补充更多语言/框架的 T1 强锚点清理规则
- 复杂工作区结构（Monorepo、Git Submodule、特殊符号链接）及 Windows 软件搬家边界场景反馈

如果 RepoSlim 帮你省下了几十 GB 空间或给你带来了工程参考，欢迎点个 **Star ⭐** 支持！