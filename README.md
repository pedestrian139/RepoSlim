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

| 系统 | 推荐文件 | 体积 | 适用场景 |
| :--- | :--- | :--- | :--- |
| **Windows（安装版）** | `RepoSlim_0.5.0_x64-setup.exe` | ~2.2 MB | 标准安装向导，自动创建快捷方式与卸载入口 |
| **Windows（绿色版）** | `RepoSlim_v0.5.0-beta.1_x64_portable.exe` | ~10.0 MB | 单文件免安装，双击直接运行 |
| **macOS（通用版）** | `RepoSlim_0.5.0_universal.dmg` | ~7.4 MB | Apple Silicon (M 系列) 与 Intel 通用，拖入应用程序即可 |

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

### 1. 项目聚合与真实源码活跃度算法
- **防越界向上溯源 (`ProjectGroup`)**：对每个命中的构建目录向上追溯所属项目根路径，**严格锁定溯源边界不超过用户传入的 `workspace_path`**——优先匹配最近的 `.git` 目录，无 `.git` 时回退至工作区内包含项目锚点文件的最外层目录，将混合仓库（如 Tauri 根目录 `node_modules` + `src-tauri/target`）自动归并至同一张卡片。
- **抗干扰活跃度统计 (`sourceActiveDays`)**：计算项目活跃天数时跳过 `.git`、`target`、`node_modules`、`dist`、`build`、`.next`、`.venv` 等生成目录与隐藏缓存，不跟随符号链接，仅取真实源码文件的最新 `mtime`，避免构建或索引行为刷新项目活跃时间。

### 2. 纵深安全边界
| 防御维度 | 实现方式 |
| :--- | :--- |
| **T1 强锚点校验** | 仅当同级目录存在对应项目锚点（如 `package.json`、`Cargo.toml`、`pyproject.toml` / `pyvenv.cfg` 等）时才识别为合法目标，无锚点同名目录零误报。 |
| **IPC 防任意路径注入** | 扫描结果在后端通过 `ScanSessionState`（`Arc<Mutex<HashMap<...>>>`）缓存 `item_id -> 校验后元数据`。`clean_items` 仅接受 `item_id` 反查，**不信任前端传入的任意路径字符串**，且删除前再次执行安全边界复核。 |
| **防软链 / Junction 穿透** | 扫描与删除全程检测元数据，绝不跟随符号链接与 Windows NTFS Junction，防止递归删除穿透至外部真实数据目录。 |
| **系统禁区与权限容错** | 内置系统核心目录与磁盘根目录黑名单；Windows 下兼容长路径与只读文件属性剥离；单个条目因进程占用失败时记录至 `failedItems`，不中断批量清理流程。 |
| **强制 Dry-Run 与回收站默认** | 默认采用系统回收站模式；无论回收站或彻底删除，UI 层均强制经过 Dry-Run 确认弹窗并锁定并发重复提交。 |

### 3. Rust `target/release` 细粒度保护 (`keepRustRelease`)
- 扫描阶段检测 Rust `target/` 下是否存在非软链的 `release` 子目录（`hasRustRelease`）。
- 开启保护后清理 `target/` 时，**不删除 `target` 根目录**，而是遍历其直接子项，跳过 `release`（Windows 下大小写不敏感匹配），仅清理 `debug`、`incremental`、`doc` 等中间产物，保住耗时的 Release 编译成果。

### 4. 原子化本地审计日志
- 每次清理按项目汇总生成 `AuditLogEntry`（记录状态 `success / partial / failed`、释放字节数、Unix 毫秒时间戳及明细），写入系统 AppData 目录下的 `audit_logs.json`。
- 采用**同目录临时文件写入 + `rename` 覆盖**的原子策略，防止异常中断写坏 JSON；自动按时间倒序截断保留最新 **200 条**，且日志 I/O 异常仅输出警告，不阻塞或覆盖清理主流程。

### 5. 双端原生适配与性能取舍
- 启动时调用 `get_runtime_os` 在 `<html>` 挂载 `data-os="windows" | "macos"`，90% 组件共用 + 10% CSS 令牌差异：
  - **Windows (Fluent 2)**：采用纯色多层层级（主动规避在 Win10 下易引发拖窗掉帧的 Acrylic 模糊），启动钩子切换无边框沉浸顶栏并绘制原生比例控制键。
  - **macOS (Apple HIG)**：采用 `titleBarStyle: "Overlay"` 保留原生圆角与红黄绿交通灯，融合半透明质感侧边栏与胶囊选中态。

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

# 3. 运行 Rust 后端单元测试与安全边界测试（含项目聚合、活跃度隔离、release 保护、防软链穿透、审计截断等 37 项用例）
cargo test --manifest-path src-tauri/Cargo.toml

# 4. 前端类型检查与生产构建
npm run build

# 5. 构建本地安装包
npm run tauri build
```

---

## 🗺️ 反馈与贡献

目前为 `v0.5 Beta` 公开测试阶段，欢迎提 [**Issue**](https://github.com/pedestrian139/RepoSlim/issues) 或 PR：
- 补充更多语言/框架的 T1 强锚点清理规则（如 Java/Gradle、Go、Unity、C/C++ CMake、.NET 等）
- 复杂工作区结构（Monorepo、Git Submodule、特殊符号链接）的边界问题反馈

如果 RepoSlim 帮你省下了几十 GB 空间或给你带来了工程参考，欢迎点个 **Star ⭐** 支持！