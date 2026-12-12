# RepoSlim v0.5 Beta — 前后端接口契约与视觉规范（冻结版）

> 本文档为 **v0.5 Beta 步骤 1** 冻结契约。后端 Rust DTO（`src-tauri/src/models.rs`）与前端 TypeScript 契约（`src/types/contract.ts`）必须 1:1 严格对齐（统一 `camelCase` JSON 序列化）。

---

## 1. 继承的 v0.1 安全红线（只增不减）

| 红线 | 强制要求 |
| :--- | :--- |
| **T1 强制锚点** | 保留 v0.1 全部 8 条 T1 规则（`node-modules`、`.next`、`rust-target`、`.venv`/`venv`、`__pycache__`、`.gradle`、`build`），禁止仅按目录名匹配或删除。 |
| **禁止穿透软链/联接** | 扫描与删除前均仅使用 `symlink_metadata` + `FILE_ATTRIBUTE_REPARSE_POINT` 校验，严禁跟随符号链接、macOS Alias、Windows Directory Junction。 |
| **硬编码系统禁区** | 永久拦截 `.git`、`.env`、`.ssh`、`C:\Windows`、`C:\Program Files`、`C:\ProgramData`、`/System`、`/usr`、`/bin`、`/sbin`、`/etc`、`/Library` 及用户主目录根。 |
| **Windows 超长路径** | 统一使用 `\\?\` / `\\?\UNC\` 规范化进行文件系统读写，清理进回收站前按需剥离前缀，防止超长路径绕过校验或删除失败。 |
| **占锁容错与 Dry-Run** | 单项被进程占用失败时仅记录至 `failedItems` 而不中断整批清理；前端执行前必须保留完整路径 Dry-Run 二次确认。 |

---

## 2. 核心业务规则

### 2.1 项目聚合规则（`ProjectGroup`）

命中任一可清理目录后，在扫描根 `workspacePath` 边界内向上溯源确定所属项目根 `rootPath`：

| 优先级 | 判定条件 | 结果 |
| :--- | :--- | :--- |
| **1（最高）** | 向上查找最近的包含 `.git` 目录的祖先路径 | 取该 `.git` 所在目录为 `rootPath` |
| **2（兜底）** | 未找到 `.git` 时，向上查找最外层项目锚点文件所在目录（`Cargo.toml`、`package.json`、`pyproject.toml`、`settings.gradle(.kts)`、`build.gradle(.kts)` 等） | 取最外层锚点所在目录为 `rootPath` |
| **3（单项目回退）** | 仍无法上溯至更高项目根 | 取当前命中项的直接父目录为 `rootPath` |

- 同一 `rootPath` 下所有命中项聚合为一个 `ProjectGroup`，`techTags` 为组内去重后的生态标签，`totalBloatBytes = sum(items.sizeBytes)`。
- `SlimItem.relativePath` 为相对于 `ProjectGroup.rootPath` 的规范化相对路径（统一使用 `/` 分隔便于前端展示）。

### 2.2 源码活跃度规则（`sourceActiveDays`）

| 规则项 | 定义 |
| :--- | :--- |
| **统计范围** | 仅遍历 `project_root` 内**非构建 / 非隐藏目录**的普通源码文件，取最大 `mtime` 作为 `lastModifiedTs`（Unix 毫秒时间戳 `i64`）。 |
| **排除目录** | `target/`、`node_modules/`、`dist/`、`.venv/`、`venv/`、`__pycache__/`、`.next/`、`.gradle/`、`build/`、`.git/` 及所有以 `.` 开头的隐藏目录；严禁跟随软链/Junction。 |
| **天数计算** | `sourceActiveDays = floor((now_ms - lastModifiedTs) / 86_400_000)`（下限 `0`）。 |
| **无源码回退** | 未发现有效源码文件时：`sourceActiveDays = null`，`lastModifiedTs = null`。 |
| **默认推荐策略** | `sourceActiveDays !== null && sourceActiveDays >= 30` 时 `recommendedToClean = true`；其余（`< 30` 或 `null`）一律为 `false`。 |

### 2.3 Rust 发布产物保护（`keepRustRelease`）

- 扫描命中 `rust-target`（`target/` + 同级 `Cargo.toml`）时，检测 `target/release` 是否为真实非软链目录，写入 `SlimItem.hasRustRelease`。
- 清理 `rust-target` 且 `CleanRequest.keepRustRelease == true` 时：
  - **保留** `target/` 容器与 `target/release/` 完整目录；
  - **仅清理** `target/debug`、`target/incremental` 及 `target/` 下其他非 `release` 构建缓存子项；
  - 删除每个子项前仍须独立复核黑名单与非软链/Junction 属性。

### 2.4 本地审计日志（`audit_logs.json`）

| 项目 | 规范 |
| :--- | :--- |
| **存储路径** | Tauri AppData 目录下 `audit_logs.json`（`app_data_dir()/audit_logs.json`） |
| **保留上限** | 按时间倒序最多保留最近 **200 条** `AuditLogEntry`（超限裁剪最旧记录） |
| **容错红线** | 日志读取/序列化/落盘失败**绝不得中断或回滚清理主流程**；写入失败时 `CleanReport.auditLogId` 返回 `null` |
| **状态枚举** | `"success"`（全部成功）、`"partial"`（部分成功且存在 `failedItems`）、`"failed"`（全部失败） |

---

## 3. 前后端数据契约（1:1 对齐）

> 所有 Rust 结构体与枚举均标注 `#[serde(rename_all = "camelCase")]`。时间戳统一采用 **Unix 毫秒时间戳（`i64` / `number`）**。

| Rust (`src-tauri/src/models.rs`) | TypeScript (`src/types/contract.ts`) | 字段对照 (`camelCase`) |
| :--- | :--- | :--- |
| `SlimItem` | `SlimItem` | `id: string`, `path: string`, `relativePath: string`, `category: string`, `sizeBytes: number`, `anchorFile: string`, `hasRustRelease: boolean` |
| `ProjectGroup` | `ProjectGroup` | `id: string`, `name: string`, `rootPath: string`, `sourceActiveDays: number \| null`, `lastModifiedTs: number \| null`, `techTags: string[]`, `totalBloatBytes: number`, `items: SlimItem[]`, `recommendedToClean: boolean` |
| `ScanResult` | `ScanResult` | `workspacePath: string`, `projects: ProjectGroup[]`, `totalBloatBytes: number`, `totalItems: number`, `elapsedMs: number` |
| `CleanMode` | `CleanMode` | `"recycle" \| "permanent"`（默认 `"recycle"`） |
| `CleanRequest` | `CleanRequest` | `itemIds: string[]`（项 ID 或经校验的目标路径列表，删除前强制二次安全复核）, `mode: CleanMode`, `keepRustRelease: boolean` |
| `CleanFailure` | `CleanFailure` | `path: string`, `reason: string` |
| `CleanReport` | `CleanReport` | `freedBytes: number`, `succeededCount: number`, `failedItems: CleanFailure[]`, `auditLogId: string \| null` |
| `AuditStatus` | `AuditStatus` | `"success" \| "partial" \| "failed"` |
| `AuditLogEntry` | `AuditLogEntry` | `id: string`, `timestamp: number`, `projectName: string`, `projectRoot: string`, `cleanedItems: string[]`, `freedBytes: number`, `mode: CleanMode`, `status: AuditStatus`, `errorMsg: string \| null` |

---

## 4. Tauri Commands 签名契约

```rust
// Rust 后端目标命令签名（步骤 1 在 commands::v05 中以 stub 对齐编译，保留 v0.1 命令至切换步骤）
#[tauri::command]
pub async fn scan_workspace(path: String) -> Result<ScanResult, String>;

#[tauri::command]
pub async fn clean_items(request: CleanRequest) -> Result<CleanReport, String>;

#[tauri::command]
pub async fn get_audit_logs(limit: Option<usize>) -> Result<Vec<AuditLogEntry>, String>;

#[tauri::command]
pub fn get_runtime_os() -> String; // "windows" | "macos" | "linux"
```

| Command 名称 | 前端 `invoke` 参数对象 | 返回类型 (`Promise<T>`) | 说明 |
| :--- | :--- | :--- | :--- |
| `scan_workspace` | `{ path: string }` | `ScanResult` | 扫描工作区并返回按项目聚合的结果（`spawn_blocking`） |
| `clean_items` | `{ request: CleanRequest }` | `CleanReport` | 二次复核后执行清理并尽力追加审计日志（`spawn_blocking`） |
| `get_audit_logs` | `{ limit?: number }` | `AuditLogEntry[]` | 读取本地 `audit_logs.json`（默认返回全部 <= 200 条） |
| `get_runtime_os` | 无参数 | `RuntimeOS` | 同步返回 `"windows" \| "macos" \| "linux"` |

---

## 5. 双端原生 UI 与配色规范

### 5.1 双端系统原生蓝（主交互色）与珊瑚橙限定用途

主交互强调色（主按钮、导航选中态、勾选框、焦点环）回归**双端系统原生蓝**；**珊瑚橙仅用于 RepoSlim Logo 与 Rust 生态标签**，不作为全局交互主色。

| 语义 Token | CSS 变量 | Windows (Fluent 2) | macOS (Apple HIG) | 用途 |
| :--- | :--- | :--- | :--- | :--- |
| 系统主强调色（浅色） | `--rs-accent` | `#0067C0` | `#007AFF` | 主操作按钮、选中态指示、表单控件高亮 |
| 系统悬停色（浅色） | `--rs-accent-hover` | `#005A9E` | `#0063D1` | 主按钮 Hover / Active 反馈 |
| 系统主强调色（暗色） | `--rs-accent-dark` | `#60CDFF` | `#0A84FF` | 暗色模式下的高亮控件、图标与焦点环 |
| Logo / Rust 标签色 | `--rs-brand-coral` | `#F05232` | `#F05232` | **仅限** Logo 品牌标识与 Rust 标签 |
| Logo / Rust 悬停色 | `--rs-brand-coral-hover` | `#D94224` | `#D94224` | **仅限** Logo / Rust 标签悬停态 |
| Logo / Rust 暗色提亮 | `--rs-brand-coral-dark` | `#FF6B4A` | `#FF6B4A` | **仅限**暗色模式下的 Logo / Rust 标签 |

### 5.2 平台探测与 90/10 CSS 变量体系

启动时调用 `get_runtime_os()` 并在文档根节点挂载属性：

```html
<html data-os="windows"> <!-- 或 "macos" / "linux" -->
```

| 维度 | Windows (`data-os="windows"`, Fluent 2) | macOS (`data-os="macos"`, Apple HIG) |
| :--- | :--- | :--- |
| **背景与材质** | 纯色多层炭黑/浅灰层级（**严禁**在 Win10 开启 Acrylic/模糊特效，避免拖窗掉帧） | 半透明质感侧边栏（`backdrop-filter` / vibrancy） |
| **导航选中态** | 左侧 `3px` 系统原生蓝（`var(--rs-accent)`）竖向指示条 + 轻度底色 | 系统原生蓝胶囊圆角（pill）选中高亮背景 |
| **顶部安全区** | 标准顶部间距（`0px` 交通灯预留） | 顶部为红黄绿交通灯留白安全区（`38px`） |
| **系统字体栈** | `"Segoe UI Variable", "Segoe UI", system-ui, sans-serif` | `-apple-system, BlinkMacSystemFont, "SF Pro Text", "SF Pro Display", sans-serif` |
