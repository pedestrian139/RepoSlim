# RepoSlim — Development Log & Session Handoff

## v0.5.0-beta.1 里程碑（2026-12-13）

- **品牌视觉**：替换全新珊瑚橙极简几何 `R` 图标（全套 Windows / macOS 尺寸）。
- **后端引擎**：按项目聚合扫描（`ProjectGroup`）；源码真实活跃天数统计（`sourceActiveDays`，排除构建/隐藏目录）；Rust `target/release` 保护（`keepRustRelease`）；AppData 本地原子写入 JSON 审计日志（`audit_logs.json`，保留最近 200 条）。
- **双端前端**：基于 `get_runtime_os` 自动适配 Windows Fluent 2 / macOS Apple HIG 样式；一体化沉浸顶栏（Windows 自绘三键 + macOS 原生交通灯）；空间占比仪表盘；按项目 / 按体积双视图；Dry-Run 二次确认弹窗。

## Roadmap & Milestones

| Milestone | Theme | Core Scope | Status |
| :--- | :--- | :--- | :--- |
| **v0.1 Alpha** | T1 构建产物 + 沙盒闭环 | Tauri v2 脚手架、T1 规则引擎、只读扫描、安全清理、沙盒全链路验证 | `v0.1 Alpha 已完成` |
| **v0.5 Beta** | 现代 UI + 安全兜底 + 公开测试 | 现代仪表盘 UI、回收站优先与二次校验兜底、误删防护加固、早期用户公测 | `Next (Step 1: 冻结接口契约)` |
| **v0.8 RC** | 双端 CI + T2 全局缓存 + T3 AI 模型扫描 | GitHub Actions (Win/macOS) 自动构建打包、T2 包管理器全局缓存、T3 本地 AI 模型（Ollama/HF/LM Studio）扫描 | `Planned` |
| **v1.0 正式版** | AI 模型无痛外接盘迁移 + i18n | AI 模型安全迁移至外接盘（软链/配置接管与回滚）、中英双语 i18n、正式发布 | `Planned` |

---

## v0.1 Alpha — 7-Day Micro-Task Plan

- [x] **Day 1: 项目脚手架与假数据沙盒脚本**
  - **目标**：初始化 Tauri v2 + React + TypeScript + Tailwind CSS 工程，建立 `src-tauri/src/{rules,scanner,cleaner,commands}` 与 `src/types/` 目录骨架；编写跨平台假数据沙盒生成脚本（含合法 T1 产物、无锚点同名目录、软链接/Windows Junction、`.git`/`.env` 敏感目录、超长路径用例）。
  - **验收标准**：`cargo check` 与 `npm run build` 均通过；运行沙盒脚本可一键生成并重置测试目录。
  - **完成记录**：已完成 `docs: init GEMINI.md and DEV_LOG.md` 初始提交（`8d96f44`）；初始化 Tauri v2 (`2.13`) + React 19 + TS + Tailwind v4 脚手架与四模块骨架；完成 `scripts/create-sandbox.mjs`（Windows 使用 `junction` 联接，超长路径 438 字符，含只读文件与黑名单陷阱，`sandbox-mock/` 已加入 `.gitignore`）；`npm run build`、`npm run sandbox:reset`（双次幂等验证）与 `cargo check` 均零错通过。

- [x] **Day 2: T1 规则引擎与安全卫士（`rules` 模块）** *(与 Day 3 合并完成)*
  - **目标**：实现 T1 清理规则注册表（Node `node_modules`、Rust `target`、Python `.venv`/`__pycache__`、Java/Gradle/Next 等常见构建产物）、强制锚点校验、硬编码系统/敏感目录黑名单及 Windows `\\?\` 超长路径规范化。
  - **验收标准**：`cargo test rules` 全绿，覆盖合法锚点命中、缺锚点拒绝、黑名单拦截与超长路径规范化。
  - **完成记录**：在 `src-tauri/src/rules/{mod.rs,registry.rs,blacklist.rs,path_norm.rs}` 实现 8 条内置 T1 规则（`node-modules`、`.next`、`target`、`.venv`、`venv`、`__pycache__`、`.gradle`、`build`）、`SiblingFile`/`InternalFile`/`SiblingExtension`/`InternalExtension` 强制锚点校验、大小写不敏感与词法折叠的 `.git`/`.env`/`.ssh`/Win/macOS 系统目录/用户主目录根黑名单、Windows `\\?\` 与 `\\?\UNC\` 幂等超长路径规范化及 `FILE_ATTRIBUTE_REPARSE_POINT` 检出；`cargo test` 全量通过。

- [x] **Day 3: 高速只读扫描引擎（`scanner` 模块）** *(与 Day 2 合并完成)*
  - **目标**：实现并发只读目录遍历，严格禁止穿透软链接与目录联接，命中可清理产物后立即剪枝不重复下钻，精确统计体积与文件数并输出 `ScanResult`。
  - **验收标准**：`cargo test scanner` 在沙盒中精准命中全部合法 T1 项，0 误报（跳过无锚点、软链接/Junction、黑名单项），体积统计准确。
  - **完成记录**：在 `src-tauri/src/scanner/mod.rs` 基于 `rayon` 实现只读并发扫盘；全程使用 `symlink_metadata` + `is_symlink_or_reparse` 拦截软链接与 Windows Junction；命中 T1 规则即剪枝并发统计 `size_bytes` 与 `file_count`；`tempfile` 隔离单测（含 `mklink /J` 路径规范化）及 `sandbox-mock/` 集成测试全部通过。

- [x] **Day 4: 安全清理引擎（`cleaner` 模块）** *(合并为新 Day 3 完成)*
  - **目标**：实现回收站优先（`trash`）与永久删除双模式；删除前二次复核锚点、黑名单与非软链接属性；妥善处理只读文件与 Windows 超长路径，输出逐项清理结果与释放字节数。
  - **验收标准**：`cargo test cleaner` 在沙盒中完成删除闭环：合法产物被清除，无锚点目录、黑名单目录及软链接指向的真实目标完好无损。
  - **完成记录**：在 `src-tauri/src/cleaner/mod.rs` 实现 `CleanMode`（`Trash` 默认 / `Permanent`）安全清理引擎；删除前强制执行 `verify_target_before_delete`（空路径拦截、黑名单校验、`symlink_metadata` + `is_symlink_or_reparse` 拦截软链接/Windows Junction、`match_directory_with_rules` 锚点复核及可选 `rule_id` 校验）；`Trash` 模式剥离 `\\?\` / `\\?\UNC\` 前缀并复用 `scanner::measure_directory_size`；`Permanent` 模式使用 `\\?\` 长路径与 `rayon` 并行递归删除，清除只读标记且遇到内部软链接/Junction 仅删链接本身不穿透目标；单测覆盖只读/超长路径/内部 Junction/四大陷阱/批量容错与 `camelCase` Serde 契约，`cargo test` 全绿。

- [x] **Day 5: Tauri IPC 命令层与前端类型契约（`commands` + `src/types/`）** *(合并为新 Day 3 完成)*
  - **目标**：实现 `get_rules`、`scan_directory`、`clean_items` 等 Tauri Commands 及统一错误/进度事件模型，在 `src/types/` 中建立与 Rust DTO 1:1 对应的 TypeScript 类型定义。
  - **验收标准**：`cargo test` 与 `npx tsc --noEmit` 均通过，前后端字段与序列化格式完全一致。
  - **完成记录**：在 `src-tauri/src/commands/mod.rs` 实现 `get_rules`、`scan_directory`、`clean_items`（扫描与清理均通过 `tauri::async_runtime::spawn_blocking` 异步卸载，统一返回 `Result<T, String>`）并注册至 `src-tauri/src/lib.rs`；在 `src/types/cleaner.ts`、`src/types/index.ts` 建立 1:1 前端类型契约，在 `src/lib/tauri.ts` 封装 `getRules`/`scanDirectory`/`cleanItems`；`cargo test` 与 `npx tsc --noEmit` 均通过。

- [x] **Day 6: Alpha 最小可用前端界面（扫描 → 勾选 → 清理闭环）** *(合并为新 Day 4 完成)*
  - **目标**：搭建单页 Alpha 界面，接通原生目录选择、扫描触发与列表展示（路径、规则标签、体积、锚点依据）、多选/全选及带风险提示的二次确认清理流程，实时展示释放空间结果。
  - **验收标准**：`npm run build` 无报错；启动桌面端在假数据沙盒目录跑通「选择 → 扫描 → 清理 → 结果反馈」全流程。
  - **完成记录**：在 `src-tauri/src/lib.rs` 注册 `tauri_plugin_dialog::init()` 并在 `src-tauri/capabilities/default.json` 补全 `"dialog:default"` 权限；完成 `src/App.tsx`、`src/components/ConfirmCleanModal.tsx`、`src/lib/format.ts`，实现原生目录选择 + 路径粘贴、扫描概览条、含生态标签与锚点依据的结果列表、回收站/彻底删除模式切换、完整路径 Dry-Run 二次确认弹窗，以及成功移除列表与失败详情保留反馈。

- [x] **Day 7: 边界集成测试与 v0.1 Alpha 冻结** *(合并为新 Day 4 完成)*
  - **目标**：补全沙盒端到端集成测试（空目录、权限拒绝、并发请求、软链接逃逸防护），补充基础 `README.md` 与安全说明，整理交付清单并准备 `v0.1.0-alpha` 标签。
  - **验收标准**：`cargo test` 全绿、`npm run build` 通过，沙盒全链路手工复核无缺陷。
  - **完成记录**：补全根目录 `README.md`（定位、8 条 T1 规则与锚点、5 条安全红线、本地开发与沙盒命令）；完成 15 项手工安全边界实测并全部通过（涵盖无锚点 0 误报、系统禁区拦截、进程文件占用容错、只读与特殊字符路径、超长路径、回收站与永久删除双模式、以及嵌套 Junction 绝不穿透验证），v0.1 Alpha 正式收官。

---

## Implemented Contracts

> *(Updated automatically after each Day's acceptance passes. Future sessions read this instead of scanning the repo.)*

### Rust Structs / Enums
- `rules::registry` (`#[serde(rename_all = "camelCase")]`, `Ecosystem`为 `kebab-case`):
  - `enum Ecosystem { Node, Rust, Python, JavaGradle }`
  - `enum AnchorSpec { SiblingFile(&'static str), InternalFile(&'static str), SiblingExtension(&'static str), InternalExtension(&'static str) }` (`tag = "kind", content = "value"`)
  - `struct CleanRule { id: &'static str, name: &'static str, ecosystem: Ecosystem, target_dir: &'static str, anchors: &'static [AnchorSpec], description: &'static str }`
  - `struct RuleMatch { rule_id: &'static str, rule_name: &'static str, ecosystem: Ecosystem, anchor_path: PathBuf }`
  - Helpers: `default_rules()`, `match_directory(dir)`, `match_directory_with_rules(dir, rules)`, `is_blacklisted(path)`, `is_symlink_or_reparse(meta)`, `normalize_windows_long_path(path)`, `strip_verbatim_prefix(path)`, `to_fs_path(path)`
- `scanner` (`#[serde(rename_all = "camelCase")]`):
  - `struct ScanItem { path: PathBuf, rule_id: String, rule_name: String, ecosystem: Ecosystem, anchor_path: PathBuf, size_bytes: u64, file_count: u64 }`
  - `struct ScanResult { root_path: PathBuf, items: Vec<ScanItem>, total_reclaimable_bytes: u64, duration_ms: u64, skipped_count: u64, permission_denied_count: u64 }`
  - `enum ScanError { BlacklistedRoot(String), SymlinkRoot(String), NotFound(String), NotADirectory(String), Io(String) }` (`tag = "kind", content = "message"`)
  - Helpers: `scan_directory(root) -> Result<ScanResult, ScanError>`, `scan_directory_with_rules(root, rules)`, `measure_directory_size(dir) -> u64`
- `cleaner` (`#[serde(rename_all = "camelCase")]`):
  - `enum CleanMode { Trash (default), Permanent }` (`"trash"` | `"permanent"`)
  - `struct CleanRequestItem { path: PathBuf, rule_id: Option<String> }` (`#[serde(default)]` on `rule_id`)
  - `struct CleanItemResult { path: PathBuf, rule_id: Option<String>, success: bool, freed_bytes: u64, error: Option<String> }`
  - `struct CleanResult { mode: CleanMode, items: Vec<CleanItemResult>, succeeded_count: u64, failed_count: u64, total_freed_bytes: u64, duration_ms: u64 }`
  - Helpers: `prepare_trash_path(path) -> PathBuf`, `clean_items(items, mode) -> CleanResult`, `clean_items_with_rules(items, mode, rules) -> CleanResult`

### Tauri Commands & Events
- Registered in `src-tauri/src/lib.rs` (`tauri::generate_handler!`), unified return `Result<T, String>`:
  - `get_rules() -> Result<Vec<CleanRule>, String>`
  - `scan_directory(root_path: String) -> Result<ScanResult, String>` (Tauri v2 JS arg: `{ rootPath }`; runs via `spawn_blocking`)
  - `clean_items(items: Vec<CleanRequestItem>, mode: CleanMode) -> Result<CleanResult, String>` (Tauri v2 JS arg: `{ items, mode }`; runs via `spawn_blocking`)

### Frontend Types (`src/types/`), IPC Wrapper (`src/lib/`), & Alpha UI (`src/`)
- `src/types/cleaner.ts` (re-exported by `src/types/index.ts`): `Ecosystem`, `AnchorSpec`, `CleanRule`, `ScanItem`, `ScanResult`, `CleanMode`, `CleanRequestItem`, `CleanItemResult`, `CleanResult`
- `src/lib/tauri.ts`: `getRules()`, `scanDirectory(rootPath)`, `cleanItems(items, mode = 'trash')`
- `src/lib/format.ts`: `formatBytes`, `formatDuration`, `stripExtendedPrefix`, `getAnchorLabel`, `ECOSYSTEM_META`
- `src/App.tsx` & `src/components/ConfirmCleanModal.tsx`: Alpha MVP 单页界面（集成 `@tauri-apps/plugin-dialog`，后端 `src-tauri/src/lib.rs` 注册 `tauri_plugin_dialog::init()`、`src-tauri/capabilities/default.json` 开启 `"dialog:default"`）

---

## Next Session Handoff

- **Current Target**: **v0.5 Beta 第一步 — 冻结 Beta 新增接口契约**
- **Prerequisites**: v0.1 Alpha 已收官并通过 15 项手工安全边界实测；现有 `rules`、`scanner`、`cleaner`、`commands` 与 `src/types/cleaner.ts` 契约稳定。
- **Scope**:
  - 在不破坏 v0.1 Alpha 已有字段的前提下，设计并冻结 v0.5 Beta 新增前后端接口契约（Rust DTO + Tauri Commands + `src/types/` TypeScript 类型与 IPC 封装占位/定义）：
    1. **源码活跃度天数**：计算项目（排除目标缓存目录后的源码）最近活跃距今天数（如 `lastModifiedDays` / `activityDays`），用于辅助判断“近期活跃 vs 长期沉睡”项目。
    2. **默认勾选建议**：基于活跃度与规则策略输出推荐勾选标记及原因（如 `recommendedClean` / `suggestionReason`），兼顾“活跃项目默认谨慎、沉睡项目优先推荐”。
    3. **本地 JSON 清理审计日志**：定义清理审计记录结构体与读写 Command 契约（时间、模式、目标路径、释放字节、成功/失败状态等，写入应用本地数据目录），记录每次清理可追溯凭据。
  - 明确前后端目录隔离边界（`src-tauri/` 后端引擎/命令 vs `src/` 前端仪表盘 UI），为后续多会话或并行开发做好契约锁定。
- **Verification**:
  - 契约文档（`DEV_LOG.md` `Implemented Contracts`）与 `src/types/`、`src-tauri/src/` 结构体序列化命名（`camelCase`）及可选字段默认值（`#[serde(default)]`）完全对齐。
  - `cargo test --manifest-path src-tauri/Cargo.toml` 与 `npx tsc --noEmit` 保持全绿。
