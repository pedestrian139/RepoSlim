# RepoSlim — Development Log & Session Handoff

## Roadmap & Milestones

| Milestone | Theme | Core Scope | Status |
| :--- | :--- | :--- | :--- |
| **v0.1 Alpha** | T1 构建产物 + 沙盒闭环 | Tauri v2 脚手架、T1 规则引擎、只读扫描、安全清理、沙盒全链路验证 | `In Progress (Day 2+3 Done)` |
| **v0.5 Beta** | 现代 UI + 安全兜底 + 公开测试 | 现代仪表盘 UI、回收站优先与二次校验兜底、误删防护加固、早期用户公测 | `Planned` |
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

- [ ] **Day 4: 安全清理引擎（`cleaner` 模块）**
  - **目标**：实现回收站优先（`trash`）与永久删除双模式；删除前二次复核锚点、黑名单与非软链接属性；妥善处理只读文件与 Windows 超长路径，输出逐项清理结果与释放字节数。
  - **验收标准**：`cargo test cleaner` 在沙盒中完成删除闭环：合法产物被清除，无锚点目录、黑名单目录及软链接指向的真实目标完好无损。

- [ ] **Day 5: Tauri IPC 命令层与前端类型契约（`commands` + `src/types/`）**
  - **目标**：实现 `get_rules`、`scan_directory`、`clean_items` 等 Tauri Commands 及统一错误/进度事件模型，在 `src/types/` 中建立与 Rust DTO 1:1 对应的 TypeScript 类型定义。
  - **验收标准**：`cargo test` 与 `npx tsc --noEmit` 均通过，前后端字段与序列化格式完全一致。

- [ ] **Day 6: Alpha 最小可用前端界面（扫描 → 勾选 → 清理闭环）**
  - **目标**：搭建单页 Alpha 界面，接通原生目录选择、扫描触发与列表展示（路径、规则标签、体积、锚点依据）、多选/全选及带风险提示的二次确认清理流程，实时展示释放空间结果。
  - **验收标准**：`npm run build` 无报错；启动桌面端在假数据沙盒目录跑通「选择 → 扫描 → 清理 → 结果反馈」全流程。

- [ ] **Day 7: 边界集成测试与 v0.1 Alpha 冻结**
  - **目标**：补全沙盒端到端集成测试（空目录、权限拒绝、并发请求、软链接逃逸防护），补充基础 `README.md` 与安全说明，整理交付清单并准备 `v0.1.0-alpha` 标签。
  - **验收标准**：`cargo test` 全绿、`npm run build` 通过，沙盒全链路手工复核无缺陷。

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
  - Helpers: `scan_directory(root) -> Result<ScanResult, ScanError>`, `scan_directory_with_rules(root, rules)`

### Tauri Commands & Events
- *(None yet — starts on Day 5)*

### Frontend Types (`src/types/`)
- *(None yet — starts on Day 5)*

---

## Next Session Handoff

- **Current Target**: **合并后的 Day 3（原 Day 4 + Day 5）— 安全清理引擎（`cleaner`）+ Tauri IPC 命令层（`commands`）与前端 TS 类型对齐（`src/types/`）**
- **Prerequisites**: Day 2+3（`rules` + `scanner`）已完成且 `cargo test` 全绿；`sandbox-mock/` 可通过 `npm run sandbox:reset` 随时重建。
- **Scope**:
  - `src-tauri/src/cleaner/`：实现回收站优先（`trash`）与永久删除双模式；删除前二次复核黑名单、`match_directory` 锚点与 `is_symlink_or_reparse`；妥善处理只读文件（如 `readonly-pkg/locked.txt`）与 Windows `\\?\` 超长路径；输出逐项清理结果与释放字节数。
  - `src-tauri/src/commands/` & `src-tauri/src/lib.rs`：实现并注册 `get_rules`、`scan_directory`、`clean_items` 等 Tauri Commands 及统一错误/进度模型。
  - `src/types/`：建立与 `CleanRule`、`ScanItem`、`ScanResult`、清理请求/响应 DTO 1:1 对齐的 TypeScript 类型契约。
- **Verification**:
  - `cargo test --manifest-path src-tauri/Cargo.toml` 全绿（含 `cleaner` 在沙盒中的安全删除与陷阱保护单测）。
  - `npx tsc --noEmit` 通过，确认前后端类型字段与 `camelCase` 序列化契约完全一致。
