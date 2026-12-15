# Changelog

本项目遵循语义化版本规范，记录每个发布版本的核心功能变更与工程改进。

## [0.6.1]

### 修复与安全加固
- **迁移引擎 UTF-8 路径切片修复**：将 `migrator` 前缀剥离逻辑改为基于 `as_bytes()` 安全字节切片，彻底消除 `D:\中文软件` 等多字节路径触发 UTF-8 边界 Panic 的隐患。
- **迁移/回迁临时目录冲突拦截**：在 `preflight` 与事务入口通过 `symlink_metadata` 预检 `.__reposlim_staging__`、`.__reposlim_bak__` 与 `.__reposlim_restore__`，若已存在则直接报错拦截，禁止非 WAL 恢复路径自动删除。
- **交换窗口二次快照复核**：在正向迁移删除原备份目录前、以及无损回迁删除原目标目录前，再次校验快照一致性，封堵 `Verifying -> Swapping` 写入窗口；检测到变更时严禁删除旧数据并自动回滚。
- **回迁 WAL 崩溃恢复防误删**：收紧 `RestoringSwapping` 崩溃恢复判定，严禁仅凭 `<source>` 为普通目录而删除 `<target>`，存在冲突目录或未推进至 `RestoringCleaning` 终态时完整保留真实数据与 WAL 账本。
- **清理引擎全路径链祖先 Junction 防穿透**：新增共享 `has_reparse_ancestor` 校验，在工作区扫描入口与回收站/永久删除前复核从卷根到目标的每一级祖先路径，阻断上级目录联接点穿透与 TOCTOU 替换风险。
- **回迁进程锁检测与复制期取消体验**：回迁前改为对真实数据目录 `targetPath` 执行 Restart Manager 占用检测；细化回迁阶段事件（`restoring -> verifying -> swapping -> cleaning`），解锁复制阶段的取消按钮并保持原子切换期严格锁定。

## [0.6.0]

### 新增
- **15 大技术栈 T1 清理规则与 IDE 矢量图标 UI**
  - 扩充至 **40 条强锚点 T1 清理规则**，覆盖 Node.js/前端、Rust、Python、Java（Gradle/Maven）、C/C++（CMake）、C#/.NET、Swift、Zig、Scala、Elixir、Flutter、Unity、Godot、Unreal。
  - 上线 Antigravity 风格紧凑技术栈矢量图标胶囊，提升项目卡片辨识度与信息密度。
- **Windows 专属「软件搬家」独立模块**
  - 新增侧边栏独立入口（macOS 端保持专注代码构建产物清理）。
  - 采用「常用软件」与「高阶迁移（开发者大户 / 已安装 Win32 / 自定义绿色软件目录）」双区隔离设计，高阶入口配备三项勾选安全门禁。
  - 构建 5 层安全防线：静态红线预检（拦截系统目录、公共容器、重解析点、云盘占位符、虚拟磁盘、系统服务及强沙盒浏览器）、Windows Restart Manager 进程占用检测与两段式温和关闭、WAL 原子事务状态机与崩溃自检恢复、NTFS Junction 无损跨盘迁移与一键回迁。
  - 引入单二进制自拉起按需 UAC 提权通道与 `Program Files` 目标目录 ACL 收紧，主进程始终以普通权限运行，全程零外部壳命令。
- **结构化错误码与设置页速查**
  - 统一 `RS-MIG-*`、`RS-UAC-*`、`RS-SCN-*` 结构化错误码，提供友好中文提示与可折叠技术详情。
  - 在「设置 → 数据与关于」内置错误码速查表，便于排查扫描、迁移与提权异常。
- **工程质量保障**
  - 新增 Vitest 前端核心逻辑单元测试（`npm test`）。
  - 接入 Windows / macOS 双端 GitHub Actions CI 与 `cargo clippy --all-targets -- -D warnings` 零告警门禁。

## [0.5.0-beta.1]

### 新增
- 项目级并发扫描聚合（`ProjectGroup`）与抗干扰源码活跃度统计（`sourceActiveDays`）。
- T1 强锚点校验、IPC `ScanSessionState` 防路径注入、防符号链接 / Junction 穿透、强制 Dry-Run 确认与默认移入系统回收站。
- Rust `target/release` 细粒度保护（`keepRustRelease`）。
- AppData 原子化本地审计日志（`audit_logs.json`，保留最近 200 条）。
- Windows（Fluent 2）与 macOS（Apple HIG）双端原生界面适配。
