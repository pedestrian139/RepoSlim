# Changelog

本项目遵循语义化版本规范，记录每个发布版本的核心功能变更与工程改进。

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
