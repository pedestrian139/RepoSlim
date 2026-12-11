# RepoSlim

> 跨平台（Windows 10/11 + macOS）开发者磁盘清理工具，基于 **Rust + Tauri v2 + React + TypeScript + Tailwind CSS** 构建。
> 专注安全清理本地项目构建产物与依赖缓存，默认回收站优先，拒绝盲删。

## 当前支持范围（v0.1 Alpha — T1 项目构建产物）

v0.1 Alpha 内置 8 条 T1 清理规则，所有目标均需通过**强制锚点校验**后才会被命中：

| 生态 | 扫描目标目录 | 强制锚点依据 |
| :--- | :--- | :--- |
| **Node.js** | `node_modules` | 同级存在 `package.json` |
| **Node.js (Next.js)** | `.next` | 同级存在 `package.json` |
| **Rust** | `target` | 同级存在 `Cargo.toml` |
| **Python** | `.venv` / `venv` | 内部存在 `pyvenv.cfg` |
| **Python** | `__pycache__` | 同级存在 `.py` 文件或内部存在 `.pyc` 文件 |
| **Java / Gradle** | `.gradle` | 同级存在 `build.gradle` / `build.gradle.kts` / `settings.gradle` / `settings.gradle.kts` |
| **Java / Gradle** | `build` | 同级存在 `build.gradle` / `build.gradle.kts` / `settings.gradle` / `settings.gradle.kts` |

## 5 条核心安全红线

1. **强制锚点校验（Mandatory Anchor Validation）**：绝不按目录名盲删；扫描阶段与清理前二次复核均强制验证对应项目锚点文件存在。
2. **禁止穿透软链接与目录联接（No-Follow Symlinks / Junctions）**：全程仅检查 `symlink_metadata` 与 Windows Reparse Point 属性，拒绝遍历或穿透删除软链接、macOS 别名及 Windows Directory Junction。
3. **硬编码敏感与系统目录黑名单**：永久阻止扫描或删除 `.git`、`.env`、`.ssh`、`C:\Windows`、`C:\Program Files`、`C:\ProgramData`、`/System`、`/usr`、`/bin`、`/sbin`、`/etc`、`/Library` 及用户主目录根本身。
4. **Windows 超长路径规范化**：正确处理 Windows `\\?\` 与 `\\?\UNC\` 扩展路径前缀，防止深层 `node_modules` 触发路径超限或绕过黑名单/锚点校验。
5. **沙盒优先测试（Sandbox-First Testing）**：每次扫描与清理逻辑变更均先在假数据沙盒（`sandbox-mock/`）完成自动化与手工闭环验证，再接触真实项目目录。

## 本地开发与沙盒测试

### 前置依赖
- Node.js 20+
- Rust Toolchain (`cargo`, `rustc`)
- Tauri v2 系统依赖（Windows 需 WebView2 + MSVC Build Tools；macOS 需 Xcode Command Line Tools）

### 常用命令

```bash
# 1. 生成或重置假数据沙盒（含合法 T1 产物、无锚点同名陷阱、软链接/Junction、黑名单与超长路径用例）
node scripts/create-sandbox.mjs
# 或
npm run sandbox:reset

# 2. 运行 Rust 核心单元测试（rules / scanner / cleaner / commands）
cargo test --manifest-path src-tauri/Cargo.toml

# 3. 前端类型检查与构建
npx tsc --noEmit
npm run build

# 4. 启动桌面端开发模式
npm run tauri dev
```

## Alpha 阶段测试提示

- 当前为 **v0.1 Alpha** 早期验证版本，**强烈建议先运行 `node scripts/create-sandbox.mjs`**，在桌面端选择项目内的 `sandbox-mock/` 目录进行「扫描 → 勾选 → 清理 → 重置复测」全链路体验。
- 默认清理模式为**移入回收站**；切换至**彻底删除**将直接从磁盘移除文件且不可恢复，请务必在二次确认弹窗中仔细核对完整目标路径清单。
- 清理 `sandbox-mock/` 后，可验证 `precious-external-data/`、`trap-anchorless-*`、`trap-blacklist/` 与 `trap-symlink-node/` 指向的外部数据均完好无损。
