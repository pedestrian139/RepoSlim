//! Declarative T1 cleaning rules registry and mandatory anchor validation.

use std::path::{Path, PathBuf};

use serde::Serialize;

use super::blacklist::is_blacklisted;
use super::path_norm::{is_symlink_or_reparse, strip_verbatim_prefix, to_fs_path};

/// Technology ecosystem classification for T1 build-artifact rules (15 built-in stacks).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Ecosystem {
    Node,
    Rust,
    Python,
    JavaGradle,
    JavaMaven,
    CppCmake,
    Dotnet,
    Swift,
    Zig,
    Scala,
    Elixir,
    Flutter,
    Unity,
    Godot,
    Unreal,
}

impl Ecosystem {
    /// Returns the stable kebab-case identifier matching JSON serialization.
    pub const fn as_tag(self) -> &'static str {
        match self {
            Self::Node => "node",
            Self::Rust => "rust",
            Self::Python => "python",
            Self::JavaGradle => "java-gradle",
            Self::JavaMaven => "java-maven",
            Self::CppCmake => "cpp-cmake",
            Self::Dotnet => "dotnet",
            Self::Swift => "swift",
            Self::Zig => "zig",
            Self::Scala => "scala",
            Self::Elixir => "elixir",
            Self::Flutter => "flutter",
            Self::Unity => "unity",
            Self::Godot => "godot",
            Self::Unreal => "unreal",
        }
    }
}

/// How a rule's `target_dir` pattern is matched against candidate directory names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum TargetMatch {
    /// Exact directory name match (case-insensitive on Windows, case-sensitive on Unix).
    #[default]
    Exact,
    /// Prefix match against `target_dir` with trailing `*` stripped (e.g. `"cmake-build-*"`).
    Prefix,
}

/// Mandatory anchor check that must succeed (or fail, for exclusions) before a directory matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "camelCase")]
pub enum AnchorSpec {
    /// A regular file at this filename or `/`-separated relative path in the target's parent.
    SiblingFile(&'static str),
    /// A regular directory at this name or `/`-separated relative path in the target's parent.
    SiblingDir(&'static str),
    /// A regular file at this filename or `/`-separated relative path inside the target directory.
    InternalFile(&'static str),
    /// Any regular file with this extension (with or without leading dot) in the target's parent.
    SiblingExtension(&'static str),
    /// Any regular file with this extension (with or without leading dot) inside the target directory.
    InternalExtension(&'static str),
}

/// Declarative definition of a T1 build-artifact cleaning rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanRule {
    pub id: &'static str,
    pub name: &'static str,
    pub ecosystem: Ecosystem,
    pub target_dir: &'static str,
    pub target_match: TargetMatch,
    /// At least one anchor in this slice must match (OR semantics).
    pub anchors: &'static [AnchorSpec],
    /// Every anchor in this slice must also match (AND semantics).
    pub required_anchors: &'static [AnchorSpec],
    /// If any anchor in this slice matches, the rule is immediately rejected.
    pub exclude_anchors: &'static [AnchorSpec],
    /// Short Chinese anchor explanation displayed in UI rule lists.
    pub anchor_summary: &'static str,
    pub description: &'static str,
}

/// Verified match returned when a directory satisfies both folder pattern and mandatory anchor checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleMatch {
    pub rule_id: &'static str,
    pub rule_name: &'static str,
    pub ecosystem: Ecosystem,
    pub anchor_path: PathBuf,
}

const NODE_PKG_ANCHORS: &[AnchorSpec] = &[AnchorSpec::SiblingFile("package.json")];
const PYTHON_TOOL_ANCHORS: &[AnchorSpec] = &[
    AnchorSpec::SiblingFile("pyproject.toml"),
    AnchorSpec::SiblingFile("setup.py"),
    AnchorSpec::SiblingFile("setup.cfg"),
    AnchorSpec::SiblingFile("requirements.txt"),
];
const GRADLE_ANCHORS: &[AnchorSpec] = &[
    AnchorSpec::SiblingFile("build.gradle"),
    AnchorSpec::SiblingFile("build.gradle.kts"),
    AnchorSpec::SiblingFile("settings.gradle"),
    AnchorSpec::SiblingFile("settings.gradle.kts"),
    AnchorSpec::SiblingFile("gradlew"),
];
const CMAKE_SIBLING_ANCHORS: &[AnchorSpec] = &[AnchorSpec::SiblingFile("CMakeLists.txt")];
const CMAKE_INTERNAL_REQUIRED: &[AnchorSpec] = &[AnchorSpec::InternalFile("CMakeCache.txt")];
const UNITY_VERSION_ANCHORS: &[AnchorSpec] =
    &[AnchorSpec::SiblingFile("ProjectSettings/ProjectVersion.txt")];
const UNITY_ASSETS_REQUIRED: &[AnchorSpec] = &[AnchorSpec::SiblingDir("Assets")];
const DOTNET_PROJ_ANCHORS: &[AnchorSpec] = &[
    AnchorSpec::SiblingExtension("csproj"),
    AnchorSpec::SiblingExtension("fsproj"),
    AnchorSpec::SiblingExtension("vbproj"),
];
const UNREAL_ANCHORS: &[AnchorSpec] = &[AnchorSpec::SiblingExtension("uproject")];

const NODE_ANCHOR_SUMMARY: &str = "同级 package.json";
const PYTHON_TOOL_SUMMARY: &str = "同级 pyproject.toml / setup.py / setup.cfg / requirements.txt";
const GRADLE_ANCHOR_SUMMARY: &str = "同级 build.gradle(.kts) / settings.gradle(.kts)";
const CMAKE_ANCHOR_SUMMARY: &str = "同级 CMakeLists.txt 且内部含 CMakeCache.txt";
const UNITY_ANCHOR_SUMMARY: &str = "同级 ProjectSettings/ProjectVersion.txt 且存在 Assets/";
const DOTNET_ANCHOR_SUMMARY: &str = "同级 *.csproj / *.fsproj / *.vbproj（排除 Unity）";
const UNREAL_ANCHOR_SUMMARY: &str = "同级 *.uproject";

/// Built-in T1 build-artifact rules across 15 ecosystems.
///
/// Priority ordering invariants:
/// - `node-modules` remains first for IPC contract compatibility.
/// - Rust `target` precedes Maven and Scala `target`.
/// - CMake `build` (strictly requiring internal `CMakeCache.txt`) precedes Gradle and Flutter `build`.
/// - Unity (`Obj`) precedes .NET (`obj`), and .NET explicitly excludes Unity projects.
pub const T1_RULES: &[CleanRule] = &[
    // 1. Node.js / Frontend
    CleanRule {
        id: "node-modules",
        name: "Node.js 依赖包",
        ecosystem: Ecosystem::Node,
        target_dir: "node_modules",
        target_match: TargetMatch::Exact,
        anchors: NODE_PKG_ANCHORS,
        required_anchors: &[],
        exclude_anchors: &[],
        anchor_summary: NODE_ANCHOR_SUMMARY,
        description: "Node.js 依赖目录（同级 package.json）",
    },
    CleanRule {
        id: "next-build",
        name: "Next.js 构建缓存",
        ecosystem: Ecosystem::Node,
        target_dir: ".next",
        target_match: TargetMatch::Exact,
        anchors: &[
            AnchorSpec::SiblingFile("package.json"),
            AnchorSpec::SiblingFile("next.config.js"),
            AnchorSpec::SiblingFile("next.config.mjs"),
            AnchorSpec::SiblingFile("next.config.ts"),
            AnchorSpec::SiblingFile("next.config.cjs"),
        ],
        required_anchors: &[],
        exclude_anchors: &[],
        anchor_summary: "同级 package.json / next.config.*",
        description: "Next.js 构建输出与缓存（同级 package.json 或 next.config.*）",
    },
    CleanRule {
        id: "nuxt-build",
        name: "Nuxt 构建缓存",
        ecosystem: Ecosystem::Node,
        target_dir: ".nuxt",
        target_match: TargetMatch::Exact,
        anchors: NODE_PKG_ANCHORS,
        required_anchors: &[],
        exclude_anchors: &[],
        anchor_summary: NODE_ANCHOR_SUMMARY,
        description: "Nuxt 开发与构建缓存（同级 package.json）",
    },
    CleanRule {
        id: "svelte-kit-build",
        name: "SvelteKit 构建缓存",
        ecosystem: Ecosystem::Node,
        target_dir: ".svelte-kit",
        target_match: TargetMatch::Exact,
        anchors: NODE_PKG_ANCHORS,
        required_anchors: &[],
        exclude_anchors: &[],
        anchor_summary: NODE_ANCHOR_SUMMARY,
        description: "SvelteKit 生成产物与缓存（同级 package.json）",
    },
    CleanRule {
        id: "turbo-cache",
        name: "Turborepo 缓存",
        ecosystem: Ecosystem::Node,
        target_dir: ".turbo",
        target_match: TargetMatch::Exact,
        anchors: NODE_PKG_ANCHORS,
        required_anchors: &[],
        exclude_anchors: &[],
        anchor_summary: NODE_ANCHOR_SUMMARY,
        description: "Turborepo 本地任务缓存（同级 package.json）",
    },
    CleanRule {
        id: "parcel-cache",
        name: "Parcel 构建缓存",
        ecosystem: Ecosystem::Node,
        target_dir: ".parcel-cache",
        target_match: TargetMatch::Exact,
        anchors: NODE_PKG_ANCHORS,
        required_anchors: &[],
        exclude_anchors: &[],
        anchor_summary: NODE_ANCHOR_SUMMARY,
        description: "Parcel 打包增量缓存（同级 package.json）",
    },
    CleanRule {
        id: "angular-cache",
        name: "Angular 构建缓存",
        ecosystem: Ecosystem::Node,
        target_dir: ".angular",
        target_match: TargetMatch::Exact,
        anchors: NODE_PKG_ANCHORS,
        required_anchors: &[],
        exclude_anchors: &[],
        anchor_summary: NODE_ANCHOR_SUMMARY,
        description: "Angular CLI 持久化构建缓存（同级 package.json）",
    },
    CleanRule {
        id: "vite-cache",
        name: "Vite 预构建缓存",
        ecosystem: Ecosystem::Node,
        target_dir: ".vite",
        target_match: TargetMatch::Exact,
        anchors: NODE_PKG_ANCHORS,
        required_anchors: &[],
        exclude_anchors: &[],
        anchor_summary: NODE_ANCHOR_SUMMARY,
        description: "Vite 依赖预构建缓存（同级 package.json）",
    },
    // 2. Rust (precedes Maven & Scala `target`)
    CleanRule {
        id: "rust-target",
        name: "Rust Cargo 构建产物",
        ecosystem: Ecosystem::Rust,
        target_dir: "target",
        target_match: TargetMatch::Exact,
        anchors: &[AnchorSpec::SiblingFile("Cargo.toml")],
        required_anchors: &[],
        exclude_anchors: &[],
        anchor_summary: "同级 Cargo.toml",
        description: "Cargo 编译产物目录（同级 Cargo.toml，支持 release 保护）",
    },
    // 3. Python
    CleanRule {
        id: "python-venv-dot",
        name: "Python 虚拟环境 (.venv)",
        ecosystem: Ecosystem::Python,
        target_dir: ".venv",
        target_match: TargetMatch::Exact,
        anchors: &[AnchorSpec::InternalFile("pyvenv.cfg")],
        required_anchors: &[],
        exclude_anchors: &[],
        anchor_summary: "内部 pyvenv.cfg",
        description: "Python 虚拟环境（内部含 pyvenv.cfg）",
    },
    CleanRule {
        id: "python-venv",
        name: "Python 虚拟环境 (venv)",
        ecosystem: Ecosystem::Python,
        target_dir: "venv",
        target_match: TargetMatch::Exact,
        anchors: &[AnchorSpec::InternalFile("pyvenv.cfg")],
        required_anchors: &[],
        exclude_anchors: &[],
        anchor_summary: "内部 pyvenv.cfg",
        description: "Python 虚拟环境（内部含 pyvenv.cfg）",
    },
    CleanRule {
        id: "python-pycache",
        name: "Python 字节码缓存",
        ecosystem: Ecosystem::Python,
        target_dir: "__pycache__",
        target_match: TargetMatch::Exact,
        anchors: &[
            AnchorSpec::SiblingFile("pyproject.toml"),
            AnchorSpec::SiblingFile("requirements.txt"),
            AnchorSpec::SiblingFile("setup.py"),
            AnchorSpec::SiblingFile("setup.cfg"),
            AnchorSpec::SiblingFile("Pipfile"),
            AnchorSpec::SiblingExtension("py"),
            AnchorSpec::InternalExtension("pyc"),
            AnchorSpec::InternalExtension("pyo"),
        ],
        required_anchors: &[],
        exclude_anchors: &[],
        anchor_summary: "同级 Python 源码/清单或内部 *.pyc",
        description: "Python 字节码缓存（同级 Python 文件/清单或内部 *.pyc/*.pyo）",
    },
    CleanRule {
        id: "python-tox",
        name: "tox 测试环境",
        ecosystem: Ecosystem::Python,
        target_dir: ".tox",
        target_match: TargetMatch::Exact,
        anchors: PYTHON_TOOL_ANCHORS,
        required_anchors: &[],
        exclude_anchors: &[],
        anchor_summary: PYTHON_TOOL_SUMMARY,
        description: "tox 多环境测试目录（同级 Python 项目清单）",
    },
    CleanRule {
        id: "python-nox",
        name: "nox 测试环境",
        ecosystem: Ecosystem::Python,
        target_dir: ".nox",
        target_match: TargetMatch::Exact,
        anchors: PYTHON_TOOL_ANCHORS,
        required_anchors: &[],
        exclude_anchors: &[],
        anchor_summary: PYTHON_TOOL_SUMMARY,
        description: "nox 自动化测试目录（同级 Python 项目清单）",
    },
    CleanRule {
        id: "python-pytest-cache",
        name: "pytest 缓存",
        ecosystem: Ecosystem::Python,
        target_dir: ".pytest_cache",
        target_match: TargetMatch::Exact,
        anchors: PYTHON_TOOL_ANCHORS,
        required_anchors: &[],
        exclude_anchors: &[],
        anchor_summary: PYTHON_TOOL_SUMMARY,
        description: "pytest 运行缓存（同级 Python 项目清单）",
    },
    CleanRule {
        id: "python-mypy-cache",
        name: "mypy 类型检查缓存",
        ecosystem: Ecosystem::Python,
        target_dir: ".mypy_cache",
        target_match: TargetMatch::Exact,
        anchors: PYTHON_TOOL_ANCHORS,
        required_anchors: &[],
        exclude_anchors: &[],
        anchor_summary: PYTHON_TOOL_SUMMARY,
        description: "mypy 增量类型检查缓存（同级 Python 项目清单）",
    },
    CleanRule {
        id: "python-ruff-cache",
        name: "Ruff 检查缓存",
        ecosystem: Ecosystem::Python,
        target_dir: ".ruff_cache",
        target_match: TargetMatch::Exact,
        anchors: PYTHON_TOOL_ANCHORS,
        required_anchors: &[],
        exclude_anchors: &[],
        anchor_summary: PYTHON_TOOL_SUMMARY,
        description: "Ruff 代码检查缓存（同级 Python 项目清单）",
    },
    // 4. C/C++ (CMake) — precedes Gradle/Flutter `build` with strict internal CMakeCache.txt check
    CleanRule {
        id: "cmake-build",
        name: "CMake 构建目录",
        ecosystem: Ecosystem::CppCmake,
        target_dir: "build",
        target_match: TargetMatch::Exact,
        anchors: CMAKE_SIBLING_ANCHORS,
        required_anchors: CMAKE_INTERNAL_REQUIRED,
        exclude_anchors: &[],
        anchor_summary: CMAKE_ANCHOR_SUMMARY,
        description: "CMake 构建输出（同级 CMakeLists.txt 且内部含 CMakeCache.txt）",
    },
    CleanRule {
        id: "cmake-build-prefix",
        name: "CMake 配置构建目录",
        ecosystem: Ecosystem::CppCmake,
        target_dir: "cmake-build-*",
        target_match: TargetMatch::Prefix,
        anchors: CMAKE_SIBLING_ANCHORS,
        required_anchors: CMAKE_INTERNAL_REQUIRED,
        exclude_anchors: &[],
        anchor_summary: CMAKE_ANCHOR_SUMMARY,
        description: "CLion / CMake 多配置构建目录（同级 CMakeLists.txt 且内部含 CMakeCache.txt）",
    },
    // 5. Java / Gradle
    CleanRule {
        id: "gradle-cache",
        name: "Gradle 项目缓存",
        ecosystem: Ecosystem::JavaGradle,
        target_dir: ".gradle",
        target_match: TargetMatch::Exact,
        anchors: GRADLE_ANCHORS,
        required_anchors: &[],
        exclude_anchors: &[],
        anchor_summary: GRADLE_ANCHOR_SUMMARY,
        description: "项目本地 Gradle 缓存（同级 Gradle 构建文件）",
    },
    CleanRule {
        id: "gradle-build",
        name: "Gradle 构建产物",
        ecosystem: Ecosystem::JavaGradle,
        target_dir: "build",
        target_match: TargetMatch::Exact,
        anchors: GRADLE_ANCHORS,
        required_anchors: &[],
        exclude_anchors: &[],
        anchor_summary: GRADLE_ANCHOR_SUMMARY,
        description: "Gradle 构建输出（同级 Gradle 构建文件）",
    },
    // 6. Java / Maven (after Rust)
    CleanRule {
        id: "maven-target",
        name: "Maven 构建产物",
        ecosystem: Ecosystem::JavaMaven,
        target_dir: "target",
        target_match: TargetMatch::Exact,
        anchors: &[AnchorSpec::SiblingFile("pom.xml")],
        required_anchors: &[],
        exclude_anchors: &[],
        anchor_summary: "同级 pom.xml",
        description: "Maven 编译与打包产物（同级 pom.xml）",
    },
    // 7. Scala (sbt) (after Rust & Maven)
    CleanRule {
        id: "scala-target",
        name: "Scala sbt 构建产物",
        ecosystem: Ecosystem::Scala,
        target_dir: "target",
        target_match: TargetMatch::Exact,
        anchors: &[AnchorSpec::SiblingFile("build.sbt")],
        required_anchors: &[],
        exclude_anchors: &[],
        anchor_summary: "同级 build.sbt",
        description: "sbt 编译产物目录（同级 build.sbt）",
    },
    // 8. Unity (strictly precedes .NET so Unity `Obj` never collides with .NET `obj`)
    CleanRule {
        id: "unity-library",
        name: "Unity 资源库缓存",
        ecosystem: Ecosystem::Unity,
        target_dir: "Library",
        target_match: TargetMatch::Exact,
        anchors: UNITY_VERSION_ANCHORS,
        required_anchors: UNITY_ASSETS_REQUIRED,
        exclude_anchors: &[],
        anchor_summary: UNITY_ANCHOR_SUMMARY,
        description: "Unity 导入资源缓存（同级 ProjectSettings/ProjectVersion.txt 且存在 Assets/）",
    },
    CleanRule {
        id: "unity-temp",
        name: "Unity 临时目录",
        ecosystem: Ecosystem::Unity,
        target_dir: "Temp",
        target_match: TargetMatch::Exact,
        anchors: UNITY_VERSION_ANCHORS,
        required_anchors: UNITY_ASSETS_REQUIRED,
        exclude_anchors: &[],
        anchor_summary: UNITY_ANCHOR_SUMMARY,
        description: "Unity 编辑器临时构建目录（同级 ProjectSettings/ProjectVersion.txt 且存在 Assets/）",
    },
    CleanRule {
        id: "unity-obj",
        name: "Unity 中间编译目录",
        ecosystem: Ecosystem::Unity,
        target_dir: "Obj",
        target_match: TargetMatch::Exact,
        anchors: UNITY_VERSION_ANCHORS,
        required_anchors: UNITY_ASSETS_REQUIRED,
        exclude_anchors: &[],
        anchor_summary: UNITY_ANCHOR_SUMMARY,
        description: "Unity 脚本编译中间文件（同级 ProjectSettings/ProjectVersion.txt 且存在 Assets/）",
    },
    CleanRule {
        id: "unity-logs",
        name: "Unity 日志目录",
        ecosystem: Ecosystem::Unity,
        target_dir: "Logs",
        target_match: TargetMatch::Exact,
        anchors: UNITY_VERSION_ANCHORS,
        required_anchors: UNITY_ASSETS_REQUIRED,
        exclude_anchors: &[],
        anchor_summary: UNITY_ANCHOR_SUMMARY,
        description: "Unity 编辑器运行日志（同级 ProjectSettings/ProjectVersion.txt 且存在 Assets/）",
    },
    // 9. C# / .NET (after Unity, explicitly excluding Unity projects)
    CleanRule {
        id: "dotnet-bin",
        name: ".NET 编译输出 (bin)",
        ecosystem: Ecosystem::Dotnet,
        target_dir: "bin",
        target_match: TargetMatch::Exact,
        anchors: DOTNET_PROJ_ANCHORS,
        required_anchors: &[],
        exclude_anchors: UNITY_VERSION_ANCHORS,
        anchor_summary: DOTNET_ANCHOR_SUMMARY,
        description: ".NET 构建输出目录（同级 *.csproj / *.fsproj / *.vbproj，排除 Unity 项目）",
    },
    CleanRule {
        id: "dotnet-obj",
        name: ".NET 中间产物 (obj)",
        ecosystem: Ecosystem::Dotnet,
        target_dir: "obj",
        target_match: TargetMatch::Exact,
        anchors: DOTNET_PROJ_ANCHORS,
        required_anchors: &[],
        exclude_anchors: UNITY_VERSION_ANCHORS,
        anchor_summary: DOTNET_ANCHOR_SUMMARY,
        description: ".NET 中间编译产物（同级 *.csproj / *.fsproj / *.vbproj，排除 Unity 项目）",
    },
    // 10. Swift (SPM)
    CleanRule {
        id: "swift-build",
        name: "SwiftPM 构建产物",
        ecosystem: Ecosystem::Swift,
        target_dir: ".build",
        target_match: TargetMatch::Exact,
        anchors: &[AnchorSpec::SiblingFile("Package.swift")],
        required_anchors: &[],
        exclude_anchors: &[],
        anchor_summary: "同级 Package.swift",
        description: "Swift Package Manager 构建产物（同级 Package.swift）",
    },
    // 11. Zig
    CleanRule {
        id: "zig-dot-cache",
        name: "Zig 本地缓存 (.zig-cache)",
        ecosystem: Ecosystem::Zig,
        target_dir: ".zig-cache",
        target_match: TargetMatch::Exact,
        anchors: &[AnchorSpec::SiblingFile("build.zig")],
        required_anchors: &[],
        exclude_anchors: &[],
        anchor_summary: "同级 build.zig",
        description: "Zig 编译器增量缓存（同级 build.zig）",
    },
    CleanRule {
        id: "zig-cache",
        name: "Zig 旧版缓存 (zig-cache)",
        ecosystem: Ecosystem::Zig,
        target_dir: "zig-cache",
        target_match: TargetMatch::Exact,
        anchors: &[AnchorSpec::SiblingFile("build.zig")],
        required_anchors: &[],
        exclude_anchors: &[],
        anchor_summary: "同级 build.zig",
        description: "Zig 旧版本地编译缓存（同级 build.zig）",
    },
    CleanRule {
        id: "zig-out",
        name: "Zig 构建输出",
        ecosystem: Ecosystem::Zig,
        target_dir: "zig-out",
        target_match: TargetMatch::Exact,
        anchors: &[AnchorSpec::SiblingFile("build.zig")],
        required_anchors: &[],
        exclude_anchors: &[],
        anchor_summary: "同级 build.zig",
        description: "Zig 构建安装产物（同级 build.zig）",
    },
    // 12. Elixir (Mix)
    CleanRule {
        id: "elixir-build",
        name: "Mix 编译产物",
        ecosystem: Ecosystem::Elixir,
        target_dir: "_build",
        target_match: TargetMatch::Exact,
        anchors: &[AnchorSpec::SiblingFile("mix.exs")],
        required_anchors: &[],
        exclude_anchors: &[],
        anchor_summary: "同级 mix.exs",
        description: "Elixir Mix 编译输出（同级 mix.exs）",
    },
    CleanRule {
        id: "elixir-deps",
        name: "Mix 依赖目录",
        ecosystem: Ecosystem::Elixir,
        target_dir: "deps",
        target_match: TargetMatch::Exact,
        anchors: &[AnchorSpec::SiblingFile("mix.exs")],
        required_anchors: &[],
        exclude_anchors: &[],
        anchor_summary: "同级 mix.exs",
        description: "Elixir Mix 拉取的依赖包（同级 mix.exs）",
    },
    // 13. Flutter / Dart
    CleanRule {
        id: "flutter-build",
        name: "Flutter 构建产物",
        ecosystem: Ecosystem::Flutter,
        target_dir: "build",
        target_match: TargetMatch::Exact,
        anchors: &[AnchorSpec::SiblingFile("pubspec.yaml")],
        required_anchors: &[],
        exclude_anchors: &[],
        anchor_summary: "同级 pubspec.yaml",
        description: "Flutter / Dart 构建输出（同级 pubspec.yaml）",
    },
    CleanRule {
        id: "flutter-dart-tool",
        name: "Dart 工具缓存",
        ecosystem: Ecosystem::Flutter,
        target_dir: ".dart_tool",
        target_match: TargetMatch::Exact,
        anchors: &[AnchorSpec::SiblingFile("pubspec.yaml")],
        required_anchors: &[],
        exclude_anchors: &[],
        anchor_summary: "同级 pubspec.yaml",
        description: "Dart / Flutter 包配置与工具缓存（同级 pubspec.yaml）",
    },
    // 14. Godot
    CleanRule {
        id: "godot-cache",
        name: "Godot 导入缓存",
        ecosystem: Ecosystem::Godot,
        target_dir: ".godot",
        target_match: TargetMatch::Exact,
        anchors: &[AnchorSpec::SiblingFile("project.godot")],
        required_anchors: &[],
        exclude_anchors: &[],
        anchor_summary: "同级 project.godot",
        description: "Godot 4 导入资源与着色器缓存（同级 project.godot）",
    },
    // 15. Unreal Engine (deliberately never touches `Saved`)
    CleanRule {
        id: "unreal-intermediate",
        name: "Unreal 中间构建目录",
        ecosystem: Ecosystem::Unreal,
        target_dir: "Intermediate",
        target_match: TargetMatch::Exact,
        anchors: UNREAL_ANCHORS,
        required_anchors: &[],
        exclude_anchors: &[],
        anchor_summary: UNREAL_ANCHOR_SUMMARY,
        description: "Unreal Engine 临时编译中间产物（同级 *.uproject）",
    },
    CleanRule {
        id: "unreal-ddc",
        name: "Unreal 派生数据缓存",
        ecosystem: Ecosystem::Unreal,
        target_dir: "DerivedDataCache",
        target_match: TargetMatch::Exact,
        anchors: UNREAL_ANCHORS,
        required_anchors: &[],
        exclude_anchors: &[],
        anchor_summary: UNREAL_ANCHOR_SUMMARY,
        description: "Unreal Engine 派生数据缓存（同级 *.uproject）",
    },
];

/// Returns the built-in T1 rule registry.
pub fn default_rules() -> &'static [CleanRule] {
    T1_RULES
}

/// Matches a candidate directory against the default T1 rules.
///
/// Enforces all safety invariants:
/// 1. Hardcoded blacklist always takes precedence (returns `None`).
/// 2. Symlinks and Windows reparse points/junctions are rejected (returns `None`).
/// 3. Fast directory name/prefix pre-filter runs before any anchor I/O.
/// 4. First matching rule stops immediately (at most one `RuleMatch` per directory).
pub fn match_directory(dir: &Path) -> Option<RuleMatch> {
    match_directory_with_rules(dir, T1_RULES)
}

/// Matches a candidate directory against a caller-supplied rule slice.
pub fn match_directory_with_rules(dir: &Path, rules: &[CleanRule]) -> Option<RuleMatch> {
    let fs_dir = to_fs_path(dir);

    // Hardcoded blacklist can never be overridden by any rule.
    if is_blacklisted(&fs_dir) {
        return None;
    }

    // Never follow or match symlinks / Windows junctions.
    let meta = std::fs::symlink_metadata(&fs_dir).ok()?;
    if is_symlink_or_reparse(&meta) || !meta.is_dir() {
        return None;
    }

    let clean_dir = strip_verbatim_prefix(&fs_dir);
    let dir_name = clean_dir.file_name()?.to_str()?;

    for rule in rules {
        // Fast name/prefix pre-filter before any anchor filesystem I/O.
        if !dir_name_matches(dir_name, rule.target_dir, rule.target_match) {
            continue;
        }
        if let Some(anchor_path) = evaluate_rule_anchors(&fs_dir, rule) {
            return Some(RuleMatch {
                rule_id: rule.id,
                rule_name: rule.name,
                ecosystem: rule.ecosystem,
                anchor_path,
            });
        }
    }

    None
}

fn dir_name_matches(actual: &str, expected: &str, mode: TargetMatch) -> bool {
    match mode {
        TargetMatch::Exact => {
            #[cfg(windows)]
            {
                actual.eq_ignore_ascii_case(expected)
            }
            #[cfg(not(windows))]
            {
                actual == expected
            }
        }
        TargetMatch::Prefix => {
            let prefix = expected.trim_end_matches('*');
            if prefix.is_empty() || actual.len() < prefix.len() {
                return false;
            }
            #[cfg(windows)]
            {
                actual
                    .as_bytes()
                    .get(..prefix.len())
                    .map(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
                    .unwrap_or(false)
            }
            #[cfg(not(windows))]
            {
                actual.starts_with(prefix)
            }
        }
    }
}

fn evaluate_rule_anchors(fs_dir: &Path, rule: &CleanRule) -> Option<PathBuf> {
    // 1. Exclusions first (prevents e.g. Unity *.csproj from colliding with .NET rules
    //    and skips unnecessary parent `read_dir` probes).
    if !rule.exclude_anchors.is_empty() && find_any_anchor(fs_dir, rule.exclude_anchors).is_some() {
        return None;
    }

    // 2. All required anchors must pass (AND semantics).
    for req in rule.required_anchors {
        find_single_anchor(fs_dir, *req)?;
    }

    // 3. At least one primary anchor must match (OR semantics).
    find_any_anchor(fs_dir, rule.anchors)
}

fn find_any_anchor(fs_dir: &Path, anchors: &[AnchorSpec]) -> Option<PathBuf> {
    // Pass 1: O(1) exact path checks (no `read_dir`).
    let mut has_sibling_ext = false;
    let mut has_internal_ext = false;

    for anchor in anchors {
        match *anchor {
            AnchorSpec::SiblingFile(_) | AnchorSpec::SiblingDir(_) | AnchorSpec::InternalFile(_) => {
                if let Some(found) = find_single_anchor(fs_dir, *anchor) {
                    return Some(found);
                }
            }
            AnchorSpec::SiblingExtension(_) => has_sibling_ext = true,
            AnchorSpec::InternalExtension(_) => has_internal_ext = true,
        }
    }

    // Pass 2: at most one lightweight non-recursive `read_dir` on parent for all sibling extensions.
    if has_sibling_ext {
        if let Some(parent) = parent_dir_for_io(fs_dir) {
            let exts: Vec<&str> = anchors
                .iter()
                .filter_map(|a| match *a {
                    AnchorSpec::SiblingExtension(ext) => Some(ext),
                    _ => None,
                })
                .collect();
            if let Some(found) = find_file_with_any_extension(parent, &exts) {
                return Some(strip_verbatim_prefix(&found));
            }
        }
    }

    // Pass 3: at most one lightweight non-recursive `read_dir` on target dir for internal extensions.
    if has_internal_ext {
        let exts: Vec<&str> = anchors
            .iter()
            .filter_map(|a| match *a {
                AnchorSpec::InternalExtension(ext) => Some(ext),
                _ => None,
            })
            .collect();
        if let Some(found) = find_file_with_any_extension(fs_dir, &exts) {
            return Some(strip_verbatim_prefix(&found));
        }
    }

    None
}

fn find_single_anchor(fs_dir: &Path, anchor: AnchorSpec) -> Option<PathBuf> {
    match anchor {
        AnchorSpec::SiblingFile(rel_path) => {
            let parent = parent_dir_for_io(fs_dir)?;
            resolve_safe_relative(parent, rel_path, false).map(|p| strip_verbatim_prefix(&p))
        }
        AnchorSpec::SiblingDir(rel_path) => {
            let parent = parent_dir_for_io(fs_dir)?;
            resolve_safe_relative(parent, rel_path, true).map(|p| strip_verbatim_prefix(&p))
        }
        AnchorSpec::InternalFile(rel_path) => {
            resolve_safe_relative(fs_dir, rel_path, false).map(|p| strip_verbatim_prefix(&p))
        }
        AnchorSpec::SiblingExtension(ext) => {
            let parent = parent_dir_for_io(fs_dir)?;
            find_file_with_any_extension(parent, &[ext]).map(|p| strip_verbatim_prefix(&p))
        }
        AnchorSpec::InternalExtension(ext) => {
            find_file_with_any_extension(fs_dir, &[ext]).map(|p| strip_verbatim_prefix(&p))
        }
    }
}

fn parent_dir_for_io(dir: &Path) -> Option<&Path> {
    let parent = dir.parent()?;
    if parent.as_os_str().is_empty() {
        Some(Path::new("."))
    } else {
        Some(parent)
    }
}

/// Resolves a `/`-separated relative path beneath `base_fs` component-by-component so
/// Windows `\\?\` verbatim paths never receive raw `/` separators and no intermediate
/// symlink or junction is ever traversed.
fn resolve_safe_relative(base_fs: &Path, rel: &str, expect_dir: bool) -> Option<PathBuf> {
    let mut parts = Vec::new();
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return None;
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return None;
    }

    let mut cur = base_fs.to_path_buf();
    for (idx, part) in parts.iter().enumerate() {
        cur.push(part);
        let meta = std::fs::symlink_metadata(&cur).ok()?;
        if is_symlink_or_reparse(&meta) {
            return None;
        }
        let is_last = idx + 1 == parts.len();
        if is_last {
            if expect_dir {
                if !meta.is_dir() {
                    return None;
                }
            } else if !meta.file_type().is_file() {
                return None;
            }
        } else if !meta.is_dir() {
            return None;
        }
    }

    Some(cur)
}

fn is_valid_anchor_file(fs_path: &Path) -> bool {
    match std::fs::symlink_metadata(fs_path) {
        Ok(meta) => !is_symlink_or_reparse(&meta) && meta.file_type().is_file(),
        Err(_) => false,
    }
}

fn find_file_with_any_extension(fs_dir: &Path, exts: &[&str]) -> Option<PathBuf> {
    if exts.is_empty() {
        return None;
    }
    let entries = std::fs::read_dir(fs_dir).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
            continue;
        };
        let matched = exts
            .iter()
            .any(|wanted| ext.eq_ignore_ascii_case(wanted.trim_start_matches('.')));
        if matched && is_valid_anchor_file(&path) {
            return Some(path);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::fs;
    use tempfile::TempDir;

    use super::*;

    fn write_file(path: &Path, content: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
    }

    #[test]
    fn matches_all_valid_t1_ecosystems_and_returns_anchor_path() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();

        // Node: node_modules + .next
        let node_app = root.join("node-app");
        let pkg_json = node_app.join("package.json");
        write_file(&pkg_json, r#"{"name":"demo"}"#);
        let nm = node_app.join("node_modules");
        fs::create_dir_all(&nm).unwrap();
        let next = node_app.join(".next");
        fs::create_dir_all(&next).unwrap();

        let nm_match = match_directory(&nm).expect("node_modules should match");
        assert_eq!(nm_match.rule_id, "node-modules");
        assert_eq!(nm_match.ecosystem, Ecosystem::Node);
        assert_eq!(nm_match.anchor_path.file_name().unwrap(), "package.json");

        let next_match = match_directory(&next).expect(".next should match");
        assert_eq!(next_match.rule_id, "next-build");
        assert_eq!(next_match.ecosystem, Ecosystem::Node);

        // Rust: target
        let rust_app = root.join("rust-app");
        write_file(&rust_app.join("Cargo.toml"), "[package]\nname=\"demo\"\n");
        let target = rust_app.join("target");
        fs::create_dir_all(&target).unwrap();

        let rust_match = match_directory(&target).expect("target should match");
        assert_eq!(rust_match.rule_id, "rust-target");
        assert_eq!(rust_match.ecosystem, Ecosystem::Rust);
        assert_eq!(rust_match.anchor_path.file_name().unwrap(), "Cargo.toml");

        // Python: .venv, venv, __pycache__
        let py_app = root.join("py-app");
        let dot_venv = py_app.join(".venv");
        write_file(&dot_venv.join("pyvenv.cfg"), "home = /usr/bin\n");
        let plain_venv = py_app.join("venv");
        write_file(&plain_venv.join("pyvenv.cfg"), "home = /usr/bin\n");
        let pycache = py_app.join("pkg").join("__pycache__");
        write_file(&pycache.join("mod.cpython-312.pyc"), "bytecode");

        let dot_venv_match = match_directory(&dot_venv).expect(".venv should match");
        assert_eq!(dot_venv_match.rule_id, "python-venv-dot");
        assert_eq!(dot_venv_match.ecosystem, Ecosystem::Python);
        assert_eq!(dot_venv_match.anchor_path.file_name().unwrap(), "pyvenv.cfg");

        let plain_venv_match = match_directory(&plain_venv).expect("venv should match");
        assert_eq!(plain_venv_match.rule_id, "python-venv");

        let pycache_match = match_directory(&pycache).expect("__pycache__ should match");
        assert_eq!(pycache_match.rule_id, "python-pycache");
        assert_eq!(pycache_match.ecosystem, Ecosystem::Python);
        assert_eq!(
            pycache_match.anchor_path.file_name().unwrap(),
            "mod.cpython-312.pyc"
        );

        // Java/Gradle: .gradle + build
        let gradle_app = root.join("gradle-app");
        write_file(&gradle_app.join("build.gradle.kts"), "plugins { java }\n");
        let dot_gradle = gradle_app.join(".gradle");
        let build_dir = gradle_app.join("build");
        fs::create_dir_all(&dot_gradle).unwrap();
        fs::create_dir_all(&build_dir).unwrap();

        let gradle_cache_match = match_directory(&dot_gradle).expect(".gradle should match");
        assert_eq!(gradle_cache_match.rule_id, "gradle-cache");
        assert_eq!(gradle_cache_match.ecosystem, Ecosystem::JavaGradle);

        let gradle_build_match = match_directory(&build_dir).expect("build should match");
        assert_eq!(gradle_build_match.rule_id, "gradle-build");
        assert_eq!(
            gradle_build_match.anchor_path.file_name().unwrap(),
            "build.gradle.kts"
        );
    }

    #[test]
    fn matches_all_15_tech_stacks_positive_and_negative_cases() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();

        // 1. Expanded Node / Frontend caches
        let fe = root.join("frontend-app");
        write_file(&fe.join("package.json"), r#"{"name":"fe"}"#);
        for (dir, rule_id) in [
            (".nuxt", "nuxt-build"),
            (".svelte-kit", "svelte-kit-build"),
            (".turbo", "turbo-cache"),
            (".parcel-cache", "parcel-cache"),
            (".angular", "angular-cache"),
            (".vite", "vite-cache"),
        ] {
            let p = fe.join(dir);
            fs::create_dir_all(&p).unwrap();
            let m = match_directory(&p).unwrap_or_else(|| panic!("{dir} should match"));
            assert_eq!(m.rule_id, rule_id);
            assert_eq!(m.ecosystem, Ecosystem::Node);
        }

        // 2. Expanded Python caches
        let py = root.join("py-tools");
        write_file(&py.join("pyproject.toml"), "[project]\nname='py'\n");
        for (dir, rule_id) in [
            (".tox", "python-tox"),
            (".nox", "python-nox"),
            (".pytest_cache", "python-pytest-cache"),
            (".mypy_cache", "python-mypy-cache"),
            (".ruff_cache", "python-ruff-cache"),
        ] {
            let p = py.join(dir);
            fs::create_dir_all(&p).unwrap();
            let m = match_directory(&p).unwrap_or_else(|| panic!("{dir} should match"));
            assert_eq!(m.rule_id, rule_id);
            assert_eq!(m.ecosystem, Ecosystem::Python);
        }

        // 3. Java / Maven
        let maven = root.join("maven-svc");
        write_file(&maven.join("pom.xml"), "<project/>");
        let maven_target = maven.join("target");
        fs::create_dir_all(&maven_target).unwrap();
        let m = match_directory(&maven_target).expect("maven target should match");
        assert_eq!(m.rule_id, "maven-target");
        assert_eq!(m.ecosystem, Ecosystem::JavaMaven);

        // 4. C/C++ (CMake): build + cmake-build-debug/release; reject build without CMakeCache.txt
        let cmake = root.join("cmake-app");
        write_file(&cmake.join("CMakeLists.txt"), "cmake_minimum_required(VERSION 3.20)\n");
        let cmake_build = cmake.join("build");
        write_file(&cmake_build.join("CMakeCache.txt"), "# cache\n");
        let cmake_dbg = cmake.join("cmake-build-debug");
        write_file(&cmake_dbg.join("CMakeCache.txt"), "# cache\n");
        let cmake_rel = cmake.join("cmake-build-release");
        write_file(&cmake_rel.join("CMakeCache.txt"), "# cache\n");

        let m = match_directory(&cmake_build).expect("cmake build should match");
        assert_eq!(m.rule_id, "cmake-build");
        assert_eq!(m.ecosystem, Ecosystem::CppCmake);

        let m = match_directory(&cmake_dbg).expect("cmake-build-debug should match");
        assert_eq!(m.rule_id, "cmake-build-prefix");
        assert_eq!(m.ecosystem, Ecosystem::CppCmake);

        let m = match_directory(&cmake_rel).expect("cmake-build-release should match");
        assert_eq!(m.rule_id, "cmake-build-prefix");
        assert_eq!(m.ecosystem, Ecosystem::CppCmake);

        // Handwritten `build/` script dir next to CMakeLists.txt WITHOUT CMakeCache.txt must NEVER match!
        let cmake_handwritten = root.join("cmake-handwritten");
        write_file(&cmake_handwritten.join("CMakeLists.txt"), "project(demo)\n");
        let hand_build = cmake_handwritten.join("build");
        write_file(&hand_build.join("build.sh"), "#!/bin/sh\n");
        assert!(
            match_directory(&hand_build).is_none(),
            "CMake build dir without CMakeCache.txt must be rejected"
        );
        let hand_prefix = cmake_handwritten.join("cmake-build-custom");
        write_file(&hand_prefix.join("notes.txt"), "handwritten");
        assert!(
            match_directory(&hand_prefix).is_none(),
            "cmake-build-* without CMakeCache.txt must be rejected"
        );

        // 5. C# / .NET (.csproj / .fsproj / .vbproj)
        for (folder, proj_file) in [
            ("cs-app", "App.csproj"),
            ("fs-app", "Lib.fsproj"),
            ("vb-app", "Tool.vbproj"),
        ] {
            let app = root.join(folder);
            write_file(&app.join(proj_file), "<Project/>");
            let bin = app.join("bin");
            let obj = app.join("obj");
            fs::create_dir_all(&bin).unwrap();
            fs::create_dir_all(&obj).unwrap();

            let m_bin = match_directory(&bin).expect(".NET bin should match");
            assert_eq!(m_bin.rule_id, "dotnet-bin");
            assert_eq!(m_bin.ecosystem, Ecosystem::Dotnet);

            let m_obj = match_directory(&obj).expect(".NET obj should match");
            assert_eq!(m_obj.rule_id, "dotnet-obj");
            assert_eq!(m_obj.ecosystem, Ecosystem::Dotnet);
        }

        // 6. Swift (SPM)
        let swift = root.join("swift-pkg");
        write_file(&swift.join("Package.swift"), "// swift-tools-version:5.9\n");
        let swift_build = swift.join(".build");
        fs::create_dir_all(&swift_build).unwrap();
        let m = match_directory(&swift_build).expect("swift .build should match");
        assert_eq!(m.rule_id, "swift-build");
        assert_eq!(m.ecosystem, Ecosystem::Swift);

        // 7. Zig
        let zig = root.join("zig-app");
        write_file(&zig.join("build.zig"), "pub fn build() void {}\n");
        for (dir, rule_id) in [
            (".zig-cache", "zig-dot-cache"),
            ("zig-cache", "zig-cache"),
            ("zig-out", "zig-out"),
        ] {
            let p = zig.join(dir);
            fs::create_dir_all(&p).unwrap();
            let m = match_directory(&p).expect("zig dir should match");
            assert_eq!(m.rule_id, rule_id);
            assert_eq!(m.ecosystem, Ecosystem::Zig);
        }

        // 8. Scala (sbt)
        let scala = root.join("scala-app");
        write_file(&scala.join("build.sbt"), "name := \"demo\"\n");
        let scala_target = scala.join("target");
        fs::create_dir_all(&scala_target).unwrap();
        let m = match_directory(&scala_target).expect("scala target should match");
        assert_eq!(m.rule_id, "scala-target");
        assert_eq!(m.ecosystem, Ecosystem::Scala);

        // 9. Elixir (Mix)
        let elixir = root.join("elixir-app");
        write_file(&elixir.join("mix.exs"), "defmodule Demo.MixProject do end\n");
        for (dir, rule_id) in [("_build", "elixir-build"), ("deps", "elixir-deps")] {
            let p = elixir.join(dir);
            fs::create_dir_all(&p).unwrap();
            let m = match_directory(&p).expect("elixir dir should match");
            assert_eq!(m.rule_id, rule_id);
            assert_eq!(m.ecosystem, Ecosystem::Elixir);
        }

        // 10. Flutter / Dart
        let flutter = root.join("flutter-app");
        write_file(&flutter.join("pubspec.yaml"), "name: demo\n");
        for (dir, rule_id) in [("build", "flutter-build"), (".dart_tool", "flutter-dart-tool")] {
            let p = flutter.join(dir);
            fs::create_dir_all(&p).unwrap();
            let m = match_directory(&p).expect("flutter dir should match");
            assert_eq!(m.rule_id, rule_id);
            assert_eq!(m.ecosystem, Ecosystem::Flutter);
        }

        // 11. Unity (requires BOTH ProjectSettings/ProjectVersion.txt AND Assets/)
        let unity = root.join("unity-game");
        write_file(
            &unity.join("ProjectSettings/ProjectVersion.txt"),
            "m_EditorVersion: 2022.3.20f1\n",
        );
        fs::create_dir_all(unity.join("Assets")).unwrap();
        for (dir, rule_id) in [
            ("Library", "unity-library"),
            ("Temp", "unity-temp"),
            ("Obj", "unity-obj"),
            ("Logs", "unity-logs"),
        ] {
            let p = unity.join(dir);
            fs::create_dir_all(&p).unwrap();
            let m = match_directory(&p).expect("unity dir should match");
            assert_eq!(m.rule_id, rule_id);
            assert_eq!(m.ecosystem, Ecosystem::Unity);
        }
        // Missing Assets/ dir -> must reject
        let unity_no_assets = root.join("unity-no-assets");
        write_file(
            &unity_no_assets.join("ProjectSettings/ProjectVersion.txt"),
            "m_EditorVersion: 2022.3\n",
        );
        let no_assets_lib = unity_no_assets.join("Library");
        fs::create_dir_all(&no_assets_lib).unwrap();
        assert!(match_directory(&no_assets_lib).is_none());

        // 12. Godot
        let godot = root.join("godot-game");
        write_file(&godot.join("project.godot"), "config_version=5\n");
        let godot_cache = godot.join(".godot");
        fs::create_dir_all(&godot_cache).unwrap();
        let m = match_directory(&godot_cache).expect("godot .godot should match");
        assert_eq!(m.rule_id, "godot-cache");
        assert_eq!(m.ecosystem, Ecosystem::Godot);

        // 13. Unreal Engine (must NOT touch Saved)
        let unreal = root.join("unreal-game");
        write_file(&unreal.join("MyGame.uproject"), r#"{"FileVersion":3}"#);
        for (dir, rule_id) in [
            ("Intermediate", "unreal-intermediate"),
            ("DerivedDataCache", "unreal-ddc"),
        ] {
            let p = unreal.join(dir);
            fs::create_dir_all(&p).unwrap();
            let m = match_directory(&p).expect("unreal dir should match");
            assert_eq!(m.rule_id, rule_id);
            assert_eq!(m.ecosystem, Ecosystem::Unreal);
        }
        let unreal_saved = unreal.join("Saved");
        write_file(&unreal_saved.join("SaveGames/slot1.sav"), "save");
        assert!(
            match_directory(&unreal_saved).is_none(),
            "Unreal Saved/ directory must never be matched"
        );
    }

    #[test]
    fn unity_with_csproj_does_not_collide_with_dotnet_rules() {
        let tmp = TempDir::new().unwrap();
        let unity = tmp.path().join("unity-csproj-game");
        write_file(
            &unity.join("ProjectSettings/ProjectVersion.txt"),
            "m_EditorVersion: 2022.3.20f1\n",
        );
        fs::create_dir_all(unity.join("Assets")).unwrap();
        write_file(&unity.join("Assembly-CSharp.csproj"), "<Project/>");
        let obj_dir = unity.join("Obj");
        let bin_dir = unity.join("bin");
        fs::create_dir_all(&obj_dir).unwrap();
        fs::create_dir_all(&bin_dir).unwrap();

        let obj_match = match_directory(&obj_dir).expect("Unity Obj should match");
        assert_eq!(obj_match.rule_id, "unity-obj");
        assert_eq!(obj_match.ecosystem, Ecosystem::Unity);

        assert!(
            match_directory(&bin_dir).is_none(),
            "bin/ inside a Unity project with *.csproj must NOT be matched by .NET"
        );
    }

    #[test]
    fn rejects_anchorless_same_name_directories() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();

        for name in [
            "node_modules",
            ".next",
            ".nuxt",
            ".svelte-kit",
            ".turbo",
            ".parcel-cache",
            ".angular",
            ".vite",
            "target",
            ".venv",
            "venv",
            "__pycache__",
            ".tox",
            ".nox",
            ".pytest_cache",
            ".mypy_cache",
            ".ruff_cache",
            ".gradle",
            "build",
            "cmake-build-debug",
            "bin",
            "obj",
            ".build",
            ".zig-cache",
            "zig-cache",
            "zig-out",
            "_build",
            "deps",
            ".dart_tool",
            "Library",
            "Temp",
            "Obj",
            "Logs",
            ".godot",
            "Intermediate",
            "DerivedDataCache",
        ] {
            let dir = root.join(format!("trap-{name}")).join(name);
            write_file(&dir.join("keep-me.txt"), "precious");
            assert!(
                match_directory(&dir).is_none(),
                "anchorless directory `{name}` must be rejected"
            );
        }
    }

    #[test]
    fn rejects_anchor_when_anchor_is_a_directory_not_a_file() {
        let tmp = TempDir::new().unwrap();
        let app = tmp.path().join("fake-rust");
        fs::create_dir_all(app.join("Cargo.toml")).unwrap();
        let target = app.join("target");
        fs::create_dir_all(&target).unwrap();

        assert!(match_directory(&target).is_none());
    }

    #[test]
    fn blacklist_overrides_valid_rule_and_anchor() {
        let tmp = TempDir::new().unwrap();
        let git_dir = tmp.path().join(".git");
        write_file(&git_dir.join("package.json"), r#"{"name":"inside-git"}"#);
        let nm = git_dir.join("node_modules");
        write_file(&nm.join("a.js"), "console.log(1)");

        assert!(match_directory(&nm).is_none());
    }
}
