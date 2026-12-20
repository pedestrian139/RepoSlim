//! Declarative T1 cleaning rules registry and mandatory anchor validation.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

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
const UNITY_VERSION_ANCHORS: &[AnchorSpec] = &[AnchorSpec::SiblingFile(
    "ProjectSettings/ProjectVersion.txt",
)];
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

macro_rules! t1_rule {
    ($id:expr, $name:expr, $eco:ident, $dir:expr, $anchors:expr, $summary:expr, $desc:expr) => {
        CleanRule {
            id: $id,
            name: $name,
            ecosystem: Ecosystem::$eco,
            target_dir: $dir,
            target_match: TargetMatch::Exact,
            anchors: $anchors,
            required_anchors: &[],
            exclude_anchors: &[],
            anchor_summary: $summary,
            description: $desc,
        }
    };
    ($id:expr, $name:expr, $eco:ident, $dir:expr, prefix, $anchors:expr, req: $req:expr, $summary:expr, $desc:expr) => {
        CleanRule {
            id: $id,
            name: $name,
            ecosystem: Ecosystem::$eco,
            target_dir: $dir,
            target_match: TargetMatch::Prefix,
            anchors: $anchors,
            required_anchors: $req,
            exclude_anchors: &[],
            anchor_summary: $summary,
            description: $desc,
        }
    };
    ($id:expr, $name:expr, $eco:ident, $dir:expr, $anchors:expr, req: $req:expr, $summary:expr, $desc:expr) => {
        CleanRule {
            id: $id,
            name: $name,
            ecosystem: Ecosystem::$eco,
            target_dir: $dir,
            target_match: TargetMatch::Exact,
            anchors: $anchors,
            required_anchors: $req,
            exclude_anchors: &[],
            anchor_summary: $summary,
            description: $desc,
        }
    };
    ($id:expr, $name:expr, $eco:ident, $dir:expr, $anchors:expr, excl: $excl:expr, $summary:expr, $desc:expr) => {
        CleanRule {
            id: $id,
            name: $name,
            ecosystem: Ecosystem::$eco,
            target_dir: $dir,
            target_match: TargetMatch::Exact,
            anchors: $anchors,
            required_anchors: &[],
            exclude_anchors: $excl,
            anchor_summary: $summary,
            description: $desc,
        }
    };
}

/// Built-in T1 build-artifact rules across 15 ecosystems.
///
/// Priority ordering invariants:
/// - `node-modules` remains first for IPC contract compatibility.
/// - Rust `target` precedes Maven and Scala `target`.
/// - CMake `build` (strictly requiring internal `CMakeCache.txt`) precedes Gradle and Flutter `build`.
/// - Unity (`Obj`) precedes .NET (`obj`), and .NET explicitly excludes Unity projects.
pub const T1_RULES: &[CleanRule] = &[
    // 1. Node.js / Frontend
    t1_rule!(
        "node-modules",
        "Node.js 依赖包",
        Node,
        "node_modules",
        NODE_PKG_ANCHORS,
        NODE_ANCHOR_SUMMARY,
        "Node.js 依赖目录（同级 package.json）"
    ),
    t1_rule!(
        "next-build",
        "Next.js 构建缓存",
        Node,
        ".next",
        &[
            AnchorSpec::SiblingFile("package.json"),
            AnchorSpec::SiblingFile("next.config.js"),
            AnchorSpec::SiblingFile("next.config.mjs"),
            AnchorSpec::SiblingFile("next.config.ts"),
            AnchorSpec::SiblingFile("next.config.cjs"),
        ],
        "同级 package.json / next.config.*",
        "Next.js 构建输出与缓存（同级 package.json 或 next.config.*）"
    ),
    t1_rule!(
        "nuxt-build",
        "Nuxt 构建缓存",
        Node,
        ".nuxt",
        NODE_PKG_ANCHORS,
        NODE_ANCHOR_SUMMARY,
        "Nuxt 开发与构建缓存（同级 package.json）"
    ),
    t1_rule!(
        "svelte-kit-build",
        "SvelteKit 构建缓存",
        Node,
        ".svelte-kit",
        NODE_PKG_ANCHORS,
        NODE_ANCHOR_SUMMARY,
        "SvelteKit 生成产物与缓存（同级 package.json）"
    ),
    t1_rule!(
        "turbo-cache",
        "Turborepo 缓存",
        Node,
        ".turbo",
        NODE_PKG_ANCHORS,
        NODE_ANCHOR_SUMMARY,
        "Turborepo 本地任务缓存（同级 package.json）"
    ),
    t1_rule!(
        "parcel-cache",
        "Parcel 构建缓存",
        Node,
        ".parcel-cache",
        NODE_PKG_ANCHORS,
        NODE_ANCHOR_SUMMARY,
        "Parcel 打包增量缓存（同级 package.json）"
    ),
    t1_rule!(
        "angular-cache",
        "Angular 构建缓存",
        Node,
        ".angular",
        NODE_PKG_ANCHORS,
        NODE_ANCHOR_SUMMARY,
        "Angular CLI 持久化构建缓存（同级 package.json）"
    ),
    t1_rule!(
        "vite-cache",
        "Vite 预构建缓存",
        Node,
        ".vite",
        NODE_PKG_ANCHORS,
        NODE_ANCHOR_SUMMARY,
        "Vite 依赖预构建缓存（同级 package.json）"
    ),
    // 2. Rust (precedes Maven & Scala `target`)
    t1_rule!(
        "rust-target",
        "Rust Cargo 构建产物",
        Rust,
        "target",
        &[AnchorSpec::SiblingFile("Cargo.toml")],
        "同级 Cargo.toml",
        "Cargo 编译产物目录（同级 Cargo.toml，支持 release 保护）"
    ),
    // 3. Python
    t1_rule!(
        "python-venv-dot",
        "Python 虚拟环境 (.venv)",
        Python,
        ".venv",
        &[AnchorSpec::InternalFile("pyvenv.cfg")],
        "内部 pyvenv.cfg",
        "Python 虚拟环境（内部含 pyvenv.cfg）"
    ),
    t1_rule!(
        "python-venv",
        "Python 虚拟环境 (venv)",
        Python,
        "venv",
        &[AnchorSpec::InternalFile("pyvenv.cfg")],
        "内部 pyvenv.cfg",
        "Python 虚拟环境（内部含 pyvenv.cfg）"
    ),
    t1_rule!(
        "python-pycache",
        "Python 字节码缓存",
        Python,
        "__pycache__",
        &[
            AnchorSpec::SiblingFile("pyproject.toml"),
            AnchorSpec::SiblingFile("requirements.txt"),
            AnchorSpec::SiblingFile("setup.py"),
            AnchorSpec::SiblingFile("setup.cfg"),
            AnchorSpec::SiblingFile("Pipfile"),
            AnchorSpec::SiblingExtension("py"),
            AnchorSpec::InternalExtension("pyc"),
            AnchorSpec::InternalExtension("pyo"),
        ],
        "同级 Python 源码/清单或内部 *.pyc",
        "Python 字节码缓存（同级 Python 文件/清单或内部 *.pyc/*.pyo）"
    ),
    t1_rule!(
        "python-tox",
        "tox 测试环境",
        Python,
        ".tox",
        PYTHON_TOOL_ANCHORS,
        PYTHON_TOOL_SUMMARY,
        "tox 多环境测试目录（同级 Python 项目清单）"
    ),
    t1_rule!(
        "python-nox",
        "nox 测试环境",
        Python,
        ".nox",
        PYTHON_TOOL_ANCHORS,
        PYTHON_TOOL_SUMMARY,
        "nox 自动化测试目录（同级 Python 项目清单）"
    ),
    t1_rule!(
        "python-pytest-cache",
        "pytest 缓存",
        Python,
        ".pytest_cache",
        PYTHON_TOOL_ANCHORS,
        PYTHON_TOOL_SUMMARY,
        "pytest 运行缓存（同级 Python 项目清单）"
    ),
    t1_rule!(
        "python-mypy-cache",
        "mypy 类型检查缓存",
        Python,
        ".mypy_cache",
        PYTHON_TOOL_ANCHORS,
        PYTHON_TOOL_SUMMARY,
        "mypy 增量类型检查缓存（同级 Python 项目清单）"
    ),
    t1_rule!(
        "python-ruff-cache",
        "Ruff 检查缓存",
        Python,
        ".ruff_cache",
        PYTHON_TOOL_ANCHORS,
        PYTHON_TOOL_SUMMARY,
        "Ruff 代码检查缓存（同级 Python 项目清单）"
    ),
    // 4. C/C++ (CMake) — precedes Gradle/Flutter `build` with strict internal CMakeCache.txt check
    t1_rule!("cmake-build", "CMake 构建目录", CppCmake, "build", CMAKE_SIBLING_ANCHORS, req: CMAKE_INTERNAL_REQUIRED, CMAKE_ANCHOR_SUMMARY, "CMake 构建输出（同级 CMakeLists.txt 且内部含 CMakeCache.txt）"),
    t1_rule!("cmake-build-prefix", "CMake 配置构建目录", CppCmake, "cmake-build-*", prefix, CMAKE_SIBLING_ANCHORS, req: CMAKE_INTERNAL_REQUIRED, CMAKE_ANCHOR_SUMMARY, "CLion / CMake 多配置构建目录（同级 CMakeLists.txt 且内部含 CMakeCache.txt）"),
    // 5. Java / Gradle
    t1_rule!(
        "gradle-cache",
        "Gradle 项目缓存",
        JavaGradle,
        ".gradle",
        GRADLE_ANCHORS,
        GRADLE_ANCHOR_SUMMARY,
        "项目本地 Gradle 缓存（同级 Gradle 构建文件）"
    ),
    t1_rule!(
        "gradle-build",
        "Gradle 构建产物",
        JavaGradle,
        "build",
        GRADLE_ANCHORS,
        GRADLE_ANCHOR_SUMMARY,
        "Gradle 构建输出（同级 Gradle 构建文件）"
    ),
    // 6. Java / Maven (after Rust)
    t1_rule!(
        "maven-target",
        "Maven 构建产物",
        JavaMaven,
        "target",
        &[AnchorSpec::SiblingFile("pom.xml")],
        "同级 pom.xml",
        "Maven 编译与打包产物（同级 pom.xml）"
    ),
    // 7. Scala (sbt) (after Rust & Maven)
    t1_rule!(
        "scala-target",
        "Scala sbt 构建产物",
        Scala,
        "target",
        &[AnchorSpec::SiblingFile("build.sbt")],
        "同级 build.sbt",
        "sbt 编译产物目录（同级 build.sbt）"
    ),
    // 8. Unity (strictly precedes .NET so Unity `Obj` never collides with .NET `obj`)
    t1_rule!("unity-library", "Unity 资源库缓存", Unity, "Library", UNITY_VERSION_ANCHORS, req: UNITY_ASSETS_REQUIRED, UNITY_ANCHOR_SUMMARY, "Unity 导入资源缓存（同级 ProjectSettings/ProjectVersion.txt 且存在 Assets/）"),
    t1_rule!("unity-temp", "Unity 临时目录", Unity, "Temp", UNITY_VERSION_ANCHORS, req: UNITY_ASSETS_REQUIRED, UNITY_ANCHOR_SUMMARY, "Unity 编辑器临时构建目录（同级 ProjectSettings/ProjectVersion.txt 且存在 Assets/）"),
    t1_rule!("unity-obj", "Unity 中间编译目录", Unity, "Obj", UNITY_VERSION_ANCHORS, req: UNITY_ASSETS_REQUIRED, UNITY_ANCHOR_SUMMARY, "Unity 脚本编译中间文件（同级 ProjectSettings/ProjectVersion.txt 且存在 Assets/）"),
    t1_rule!("unity-logs", "Unity 日志目录", Unity, "Logs", UNITY_VERSION_ANCHORS, req: UNITY_ASSETS_REQUIRED, UNITY_ANCHOR_SUMMARY, "Unity 编辑器运行日志（同级 ProjectSettings/ProjectVersion.txt 且存在 Assets/）"),
    // 9. C# / .NET (after Unity, explicitly excluding Unity projects)
    t1_rule!("dotnet-bin", ".NET 编译输出 (bin)", Dotnet, "bin", DOTNET_PROJ_ANCHORS, excl: UNITY_VERSION_ANCHORS, DOTNET_ANCHOR_SUMMARY, ".NET 构建输出目录（同级 *.csproj / *.fsproj / *.vbproj，排除 Unity 项目）"),
    t1_rule!("dotnet-obj", ".NET 中间产物 (obj)", Dotnet, "obj", DOTNET_PROJ_ANCHORS, excl: UNITY_VERSION_ANCHORS, DOTNET_ANCHOR_SUMMARY, ".NET 中间编译产物（同级 *.csproj / *.fsproj / *.vbproj，排除 Unity 项目）"),
    // 10. Swift (SPM)
    t1_rule!(
        "swift-build",
        "SwiftPM 构建产物",
        Swift,
        ".build",
        &[AnchorSpec::SiblingFile("Package.swift")],
        "同级 Package.swift",
        "Swift Package Manager 构建产物（同级 Package.swift）"
    ),
    // 11. Zig
    t1_rule!(
        "zig-dot-cache",
        "Zig 本地缓存 (.zig-cache)",
        Zig,
        ".zig-cache",
        &[AnchorSpec::SiblingFile("build.zig")],
        "同级 build.zig",
        "Zig 编译器增量缓存（同级 build.zig）"
    ),
    t1_rule!(
        "zig-cache",
        "Zig 旧版缓存 (zig-cache)",
        Zig,
        "zig-cache",
        &[AnchorSpec::SiblingFile("build.zig")],
        "同级 build.zig",
        "Zig 旧版本地编译缓存（同级 build.zig）"
    ),
    t1_rule!(
        "zig-out",
        "Zig 构建输出",
        Zig,
        "zig-out",
        &[AnchorSpec::SiblingFile("build.zig")],
        "同级 build.zig",
        "Zig 构建安装产物（同级 build.zig）"
    ),
    // 12. Elixir (Mix)
    t1_rule!(
        "elixir-build",
        "Mix 编译产物",
        Elixir,
        "_build",
        &[AnchorSpec::SiblingFile("mix.exs")],
        "同级 mix.exs",
        "Elixir Mix 编译输出（同级 mix.exs）"
    ),
    t1_rule!(
        "elixir-deps",
        "Mix 依赖目录",
        Elixir,
        "deps",
        &[AnchorSpec::SiblingFile("mix.exs")],
        "同级 mix.exs",
        "Elixir Mix 拉取的依赖包（同级 mix.exs）"
    ),
    // 13. Flutter / Dart
    t1_rule!(
        "flutter-build",
        "Flutter 构建产物",
        Flutter,
        "build",
        &[AnchorSpec::SiblingFile("pubspec.yaml")],
        "同级 pubspec.yaml",
        "Flutter / Dart 构建输出（同级 pubspec.yaml）"
    ),
    t1_rule!(
        "flutter-dart-tool",
        "Dart 工具缓存",
        Flutter,
        ".dart_tool",
        &[AnchorSpec::SiblingFile("pubspec.yaml")],
        "同级 pubspec.yaml",
        "Dart / Flutter 包配置与工具缓存（同级 pubspec.yaml）"
    ),
    // 14. Godot
    t1_rule!(
        "godot-cache",
        "Godot 导入缓存",
        Godot,
        ".godot",
        &[AnchorSpec::SiblingFile("project.godot")],
        "同级 project.godot",
        "Godot 4 导入资源与着色器缓存（同级 project.godot）"
    ),
    // 15. Unreal Engine (deliberately never touches `Saved`)
    t1_rule!(
        "unreal-intermediate",
        "Unreal 中间构建目录",
        Unreal,
        "Intermediate",
        UNREAL_ANCHORS,
        UNREAL_ANCHOR_SUMMARY,
        "Unreal Engine 临时编译中间产物（同级 *.uproject）"
    ),
    t1_rule!(
        "unreal-ddc",
        "Unreal 派生数据缓存",
        Unreal,
        "DerivedDataCache",
        UNREAL_ANCHORS,
        UNREAL_ANCHOR_SUMMARY,
        "Unreal Engine 派生数据缓存（同级 *.uproject）"
    ),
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

struct RuleIndex {
    exact: HashMap<String, Vec<&'static CleanRule>>,
    prefixes: Vec<(&'static str, &'static CleanRule)>,
}

fn default_rule_index() -> &'static RuleIndex {
    static INDEX: OnceLock<RuleIndex> = OnceLock::new();
    INDEX.get_or_init(|| {
        let mut exact: HashMap<String, Vec<&'static CleanRule>> = HashMap::new();
        let mut prefixes = Vec::new();
        for rule in T1_RULES {
            match rule.target_match {
                TargetMatch::Exact => {
                    #[cfg(windows)]
                    let key = rule.target_dir.to_ascii_lowercase();
                    #[cfg(not(windows))]
                    let key = rule.target_dir.to_string();
                    exact.entry(key).or_default().push(rule);
                }
                TargetMatch::Prefix => {
                    let prefix = rule.target_dir.trim_end_matches('*');
                    if !prefix.is_empty() {
                        prefixes.push((prefix, rule));
                    }
                }
            }
        }
        RuleIndex { exact, prefixes }
    })
}

fn has_default_rule_name_match(dir_name: &str) -> bool {
    let idx = default_rule_index();
    #[cfg(windows)]
    let has_exact = idx.exact.contains_key(&dir_name.to_ascii_lowercase());
    #[cfg(not(windows))]
    let has_exact = idx.exact.contains_key(dir_name);
    if has_exact {
        return true;
    }
    idx.prefixes
        .iter()
        .any(|(prefix, _)| dir_name_matches(dir_name, prefix, TargetMatch::Prefix))
}

fn is_default_rule_slice(rules: &[CleanRule]) -> bool {
    std::ptr::eq(rules.as_ptr(), T1_RULES.as_ptr()) && rules.len() == T1_RULES.len()
}

/// Evaluates rules against a directory that the caller has already normalized (`to_fs_path`),
/// checked against `is_blacklisted`, and verified via `symlink_metadata` to be a real directory.
pub(crate) fn match_verified_dir_fs(
    dir_fs: &Path,
    dir_name: &str,
    rules: &[CleanRule],
) -> Option<RuleMatch> {
    if is_default_rule_slice(rules) {
        let idx = default_rule_index();
        #[cfg(windows)]
        let exact_hits = idx.exact.get(&dir_name.to_ascii_lowercase());
        #[cfg(not(windows))]
        let exact_hits = idx.exact.get(dir_name);
        if let Some(bucket) = exact_hits {
            for rule in bucket {
                if let Some(anchor_path) = evaluate_rule_anchors(dir_fs, rule) {
                    return Some(RuleMatch {
                        rule_id: rule.id,
                        rule_name: rule.name,
                        ecosystem: rule.ecosystem,
                        anchor_path,
                    });
                }
            }
        }
        for (prefix, rule) in &idx.prefixes {
            if dir_name_matches(dir_name, prefix, TargetMatch::Prefix) {
                if let Some(anchor_path) = evaluate_rule_anchors(dir_fs, rule) {
                    return Some(RuleMatch {
                        rule_id: rule.id,
                        rule_name: rule.name,
                        ecosystem: rule.ecosystem,
                        anchor_path,
                    });
                }
            }
        }
        return None;
    }

    for rule in rules {
        if !dir_name_matches(dir_name, rule.target_dir, rule.target_match) {
            continue;
        }
        if let Some(anchor_path) = evaluate_rule_anchors(dir_fs, rule) {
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

/// Matches a candidate directory against a caller-supplied rule slice.
pub fn match_directory_with_rules(dir: &Path, rules: &[CleanRule]) -> Option<RuleMatch> {
    // O(1) name pre-filter for default T1 rules before any filesystem I/O or normalization.
    if is_default_rule_slice(rules) {
        if let Some(name) = dir.file_name().and_then(|n| n.to_str()) {
            if name != "." && name != ".." && !has_default_rule_name_match(name) {
                return None;
            }
        }
    }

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

    match_verified_dir_fs(&fs_dir, dir_name, rules)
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
            AnchorSpec::SiblingFile(_)
            | AnchorSpec::SiblingDir(_)
            | AnchorSpec::InternalFile(_) => {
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
pub(crate) fn resolve_safe_relative(
    base_fs: &Path,
    rel: &str,
    expect_dir: bool,
) -> Option<PathBuf> {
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
        assert_eq!(
            dot_venv_match.anchor_path.file_name().unwrap(),
            "pyvenv.cfg"
        );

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
        write_file(
            &cmake.join("CMakeLists.txt"),
            "cmake_minimum_required(VERSION 3.20)\n",
        );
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
        write_file(
            &elixir.join("mix.exs"),
            "defmodule Demo.MixProject do end\n",
        );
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
        for (dir, rule_id) in [
            ("build", "flutter-build"),
            (".dart_tool", "flutter-dart-tool"),
        ] {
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
