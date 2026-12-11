//! Declarative T1 cleaning rules registry and mandatory anchor validation.

use std::path::{Path, PathBuf};

use serde::Serialize;

use super::blacklist::is_blacklisted;
use super::path_norm::{is_symlink_or_reparse, strip_verbatim_prefix, to_fs_path};

/// Technology ecosystem classification for T1 build-artifact rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Ecosystem {
    Node,
    Rust,
    Python,
    JavaGradle,
}

/// Mandatory anchor check that must succeed before a candidate directory can match a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "camelCase")]
pub enum AnchorSpec {
    /// A regular file with this exact name must exist in the target directory's parent.
    SiblingFile(&'static str),
    /// A regular file with this exact name must exist directly inside the target directory.
    InternalFile(&'static str),
    /// Any regular file with this extension (without leading dot) in the target directory's parent.
    SiblingExtension(&'static str),
    /// Any regular file with this extension (without leading dot) directly inside the target directory.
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
    pub anchors: &'static [AnchorSpec],
    pub description: &'static str,
}

/// Verified match returned when a directory satisfies both folder name and mandatory anchor checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleMatch {
    pub rule_id: &'static str,
    pub rule_name: &'static str,
    pub ecosystem: Ecosystem,
    pub anchor_path: PathBuf,
}

/// Built-in T1 build-artifact rules covering Node, Rust, Python, and Java/Gradle.
pub const T1_RULES: &[CleanRule] = &[
    CleanRule {
        id: "node-modules",
        name: "Node.js Dependencies",
        ecosystem: Ecosystem::Node,
        target_dir: "node_modules",
        anchors: &[AnchorSpec::SiblingFile("package.json")],
        description: "Node.js installed packages (requires sibling package.json)",
    },
    CleanRule {
        id: "next-build",
        name: "Next.js Build Cache",
        ecosystem: Ecosystem::Node,
        target_dir: ".next",
        anchors: &[
            AnchorSpec::SiblingFile("package.json"),
            AnchorSpec::SiblingFile("next.config.js"),
            AnchorSpec::SiblingFile("next.config.mjs"),
            AnchorSpec::SiblingFile("next.config.ts"),
            AnchorSpec::SiblingFile("next.config.cjs"),
        ],
        description: "Next.js build and cache output (requires sibling package.json or next.config.*)",
    },
    CleanRule {
        id: "rust-target",
        name: "Rust Cargo Target",
        ecosystem: Ecosystem::Rust,
        target_dir: "target",
        anchors: &[AnchorSpec::SiblingFile("Cargo.toml")],
        description: "Cargo compiled artifacts (requires sibling Cargo.toml)",
    },
    CleanRule {
        id: "python-venv-dot",
        name: "Python Virtual Environment (.venv)",
        ecosystem: Ecosystem::Python,
        target_dir: ".venv",
        anchors: &[AnchorSpec::InternalFile("pyvenv.cfg")],
        description: "Python virtual environment (requires internal pyvenv.cfg)",
    },
    CleanRule {
        id: "python-venv",
        name: "Python Virtual Environment (venv)",
        ecosystem: Ecosystem::Python,
        target_dir: "venv",
        anchors: &[AnchorSpec::InternalFile("pyvenv.cfg")],
        description: "Python virtual environment (requires internal pyvenv.cfg)",
    },
    CleanRule {
        id: "python-pycache",
        name: "Python Bytecode Cache",
        ecosystem: Ecosystem::Python,
        target_dir: "__pycache__",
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
        description: "Python compiled bytecode cache (requires Python project/source sibling or internal .pyc/.pyo)",
    },
    CleanRule {
        id: "gradle-cache",
        name: "Gradle Project Cache",
        ecosystem: Ecosystem::JavaGradle,
        target_dir: ".gradle",
        anchors: &[
            AnchorSpec::SiblingFile("build.gradle"),
            AnchorSpec::SiblingFile("build.gradle.kts"),
            AnchorSpec::SiblingFile("settings.gradle"),
            AnchorSpec::SiblingFile("settings.gradle.kts"),
            AnchorSpec::SiblingFile("gradlew"),
        ],
        description: "Project-local Gradle cache (requires sibling Gradle project file)",
    },
    CleanRule {
        id: "gradle-build",
        name: "Gradle Build Output",
        ecosystem: Ecosystem::JavaGradle,
        target_dir: "build",
        anchors: &[
            AnchorSpec::SiblingFile("build.gradle"),
            AnchorSpec::SiblingFile("build.gradle.kts"),
            AnchorSpec::SiblingFile("settings.gradle"),
            AnchorSpec::SiblingFile("settings.gradle.kts"),
            AnchorSpec::SiblingFile("gradlew"),
        ],
        description: "Gradle build artifacts (requires sibling Gradle project file)",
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
/// 3. Both folder name and at least one mandatory anchor must verify as real files.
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
        if !dir_name_matches(dir_name, rule.target_dir) {
            continue;
        }
        if let Some(anchor_path) = find_matching_anchor(&fs_dir, rule.anchors) {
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

fn dir_name_matches(actual: &str, expected: &str) -> bool {
    #[cfg(windows)]
    {
        actual.eq_ignore_ascii_case(expected)
    }
    #[cfg(not(windows))]
    {
        actual == expected
    }
}

fn find_matching_anchor(fs_dir: &Path, anchors: &[AnchorSpec]) -> Option<PathBuf> {
    for anchor in anchors {
        match *anchor {
            AnchorSpec::SiblingFile(file_name) => {
                let Some(parent) = parent_dir_for_io(fs_dir) else {
                    continue;
                };
                let candidate = parent.join(file_name);
                if is_valid_anchor_file(&candidate) {
                    return Some(strip_verbatim_prefix(&candidate));
                }
            }
            AnchorSpec::InternalFile(file_name) => {
                let candidate = fs_dir.join(file_name);
                if is_valid_anchor_file(&candidate) {
                    return Some(strip_verbatim_prefix(&candidate));
                }
            }
            AnchorSpec::SiblingExtension(ext) => {
                let Some(parent) = parent_dir_for_io(fs_dir) else {
                    continue;
                };
                if let Some(found) = find_file_with_extension(parent, ext) {
                    return Some(strip_verbatim_prefix(&found));
                }
            }
            AnchorSpec::InternalExtension(ext) => {
                if let Some(found) = find_file_with_extension(fs_dir, ext) {
                    return Some(strip_verbatim_prefix(&found));
                }
            }
        }
    }
    None
}

fn parent_dir_for_io(dir: &Path) -> Option<&Path> {
    let parent = dir.parent()?;
    if parent.as_os_str().is_empty() {
        Some(Path::new("."))
    } else {
        Some(parent)
    }
}

fn is_valid_anchor_file(fs_path: &Path) -> bool {
    match std::fs::symlink_metadata(fs_path) {
        Ok(meta) => !is_symlink_or_reparse(&meta) && meta.file_type().is_file(),
        Err(_) => false,
    }
}

fn find_file_with_extension(fs_dir: &Path, ext: &str) -> Option<PathBuf> {
    let entries = std::fs::read_dir(fs_dir).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        let has_ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case(ext))
            .unwrap_or(false);
        if has_ext && is_valid_anchor_file(&path) {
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
        assert_eq!(gradle_build_match.anchor_path.file_name().unwrap(), "build.gradle.kts");
    }

    #[test]
    fn rejects_anchorless_same_name_directories() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();

        for name in [
            "node_modules",
            ".next",
            "target",
            ".venv",
            "venv",
            "__pycache__",
            ".gradle",
            "build",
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
