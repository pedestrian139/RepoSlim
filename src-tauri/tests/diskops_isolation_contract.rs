//! Static compile-time isolation & safety red-line contract tests for Stage 2 DiskOps.
//!
//! Enforces:
//! 1. `reposlim` (`src-tauri/Cargo.toml`) does NOT depend on `diskops-helper`.
//! 2. `src-tauri/src/disk_ops/` contains ZERO `GENERIC_WRITE`, ZERO `PhysicalDrive` write handles,
//!    and ZERO volume-lock/dismount IOCTLs.
//! 3. `src-tauri/src/` has ZERO new physical-disk `GENERIC_WRITE` primitives.
//! 4. The ENTIRE workspace (`src-tauri/src/` + `crates/diskops-proto/` + `crates/diskops-helper/`)
//!    contains ZERO calls to `IOCTL_DISK_SET_DISK_ATTRIBUTES` (Stage 0 Win11 BSOD red line).
//! 5. `src-tauri/tauri.conf.json` does NOT hardcode `externalBin` (protects macOS CI builds).

use std::fs;
use std::path::{Path, PathBuf};

fn collect_files_with_exts(dir: &Path, exts: &[&str], out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if matches!(name, "target" | ".git" | "node_modules" | "dist") {
                continue;
            }
            collect_files_with_exts(&path, exts, out);
        } else if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| exts.iter().any(|allowed| e.eq_ignore_ascii_case(allowed)))
        {
            out.push(path);
        }
    }
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    collect_files_with_exts(dir, &["rs"], out);
}

fn strip_line_comments(src: &str) -> String {
    src.lines()
        .map(|line| {
            let trimmed = line.trim_start();
            if trimmed.starts_with("//") {
                ""
            } else {
                line
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn main_crate_is_physically_isolated_from_diskops_helper_and_write_primitives() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));

    // 1. Main Cargo.toml must NOT depend on diskops-helper.
    let cargo_toml = fs::read_to_string(manifest_dir.join("Cargo.toml")).expect("read Cargo.toml");
    let deps_section = cargo_toml
        .split("[dependencies]")
        .nth(1)
        .expect("has [dependencies]");
    assert!(
        !deps_section.contains("diskops-helper"),
        "main crate must NEVER depend on diskops-helper"
    );

    // 2. tauri.conf.json must NOT hardcode externalBin (would break macos-latest CI).
    let tauri_conf =
        fs::read_to_string(manifest_dir.join("tauri.conf.json")).expect("read tauri.conf.json");
    assert!(
        !tauri_conf.contains("externalBin"),
        "tauri.conf.json must not hardcode externalBin"
    );

    // 3. src-tauri/src/disk_ops/ must have ZERO GENERIC_WRITE / physical disk write / volume lock tokens.
    let mut disk_ops_files = Vec::new();
    collect_rs_files(&manifest_dir.join("src/disk_ops"), &mut disk_ops_files);
    assert!(!disk_ops_files.is_empty());
    for file in &disk_ops_files {
        let code = strip_line_comments(&fs::read_to_string(file).expect("read disk_ops file"));
        for forbidden in [
            "GENERIC_WRITE",
            "FSCTL_LOCK_VOLUME",
            "FSCTL_DISMOUNT_VOLUME",
            "IOCTL_DISK_SET_DRIVE_LAYOUT_EX",
            "IOCTL_DISK_SET_DISK_ATTRIBUTES",
        ] {
            assert!(
                !code.contains(forbidden),
                "forbidden token `{forbidden}` found in {}",
                file.display()
            );
        }
    }

    // 4. Across ALL of src-tauri/src/, ONLY pre-existing SMART_RCV_DRIVE_DATA (win_ioctl.rs) and
    //    named-pipe client (recovery/elevated_worker.rs) may reference GENERIC_WRITE.
    let mut main_src_files = Vec::new();
    collect_rs_files(&manifest_dir.join("src"), &mut main_src_files);
    for file in &main_src_files {
        let rel = file
            .strip_prefix(&manifest_dir)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let code = strip_line_comments(&fs::read_to_string(file).expect("read src file"));
        if code.contains("GENERIC_WRITE") {
            assert!(
                matches!(
                    rel.as_str(),
                    "src/disk_smart/win_ioctl.rs" | "src/recovery/elevated_worker.rs"
                ),
                "unexpected GENERIC_WRITE in main crate file: {rel}"
            );
        }
    }

    // 5. Across the ENTIRE workspace (main crate + diskops-proto + diskops-helper),
    //    IOCTL_DISK_SET_DISK_ATTRIBUTES must NEVER appear in code (Stage 0 BSOD red line).
    let mut all_ws_files = Vec::new();
    collect_rs_files(&manifest_dir.join("src"), &mut all_ws_files);
    collect_rs_files(&manifest_dir.join("crates"), &mut all_ws_files);
    assert!(!all_ws_files.is_empty());
    for file in &all_ws_files {
        let code = strip_line_comments(&fs::read_to_string(file).expect("read ws file"));
        assert!(
            !code.contains("IOCTL_DISK_SET_DISK_ATTRIBUTES"),
            "FORBIDDEN BSOD-inducing IOCTL_DISK_SET_DISK_ATTRIBUTES found in {}",
            file.display()
        );
        assert!(
            !code.contains("SET_DISK_ATTRIBUTES"),
            "FORBIDDEN SET_DISK_ATTRIBUTES found in {}",
            file.display()
        );
    }

    // 6. diskops-proto must contain ZERO windows-sys / CreateFileW / DeviceIoControl references.
    let mut proto_files = Vec::new();
    collect_rs_files(&manifest_dir.join("crates/diskops-proto/src"), &mut proto_files);
    assert!(!proto_files.is_empty());
    for file in &proto_files {
        let code = strip_line_comments(&fs::read_to_string(file).expect("read proto file"));
        for forbidden in ["windows_sys", "CreateFileW", "DeviceIoControl", "GENERIC_WRITE"] {
            assert!(
                !code.contains(forbidden),
                "diskops-proto must stay pure cross-platform; found `{forbidden}` in {}",
                file.display()
            );
        }
    }

    // 7. Stage 3C-2: zero `unsafe` in disk_ops/{mod.rs,artifacts.rs,commands.rs}.
    for rel in [
        "src/disk_ops/mod.rs",
        "src/disk_ops/artifacts.rs",
        "src/disk_ops/commands.rs",
    ] {
        let code = strip_line_comments(&fs::read_to_string(manifest_dir.join(rel)).expect("read disk_ops file"));
        for kw in ["unsafe {", "unsafe{", "unsafe fn", "unsafe impl", "unsafe extern", "unsafe trait"] {
            assert!(
                !code.contains(kw),
                "unexpected `{kw}` in {rel}"
            );
        }
    }

    // 8. Stage 3C-2: recovery/elevated_worker.rs must stay strictly free of disk-write IOCTLs.
    let elevated_worker = strip_line_comments(
        &fs::read_to_string(manifest_dir.join("src/recovery/elevated_worker.rs"))
            .expect("read elevated_worker.rs"),
    );
    for forbidden in [
        "IOCTL_DISK_SET_DRIVE_LAYOUT_EX",
        "FSCTL_LOCK_VOLUME",
        "FSCTL_DISMOUNT_VOLUME",
        "IOCTL_DISK_SET_DISK_ATTRIBUTES",
        "IOCTL_DISK_GROW_PARTITION",
    ] {
        assert!(
            !elevated_worker.contains(forbidden),
            "forbidden disk-write IOCTL `{forbidden}` found in src/recovery/elevated_worker.rs"
        );
    }

    // 9. Stage 3C-2: permanent zero `fveapi.dll` ban across Rust, scripts, and frontend sources.
    let repo_root = manifest_dir.parent().expect("repo root");
    let text_exts = ["rs", "ts", "tsx", "js", "mjs", "cjs", "json", "yml", "yaml"];
    let mut fve_checked = 0usize;
    for scan_root in [
        manifest_dir.join("src"),
        manifest_dir.join("crates"),
        repo_root.join("src"),
        repo_root.join("scripts"),
    ] {
        let mut files = Vec::new();
        collect_files_with_exts(&scan_root, &text_exts, &mut files);
        for file in files {
            fve_checked += 1;
            let content = fs::read_to_string(&file).expect("read source file").to_ascii_lowercase();
            assert!(
                !content.contains("fveapi.dll"),
                "FORBIDDEN fveapi.dll reference found in {}",
                file.display()
            );
        }
    }
    assert!(fve_checked > 10, "expected to scan >10 files for fveapi.dll");

    // 10. Stage 3C-2: auto-loaded Tauri configs must never hardcode `externalBin`;
    //     Windows sidecar overlay lives in `tauri.sidecar.windows.conf.json`.
    let win_conf_path = manifest_dir.join("tauri.windows.conf.json");
    if win_conf_path.exists() {
        let win_conf = fs::read_to_string(&win_conf_path).expect("read tauri.windows.conf.json");
        assert!(
            !win_conf.contains("externalBin"),
            "tauri.windows.conf.json must not hardcode externalBin (would break builds without staged sidecar)"
        );
    }
    let sidecar_overlay = fs::read_to_string(manifest_dir.join("tauri.sidecar.windows.conf.json"))
        .expect("read tauri.sidecar.windows.conf.json");
    assert!(
        sidecar_overlay.contains("binaries/reposlim-diskops"),
        "tauri.sidecar.windows.conf.json must reference binaries/reposlim-diskops"
    );
    let gitignore = fs::read_to_string(repo_root.join(".gitignore")).expect("read .gitignore");
    assert!(
        gitignore.contains("src-tauri/binaries/"),
        ".gitignore must exclude src-tauri/binaries/ so executables are never committed"
    );

    // 11. Stage 3C-2: verify all 5 diskops_* Tauri commands are registered in lib.rs
    //     and non-Windows fallback returns UNSUPPORTED_PLATFORM.
    let lib_rs = fs::read_to_string(manifest_dir.join("src/lib.rs")).expect("read lib.rs");
    for cmd in [
        "disk_ops::commands::diskops_preflight_plan",
        "disk_ops::commands::diskops_execute_plan_streaming",
        "disk_ops::commands::diskops_cancel_active_plan",
        "disk_ops::commands::diskops_scan_recovery_artifacts",
        "disk_ops::commands::diskops_resume_shift_journal",
        "disk_ops::commands::diskops_restore_disk_snapshot",
    ] {
        assert!(
            lib_rs.contains(cmd),
            "missing Tauri command registration `{cmd}` in src/lib.rs"
        );
    }
    let cmds_rs =
        fs::read_to_string(manifest_dir.join("src/disk_ops/commands.rs")).expect("read commands.rs");
    assert!(
        cmds_rs.contains("ERR_UNSUPPORTED_PLATFORM") && cmds_rs.contains("#[cfg(not(windows))]"),
        "disk_ops/commands.rs must guard non-Windows targets with UNSUPPORTED_PLATFORM"
    );

    // 12. Batch 1 CRUD isolation red line: main crate must NEVER call mount/label/format APIs.
    for file in &main_src_files {
        let code = strip_line_comments(&fs::read_to_string(file).expect("read src file"))
            .to_ascii_lowercase();
        for forbidden in [
            "setvolumemountpointw",
            "deletevolumemountpointw",
            "setvolumelabelw",
            "format.com",
            "fmifs.dll",
        ] {
            assert!(
                !code.contains(forbidden),
                "forbidden CRUD/format token `{forbidden}` found in main crate file {}",
                file.display()
            );
        }
    }

    // 13. Batch C0 pre-hardening: clone / offline-hive / VSS / BCD / WIM / extended-DASD tokens
    //     are permanently forbidden in the main crate (allowed exclusively in `diskops-helper`).
    for file in &main_src_files {
        let code = strip_line_comments(&fs::read_to_string(file).expect("read src file"))
            .to_ascii_lowercase();
        for forbidden in [
            "regloadkeyw",
            "regunloadkeyw",
            "win32_shadowcopy",
            "bcdboot",
            "wimgapi",
            "fsctl_allow_extended_dasd_io",
        ] {
            assert!(
                !code.contains(forbidden),
                "forbidden clone/helper-only token `{forbidden}` found in main crate file {}",
                file.display()
            );
        }
    }
}
