//! Property-based invariants (P1–P6, P8, P10, P11) & hot-path benchmark.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use proptest::prelude::*;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

use reposlim_lib::cli_paths::config_files::{
    decode_utf8_strict, read_maven_local_repository_from_bytes, rollback_ini_key_in_bytes,
    set_ini_key_in_bytes, set_maven_local_repository_in_bytes, strip_jsonc, ConfigRollbackAction,
};
use reposlim_lib::cli_paths::validate_target_path_pure;
use reposlim_lib::disk_smart::parser::{
    evaluate_disk_health, parse_ata_smart_attributes, parse_nvme_health_log, DiskHealthStatus,
    ParsedSmartPayload, ATA_SMART_DATA_LEN, NVME_HEALTH_LOG_LEN,
};
use reposlim_lib::disk_smart::partition::{
    build_readonly_chkdsk_command, evaluate_partition_alignment, parse_dirty_bit_flags,
    AlignmentStatus, DirtyBitStatus, DirtyQueryFailure, VOLUME_IS_DIRTY_FLAG,
};
use reposlim_lib::disk_smart::surface_scan::{
    build_quick_sample_plan, classify_win32_read_error, offset_to_bucket, AlignedBuffer,
    LatencyGrade, ReadErrorKind, ScanChunk, SurfaceAggregator, DEFAULT_CHUNK_SIZE_BYTES,
};
use reposlim_lib::duplicate_finder::cleaner::trash_duplicate_groups_with_trasher;
use reposlim_lib::duplicate_finder::safety::{
    classify_duplicate_groups, is_runtime_component_ext, SoftwareDirContext,
};
use reposlim_lib::duplicate_finder::scanner::scan_duplicate_files_with_progress;
use reposlim_lib::duplicate_finder::{
    DuplicateFileEntry, DuplicateGroup, DuplicateSafetyTier, DuplicateScanRequest,
    TrashDuplicateGroupPayload,
};
use reposlim_lib::heavy_storage::chat_apps::{
    parse_qq_userdata_info_ini, parse_wechat_3ebffe94_ini, parse_wechat_4_config,
};
use reposlim_lib::heavy_storage::vhdx::parse_vhdx_virtual_size_from_reader;
use reposlim_lib::heavy_storage::wsl::{evaluate_migration_space, quote_wsl_arg};
use reposlim_lib::heavy_storage::{
    match_heavy_storage_path, normalize_path_slashes, StorageDriveFreeSpace,
};
#[cfg(windows)]
use reposlim_lib::in_place_updater::cleanup_stale_old_files_for_exe;
use reposlim_lib::memory_cleaner::{
    compute_freed_bytes, wait_for_settled_snapshot, MemorySnapshot, SettleConfig,
};
use reposlim_lib::migrator::elevated::{is_program_files_path, path_requires_admin};
use reposlim_lib::migrator::journal::{
    read_journal, recover_incomplete_journal, write_journal_atomic, JournalStage, MigrationJournal,
};
use reposlim_lib::migrator::{
    run_preflight, MigrationOptions, MigrationRequest, PreflightErrorCode, BACKUP_DIR_SUFFIX,
    RESTORE_DIR_SUFFIX, STAGING_DIR_SUFFIX,
};
use reposlim_lib::recovery::carving::scanner::{scan_carving_volume, CarvingScanOptions};
use reposlim_lib::recovery::carving::signatures::probe_signature_slice;
use reposlim_lib::recovery::exfat::bpb::ExfatBpb;
use reposlim_lib::recovery::exfat::scanner::parse_exfat_dir_entries;
use reposlim_lib::recovery::fat32::bpb::Fat32Bpb;
use reposlim_lib::recovery::fat32::scanner::{parse_fat32_dir_entries, scan_fat32_volume};
use reposlim_lib::recovery::image::partition::enumerate_partitions;
use reposlim_lib::recovery::image::vhd::VhdReader;
use reposlim_lib::recovery::image::vhdx::VhdxReader;
use reposlim_lib::recovery::export::{create_unique_export_file, ExportPathMode};
use reposlim_lib::recovery::export_policy::{
    build_safe_preview, is_windows_reserved_device_name, sanitize_filename_segment,
    sanitize_relative_export_path, PreviewMode, MAX_EXPORT_SEGMENT_UTF16_UNITS,
    MAX_EXPORT_SEGMENT_UTF8_BYTES,
};
use reposlim_lib::recovery::ntfs::bpb::NtfsBpb;
use reposlim_lib::recovery::ntfs::lznt1::{compress_lznt1_unit, decompress_lznt1_unit};
use reposlim_lib::recovery::ntfs::mft::{
    decode_data_runs, parse_attribute_list_entries, parse_mft_record_raw, DataRun,
};
use reposlim_lib::recovery::ntfs::recycle_bin::parse_dollar_i;
use reposlim_lib::recovery::ntfs::scanner::{
    extract_file_to_writer, DeletedFileEntry, NtfsScanSession, NtfsScanStats, DataEncoding,
    FileHealth,
};
use reposlim_lib::recovery::reader::{FaultInjectingReader, SliceVolumeReader};
use reposlim_lib::recovery::worker_protocol::{
    decode_frame_header, decode_request_frame, decode_response_frame, encode_frame_header,
    read_frame, FrameHeader, ProtocolError, FRAME_HEADER_LEN, MAX_FRAME_PAYLOAD_BYTES, OP_PING,
    PROTOCOL_VERSION,
};
use reposlim_lib::rules::path_norm::has_reparse_ancestor;
use reposlim_lib::rules::{
    default_rules, is_blacklisted_with_home, match_directory, normalize_windows_long_path_str,
    strip_verbatim_prefix_str, to_fs_path,
};
use reposlim_lib::scanner::{scan_directory, v05::scan_workspace};
#[cfg(not(windows))]
use reposlim_lib::space_analyzer::is_protected_path_macos;
use reposlim_lib::space_analyzer::{is_protected_path_windows, scan_directory_tree};

static RECOVERY_TEST_MUTEX: Mutex<()> = Mutex::new(());

fn rand_case(s: &str, mut seed: u64) -> String {
    s.chars()
        .map(|c| {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            if c.is_ascii_alphabetic() && (seed & 1) == 1 {
                if c.is_ascii_lowercase() {
                    c.to_ascii_uppercase()
                } else {
                    c.to_ascii_lowercase()
                }
            } else {
                c
            }
        })
        .collect()
}

fn utf8_path() -> impl Strategy<Value = String> {
    let prefix = prop_oneof![
        Just(""),
        Just(r"\\?\"),
        Just("//?/"),
        Just(r"\\.\"),
        Just("//./"),
        Just(r"\??\")
    ];
    let tok = prop_oneof![
        Just("a".to_string()),
        Just("中文".to_string()),
        Just("🚀".to_string()),
        Just("..".to_string()),
        Just(".".to_string()),
        Just(".git".to_string()),
        Just("Windows".to_string()),
        Just("Program Files".to_string()),
        Just(r"\".to_string()),
        Just("/".to_string()),
        Just(":".to_string()),
        Just("GLOBALROOT".to_string()),
        Just("Volume{abc}".to_string()),
        ".{0,12}".prop_map(|s| s),
    ];
    (prefix, proptest::collection::vec(tok, 0..7)).prop_map(|(p, t)| format!("{p}{}", t.join("")))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn p1_path_helpers_never_panic_on_arbitrary_utf8(raw in utf8_path(), base in utf8_path()) {
        let home = Path::new(r"C:\Users\alice");
        let docs = Path::new(r"C:\Users\alice\Documents");
        let _ = normalize_windows_long_path_str(&raw, &base);
        let _ = strip_verbatim_prefix_str(&raw);
        let _ = is_blacklisted_with_home(Path::new(&raw), Some(home));
        let _ = is_protected_path_windows(&raw, Some(r"C:\Users\alice"));
        #[cfg(not(windows))]
        let _ = is_protected_path_macos(&raw, Some("/Users/alice"));
        let _ = is_program_files_path(Path::new(&raw));
        let _ = path_requires_admin(Path::new(&raw));
        let _ = validate_target_path_pure(&raw, true, "C:", &[]);
        let _ = decode_utf8_strict(raw.as_bytes());
        let _ = strip_jsonc(&raw);
        let _ = read_maven_local_repository_from_bytes(raw.as_bytes());
        let _ = quote_wsl_arg(&raw);
        let _ = parse_wechat_3ebffe94_ini(&raw, docs);
        let _ = parse_wechat_4_config(&raw, docs);
        let _ = parse_qq_userdata_info_ini(&raw, docs);
    }

    #[test]
    fn p2_blacklist_invariant_under_case_slash_prefix_and_traversal(
        seed in any::<u64>(),
        fwd in any::<bool>(),
        prefix in prop_oneof![Just(""), Just(r"\\?\"), Just(r"\\.\"), Just(r"\??\")],
        sens in prop_oneof![Just(".git"), Just(".env"), Just(".ssh"), Just(".git."), Just(".env ")],
        sys in prop_oneof![Just("Windows"), Just("Windows."), Just("Program Files"), Just("Program Files (x86)"), Just("ProgramData")],
        drive in prop_oneof![Just("C"), Just("c"), Just("D"), Just("d")],
        tail in prop_oneof![Just(""), Just(r"\sub\node_modules"), Just(r"\a\..\b")],
    ) {
        let sep = if fwd { "/" } else { r"\" };
        let home = Some(Path::new(r"C:\Users\alice"));
        for p in [
            format!("{prefix}{drive}:{sep}w{sep}{}{tail}", rand_case(sens, seed)).replace('\\', sep),
            format!("{prefix}{drive}:{sep}t{sep}..{sep}{}{tail}", rand_case(sys, seed)).replace('\\', sep),
            format!(r"\\?\GLOBALROOT\Device\HarddiskVolume3\{}{tail}", rand_case(sys, seed)),
            format!(r"\??\GLOBALROOT\Device\HarddiskVolume3\{}{tail}", rand_case(sys, seed)),
            format!(r"\\?\Volume{{12345678-0000-0000-0000-000000000000}}\{}{tail}", rand_case(sys, seed)),
            format!(r"\??\Volume{{12345678-0000-0000-0000-000000000000}}\{}{tail}", rand_case(sys, seed)),
            format!("{prefix}C:{sep}Users{sep}.{sep}{}{sep}p{sep}..", rand_case("alice", seed)).replace('\\', sep),
        ] {
            prop_assert!(is_blacklisted_with_home(Path::new(&p), home), "missed {p}");
        }
        // CE-4: macOS APFS / Windows case-insensitive home root match.
        #[cfg(any(windows, target_os = "macos"))]
        {
            let mac_home = format!("/Users/{}", rand_case("alice", seed));
            prop_assert!(is_blacklisted_with_home(
                Path::new(&mac_home),
                Some(Path::new("/Users/alice")),
            ));
        }
    }

    #[test]
    fn p3_windows_path_normalization_idempotence_and_roundtrip(
        drive in prop_oneof![Just('C'), Just('c'), Just('D'), Just('d')],
        segs in proptest::collection::vec("[a-zA-Z0-9_-]{1,10}", 1..6),
        fwd in any::<bool>(),
    ) {
        let sep = if fwd { "/" } else { r"\" };
        let raw = format!("{drive}:{sep}{}", segs.join(sep));
        let n1 = normalize_windows_long_path_str(&raw, r"E:\base");
        prop_assert_eq!(&n1, &normalize_windows_long_path_str(&n1, r"E:\base"));
        let up = drive.to_ascii_uppercase();
        prop_assert_eq!(strip_verbatim_prefix_str(&n1), format!(r"{up}:\{}", segs.join(r"\")));

        let other = if up == 'C' { 'D' } else { 'C' };
        let rel = format!("{other}:{}", segs.join(r"\"));
        let rel_n = normalize_windows_long_path_str(&rel, &format!("{up}:\\work"));
        let other_prefix = format!("{other}:");
        prop_assert!(!rel_n.starts_with(r"\\?\"));
        prop_assert!(rel_n.starts_with(&other_prefix));
    }

    #[test]
    fn p4_space_analyzer_protection_invariants(
        seed in any::<u64>(),
        sens in prop_oneof![Just(".git"), Just(".env"), Just(".ssh"), Just(".git."), Just(".env ")],
        tail in "[a-zA-Z0-9_-]{1,8}",
        drive in prop_oneof![Just("C"), Just("D")],
    ) {
        let prof = Some(r"C:\Users\Alice");
        let p_sens = format!(r"{drive}:\r\{}\{tail}", rand_case(sens, seed));
        let p_unc_sens = format!(r"\\server\share\repo\{}\{tail}", rand_case(sens, seed));
        let p_trav = format!(r"{drive}:\Users\..\{}\System32", rand_case("windows", seed));
        let p_dot = format!(r"{drive}:\{}.\System32", rand_case("windows", seed));
        prop_assert!(is_protected_path_windows(&p_sens, prof));
        prop_assert!(is_protected_path_windows(&p_unc_sens, prof));
        prop_assert!(is_protected_path_windows(&p_trav, prof));
        prop_assert!(is_protected_path_windows(&p_dot, prof));
        prop_assert!(is_protected_path_windows(r"\\.\C:\Windows", prof));
        prop_assert!(is_protected_path_windows(r"\??\C:\Windows", prof));
        prop_assert!(is_protected_path_windows(r"\\?\GLOBALROOT\Device\HarddiskVolume3\Windows", prof));
        let p_svi = format!(r"{drive}:\System Volume Information\x");
        let p_recycle = format!(r"{drive}:\$Recycle.Bin\x");
        let p_winapps = format!(r"{drive}:\Program Files\WindowsApps\x");
        prop_assert!(is_protected_path_windows(&p_svi, prof));
        prop_assert!(is_protected_path_windows(&p_recycle, prof));
        prop_assert!(is_protected_path_windows(&p_winapps, prof));
        prop_assert!(!is_protected_path_windows(r"C:\Program Files\MyApp", prof));
    }

    #[test]
    fn p10_memory_settling_always_terminates_within_bound(
        before in 0u64..1_000_000_000,
        deltas in proptest::collection::vec(-50_000_000i64..50_000_000i64, 1..40),
        max_samples in 1usize..20,
    ) {
        let (mut idx, mut calls) = (0usize, 0usize);
        let cfg = SettleConfig { poll_interval: Duration::ZERO, max_samples, ..SettleConfig::default() };
        let res = wait_for_settled_snapshot(
            before, cfg,
            || {
                let d = deltas[idx % deltas.len()];
                idx += 1;
                let avail = if d >= 0 { before.saturating_add(d as u64) } else { before.saturating_sub((-d) as u64) };
                Ok(MemorySnapshot { total_bytes: 2_000_000_000, used_bytes: 2_000_000_000u64.saturating_sub(avail), available_bytes: avail, system_cache_bytes: 0, usage_percent: 50.0, supported: true })
            },
            |_| {},
            |_| calls += 1,
        ).unwrap();
        prop_assert!(idx <= max_samples);
        prop_assert_eq!(calls, idx);
        prop_assert_eq!(compute_freed_bytes(before, res.available_bytes), res.available_bytes.saturating_sub(before));
    }

    #[test]
    fn p11_elevated_and_preflight_invariants(
        seed in any::<u64>(),
        drive in prop_oneof![Just("C"), Just("c"), Just("D"), Just("d")],
        app in "[a-zA-Z0-9_-]{1,10}",
    ) {
        let pf = format!(r"{drive}:\Users\..\{}\{app}", rand_case("Program Files", seed));
        prop_assert!(is_program_files_path(Path::new(&pf)));
        prop_assert!(path_requires_admin(Path::new(&pf)));
        let pd = format!(r"{drive}:\Temp\..\{}\{app}", rand_case("ProgramData", seed));
        prop_assert!(!is_program_files_path(Path::new(&pd)));
        prop_assert!(path_requires_admin(Path::new(&pd)));
        let pre = run_preflight(&MigrationRequest {
            app_name: "T".into(),
            source_path: PathBuf::from(format!(r"\\?\GLOBALROOT\Device\HarddiskVolume3\{}", rand_case("Windows", seed))),
            target_path: PathBuf::from(r"D:\Safe\App"),
            app_data_dir: PathBuf::from(r"C:\Temp\RepoSlimAppData"),
            requires_admin: false,
            allow_high_risk: false,
            options: MigrationOptions::default(),
        });
        prop_assert!(!pre.passed);
    }
}

#[test]
fn p5_ancestor_reparse_chain_blocked_at_every_depth() {
    for depth in 1..=4usize {
        for link_pos in 1..=depth {
            let tmp = TempDir::new().unwrap();
            let real_dir = tmp.path().join("real");
            let mut cur = real_dir.clone();
            for d in link_pos..=depth {
                cur = cur.join(format!("d{d}"));
            }
            fs::create_dir_all(cur.join("node_modules")).unwrap();
            fs::write(cur.join("package.json"), b"{}").unwrap();

            let mut chain = tmp.path().join("chain");
            fs::create_dir_all(&chain).unwrap();
            for d in 1..link_pos {
                chain = chain.join(format!("d{d}"));
                fs::create_dir_all(&chain).unwrap();
            }
            let link = chain.join(format!("d{link_pos}"));
            #[cfg(windows)]
            junction::create(&real_dir, &link).unwrap();
            #[cfg(not(windows))]
            std::os::unix::fs::symlink(&real_dir, &link).unwrap();

            let mut leaf = link.clone();
            for d in link_pos..=depth {
                leaf = leaf.join(format!("d{d}"));
            }
            assert!(has_reparse_ancestor(&leaf).unwrap());
            assert!(scan_directory(&leaf).is_err());
            assert!(scan_workspace(&leaf).is_err());
            assert!(
                scan_directory_tree(&leaf.to_string_lossy(), &AtomicBool::new(false), |_| {})
                    .is_err()
            );
            let _ = fs::remove_dir(&link);
        }
    }
}

#[test]
fn p6_all_builtin_t1_rules_reject_anchorless_directories() {
    let tmp = TempDir::new().unwrap();
    for (i, rule) in default_rules().iter().enumerate() {
        let cand = tmp
            .path()
            .join(format!("t_{i}_{}", rule.id))
            .join(rule.target_dir.replace('*', "debug"));
        fs::create_dir_all(&cand).unwrap();
        assert!(
            match_directory(&cand).is_none(),
            "rule {} matched without anchor",
            rule.id
        );
    }
}

#[test]
fn p8_space_analyzer_dir_only_index_and_removal_invariants() {
    let tmp = TempDir::new().unwrap();
    let mut files = Vec::new();
    for d in 0..3usize {
        let sub = tmp.path().join(format!("d{d}")).join("sub");
        fs::create_dir_all(&sub).unwrap();
        for f in 0..3usize {
            let fp = sub.join(format!("f{f}.bin"));
            fs::write(&fp, vec![b'z'; 50 * (d + f + 1)]).unwrap();
            files.push(fp);
        }
    }
    let (tree_opt, _) = scan_directory_tree(
        &tmp.path().to_string_lossy(),
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap();
    let mut tree = tree_opt.unwrap();
    assert!(tree.path_index.values().all(|&i| tree.nodes[i].is_dir));
    assert!(files.iter().all(|f| tree.find_node_index(f).is_some()));

    let check = |t: &reposlim_lib::space_analyzer::SpaceScanTree| {
        for n in &t.nodes {
            if n.is_dir && !n.is_link && !n.children.is_empty() {
                assert_eq!(
                    n.size,
                    n.children.iter().map(|&c| t.nodes[c].size).sum::<u64>()
                );
                assert_eq!(
                    n.file_count,
                    n.children
                        .iter()
                        .map(|&c| t.nodes[c].file_count)
                        .sum::<u64>()
                );
            }
        }
        assert!(t.top_files.windows(2).all(|w| w[0].size >= w[1].size));
    };
    check(&tree);
    tree.remove_subtree_by_path(&files[0]).unwrap();
    assert!(tree.find_node_index(&files[0]).is_none());
    check(&tree);
}

#[test]
fn bench_hot_paths_smoke() {
    let tmp = TempDir::new().unwrap();
    let sample = tmp.path().join("ws").join("app").join("src");
    fs::create_dir_all(&sample).unwrap();
    let sample_fs = to_fs_path(&sample);
    let home = Path::new(r"C:\Users\alice");

    let iters = 50_000usize;
    let t0 = Instant::now();
    for _ in 0..iters {
        let p = to_fs_path(&sample_fs);
        assert!(!is_blacklisted_with_home(&p, Some(home)));
        assert!(match_directory(&sample_fs).is_none());
    }
    let cpu_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let ws = tmp.path().join("ws_bench");
    for p in 0..20usize {
        let proj = ws.join(format!("proj_{p:02}"));
        fs::create_dir_all(proj.join("src")).unwrap();
        fs::create_dir_all(proj.join("node_modules").join("pkg")).unwrap();
        fs::write(proj.join("package.json"), b"{}").unwrap();
        for f in 0..10usize {
            fs::write(proj.join("src").join(format!("i_{f}.ts")), b"export {};").unwrap();
        }
        for f in 0..90usize {
            fs::write(
                proj.join("node_modules")
                    .join("pkg")
                    .join(format!("m_{f}.js")),
                b"x",
            )
            .unwrap();
        }
    }
    let t1 = Instant::now();
    assert_eq!(scan_workspace(&ws).unwrap().projects.len(), 20);
    let ws_ms = t1.elapsed().as_secs_f64() * 1000.0;

    let t2 = Instant::now();
    let (tree_opt, sum) =
        scan_directory_tree(&ws.to_string_lossy(), &AtomicBool::new(false), |_| {}).unwrap();
    let sa_ms = t2.elapsed().as_secs_f64() * 1000.0;
    let tree = tree_opt.unwrap();
    assert_eq!(sum.total_files, 2020);
    assert!(tree.path_index.len() < tree.nodes.len() / 10);
    eprintln!(
        "[bench] CPU: {:.0} ns/op ({iters} in {cpu_ms:.2}ms) | scan_workspace: {ws_ms:.2}ms | space_analyzer: {sa_ms:.2}ms (index={}/{})",
        cpu_ms * 1_000_000.0 / iters as f64, tree.path_index.len(), tree.nodes.len()
    );
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn p12_preflight_blocks_preexisting_temp_dirs(
        app in "[a-zA-Z0-9_-]{1,10}",
        block_staging in any::<bool>(),
    ) {
        let tmp = TempDir::new().unwrap();
        let src = tmp.path().join(format!("{app}_src"));
        let dst = tmp.path().join(format!("{app}_dst"));
        let app_data = tmp.path().join("appdata");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.bin"), b"ok").unwrap();

        let leftover = if block_staging {
            PathBuf::from(format!("{}{}", dst.display(), STAGING_DIR_SUFFIX))
        } else {
            PathBuf::from(format!("{}{}", src.display(), BACKUP_DIR_SUFFIX))
        };
        fs::create_dir_all(&leftover).unwrap();

        let pre = run_preflight(&MigrationRequest {
            app_name: app,
            source_path: src,
            target_path: dst,
            app_data_dir: app_data,
            requires_admin: false,
            allow_high_risk: false,
            options: MigrationOptions {
                allow_same_volume_for_test: true,
                override_target_free_bytes_for_test: Some(1024 * 1024 * 1024),
                ..MigrationOptions::default()
            },
        });
        prop_assert!(!pre.passed);
        prop_assert!(
            pre.issues.iter().any(|i| i.code == PreflightErrorCode::TargetAlreadyExists),
            "expected TargetAlreadyExists, got {:?}", pre.issues
        );
    }

    #[test]
    fn p15_cli_paths_rejects_namespaces_and_bare_drives(
        prefix in prop_oneof![Just(r"\\.\"), Just(r"\??\"), Just("//./"), Just("/??/")],
        drive in prop_oneof![Just("C"), Just("c"), Just("D"), Just("d")],
        tail in "[a-zA-Z0-9_-]{0,8}",
    ) {
        let ns_path = format!("{prefix}{drive}:\\{tail}");
        let (_, errs, _) = validate_target_path_pure(&ns_path, true, "C:", &[]);
        prop_assert!(!errs.is_empty(), "expected namespace path rejected: {ns_path}");

        let bare_drive = format!("{drive}:\\");
        // Single-tool target (`is_root = false`) rejects every bare drive; batch root (`is_root = true`)
        // rejects system bare drive and warns on non-system bare drive (e.g. `D:\`).
        let (_, tool_bare_errs, _) = validate_target_path_pure(&bare_drive, false, "C:", &[]);
        prop_assert!(!tool_bare_errs.is_empty(), "expected tool bare drive rejected: {}", bare_drive);
        let (_, root_bare_errs, root_bare_warns) = validate_target_path_pure(&bare_drive, true, "C:", &[]);
        if drive.eq_ignore_ascii_case("C") {
            prop_assert!(!root_bare_errs.is_empty(), "expected system bare drive rejected: {}", bare_drive);
        } else {
            prop_assert!(
                !root_bare_errs.is_empty() || !root_bare_warns.is_empty(),
                "expected non-system bare drive warned or rejected: {}",
                bare_drive
            );
        }
    }

    #[test]
    fn p17_config_files_xml_ini_jsonc_invariants(
        raw in ".{0,40}",
        val in "[a-zA-Z0-9_/\\\\:.\\-&<>中文]{1,20}",
        key in "[a-z][a-z0-9\\-]{1,10}",
    ) {
        prop_assume!(key != "registry");
        // CE-2 regression: multi-byte UTF-8 right after `<?` must never panic.
        let _ = read_maven_local_repository_from_bytes("<?a中?><settings/>".as_bytes());
        let _ = read_maven_local_repository_from_bytes(raw.as_bytes());
        let _ = strip_jsonc(&raw);
        let _ = decode_utf8_strict(raw.as_bytes());

        // INI rejects CR/LF injection.
        prop_assert!(set_ini_key_in_bytes(None, &key, "a\nb").is_err());
        prop_assert!(set_ini_key_in_bytes(None, &key, "a\rb").is_err());

        // INI set + rollback preserves unrelated keys.
        let orig_ini = b"registry=https://registry.npmjs.org/\n";
        let updated = set_ini_key_in_bytes(Some(orig_ini), &key, &val).unwrap();
        match rollback_ini_key_in_bytes(&updated, &key, None, false).unwrap() {
            ConfigRollbackAction::Write(bytes) => {
                let text = String::from_utf8(bytes).unwrap();
                prop_assert!(text.contains("registry=https://registry.npmjs.org/"));
            }
            other => prop_assert!(false, "expected Write rollback, got {:?}", other),
        }

        // Maven XML round-trip escapes &, <, >, and non-ASCII cleanly.
        let xml_bytes = set_maven_local_repository_in_bytes(None, &val).unwrap();
        let read_back = read_maven_local_repository_from_bytes(&xml_bytes).unwrap();
        prop_assert_eq!(read_back.as_deref(), Some(val.as_str()));
    }

    #[test]
    fn p18_duplicate_cleaner_keep_at_least_one_invariant(
        keep_mask in 0u8..8u8,
        del_mask in 0u8..8u8,
        use_dotdot_alias in any::<bool>(),
    ) {
        let tmp = TempDir::new().unwrap();
        let sub = tmp.path().join("sub");
        fs::create_dir_all(&sub).unwrap();
        let data = b"identical-duplicate-payload-for-proptest";
        let hash = sha256_hex(data);
        let paths = [
            tmp.path().join("f0.bin"),
            tmp.path().join("f1.bin"),
            tmp.path().join("f2.bin"),
        ];
        for p in &paths {
            fs::write(p, data).unwrap();
        }

        let fmt_path = |idx: usize, alias: bool| {
            if alias {
                sub.join("..").join(format!("f{idx}.bin")).to_string_lossy().into_owned()
            } else {
                paths[idx].to_string_lossy().into_owned()
            }
        };

        let keep_paths: Vec<String> = (0..3)
            .filter(|i| (keep_mask & (1 << i)) != 0)
            .map(|i| fmt_path(i, false))
            .collect();
        let delete_paths: Vec<String> = (0..3)
            .filter(|i| (del_mask & (1 << i)) != 0)
            .map(|i| fmt_path(i, use_dotdot_alias))
            .collect();

        let group = TrashDuplicateGroupPayload {
            group_id: "grp-1".into(),
            expected_size_bytes: data.len() as u64,
            expected_hash: hash,
            keep_paths,
            delete_paths,
            allow_delete_all: false,
        };

        let mut trashed = Vec::new();
        let _ = trash_duplicate_groups_with_trasher(&[group], None, None, |p| {
            trashed.push(p.to_path_buf());
            Ok(())
        });
        prop_assert!(
            trashed.len() < paths.len(),
            "must never trash all {} copies (trashed={:?})",
            paths.len(),
            trashed
        );
    }

    #[test]
    fn p19_wsl_quote_and_space_invariants(
        raw in ".{0,40}",
        vhdx_bytes in any::<u64>(),
        free_bytes in any::<u64>(),
    ) {
        let q = quote_wsl_arg(&raw);
        prop_assert!(!q.contains('\r') && !q.contains('\n') && !q.contains('\0'));
        if q.len() >= 2 && q.starts_with('"') && q.ends_with('"') {
            let inner = &q[1..q.len() - 1];
            let trailing_slashes = inner.bytes().rev().take_while(|&b| b == b'\\').count();
            prop_assert_eq!(
                trailing_slashes % 2,
                0,
                "odd trailing backslashes escape closing quote in {} (raw={:?})",
                q,
                raw
            );
        }

        let drive = StorageDriveFreeSpace {
            drive: "D:".into(),
            is_system_drive: false,
            free_bytes,
            total_bytes: free_bytes,
        };
        let (req, _) = evaluate_migration_space(vhdx_bytes, Some(&drive));
        prop_assert_eq!(req, vhdx_bytes.saturating_mul(2));
    }

    #[test]
    fn p19b_vhdx_parser_and_path_helpers_never_panic(
        buf in proptest::collection::vec(any::<u8>(), 0..2048),
        raw_path in ".{0,80}",
    ) {
        let mut cursor = std::io::Cursor::new(&buf);
        let _ = parse_vhdx_virtual_size_from_reader(&mut cursor, buf.len() as u64);

        let norm = normalize_path_slashes(&raw_path);
        prop_assert!(!norm.contains('\\'));
        let _ = match_heavy_storage_path(&raw_path);
    }

    #[test]
    fn p20_disk_smart_parser_total_and_monotonic(
        buf in proptest::collection::vec(any::<u8>(), 0..600),
    ) {
        if let Ok(nvme) = parse_nvme_health_log(&buf) {
            prop_assert!(nvme.health_percent <= 100);
            if nvme.critical_warning.raw != 0 || nvme.media_errors > 0 {
                let eval = evaluate_disk_health(&ParsedSmartPayload::Nvme(nvme));
                prop_assert_eq!(eval.status, DiskHealthStatus::Critical);
            } else if (nvme.available_spare_threshold == 0
                || nvme.available_spare >= nvme.available_spare_threshold)
                && nvme.health_percent > 20
                && nvme.temperature_celsius.is_none_or(|t| t < 70)
            {
                // High unsafe_shutdowns alone must never downgrade an otherwise healthy NVMe SSD.
                let eval = evaluate_disk_health(&ParsedSmartPayload::Nvme(nvme));
                prop_assert_eq!(eval.status, DiskHealthStatus::Healthy);
                prop_assert!(eval.warnings.is_empty());
            }
        }
        if let Ok(ata) = parse_ata_smart_attributes(&buf) {
            if ata.current_pending_sectors.is_some_and(|v| v > 0)
                || ata.uncorrectable_sectors.is_some_and(|v| v > 0)
            {
                let eval = evaluate_disk_health(&ParsedSmartPayload::Ata(ata));
                prop_assert_eq!(eval.status, DiskHealthStatus::Critical);
            }
        }
    }

    #[test]
    fn p23_partition_alignment_and_dirty_bit_invariants(
        offset in any::<u64>(),
        phys in proptest::option::of(0u32..131_072u32),
        flags in any::<u32>(),
        drive_input in ".{0,16}",
    ) {
        let (status, align_unit) = evaluate_partition_alignment(offset, phys);
        prop_assert!(align_unit >= 4096 && align_unit.is_power_of_two());
        if offset == 0 {
            prop_assert_eq!(status, AlignmentStatus::Unknown);
        } else if offset % u64::from(align_unit) == 0 {
            prop_assert_eq!(status, AlignmentStatus::Aligned);
        } else {
            prop_assert_eq!(status, AlignmentStatus::Misaligned);
        }

        let (dirty_status, _) = parse_dirty_bit_flags(Ok(flags));
        if (flags & VOLUME_IS_DIRTY_FLAG) != 0 {
            prop_assert_eq!(dirty_status, DirtyBitStatus::Dirty);
        } else {
            prop_assert_eq!(dirty_status, DirtyBitStatus::Clean);
        }
        for failure in [
            DirtyQueryFailure::AccessDenied,
            DirtyQueryFailure::Unsupported,
            DirtyQueryFailure::ShortRead,
            DirtyQueryFailure::IoError(50),
        ] {
            prop_assert_eq!(parse_dirty_bit_flags(Err(failure)).0, DirtyBitStatus::Unknown);
        }

        if let Some(cmd) = build_readonly_chkdsk_command(&drive_input) {
            prop_assert!(cmd.starts_with("chkdsk "));
            prop_assert!(!cmd.contains("/f") && !cmd.contains("/r") && !cmd.contains("/x"));
        }
    }

    #[test]
    fn p24_surface_scan_geometry_plan_and_bucket_invariants(
        offset in any::<u64>(),
        disk_size in 1u64..=u64::MAX,
        bucket_count in 1usize..=800,
        scannable_mb in 1u64..=16_777_216u64, // up to 16 TiB in MiB
        sample_count in 1usize..=512,
        align_shift in 12u32..=16u32, // 4096..=65536
        err_idx in 0usize..10,
        latencies in proptest::collection::vec(0u32..2000u32, 1..=10),
    ) {
        // 1. u128 bucket mapping totality & bounds up to u64::MAX.
        let b = offset_to_bucket(offset, disk_size, bucket_count);
        prop_assert!(b < bucket_count);

        // 2. Quick sample plan monotonicity, non-overlap, alignment, and bounds.
        let scannable_bytes = scannable_mb.saturating_mul(DEFAULT_CHUNK_SIZE_BYTES);
        let plan = build_quick_sample_plan(scannable_bytes, DEFAULT_CHUNK_SIZE_BYTES, 4096, sample_count);
        prop_assert!(!plan.is_empty());
        let mut prev_end = 0u64;
        for (i, chunk) in plan.iter().enumerate() {
            prop_assert_eq!(chunk.offset % 4096, 0);
            prop_assert!(chunk.len > 0 && chunk.len % 4096 == 0);
            if i > 0 {
                prop_assert!(chunk.offset >= prev_end);
            }
            let end = chunk.offset.saturating_add(chunk.len);
            prop_assert!(end <= scannable_bytes);
            prev_end = end;
        }

        // 3. Zero-unsafe aligned heap buffer alignment invariant.
        let align = 1usize << align_shift;
        let buf = AlignedBuffer::new(4096, align).expect("valid alignment");
        prop_assert_eq!((buf.as_slice().as_ptr() as usize) % align, 0);

        // 4. Worst-case bucket aggregation monotonicity: any Error dominates bucket grade.
        let mut agg = SurfaceAggregator::new(1000, 10, 16, 16, 256);
        let err_pos = err_idx % latencies.len();
        let target_chunk = ScanChunk { offset: 0, len: 10 };
        for (i, &lat) in latencies.iter().enumerate() {
            if i == err_pos {
                let _ = agg.record_error(target_chunk, Some(23), "CRC".to_string(), lat, false);
            } else {
                agg.record_ok(target_chunk, lat);
            }
        }
        prop_assert_eq!(agg.buckets[0].grade, LatencyGrade::Error);
        prop_assert!(agg.buckets[0].error_count >= 1);

        // 5. Disconnect codes never downgrade to MediaError.
        for code in [1167u32, 21, 433, 55, 20, 1110, 1112, 1617, 2, 3, 6] {
            prop_assert_eq!(classify_win32_read_error(code), ReadErrorKind::Disconnect);
        }
    }

    #[test]
    fn p21_runtime_extensions_and_software_paths_are_never_classified_safe(
        ext in prop::sample::select(vec![
            "dll", "sys", "drv", "ocx", "so", "dylib", "asar", "pak", "pyd", "node", "jar",
            "wasm", "exe", "com", "scr", "bat", "ps1", "sh",
        ]),
        folder in prop::sample::select(vec![
            r"D:\Downloads",
            r"C:\Program Files\VendorApp",
            r"D:\Steam\steamapps\common\Game\bin",
            r"D:\MovedApps\MiKTeX\bin\x64",
            "/Applications/Demo.app/Contents/MacOS",
        ]),
        stem in "[a-zA-Z0-9_-]{1,12}",
    ) {
        let sep = if folder.starts_with('/') { "/" } else { "\\" };
        let name = format!("{stem}.{ext}");
        let full = format!("{folder}{sep}{name}");
        let entry = DuplicateFileEntry {
            path: full,
            name,
            parent_dir: folder.to_string(),
            extension: ext.to_string(),
            size_bytes: 4096,
            modified_ms: 1_700_000_000_000,
            safety_tier: DuplicateSafetyTier::Safe,
            safety_reason: None,
        };
        let mut groups = vec![DuplicateGroup {
            id: "g".into(),
            full_hash: "a".repeat(64),
            size_bytes: 4096,
            reclaimable_bytes: 4096,
            safety_tier: DuplicateSafetyTier::Safe,
            files: vec![entry.clone(), entry],
        }];
        let ctx = SoftwareDirContext::new(None);
        classify_duplicate_groups(&mut groups, &ctx);
        prop_assert_ne!(groups[0].safety_tier, DuplicateSafetyTier::Safe);
        if is_runtime_component_ext(ext) || folder != r"D:\Downloads" {
            prop_assert_eq!(groups[0].safety_tier, DuplicateSafetyTier::Protected);
        }
    }
}

#[test]
fn p22_duplicate_safety_real_world_adversarial_and_anti_over_defense() {
    let tmp = TempDir::new().unwrap();
    let write = |rel: &str, data: &[u8]| {
        let p = tmp.path().join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, data).unwrap();
        p
    };

    // 1. Real-world trap: Quark app.asar + app_asar.dll
    let quark_bytes = vec![0x11u8; 3000];
    write("Quark/resources/app.asar", &quark_bytes);
    write("Quark/resources/app_asar.dll", &quark_bytes);

    // 2. Real-world trap: Wallpaper Engine libcef.dll across subdirs
    let cef_bytes = vec![0x22u8; 3100];
    write("Steam/steamapps/common/wallpaper_engine/bin/libcef.dll", &cef_bytes);
    write("Steam/steamapps/common/wallpaper_engine/distribution/bin/libcef.dll", &cef_bytes);

    // 3. Real-world trap: MiKTeX 10 BusyBox-style distinct-name .exe launchers
    let miktex_bytes = vec![0x33u8; 3200];
    for name in [
        "pdflatex.exe", "xelatex.exe", "lualatex.exe", "bibtex.exe", "makeindex.exe",
        "dvipdfm.exe", "epstopdf.exe", "kpsewhich.exe", "texdoc.exe", "initexmf.exe",
    ] {
        write(&format!("MovedApps/miktex/bin/x64/{name}"), &miktex_bytes);
    }

    // 4. Real-world trap: Portable software internal PNG assets (no well-known root name)
    let app_png = vec![0x44u8; 3300];
    write("MyToolbox/FastViewer/viewer.exe", b"mz");
    write("MyToolbox/FastViewer/qt6core.dll", b"dll");
    write("MyToolbox/FastViewer/skins/dark/logo.png", &app_png);
    write("MyToolbox/FastViewer/skins/light/logo.png", &app_png);

    // 5. Anti-over-defense: Downloads containing standalone .exe installers + personal files
    write("Downloads/ChromeSetup.exe", b"installer-1");
    write("Downloads/VSCodeSetup.exe", b"installer-2");
    let photo_bytes = vec![0x55u8; 3400];
    let p_a = write("Downloads/IMG_001.jpg", &photo_bytes);
    let p_b = write("Photos/封面备份.jpg", &photo_bytes);
    let raw_bytes = vec![0x66u8; 3500];
    write("Downloads/DSC_0001.cr3", &raw_bytes);
    write("Downloads/DSC_0001 (1).cr3", &raw_bytes);
    let doc_bytes = vec![0x77u8; 3600];
    write("Downloads/论文终稿.pdf", &doc_bytes);
    write("Documents/论文备份.pdf", &doc_bytes);
    let arc_bytes = vec![0x88u8; 3700];
    write("Downloads/materials.7z", &arc_bytes);
    write("Downloads/materials_backup.7z", &arc_bytes);

    // 1. Default protection mode (`skip_software_dirs = true`):
    //    ALL 4 program traps (Quark .asar/.dll, Steam libcef.dll, MiKTeX 10 .exe, Portable PNGs)
    //    must be completely absent from `groups` (hidden_protected_groups > 0), while all 4 personal
    //    groups remain visible & Safe.
    let req_default = DuplicateScanRequest {
        roots: vec![tmp.path().to_string_lossy().into_owned()],
        min_size_bytes: Some(1024),
        skip_dev_dirs: Some(true),
        skip_software_dirs: Some(true),
        ignore_extensions: None,
        ignore_dirs: None,
    };
    let res_default = scan_duplicate_files_with_progress(
        &req_default,
        &AtomicBool::new(false),
        None,
        |_| {},
    )
    .unwrap();
    assert_eq!(res_default.total_groups, 4);
    assert!(
        res_default.hidden_protected_groups >= 1,
        "portable internal PNG group must be hidden and counted"
    );
    for size in [3000u64, 3100, 3200, 3300] {
        assert!(
            res_default.groups.iter().all(|g| g.size_bytes != size),
            "program trap size={size} must not appear in default results"
        );
    }
    for size in [3400u64, 3500, 3600, 3700] {
        let g = res_default
            .groups
            .iter()
            .find(|g| g.size_bytes == size)
            .unwrap();
        assert_eq!(g.safety_tier, DuplicateSafetyTier::Safe);
    }

    // 2. Scan with skip_software_dirs = false to prove Defense Line 2 still marks all traps Protected.
    let req = DuplicateScanRequest {
        roots: vec![tmp.path().to_string_lossy().into_owned()],
        min_size_bytes: Some(1024),
        skip_dev_dirs: Some(true),
        skip_software_dirs: Some(false),
        ignore_extensions: None,
        ignore_dirs: None,
    };
    let res =
        scan_duplicate_files_with_progress(&req, &AtomicBool::new(false), None, |_| {}).unwrap();
    assert_eq!(res.hidden_protected_groups, 0);
    assert_eq!(res.total_groups, 8);

    // All 4 program traps MUST be Protected.
    for size in [3000u64, 3100, 3200, 3300] {
        let g = res.groups.iter().find(|g| g.size_bytes == size).unwrap();
        assert_eq!(
            g.safety_tier,
            DuplicateSafetyTier::Protected,
            "program trap size={size} must be Protected"
        );
    }
    // All 4 personal groups (including renamed JPG, RAW CR3, PDF, 7Z in mixed Downloads) MUST be Safe.
    for size in [3400u64, 3500, 3600, 3700] {
        let g = res.groups.iter().find(|g| g.size_bytes == size).unwrap();
        assert_eq!(
            g.safety_tier,
            DuplicateSafetyTier::Safe,
            "personal group size={size} must stay Safe"
        );
    }

    // Manual delete-all: default allow_delete_all=false rejects deleting all copies;
    // explicit allow_delete_all=true trashes both verified copies.
    let photo_hash = sha256_hex(&photo_bytes);
    let mut trashed = Vec::new();
    let blocked = trash_duplicate_groups_with_trasher(
        &[TrashDuplicateGroupPayload {
            group_id: "g-photo".into(),
            expected_size_bytes: photo_bytes.len() as u64,
            expected_hash: photo_hash.clone(),
            keep_paths: vec![],
            delete_paths: vec![
                p_a.to_string_lossy().into_owned(),
                p_b.to_string_lossy().into_owned(),
            ],
            allow_delete_all: false,
        }],
        None,
        None,
        |p| {
            trashed.push(p.to_path_buf());
            Ok(())
        },
    );
    assert_eq!(blocked.succeeded_count, 0);
    assert!(trashed.is_empty());

    let allowed = trash_duplicate_groups_with_trasher(
        &[TrashDuplicateGroupPayload {
            group_id: "g-photo".into(),
            expected_size_bytes: photo_bytes.len() as u64,
            expected_hash: photo_hash,
            keep_paths: vec![],
            delete_paths: vec![
                p_a.to_string_lossy().into_owned(),
                p_b.to_string_lossy().into_owned(),
            ],
            allow_delete_all: true,
        }],
        None,
        None,
        |p| {
            trashed.push(p.to_path_buf());
            Ok(())
        },
    );
    assert_eq!(allowed.succeeded_count, 2);
    assert_eq!(trashed.len(), 2);
}

#[test]
fn p13_wal_recovery_never_deletes_unequal_target() {
    let _serial = RECOVERY_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    let app_data = tmp.path().join("appdata");
    let src = tmp.path().join("swap_src");
    let dst = tmp.path().join("swap_dst");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&dst).unwrap();
    fs::write(src.join("a.bin"), b"source-newer").unwrap();
    fs::write(dst.join("a.bin"), b"target-different").unwrap();

    // CE-10: Swapping with no backup and unequal source/target MUST fail closed.
    let j_swap = MigrationJournal {
        tx_id: "tx-ce10".into(),
        app_name: "CE10".into(),
        source_path: src.to_string_lossy().into_owned(),
        target_path: dst.to_string_lossy().into_owned(),
        staging_path: format!("{}{}", dst.display(), STAGING_DIR_SUFFIX),
        backup_path: format!("{}{}", src.display(), BACKUP_DIR_SUFFIX),
        restore_path: None,
        stage: JournalStage::Swapping,
        started_at: 1,
        total_files: 1,
        total_bytes: 12,
        requires_admin: false,
    };
    write_journal_atomic(&app_data, &j_swap).unwrap();
    assert!(recover_incomplete_journal(&app_data).is_err());
    assert!(dst.join("a.bin").exists());
    assert!(read_journal(&app_data).unwrap().is_some());

    // RestoringSwapping with a real directory at source MUST fail closed.
    let j_rst = MigrationJournal {
        restore_path: Some(format!("{}{}", src.display(), RESTORE_DIR_SUFFIX)),
        stage: JournalStage::RestoringSwapping,
        ..j_swap
    };
    write_journal_atomic(&app_data, &j_rst).unwrap();
    assert!(recover_incomplete_journal(&app_data).is_err());
    assert!(dst.join("a.bin").exists());
}

#[test]
fn p14_wal_journal_suffix_tampering_rejected() {
    let _serial = RECOVERY_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    let app_data = tmp.path().join("appdata");
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    let victim = tmp.path().join("victim_do_not_delete");
    fs::create_dir_all(&victim).unwrap();
    fs::write(victim.join("precious.txt"), b"keep").unwrap();

    let tampered = MigrationJournal {
        tx_id: "tx-tamper".into(),
        app_name: "Tamper".into(),
        source_path: src.to_string_lossy().into_owned(),
        target_path: dst.to_string_lossy().into_owned(),
        staging_path: victim.to_string_lossy().into_owned(),
        backup_path: format!("{}{}", src.display(), BACKUP_DIR_SUFFIX),
        restore_path: None,
        stage: JournalStage::Copying,
        started_at: 1,
        total_files: 1,
        total_bytes: 4,
        requires_admin: false,
    };
    write_journal_atomic(&app_data, &tampered).unwrap();
    assert!(recover_incomplete_journal(&app_data).is_err());
    assert!(victim.join("precious.txt").exists());
}

#[cfg(windows)]
#[test]
fn p16_portable_updater_only_removes_own_old_file() {
    let tmp = TempDir::new().unwrap();
    let own_old = tmp.path().join("RepoSlim.exe.old");
    let other_old = tmp.path().join("backup.old");
    let upper_old = tmp.path().join("notes.OLD");
    let exe = tmp.path().join("RepoSlim.exe");
    for p in [&own_old, &other_old, &upper_old, &exe] {
        fs::write(p, b"data").unwrap();
    }
    let (removed, failed) = cleanup_stale_old_files_for_exe(tmp.path(), "RepoSlim.exe");
    assert_eq!(removed, 1);
    assert_eq!(failed, 0);
    assert!(!own_old.exists());
    assert!(other_old.exists());
    assert!(upper_old.exists());
    assert!(exe.exists());
}

#[test]
fn p20_disk_smart_rejects_uniform_buffers() {
    for fill in [0x00u8, 0xFFu8] {
        let nvme = vec![fill; NVME_HEALTH_LOG_LEN];
        let ata = vec![fill; ATA_SMART_DATA_LEN];
        assert!(parse_nvme_health_log(&nvme).is_err());
        assert!(parse_ata_smart_attributes(&ata).is_err());
    }
}

// ===========================================================================
// Batch 4: Isolated File Shredder & Free-Space Wiper Invariants (TempDir only)
// ===========================================================================

proptest! {
    #[test]
    fn p_shred_4_free_space_plan_never_exceeds_headroom_above_reserve(
        total_bytes in 0u64..=(16u64 * 1024 * 1024 * 1024 * 1024),
        free_ratio in 0u64..=100u64,
        is_system in any::<bool>(),
    ) {
        use reposlim_lib::shredder::policy::{compute_free_space_plan, compute_live_step_bytes};
        let free_bytes = total_bytes.saturating_mul(free_ratio) / 100;
        let plan = compute_free_space_plan(total_bytes, free_bytes, is_system);
        prop_assert!(plan.reserve_bytes <= total_bytes);
        prop_assert!(plan.planned_write_bytes <= free_bytes.saturating_sub(plan.reserve_bytes));
        prop_assert_eq!(compute_live_step_bytes(plan.reserve_bytes, plan.reserve_bytes, 1_000_000, 1_000_000, 4096), 0);
        prop_assert_eq!(compute_live_step_bytes(plan.reserve_bytes.saturating_sub(1), plan.reserve_bytes, 1_000_000, 1_000_000, 4096), 0);
    }
}

#[test]
fn p_shred_1_policy_blocks_system_namespaces_ads_and_migrated_dirs() {
    use reposlim_lib::shredder::policy::ShredPolicyContext;
    let ctx = ShredPolicyContext::from_parts(
        Some(PathBuf::from(r"C:\Users\bob")),
        vec![r"C:\Users\bob\AppData\Roaming\RepoSlim".to_string()],
        vec![r"E:\MigratedApps\SteamLibrary".to_string()],
    );
    for blocked in [
        r"C:\Windows\System32\kernel32.dll",
        r"\??\C:\Windows\System32\cmd.exe",
        r"\\.\PhysicalDrive0",
        r"\\?\GLOBALROOT\Device\HarddiskVolume1\foo",
        r"D:\proj\.git\HEAD",
        r"D:\proj\.env",
        r"D:\proj\.ssh\id_ed25519",
        r"D:\notes\secret.txt:ads",
        r"E:\MigratedApps\SteamLibrary\common\game.exe",
        r"C:\Users\bob\AppData\Roaming\RepoSlim\migrations.json",
        "/System/Library/Kernels/kernel",
        "/etc/shadow",
    ] {
        assert!(ctx.check_path(blocked).is_err(), "should block: {blocked}");
    }
}

#[test]
fn p_shred_2_rejects_directory_symlink_and_hardlink_preserving_data() {
    use reposlim_lib::shredder::engine::shred_files_core;
    use reposlim_lib::shredder::ShredPassMode;

    let tmp = TempDir::new().unwrap();
    let app_data = tmp.path().join("appdata");
    fs::create_dir_all(&app_data).unwrap();

    // 1. Directory must be rejected.
    let sub_dir = tmp.path().join("folder");
    fs::create_dir(&sub_dir).unwrap();

    // 2. Hardlink pair must both be rejected and content preserved.
    let orig = tmp.path().join("original.bin");
    let link = tmp.path().join("hardlink.bin");
    let payload = b"DO_NOT_CORRUPT_HARDLINK_CONTENT_123456";
    fs::write(&orig, payload).unwrap();
    fs::hard_link(&orig, &link).unwrap();

    // 3. Symlink (when OS allows creating one without elevation).
    let sym_target = tmp.path().join("sym_target.txt");
    let sym_path = tmp.path().join("sym_link.txt");
    fs::write(&sym_target, b"KEEP_SYMLINK_TARGET").unwrap();
    #[cfg(windows)]
    let sym_created = std::os::windows::fs::symlink_file(&sym_target, &sym_path).is_ok();
    #[cfg(unix)]
    let sym_created = std::os::unix::fs::symlink(&sym_target, &sym_path).is_ok();
    #[cfg(all(not(windows), not(unix)))]
    let sym_created = false;

    let mut paths = vec![
        sub_dir.to_string_lossy().into_owned(),
        link.to_string_lossy().into_owned(),
    ];
    if sym_created {
        paths.push(sym_path.to_string_lossy().into_owned());
    }

    let cancel = AtomicBool::new(false);
    let (report, _) = shred_files_core(
        1,
        &paths,
        ShredPassMode::Random1Pass,
        Some(&app_data),
        &cancel,
        |_| {},
    )
    .unwrap();

    assert_eq!(report.succeeded_count, 0);
    assert_eq!(report.failed_count, paths.len());
    assert!(sub_dir.exists());
    assert_eq!(fs::read(&orig).unwrap(), payload);
    assert_eq!(fs::read(&link).unwrap(), payload);
    if sym_created {
        assert_eq!(fs::read(&sym_target).unwrap(), b"KEEP_SYMLINK_TARGET");
    }
}

#[test]
fn p_shred_3_overwrite_modes_zero_random_three_pass_and_zero_byte_files() {
    use reposlim_lib::shredder::engine::{overwrite_open_file_handle, shred_files_core};
    use reposlim_lib::shredder::random::ChaCha20Stream;
    use reposlim_lib::shredder::{ShredPassMode, ShredPhase};
    use std::io::Read;

    let tmp = TempDir::new().unwrap();
    let app_data = tmp.path().join("appdata");
    fs::create_dir_all(&app_data).unwrap();

    // Verify zero-pass actually writes 0x00 bytes before truncate.
    let probe = tmp.path().join("probe_zero.bin");
    fs::write(&probe, vec![0xABu8; 4096]).unwrap();
    let mut f = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&probe)
        .unwrap();
    let mut rng = ChaCha20Stream::from_os_entropy().unwrap();
    let mut buf = vec![0u8; 1024];
    let cancel = AtomicBool::new(false);
    overwrite_open_file_handle(&mut f, 4096, ShredPassMode::Zero1Pass, &mut buf, &mut rng, &cancel, |_, _, _| {}).unwrap();
    assert_eq!(f.metadata().unwrap().len(), 0);
    drop(f);
    let mut reread = Vec::new();
    fs::File::open(&probe).unwrap().read_to_end(&mut reread).unwrap();
    assert!(reread.is_empty());

    // End-to-end shred for all 3 modes + 0-byte file in TempDir.
    for (idx, (mode, size)) in [
        (ShredPassMode::Zero1Pass, 64 * 1024usize),
        (ShredPassMode::Random1Pass, 96 * 1024usize),
        (ShredPassMode::ThreePass, 32 * 1024usize),
        (ShredPassMode::Random1Pass, 0usize),
    ]
    .into_iter()
    .enumerate()
    {
        let dir = tmp.path().join(format!("case_{idx}"));
        fs::create_dir(&dir).unwrap();
        let target = dir.join("secret_payload.dat");
        fs::write(&target, vec![0x5Au8; size]).unwrap();
        let (report, _) = shred_files_core(
            (idx + 10) as u64,
            &[target.to_string_lossy().into_owned()],
            mode,
            Some(&app_data),
            &cancel,
            |_| {},
        )
        .unwrap();
        assert_eq!(report.phase, ShredPhase::Completed);
        assert_eq!(report.succeeded_count, 1);
        assert!(!target.exists());
        // No renamed `.rs_*.tmp` file should remain either.
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
    }
}

#[test]
fn p_shred_5_free_space_dynamic_low_space_cancel_panic_and_leftover_cleanup() {
    use reposlim_lib::shredder::engine::{
        cleanup_leftover_dir_safe, detect_leftovers_in_parents, wipe_free_space_core,
        FreeSpaceProbe,
    };
    use reposlim_lib::shredder::{
        ShredPassMode, ShredPhase, WIPE_DIR_PREFIX, WIPE_MARKER_FILENAME, WIPE_MARKER_MAGIC,
    };

    struct MockShrinkProbe {
        values: Vec<u64>,
        idx: usize,
    }
    impl FreeSpaceProbe for MockShrinkProbe {
        fn query_free_bytes(&mut self) -> Result<u64, String> {
            let v = self
                .values
                .get(self.idx)
                .copied()
                .or_else(|| self.values.last().copied())
                .unwrap_or(0);
            self.idx = self.idx.saturating_add(1);
            Ok(v)
        }
    }

    let tmp = TempDir::new().unwrap();
    let gib = 1024u64 * 1024 * 1024;
    let mib = 1024u64 * 1024;

    // 1. Dynamic low-space shrink triggers StoppedLowSpace and leaves zero leftovers.
    // total = 10 GiB (non-system -> reserve = 1 GiB), initial free = 1 GiB + 2 MiB.
    let mut probe = MockShrinkProbe {
        values: vec![gib + 2 * mib, gib],
        idx: 0,
    };
    let cancel = AtomicBool::new(false);
    let report = wipe_free_space_core(
        1,
        "MOCK:",
        ShredPassMode::Zero1Pass,
        10 * gib,
        gib + 2 * mib,
        false,
        256 * 1024,
        &[tmp.path().to_path_buf()],
        None,
        &mut probe,
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(report.phase, ShredPhase::StoppedLowSpace);
    assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 0);

    // 2. Pre-cancelled wipe leaves zero leftovers.
    let cancel_now = AtomicBool::new(true);
    let mut probe2 = MockShrinkProbe {
        values: vec![gib + 2 * mib],
        idx: 0,
    };
    let report2 = wipe_free_space_core(
        2,
        "MOCK:",
        ShredPassMode::Random1Pass,
        10 * gib,
        gib + 2 * mib,
        false,
        256 * 1024,
        &[tmp.path().to_path_buf()],
        None,
        &mut probe2,
        &cancel_now,
        |_| {},
    )
    .unwrap();
    assert_eq!(report2.phase, ShredPhase::Cancelled);
    assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 0);

    // 3. Panic inside progress callback still triggers RAII WipeDirGuard cleanup.
    let panic_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut p = MockShrinkProbe {
            values: vec![gib + 2 * mib],
            idx: 0,
        };
        let c = AtomicBool::new(false);
        let _ = wipe_free_space_core(
            3,
            "MOCK:",
            ShredPassMode::Zero1Pass,
            10 * gib,
            gib + 2 * mib,
            false,
            256 * 1024,
            &[tmp.path().to_path_buf()],
            None,
            &mut p,
            &c,
            |_| panic!("simulated unwind"),
        );
    }));
    assert!(panic_res.is_err());
    assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 0);

    // 4. Leftover detector & safe cleaner removes chunks but preserves foreign user file.
    let leftover_dir = tmp.path().join(format!("{WIPE_DIR_PREFIX}test_leftover"));
    fs::create_dir(&leftover_dir).unwrap();
    fs::write(
        leftover_dir.join(WIPE_MARKER_FILENAME),
        format!(
            r#"{{"magic":"{WIPE_MARKER_MAGIC}","runId":"r1","volumeRoot":"MOCK:","createdAtMs":1}}"#
        ),
    )
    .unwrap();
    fs::write(leftover_dir.join("chunk_000000.tmp"), vec![0u8; 4096]).unwrap();
    fs::write(leftover_dir.join("keep_user_note.txt"), b"must survive").unwrap();

    let detected = detect_leftovers_in_parents(&[tmp.path().to_path_buf()], None);
    assert_eq!(detected.len(), 1);
    assert_eq!(detected[0].chunk_count, 1);

    let cleanup = cleanup_leftover_dir_safe(&leftover_dir);
    assert_eq!(cleanup.cleaned_files, 1);
    assert_eq!(cleanup.cleaned_dirs, 0);
    assert!(!leftover_dir.join("chunk_000000.tmp").exists());
    assert_eq!(
        fs::read(leftover_dir.join("keep_user_note.txt")).unwrap(),
        b"must survive"
    );
}

#[test]
fn p_shred_6_audit_log_never_leaks_shredded_filename_or_path() {
    use reposlim_lib::audit::{append_audit_logs, AUDIT_LOG_FILENAME};
    use reposlim_lib::shredder::engine::{now_unix_ms_i64, shred_files_core};
    use reposlim_lib::shredder::policy::build_redacted_file_shred_audit;
    use reposlim_lib::shredder::ShredPassMode;

    let tmp = TempDir::new().unwrap();
    let app_data = tmp.path().join("appdata");
    fs::create_dir_all(&app_data).unwrap();

    let sensitive_name = "top_secret_salary_2026_confidential.pdf";
    let sensitive_dir = tmp.path().join("executive_vault_private");
    fs::create_dir(&sensitive_dir).unwrap();
    let target = sensitive_dir.join(sensitive_name);
    fs::write(&target, b"CONFIDENTIAL_DATA").unwrap();

    let cancel = AtomicBool::new(false);
    let (report, drive_labels) = shred_files_core(
        99,
        &[target.to_string_lossy().into_owned()],
        ShredPassMode::Random1Pass,
        Some(&app_data),
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(report.succeeded_count, 1);

    let entry = build_redacted_file_shred_audit(
        now_unix_ms_i64(),
        report.mode,
        &drive_labels,
        report.total_files,
        report.succeeded_count,
        report.failed_count,
        report.cancelled_count,
        report.shredded_bytes,
        report.phase,
    );
    let audit_path = app_data.join(AUDIT_LOG_FILENAME);
    append_audit_logs(&audit_path, vec![entry]).unwrap();

    let raw_json = fs::read_to_string(&audit_path).unwrap();
    assert!(!raw_json.contains(sensitive_name));
    assert!(!raw_json.contains("executive_vault_private"));
    assert!(!raw_json.contains(&target.to_string_lossy().into_owned()));
}

#[test]
fn p25_duplicate_safety_appdata_cache_texlive_mingw_and_anti_over_defense() {
    let tmp = TempDir::new().unwrap();
    let write = |rel: &str, data: &[u8]| {
        let p = tmp.path().join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, data).unwrap();
        p
    };

    // 1. Chromium/Electron cache chunks inside AppData/Roaming
    let cache_bytes = vec![0xA1u8; 4000];
    write(
        "Users/Administrator/AppData/Roaming/Tencent/START/Cache/Cache_Data/f_000024",
        &cache_bytes,
    );
    write(
        "Users/Administrator/AppData/Roaming/Tencent/START/Cache/Cache_Data/f_000097",
        &cache_bytes,
    );

    // 2. TeX Live sibling bin + texmf-dist PDFs
    let tex_bytes = vec![0xA2u8; 4100];
    write("texlive/2026/bin/windows/pdflatex.exe", b"mz");
    write(
        "texlive/2026/texmf-dist/doc/latex/latex-brochure/brochure-letter.pdf",
        &tex_bytes,
    );
    write(
        "texlive/2026/texmf-dist/doc/latex/latex-brochure/brochure.pdf",
        &tex_bytes,
    );

    // 3. MinGW pure-.exe bin dir (no .dll inside x86_64-w64-mingw32/bin)
    let mingw_bytes = vec![0xA3u8; 4200];
    write("mingw64/bin/libgcc_s_seh-1.dll", b"dll");
    write("mingw64/bin/objcopy.exe", &mingw_bytes);
    write("mingw64/x86_64-w64-mingw32/bin/ar.exe", b"mz");
    write("mingw64/x86_64-w64-mingw32/bin/as.exe", b"mz");
    write("mingw64/x86_64-w64-mingw32/bin/ld.exe", b"mz");
    write("mingw64/x86_64-w64-mingw32/bin/objcopy.exe", &mingw_bytes);

    // 4. Unnamed custom toolchain with sibling `bin/windows` (3 exes) + `share/doc` PDFs
    let custom_bytes = vec![0xA4u8; 4300];
    write("CustomSuite/2026/bin/windows/a.exe", b"mz");
    write("CustomSuite/2026/bin/windows/b.exe", b"mz");
    write("CustomSuite/2026/bin/windows/c.exe", b"mz");
    write("CustomSuite/2026/share/doc/manual_a.pdf", &custom_bytes);
    write("CustomSuite/2026/share/doc/manual_b.pdf", &custom_bytes);

    // 5. Anti-over-defense personal duplicates (must stay visible & Safe)
    write("Downloads/ChromeSetup.exe", b"inst");
    let jpg_bytes = vec![0xB1u8; 5000];
    write("Downloads/photo.jpg", &jpg_bytes);
    write("Desktop/photo_copy.jpg", &jpg_bytes);
    let pdf_bytes = vec![0xB2u8; 5100];
    write("Downloads/paper.pdf", &pdf_bytes);
    write("Documents/paper_backup.pdf", &pdf_bytes);
    let mp4_bytes = vec![0xB3u8; 5200];
    write("Downloads/clip.mp4", &mp4_bytes);
    write("Videos/clip_copy.mp4", &mp4_bytes);
    let cache_doc_bytes = vec![0xB4u8; 5300];
    write("Docs/Cache/report.pdf", &cache_doc_bytes);
    write("Docs/Cache/report_copy.pdf", &cache_doc_bytes);
    let work_bin_bytes = vec![0xB5u8; 5400];
    write("Work/bin/notes.pdf", &work_bin_bytes);
    write("Work/bin/notes_copy.pdf", &work_bin_bytes);

    // Default protection mode (`skip_software_dirs = true`): all 4 traps hidden; all 5 personal groups Safe.
    let req_default = DuplicateScanRequest {
        roots: vec![tmp.path().to_string_lossy().into_owned()],
        min_size_bytes: Some(1024),
        skip_dev_dirs: Some(true),
        skip_software_dirs: Some(true),
        ignore_extensions: None,
        ignore_dirs: None,
    };
    let res_default = scan_duplicate_files_with_progress(
        &req_default,
        &AtomicBool::new(false),
        None,
        |_| {},
    )
    .unwrap();
    assert_eq!(res_default.total_groups, 5);
    assert!(res_default.hidden_protected_groups >= 1);
    for trap_size in [4000u64, 4100, 4200, 4300] {
        assert!(
            res_default.groups.iter().all(|g| g.size_bytes != trap_size),
            "trap group size={trap_size} must be hidden under default protection mode"
        );
    }
    for ok_size in [5000u64, 5100, 5200, 5300, 5400] {
        let g = res_default
            .groups
            .iter()
            .find(|g| g.size_bytes == ok_size)
            .unwrap();
        assert_eq!(
            g.safety_tier,
            DuplicateSafetyTier::Safe,
            "personal group size={ok_size} must remain Safe"
        );
    }

    // Defense Line 2 (`skip_software_dirs = false`): all 4 traps still classified Protected.
    let req_all = DuplicateScanRequest {
        roots: vec![tmp.path().to_string_lossy().into_owned()],
        min_size_bytes: Some(1024),
        skip_dev_dirs: Some(true),
        skip_software_dirs: Some(false),
        ignore_extensions: None,
        ignore_dirs: None,
    };
    let res_all =
        scan_duplicate_files_with_progress(&req_all, &AtomicBool::new(false), None, |_| {}).unwrap();
    assert_eq!(res_all.hidden_protected_groups, 0);
    assert_eq!(res_all.total_groups, 9);
    for trap_size in [4000u64, 4100, 4200, 4300] {
        let g = res_all
            .groups
            .iter()
            .find(|g| g.size_bytes == trap_size)
            .unwrap();
        assert_eq!(
            g.safety_tier,
            DuplicateSafetyTier::Protected,
            "trap group size={trap_size} must be Protected"
        );
        assert!(g
            .files
            .iter()
            .all(|f| f.safety_tier == DuplicateSafetyTier::Protected));
    }
    for ok_size in [5000u64, 5100, 5200, 5300, 5400] {
        let g = res_all
            .groups
            .iter()
            .find(|g| g.size_bytes == ok_size)
            .unwrap();
        assert_eq!(g.safety_tier, DuplicateSafetyTier::Safe);
    }
}

fn build_min_non_res_mft_rec(
    real_size: u64,
    valid_data_len: u64,
    runs: &[DataRun],
) -> Vec<u8> {
    let mut rec = vec![0u8; 1024];
    rec[0..4].copy_from_slice(b"FILE");
    rec[4..6].copy_from_slice(&48u16.to_le_bytes()); // usa_off
    rec[6..8].copy_from_slice(&3u16.to_le_bytes()); // usa_count (1024/512 + 1)
    rec[16..18].copy_from_slice(&3u16.to_le_bytes()); // seq = 3
    rec[20..22].copy_from_slice(&56u16.to_le_bytes()); // first_attr
    rec[22..24].copy_from_slice(&0u16.to_le_bytes()); // deleted file
    rec[28..32].copy_from_slice(&1024u32.to_le_bytes());

    let mut run_bytes = Vec::new();
    let mut prev_lcn: i64 = 0;
    for r in runs {
        let len_b = r.cluster_count.to_le_bytes();
        let mut len_n = 8usize;
        while len_n > 1 && len_b[len_n - 1] == 0 {
            len_n -= 1;
        }
        match r.lcn {
            None => {
                run_bytes.push(len_n as u8);
                run_bytes.extend_from_slice(&len_b[..len_n]);
            }
            Some(lcn) => {
                let delta = (lcn as i64) - prev_lcn;
                let off_b = delta.to_le_bytes();
                let mut off_n = 8usize;
                while off_n > 1 {
                    let top = off_b[off_n - 1];
                    let sign = (off_b[off_n - 2] & 0x80) != 0;
                    if (top == 0x00 && !sign) || (top == 0xFF && sign) {
                        off_n -= 1;
                    } else {
                        break;
                    }
                }
                run_bytes.push(((off_n as u8) << 4) | (len_n as u8));
                run_bytes.extend_from_slice(&len_b[..len_n]);
                run_bytes.extend_from_slice(&off_b[..off_n]);
                prev_lcn = lcn as i64;
            }
        }
    }
    run_bytes.push(0);

    let alloc_clusters: u64 = runs.iter().map(|r| r.cluster_count).sum();
    let alloc_bytes = alloc_clusters * 4096;
    let total_len = (64 + run_bytes.len() + 7) & !7;
    let pos = 56usize;
    rec[pos..pos + 4].copy_from_slice(&0x80u32.to_le_bytes()); // $DATA
    rec[pos + 4..pos + 8].copy_from_slice(&(total_len as u32).to_le_bytes());
    rec[pos + 8] = 1; // non-resident
    rec[pos + 24..pos + 32].copy_from_slice(&(alloc_clusters.saturating_sub(1)).to_le_bytes());
    rec[pos + 32..pos + 34].copy_from_slice(&64u16.to_le_bytes());
    rec[pos + 40..pos + 48].copy_from_slice(&alloc_bytes.to_le_bytes());
    rec[pos + 48..pos + 56].copy_from_slice(&real_size.to_le_bytes());
    rec[pos + 56..pos + 64].copy_from_slice(&valid_data_len.to_le_bytes());
    rec[pos + 64..pos + 64 + run_bytes.len()].copy_from_slice(&run_bytes);
    let end = pos + total_len;
    rec[end..end + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    rec[24..28].copy_from_slice(&((end + 4) as u32).to_le_bytes());

    let usn = [0xAAu8, 0x55];
    rec[48..50].copy_from_slice(&usn);
    let mut s1 = [0u8; 2];
    s1.copy_from_slice(&rec[510..512]);
    let mut s2 = [0u8; 2];
    s2.copy_from_slice(&rec[1022..1024]);
    rec[50..52].copy_from_slice(&s1);
    rec[52..54].copy_from_slice(&s2);
    rec[510..512].copy_from_slice(&usn);
    rec[1022..1024].copy_from_slice(&usn);
    rec
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn p25_recovery_parsers_zero_panic(
        bytes in proptest::collection::vec(any::<u8>(), 0..=1200),
        fname in ".{0,32}",
    ) {
        let _ = NtfsBpb::parse(&bytes);
        let _ = ExfatBpb::parse(&bytes);
        let _ = parse_exfat_dir_entries(&bytes);
        let _ = parse_mft_record_raw(&bytes, 24);
        let _ = decode_data_runs(&bytes, 128);
        let _ = parse_attribute_list_entries(&bytes);
        let _ = parse_dollar_i(&bytes);
        if let Ok(dec) = decompress_lznt1_unit(&bytes, 65_536) {
            prop_assert!(dec.len() <= 65_536);
        }
        let _ = build_safe_preview(&fname, &bytes, bytes.len() as u64, PreviewMode::Auto);
    }

    #[test]
    fn p29_lznt1_roundtrip_and_bounds(
        plain in proptest::collection::vec(any::<u8>(), 0..=12_288),
    ) {
        let compressed = compress_lznt1_unit(&plain);
        let cu_bytes = plain.len().max(4096).next_multiple_of(4096);
        let decompressed = decompress_lznt1_unit(&compressed, cu_bytes).unwrap();
        prop_assert_eq!(decompressed.len(), plain.len());
        prop_assert_eq!(decompressed, plain);
    }

    #[test]
    fn p26_recovery_path_sanitizer_invariants(
        raw_seg in prop_oneof![
            Just("CON".to_string()),
            Just("nul.txt".to_string()),
            Just("COM1.a.b".to_string()),
            Just("LPT9  .".to_string()),
            Just("..".to_string()),
            Just(".".to_string()),
            Just("a:ads".to_string()),
            Just("foo/bar\\baz".to_string()),
            ".{0,260}".prop_map(|s| s),
        ],
        raw_path in prop_oneof![
            Just(r"\\?\C:\..\..\Windows\CON.txt".to_string()),
            Just(r"D:\a:b\..\NUL\...\file. . ".to_string()),
            ".{0,260}".prop_map(|s| s),
        ],
    ) {
        let seg = sanitize_filename_segment(&raw_seg);
        prop_assert!(!seg.is_empty());
        prop_assert!(seg != "." && seg != "..");
        prop_assert!(!is_windows_reserved_device_name(&seg));
        prop_assert!(!seg.contains(':'));
        prop_assert!(!seg.contains('/') && !seg.contains('\\'));
        prop_assert!(!seg.ends_with('.') && !seg.ends_with(' '));
        prop_assert!(seg.encode_utf16().count() <= MAX_EXPORT_SEGMENT_UTF16_UNITS);
        prop_assert!(seg.len() <= MAX_EXPORT_SEGMENT_UTF8_BYTES);
        prop_assert!(seg.chars().all(|c| (c as u32) >= 0x20 && (c as u32) != 0x7F));

        let parts = sanitize_relative_export_path(&raw_path);
        prop_assert!(!parts.is_empty());
        for p in parts {
            prop_assert!(p != "." && p != "..");
            prop_assert!(!is_windows_reserved_device_name(&p));
            prop_assert!(!p.contains(':'));
            prop_assert!(!p.ends_with('.') && !p.ends_with(' '));
            prop_assert!(p.encode_utf16().count() <= MAX_EXPORT_SEGMENT_UTF16_UNITS);
            prop_assert!(p.len() <= MAX_EXPORT_SEGMENT_UTF8_BYTES);
        }
    }

    #[test]
    fn p27_recovery_extraction_length_and_zeroing_invariants(
        real_size in 0u64..=12_288u64,
        valid_ratio in 0u64..=100u64,
        lead_sparse in any::<bool>(),
        bad_sector_idx in 0u64..=7u64,
    ) {
        let bpc = 4096u32;
        let total_clusters = 16u64;
        let mut vol = vec![0x99u8; (total_clusters as usize) * (bpc as usize)];
        let valid_data_len = (real_size * valid_ratio) / 100;
        let runs = if lead_sparse {
            vec![
                DataRun { lcn: None, cluster_count: 1 },
                DataRun { lcn: Some(4), cluster_count: 2 },
            ]
        } else {
            vec![DataRun { lcn: Some(4), cluster_count: 3 }]
        };
        let rec = build_min_non_res_mft_rec(real_size, valid_data_len, &runs);
        // Place MFT at cluster 1 (offset 4096).
        vol[4096..5120].copy_from_slice(&rec);

        let bpb = NtfsBpb {
            bytes_per_sector: 512,
            sectors_per_cluster: 8,
            bytes_per_cluster: bpc,
            total_sectors: total_clusters * 8,
            volume_size_bytes: vol.len() as u64,
            total_clusters,
            mft_start_lcn: 1,
            mft_mirror_start_lcn: 1,
            mft_record_size: 1024,
            index_record_size: 4096,
            volume_serial: 1,
        };
        let session = NtfsScanSession {
            bpb,
            mft_runs: vec![DataRun { lcn: Some(1), cluster_count: 1 }],
            mft_real_size: 4096,
            entries: Vec::new(),
            stats: NtfsScanStats::default(),
            query_cache: reposlim_lib::recovery::ntfs::scanner::RecoveryQueryCache::default(),
        };
        let entry = DeletedFileEntry {
            frn: 0,
            sequence_number: 3,
            file_size: real_size,
            name: "fuzz.bin".to_string(),
            full_path: r"\fuzz.bin".to_string(),
            extension: "bin".to_string(),
            created_ms: None,
            modified_ms: None,
            is_resident: false,
            is_sparse: lead_sparse,
            encoding: DataEncoding::Plain,
            health: FileHealth::Good,
            overlap_ratio: None,
            fixup_degraded: false,
            orphaned: false,
            from_recycle_bin: false,
            is_recycle_metadata: false,
            is_system_meta: false,
            fragmentation_uncertain: false,
        };

        let inner = SliceVolumeReader::new(&vol, 512).unwrap();
        let mut reader = FaultInjectingReader::new(inner);
        let bad_off = 4 * 4096 + bad_sector_idx * 512;
        reader.inject_media_fault(bad_off..bad_off + 512);

        let mut out = Vec::new();
        let rep = extract_file_to_writer(
            &session,
            &mut reader,
            &entry,
            &mut out,
            &AtomicBool::new(false),
        )
        .unwrap();

        prop_assert_eq!(rep.bytes_written, real_size);
        prop_assert_eq!(out.len() as u64, real_size);
        prop_assert!(out[valid_data_len as usize..].iter().all(|&b| b == 0));
        if lead_sparse {
            let sparse_end = real_size.min(4096) as usize;
            prop_assert!(out[..sparse_end].iter().all(|&b| b == 0));
        }
    }

    #[test]
    fn p28_recovery_export_never_overwrites_or_escapes_target_root(
        raw_path in prop_oneof![
            Just(r"\\?\C:\..\..\Windows\CON.txt".to_string()),
            Just(r"D:\sub\..\a:b\NUL.txt".to_string()),
            Just(r"folder/sub/report.txt".to_string()),
            Just("\u{2ee5e}".to_string()),
            Just("\u{2ee5e}/child/\u{fffe}.txt".to_string()),
            Just("\u{0378}".to_string()),
            Just("汉".repeat(120)),
            Just("🚀".repeat(120)),
            ".{1,120}".prop_map(|s| s),
        ],
        flatten in any::<bool>(),
    ) {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("export_root");
        fs::create_dir_all(&root).unwrap();

        let entry = DeletedFileEntry {
            frn: 24,
            sequence_number: 1,
            file_size: 4,
            name: raw_path.rsplit(['\\', '/']).next().unwrap_or("f.bin").to_string(),
            full_path: raw_path,
            extension: "bin".to_string(),
            created_ms: None,
            modified_ms: None,
            is_resident: true,
            is_sparse: false,
            encoding: DataEncoding::Plain,
            health: FileHealth::Good,
            overlap_ratio: None,
            fixup_degraded: false,
            orphaned: false,
            from_recycle_bin: false,
            is_recycle_metadata: false,
            is_system_meta: false,
            fragmentation_uncertain: false,
        };
        let mode = if flatten {
            ExportPathMode::Flatten
        } else {
            ExportPathMode::PreserveStructure
        };

        let (p1, mut f1) = create_unique_export_file(&root, &entry, mode).unwrap();
        std::io::Write::write_all(&mut f1, b"FIRST").unwrap();
        drop(f1);

        let (p2, mut f2) = create_unique_export_file(&root, &entry, mode).unwrap();
        std::io::Write::write_all(&mut f2, b"SECOND").unwrap();
        drop(f2);

        prop_assert!(p1.starts_with(&root));
        prop_assert!(p2.starts_with(&root));
        let canon_root = fs::canonicalize(&root).unwrap();
        prop_assert!(fs::canonicalize(&p1).unwrap().starts_with(&canon_root));
        prop_assert!(fs::canonicalize(&p2).unwrap().starts_with(&canon_root));
        for comp in p1.strip_prefix(&root).unwrap().components() {
            prop_assert!(comp.as_os_str().to_string_lossy().len() <= 255);
        }
        for comp in p2.strip_prefix(&root).unwrap().components() {
            prop_assert!(comp.as_os_str().to_string_lossy().len() <= 255);
        }
        prop_assert_ne!(&p1, &p2);
        prop_assert_eq!(fs::read(&p1).unwrap(), b"FIRST");
        prop_assert_eq!(fs::read(&p2).unwrap(), b"SECOND");
    }

    #[test]
    fn p29_worker_protocol_decoder_zero_panic(
        bytes in proptest::collection::vec(any::<u8>(), 0..=4096),
    ) {
        let _ = decode_frame_header(&bytes);
        let _ = decode_request_frame(&bytes);
        let _ = decode_response_frame(&bytes);
        let mut cur = std::io::Cursor::new(&bytes);
        let _ = read_frame(&mut cur);

        // Crafted oversize payload_len MUST be rejected before allocation.
        if bytes.len() >= 4 {
            let bogus_len = (MAX_FRAME_PAYLOAD_BYTES as u32)
                .saturating_add(1)
                .saturating_add(u32::from(bytes[0]));
            let mut hdr_bytes = [0u8; FRAME_HEADER_LEN];
            hdr_bytes[0..4].copy_from_slice(b"RSRW");
            hdr_bytes[4..6].copy_from_slice(&PROTOCOL_VERSION.to_le_bytes());
            hdr_bytes[6..8].copy_from_slice(&OP_PING.to_le_bytes());
            hdr_bytes[8..12].copy_from_slice(&1u32.to_le_bytes());
            hdr_bytes[12..16].copy_from_slice(&bogus_len.to_le_bytes());
            let hdr_too_large = matches!(
                decode_frame_header(&hdr_bytes),
                Err(ProtocolError::FrameTooLarge { .. })
            );
            prop_assert!(hdr_too_large);
            let mut bogus_cur = std::io::Cursor::new(&hdr_bytes);
            let stream_too_large = matches!(
                read_frame(&mut bogus_cur),
                Err(ProtocolError::FrameTooLarge { .. })
            );
            prop_assert!(stream_too_large);
        }

        // Valid encoded header always round-trips through decode_frame_header.
        let hdr = FrameHeader {
            version: PROTOCOL_VERSION,
            opcode: OP_PING,
            req_id: 7,
            payload_len: (bytes.len().min(MAX_FRAME_PAYLOAD_BYTES)) as u32,
        };
        let encoded = encode_frame_header(hdr);
        prop_assert_eq!(decode_frame_header(&encoded), Ok(hdr));
    }

    #[test]
    fn p30_fat32_bpb_and_scanner_zero_panic(
        bytes in proptest::collection::vec(any::<u8>(), 0..=4096),
        strict in any::<bool>(),
        cluster_count in 65_525u32..=100_000u32,
    ) {
        let _ = Fat32Bpb::parse(&bytes);
        let _ = parse_fat32_dir_entries(&bytes, 70_000, strict);

        // Construct a geometrically valid FAT32 BPB with fuzzed FAT + root/data clusters.
        // Out-of-range clusters gracefully fail with OutOfBounds inside VolumeReader.
        let mut img = vec![0u8; 4096];
        img[11..13].copy_from_slice(&512u16.to_le_bytes()); // bps = 512
        img[13] = 1; // spc = 1
        img[14..16].copy_from_slice(&1u16.to_le_bytes()); // reserved = 1
        img[16] = 1; // num_fats = 1
        img[17..19].copy_from_slice(&0u16.to_le_bytes()); // root_ent_cnt = 0
        img[22..24].copy_from_slice(&0u16.to_le_bytes()); // fat_sz_16 = 0
        img[36..40].copy_from_slice(&1u32.to_le_bytes()); // fat_sz_32 = 1
        let total_sec = 2u32 + cluster_count;
        img[32..36].copy_from_slice(&total_sec.to_le_bytes());
        img[44..48].copy_from_slice(&2u32.to_le_bytes()); // root_cluster = 2
        let copy_len = bytes.len().min(3584);
        img[512..512 + copy_len].copy_from_slice(&bytes[..copy_len]);

        let mut reader = SliceVolumeReader::new(&img, 512).unwrap();
        let _ = scan_fat32_volume(
            &mut reader,
            &reposlim_lib::recovery::ntfs::scanner::NtfsScanOptions::default(),
            &AtomicBool::new(false),
        );
    }

    #[test]
    fn p31_carving_signatures_and_scanner_zero_panic(
        bytes in proptest::collection::vec(any::<u8>(), 0..=4096),
    ) {
        let _ = probe_signature_slice(&bytes);

        let prefixes: &[&[u8]] = &[
            b"\xFF\xD8\xFF\xE0",
            b"\x89PNG\r\n\x1A\n",
            b"GIF89a",
            b"RIFF\x20\x00\x00\x00WEBP",
            b"%PDF-1.7\n",
            b"PK\x03\x04",
            b"\x37\x7A\xBC\xAF\x27\x1C\x00\x04",
            b"\x00\x00\x00\x14ftypisom",
            b"SQLite format 3\0",
        ];
        for p in prefixes {
            let mut buf = Vec::with_capacity(p.len() + bytes.len());
            buf.extend_from_slice(p);
            buf.extend_from_slice(&bytes);
            let _ = probe_signature_slice(&buf);
        }

        let aligned_len = (bytes.len() / 512) * 512;
        if aligned_len >= 512 {
            let mut reader = SliceVolumeReader::new(&bytes[..aligned_len], 512).unwrap();
            let _ = scan_carving_volume(
                &mut reader,
                &CarvingScanOptions::default(),
                &AtomicBool::new(false),
            );
        }
    }

    #[test]
    fn p32_image_parsers_zero_panic(
        bytes in proptest::collection::vec(any::<u8>(), 0..=8192),
    ) {
        if !bytes.is_empty() {
            let mut reader = SliceVolumeReader::new(&bytes, 512).unwrap();
            let _ = enumerate_partitions(&mut reader);
        }
        let len = bytes.len() as u64;
        let _ = VhdReader::from_reader(std::io::Cursor::new(&bytes), len, None);
        let _ = VhdxReader::from_reader(std::io::Cursor::new(&bytes), len, None);

        // Targeted signature prefixes exercising deeper parser branches
        let mut with_mbr = bytes.clone();
        if with_mbr.len() < 512 {
            with_mbr.resize(512, 0);
        }
        with_mbr[510] = 0x55;
        with_mbr[511] = 0xAA;
        let mut mbr_reader = SliceVolumeReader::new(&with_mbr, 512).unwrap();
        let _ = enumerate_partitions(&mut mbr_reader);

        let mut with_vhd = bytes.clone();
        if with_vhd.len() < 512 {
            with_vhd.resize(512, 0);
        }
        let f_start = with_vhd.len() - 512;
        with_vhd[f_start..f_start + 8].copy_from_slice(b"conectix");
        let _ = VhdReader::from_reader(std::io::Cursor::new(&with_vhd), with_vhd.len() as u64, None);

        let mut with_vhdx = bytes;
        if with_vhdx.len() < 8 {
            with_vhdx.resize(8, 0);
        }
        with_vhdx[0..8].copy_from_slice(b"vhdxfile");
        let _ = VhdxReader::from_reader(std::io::Cursor::new(&with_vhdx), with_vhdx.len() as u64, None);
    }
}
