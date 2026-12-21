//! Property-based invariants (P1–P6, P8, P10, P11) & hot-path benchmark.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use proptest::prelude::*;
use tempfile::TempDir;

use reposlim_lib::memory_cleaner::{
    compute_freed_bytes, wait_for_settled_snapshot, MemorySnapshot, SettleConfig,
};
use reposlim_lib::migrator::elevated::{is_program_files_path, path_requires_admin};
use reposlim_lib::migrator::{run_preflight, MigrationOptions, MigrationRequest};
use reposlim_lib::rules::path_norm::has_reparse_ancestor;
use reposlim_lib::rules::{
    default_rules, is_blacklisted_with_home, match_directory, normalize_windows_long_path_str,
    strip_verbatim_prefix_str, to_fs_path,
};
use reposlim_lib::scanner::{scan_directory, v05::scan_workspace};
#[cfg(not(windows))]
use reposlim_lib::space_analyzer::is_protected_path_macos;
use reposlim_lib::space_analyzer::{is_protected_path_windows, scan_directory_tree};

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
        let _ = normalize_windows_long_path_str(&raw, &base);
        let _ = strip_verbatim_prefix_str(&raw);
        let _ = is_blacklisted_with_home(Path::new(&raw), Some(home));
        let _ = is_protected_path_windows(&raw, Some(r"C:\Users\alice"));
        #[cfg(not(windows))]
        let _ = is_protected_path_macos(&raw, Some("/Users/alice"));
        let _ = is_program_files_path(Path::new(&raw));
        let _ = path_requires_admin(Path::new(&raw));
    }

    #[test]
    fn p2_blacklist_invariant_under_case_slash_prefix_and_traversal(
        seed in any::<u64>(),
        fwd in any::<bool>(),
        prefix in prop_oneof![Just(""), Just(r"\\?\"), Just(r"\\.\")],
        sens in prop_oneof![Just(".git"), Just(".env"), Just(".ssh")],
        sys in prop_oneof![Just("Windows"), Just("Program Files"), Just("Program Files (x86)"), Just("ProgramData")],
        drive in prop_oneof![Just("C"), Just("c"), Just("D"), Just("d")],
        tail in prop_oneof![Just(""), Just(r"\sub\node_modules"), Just(r"\a\..\b")],
    ) {
        let sep = if fwd { "/" } else { r"\" };
        let home = Some(Path::new(r"C:\Users\alice"));
        for p in [
            format!("{prefix}{drive}:{sep}w{sep}{}{tail}", rand_case(sens, seed)).replace('\\', sep),
            format!("{prefix}{drive}:{sep}t{sep}..{sep}{}{tail}", rand_case(sys, seed)).replace('\\', sep),
            format!(r"\\?\GLOBALROOT\Device\HarddiskVolume3\{}{tail}", rand_case(sys, seed)),
            format!(r"\\?\Volume{{12345678-0000-0000-0000-000000000000}}\{}{tail}", rand_case(sys, seed)),
            format!("{prefix}C:{sep}Users{sep}.{sep}{}{sep}p{sep}..", rand_case("alice", seed)).replace('\\', sep),
        ] {
            prop_assert!(is_blacklisted_with_home(Path::new(&p), home), "missed {p}");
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
        sens in prop_oneof![Just(".git"), Just(".env"), Just(".ssh")],
        tail in "[a-zA-Z0-9_-]{1,8}",
        drive in prop_oneof![Just("C"), Just("D")],
    ) {
        let prof = Some(r"C:\Users\Alice");
        let p_sens = format!(r"{drive}:\r\{}\{tail}", rand_case(sens, seed));
        let p_trav = format!(r"{drive}:\Users\..\{}\System32", rand_case("windows", seed));
        prop_assert!(is_protected_path_windows(&p_sens, prof));
        prop_assert!(is_protected_path_windows(&p_trav, prof));
        prop_assert!(is_protected_path_windows(r"\\.\C:\Windows", prof));
        prop_assert!(is_protected_path_windows(r"\\?\GLOBALROOT\Device\HarddiskVolume3\Windows", prof));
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
