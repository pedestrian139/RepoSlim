//! Standalone Stage 2/2.5 VHDX real-machine verifier for `reposlim-diskops.exe`.
//!
//! Usage:
//!   diskops-stage2-verify run [all | case1 | case2 | case3 | case4 | case5 | case6] [--helper-path <exe>] [--keep-on-fail]
//!   diskops-stage2-verify test-uac-cancel [--helper-path <exe>]
//!   diskops-stage2-verify cleanup

mod cases;
mod pipe_client;
mod report;
mod trace;
mod vhdx;

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use pipe_client::resolve_helper_path;
use report::VerifyReport;
use vhdx::{cleanup_sandbox, prepare_run_dir, SANDBOX_ROOT};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CaseTarget {
    Case1,
    Case2,
    Case3,
    Case4,
    Case5,
    Case6,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RunArgs {
    targets: Vec<CaseTarget>,
    helper_path: Option<PathBuf>,
    keep_on_fail: bool,
}

fn print_usage() {
    eprintln!(
        "RepoSlim diskops-stage2-verify (Standalone Stage 2/2.5 VHDX Verifier)\n\
         \n\
         USAGE:\n\
           diskops-stage2-verify run [all | case1 | case2 | case3 | case4 | case5 | case6] [--helper-path <exe>] [--keep-on-fail]\n\
           diskops-stage2-verify test-uac-cancel [--helper-path <exe>]\n\
           diskops-stage2-verify cleanup\n\
         \n\
         SANDBOX: {SANDBOX_ROOT}\\<run_id>\\"
    );
}

fn parse_run_args(args: &[String]) -> Result<RunArgs, String> {
    let mut targets: Option<Vec<CaseTarget>> = None;
    let mut helper_path: Option<PathBuf> = None;
    let mut keep_on_fail = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--keep-on-fail" => keep_on_fail = true,
            "--helper-path" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value after --helper-path".to_string())?;
                helper_path = Some(PathBuf::from(val));
                i += 1;
            }
            "all" => {
                targets = Some(vec![
                    CaseTarget::Case1,
                    CaseTarget::Case2,
                    CaseTarget::Case3,
                    CaseTarget::Case4,
                    CaseTarget::Case5,
                    CaseTarget::Case6,
                ]);
            }
            "case1" => targets = Some(vec![CaseTarget::Case1]),
            "case2" => targets = Some(vec![CaseTarget::Case2]),
            "case3" => targets = Some(vec![CaseTarget::Case3]),
            "case4" => targets = Some(vec![CaseTarget::Case4]),
            "case5" => targets = Some(vec![CaseTarget::Case5]),
            "case6" => targets = Some(vec![CaseTarget::Case6]),
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }

    Ok(RunArgs {
        targets: targets.unwrap_or_else(|| {
            vec![
                CaseTarget::Case1,
                CaseTarget::Case2,
                CaseTarget::Case3,
                CaseTarget::Case4,
                CaseTarget::Case5,
                CaseTarget::Case6,
            ]
        }),
        helper_path,
        keep_on_fail,
    })
}

fn generate_run_id() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("stage2_{secs}_{}", std::process::id())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        print_usage();
        return ExitCode::from(2);
    }

    match args[0].as_str() {
        "cleanup" => match cleanup_sandbox() {
            Ok(n) => {
                println!("Cleaned {n} item(s) under {SANDBOX_ROOT}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("Cleanup failed: {e}");
                ExitCode::from(1)
            }
        },
        "test-uac-cancel" => {
            let mut explicit = None;
            let mut i = 1usize;
            while i < args.len() {
                if args[i] == "--helper-path" {
                    if let Some(v) = args.get(i + 1) {
                        explicit = Some(PathBuf::from(v));
                        i += 2;
                        continue;
                    }
                    eprintln!("missing value after --helper-path");
                    return ExitCode::from(2);
                }
                eprintln!("unknown argument: {}", args[i]);
                return ExitCode::from(2);
            }
            let helper = match resolve_helper_path(explicit.as_deref()) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(1);
                }
            };
            match cases::run_test_uac_cancel(&helper) {
                Ok(msg) => {
                    println!("{msg}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("UAC cancel probe error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "run" => {
            let parsed = match parse_run_args(&args[1..]) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("{e}");
                    print_usage();
                    return ExitCode::from(2);
                }
            };
            let helper = match resolve_helper_path(parsed.helper_path.as_deref()) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(1);
                }
            };
            let run_id = generate_run_id();
            let run_dir = match prepare_run_dir(&run_id) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("Failed to prepare sandbox: {e}");
                    return ExitCode::from(1);
                }
            };
            if let Err(e) = trace::init_in_run_dir(&run_dir) {
                eprintln!("Failed to init trace.log: {e}");
                return ExitCode::from(1);
            }
            trace::log(&format!(
                "RUN_START run_id={run_id} helper={} targets={:?} keep_on_fail={}",
                helper.display(),
                parsed.targets,
                parsed.keep_on_fail
            ));
            let mut report = VerifyReport::new(
                run_id,
                run_dir.to_string_lossy().into_owned(),
                helper.to_string_lossy().into_owned(),
            );

            for t in &parsed.targets {
                match t {
                    CaseTarget::Case1 => {
                        cases::run_case1(&run_dir, &helper, parsed.keep_on_fail, &mut report)
                    }
                    CaseTarget::Case2 => cases::run_case2(&helper, &mut report),
                    CaseTarget::Case3 => {
                        cases::run_case3(&run_dir, &helper, parsed.keep_on_fail, &mut report)
                    }
                    CaseTarget::Case4 => {
                        cases::run_case4(&run_dir, &helper, parsed.keep_on_fail, &mut report)
                    }
                    CaseTarget::Case5 => {
                        cases::run_case5(&run_dir, &helper, parsed.keep_on_fail, &mut report)
                    }
                    CaseTarget::Case6 => {
                        cases::run_case6(&run_dir, &helper, parsed.keep_on_fail, &mut report)
                    }
                }
            }

            trace::log("RUN_FINISH");
            println!("\n{}", report.render_console_table());
            match report.write_to_run_dir(&run_dir) {
                Ok((md, json)) => {
                    let tr = trace::trace_path()
                        .map(|p| p.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    println!("Reports written:\n  - {md}\n  - {json}\n  - {tr}");
                }
                Err(e) => {
                    eprintln!("Failed to flush report: {e}");
                    return ExitCode::from(1);
                }
            }

            if report.has_failures() {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
        "-h" | "--help" | "help" => {
            print_usage();
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("unknown subcommand: {other}");
            print_usage();
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn cli_parser_supports_all_single_case_and_flags() {
        let all = parse_run_args(&s(&["all"])).expect("parse all");
        assert_eq!(all.targets.len(), 6);
        assert!(!all.keep_on_fail);

        let single = parse_run_args(&s(&[
            "case3",
            "--helper-path",
            r"C:\bin\reposlim-diskops.exe",
            "--keep-on-fail",
        ]))
        .expect("parse single");
        assert_eq!(single.targets, vec![CaseTarget::Case3]);
        assert_eq!(
            single.helper_path,
            Some(PathBuf::from(r"C:\bin\reposlim-diskops.exe"))
        );
        assert!(single.keep_on_fail);
        assert!(parse_run_args(&s(&["case99"])).is_err());
    }
}
