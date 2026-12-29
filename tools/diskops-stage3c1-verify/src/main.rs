//! Standalone Stage 3C-1 VHDX real-machine acceptance verifier for `reposlim-diskops.exe`.
//!
//! Usage:
//!   diskops-stage3c1-verify.exe run [all|case1|case2|case3|case4|case5|case6] [--helper-path <path>] [--keep-on-fail]
//!   diskops-stage3c1-verify.exe cleanup

#[cfg(windows)]
mod cases;
#[cfg(windows)]
mod pipe_client;
#[cfg(windows)]
mod report;
#[cfg(windows)]
mod trace;
#[cfg(windows)]
mod vhdx;

#[cfg(windows)]
use std::path::PathBuf;
#[cfg(windows)]
use std::thread;
#[cfg(windows)]
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(windows)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CaseTarget {
    All,
    Case1,
    Case2,
    Case3,
    Case4,
    Case5,
    Case6,
}

#[cfg(windows)]
#[derive(Clone, Debug, PartialEq, Eq)]
struct RunArgs {
    target: CaseTarget,
    helper_path: Option<PathBuf>,
    keep_on_fail: bool,
}

#[cfg(windows)]
fn print_usage() {
    eprintln!(
        "Usage:\n  \
         diskops-stage3c1-verify.exe run [all|case1|case2|case3|case4|case5|case6] [--helper-path <path>] [--keep-on-fail]\n  \
         diskops-stage3c1-verify.exe cleanup"
    );
}

#[cfg(windows)]
fn parse_run_args(args: &[String]) -> Result<RunArgs, String> {
    let mut target = CaseTarget::All;
    let mut helper_path = None;
    let mut keep_on_fail = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "all" => target = CaseTarget::All,
            "case1" => target = CaseTarget::Case1,
            "case2" => target = CaseTarget::Case2,
            "case3" => target = CaseTarget::Case3,
            "case4" => target = CaseTarget::Case4,
            "case5" => target = CaseTarget::Case5,
            "case6" => target = CaseTarget::Case6,
            "--keep-on-fail" => keep_on_fail = true,
            "--helper-path" => {
                let Some(val) = args.get(i + 1) else {
                    return Err("--helper-path requires a file path".to_string());
                };
                helper_path = Some(PathBuf::from(val));
                i += 1;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    Ok(RunArgs {
        target,
        helper_path,
        keep_on_fail,
    })
}

#[cfg(windows)]
fn generate_run_id() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("run_{secs}_{}", std::process::id())
}

#[cfg(windows)]
fn cool_between_cases() {
    trace::log("COOLING_BETWEEN_CASES_1500MS");
    thread::sleep(Duration::from_millis(1500));
}

#[cfg(windows)]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        print_usage();
        std::process::exit(2);
    }

    match args[0].as_str() {
        "cleanup" => match vhdx::cleanup_sandbox() {
            Ok(msg) => {
                println!("{msg}");
                std::process::exit(0);
            }
            Err(e) => {
                eprintln!("[cleanup] ERROR: {e}");
                std::process::exit(1);
            }
        },
        "run" => {
            let parsed = match parse_run_args(&args[1..]) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("[args] {e}");
                    print_usage();
                    std::process::exit(2);
                }
            };
            let helper_path = match pipe_client::resolve_helper_path(parsed.helper_path.as_deref()) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("[helper] {e}");
                    std::process::exit(2);
                }
            };
            let run_id = generate_run_id();
            let run_dir = match vhdx::prepare_run_dir(&run_id) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("[sandbox] {e}");
                    std::process::exit(1);
                }
            };
            if let Err(e) = trace::init_in_run_dir(&run_dir) {
                eprintln!("[trace] {e}");
                std::process::exit(1);
            }
            let mut report = report::VerifyReport::new(
                run_id,
                run_dir.to_string_lossy().into_owned(),
                helper_path.to_string_lossy().into_owned(),
            );
            match parsed.target {
                CaseTarget::All => {
                    cases::run_case1(&run_dir, &helper_path, parsed.keep_on_fail, &mut report);
                    cool_between_cases();
                    cases::run_case2(&run_dir, &helper_path, parsed.keep_on_fail, &mut report);
                    cool_between_cases();
                    cases::run_case3(&run_dir, &helper_path, parsed.keep_on_fail, &mut report);
                    cool_between_cases();
                    cases::run_case4(&run_dir, &helper_path, parsed.keep_on_fail, &mut report);
                    cool_between_cases();
                    cases::run_case5(&run_dir, &helper_path, parsed.keep_on_fail, &mut report);
                    cool_between_cases();
                    cases::run_case6(&run_dir, &helper_path, parsed.keep_on_fail, &mut report);
                }
                CaseTarget::Case1 => {
                    cases::run_case1(&run_dir, &helper_path, parsed.keep_on_fail, &mut report);
                }
                CaseTarget::Case2 => {
                    cases::run_case2(&run_dir, &helper_path, parsed.keep_on_fail, &mut report);
                }
                CaseTarget::Case3 => {
                    cases::run_case3(&run_dir, &helper_path, parsed.keep_on_fail, &mut report);
                }
                CaseTarget::Case4 => {
                    cases::run_case4(&run_dir, &helper_path, parsed.keep_on_fail, &mut report);
                }
                CaseTarget::Case5 => {
                    cases::run_case5(&run_dir, &helper_path, parsed.keep_on_fail, &mut report);
                }
                CaseTarget::Case6 => {
                    cases::run_case6(&run_dir, &helper_path, parsed.keep_on_fail, &mut report);
                }
            }
            println!("\n{}", report.render_console_table());
            match report.write_to_run_dir(&run_dir) {
                Ok((md, js)) => {
                    println!("Saved report: {md}\nSaved JSON:   {js}");
                    if let Some(t) = trace::trace_path() {
                        println!("Saved trace:  {}", t.display());
                    }
                }
                Err(e) => {
                    eprintln!("[report] ERROR: {e}");
                    std::process::exit(1);
                }
            }
            std::process::exit(i32::from(report.has_failures()));
        }
        _ => {
            print_usage();
            std::process::exit(2);
        }
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("diskops-stage3c1-verify is Windows-only.");
    std::process::exit(1);
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    fn s(v: &str) -> String {
        v.to_string()
    }

    #[test]
    fn cli_parser_supports_all_six_cases_and_flags() {
        assert_eq!(parse_run_args(&[]).unwrap().target, CaseTarget::All);
        assert_eq!(parse_run_args(&[s("case1")]).unwrap().target, CaseTarget::Case1);
        assert_eq!(parse_run_args(&[s("case2")]).unwrap().target, CaseTarget::Case2);
        assert_eq!(parse_run_args(&[s("case3")]).unwrap().target, CaseTarget::Case3);
        assert_eq!(parse_run_args(&[s("case4")]).unwrap().target, CaseTarget::Case4);
        assert_eq!(parse_run_args(&[s("case5")]).unwrap().target, CaseTarget::Case5);
        assert_eq!(parse_run_args(&[s("case6")]).unwrap().target, CaseTarget::Case6);
        let parsed =
            parse_run_args(&[s("case6"), s("--keep-on-fail"), s("--helper-path"), s(r"C:\h.exe")])
                .unwrap();
        assert_eq!(parsed.target, CaseTarget::Case6);
        assert!(parsed.keep_on_fail);
        assert_eq!(parsed.helper_path, Some(PathBuf::from(r"C:\h.exe")));
        assert!(parse_run_args(&[s("--unknown")]).is_err());
    }
}
