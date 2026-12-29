//! RepoSlim Stage 0 — Isolated VHDX Kernel Verification Sandbox (`diskops-lab`).
//!
//! Usage:
//!   diskops-lab run [all | exp1 | exp2 | exp3a | exp3c | exp4] [--keep-on-fail]
//!   diskops-lab run exp3b --i-know-this-may-bsod [--keep-on-fail]
//!   diskops-lab cleanup

mod exp1;
mod exp2;
mod exp3;
mod exp4;
mod journal;
mod layout;
mod report;
mod shift;
mod trace;
mod vhdx;
mod volume;
mod win32;

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use exp4::{run_worker_shift, WorkerShiftArgs};
use report::LabReport;
use vhdx::{cleanup_sandbox, prepare_run_dir, SANDBOX_ROOT};
use win32::get_windows_version;

fn print_usage() {
    eprintln!(
        "RepoSlim diskops-lab (Stage 0 VHDX Kernel Verification Sandbox)\n\
         \n\
         USAGE:\n\
           diskops-lab run [all | exp1 | exp2 | exp3a | exp3c | exp4] [--keep-on-fail]\n\
           diskops-lab run exp3b --i-know-this-may-bsod [--keep-on-fail]\n\
           diskops-lab cleanup\n\
         \n\
         NOTES:\n\
           - `run all` executes exp1, exp2, exp3a, exp3c, exp4 (NEVER exp3b).\n\
           - `exp3b` probes DISK_ATTRIBUTE_OFFLINE raw writes and is isolated behind `--i-know-this-may-bsod`.\n\
           - Must be executed from an elevated Administrator PowerShell.\n\
           - All temporary VHDX, journals, trace.log, and reports live strictly under {SANDBOX_ROOT}\\<run_id>\\."
    );
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExperimentTarget {
    Exp1,
    Exp2,
    Exp3a,
    Exp3b,
    Exp3c,
    Exp4,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RunPlan {
    targets: Vec<ExperimentTarget>,
    keep_on_fail: bool,
}

fn parse_run_args(args: &[String]) -> Result<RunPlan, String> {
    let mut selector: Option<&str> = None;
    let mut keep_on_fail = false;
    let mut allow_bsod_exp3b = false;

    for arg in args {
        match arg.as_str() {
            "--keep-on-fail" => keep_on_fail = true,
            "--i-know-this-may-bsod" => allow_bsod_exp3b = true,
            "exp3" => {
                return Err(
                    "`exp3` has been split for safety: use `run exp3a`, `run exp3c`, \
                     or isolated `run exp3b --i-know-this-may-bsod`."
                        .to_string(),
                );
            }
            "all" | "exp1" | "exp2" | "exp3a" | "exp3b" | "exp3c" | "exp4" => {
                selector = Some(arg.as_str());
            }
            other => return Err(format!("Unknown argument: {other}")),
        }
    }

    let chosen = selector.unwrap_or("all");
    let targets = match chosen {
        // `run all` deliberately excludes `exp3b`!
        "all" => vec![
            ExperimentTarget::Exp1,
            ExperimentTarget::Exp2,
            ExperimentTarget::Exp3a,
            ExperimentTarget::Exp3c,
            ExperimentTarget::Exp4,
        ],
        "exp1" => vec![ExperimentTarget::Exp1],
        "exp2" => vec![ExperimentTarget::Exp2],
        "exp3a" => vec![ExperimentTarget::Exp3a],
        "exp3c" => vec![ExperimentTarget::Exp3c],
        "exp4" => vec![ExperimentTarget::Exp4],
        "exp3b" => {
            if !allow_bsod_exp3b {
                return Err(
                    "REFUSED: `exp3b` (DISK_ATTRIBUTE_OFFLINE raw write probe) reproduced \
                     BugCheck 0x0000000A on Windows 11. Pass `--i-know-this-may-bsod` explicitly to run it."
                        .to_string(),
                );
            }
            vec![ExperimentTarget::Exp3b]
        }
        _ => unreachable!(),
    };

    Ok(RunPlan {
        targets,
        keep_on_fail,
    })
}

fn generate_run_id() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("run_{secs}_{}", std::process::id())
}

fn parse_worker_args(args: &[String]) -> Result<WorkerShiftArgs, String> {
    let mut disk_path = None;
    let mut expected_size = None;
    let mut src_offset = None;
    let mut length = None;
    let mut shift_delta = None;
    let mut batch_size = None;
    let mut sector_size = None;
    let mut journal_path = None;
    let mut pause_after_percent = None;
    let mut ready_signal_path = None;

    let mut i = 0;
    while i < args.len() {
        let key = args[i].as_str();
        let val = args
            .get(i + 1)
            .ok_or_else(|| format!("missing value for {key}"))?;
        match key {
            "--disk" => disk_path = Some(val.clone()),
            "--expected-size" => {
                expected_size = Some(val.parse::<u64>().map_err(|e| e.to_string())?)
            }
            "--src-offset" => src_offset = Some(val.parse::<u64>().map_err(|e| e.to_string())?),
            "--length" => length = Some(val.parse::<u64>().map_err(|e| e.to_string())?),
            "--shift-delta" => shift_delta = Some(val.parse::<u64>().map_err(|e| e.to_string())?),
            "--batch-size" => batch_size = Some(val.parse::<usize>().map_err(|e| e.to_string())?),
            "--sector-size" => sector_size = Some(val.parse::<u32>().map_err(|e| e.to_string())?),
            "--journal" => journal_path = Some(PathBuf::from(val)),
            "--pause-after-percent" => {
                pause_after_percent = Some(val.parse::<u32>().map_err(|e| e.to_string())?)
            }
            "--ready-signal" => ready_signal_path = Some(PathBuf::from(val)),
            other => return Err(format!("unknown worker flag: {other}")),
        }
        i += 2;
    }

    Ok(WorkerShiftArgs {
        disk_path: disk_path.ok_or("missing --disk")?,
        expected_size: expected_size.ok_or("missing --expected-size")?,
        src_offset: src_offset.ok_or("missing --src-offset")?,
        length: length.ok_or("missing --length")?,
        shift_delta: shift_delta.ok_or("missing --shift-delta")?,
        batch_size: batch_size.ok_or("missing --batch-size")?,
        sector_size: sector_size.ok_or("missing --sector-size")?,
        journal_path: journal_path.ok_or("missing --journal")?,
        pause_after_percent: pause_after_percent.ok_or("missing --pause-after-percent")?,
        ready_signal_path: ready_signal_path.ok_or("missing --ready-signal")?,
    })
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        print_usage();
        return ExitCode::from(2);
    }

    // Internal worker mode for EXP-4 real TerminateProcess crash injection
    if args[0] == "--worker-shift" {
        match parse_worker_args(&args[1..]) {
            Ok(wargs) => match run_worker_shift(&wargs) {
                Ok(()) => return ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("[worker-shift] ERROR: {e}");
                    return ExitCode::from(1);
                }
            },
            Err(msg) => {
                eprintln!("[worker-shift] ARG ERROR: {msg}");
                return ExitCode::from(2);
            }
        }
    }

    match args[0].as_str() {
        "cleanup" => match cleanup_sandbox() {
            Ok(count) => {
                println!("Cleaned {count} item(s) under {SANDBOX_ROOT}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("Cleanup failed: {e}");
                ExitCode::from(1)
            }
        },
        "run" => {
            let plan = match parse_run_args(&args[1..]) {
                Ok(p) => p,
                Err(msg) => {
                    eprintln!("{msg}");
                    print_usage();
                    return ExitCode::from(2);
                }
            };

            let run_id = generate_run_id();
            let run_dir = match prepare_run_dir(&run_id) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("Failed to prepare sandbox directory: {e}");
                    return ExitCode::from(1);
                }
            };

            if let Err(e) = trace::init_in_run_dir(&run_dir) {
                eprintln!("Failed to initialize trace.log: {e}");
                return ExitCode::from(1);
            }

            let win_ver = get_windows_version();
            trace::log(&format!(
                "RUN_START run_id={run_id} os=\"{}\" targets={:?}",
                win_ver.display, plan.targets
            ));
            let mut report = LabReport::new(
                run_id.clone(),
                run_dir.to_string_lossy().into_owned(),
                win_ver,
            );

            for target in &plan.targets {
                match target {
                    ExperimentTarget::Exp1 => {
                        exp1::run_exp1(&run_dir, plan.keep_on_fail, &mut report)
                    }
                    ExperimentTarget::Exp2 => {
                        exp2::run_exp2(&run_dir, plan.keep_on_fail, &mut report)
                    }
                    ExperimentTarget::Exp3a => {
                        exp3::run_exp3a(&run_dir, plan.keep_on_fail, &mut report)
                    }
                    ExperimentTarget::Exp3b => {
                        exp3::run_exp3b(&run_dir, plan.keep_on_fail, &mut report)
                    }
                    ExperimentTarget::Exp3c => {
                        exp3::run_exp3c(&run_dir, plan.keep_on_fail, &mut report)
                    }
                    ExperimentTarget::Exp4 => {
                        exp4::run_exp4(&run_dir, plan.keep_on_fail, &mut report)
                    }
                }
            }

            trace::log("RUN_FINISH");
            println!("\n{}", report.render_console_table());
            match report.write_to_run_dir(&run_dir) {
                Ok((md, json)) => {
                    let trace_str = trace::trace_path()
                        .map(|p| p.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    println!("Reports written:\n  - {md}\n  - {json}\n  - {trace_str}");
                }
                Err(e) => {
                    eprintln!("Failed to write report files: {e}");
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
            eprintln!("Unknown subcommand: {other}");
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
    fn run_all_excludes_exp3b() {
        let plan = parse_run_args(&s(&["all"])).unwrap();
        assert_eq!(
            plan.targets,
            vec![
                ExperimentTarget::Exp1,
                ExperimentTarget::Exp2,
                ExperimentTarget::Exp3a,
                ExperimentTarget::Exp3c,
                ExperimentTarget::Exp4,
            ]
        );
        assert!(!plan.targets.contains(&ExperimentTarget::Exp3b));
    }

    #[test]
    fn exp3_split_and_exp3b_requires_bsod_opt_in() {
        assert!(parse_run_args(&s(&["exp3"])).is_err());
        assert!(parse_run_args(&s(&["exp3b"])).is_err());

        let p3a = parse_run_args(&s(&["exp3a", "--keep-on-fail"])).unwrap();
        assert_eq!(p3a.targets, vec![ExperimentTarget::Exp3a]);
        assert!(p3a.keep_on_fail);

        let p3c = parse_run_args(&s(&["exp3c"])).unwrap();
        assert_eq!(p3c.targets, vec![ExperimentTarget::Exp3c]);

        let p3b = parse_run_args(&s(&["exp3b", "--i-know-this-may-bsod"])).unwrap();
        assert_eq!(p3b.targets, vec![ExperimentTarget::Exp3b]);
    }
}
