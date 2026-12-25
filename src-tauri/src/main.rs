// Prevents additional console window on Windows in release, DO NOT REMOVE!!
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    let mut args = std::env::args_os().skip(1);
    if let Some(first) = args.next() {
        if first == reposlim_lib::migrator::elevated::ELEVATED_WORKER_ARG {
            let exit_code = match args.next() {
                Some(job_path) => reposlim_lib::migrator::elevated::run_worker_from_cli(
                    std::path::Path::new(&job_path),
                ),
                None => 2,
            };
            std::process::exit(exit_code);
        }
        if first == reposlim_lib::recovery::elevated_worker::RECOVERY_WORKER_ARG {
            let worker_args: Vec<std::ffi::OsString> = args.collect();
            let exit_code =
                reposlim_lib::recovery::elevated_worker::run_worker_from_cli(&worker_args);
            std::process::exit(exit_code);
        }
    }

    reposlim_lib::run()
}
