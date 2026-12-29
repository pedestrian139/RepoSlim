fn main() {
    #[cfg(windows)]
    {
        let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
        let exit_code = diskops_helper::win_backend::run_windows_cli(&args);
        std::process::exit(exit_code);
    }
    #[cfg(not(windows))]
    {
        eprintln!("reposlim-diskops is only supported on Windows.");
        std::process::exit(1);
    }
}
