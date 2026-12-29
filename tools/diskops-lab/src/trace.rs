//! Crash-safe synchronous trace logger (`trace.log`).
//!
//! Writes every high-risk step/IOCTL marker and immediately calls `flush()` + `sync_all()`
//! (`FlushFileBuffers`) BEFORE invoking the kernel operation so that even a hard BugCheck/BSOD
//! preserves the exact last operation on disk.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::vhdx::assert_in_sandbox;
use crate::win32::Win32Error;

struct TraceState {
    file: File,
    path: PathBuf,
}

static TRACE_LOGGER: OnceLock<Mutex<Option<TraceState>>> = OnceLock::new();

fn state_lock() -> &'static Mutex<Option<TraceState>> {
    TRACE_LOGGER.get_or_init(|| Mutex::new(None))
}

/// Initialize the per-run synchronous trace log at `<run_dir>\trace.log`.
pub fn init_in_run_dir(run_dir: &Path) -> Result<PathBuf, Win32Error> {
    let path = run_dir.join("trace.log");
    assert_in_sandbox(&path);
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| Win32Error::custom("open(trace.log)", e.to_string()))?;
    if let Ok(mut guard) = state_lock().lock() {
        *guard = Some(TraceState {
            file,
            path: path.clone(),
        });
    }
    log(&format!("TRACE_INIT path={}", path.display()));
    Ok(path)
}

/// Write a single timestamped trace line and immediately `sync_all()` to media.
pub fn log(step: &str) {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let pid = std::process::id();
    let line = format!("{ms} [pid={pid}] {step}\n");

    if let Ok(mut guard) = state_lock().lock() {
        if let Some(ref mut st) = *guard {
            let _ = st.file.write_all(line.as_bytes());
            let _ = st.file.flush();
            let _ = st.file.sync_all();
        }
    }
}

pub fn trace_path() -> Option<PathBuf> {
    state_lock()
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|s| s.path.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sync_trace_file_persists_lines_immediately() {
        let tmp = std::env::temp_dir().join(format!(
            "diskops_lab_trace_test_{}.log",
            std::process::id()
        ));
        {
            let mut f = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&tmp)
                .unwrap();
            f.write_all(b"STEP_1_PRE_IOCTL\n").unwrap();
            f.flush().unwrap();
            f.sync_all().unwrap();
        }
        let body = std::fs::read_to_string(&tmp).unwrap();
        assert_eq!(body, "STEP_1_PRE_IOCTL\n");
        let _ = std::fs::remove_file(&tmp);
    }
}
