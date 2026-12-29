//! Crash-safe synchronous trace logger (`trace.log`) strictly inside the Stage 3B verifier sandbox.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::vhdx::assert_in_sandbox;

struct TraceState {
    file: File,
    path: PathBuf,
}

static TRACE_LOGGER: OnceLock<Mutex<Option<TraceState>>> = OnceLock::new();

fn state_lock() -> &'static Mutex<Option<TraceState>> {
    TRACE_LOGGER.get_or_init(|| Mutex::new(None))
}

pub fn init_in_run_dir(run_dir: &Path) -> Result<PathBuf, String> {
    let path = run_dir.join("trace.log");
    assert_in_sandbox(&path);
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| format!("open(trace.log): {e}"))?;
    if let Ok(mut guard) = state_lock().lock() {
        *guard = Some(TraceState {
            file,
            path: path.clone(),
        });
    }
    log(&format!("TRACE_INIT path={}", path.display()));
    Ok(path)
}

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
