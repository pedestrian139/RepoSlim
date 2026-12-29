//! Durable append-only JSONL Checkpoint Journal for crash-safe partition shifting.
//!
//! Each committed batch is persisted as a single JSON line followed by `FlushFileBuffers`
//! (Barrier 2) so a mid-write `TerminateProcess` or power loss leaves all prior committed
//! lines intact while any torn trailing line is cleanly discarded on recovery.

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::os::windows::io::AsRawHandle;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::vhdx::assert_in_sandbox;
use crate::win32::{flush_handle, Win32Error, HANDLE};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalRecord {
    pub batch_index: usize,
    pub total_batches: usize,
    pub src_offset: u64,
    pub dest_offset: u64,
    pub length: usize,
    pub sha256: String,
    pub state: String, // "COMMITTED"
}

pub struct CheckpointJournal {
    file: File,
}

impl CheckpointJournal {
    /// Open or create a journal inside the sandbox directory.
    pub fn open_append(path: &Path) -> Result<Self, Win32Error> {
        assert_in_sandbox(path);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| Win32Error::custom("create_dir_all(journal)", e.to_string()))?;
        }
        let file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| Win32Error::custom("open(journal)", e.to_string()))?;
        Ok(Self { file })
    }

    /// Serialize record as a single JSON line and execute `FlushFileBuffers` (Barrier 2).
    pub fn append_committed(&mut self, record: &JournalRecord) -> Result<(), Win32Error> {
        let mut line = serde_json::to_string(record)
            .map_err(|e| Win32Error::custom("serialize(JournalRecord)", e.to_string()))?;
        line.push('\n');
        self.file
            .write_all(line.as_bytes())
            .map_err(|e| Win32Error::custom("write(journal)", e.to_string()))?;
        self.file
            .flush()
            .map_err(|e| Win32Error::custom("flush(journal)", e.to_string()))?;
        let raw_h = self.file.as_raw_handle() as HANDLE;
        flush_handle(raw_h)?;
        Ok(())
    }
}

/// Read all valid `COMMITTED` records from a journal file, ignoring any torn trailing line
/// caused by an abrupt process kill (`TerminateProcess`) or power cut.
pub fn load_committed_records(path: &Path) -> Result<Vec<JournalRecord>, String> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let file = File::open(path).map_err(|e| format!("open journal {}: {e}", path.display()))?;
    let reader = BufReader::new(file);
    let mut records = Vec::new();
    for line_res in reader.lines() {
        let Ok(line) = line_res else {
            break; // Torn UTF-8 line at EOF
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match serde_json::from_str::<JournalRecord>(trimmed) {
            Ok(rec) if rec.state == "COMMITTED" => records.push(rec),
            Ok(_) => {}
            Err(_) => {
                // Partial/torn line at tail from hard kill; stop parsing further.
                break;
            }
        }
    }
    Ok(records)
}

pub fn load_last_committed(path: &Path) -> Result<Option<JournalRecord>, String> {
    let recs = load_committed_records(path)?;
    Ok(recs.into_iter().max_by_key(|r| r.batch_index))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journal_serialization_and_torn_tail_recovery() {
        let tmp = std::env::temp_dir().join(format!(
            "diskops_lab_journal_test_{}.jsonl",
            std::process::id()
        ));
        let rec0 = JournalRecord {
            batch_index: 0,
            total_batches: 4,
            src_offset: 3072,
            dest_offset: 4096,
            length: 1024,
            sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            state: "COMMITTED".to_string(),
        };
        let rec1 = JournalRecord {
            batch_index: 1,
            total_batches: 4,
            src_offset: 2048,
            dest_offset: 3072,
            length: 1024,
            sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            state: "COMMITTED".to_string(),
        };
        {
            let mut f = File::create(&tmp).unwrap();
            writeln!(f, "{}", serde_json::to_string(&rec0).unwrap()).unwrap();
            writeln!(f, "{}", serde_json::to_string(&rec1).unwrap()).unwrap();
            // Simulate power-loss torn JSON line on batch 2
            write!(f, "{{\"batch_index\":2,\"total_bat").unwrap();
        }

        let last = load_last_committed(&tmp).unwrap().unwrap();
        assert_eq!(last, rec1);

        let all = load_committed_records(&tmp).unwrap();
        assert_eq!(all.len(), 2);

        let _ = fs::remove_file(&tmp);
    }
}
