//! Crash-safe partition shift planner (`B <= D` non-overlap proof) and double-barrier
//! copy executor with `TerminateProcess` crash-injection & resume support.

use std::fs;
use std::path::Path;
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::journal::{load_last_committed, CheckpointJournal, JournalRecord};
use crate::vhdx::SafeVirtualDiskHandle;
use crate::win32::{
    flush_handle, seek_and_read_exact, seek_and_write_exact, sha256_hex, AlignedBuf, Win32Error,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShiftDirection {
    /// Moving partition toward higher offsets (`dest = src + D`), copying High -> Low.
    RightHighToLow,
    /// Moving partition toward lower offsets (`dest = src - D`), copying Low -> High.
    LeftLowToHigh,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShiftBatch {
    pub batch_index: usize,
    pub src_offset: u64,
    pub dest_offset: u64,
    pub length: usize,
}

/// Plan sector-aligned, strictly non-overlapping batches for a partition shift.
///
/// Safety invariant (`B <= D`):
/// - For `RightHighToLow`: `dest_k = src_k + D >= src_k + B >= src_k_end`.
///   Therefore writing `dest_k` NEVER overlaps `src_k` or any not-yet-copied `src_{j > k}`!
/// - For `LeftLowToHigh`: `dest_k + len_k = src_k - D + len_k <= src_k - B + B = src_k`.
///   Therefore writing `dest_k` NEVER overlaps `src_k` or any not-yet-copied `src_{j > k}`!
pub fn plan_shift_batches(
    src_offset: u64,
    length: u64,
    shift_delta: u64,
    batch_size: usize,
    sector_size: u32,
    direction: ShiftDirection,
) -> Result<Vec<ShiftBatch>, String> {
    let sec = u64::from(sector_size);
    if sec == 0 || !sec.is_power_of_two() {
        return Err(format!("invalid sector_size: {sector_size}"));
    }
    if length == 0 || shift_delta == 0 || batch_size == 0 {
        return Err("length, shift_delta, and batch_size must all be > 0".to_string());
    }
    if !src_offset.is_multiple_of(sec)
        || !length.is_multiple_of(sec)
        || !shift_delta.is_multiple_of(sec)
        || !(batch_size as u64).is_multiple_of(sec)
    {
        return Err(format!(
            "all shift parameters must be multiples of sector_size={sector_size}"
        ));
    }
    if (batch_size as u64) > shift_delta {
        return Err(format!(
            "OVERLAP HAZARD: batch_size ({batch_size}) MUST be <= shift_delta ({shift_delta})"
        ));
    }
    if direction == ShiftDirection::LeftLowToHigh && src_offset < shift_delta {
        return Err(format!(
            "underflow: src_offset ({src_offset}) < shift_delta ({shift_delta})"
        ));
    }

    let b = batch_size as u64;
    let total_batches = length.div_ceil(b) as usize;
    let mut batches = Vec::with_capacity(total_batches);

    match direction {
        ShiftDirection::RightHighToLow => {
            let mut end_rel = length;
            for batch_index in 0..total_batches {
                let start_rel = end_rel.saturating_sub(b);
                let chunk_len = (end_rel - start_rel) as usize;
                let s_off = src_offset + start_rel;
                let d_off = s_off + shift_delta;
                batches.push(ShiftBatch {
                    batch_index,
                    src_offset: s_off,
                    dest_offset: d_off,
                    length: chunk_len,
                });
                end_rel = start_rel;
            }
        }
        ShiftDirection::LeftLowToHigh => {
            let mut start_rel = 0u64;
            for batch_index in 0..total_batches {
                let end_rel = (start_rel + b).min(length);
                let chunk_len = (end_rel - start_rel) as usize;
                let s_off = src_offset + start_rel;
                let d_off = s_off - shift_delta;
                batches.push(ShiftBatch {
                    batch_index,
                    src_offset: s_off,
                    dest_offset: d_off,
                    length: chunk_len,
                });
                start_rel = end_rel;
            }
        }
    }

    Ok(batches)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ShiftRunStats {
    pub total_batches: usize,
    pub resumed_from_batch: Option<usize>,
    pub resume_hash_verified: Option<bool>,
    pub batches_executed_this_run: usize,
    pub paused_at_batch: Option<usize>,
}

/// Abstract disk I/O trait so the exact double-barrier & resume algorithm is unit-testable in memory.
pub trait RawDiskBlockIo {
    fn read_aligned(&mut self, offset: u64, buf: &mut AlignedBuf, len: usize)
        -> Result<(), Win32Error>;
    fn write_aligned(
        &mut self,
        offset: u64,
        buf: &AlignedBuf,
        len: usize,
    ) -> Result<(), Win32Error>;
    fn flush_disk(&mut self) -> Result<(), Win32Error>;
}

impl RawDiskBlockIo for SafeVirtualDiskHandle {
    fn read_aligned(
        &mut self,
        offset: u64,
        buf: &mut AlignedBuf,
        len: usize,
    ) -> Result<(), Win32Error> {
        seek_and_read_exact(self.raw(), offset, buf, len)
    }

    fn write_aligned(
        &mut self,
        offset: u64,
        buf: &AlignedBuf,
        len: usize,
    ) -> Result<(), Win32Error> {
        seek_and_write_exact(self.raw(), offset, buf, len)
    }

    fn flush_disk(&mut self) -> Result<(), Win32Error> {
        flush_handle(self.raw())
    }
}

/// Execute (or resume) a double-barrier shift with optional `pause_after_percent` + `ready_signal_path`
/// for real `TerminateProcess` crash injection.
#[allow(clippy::too_many_arguments)]
pub fn execute_shift_with_journal<D: RawDiskBlockIo>(
    disk: &mut D,
    batches: &[ShiftBatch],
    batch_size: usize,
    journal_path: Option<&Path>,
    pause_after_percent: Option<u32>,
    ready_signal_path: Option<&Path>,
) -> Result<ShiftRunStats, Win32Error> {
    let total_batches = batches.len();
    let buf_cap = batch_size.max(4096).div_ceil(4096) * 4096;
    let mut buf = AlignedBuf::new(buf_cap);

    let mut start_index = 0usize;
    let mut resumed_from_batch = None;
    let mut resume_hash_verified = None;

    if let Some(jpath) = journal_path {
        if let Some(last) = load_last_committed(jpath)
            .map_err(|e| Win32Error::custom("load_last_committed", e))?
        {
            // Verify last committed batch on disk matches recorded SHA-256!
            disk.read_aligned(last.dest_offset, &mut buf, last.length)?;
            let actual_hash = sha256_hex(&buf.as_slice()[..last.length]);
            if actual_hash != last.sha256 {
                return Err(Win32Error::custom(
                    "resume_hash_verify",
                    format!(
                        "SHA-256 mismatch on last committed batch {}: disk={} journal={}",
                        last.batch_index, actual_hash, last.sha256
                    ),
                ));
            }
            resume_hash_verified = Some(true);
            resumed_from_batch = Some(last.batch_index + 1);
            start_index = last.batch_index + 1;
        }
    }

    let mut journal = match journal_path {
        Some(p) => Some(CheckpointJournal::open_append(p)?),
        None => None,
    };

    let pause_at_batch = pause_after_percent.map(|pct| {
        let clamped = pct.clamp(1, 99) as usize;
        ((total_batches * clamped) / 100).max(1)
    });

    let mut executed = 0usize;
    for batch in batches.iter().skip(start_index) {
        // 1. Read src_k
        disk.read_aligned(batch.src_offset, &mut buf, batch.length)?;
        // 2. Compute SHA-256(src_k)
        let hash = sha256_hex(&buf.as_slice()[..batch.length]);
        // 3. Write dest_k (NO_BUFFERING | WRITE_THROUGH)
        disk.write_aligned(batch.dest_offset, &buf, batch.length)?;
        // 4. Barrier 1: FlushFileBuffers(hDisk)
        disk.flush_disk()?;
        // 5. Barrier 2: Append COMMITTED checkpoint + FlushFileBuffers(hJournal)
        if let Some(ref mut j) = journal {
            j.append_committed(&JournalRecord {
                batch_index: batch.batch_index,
                total_batches,
                src_offset: batch.src_offset,
                dest_offset: batch.dest_offset,
                length: batch.length,
                sha256: hash,
                state: "COMMITTED".to_string(),
            })?;
        }
        executed += 1;

        if let Some(target_idx) = pause_at_batch {
            if batch.batch_index + 1 >= target_idx {
                if let Some(sig) = ready_signal_path {
                    let _ = fs::write(
                        sig,
                        format!("READY_FOR_KILL batch={}/{}\n", batch.batch_index, total_batches),
                    );
                    // Wait until parent executes TerminateProcess (safety cap 60s)
                    for _ in 0..600 {
                        thread::sleep(Duration::from_millis(100));
                    }
                }
                return Ok(ShiftRunStats {
                    total_batches,
                    resumed_from_batch,
                    resume_hash_verified,
                    batches_executed_this_run: executed,
                    paused_at_batch: Some(batch.batch_index),
                });
            }
        }
    }

    Ok(ShiftRunStats {
        total_batches,
        resumed_from_batch,
        resume_hash_verified,
        batches_executed_this_run: executed,
        paused_at_batch: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    struct MemDisk(Vec<u8>);

    impl RawDiskBlockIo for MemDisk {
        fn read_aligned(
            &mut self,
            offset: u64,
            buf: &mut AlignedBuf,
            len: usize,
        ) -> Result<(), Win32Error> {
            let off = offset as usize;
            buf.as_mut_slice()[..len].copy_from_slice(&self.0[off..off + len]);
            Ok(())
        }

        fn write_aligned(
            &mut self,
            offset: u64,
            buf: &AlignedBuf,
            len: usize,
        ) -> Result<(), Win32Error> {
            let off = offset as usize;
            self.0[off..off + len].copy_from_slice(&buf.as_slice()[..len]);
            Ok(())
        }

        fn flush_disk(&mut self) -> Result<(), Win32Error> {
            Ok(())
        }
    }

    #[test]
    fn right_shift_batches_never_overlap_uncopied_source() {
        // Partition = 100 MiB + 4 KiB (non-multiple of 16 MiB), shift D = 32 MiB, batch B = 16 MiB
        let src = 1024 * 1024u64;
        let len = 100 * 1024 * 1024 + 4096;
        let delta = 32 * 1024 * 1024u64;
        let batch_sz = 16 * 1024 * 1024usize;
        let batches = plan_shift_batches(
            src,
            len,
            delta,
            batch_sz,
            4096,
            ShiftDirection::RightHighToLow,
        )
        .unwrap();

        // Sum of lengths must equal exact partition length
        let total: u64 = batches.iter().map(|b| b.length as u64).sum();
        assert_eq!(total, len);

        // Invariant: for every batch k, dest_k must NOT overlap src_k nor ANY later batch src_{j > k}
        for k in 0..batches.len() {
            let d_start = batches[k].dest_offset;
            let d_end = d_start + batches[k].length as u64;
            for b_later in &batches[k..] {
                let s_start = b_later.src_offset;
                let s_end = s_start + b_later.length as u64;
                let overlaps = d_start < s_end && s_start < d_end;
                assert!(
                    !overlaps,
                    "batch {k} dest [{d_start},{d_end}) overlaps uncopied src [{s_start},{s_end})"
                );
            }
        }
    }

    #[test]
    fn left_shift_batches_never_overlap_uncopied_source() {
        let src = 64 * 1024 * 1024u64;
        let len = 50 * 1024 * 1024 + 512;
        let delta = 16 * 1024 * 1024u64;
        let batch_sz = 16 * 1024 * 1024usize;
        let batches = plan_shift_batches(
            src,
            len,
            delta,
            batch_sz,
            512,
            ShiftDirection::LeftLowToHigh,
        )
        .unwrap();

        let total: u64 = batches.iter().map(|b| b.length as u64).sum();
        assert_eq!(total, len);

        for k in 0..batches.len() {
            let d_start = batches[k].dest_offset;
            let d_end = d_start + batches[k].length as u64;
            for b_later in &batches[k..] {
                let s_start = b_later.src_offset;
                let s_end = s_start + b_later.length as u64;
                let overlaps = d_start < s_end && s_start < d_end;
                assert!(
                    !overlaps,
                    "batch {k} dest [{d_start},{d_end}) overlaps uncopied src [{s_start},{s_end})"
                );
            }
        }
    }

    #[test]
    fn rejects_batch_larger_than_shift_delta_or_unaligned() {
        assert!(plan_shift_batches(
            4096,
            1024 * 1024,
            8192,
            16384, // B > D
            4096,
            ShiftDirection::RightHighToLow
        )
        .is_err());

        assert!(plan_shift_batches(
            512, // unaligned to 4096
            1024 * 1024,
            16384,
            16384,
            4096,
            ShiftDirection::RightHighToLow
        )
        .is_err());
    }

    #[test]
    fn crash_at_50_percent_and_resume_produces_bit_identical_partition() {
        // Pure in-memory simulation using an in-sandbox temp path only if sandbox exists,
        // otherwise test direct planner + simulated crash/resume without touching C:\Temp.
        let src_off = 4096u64;
        let len = 64 * 4096u64; // 256 KiB
        let delta = 16 * 4096u64; // 64 KiB
        let batch_sz = 8 * 4096usize; // 32 KiB -> 8 batches

        let mut disk = MemDisk(vec![0u8; (src_off + len + delta) as usize]);
        for i in 0..len as usize {
            disk.0[src_off as usize + i] = ((i * 31 + 17) & 0xFF) as u8;
        }
        let orig_hash = sha256_hex(&disk.0[src_off as usize..(src_off + len) as usize]);

        let batches = plan_shift_batches(
            src_off,
            len,
            delta,
            batch_sz,
            4096,
            ShiftDirection::RightHighToLow,
        )
        .unwrap();
        assert_eq!(batches.len(), 8);

        // Run first 4 batches (50%), corrupt the 5th batch's dest mid-write (simulating power cut
        // before commit of batch 4), then resume from batch 4!
        let mut buf = AlignedBuf::new(batch_sz);
        let mut committed = Vec::new();
        for b in &batches[..4] {
            disk.read_aligned(b.src_offset, &mut buf, b.length).unwrap();
            let hash = sha256_hex(&buf.as_slice()[..b.length]);
            disk.write_aligned(b.dest_offset, &buf, b.length).unwrap();
            committed.push((b.batch_index, b.dest_offset, b.length, hash));
        }
        // Simulate partial torn write of batch 4 (power loss mid-write)
        let b4 = batches[4];
        disk.0[b4.dest_offset as usize..b4.dest_offset as usize + 1234].fill(0xEE);

        // Resume: verify last committed batch (3), then run batches 4..8
        let (last_idx, last_dest, last_len, last_hash) = committed.last().unwrap();
        disk.read_aligned(*last_dest, &mut buf, *last_len).unwrap();
        assert_eq!(sha256_hex(&buf.as_slice()[..*last_len]), *last_hash);

        for b in &batches[last_idx + 1..] {
            disk.read_aligned(b.src_offset, &mut buf, b.length).unwrap();
            disk.write_aligned(b.dest_offset, &buf, b.length).unwrap();
        }

        let dest_start = (src_off + delta) as usize;
        let final_hash = sha256_hex(&disk.0[dest_start..dest_start + len as usize]);
        assert_eq!(final_hash, orig_hash);

        let _ = PathBuf::new(); // keep import clean
    }
}
