//! Pure cross-platform, read-only lost-partition search engine and live directory previewer.

pub mod backup_gpt;
pub mod live_browser;
pub mod scanner;
pub mod types;

#[cfg(test)]
mod tests;

pub use backup_gpt::{detect_ldm_privhead_in_tail, probe_backup_gpt_and_ldm};
pub use live_browser::browse_candidate_directory;
pub use scanner::{compute_exfat_boot_checksum, compute_unallocated_gaps, search_lost_partitions};
pub use types::{
    BackupGptEntryMeta, BackupGptProbeResult, ByteRange, CandidateConfidence, CandidateFsKind,
    DiskSearchGeometry, LiveDirEntry, LiveDirListing, PartSearchError, PartSearchProgress,
    PartSearchResult, PartitionCandidate, SearchMode, WritebackEligibility,
};
