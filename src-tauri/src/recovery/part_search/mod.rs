//! Pure cross-platform, read-only lost-partition search engine and live directory previewer.

pub mod backup_gpt;
pub mod commands;
pub mod live_browser;
pub mod scanner;
pub mod session;
pub mod types;

#[cfg(test)]
mod tests;

pub use backup_gpt::{detect_ldm_privhead_in_tail, probe_backup_gpt_and_ldm};
pub use commands::{
    recovery_part_search_browse_dir, recovery_part_search_cancel,
    recovery_part_search_export_files, recovery_part_search_scan, LiveExportItemReceipt,
    LiveExportRequest, PartSearchExportProgressEvent, PartSearchExportResult,
    PartSearchProgressEvent, PartSearchScanResponse, PART_SEARCH_EXPORT_PROGRESS_EVENT,
    PART_SEARCH_PROGRESS_EVENT,
};
pub use live_browser::{
    browse_candidate_directory, stream_candidate_file_to_writer, LiveFileReadReport,
    LiveFileReadTarget,
};
pub use scanner::{compute_exfat_boot_checksum, compute_unallocated_gaps, search_lost_partitions};
pub use session::{ActiveTaskGuard, PartSearchSessionEntry, PartSearchSessionManager};
pub use types::{
    BackupGptEntryMeta, BackupGptProbeResult, ByteRange, CandidateConfidence, CandidateFsKind,
    DiskSearchGeometry, LiveDirEntry, LiveDirListing, PartSearchError, PartSearchProgress,
    PartSearchResult, PartitionCandidate, SearchMode, WritebackEligibility,
};

/// Pure cross-platform glue converting worker physical-disk metadata into [`DiskSearchGeometry`].
pub fn disk_search_geometry_from_meta(
    meta: &crate::recovery::worker_protocol::PhysicalDiskOpenMeta,
) -> DiskSearchGeometry {
    meta.to_search_geometry()
}
