//! Physically isolated One-Shot disk operations engine for `reposlim-diskops.exe`.
//!
//! Security invariants:
//! - Strictly isolated from `reposlim_lib` (main Tauri app crate).
//! - NEVER invokes `IOCTL_DISK_SET_DISK_ATTRIBUTES(DISK_ATTRIBUTE_OFFLINE)` (proven to trigger
//!   Win11 `0x0000000A` BSOD in Stage 0); uses online full-volume `FSCTL_LOCK_VOLUME` ->
//!   `FlushFileBuffers` -> `FSCTL_DISMOUNT_VOLUME` -> write -> `FlushFileBuffers(hDisk)` ->
//!   unlock -> `IOCTL_DISK_UPDATE_PROPERTIES` instead.
//! - All core preflight, snapshot, restore, and rollback logic runs over pure Rust traits
//!   (`BlockDevice`, `VolumeLocker`, `RollbackPathResolver`) and is 100% unit-tested on
//!   in-memory `Cursor<Vec<u8>>` disk images and `TempDir` files.

pub mod block_device;
pub mod clone_codec;
pub mod clone_ops;
pub mod convert_codec;
pub mod convert_ops;
pub mod crud_codec;
pub mod crud_ops;
pub mod guards;
pub mod rebuild_codec;
pub mod rebuild_ops;
pub mod resize_ops;
pub mod shift_ops;
pub mod snapshot_ops;
pub mod win_vss;
pub mod win_os_repair;

#[cfg(windows)]
pub mod win_backend;
pub mod win_clone_io;

/// Returns physical disk numbers sorted in strict ascending order with duplicates removed,
/// enforcing a canonical lock-acquisition order to prevent AB-BA deadlocks in multi-disk ops.
pub fn canonicalize_lock_disk_numbers(disks: &[u32]) -> Vec<u32> {
    let mut sorted = disks.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    sorted
}
