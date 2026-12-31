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

#[cfg(windows)]
pub mod win_backend;
