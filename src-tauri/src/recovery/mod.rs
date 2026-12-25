//! Pure cross-platform read-only data recovery core engine and export safety policies.
//!
//! Contains zero Win32 write/lock IOCTLs and compiles cleanly on Windows and macOS.

pub mod export_policy;
pub mod ntfs;
pub mod reader;

#[cfg(test)]
mod test_fixtures;
