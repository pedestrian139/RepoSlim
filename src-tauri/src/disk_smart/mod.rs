pub mod mbr2gpt_audit;
pub mod parser;
pub mod partition;
pub mod shrink_inspector;
pub mod surface_scan;
#[cfg(windows)]
pub(crate) mod win_ioctl;

use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use parser::{AtaSmartData, DiskHealthStatus, DiskProtocol, NvmeSmartData};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskSmartEntry {
    pub id: String,
    pub device_path: String,
    pub physical_index: u32,
    pub model: String,
    pub serial_number: Option<String>,
    pub firmware_version: Option<String>,
    pub bus_type: String,
    pub protocol: DiskProtocol,
    pub capacity_bytes: u64,
    pub drive_letters: Vec<String>,
    pub status: DiskHealthStatus,
    pub health_percent: Option<u8>,
    pub temperature_celsius: Option<i32>,
    pub power_on_hours: Option<u64>,
    pub power_cycles: Option<u64>,
    pub total_bytes_read: Option<u64>,
    pub total_bytes_written: Option<u64>,
    pub media_errors: Option<u64>,
    pub unsafe_shutdowns: Option<u64>,
    pub bad_sectors: Option<u64>,
    pub warnings: Vec<String>,
    pub status_note: Option<String>,
    pub nvme_data: Option<NvmeSmartData>,
    pub ata_data: Option<AtaSmartData>,
    pub partition_layout: partition::DiskPartitionLayout,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskSmartReport {
    pub supported: bool,
    pub disks: Vec<DiskSmartEntry>,
    pub requires_elevation_hint: bool,
    pub scanned_at_ms: u64,
}

pub fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[tauri::command]
pub async fn scan_disk_smart_health() -> Result<DiskSmartReport, String> {
    #[cfg(windows)]
    {
        tauri::async_runtime::spawn_blocking(win_ioctl::scan_physical_disks_smart)
            .await
            .map_err(|e| format!("硬盘 S.M.A.R.T. 体检任务异常终止: {e}"))
    }
    #[cfg(not(windows))]
    {
        Ok(DiskSmartReport {
            supported: false,
            disks: Vec::new(),
            requires_elevation_hint: false,
            scanned_at_ms: current_unix_ms(),
        })
    }
}
