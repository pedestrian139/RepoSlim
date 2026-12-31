//! Strictly read-only Win11 / Microsoft `mbr2gpt` system disk compliance auditor.
//!
//! Validates a physical disk against Microsoft's official `mbr2gpt` conversion rules without
//! performing any disk write, lock, shrink, or mutation:
//! - Partition table style is MBR (not already GPT, not RAW/Unknown)
//! - Primary partition count <= 3
//! - No extended (`0x05` / `0x0F` / `0x85`) or logical partitions
//! - No Hybrid MBR (LBA 0 `0xEE` + extra non-zero slot + valid `EFI PART`)
//! - No LDM dynamic disk (`0x42` / GPT LDM GUIDs)
//! - Disk is online, writable (not read-only), not Storage Spaces, and has no spanned volumes
//! - Exact sector-size-aware GPT headroom:
//!   - Front: `>= 16 KiB + 2 * logical_sector_size` (17,408 B on 512e; 24,576 B on 4Kn)
//!   - Tail:  `>= 16 KiB + 1 * logical_sector_size` (16,896 B on 512e; 20,480 B on 4Kn)
//! - ESP space feasibility (`>= 100 MiB` on 512e; `>= 260 MiB` on 4Kn) via unallocated space or
//!   existing NTFS partition free space
//! - BitLocker unlocked (`-FVE-FS-` under active NTFS) & locked risk checks
//! - Filesystem dirty bit check

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::disk_smart::current_unix_ms;
use crate::disk_smart::partition::{
    is_mbr_extended_container, is_mbr_ldm_type, sanitize_sector_size, BitLockerStatus,
    DirtyBitStatus, DiskHardwareFingerprint, DiskPartitionLayout, ParsedRawDriveLayout,
    PartitionLayoutStatus, PartitionTableStyle,
};

pub const GPT_ENTRY_ARRAY_BYTES: u64 = 16 * 1024;
pub const ESP_MIN_BYTES_512: u64 = 100 * 1024 * 1024;
pub const ESP_MIN_BYTES_4KN: u64 = 260 * 1024 * 1024;
/// Conservative safety headroom when `mbr2gpt` would have to shrink an existing partition to create ESP.
pub const ESP_SHRINK_SAFETY_MARGIN_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mbr2GptCheckStatus {
    Pass,
    Warning,
    Block,
    Info,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mbr2GptOverallStatus {
    Eligible,
    EligibleWithWarnings,
    Blocked,
    AlreadyGpt,
    RequiresElevation,
    UnsupportedPlatform,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Mbr2GptCheckItem {
    pub id: String,
    pub title: String,
    pub status: Mbr2GptCheckStatus,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Mbr2GptComplianceReport {
    pub physical_index: u32,
    pub disk_model: String,
    pub disk_length_bytes: u64,
    pub logical_sector_size: Option<u32>,
    pub physical_sector_size: Option<u32>,
    pub table_style: PartitionTableStyle,
    pub overall_status: Mbr2GptOverallStatus,
    pub required_front_bytes: u64,
    pub actual_front_bytes: Option<u64>,
    pub required_tail_bytes: u64,
    pub actual_tail_bytes: Option<u64>,
    pub required_esp_bytes: u64,
    pub largest_unallocated_bytes: Option<u64>,
    pub checks: Vec<Mbr2GptCheckItem>,
    pub official_guidance: Vec<String>,
    pub hardware_fingerprint: Option<DiskHardwareFingerprint>,
    pub audited_at_ms: u64,
}

/// Pure-Rust input bundle decoupled from Win32 IOCTLs so every edge case can be exhaustively
/// tested in memory.
#[derive(Debug, Clone)]
pub struct Mbr2GptAuditInput {
    pub physical_index: u32,
    pub disk_model: String,
    pub disk_length_bytes: u64,
    pub logical_sector_size: Option<u32>,
    pub physical_sector_size: Option<u32>,
    pub layout: DiskPartitionLayout,
    pub raw_layout: Option<ParsedRawDriveLayout>,
    /// Free bytes on mounted partitions keyed by `starting_offset`.
    pub partition_free_bytes: BTreeMap<u64, u64>,
    pub requires_elevation: bool,
    pub hardware_fingerprint: Option<DiskHardwareFingerprint>,
}

/// Computes required `(front_bytes, tail_bytes, esp_min_bytes)` for `logical_sector_size`.
/// Returns `None` if `logical_sector_size` is invalid (e.g. 0 or non-power-of-two).
pub fn required_gpt_geometry_bounds(logical_sector_size: u32) -> Option<(u64, u64, u64)> {
    let lba = u64::from(sanitize_sector_size(logical_sector_size).filter(|&s| s <= 4096)?);
    // Front: Protective MBR (1 LBA) + Primary GPT Header (1 LBA) + 16 KiB Entry Array.
    let front = GPT_ENTRY_ARRAY_BYTES.checked_add(lba.checked_mul(2)?)?;
    // Tail: 16 KiB Backup Entry Array + Backup GPT Header (1 LBA).
    let tail = GPT_ENTRY_ARRAY_BYTES.checked_add(lba)?;
    // UEFI / Microsoft mbr2gpt FAT32 ESP minimum size: 100 MiB (512B LBA) or 260 MiB (4Kn).
    let esp = if lba >= 4096 {
        ESP_MIN_BYTES_4KN
    } else {
        ESP_MIN_BYTES_512
    };
    Some((front, tail, esp))
}

fn build_official_guidance(
    physical_index: u32,
    overall: Mbr2GptOverallStatus,
    has_unlocked_bitlocker: bool,
) -> Vec<String> {
    let mut lines = Vec::new();
    match overall {
        Mbr2GptOverallStatus::AlreadyGpt => {
            lines.push("当前磁盘已是 GPT 分区表，无需运行 mbr2gpt。".to_string());
        }
        Mbr2GptOverallStatus::RequiresElevation => {
            lines.push(
                "请以管理员身份运行 RepoSlim 后重新执行只读合规体检，以获取完整分区布局、原始引导扇区与脏位信息。"
                    .to_string(),
            );
        }
        Mbr2GptOverallStatus::Blocked => {
            lines.push(
                "存在硬性阻塞项，请先按上方阻塞清单逐项处理，切勿直接执行 mbr2gpt /convert。"
                    .to_string(),
            );
            lines.push(format!(
                "排除阻塞项后，可先在管理员命令行运行纯只读校验：`mbr2gpt /validate /disk:{physical_index} /allowFullOS`"
            ));
        }
        Mbr2GptOverallStatus::Eligible | Mbr2GptOverallStatus::EligibleWithWarnings => {
            lines.push(
                "正式转换前务必完成重要数据备份，并确认主板 BIOS/UEFI 支持 UEFI 启动模式。"
                    .to_string(),
            );
            if has_unlocked_bitlocker {
                lines.push(
                    "检测到已解锁的 BitLocker 加密卷：请先暂停 BitLocker 保护（控制面板或 `manage-bde -protectors -disable C:`）并妥善保存 48 位恢复密钥。".to_string(),
                );
            }
            lines.push(format!(
                "建议先在管理员命令提示符执行官方只读校验：`mbr2gpt /validate /disk:{physical_index} /allowFullOS`"
            ));
            lines.push(format!(
                "推荐在 Windows 恢复环境（WinRE）命令行执行转换：`mbr2gpt /convert /disk:{physical_index}`，完成后立即进入主板固件将启动模式切换为 UEFI。"
            ));
        }
        _ => {}
    }
    lines
}

/// Evaluates Microsoft `mbr2gpt` compliance purely from `Mbr2GptAuditInput` (zero I/O).
pub fn evaluate_mbr2gpt_compliance(input: &Mbr2GptAuditInput) -> Mbr2GptComplianceReport {
    let effective_lba = input
        .logical_sector_size
        .and_then(sanitize_sector_size)
        .filter(|&s| s <= 4096)
        .unwrap_or(512);
    let (required_front_bytes, required_tail_bytes, required_esp_bytes) =
        required_gpt_geometry_bounds(effective_lba).unwrap_or((17_408, 16_896, ESP_MIN_BYTES_512));

    if input.requires_elevation || input.layout.status == PartitionLayoutStatus::RequiresElevation {
        let checks = vec![Mbr2GptCheckItem {
            id: "elevation".to_string(),
            title: "管理员只读权限".to_string(),
            status: Mbr2GptCheckStatus::Block,
            detail:
                "当前非管理员权限，无法读取物理磁盘原始分区布局与引导扇区，请以管理员身份运行后重试"
                    .to_string(),
        }];
        return Mbr2GptComplianceReport {
            physical_index: input.physical_index,
            disk_model: input.disk_model.clone(),
            disk_length_bytes: input.disk_length_bytes,
            logical_sector_size: input.logical_sector_size,
            physical_sector_size: input.physical_sector_size,
            table_style: input.layout.table_style,
            overall_status: Mbr2GptOverallStatus::RequiresElevation,
            required_front_bytes,
            actual_front_bytes: None,
            required_tail_bytes,
            actual_tail_bytes: None,
            required_esp_bytes,
            largest_unallocated_bytes: None,
            checks,
            official_guidance: build_official_guidance(
                input.physical_index,
                Mbr2GptOverallStatus::RequiresElevation,
                false,
            ),
            hardware_fingerprint: input.hardware_fingerprint.clone(),
            audited_at_ms: current_unix_ms(),
        };
    }

    if input.layout.status != PartitionLayoutStatus::Available {
        let checks = vec![Mbr2GptCheckItem {
            id: "layout_available".to_string(),
            title: "分区布局可读性".to_string(),
            status: Mbr2GptCheckStatus::Block,
            detail: input
                .layout
                .status_note
                .clone()
                .unwrap_or_else(|| "无法读取目标物理磁盘的分区布局".to_string()),
        }];
        return Mbr2GptComplianceReport {
            physical_index: input.physical_index,
            disk_model: input.disk_model.clone(),
            disk_length_bytes: input.disk_length_bytes,
            logical_sector_size: input.logical_sector_size,
            physical_sector_size: input.physical_sector_size,
            table_style: input.layout.table_style,
            overall_status: Mbr2GptOverallStatus::Unavailable,
            required_front_bytes,
            actual_front_bytes: None,
            required_tail_bytes,
            actual_tail_bytes: None,
            required_esp_bytes,
            largest_unallocated_bytes: None,
            checks,
            official_guidance: Vec::new(),
            hardware_fingerprint: input.hardware_fingerprint.clone(),
            audited_at_ms: current_unix_ms(),
        };
    }

    let mut checks: Vec<Mbr2GptCheckItem> = Vec::new();

    // 1. Partition style check (Already GPT short-circuit unless Hybrid MBR is present).
    if input.layout.table_style == PartitionTableStyle::Gpt && !input.layout.is_hybrid_mbr {
        checks.push(Mbr2GptCheckItem {
            id: "partition_style".to_string(),
            title: "分区表样式（MBR 要求）".to_string(),
            status: Mbr2GptCheckStatus::Info,
            detail: "该磁盘已是标准 GPT 分区表，无需执行 mbr2gpt 转换".to_string(),
        });
        return Mbr2GptComplianceReport {
            physical_index: input.physical_index,
            disk_model: input.disk_model.clone(),
            disk_length_bytes: input.disk_length_bytes,
            logical_sector_size: input.logical_sector_size,
            physical_sector_size: input.physical_sector_size,
            table_style: input.layout.table_style,
            overall_status: Mbr2GptOverallStatus::AlreadyGpt,
            required_front_bytes,
            actual_front_bytes: None,
            required_tail_bytes,
            actual_tail_bytes: None,
            required_esp_bytes,
            largest_unallocated_bytes: None,
            checks,
            official_guidance: build_official_guidance(
                input.physical_index,
                Mbr2GptOverallStatus::AlreadyGpt,
                false,
            ),
            hardware_fingerprint: input.hardware_fingerprint.clone(),
            audited_at_ms: current_unix_ms(),
        };
    }

    if input.layout.table_style == PartitionTableStyle::Mbr {
        checks.push(Mbr2GptCheckItem {
            id: "partition_style".to_string(),
            title: "分区表样式（MBR 要求）".to_string(),
            status: Mbr2GptCheckStatus::Pass,
            detail: "当前磁盘为 MBR 分区表，符合 mbr2gpt 输入样式要求".to_string(),
        });
    } else {
        checks.push(Mbr2GptCheckItem {
            id: "partition_style".to_string(),
            title: "分区表样式（MBR 要求）".to_string(),
            status: Mbr2GptCheckStatus::Block,
            detail: format!(
                "当前分区表样式为 {:?}，mbr2gpt 仅支持标准 MBR 磁盘",
                input.layout.table_style
            ),
        });
    }

    // 2. Hybrid MBR check.
    if input.layout.is_hybrid_mbr {
        checks.push(Mbr2GptCheckItem {
            id: "hybrid_mbr".to_string(),
            title: "Hybrid MBR 检查".to_string(),
            status: Mbr2GptCheckStatus::Block,
            detail: "检测到 Hybrid MBR（LBA 0 同时包含 0xEE 与其他非零分区槽，且存在有效 EFI PART 头），禁止直接执行 mbr2gpt".to_string(),
        });
    } else {
        checks.push(Mbr2GptCheckItem {
            id: "hybrid_mbr".to_string(),
            title: "Hybrid MBR 检查".to_string(),
            status: Mbr2GptCheckStatus::Pass,
            detail: "未检测到 Hybrid MBR 混合分区表".to_string(),
        });
    }

    // 3. LDM dynamic disk & disk attributes check.
    let raw_has_ldm = input
        .raw_layout
        .as_ref()
        .is_some_and(|r| r.has_ldm_partition);
    let any_part_ldm = input.layout.is_ldm_dynamic
        || raw_has_ldm
        || input
            .layout
            .partitions
            .iter()
            .any(|p| p.is_ldm_dynamic || p.mbr_type.is_some_and(is_mbr_ldm_type));
    if any_part_ldm {
        checks.push(Mbr2GptCheckItem {
            id: "ldm_dynamic".to_string(),
            title: "LDM 动态磁盘检查".to_string(),
            status: Mbr2GptCheckStatus::Block,
            detail: "检测到 LDM 动态磁盘分区（MBR 0x42 / GPT LDM），mbr2gpt 不支持动态磁盘转换"
                .to_string(),
        });
    } else {
        checks.push(Mbr2GptCheckItem {
            id: "ldm_dynamic".to_string(),
            title: "LDM 动态磁盘检查".to_string(),
            status: Mbr2GptCheckStatus::Pass,
            detail: "未检测到 LDM 动态磁盘分区".to_string(),
        });
    }

    let attrs = &input.layout.disk_attributes;
    if attrs.is_read_only
        || attrs.is_offline
        || attrs.is_storage_spaces
        || input.layout.has_spanned_volume
    {
        let mut reasons = Vec::new();
        if attrs.is_read_only {
            reasons.push("磁盘处于只读（READ_ONLY）状态");
        }
        if attrs.is_offline {
            reasons.push("磁盘处于脱机（OFFLINE）状态");
        }
        if attrs.is_storage_spaces {
            reasons.push("属于 Storage Spaces 存储空间虚拟池");
        }
        if input.layout.has_spanned_volume {
            reasons.push("包含跨多块物理盘的跨区卷（NumberOfDiskExtents > 1）");
        }
        checks.push(Mbr2GptCheckItem {
            id: "disk_attributes".to_string(),
            title: "磁盘属性与卷拓扑检查".to_string(),
            status: Mbr2GptCheckStatus::Block,
            detail: format!("磁盘属性不符合转换前提：{}", reasons.join("；")),
        });
    } else {
        checks.push(Mbr2GptCheckItem {
            id: "disk_attributes".to_string(),
            title: "磁盘属性与卷拓扑检查".to_string(),
            status: Mbr2GptCheckStatus::Pass,
            detail: "磁盘联机可写，非 Storage Spaces 且无跨盘卷".to_string(),
        });
    }

    // 4. Primary partition count <= 3, active bootable partition, & no extended/logical partitions.
    // Prefer raw unfiltered DRIVE_LAYOUT_INFORMATION_EX entries because Windows exposes extended
    // container entries (0x05/0x0F/0x85) with PartitionNumber == 0 that UI views filter out!
    let (primary_count, has_extended_or_logical, has_active_partition, spans): (
        usize,
        bool,
        bool,
        Vec<(u64, u64)>,
    ) = if let Some(ref raw) = input.raw_layout {
        let mut prim = 0usize;
        let mut ext_or_log = false;
        let mut has_active = false;
        let mut part_spans = Vec::new();
        for (idx, e) in raw.entries.iter().enumerate() {
            if e.partition_length == 0 {
                continue;
            }
            if let Some(pty) = e.mbr_type {
                if pty == 0 {
                    continue;
                }
                if is_mbr_extended_container(pty) || idx >= 4 || e.partition_number > 4 {
                    ext_or_log = true;
                } else {
                    prim += 1;
                    if e.mbr_boot_indicator {
                        has_active = true;
                    }
                }
            } else {
                prim += 1;
            }
            if let Some(end) = e.starting_offset.checked_add(e.partition_length) {
                part_spans.push((e.starting_offset, end));
            }
        }
        (prim, ext_or_log, has_active, part_spans)
    } else {
        let mut prim = 0usize;
        let mut ext_or_log = false;
        let mut has_active = false;
        let mut part_spans = Vec::new();
        for p in &input.layout.partitions {
            if p.size_bytes == 0 {
                continue;
            }
            if p.mbr_type.is_some_and(is_mbr_extended_container) || p.partition_number > 4 {
                ext_or_log = true;
            } else {
                prim += 1;
                if p.mbr_boot_indicator {
                    has_active = true;
                }
            }
            if let Some(end) = p.starting_offset.checked_add(p.size_bytes) {
                part_spans.push((p.starting_offset, end));
            }
        }
        (prim, ext_or_log, has_active, part_spans)
    };

    if has_active_partition {
        checks.push(Mbr2GptCheckItem {
            id: "active_partition".to_string(),
            title: "活动系统分区标志".to_string(),
            status: Mbr2GptCheckStatus::Pass,
            detail: "检测到已标记为活动（Active）的 MBR 主分区".to_string(),
        });
    } else {
        checks.push(Mbr2GptCheckItem {
            id: "active_partition".to_string(),
            title: "活动系统分区标志".to_string(),
            status: Mbr2GptCheckStatus::Block,
            detail: "未检测到标记为活动（Active / BootIndicator）的 MBR 主分区，官方 mbr2gpt 仅支持转换包含活动系统分区的启动盘".to_string(),
        });
    }

    if has_extended_or_logical {
        checks.push(Mbr2GptCheckItem {
            id: "no_extended_logical".to_string(),
            title: "扩展/逻辑分区检查".to_string(),
            status: Mbr2GptCheckStatus::Block,
            detail: "检测到扩展分区（0x05/0x0F/0x85）或逻辑分区，mbr2gpt 要求磁盘中不能存在任何扩展或逻辑分区".to_string(),
        });
    } else {
        checks.push(Mbr2GptCheckItem {
            id: "no_extended_logical".to_string(),
            title: "扩展/逻辑分区检查".to_string(),
            status: Mbr2GptCheckStatus::Pass,
            detail: "未检测到扩展分区或逻辑分区".to_string(),
        });
    }

    if primary_count == 0 {
        checks.push(Mbr2GptCheckItem {
            id: "primary_count".to_string(),
            title: "主分区数量（≤ 3）".to_string(),
            status: Mbr2GptCheckStatus::Block,
            detail: "未检测到有效主分区，无法转换".to_string(),
        });
    } else if primary_count <= 3 {
        checks.push(Mbr2GptCheckItem {
            id: "primary_count".to_string(),
            title: "主分区数量（≤ 3）".to_string(),
            status: Mbr2GptCheckStatus::Pass,
            detail: format!("当前主分区数量为 {primary_count} 个（满足 ≤ 3 要求）"),
        });
    } else {
        checks.push(Mbr2GptCheckItem {
            id: "primary_count".to_string(),
            title: "主分区数量（≤ 3）".to_string(),
            status: Mbr2GptCheckStatus::Block,
            detail: format!(
                "当前存在 {primary_count} 个主分区，超过 mbr2gpt 上限（最多 3 个主分区）"
            ),
        });
    }

    // 5. Front (16 KiB + 2 LBA) & Tail (16 KiB + 1 LBA) GPT headroom check.
    let mut sorted_spans = spans;
    sorted_spans.sort_by_key(|&(start, _)| start);
    let actual_front_bytes = sorted_spans.first().map(|&(start, _)| start);
    let max_part_end = sorted_spans.iter().map(|&(_, end)| end).max();
    let actual_tail_bytes = max_part_end.and_then(|end| input.disk_length_bytes.checked_sub(end));

    if input.disk_length_bytes == 0
        || input
            .logical_sector_size
            .is_none_or(|s| sanitize_sector_size(s).is_none())
    {
        checks.push(Mbr2GptCheckItem {
            id: "sector_geometry".to_string(),
            title: "磁盘容量与逻辑扇区大小".to_string(),
            status: Mbr2GptCheckStatus::Block,
            detail: format!(
                "无法获取有效的磁盘容量或逻辑扇区大小（容量={} B，扇区={:?}）",
                input.disk_length_bytes, input.logical_sector_size
            ),
        });
    } else {
        let sector_tag = if effective_lba >= 4096 {
            "4Kn (4096 B)"
        } else {
            "512e / 512 B"
        };
        match actual_front_bytes {
            Some(front) if front >= required_front_bytes => {
                checks.push(Mbr2GptCheckItem {
                    id: "front_headroom".to_string(),
                    title: "首部 GPT 表空间余量".to_string(),
                    status: Mbr2GptCheckStatus::Pass,
                    detail: format!(
                        "按 {sector_tag} 校验：首分区前保留 {front} B ≥ 所需 {required_front_bytes} B（16 KiB + 2 LBA）"
                    ),
                });
            }
            Some(front) => {
                checks.push(Mbr2GptCheckItem {
                    id: "front_headroom".to_string(),
                    title: "首部 GPT 表空间余量".to_string(),
                    status: Mbr2GptCheckStatus::Block,
                    detail: format!(
                        "按 {sector_tag} 校验：首分区起始偏移仅 {front} B，小于主 GPT 头与表所需的 {required_front_bytes} B（16 KiB + 2 LBA）"
                    ),
                });
            }
            None => {
                checks.push(Mbr2GptCheckItem {
                    id: "front_headroom".to_string(),
                    title: "首部 GPT 表空间余量".to_string(),
                    status: Mbr2GptCheckStatus::Block,
                    detail: "未找到有效分区偏移，无法校验首部 GPT 余量".to_string(),
                });
            }
        }

        match actual_tail_bytes {
            Some(tail) if tail >= required_tail_bytes => {
                checks.push(Mbr2GptCheckItem {
                    id: "tail_headroom".to_string(),
                    title: "尾部备份 GPT 空间余量".to_string(),
                    status: Mbr2GptCheckStatus::Pass,
                    detail: format!(
                        "按 {sector_tag} 校验：末分区后剩余 {tail} B ≥ 所需 {required_tail_bytes} B（16 KiB + 1 LBA）"
                    ),
                });
            }
            Some(tail) => {
                checks.push(Mbr2GptCheckItem {
                    id: "tail_headroom".to_string(),
                    title: "尾部备份 GPT 空间余量".to_string(),
                    status: Mbr2GptCheckStatus::Block,
                    detail: format!(
                        "按 {sector_tag} 校验：末分区后仅剩 {tail} B，小于备份 GPT 表与头所需的 {required_tail_bytes} B（16 KiB + 1 LBA）"
                    ),
                });
            }
            None => {
                checks.push(Mbr2GptCheckItem {
                    id: "tail_headroom".to_string(),
                    title: "尾部备份 GPT 空间余量".to_string(),
                    status: Mbr2GptCheckStatus::Block,
                    detail: "末分区结束位置超过磁盘总长度或溢出，分区表存在异常".to_string(),
                });
            }
        }
    }

    // 6. ESP space feasibility (100 MiB for 512e, 260 MiB for 4Kn).
    let usable_start = required_front_bytes;
    let usable_end = input.disk_length_bytes.saturating_sub(required_tail_bytes);
    let mut largest_unallocated: u64 = 0;
    if usable_end > usable_start {
        let mut cur = usable_start;
        for &(p_start, p_end) in &sorted_spans {
            let clamped_start = p_start.clamp(usable_start, usable_end);
            let clamped_end = p_end.clamp(usable_start, usable_end);
            if clamped_start > cur {
                largest_unallocated = largest_unallocated.max(clamped_start - cur);
            }
            if clamped_end > cur {
                cur = clamped_end;
            }
        }
        if usable_end > cur {
            largest_unallocated = largest_unallocated.max(usable_end - cur);
        }
    }

    let max_ntfs_free = input
        .layout
        .partitions
        .iter()
        .filter(|p| {
            p.filesystem
                .as_deref()
                .is_some_and(|fs| fs.eq_ignore_ascii_case("NTFS"))
        })
        .filter_map(|p| input.partition_free_bytes.get(&p.starting_offset).copied())
        .max();

    let esp_mib = required_esp_bytes / (1024 * 1024);
    if largest_unallocated >= required_esp_bytes {
        checks.push(Mbr2GptCheckItem {
            id: "esp_space".to_string(),
            title: format!("ESP 分区空间可行性（≥ {esp_mib} MiB）"),
            status: Mbr2GptCheckStatus::Pass,
            detail: format!(
                "磁盘可用区间内最大连续未分配空间约 {} MiB，可直接创建 ≥ {esp_mib} MiB 的 EFI 系统分区",
                largest_unallocated / (1024 * 1024)
            ),
        });
    } else if let Some(free_bytes) = max_ntfs_free {
        let shrink_threshold = required_esp_bytes.saturating_add(ESP_SHRINK_SAFETY_MARGIN_BYTES);
        if free_bytes >= shrink_threshold {
            checks.push(Mbr2GptCheckItem {
                id: "esp_space".to_string(),
                title: format!("ESP 分区空间可行性（≥ {esp_mib} MiB）"),
                status: Mbr2GptCheckStatus::Warning,
                detail: format!(
                    "未分配空间不足 {esp_mib} MiB（当前最大连续 {} MiB），mbr2gpt 需在线收缩现有 NTFS 分区（当前空闲约 {} MiB）；建议先用「卷尾不可移动文件透视」确认卷尾可缩空间",
                    largest_unallocated / (1024 * 1024),
                    free_bytes / (1024 * 1024)
                ),
            });
        } else {
            checks.push(Mbr2GptCheckItem {
                id: "esp_space".to_string(),
                title: format!("ESP 分区空间可行性（≥ {esp_mib} MiB）"),
                status: Mbr2GptCheckStatus::Block,
                detail: format!(
                    "磁盘未分配空间不足 {esp_mib} MiB，且现有 NTFS 分区剩余空间（约 {} MiB）也难以安全腾出 ESP 所需空间",
                    free_bytes / (1024 * 1024)
                ),
            });
        }
    } else {
        checks.push(Mbr2GptCheckItem {
            id: "esp_space".to_string(),
            title: format!("ESP 分区空间可行性（≥ {esp_mib} MiB）"),
            status: Mbr2GptCheckStatus::Warning,
            detail: format!(
                "未分配空间不足 {esp_mib} MiB（当前 {} MiB），且未能读取挂载 NTFS 分区可用空间，请确认系统分区有足够可收缩空间",
                largest_unallocated / (1024 * 1024)
            ),
        });
    }

    // 7. BitLocker risk check (Locked => Block; Unlocked -FVE-FS- => Warning; Unknown => Warning).
    let mut has_locked_bl = false;
    let mut has_unlocked_bl = false;
    let mut has_unknown_bl = false;
    for p in &input.layout.partitions {
        match p.bitlocker_status {
            BitLockerStatus::Locked => has_locked_bl = true,
            BitLockerStatus::Unlocked => has_unlocked_bl = true,
            BitLockerStatus::Unknown => has_unknown_bl = true,
            BitLockerStatus::NotEncrypted => {}
        }
    }
    for v in &input.layout.volumes {
        match v.bitlocker_status {
            BitLockerStatus::Locked => has_locked_bl = true,
            BitLockerStatus::Unlocked => has_unlocked_bl = true,
            BitLockerStatus::Unknown => has_unknown_bl = true,
            BitLockerStatus::NotEncrypted => {}
        }
    }

    if has_locked_bl {
        checks.push(Mbr2GptCheckItem {
            id: "bitlocker".to_string(),
            title: "BitLocker / 设备加密状态".to_string(),
            status: Mbr2GptCheckStatus::Block,
            detail: "检测到已锁定的 BitLocker 加密卷，mbr2gpt 无法在锁定状态下转换".to_string(),
        });
    } else if has_unlocked_bl {
        checks.push(Mbr2GptCheckItem {
            id: "bitlocker".to_string(),
            title: "BitLocker / 设备加密状态".to_string(),
            status: Mbr2GptCheckStatus::Warning,
            detail: "检测到已解锁的 BitLocker / Win11 自动设备加密卷（原始引导扇区含 `-FVE-FS-`）；转换前务必暂停 BitLocker 保护并备份恢复密钥，否则切换 UEFI 后可能触发恢复密钥锁定".to_string(),
        });
    } else if has_unknown_bl {
        checks.push(Mbr2GptCheckItem {
            id: "bitlocker".to_string(),
            title: "BitLocker / 设备加密状态".to_string(),
            status: Mbr2GptCheckStatus::Warning,
            detail: "部分分区未能读取原始引导扇区以核验 `-FVE-FS-` 签名，建议手动运行 `manage-bde -status` 确认".to_string(),
        });
    } else {
        checks.push(Mbr2GptCheckItem {
            id: "bitlocker".to_string(),
            title: "BitLocker / 设备加密状态".to_string(),
            status: Mbr2GptCheckStatus::Pass,
            detail: "所有分区原始引导扇区均未检测到 BitLocker（`-FVE-FS-`）加密标志".to_string(),
        });
    }

    // 8. Dirty bit check.
    let mut dirty_vols = Vec::new();
    let mut unknown_dirty = false;
    for v in &input.layout.volumes {
        match v.dirty_bit {
            DirtyBitStatus::Dirty => dirty_vols.push(v.drive_letter.clone()),
            DirtyBitStatus::Unknown => unknown_dirty = true,
            DirtyBitStatus::Clean => {}
        }
    }
    if !dirty_vols.is_empty() {
        checks.push(Mbr2GptCheckItem {
            id: "dirty_bit".to_string(),
            title: "文件系统脏位（Dirty Bit）检查".to_string(),
            status: Mbr2GptCheckStatus::Block,
            detail: format!(
                "以下卷的文件系统脏位已置位：{}。请先执行磁盘修复消除脏位后再考虑转换",
                dirty_vols.join("、")
            ),
        });
    } else if unknown_dirty {
        checks.push(Mbr2GptCheckItem {
            id: "dirty_bit".to_string(),
            title: "文件系统脏位（Dirty Bit）检查".to_string(),
            status: Mbr2GptCheckStatus::Warning,
            detail: "部分卷未能读取文件系统脏位状态（可能缺少权限或不支持 FSCTL_IS_VOLUME_DIRTY），建议手动执行只读 `chkdsk X:` 确认".to_string(),
        });
    } else {
        checks.push(Mbr2GptCheckItem {
            id: "dirty_bit".to_string(),
            title: "文件系统脏位（Dirty Bit）检查".to_string(),
            status: Mbr2GptCheckStatus::Pass,
            detail: "已挂载卷均未检测到文件系统脏位".to_string(),
        });
    }

    let has_block = checks.iter().any(|c| c.status == Mbr2GptCheckStatus::Block);
    let has_warn = checks
        .iter()
        .any(|c| c.status == Mbr2GptCheckStatus::Warning);
    let overall_status = if has_block {
        Mbr2GptOverallStatus::Blocked
    } else if has_warn {
        Mbr2GptOverallStatus::EligibleWithWarnings
    } else {
        Mbr2GptOverallStatus::Eligible
    };

    Mbr2GptComplianceReport {
        physical_index: input.physical_index,
        disk_model: input.disk_model.clone(),
        disk_length_bytes: input.disk_length_bytes,
        logical_sector_size: input.logical_sector_size,
        physical_sector_size: input.physical_sector_size,
        table_style: input.layout.table_style,
        overall_status,
        required_front_bytes,
        actual_front_bytes,
        required_tail_bytes,
        actual_tail_bytes,
        required_esp_bytes,
        largest_unallocated_bytes: Some(largest_unallocated),
        checks,
        official_guidance: build_official_guidance(
            input.physical_index,
            overall_status,
            has_unlocked_bl,
        ),
        hardware_fingerprint: input.hardware_fingerprint.clone(),
        audited_at_ms: current_unix_ms(),
    }
}

/// Strictly read-only Tauri command running Win11 / `mbr2gpt` compliance pre-check for a physical disk.
#[tauri::command]
pub async fn audit_mbr2gpt_compliance(
    physical_index: u32,
) -> Result<Mbr2GptComplianceReport, String> {
    #[cfg(windows)]
    {
        tauri::async_runtime::spawn_blocking(move || {
            let snap =
                crate::disk_smart::win_ioctl::collect_physical_disk_audit_snapshot(physical_index)?;
            let input = Mbr2GptAuditInput {
                physical_index: snap.physical_index,
                disk_model: snap.disk_model,
                disk_length_bytes: snap.disk_length_bytes,
                logical_sector_size: snap.logical_sector_size,
                physical_sector_size: snap.physical_sector_size,
                layout: snap.layout,
                raw_layout: snap.raw_layout,
                partition_free_bytes: snap.partition_free_bytes,
                requires_elevation: snap.requires_elevation,
                hardware_fingerprint: snap.hardware_fingerprint,
            };
            Ok(evaluate_mbr2gpt_compliance(&input))
        })
        .await
        .map_err(|e| format!("mbr2gpt 合规体检任务异常终止: {e}"))?
    }
    #[cfg(not(windows))]
    {
        Ok(Mbr2GptComplianceReport {
            physical_index,
            disk_model: format!("物理硬盘 {physical_index}"),
            disk_length_bytes: 0,
            logical_sector_size: None,
            physical_sector_size: None,
            table_style: PartitionTableStyle::Unknown,
            overall_status: Mbr2GptOverallStatus::UnsupportedPlatform,
            required_front_bytes: 17_408,
            actual_front_bytes: None,
            required_tail_bytes: 16_896,
            actual_tail_bytes: None,
            required_esp_bytes: ESP_MIN_BYTES_512,
            largest_unallocated_bytes: None,
            checks: vec![Mbr2GptCheckItem {
                id: "platform".to_string(),
                title: "平台支持".to_string(),
                status: Mbr2GptCheckStatus::Info,
                detail: "当前非 Windows 平台，不支持 mbr2gpt 合规体检".to_string(),
            }],
            official_guidance: Vec::new(),
            hardware_fingerprint: None,
            audited_at_ms: current_unix_ms(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disk_smart::partition::{
        AlignmentStatus, DiskAttributesInfo, DiskPartitionEntry, MountedVolumeInfo,
        RawPartitionEntryInfo,
    };

    const GIB: u64 = 1024 * 1024 * 1024;
    const MIB: u64 = 1024 * 1024;

    fn make_clean_mbr_input(logical_sector: u32, tail_unalloc: u64) -> Mbr2GptAuditInput {
        let disk_len = 100 * GIB;
        let part_start = MIB;
        let part_len = disk_len - part_start - tail_unalloc;
        let part = DiskPartitionEntry {
            partition_number: 1,
            starting_offset: part_start,
            size_bytes: part_len,
            type_label: "基本数据 (NTFS/exFAT)".to_string(),
            drive_letter: Some("C:".to_string()),
            volume_label: Some("Windows".to_string()),
            filesystem: Some("NTFS".to_string()),
            alignment_status: AlignmentStatus::Aligned,
            alignment_unit_bytes: 4096,
            dirty_bit: DirtyBitStatus::Clean,
            dirty_note: None,
            chkdsk_command: None,
            volume_guid: Some(r"\\?\Volume{11111111-1111-1111-1111-111111111111}\".to_string()),
            mount_points: vec![r"C:\".to_string()],
            is_spanned: false,
            bitlocker_status: BitLockerStatus::NotEncrypted,
            is_ldm_dynamic: false,
            mbr_type: Some(0x07),
            mbr_boot_indicator: true,
            gpt_type_guid: None,
            gpt_attributes: 0,
        };
        let vol = MountedVolumeInfo {
            drive_letter: "C:".to_string(),
            volume_label: Some("Windows".to_string()),
            filesystem: Some("NTFS".to_string()),
            dirty_bit: DirtyBitStatus::Clean,
            dirty_note: None,
            chkdsk_command: None,
            volume_guid: part.volume_guid.clone(),
            mount_points: vec![r"C:\".to_string()],
            has_drive_letter: true,
            is_spanned: false,
            extent_count: 1,
            bitlocker_status: BitLockerStatus::NotEncrypted,
        };
        let raw = ParsedRawDriveLayout {
            table_style: PartitionTableStyle::Mbr,
            partition_count: 4,
            disk_id: Some("0xAABBCCDD".to_string()),
            raw_layout_sha256: "0".repeat(64),
            entries: vec![RawPartitionEntryInfo {
                partition_style: PartitionTableStyle::Mbr,
                starting_offset: part_start,
                partition_length: part_len,
                partition_number: 1,
                mbr_type: Some(0x07),
                mbr_boot_indicator: true,
                gpt_type_guid: None,
                gpt_partition_id: None,
                gpt_attributes: 0,
            }],
            has_ldm_partition: false,
            gpt_usable_start_bytes: None,
            gpt_usable_end_bytes: None,
        };
        let mut free_map = BTreeMap::new();
        free_map.insert(part_start, 20 * GIB);

        Mbr2GptAuditInput {
            physical_index: 0,
            disk_model: "Test NVMe".to_string(),
            disk_length_bytes: disk_len,
            logical_sector_size: Some(logical_sector),
            physical_sector_size: Some(4096),
            layout: DiskPartitionLayout {
                status: PartitionLayoutStatus::Available,
                table_style: PartitionTableStyle::Mbr,
                logical_sector_size: Some(logical_sector),
                physical_sector_size: Some(4096),
                alignment_unit_bytes: 4096,
                status_note: None,
                partitions: vec![part],
                volumes: vec![vol],
                is_hybrid_mbr: false,
                is_ldm_dynamic: false,
                has_spanned_volume: false,
                disk_attributes: DiskAttributesInfo::default(),
                hardware_fingerprint: None,
                usable_start_bytes: None,
                usable_end_bytes: None,
            },
            raw_layout: Some(raw),
            partition_free_bytes: free_map,
            requires_elevation: false,
            hardware_fingerprint: None,
        }
    }

    #[test]
    fn clean_512e_and_4kn_disks_pass_with_exact_geometry_bounds() {
        // 512e: front >= 17408, tail >= 16896, ESP >= 100 MiB.
        let report_512 = evaluate_mbr2gpt_compliance(&make_clean_mbr_input(512, 200 * MIB));
        assert_eq!(report_512.overall_status, Mbr2GptOverallStatus::Eligible);
        assert_eq!(report_512.required_front_bytes, 17_408);
        assert_eq!(report_512.required_tail_bytes, 16_896);
        assert_eq!(report_512.required_esp_bytes, 100 * MIB);

        // 4Kn: front >= 24576, tail >= 20480, ESP >= 260 MiB.
        let report_4k_ok = evaluate_mbr2gpt_compliance(&make_clean_mbr_input(4096, 300 * MIB));
        assert_eq!(report_4k_ok.overall_status, Mbr2GptOverallStatus::Eligible);
        assert_eq!(report_4k_ok.required_front_bytes, 24_576);
        assert_eq!(report_4k_ok.required_tail_bytes, 20_480);
        assert_eq!(report_4k_ok.required_esp_bytes, 260 * MIB);

        // 4Kn with only 150 MiB unallocated (< 260 MiB) triggers Warning (shrink fallback) instead of Pass.
        let report_4k_warn = evaluate_mbr2gpt_compliance(&make_clean_mbr_input(4096, 150 * MIB));
        assert_eq!(
            report_4k_warn.overall_status,
            Mbr2GptOverallStatus::EligibleWithWarnings
        );
    }

    #[test]
    fn blocks_four_primaries_extended_hybrid_ldm_dirty_and_insufficient_headroom() {
        // 4 primary partitions -> Block.
        let mut four_prim = make_clean_mbr_input(512, 200 * MIB);
        let raw = four_prim.raw_layout.as_mut().unwrap();
        raw.entries = (0..4)
            .map(|i| RawPartitionEntryInfo {
                partition_style: PartitionTableStyle::Mbr,
                starting_offset: (1 + i * 10) * MIB,
                partition_length: 10 * MIB,
                partition_number: (i + 1) as u32,
                mbr_type: Some(0x07),
                mbr_boot_indicator: i == 0,
                gpt_type_guid: None,
                gpt_partition_id: None,
                gpt_attributes: 0,
            })
            .collect();
        let r = evaluate_mbr2gpt_compliance(&four_prim);
        assert_eq!(r.overall_status, Mbr2GptOverallStatus::Blocked);
        assert!(r
            .checks
            .iter()
            .any(|c| c.id == "primary_count" && c.status == Mbr2GptCheckStatus::Block));

        // Extended container (0x0F) -> Block.
        let mut ext = make_clean_mbr_input(512, 200 * MIB);
        ext.raw_layout
            .as_mut()
            .unwrap()
            .entries
            .push(RawPartitionEntryInfo {
                partition_style: PartitionTableStyle::Mbr,
                starting_offset: 90 * GIB,
                partition_length: GIB,
                partition_number: 0,
                mbr_type: Some(0x0F),
                mbr_boot_indicator: false,
                gpt_type_guid: None,
                gpt_partition_id: None,
                gpt_attributes: 0,
            });
        let r = evaluate_mbr2gpt_compliance(&ext);
        assert_eq!(r.overall_status, Mbr2GptOverallStatus::Blocked);
        assert!(r
            .checks
            .iter()
            .any(|c| c.id == "no_extended_logical" && c.status == Mbr2GptCheckStatus::Block));

        // Hybrid MBR + LDM + ReadOnly + Dirty Bit + No Active Partition + Front/Tail headroom -> all Blocks.
        let mut bad = make_clean_mbr_input(4096, 16_384);
        bad.layout.is_hybrid_mbr = true;
        bad.layout.is_ldm_dynamic = true;
        bad.layout.disk_attributes.is_read_only = true;
        bad.layout.volumes[0].dirty_bit = DirtyBitStatus::Dirty;
        let entry0 = &mut bad.raw_layout.as_mut().unwrap().entries[0];
        entry0.starting_offset = 20_480; // < 24576 front headroom on 4Kn!
        entry0.partition_length = bad.disk_length_bytes - 20_480 - 16_384; // leaves 16384 < 20480 tail headroom!
        entry0.mbr_boot_indicator = false; // no active partition!
        let r = evaluate_mbr2gpt_compliance(&bad);
        assert_eq!(r.overall_status, Mbr2GptOverallStatus::Blocked);
        for id in [
            "hybrid_mbr",
            "ldm_dynamic",
            "disk_attributes",
            "active_partition",
            "front_headroom",
            "tail_headroom",
            "dirty_bit",
        ] {
            assert!(
                r.checks
                    .iter()
                    .any(|c| c.id == id && c.status == Mbr2GptCheckStatus::Block),
                "expected check `{id}` to be Block"
            );
        }
    }

    #[test]
    fn unlocked_bitlocker_warns_and_locked_bitlocker_blocks() {
        let mut unlocked = make_clean_mbr_input(512, 200 * MIB);
        unlocked.layout.partitions[0].bitlocker_status = BitLockerStatus::Unlocked;
        unlocked.layout.volumes[0].bitlocker_status = BitLockerStatus::Unlocked;
        let r = evaluate_mbr2gpt_compliance(&unlocked);
        assert_eq!(r.overall_status, Mbr2GptOverallStatus::EligibleWithWarnings);
        assert!(r
            .checks
            .iter()
            .any(|c| c.id == "bitlocker" && c.status == Mbr2GptCheckStatus::Warning));
        assert!(r.official_guidance.iter().any(|g| g.contains("BitLocker")));

        let mut locked = make_clean_mbr_input(512, 200 * MIB);
        locked.layout.partitions[0].bitlocker_status = BitLockerStatus::Locked;
        let r2 = evaluate_mbr2gpt_compliance(&locked);
        assert_eq!(r2.overall_status, Mbr2GptOverallStatus::Blocked);
        assert!(r2
            .checks
            .iter()
            .any(|c| c.id == "bitlocker" && c.status == Mbr2GptCheckStatus::Block));
    }

    #[test]
    fn already_gpt_and_requires_elevation_return_exact_statuses() {
        let mut gpt = make_clean_mbr_input(512, 200 * MIB);
        gpt.layout.table_style = PartitionTableStyle::Gpt;
        assert_eq!(
            evaluate_mbr2gpt_compliance(&gpt).overall_status,
            Mbr2GptOverallStatus::AlreadyGpt
        );

        let mut elev = make_clean_mbr_input(512, 200 * MIB);
        elev.requires_elevation = true;
        assert_eq!(
            evaluate_mbr2gpt_compliance(&elev).overall_status,
            Mbr2GptOverallStatus::RequiresElevation
        );
    }
}
