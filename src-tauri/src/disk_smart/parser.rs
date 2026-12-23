use serde::{Deserialize, Serialize};

pub const NVME_HEALTH_LOG_LEN: usize = 512;
pub const ATA_SMART_DATA_LEN: usize = 512;
const NVME_DATA_UNIT_BYTES: u64 = 512_000;
const ATA_SECTOR_BYTES: u64 = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiskHealthStatus {
    Healthy,
    Warning,
    Critical,
    RequiresElevation,
    Unsupported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiskProtocol {
    Nvme,
    Sata,
    Usb,
    Virtual,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NvmeCriticalWarningFlags {
    pub raw: u8,
    pub spare_below_threshold: bool,
    pub temperature_exceeded: bool,
    pub reliability_degraded: bool,
    pub read_only_mode: bool,
    pub volatile_backup_failed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NvmeSmartData {
    pub critical_warning: NvmeCriticalWarningFlags,
    pub temperature_celsius: Option<i32>,
    pub available_spare: u8,
    pub available_spare_threshold: u8,
    pub percentage_used: u8,
    pub health_percent: u8,
    pub data_units_read: u64,
    pub data_units_written: u64,
    pub total_bytes_read: u64,
    pub total_bytes_written: u64,
    pub power_cycles: u64,
    pub power_on_hours: u64,
    pub unsafe_shutdowns: u64,
    pub media_errors: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AtaSmartAttribute {
    pub id: u8,
    pub name: String,
    pub flags: u16,
    pub current: u8,
    pub worst: u8,
    pub raw_value: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AtaSmartData {
    pub reallocated_sectors: Option<u64>,
    pub power_on_hours: Option<u64>,
    pub power_cycles: Option<u64>,
    pub temperature_celsius: Option<i32>,
    pub reallocation_events: Option<u64>,
    pub current_pending_sectors: Option<u64>,
    pub uncorrectable_sectors: Option<u64>,
    pub remaining_life_percent: Option<u8>,
    pub total_lbas_written: Option<u64>,
    pub estimated_bytes_written: Option<u64>,
    pub attributes: Vec<AtaSmartAttribute>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedSmartPayload {
    Nvme(NvmeSmartData),
    Ata(AtaSmartData),
    Unavailable {
        requires_elevation: bool,
        reason: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmartEvaluation {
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
}

fn read_u16_le(buf: &[u8], offset: usize) -> Option<u16> {
    let slice = buf.get(offset..offset.checked_add(2)?)?;
    let bytes: [u8; 2] = slice.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

fn read_u128_le_clamped_u64(buf: &[u8], offset: usize) -> Option<u64> {
    let slice = buf.get(offset..offset.checked_add(16)?)?;
    let bytes: [u8; 16] = slice.try_into().ok()?;
    let val = u128::from_le_bytes(bytes);
    Some(u64::try_from(val).unwrap_or(u64::MAX))
}

fn read_u48_le(buf: &[u8], offset: usize) -> Option<u64> {
    let slice = buf.get(offset..offset.checked_add(6)?)?;
    let mut padded = [0u8; 8];
    padded[..6].copy_from_slice(slice);
    Some(u64::from_le_bytes(padded))
}

fn ata_attribute_name(id: u8) -> String {
    match id {
        0x01 => "读取错误率".to_string(),
        0x03 => "起转时间".to_string(),
        0x04 => "启停次数".to_string(),
        0x05 => "重映射扇区计数".to_string(),
        0x09 => "通电小时数".to_string(),
        0x0A => "起转重试次数".to_string(),
        0x0C => "通电次数".to_string(),
        0xBB => "报告的不可校正错误".to_string(),
        0xBC => "命令超时计数".to_string(),
        0xBE => "气流温度".to_string(),
        0xC2 => "设备温度".to_string(),
        0xC4 => "重映射事件计数".to_string(),
        0xC5 => "当前待映射扇区".to_string(),
        0xC6 => "不可校正扇区计数".to_string(),
        0xC7 => "UltraDMA CRC 错误".to_string(),
        0xCA => "剩余寿命百分比（百分比已用）".to_string(),
        0xE7 => "SSD 剩余寿命".to_string(),
        0xE9 => "介质磨损指标".to_string(),
        0xF1 => "累计写入 LBA 数".to_string(),
        0xF2 => "累计读取 LBA 数".to_string(),
        other => format!("属性 0x{other:02X}"),
    }
}

pub fn parse_nvme_health_log(buf: &[u8]) -> Result<NvmeSmartData, String> {
    let page = buf
        .get(..NVME_HEALTH_LOG_LEN)
        .ok_or_else(|| format!("NVMe Health Log 长度不足: {} < {}", buf.len(), NVME_HEALTH_LOG_LEN))?;

    if page.iter().all(|&b| b == 0) || page.iter().all(|&b| b == 0xFF) {
        return Err("NVMe Health Log 内容全为 0x00 或 0xFF，视为无效数据".to_string());
    }

    let raw_warning = *page.first().ok_or_else(|| "NVMe Health Log 缺少字节 0".to_string())?;
    let critical_warning = NvmeCriticalWarningFlags {
        raw: raw_warning,
        spare_below_threshold: raw_warning & 0x01 != 0,
        temperature_exceeded: raw_warning & 0x02 != 0,
        reliability_degraded: raw_warning & 0x04 != 0,
        read_only_mode: raw_warning & 0x08 != 0,
        volatile_backup_failed: raw_warning & 0x10 != 0,
    };

    let kelvin = read_u16_le(page, 1).ok_or_else(|| "NVMe Health Log 温度字段越界".to_string())?;
    let temperature_celsius = if (223..=423).contains(&kelvin) {
        Some(i32::from(kelvin) - 273)
    } else {
        None
    };

    let available_spare = *page.get(3).ok_or_else(|| "NVMe Health Log 缺少 available_spare".to_string())?;
    let available_spare_threshold = *page
        .get(4)
        .ok_or_else(|| "NVMe Health Log 缺少 available_spare_threshold".to_string())?;
    let percentage_used = *page.get(5).ok_or_else(|| "NVMe Health Log 缺少 percentage_used".to_string())?;
    let health_percent = 100u8.saturating_sub(percentage_used);

    let data_units_read = read_u128_le_clamped_u64(page, 32)
        .ok_or_else(|| "NVMe Health Log data_units_read 字段越界".to_string())?;
    let data_units_written = read_u128_le_clamped_u64(page, 48)
        .ok_or_else(|| "NVMe Health Log data_units_written 字段越界".to_string())?;
    let power_cycles = read_u128_le_clamped_u64(page, 112)
        .ok_or_else(|| "NVMe Health Log power_cycles 字段越界".to_string())?;
    let power_on_hours = read_u128_le_clamped_u64(page, 128)
        .ok_or_else(|| "NVMe Health Log power_on_hours 字段越界".to_string())?;
    let unsafe_shutdowns = read_u128_le_clamped_u64(page, 144)
        .ok_or_else(|| "NVMe Health Log unsafe_shutdowns 字段越界".to_string())?;
    let media_errors = read_u128_le_clamped_u64(page, 160)
        .ok_or_else(|| "NVMe Health Log media_errors 字段越界".to_string())?;

    Ok(NvmeSmartData {
        critical_warning,
        temperature_celsius,
        available_spare,
        available_spare_threshold,
        percentage_used,
        health_percent,
        data_units_read,
        data_units_written,
        total_bytes_read: data_units_read.saturating_mul(NVME_DATA_UNIT_BYTES),
        total_bytes_written: data_units_written.saturating_mul(NVME_DATA_UNIT_BYTES),
        power_cycles,
        power_on_hours,
        unsafe_shutdowns,
        media_errors,
    })
}

pub fn parse_ata_smart_attributes(buf: &[u8]) -> Result<AtaSmartData, String> {
    let page = buf
        .get(..ATA_SMART_DATA_LEN)
        .ok_or_else(|| format!("ATA SMART 属性表长度不足: {} < {}", buf.len(), ATA_SMART_DATA_LEN))?;

    if page.iter().all(|&b| b == 0) || page.iter().all(|&b| b == 0xFF) {
        return Err("ATA SMART 属性表内容全为 0x00 或 0xFF，视为无效数据".to_string());
    }

    let mut attributes = Vec::new();
    let mut reallocated_sectors = None;
    let mut power_on_hours = None;
    let mut power_cycles = None;
    let mut temp_c2 = None;
    let mut temp_be = None;
    let mut reallocation_events = None;
    let mut current_pending_sectors = None;
    let mut uncorrectable_sectors = None;
    let mut life_e7 = None;
    let mut life_e9 = None;
    let mut life_ca = None;
    let mut total_lbas_written = None;

    for i in 0..30 {
        let offset = 2 + i * 12;
        let Some(entry) = page.get(offset..offset + 12) else {
            break;
        };
        let id = entry[0];
        if id == 0 || id == 0xFF {
            continue;
        }
        let flags = read_u16_le(entry, 1).unwrap_or(0);
        let current = entry[3];
        let worst = entry[4];
        let raw_value = read_u48_le(entry, 5).unwrap_or(0);

        match id {
            0x05 => reallocated_sectors = Some(raw_value),
            0x09 => power_on_hours = Some(raw_value),
            0x0C => power_cycles = Some(raw_value),
            0xBE => {
                let t = i32::from((raw_value & 0xFF) as u8);
                if (0..=120).contains(&t) {
                    temp_be = Some(t);
                }
            }
            0xC2 => {
                let t = i32::from((raw_value & 0xFF) as u8);
                if (0..=120).contains(&t) {
                    temp_c2 = Some(t);
                }
            }
            0xC4 => reallocation_events = Some(raw_value),
            0xC5 => current_pending_sectors = Some(raw_value),
            0xC6 => uncorrectable_sectors = Some(raw_value),
            0xE7 => {
                if current <= 100 {
                    life_e7 = Some(current);
                }
            }
            0xE9 => {
                if current <= 100 {
                    life_e9 = Some(current);
                }
            }
            0xCA => {
                if raw_value <= 100 {
                    life_ca = Some(100u8.saturating_sub(raw_value as u8));
                } else if current <= 100 {
                    life_ca = Some(current);
                }
            }
            0xF1 => total_lbas_written = Some(raw_value),
            _ => {}
        }

        attributes.push(AtaSmartAttribute {
            id,
            name: ata_attribute_name(id),
            flags,
            current,
            worst,
            raw_value,
        });
    }

    if attributes.is_empty() {
        return Err("ATA SMART 属性表未解析到任何有效属性记录".to_string());
    }

    let temperature_celsius = temp_c2.or(temp_be);
    let remaining_life_percent = life_e7.or(life_e9).or(life_ca);
    let estimated_bytes_written = total_lbas_written
        .filter(|&v| v > 0)
        .map(|v| v.saturating_mul(ATA_SECTOR_BYTES));

    Ok(AtaSmartData {
        reallocated_sectors,
        power_on_hours,
        power_cycles,
        temperature_celsius,
        reallocation_events,
        current_pending_sectors,
        uncorrectable_sectors,
        remaining_life_percent,
        total_lbas_written,
        estimated_bytes_written,
        attributes,
    })
}

fn upgrade_status(current: &mut DiskHealthStatus, next: DiskHealthStatus) {
    let rank = |s: DiskHealthStatus| match s {
        DiskHealthStatus::Healthy => 0,
        DiskHealthStatus::Warning => 1,
        DiskHealthStatus::Critical => 2,
        DiskHealthStatus::RequiresElevation | DiskHealthStatus::Unsupported => 3,
    };
    if rank(next) > rank(*current) {
        *current = next;
    }
}

pub fn evaluate_disk_health(payload: &ParsedSmartPayload) -> SmartEvaluation {
    match payload {
        ParsedSmartPayload::Nvme(data) => {
            let mut status = DiskHealthStatus::Healthy;
            let mut warnings = Vec::new();

            if data.critical_warning.raw != 0 {
                upgrade_status(&mut status, DiskHealthStatus::Critical);
                let mut matched = false;
                if data.critical_warning.spare_below_threshold {
                    warnings.push("NVMe 临界告警位已置位：备用空间低于阈值".to_string());
                    matched = true;
                }
                if data.critical_warning.temperature_exceeded {
                    warnings.push("NVMe 临界告警位已置位：温度超限".to_string());
                    matched = true;
                }
                if data.critical_warning.reliability_degraded {
                    warnings.push("NVMe 临界告警位已置位：介质可靠性降级".to_string());
                    matched = true;
                }
                if data.critical_warning.read_only_mode {
                    warnings.push("NVMe 临界告警位已置位：设备已进入只读模式".to_string());
                    matched = true;
                }
                if data.critical_warning.volatile_backup_failed {
                    warnings.push("NVMe 临界告警位已置位：易失性缓存备份失效".to_string());
                    matched = true;
                }
                if !matched {
                    warnings.push(format!(
                        "NVMe 临界告警位已置位（原始标志位 0x{:02X}）",
                        data.critical_warning.raw
                    ));
                }
            }

            if data.media_errors > 0 {
                upgrade_status(&mut status, DiskHealthStatus::Critical);
                warnings.push(format!(
                    "NVMe 媒体错误数 > 0（共 {} 次），存在数据完整性风险",
                    data.media_errors
                ));
            }

            if data.available_spare_threshold > 0
                && data.available_spare < data.available_spare_threshold
            {
                upgrade_status(&mut status, DiskHealthStatus::Critical);
                warnings.push(format!(
                    "可用备用空间（{}%）已低于安全阈值（{}%）",
                    data.available_spare, data.available_spare_threshold
                ));
            }

            if data.health_percent <= 10 {
                upgrade_status(&mut status, DiskHealthStatus::Critical);
                warnings.push(format!(
                    "剩余寿命 ≤ 10%（当前 {}%），请尽快备份重要数据",
                    data.health_percent
                ));
            } else if data.health_percent <= 20 {
                upgrade_status(&mut status, DiskHealthStatus::Warning);
                warnings.push(format!(
                    "剩余寿命偏低（当前 {}%），建议提前备份",
                    data.health_percent
                ));
            }

            match data.temperature_celsius {
                Some(t) if t >= 80 => {
                    upgrade_status(&mut status, DiskHealthStatus::Critical);
                    warnings.push(format!(
                        "当前温度过高（{}°C ≥ 80°C），存在过热保护与掉速风险",
                        t
                    ));
                }
                Some(t) if t >= 70 => {
                    upgrade_status(&mut status, DiskHealthStatus::Warning);
                    warnings.push(format!("当前温度 ≥ 70°C（当前 {}°C），建议检查散热", t));
                }
                _ => {}
            }

            // NVMe `unsafe_shutdowns` frequently increments under Windows Fast Startup,
            // Modern Standby (S0ix), or APST transitions even on healthy drives (matching
            // CrystalDiskInfo / DiskGenius policy). Never escalate status from it alone;
            // only surface it as correlated context when real hardware errors exist.
            if data.unsafe_shutdowns >= 50
                && (data.media_errors > 0 || data.critical_warning.raw != 0)
            {
                warnings.push(format!(
                    "异常断电/不安全关机次数较多（{} 次），且已伴随底层告警或媒体错误，建议检查供电并备份",
                    data.unsafe_shutdowns
                ));
            }

            SmartEvaluation {
                status,
                health_percent: Some(data.health_percent),
                temperature_celsius: data.temperature_celsius,
                power_on_hours: Some(data.power_on_hours),
                power_cycles: Some(data.power_cycles),
                total_bytes_read: Some(data.total_bytes_read),
                total_bytes_written: Some(data.total_bytes_written),
                media_errors: Some(data.media_errors),
                unsafe_shutdowns: Some(data.unsafe_shutdowns),
                bad_sectors: None,
                warnings,
                status_note: None,
            }
        }
        ParsedSmartPayload::Ata(data) => {
            let mut status = DiskHealthStatus::Healthy;
            let mut warnings = Vec::new();

            let has_bad_sector_metric = data.reallocated_sectors.is_some()
                || data.current_pending_sectors.is_some()
                || data.uncorrectable_sectors.is_some();
            let bad_sectors = if has_bad_sector_metric {
                Some(
                    data.reallocated_sectors
                        .unwrap_or(0)
                        .saturating_add(data.current_pending_sectors.unwrap_or(0))
                        .saturating_add(data.uncorrectable_sectors.unwrap_or(0)),
                )
            } else {
                None
            };

            if let Some(n) = data.current_pending_sectors.filter(|&v| v > 0) {
                upgrade_status(&mut status, DiskHealthStatus::Critical);
                warnings.push(format!(
                    "存在 {} 个待映射坏扇区（Current Pending），读写可能出错",
                    n
                ));
            }

            if let Some(n) = data.uncorrectable_sectors.filter(|&v| v > 0) {
                upgrade_status(&mut status, DiskHealthStatus::Critical);
                warnings.push(format!(
                    "存在 {} 个不可校正坏扇区（Uncorrectable），存在数据损坏风险",
                    n
                ));
            }

            match data.reallocated_sectors {
                Some(n) if n >= 10 => {
                    upgrade_status(&mut status, DiskHealthStatus::Critical);
                    warnings.push(format!(
                        "重映射坏扇区过多（{} 个），磁盘介质存在物理退化",
                        n
                    ));
                }
                Some(n) if n > 0 => {
                    upgrade_status(&mut status, DiskHealthStatus::Warning);
                    warnings.push(format!(
                        "检测到 {} 个重映射扇区，建议持续关注并备份重要数据",
                        n
                    ));
                }
                _ => {}
            }

            if let Some(n) = data.reallocation_events.filter(|&v| v > 0) {
                upgrade_status(&mut status, DiskHealthStatus::Warning);
                warnings.push(format!("检测到 {} 次扇区重映射事件", n));
            }

            match data.remaining_life_percent {
                Some(p) if p <= 10 => {
                    upgrade_status(&mut status, DiskHealthStatus::Critical);
                    warnings.push(format!("剩余寿命 ≤ 10%（当前 {}%），请尽快备份数据", p));
                }
                Some(p) if p <= 20 => {
                    upgrade_status(&mut status, DiskHealthStatus::Warning);
                    warnings.push(format!("剩余寿命偏低（当前 {}%），建议提前规划更换", p));
                }
                _ => {}
            }

            match data.temperature_celsius {
                Some(t) if t >= 70 => {
                    upgrade_status(&mut status, DiskHealthStatus::Critical);
                    warnings.push(format!("当前温度 ≥ 70°C（当前 {}°C），存在过热风险", t));
                }
                Some(t) if t >= 60 => {
                    upgrade_status(&mut status, DiskHealthStatus::Warning);
                    warnings.push(format!("当前温度偏高（当前 {}°C），建议改善散热", t));
                }
                _ => {}
            }

            SmartEvaluation {
                status,
                health_percent: data.remaining_life_percent,
                temperature_celsius: data.temperature_celsius,
                power_on_hours: data.power_on_hours,
                power_cycles: data.power_cycles,
                total_bytes_read: None,
                total_bytes_written: data.estimated_bytes_written,
                media_errors: None,
                unsafe_shutdowns: None,
                bad_sectors,
                warnings,
                status_note: None,
            }
        }
        ParsedSmartPayload::Unavailable {
            requires_elevation,
            reason,
        } => {
            if *requires_elevation {
                SmartEvaluation {
                    status: DiskHealthStatus::RequiresElevation,
                    health_percent: None,
                    temperature_celsius: None,
                    power_on_hours: None,
                    power_cycles: None,
                    total_bytes_read: None,
                    total_bytes_written: None,
                    media_errors: None,
                    unsafe_shutdowns: None,
                    bad_sectors: None,
                    warnings: Vec::new(),
                    status_note: reason
                        .clone()
                        .or_else(|| Some("需以管理员身份运行 RepoSlim 读取该硬盘底层 S.M.A.R.T. 数据".to_string())),
                }
            } else {
                SmartEvaluation {
                    status: DiskHealthStatus::Unsupported,
                    health_percent: None,
                    temperature_celsius: None,
                    power_on_hours: None,
                    power_cycles: None,
                    total_bytes_read: None,
                    total_bytes_written: None,
                    media_errors: None,
                    unsafe_shutdowns: None,
                    bad_sectors: None,
                    warnings: Vec::new(),
                    status_note: reason
                        .clone()
                        .or_else(|| Some("该设备不支持或未透传原生 S.M.A.R.T. 数据".to_string())),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct NvmeFixture {
        critical_warning: u8,
        temp_kelvin: u16,
        spare: u8,
        spare_threshold: u8,
        percentage_used: u8,
        data_units_read: u128,
        data_units_written: u128,
        power_cycles: u128,
        power_on_hours: u128,
        unsafe_shutdowns: u128,
        media_errors: u128,
    }

    fn build_nvme_fixture(f: NvmeFixture) -> [u8; NVME_HEALTH_LOG_LEN] {
        let mut buf = [0u8; NVME_HEALTH_LOG_LEN];
        buf[0] = f.critical_warning;
        buf[1..3].copy_from_slice(&f.temp_kelvin.to_le_bytes());
        buf[3] = f.spare;
        buf[4] = f.spare_threshold;
        buf[5] = f.percentage_used;
        buf[32..48].copy_from_slice(&f.data_units_read.to_le_bytes());
        buf[48..64].copy_from_slice(&f.data_units_written.to_le_bytes());
        buf[112..128].copy_from_slice(&f.power_cycles.to_le_bytes());
        buf[128..144].copy_from_slice(&f.power_on_hours.to_le_bytes());
        buf[144..160].copy_from_slice(&f.unsafe_shutdowns.to_le_bytes());
        buf[160..176].copy_from_slice(&f.media_errors.to_le_bytes());
        buf
    }

    fn write_ata_attr(buf: &mut [u8; ATA_SMART_DATA_LEN], slot: usize, id: u8, current: u8, worst: u8, raw: u64) {
        let offset = 2 + slot * 12;
        buf[offset] = id;
        buf[offset + 1..offset + 3].copy_from_slice(&0x0032u16.to_le_bytes());
        buf[offset + 3] = current;
        buf[offset + 4] = worst;
        buf[offset + 5..offset + 11].copy_from_slice(&raw.to_le_bytes()[..6]);
    }

    #[test]
    fn nvme_healthy_fixture_parses_all_fields_and_evaluates_healthy() {
        let buf = build_nvme_fixture(NvmeFixture {
            critical_warning: 0x00,
            temp_kelvin: 311, // 38 C
            spare: 100,
            spare_threshold: 10,
            percentage_used: 6, // 94% health
            data_units_read: 2_000_000,
            data_units_written: 1_500_000,
            power_cycles: 420,
            power_on_hours: 1234,
            unsafe_shutdowns: 12,
            media_errors: 0,
        });
        let parsed = parse_nvme_health_log(&buf).expect("valid NVMe log");
        assert_eq!(parsed.temperature_celsius, Some(38));
        assert_eq!(parsed.health_percent, 94);
        assert_eq!(parsed.available_spare, 100);
        assert_eq!(parsed.total_bytes_read, 2_000_000 * 512_000);
        assert_eq!(parsed.total_bytes_written, 1_500_000 * 512_000);
        assert_eq!(parsed.power_cycles, 420);
        assert_eq!(parsed.power_on_hours, 1234);
        assert_eq!(parsed.unsafe_shutdowns, 12);
        assert_eq!(parsed.media_errors, 0);

        let eval = evaluate_disk_health(&ParsedSmartPayload::Nvme(parsed));
        assert_eq!(eval.status, DiskHealthStatus::Healthy);
        assert!(eval.warnings.is_empty());
        assert_eq!(eval.health_percent, Some(94));
    }

    #[test]
    fn nvme_critical_warning_media_errors_high_wear_and_overheat() {
        let buf = build_nvme_fixture(NvmeFixture {
            critical_warning: 0x0D, // spare + reliability + read-only
            temp_kelvin: 356,       // 83 C
            spare: 5,
            spare_threshold: 10,
            percentage_used: 95, // 5% remaining
            data_units_read: 500,
            data_units_written: 900,
            power_cycles: 900,
            power_on_hours: 9800,
            unsafe_shutdowns: 75,
            media_errors: 3,
        });
        let parsed = parse_nvme_health_log(&buf).expect("valid NVMe log");
        assert!(parsed.critical_warning.spare_below_threshold);
        assert!(parsed.critical_warning.reliability_degraded);
        assert!(parsed.critical_warning.read_only_mode);
        assert!(!parsed.critical_warning.temperature_exceeded);

        let eval = evaluate_disk_health(&ParsedSmartPayload::Nvme(parsed));
        assert_eq!(eval.status, DiskHealthStatus::Critical);
        assert!(eval.warnings.iter().any(|w| w.contains("临界告警位")));
        assert!(eval.warnings.iter().any(|w| w.contains("媒体错误数")));
        assert!(eval.warnings.iter().any(|w| w.contains("剩余寿命 ≤ 10%")));
        assert!(eval.warnings.iter().any(|w| w.contains("83°C")));
        assert!(eval.warnings.iter().any(|w| w.contains("异常断电")));
    }

    #[test]
    fn nvme_high_unsafe_shutdowns_alone_stays_healthy() {
        let buf = build_nvme_fixture(NvmeFixture {
            critical_warning: 0x00,
            temp_kelvin: 312, // 39 C
            spare: 100,
            spare_threshold: 10,
            percentage_used: 3, // 97% health
            data_units_read: 1_000_000,
            data_units_written: 800_000,
            power_cycles: 300,
            power_on_hours: 1500,
            unsafe_shutdowns: 260,
            media_errors: 0,
        });
        let parsed = parse_nvme_health_log(&buf).expect("valid NVMe log");
        let eval = evaluate_disk_health(&ParsedSmartPayload::Nvme(parsed));
        assert_eq!(eval.status, DiskHealthStatus::Healthy);
        assert!(eval.warnings.is_empty());
        assert_eq!(eval.unsafe_shutdowns, Some(260));
    }

    #[test]
    fn nvme_warning_temp_and_low_life() {
        let buf = build_nvme_fixture(NvmeFixture {
            critical_warning: 0x00,
            temp_kelvin: 344,
            spare: 80,
            spare_threshold: 10,
            percentage_used: 82,
            data_units_read: 10,
            data_units_written: 20,
            power_cycles: 50,
            power_on_hours: 200,
            unsafe_shutdowns: 10,
            media_errors: 0,
        });
        let parsed = parse_nvme_health_log(&buf).expect("valid NVMe log");
        let eval = evaluate_disk_health(&ParsedSmartPayload::Nvme(parsed));
        assert_eq!(eval.status, DiskHealthStatus::Warning);
        assert!(eval.warnings.iter().any(|w| w.contains("71°C")));
        assert!(eval.warnings.iter().any(|w| w.contains("18%")));
    }

    #[test]
    fn ata_healthy_fixture_parses_attributes_and_tbw() {
        let mut buf = [0u8; ATA_SMART_DATA_LEN];
        write_ata_attr(&mut buf, 0, 0x05, 100, 100, 0);
        write_ata_attr(&mut buf, 1, 0x09, 98, 98, 3456);
        write_ata_attr(&mut buf, 2, 0x0C, 99, 99, 512);
        write_ata_attr(&mut buf, 3, 0xC2, 65, 55, 0x002B_0010_0023); // 35 C in low byte
        write_ata_attr(&mut buf, 4, 0xC5, 100, 100, 0);
        write_ata_attr(&mut buf, 5, 0xC6, 100, 100, 0);
        write_ata_attr(&mut buf, 6, 0xE7, 92, 92, 0);
        write_ata_attr(&mut buf, 7, 0xF1, 100, 100, 2_000_000);

        let parsed = parse_ata_smart_attributes(&buf).expect("valid ATA SMART");
        assert_eq!(parsed.temperature_celsius, Some(35));
        assert_eq!(parsed.power_on_hours, Some(3456));
        assert_eq!(parsed.power_cycles, Some(512));
        assert_eq!(parsed.remaining_life_percent, Some(92));
        assert_eq!(parsed.estimated_bytes_written, Some(2_000_000 * 512));
        assert_eq!(parsed.attributes.len(), 8);

        let eval = evaluate_disk_health(&ParsedSmartPayload::Ata(parsed));
        assert_eq!(eval.status, DiskHealthStatus::Healthy);
        assert_eq!(eval.bad_sectors, Some(0));
        assert!(eval.warnings.is_empty());
    }

    #[test]
    fn ata_critical_pending_uncorrectable_reallocated_and_low_life() {
        let mut buf = [0u8; ATA_SMART_DATA_LEN];
        write_ata_attr(&mut buf, 0, 0x05, 80, 80, 12);
        write_ata_attr(&mut buf, 1, 0xC4, 90, 90, 4);
        write_ata_attr(&mut buf, 2, 0xC5, 95, 95, 2);
        write_ata_attr(&mut buf, 3, 0xC6, 95, 95, 1);
        write_ata_attr(&mut buf, 4, 0xBE, 28, 20, 72);
        write_ata_attr(&mut buf, 5, 0xE7, 8, 8, 0);

        let parsed = parse_ata_smart_attributes(&buf).expect("valid ATA SMART");
        let eval = evaluate_disk_health(&ParsedSmartPayload::Ata(parsed));
        assert_eq!(eval.status, DiskHealthStatus::Critical);
        assert_eq!(eval.bad_sectors, Some(15));
        assert!(eval.warnings.iter().any(|w| w.contains("待映射坏扇区")));
        assert!(eval.warnings.iter().any(|w| w.contains("不可校正坏扇区")));
        assert!(eval.warnings.iter().any(|w| w.contains("重映射坏扇区过多")));
        assert!(eval.warnings.iter().any(|w| w.contains("剩余寿命 ≤ 10%")));
        assert!(eval.warnings.iter().any(|w| w.contains("72°C")));
    }

    #[test]
    fn ata_warning_reallocated_and_warm_temp() {
        let mut buf = [0u8; ATA_SMART_DATA_LEN];
        write_ata_attr(&mut buf, 0, 0x05, 99, 99, 3);
        write_ata_attr(&mut buf, 1, 0xC2, 38, 35, 62);
        write_ata_attr(&mut buf, 2, 0xCA, 85, 85, 15); // 85% remaining

        let parsed = parse_ata_smart_attributes(&buf).expect("valid ATA SMART");
        assert_eq!(parsed.remaining_life_percent, Some(85));
        let eval = evaluate_disk_health(&ParsedSmartPayload::Ata(parsed));
        assert_eq!(eval.status, DiskHealthStatus::Warning);
        assert_eq!(eval.bad_sectors, Some(3));
        assert!(eval.warnings.iter().any(|w| w.contains("3 个重映射扇区")));
        assert!(eval.warnings.iter().any(|w| w.contains("62°C")));
    }

    #[test]
    fn rejects_short_and_malformed_buffers_fail_closed() {
        assert!(parse_nvme_health_log(&[0u8; 64]).is_err());
        assert!(parse_nvme_health_log(&[0u8; NVME_HEALTH_LOG_LEN]).is_err());
        assert!(parse_nvme_health_log(&[0xFFu8; NVME_HEALTH_LOG_LEN]).is_err());

        assert!(parse_ata_smart_attributes(&[0u8; 100]).is_err());
        assert!(parse_ata_smart_attributes(&[0u8; ATA_SMART_DATA_LEN]).is_err());
        assert!(parse_ata_smart_attributes(&[0xFFu8; ATA_SMART_DATA_LEN]).is_err());

        // Non-zero header byte but no valid attribute slots
        let mut empty_attrs = [0u8; ATA_SMART_DATA_LEN];
        empty_attrs[0] = 0x10;
        assert!(parse_ata_smart_attributes(&empty_attrs).is_err());
    }

    #[test]
    fn evaluates_unavailable_elevation_and_unsupported_states() {
        let elev = evaluate_disk_health(&ParsedSmartPayload::Unavailable {
            requires_elevation: true,
            reason: None,
        });
        assert_eq!(elev.status, DiskHealthStatus::RequiresElevation);
        assert!(elev.status_note.as_deref().unwrap_or("").contains("管理员"));

        let unsup = evaluate_disk_health(&ParsedSmartPayload::Unavailable {
            requires_elevation: false,
            reason: Some("USB 桥接器未透传".to_string()),
        });
        assert_eq!(unsup.status, DiskHealthStatus::Unsupported);
        assert_eq!(unsup.status_note.as_deref(), Some("USB 桥接器未透传"));
    }
}
