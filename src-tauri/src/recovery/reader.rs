//! Pure cross-platform read-only block reader abstraction, aligned unaligned-slice
//! helper, in-memory strict-alignment reader, and fault-injecting test wrapper.

use std::fmt;
use std::ops::Range;

pub use crate::disk_smart::surface_scan::AlignedBuffer;

/// Read failure classification distinguishing recoverable media errors from fatal disconnects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadFault {
    MediaError {
        offset: u64,
        len: usize,
        message: String,
    },
    Disconnected {
        message: String,
    },
    Cancelled,
    OutOfBounds {
        offset: u64,
        len: usize,
        volume_size: u64,
    },
    InvalidAlignment {
        offset: u64,
        len: usize,
        sector_size: u32,
    },
}

impl fmt::Display for ReadFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MediaError {
                offset,
                len,
                message,
            } => write!(f, "介质读取错误（偏移 {offset}, 长度 {len}）：{message}"),
            Self::Disconnected { message } => write!(f, "设备已断开连接：{message}"),
            Self::Cancelled => write!(f, "操作已取消"),
            Self::OutOfBounds {
                offset,
                len,
                volume_size,
            } => write!(
                f,
                "读取越界（偏移 {offset}, 长度 {len}, 卷大小 {volume_size}）"
            ),
            Self::InvalidAlignment {
                offset,
                len,
                sector_size,
            } => write!(
                f,
                "只读 I/O 未按扇区对齐（偏移 {offset}, 长度 {len}, 扇区 {sector_size}）"
            ),
        }
    }
}

impl std::error::Error for ReadFault {}

/// Read-only random-access volume interface.
/// Implementations enforcing `FILE_FLAG_NO_BUFFERING` semantics require `offset` and
/// `buf.len()` to be multiples of `sector_size()`.
pub trait VolumeReader {
    fn volume_size(&self) -> u64;
    fn sector_size(&self) -> u32;
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, ReadFault>;
}

impl VolumeReader for Box<dyn VolumeReader> {
    fn volume_size(&self) -> u64 {
        (**self).volume_size()
    }

    fn sector_size(&self) -> u32 {
        (**self).sector_size()
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, ReadFault> {
        (**self).read_at(offset, buf)
    }
}

const UNALIGNED_CHUNK_MAX_BYTES: usize = 1024 * 1024;

/// Reads an arbitrary byte range `[offset, offset + out.len())` from a sector-aligned
/// [`VolumeReader`] using bounded [`AlignedBuffer`] staging chunks.
///
/// Enables reading 1024-byte MFT records or unaligned tails from 4Kn (`sector_size = 4096`) drives.
pub fn read_exact_unaligned(
    reader: &mut dyn VolumeReader,
    offset: u64,
    out: &mut [u8],
) -> Result<(), ReadFault> {
    if out.is_empty() {
        return Ok(());
    }
    let sector_u32 = reader.sector_size();
    if sector_u32 == 0 || !sector_u32.is_power_of_two() || sector_u32 > 65_536 {
        return Err(ReadFault::InvalidAlignment {
            offset,
            len: out.len(),
            sector_size: sector_u32,
        });
    }
    let sector = u64::from(sector_u32);
    let volume_size = reader.volume_size();
    let req_len_u64 = u64::try_from(out.len()).map_err(|_| ReadFault::OutOfBounds {
        offset,
        len: out.len(),
        volume_size,
    })?;
    let end = offset
        .checked_add(req_len_u64)
        .ok_or(ReadFault::OutOfBounds {
            offset,
            len: out.len(),
            volume_size,
        })?;
    if end > volume_size {
        return Err(ReadFault::OutOfBounds {
            offset,
            len: out.len(),
            volume_size,
        });
    }

    let aligned_start = offset - (offset % sector);
    let rem = end % sector;
    let aligned_end = if rem == 0 {
        end
    } else {
        end.checked_add(sector - rem).ok_or(ReadFault::OutOfBounds {
            offset,
            len: out.len(),
            volume_size,
        })?
    };

    // If volume_size itself is not a multiple of sector_size, clamp only if aligned_end overshoots.
    let total_aligned = aligned_end.checked_sub(aligned_start).ok_or(ReadFault::OutOfBounds {
        offset,
        len: out.len(),
        volume_size,
    })?;
    let align_bytes = usize::try_from(sector_u32.max(4096)).unwrap_or(4096);
    let sector_usize = usize::try_from(sector_u32).unwrap_or(512);
    let max_chunk_u64 = u64::try_from(UNALIGNED_CHUNK_MAX_BYTES - (UNALIGNED_CHUNK_MAX_BYTES % sector_usize))
        .unwrap_or(sector);
    let alloc_len = usize::try_from(total_aligned.min(max_chunk_u64.max(sector)))
        .unwrap_or(sector_usize);
    let mut staging = AlignedBuffer::new(alloc_len, align_bytes).map_err(|msg| ReadFault::MediaError {
        offset,
        len: out.len(),
        message: msg,
    })?;

    let mut cursor = aligned_start;
    let mut written = 0usize;
    while written < out.len() {
        let remaining_aligned = aligned_end.saturating_sub(cursor);
        let chunk_len = usize::try_from(remaining_aligned.min(staging.len() as u64))
            .unwrap_or(staging.len());
        let read_n = reader.read_at(cursor, &mut staging.as_mut_slice()[..chunk_len])?;
        let expected_min = usize::try_from(volume_size.saturating_sub(cursor).min(chunk_len as u64))
            .unwrap_or(chunk_len);
        if read_n < expected_min {
            return Err(ReadFault::OutOfBounds {
                offset: cursor,
                len: chunk_len,
                volume_size,
            });
        }

        let copy_start_in_vol = offset.max(cursor);
        let copy_end_in_vol = end.min(cursor.saturating_add(chunk_len as u64));
        if copy_end_in_vol > copy_start_in_vol {
            let src_start = usize::try_from(copy_start_in_vol - cursor).map_err(|_| ReadFault::OutOfBounds {
                offset,
                len: out.len(),
                volume_size,
            })?;
            let copy_len = usize::try_from(copy_end_in_vol - copy_start_in_vol).map_err(|_| ReadFault::OutOfBounds {
                offset,
                len: out.len(),
                volume_size,
            })?;
            out[written..written + copy_len]
                .copy_from_slice(&staging.as_slice()[src_start..src_start + copy_len]);
            written += copy_len;
        }
        cursor = cursor.saturating_add(chunk_len as u64);
    }
    Ok(())
}

/// Strict in-memory volume reader enforcing sector alignment identical to Windows
/// `FILE_FLAG_NO_BUFFERING` rules so unit tests catch alignment bugs deterministically.
pub struct SliceVolumeReader<'a> {
    data: &'a [u8],
    sector_size: u32,
}

impl<'a> SliceVolumeReader<'a> {
    pub fn new(data: &'a [u8], sector_size: u32) -> Result<Self, ReadFault> {
        if !sector_size.is_power_of_two() || !(512..=4096).contains(&sector_size) {
            return Err(ReadFault::InvalidAlignment {
                offset: 0,
                len: 0,
                sector_size,
            });
        }
        Ok(Self { data, sector_size })
    }
}

impl VolumeReader for SliceVolumeReader<'_> {
    fn volume_size(&self) -> u64 {
        u64::try_from(self.data.len()).unwrap_or(u64::MAX)
    }

    fn sector_size(&self) -> u32 {
        self.sector_size
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, ReadFault> {
        let sector = u64::from(self.sector_size);
        let len_u64 = u64::try_from(buf.len()).map_err(|_| ReadFault::OutOfBounds {
            offset,
            len: buf.len(),
            volume_size: self.volume_size(),
        })?;
        if !offset.is_multiple_of(sector) || !len_u64.is_multiple_of(sector) {
            return Err(ReadFault::InvalidAlignment {
                offset,
                len: buf.len(),
                sector_size: self.sector_size,
            });
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let vol_size = self.volume_size();
        let aligned_vol_end = if vol_size.is_multiple_of(sector) {
            vol_size
        } else {
            vol_size
                .checked_add(sector - (vol_size % sector))
                .ok_or(ReadFault::OutOfBounds {
                    offset,
                    len: buf.len(),
                    volume_size: vol_size,
                })?
        };
        let end = offset.checked_add(len_u64).ok_or(ReadFault::OutOfBounds {
            offset,
            len: buf.len(),
            volume_size: vol_size,
        })?;
        if offset >= vol_size || end > aligned_vol_end {
            return Err(ReadFault::OutOfBounds {
                offset,
                len: buf.len(),
                volume_size: vol_size,
            });
        }
        let start_usize = usize::try_from(offset).map_err(|_| ReadFault::OutOfBounds {
            offset,
            len: buf.len(),
            volume_size: vol_size,
        })?;
        let avail = usize::try_from((vol_size - offset).min(len_u64)).map_err(|_| {
            ReadFault::OutOfBounds {
                offset,
                len: buf.len(),
                volume_size: vol_size,
            }
        })?;
        let end_usize = start_usize
            .checked_add(avail)
            .ok_or(ReadFault::OutOfBounds {
                offset,
                len: buf.len(),
                volume_size: vol_size,
            })?;
        buf[..avail].copy_from_slice(&self.data[start_usize..end_usize]);
        if avail < buf.len() {
            buf[avail..].fill(0);
        }
        Ok(avail)
    }
}

/// Wrapper reader injecting deterministic media bad-sector faults and device disconnects
/// for testing chunk skipping and sector-level zero-fill fallback.
pub struct FaultInjectingReader<R> {
    inner: R,
    media_faults: Vec<Range<u64>>,
    disconnect_at_offset: Option<u64>,
}

impl<R: VolumeReader> FaultInjectingReader<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            media_faults: Vec::new(),
            disconnect_at_offset: None,
        }
    }

    pub fn inject_media_fault(&mut self, range: Range<u64>) {
        if range.start < range.end {
            self.media_faults.push(range);
        }
    }

    pub fn inject_disconnect_at(&mut self, offset: u64) {
        self.disconnect_at_offset = Some(offset);
    }

    pub fn inner_mut(&mut self) -> &mut R {
        &mut self.inner
    }
}

impl<R: VolumeReader> VolumeReader for FaultInjectingReader<R> {
    fn volume_size(&self) -> u64 {
        self.inner.volume_size()
    }

    fn sector_size(&self) -> u32 {
        self.inner.sector_size()
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, ReadFault> {
        let len_u64 = u64::try_from(buf.len()).unwrap_or(u64::MAX);
        let end = offset.saturating_add(len_u64);
        if let Some(disc_off) = self.disconnect_at_offset {
            if offset >= disc_off || end > disc_off {
                return Err(ReadFault::Disconnected {
                    message: format!("模拟设备在偏移 {disc_off} 断开"),
                });
            }
        }
        if self
            .media_faults
            .iter()
            .any(|r| offset < r.end && end > r.start)
        {
            return Err(ReadFault::MediaError {
                offset,
                len: buf.len(),
                message: "模拟 CRC 坏扇区读取失败".to_string(),
            });
        }
        self.inner.read_at(offset, buf)
    }
}
