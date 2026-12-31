//! Pure cross-platform compact binary IPC protocol for the headless read-only recovery worker.
//!
//! Design invariants:
//! - Zero JSON/Base64 encoding on raw disk bytes (little-endian framed binary stream).
//! - Strictly read-only request opcodes (`Ping`, `OpenVolume`, `ReadAt`, `QueryVolumeBitmap`,
//!   `CloseVolume`, `Shutdown`); zero file creation or write-to-disk primitives exist here.
//! - Hard frame and payload caps (`MAX_FRAME_PAYLOAD_BYTES = 16 MiB`, `MAX_READ_AT_BYTES = 8 MiB`,
//!   `MAX_BITMAP_BYTES = 128 MiB` streamed in `4 MiB` chunks) prevent OOM and panics on malformed
//!   or adversarial input.
//! - Generic over `S: Read + Write` so Windows and macOS CI run identical end-to-end tests.

use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use diskops_proto::{is_valid_sha256_hex, sanitize_sector_size, DiskFingerprint, PartitionStyle};

use crate::recovery::ntfs::scanner::{VolumeBitmapView, MAX_BITMAP_BYTES};
use crate::recovery::part_search::types::{ByteRange, DiskSearchGeometry};
use crate::recovery::reader::{ReadFault, VolumeReader};

pub const PROTOCOL_MAGIC: [u8; 4] = *b"RSRW";
pub const PROTOCOL_VERSION: u16 = 1;
pub const FRAME_HEADER_LEN: usize = 16;

/// Hard upper bound for any single frame payload (prevents OOM on malformed length prefixes).
pub const MAX_FRAME_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;
/// Hard upper bound for a single `ReadAt` request/response payload.
pub const MAX_READ_AT_BYTES: usize = 8 * 1024 * 1024;
/// Chunk size used when streaming `VolumeBitmapView` over the pipe.
pub const BITMAP_CHUNK_BYTES: usize = 4 * 1024 * 1024;
/// Hard upper bound for UTF-8 error/fault messages inside protocol frames.
pub const MAX_ERROR_MESSAGE_BYTES: usize = 4096;
/// Hard upper bound for optional string fields inside [`PhysicalDiskOpenMeta`].
pub const MAX_PHYSICAL_META_STRING_BYTES: usize = 512;
/// Hard upper bound for partition interval lists inside [`PhysicalDiskOpenMeta`].
pub const MAX_PHYSICAL_META_RANGES: usize = 1024;

/// Canonical error prefix emitted when the worker exits cleanly after its 15-minute idle timeout.
pub const ERR_WORKER_IDLE_DISCONNECTED: &str = "WORKER_IDLE_DISCONNECTED";
/// Canonical error prefix emitted when a disk's 5-tuple fingerprint changed across open/reconnect.
pub const ERR_DISK_FINGERPRINT_CHANGED: &str = "DISK_FINGERPRINT_CHANGED";

// Request opcodes (client -> worker).
pub const OP_PING: u16 = 0x0001;
pub const OP_OPEN_VOLUME: u16 = 0x0002;
pub const OP_READ_AT: u16 = 0x0003;
pub const OP_QUERY_VOLUME_BITMAP: u16 = 0x0004;
pub const OP_CLOSE_VOLUME: u16 = 0x0005;
pub const OP_SHUTDOWN: u16 = 0x0006;
pub const OP_OPEN_PHYSICAL_DISK: u16 = 0x0007;

// Response opcodes (worker -> client).
pub const OP_RESP_OK: u16 = 0x8001;
pub const OP_RESP_VOLUME_OPENED: u16 = 0x8002;
pub const OP_RESP_READ_DATA: u16 = 0x8003;
pub const OP_RESP_BITMAP_NONE: u16 = 0x8004;
pub const OP_RESP_BITMAP_META: u16 = 0x8005;
pub const OP_RESP_BITMAP_CHUNK: u16 = 0x8006;
pub const OP_RESP_BITMAP_END: u16 = 0x8007;
pub const OP_RESP_PHYSICAL_DISK_OPENED: u16 = 0x8008;
pub const OP_RESP_READ_FAULT: u16 = 0x8010;
pub const OP_RESP_ERROR: u16 = 0x80FF;

// PhysicalDiskOpenMeta flag bits.
const FLAG_READ_ONLY: u32 = 1 << 0;
const FLAG_OFFLINE: u32 = 1 << 1;
const FLAG_VIRTUAL_DISK: u32 = 1 << 2;
const FLAG_LDM_DYNAMIC: u32 = 1 << 3;
const FLAG_STORAGE_SPACES: u32 = 1 << 4;
const FLAG_SYSTEM_DISK: u32 = 1 << 5;
const FLAG_HAS_GPT_FIRST_USABLE_LBA: u32 = 1 << 6;
const FLAG_HAS_GPT_LAST_USABLE_LBA: u32 = 1 << 7;
const FLAGS_VALID_MASK: u32 = 0xFF;

// ReadFault wire tags.
const FAULT_MEDIA_ERROR: u8 = 1;
const FAULT_DISCONNECTED: u8 = 2;
const FAULT_CANCELLED: u8 = 3;
const FAULT_OUT_OF_BOUNDS: u8 = 4;
const FAULT_INVALID_ALIGNMENT: u8 = 5;

// Worker error wire tags.
const ERR_ACCESS_DENIED: u8 = 1;
const ERR_INVALID_REQUEST: u8 = 2;
const ERR_NO_VOLUME_OPEN: u8 = 3;
const ERR_IO: u8 = 4;
const ERR_WORKER_IDLE: u8 = 5;

/// Fixed-size 16-byte frame header (`magic[4] | version: u16 | opcode: u16 | req_id: u32 | payload_len: u32`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub version: u16,
    pub opcode: u16,
    pub req_id: u32,
    pub payload_len: u32,
}

/// Framing and decoding errors (all non-panicking).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    Eof,
    IdleTimeout,
    InvalidMagic,
    UnsupportedVersion(u16),
    FrameTooLarge { len: usize, max: usize },
    UnknownOpcode(u16),
    MalformedPayload(&'static str),
    ReqIdMismatch { expected: u32, actual: u32 },
    Io(String),
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Eof => write!(f, "IPC 通道已关闭"),
            Self::IdleTimeout => write!(f, "只读提权助手空闲超时已正常退出"),
            Self::InvalidMagic => write!(f, "IPC 协议帧魔数无效"),
            Self::UnsupportedVersion(v) => write!(f, "IPC 协议版本不受支持：{v}"),
            Self::FrameTooLarge { len, max } => {
                write!(f, "IPC 协议帧超出长度上限（{len} > {max}）")
            }
            Self::UnknownOpcode(op) => write!(f, "未知 IPC 指令码：0x{op:04X}"),
            Self::MalformedPayload(reason) => write!(f, "IPC 协议载荷格式异常：{reason}"),
            Self::ReqIdMismatch { expected, actual } => {
                write!(f, "IPC 请求序号不匹配（期望 {expected}，收到 {actual}）")
            }
            Self::Io(msg) => write!(f, "IPC 通道 I/O 失败：{msg}"),
        }
    }
}

impl std::error::Error for ProtocolError {}

/// Volume geometry returned when the worker opens a logical volume read-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenedVolumeMeta {
    pub volume_size: u64,
    pub sector_size: u32,
    pub buffer_align_bytes: u32,
}

/// Physical disk geometry, 5-tuple fingerprint, flags, and live layout returned by
/// `OP_RESP_PHYSICAL_DISK_OPENED`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhysicalDiskOpenMeta {
    pub disk_size_bytes: u64,
    pub logical_sector_size: u32,
    pub physical_sector_size: u32,
    pub buffer_align_bytes: u32,
    pub fingerprint: DiskFingerprint,
    pub is_read_only: bool,
    pub is_offline: bool,
    pub is_virtual_disk: bool,
    pub is_ldm_dynamic: bool,
    pub is_storage_spaces: bool,
    pub is_system_disk: bool,
    pub live_partitions: Vec<ByteRange>,
    pub mbr_extended_containers: Vec<ByteRange>,
    pub gpt_first_usable_lba: Option<u64>,
    pub gpt_last_usable_lba: Option<u64>,
}

impl PhysicalDiskOpenMeta {
    /// Converts physical-disk metadata into [`DiskSearchGeometry`] for `part_search`,
    /// preserving partition style, live ranges, MBR extended containers, and GPT usable LBAs.
    pub fn to_search_geometry(&self) -> DiskSearchGeometry {
        DiskSearchGeometry {
            disk_size_bytes: self.disk_size_bytes,
            logical_sector_size: self.logical_sector_size,
            partition_style: self.fingerprint.partition_style,
            live_partitions: self.live_partitions.clone(),
            mbr_extended_containers: self.mbr_extended_containers.clone(),
            gpt_first_usable_lba: self.gpt_first_usable_lba,
            gpt_last_usable_lba: self.gpt_last_usable_lba,
        }
    }
}

impl From<&PhysicalDiskOpenMeta> for DiskSearchGeometry {
    fn from(meta: &PhysicalDiskOpenMeta) -> Self {
        meta.to_search_geometry()
    }
}

/// Worker-side error kind carried in `OP_RESP_ERROR`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerErrorKind {
    AccessDenied,
    InvalidRequest,
    NoVolumeOpen,
    IoError,
    WorkerIdleDisconnected,
}

/// Open failure classification for [`WorkerVolumeOpener`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerOpenError {
    AccessDenied(String),
    Io(String),
}

/// Decoded client-to-worker request payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerRequest {
    Ping,
    OpenVolume { drive_letter: char },
    OpenPhysicalDisk { disk_number: u32 },
    ReadAt { offset: u64, len: u32 },
    QueryVolumeBitmap,
    CloseVolume,
    Shutdown,
}

/// Decoded worker-to-client response payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerResponse {
    Ok,
    VolumeOpened(OpenedVolumeMeta),
    PhysicalDiskOpened(Box<PhysicalDiskOpenMeta>),
    ReadData(Vec<u8>),
    BitmapNone,
    BitmapMeta {
        total_clusters: u64,
        total_bytes: u64,
    },
    BitmapChunk(Vec<u8>),
    BitmapEnd,
    ReadFault(ReadFault),
    Error {
        kind: WorkerErrorKind,
        message: String,
    },
}

/// Client-side error returned by [`RemoteVolumeClient`], [`RemoteVolumeReader`], and
/// [`RemotePhysicalDiskReader`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientError {
    AccessDenied(String),
    WorkerIdleDisconnected(String),
    FingerprintChanged {
        mismatched_fields: Vec<&'static str>,
        message: String,
    },
    Disconnected(String),
    Protocol(String),
    WorkerIo(String),
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AccessDenied(msg) => write!(f, "{msg}"),
            Self::WorkerIdleDisconnected(msg) => write!(f, "{msg}"),
            Self::FingerprintChanged { message, .. } => write!(f, "{message}"),
            Self::Disconnected(msg) => write!(f, "{msg}"),
            Self::Protocol(msg) => write!(f, "{msg}"),
            Self::WorkerIo(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for ClientError {}

/// Encodes a 16-byte frame header without allocation.
pub fn encode_frame_header(header: FrameHeader) -> [u8; FRAME_HEADER_LEN] {
    let mut out = [0u8; FRAME_HEADER_LEN];
    out[0..4].copy_from_slice(&PROTOCOL_MAGIC);
    out[4..6].copy_from_slice(&header.version.to_le_bytes());
    out[6..8].copy_from_slice(&header.opcode.to_le_bytes());
    out[8..12].copy_from_slice(&header.req_id.to_le_bytes());
    out[12..16].copy_from_slice(&header.payload_len.to_le_bytes());
    out
}

/// Decodes and validates a 16-byte frame header BEFORE any payload allocation.
pub fn decode_frame_header(buf: &[u8]) -> Result<FrameHeader, ProtocolError> {
    if buf.len() < FRAME_HEADER_LEN {
        return Err(ProtocolError::MalformedPayload("帧头长度不足 16 字节"));
    }
    if buf[0..4] != PROTOCOL_MAGIC {
        return Err(ProtocolError::InvalidMagic);
    }
    let version = u16::from_le_bytes([buf[4], buf[5]]);
    if version != PROTOCOL_VERSION {
        return Err(ProtocolError::UnsupportedVersion(version));
    }
    let opcode = u16::from_le_bytes([buf[6], buf[7]]);
    let req_id = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
    let payload_len = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
    let payload_len_usize = usize::try_from(payload_len).map_err(|_| ProtocolError::FrameTooLarge {
        len: usize::MAX,
        max: MAX_FRAME_PAYLOAD_BYTES,
    })?;
    if payload_len_usize > MAX_FRAME_PAYLOAD_BYTES {
        return Err(ProtocolError::FrameTooLarge {
            len: payload_len_usize,
            max: MAX_FRAME_PAYLOAD_BYTES,
        });
    }
    Ok(FrameHeader {
        version,
        opcode,
        req_id,
        payload_len,
    })
}

/// Writes one framed binary message and flushes the stream.
pub fn write_frame<W: Write>(
    writer: &mut W,
    opcode: u16,
    req_id: u32,
    payload: &[u8],
) -> Result<(), ProtocolError> {
    if payload.len() > MAX_FRAME_PAYLOAD_BYTES {
        return Err(ProtocolError::FrameTooLarge {
            len: payload.len(),
            max: MAX_FRAME_PAYLOAD_BYTES,
        });
    }
    let payload_len = u32::try_from(payload.len()).map_err(|_| ProtocolError::FrameTooLarge {
        len: payload.len(),
        max: MAX_FRAME_PAYLOAD_BYTES,
    })?;
    let header = encode_frame_header(FrameHeader {
        version: PROTOCOL_VERSION,
        opcode,
        req_id,
        payload_len,
    });
    writer
        .write_all(&header)
        .map_err(|e| ProtocolError::Io(e.to_string()))?;
    if !payload.is_empty() {
        writer
            .write_all(payload)
            .map_err(|e| ProtocolError::Io(e.to_string()))?;
    }
    writer.flush().map_err(|e| ProtocolError::Io(e.to_string()))
}

/// Reads one framed binary message strictly enforcing `MAX_FRAME_PAYLOAD_BYTES` before allocation.
/// Distinguishes clean EOF at frame boundary (`ProtocolError::Eof`) from mid-frame truncation.
pub fn read_frame<R: Read>(reader: &mut R) -> Result<(FrameHeader, Vec<u8>), ProtocolError> {
    let mut header_buf = [0u8; FRAME_HEADER_LEN];
    match reader.read(&mut header_buf[..1]) {
        Ok(0) => return Err(ProtocolError::Eof),
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::TimedOut => return Err(ProtocolError::IdleTimeout),
        Err(e) => return Err(ProtocolError::Io(e.to_string())),
    }
    reader
        .read_exact(&mut header_buf[1..])
        .map_err(|e| ProtocolError::Io(e.to_string()))?;

    let header = decode_frame_header(&header_buf)?;
    let len = header.payload_len as usize;
    if len == 0 {
        return Ok((header, Vec::new()));
    }
    let mut payload = vec![0u8; len];
    reader
        .read_exact(&mut payload)
        .map_err(|e| ProtocolError::Io(e.to_string()))?;
    Ok((header, payload))
}

fn push_bounded_utf8(out: &mut Vec<u8>, text: &str) {
    let mut end = text.len().min(MAX_ERROR_MESSAGE_BYTES);
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let slice = &text.as_bytes()[..end];
    out.extend_from_slice(&(slice.len() as u32).to_le_bytes());
    out.extend_from_slice(slice);
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, ProtocolError> {
    let end = off
        .checked_add(4)
        .ok_or(ProtocolError::MalformedPayload("整数偏移溢出"))?;
    let slice = buf
        .get(off..end)
        .ok_or(ProtocolError::MalformedPayload("u32 字段截断"))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(buf: &[u8], off: usize) -> Result<u64, ProtocolError> {
    let end = off
        .checked_add(8)
        .ok_or(ProtocolError::MalformedPayload("整数偏移溢出"))?;
    let slice = buf
        .get(off..end)
        .ok_or(ProtocolError::MalformedPayload("u64 字段截断"))?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn read_bounded_utf8(buf: &[u8], off: usize) -> Result<String, ProtocolError> {
    let msg_len = read_u32_le(buf, off)? as usize;
    if msg_len > MAX_ERROR_MESSAGE_BYTES {
        return Err(ProtocolError::MalformedPayload("错误消息超出长度上限"));
    }
    let start = off
        .checked_add(4)
        .ok_or(ProtocolError::MalformedPayload("消息偏移溢出"))?;
    let end = start
        .checked_add(msg_len)
        .ok_or(ProtocolError::MalformedPayload("消息长度溢出"))?;
    if end != buf.len() {
        return Err(ProtocolError::MalformedPayload("消息字段长度与帧不匹配"));
    }
    let slice = buf
        .get(start..end)
        .ok_or(ProtocolError::MalformedPayload("消息内容截断"))?;
    Ok(String::from_utf8_lossy(slice).into_owned())
}

fn push_opt_utf8(
    out: &mut Vec<u8>,
    value: Option<&str>,
    max_len: usize,
) -> Result<(), ProtocolError> {
    match value {
        None => {
            out.push(0);
            Ok(())
        }
        Some(s) => {
            if s.len() > max_len {
                return Err(ProtocolError::MalformedPayload("物理盘元数据字符串超出上限"));
            }
            out.push(1);
            out.extend_from_slice(&(s.len() as u32).to_le_bytes());
            out.extend_from_slice(s.as_bytes());
            Ok(())
        }
    }
}

fn read_opt_utf8_at(
    buf: &[u8],
    cursor: &mut usize,
    max_len: usize,
) -> Result<Option<String>, ProtocolError> {
    let &tag = buf
        .get(*cursor)
        .ok_or(ProtocolError::MalformedPayload("可选字符串标记截断"))?;
    *cursor = cursor
        .checked_add(1)
        .ok_or(ProtocolError::MalformedPayload("偏移溢出"))?;
    match tag {
        0 => Ok(None),
        1 => {
            let len = read_u32_le(buf, *cursor)? as usize;
            if len > max_len {
                return Err(ProtocolError::MalformedPayload("物理盘元数据字符串超出上限"));
            }
            let start = cursor
                .checked_add(4)
                .ok_or(ProtocolError::MalformedPayload("偏移溢出"))?;
            let end = start
                .checked_add(len)
                .ok_or(ProtocolError::MalformedPayload("偏移溢出"))?;
            let slice = buf
                .get(start..end)
                .ok_or(ProtocolError::MalformedPayload("可选字符串内容截断"))?;
            let s = std::str::from_utf8(slice)
                .map_err(|_| ProtocolError::MalformedPayload("物理盘元数据字符串非有效 UTF-8"))?;
            *cursor = end;
            Ok(Some(s.to_string()))
        }
        _ => Err(ProtocolError::MalformedPayload("可选字符串标记非法")),
    }
}

fn push_byte_ranges(out: &mut Vec<u8>, ranges: &[ByteRange]) -> Result<(), ProtocolError> {
    if ranges.len() > MAX_PHYSICAL_META_RANGES {
        return Err(ProtocolError::MalformedPayload("分区区间数量超出上限"));
    }
    out.extend_from_slice(&(ranges.len() as u32).to_le_bytes());
    for r in ranges {
        if r.end < r.start {
            return Err(ProtocolError::MalformedPayload("分区区间起止非法"));
        }
        out.extend_from_slice(&r.start.to_le_bytes());
        out.extend_from_slice(&r.end.to_le_bytes());
    }
    Ok(())
}

fn read_byte_ranges_at(buf: &[u8], cursor: &mut usize) -> Result<Vec<ByteRange>, ProtocolError> {
    let count = read_u32_le(buf, *cursor)? as usize;
    if count > MAX_PHYSICAL_META_RANGES {
        return Err(ProtocolError::MalformedPayload("分区区间数量超出上限"));
    }
    *cursor = cursor
        .checked_add(4)
        .ok_or(ProtocolError::MalformedPayload("偏移溢出"))?;
    let bytes_needed = count
        .checked_mul(16)
        .ok_or(ProtocolError::MalformedPayload("分区区间长度溢出"))?;
    let end = cursor
        .checked_add(bytes_needed)
        .ok_or(ProtocolError::MalformedPayload("偏移溢出"))?;
    let slice = buf
        .get(*cursor..end)
        .ok_or(ProtocolError::MalformedPayload("分区区间内容截断"))?;
    let (chunks, _) = slice.as_chunks::<16>();
    let mut out = Vec::with_capacity(count);
    for c in chunks {
        let start = u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]);
        let range_end =
            u64::from_le_bytes([c[8], c[9], c[10], c[11], c[12], c[13], c[14], c[15]]);
        if range_end < start {
            return Err(ProtocolError::MalformedPayload("分区区间起止非法"));
        }
        out.push(ByteRange::new(start, range_end));
    }
    *cursor = end;
    Ok(out)
}

fn is_valid_align_bytes(bytes: u32) -> bool {
    (512..=65_536).contains(&bytes) && bytes.is_power_of_two()
}

/// Encodes [`PhysicalDiskOpenMeta`] into a compact little-endian binary payload.
pub fn encode_physical_disk_open_meta(
    meta: &PhysicalDiskOpenMeta,
) -> Result<Vec<u8>, ProtocolError> {
    if sanitize_sector_size(meta.logical_sector_size).is_none() {
        return Err(ProtocolError::MalformedPayload("逻辑扇区大小非法"));
    }
    if !is_valid_align_bytes(meta.physical_sector_size)
        || !is_valid_align_bytes(meta.buffer_align_bytes)
    {
        return Err(ProtocolError::MalformedPayload("物理扇区或缓冲区对齐参数非法"));
    }
    if !is_valid_sha256_hex(&meta.fingerprint.raw_layout_sha256) {
        return Err(ProtocolError::MalformedPayload("raw_layout_sha256 格式非法"));
    }

    let mut flags = 0u32;
    if meta.is_read_only {
        flags |= FLAG_READ_ONLY;
    }
    if meta.is_offline {
        flags |= FLAG_OFFLINE;
    }
    if meta.is_virtual_disk {
        flags |= FLAG_VIRTUAL_DISK;
    }
    if meta.is_ldm_dynamic {
        flags |= FLAG_LDM_DYNAMIC;
    }
    if meta.is_storage_spaces {
        flags |= FLAG_STORAGE_SPACES;
    }
    if meta.is_system_disk {
        flags |= FLAG_SYSTEM_DISK;
    }
    if meta.gpt_first_usable_lba.is_some() {
        flags |= FLAG_HAS_GPT_FIRST_USABLE_LBA;
    }
    if meta.gpt_last_usable_lba.is_some() {
        flags |= FLAG_HAS_GPT_LAST_USABLE_LBA;
    }

    let style_byte = match meta.fingerprint.partition_style {
        PartitionStyle::Mbr => 0u8,
        PartitionStyle::Gpt => 1u8,
        PartitionStyle::Raw => 2u8,
        PartitionStyle::Unknown => 3u8,
    };

    let mut out = Vec::with_capacity(
        128 + meta.live_partitions.len() * 16 + meta.mbr_extended_containers.len() * 16,
    );
    out.extend_from_slice(&meta.disk_size_bytes.to_le_bytes());
    out.extend_from_slice(&meta.logical_sector_size.to_le_bytes());
    out.extend_from_slice(&meta.physical_sector_size.to_le_bytes());
    out.extend_from_slice(&meta.buffer_align_bytes.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&meta.gpt_first_usable_lba.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&meta.gpt_last_usable_lba.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&meta.fingerprint.disk_length_bytes.to_le_bytes());
    out.push(style_byte);
    push_opt_utf8(
        &mut out,
        meta.fingerprint.serial_number.as_deref(),
        MAX_PHYSICAL_META_STRING_BYTES,
    )?;
    push_opt_utf8(
        &mut out,
        meta.fingerprint.disk_id.as_deref(),
        MAX_PHYSICAL_META_STRING_BYTES,
    )?;
    let sha_bytes = meta.fingerprint.raw_layout_sha256.as_bytes();
    out.extend_from_slice(&(sha_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(sha_bytes);
    push_byte_ranges(&mut out, &meta.live_partitions)?;
    push_byte_ranges(&mut out, &meta.mbr_extended_containers)?;
    if out.len() > MAX_FRAME_PAYLOAD_BYTES {
        return Err(ProtocolError::FrameTooLarge {
            len: out.len(),
            max: MAX_FRAME_PAYLOAD_BYTES,
        });
    }
    Ok(out)
}

/// Strictly decodes [`PhysicalDiskOpenMeta`] with full bounds, enum, and SHA-256 checks.
pub fn decode_physical_disk_open_meta(payload: &[u8]) -> Result<PhysicalDiskOpenMeta, ProtocolError> {
    let mut cursor = 0usize;
    let disk_size_bytes = read_u64_le(payload, cursor)?;
    cursor += 8;
    let logical_sector_size = read_u32_le(payload, cursor)?;
    cursor += 4;
    if sanitize_sector_size(logical_sector_size).is_none() {
        return Err(ProtocolError::MalformedPayload("逻辑扇区大小非法"));
    }
    let physical_sector_size = read_u32_le(payload, cursor)?;
    cursor += 4;
    let buffer_align_bytes = read_u32_le(payload, cursor)?;
    cursor += 4;
    if !is_valid_align_bytes(physical_sector_size) || !is_valid_align_bytes(buffer_align_bytes) {
        return Err(ProtocolError::MalformedPayload("物理扇区或缓冲区对齐参数非法"));
    }
    let flags = read_u32_le(payload, cursor)?;
    cursor += 4;
    if (flags & !FLAGS_VALID_MASK) != 0 {
        return Err(ProtocolError::MalformedPayload("物理盘状态标志包含未知位"));
    }
    let first_lba_raw = read_u64_le(payload, cursor)?;
    cursor += 8;
    let last_lba_raw = read_u64_le(payload, cursor)?;
    cursor += 8;
    let fp_disk_length_bytes = read_u64_le(payload, cursor)?;
    cursor += 8;
    let &style_byte = payload
        .get(cursor)
        .ok_or(ProtocolError::MalformedPayload("分区表样式字节截断"))?;
    cursor += 1;
    let partition_style = match style_byte {
        0 => PartitionStyle::Mbr,
        1 => PartitionStyle::Gpt,
        2 => PartitionStyle::Raw,
        3 => PartitionStyle::Unknown,
        _ => return Err(ProtocolError::MalformedPayload("分区表样式非法")),
    };
    let serial_number =
        read_opt_utf8_at(payload, &mut cursor, MAX_PHYSICAL_META_STRING_BYTES)?;
    let disk_id = read_opt_utf8_at(payload, &mut cursor, MAX_PHYSICAL_META_STRING_BYTES)?;
    let sha_len = read_u32_le(payload, cursor)? as usize;
    cursor += 4;
    if sha_len != 64 {
        return Err(ProtocolError::MalformedPayload("raw_layout_sha256 长度必须为 64"));
    }
    let sha_end = cursor
        .checked_add(sha_len)
        .ok_or(ProtocolError::MalformedPayload("偏移溢出"))?;
    let sha_slice = payload
        .get(cursor..sha_end)
        .ok_or(ProtocolError::MalformedPayload("raw_layout_sha256 内容截断"))?;
    let sha_str = std::str::from_utf8(sha_slice)
        .map_err(|_| ProtocolError::MalformedPayload("raw_layout_sha256 非有效 UTF-8"))?;
    if !is_valid_sha256_hex(sha_str) {
        return Err(ProtocolError::MalformedPayload("raw_layout_sha256 格式非法"));
    }
    cursor = sha_end;

    let live_partitions = read_byte_ranges_at(payload, &mut cursor)?;
    let mbr_extended_containers = read_byte_ranges_at(payload, &mut cursor)?;
    if cursor != payload.len() {
        return Err(ProtocolError::MalformedPayload("PhysicalDiskOpened 包含多余尾随字节"));
    }

    Ok(PhysicalDiskOpenMeta {
        disk_size_bytes,
        logical_sector_size,
        physical_sector_size,
        buffer_align_bytes,
        fingerprint: DiskFingerprint {
            serial_number,
            disk_length_bytes: fp_disk_length_bytes,
            partition_style,
            disk_id,
            raw_layout_sha256: sha_str.to_string(),
        },
        is_read_only: (flags & FLAG_READ_ONLY) != 0,
        is_offline: (flags & FLAG_OFFLINE) != 0,
        is_virtual_disk: (flags & FLAG_VIRTUAL_DISK) != 0,
        is_ldm_dynamic: (flags & FLAG_LDM_DYNAMIC) != 0,
        is_storage_spaces: (flags & FLAG_STORAGE_SPACES) != 0,
        is_system_disk: (flags & FLAG_SYSTEM_DISK) != 0,
        live_partitions,
        mbr_extended_containers,
        gpt_first_usable_lba: ((flags & FLAG_HAS_GPT_FIRST_USABLE_LBA) != 0)
            .then_some(first_lba_raw),
        gpt_last_usable_lba: ((flags & FLAG_HAS_GPT_LAST_USABLE_LBA) != 0).then_some(last_lba_raw),
    })
}

/// Verifies a physical disk's live 5-tuple fingerprint against `expected`, returning
/// `ClientError::FingerprintChanged` tagged with `ERR_DISK_FINGERPRINT_CHANGED` on drift.
pub fn verify_physical_disk_fingerprint(
    expected: &DiskFingerprint,
    actual: &DiskFingerprint,
) -> Result<(), ClientError> {
    expected
        .verify_against(actual)
        .map_err(|mismatch| ClientError::FingerprintChanged {
            message: format!("{ERR_DISK_FINGERPRINT_CHANGED}: {mismatch}"),
            mismatched_fields: mismatch.mismatched_fields,
        })
}

/// Decodes a request `(header, payload)` into a typed [`WorkerRequest`].
pub fn decode_request(header: &FrameHeader, payload: &[u8]) -> Result<WorkerRequest, ProtocolError> {
    match header.opcode {
        OP_PING => {
            if !payload.is_empty() {
                return Err(ProtocolError::MalformedPayload("Ping 载荷必须为空"));
            }
            Ok(WorkerRequest::Ping)
        }
        OP_OPEN_VOLUME => {
            if payload.len() != 1 || !payload[0].is_ascii_alphabetic() {
                return Err(ProtocolError::MalformedPayload("OpenVolume 盘符字节非法"));
            }
            Ok(WorkerRequest::OpenVolume {
                drive_letter: (payload[0] as char).to_ascii_uppercase(),
            })
        }
        OP_OPEN_PHYSICAL_DISK => {
            if payload.len() != 4 {
                return Err(ProtocolError::MalformedPayload(
                    "OpenPhysicalDisk 载荷必须为 4 字节",
                ));
            }
            Ok(WorkerRequest::OpenPhysicalDisk {
                disk_number: read_u32_le(payload, 0)?,
            })
        }
        OP_READ_AT => {
            if payload.len() != 12 {
                return Err(ProtocolError::MalformedPayload("ReadAt 载荷必须为 12 字节"));
            }
            let offset = read_u64_le(payload, 0)?;
            let len = read_u32_le(payload, 8)?;
            if len as usize > MAX_READ_AT_BYTES {
                return Err(ProtocolError::FrameTooLarge {
                    len: len as usize,
                    max: MAX_READ_AT_BYTES,
                });
            }
            Ok(WorkerRequest::ReadAt { offset, len })
        }
        OP_QUERY_VOLUME_BITMAP => {
            if !payload.is_empty() {
                return Err(ProtocolError::MalformedPayload("QueryVolumeBitmap 载荷必须为空"));
            }
            Ok(WorkerRequest::QueryVolumeBitmap)
        }
        OP_CLOSE_VOLUME => {
            if !payload.is_empty() {
                return Err(ProtocolError::MalformedPayload("CloseVolume 载荷必须为空"));
            }
            Ok(WorkerRequest::CloseVolume)
        }
        OP_SHUTDOWN => {
            if !payload.is_empty() {
                return Err(ProtocolError::MalformedPayload("Shutdown 载荷必须为空"));
            }
            Ok(WorkerRequest::Shutdown)
        }
        other => Err(ProtocolError::UnknownOpcode(other)),
    }
}

/// Decodes a single complete request frame from an in-memory byte slice (0 panic / 0 OOM).
pub fn decode_request_frame(buf: &[u8]) -> Result<(u32, WorkerRequest), ProtocolError> {
    let header = decode_frame_header(buf)?;
    let expected_end = FRAME_HEADER_LEN
        .checked_add(header.payload_len as usize)
        .ok_or(ProtocolError::MalformedPayload("帧总长度溢出"))?;
    if expected_end != buf.len() {
        return Err(ProtocolError::MalformedPayload("帧实际长度与帧头不一致"));
    }
    let req = decode_request(&header, &buf[FRAME_HEADER_LEN..expected_end])?;
    Ok((header.req_id, req))
}

/// Decodes a response `(header, payload)` into a typed [`WorkerResponse`].
/// Takes ownership of `payload` so `ReadData` / `BitmapChunk` transfer with zero extra copy.
pub fn decode_response(
    header: &FrameHeader,
    payload: Vec<u8>,
) -> Result<WorkerResponse, ProtocolError> {
    match header.opcode {
        OP_RESP_OK => {
            if !payload.is_empty() {
                return Err(ProtocolError::MalformedPayload("OK 载荷必须为空"));
            }
            Ok(WorkerResponse::Ok)
        }
        OP_RESP_VOLUME_OPENED => {
            if payload.len() != 16 {
                return Err(ProtocolError::MalformedPayload(
                    "VolumeOpened 载荷必须为 16 字节",
                ));
            }
            Ok(WorkerResponse::VolumeOpened(OpenedVolumeMeta {
                volume_size: read_u64_le(&payload, 0)?,
                sector_size: read_u32_le(&payload, 8)?,
                buffer_align_bytes: read_u32_le(&payload, 12)?,
            }))
        }
        OP_RESP_PHYSICAL_DISK_OPENED => {
            let meta = decode_physical_disk_open_meta(&payload)?;
            Ok(WorkerResponse::PhysicalDiskOpened(Box::new(meta)))
        }
        OP_RESP_READ_DATA => {
            if payload.len() > MAX_READ_AT_BYTES {
                return Err(ProtocolError::FrameTooLarge {
                    len: payload.len(),
                    max: MAX_READ_AT_BYTES,
                });
            }
            Ok(WorkerResponse::ReadData(payload))
        }
        OP_RESP_BITMAP_NONE => {
            if !payload.is_empty() {
                return Err(ProtocolError::MalformedPayload("BitmapNone 载荷必须为空"));
            }
            Ok(WorkerResponse::BitmapNone)
        }
        OP_RESP_BITMAP_META => {
            if payload.len() != 16 {
                return Err(ProtocolError::MalformedPayload("BitmapMeta 载荷必须为 16 字节"));
            }
            let total_clusters = read_u64_le(&payload, 0)?;
            let total_bytes = read_u64_le(&payload, 8)?;
            if total_bytes > MAX_BITMAP_BYTES as u64 {
                return Err(ProtocolError::FrameTooLarge {
                    len: usize::try_from(total_bytes).unwrap_or(usize::MAX),
                    max: MAX_BITMAP_BYTES,
                });
            }
            Ok(WorkerResponse::BitmapMeta {
                total_clusters,
                total_bytes,
            })
        }
        OP_RESP_BITMAP_CHUNK => {
            if payload.len() > BITMAP_CHUNK_BYTES {
                return Err(ProtocolError::FrameTooLarge {
                    len: payload.len(),
                    max: BITMAP_CHUNK_BYTES,
                });
            }
            Ok(WorkerResponse::BitmapChunk(payload))
        }
        OP_RESP_BITMAP_END => {
            if !payload.is_empty() {
                return Err(ProtocolError::MalformedPayload("BitmapEnd 载荷必须为空"));
            }
            Ok(WorkerResponse::BitmapEnd)
        }
        OP_RESP_READ_FAULT => {
            let Some(&tag) = payload.first() else {
                return Err(ProtocolError::MalformedPayload("ReadFault 缺少类型字节"));
            };
            match tag {
                FAULT_MEDIA_ERROR => {
                    let offset = read_u64_le(&payload, 1)?;
                    let len = read_u32_le(&payload, 9)? as usize;
                    let message = read_bounded_utf8(&payload, 13)?;
                    Ok(WorkerResponse::ReadFault(ReadFault::MediaError {
                        offset,
                        len,
                        message,
                    }))
                }
                FAULT_DISCONNECTED => {
                    let message = read_bounded_utf8(&payload, 1)?;
                    Ok(WorkerResponse::ReadFault(ReadFault::Disconnected { message }))
                }
                FAULT_CANCELLED => {
                    if payload.len() != 1 {
                        return Err(ProtocolError::MalformedPayload(
                            "Cancelled ReadFault 载荷长度异常",
                        ));
                    }
                    Ok(WorkerResponse::ReadFault(ReadFault::Cancelled))
                }
                FAULT_OUT_OF_BOUNDS => {
                    if payload.len() != 21 {
                        return Err(ProtocolError::MalformedPayload(
                            "OutOfBounds ReadFault 载荷长度异常",
                        ));
                    }
                    Ok(WorkerResponse::ReadFault(ReadFault::OutOfBounds {
                        offset: read_u64_le(&payload, 1)?,
                        len: read_u32_le(&payload, 9)? as usize,
                        volume_size: read_u64_le(&payload, 13)?,
                    }))
                }
                FAULT_INVALID_ALIGNMENT => {
                    if payload.len() != 17 {
                        return Err(ProtocolError::MalformedPayload(
                            "InvalidAlignment ReadFault 载荷长度异常",
                        ));
                    }
                    Ok(WorkerResponse::ReadFault(ReadFault::InvalidAlignment {
                        offset: read_u64_le(&payload, 1)?,
                        len: read_u32_le(&payload, 9)? as usize,
                        sector_size: read_u32_le(&payload, 13)?,
                    }))
                }
                _ => Err(ProtocolError::MalformedPayload("未知 ReadFault 类型")),
            }
        }
        OP_RESP_ERROR => {
            let Some(&kind_tag) = payload.first() else {
                return Err(ProtocolError::MalformedPayload("Error 缺少错误类别字节"));
            };
            let kind = match kind_tag {
                ERR_ACCESS_DENIED => WorkerErrorKind::AccessDenied,
                ERR_INVALID_REQUEST => WorkerErrorKind::InvalidRequest,
                ERR_NO_VOLUME_OPEN => WorkerErrorKind::NoVolumeOpen,
                ERR_IO => WorkerErrorKind::IoError,
                ERR_WORKER_IDLE => WorkerErrorKind::WorkerIdleDisconnected,
                _ => return Err(ProtocolError::MalformedPayload("未知 Worker 错误类别")),
            };
            let message = read_bounded_utf8(&payload, 1)?;
            Ok(WorkerResponse::Error { kind, message })
        }
        other => Err(ProtocolError::UnknownOpcode(other)),
    }
}

/// Decodes a single complete response frame from an in-memory byte slice (0 panic / 0 OOM).
pub fn decode_response_frame(buf: &[u8]) -> Result<(u32, WorkerResponse), ProtocolError> {
    let header = decode_frame_header(buf)?;
    let expected_end = FRAME_HEADER_LEN
        .checked_add(header.payload_len as usize)
        .ok_or(ProtocolError::MalformedPayload("帧总长度溢出"))?;
    if expected_end != buf.len() {
        return Err(ProtocolError::MalformedPayload("帧实际长度与帧头不一致"));
    }
    let resp = decode_response(&header, buf[FRAME_HEADER_LEN..expected_end].to_vec())?;
    Ok((header.req_id, resp))
}

fn encode_read_fault(fault: &ReadFault) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    match fault {
        ReadFault::MediaError {
            offset,
            len,
            message,
        } => {
            out.push(FAULT_MEDIA_ERROR);
            out.extend_from_slice(&offset.to_le_bytes());
            out.extend_from_slice(&(*len as u32).to_le_bytes());
            push_bounded_utf8(&mut out, message);
        }
        ReadFault::Disconnected { message } => {
            out.push(FAULT_DISCONNECTED);
            push_bounded_utf8(&mut out, message);
        }
        ReadFault::Cancelled => {
            out.push(FAULT_CANCELLED);
        }
        ReadFault::OutOfBounds {
            offset,
            len,
            volume_size,
        } => {
            out.push(FAULT_OUT_OF_BOUNDS);
            out.extend_from_slice(&offset.to_le_bytes());
            out.extend_from_slice(&(*len as u32).to_le_bytes());
            out.extend_from_slice(&volume_size.to_le_bytes());
        }
        ReadFault::InvalidAlignment {
            offset,
            len,
            sector_size,
        } => {
            out.push(FAULT_INVALID_ALIGNMENT);
            out.extend_from_slice(&offset.to_le_bytes());
            out.extend_from_slice(&(*len as u32).to_le_bytes());
            out.extend_from_slice(&sector_size.to_le_bytes());
        }
    }
    out
}

fn encode_worker_error(kind: WorkerErrorKind, message: &str) -> Vec<u8> {
    let tag = match kind {
        WorkerErrorKind::AccessDenied => ERR_ACCESS_DENIED,
        WorkerErrorKind::InvalidRequest => ERR_INVALID_REQUEST,
        WorkerErrorKind::NoVolumeOpen => ERR_NO_VOLUME_OPEN,
        WorkerErrorKind::IoError => ERR_IO,
        WorkerErrorKind::WorkerIdleDisconnected => ERR_WORKER_IDLE,
    };
    let mut out = Vec::with_capacity(16 + message.len().min(MAX_ERROR_MESSAGE_BYTES));
    out.push(tag);
    push_bounded_utf8(&mut out, message);
    out
}

/// Read-only volume handle managed by the worker loop.
/// Automatically closed via `Drop` on `CloseVolume`, `Shutdown`, EOF, or error unwind.
pub trait WorkerVolumeHandle: VolumeReader {
    fn buffer_align_bytes(&self) -> u32 {
        self.sector_size().max(4096)
    }

    fn query_live_volume_bitmap(&mut self) -> Option<VolumeBitmapView> {
        None
    }
}

/// Factory opening a read-only [`WorkerVolumeHandle`] or physical disk inside the worker loop.
pub trait WorkerVolumeOpener {
    type Volume: WorkerVolumeHandle;

    fn open_volume(
        &mut self,
        drive_letter: char,
        cancel_flag: Arc<AtomicBool>,
    ) -> Result<Self::Volume, WorkerOpenError>;

    fn open_physical_disk(
        &mut self,
        _disk_number: u32,
        _cancel_flag: Arc<AtomicBool>,
    ) -> Result<(Box<dyn VolumeReader>, PhysicalDiskOpenMeta), WorkerOpenError> {
        Err(WorkerOpenError::Io(
            "当前只读提权助手未启用物理磁盘直读通道".to_string(),
        ))
    }
}

enum ActiveTarget<V: WorkerVolumeHandle> {
    Volume(V),
    PhysicalDisk(Box<dyn VolumeReader>),
}

impl<V: WorkerVolumeHandle> ActiveTarget<V> {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, ReadFault> {
        match self {
            Self::Volume(v) => v.read_at(offset, buf),
            Self::PhysicalDisk(d) => d.read_at(offset, buf),
        }
    }
}

/// Runs the strictly read-only worker request loop on any duplex stream.
/// Guarantees any opened volume or physical disk handle is dropped on `CloseVolume`,
/// `Shutdown`, EOF, idle timeout, or error.
pub fn serve_worker_loop<S: Read + Write, O: WorkerVolumeOpener>(
    stream: &mut S,
    opener: &mut O,
    cancel_flag: Arc<AtomicBool>,
) -> Result<(), ProtocolError> {
    let mut active_target: Option<ActiveTarget<O::Volume>> = None;
    let mut scratch: Vec<u8> = Vec::new();

    loop {
        let (header, payload) = match read_frame(stream) {
            Ok(pair) => pair,
            Err(ProtocolError::Eof) => break,
            Err(err) => {
                drop(active_target);
                return Err(err);
            }
        };

        let req = match decode_request(&header, &payload) {
            Ok(r) => r,
            Err(err) => {
                let err_payload =
                    encode_worker_error(WorkerErrorKind::InvalidRequest, &err.to_string());
                let _ = write_frame(stream, OP_RESP_ERROR, header.req_id, &err_payload);
                drop(active_target);
                return Err(err);
            }
        };

        match req {
            WorkerRequest::Ping => {
                write_frame(stream, OP_RESP_OK, header.req_id, &[])?;
            }
            WorkerRequest::OpenVolume { drive_letter } => {
                // Ensure any previous volume or physical disk handle is released first.
                active_target = None;
                match opener.open_volume(drive_letter, Arc::clone(&cancel_flag)) {
                    Ok(vol) => {
                        let mut resp = [0u8; 16];
                        resp[0..8].copy_from_slice(&vol.volume_size().to_le_bytes());
                        resp[8..12].copy_from_slice(&vol.sector_size().to_le_bytes());
                        resp[12..16].copy_from_slice(&vol.buffer_align_bytes().to_le_bytes());
                        active_target = Some(ActiveTarget::Volume(vol));
                        write_frame(stream, OP_RESP_VOLUME_OPENED, header.req_id, &resp)?;
                    }
                    Err(WorkerOpenError::AccessDenied(msg)) => {
                        let err_payload = encode_worker_error(WorkerErrorKind::AccessDenied, &msg);
                        write_frame(stream, OP_RESP_ERROR, header.req_id, &err_payload)?;
                    }
                    Err(WorkerOpenError::Io(msg)) => {
                        let err_payload = encode_worker_error(WorkerErrorKind::IoError, &msg);
                        write_frame(stream, OP_RESP_ERROR, header.req_id, &err_payload)?;
                    }
                }
            }
            WorkerRequest::OpenPhysicalDisk { disk_number } => {
                // Release any previously held volume or physical disk handle before opening anew.
                active_target = None;
                match opener.open_physical_disk(disk_number, Arc::clone(&cancel_flag)) {
                    Ok((disk, meta)) => match encode_physical_disk_open_meta(&meta) {
                        Ok(resp_payload) => {
                            active_target = Some(ActiveTarget::PhysicalDisk(disk));
                            write_frame(
                                stream,
                                OP_RESP_PHYSICAL_DISK_OPENED,
                                header.req_id,
                                &resp_payload,
                            )?;
                        }
                        Err(err) => {
                            drop(disk);
                            let err_payload =
                                encode_worker_error(WorkerErrorKind::IoError, &err.to_string());
                            write_frame(stream, OP_RESP_ERROR, header.req_id, &err_payload)?;
                        }
                    },
                    Err(WorkerOpenError::AccessDenied(msg)) => {
                        let err_payload = encode_worker_error(WorkerErrorKind::AccessDenied, &msg);
                        write_frame(stream, OP_RESP_ERROR, header.req_id, &err_payload)?;
                    }
                    Err(WorkerOpenError::Io(msg)) => {
                        let err_payload = encode_worker_error(WorkerErrorKind::IoError, &msg);
                        write_frame(stream, OP_RESP_ERROR, header.req_id, &err_payload)?;
                    }
                }
            }
            WorkerRequest::ReadAt { offset, len } => {
                let Some(target) = active_target.as_mut() else {
                    let err_payload =
                        encode_worker_error(WorkerErrorKind::NoVolumeOpen, "尚未打开只读卷或物理盘句柄");
                    write_frame(stream, OP_RESP_ERROR, header.req_id, &err_payload)?;
                    continue;
                };
                if cancel_flag.load(Ordering::SeqCst) {
                    let fault_payload = encode_read_fault(&ReadFault::Cancelled);
                    write_frame(stream, OP_RESP_READ_FAULT, header.req_id, &fault_payload)?;
                    continue;
                }
                let want = len as usize;
                if scratch.len() < want {
                    scratch.resize(want, 0);
                }
                match target.read_at(offset, &mut scratch[..want]) {
                    Ok(n) => {
                        let valid_n = n.min(want);
                        write_frame(stream, OP_RESP_READ_DATA, header.req_id, &scratch[..valid_n])?;
                    }
                    Err(fault) => {
                        let fault_payload = encode_read_fault(&fault);
                        write_frame(stream, OP_RESP_READ_FAULT, header.req_id, &fault_payload)?;
                    }
                }
            }
            WorkerRequest::QueryVolumeBitmap => {
                let vol = match active_target.as_mut() {
                    Some(ActiveTarget::Volume(v)) => v,
                    Some(ActiveTarget::PhysicalDisk(_)) => {
                        let err_payload = encode_worker_error(
                            WorkerErrorKind::InvalidRequest,
                            "物理磁盘句柄不支持查询逻辑卷位图",
                        );
                        write_frame(stream, OP_RESP_ERROR, header.req_id, &err_payload)?;
                        continue;
                    }
                    None => {
                        let err_payload = encode_worker_error(
                            WorkerErrorKind::NoVolumeOpen,
                            "尚未打开只读卷句柄",
                        );
                        write_frame(stream, OP_RESP_ERROR, header.req_id, &err_payload)?;
                        continue;
                    }
                };
                if cancel_flag.load(Ordering::SeqCst) {
                    write_frame(stream, OP_RESP_BITMAP_NONE, header.req_id, &[])?;
                    continue;
                }
                match vol.query_live_volume_bitmap() {
                    Some(bm) if bm.as_bytes().len() <= MAX_BITMAP_BYTES => {
                        let bytes = bm.as_bytes();
                        let mut meta = [0u8; 16];
                        meta[0..8].copy_from_slice(&bm.total_clusters().to_le_bytes());
                        meta[8..16].copy_from_slice(&(bytes.len() as u64).to_le_bytes());
                        write_frame(stream, OP_RESP_BITMAP_META, header.req_id, &meta)?;
                        for chunk in bytes.chunks(BITMAP_CHUNK_BYTES) {
                            write_frame(stream, OP_RESP_BITMAP_CHUNK, header.req_id, chunk)?;
                        }
                        write_frame(stream, OP_RESP_BITMAP_END, header.req_id, &[])?;
                    }
                    _ => {
                        write_frame(stream, OP_RESP_BITMAP_NONE, header.req_id, &[])?;
                    }
                }
            }
            WorkerRequest::CloseVolume => {
                active_target = None;
                write_frame(stream, OP_RESP_OK, header.req_id, &[])?;
            }
            WorkerRequest::Shutdown => {
                active_target = None;
                let _ = write_frame(stream, OP_RESP_OK, header.req_id, &[]);
                break;
            }
        }
    }

    drop(active_target);
    Ok(())
}

/// Thin synchronous RPC client running over any duplex stream.
/// Serializes request IDs and tracks broken-transport state so dead workers fail closed.
pub struct RemoteVolumeClient<S: Read + Write> {
    stream: S,
    next_req_id: u32,
    broken: bool,
}

impl<S: Read + Write> RemoteVolumeClient<S> {
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            next_req_id: 1,
            broken: false,
        }
    }

    pub fn is_broken(&self) -> bool {
        self.broken
    }

    #[cfg(any(windows, test))]
    pub fn stream_ref(&self) -> &S {
        &self.stream
    }

    fn alloc_req_id(&mut self) -> u32 {
        let id = self.next_req_id;
        self.next_req_id = self.next_req_id.wrapping_add(1).max(1);
        id
    }

    fn map_transport_err(&mut self, err: ProtocolError) -> ClientError {
        self.broken = true;
        match err {
            ProtocolError::IdleTimeout => ClientError::WorkerIdleDisconnected(format!(
                "{ERR_WORKER_IDLE_DISCONNECTED}: 只读提权助手因 15 分钟空闲已自动退出，请重试以重新建立连接"
            )),
            ProtocolError::Eof | ProtocolError::Io(_) => {
                ClientError::Disconnected(
                    "只读提权助手连接已断开，已自动清理失效连接。请再次点击操作以重新请求 UAC 只读授权。"
                        .to_string(),
                )
            }
            other => ClientError::Protocol(other.to_string()),
        }
    }

    fn send_and_recv(
        &mut self,
        opcode: u16,
        payload: &[u8],
    ) -> Result<(u32, WorkerResponse), ClientError> {
        if self.broken {
            return Err(ClientError::Disconnected(
                "只读提权助手连接已失效，请重新发起操作。".to_string(),
            ));
        }
        let req_id = self.alloc_req_id();
        if let Err(err) = write_frame(&mut self.stream, opcode, req_id, payload) {
            return Err(self.map_transport_err(err));
        }
        let (header, resp_payload) = match read_frame(&mut self.stream) {
            Ok(pair) => pair,
            Err(err) => return Err(self.map_transport_err(err)),
        };
        if header.req_id != req_id {
            let err = ProtocolError::ReqIdMismatch {
                expected: req_id,
                actual: header.req_id,
            };
            return Err(self.map_transport_err(err));
        }
        match decode_response(&header, resp_payload) {
            Ok(resp) => Ok((req_id, resp)),
            Err(err) => Err(self.map_transport_err(err)),
        }
    }

    pub fn ping(&mut self) -> Result<(), ClientError> {
        match self.send_and_recv(OP_PING, &[])?.1 {
            WorkerResponse::Ok => Ok(()),
            WorkerResponse::Error { kind, message } => Err(map_worker_error(kind, message)),
            _ => {
                self.broken = true;
                Err(ClientError::Protocol("Ping 返回了意外的响应帧".to_string()))
            }
        }
    }

    pub fn open_volume(&mut self, drive_letter: char) -> Result<OpenedVolumeMeta, ClientError> {
        if !drive_letter.is_ascii_alphabetic() {
            return Err(ClientError::WorkerIo("无效的盘符格式".to_string()));
        }
        let upper = drive_letter.to_ascii_uppercase() as u8;
        match self.send_and_recv(OP_OPEN_VOLUME, &[upper])?.1 {
            WorkerResponse::VolumeOpened(meta) => Ok(meta),
            WorkerResponse::Error { kind, message } => Err(map_worker_error(kind, message)),
            _ => {
                self.broken = true;
                Err(ClientError::Protocol(
                    "OpenVolume 返回了意外的响应帧".to_string(),
                ))
            }
        }
    }

    pub fn open_physical_disk(
        &mut self,
        disk_number: u32,
    ) -> Result<PhysicalDiskOpenMeta, ClientError> {
        let req_payload = disk_number.to_le_bytes();
        match self.send_and_recv(OP_OPEN_PHYSICAL_DISK, &req_payload)?.1 {
            WorkerResponse::PhysicalDiskOpened(meta) => Ok(*meta),
            WorkerResponse::Error { kind, message } => Err(map_worker_error(kind, message)),
            _ => {
                self.broken = true;
                Err(ClientError::Protocol(
                    "OpenPhysicalDisk 返回了意外的响应帧".to_string(),
                ))
            }
        }
    }

    pub fn read_at_chunk(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, ReadFault> {
        if self.broken {
            return Err(ReadFault::Disconnected {
                message: "只读提权助手连接已断开".to_string(),
            });
        }
        if buf.len() > MAX_READ_AT_BYTES {
            return Err(ReadFault::InvalidAlignment {
                offset,
                len: buf.len(),
                sector_size: 0,
            });
        }
        let mut req_payload = [0u8; 12];
        req_payload[0..8].copy_from_slice(&offset.to_le_bytes());
        req_payload[8..12].copy_from_slice(&(buf.len() as u32).to_le_bytes());
        match self.send_and_recv(OP_READ_AT, &req_payload) {
            Ok((_, WorkerResponse::ReadData(data))) => {
                if data.len() > buf.len() {
                    self.broken = true;
                    return Err(ReadFault::Disconnected {
                        message: "只读提权助手返回的数据长度超出请求".to_string(),
                    });
                }
                let n = data.len();
                buf[..n].copy_from_slice(&data);
                Ok(n)
            }
            Ok((_, WorkerResponse::ReadFault(fault))) => Err(fault),
            Ok((_, WorkerResponse::Error { message, .. })) => Err(ReadFault::MediaError {
                offset,
                len: buf.len(),
                message,
            }),
            Ok(_) => {
                self.broken = true;
                Err(ReadFault::Disconnected {
                    message: "只读提权助手返回了意外的响应帧".to_string(),
                })
            }
            Err(err) => Err(ReadFault::Disconnected {
                message: err.to_string(),
            }),
        }
    }

    pub fn query_volume_bitmap(&mut self) -> Result<Option<VolumeBitmapView>, ClientError> {
        if self.broken {
            return Err(ClientError::Disconnected(
                "只读提权助手连接已失效，请重新发起操作。".to_string(),
            ));
        }
        let req_id = self.alloc_req_id();
        if let Err(err) = write_frame(&mut self.stream, OP_QUERY_VOLUME_BITMAP, req_id, &[]) {
            return Err(self.map_transport_err(err));
        }

        let (total_clusters, expected_bytes) = match self.read_checked_response(req_id)? {
            WorkerResponse::BitmapNone => return Ok(None),
            WorkerResponse::BitmapMeta {
                total_clusters,
                total_bytes,
            } => (total_clusters, total_bytes),
            WorkerResponse::Error { kind, message } => {
                return Err(map_worker_error(kind, message));
            }
            _ => {
                self.broken = true;
                return Err(ClientError::Protocol(
                    "QueryVolumeBitmap 返回了意外的响应帧".to_string(),
                ));
            }
        };

        let expected_usize = usize::try_from(expected_bytes)
            .map_err(|_| ClientError::Protocol("位图长度溢出".to_string()))?;
        if expected_usize > MAX_BITMAP_BYTES {
            self.broken = true;
            return Err(ClientError::Protocol("位图载荷超出 128 MiB 上限".to_string()));
        }

        let mut assembled = Vec::with_capacity(expected_usize);
        loop {
            match self.read_checked_response(req_id)? {
                WorkerResponse::BitmapChunk(chunk) => {
                    if assembled.len().checked_add(chunk.len()).is_none_or(|n| n > expected_usize) {
                        self.broken = true;
                        return Err(ClientError::Protocol("位图分块总长度超出声明".to_string()));
                    }
                    assembled.extend_from_slice(&chunk);
                }
                WorkerResponse::BitmapEnd => break,
                WorkerResponse::Error { kind, message } => {
                    return Err(map_worker_error(kind, message));
                }
                _ => {
                    self.broken = true;
                    return Err(ClientError::Protocol(
                        "位图传输过程中收到意外帧".to_string(),
                    ));
                }
            }
        }

        if assembled.len() != expected_usize {
            self.broken = true;
            return Err(ClientError::Protocol("位图接收长度与元数据不匹配".to_string()));
        }
        Ok(VolumeBitmapView::from_bytes(assembled, total_clusters))
    }

    fn read_checked_response(&mut self, expected_req_id: u32) -> Result<WorkerResponse, ClientError> {
        let (header, payload) = match read_frame(&mut self.stream) {
            Ok(pair) => pair,
            Err(err) => return Err(self.map_transport_err(err)),
        };
        if header.req_id != expected_req_id {
            let err = ProtocolError::ReqIdMismatch {
                expected: expected_req_id,
                actual: header.req_id,
            };
            return Err(self.map_transport_err(err));
        }
        match decode_response(&header, payload) {
            Ok(resp) => Ok(resp),
            Err(err) => Err(self.map_transport_err(err)),
        }
    }

    pub fn close_volume(&mut self) -> Result<(), ClientError> {
        match self.send_and_recv(OP_CLOSE_VOLUME, &[])?.1 {
            WorkerResponse::Ok => Ok(()),
            WorkerResponse::Error { kind, message } => Err(map_worker_error(kind, message)),
            _ => {
                self.broken = true;
                Err(ClientError::Protocol(
                    "CloseVolume 返回了意外的响应帧".to_string(),
                ))
            }
        }
    }

    pub fn shutdown(&mut self) -> Result<(), ClientError> {
        if self.broken {
            return Ok(());
        }
        match self.send_and_recv(OP_SHUTDOWN, &[])?.1 {
            WorkerResponse::Ok => Ok(()),
            WorkerResponse::Error { kind, message } => Err(map_worker_error(kind, message)),
            _ => Ok(()),
        }
    }
}

fn map_worker_error(kind: WorkerErrorKind, message: String) -> ClientError {
    match kind {
        WorkerErrorKind::AccessDenied => ClientError::AccessDenied(message),
        WorkerErrorKind::WorkerIdleDisconnected => ClientError::WorkerIdleDisconnected(message),
        WorkerErrorKind::InvalidRequest
        | WorkerErrorKind::NoVolumeOpen
        | WorkerErrorKind::IoError => ClientError::WorkerIo(message),
    }
}

/// RAII remote `VolumeReader` guard for a physical disk (`\\.\PhysicalDriveN`).
/// Guarantees `CloseVolume` is sent immediately on normal completion, fingerprint mismatch,
/// error, cancel, or unwind so the elevated worker never holds the physical disk handle open.
pub struct RemotePhysicalDiskReader<'a, S: Read + Write> {
    client: &'a mut RemoteVolumeClient<S>,
    meta: PhysicalDiskOpenMeta,
    scannable_bytes: u64,
    cancel_flag: Arc<AtomicBool>,
    closed: bool,
}

impl<'a, S: Read + Write> RemotePhysicalDiskReader<'a, S> {
    pub fn open(
        client: &'a mut RemoteVolumeClient<S>,
        disk_number: u32,
        expected_fingerprint: Option<&DiskFingerprint>,
        cancel_flag: Arc<AtomicBool>,
    ) -> Result<Self, ClientError> {
        let meta = client.open_physical_disk(disk_number)?;
        let sector = u64::from(meta.logical_sector_size.max(1));
        let scannable_bytes = meta.disk_size_bytes - (meta.disk_size_bytes % sector);
        let guard = Self {
            client,
            meta,
            scannable_bytes,
            cancel_flag,
            closed: false,
        };
        if let Some(expected) = expected_fingerprint {
            // If verification fails, dropping `guard` immediately sends OP_CLOSE_VOLUME.
            verify_physical_disk_fingerprint(expected, &guard.meta.fingerprint)?;
        }
        Ok(guard)
    }

    pub fn meta(&self) -> &PhysicalDiskOpenMeta {
        &self.meta
    }

    pub fn close(mut self) -> Result<(), ClientError> {
        self.closed = true;
        if self.client.is_broken() {
            return Ok(());
        }
        self.client.close_volume()
    }
}

impl<S: Read + Write> Drop for RemotePhysicalDiskReader<'_, S> {
    fn drop(&mut self) {
        if !self.closed && !self.client.is_broken() {
            let _ = self.client.close_volume();
        }
    }
}

impl<S: Read + Write> VolumeReader for RemotePhysicalDiskReader<'_, S> {
    fn volume_size(&self) -> u64 {
        self.scannable_bytes
    }

    fn sector_size(&self) -> u32 {
        self.meta.logical_sector_size
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, ReadFault> {
        if buf.is_empty() {
            return Ok(0);
        }
        let sector_usize = usize::try_from(self.meta.logical_sector_size.max(1)).unwrap_or(512);
        let max_chunk = if MAX_READ_AT_BYTES >= sector_usize {
            MAX_READ_AT_BYTES - (MAX_READ_AT_BYTES % sector_usize)
        } else {
            MAX_READ_AT_BYTES
        };
        let mut total = 0usize;
        while total < buf.len() {
            if self.cancel_flag.load(Ordering::SeqCst) {
                return Err(ReadFault::Cancelled);
            }
            let remaining = buf.len() - total;
            let step = remaining.min(max_chunk);
            let cur_off = offset
                .checked_add(total as u64)
                .ok_or(ReadFault::OutOfBounds {
                    offset,
                    len: buf.len(),
                    volume_size: self.scannable_bytes,
                })?;
            let n = self
                .client
                .read_at_chunk(cur_off, &mut buf[total..total + step])?;
            total += n;
            if n < step {
                break;
            }
        }
        Ok(total)
    }
}

/// RAII remote `VolumeReader` guard.
/// Guarantees `CloseVolume` is sent immediately on normal completion, error, cancel, or unwind
/// so the elevated worker never keeps `\\.\X:` open between operations.
pub struct RemoteVolumeReader<'a, S: Read + Write> {
    client: &'a mut RemoteVolumeClient<S>,
    meta: OpenedVolumeMeta,
    cancel_flag: Arc<AtomicBool>,
    closed: bool,
}

impl<'a, S: Read + Write> RemoteVolumeReader<'a, S> {
    pub fn open(
        client: &'a mut RemoteVolumeClient<S>,
        drive_letter: char,
        cancel_flag: Arc<AtomicBool>,
    ) -> Result<Self, ClientError> {
        let meta = client.open_volume(drive_letter)?;
        Ok(Self {
            client,
            meta,
            cancel_flag,
            closed: false,
        })
    }

    pub fn query_volume_bitmap(&mut self) -> Result<Option<VolumeBitmapView>, ClientError> {
        self.client.query_volume_bitmap()
    }

    pub fn close(mut self) -> Result<(), ClientError> {
        self.closed = true;
        if self.client.is_broken() {
            return Ok(());
        }
        self.client.close_volume()
    }
}

impl<S: Read + Write> Drop for RemoteVolumeReader<'_, S> {
    fn drop(&mut self) {
        if !self.closed && !self.client.is_broken() {
            let _ = self.client.close_volume();
        }
    }
}

impl<S: Read + Write> VolumeReader for RemoteVolumeReader<'_, S> {
    fn volume_size(&self) -> u64 {
        self.meta.volume_size
    }

    fn sector_size(&self) -> u32 {
        self.meta.sector_size
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, ReadFault> {
        if buf.is_empty() {
            return Ok(0);
        }
        let sector_usize = usize::try_from(self.meta.sector_size.max(1)).unwrap_or(512);
        let max_chunk = if MAX_READ_AT_BYTES >= sector_usize {
            MAX_READ_AT_BYTES - (MAX_READ_AT_BYTES % sector_usize)
        } else {
            MAX_READ_AT_BYTES
        };
        let mut total = 0usize;
        while total < buf.len() {
            if self.cancel_flag.load(Ordering::SeqCst) {
                return Err(ReadFault::Cancelled);
            }
            let remaining = buf.len() - total;
            let step = remaining.min(max_chunk);
            let cur_off = offset
                .checked_add(total as u64)
                .ok_or(ReadFault::OutOfBounds {
                    offset,
                    len: buf.len(),
                    volume_size: self.meta.volume_size,
                })?;
            let n = self.client.read_at_chunk(cur_off, &mut buf[total..total + step])?;
            total += n;
            if n < step {
                break;
            }
        }
        Ok(total)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Condvar, Mutex};

    use diskops_proto::{compute_raw_layout_sha256, DiskFingerprint, PartitionStyle};

    use super::*;
    use crate::recovery::part_search::{
        compute_unallocated_gaps, disk_search_geometry_from_meta, types::ByteRange,
    };
    use crate::recovery::reader::SliceVolumeReader;

    const ONE_MIB: u64 = 1_048_576;

    fn sample_gpt_meta() -> PhysicalDiskOpenMeta {
        let raw_layout = vec![0x42u8; 48 + 144];
        let fp = DiskFingerprint::from_raw_layout(
            Some("  WD-TEST-98765  "),
            64 * ONE_MIB,
            PartitionStyle::Gpt,
            Some("12345678-9abc-def0-1122-334455667788".to_string()),
            &raw_layout,
        );
        PhysicalDiskOpenMeta {
            disk_size_bytes: 64 * ONE_MIB,
            logical_sector_size: 4096,
            physical_sector_size: 4096,
            buffer_align_bytes: 4096,
            fingerprint: fp,
            is_read_only: true,
            is_offline: false,
            is_virtual_disk: true,
            is_ldm_dynamic: true,
            is_storage_spaces: true,
            is_system_disk: true,
            live_partitions: vec![
                ByteRange::new(ONE_MIB, 17 * ONE_MIB),
                ByteRange::new(20 * ONE_MIB, 40 * ONE_MIB),
            ],
            mbr_extended_containers: Vec::new(),
            gpt_first_usable_lba: Some(6),
            gpt_last_usable_lba: Some(16_378),
        }
    }

    fn sample_mbr_meta() -> PhysicalDiskOpenMeta {
        let raw_layout = vec![0x55u8; 48 + 2 * 144];
        let fp = DiskFingerprint::from_raw_layout(
            None,
            64 * ONE_MIB,
            PartitionStyle::Mbr,
            Some("0xAABBCCDD".to_string()),
            &raw_layout,
        );
        PhysicalDiskOpenMeta {
            disk_size_bytes: 64 * ONE_MIB,
            logical_sector_size: 512,
            physical_sector_size: 4096,
            buffer_align_bytes: 4096,
            fingerprint: fp,
            is_read_only: false,
            is_offline: true,
            is_virtual_disk: false,
            is_ldm_dynamic: false,
            is_storage_spaces: false,
            is_system_disk: false,
            live_partitions: vec![ByteRange::new(ONE_MIB, 9 * ONE_MIB)],
            mbr_extended_containers: vec![ByteRange::new(16 * ONE_MIB, 32 * ONE_MIB)],
            gpt_first_usable_lba: None,
            gpt_last_usable_lba: None,
        }
    }

    fn encode_full_frame(opcode: u16, req_id: u32, payload: &[u8]) -> Vec<u8> {
        let mut buf = Vec::with_capacity(FRAME_HEADER_LEN + payload.len());
        write_frame(&mut buf, opcode, req_id, payload).expect("write frame");
        buf
    }

    #[test]
    fn open_physical_disk_request_and_response_round_trip() {
        let req_frame = encode_full_frame(OP_OPEN_PHYSICAL_DISK, 7, &3u32.to_le_bytes());
        let (req_id, req) = decode_request_frame(&req_frame).expect("decode open physical disk");
        assert_eq!(req_id, 7);
        assert_eq!(req, WorkerRequest::OpenPhysicalDisk { disk_number: 3 });

        for meta in [sample_gpt_meta(), sample_mbr_meta()] {
            let payload = encode_physical_disk_open_meta(&meta).expect("encode meta");
            let resp_frame = encode_full_frame(OP_RESP_PHYSICAL_DISK_OPENED, 7, &payload);
            let (resp_id, resp) =
                decode_response_frame(&resp_frame).expect("decode physical disk opened");
            assert_eq!(resp_id, 7);
            match resp {
                WorkerResponse::PhysicalDiskOpened(decoded) => assert_eq!(*decoded, meta),
                other => panic!("unexpected response: {other:?}"),
            }
        }
    }

    #[test]
    fn physical_disk_frames_reject_truncated_malformed_and_oversized_payloads() {
        // Wrong request lengths for OP_OPEN_PHYSICAL_DISK.
        for bad_len in [0usize, 3, 5] {
            let frame = encode_full_frame(OP_OPEN_PHYSICAL_DISK, 1, &vec![0u8; bad_len]);
            assert!(
                decode_request_frame(&frame).is_err(),
                "expected error for OpenPhysicalDisk len={bad_len}"
            );
        }

        let valid = sample_gpt_meta();
        let encoded = encode_physical_disk_open_meta(&valid).expect("encode valid meta");

        // Every strict prefix truncation must fail cleanly without panicking.
        for cut in 0..encoded.len() {
            let frame = encode_full_frame(OP_RESP_PHYSICAL_DISK_OPENED, 2, &encoded[..cut]);
            assert!(
                decode_response_frame(&frame).is_err(),
                "expected truncation rejection at byte {cut}"
            );
        }

        // Trailing garbage byte must be rejected.
        let mut with_tail = encoded.clone();
        with_tail.push(0xAA);
        assert!(decode_physical_disk_open_meta(&with_tail).is_err());

        // Invalid logical sector size (0 and 513).
        for bad_sec in [0u32, 513] {
            let mut mutated = encoded.clone();
            mutated[8..12].copy_from_slice(&bad_sec.to_le_bytes());
            assert!(decode_physical_disk_open_meta(&mutated).is_err());
        }

        // Unknown status flag bit.
        let mut bad_flags = encoded.clone();
        bad_flags[20..24].copy_from_slice(&0x0100u32.to_le_bytes());
        assert!(decode_physical_disk_open_meta(&bad_flags).is_err());

        // Invalid partition_style tag.
        let mut bad_style = encoded.clone();
        bad_style[48] = 99;
        assert!(decode_physical_disk_open_meta(&bad_style).is_err());

        // Invalid Option presence tag for serial_number.
        let mut bad_opt = encoded.clone();
        bad_opt[49] = 2;
        assert!(decode_physical_disk_open_meta(&bad_opt).is_err());

        // Oversized serial_number string length.
        let mut big_str = encoded.clone();
        big_str[50..54].copy_from_slice(&((MAX_PHYSICAL_META_STRING_BYTES + 1) as u32).to_le_bytes());
        assert!(decode_physical_disk_open_meta(&big_str).is_err());

        // Uppercase/invalid raw_layout_sha256 rejected on encode and decode.
        let mut bad_sha = valid.clone();
        bad_sha.fingerprint.raw_layout_sha256 = "A".repeat(64);
        assert!(encode_physical_disk_open_meta(&bad_sha).is_err());

        // Short raw_layout_sha256 rejected on decode.
        let mut short_sha = encoded.clone();
        let sha_len_off = encoded.len() - 64 - 4 - (4 + valid.live_partitions.len() * 16) - 4;
        short_sha[sha_len_off..sha_len_off + 4].copy_from_slice(&32u32.to_le_bytes());
        assert!(decode_physical_disk_open_meta(&short_sha).is_err());

        // Oversized range count (> MAX_PHYSICAL_META_RANGES).
        let mut big_ranges = Vec::with_capacity(encoded.len());
        let ranges_off = encoded.len() - (4 + valid.live_partitions.len() * 16) - 4;
        big_ranges.extend_from_slice(&encoded[..ranges_off]);
        big_ranges.extend_from_slice(&((MAX_PHYSICAL_META_RANGES + 1) as u32).to_le_bytes());
        assert!(decode_physical_disk_open_meta(&big_ranges).is_err());

        // Inverted ByteRange (end < start).
        let mut inverted = valid.clone();
        inverted.mbr_extended_containers = vec![ByteRange::new(20, 10)];
        assert!(encode_physical_disk_open_meta(&inverted).is_err());
        let mut inverted_wire = encoded.clone();
        let first_range_off = ranges_off + 4;
        inverted_wire[first_range_off..first_range_off + 8].copy_from_slice(&100u64.to_le_bytes());
        inverted_wire[first_range_off + 8..first_range_off + 16]
            .copy_from_slice(&50u64.to_le_bytes());
        assert!(decode_physical_disk_open_meta(&inverted_wire).is_err());

        // Frame payload header claiming > MAX_FRAME_PAYLOAD_BYTES rejected before allocation.
        let mut huge_hdr = encode_frame_header(FrameHeader {
            version: PROTOCOL_VERSION,
            opcode: OP_RESP_PHYSICAL_DISK_OPENED,
            req_id: 9,
            payload_len: (MAX_FRAME_PAYLOAD_BYTES as u32) + 1,
        });
        huge_hdr[0..4].copy_from_slice(&PROTOCOL_MAGIC);
        assert!(matches!(
            decode_frame_header(&huge_hdr),
            Err(ProtocolError::FrameTooLarge { .. })
        ));
    }

    #[test]
    fn physical_disk_meta_converts_to_search_geometry_preserving_mbr_extended_containers() {
        let gpt_meta = sample_gpt_meta();
        let gpt_geom = disk_search_geometry_from_meta(&gpt_meta);
        assert_eq!(gpt_geom, gpt_meta.to_search_geometry());
        assert_eq!(gpt_geom, DiskSearchGeometry::from(&gpt_meta));
        assert_eq!(gpt_geom.partition_style, PartitionStyle::Gpt);
        assert_eq!(gpt_geom.gpt_first_usable_lba, Some(6));
        assert_eq!(gpt_geom.gpt_last_usable_lba, Some(16_378));
        assert_eq!(gpt_geom.live_partitions, gpt_meta.live_partitions);

        let mbr_meta = sample_mbr_meta();
        let mbr_geom = disk_search_geometry_from_meta(&mbr_meta);
        assert_eq!(mbr_geom.partition_style, PartitionStyle::Mbr);
        assert_eq!(
            mbr_geom.mbr_extended_containers,
            vec![ByteRange::new(16 * ONE_MIB, 32 * ONE_MIB)]
        );
        assert!(mbr_geom.is_state_b());

        let gaps = compute_unallocated_gaps(&mbr_geom);
        assert_eq!(
            gaps,
            vec![
                ByteRange::new(0, ONE_MIB),
                ByteRange::new(9 * ONE_MIB, 16 * ONE_MIB),
                ByteRange::new(32 * ONE_MIB, 64 * ONE_MIB),
            ]
        );
        assert!(gaps
            .iter()
            .all(|g| !g.overlaps(&ByteRange::new(16 * ONE_MIB, 32 * ONE_MIB))));
    }

    struct SharedPipeBuf {
        queue: VecDeque<u8>,
        closed: bool,
    }

    struct DuplexStream {
        rx: Arc<(Mutex<SharedPipeBuf>, Condvar)>,
        tx: Arc<(Mutex<SharedPipeBuf>, Condvar)>,
    }

    impl Drop for DuplexStream {
        fn drop(&mut self) {
            let (lock, cvar) = &*self.tx;
            if let Ok(mut guard) = lock.lock() {
                guard.closed = true;
                cvar.notify_all();
            }
        }
    }

    impl Read for DuplexStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let (lock, cvar) = &*self.rx;
            let mut guard = lock.lock().map_err(|_| io::Error::other("lock poisoned"))?;
            while guard.queue.is_empty() {
                if guard.closed {
                    return Ok(0);
                }
                guard = cvar
                    .wait(guard)
                    .map_err(|_| io::Error::other("lock poisoned"))?;
            }
            let n = buf.len().min(guard.queue.len());
            for dst in &mut buf[..n] {
                if let Some(b) = guard.queue.pop_front() {
                    *dst = b;
                }
            }
            Ok(n)
        }
    }

    impl Write for DuplexStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let (lock, cvar) = &*self.tx;
            let mut guard = lock.lock().map_err(|_| io::Error::other("lock poisoned"))?;
            if guard.closed {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"));
            }
            guard.queue.extend(buf);
            cvar.notify_all();
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn duplex_pair() -> (DuplexStream, DuplexStream) {
        let a = Arc::new((
            Mutex::new(SharedPipeBuf {
                queue: VecDeque::new(),
                closed: false,
            }),
            Condvar::new(),
        ));
        let b = Arc::new((
            Mutex::new(SharedPipeBuf {
                queue: VecDeque::new(),
                closed: false,
            }),
            Condvar::new(),
        ));
        (
            DuplexStream {
                rx: Arc::clone(&a),
                tx: Arc::clone(&b),
            },
            DuplexStream { rx: b, tx: a },
        )
    }

    struct TrackingDiskHandle {
        data: Arc<Vec<u8>>,
        sector_size: u32,
        closes: Arc<AtomicUsize>,
    }

    impl Drop for TrackingDiskHandle {
        fn drop(&mut self) {
            self.closes.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl VolumeReader for TrackingDiskHandle {
        fn volume_size(&self) -> u64 {
            self.data.len() as u64
        }

        fn sector_size(&self) -> u32 {
            self.sector_size
        }

        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, ReadFault> {
            SliceVolumeReader::new(&self.data, self.sector_size)?.read_at(offset, buf)
        }
    }

    struct DummyVol;
    impl VolumeReader for DummyVol {
        fn volume_size(&self) -> u64 {
            0
        }
        fn sector_size(&self) -> u32 {
            512
        }
        fn read_at(&mut self, _offset: u64, _buf: &mut [u8]) -> Result<usize, ReadFault> {
            Ok(0)
        }
    }
    impl WorkerVolumeHandle for DummyVol {}

    struct MockDiskOpener {
        data: Arc<Vec<u8>>,
        meta: Arc<Mutex<PhysicalDiskOpenMeta>>,
        opens: Arc<AtomicUsize>,
        closes: Arc<AtomicUsize>,
    }

    impl WorkerVolumeOpener for MockDiskOpener {
        type Volume = DummyVol;

        fn open_volume(
            &mut self,
            _drive_letter: char,
            _cancel_flag: Arc<AtomicBool>,
        ) -> Result<Self::Volume, WorkerOpenError> {
            Ok(DummyVol)
        }

        fn open_physical_disk(
            &mut self,
            _disk_number: u32,
            _cancel_flag: Arc<AtomicBool>,
        ) -> Result<(Box<dyn VolumeReader>, PhysicalDiskOpenMeta), WorkerOpenError> {
            self.opens.fetch_add(1, Ordering::SeqCst);
            let meta = self.meta.lock().expect("lock meta").clone();
            let handle = TrackingDiskHandle {
                data: Arc::clone(&self.data),
                sector_size: meta.logical_sector_size,
                closes: Arc::clone(&self.closes),
            };
            Ok((Box::new(handle), meta))
        }
    }

    struct IdleTimeoutReader;
    impl Read for IdleTimeoutReader {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::TimedOut, "idle timeout"))
        }
    }
    impl Write for IdleTimeoutReader {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn idle_timeout_is_distinct_and_reconnect_checks_fingerprint_drift() {
        // 1) IdleTimeout maps to WorkerIdleDisconnected (distinct from Disconnected / WorkerIo).
        let mut idle_client = RemoteVolumeClient::new(IdleTimeoutReader);
        match idle_client.ping() {
            Err(ClientError::WorkerIdleDisconnected(msg)) => {
                assert!(msg.starts_with(ERR_WORKER_IDLE_DISCONNECTED));
            }
            other => panic!("expected WorkerIdleDisconnected, got {other:?}"),
        }

        // Wire-level ERR_WORKER_IDLE round-trip also stays distinct.
        let err_payload = encode_worker_error(
            WorkerErrorKind::WorkerIdleDisconnected,
            "WORKER_IDLE_DISCONNECTED: idle",
        );
        let err_frame = encode_full_frame(OP_RESP_ERROR, 1, &err_payload);
        let (_, decoded_err) = decode_response_frame(&err_frame).expect("decode idle err");
        assert!(matches!(
            decoded_err,
            WorkerResponse::Error {
                kind: WorkerErrorKind::WorkerIdleDisconnected,
                ..
            }
        ));

        // 2) Short-lease open/read/drop and reconnect with unchanged vs drifted 5-tuple fingerprint.
        let mut disk_bytes = vec![0u8; 8192];
        disk_bytes[..5].copy_from_slice(b"HELLO");
        let base_meta = PhysicalDiskOpenMeta {
            disk_size_bytes: disk_bytes.len() as u64,
            logical_sector_size: 512,
            physical_sector_size: 4096,
            buffer_align_bytes: 4096,
            fingerprint: DiskFingerprint::from_raw_layout(
                Some("SN-LEASE-01"),
                disk_bytes.len() as u64,
                PartitionStyle::Mbr,
                Some("0x11223344".to_string()),
                &[1u8; 48],
            ),
            is_read_only: false,
            is_offline: false,
            is_virtual_disk: true,
            is_ldm_dynamic: false,
            is_storage_spaces: false,
            is_system_disk: false,
            live_partitions: Vec::new(),
            mbr_extended_containers: Vec::new(),
            gpt_first_usable_lba: None,
            gpt_last_usable_lba: None,
        };
        let expected_fp = base_meta.fingerprint.clone();

        let meta_cell = Arc::new(Mutex::new(base_meta.clone()));
        let opens = Arc::new(AtomicUsize::new(0));
        let closes = Arc::new(AtomicUsize::new(0));

        let (client_s, mut server_s) = duplex_pair();
        let mut opener = MockDiskOpener {
            data: Arc::new(disk_bytes),
            meta: Arc::clone(&meta_cell),
            opens: Arc::clone(&opens),
            closes: Arc::clone(&closes),
        };
        let srv = std::thread::spawn(move || {
            serve_worker_loop(&mut server_s, &mut opener, Arc::new(AtomicBool::new(false)))
        });

        let mut client = RemoteVolumeClient::new(client_s);
        // Normal lease: read then Drop immediately closes handle.
        {
            let mut reader = RemotePhysicalDiskReader::open(
                &mut client,
                1,
                Some(&expected_fp),
                Arc::new(AtomicBool::new(false)),
            )
            .expect("open physical disk");
            assert_eq!(reader.sector_size(), 512);
            let mut sector = [0u8; 512];
            assert_eq!(reader.read_at(0, &mut sector).expect("read sector 0"), 512);
            assert_eq!(&sector[..5], b"HELLO");
        }
        client.ping().expect("barrier ping after drop");
        assert_eq!(opens.load(Ordering::SeqCst), 1);
        assert_eq!(closes.load(Ordering::SeqCst), 1);

        // Mutate raw_layout_sha256 before reconnect: must fail with ERR_DISK_FINGERPRINT_CHANGED
        // and STILL immediately close the remote handle!
        {
            let mut m = meta_cell.lock().expect("lock meta");
            m.fingerprint.raw_layout_sha256 = compute_raw_layout_sha256(&[2u8; 48]);
        }
        match RemotePhysicalDiskReader::open(
            &mut client,
            1,
            Some(&expected_fp),
            Arc::new(AtomicBool::new(false)),
        ) {
            Err(ClientError::FingerprintChanged {
                mismatched_fields,
                message,
            }) => {
                assert_eq!(mismatched_fields, vec!["raw_layout_sha256"]);
                assert!(message.starts_with(ERR_DISK_FINGERPRINT_CHANGED));
            }
            Ok(_) => panic!("expected FingerprintChanged error"),
            Err(other) => panic!("unexpected error: {other:?}"),
        }
        client.ping().expect("barrier ping after mismatch drop");
        assert_eq!(opens.load(Ordering::SeqCst), 2);
        assert_eq!(closes.load(Ordering::SeqCst), 2);

        client.shutdown().expect("shutdown");
        srv.join().expect("join server").expect("server exit ok");

        // All 5 individual fingerprint fields are detected.
        for (mutated_fp, expected_field) in [
            (
                DiskFingerprint {
                    serial_number: Some("SN-OTHER".to_string()),
                    ..expected_fp.clone()
                },
                "serial_number",
            ),
            (
                DiskFingerprint {
                    disk_length_bytes: 9999,
                    ..expected_fp.clone()
                },
                "disk_length_bytes",
            ),
            (
                DiskFingerprint {
                    partition_style: PartitionStyle::Gpt,
                    ..expected_fp.clone()
                },
                "partition_style",
            ),
            (
                DiskFingerprint {
                    disk_id: Some("0xDEADBEEF".to_string()),
                    ..expected_fp.clone()
                },
                "disk_id",
            ),
            (
                DiskFingerprint {
                    raw_layout_sha256: compute_raw_layout_sha256(&[9u8; 48]),
                    ..expected_fp.clone()
                },
                "raw_layout_sha256",
            ),
        ] {
            match verify_physical_disk_fingerprint(&expected_fp, &mutated_fp) {
                Err(ClientError::FingerprintChanged {
                    mismatched_fields, ..
                }) => assert_eq!(mismatched_fields, vec![expected_field]),
                other => panic!("expected mismatch on {expected_field}, got {other:?}"),
            }
        }
    }
}
