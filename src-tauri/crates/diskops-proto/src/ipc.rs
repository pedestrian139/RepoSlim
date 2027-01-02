//! Hardened One-Shot and streaming progress/heartbeat IPC framing protocol.
//!
//! Generic over `S: Read + Write` so both Windows Named Pipes and cross-platform in-memory
//! duplex streams share the exact same serialization, frame-length bounds, nonce verification,
//! heartbeat keepalive sequencing, and `plan_sha256` integrity enforcement.

use std::fmt;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::constant_time_eq;
use crate::plan::{DiskOpPlan, DiskOpReceipt, PLAN_VERSION};

pub const DISKOPS_IPC_MAGIC: [u8; 4] = *b"RSDO";
pub const DISKOPS_IPC_VERSION: u16 = 1;
pub const IPC_FRAME_HEADER_LEN: usize = 12;

/// Hard upper bound for any single IPC frame payload (2 MiB — prevents OOM on malicious length).
pub const MAX_DISKOPS_FRAME_BYTES: usize = 2 * 1024 * 1024;
/// Default handshake & connect timeout (30 seconds).
pub const IPC_HANDSHAKE_TIMEOUT_MS: u32 = 30_000;
/// Streaming heartbeat silence timeout (60 seconds — reset on every valid `Progress` frame).
pub const IPC_HEARTBEAT_TIMEOUT_MS: u32 = 60_000;
/// Backwards-compatible alias for Stage 2 callers (e.g. `diskops-stage2-verify`).
pub const IPC_EXECUTION_TIMEOUT_MS: u32 = IPC_HEARTBEAT_TIMEOUT_MS;
/// Helper keepalive heartbeat emission interval while kernel IOCTLs block (1,000 ms).
pub const IPC_HEARTBEAT_INTERVAL_MS: u64 = 1_000;
/// Strict Windows Named Pipe prefix for One-Shot DiskOps sessions.
pub const PIPE_NAME_PREFIX: &str = r"\\.\pipe\RepoSlim_DiskOps_";
/// Strict Windows Named Event prefix for out-of-band cooperative cancellation.
pub const CANCEL_EVENT_NAME_PREFIX: &str = r"Local\RepoSlim_DiskOps_Cancel_";
/// Standard structured error code emitted when an operation halts at a safe cooperative checkpoint.
pub const ERR_USER_CANCELLED: &str = "USER_CANCELLED";

pub const FRAME_KIND_HANDSHAKE_INIT: u16 = 1;
pub const FRAME_KIND_PLAN_EXEC: u16 = 2;
pub const FRAME_KIND_RECEIPT: u16 = 3;
pub const FRAME_KIND_PROGRESS: u16 = 4;

const PROGRESS_CHANNEL_BOUND: usize = 64;

/// Validates `\\.\pipe\RepoSlim_DiskOps_<parent_pid>_<32-hex-chars>`.
pub fn is_valid_diskops_pipe_name(pipe_name: &str, expected_parent_pid: u32) -> bool {
    if expected_parent_pid == 0 {
        return false;
    }
    let Some(suffix) = pipe_name.strip_prefix(PIPE_NAME_PREFIX) else {
        return false;
    };
    let Some((pid_part, rand_part)) = suffix.split_once('_') else {
        return false;
    };
    pid_part.parse::<u32>().ok() == Some(expected_parent_pid) && is_valid_session_nonce(rand_part)
}

/// Validates a 128-bit CSPRNG session nonce encoded as 32 lowercase hex characters.
pub fn is_valid_session_nonce(nonce: &str) -> bool {
    nonce.len() == 32 && nonce.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validates a Windows out-of-band cancellation event name:
/// `Local\RepoSlim_DiskOps_Cancel_<parent_pid>_<op_id_sanitized>_<nonce>`.
pub fn is_valid_cancel_event_name(name: &str) -> bool {
    if name.len() > 240 {
        return false;
    }
    let Some(suffix) = name.strip_prefix(CANCEL_EVENT_NAME_PREFIX) else {
        return false;
    };
    !suffix.is_empty()
        && suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

type CancelPollerFn = Arc<dyn Fn() -> bool + Send + Sync>;

/// Lightweight, monotonic cross-platform cooperative cancellation token.
///
/// Once triggered (either explicitly via [`CancellationToken::trigger`] or when an attached
/// out-of-band poller observes cancellation), the cancelled state latches permanently to `true`.
#[derive(Clone)]
pub struct CancellationToken {
    cancelled: Arc<AtomicBool>,
    poller: Option<CancelPollerFn>,
}

impl fmt::Debug for CancellationToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CancellationToken")
            .field("cancelled", &self.cancelled.load(Ordering::Acquire))
            .field("has_poller", &self.poller.is_some())
            .finish()
    }
}

impl Default for CancellationToken {
    fn default() -> Self {
        Self::new()
    }
}

impl CancellationToken {
    /// Creates an inactive token with no external poller.
    pub fn none() -> Self {
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
            poller: None,
        }
    }

    /// Creates a new manually triggerable cancellation token.
    pub fn new() -> Self {
        Self::none()
    }

    /// Creates a token backed by a non-blocking out-of-band poller callback.
    pub fn with_poller<F>(poller: F) -> Self
    where
        F: Fn() -> bool + Send + Sync + 'static,
    {
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
            poller: Some(Arc::new(poller)),
        }
    }

    /// Latches the token into the cancelled state monotonically.
    pub fn trigger(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    /// Returns `true` if cancellation was triggered or detected; once `true`, latches forever.
    pub fn is_cancelled(&self) -> bool {
        if self.cancelled.load(Ordering::Acquire) {
            return true;
        }
        if let Some(poller) = &self.poller {
            if poller() {
                self.cancelled.store(true, Ordering::Release);
                return true;
            }
        }
        false
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HandshakeInit {
    pub protocol_version: u16,
    pub parent_pid: u32,
    pub helper_pid: u32,
    pub session_nonce: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanExecMessage {
    pub session_nonce: String,
    pub plan: DiskOpPlan,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cancel_event_name: Option<String>,
}

/// Streaming progress & keepalive heartbeat emitted while the helper executes a plan.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskOpProgress {
    pub op_id: String,
    pub stage: String,
    pub percent: f32,
    pub processed_bytes: u64,
    pub total_bytes: u64,
    pub moved_clusters: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub moved_chunks: Option<u64>,
    pub message: String,
    pub heartbeat_seq: u64,
    pub is_heartbeat_only: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProgressMessage {
    pub session_nonce: String,
    pub progress: DiskOpProgress,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReceiptMessage {
    pub session_nonce: String,
    pub receipt: DiskOpReceipt,
}

/// Tagged downstream message sent from helper to parent over the named pipe.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "payload", rename_all = "snake_case")]
pub enum HelperPipeMessage {
    Progress(DiskOpProgress),
    Receipt(Box<DiskOpReceipt>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcError {
    Eof,
    InvalidMagic,
    UnsupportedVersion(u16),
    UnexpectedFrameKind { expected: u16, actual: u16 },
    FrameTooLarge { len: usize, max: usize },
    JsonError(String),
    NonceMismatch,
    ParentPidMismatch { expected: u32, actual: u32 },
    PlanIntegrityError(String),
    ProgressOpIdMismatch { expected: String, actual: String },
    InvalidProgressPayload(&'static str),
    ReceiptPlanHashMismatch,
    Io(String),
}

impl fmt::Display for IpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Eof => write!(f, "IPC 管道对端已关闭"),
            Self::InvalidMagic => write!(f, "IPC 帧魔数非法"),
            Self::UnsupportedVersion(v) => write!(f, "不支持的 IPC 帧版本：{v}"),
            Self::UnexpectedFrameKind { expected, actual } => {
                write!(f, "非预期的 IPC 帧类型（期望 {expected}，收到 {actual}）")
            }
            Self::FrameTooLarge { len, max } => {
                write!(f, "IPC 帧长度超出上限（{len} > {max}）")
            }
            Self::JsonError(e) => write!(f, "IPC 载荷 JSON 编解码失败：{e}"),
            Self::NonceMismatch => write!(f, "IPC 会话一次性 Nonce 校验失败"),
            Self::ParentPidMismatch { expected, actual } => {
                write!(f, "IPC 父进程 PID 不匹配（期望 {expected}，收到 {actual}）")
            }
            Self::PlanIntegrityError(e) => write!(f, "IPC 计划完整性校验失败：{e}"),
            Self::ProgressOpIdMismatch { expected, actual } => {
                write!(f, "IPC 进度帧 op_id 不匹配（期望 {expected}，收到 {actual}）")
            }
            Self::InvalidProgressPayload(msg) => write!(f, "IPC 进度帧载荷非法：{msg}"),
            Self::ReceiptPlanHashMismatch => {
                write!(f, "助手回执中的 plan_sha256 与发送计划不匹配")
            }
            Self::Io(e) => write!(f, "IPC 通道 I/O 错误：{e}"),
        }
    }
}

impl std::error::Error for IpcError {}

/// Writes a single length-prefixed framed message enforcing `MAX_DISKOPS_FRAME_BYTES`.
pub fn write_ipc_frame<W: Write>(
    writer: &mut W,
    kind: u16,
    payload: &[u8],
) -> Result<(), IpcError> {
    if payload.len() > MAX_DISKOPS_FRAME_BYTES {
        return Err(IpcError::FrameTooLarge {
            len: payload.len(),
            max: MAX_DISKOPS_FRAME_BYTES,
        });
    }
    let len_u32 = u32::try_from(payload.len()).map_err(|_| IpcError::FrameTooLarge {
        len: payload.len(),
        max: MAX_DISKOPS_FRAME_BYTES,
    })?;
    let mut header = [0u8; IPC_FRAME_HEADER_LEN];
    header[0..4].copy_from_slice(&DISKOPS_IPC_MAGIC);
    header[4..6].copy_from_slice(&DISKOPS_IPC_VERSION.to_le_bytes());
    header[6..8].copy_from_slice(&kind.to_le_bytes());
    header[8..12].copy_from_slice(&len_u32.to_le_bytes());

    writer
        .write_all(&header)
        .map_err(|e| IpcError::Io(e.to_string()))?;
    if !payload.is_empty() {
        writer
            .write_all(payload)
            .map_err(|e| IpcError::Io(e.to_string()))?;
    }
    writer.flush().map_err(|e| IpcError::Io(e.to_string()))
}

/// Reads a single framed message of any kind, strictly validating header and
/// `MAX_DISKOPS_FRAME_BYTES` BEFORE allocating the payload buffer.
pub fn read_ipc_frame_any<R: Read>(reader: &mut R) -> Result<(u16, Vec<u8>), IpcError> {
    let mut header = [0u8; IPC_FRAME_HEADER_LEN];
    match reader.read(&mut header[..1]) {
        Ok(0) => return Err(IpcError::Eof),
        Ok(_) => {}
        Err(e) => return Err(IpcError::Io(e.to_string())),
    }
    reader
        .read_exact(&mut header[1..])
        .map_err(|e| IpcError::Io(e.to_string()))?;

    if header[0..4] != DISKOPS_IPC_MAGIC {
        return Err(IpcError::InvalidMagic);
    }
    let version = u16::from_le_bytes([header[4], header[5]]);
    if version != DISKOPS_IPC_VERSION {
        return Err(IpcError::UnsupportedVersion(version));
    }
    let kind = u16::from_le_bytes([header[6], header[7]]);
    let len = u32::from_le_bytes([header[8], header[9], header[10], header[11]]) as usize;
    if len > MAX_DISKOPS_FRAME_BYTES {
        return Err(IpcError::FrameTooLarge {
            len,
            max: MAX_DISKOPS_FRAME_BYTES,
        });
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        reader
            .read_exact(&mut payload)
            .map_err(|e| IpcError::Io(e.to_string()))?;
    }
    Ok((kind, payload))
}

/// Reads a single framed message expecting `expected_kind`.
pub fn read_ipc_frame<R: Read>(
    reader: &mut R,
    expected_kind: u16,
) -> Result<Vec<u8>, IpcError> {
    let (kind, payload) = read_ipc_frame_any(reader)?;
    if kind != expected_kind {
        return Err(IpcError::UnexpectedFrameKind {
            expected: expected_kind,
            actual: kind,
        });
    }
    Ok(payload)
}

/// Encodes and writes a single downstream [`HelperPipeMessage`] (`Progress` or `Receipt`)
/// bound to `session_nonce`.
pub fn write_helper_pipe_message<W: Write>(
    writer: &mut W,
    session_nonce: &str,
    msg: &HelperPipeMessage,
) -> Result<(), IpcError> {
    match msg {
        HelperPipeMessage::Progress(progress) => {
            if !progress.percent.is_finite() {
                return Err(IpcError::InvalidProgressPayload("percent 不是有限浮点数"));
            }
            let wrapped = ProgressMessage {
                session_nonce: session_nonce.to_string(),
                progress: progress.clone(),
            };
            let bytes =
                serde_json::to_vec(&wrapped).map_err(|e| IpcError::JsonError(e.to_string()))?;
            write_ipc_frame(writer, FRAME_KIND_PROGRESS, &bytes)
        }
        HelperPipeMessage::Receipt(receipt) => {
            let wrapped = ReceiptMessage {
                session_nonce: session_nonce.to_string(),
                receipt: (**receipt).clone(),
            };
            let bytes =
                serde_json::to_vec(&wrapped).map_err(|e| IpcError::JsonError(e.to_string()))?;
            write_ipc_frame(writer, FRAME_KIND_RECEIPT, &bytes)
        }
    }
}

/// Reads and nonce-verifies a single downstream [`HelperPipeMessage`] (`Progress` or `Receipt`).
pub fn read_helper_pipe_message<R: Read>(
    reader: &mut R,
    expected_session_nonce: &str,
) -> Result<HelperPipeMessage, IpcError> {
    let (kind, payload) = read_ipc_frame_any(reader)?;
    match kind {
        FRAME_KIND_PROGRESS => {
            let msg: ProgressMessage =
                serde_json::from_slice(&payload).map_err(|e| IpcError::JsonError(e.to_string()))?;
            if !constant_time_eq(
                msg.session_nonce.as_bytes(),
                expected_session_nonce.as_bytes(),
            ) {
                return Err(IpcError::NonceMismatch);
            }
            if !msg.progress.percent.is_finite() {
                return Err(IpcError::InvalidProgressPayload("percent 不是有限浮点数"));
            }
            Ok(HelperPipeMessage::Progress(msg.progress))
        }
        FRAME_KIND_RECEIPT => {
            let msg: ReceiptMessage =
                serde_json::from_slice(&payload).map_err(|e| IpcError::JsonError(e.to_string()))?;
            if !constant_time_eq(
                msg.session_nonce.as_bytes(),
                expected_session_nonce.as_bytes(),
            ) {
                return Err(IpcError::NonceMismatch);
            }
            Ok(HelperPipeMessage::Receipt(Box::new(msg.receipt)))
        }
        actual => Err(IpcError::UnexpectedFrameKind {
            expected: FRAME_KIND_RECEIPT,
            actual,
        }),
    }
}

/// Internal message routed through the single scoped PipeWriter + Heartbeat thread.
#[derive(Debug)]
enum PipeWriterMsg {
    Progress(DiskOpProgress),
    Receipt(Box<DiskOpReceipt>),
}

#[derive(Clone)]
struct ProgressScope {
    base_percent: f32,
    span_percent: f32,
    remap_completed_stage: String,
}

/// Cheaply cloneable, thread-safe progress reporter backed by a bounded channel to the
/// single scoped PipeWriter thread (never performs raw pipe writes from worker code).
#[derive(Clone)]
pub struct ProgressReporter {
    tx: Option<mpsc::SyncSender<PipeWriterMsg>>,
    recorder: Option<Arc<Mutex<Vec<DiskOpProgress>>>>,
    op_id: String,
    scope: Option<ProgressScope>,
}

impl ProgressReporter {
    /// Creates a no-op reporter (used by Stage 2 compatibility wrapper and direct unit tests).
    pub fn noop(op_id: impl Into<String>) -> Self {
        Self {
            tx: None,
            recorder: None,
            op_id: op_id.into(),
            scope: None,
        }
    }

    /// Creates a reporter that records every emitted progress snapshot in memory (for tests).
    pub fn with_recorder(op_id: impl Into<String>) -> (Self, Arc<Mutex<Vec<DiskOpProgress>>>) {
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let reporter = Self {
            tx: None,
            recorder: Some(Arc::clone(&recorded)),
            op_id: op_id.into(),
            scope: None,
        };
        (reporter, recorded)
    }

    /// Returns a child reporter mapping `0..=100%` into `[base_percent, base_percent + span_percent]`
    /// (clamped below 100%) and remapping child `"completed"` to `completed_stage`.
    pub fn scoped(
        &self,
        base_percent: f32,
        span_percent: f32,
        completed_stage: impl Into<String>,
    ) -> Self {
        let (eff_base, eff_span) = if let Some(ref outer) = self.scope {
            let b = outer.base_percent + (base_percent / 100.0) * outer.span_percent;
            let s = (span_percent / 100.0) * outer.span_percent;
            (b, s)
        } else {
            (base_percent, span_percent)
        };
        Self {
            tx: self.tx.clone(),
            recorder: self.recorder.clone(),
            op_id: self.op_id.clone(),
            scope: Some(ProgressScope {
                base_percent: eff_base.clamp(0.0, 99.9),
                span_percent: eff_span.max(0.0),
                remap_completed_stage: completed_stage.into(),
            }),
        }
    }

    pub fn op_id(&self) -> &str {
        &self.op_id
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_inner(
        &self,
        stage: &str,
        percent: f32,
        processed_bytes: u64,
        total_bytes: u64,
        moved_clusters: u64,
        moved_chunks: Option<u64>,
        message: String,
    ) {
        if self.tx.is_none() && self.recorder.is_none() {
            return;
        }
        let raw_percent = if percent.is_finite() {
            percent.clamp(0.0, 100.0)
        } else {
            0.0
        };
        let (eff_stage, eff_percent) = if let Some(ref scope) = self.scope {
            let mapped_stage = if stage == "completed" {
                scope.remap_completed_stage.as_str()
            } else {
                stage
            };
            let mapped_pct =
                (scope.base_percent + (raw_percent / 100.0) * scope.span_percent).clamp(0.0, 99.9);
            (mapped_stage.to_string(), mapped_pct)
        } else {
            (stage.to_string(), raw_percent)
        };
        let msg = DiskOpProgress {
            op_id: self.op_id.clone(),
            stage: eff_stage,
            percent: eff_percent,
            processed_bytes,
            total_bytes,
            moved_clusters,
            moved_chunks,
            message,
            heartbeat_seq: 0,
            is_heartbeat_only: false,
        };
        if let Some(ref rec) = self.recorder {
            rec.lock().unwrap_or_else(|p| p.into_inner()).push(msg.clone());
        }
        if let Some(ref tx) = self.tx {
            let _ = tx.try_send(PipeWriterMsg::Progress(msg));
        }
    }

    /// Emits a non-blocking progress snapshot. Drops cleanly if the bounded queue is full
    /// so a slow reader can never deadlock kernel-mode disk operations.
    pub fn report(
        &self,
        stage: &str,
        percent: f32,
        processed_bytes: u64,
        total_bytes: u64,
        moved_clusters: u64,
        message: impl Into<String>,
    ) {
        self.emit_inner(
            stage,
            percent,
            processed_bytes,
            total_bytes,
            moved_clusters,
            None,
            message.into(),
        );
    }

    /// Emits a non-blocking shift progress snapshot tracking moved chunks explicitly
    /// (also mirrors `moved_chunks` into `moved_clusters` for backwards compatibility).
    pub fn report_chunks(
        &self,
        stage: &str,
        percent: f32,
        processed_bytes: u64,
        total_bytes: u64,
        moved_chunks: u64,
        message: impl Into<String>,
    ) {
        self.emit_inner(
            stage,
            percent,
            processed_bytes,
            total_bytes,
            moved_chunks,
            Some(moved_chunks),
            message.into(),
        );
    }
}

/// Parent-side streaming IPC exchange with optional out-of-band cancellation event name:
/// 1. Receives & verifies `HandshakeInit` (`parent_pid` + `session_nonce`),
/// 2. Verifies local `plan` integrity and sends `PlanExecMessage` (carrying `cancel_event_name`),
/// 3. Loops consuming zero or more `Progress` frames (calling `on_progress`, resetting the pipe's
///    read timeout on every valid frame),
/// 4. Returns verified terminal `Receipt` (`session_nonce` + `plan_sha256`).
pub fn run_client_streaming_with_cancel<S, F>(
    stream: &mut S,
    expected_parent_pid: u32,
    expected_session_nonce: &str,
    plan: &DiskOpPlan,
    cancel_event_name: Option<String>,
    mut on_progress: F,
) -> Result<DiskOpReceipt, IpcError>
where
    S: Read + Write,
    F: FnMut(DiskOpProgress),
{
    plan.verify_integrity()
        .map_err(|e| IpcError::PlanIntegrityError(e.to_string()))?;
    if !is_valid_session_nonce(expected_session_nonce) {
        return Err(IpcError::NonceMismatch);
    }

    let init_bytes = read_ipc_frame(stream, FRAME_KIND_HANDSHAKE_INIT)?;
    let init: HandshakeInit =
        serde_json::from_slice(&init_bytes).map_err(|e| IpcError::JsonError(e.to_string()))?;
    if init.protocol_version != DISKOPS_IPC_VERSION {
        return Err(IpcError::UnsupportedVersion(init.protocol_version));
    }
    if init.parent_pid != expected_parent_pid {
        return Err(IpcError::ParentPidMismatch {
            expected: expected_parent_pid,
            actual: init.parent_pid,
        });
    }
    if !constant_time_eq(
        init.session_nonce.as_bytes(),
        expected_session_nonce.as_bytes(),
    ) {
        return Err(IpcError::NonceMismatch);
    }

    let exec_msg = PlanExecMessage {
        session_nonce: expected_session_nonce.to_string(),
        plan: plan.clone(),
        cancel_event_name,
    };
    let exec_bytes =
        serde_json::to_vec(&exec_msg).map_err(|e| IpcError::JsonError(e.to_string()))?;
    write_ipc_frame(stream, FRAME_KIND_PLAN_EXEC, &exec_bytes)?;

    loop {
        match read_helper_pipe_message(stream, expected_session_nonce)? {
            HelperPipeMessage::Progress(progress) => {
                if progress.op_id != plan.op_id {
                    return Err(IpcError::ProgressOpIdMismatch {
                        expected: plan.op_id.clone(),
                        actual: progress.op_id,
                    });
                }
                on_progress(progress);
            }
            HelperPipeMessage::Receipt(receipt) => {
                if receipt.plan_version != PLAN_VERSION
                    || !constant_time_eq(
                        receipt.plan_sha256.as_bytes(),
                        plan.plan_sha256.as_bytes(),
                    )
                {
                    return Err(IpcError::ReceiptPlanHashMismatch);
                }
                return Ok(*receipt);
            }
        }
    }
}

/// Parent-side streaming IPC exchange without an out-of-band cancellation event.
pub fn run_client_streaming<S, F>(
    stream: &mut S,
    expected_parent_pid: u32,
    expected_session_nonce: &str,
    plan: &DiskOpPlan,
    on_progress: F,
) -> Result<DiskOpReceipt, IpcError>
where
    S: Read + Write,
    F: FnMut(DiskOpProgress),
{
    run_client_streaming_with_cancel(
        stream,
        expected_parent_pid,
        expected_session_nonce,
        plan,
        None,
        on_progress,
    )
}

/// Parent-side One-Shot IPC compatibility wrapper: transparently drains any `Progress`
/// frames and returns only the verified terminal [`DiskOpReceipt`].
pub fn run_client_oneshot<S: Read + Write>(
    stream: &mut S,
    expected_parent_pid: u32,
    expected_session_nonce: &str,
    plan: &DiskOpPlan,
) -> Result<DiskOpReceipt, IpcError> {
    run_client_streaming(stream, expected_parent_pid, expected_session_nonce, plan, |_| {})
}

/// Helper-side streaming IPC exchange passing `PlanExecMessage.cancel_event_name` to `execute_once`.
pub fn run_helper_streaming_with_cancel<S, F>(
    stream: &mut S,
    expected_parent_pid: u32,
    helper_pid: u32,
    expected_session_nonce: &str,
    heartbeat_interval: Duration,
    execute_once: F,
) -> Result<DiskOpReceipt, IpcError>
where
    S: Read + Write + Send,
    F: FnOnce(&DiskOpPlan, Option<&str>, &ProgressReporter) -> DiskOpReceipt,
{
    if !is_valid_session_nonce(expected_session_nonce) {
        return Err(IpcError::NonceMismatch);
    }

    let init = HandshakeInit {
        protocol_version: DISKOPS_IPC_VERSION,
        parent_pid: expected_parent_pid,
        helper_pid,
        session_nonce: expected_session_nonce.to_string(),
    };
    let init_bytes = serde_json::to_vec(&init).map_err(|e| IpcError::JsonError(e.to_string()))?;
    write_ipc_frame(stream, FRAME_KIND_HANDSHAKE_INIT, &init_bytes)?;

    let exec_bytes = read_ipc_frame(stream, FRAME_KIND_PLAN_EXEC)?;
    let exec_msg: PlanExecMessage =
        serde_json::from_slice(&exec_bytes).map_err(|e| IpcError::JsonError(e.to_string()))?;
    if !constant_time_eq(
        exec_msg.session_nonce.as_bytes(),
        expected_session_nonce.as_bytes(),
    ) {
        return Err(IpcError::NonceMismatch);
    }
    exec_msg
        .plan
        .verify_integrity()
        .map_err(|e| IpcError::PlanIntegrityError(e.to_string()))?;

    let (tx, rx) = mpsc::sync_channel::<PipeWriterMsg>(PROGRESS_CHANNEL_BOUND);
    let op_id = exec_msg.plan.op_id.clone();
    let effective_interval = heartbeat_interval.max(Duration::from_millis(10));

    let (receipt, writer_res) = std::thread::scope(|scope| {
        let writer_handle = scope.spawn(move || -> Result<(), IpcError> {
            let mut seq = 0u64;
            let mut latest = DiskOpProgress {
                op_id,
                stage: "starting".to_string(),
                percent: 0.0,
                processed_bytes: 0,
                total_bytes: 0,
                moved_clusters: 0,
                moved_chunks: None,
                message: "正在初始化写盘引擎…".to_string(),
                heartbeat_seq: 0,
                is_heartbeat_only: true,
            };
            let mut write_err: Option<IpcError> = None;

            loop {
                match rx.recv_timeout(effective_interval) {
                    Ok(PipeWriterMsg::Progress(mut p)) => {
                        if write_err.is_none() {
                            seq = seq.saturating_add(1);
                            p.heartbeat_seq = seq;
                            p.is_heartbeat_only = false;
                            latest = p.clone();
                            if let Err(e) = write_helper_pipe_message(
                                stream,
                                expected_session_nonce,
                                &HelperPipeMessage::Progress(p),
                            ) {
                                write_err = Some(e);
                            }
                        }
                    }
                    Ok(PipeWriterMsg::Receipt(receipt)) => {
                        if let Some(e) = write_err {
                            return Err(e);
                        }
                        return write_helper_pipe_message(
                            stream,
                            expected_session_nonce,
                            &HelperPipeMessage::Receipt(receipt),
                        );
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        if write_err.is_none() {
                            seq = seq.saturating_add(1);
                            let mut hb = latest.clone();
                            hb.heartbeat_seq = seq;
                            hb.is_heartbeat_only = true;
                            if let Err(e) = write_helper_pipe_message(
                                stream,
                                expected_session_nonce,
                                &HelperPipeMessage::Progress(hb),
                            ) {
                                write_err = Some(e);
                            }
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        return Err(write_err.unwrap_or(IpcError::Eof));
                    }
                }
            }
        });

        let reporter = ProgressReporter {
            tx: Some(tx.clone()),
            recorder: None,
            op_id: exec_msg.plan.op_id.clone(),
            scope: None,
        };
        let receipt = execute_once(
            &exec_msg.plan,
            exec_msg.cancel_event_name.as_deref(),
            &reporter,
        );
        // Drop reporter so no progress can ever be queued after Receipt.
        drop(reporter);
        let _ = tx.send(PipeWriterMsg::Receipt(Box::new(receipt.clone())));
        drop(tx);

        let writer_res = writer_handle
            .join()
            .unwrap_or_else(|_| Err(IpcError::Io("IPC 心跳写入线程异常终止".to_string())));
        (receipt, writer_res)
    });

    writer_res.map(|()| receipt)
}

/// Helper-side streaming IPC exchange with configurable keepalive heartbeat interval.
///
/// Concurrency & shutdown invariant:
/// - Handshake and `PlanExecMessage` read complete on the calling thread BEFORE spawning.
/// - Inside `std::thread::scope`, a SINGLE dedicated writer thread exclusively owns `&mut S`
///   (zero concurrent pipe writes, zero dangling `OVERLAPPED` pointers).
/// - Every `heartbeat_interval` of worker silence emits a keepalive `Progress` frame with
///   `is_heartbeat_only = true` and monotonically increasing `heartbeat_seq`.
/// - The terminal `Receipt` is queued strictly AFTER `execute_once` returns, so FIFO channel
///   ordering guarantees all queued `Progress` frames flush first, then the single `Receipt`
///   is written, and the writer thread exits immediately (zero sleep on shutdown).
pub fn run_helper_streaming_with_interval<S, F>(
    stream: &mut S,
    expected_parent_pid: u32,
    helper_pid: u32,
    expected_session_nonce: &str,
    heartbeat_interval: Duration,
    execute_once: F,
) -> Result<DiskOpReceipt, IpcError>
where
    S: Read + Write + Send,
    F: FnOnce(&DiskOpPlan, &ProgressReporter) -> DiskOpReceipt,
{
    run_helper_streaming_with_cancel(
        stream,
        expected_parent_pid,
        helper_pid,
        expected_session_nonce,
        heartbeat_interval,
        |plan, _cancel_event_name, reporter| execute_once(plan, reporter),
    )
}

/// Helper-side streaming IPC exchange using the default 1,000 ms keepalive interval.
pub fn run_helper_streaming<S, F>(
    stream: &mut S,
    expected_parent_pid: u32,
    helper_pid: u32,
    expected_session_nonce: &str,
    execute_once: F,
) -> Result<DiskOpReceipt, IpcError>
where
    S: Read + Write + Send,
    F: FnOnce(&DiskOpPlan, &ProgressReporter) -> DiskOpReceipt,
{
    run_helper_streaming_with_interval(
        stream,
        expected_parent_pid,
        helper_pid,
        expected_session_nonce,
        Duration::from_millis(IPC_HEARTBEAT_INTERVAL_MS),
        execute_once,
    )
}

/// Helper-side One-Shot IPC exchange (retained for backwards compatibility).
pub fn run_helper_oneshot<S, F>(
    stream: &mut S,
    expected_parent_pid: u32,
    helper_pid: u32,
    expected_session_nonce: &str,
    execute_once: F,
) -> Result<DiskOpReceipt, IpcError>
where
    S: Read + Write,
    F: FnOnce(&DiskOpPlan) -> DiskOpReceipt,
{
    if !is_valid_session_nonce(expected_session_nonce) {
        return Err(IpcError::NonceMismatch);
    }

    let init = HandshakeInit {
        protocol_version: DISKOPS_IPC_VERSION,
        parent_pid: expected_parent_pid,
        helper_pid,
        session_nonce: expected_session_nonce.to_string(),
    };
    let init_bytes = serde_json::to_vec(&init).map_err(|e| IpcError::JsonError(e.to_string()))?;
    write_ipc_frame(stream, FRAME_KIND_HANDSHAKE_INIT, &init_bytes)?;

    let exec_bytes = read_ipc_frame(stream, FRAME_KIND_PLAN_EXEC)?;
    let exec_msg: PlanExecMessage =
        serde_json::from_slice(&exec_bytes).map_err(|e| IpcError::JsonError(e.to_string()))?;
    if !constant_time_eq(
        exec_msg.session_nonce.as_bytes(),
        expected_session_nonce.as_bytes(),
    ) {
        return Err(IpcError::NonceMismatch);
    }
    exec_msg
        .plan
        .verify_integrity()
        .map_err(|e| IpcError::PlanIntegrityError(e.to_string()))?;

    let receipt = execute_once(&exec_msg.plan);
    write_helper_pipe_message(
        stream,
        expected_session_nonce,
        &HelperPipeMessage::Receipt(Box::new(receipt.clone())),
    )?;
    Ok(receipt)
}
