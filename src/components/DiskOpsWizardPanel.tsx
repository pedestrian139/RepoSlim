import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  Check,
  Copy,
  FolderOpen,
  HeartPulse,
  LoaderCircle,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  TriangleAlert,
} from 'lucide-react';
import { formatBytes, toErrorMessage } from '../lib/format';
import {
  alignBytesDownToBoundary,
  buildDiskOpPlanDraft,
  classifyDiskOpReceiptOutcome,
  computePartitionRightGapBytes,
  detectSandwichedWinRe,
  DISKOPS_JOURNAL_EXT,
  DISKOPS_SNAPSHOT_EXT,
  formatBitLockerStatusMeta,
  formatCompensationStatusMeta,
  formatProgressWorkCounter,
  formatRiskLevelMeta,
  generateDiskOpsRequestId,
  isDiskOpsGateBusyError,
  isSystemDiskEntry,
  validateLocalArtifactPath,
  verifySecondaryConfirmation,
} from '../lib/diskOps';
import type { DiskSmartEntry } from '../lib/diskSmart';
import {
  diskopsExecutePlanStreaming,
  diskopsPreflightPlan,
  pickDirectory,
  subscribeDiskOpsProgress,
} from '../lib/tauri';
import type {
  DiskOpPlanDraft,
  DiskOpReceipt,
  DiskOpsPreflightReport,
  DiskOpsProgressEvent,
  DiskOpsWizardMode,
} from '../types/diskOps';
import type { ToastInput } from './DynamicIslandToast';
import { Notice } from './Notice';
import { Segmented } from './Segmented';

type Props = {
  disks: DiskSmartEntry[];
  onRefreshDisks: () => void;
  onBusyChange: (busy: boolean) => void;
  onNotify: (toast: ToastInput) => void;
};

const MODE_OPTIONS: Array<{ value: DiskOpsWizardMode; label: string }> = [
  { value: 'shrink_right', label: '在线右缩' },
  { value: 'grow_right', label: '在线右扩' },
  { value: 'reclaim_c_from_d', label: '免重启 C ← D' },
  { value: 'convert_style', label: 'MBR ↔ GPT 互转' },
];

const MIB = 1024 * 1024;
const GIB = 1024 * 1024 * 1024;

function joinWinPath(dir: string, fileName: string): string {
  const cleaned = dir.trim().replace(/[\\/]+$/, '');
  return `${cleaned}\\${fileName}`;
}

export function DiskOpsReceiptCard({
  receipt,
  onRefreshDisks,
}: {
  receipt: DiskOpReceipt;
  onRefreshDisks: () => void;
}) {
  const compMeta = receipt.resizeResult
    ? formatCompensationStatusMeta(receipt.resizeResult.compensation)
    : null;
  const outcome = classifyDiskOpReceiptOutcome(receipt);
  const pillClass =
    outcome.kind === 'success'
      ? 'bg-success/15 text-success'
      : outcome.kind === 'success_with_warning'
        ? 'bg-warn/15 text-warn'
        : 'bg-danger/15 text-danger';
  return (
    <section className="rs-card flex flex-col gap-3 p-4" aria-label="写盘终态回执">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          {outcome.kind === 'success' ? (
            <ShieldCheck size={16} className="text-success" />
          ) : outcome.kind === 'success_with_warning' ? (
            <TriangleAlert size={16} className="text-warn" />
          ) : (
            <ShieldAlert size={16} className="text-danger" />
          )}
          <h3 className="text-sm font-semibold text-fg">{outcome.title}</h3>
          <span className={`rs-pill ${pillClass}`}>
            {receipt.errorCode ?? receipt.stage}
          </span>
        </div>
        <button type="button" className="rs-btn rs-btn-sm" onClick={onRefreshDisks}>
          <RefreshCw size={12} />
          刷新硬盘布局
        </button>
      </div>

      <p className="text-xs text-fg">{receipt.message}</p>

      {outcome.guidance && (
        <Notice
          tone={outcome.kind === 'failed_after_write' ? 'danger' : 'warn'}
          title={
            outcome.kind === 'failed_after_write'
              ? '重要提示：请勿盲目重复写盘'
              : outcome.kind === 'blocked_zero_write'
                ? '安全状态：零写入'
                : '后续处理提醒'
          }
        >
          {outcome.guidance}
        </Notice>
      )}

      <div className="grid grid-cols-1 gap-2 rounded-card border border-line bg-hover/30 p-3 text-[11px] sm:grid-cols-2">
        <div>
          <span className="text-muted">opId：</span>
          <span className="font-mono text-fg">{receipt.opId}</span>
        </div>
        <div>
          <span className="text-muted">planSha256：</span>
          <span className="font-mono text-fg">{receipt.planSha256.slice(0, 16)}…</span>
        </div>
        {receipt.snapshotSha256 && (
          <div className="sm:col-span-2">
            <span className="text-muted">snapshotSha256：</span>
            <span className="font-mono text-fg">{receipt.snapshotSha256}</span>
          </div>
        )}
      </div>

      {receipt.resizeResult && (
        <div className="rounded-card border border-line p-3 text-xs">
          <div className="mb-1.5 flex flex-wrap items-center gap-2 font-medium text-fg">
            <span>分区在线扩缩结果（分区 #{receipt.resizeResult.partitionNumber}）</span>
            {compMeta && <span className={`rs-pill ${compMeta.badgeClass}`}>{compMeta.label}</span>}
          </div>
          <div className="grid grid-cols-2 gap-1.5 text-[11px] sm:grid-cols-4">
            <div>变更前：{formatBytes(receipt.resizeResult.partitionLengthBefore)}</div>
            <div>变更后：{formatBytes(receipt.resizeResult.partitionLengthAfter)}</div>
            <div>搬移簇数：{receipt.resizeResult.movedClusters.toLocaleString('zh-CN')}</div>
            <div>路径：{receipt.resizeResult.shrinkPath}</div>
          </div>
          {receipt.resizeResult.compensationDetail && (
            <p className="mt-1.5 text-[11px] text-warn">{receipt.resizeResult.compensationDetail}</p>
          )}
          {receipt.resizeResult.blockers && receipt.resizeResult.blockers.length > 0 && (
            <div className="mt-2 space-y-1">
              <div className="text-[11px] font-medium text-muted">阻塞文件：</div>
              {receipt.resizeResult.blockers.slice(0, 8).map((b, idx) => (
                <div key={`${b.path}-${idx}`} className="truncate font-mono text-[11px] text-danger">
                  LCN {b.highestLcn} · {b.path}（{b.reason}）
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {receipt.shiftResult && (
        <div className="rounded-card border border-line p-3 text-xs">
          <div className="mb-1.5 font-medium text-fg">
            分区平移/接管结果（分区 #{receipt.shiftResult.partitionNumber} · {receipt.shiftResult.finalPhase}）
          </div>
          <div className="grid grid-cols-2 gap-1.5 text-[11px] sm:grid-cols-4">
            <div>
              已搬移块：{receipt.shiftResult.chunksMoved} / {receipt.shiftResult.totalChunks}
            </div>
            <div>搬移字节：{formatBytes(receipt.shiftResult.bytesMoved)}</div>
            <div>
              VBR 修补：{receipt.shiftResult.primaryVbrPatched ? '主✓' : '主×'} /{' '}
              {receipt.shiftResult.backupVbrPatched ? '备✓' : '备×'}
            </div>
            <div>
              盘符恢复：{receipt.shiftResult.mountPointRestored ? receipt.shiftResult.restoredDriveLetter ?? '已恢复' : '未恢复'}
            </div>
          </div>
          {receipt.shiftResult.winreStatus && (
            <div className="mt-1 text-[11px] text-muted">WinRE 状态：{receipt.shiftResult.winreStatus}</div>
          )}
        </div>
      )}

      {receipt.convertResult && (
        <div className="rounded-card border border-line p-3 text-xs">
          <div className="mb-1.5 font-medium text-fg">
            分区表无损互转结果：{receipt.convertResult.sourceStyle} → {receipt.convertResult.targetStyle}
          </div>
          <div className="grid grid-cols-2 gap-1.5 text-[11px] sm:grid-cols-4">
            <div>转换分区数：{receipt.convertResult.convertedPartitionCount}</div>
            <div>展平逻辑分区：{receipt.convertResult.flattenedLogicalCount}</div>
            <div>旧 GPT 擦除：{receipt.convertResult.oldGptWiped ? '是' : '否'}</div>
            <div>实盘回读验证：{receipt.convertResult.verifiedLiveStyle}</div>
          </div>
        </div>
      )}

      {receipt.crudResult && (
        <div className="rounded-card border border-line p-3 text-xs">
          <div className="mb-1.5 flex flex-wrap items-center gap-2 font-medium text-fg">
            <span>分区/卷操作结果：{receipt.crudResult.operationTag}</span>
            {receipt.crudResult.compensation !== 'none' && (
              <span
                className={`rs-pill ${formatCompensationStatusMeta(receipt.crudResult.compensation).badgeClass}`}
              >
                {formatCompensationStatusMeta(receipt.crudResult.compensation).label}
              </span>
            )}
          </div>
          <div className="grid grid-cols-2 gap-1.5 text-[11px] sm:grid-cols-4">
            <div>生效盘符：{receipt.crudResult.effectiveDriveLetter ?? '—'}</div>
            <div>应用卷标：{receipt.crudResult.appliedLabel ?? '—'}</div>
            <div>
              隐藏状态：
              {receipt.crudResult.hiddenState === null ||
              receipt.crudResult.hiddenState === undefined
                ? '—'
                : receipt.crudResult.hiddenState
                  ? '已隐藏'
                  : '可见'}
            </div>
            <div>文件系统：{receipt.crudResult.formattedFilesystem ?? '—'}</div>
            {receipt.crudResult.formatBackendUsed && (
              <div>格式化后端：{receipt.crudResult.formatBackendUsed}</div>
            )}
            {receipt.crudResult.partialState && (
              <div className="text-warn sm:col-span-2">
                半完成态：{receipt.crudResult.partialState}
              </div>
            )}
          </div>
          {receipt.crudResult.compensationDetail && (
            <p className="mt-1.5 text-[11px] text-warn">{receipt.crudResult.compensationDetail}</p>
          )}
        </div>
      )}

      {receipt.rebuildResult && (
        <div className="rounded-card border border-line p-3 text-xs">
          <div className="mb-1.5 font-medium text-fg">
            分区表重建结果：{receipt.rebuildResult.sourceStyle} → {receipt.rebuildResult.targetStyle}
          </div>
          <div className="grid grid-cols-2 gap-1.5 text-[11px] sm:grid-cols-4">
            <div>保留现存：{receipt.rebuildResult.preservedExistingCount}</div>
            <div>新增写入：{receipt.rebuildResult.addedPartitionCount}</div>
            <div>实盘回读：{receipt.rebuildResult.verifiedLiveStyle}</div>
            <div>旧 GPT 擦除：{receipt.rebuildResult.oldGptWiped ? '是' : '否'}</div>
          </div>
          {receipt.rebuildResult.addedPartitions &&
            receipt.rebuildResult.addedPartitions.length > 0 && (
              <div className="mt-2 space-y-1 text-[11px] text-muted">
                {receipt.rebuildResult.addedPartitions.map((ap) => (
                  <div key={`${ap.partitionNumber}-${ap.startingOffset}`} className="font-mono">
                    #{ap.partitionNumber} · 0x{ap.startingOffset.toString(16).toUpperCase()} ·{' '}
                    {formatBytes(ap.partitionLength)} · {ap.fsHint} · 盘符{' '}
                    {ap.assignedDriveLetter ?? (ap.needsDriveLetter ? '待分配' : '—')}
                  </div>
                ))}
              </div>
            )}
        </div>
      )}

      {receipt.warnings && receipt.warnings.length > 0 && (
        <Notice tone="warn" title="执行警告">
          <ul className="list-disc space-y-0.5 pl-4">
            {receipt.warnings.map((w, i) => (
              <li key={i}>{w}</li>
            ))}
          </ul>
        </Notice>
      )}
    </section>
  );
}

export function DiskOpsProgressCard({
  progress,
  running,
  label,
}: {
  progress: DiskOpsProgressEvent | null;
  running: boolean;
  label: string;
}) {
  if (!running && !progress) return null;
  const percent = progress ? Math.max(0, Math.min(100, Math.round(progress.percent))) : 0;
  const isHeartbeat = progress?.isHeartbeatOnly ?? false;
  return (
    <section className="rs-card flex flex-col gap-2.5 p-4" aria-label="实时进度与心跳">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-xs font-medium text-fg">
          {running ? (
            <LoaderCircle size={14} className="animate-spin text-accent" />
          ) : (
            <Activity size={14} className="text-success" />
          )}
          <span>{label}</span>
          {progress && (
            <span className="rs-pill bg-hover font-mono text-muted">{progress.stage}</span>
          )}
        </div>
        <div className="flex items-center gap-2 text-[11px]">
          <span
            className={`rs-pill inline-flex items-center gap-1 ${
              isHeartbeat ? 'bg-warn/15 text-warn' : 'bg-accent/15 text-accent'
            }`}
          >
            <HeartPulse size={11} />
            心跳 #{progress?.heartbeatSeq ?? 0}
            {isHeartbeat ? '（后台保活）' : ''}
          </span>
          <span className="font-mono tabular-nums text-fg">{percent}%</span>
        </div>
      </div>

      <div className="h-2 overflow-hidden rounded-full bg-hover">
        <div
          className={`h-full transition-all duration-200 ${
            isHeartbeat ? 'bg-warn' : 'bg-accent'
          }`}
          style={{ width: `${Math.max(running ? 2 : 0, percent)}%` }}
        />
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted">
        <span className="truncate">
          {progress?.message || (running ? '正在等待写盘助手安全握手…' : '已结束')}
        </span>
        <span className="font-mono tabular-nums">
          {progress
            ? (() => {
                const base = `${formatBytes(progress.processedBytes)} / ${formatBytes(progress.totalBytes)}`;
                const counter = formatProgressWorkCounter(progress);
                return counter ? `${base} · ${counter}` : base;
              })()
            : '—'}
        </span>
      </div>
    </section>
  );
}

export function DiskOpsWizardPanel({
  disks,
  onRefreshDisks,
  onBusyChange,
  onNotify,
}: Props) {
  const [selectedDiskIdx, setSelectedDiskIdx] = useState<number | null>(
    disks[0]?.physicalIndex ?? null,
  );
  const [mode, setMode] = useState<DiskOpsWizardMode>('shrink_right');
  const [targetPartNum, setTargetPartNum] = useState<number | null>(null);
  const [leftPartNum, setLeftPartNum] = useState<number | null>(null);
  const [rightPartNum, setRightPartNum] = useState<number | null>(null);
  const [deltaValue, setDeltaValue] = useState<string>('1');
  const [deltaUnit, setDeltaUnit] = useState<'GiB' | 'MiB'>('GiB');
  const [backupPath, setBackupPath] = useState<string>('');
  const [journalPath, setJournalPath] = useState<string>('');
  const [winreJournalPath, setWinreJournalPath] = useState<string>('');
  const [requireVirtualDiskOnly, setRequireVirtualDiskOnly] = useState(false);
  const [runElevatedDryRun, setRunElevatedDryRun] = useState(false);

  const [preflightBusy, setPreflightBusy] = useState(false);
  const [executing, setExecuting] = useState(false);
  const [preflightReport, setPreflightReport] = useState<DiskOpsPreflightReport | null>(null);
  const [confirmedDraft, setConfirmedDraft] = useState<DiskOpPlanDraft | null>(null);
  const [preflightError, setPreflightError] = useState<string | null>(null);
  const [execError, setExecError] = useState<string | null>(null);
  const [progress, setProgress] = useState<DiskOpsProgressEvent | null>(null);
  const [receipt, setReceipt] = useState<DiskOpReceipt | null>(null);

  const [typedDiskNumber, setTypedDiskNumber] = useState('');
  const [checkedFingerprint, setCheckedFingerprint] = useState(false);
  const [checkedBackupPath, setCheckedBackupPath] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const activeBusyRef = useRef(false);

  useEffect(() => {
    if (disks.length === 0) return;
    setSelectedDiskIdx((prev) =>
      prev !== null && disks.some((d) => d.physicalIndex === prev)
        ? prev
        : disks[0].physicalIndex,
    );
  }, [disks]);

  const selectedDisk = useMemo(
    () => disks.find((d) => d.physicalIndex === selectedDiskIdx) ?? disks[0] ?? null,
    [disks, selectedDiskIdx],
  );
  const partitions = useMemo(
    () => selectedDisk?.partitionLayout?.partitions ?? [],
    [selectedDisk],
  );

  useEffect(() => {
    if (partitions.length === 0) {
      setTargetPartNum(null);
      setLeftPartNum(null);
      setRightPartNum(null);
      return;
    }
    setTargetPartNum((prev) =>
      prev !== null && partitions.some((p) => p.partitionNumber === prev)
        ? prev
        : partitions[0].partitionNumber,
    );
    setLeftPartNum((prev) =>
      prev !== null && partitions.some((p) => p.partitionNumber === prev)
        ? prev
        : partitions[0].partitionNumber,
    );
    setRightPartNum((prev) => {
      if (prev !== null && partitions.some((p) => p.partitionNumber === prev)) return prev;
      return partitions[partitions.length - 1].partitionNumber;
    });
  }, [partitions]);

  // Any parameter change immediately invalidates previous preflight and secondary confirmation.
  const invalidatePreflight = () => {
    setPreflightReport(null);
    setConfirmedDraft(null);
    setPreflightError(null);
    setExecError(null);
    setTypedDiskNumber('');
    setCheckedFingerprint(false);
    setCheckedBackupPath(false);
  };

  useEffect(() => {
    onBusyChange(preflightBusy || executing);
  }, [preflightBusy, executing, onBusyChange]);

  const fingerprint = selectedDisk?.partitionLayout?.hardwareFingerprint ?? null;
  const targetPart =
    partitions.find((p) => p.partitionNumber === targetPartNum) ?? null;
  const leftPart = partitions.find((p) => p.partitionNumber === leftPartNum) ?? null;
  const rightPart = partitions.find((p) => p.partitionNumber === rightPartNum) ?? null;
  const sandwichedWinRe =
    mode === 'reclaim_c_from_d' && leftPart && rightPart
      ? detectSandwichedWinRe(partitions, leftPart, rightPart)
      : null;
  const rightGapBytes =
    selectedDisk && targetPart && mode === 'grow_right'
      ? computePartitionRightGapBytes(selectedDisk, targetPart)
      : 0;
  const isSystemDisk = selectedDisk ? isSystemDiskEntry(selectedDisk) : false;

  const deltaBytes = useMemo(() => {
    const num = Number(deltaValue.trim());
    if (!Number.isFinite(num) || num <= 0) return 0;
    const rawBytes = num * (deltaUnit === 'GiB' ? GIB : MIB);
    const logicalSector = selectedDisk?.partitionLayout?.logicalSectorSize || 512;
    const alignUnit = mode === 'grow_right' ? logicalSector : Math.max(4096, logicalSector);
    return alignBytesDownToBoundary(rawBytes, alignUnit);
  }, [deltaValue, deltaUnit, mode, selectedDisk?.partitionLayout?.logicalSectorSize]);

  const backupCheck = useMemo(
    () => validateLocalArtifactPath(backupPath, DISKOPS_SNAPSHOT_EXT),
    [backupPath],
  );
  const journalCheck = useMemo(
    () =>
      mode === 'reclaim_c_from_d'
        ? validateLocalArtifactPath(journalPath, DISKOPS_JOURNAL_EXT)
        : { valid: true, reason: null },
    [mode, journalPath],
  );
  const winreJournalCheck = useMemo(
    () =>
      mode === 'reclaim_c_from_d' && sandwichedWinRe
        ? validateLocalArtifactPath(winreJournalPath, DISKOPS_JOURNAL_EXT)
        : { valid: true, reason: null },
    [mode, sandwichedWinRe, winreJournalPath],
  );
  const allPathsValid =
    backupCheck.valid && journalCheck.valid && winreJournalCheck.valid;

  const confirmation = verifySecondaryConfirmation({
    typedDiskNumber,
    expectedDiskNumber: preflightReport?.targetDiskNumber ?? selectedDisk?.physicalIndex ?? -1,
    checkedFingerprint,
    checkedBackupPath,
    backupPathValid: allPathsValid,
  });

  const makeArtifactStamp = () => {
    const d = new Date();
    const pad = (n: number) => String(n).padStart(2, '0');
    const ts = `${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}`;
    let rand = '';
    if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
      const buf = new Uint8Array(2);
      crypto.getRandomValues(buf);
      rand = Array.from(buf, (b) => b.toString(16).padStart(2, '0')).join('');
    } else {
      rand = Math.floor(Math.random() * 0xffff)
        .toString(16)
        .padStart(4, '0');
    }
    return `${ts}-${rand}`;
  };

  const handlePickDirFor = async (kind: 'backup' | 'journal' | 'winre') => {
    try {
      const dir = await pickDirectory({ title: '选择本地灾备文件存放目录' });
      if (!dir) return;
      const diskTag = selectedDisk ? `disk${selectedDisk.physicalIndex}` : 'disk';
      const stamp = makeArtifactStamp();
      if (kind === 'backup') {
        setBackupPath(joinWinPath(dir, `${diskTag}-${mode}-${stamp}${DISKOPS_SNAPSHOT_EXT}`));
      } else if (kind === 'journal') {
        setJournalPath(joinWinPath(dir, `${diskTag}-shift-${stamp}${DISKOPS_JOURNAL_EXT}`));
      } else {
        setWinreJournalPath(joinWinPath(dir, `${diskTag}-winre-${stamp}${DISKOPS_JOURNAL_EXT}`));
      }
      invalidatePreflight();
    } catch (e) {
      onNotify({ type: 'error', message: toErrorMessage(e) });
    }
  };

  const handleCopyText = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey((c) => (c === key ? null : c)), 1800);
      onNotify({ type: 'success', message: '已复制命令' });
    } catch {
      onNotify({ type: 'error', message: '无法写入剪贴板' });
    }
  };

  const handleRunPreflight = async () => {
    if (activeBusyRef.current || !selectedDisk || !fingerprint) return;
    const { draft, error } = buildDiskOpPlanDraft({
      mode,
      disk: selectedDisk,
      fingerprint,
      targetPart,
      leftPart,
      rightPart,
      sandwichedWinRe,
      deltaBytes,
      backupPath,
      journalPath,
      winreJournalPath,
      requireVirtualDiskOnly,
    });
    if (!draft || error) {
      setPreflightError(error ?? '请补全操作参数后再预检');
      return;
    }

    activeBusyRef.current = true;
    setPreflightBusy(true);
    setPreflightError(null);
    setExecError(null);
    setReceipt(null);
    setPreflightReport(null);
    setConfirmedDraft(null);
    setTypedDiskNumber('');
    setCheckedFingerprint(false);
    setCheckedBackupPath(false);

    try {
      const inspectDriveLetter =
        mode === 'shrink_right'
          ? targetPart?.driveLetter ?? null
          : mode === 'reclaim_c_from_d'
            ? rightPart?.driveLetter ?? null
            : null;
      const report = await diskopsPreflightPlan({
        draft,
        runElevatedDryRun,
        inspectDriveLetter,
      });
      setPreflightReport(report);
      setConfirmedDraft(draft);
      onNotify({
        type: report.canProceed ? 'success' : 'warning',
        message: report.canProceed
          ? '预检通过，请完成下方强制二次确认后再执行'
          : `预检发现 ${report.blockers.length} 项阻塞，已禁用执行`,
      });
    } catch (e) {
      const msg = toErrorMessage(e);
      setPreflightError(msg);
      onNotify({
        type: isDiskOpsGateBusyError(msg) ? 'warning' : 'error',
        message: msg,
      });
    } finally {
      activeBusyRef.current = false;
      setPreflightBusy(false);
    }
  };

  const handleExecute = async () => {
    if (
      activeBusyRef.current ||
      !preflightReport ||
      !preflightReport.canProceed ||
      !confirmedDraft ||
      !confirmation.ready
    ) {
      return;
    }

    const requestId = generateDiskOpsRequestId('exec');
    activeBusyRef.current = true;
    setExecuting(true);
    setExecError(null);
    setReceipt(null);
    setProgress(null);

    let unlisten: (() => void) | null = null;
    try {
      // Subscribe strictly BEFORE invoking so early handshake/progress frames are never missed.
      unlisten = await subscribeDiskOpsProgress(requestId, (evt) => {
        setProgress(evt);
      });
      const result = await diskopsExecutePlanStreaming({
        requestId,
        draft: confirmedDraft,
        expectedPlanSha256: preflightReport.planSha256,
        confirmedDiskNumber: preflightReport.targetDiskNumber,
      });
      setReceipt(result);
      onRefreshDisks();
      onNotify({
        type: result.ok ? 'success' : 'error',
        message: result.ok ? '底层写盘操作完成' : `操作未完成：${result.errorCode ?? result.message}`,
      });
    } catch (e) {
      const msg = toErrorMessage(e);
      setExecError(msg);
      onNotify({
        type:
          isDiskOpsGateBusyError(msg) || msg.includes('IPC_DISCONNECTED_HELPER_STILL_RUNNING')
            ? 'warning'
            : 'error',
        message: msg,
      });
    } finally {
      if (unlisten) unlisten();
      activeBusyRef.current = false;
      setExecuting(false);
    }
  };

  const busy = preflightBusy || executing;
  const riskMeta = preflightReport ? formatRiskLevelMeta(preflightReport.riskLevel) : null;
  const blMeta = preflightReport ? formatBitLockerStatusMeta(preflightReport.bitlockerStatus) : null;

  return (
    <div className="flex flex-col gap-4">
      <Notice tone="warn" title="底层磁盘写盘安全提示（高风险操作）">
        所有写盘操作均通过物理隔离的一次性提权助手 <code className="font-mono">reposlim-diskops.exe</code> 执行，主程序保持零写盘原语。请务必先执行只读预检、核对 5 元组磁盘指纹与异盘备份路径，并保持供电稳定。
      </Notice>

      {disks.length === 0 ? (
        <section className="rs-card flex flex-col items-center gap-2 p-8 text-center">
          <div className="text-sm font-medium text-fg">暂无可用物理硬盘列表</div>
          <p className="text-xs text-muted">请先在「硬盘体检」中完成扫描后再进入写盘向导。</p>
          <button type="button" className="rs-btn rs-btn-sm mt-1" onClick={onRefreshDisks}>
            <RefreshCw size={12} />
            立即体检
          </button>
        </section>
      ) : (
        <section className="rs-card flex flex-col gap-4 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-fg">1. 选择目标盘与操作模式</h2>
            <Segmented
              label="写盘操作模式"
              value={mode}
              options={MODE_OPTIONS}
              disabled={busy}
              onChange={(next) => {
                setMode(next);
                invalidatePreflight();
              }}
            />
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <label className="flex flex-col gap-1 text-xs">
              <span className="text-muted">目标物理磁盘</span>
              <select
                className="rs-input text-xs"
                disabled={busy}
                value={selectedDisk?.physicalIndex ?? ''}
                onChange={(e) => {
                  setSelectedDiskIdx(Number(e.target.value));
                  invalidatePreflight();
                }}
              >
                {disks.map((d) => (
                  <option key={d.id} value={d.physicalIndex}>
                    PhysicalDrive{d.physicalIndex} · {d.model} ({d.partitionLayout?.tableStyle ?? '未知'} · {formatBytes(d.partitionLayout?.hardwareFingerprint?.diskLengthBytes ?? d.capacityBytes)})
                  </option>
                ))}
              </select>
            </label>

            <div className="flex flex-col justify-center gap-1 rounded-card border border-line bg-hover/30 px-3 py-2 text-[11px]">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-muted">分区表：</span>
                <span className="font-mono text-fg">{selectedDisk?.partitionLayout?.tableStyle ?? '未知'}</span>
                {isSystemDisk && <span className="rs-pill bg-warn/15 text-warn">系统盘</span>}
              </div>
              <div className="truncate font-mono text-muted" title={fingerprint?.rawLayoutSha256 ?? ''}>
                指纹摘要：{fingerprint ? `${fingerprint.rawLayoutSha256.slice(0, 12)}…` : '未获取（需管理员权限重新体检）'}
              </div>
            </div>
          </div>

          {!fingerprint && (
            <Notice tone="warn" title="当前未获取到目标盘精确 5 元组硬件指纹">
              {selectedDisk?.partitionLayout?.statusNote ||
                '非管理员状态下无法读取完整原始分区布局。请退出后以管理员身份运行 RepoSlim 并重新体检，否则无法生成防 TOCTOU 密封计划。'}
            </Notice>
          )}

          {(mode === 'shrink_right' || mode === 'grow_right') && partitions.length > 0 && (
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <label className="flex flex-col gap-1 text-xs sm:col-span-2">
                <span className="text-muted">目标分区</span>
                <select
                  className="rs-input text-xs"
                  disabled={busy}
                  value={targetPartNum ?? ''}
                  onChange={(e) => {
                    setTargetPartNum(Number(e.target.value));
                    invalidatePreflight();
                  }}
                >
                  {partitions.map((p) => (
                    <option key={`${p.partitionNumber}-${p.startingOffset}`} value={p.partitionNumber}>
                      #{p.partitionNumber} {p.driveLetter ? `(${p.driveLetter})` : ''} · {p.typeLabel} · {formatBytes(p.sizeBytes)}
                    </option>
                  ))}
                </select>
              </label>

              <label className="flex flex-col gap-1 text-xs">
                <span className="text-muted">
                  {mode === 'shrink_right' ? '收缩容量' : `扩容容量（右侧空隙 ${formatBytes(rightGapBytes)}）`}
                </span>
                <div className="flex gap-1.5">
                  <input
                    type="number"
                    min="1"
                    step="1"
                    className="rs-input min-w-0 flex-1 font-mono text-xs"
                    disabled={busy}
                    value={deltaValue}
                    onChange={(e) => {
                      setDeltaValue(e.target.value);
                      invalidatePreflight();
                    }}
                  />
                  <select
                    className="rs-input w-20 text-xs"
                    disabled={busy}
                    value={deltaUnit}
                    onChange={(e) => {
                      setDeltaUnit(e.target.value === 'MiB' ? 'MiB' : 'GiB');
                      invalidatePreflight();
                    }}
                  >
                    <option value="GiB">GiB</option>
                    <option value="MiB">MiB</option>
                  </select>
                </div>
              </label>
            </div>
          )}

          {mode === 'reclaim_c_from_d' && partitions.length > 0 && (
            <div className="flex flex-col gap-3">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <label className="flex flex-col gap-1 text-xs">
                  <span className="text-muted">左侧接收分区（如 C:）</span>
                  <select
                    className="rs-input text-xs"
                    disabled={busy}
                    value={leftPartNum ?? ''}
                    onChange={(e) => {
                      setLeftPartNum(Number(e.target.value));
                      invalidatePreflight();
                    }}
                  >
                    {partitions.map((p) => (
                      <option key={`l-${p.partitionNumber}`} value={p.partitionNumber}>
                        #{p.partitionNumber} {p.driveLetter ?? ''} · {formatBytes(p.sizeBytes)}
                      </option>
                    ))}
                  </select>
                </label>

                <label className="flex flex-col gap-1 text-xs">
                  <span className="text-muted">右侧让出分区（如 D:）</span>
                  <select
                    className="rs-input text-xs"
                    disabled={busy}
                    value={rightPartNum ?? ''}
                    onChange={(e) => {
                      setRightPartNum(Number(e.target.value));
                      invalidatePreflight();
                    }}
                  >
                    {partitions.map((p) => (
                      <option key={`r-${p.partitionNumber}`} value={p.partitionNumber}>
                        #{p.partitionNumber} {p.driveLetter ?? ''} · {formatBytes(p.sizeBytes)}
                      </option>
                    ))}
                  </select>
                </label>

                <label className="flex flex-col gap-1 text-xs">
                  <span className="text-muted">转移容量</span>
                  <div className="flex gap-1.5">
                    <input
                      type="number"
                      min="1"
                      step="1"
                      className="rs-input min-w-0 flex-1 font-mono text-xs"
                      disabled={busy}
                      value={deltaValue}
                      onChange={(e) => {
                        setDeltaValue(e.target.value);
                        invalidatePreflight();
                      }}
                    />
                    <select
                      className="rs-input w-20 text-xs"
                      disabled={busy}
                      value={deltaUnit}
                      onChange={(e) => {
                        setDeltaUnit(e.target.value === 'MiB' ? 'MiB' : 'GiB');
                        invalidatePreflight();
                      }}
                    >
                      <option value="GiB">GiB</option>
                      <option value="MiB">MiB</option>
                    </select>
                  </div>
                </label>
              </div>

              {sandwichedWinRe && (
                <Notice tone="warn" title={`检测到夹心 WinRE 恢复分区 #${sandwichedWinRe.partitionNumber}`}>
                  将先停用/校验非活动态并使用独立续传日志同步右移 WinRE，请在下方填写独立的 WinRE <code className="font-mono">.rslim-shiftjournal</code> 路径。
                </Notice>
              )}
            </div>
          )}

          {mode === 'convert_style' && selectedDisk && (
            <Notice
              tone={isSystemDisk ? 'danger' : 'info'}
              title={
                isSystemDisk
                  ? '系统盘 MBR ↔ GPT 严禁走通用数据盘转换'
                  : `非系统数据盘无损互转：${selectedDisk.partitionLayout?.tableStyle ?? '未知'} → ${
                      selectedDisk.partitionLayout?.tableStyle === 'MBR' ? 'GPT' : 'MBR'
                    }`
              }
            >
              {isSystemDisk
                ? '系统盘 MBR → GPT 请使用微软官方 mbr2gpt.exe（点击下方「执行只读预检」将生成对应磁盘的官方校验与转换命令）；系统盘禁止 GPT → MBR。'
                : '整盘分区表互转强制要求将 .rslim-diskbak 快照存放在另一块独立物理磁盘（异盘备份），执行前将自动核验非系统盘与 BitLocker 状态。'}
            </Notice>
          )}

          <div className="flex flex-col gap-2.5 border-t border-line pt-3">
            <label className="flex flex-col gap-1 text-xs">
              <span className="text-muted">
                回滚快照路径（{DISKOPS_SNAPSHOT_EXT}
                {mode === 'convert_style' ? ' · 强制异盘路径' : ''}）
              </span>
              <div className="flex gap-2">
                <input
                  type="text"
                  className="rs-input min-w-0 flex-1 font-mono text-xs"
                  placeholder="例如：E:\RepoSlimBackup\disk.rslim-diskbak"
                  disabled={busy}
                  value={backupPath}
                  onChange={(e) => {
                    setBackupPath(e.target.value);
                    invalidatePreflight();
                  }}
                />
                <button
                  type="button"
                  className="rs-btn shrink-0"
                  disabled={busy}
                  onClick={() => void handlePickDirFor('backup')}
                >
                  <FolderOpen size={13} />
                  选择目录
                </button>
              </div>
              {backupPath && !backupCheck.valid && (
                <span className="text-[11px] text-danger">{backupCheck.reason}</span>
              )}
            </label>

            {mode === 'reclaim_c_from_d' && (
              <>
                <label className="flex flex-col gap-1 text-xs">
                  <span className="text-muted">右分区续传日志路径（{DISKOPS_JOURNAL_EXT}）</span>
                  <div className="flex gap-2">
                    <input
                      type="text"
                      className="rs-input min-w-0 flex-1 font-mono text-xs"
                      placeholder="例如：E:\RepoSlimBackup\disk-shift.rslim-shiftjournal"
                      disabled={busy}
                      value={journalPath}
                      onChange={(e) => {
                        setJournalPath(e.target.value);
                        invalidatePreflight();
                      }}
                    />
                    <button
                      type="button"
                      className="rs-btn shrink-0"
                      disabled={busy}
                      onClick={() => void handlePickDirFor('journal')}
                    >
                      <FolderOpen size={13} />
                      选择目录
                    </button>
                  </div>
                  {journalPath && !journalCheck.valid && (
                    <span className="text-[11px] text-danger">{journalCheck.reason}</span>
                  )}
                </label>

                {sandwichedWinRe && (
                  <label className="flex flex-col gap-1 text-xs">
                    <span className="text-muted">夹心 WinRE 续传日志路径（{DISKOPS_JOURNAL_EXT}）</span>
                    <div className="flex gap-2">
                      <input
                        type="text"
                        className="rs-input min-w-0 flex-1 font-mono text-xs"
                        placeholder="例如：E:\RepoSlimBackup\disk-winre.rslim-shiftjournal"
                        disabled={busy}
                        value={winreJournalPath}
                        onChange={(e) => {
                          setWinreJournalPath(e.target.value);
                          invalidatePreflight();
                        }}
                      />
                      <button
                        type="button"
                        className="rs-btn shrink-0"
                        disabled={busy}
                        onClick={() => void handlePickDirFor('winre')}
                      >
                        <FolderOpen size={13} />
                        选择目录
                      </button>
                    </div>
                    {winreJournalPath && !winreJournalCheck.valid && (
                      <span className="text-[11px] text-danger">{winreJournalCheck.reason}</span>
                    )}
                  </label>
                )}
              </>
            )}

            <div className="flex flex-wrap items-center gap-x-5 gap-y-2 pt-1 text-xs">
              <label className="flex cursor-pointer items-center gap-2 text-fg">
                <input
                  type="checkbox"
                  disabled={busy}
                  checked={requireVirtualDiskOnly}
                  onChange={(e) => {
                    setRequireVirtualDiskOnly(e.target.checked);
                    invalidatePreflight();
                  }}
                />
                仅允许虚拟盘（VHD/VHDX）执行
              </label>
              <label className="flex cursor-pointer items-center gap-2 text-fg">
                <input
                  type="checkbox"
                  disabled={busy}
                  checked={runElevatedDryRun}
                  onChange={(e) => {
                    setRunElevatedDryRun(e.target.checked);
                    invalidatePreflight();
                  }}
                />
                预检时触发一次提权 DryRun（双保险 BitLocker 探查）
              </label>
            </div>
          </div>

          {preflightError && (
            <Notice tone="danger" title="预检未完成">
              {preflightError}
            </Notice>
          )}

          <div className="flex items-center justify-end gap-2">
            <button
              type="button"
              className="rs-btn rs-btn-primary"
              disabled={busy || !fingerprint || !allPathsValid}
              onClick={() => void handleRunPreflight()}
            >
              {preflightBusy ? (
                <LoaderCircle size={14} className="animate-spin" />
              ) : (
                <ShieldCheck size={14} />
              )}
              {preflightBusy ? '正在预检…' : '执行只读预检'}
            </button>
          </div>
        </section>
      )}

      {preflightReport && (
        <section className="rs-card flex flex-col gap-3 p-4" aria-label="预检报告">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-sm font-semibold text-fg">2. 预检报告</h2>
              {riskMeta && <span className={`rs-pill ${riskMeta.badgeClass}`}>{riskMeta.label}</span>}
              {blMeta && (
                <span className={`rs-pill ${blMeta.badgeClass}`}>BitLocker：{blMeta.label}</span>
              )}
              <span
                className={`rs-pill ${
                  preflightReport.canProceed
                    ? 'bg-success/15 text-success'
                    : 'bg-danger/15 text-danger'
                }`}
              >
                {preflightReport.canProceed ? '可进入二次确认' : '存在阻塞项，禁止执行'}
              </span>
            </div>
            <span className="font-mono text-[11px] text-muted">
              planSha256：{preflightReport.planSha256.slice(0, 12)}…
            </span>
          </div>

          <div className="grid grid-cols-1 gap-2 rounded-card border border-line bg-hover/30 p-3 text-xs sm:grid-cols-2">
            <div>
              <span className="text-muted">WinRE 状态：</span>
              <span className="text-fg">{preflightReport.winre.summary}</span>
            </div>
            <div>
              <span className="text-muted">写盘助手：</span>
              <span className="text-fg">
                {preflightReport.helperAvailable ? '已就绪' : '未找到'}
                {preflightReport.elevatedDryRunExecuted ? ' · 已完成提权 DryRun' : ''}
              </span>
            </div>
            {preflightReport.conservativeShrinkableBytes !== null &&
              preflightReport.conservativeShrinkableBytes !== undefined && (
                <div className="sm:col-span-2">
                  <span className="text-muted">卷尾保守可缩空间：</span>
                  <span className="font-mono text-fg">
                    {formatBytes(preflightReport.conservativeShrinkableBytes)}
                  </span>
                </div>
              )}
          </div>

          {preflightReport.recommendOfficialMbr2Gpt && (
            <Notice tone="danger" title="请使用微软官方 mbr2gpt.exe 转换系统盘">
              <div className="space-y-1.5">
                {preflightReport.officialMbr2GptGuidance.map((line, idx) => (
                  <div
                    key={idx}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-ctl border border-line bg-card px-2.5 py-1.5"
                  >
                    <span className="text-[11px] text-fg">{line}</span>
                    {line.includes('mbr2gpt ') && (
                      <button
                        type="button"
                        className="rs-btn rs-btn-sm"
                        onClick={() => void handleCopyText(`mbr2gpt-${idx}`, line)}
                      >
                        {copiedKey === `mbr2gpt-${idx}` ? <Check size={11} /> : <Copy size={11} />}
                        复制
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </Notice>
          )}

          {preflightReport.blockers.length > 0 && (
            <div className="flex flex-col gap-1.5">
              {preflightReport.blockers.map((b, i) => (
                <div
                  key={`${b.code}-${i}`}
                  className="flex items-start gap-2 rounded-card border border-danger/40 bg-danger/10 px-3 py-2 text-xs"
                >
                  <ShieldAlert size={14} className="mt-0.5 shrink-0 text-danger" />
                  <div className="min-w-0">
                    <div className="font-medium text-danger">
                      {b.title} <span className="font-mono text-[10px]">({b.code})</span>
                    </div>
                    <div className="mt-0.5 text-[11px] text-fg">{b.detail}</div>
                  </div>
                </div>
              ))}
            </div>
          )}

          {preflightReport.warnings.length > 0 && (
            <div className="flex flex-col gap-1.5">
              {preflightReport.warnings.map((w, i) => (
                <div
                  key={`${w.code}-${i}`}
                  className="flex items-start gap-2 rounded-card border border-warn/40 bg-warn/10 px-3 py-2 text-xs"
                >
                  <TriangleAlert size={14} className="mt-0.5 shrink-0 text-warn" />
                  <div className="min-w-0">
                    <div className="font-medium text-warn">{w.title}</div>
                    <div className="mt-0.5 text-[11px] text-fg">{w.detail}</div>
                  </div>
                </div>
              ))}
            </div>
          )}

          {preflightReport.shrinkBlockers.length > 0 && (
            <div className="rounded-card border border-line p-3 text-xs">
              <div className="mb-1.5 font-medium text-fg">
                卷尾占用/不可移动文件提示（{preflightReport.shrinkBlockers.length} 项）
              </div>
              <div className="max-h-36 space-y-1 overflow-y-auto font-mono text-[11px] text-muted">
                {preflightReport.shrinkBlockers.map((sb, i) => (
                  <div key={`${sb.path}-${i}`} className="truncate">
                    LCN {sb.highestLcn} · {sb.isImmovableSystem ? '[不可移动]' : '[可搬移]'} {sb.path}
                  </div>
                ))}
              </div>
            </div>
          )}
        </section>
      )}

      {preflightReport && preflightReport.canProceed && confirmedDraft && (
        <section className="rs-card flex flex-col gap-3 p-4" aria-label="强制二次确认">
          <h2 className="text-sm font-semibold text-fg">3. 强制二次确认（防误操作）</h2>
          <label className="flex flex-col gap-1 text-xs">
            <span className="text-muted">
              请输入目标物理磁盘序号 <code className="font-mono font-semibold text-fg">{preflightReport.targetDiskNumber}</code> 以确认操作对象：
            </span>
            <input
              type="text"
              inputMode="numeric"
              className="rs-input max-w-[200px] font-mono text-xs"
              placeholder={`输入 ${preflightReport.targetDiskNumber}`}
              disabled={executing}
              value={typedDiskNumber}
              onChange={(e) => setTypedDiskNumber(e.target.value)}
            />
          </label>
          <label className="flex cursor-pointer items-center gap-2 text-xs text-fg">
            <input
              type="checkbox"
              disabled={executing}
              checked={checkedFingerprint}
              onChange={(e) => setCheckedFingerprint(e.target.checked)}
            />
            我已核对目标磁盘 PhysicalDrive{preflightReport.targetDiskNumber} 与 5 元组指纹摘要（
            <code className="font-mono">{confirmedDraft.expectedFingerprint.rawLayoutSha256.slice(0, 12)}</code>）
          </label>
          <label className="flex cursor-pointer items-center gap-2 text-xs text-fg">
            <input
              type="checkbox"
              disabled={executing}
              checked={checkedBackupPath}
              onChange={(e) => setCheckedBackupPath(e.target.checked)}
            />
            我已核对快照/日志落盘路径（{backupPath}），并知晓写盘中断需使用断点续传或快照救盘
          </label>

          {!confirmation.ready && (
            <div className="text-[11px] text-muted">
              尚待确认：{confirmation.reasons.join('；')}
            </div>
          )}

          {execError && (
            <Notice tone="danger" title="写盘执行失败">
              {execError}
            </Notice>
          )}

          <div className="flex justify-end">
            <button
              type="button"
              className="rs-btn rs-btn-danger"
              disabled={executing || !confirmation.ready || !preflightReport.helperAvailable}
              onClick={() => void handleExecute()}
            >
              {executing ? (
                <LoaderCircle size={14} className="animate-spin" />
              ) : (
                <Play size={14} />
              )}
              {executing ? '正在执行写盘…' : '确认无误，提权执行'}
            </button>
          </div>
        </section>
      )}

      <DiskOpsProgressCard
        progress={progress}
        running={executing}
        label="底层写盘实时进度"
      />
      {receipt && <DiskOpsReceiptCard receipt={receipt} onRefreshDisks={onRefreshDisks} />}
    </div>
  );
}
