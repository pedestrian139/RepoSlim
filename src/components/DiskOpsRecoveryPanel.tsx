import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  FolderOpen,
  History,
  LoaderCircle,
  Play,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
} from 'lucide-react';
import { formatBytes, formatTimestamp, toErrorMessage } from '../lib/format';
import { formatSnapshotSourceOpMeta } from '../lib/diskCrud';
import {
  formatHardwareMatchMeta,
  formatShiftPhaseLabel,
  generateDiskOpsRequestId,
  isDiskOpsGateBusyError,
} from '../lib/diskOps';
import type { DiskSmartEntry } from '../lib/diskSmart';
import {
  diskopsRestoreDiskSnapshot,
  diskopsResumeShiftJournal,
  diskopsScanRecoveryArtifacts,
  pickDirectory,
  subscribeDiskOpsProgress,
} from '../lib/tauri';
import type {
  DiskOpReceipt,
  DiskOpsProgressEvent,
  RecoveryArtifactsScanResult,
  RollbackScope,
  ShiftJournalArtifactSummary,
  SnapshotArtifactSummary,
} from '../types/diskOps';
import { DiskOpsProgressCard, DiskOpsReceiptCard } from './DiskOpsWizardPanel';
import type { ToastInput } from './DynamicIslandToast';
import { Notice } from './Notice';

type Props = {
  disks: DiskSmartEntry[];
  onRefreshDisks: () => void;
  onBusyChange: (busy: boolean) => void;
  onNotify: (toast: ToastInput) => void;
};

type SelectedAction =
  | { kind: 'resume'; item: ShiftJournalArtifactSummary }
  | { kind: 'restore'; item: SnapshotArtifactSummary }
  | null;

export function DiskOpsRecoveryPanel({
  disks,
  onRefreshDisks,
  onBusyChange,
  onNotify,
}: Props) {
  const [directory, setDirectory] = useState('');
  const [scanning, setScanning] = useState(false);
  const [scanResult, setScanResult] = useState<RecoveryArtifactsScanResult | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);
  const [selected, setSelected] = useState<SelectedAction>(null);
  const [typedDiskNumber, setTypedDiskNumber] = useState('');
  const [checkedAck, setCheckedAck] = useState(false);
  const [requireVirtualDiskOnly, setRequireVirtualDiskOnly] = useState(false);
  const [resumeScope, setResumeScope] = useState<RollbackScope>('non_system_partition_shift');
  const [executing, setExecuting] = useState(false);
  const [execError, setExecError] = useState<string | null>(null);
  const [progress, setProgress] = useState<DiskOpsProgressEvent | null>(null);
  const [receipt, setReceipt] = useState<DiskOpReceipt | null>(null);
  const busyRef = useRef(false);

  useEffect(() => {
    onBusyChange(scanning || executing);
  }, [scanning, executing, onBusyChange]);

  const handleScan = useCallback(
    async (overrideDir?: string) => {
      if (busyRef.current) return;
      busyRef.current = true;
      setScanning(true);
      setScanError(null);
      setSelected(null);
      try {
        const target = (overrideDir ?? directory).trim();
        const res = await diskopsScanRecoveryArtifacts({
          directory: target ? target : null,
        });
        setScanResult(res);
        if (!target) {
          setDirectory(res.defaultRecoveryDir);
        }
        onNotify({
          type: 'info',
          message: `扫描完成：发现 ${res.journals.length} 份续传日志、${res.snapshots.length} 份元数据快照`,
        });
      } catch (e) {
        const msg = toErrorMessage(e);
        setScanError(msg);
        onNotify({
          type: isDiskOpsGateBusyError(msg) ? 'warning' : 'error',
          message: msg,
        });
      } finally {
        busyRef.current = false;
        setScanning(false);
      }
    },
    [directory, onNotify],
  );

  const handlePickDir = async () => {
    try {
      const picked = await pickDirectory({ title: '选择包含 .rslim-shiftjournal 或 .rslim-diskbak 的安全目录' });
      if (!picked) return;
      setDirectory(picked);
      setSelected(null);
      await handleScan(picked);
    } catch (e) {
      onNotify({ type: 'error', message: toErrorMessage(e) });
    }
  };

  const selectedDiskNumber = selected?.item.targetDiskNumber ?? null;
  const matchedLiveDisk = useMemo(
    () =>
      selectedDiskNumber !== null
        ? disks.find((d) => d.physicalIndex === selectedDiskNumber) ?? null
        : null,
    [disks, selectedDiskNumber],
  );
  const liveFingerprint = matchedLiveDisk?.partitionLayout?.hardwareFingerprint ?? null;

  const canConfirmAction =
    selected !== null &&
    selected.item.canExecute &&
    selectedDiskNumber !== null &&
    typedDiskNumber.trim() === String(selectedDiskNumber) &&
    checkedAck &&
    liveFingerprint !== null;

  const openAction = (action: SelectedAction) => {
    setSelected(action);
    setTypedDiskNumber('');
    setCheckedAck(false);
    setExecError(null);
    setReceipt(null);
  };

  const handleExecuteSelected = async () => {
    if (busyRef.current || !selected || !canConfirmAction || !liveFingerprint || selectedDiskNumber === null) {
      return;
    }

    const requestId = generateDiskOpsRequestId(selected.kind);
    busyRef.current = true;
    setExecuting(true);
    setExecError(null);
    setReceipt(null);
    setProgress(null);

    let unlisten: (() => void) | null = null;
    try {
      unlisten = await subscribeDiskOpsProgress(requestId, (evt) => {
        setProgress(evt);
      });
      const result =
        selected.kind === 'resume'
          ? await diskopsResumeShiftJournal({
              requestId,
              journalPath: selected.item.filePath,
              expectedJournalSha256: selected.item.journalSha256,
              targetDiskNumber: selectedDiskNumber,
              expectedFingerprint: liveFingerprint,
              rollbackScope: resumeScope,
              requireVirtualDiskOnly,
              confirmedDiskNumber: selectedDiskNumber,
            })
          : await diskopsRestoreDiskSnapshot({
              requestId,
              backupPath: selected.item.filePath,
              expectedSnapshotSha256: selected.item.snapshotSha256,
              targetDiskNumber: selectedDiskNumber,
              expectedFingerprint: liveFingerprint,
              requireVirtualDiskOnly,
              confirmedDiskNumber: selectedDiskNumber,
            });
      setReceipt(result);
      onRefreshDisks();
      onNotify({
        type: result.ok ? 'success' : 'error',
        message: result.ok
          ? selected.kind === 'resume'
            ? '断点续传完成'
            : '快照恢复完成'
          : `操作未完成：${result.errorCode ?? result.message}`,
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
      busyRef.current = false;
      setExecuting(false);
    }
  };

  return (
    <div className="flex flex-col gap-4">
      <Notice tone="info" title="断点续传与快照救盘（仅限已校验制品）">
        仅扫描平级安全本地目录（拒绝符号链接、重解析点与跨盘越界）。任何 SHA-256 校验失败、已完成或硬件指纹不匹配的制品均会自动禁用执行。
      </Notice>

      <section className="rs-card flex flex-col gap-3 p-4">
        <div className="flex flex-wrap items-center gap-2">
          <input
            type="text"
            className="rs-input min-w-0 flex-1 font-mono text-xs"
            placeholder="留空则扫描默认受控目录（AppData\\diskops-recovery）"
            disabled={scanning || executing}
            value={directory}
            onChange={(e) => setDirectory(e.target.value)}
          />
          <button
            type="button"
            className="rs-btn shrink-0"
            disabled={scanning || executing}
            onClick={() => void handlePickDir()}
          >
            <FolderOpen size={13} />
            选择目录
          </button>
          <button
            type="button"
            className="rs-btn rs-btn-primary shrink-0"
            disabled={scanning || executing}
            onClick={() => void handleScan()}
          >
            {scanning ? <LoaderCircle size={13} className="animate-spin" /> : <RefreshCw size={13} />}
            扫描灾备制品
          </button>
        </div>

        {scanError && (
          <Notice tone="danger" title="扫描失败">
            {scanError}
          </Notice>
        )}

        {scanResult && !scanResult.directoryExists && (
          <div className="text-xs text-muted">
            目录暂不存在：<code className="font-mono">{scanResult.scannedDirectory}</code>
          </div>
        )}

        {scanResult && scanResult.skippedEntries.length > 0 && (
          <Notice tone="warn" title={`已安全跳过 ${scanResult.skippedEntries.length} 个异常条目`}>
            <ul className="list-disc space-y-0.5 pl-4 text-[11px]">
              {scanResult.skippedEntries.slice(0, 6).map((s, i) => (
                <li key={i}>{s}</li>
              ))}
            </ul>
          </Notice>
        )}
      </section>

      {scanResult && (
        <>
          <section className="rs-card flex flex-col gap-3 p-4" aria-label="可续传分区平移日志">
            <div className="flex items-center gap-2">
              <History size={15} className="text-accent" />
              <h2 className="text-sm font-semibold text-fg">
                可续传平移日志（.rslim-shiftjournal · {scanResult.journals.length}）
              </h2>
            </div>

            {scanResult.journals.length === 0 ? (
              <div className="text-xs text-muted">未发现 .rslim-shiftjournal 文件。</div>
            ) : (
              <div className="flex flex-col gap-2.5">
                {scanResult.journals.map((j) => {
                  const matchMeta = formatHardwareMatchMeta(j.hardwareMatch);
                  const disabledReason = !j.valid
                    ? j.validationError ?? 'SHA-256 校验失败'
                    : j.isCompleted
                      ? '该日志已完成，无需续传'
                      : !j.backupValidPath || !j.backupExists
                        ? '关联的 .rslim-diskbak 快照不存在或路径非法'
                        : j.hardwareMatch !== 'matched'
                          ? j.hardwareMatchReason ?? '目标盘硬件指纹不匹配'
                          : null;
                  return (
                    <div
                      key={j.filePath}
                      className="flex flex-col gap-2 rounded-card border border-line p-3 text-xs"
                    >
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-2 font-medium text-fg">
                            <span className="truncate font-mono">{j.fileName}</span>
                            <span className={`rs-pill ${matchMeta.badgeClass}`}>{matchMeta.label}</span>
                            {j.wasWinrePartition && (
                              <span className="rs-pill bg-warn/15 text-warn">WinRE</span>
                            )}
                          </div>
                          <div className="mt-1 text-[11px] text-muted">
                            目标 PhysicalDrive{j.targetDiskNumber ?? '?'} 分区 #{j.partitionNumber ?? '?'} ·
                            中断阶段：{formatShiftPhaseLabel(j.phaseName)}
                            {j.chunksCompleted !== null && j.totalChunks !== null
                              ? ` · 已完成 ${j.chunksCompleted}/${j.totalChunks} 块`
                              : ''}
                            {j.updatedAtUnixMs ? ` · 更新于 ${formatTimestamp(j.updatedAtUnixMs)}` : ''}
                          </div>
                        </div>
                        <button
                          type="button"
                          className="rs-btn rs-btn-sm shrink-0"
                          disabled={executing || !j.canExecute}
                          onClick={() => openAction({ kind: 'resume', item: j })}
                        >
                          <Play size={12} />
                          断点续传
                        </button>
                      </div>
                      {disabledReason && (
                        <div className="flex items-center gap-1.5 text-[11px] text-danger">
                          <ShieldAlert size={12} />
                          <span>已禁用：{disabledReason}</span>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </section>

          <section className="rs-card flex flex-col gap-3 p-4" aria-label="可恢复元数据快照">
            <div className="flex items-center gap-2">
              <RotateCcw size={15} className="text-accent" />
              <h2 className="text-sm font-semibold text-fg">
                可恢复元数据快照（.rslim-diskbak · {scanResult.snapshots.length}）
              </h2>
            </div>

            {scanResult.snapshots.length === 0 ? (
              <div className="text-xs text-muted">未发现 .rslim-diskbak 文件。</div>
            ) : (
              <div className="flex flex-col gap-2.5">
                {scanResult.snapshots.map((s) => {
                  const matchMeta = formatHardwareMatchMeta(s.hardwareMatch);
                  const sourceOpMeta = formatSnapshotSourceOpMeta(s.sourceOperation);
                  const disabledReason = !s.valid
                    ? s.validationError ?? 'SHA-256 校验失败'
                    : s.hardwareMatch !== 'matched'
                      ? s.hardwareMatchReason ?? '目标盘硬件指纹不匹配'
                      : !s.canExecute
                        ? s.hardwareMatchReason ?? '当前磁盘存在健康分区布局变更，已禁止覆盖恢复'
                        : null;
                  return (
                    <div
                      key={s.filePath}
                      className="flex flex-col gap-2 rounded-card border border-line p-3 text-xs"
                    >
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-2 font-medium text-fg">
                            <span className="truncate font-mono">{s.fileName}</span>
                            <span className={`rs-pill ${matchMeta.badgeClass}`}>{matchMeta.label}</span>
                            <span className={`rs-pill ${sourceOpMeta.badgeClass}`}>
                              来源：{sourceOpMeta.label}
                            </span>
                            {s.partitionStyle && (
                              <span className="rs-pill bg-hover text-muted">{s.partitionStyle}</span>
                            )}
                          </div>
                          <div className="mt-1 text-[11px] text-muted">
                            目标 PhysicalDrive{s.targetDiskNumber ?? '?'} ·
                            容量 {s.diskLengthBytes ? formatBytes(s.diskLengthBytes) : '—'} ·
                            扇区段 {s.segmentCount} 个 ·
                            {s.createdAtUnixMs ? ` ${formatTimestamp(s.createdAtUnixMs)}` : ''}
                          </div>
                          {s.snapshotSha256 && (
                            <div className="mt-0.5 truncate font-mono text-[10px] text-muted">
                              SHA-256：{s.snapshotSha256}
                            </div>
                          )}
                        </div>
                        <button
                          type="button"
                          className="rs-btn rs-btn-sm shrink-0"
                          disabled={executing || !s.canExecute}
                          onClick={() => openAction({ kind: 'restore', item: s })}
                        >
                          <RotateCcw size={12} />
                          快照救盘
                        </button>
                      </div>
                      {disabledReason && (
                        <div className="flex items-center gap-1.5 text-[11px] text-danger">
                          <ShieldAlert size={12} />
                          <span>已禁用：{disabledReason}</span>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </section>
        </>
      )}

      {selected && selectedDiskNumber !== null && (
        <section className="rs-card flex flex-col gap-3 p-4" aria-label="恢复二次确认">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-fg">
              {selected.kind === 'resume' ? '确认断点续传' : '确认元数据快照恢复'}：
              <span className="ml-1 font-mono">{selected.item.fileName}</span>
            </h3>
            <button
              type="button"
              className="rs-btn rs-btn-ghost rs-btn-sm"
              disabled={executing}
              onClick={() => setSelected(null)}
            >
              取消
            </button>
          </div>

          {!liveFingerprint && (
            <Notice tone="danger" title="未获取到目标物理磁盘的实时 5 元组指纹">
              请先以管理员身份运行 RepoSlim 并点击上方刷新硬盘布局后再执行恢复。
            </Notice>
          )}

          {selected.kind === 'resume' && (
            <label className="flex flex-col gap-1 text-xs">
              <span className="text-muted">回滚策略作用域</span>
              <select
                className="rs-input max-w-xs text-xs"
                disabled={executing}
                value={resumeScope}
                onChange={(e) => setResumeScope(e.target.value as RollbackScope)}
              >
                <option value="non_system_partition_shift">单盘非系统分区平移（允许同盘系统卷）</option>
                <option value="whole_disk_table_change">整盘分区表变更（强制异盘备份）</option>
              </select>
            </label>
          )}

          <label className="flex flex-col gap-1 text-xs">
            <span className="text-muted">
              请输入目标物理磁盘序号 <code className="font-mono font-semibold text-fg">{selectedDiskNumber}</code> 确认：
            </span>
            <input
              type="text"
              inputMode="numeric"
              className="rs-input max-w-[200px] font-mono text-xs"
              placeholder={`输入 ${selectedDiskNumber}`}
              disabled={executing}
              value={typedDiskNumber}
              onChange={(e) => setTypedDiskNumber(e.target.value)}
            />
          </label>

          <label className="flex cursor-pointer items-center gap-2 text-xs text-fg">
            <input
              type="checkbox"
              disabled={executing}
              checked={requireVirtualDiskOnly}
              onChange={(e) => setRequireVirtualDiskOnly(e.target.checked)}
            />
            仅允许虚拟盘（VHD/VHDX）执行
          </label>

          <label className="flex cursor-pointer items-center gap-2 text-xs text-fg">
            <input
              type="checkbox"
              disabled={executing}
              checked={checkedAck}
              onChange={(e) => setCheckedAck(e.target.checked)}
            />
            {selected.kind === 'restore'
              ? '我已确认快照来自异盘安全路径，了解还原将覆盖目标盘分区表元数据'
              : '我已核对续传日志与关联快照，确认继续未完成的分区平移事务'}
          </label>

          {execError && (
            <Notice tone="danger" title="执行失败">
              {execError}
            </Notice>
          )}

          <div className="flex justify-end">
            <button
              type="button"
              className="rs-btn rs-btn-danger"
              disabled={executing || !canConfirmAction}
              onClick={() => void handleExecuteSelected()}
            >
              {executing ? <LoaderCircle size={14} className="animate-spin" /> : <Play size={14} />}
              {executing
                ? '正在执行…'
                : selected.kind === 'resume'
                  ? '确认并续传'
                  : '确认并恢复快照'}
            </button>
          </div>
        </section>
      )}

      <DiskOpsProgressCard
        progress={progress}
        running={executing}
        label={selected?.kind === 'restore' ? '快照恢复实时进度' : '断点续传实时进度'}
      />
      {receipt && <DiskOpsReceiptCard receipt={receipt} onRefreshDisks={onRefreshDisks} />}
    </div>
  );
}
