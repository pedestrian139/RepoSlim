import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  ChevronDown,
  ChevronUp,
  FolderOpen,
  FolderSearch,
  HardDrive,
  LoaderCircle,
  Lock,
  Play,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Square,
  TriangleAlert,
  X,
} from 'lucide-react';
import {
  DISKOPS_SNAPSHOT_EXT,
  formatBitLockerStatusMeta,
  formatRiskLevelMeta,
  generateDiskOpsRequestId,
  isDiskOpsGateBusyError,
  validateLocalArtifactPath,
} from '../lib/diskOps';
import type { DiskPartitionEntry, DiskSmartEntry, DiskSmartReport } from '../lib/diskSmart';
import { formatBytes, toErrorMessage } from '../lib/format';
import {
  buildRebuildPartitionTableDraft,
  canBrowseCandidate,
  clearConflictGroupSelection,
  detectRebuildDiskModeState,
  evaluateDiskWritebackBoundary,
  evaluateMbrTargetEligibility,
  expectedRebuildConfirmToken,
  formatCandidateConfidenceMeta,
  formatCandidateFsLabel,
  formatPartSearchStageLabel,
  getCandidateSelectionBlockReason,
  getRebuildStageIndex,
  isDiskFingerprintChangedError,
  isExportDirOnSamePhysicalDisk,
  isPartSearchUnsupportedPlatformError,
  isTier0BackupGptCandidate,
  isWorkerIdleDisconnectedError,
  partitionCandidatesForDisplay,
  REBUILD_SEVEN_STAGES,
  reconcileRebuiltPartitionsAfterRefresh,
  toggleCandidateSelection,
  validateSelectedCandidatesNoOverlap,
} from '../lib/partSearch';
import {
  diskopsExecutePlanStreaming,
  diskopsPreflightPlan,
  isUserCancelledUacError,
  onPartSearchProgress,
  pickDirectory,
  recoveryPartSearchCancel,
  recoveryPartSearchScan,
  subscribeDiskOpsProgress,
} from '../lib/tauri';
import type { RuntimeOS } from '../types/contract';
import type {
  DiskOpPlanDraft,
  DiskOpReceipt,
  DiskOpsPreflightReport,
  DiskOpsProgressEvent,
  PartitionStyle,
} from '../types/diskOps';
import type {
  PartitionCandidate,
  PartSearchProgressEvent,
  PartSearchScanResponse,
  SearchMode,
} from '../types/partSearch';
import { DiskOpsProgressCard, DiskOpsReceiptCard } from './DiskOpsWizardPanel';
import type { ToastInput } from './DynamicIslandToast';
import { LostPartitionBrowserModal } from './LostPartitionBrowserModal';
import { Notice } from './Notice';
import { Segmented } from './Segmented';

type Props = {
  os: RuntimeOS;
  disks: DiskSmartEntry[];
  requestedDisk?: { diskNumber: number; seq: number } | null;
  onRefreshDisksAndReturn: () => Promise<DiskSmartReport | null>;
  onOpenChangeDriveLetter: (disk: DiskSmartEntry, part: DiskPartitionEntry) => void;
  onOpenRecoveryPanel: () => void;
  onBusyChange: (busy: boolean) => void;
  onNotify: (toast: ToastInput) => void;
};

function makeStamp(): string {
  const d = new Date();
  const pad = (n: number) => String(n).padStart(2, '0');
  const ts = `${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}`;
  const rand =
    typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function'
      ? Array.from(crypto.getRandomValues(new Uint8Array(2)), (b) =>
          b.toString(16).padStart(2, '0'),
        ).join('')
      : Math.floor(Math.random() * 0xffff)
          .toString(16)
          .padStart(4, '0');
  return `${ts}-${rand}`;
}

function joinWinPath(dir: string, fileName: string): string {
  return `${dir.trim().replace(/[\\/]+$/, '')}\\${fileName}`;
}

export function LostPartitionSearchPanel({
  os,
  disks,
  requestedDisk = null,
  onRefreshDisksAndReturn,
  onOpenChangeDriveLetter,
  onOpenRecoveryPanel,
  onBusyChange,
  onNotify,
}: Props) {
  const isWindows = os === 'windows';

  const [selectedDiskNumber, setSelectedDiskNumber] = useState<number | null>(
    requestedDisk?.diskNumber ?? disks[0]?.physicalIndex ?? null,
  );
  const [searchMode, setSearchMode] = useState<SearchMode>('quick');
  const [scanning, setScanning] = useState(false);
  const [cancellingScan, setCancellingScan] = useState(false);
  const [scanProgress, setScanProgress] = useState<PartSearchProgressEvent | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);
  const [scanResult, setScanResult] = useState<PartSearchScanResponse | null>(null);
  const [fingerprintInvalidatedReason, setFingerprintInvalidatedReason] = useState<string | null>(
    null,
  );

  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [nestedExpanded, setNestedExpanded] = useState(false);

  const [browsingCandidate, setBrowsingCandidate] = useState<PartitionCandidate | null>(null);
  const [browserBusy, setBrowserBusy] = useState(false);

  // RebuildPartitionTable wizard state
  const [wizardOpen, setWizardOpen] = useState(false);
  const [targetStyle, setTargetStyle] = useState<'GPT' | 'MBR'>('GPT');
  const [backupPath, setBackupPath] = useState('');
  const [requireVirtualDiskOnly, setRequireVirtualDiskOnly] = useState(false);
  const [preflighting, setPreflighting] = useState(false);
  const [preflightDraft, setPreflightDraft] = useState<DiskOpPlanDraft | null>(null);
  const [preflightReport, setPreflightReport] = useState<DiskOpsPreflightReport | null>(null);
  const [rebuildError, setRebuildError] = useState<string | null>(null);

  const [confirmModalOpen, setConfirmModalOpen] = useState(false);
  const [confirmText, setConfirmText] = useState('');
  const [rebuilding, setRebuilding] = useState(false);
  const [rebuildProgress, setRebuildProgress] = useState<DiskOpsProgressEvent | null>(null);
  const [rebuildReceipt, setRebuildReceipt] = useState<DiskOpReceipt | null>(null);
  const [postRebuildSyncing, setPostRebuildSyncing] = useState(false);
  const [refreshedDiskAfterRebuild, setRefreshedDiskAfterRebuild] =
    useState<DiskSmartEntry | null>(null);

  const mountedRef = useRef(true);
  const scanningRef = useRef(false);
  const rebuildingRef = useRef(false);
  const latestScanOpIdRef = useRef(0);
  const scanUnlistenRef = useRef<(() => void) | null>(null);
  const rebuildUnlistenRef = useRef<(() => void) | null>(null);
  const postRebuildTimerRef = useRef<number | null>(null);
  const lastRequestedSeqRef = useRef<number | null>(null);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (scanUnlistenRef.current) {
        scanUnlistenRef.current();
        scanUnlistenRef.current = null;
      }
      if (rebuildUnlistenRef.current) {
        rebuildUnlistenRef.current();
        rebuildUnlistenRef.current = null;
      }
      if (postRebuildTimerRef.current !== null) {
        window.clearTimeout(postRebuildTimerRef.current);
        postRebuildTimerRef.current = null;
      }
    };
  }, []);

  const anyBusy = scanning || browserBusy || preflighting || rebuilding || postRebuildSyncing;

  useEffect(() => {
    onBusyChange(anyBusy);
  }, [anyBusy, onBusyChange]);

  const resetScanAndWizardState = useCallback(() => {
    setScanResult(null);
    setScanError(null);
    setScanProgress(null);
    setFingerprintInvalidatedReason(null);
    setSelectedIds([]);
    setNestedExpanded(false);
    setBrowsingCandidate(null);
    setWizardOpen(false);
    setPreflightDraft(null);
    setPreflightReport(null);
    setRebuildError(null);
    setConfirmModalOpen(false);
    setConfirmText('');
    setRebuildProgress(null);
    setRebuildReceipt(null);
    setRefreshedDiskAfterRebuild(null);
  }, []);

  // Honor external jump request (e.g. from PartitionCrudModal "create" -> lost partition search).
  useEffect(() => {
    if (!requestedDisk || requestedDisk.seq === lastRequestedSeqRef.current) return;
    if (scanningRef.current || rebuildingRef.current) return;
    lastRequestedSeqRef.current = requestedDisk.seq;
    if (requestedDisk.diskNumber !== selectedDiskNumber) {
      setSelectedDiskNumber(requestedDisk.diskNumber);
      resetScanAndWizardState();
    }
  }, [requestedDisk, selectedDiskNumber, resetScanAndWizardState]);

  // Keep selectedDiskNumber valid when disks list loads.
  useEffect(() => {
    if (disks.length === 0) return;
    setSelectedDiskNumber((prev) => {
      if (prev !== null && disks.some((d) => d.physicalIndex === prev)) return prev;
      if (requestedDisk && disks.some((d) => d.physicalIndex === requestedDisk.diskNumber)) {
        return requestedDisk.diskNumber;
      }
      return disks[0].physicalIndex;
    });
  }, [disks, requestedDisk]);

  const selectedDisk = useMemo(
    () => disks.find((d) => d.physicalIndex === selectedDiskNumber) ?? null,
    [disks, selectedDiskNumber],
  );

  const activeScanForSelectedDisk =
    scanResult && selectedDiskNumber !== null && scanResult.diskNumber === selectedDiskNumber
      ? scanResult
      : null;

  const boundary = useMemo(
    () => evaluateDiskWritebackBoundary(selectedDisk, activeScanForSelectedDisk),
    [selectedDisk, activeScanForSelectedDisk],
  );

  const grouped = useMemo(
    () => partitionCandidatesForDisplay(activeScanForSelectedDisk?.candidates ?? []),
    [activeScanForSelectedDisk],
  );

  const selectedCandidates = useMemo(() => {
    if (!activeScanForSelectedDisk) return [];
    const set = new Set(selectedIds);
    return activeScanForSelectedDisk.candidates.filter((c) => set.has(c.id));
  }, [activeScanForSelectedDisk, selectedIds]);

  const overlapCheck = useMemo(
    () => validateSelectedCandidatesNoOverlap(selectedCandidates),
    [selectedCandidates],
  );

  const rebuildModeState = useMemo(
    () =>
      activeScanForSelectedDisk
        ? detectRebuildDiskModeState(selectedDisk, activeScanForSelectedDisk)
        : null,
    [selectedDisk, activeScanForSelectedDisk],
  );

  const mbrEligibility = useMemo(() => {
    if (!rebuildModeState || !activeScanForSelectedDisk) {
      return { allowed: false, reason: '请先完成扫描并勾选候选分区' };
    }
    return evaluateMbrTargetEligibility(
      rebuildModeState,
      selectedCandidates,
      activeScanForSelectedDisk.logicalSectorSize,
    );
  }, [rebuildModeState, activeScanForSelectedDisk, selectedCandidates]);

  // Keep targetStyle consistent with State A/B and MBR eligibility rules.
  useEffect(() => {
    if (!rebuildModeState) return;
    if (rebuildModeState.mode === 'state_b' && rebuildModeState.lockedStyle) {
      setTargetStyle(rebuildModeState.lockedStyle);
    } else if (targetStyle === 'MBR' && !mbrEligibility.allowed) {
      setTargetStyle('GPT');
    }
  }, [rebuildModeState, mbrEligibility.allowed, targetStyle]);

  const backupCheck = useMemo(
    () => validateLocalArtifactPath(backupPath, DISKOPS_SNAPSHOT_EXT),
    [backupPath],
  );

  const backupSameDiskCheck = useMemo(
    () => isExportDirOnSamePhysicalDisk(backupPath, selectedDisk),
    [backupPath, selectedDisk],
  );

  const handleFingerprintInvalidated = useCallback((reason: string) => {
    setScanResult(null);
    setSelectedIds([]);
    setWizardOpen(false);
    setPreflightDraft(null);
    setPreflightReport(null);
    setConfirmModalOpen(false);
    setFingerprintInvalidatedReason(reason);
    onNotify({
      type: 'warning',
      message: '检测到磁盘分区状态已变化，旧扫描结果已清空，请重新扫描',
    });
  }, [onNotify]);

  const handleStartScan = async () => {
    if (!isWindows || scanningRef.current || rebuildingRef.current || selectedDiskNumber === null) {
      return;
    }

    scanningRef.current = true;
    latestScanOpIdRef.current = 0;
    setScanning(true);
    setCancellingScan(false);
    setScanError(null);
    setScanProgress(null);
    setFingerprintInvalidatedReason(null);
    setSelectedIds([]);
    setNestedExpanded(false);
    setBrowsingCandidate(null);
    setWizardOpen(false);
    setPreflightDraft(null);
    setPreflightReport(null);
    setRebuildError(null);
    setRebuildReceipt(null);
    setRebuildProgress(null);
    setRefreshedDiskAfterRebuild(null);

    const diskNum = selectedDiskNumber;
    let unlisten: (() => void) | null = null;
    try {
      unlisten = await onPartSearchProgress((evt) => {
        if (!mountedRef.current || evt.diskNumber !== diskNum) return;
        if (evt.opId < latestScanOpIdRef.current) return;
        latestScanOpIdRef.current = evt.opId;
        setScanProgress(evt);
      });
      if (!mountedRef.current) {
        unlisten();
        return;
      }
      scanUnlistenRef.current = unlisten;

      const res = await recoveryPartSearchScan(diskNum, searchMode);
      if (!mountedRef.current) return;
      setScanResult(res);
      if (res.cancelled) {
        onNotify({ type: 'info', message: `已取消 PhysicalDrive${diskNum} 丢失分区搜索` });
      } else {
        onNotify({
          type: res.ldmDetected || res.storageSpacesDetected ? 'warning' : 'success',
          message: res.tier0BackupGptHit
            ? `搜索完成：优先命中 Tier 0 盘尾完好 Backup GPT，共 ${res.candidates.length} 条候选`
            : `搜索完成：共发现 ${res.candidates.length} 条候选分区`,
        });
      }
    } catch (e) {
      if (!mountedRef.current) return;
      const msg = toErrorMessage(e);
      if (isUserCancelledUacError(msg)) {
        onNotify({ type: 'info', message: '已取消 UAC 只读授权' });
      } else if (isDiskFingerprintChangedError(msg)) {
        handleFingerprintInvalidated(msg);
      } else if (isWorkerIdleDisconnectedError(msg)) {
        setScanError('只读会话空闲休眠已自动退出，请重新点击「开始扫描」建立连接。');
      } else if (isPartSearchUnsupportedPlatformError(msg)) {
        setScanError('当前平台不支持物理磁盘丢失分区搜索（仅支持 Windows）。');
      } else {
        setScanError(msg);
        onNotify({
          type: isDiskOpsGateBusyError(msg) ? 'warning' : 'error',
          message: `搜索失败：${msg}`,
        });
      }
    } finally {
      if (scanUnlistenRef.current) {
        scanUnlistenRef.current();
        scanUnlistenRef.current = null;
      } else if (unlisten) {
        unlisten();
      }
      scanningRef.current = false;
      if (mountedRef.current) {
        setScanning(false);
        setCancellingScan(false);
      }
    }
  };

  const handleCancelScan = async () => {
    if (!scanning || cancellingScan) return;
    setCancellingScan(true);
    try {
      await recoveryPartSearchCancel();
    } catch (e) {
      onNotify({ type: 'error', message: toErrorMessage(e) });
      setCancellingScan(false);
    }
  };

  const handleToggleCandidate = (candidateId: string) => {
    if (!activeScanForSelectedDisk || rebuilding) return;
    const { nextSelectedIds, error } = toggleCandidateSelection(
      selectedIds,
      candidateId,
      activeScanForSelectedDisk.candidates,
      boundary.canWriteback,
    );
    if (error) {
      onNotify({ type: 'warning', message: error });
      return;
    }
    setSelectedIds(nextSelectedIds);
    setPreflightReport(null);
    setPreflightDraft(null);
    setRebuildError(null);
  };

  const handleClearGroup = (groupId: number) => {
    if (!activeScanForSelectedDisk) return;
    setSelectedIds((prev) =>
      clearConflictGroupSelection(prev, groupId, activeScanForSelectedDisk.candidates),
    );
    setPreflightReport(null);
    setPreflightDraft(null);
  };

  const handlePickBackupDir = async () => {
    if (selectedDiskNumber === null) return;
    try {
      const dir = await pickDirectory({
        title: '选择跨盘 .rslim-diskbak 安全快照保存目录',
      });
      if (!dir) return;
      setBackupPath(
        joinWinPath(
          dir,
          `disk${selectedDiskNumber}-rebuild-${makeStamp()}${DISKOPS_SNAPSHOT_EXT}`,
        ),
      );
      setPreflightReport(null);
      setPreflightDraft(null);
      setRebuildError(null);
    } catch (e) {
      onNotify({ type: 'error', message: toErrorMessage(e) });
    }
  };

  const handleRunPreflight = async () => {
    if (!activeScanForSelectedDisk || !rebuildModeState || preflighting || rebuilding) return;
    const { draft, error } = buildRebuildPartitionTableDraft({
      scanResp: activeScanForSelectedDisk,
      sourceDisk: selectedDisk,
      selectedCandidates,
      targetStyle: targetStyle as PartitionStyle,
      modeState: rebuildModeState,
      backupPath,
      requireVirtualDiskOnly,
    });
    if (!draft || error) {
      setRebuildError(error ?? '重建参数校验未通过');
      return;
    }

    setPreflighting(true);
    setRebuildError(null);
    setPreflightReport(null);
    setPreflightDraft(null);
    setRebuildReceipt(null);
    try {
      const report = await diskopsPreflightPlan({
        draft,
        runElevatedDryRun: false,
      });
      if (!mountedRef.current) return;
      setPreflightDraft(draft);
      setPreflightReport(report);
      if (!report.canProceed) {
        const msg = report.blockers.map((b) => `${b.title}：${b.detail}`).join('；');
        setRebuildError(msg);
        onNotify({
          type: 'warning',
          message: `写前预检未通过（${report.blockers.length} 项阻断）`,
        });
      } else {
        setConfirmText('');
        setConfirmModalOpen(true);
      }
    } catch (e) {
      if (!mountedRef.current) return;
      const msg = toErrorMessage(e);
      setRebuildError(msg);
      onNotify({
        type: isDiskOpsGateBusyError(msg) ? 'warning' : 'error',
        message: `预检失败：${msg}`,
      });
    } finally {
      if (mountedRef.current) setPreflighting(false);
    }
  };

  const syncPostRebuildDiskState = useCallback(async (diskNum: number) => {
    setPostRebuildSyncing(true);
    try {
      await new Promise<void>((resolve) => {
        postRebuildTimerRef.current = window.setTimeout(() => {
          postRebuildTimerRef.current = null;
          resolve();
        }, 600);
      });
      if (!mountedRef.current) return;
      const refreshedReport = await onRefreshDisksAndReturn();
      if (!mountedRef.current) return;
      const refreshed =
        refreshedReport?.disks.find((d) => d.physicalIndex === diskNum) ?? null;
      setRefreshedDiskAfterRebuild(refreshed);
    } catch {
      /* keep receipt visible; user can click manual refresh */
    } finally {
      if (mountedRef.current) setPostRebuildSyncing(false);
    }
  }, [onRefreshDisksAndReturn]);

  const handleConfirmExecuteRebuild = async () => {
    if (
      rebuildingRef.current ||
      !preflightDraft ||
      !preflightReport ||
      !preflightReport.canProceed ||
      !activeScanForSelectedDisk
    ) {
      return;
    }
    const token = expectedRebuildConfirmToken(activeScanForSelectedDisk.diskNumber);
    if (confirmText.trim().toUpperCase() !== token) return;

    rebuildingRef.current = true;
    setRebuilding(true);
    setConfirmModalOpen(false);
    setRebuildError(null);
    setRebuildProgress(null);
    setRebuildReceipt(null);
    setRefreshedDiskAfterRebuild(null);

    const requestId = generateDiskOpsRequestId('rebuild');
    let unlisten: (() => void) | null = null;
    try {
      unlisten = await subscribeDiskOpsProgress(requestId, (evt) => {
        if (!mountedRef.current) return;
        setRebuildProgress(evt);
      });
      if (!mountedRef.current) {
        unlisten();
        return;
      }
      rebuildUnlistenRef.current = unlisten;

      const receipt = await diskopsExecutePlanStreaming({
        requestId,
        draft: preflightDraft,
        expectedPlanSha256: preflightReport.planSha256,
        confirmedDiskNumber: preflightReport.targetDiskNumber,
      });
      if (!mountedRef.current) return;
      setRebuildReceipt(receipt);
      if (receipt.ok) {
        onNotify({
          type: 'success',
          message: '分区表重建写回完成，正在刷新实盘卷挂载态…',
        });
        await syncPostRebuildDiskState(activeScanForSelectedDisk.diskNumber);
      } else {
        onNotify({
          type: 'error',
          message: `重建未完成：${receipt.errorCode ?? receipt.message}`,
        });
        void onRefreshDisksAndReturn();
      }
    } catch (e) {
      if (!mountedRef.current) return;
      const msg = toErrorMessage(e);
      setRebuildError(msg);
      onNotify({
        type: isDiskOpsGateBusyError(msg) ? 'warning' : 'error',
        message: msg,
      });
    } finally {
      if (rebuildUnlistenRef.current) {
        rebuildUnlistenRef.current();
        rebuildUnlistenRef.current = null;
      } else if (unlisten) {
        unlisten();
      }
      rebuildingRef.current = false;
      if (mountedRef.current) setRebuilding(false);
    }
  };

  const reconciledAddedPartitions = useMemo(() => {
    const added = rebuildReceipt?.rebuildResult?.addedPartitions ?? [];
    if (!rebuildReceipt?.ok || postRebuildSyncing || added.length === 0) return [];
    const targetDisk =
      disks.find((d) => d.physicalIndex === activeScanForSelectedDisk?.diskNumber) ??
      refreshedDiskAfterRebuild ??
      null;
    return reconcileRebuiltPartitionsAfterRefresh(added, targetDisk);
  }, [
    rebuildReceipt,
    postRebuildSyncing,
    refreshedDiskAfterRebuild,
    disks,
    activeScanForSelectedDisk,
  ]);

  if (!isWindows) {
    return (
      <section className="rs-card flex flex-col items-center gap-2.5 p-10 text-center">
        <HardDrive size={28} strokeWidth={1.5} className="text-muted" />
        <div className="text-sm font-medium text-fg">
          当前平台暂不支持无快照丢失分区搜索与写回
        </div>
        <p className="max-w-md text-xs text-muted">
          物理磁盘扇区级扫描与分区表安全重建仅在 Windows 上提供支持。您仍可在「数据恢复」视图中使用离线磁盘镜像进行只读文件恢复。
        </p>
      </section>
    );
  }

  const renderCandidateCard = (
    c: PartitionCandidate,
    options: { isConflictGroup?: boolean; isNested?: boolean } = {},
  ) => {
    const isTier0 = isTier0BackupGptCandidate(c);
    const isProtected = c.writebackEligibility.status === 'protected_boundary_only';
    const isReadOnlyExport = c.writebackEligibility.status === 'read_only_export_only';
    const confMeta = formatCandidateConfidenceMeta(c.confidence);
    const checked = selectedIds.includes(c.id);
    const blockReason = activeScanForSelectedDisk
      ? getCandidateSelectionBlockReason(
          c,
          selectedIds,
          activeScanForSelectedDisk.candidates,
          boundary.canWriteback,
        )
      : '请先扫描';
    const selectDisabled = !checked && (Boolean(blockReason) || rebuilding);
    const browseAllowed = canBrowseCandidate(c) && !fingerprintInvalidatedReason;
    const endOffset = c.startingOffset + c.partitionLength;

    const borderClass = isProtected
      ? 'border-amber-500/50 bg-amber-500/10'
      : isTier0
        ? 'border-accent/60 bg-accent/5'
        : checked
          ? 'border-accent bg-accent/5'
          : 'border-line bg-card';

    return (
      <div
        key={c.id}
        className={`flex flex-col gap-2 rounded-card border p-3 text-xs ${borderClass}`}
      >
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div className="flex min-w-0 flex-1 items-start gap-2.5">
            {isProtected ? (
              <Lock size={15} className="mt-0.5 shrink-0 text-warn" aria-label="受保护边界" />
            ) : options.isConflictGroup ? (
              <input
                type="radio"
                className="mt-1 accent-[var(--rs-accent)]"
                name={`conflict-group-${c.conflictGroupId}`}
                checked={checked}
                disabled={selectDisabled}
                aria-label={`单选候选 ${c.id}`}
                onClick={() => {
                  if (checked) handleToggleCandidate(c.id);
                }}
                onChange={() => {
                  if (!checked) handleToggleCandidate(c.id);
                }}
              />
            ) : (
              <input
                type="checkbox"
                className="rs-check mt-0.5"
                checked={checked}
                disabled={selectDisabled}
                aria-label={`勾选候选 ${c.id}`}
                title={!checked && blockReason ? blockReason : undefined}
                onChange={() => handleToggleCandidate(c.id)}
              />
            )}

            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-1.5">
                {isTier0 && (
                  <span className="rs-pill inline-flex items-center gap-1 bg-accent/20 font-medium text-accent">
                    <Sparkles size={11} />
                    Tier 0 · 盘尾 Backup GPT
                  </span>
                )}
                <span className="font-semibold text-fg">
                  {formatCandidateFsLabel(c.fsKind)}
                </span>
                {(c.volumeLabel || c.backupGptMeta?.name) && (
                  <span className="rounded bg-hover px-1.5 py-0.5 text-[11px] text-fg">
                    {c.volumeLabel || c.backupGptMeta?.name}
                  </span>
                )}
                <span className={`rs-pill ${confMeta.badgeClass}`}>
                  {confMeta.label}
                </span>
                {options.isNested && (
                  <span className="rs-pill bg-hover text-muted">
                    疑似 .vhdx / .img / .iso
                  </span>
                )}
                {isProtected && (
                  <span className="rs-pill bg-warn/20 text-warn">BitLocker 受保护防重叠区块</span>
                )}
                {isReadOnlyExport && (
                  <span className="rs-pill bg-warn/15 text-warn">禁写回 · 仅限只读导出</span>
                )}
              </div>

              <div className="mt-1 flex flex-wrap gap-x-4 gap-y-0.5 font-mono text-[11px] text-muted">
                <span>起始：0x{c.startingOffset.toString(16).toUpperCase()}</span>
                <span>结束：0x{endOffset.toString(16).toUpperCase()}</span>
                <span className="text-fg">大小：{formatBytes(c.partitionLength)}</span>
              </div>
            </div>
          </div>

          <div className="flex shrink-0 items-center gap-2">
            {isProtected ? (
              <span className="text-[11px] text-warn">禁预览 · 禁勾选</span>
            ) : browseAllowed ? (
              <button
                type="button"
                className={isReadOnlyExport ? 'rs-btn rs-btn-primary rs-btn-sm' : 'rs-btn rs-btn-sm'}
                disabled={scanning || rebuilding}
                onClick={() => setBrowsingCandidate(c)}
              >
                <FolderSearch size={12} />
                {isReadOnlyExport ? '预览并应急导出文件' : '浏览文件'}
              </button>
            ) : (
              <span className="text-[11px] text-muted">元数据表项（无目录浏览）</span>
            )}
          </div>
        </div>

        {c.writebackEligibility.status !== 'eligible' && (
          <div className="rounded-ctl border border-warn/30 bg-warn/10 px-2.5 py-1.5 text-[11px] text-warn">
            {isProtected ? '受保护原因：' : '禁写回原因：'}
            {c.writebackEligibility.reason}
          </div>
        )}

        {!checked &&
          blockReason &&
          c.writebackEligibility.status === 'eligible' &&
          boundary.canWriteback && (
            <div className="text-[11px] text-muted">当前不可同时勾选：{blockReason}</div>
          )}

        {c.warnings.length > 0 && (
          <ul className="list-disc space-y-0.5 pl-5 text-[11px] text-warn">
            {c.warnings.map((w, idx) => (
              <li key={idx}>{w}</li>
            ))}
          </ul>
        )}
      </div>
    );
  };

  const scanPercent =
    scanProgress && scanProgress.totalBytes > 0
      ? Math.min(100, Math.round((scanProgress.bytesScanned / scanProgress.totalBytes) * 100))
      : 0;

  const activeStageIdx = rebuildProgress ? getRebuildStageIndex(rebuildProgress.stage) : -1;
  const requiredConfirmToken = activeScanForSelectedDisk
    ? expectedRebuildConfirmToken(activeScanForSelectedDisk.diskNumber)
    : '';
  const confirmMatches =
    Boolean(requiredConfirmToken) &&
    confirmText.trim().toUpperCase() === requiredConfirmToken;

  const canOpenWizard =
    boundary.canWriteback &&
    Boolean(activeScanForSelectedDisk) &&
    !fingerprintInvalidatedReason &&
    selectedCandidates.length >= 1 &&
    overlapCheck.ok;

  const refreshedDiskForActions =
    disks.find((d) => d.physicalIndex === activeScanForSelectedDisk?.diskNumber) ??
    refreshedDiskAfterRebuild ??
    null;

  return (
    <div className="flex flex-col gap-4">
      {/* 1. Scan control section */}
      <section className="rs-card flex flex-col gap-3.5 p-4" aria-label="无快照丢失分区搜索控制区">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <h2 className="flex items-center gap-2 text-sm font-semibold text-fg">
              <Search size={16} className="text-accent" />
              无快照丢失分区搜索与安全重建
            </h2>
            <p className="mt-1 text-xs text-muted">
              通过短租约只读句柄扫描未分配空间与盘尾 Backup GPT，支持按需单层预览文件、异盘应急导出及崩溃安全分区表写回。
            </p>
          </div>
          <button
            type="button"
            className="rs-btn rs-btn-sm"
            disabled={anyBusy}
            onClick={() => void onRefreshDisksAndReturn()}
          >
            <RefreshCw size={12} />
            刷新磁盘列表
          </button>
        </div>

        <div className="grid grid-cols-1 gap-3 md:grid-cols-[1fr_auto]">
          <label className="flex flex-col gap-1 text-xs">
            <span className="text-muted">目标物理磁盘</span>
            <select
              className="rs-input font-mono text-xs"
              disabled={anyBusy || disks.length === 0}
              value={selectedDiskNumber ?? ''}
              onChange={(e) => {
                const num = Number(e.target.value);
                if (Number.isNaN(num) || num === selectedDiskNumber) return;
                setSelectedDiskNumber(num);
                resetScanAndWizardState();
              }}
            >
              {disks.length === 0 ? (
                <option value="">暂未检测到物理磁盘（请刷新）</option>
              ) : (
                disks.map((d) => (
                  <option key={d.id} value={d.physicalIndex}>
                    PhysicalDrive{d.physicalIndex} · {d.model} · {formatBytes(d.capacityBytes)} ·{' '}
                    {d.partitionLayout?.tableStyle ?? '未知'}
                    {d.driveLetters.length > 0 ? ` (${d.driveLetters.join(', ')})` : ' (无盘符/RAW)'}
                  </option>
                ))
              )}
            </select>
          </label>

          <div className="flex flex-col gap-1 text-xs">
            <span className="text-muted">扫描模式</span>
            <Segmented
              label="丢失分区扫描模式"
              value={searchMode}
              disabled={anyBusy}
              options={[
                { value: 'quick', label: '快速扫描 (Quick)' },
                { value: 'deep', label: '深度全扫 (Deep)' },
              ]}
              onChange={setSearchMode}
            />
          </div>
        </div>

        {/* Mode boundary banner */}
        {selectedDiskNumber !== null && (
          <div
            className={`flex items-start gap-2.5 rounded-card border px-3.5 py-2.5 text-xs ${
              boundary.canWriteback
                ? 'border-success/40 bg-success/10 text-fg'
                : 'border-danger/50 bg-danger/10 text-fg'
            }`}
          >
            {boundary.canWriteback ? (
              <ShieldCheck size={16} className="mt-0.5 shrink-0 text-success" />
            ) : (
              <ShieldAlert size={16} className="mt-0.5 shrink-0 text-danger" />
            )}
            <div className="min-w-0 flex-1">
              <div className="font-semibold">
                {boundary.canWriteback
                  ? `PhysicalDrive${selectedDiskNumber} · 非系统数据盘`
                  : `PhysicalDrive${selectedDiskNumber} · 仅限只读预览与异盘导出，禁止直接写回分区表`}
              </div>
              <div className="mt-0.5 text-[11px] text-muted">
                {boundary.summary}
                {!boundary.canWriteback && boundary.blockReasons.length > 0 && (
                  <span>（原因：{boundary.blockReasons.join('、')}）</span>
                )}
              </div>
            </div>
          </div>
        )}

        <Notice tone="info" title="扫描模式说明">
          快速模式会跳过已命中高置信度区间以提速；若曾重分区导致“旧大残影”遮住新分区，请切换深度扫描。
        </Notice>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            className="rs-btn rs-btn-primary"
            disabled={selectedDiskNumber === null || anyBusy}
            onClick={() => void handleStartScan()}
          >
            {scanning ? (
              <LoaderCircle size={14} className="animate-spin" />
            ) : (
              <Search size={14} />
            )}
            {scanning ? '正在只读扫描…' : '开始只读扫描'}
          </button>

          {scanning && (
            <button
              type="button"
              className="rs-btn"
              disabled={cancellingScan}
              onClick={() => void handleCancelScan()}
            >
              <Square size={12} />
              {cancellingScan ? '正在取消…' : '取消扫描'}
            </button>
          )}
        </div>

        {(scanning || scanProgress) && (
          <div className="rounded-card border border-line bg-hover/30 p-3 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 font-medium text-fg">
                {scanning && <LoaderCircle size={13} className="animate-spin text-accent" />}
                <span>
                  {scanProgress
                    ? formatPartSearchStageLabel(scanProgress.stage)
                    : '正在等待只读提权助手响应…'}
                </span>
              </div>
              <div className="flex items-center gap-3 font-mono text-[11px] text-muted">
                <span>已发现 {scanProgress?.candidatesFound ?? 0} 项</span>
                <span className="text-fg">{scanPercent}%</span>
              </div>
            </div>
            <div className="mt-2 h-2 overflow-hidden rounded-full bg-hover">
              <div
                className="h-full bg-accent transition-all duration-200"
                style={{ width: `${Math.max(scanning ? 3 : 0, scanPercent)}%` }}
              />
            </div>
            {scanProgress && (
              <div className="mt-1 font-mono text-[11px] text-muted">
                {formatBytes(scanProgress.bytesScanned)} / {formatBytes(scanProgress.totalBytes)}
              </div>
            )}
          </div>
        )}

        {scanError && (
          <Notice tone="danger" title="扫描未完成">
            {scanError}
          </Notice>
        )}

        {fingerprintInvalidatedReason && (
          <Notice tone="danger" title="检测到磁盘分区状态已变化，旧扫描结果已失效">
            <div className="flex flex-col gap-2">
              <p>旧候选列表已被自动清空，请重新扫描获取最新实盘分区状态与 5 元组指纹。</p>
              <p className="font-mono text-[11px]">{fingerprintInvalidatedReason}</p>
              <div>
                <button
                  type="button"
                  className="rs-btn rs-btn-primary rs-btn-sm"
                  disabled={anyBusy}
                  onClick={() => void handleStartScan()}
                >
                  <RefreshCw size={12} />
                  立即重新扫描
                </button>
              </div>
            </div>
          </Notice>
        )}
      </section>

      {/* 2. Candidate list & conflict/nesting governance */}
      {activeScanForSelectedDisk && !fingerprintInvalidatedReason && (
        <section className="rs-card flex flex-col gap-3.5 p-4" aria-label="候选分区列表">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-sm font-semibold text-fg">
                候选分区结果（共 {activeScanForSelectedDisk.candidates.length} 项）
              </h3>
              <span className="rs-pill bg-hover font-mono text-muted">
                {activeScanForSelectedDisk.mode === 'deep' ? '深度全扫' : '快速扫描'}
              </span>
              <span className="rs-pill bg-hover font-mono text-muted">
                {activeScanForSelectedDisk.fingerprint.partitionStyle} ·{' '}
                {activeScanForSelectedDisk.logicalSectorSize}B
              </span>
              {activeScanForSelectedDisk.cancelled && (
                <span className="rs-pill bg-warn/15 text-warn">扫描已中途取消（部分结果）</span>
              )}
            </div>
            {selectedIds.length > 0 && (
              <button
                type="button"
                className="rs-btn rs-btn-ghost rs-btn-sm"
                disabled={rebuilding}
                onClick={() => setSelectedIds([])}
              >
                清空已选（{selectedIds.length}）
              </button>
            )}
          </div>

          {(activeScanForSelectedDisk.ldmDetected || activeScanForSelectedDisk.isLdmDynamic) && (
            <Notice tone="danger" title="检测到动态磁盘（LDM / 盘尾 PRIVHEAD），严禁写回分区表">
              已强制锁定为只读预览与异盘导出模式。请使用「浏览文件 → 应急只读导出」抢救数据，切勿尝试覆写分区表。
            </Notice>
          )}

          {(activeScanForSelectedDisk.storageSpacesDetected ||
            activeScanForSelectedDisk.isStorageSpaces) && (
            <Notice tone="danger" title="检测到 Windows Storage Spaces 存储空间，严禁写回分区表">
              该磁盘包含虚拟存储池元数据，已锁定为只读模式，禁止写回。
            </Notice>
          )}

          {activeScanForSelectedDisk.tier0BackupGptHit && (
            <Notice tone="success" title="优先命中 Tier 0 · 盘尾完好 Backup GPT 方案">
              已通过盘尾 GPT 校验与引导扇区复核，建议优先核对下方高亮的 Tier 0 原生表项，保留原始 GUID 与分区名称。
            </Notice>
          )}

          {activeScanForSelectedDisk.skippedHitRanges &&
            activeScanForSelectedDisk.mode === 'quick' && (
              <Notice tone="warn" title="快速模式已跳过高置信度命中区间">
                若您曾重新分区且未看到较新的小分区，请切换至「深度全扫 (Deep)」重新扫描。
              </Notice>
            )}

          {activeScanForSelectedDisk.warnings.length > 0 && (
            <Notice tone="warn" title="扫描引擎全局提示">
              <ul className="list-disc space-y-0.5 pl-4 text-[11px]">
                {activeScanForSelectedDisk.warnings.map((w, i) => (
                  <li key={i}>{w}</li>
                ))}
              </ul>
            </Notice>
          )}

          {activeScanForSelectedDisk.candidates.length === 0 ? (
            <div className="rounded-card border border-line py-10 text-center text-xs text-muted">
              未在未分配空间中检测到有效分区引导特征。
              {activeScanForSelectedDisk.mode === 'quick' && ' 建议切换为「深度全扫」重试。'}
            </div>
          ) : (
            <div className="flex flex-col gap-3">
              {/* Tier 0 standalone candidates first */}
              {grouped.tier0Candidates.length > 0 && (
                <div className="flex flex-col gap-2">
                  <div className="flex items-center gap-1.5 text-xs font-semibold text-accent">
                    <Sparkles size={13} />
                    Tier 0 · 盘尾完好 Backup GPT 候选（优先推荐）
                  </div>
                  {grouped.tier0Candidates.map((c) => renderCandidateCard(c))}
                </div>
              )}

              {/* Mutually exclusive conflict groups */}
              {grouped.conflictGroups.map((group) => (
                <div
                  key={`conflict-${group.groupId}`}
                  className="flex flex-col gap-2 rounded-card border border-warn/60 bg-warn/5 p-3"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div className="flex items-center gap-1.5 font-semibold text-warn">
                      <TriangleAlert size={14} />
                      互斥冲突组 #{group.groupId}：以下候选区间重叠，请先打开目录树核对真实文件后再择一勾选
                    </div>
                    <button
                      type="button"
                      className="rs-btn rs-btn-ghost rs-btn-sm"
                      disabled={rebuilding}
                      onClick={() => handleClearGroup(group.groupId)}
                    >
                      本组全不选
                    </button>
                  </div>
                  <div className="flex flex-col gap-2">
                    {group.candidates.map((c) =>
                      renderCandidateCard(c, { isConflictGroup: true }),
                    )}
                  </div>
                </div>
              ))}

              {/* Normal standalone candidates */}
              {grouped.standaloneCandidates.length > 0 && (
                <div className="flex flex-col gap-2">
                  {grouped.tier0Candidates.length > 0 && (
                    <div className="text-xs font-medium text-muted">常规文件系统扫描候选</div>
                  )}
                  {grouped.standaloneCandidates.map((c) => renderCandidateCard(c))}
                </div>
              )}

              {/* Collapsed suspected nested images */}
              {grouped.nestedCandidates.length > 0 && (
                <div className="rounded-card border border-line bg-hover/20">
                  <button
                    type="button"
                    className="flex w-full items-center justify-between px-3.5 py-2.5 text-xs text-muted hover:text-fg"
                    aria-expanded={nestedExpanded}
                    onClick={() => setNestedExpanded((v) => !v)}
                  >
                    <span>
                      疑似嵌套镜像候选（.vhdx / .img / .iso，共 {grouped.nestedCandidates.length}{' '}
                      项，默认折叠，严禁与父候选同时勾选）
                    </span>
                    {nestedExpanded ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
                  </button>
                  {nestedExpanded && (
                    <div className="flex flex-col gap-2 border-t border-line p-3">
                      {grouped.nestedCandidates.map((c) =>
                        renderCandidateCard(c, { isNested: true }),
                      )}
                    </div>
                  )}
                </div>
              )}
            </div>
          )}

          {/* Action bar to open RebuildPartitionTable wizard */}
          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line pt-3 text-xs">
            <div className="text-muted">
              {!boundary.canWriteback ? (
                <span className="text-danger">只读/受限模式：写回分区表已禁用</span>
              ) : selectedCandidates.length === 0 ? (
                '勾选至少 1 个无冲突且 Eligible 的候选分区后可启动写回向导'
              ) : !overlapCheck.ok ? (
                <span className="text-danger">{overlapCheck.error}</span>
              ) : (
                <span>
                  已选 <strong className="text-fg">{selectedCandidates.length}</strong>{' '}
                  个无冲突候选，可执行崩溃安全写回
                </span>
              )}
            </div>
            <button
              type="button"
              className="rs-btn rs-btn-primary"
              disabled={!canOpenWizard || anyBusy}
              onClick={() => {
                setWizardOpen(true);
                setRebuildError(null);
              }}
            >
              <Play size={14} />
              写回分区表
            </button>
          </div>
        </section>
      )}

      {/* 5. RebuildPartitionTable wizard */}
      {wizardOpen && activeScanForSelectedDisk && rebuildModeState && !fingerprintInvalidatedReason && (
        <section className="rs-card flex flex-col gap-3.5 p-4" aria-label="安全写回分区表向导">
          <div className="flex items-start justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-fg">
                安全写回分区表向导（RebuildPartitionTable）
              </h3>
              <p className="mt-0.5 text-xs text-muted">{rebuildModeState.reason}</p>
            </div>
            <button
              type="button"
              className="rs-btn rs-btn-ghost rs-btn-sm px-1.5"
              disabled={rebuilding || preflighting}
              aria-label="收起写回向导"
              onClick={() => setWizardOpen(false)}
            >
              <X size={14} />
            </button>
          </div>

          {rebuildModeState.mode === 'state_b' && (
            <Notice tone="info" title="态 B 存活分区保护">
              将逐字节保留全部现存存活分区的原 GUID / 盘符，仅在空槽写入选中分区（目标样式已锁定为{' '}
              <code className="font-mono">{rebuildModeState.lockedStyle}</code>）。
            </Notice>
          )}

          <div className="flex flex-col gap-1 text-xs">
            <span className="text-muted">目标分区表样式</span>
            <div className="flex flex-wrap items-center gap-3">
              <Segmented
                label="目标分区表样式"
                value={targetStyle}
                disabled={rebuilding || preflighting || rebuildModeState.mode === 'state_b'}
                options={[
                  { value: 'GPT', label: 'GPT（默认推荐）' },
                  { value: 'MBR', label: 'MBR（兼容性）' },
                ]}
                onChange={(next) => {
                  if (next === 'MBR' && !mbrEligibility.allowed) {
                    onNotify({
                      type: 'warning',
                      message: mbrEligibility.reason ?? '当前条件不支持切换 MBR',
                    });
                    return;
                  }
                  setTargetStyle(next);
                  setPreflightReport(null);
                  setPreflightDraft(null);
                }}
              />
              {!mbrEligibility.allowed && mbrEligibility.reason && (
                <span className="text-[11px] text-muted">MBR 不可用：{mbrEligibility.reason}</span>
              )}
            </div>
          </div>

          <label className="flex flex-col gap-1 text-xs">
            <span className="text-muted">
              跨盘整盘快照备份路径（必须为 <code>{DISKOPS_SNAPSHOT_EXT}</code>，禁止保存到源盘）
            </span>
            <div className="flex gap-2">
              <input
                type="text"
                className="rs-input min-w-0 flex-1 font-mono text-xs"
                placeholder="例如：E:\RepoSlimBackup\disk2-rebuild.rslim-diskbak"
                disabled={rebuilding || preflighting}
                value={backupPath}
                onChange={(e) => {
                  setBackupPath(e.target.value);
                  setPreflightReport(null);
                  setPreflightDraft(null);
                }}
              />
              <button
                type="button"
                className="rs-btn shrink-0"
                disabled={rebuilding || preflighting}
                onClick={() => void handlePickBackupDir()}
              >
                <FolderOpen size={13} />
                选择跨盘目录
              </button>
            </div>
            {backupPath && !backupCheck.valid && (
              <span className="text-[11px] text-danger">{backupCheck.reason}</span>
            )}
            {backupSameDiskCheck.sameDisk && (
              <span className="text-[11px] text-danger">
                快照盘符 {backupSameDiskCheck.matchedDrive} 位于目标物理盘上，请选择其他物理盘！
              </span>
            )}
          </label>

          <label className="flex cursor-pointer items-center gap-2 text-xs text-muted">
            <input
              type="checkbox"
              disabled={rebuilding || preflighting}
              checked={requireVirtualDiskOnly}
              onChange={(e) => setRequireVirtualDiskOnly(e.target.checked)}
            />
            仅允许虚拟盘（VHD/VHDX）执行
          </label>

          {rebuildError && (
            <Notice tone="danger" title="写前预检 / 执行提示">
              {rebuildError}
            </Notice>
          )}

          {preflightReport && (
            <div className="rounded-card border border-line bg-hover/30 p-3 text-xs">
              <div className="flex flex-wrap items-center gap-2 font-medium text-fg">
                <span>预检摘要</span>
                <span className={`rs-pill ${formatRiskLevelMeta(preflightReport.riskLevel).badgeClass}`}>
                  {formatRiskLevelMeta(preflightReport.riskLevel).label}
                </span>
                <span
                  className={`rs-pill ${formatBitLockerStatusMeta(preflightReport.bitlockerStatus).badgeClass}`}
                >
                  BitLocker：{formatBitLockerStatusMeta(preflightReport.bitlockerStatus).label}
                </span>
                <span className="font-mono text-[11px] text-muted">
                  SHA256: {preflightReport.planSha256.slice(0, 16)}…
                </span>
              </div>
              {preflightReport.warnings.length > 0 && (
                <ul className="mt-2 list-disc space-y-0.5 pl-4 text-[11px] text-warn">
                  {preflightReport.warnings.map((w) => (
                    <li key={w.code}>
                      <strong>{w.title}</strong>：{w.detail}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}

          {/* 7-stage progress stepper */}
          {(rebuilding || rebuildProgress) && (
            <div className="flex flex-col gap-2">
              <div className="grid grid-cols-1 gap-1.5 rounded-card border border-line bg-hover/25 p-3 text-[11px] sm:grid-cols-2 lg:grid-cols-4">
                {REBUILD_SEVEN_STAGES.map((st, idx) => {
                  const done = rebuildReceipt?.ok || (activeStageIdx > idx && activeStageIdx >= 0);
                  const current = !rebuildReceipt?.ok && activeStageIdx === idx;
                  return (
                    <div
                      key={st.key}
                      className={`rounded-ctl border px-2 py-1.5 ${
                        done
                          ? 'border-success/40 bg-success/10 text-success'
                          : current
                            ? 'border-accent/60 bg-accent/10 font-medium text-accent'
                            : 'border-line bg-card text-muted'
                      }`}
                    >
                      {idx + 1}. {st.label}
                    </div>
                  );
                })}
              </div>
              <DiskOpsProgressCard
                progress={rebuildProgress}
                running={rebuilding}
                label="RebuildPartitionTable 7 阶段写回进度"
              />
            </div>
          )}

          <div className="flex items-center justify-end gap-2">
            <button
              type="button"
              className="rs-btn rs-btn-primary"
              disabled={
                preflighting ||
                rebuilding ||
                !backupCheck.valid ||
                backupSameDiskCheck.sameDisk ||
                !canOpenWizard
              }
              onClick={() => void handleRunPreflight()}
            >
              {preflighting ? (
                <LoaderCircle size={14} className="animate-spin" />
              ) : (
                <ShieldCheck size={14} />
              )}
              {preflighting ? '正在执行写前预检…' : '执行写前预检'}
            </button>
          </div>
        </section>
      )}

      {/* Post-rebuild receipt & async drive letter reconciliation */}
      {rebuildReceipt && (
        <div className="flex flex-col gap-3">
          <DiskOpsReceiptCard
            receipt={rebuildReceipt}
            onRefreshDisks={() => {
              if (activeScanForSelectedDisk) {
                void syncPostRebuildDiskState(activeScanForSelectedDisk.diskNumber);
              } else {
                void onRefreshDisksAndReturn();
              }
            }}
          />

          {rebuildReceipt.ok && rebuildReceipt.rebuildResult && (
            <section className="rs-card flex flex-col gap-3 p-4 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-sm font-semibold text-fg">
                  新找回分区挂载态核验与盘符收口
                </h3>
                <button
                  type="button"
                  className="rs-btn rs-btn-sm"
                  disabled={postRebuildSyncing}
                  onClick={() => {
                    if (activeScanForSelectedDisk) {
                      void syncPostRebuildDiskState(activeScanForSelectedDisk.diskNumber);
                    }
                  }}
                >
                  <RefreshCw size={12} className={postRebuildSyncing ? 'animate-spin' : ''} />
                  重新刷新盘符状态
                </button>
              </div>

              {postRebuildSyncing ? (
                <div className="flex items-center gap-2 py-2 text-muted">
                  <LoaderCircle size={14} className="animate-spin" />
                  正在等待 Windows MountMgr 自动挂载并刷新实盘最新卷挂载态（防误判缓冲）…
                </div>
              ) : reconciledAddedPartitions.length > 0 ? (
                <div className="flex flex-col gap-2">
                  {reconciledAddedPartitions.map((item) => {
                    const ap = item.status;
                    const canOneClickAssign =
                      item.stillNeedsDriveLetter &&
                      Boolean(refreshedDiskForActions) &&
                      Boolean(item.livePartition) &&
                      Boolean(refreshedDiskForActions?.partitionLayout?.hardwareFingerprint);
                    return (
                      <div
                        key={`${ap.partitionNumber}-${ap.startingOffset}`}
                        className="flex flex-wrap items-center justify-between gap-2 rounded-card border border-line bg-hover/25 px-3 py-2"
                      >
                        <div className="font-mono text-[11px] text-fg">
                          分区 #{ap.partitionNumber} · 0x
                          {ap.startingOffset.toString(16).toUpperCase()} ·{' '}
                          {formatBytes(ap.partitionLength)} · {ap.fsHint}
                        </div>
                        <div className="flex items-center gap-2">
                          {item.effectiveDriveLetter ? (
                            <span className="rs-pill bg-success/15 text-success">
                              已自动挂载：{item.effectiveDriveLetter}
                            </span>
                          ) : (
                            <>
                              <span className="rs-pill bg-warn/15 text-warn">仍无盘符</span>
                              <button
                                type="button"
                                className="rs-btn rs-btn-primary rs-btn-sm"
                                disabled={!canOneClickAssign}
                                title={
                                  canOneClickAssign
                                    ? '唤起 ChangeDriveLetter 面板绑定盘符'
                                    : '需管理员权限刷新完整分区布局与 5 元组指纹后方可一键分配盘符'
                                }
                                onClick={() => {
                                  if (refreshedDiskForActions && item.livePartition) {
                                    onOpenChangeDriveLetter(
                                      refreshedDiskForActions,
                                      item.livePartition,
                                    );
                                  }
                                }}
                              >
                                一键分配盘符
                              </button>
                            </>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              ) : null}

              <Notice tone="info" title="可逆兜底提示">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span>若恢复错误，可前往快照面板一键撤销本次重建。</span>
                  <button
                    type="button"
                    className="rs-btn rs-btn-sm"
                    onClick={onOpenRecoveryPanel}
                  >
                    <RotateCcw size={12} />
                    前往快照面板
                  </button>
                </div>
              </Notice>
            </section>
          )}
        </div>
      )}

      {/* Strong confirmation modal */}
      {confirmModalOpen && activeScanForSelectedDisk && preflightReport && (
        <div
          className="fixed inset-0 z-50 grid place-items-center bg-black/45 p-4"
          role="dialog"
          aria-modal="true"
          aria-label="确认写回分区表"
        >
          <div className="rs-card flex w-full max-w-lg flex-col gap-3.5 p-5 text-xs">
            <div className="flex items-start justify-between gap-2">
              <div className="flex items-center gap-2 text-base font-semibold text-danger">
                <ShieldAlert size={18} />
                强确认：即将写回分区表
              </div>
              <button
                type="button"
                className="rs-btn rs-btn-ghost rs-btn-sm px-1.5"
                onClick={() => setConfirmModalOpen(false)}
              >
                <X size={15} />
              </button>
            </div>

            <div className="rounded-card border border-line bg-hover/30 p-3 space-y-1">
              <div>
                目标物理盘：
                <strong className="font-mono text-fg">
                  PhysicalDrive{activeScanForSelectedDisk.diskNumber}
                </strong>
              </div>
              <div>
                目标样式 / 分区数：
                <strong className="font-mono text-fg">
                  {targetStyle} · 新增 {selectedCandidates.length} 个分区
                </strong>
              </div>
              <div>
                模式：
                <span className="text-fg">
                  {rebuildModeState?.mode === 'state_b'
                    ? '态 B（保留全部现存存活分区原 GUID / 盘符）'
                    : '态 A（RAW / 空表重建）'}
                </span>
              </div>
              <div className="break-all font-mono text-[11px] text-muted">
                快照路径：{backupPath}
              </div>
              <div className="font-mono text-[11px] text-muted">
                planSha256：{preflightReport.planSha256.slice(0, 24)}…
              </div>
            </div>

            <label className="flex flex-col gap-1">
              <span className="text-muted">
                请手动输入确认词{' '}
                <code className="rounded bg-danger/10 px-1 py-0.5 font-mono font-semibold text-danger">
                  {requiredConfirmToken}
                </code>{' '}
                以执行写回：
              </span>
              <input
                type="text"
                className="rs-input font-mono text-xs"
                placeholder={requiredConfirmToken}
                value={confirmText}
                onChange={(e) => setConfirmText(e.target.value)}
              />
            </label>

            <div className="flex items-center justify-end gap-2 border-t border-line pt-3">
              <button
                type="button"
                className="rs-btn"
                onClick={() => setConfirmModalOpen(false)}
              >
                取消
              </button>
              <button
                type="button"
                className="rs-btn rs-btn-danger"
                disabled={!confirmMatches}
                onClick={() => void handleConfirmExecuteRebuild()}
              >
                <Play size={13} />
                确认写回分区表
              </button>
            </div>
          </div>
        </div>
      )}

      {/* On-demand directory browser & emergency export modal */}
      <LostPartitionBrowserModal
        open={browsingCandidate !== null}
        diskNumber={activeScanForSelectedDisk?.diskNumber ?? selectedDiskNumber ?? 0}
        sourceDisk={selectedDisk}
        candidate={browsingCandidate}
        onClose={() => setBrowsingCandidate(null)}
        onFingerprintInvalidated={handleFingerprintInvalidated}
        onBusyChange={setBrowserBusy}
        onNotify={onNotify}
      />
    </div>
  );
}
