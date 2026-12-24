import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { UnlistenFn } from '@tauri-apps/api/event';
import {
  ArrowRight,
  FolderOpen,
  HardDrive,
  LoaderCircle,
  Lock,
  RotateCcw,
  Shield,
  ShieldAlert,
  TriangleAlert,
  X,
} from 'lucide-react';
import {
  getMigrationTargetHealthWarning,
  scanDiskSmartHealth,
  type DiskSmartReport,
} from '../lib/diskSmart';
import { formatBytes, formatTimestamp, stripExtendedPrefix, toErrorMessage } from '../lib/format';
import {
  inspectHeavyStoragePath,
  type HeavyStorageAdvice,
} from '../lib/heavyStorage';
import {
  buildDefaultRootForDrive,
  calcRequiredMigrationBytes,
  evaluateRiskConfirmationGate,
  extractDriveLetter,
  getMigrationPhaseLabel,
  isAtomicCriticalPhase,
  isBareDriveRoot,
  loadLastMigrationTargetDir,
  normalizeDriveLetter,
  normalizeWinPath,
  resolveInitialMigrationTarget,
  resolveTargetPath,
  saveLastMigrationTargetDir,
} from '../lib/migrator';
import {
  cancelActiveMigration,
  checkMigrationLocks,
  closeMigrationLocks,
  inspectCustomMigrationTarget,
  isUserCancelledUacError,
  listMigrationDrives,
  onMigrationProgress,
  onWindowCloseRequested,
  pickDirectory,
  resolveExistingDir,
  restoreMigratedRecord,
  runDirectoryMigration,
} from '../lib/tauri';
import type {
  DriveInfo,
  LockingProcess,
  MigrationCandidate,
  MigrationHealthEntry,
  MigrationProgress,
} from '../types/contract';
import { Checkbox } from './Checkbox';
import type { ToastInput } from './DynamicIslandToast';
import { HeavyStorageGuideModal } from './HeavyStorageGuideModal';
import { Notice } from './Notice';

export type MigrationFlowTarget =
  | { mode: 'migrate'; candidate: MigrationCandidate }
  | { mode: 'restore'; entry: MigrationHealthEntry };

type Step = 'target' | 'locks' | 'progress';

type Props = {
  target: MigrationFlowTarget;
  defaultMigrationRoot: string;
  onClose: () => void;
  onSuccess: (message: string) => void;
  onOpenDiskSmart?: () => void;
  onNotify?: (input: ToastInput) => void;
  onUacCancelled?: () => void;
};

function isAdminProtectedPath(path: string): boolean {
  const normalized = stripExtendedPrefix(path).replace(/\//g, '\\').toLowerCase();
  return /^[a-z]:\\(program files( \(x86\))?|programdata)(\\|$)/i.test(normalized);
}

export function MigrationFlowModal({
  target,
  defaultMigrationRoot,
  onClose,
  onSuccess,
  onOpenDiskSmart,
  onNotify,
  onUacCancelled,
}: Props) {
  const isMigrate = target.mode === 'migrate';
  const sourcePath = isMigrate ? target.candidate.sourcePath : target.entry.record.sourcePath;
  const lockCheckPath = isMigrate ? target.candidate.sourcePath : target.entry.record.targetPath;
  const appName = isMigrate ? target.candidate.name : target.entry.record.appName;
  const sourceDrive = extractDriveLetter(sourcePath);

  const [step, setStep] = useState<Step>('target');
  const [effectiveCandidate, setEffectiveCandidate] = useState<MigrationCandidate | null>(
    isMigrate ? target.candidate : null,
  );
  const [inspectingSource, setInspectingSource] = useState(false);
  const [riskAcknowledged, setRiskAcknowledged] = useState(false);

  // Step 1: Drive & Target root selection
  const [drives, setDrives] = useState<DriveInfo[]>([]);
  const [drivesLoading, setDrivesLoading] = useState(isMigrate);
  const [drivesError, setDrivesError] = useState<string | null>(null);
  const [selectedDriveLetter, setSelectedDriveLetter] = useState<string>('');
  const [targetRoot, setTargetRoot] = useState<string>('');
  const [smartReport, setSmartReport] = useState<DiskSmartReport | null>(null);
  const [heavyAdvice, setHeavyAdvice] = useState<HeavyStorageAdvice | null>(null);
  const [showHeavyGuide, setShowHeavyGuide] = useState(false);

  // Step 2: Locking processes
  const [checkingLocks, setCheckingLocks] = useState(false);
  const [locks, setLocks] = useState<LockingProcess[]>([]);
  const [lockError, setLockError] = useState<string | null>(null);
  const [closingPids, setClosingPids] = useState(false);
  const [gracefulAttempted, setGracefulAttempted] = useState(false);
  const [forceConfirmed, setForceConfirmed] = useState(false);

  // Step 3: Progress & execution
  const [running, setRunning] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const [progress, setProgress] = useState<MigrationProgress | null>(null);
  const [execError, setExecError] = useState<string | null>(null);

  const disposedRef = useRef(false);
  const unlistenRef = useRef<UnlistenFn | null>(null);
  const inFlightRef = useRef(false);
  const closingPidsRef = useRef(false);
  const cancellingRef = useRef(false);

  const cleanupProgressListener = useCallback(() => {
    const fn = unlistenRef.current;
    unlistenRef.current = null;
    if (fn) {
      try {
        fn();
      } catch {
        /* ignore unlisten error */
      }
    }
  }, []);

  useEffect(() => {
    disposedRef.current = false;
    return () => {
      disposedRef.current = true;
      cleanupProgressListener();
    };
  }, [cleanupProgressListener]);

  useEffect(() => {
    if (!isMigrate || step !== 'target') return;
    let alive = true;
    scanDiskSmartHealth()
      .then((report) => {
        if (alive && !disposedRef.current) {
          setSmartReport(report);
        }
      })
      .catch(() => {
        /* read-only disk health advisory is best-effort and never blocks migration */
      });
    inspectHeavyStoragePath(sourcePath)
      .then((res) => {
        if (alive && !disposedRef.current) {
          setHeavyAdvice(res);
        }
      })
      .catch(() => {
        /* read-only heavy storage advisory is best-effort and never blocks normal migration */
      });
    return () => {
      alive = false;
    };
  }, [isMigrate, step, sourcePath]);

  const targetDiskHealthWarning = useMemo(
    () => getMigrationTargetHealthWarning(smartReport, targetRoot || selectedDriveLetter),
    [smartReport, targetRoot, selectedDriveLetter],
  );

  const loadDrives = useCallback(async () => {
    if (!isMigrate) return;
    setDrivesLoading(true);
    setDrivesError(null);
    try {
      const list = await listMigrationDrives();
      if (disposedRef.current) return;
      setDrives(list);
      const initial = await resolveInitialMigrationTarget({
        drives: list,
        sourcePath,
        defaultMigrationRoot,
        rememberedTargetDir: loadLastMigrationTargetDir(),
        dirExists: async (candidateDir) => {
          const resolved = await resolveExistingDir(candidateDir);
          if (!resolved) return false;
          return (
            normalizeWinPath(resolved).toLowerCase() ===
            normalizeWinPath(candidateDir).toLowerCase()
          );
        },
      });
      if (disposedRef.current) return;
      setSelectedDriveLetter(
        initial.selectedDrive ? normalizeDriveLetter(initial.selectedDrive.driveLetter) : '',
      );
      setTargetRoot(initial.targetRoot);
    } catch (e) {
      if (!disposedRef.current) {
        setDrivesError(toErrorMessage(e));
      }
    } finally {
      if (!disposedRef.current) {
        setDrivesLoading(false);
      }
    }
  }, [isMigrate, sourcePath, defaultMigrationRoot]);

  useEffect(() => {
    void loadDrives();
  }, [loadDrives]);

  // Lazily measure real directory size & run deep non-following checks when opening from fast registry scan.
  useEffect(() => {
    if (!isMigrate || target.candidate.source === 'manual' || target.candidate.sizeBytes > 0) {
      return;
    }
    let alive = true;
    setInspectingSource(true);
    inspectCustomMigrationTarget(target.candidate.sourcePath)
      .then((inspected) => {
        if (!alive) return;
        setEffectiveCandidate((prev) => {
          const base = prev ?? target.candidate;
          const upgradedHardBlock =
            inspected.status === 'hardBlocked' ||
            inspected.status === 'uwpReadOnly' ||
            inspected.status === 'externalLink';
          const upgradedHighRisk =
            inspected.riskLevel === 'highRisk' && base.riskLevel !== 'highRisk';
          return {
            ...base,
            sizeBytes: inspected.sizeBytes,
            estimatedSizeBytes: Math.max(base.estimatedSizeBytes, inspected.sizeBytes),
            requiresAdmin: base.requiresAdmin || inspected.requiresAdmin,
            status: upgradedHardBlock ? inspected.status : base.status,
            blockReason: upgradedHardBlock ? inspected.blockReason : base.blockReason,
            riskLevel: upgradedHighRisk ? 'highRisk' : base.riskLevel,
            riskReason: upgradedHighRisk ? (inspected.riskReason ?? base.riskReason) : base.riskReason,
          };
        });
      })
      .catch(() => {
        /* keep registry estimate; backend run_preflight remains authoritative */
      })
      .finally(() => {
        if (alive) setInspectingSource(false);
      });
    return () => {
      alive = false;
    };
  }, [isMigrate, target]);

  const eligibleDrives = useMemo(
    () => drives.filter((d) => normalizeDriveLetter(d.driveLetter) !== sourceDrive),
    [drives, sourceDrive],
  );

  const selectedDrive = useMemo(
    () =>
      eligibleDrives.find((d) => normalizeDriveLetter(d.driveLetter) === selectedDriveLetter) ??
      null,
    [eligibleDrives, selectedDriveLetter],
  );

  const activeCandidate = isMigrate ? (effectiveCandidate ?? target.candidate) : null;
  const requiresAdmin = isMigrate
    ? Boolean(
        activeCandidate?.requiresAdmin ||
          (activeCandidate && isAdminProtectedPath(activeCandidate.sourcePath)),
      )
    : Boolean(target.entry.record.requiresAdmin) ||
      isAdminProtectedPath(target.entry.record.sourcePath);
  const requiredBytes = activeCandidate ? calcRequiredMigrationBytes(activeCandidate.sizeBytes) : 0;
  const riskGate = activeCandidate
    ? evaluateRiskConfirmationGate(activeCandidate, riskAcknowledged)
    : {
        requiresConfirmation: false,
        isHighRiskForce: false,
        canProceed: true,
        allowHighRiskPayload: false,
      };

  const targetRootValidation = useMemo(() => {
    if (!isMigrate) return null;
    const trimmed = targetRoot.trim();
    if (!trimmed) return '请先选择或输入目标迁移根目录';
    const rootDrive = extractDriveLetter(trimmed);
    if (!rootDrive) return '目标目录必须是有效的 Windows 盘符路径（例如 D:\\Apps）';
    if (sourceDrive && rootDrive === sourceDrive) {
      return `目标路径不能与源目录位于同一盘符（${sourceDrive}:）`;
    }
    const matchingDrive = eligibleDrives.find(
      (d) => normalizeDriveLetter(d.driveLetter) === rootDrive,
    );
    if (!matchingDrive) {
      return `盘符 ${rootDrive}: 不是可用的本地固定 NTFS 驱动器`;
    }
    return null;
  }, [isMigrate, targetRoot, sourceDrive, eligibleDrives]);

  const spaceInsufficient =
    isMigrate && selectedDrive !== null && selectedDrive.freeBytes < requiredBytes;

  const fullTargetPath = useMemo(() => {
    if (!isMigrate) return target.entry.record.targetPath;
    return resolveTargetPath(
      targetRoot,
      (activeCandidate ?? target.candidate).suggestedTargetSubpath,
    );
  }, [isMigrate, target, activeCandidate, targetRoot]);

  const showBareDriveWarning =
    isMigrate && targetRootValidation === null && isBareDriveRoot(targetRoot);

  const canCloseModal = !running && !checkingLocks && !closingPids;
  const isCloseProtected = !canCloseModal;

  useEffect(() => {
    if (!isCloseProtected) return;
    let active = true;
    let unlisten: UnlistenFn | null = null;
    onWindowCloseRequested((event) => {
      event.preventDefault();
      onNotify?.({
        type: 'warning',
        message: '正在执行安全迁移/恢复操作，请等待当前阶段完成',
      });
    })
      .then((fn) => {
        if (active) {
          unlisten = fn;
        } else {
          fn();
        }
      })
      .catch(() => {
        /* ignore close-guard registration failure outside Tauri */
      });
    return () => {
      active = false;
      if (unlisten) {
        unlisten();
        unlisten = null;
      }
    };
  }, [isCloseProtected, onNotify]);

  useEffect(() => {
    if (showHeavyGuide) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && canCloseModal) {
        onClose();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [canCloseModal, onClose, showHeavyGuide]);

  const startExecution = useCallback(
    async (fromLockCheck = false) => {
      if (!fromLockCheck) {
        if (inFlightRef.current) return;
        inFlightRef.current = true;
      }
      cancellingRef.current = false;
      setStep('progress');
      setRunning(true);
      setCancelling(false);
      setExecError(null);
      setProgress({
        phase: isMigrate ? 'preflight' : 'restoring',
        copiedBytes: 0,
        totalBytes: isMigrate ? target.candidate.sizeBytes : target.entry.record.totalBytes,
        copiedFiles: 0,
        totalFiles: isMigrate ? 0 : target.entry.record.totalFiles,
        currentFile: '',
      });

      cleanupProgressListener();
      try {
        const unlisten = await onMigrationProgress((payload) => {
          if (!disposedRef.current) {
            setProgress(payload);
          }
        });
        if (disposedRef.current) {
          unlisten();
          return;
        }
        cleanupProgressListener();
        unlistenRef.current = unlisten;

        if (target.mode === 'migrate') {
          const currentCand = activeCandidate ?? target.candidate;
          saveLastMigrationTargetDir(targetRoot);
          const dest = resolveTargetPath(targetRoot, currentCand.suggestedTargetSubpath);
          const record = await runDirectoryMigration({
            appName: currentCand.name,
            sourcePath: currentCand.sourcePath,
            targetPath: dest,
            requiresAdmin,
            allowHighRisk: riskGate.allowHighRiskPayload,
            category: currentCand.category,
          });
          if (!disposedRef.current) {
            onSuccess(`已完成「${record.appName}」搬家至 ${stripExtendedPrefix(record.targetPath)}`);
          }
        } else {
          await restoreMigratedRecord(target.entry.record.id);
          if (!disposedRef.current) {
            onSuccess(`已将「${target.entry.record.appName}」无损回迁至原路径`);
          }
        }
      } catch (e) {
        if (!disposedRef.current) {
          const msg = toErrorMessage(e);
          if (isUserCancelledUacError(msg)) {
            if (onUacCancelled) {
              onUacCancelled();
            } else {
              onClose();
            }
            return;
          }
          setExecError(msg);
        }
      } finally {
        cleanupProgressListener();
        inFlightRef.current = false;
        cancellingRef.current = false;
        if (!disposedRef.current) {
          setRunning(false);
          setCancelling(false);
        }
      }
    },
    [
      activeCandidate,
      cleanupProgressListener,
      isMigrate,
      onClose,
      onSuccess,
      onUacCancelled,
      requiresAdmin,
      riskGate.allowHighRiskPayload,
      target,
      targetRoot,
    ],
  );

  async function runLockCheck(proceedIfClear: boolean) {
    if (inFlightRef.current) return;
    inFlightRef.current = true;
    let handedOffToExecution = false;
    setCheckingLocks(true);
    setLockError(null);
    try {
      const found = await checkMigrationLocks(lockCheckPath);
      if (disposedRef.current) return;
      if (found.length === 0 && proceedIfClear) {
        handedOffToExecution = true;
        void startExecution(true);
        return;
      }
      setLocks(found);
      setGracefulAttempted(false);
      setForceConfirmed(false);
      setStep('locks');
      if (found.length === 0) {
        handedOffToExecution = true;
        void startExecution(true);
      }
    } catch (e) {
      if (!disposedRef.current) {
        setLockError(`检测占用进程失败：${toErrorMessage(e)}`);
        setStep('locks');
      }
    } finally {
      if (!handedOffToExecution) {
        inFlightRef.current = false;
      }
      if (!disposedRef.current) {
        setCheckingLocks(false);
      }
    }
  }

  function handleSelectDrive(drive: DriveInfo) {
    const letter = normalizeDriveLetter(drive.driveLetter);
    setSelectedDriveLetter(letter);
    const defaultDrive = defaultMigrationRoot.trim()
      ? extractDriveLetter(defaultMigrationRoot)
      : null;
    if (defaultDrive === letter) {
      setTargetRoot(normalizeWinPath(defaultMigrationRoot));
    } else {
      setTargetRoot(buildDefaultRootForDrive(letter));
    }
  }

  function handleTargetRootChange(nextValue: string) {
    setTargetRoot(nextValue);
    const letter = extractDriveLetter(nextValue);
    if (letter && eligibleDrives.some((d) => normalizeDriveLetter(d.driveLetter) === letter)) {
      setSelectedDriveLetter(letter);
    }
  }

  async function handleBrowseTargetRoot() {
    try {
      const picked = await pickDirectory({
        title: '选择迁移目标父目录',
        defaultPath: targetRoot.trim() || loadLastMigrationTargetDir() || selectedDrive?.rootPath,
      });
      if (picked) {
        const normalized = normalizeWinPath(picked);
        saveLastMigrationTargetDir(normalized);
        handleTargetRootChange(normalized);
      }
    } catch (e) {
      setDrivesError(toErrorMessage(e));
    }
  }

  const closableLocks = useMemo(() => locks.filter((p) => p.canClose), [locks]);
  const blockedLocks = useMemo(() => locks.filter((p) => !p.canClose), [locks]);

  async function handleCloseLocks(force: boolean) {
    const pids = closableLocks.map((p) => p.pid);
    if (pids.length === 0 || closingPidsRef.current) return;
    closingPidsRef.current = true;
    setClosingPids(true);
    setLockError(null);
    try {
      const report = await closeMigrationLocks(pids, force);
      if (disposedRef.current) return;
      const remaining = [...report.stillRunning, ...report.blocked];
      if (report.stillRunning.length > 0) {
        setLocks(remaining);
        if (!force) {
          setGracefulAttempted(true);
          setForceConfirmed(false);
        }
        return;
      }
      if (report.blocked.length > 0) {
        setLocks(remaining);
        return;
      }
      await runLockCheck(true);
    } catch (e) {
      if (!disposedRef.current) {
        setLockError(`关闭进程失败：${toErrorMessage(e)}`);
      }
    } finally {
      closingPidsRef.current = false;
      if (!disposedRef.current) {
        setClosingPids(false);
      }
    }
  }

  async function handleCancelActive() {
    const isCancellablePhase =
      progress?.phase === 'copying' || progress?.phase === 'restoring';
    if (!running || cancellingRef.current || !isCancellablePhase) return;
    cancellingRef.current = true;
    setCancelling(true);
    try {
      await cancelActiveMigration();
    } catch (e) {
      cancellingRef.current = false;
      if (!disposedRef.current) {
        setCancelling(false);
        onNotify?.({
          type: 'error',
          message: `发送取消指令失败：${toErrorMessage(e)}`,
        });
      }
    }
  }

  const canStartMigrate =
    isMigrate &&
    activeCandidate !== null &&
    activeCandidate.status === 'ready' &&
    !drivesLoading &&
    !inspectingSource &&
    eligibleDrives.length > 0 &&
    selectedDrive !== null &&
    targetRootValidation === null &&
    !spaceInsufficient &&
    !checkingLocks &&
    riskGate.canProceed;

  const progressTotalBytes = progress?.totalBytes ?? 0;
  const progressCopiedBytes = progress?.copiedBytes ?? 0;
  const progressPercent =
    progressTotalBytes > 0
      ? Math.min(100, Math.round((progressCopiedBytes / progressTotalBytes) * 100))
      : 0;
  const inAtomicCritical = progress !== null && isAtomicCriticalPhase(progress.phase);
  const canCancelCopy =
    running &&
    (progress?.phase === 'copying' || progress?.phase === 'restoring') &&
    !cancelling;

  return (
    <div
      className="fixed inset-0 z-50 grid place-items-center bg-black/40 p-6"
      onClick={() => {
        if (canCloseModal) onClose();
      }}
    >
      <div
        className="rs-card flex max-h-[88vh] w-full max-w-2xl flex-col shadow-2xl"
        role="dialog"
        aria-modal="true"
        aria-labelledby="migration-flow-title"
        onClick={(e) => e.stopPropagation()}
      >
        <header className="flex items-start gap-3 border-b border-line px-5 py-4">
          <div className="min-w-0 flex-1">
            <h2 id="migration-flow-title" className="text-base font-semibold">
              {isMigrate ? `软件搬家 · ${appName}` : `一键无损回迁 · ${appName}`}
            </h2>
            <p className="mt-0.5 text-xs text-muted">
              {step === 'target' &&
                (isMigrate
                  ? '选择目标非系统磁盘并检查可用空间'
                  : '确认将已迁移目录原样迁回原路径并移除目录联接')}
              {step === 'locks' && '检测到以下进程正在占用目标目录'}
              {step === 'progress' &&
                (running
                  ? '正在执行原子迁移流水线，请保持磁盘连接'
                  : execError
                    ? '迁移未完成，已自动保障原目录完整'
                    : '迁移已完成')}
            </p>
          </div>
          <button
            type="button"
            className="rs-btn rs-btn-ghost rs-btn-sm px-1.5"
            aria-label="关闭"
            disabled={!canCloseModal}
            onClick={onClose}
          >
            <X size={15} />
          </button>
        </header>

        <div className="flex flex-col gap-3.5 overflow-y-auto px-5 py-4">
          {step === 'target' && isMigrate && activeCandidate && (
            <>
              <div className="rounded-card border border-line px-4 py-3">
                <div className="flex items-center justify-between gap-3">
                  <span className="text-xs font-medium text-muted">源目录</span>
                  <span className="flex items-center gap-1.5 text-xs font-semibold tabular-nums">
                    {inspectingSource && <LoaderCircle size={12} className="animate-spin text-accent" />}
                    {inspectingSource
                      ? '正在测算体积…'
                      : formatBytes(activeCandidate.sizeBytes)}
                  </span>
                </div>
                <div
                  className="mt-1 truncate font-mono text-xs text-fg"
                  title={stripExtendedPrefix(sourcePath)}
                >
                  {stripExtendedPrefix(sourcePath)}
                </div>
              </div>

              {heavyAdvice && (
                <Notice tone="warn" title="特殊数据目录风险提示">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <span className="min-w-0 flex-1">{heavyAdvice.migratorHint}</span>
                    <button
                      type="button"
                      className="rs-btn rs-btn-sm shrink-0"
                      onClick={() => setShowHeavyGuide(true)}
                    >
                      查看回收/安全迁移方案
                    </button>
                  </div>
                </Notice>
              )}

              {activeCandidate.status !== 'ready' && activeCandidate.blockReason && (
                <Notice tone="danger" title="当前目录不可迁移">
                  {activeCandidate.blockReason}
                </Notice>
              )}

              {activeCandidate.status === 'ready' && activeCandidate.riskLevel === 'highRisk' && (
                <div className="flex flex-col gap-3 rounded-card border border-danger/50 bg-danger/10 px-4 py-3.5 text-xs">
                  <div className="flex items-start gap-2.5">
                    <ShieldAlert size={18} className="mt-0.5 shrink-0 text-danger" />
                    <div className="min-w-0 flex-1">
                      <div className="text-sm font-semibold text-danger">
                        高风险强制搬家警告（不建议迁移）
                      </div>
                      <div className="mt-1 font-medium text-fg">
                        风险原因：{activeCandidate.riskReason || activeCandidate.warningNote || '涉及驱动、安全防护自保护、共享运行库或系统服务'}
                      </div>
                      <p className="mt-1.5 leading-relaxed text-fg/90">
                        免责声明：强制迁移此类组件可能导致软件异常、驱动失效、无法卸载/更新或系统蓝屏风险。请务必提前做好重要数据与系统备份；强制迁移所产生的一切风险与后果由用户自行承担。
                      </p>
                    </div>
                  </div>
                  <label className="flex cursor-pointer items-start gap-2.5 rounded-card border border-danger/30 bg-app/60 px-3 py-2.5 text-fg">
                    <div className="pt-0.5">
                      <Checkbox
                        checked={riskAcknowledged}
                        label="确认高风险强制搬家免责声明"
                        onChange={setRiskAcknowledged}
                      />
                    </div>
                    <span className="font-medium leading-relaxed">
                      我已阅读并理解上述风险，确认已做好备份并自行承担强制迁移后果
                    </span>
                  </label>
                </div>
              )}

              {activeCandidate.status === 'ready' && activeCandidate.riskLevel === 'caution' && (
                <div className="flex flex-col gap-2.5 rounded-card border border-warn/40 bg-warn/10 px-4 py-3 text-xs">
                  <div className="flex items-start gap-2.5">
                    <TriangleAlert size={16} className="mt-0.5 shrink-0 text-warn" />
                    <div>
                      <div className="font-semibold text-warn">迁移注意事项</div>
                      <div className="mt-0.5 leading-relaxed text-fg">
                        {activeCandidate.riskReason || activeCandidate.warningNote || '该软件可能依赖特定启动环境或更新器，请确认已完全退出相关进程。'}
                      </div>
                    </div>
                  </div>
                  <label className="flex cursor-pointer items-center gap-2.5 pt-0.5 text-fg">
                    <Checkbox
                      checked={riskAcknowledged}
                      label="确认谨慎迁移注意事项"
                      onChange={setRiskAcknowledged}
                    />
                    <span>我已了解迁移注意事项并已做好准备</span>
                  </label>
                </div>
              )}

              <div>
                <div className="mb-2 flex items-center justify-between text-xs">
                  <span className="font-medium text-fg">选择目标磁盘（仅固定 NTFS 分区）</span>
                  <span className="text-muted tabular-nums">
                    所需安全空间：{formatBytes(requiredBytes)}（含 15% + 512 MB 缓冲）
                  </span>
                </div>

                {drivesLoading ? (
                  <div className="flex items-center gap-2 rounded-card border border-line px-4 py-5 text-xs text-muted">
                    <LoaderCircle size={14} className="animate-spin" />
                    正在读取本地固定 NTFS 驱动器…
                  </div>
                ) : drivesError ? (
                  <Notice tone="danger" title="获取磁盘列表失败">
                    <div className="flex items-center justify-between gap-3">
                      <span>{drivesError}</span>
                      <button
                        type="button"
                        className="rs-btn rs-btn-sm shrink-0"
                        onClick={() => void loadDrives()}
                      >
                        重试
                      </button>
                    </div>
                  </Notice>
                ) : eligibleDrives.length === 0 ? (
                  <Notice tone="danger" title="无可用目标盘">
                    未检测到除源盘（{sourceDrive ?? '当前盘'}:）以外的其他本地固定 NTFS 分区，无法跨盘搬家。
                  </Notice>
                ) : (
                  <div className="grid gap-2 sm:grid-cols-2">
                    {eligibleDrives.map((drive) => {
                      const letter = normalizeDriveLetter(drive.driveLetter);
                      const selected = letter === selectedDriveLetter;
                      const enough = drive.freeBytes >= requiredBytes;
                      const driveHealthWarning = getMigrationTargetHealthWarning(
                        smartReport,
                        letter,
                      );
                      const usedPercent =
                        drive.totalBytes > 0
                          ? Math.min(
                              100,
                              Math.round(
                                ((drive.totalBytes - drive.freeBytes) / drive.totalBytes) * 100,
                              ),
                            )
                          : 0;
                      return (
                        <button
                          key={drive.rootPath}
                          type="button"
                          onClick={() => handleSelectDrive(drive)}
                          className={`rounded-card border px-3.5 py-2.5 text-left transition-colors ${
                            selected
                              ? 'border-accent bg-accent/10'
                              : 'border-line bg-card hover:bg-hover/60'
                          }`}
                        >
                          <div className="flex items-center justify-between gap-2">
                            <div className="flex items-center gap-1.5 font-medium">
                              <HardDrive size={14} className={selected ? 'text-accent' : 'text-muted'} />
                              <span>
                                {letter}: {drive.label ? `(${drive.label})` : ''}
                              </span>
                              {driveHealthWarning && (
                                <TriangleAlert
                                  size={13}
                                  className={
                                    driveHealthWarning.status === 'Critical'
                                      ? 'text-danger'
                                      : 'text-warn'
                                  }
                                />
                              )}
                            </div>
                            <span className="rs-pill bg-hover text-muted">{drive.filesystem}</span>
                          </div>
                          <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-hover">
                            <div
                              className={`h-full rounded-full ${
                                enough ? 'bg-accent' : 'bg-danger'
                              }`}
                              style={{ width: `${usedPercent}%` }}
                            />
                          </div>
                          <div className="mt-1.5 flex items-center justify-between text-[11px] tabular-nums">
                            <span className={enough ? 'text-muted' : 'font-medium text-danger'}>
                              可用 {formatBytes(drive.freeBytes)}
                            </span>
                            <span className="text-muted">共 {formatBytes(drive.totalBytes)}</span>
                          </div>
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>

              {eligibleDrives.length > 0 && (
                <div className="flex flex-col gap-2.5 rounded-card border border-line px-4 py-3">
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <label className="font-medium text-fg" htmlFor="migration-target-root">
                      目标父目录（直接在其下创建软件文件夹）
                    </label>
                    {targetRootValidation && (
                      <span className="text-danger">路径需调整</span>
                    )}
                  </div>
                  <div className="flex items-center gap-2">
                    <input
                      id="migration-target-root"
                      type="text"
                      value={targetRoot}
                      onChange={(e) => handleTargetRootChange(e.target.value)}
                      placeholder="例如 D:\Apps"
                      className="rs-input min-w-0 flex-1 font-mono text-xs"
                    />
                    <button
                      type="button"
                      className="rs-btn shrink-0"
                      onClick={() => void handleBrowseTargetRoot()}
                    >
                      <FolderOpen size={14} />
                      选择目录
                    </button>
                  </div>
                  <div className="text-[11px] text-muted">
                    最终迁移路径预览：
                    <span
                      className="mt-0.5 block truncate font-mono text-fg"
                      title={fullTargetPath}
                    >
                      {fullTargetPath || '—'}
                    </span>
                  </div>
                  {targetDiskHealthWarning && (
                    <div
                      className={`flex items-start gap-2 rounded-card border px-3 py-2 text-[11px] ${
                        targetDiskHealthWarning.status === 'Critical'
                          ? 'border-danger/40 bg-danger/10 text-danger'
                          : 'border-warn/40 bg-warn/10 text-warn'
                      }`}
                      role={targetDiskHealthWarning.status === 'Critical' ? 'alert' : 'status'}
                    >
                      {targetDiskHealthWarning.status === 'Critical' ? (
                        <ShieldAlert size={13} className="mt-0.5 shrink-0" />
                      ) : (
                        <TriangleAlert size={13} className="mt-0.5 shrink-0" />
                      )}
                      <div className="min-w-0 flex-1 text-fg">
                        <span>{targetDiskHealthWarning.message}</span>
                        {onOpenDiskSmart && (
                          <button
                            type="button"
                            className="ml-2 font-medium text-accent underline underline-offset-2 hover:opacity-80"
                            onClick={() => {
                              onClose();
                              onOpenDiskSmart();
                            }}
                          >
                            前往「硬盘体检」查看
                          </button>
                        )}
                      </div>
                    </div>
                  )}
                  {showBareDriveWarning && (
                    <div className="flex items-start gap-2 rounded-card border border-warn/40 bg-warn/10 px-3 py-2 text-[11px] text-warn">
                      <TriangleAlert size={13} className="mt-0.5 shrink-0" />
                      <span>
                        当前选择的是盘符根目录，迁移后将直接在此创建软件文件夹；建议选择或新建一个子目录（如{' '}
                        {extractDriveLetter(targetRoot) ?? 'D'}:\Apps）以保持根目录整洁
                      </span>
                    </div>
                  )}
                  {targetRootValidation && (
                    <div className="text-xs font-medium text-danger">{targetRootValidation}</div>
                  )}
                  <div className="flex items-start gap-2 rounded-card border border-line bg-hover/40 px-3 py-2 text-[11px] text-muted">
                    <Shield size={13} className="mt-0.5 shrink-0 text-accent" />
                    <span>
                      {requiresAdmin
                        ? '该程序位于系统受保护目录，迁移时将弹出一次 Windows UAC 确认框并自动加固目标目录 ACL 权限；RepoSlim 主程序不会常驻管理员权限。'
                        : '基于 NTFS 目录联接（Junction）实现原子切换，迁移期间请保持目标磁盘连接，随时可在「已迁移」页一键无损回迁。'}
                    </span>
                  </div>
                </div>
              )}

              {spaceInsufficient && selectedDrive && (
                <Notice tone="danger" title="目标磁盘空间不足">
                  {selectedDrive.driveLetter}: 盘当前可用 {formatBytes(selectedDrive.freeBytes)}，小于所需安全空间{' '}
                  {formatBytes(requiredBytes)}，请更换目标盘或先清理磁盘空间。
                </Notice>
              )}
            </>
          )}

          {step === 'target' && !isMigrate && (
            <div className="flex flex-col gap-3">
              <div className="rounded-card border border-line px-4 py-3 text-xs">
                <div className="flex items-center justify-between gap-3">
                  <span className="font-medium text-fg">{target.entry.record.appName}</span>
                  <span className="text-muted tabular-nums">
                    {formatBytes(target.entry.record.totalBytes)} · 迁移于{' '}
                    {formatTimestamp(target.entry.record.migratedAt)}
                  </span>
                </div>
                <div className="mt-2.5 flex flex-col gap-1 font-mono text-[11px]">
                  <div
                    className="truncate text-muted"
                    title={stripExtendedPrefix(target.entry.record.targetPath)}
                  >
                    当前位置：{stripExtendedPrefix(target.entry.record.targetPath)}
                  </div>
                  <div className="flex items-center gap-1.5 text-fg">
                    <ArrowRight size={12} className="shrink-0 text-accent" />
                    <span
                      className="truncate"
                      title={stripExtendedPrefix(target.entry.record.sourcePath)}
                    >
                      回迁原位：{stripExtendedPrefix(target.entry.record.sourcePath)}
                    </span>
                  </div>
                </div>
              </div>

              <div className="flex gap-2.5 rounded-card border border-line px-4 py-3 text-xs text-muted">
                <RotateCcw size={15} className="mt-0.5 shrink-0 text-accent" />
                <span>
                  回迁将先完整拷贝数据并校验完整性，再原子移除原目录联接点并恢复原文件夹，不会丢失任何文件。
                </span>
              </div>

              {requiresAdmin && (
                <div className="flex items-start gap-2.5 rounded-card border border-line bg-hover/40 px-4 py-2.5 text-xs text-muted">
                  <Shield size={14} className="mt-0.5 shrink-0 text-accent" />
                  <span>
                    该程序位于系统受保护目录，开始后将弹出一次 Windows UAC 确认框；仅用于本次操作，RepoSlim 主程序不会常驻管理员权限。
                  </span>
                </div>
              )}
            </div>
          )}

          {step === 'locks' && (
            <>
              {lockError && (
                <Notice tone="danger" title="进程锁检测异常">
                  {lockError}
                </Notice>
              )}

              {locks.length > 0 && (
                <div className="overflow-hidden rounded-card border border-line">
                  <ul className="divide-y divide-line">
                    {locks.map((proc) => (
                      <li key={proc.pid} className="flex items-start gap-3 px-3.5 py-2.5">
                        <Lock
                          size={15}
                          className={`mt-0.5 shrink-0 ${
                            proc.canClose ? 'text-warn' : 'text-danger'
                          }`}
                        />
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-sm font-medium">{proc.name}</span>
                            <span className="rs-pill bg-hover text-muted font-mono tabular-nums">
                              PID {proc.pid}
                            </span>
                            <span
                              className={`rs-pill ${
                                proc.canClose
                                  ? 'bg-warn/15 text-warn'
                                  : 'bg-danger/15 text-danger'
                              }`}
                            >
                              {proc.canClose ? '可尝试关闭' : '不可自动关闭'}
                            </span>
                          </div>
                          {proc.exePath && (
                            <div
                              className="mt-0.5 truncate font-mono text-[11px] text-muted"
                              title={stripExtendedPrefix(proc.exePath)}
                            >
                              {stripExtendedPrefix(proc.exePath)}
                            </div>
                          )}
                          {!proc.canClose && (
                            <div className="mt-1 text-xs font-medium text-danger">
                              {proc.blockReason || '受系统或资源管理器保护，请先手动关闭对应窗口'}
                            </div>
                          )}
                        </div>
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              {gracefulAttempted && closableLocks.length > 0 && (
                <div className="flex flex-col gap-2.5 rounded-card border border-danger/40 bg-danger/10 px-4 py-3 text-xs">
                  <div className="flex items-start gap-2">
                    <ShieldAlert size={16} className="mt-0.5 shrink-0 text-danger" />
                    <div className="leading-relaxed text-fg">
                      以下进程未响应温和退出（可能隐藏在右下角托盘），建议先在托盘右键退出。
                    </div>
                  </div>
                  <label className="flex cursor-pointer items-center gap-2.5 pt-0.5 text-fg">
                    <Checkbox
                      checked={forceConfirmed}
                      label="确认强制结束上述残留进程"
                      onChange={setForceConfirmed}
                    />
                    <span className="font-medium">
                      确认强制结束上述残留进程（可能导致未保存数据丢失）
                    </span>
                  </label>
                </div>
              )}

              {blockedLocks.length > 0 && closableLocks.length === 0 && (
                <Notice tone="warn" title="需要手动关闭占用窗口">
                  请先按上方提示手动关闭相关资源管理器窗口或受保护进程，再点击「我手动关闭，重新检测」。
                </Notice>
              )}
            </>
          )}

          {step === 'progress' && (
            <div className="flex flex-col gap-3">
              <div className="rounded-card border border-line px-4 py-4">
                <div className="flex items-center justify-between gap-3">
                  <div className="flex items-center gap-2 text-sm font-medium">
                    {running && <LoaderCircle size={15} className="animate-spin text-accent" />}
                    <span>{progress ? getMigrationPhaseLabel(progress.phase) : '准备中…'}</span>
                  </div>
                  <span className="text-xs font-semibold tabular-nums">{progressPercent}%</span>
                </div>

                <div className="mt-3 h-2 overflow-hidden rounded-full bg-hover">
                  <div
                    className="h-full rounded-full bg-accent transition-all duration-150"
                    style={{ width: `${progressPercent}%` }}
                  />
                </div>

                <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 text-xs text-muted tabular-nums">
                  <span>
                    {formatBytes(progressCopiedBytes)} / {formatBytes(progressTotalBytes)}
                  </span>
                  <span>
                    {progress?.copiedFiles ?? 0}
                    {progress && progress.totalFiles > 0 ? ` / ${progress.totalFiles}` : ''} 个文件
                  </span>
                </div>

                {progress?.currentFile && (
                  <div
                    className="mt-2 truncate font-mono text-[11px] text-muted"
                    title={stripExtendedPrefix(progress.currentFile)}
                  >
                    {stripExtendedPrefix(progress.currentFile)}
                  </div>
                )}
              </div>

              {running && inAtomicCritical && (
                <div className="flex items-center gap-2 rounded-card border border-warn/40 bg-warn/10 px-4 py-2.5 text-xs text-warn">
                  <TriangleAlert size={15} className="shrink-0" />
                  <span>正在执行原子切换，请勿关闭窗口</span>
                </div>
              )}

              {!running && execError && (
                <Notice tone="danger" title={isMigrate ? '迁移未完成' : '回迁未完成'}>
                  <div>{execError}</div>
                  <div className="mt-1 font-medium text-fg">
                    原目录数据未受损，您可以排查原因后重试。
                  </div>
                </Notice>
              )}
            </div>
          )}
        </div>

        <footer className="flex items-center gap-2 border-t border-line px-5 py-3">
          {step === 'target' && (
            <>
              <div className="ml-auto flex gap-2">
                <button
                  type="button"
                  className="rs-btn"
                  disabled={checkingLocks}
                  onClick={onClose}
                >
                  取消
                </button>
                <button
                  type="button"
                  className={`rs-btn min-w-28 ${
                    isMigrate && riskGate.isHighRiskForce ? 'rs-btn-danger' : 'rs-btn-primary'
                  }`}
                  disabled={isMigrate ? !canStartMigrate : checkingLocks}
                  onClick={() => void runLockCheck(true)}
                >
                  {checkingLocks && <LoaderCircle size={14} className="animate-spin" />}
                  {checkingLocks
                    ? '检测占用…'
                    : isMigrate
                      ? riskGate.isHighRiskForce
                        ? '我已知晓风险，强制搬家'
                        : '开始迁移'
                      : '开始回迁'}
                </button>
              </div>
            </>
          )}

          {step === 'locks' && (
            <div className="ml-auto flex flex-wrap gap-2">
              <button
                type="button"
                className="rs-btn"
                disabled={checkingLocks || closingPids}
                onClick={onClose}
              >
                取消
              </button>
              <button
                type="button"
                className="rs-btn"
                disabled={checkingLocks || closingPids}
                onClick={() => void runLockCheck(true)}
              >
                {checkingLocks && <LoaderCircle size={14} className="animate-spin" />}
                我手动关闭，重新检测
              </button>
              {closableLocks.length > 0 && !gracefulAttempted && (
                <button
                  type="button"
                  className="rs-btn rs-btn-primary"
                  disabled={checkingLocks || closingPids}
                  onClick={() => void handleCloseLocks(false)}
                >
                  {closingPids && <LoaderCircle size={14} className="animate-spin" />}
                  由 RepoSlim 温和关闭并继续
                </button>
              )}
              {closableLocks.length > 0 && gracefulAttempted && (
                <button
                  type="button"
                  className="rs-btn rs-btn-danger"
                  disabled={!forceConfirmed || checkingLocks || closingPids}
                  onClick={() => void handleCloseLocks(true)}
                >
                  {closingPids && <LoaderCircle size={14} className="animate-spin" />}
                  强制结束并继续
                </button>
              )}
            </div>
          )}

          {step === 'progress' && (
            <div className="ml-auto flex gap-2">
              {running ? (
                <button
                  type="button"
                  className="rs-btn"
                  disabled={!canCancelCopy}
                  onClick={() => void handleCancelActive()}
                >
                  {cancelling && <LoaderCircle size={14} className="animate-spin" />}
                  {cancelling ? '正在取消…' : isMigrate ? '取消迁移' : '取消回迁'}
                </button>
              ) : (
                <button type="button" className="rs-btn rs-btn-primary" onClick={onClose}>
                  关闭
                </button>
              )}
            </div>
          )}
        </footer>
      </div>

      {showHeavyGuide && heavyAdvice && (
        <HeavyStorageGuideModal
          targetPath={sourcePath}
          onClose={() => setShowHeavyGuide(false)}
          onNotify={onNotify ?? (() => {})}
        />
      )}
    </div>
  );
}
