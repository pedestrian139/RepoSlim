import { useEffect, useMemo, useRef, useState } from 'react';
import {
  FolderOpen,
  LoaderCircle,
  Play,
  RotateCcw,
  Search,
  ShieldAlert,
  TriangleAlert,
  X,
} from 'lucide-react';
import {
  buildChangeDriveLetterDraft,
  buildChangeVolumeLabelDraft,
  buildCreatePartitionDraft,
  buildDeletePartitionDraft,
  buildFormatPartitionDraft,
  buildMbrToggleHiddenDraft,
  buildSetPartitionHiddenDraft,
  canonicalizeDriveLetter,
  countUtf16CodeUnits,
  expectedDeleteConfirmToken,
  expectedFormatConfirmToken,
  formatTargetFileSystemLabel,
  listAvailableDriveLetters,
  ONE_MIB,
  parseTargetFileSystemFromOs,
  type UnallocatedGap,
  validateVolumeLabel,
} from '../lib/diskCrud';
import {
  DISKOPS_SNAPSHOT_EXT,
  formatCompensationStatusMeta,
  generateDiskOpsRequestId,
  isDiskOpsGateBusyError,
  isSystemDiskEntry,
  validateLocalArtifactPath,
} from '../lib/diskOps';
import type { DiskPartitionEntry, DiskSmartEntry } from '../lib/diskSmart';
import { formatBytes, toErrorMessage } from '../lib/format';
import {
  auditMigrationDriveDependencies,
  diskopsExecutePlanStreaming,
  diskopsListUserSessionDriveLetters,
  diskopsPreflightPlan,
  pickDirectory,
  subscribeDiskOpsProgress,
} from '../lib/tauri';
import type {
  DiskOpReceipt,
  DiskOpsPreflightReport,
  DiskOpsProgressEvent,
  MigrationDriveDependencyItem,
  QuickFormatSpec,
  TargetFileSystem,
} from '../types/diskOps';
import { DiskOpsProgressCard, DiskOpsReceiptCard } from './DiskOpsWizardPanel';
import type { ToastInput } from './DynamicIslandToast';
import { Notice } from './Notice';

export type PartitionCrudAction =
  | { kind: 'create'; disk: DiskSmartEntry; gap: UnallocatedGap }
  | {
      kind: 'format';
      disk: DiskSmartEntry;
      part: DiskPartitionEntry;
      presetFormat?: QuickFormatSpec;
    }
  | { kind: 'delete'; disk: DiskSmartEntry; part: DiskPartitionEntry }
  | { kind: 'change_label'; disk: DiskSmartEntry; part: DiskPartitionEntry }
  | { kind: 'change_letter'; disk: DiskSmartEntry; part: DiskPartitionEntry }
  | {
      kind: 'toggle_hidden';
      disk: DiskSmartEntry;
      part: DiskPartitionEntry;
      targetHidden: boolean;
    };

type Props = {
  action: PartitionCrudAction | null;
  onClose: () => void;
  onSwitchAction: (next: PartitionCrudAction) => void;
  onDiskBusyChange: (diskIndex: number, busy: boolean) => void;
  onRefreshDisks: () => void;
  onNotify: (toast: ToastInput) => void;
  onOpenLostPartitionSearch?: (diskNumber: number) => void;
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

export function PartitionCrudModal({
  action,
  onClose,
  onSwitchAction,
  onDiskBusyChange,
  onRefreshDisks,
  onNotify,
  onOpenLostPartitionSearch,
}: Props) {
  const [sizeMib, setSizeMib] = useState('');
  const [withFormat, setWithFormat] = useState(true);
  const [filesystem, setFilesystem] = useState<TargetFileSystem>('ntfs');
  const [volumeLabel, setVolumeLabel] = useState('');
  const [driveLetter, setDriveLetter] = useState('');
  const [backupPath, setBackupPath] = useState('');
  const [confirmText, setConfirmText] = useState('');
  const [requireVirtualDiskOnly, setRequireVirtualDiskOnly] = useState(false);

  const [userOccupiedLetters, setUserOccupiedLetters] = useState<string[] | null>(null);
  const [userLettersLoading, setUserLettersLoading] = useState(false);
  const [userLettersError, setUserLettersError] = useState<string | null>(null);
  const [migrationDeps, setMigrationDeps] = useState<MigrationDriveDependencyItem[]>([]);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [preflight, setPreflight] = useState<DiskOpsPreflightReport | null>(null);
  const [progress, setProgress] = useState<DiskOpsProgressEvent | null>(null);
  const [receipt, setReceipt] = useState<DiskOpReceipt | null>(null);
  const [lastFormatSpec, setLastFormatSpec] = useState<QuickFormatSpec | null>(null);

  const busyRef = useRef(false);
  const actionKey = action
    ? action.kind === 'create'
      ? `create:${action.disk.physicalIndex}:${action.gap.alignedStartBytes}:${action.gap.alignedLengthBytes}`
      : `${action.kind}:${action.disk.physicalIndex}:${action.part.partitionNumber}:${action.part.startingOffset}:${action.kind === 'toggle_hidden' ? String(action.targetHidden) : ''}`
    : '';

  const needsUserLetters = Boolean(
    action &&
      (action.kind === 'create' ||
        action.kind === 'change_letter' ||
        (action.kind === 'toggle_hidden' && !action.targetHidden)),
  );

  useEffect(() => {
    if (!action) return;
    setError(null);
    setPreflight(null);
    setProgress(null);
    setReceipt(null);
    setConfirmText('');
    setBackupPath('');
    setMigrationDeps([]);
    setLastFormatSpec(null);

    if (action.kind === 'create') {
      const maxMib = Math.floor(action.gap.alignedLengthBytes / ONE_MIB);
      setSizeMib(String(Math.max(1, maxMib)));
      setWithFormat(true);
      setFilesystem('ntfs');
      setVolumeLabel('');
      setDriveLetter('');
    } else if (action.kind === 'format') {
      const preset = action.presetFormat;
      setFilesystem(
        preset?.filesystem ?? parseTargetFileSystemFromOs(action.part.filesystem) ?? 'ntfs',
      );
      setVolumeLabel(preset?.volumeLabel ?? '');
      setDriveLetter('');
    } else if (action.kind === 'change_label') {
      setFilesystem(parseTargetFileSystemFromOs(action.part.filesystem) ?? 'ntfs');
      setVolumeLabel(action.part.volumeLabel ?? '');
    } else if (action.kind === 'change_letter') {
      setDriveLetter('');
    } else if (action.kind === 'toggle_hidden') {
      setDriveLetter('');
    }

    let cancelled = false;
    if (needsUserLetters) {
      setUserLettersLoading(true);
      setUserLettersError(null);
      setUserOccupiedLetters(null);
      diskopsListUserSessionDriveLetters()
        .then((letters) => {
          if (!cancelled) setUserOccupiedLetters(letters);
        })
        .catch((e) => {
          if (!cancelled) {
            setUserOccupiedLetters(null);
            setUserLettersError(toErrorMessage(e));
          }
        })
        .finally(() => {
          if (!cancelled) setUserLettersLoading(false);
        });
    } else {
      setUserLettersLoading(false);
      setUserLettersError(null);
      setUserOccupiedLetters([]);
    }

    const partDrive = action.kind !== 'create' ? action.part.driveLetter : null;
    if (partDrive && ['format', 'delete', 'change_letter', 'toggle_hidden'].includes(action.kind)) {
      const canon = canonicalizeDriveLetter(partDrive);
      if (canon) {
        auditMigrationDriveDependencies({
          physicalDiskIndex: action.disk.physicalIndex,
          driveLetters: [canon],
        })
          .then((res) => {
            if (!cancelled) setMigrationDeps(res.affectedItems);
          })
          .catch(() => {
            if (!cancelled) setMigrationDeps([]);
          });
      }
    }

    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [actionKey]);

  const disk = action?.disk ?? null;
  const fingerprint = disk?.partitionLayout?.hardwareFingerprint ?? null;
  const isGpt = disk?.partitionLayout?.tableStyle === 'GPT';
  const isSystemDisk = disk ? isSystemDiskEntry(disk) : false;

  const availableLetters = useMemo(
    () => (userOccupiedLetters ? listAvailableDriveLetters(userOccupiedLetters) : []),
    [userOccupiedLetters],
  );

  const labelValidation = useMemo(() => {
    if (!action) return null;
    if (
      action.kind === 'format' ||
      action.kind === 'change_label' ||
      (action.kind === 'create' && withFormat)
    ) {
      return validateVolumeLabel(filesystem, volumeLabel);
    }
    return null;
  }, [action, withFormat, filesystem, volumeLabel]);

  const needsBackupPath = Boolean(
    action &&
      (action.kind === 'create' ||
        action.kind === 'delete' ||
        (action.kind === 'toggle_hidden' && isGpt)),
  );

  const backupCheck = useMemo(
    () =>
      needsBackupPath
        ? validateLocalArtifactPath(backupPath, DISKOPS_SNAPSHOT_EXT)
        : { valid: true, reason: null },
    [needsBackupPath, backupPath],
  );

  const requiredConfirmToken = useMemo(() => {
    if (!action) return null;
    if (action.kind === 'format') return expectedFormatConfirmToken(action.part);
    if (action.kind === 'delete') return expectedDeleteConfirmToken(action.part);
    return null;
  }, [action]);

  const confirmMatches =
    !requiredConfirmToken ||
    confirmText.trim().toUpperCase() === requiredConfirmToken.toUpperCase();

  if (!action || !disk) return null;

  const modalTitle = (() => {
    switch (action.kind) {
      case 'create':
        return '新建分区（未分配空间）';
      case 'format':
        return `快速格式化分区 #${action.part.partitionNumber}`;
      case 'delete':
        return `安全删除分区 #${action.part.partitionNumber}`;
      case 'change_label':
        return `修改卷标 · 分区 #${action.part.partitionNumber}`;
      case 'change_letter':
        return `管理盘符 · 分区 #${action.part.partitionNumber}`;
      case 'toggle_hidden':
        return action.targetHidden
          ? `隐藏分区 #${action.part.partitionNumber}`
          : `取消隐藏分区 #${action.part.partitionNumber}`;
    }
  })();

  const handlePickBackupDir = async () => {
    try {
      const dir = await pickDirectory({ title: '选择 .rslim-diskbak 安全快照保存目录' });
      if (!dir) return;
      setBackupPath(
        joinWinPath(
          dir,
          `disk${disk.physicalIndex}-${action.kind}-${makeStamp()}${DISKOPS_SNAPSHOT_EXT}`,
        ),
      );
      setError(null);
    } catch (e) {
      onNotify({ type: 'error', message: toErrorMessage(e) });
    }
  };

  const buildCurrentDraft = () => {
    if (!fingerprint) {
      return { draft: null, error: '缺少目标物理盘 5 元组指纹，请以管理员身份重新体检' };
    }
    if (needsUserLetters && !userOccupiedLetters) {
      return {
        draft: null,
        error: userLettersError || '未能读取当前用户会话已占盘符，已禁止提交以防盘符冲突',
      };
    }
    const occupied = userOccupiedLetters ?? [];

    switch (action.kind) {
      case 'create': {
        const mibNum = Number(sizeMib.trim());
        const maxMib = Math.floor(action.gap.alignedLengthBytes / ONE_MIB);
        if (!Number.isInteger(mibNum) || mibNum < 1 || mibNum > maxMib) {
          return { draft: null, error: `请输入 1 到 ${maxMib} 之间的整数 MiB 容量` };
        }
        const fmt: QuickFormatSpec | null = withFormat
          ? { filesystem, volumeLabel, allocationUnitSize: null }
          : null;
        return buildCreatePartitionDraft({
          disk,
          fingerprint,
          startingOffset: action.gap.alignedStartBytes,
          partitionLength: mibNum * ONE_MIB,
          format: fmt,
          driveLetter: withFormat && driveLetter ? driveLetter : null,
          userSessionOccupiedLetters: occupied,
          backupPath,
          requireVirtualDiskOnly,
        });
      }
      case 'format':
        return buildFormatPartitionDraft({
          disk,
          fingerprint,
          part: action.part,
          format: { filesystem, volumeLabel, allocationUnitSize: null },
          requireVirtualDiskOnly,
        });
      case 'delete':
        return buildDeletePartitionDraft({
          disk,
          fingerprint,
          part: action.part,
          backupPath,
          requireVirtualDiskOnly,
        });
      case 'change_label':
        return buildChangeVolumeLabelDraft({
          disk,
          fingerprint,
          part: action.part,
          newLabel: volumeLabel,
          requireVirtualDiskOnly,
        });
      case 'change_letter':
        return buildChangeDriveLetterDraft({
          disk,
          fingerprint,
          part: action.part,
          newDriveLetter: driveLetter || null,
          userSessionOccupiedLetters: occupied,
          requireVirtualDiskOnly,
        });
      case 'toggle_hidden':
        if (isGpt) {
          return buildSetPartitionHiddenDraft({
            disk,
            fingerprint,
            part: action.part,
            hidden: action.targetHidden,
            assignDriveLetterOnUnhide: !action.targetHidden && driveLetter ? driveLetter : null,
            userSessionOccupiedLetters: occupied,
            backupPath,
            requireVirtualDiskOnly,
          });
        }
        return buildMbrToggleHiddenDraft({
          disk,
          fingerprint,
          part: action.part,
          hide: action.targetHidden,
          assignDriveLetterOnUnhide: !action.targetHidden && driveLetter ? driveLetter : null,
          userSessionOccupiedLetters: occupied,
          requireVirtualDiskOnly,
        });
    }
  };

  const handleSubmit = async () => {
    if (busyRef.current || !confirmMatches) return;
    const { draft, error: draftErr } = buildCurrentDraft();
    if (!draft || draftErr) {
      setError(draftErr ?? '参数校验未通过');
      return;
    }

    if (action.kind === 'create' && withFormat) {
      setLastFormatSpec({ filesystem, volumeLabel, allocationUnitSize: null });
    } else if (action.kind === 'format') {
      setLastFormatSpec({ filesystem, volumeLabel, allocationUnitSize: null });
    }

    busyRef.current = true;
    setBusy(true);
    setError(null);
    setPreflight(null);
    setProgress(null);
    setReceipt(null);
    onDiskBusyChange(disk.physicalIndex, true);

    let unlisten: (() => void) | null = null;
    try {
      const report = await diskopsPreflightPlan({
        draft,
        runElevatedDryRun: false,
      });
      setPreflight(report);
      if (!report.canProceed) {
        setError(report.blockers.map((b) => `${b.title}：${b.detail}`).join('；'));
        onNotify({
          type: 'warning',
          message: `预检未通过（${report.blockers.length} 项阻断），未执行写盘`,
        });
        return;
      }

      const requestId = generateDiskOpsRequestId(action.kind);
      unlisten = await subscribeDiskOpsProgress(requestId, (evt) => {
        setProgress(evt);
      });
      const result = await diskopsExecutePlanStreaming({
        requestId,
        draft,
        expectedPlanSha256: report.planSha256,
        confirmedDiskNumber: report.targetDiskNumber,
      });
      setReceipt(result);
      onRefreshDisks();
      onNotify({
        type: result.ok
          ? 'success'
          : result.crudResult?.partialState
            ? 'warning'
            : 'error',
        message: result.ok
          ? `${modalTitle}已完成`
          : `操作未完全成功：${result.crudResult?.partialState ?? result.errorCode ?? result.message}`,
      });
    } catch (e) {
      const msg = toErrorMessage(e);
      setError(msg);
      onNotify({
        type: isDiskOpsGateBusyError(msg) ? 'warning' : 'error',
        message: msg,
      });
    } finally {
      if (unlisten) unlisten();
      busyRef.current = false;
      setBusy(false);
      onDiskBusyChange(disk.physicalIndex, false);
    }
  };

  const handleRetryFormatAfterCreate = () => {
    const loc = receipt?.crudResult?.affectedPartition;
    if (!loc || action.kind !== 'create') return;
    const createdPart: DiskPartitionEntry = {
      partitionNumber: loc.partitionNumber,
      startingOffset: loc.expectedStartingOffset,
      sizeBytes: loc.expectedPartitionLength,
      typeLabel: 'Basic Data',
      driveLetter: receipt?.crudResult?.effectiveDriveLetter ?? null,
      volumeLabel: null,
      filesystem: null,
      alignmentStatus: 'aligned',
      alignmentUnitBytes: 4096,
      dirtyBit: 'unknown',
      dirtyNote: null,
      chkdskCommand: null,
      bitlockerStatus: 'not_encrypted',
      gptAttributes: '0x0000000000000000',
    };
    onSwitchAction({
      kind: 'format',
      disk,
      part: createdPart,
      presetFormat: lastFormatSpec ?? { filesystem, volumeLabel, allocationUnitSize: null },
    });
  };

  const partialState = receipt?.crudResult?.partialState ?? null;
  const compMeta = receipt?.crudResult
    ? formatCompensationStatusMeta(receipt.crudResult.compensation)
    : null;
  const canSubmit =
    !busy &&
    !userLettersLoading &&
    (!needsUserLetters || userOccupiedLetters !== null) &&
    backupCheck.valid &&
    (!labelValidation || labelValidation.ok) &&
    confirmMatches &&
    Boolean(fingerprint);

  const labelLimitHint =
    filesystem === 'ntfs'
      ? `${countUtf16CodeUnits(volumeLabel)} / 32 UTF-16 码元`
      : filesystem === 'ex_fat'
        ? `${countUtf16CodeUnits(volumeLabel)} / 11 UTF-16 码元`
        : `${volumeLabel.length} / 11 ASCII 字节（自动大写）`;

  return (
    <div
      className="fixed inset-0 z-50 grid place-items-center bg-black/40 p-6"
      role="dialog"
      aria-modal="true"
      aria-label={modalTitle}
    >
      <div className="rs-card flex max-h-[88vh] w-full max-w-xl flex-col gap-3.5 overflow-y-auto p-5">
        <div className="flex items-start justify-between gap-3">
          <div className="min-w-0">
            <h2 className="text-base font-semibold text-fg">{modalTitle}</h2>
            <p className="mt-0.5 text-xs text-muted">
              PhysicalDrive{disk.physicalIndex} · {disk.model} ·{' '}
              {disk.partitionLayout?.tableStyle ?? '未知'}
            </p>
          </div>
          <button
            type="button"
            className="rs-btn rs-btn-ghost rs-btn-sm px-1.5"
            disabled={busy}
            aria-label="关闭弹窗"
            onClick={onClose}
          >
            <X size={15} />
          </button>
        </div>

        {action.kind !== 'create' && (
          <div className="grid grid-cols-2 gap-x-4 gap-y-1 rounded-card border border-line bg-hover/30 px-3.5 py-2.5 text-xs">
            <div>
              <span className="text-muted">分区号：</span>
              <span className="font-mono text-fg">#{action.part.partitionNumber}</span>
            </div>
            <div>
              <span className="text-muted">盘符：</span>
              <span className="font-mono text-fg">{action.part.driveLetter || '无盘符'}</span>
            </div>
            <div>
              <span className="text-muted">卷标：</span>
              <span className="text-fg">{action.part.volumeLabel || '（空）'}</span>
            </div>
            <div>
              <span className="text-muted">容量 / 文件系统：</span>
              <span className="font-mono text-fg">
                {formatBytes(action.part.sizeBytes)} · {action.part.filesystem || 'RAW'}
              </span>
            </div>
          </div>
        )}

        {action.kind === 'create' && (
          <Notice tone="warn" title="新建分区防误清警示">
            <div className="flex flex-col gap-2">
              <p>
                新建分区将清零该区域首尾 1 MiB；若此处曾有误删分区，请先使用「丢失分区搜索」找回。
              </p>
              <div>
                <button
                  type="button"
                  className="rs-btn rs-btn-sm"
                  disabled={busy}
                  onClick={() => {
                    if (onOpenLostPartitionSearch) {
                      onOpenLostPartitionSearch(disk.physicalIndex);
                      onClose();
                    } else {
                      onNotify({
                        type: 'info',
                        message:
                          '「丢失分区搜索」整页界面将在下一批次（Batch 4A-2）接入，入口钩子已预留。',
                      });
                    }
                  }}
                >
                  <Search size={12} />
                  前往丢失分区搜索
                </button>
              </div>
            </div>
          </Notice>
        )}

        {action.kind === 'format' && (
          <div className="flex items-start gap-2 rounded-card border border-danger/50 bg-danger/10 px-3.5 py-2.5 text-xs text-danger">
            <ShieldAlert size={15} className="mt-0.5 shrink-0" />
            <div>
              <strong>不可逆数据清空警示：</strong>
              格式化将永久清空卷内数据，<code>.rslim-diskbak</code> 分区表快照无法撤销格式化。
            </div>
          </div>
        )}

        {action.kind === 'delete' && isSystemDisk && (
          <div className="flex items-start gap-2 rounded-card border border-danger/50 bg-danger/10 px-3.5 py-2.5 text-xs text-danger">
            <ShieldAlert size={15} className="mt-0.5 shrink-0" />
            <div>
              <strong>系统盘限制说明：</strong>
              系统盘仅留存取证备份，不支持原地整表快照覆盖恢复；删除后将失去该分区表项，请确认已完整备份数据。
            </div>
          </div>
        )}

        {action.kind === 'toggle_hidden' && !isGpt && (
          <Notice tone="info" title="MBR 分区表说明">
            MBR 分区表不支持 GPT 隐藏属性位（bit 63），本次操作将通过{' '}
            <code className="font-mono">ChangeDriveLetter</code>{' '}
            {action.targetHidden ? '移除盘符' : '重新分配盘符'}实现隐藏 / 显示（无需分区表快照）。
          </Notice>
        )}

        {migrationDeps.length > 0 && (
          <Notice
            tone="warn"
            title={`检测到 ${migrationDeps.length} 个已搬家软件依赖此盘符`}
          >
            <ul className="list-disc space-y-0.5 pl-4 text-[11px]">
              {migrationDeps.slice(0, 6).map((item) => (
                <li key={item.record.id}>
                  <strong>{item.record.appName}</strong>：{item.impactSummary}
                </li>
              ))}
            </ul>
          </Notice>
        )}

        {needsUserLetters && userLettersLoading && (
          <div className="flex items-center gap-2 text-xs text-muted">
            <LoaderCircle size={13} className="animate-spin" />
            正在查询当前用户会话已占盘符（Split-Token 防冲突）…
          </div>
        )}

        {needsUserLetters && userLettersError && (
          <Notice tone="danger" title="无法读取用户会话已占盘符">
            {userLettersError}（已 Fail-Closed 拦截提交，防止使用空数组绕过双会话盘符冲突校验）
          </Notice>
        )}

        {action.kind === 'create' && (
          <div className="flex flex-col gap-3 text-xs">
            <div className="rounded-card border border-line bg-hover/30 px-3 py-2 text-[11px] text-muted">
              可用未分配区间：
              <span className="ml-1 font-mono text-fg">
                0x{action.gap.alignedStartBytes.toString(16).toUpperCase()} – 0x
                {action.gap.alignedEndBytes.toString(16).toUpperCase()}
              </span>
              （已按 1 MiB 对齐，最大 {formatBytes(action.gap.alignedLengthBytes)}）
            </div>

            <label className="flex flex-col gap-1">
              <span className="text-muted">分区容量（MiB，1 MiB 对齐）</span>
              <input
                type="number"
                min={1}
                max={Math.floor(action.gap.alignedLengthBytes / ONE_MIB)}
                step={1}
                className="rs-input max-w-[200px] font-mono text-xs"
                disabled={busy}
                value={sizeMib}
                onChange={(e) => setSizeMib(e.target.value)}
              />
            </label>

            <label className="flex cursor-pointer items-center gap-2 text-fg">
              <input
                type="checkbox"
                disabled={busy}
                checked={withFormat}
                onChange={(e) => setWithFormat(e.target.checked)}
              />
              联动执行快速格式化（取消勾选则仅建原始未格式化分区）
            </label>

            {withFormat && (
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <label className="flex flex-col gap-1">
                  <span className="text-muted">文件系统</span>
                  <select
                    className="rs-input text-xs"
                    disabled={busy}
                    value={filesystem}
                    onChange={(e) => setFilesystem(e.target.value as TargetFileSystem)}
                  >
                    <option value="ntfs">NTFS</option>
                    <option value="ex_fat">exFAT</option>
                    <option value="fat32">FAT32</option>
                  </select>
                </label>

                <label className="flex flex-col gap-1">
                  <span className="text-muted">卷标（{labelLimitHint}）</span>
                  <input
                    type="text"
                    className="rs-input text-xs"
                    placeholder="可留空"
                    disabled={busy}
                    value={volumeLabel}
                    onChange={(e) => setVolumeLabel(e.target.value)}
                  />
                </label>

                <label className="flex flex-col gap-1">
                  <span className="text-muted">盘符（已过滤 A/B/C 与已占）</span>
                  <select
                    className="rs-input font-mono text-xs"
                    disabled={busy || !userOccupiedLetters}
                    value={driveLetter}
                    onChange={(e) => setDriveLetter(e.target.value)}
                  >
                    <option value="">暂不分配盘符</option>
                    {availableLetters.map((ltr) => (
                      <option key={ltr} value={ltr}>
                        {ltr}
                      </option>
                    ))}
                  </select>
                </label>
              </div>
            )}
          </div>
        )}

        {action.kind === 'format' && (
          <div className="grid grid-cols-1 gap-3 text-xs sm:grid-cols-2">
            <label className="flex flex-col gap-1">
              <span className="text-muted">目标文件系统</span>
              <select
                className="rs-input text-xs"
                disabled={busy}
                value={filesystem}
                onChange={(e) => setFilesystem(e.target.value as TargetFileSystem)}
              >
                <option value="ntfs">NTFS</option>
                <option value="ex_fat">exFAT</option>
                <option value="fat32">FAT32（最大 32 GiB）</option>
              </select>
            </label>

            <label className="flex flex-col gap-1">
              <span className="text-muted">新卷标（{labelLimitHint}）</span>
              <input
                type="text"
                className="rs-input text-xs"
                placeholder="留空则无卷标"
                disabled={busy}
                value={volumeLabel}
                onChange={(e) => setVolumeLabel(e.target.value)}
              />
            </label>
          </div>
        )}

        {action.kind === 'change_label' && (
          <label className="flex flex-col gap-1 text-xs">
            <span className="text-muted">
              新卷标（{formatTargetFileSystemLabel(filesystem)} · {labelLimitHint}，留空可清除卷标）
            </span>
            <input
              type="text"
              className="rs-input text-xs"
              placeholder="输入新卷标或留空清空"
              disabled={busy}
              value={volumeLabel}
              onChange={(e) => setVolumeLabel(e.target.value)}
            />
          </label>
        )}

        {action.kind === 'change_letter' && (
          <label className="flex flex-col gap-1 text-xs">
            <span className="text-muted">
              目标盘符（已过滤 A:/B:/C: 与当前用户会话已占盘符）
            </span>
            <select
              className="rs-input max-w-xs font-mono text-xs"
              disabled={busy || !userOccupiedLetters}
              value={driveLetter}
              onChange={(e) => setDriveLetter(e.target.value)}
            >
              {action.part.driveLetter ? (
                <option value="">移除盘符（{action.part.driveLetter} → 无盘符）</option>
              ) : (
                <option value="">请选择要分配的新盘符…</option>
              )}
              {availableLetters.map((ltr) => (
                <option key={ltr} value={ltr}>
                  {ltr}
                </option>
              ))}
            </select>
          </label>
        )}

        {action.kind === 'toggle_hidden' && !action.targetHidden && (
          <label className="flex flex-col gap-1 text-xs">
            <span className="text-muted">
              取消隐藏后分配盘符（已过滤 A:/B:/C: 与用户会话已占）
            </span>
            <select
              className="rs-input max-w-xs font-mono text-xs"
              disabled={busy || !userOccupiedLetters}
              value={driveLetter}
              onChange={(e) => setDriveLetter(e.target.value)}
            >
              <option value="">
                {isGpt ? '仅取消隐藏，暂不分配盘符' : '请选择要分配的盘符…'}
              </option>
              {availableLetters.map((ltr) => (
                <option key={ltr} value={ltr}>
                  {ltr}
                </option>
              ))}
            </select>
          </label>
        )}

        {labelValidation && !labelValidation.ok && (
          <div className="text-[11px] text-danger">{labelValidation.error}</div>
        )}

        {needsBackupPath && (
          <label className="flex flex-col gap-1 text-xs">
            <span className="text-muted">分区表快照路径（{DISKOPS_SNAPSHOT_EXT}）</span>
            <div className="flex gap-2">
              <input
                type="text"
                className="rs-input min-w-0 flex-1 font-mono text-xs"
                placeholder="例如：E:\RepoSlimBackup\disk.rslim-diskbak"
                disabled={busy}
                value={backupPath}
                onChange={(e) => setBackupPath(e.target.value)}
              />
              <button
                type="button"
                className="rs-btn shrink-0"
                disabled={busy}
                onClick={() => void handlePickBackupDir()}
              >
                <FolderOpen size={13} />
                选择目录
              </button>
            </div>
            {backupPath && !backupCheck.valid && (
              <span className="text-[11px] text-danger">{backupCheck.reason}</span>
            )}
          </label>
        )}

        {requiredConfirmToken && (
          <label className="flex flex-col gap-1 text-xs">
            <span className="text-muted">
              请手动输入确认词{' '}
              <code className="rounded bg-danger/10 px-1 py-0.5 font-mono font-semibold text-danger">
                {requiredConfirmToken}
              </code>{' '}
              解锁执行：
            </span>
            <input
              type="text"
              className="rs-input max-w-xs font-mono text-xs"
              placeholder={requiredConfirmToken}
              disabled={busy}
              value={confirmText}
              onChange={(e) => setConfirmText(e.target.value)}
            />
          </label>
        )}

        <label className="flex cursor-pointer items-center gap-2 text-xs text-muted">
          <input
            type="checkbox"
            disabled={busy}
            checked={requireVirtualDiskOnly}
            onChange={(e) => setRequireVirtualDiskOnly(e.target.checked)}
          />
          仅允许虚拟盘（VHD/VHDX）执行
        </label>

        {error && (
          <Notice tone="danger" title="校验 / 执行提示">
            {error}
          </Notice>
        )}

        {preflight && preflight.warnings.length > 0 && (
          <Notice tone="warn" title="预检提醒">
            <ul className="list-disc space-y-0.5 pl-4 text-[11px]">
              {preflight.warnings.map((w) => (
                <li key={w.code}>
                  <strong>{w.title}</strong>：{w.detail}
                </li>
              ))}
            </ul>
          </Notice>
        )}

        <DiskOpsProgressCard progress={progress} running={busy} label={`${modalTitle} 进度`} />

        {partialState === 'partition_created_format_failed' && (
          <Notice tone="warn" title="分区已建好，但快速格式化失败">
            <div className="flex flex-col gap-2">
              <p>{receipt?.message}</p>
              <div>
                <button
                  type="button"
                  className="rs-btn rs-btn-primary rs-btn-sm"
                  onClick={handleRetryFormatAfterCreate}
                >
                  <RotateCcw size={12} />
                  直接重试格式化
                </button>
              </div>
            </div>
          </Notice>
        )}

        {partialState === 'unallocated_gap_prezeroed_table_write_failed' && (
          <Notice tone="warn" title="未分配区已预清零，现存分区未受影响">
            分区表写入失败，目标未分配区间首尾 1 MiB 已被预清零，但磁盘上所有现存分区未被改动。请刷新拓扑核对后重试。
          </Notice>
        )}

        {partialState === 'format_interrupted_volume_may_be_raw' && (
          <Notice tone="danger" title="格式化中断（卷可能处于 RAW 状态）">
            <div className="flex flex-col gap-2">
              <p>{receipt?.message}</p>
              <div>
                <button
                  type="button"
                  className="rs-btn rs-btn-danger rs-btn-sm"
                  onClick={() => {
                    setReceipt(null);
                    setError(null);
                  }}
                >
                  <RotateCcw size={12} />
                  重试快速格式化
                </button>
              </div>
            </div>
          </Notice>
        )}

        {receipt?.crudResult && receipt.crudResult.compensation !== 'none' && compMeta && (
          <div className="flex items-start gap-2 rounded-card border border-warn/40 bg-warn/10 px-3 py-2 text-xs">
            <TriangleAlert size={14} className="mt-0.5 shrink-0 text-warn" />
            <div>
              <span className={`rs-pill mr-2 ${compMeta.badgeClass}`}>{compMeta.label}</span>
              <span className="text-fg">
                {receipt.crudResult.compensationDetail ||
                  `当前生效盘符：${receipt.crudResult.effectiveDriveLetter ?? '无'}`}
              </span>
            </div>
          </div>
        )}

        {receipt && <DiskOpsReceiptCard receipt={receipt} onRefreshDisks={onRefreshDisks} />}

        <div className="flex items-center justify-end gap-2 border-t border-line pt-3">
          <button type="button" className="rs-btn" disabled={busy} onClick={onClose}>
            {receipt ? '关闭' : '取消'}
          </button>
          {!receipt && (
            <button
              type="button"
              className={
                action.kind === 'format' || action.kind === 'delete'
                  ? 'rs-btn rs-btn-danger'
                  : 'rs-btn rs-btn-primary'
              }
              disabled={!canSubmit}
              onClick={() => void handleSubmit()}
            >
              {busy ? <LoaderCircle size={14} className="animate-spin" /> : <Play size={14} />}
              {busy ? '正在执行…' : '预检并执行'}
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
