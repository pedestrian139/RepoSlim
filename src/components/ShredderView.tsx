import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { UnlistenFn } from '@tauri-apps/api/event';
import {
  FilePlus2,
  HardDrive,
  LoaderCircle,
  RefreshCw,
  ShieldAlert,
  Square,
  Trash2,
  TriangleAlert,
  X,
} from 'lucide-react';
import { formatBytes, formatDuration, toErrorMessage } from '../lib/format';
import {
  buildSsdHonestNotice,
  calcShredProgressPercent,
  canConfirmFreeSpaceWipe,
  canConfirmIrreversibleShred,
  formatBlockReasonTag,
  formatShredPhaseMeta,
  getMediaKindMeta,
  getPassModeMeta,
  type FreeSpaceWipePreflightResult,
  type FreeSpaceWipeReport,
  type ShredderProgressEvent,
  type ShredFilePreflightItem,
  type ShredFilesPreflightResult,
  type ShredFilesReport,
  type ShredPassMode,
} from '../lib/shredder';
import {
  cancelShredderTask,
  cleanupWipeLeftovers,
  onShredderProgress,
  onWindowCloseRequested,
  pickFilesForShred,
  preflightFreeSpaceWipe,
  preflightShredFiles,
  startFreeSpaceWipe,
  startShredFiles,
} from '../lib/tauri';
import type { RuntimeOS } from '../types/contract';
import { Checkbox } from './Checkbox';
import type { ToastInput } from './DynamicIslandToast';
import { Notice } from './Notice';
import { Segmented } from './Segmented';

type ShredderTab = 'files' | 'freeSpace';

type Props = {
  active: boolean;
  os: RuntimeOS;
  onCompleted: () => void;
  onNotify: (input: ToastInput) => void;
  initialFilePreflight?: ShredFilesPreflightResult | null;
  initialWipePreflight?: FreeSpaceWipePreflightResult | null;
};

const FILE_MODES: ShredPassMode[] = ['random1_pass', 'zero1_pass', 'three_pass'];
const WIPE_MODES: ShredPassMode[] = ['zero1_pass', 'random1_pass'];

export function ShredderView({
  active,
  os,
  onCompleted,
  onNotify,
  initialFilePreflight = null,
  initialWipePreflight = null,
}: Props) {
  const isMac = os === 'macos';
  const [tab, setTab] = useState<ShredderTab>('files');

  // File shred state
  const [filePreflight, setFilePreflight] = useState<ShredFilesPreflightResult | null>(
    initialFilePreflight,
  );
  const [selectedPaths, setSelectedPaths] = useState<Record<string, boolean>>(() => {
    const init: Record<string, boolean> = {};
    if (initialFilePreflight) {
      for (const item of initialFilePreflight.items) {
        if (item.allowed) init[item.path] = true;
      }
    }
    return init;
  });
  const [fileMode, setFileMode] = useState<ShredPassMode>('random1_pass');
  const [fileLoading, setFileLoading] = useState(false);
  const [fileReport, setFileReport] = useState<ShredFilesReport | null>(null);

  // Free-space wipe state
  const [wipePreflight, setWipePreflight] = useState<FreeSpaceWipePreflightResult | null>(
    initialWipePreflight,
  );
  const [selectedVolumeRoot, setSelectedVolumeRoot] = useState<string | null>(
    initialWipePreflight?.volumes.find((v) => v.eligible)?.volumeRoot ?? null,
  );
  const [wipeMode, setWipeMode] = useState<ShredPassMode>('zero1_pass');
  const [wipeLoading, setWipeLoading] = useState(false);
  const [cleaningLeftovers, setCleaningLeftovers] = useState(false);
  const [wipeReport, setWipeReport] = useState<FreeSpaceWipeReport | null>(null);

  // Shared execution + single confirmation modal state
  const [busy, setBusy] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const [progress, setProgress] = useState<ShredderProgressEvent | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [confirmKind, setConfirmKind] = useState<ShredderTab | null>(null);
  const [acknowledged, setAcknowledged] = useState(false);

  const busyRef = useRef(false);
  const cancelRef = useRef(false);
  const wipeLoadedRef = useRef(initialWipePreflight !== null);

  // Strict listener lifecycle with alive/disposed guard to avoid leaks or races.
  useEffect(() => {
    let alive = true;
    let unlisten: UnlistenFn | null = null;
    onShredderProgress((ev) => {
      if (alive) {
        setProgress(ev);
      }
    })
      .then((fn) => {
        if (alive) {
          unlisten = fn;
        } else {
          fn();
        }
      })
      .catch(() => {
        /* preview environment without Tauri */
      });
    return () => {
      alive = false;
      if (unlisten) {
        unlisten();
        unlisten = null;
      }
    };
  }, []);

  // Prevent accidental window close while an irreversible shred/wipe job is active.
  useEffect(() => {
    if (!busy) return;
    let alive = true;
    let unlisten: UnlistenFn | null = null;
    onWindowCloseRequested((event) => {
      event.preventDefault();
      onNotify({
        type: 'warning',
        message: '正在执行文件粉碎或空闲空间擦除，请先点击「取消」并等待临时分片清理完成',
      });
    })
      .then((fn) => {
        if (alive) {
          unlisten = fn;
        } else {
          fn();
        }
      })
      .catch(() => {
        /* ignore outside Tauri */
      });
    return () => {
      alive = false;
      if (unlisten) {
        unlisten();
        unlisten = null;
      }
    };
  }, [busy, onNotify]);

  // Escape closes confirmation modal when not busy.
  useEffect(() => {
    if (!confirmKind) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !busy) {
        setConfirmKind(null);
        setAcknowledged(false);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [confirmKind, busy]);

  const loadWipePreflight = useCallback(async () => {
    setWipeLoading(true);
    setError(null);
    try {
      const next = await preflightFreeSpaceWipe();
      setWipePreflight(next);
      setSelectedVolumeRoot((prev) => {
        if (prev && next.volumes.some((v) => v.volumeRoot === prev && v.eligible)) return prev;
        return next.volumes.find((v) => v.eligible)?.volumeRoot ?? null;
      });
    } catch (e) {
      setError(toErrorMessage(e));
    } finally {
      setWipeLoading(false);
    }
  }, []);

  useEffect(() => {
    if (active && tab === 'freeSpace' && !wipeLoadedRef.current) {
      wipeLoadedRef.current = true;
      void loadWipePreflight();
    }
  }, [active, tab, loadWipePreflight]);

  const handlePickFiles = useCallback(async () => {
    if (busyRef.current) return;
    setError(null);
    try {
      const picked = await pickFilesForShred();
      if (picked.length === 0) return;
      setFileLoading(true);
      setFileReport(null);
      const res = await preflightShredFiles(picked);
      setFilePreflight(res);
      const nextChecked: Record<string, boolean> = {};
      for (const item of res.items) {
        if (item.allowed) {
          nextChecked[item.path] = true;
        }
      }
      setSelectedPaths(nextChecked);
    } catch (e) {
      const msg = toErrorMessage(e);
      setError(msg);
      onNotify({ type: 'error', message: `预检待粉碎文件失败：${msg}` });
    } finally {
      setFileLoading(false);
    }
  }, [onNotify]);

  const toggleFilePath = useCallback((item: ShredFilePreflightItem) => {
    if (!item.allowed || busyRef.current) return;
    setSelectedPaths((prev) => ({ ...prev, [item.path]: !prev[item.path] }));
  }, []);

  const checkedFileItems = useMemo(
    () => (filePreflight?.items ?? []).filter((item) => item.allowed && selectedPaths[item.path]),
    [filePreflight, selectedPaths],
  );

  const checkedBytes = useMemo(
    () => checkedFileItems.reduce((sum, item) => sum + item.sizeBytes, 0),
    [checkedFileItems],
  );

  const selectedVolume = useMemo(
    () => wipePreflight?.volumes.find((v) => v.volumeRoot === selectedVolumeRoot) ?? null,
    [wipePreflight, selectedVolumeRoot],
  );

  const fileSsdNotice = useMemo(
    () =>
      filePreflight
        ? buildSsdHonestNotice(
            filePreflight.hasSsdTargets,
            filePreflight.hasUnknownMediaTargets,
            isMac,
          )
        : isMac
          ? buildSsdHonestNotice(false, true, true)
          : null,
    [filePreflight, isMac],
  );

  const wipeSsdNotice = useMemo(() => {
    const isSsd =
      selectedVolume?.mediaKind === 'ssd_nvme' || selectedVolume?.mediaKind === 'ssd_sata';
    const isUnknown = selectedVolume?.mediaKind === 'unknown';
    return buildSsdHonestNotice(isSsd, isUnknown, isMac);
  }, [selectedVolume, isMac]);

  const handleConfirmFileShred = useCallback(async () => {
    if (
      busyRef.current ||
      !canConfirmIrreversibleShred({
        acknowledged,
        allowedCount: checkedFileItems.length,
        busy,
      })
    ) {
      return;
    }
    const targetPaths = checkedFileItems.map((i) => i.path);
    setConfirmKind(null);
    setAcknowledged(false);
    setError(null);
    setFileReport(null);
    setProgress(null);
    setCancelling(false);
    cancelRef.current = false;
    busyRef.current = true;
    setBusy(true);
    try {
      const report = await startShredFiles({ paths: targetPaths, mode: fileMode });
      setFileReport(report);
      // Clear shredded items from selection to prevent accidental re-submission.
      setFilePreflight(null);
      setSelectedPaths({});
      onCompleted();
      if (report.phase === 'completed' && report.failedCount === 0) {
        onNotify({
          type: 'success',
          message: `已完成粉碎 ${report.succeededCount} 个文件（${formatBytes(report.shreddedBytes)}），审计记录已脱敏`,
        });
      } else if (report.phase === 'cancelled') {
        onNotify({ type: 'warning', message: '已取消文件粉碎，请查看逐项状态报告' });
      } else {
        onNotify({
          type: 'warning',
          message: `粉碎结束：成功 ${report.succeededCount}，未完成 ${report.failedCount}`,
        });
      }
    } catch (e) {
      const msg = toErrorMessage(e);
      setError(msg);
      onNotify({ type: 'error', message: `文件粉碎失败：${msg}` });
    } finally {
      busyRef.current = false;
      cancelRef.current = false;
      setBusy(false);
      setCancelling(false);
    }
  }, [acknowledged, checkedFileItems, busy, fileMode, onCompleted, onNotify]);

  const handleConfirmFreeSpaceWipe = useCallback(async () => {
    if (
      busyRef.current ||
      !canConfirmFreeSpaceWipe({ acknowledged, volume: selectedVolume, busy }) ||
      !selectedVolume
    ) {
      return;
    }
    const volumeRoot = selectedVolume.volumeRoot;
    setConfirmKind(null);
    setAcknowledged(false);
    setError(null);
    setWipeReport(null);
    setProgress(null);
    setCancelling(false);
    cancelRef.current = false;
    busyRef.current = true;
    setBusy(true);
    try {
      const report = await startFreeSpaceWipe({ volumeRoot, mode: wipeMode });
      setWipeReport(report);
      onCompleted();
      if (report.phase === 'completed') {
        onNotify({
          type: 'success',
          message: `已完成 ${volumeRoot} 空闲空间擦除，写入 ${formatBytes(report.writtenBytes)} 并清理全部临时分片`,
        });
      } else if (report.phase === 'stopped_low_space') {
        onNotify({
          type: 'warning',
          message: '触及安全保留余量，已提前收尾并清理临时分片',
        });
      } else if (report.phase === 'cancelled') {
        onNotify({ type: 'info', message: '已取消空闲空间擦除，临时分片已清理' });
      } else {
        onNotify({ type: 'error', message: report.stopReason ?? '空闲空间擦除未完成' });
      }
      await loadWipePreflight();
    } catch (e) {
      const msg = toErrorMessage(e);
      setError(msg);
      onNotify({ type: 'error', message: `空闲空间擦除失败：${msg}` });
    } finally {
      busyRef.current = false;
      cancelRef.current = false;
      setBusy(false);
      setCancelling(false);
    }
  }, [acknowledged, selectedVolume, busy, wipeMode, onCompleted, onNotify, loadWipePreflight]);

  const handleCancelActive = useCallback(async () => {
    if (!busyRef.current || cancelRef.current) return;
    cancelRef.current = true;
    setCancelling(true);
    try {
      await cancelShredderTask();
    } catch (e) {
      onNotify({ type: 'error', message: `发送取消指令失败：${toErrorMessage(e)}` });
    }
  }, [onNotify]);

  const handleCleanupLeftovers = useCallback(async () => {
    if (busyRef.current || cleaningLeftovers) return;
    setCleaningLeftovers(true);
    setError(null);
    try {
      const res = await cleanupWipeLeftovers();
      if (res.errors.length === 0) {
        onNotify({
          type: 'success',
          message: `已安全清理 ${res.cleanedFiles} 个残留分片（${formatBytes(res.reclaimedBytes)}）`,
        });
      } else {
        onNotify({
          type: 'warning',
          message: `已清理 ${res.cleanedFiles} 个分片，另有 ${res.skippedEntries.length} 个非擦除项被保留`,
        });
      }
      await loadWipePreflight();
    } catch (e) {
      setError(toErrorMessage(e));
    } finally {
      setCleaningLeftovers(false);
    }
  }, [cleaningLeftovers, loadWipePreflight, onNotify]);

  const totalLeftoverBytes = useMemo(
    () => (wipePreflight?.leftovers ?? []).reduce((s, item) => s + item.totalBytes, 0),
    [wipePreflight],
  );

  const percent = calcShredProgressPercent(progress);
  const confirmHasSystemDrive =
    confirmKind === 'files'
      ? checkedFileItems.some((i) => i.isSystemDrive)
      : Boolean(selectedVolume?.isSystemDrive);

  return (
    <div className="rs-page h-full overflow-y-auto">
      <header className="mb-4 flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold">文件粉碎与空闲空间擦除</h1>
          <p className="mt-1 text-sm text-muted">
            独立隔离入口：绕过系统回收站执行不可逆覆写，审计日志严格脱敏且不记录明文文件名。
          </p>
        </div>
        <Segmented<ShredderTab>
          label="粉碎模式"
          value={tab}
          onChange={(next) => {
            if (!busy) setTab(next);
          }}
          options={[
            { value: 'files', label: '粉碎指定文件' },
            { value: 'freeSpace', label: '擦除卷空闲空间' },
          ]}
        />
      </header>

      {error && (
        <div className="mb-4">
          <Notice tone="danger" title="操作异常" onDismiss={() => setError(null)}>
            {error}
          </Notice>
        </div>
      )}

      {busy && progress && (
        <section className="rs-card mb-4 p-4">
          <div className="flex items-center gap-3">
            <LoaderCircle size={16} className="shrink-0 animate-spin text-danger" />
            <div className="min-w-0 flex-1">
              <div className="flex items-center justify-between gap-2 text-sm font-medium">
                <span>
                  {progress.kind === 'file_shred'
                    ? `正在粉碎文件 ${progress.currentIndex}/${progress.totalItems}（第 ${Math.max(1, progress.currentPass)}/${Math.max(1, progress.totalPasses)} 遍）`
                    : `正在分片擦除空闲空间（分片 ${progress.currentIndex}/${Math.max(1, progress.totalItems)}）`}
                </span>
                <span className="tabular-nums text-xs text-muted">{percent}%</span>
              </div>
              <div className="mt-2 h-2 overflow-hidden rounded-full bg-hover">
                <div
                  className="h-full bg-danger transition-[width] duration-150"
                  style={{ width: `${percent}%` }}
                />
              </div>
              <div className="mt-1.5 flex flex-wrap gap-x-4 text-xs text-muted tabular-nums">
                <span>
                  {formatBytes(progress.bytesDone)} / {formatBytes(progress.bytesTotal)}
                </span>
                <span>
                  {progress.speedBytesPerSec > 0
                    ? `${formatBytes(progress.speedBytesPerSec)}/s`
                    : '—'}
                </span>
                <span>已耗时 {formatDuration(progress.elapsedMs)}</span>
                {progress.message && <span>{progress.message}</span>}
              </div>
            </div>
            <button
              type="button"
              className="rs-btn rs-btn-sm shrink-0"
              disabled={cancelling}
              onClick={() => void handleCancelActive()}
            >
              <Square size={12} />
              {cancelling ? '正在取消…' : '取消'}
            </button>
          </div>
        </section>
      )}

      {tab === 'files' && (
        <div className="flex flex-col gap-4">
          {fileSsdNotice && (
            <Notice tone="warn" title="存储介质物理特性提示">
              {fileSsdNotice}
            </Notice>
          )}

          <section className="rs-card p-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <div className="text-sm font-medium">选择普通文件（仅支持单文件，不支持目录）</div>
                <div className="mt-0.5 text-xs text-muted">
                  预检将自动拦截 C1–C7 黑名单、符号链接/目录联接、硬链接（nlink &gt; 1）、云占位、稀疏文件与系统属性文件。
                </div>
              </div>
              <button
                type="button"
                className="rs-btn"
                disabled={busy || fileLoading}
                onClick={() => void handlePickFiles()}
              >
                {fileLoading ? (
                  <LoaderCircle size={14} className="animate-spin" />
                ) : (
                  <FilePlus2 size={14} />
                )}
                选择文件
              </button>
            </div>

            {filePreflight && filePreflight.items.length > 0 && (
              <div className="mt-4 overflow-hidden rounded-card border border-line">
                <ul className="divide-y divide-line">
                  {filePreflight.items.map((item) => {
                    const media = getMediaKindMeta(item.mediaKind);
                    const checked = item.allowed && Boolean(selectedPaths[item.path]);
                    return (
                      <li key={item.path} className="flex items-start gap-3 px-3.5 py-2.5 text-xs">
                        <div className="mt-0.5">
                          <Checkbox
                            checked={checked}
                            disabled={!item.allowed || busy}
                            label={`选择 ${item.displayPath}`}
                            onChange={() => toggleFilePath(item)}
                          />
                        </div>
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="truncate font-mono text-fg" title={item.displayPath}>
                              {item.displayPath}
                            </span>
                            <span className={`rs-pill ${media.className}`}>{media.label}</span>
                            {item.isSystemDrive && (
                              <span className="rs-pill bg-danger/12 text-danger">系统盘</span>
                            )}
                            {!item.allowed && (
                              <span className="rs-pill bg-danger/12 text-danger">
                                已阻断 · {formatBlockReasonTag(item.blockReason)}
                              </span>
                            )}
                          </div>
                          {item.blockMessage && (
                            <div className="mt-1 text-danger">{item.blockMessage}</div>
                          )}
                          {item.warnings.map((w, i) => (
                            <div key={i} className="mt-1 text-warn">
                              {w}
                            </div>
                          ))}
                        </div>
                        <span className="shrink-0 text-right tabular-nums text-muted">
                          {item.allowed || item.sizeBytes > 0 ? formatBytes(item.sizeBytes) : '—'}
                        </span>
                      </li>
                    );
                  })}
                </ul>
              </div>
            )}

            <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-line pt-4">
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <span className="text-muted">覆写模式：</span>
                {FILE_MODES.map((m) => {
                  const meta = getPassModeMeta(m);
                  const activeMode = fileMode === m;
                  return (
                    <button
                      key={m}
                      type="button"
                      disabled={busy}
                      className={`rs-btn rs-btn-sm ${activeMode ? 'rs-btn-primary' : ''}`}
                      onClick={() => setFileMode(m)}
                      title={meta.description}
                    >
                      {meta.shortLabel}
                    </button>
                  );
                })}
              </div>

              <button
                type="button"
                className="rs-btn rs-btn-danger"
                disabled={busy || checkedFileItems.length === 0}
                onClick={() => {
                  setAcknowledged(false);
                  setConfirmKind('files');
                }}
              >
                <Trash2 size={14} />
                粉碎所选 {checkedFileItems.length} 项（{formatBytes(checkedBytes)}）
              </button>
            </div>
          </section>

          {fileReport && (
            <section className="rs-card p-4 text-xs">
              <div className="flex items-center gap-2">
                <span className={`rs-pill ${formatShredPhaseMeta(fileReport.phase).className}`}>
                  {formatShredPhaseMeta(fileReport.phase).label}
                </span>
                <span className="font-medium text-sm">
                  成功 {fileReport.succeededCount} · 失败 {fileReport.failedCount} · 取消{' '}
                  {fileReport.cancelledCount}
                </span>
                <span className="ml-auto text-muted tabular-nums">
                  {formatBytes(fileReport.shreddedBytes)} · {formatDuration(fileReport.elapsedMs)}
                </span>
              </div>
              <ul className="mt-3 divide-y divide-line rounded-card border border-line">
                {fileReport.outcomes.map((o, idx) => (
                  <li key={`${o.path}-${idx}`} className="flex items-start gap-2 px-3 py-2">
                    <span
                      className={`mt-0.5 shrink-0 font-medium ${
                        o.succeeded
                          ? 'text-success'
                          : o.partiallyOverwritten
                            ? 'text-danger'
                            : 'text-muted'
                      }`}
                    >
                      {o.succeeded ? '完成' : o.partiallyOverwritten ? '部分覆写' : '未执行'}
                    </span>
                    <div className="min-w-0 flex-1">
                      <div className="truncate font-mono text-fg" title={o.path}>
                        {o.path}
                      </div>
                      <div className="text-muted">{o.message}</div>
                    </div>
                  </li>
                ))}
              </ul>
            </section>
          )}
        </div>
      )}

      {tab === 'freeSpace' && (
        <div className="flex flex-col gap-4">
          {wipePreflight && wipePreflight.leftovers.length > 0 && (
            <Notice
              tone="warn"
              title={`检测到 ${wipePreflight.leftovers.length} 个未清理的擦除残留目录（共 ${formatBytes(totalLeftoverBytes)}）`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span>仅清理经标记校验且属于 RepoSlim 的临时分片文件，非擦除文件将被完整保留。</span>
                <button
                  type="button"
                  className="rs-btn rs-btn-sm"
                  disabled={busy || cleaningLeftovers}
                  onClick={() => void handleCleanupLeftovers()}
                >
                  {cleaningLeftovers ? <LoaderCircle size={12} className="animate-spin" /> : null}
                  安全清理残留
                </button>
              </div>
            </Notice>
          )}

          {wipeSsdNotice && (
            <Notice tone="warn" title="SSD / APFS 空闲空间擦除风险说明">
              {wipeSsdNotice}
            </Notice>
          )}

          <section className="rs-card p-4">
            <div className="mb-3 flex items-center justify-between gap-3">
              <div>
                <div className="text-sm font-medium">选择目标本地卷</div>
                <div className="mt-0.5 text-xs text-muted">
                  分片大小固定 ≤ 1 GiB（兼容 FAT32）；写入过程实时复查剩余空间，触及安全保留余量或磁盘满时立即安全收尾并清理全部临时分片。
                </div>
              </div>
              <button
                type="button"
                className="rs-btn rs-btn-sm"
                disabled={busy || wipeLoading}
                onClick={() => void loadWipePreflight()}
              >
                {wipeLoading ? <LoaderCircle size={13} className="animate-spin" /> : <RefreshCw size={13} />}
                刷新卷信息
              </button>
            </div>

            {wipePreflight && wipePreflight.volumes.length > 0 ? (
              <div className="grid gap-2.5 sm:grid-cols-2">
                {wipePreflight.volumes.map((vol) => {
                  const media = getMediaKindMeta(vol.mediaKind);
                  const selected = selectedVolumeRoot === vol.volumeRoot;
                  return (
                    <button
                      key={vol.volumeRoot}
                      type="button"
                      disabled={!vol.eligible || busy}
                      onClick={() => setSelectedVolumeRoot(vol.volumeRoot)}
                      className={`flex flex-col gap-1.5 rounded-card border p-3.5 text-left text-xs transition-colors ${
                        selected
                          ? 'border-accent bg-accent/6'
                          : vol.eligible
                            ? 'border-line hover:bg-hover'
                            : 'cursor-not-allowed border-line opacity-60'
                      }`}
                    >
                      <div className="flex items-center gap-2">
                        <HardDrive size={14} className="shrink-0 text-muted" />
                        <span className="font-mono text-sm font-semibold text-fg">
                          {vol.volumeRoot}
                        </span>
                        {vol.label && <span className="truncate text-muted">{vol.label}</span>}
                        {vol.filesystem && (
                          <span className="rs-pill bg-hover text-muted">{vol.filesystem}</span>
                        )}
                        <span className={`rs-pill ml-auto ${media.className}`}>{media.label}</span>
                      </div>
                      <div className="grid grid-cols-2 gap-x-3 gap-y-1 text-muted tabular-nums">
                        <span>总容量：{formatBytes(vol.totalBytes)}</span>
                        <span>当前可用：{formatBytes(vol.freeBytes)}</span>
                        <span>将保留余量：{formatBytes(vol.reserveBytes)}</span>
                        <span className="font-medium text-fg">
                          预计写入：{formatBytes(vol.plannedWriteBytes)}
                        </span>
                      </div>
                      {!vol.eligible && vol.ineligibleReason && (
                        <div className="text-danger">{vol.ineligibleReason}</div>
                      )}
                      {vol.warnings.map((w, idx) => (
                        <div key={idx} className="text-warn">
                          {w}
                        </div>
                      ))}
                    </button>
                  );
                })}
              </div>
            ) : (
              <div className="rounded-card border border-line p-6 text-center text-xs text-muted">
                {wipeLoading ? '正在读取本地卷信息…' : '暂无可擦除的本地卷'}
              </div>
            )}

            <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-line pt-4">
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <span className="text-muted">擦除模式：</span>
                {WIPE_MODES.map((m) => {
                  const meta = getPassModeMeta(m);
                  return (
                    <button
                      key={m}
                      type="button"
                      disabled={busy}
                      className={`rs-btn rs-btn-sm ${wipeMode === m ? 'rs-btn-primary' : ''}`}
                      onClick={() => setWipeMode(m)}
                      title={meta.description}
                    >
                      {meta.shortLabel}
                    </button>
                  );
                })}
              </div>

              <button
                type="button"
                className="rs-btn rs-btn-danger"
                disabled={
                  busy ||
                  !selectedVolume ||
                  !selectedVolume.eligible ||
                  selectedVolume.plannedWriteBytes <= 0
                }
                onClick={() => {
                  setAcknowledged(false);
                  setConfirmKind('freeSpace');
                }}
              >
                <ShieldAlert size={14} />
                开始擦除空闲空间
              </button>
            </div>
          </section>

          {wipeReport && (
            <section className="rs-card p-4 text-xs">
              <div className="flex flex-wrap items-center gap-2">
                <span className={`rs-pill ${formatShredPhaseMeta(wipeReport.phase).className}`}>
                  {formatShredPhaseMeta(wipeReport.phase).label}
                </span>
                <span className="text-sm font-medium">
                  已写入 {formatBytes(wipeReport.writtenBytes)} · 清理分片{' '}
                  {wipeReport.chunksRemoved}/{wipeReport.chunksCreated}
                </span>
                <span className="ml-auto text-muted tabular-nums">
                  {formatDuration(wipeReport.elapsedMs)}
                </span>
              </div>
              {wipeReport.stopReason && (
                <div className="mt-2 text-muted">{wipeReport.stopReason}</div>
              )}
              {wipeReport.leftoverWarning && (
                <div className="mt-2 text-danger">{wipeReport.leftoverWarning}</div>
              )}
            </section>
          )}
        </div>
      )}

      {confirmKind && (
        <div
          className="fixed inset-0 z-50 grid place-items-center bg-black/40 p-6"
          onClick={() => {
            if (!busy) {
              setConfirmKind(null);
              setAcknowledged(false);
            }
          }}
        >
          <div
            className="rs-card flex w-full max-w-lg flex-col shadow-2xl"
            role="dialog"
            aria-modal="true"
            aria-labelledby="shred-confirm-title"
            onClick={(e) => e.stopPropagation()}
          >
            <header className="flex items-start gap-3 border-b border-line px-5 py-4">
              <TriangleAlert size={18} className="mt-0.5 shrink-0 text-danger" />
              <div className="min-w-0 flex-1">
                <h2 id="shred-confirm-title" className="text-base font-semibold">
                  {confirmKind === 'files'
                    ? '不可逆确认：彻底粉碎文件'
                    : '不可逆确认：擦除卷空闲空间'}
                </h2>
                <p className="mt-0.5 text-xs text-muted">
                  此操作绕过系统回收站，执行期间不会再弹出额外确认框。
                </p>
              </div>
              <button
                type="button"
                className="rs-btn rs-btn-ghost rs-btn-sm px-1.5"
                aria-label="关闭"
                onClick={() => {
                  setConfirmKind(null);
                  setAcknowledged(false);
                }}
              >
                <X size={15} />
              </button>
            </header>

            <div className="flex flex-col gap-3 px-5 py-4 text-xs">
              {confirmKind === 'files' ? (
                <div className="rounded-card border border-line bg-hover/40 px-4 py-3 text-muted">
                  <div>
                    待粉碎文件：<span className="font-semibold text-fg">{checkedFileItems.length}</span> 个（总计{' '}
                    <span className="font-semibold text-fg">{formatBytes(checkedBytes)}</span>）
                  </div>
                  <div className="mt-1">
                    覆写模式：<span className="text-fg">{getPassModeMeta(fileMode).label}</span>
                  </div>
                </div>
              ) : (
                selectedVolume && (
                  <div className="rounded-card border border-line bg-hover/40 px-4 py-3 text-muted">
                    <div>
                      目标卷：<span className="font-mono font-semibold text-fg">{selectedVolume.volumeRoot}</span>
                    </div>
                    <div className="mt-1">
                      预计写入：<span className="font-semibold text-fg">{formatBytes(selectedVolume.plannedWriteBytes)}</span>
                      （保留安全余量 {formatBytes(selectedVolume.reserveBytes)}）
                    </div>
                    <div className="mt-1">
                      擦除模式：<span className="text-fg">{getPassModeMeta(wipeMode).label}</span>
                    </div>
                  </div>
                )
              )}

              {confirmHasSystemDrive && (
                <Notice tone="danger" title="系统盘额外风险提示">
                  目标位于系统盘，请确保没有正在进行的系统更新、休眠或数据库大事务，并注意预留余量。
                </Notice>
              )}

              <label className="flex cursor-pointer items-start gap-2.5 rounded-card border border-danger/35 bg-danger/5 px-3.5 py-2.5">
                <Checkbox
                  checked={acknowledged}
                  label="不可恢复声明"
                  onChange={setAcknowledged}
                />
                <span className="leading-relaxed text-fg">
                  我已确认：所选数据将被覆写并永久移除，绕过回收站且无法恢复，并知悉 SSD/APFS 物理特性限制。
                </span>
              </label>
            </div>

            <footer className="flex justify-end gap-2 border-t border-line px-5 py-3">
              <button
                type="button"
                className="rs-btn"
                onClick={() => {
                  setConfirmKind(null);
                  setAcknowledged(false);
                }}
              >
                取消
              </button>
              <button
                type="button"
                className="rs-btn rs-btn-danger"
                disabled={
                  confirmKind === 'files'
                    ? !canConfirmIrreversibleShred({
                        acknowledged,
                        allowedCount: checkedFileItems.length,
                        busy,
                      })
                    : !canConfirmFreeSpaceWipe({
                        acknowledged,
                        volume: selectedVolume,
                        busy,
                      })
                }
                onClick={() =>
                  void (confirmKind === 'files'
                    ? handleConfirmFileShred()
                    : handleConfirmFreeSpaceWipe())
                }
              >
                确认开始不可逆操作
              </button>
            </footer>
          </div>
        </div>
      )}
    </div>
  );
}
