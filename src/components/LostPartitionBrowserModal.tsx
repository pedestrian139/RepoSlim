import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  ChevronRight,
  Download,
  File,
  Folder,
  FolderOpen,
  LoaderCircle,
  RefreshCw,
  ShieldAlert,
  Square,
  TriangleAlert,
  X,
} from 'lucide-react';
import { formatBytes, formatTimestamp, toErrorMessage } from '../lib/format';
import type { DiskSmartEntry } from '../lib/diskSmart';
import {
  formatCandidateFsLabel,
  isDiskFingerprintChangedError,
  isExportDirOnSamePhysicalDisk,
  isWorkerIdleDisconnectedError,
} from '../lib/partSearch';
import {
  onPartSearchExportProgress,
  openInFileManager,
  pickDirectory,
  recoveryPartSearchBrowseDir,
  recoveryPartSearchCancel,
  recoveryPartSearchExportFiles,
} from '../lib/tauri';
import type {
  LiveDirEntry,
  LiveDirListing,
  LiveExportRequest,
  PartitionCandidate,
  PartSearchExportProgressEvent,
  PartSearchExportResult,
} from '../types/partSearch';
import { Checkbox } from './Checkbox';
import type { ToastInput } from './DynamicIslandToast';
import { Notice } from './Notice';

type BreadcrumbNode = {
  name: string;
  nodeId: number | null;
  noFatChain: boolean;
};

type Props = {
  open: boolean;
  diskNumber: number;
  sourceDisk: DiskSmartEntry | null;
  candidate: PartitionCandidate | null;
  onClose: () => void;
  onFingerprintInvalidated: (reason: string) => void;
  onBusyChange: (busy: boolean) => void;
  onNotify: (toast: ToastInput) => void;
};

const ROOT_CRUMB: BreadcrumbNode = {
  name: '根目录',
  nodeId: null,
  noFatChain: false,
};

function joinRelativePath(crumbs: ReadonlyArray<BreadcrumbNode>, entryName: string): string {
  const dirs = crumbs.slice(1).map((c) => c.name.trim()).filter(Boolean);
  return dirs.length > 0 ? `${dirs.join('/')}/${entryName}` : entryName;
}

export function LostPartitionBrowserModal({
  open,
  diskNumber,
  sourceDisk,
  candidate,
  onClose,
  onFingerprintInvalidated,
  onBusyChange,
  onNotify,
}: Props) {
  const [breadcrumbs, setBreadcrumbs] = useState<BreadcrumbNode[]>([ROOT_CRUMB]);
  const [listing, setListing] = useState<LiveDirListing | null>(null);
  const [loading, setLoading] = useState(false);
  const [browseError, setBrowseError] = useState<string | null>(null);
  const [idleDisconnected, setIdleDisconnected] = useState(false);
  const [fingerprintInvalid, setFingerprintInvalid] = useState(false);

  const [selectedFiles, setSelectedFiles] = useState<Record<string, LiveExportRequest>>({});
  const [exportPanelOpen, setExportPanelOpen] = useState(false);
  const [exportDestDir, setExportDestDir] = useState('');
  const [exporting, setExporting] = useState(false);
  const [cancellingExport, setCancellingExport] = useState(false);
  const [exportProgress, setExportProgress] = useState<PartSearchExportProgressEvent | null>(null);
  const [exportResult, setExportResult] = useState<PartSearchExportResult | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);

  const mountedRef = useRef(true);
  const browseReqSeqRef = useRef(0);
  const exportingRef = useRef(false);
  const exportUnlistenRef = useRef<(() => void) | null>(null);
  const invalidatedCallbackRef = useRef(onFingerprintInvalidated);
  invalidatedCallbackRef.current = onFingerprintInvalidated;

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (exportUnlistenRef.current) {
        exportUnlistenRef.current();
        exportUnlistenRef.current = null;
      }
    };
  }, []);

  useEffect(() => {
    onBusyChange(exporting);
  }, [exporting, onBusyChange]);

  const loadDirectory = useCallback(
    async (nodeId: number | null, noFatChain: boolean, targetCandidateId: string) => {
      const seq = ++browseReqSeqRef.current;
      setLoading(true);
      setBrowseError(null);
      setIdleDisconnected(false);
      setFingerprintInvalid(false);
      try {
        const res = await recoveryPartSearchBrowseDir(
          diskNumber,
          targetCandidateId,
          nodeId,
          noFatChain,
        );
        if (!mountedRef.current || seq !== browseReqSeqRef.current) return;
        setListing(res);
      } catch (e) {
        if (!mountedRef.current || seq !== browseReqSeqRef.current) return;
        const msg = toErrorMessage(e);
        if (isDiskFingerprintChangedError(msg)) {
          setFingerprintInvalid(true);
          setBrowseError(msg);
          invalidatedCallbackRef.current(msg);
        } else if (isWorkerIdleDisconnectedError(msg)) {
          setIdleDisconnected(true);
          setBrowseError(msg);
        } else {
          setBrowseError(msg);
        }
      } finally {
        if (mountedRef.current && seq === browseReqSeqRef.current) {
          setLoading(false);
        }
      }
    },
    [diskNumber],
  );

  const candidateId = candidate?.id ?? null;

  useEffect(() => {
    if (!open || !candidateId) return;
    setBreadcrumbs([ROOT_CRUMB]);
    setListing(null);
    setSelectedFiles({});
    setExportPanelOpen(false);
    setExportProgress(null);
    setExportResult(null);
    setExportError(null);
    setIdleDisconnected(false);
    setFingerprintInvalid(false);
    void loadDirectory(null, false, candidateId);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, candidateId, diskNumber]);

  const currentCrumb = breadcrumbs[breadcrumbs.length - 1] ?? ROOT_CRUMB;

  const selectedList = useMemo(() => Object.values(selectedFiles), [selectedFiles]);
  const selectedTotalBytes = useMemo(
    () => selectedList.reduce((sum, item) => sum + Math.max(0, item.size), 0),
    [selectedList],
  );

  const sameDiskCheck = useMemo(
    () => isExportDirOnSamePhysicalDisk(exportDestDir, sourceDisk),
    [exportDestDir, sourceDisk],
  );

  const currentDirFiles = useMemo(
    () => (listing ? listing.entries.filter((e) => !e.isDir) : []),
    [listing],
  );

  const allCurrentFilesSelected = useMemo(() => {
    if (currentDirFiles.length === 0) return false;
    return currentDirFiles.every((f) => Boolean(selectedFiles[joinRelativePath(breadcrumbs, f.name)]));
  }, [currentDirFiles, selectedFiles, breadcrumbs]);

  if (!open || !candidate) return null;

  const handleEnterFolder = (entry: LiveDirEntry) => {
    if (loading || exporting || !entry.isDir) return;
    const nextCrumb: BreadcrumbNode = {
      name: entry.name,
      nodeId: entry.nodeId,
      noFatChain: Boolean(entry.noFatChain),
    };
    setBreadcrumbs((prev) => [...prev, nextCrumb]);
    void loadDirectory(nextCrumb.nodeId, nextCrumb.noFatChain, candidate.id);
  };

  const handleClickCrumb = (idx: number) => {
    if (loading || exporting || idx < 0 || idx >= breadcrumbs.length) return;
    const nextCrumbs = breadcrumbs.slice(0, idx + 1);
    const target = nextCrumbs[nextCrumbs.length - 1] ?? ROOT_CRUMB;
    setBreadcrumbs(nextCrumbs);
    void loadDirectory(target.nodeId, target.noFatChain, candidate.id);
  };

  const handleReconnectAndBrowse = () => {
    void loadDirectory(currentCrumb.nodeId, currentCrumb.noFatChain, candidate.id);
  };

  const handleToggleFile = (entry: LiveDirEntry, checked: boolean) => {
    if (entry.isDir) return;
    const relPath = joinRelativePath(breadcrumbs, entry.name);
    setSelectedFiles((prev) => {
      if (!checked) {
        if (!(relPath in prev)) return prev;
        const copy = { ...prev };
        delete copy[relPath];
        return copy;
      }
      return {
        ...prev,
        [relPath]: {
          nodeId: entry.nodeId,
          relativePath: relPath,
          size: entry.size,
          noFatChain: Boolean(entry.noFatChain),
        },
      };
    });
  };

  const handleSelectAllCurrentFiles = (checked: boolean) => {
    setSelectedFiles((prev) => {
      const next = { ...prev };
      for (const f of currentDirFiles) {
        const relPath = joinRelativePath(breadcrumbs, f.name);
        if (checked) {
          next[relPath] = {
            nodeId: f.nodeId,
            relativePath: relPath,
            size: f.size,
            noFatChain: Boolean(f.noFatChain),
          };
        } else {
          delete next[relPath];
        }
      }
      return next;
    });
  };

  const handlePickExportDir = async () => {
    try {
      const picked = await pickDirectory({
        title: '选择异盘应急导出目录（禁止选回源物理盘）',
        defaultPath: exportDestDir || undefined,
      });
      if (picked) {
        setExportDestDir(picked);
        setExportError(null);
      }
    } catch (e) {
      onNotify({ type: 'error', message: toErrorMessage(e) });
    }
  };

  const handleStartExport = async () => {
    if (
      exportingRef.current ||
      selectedList.length === 0 ||
      !exportDestDir.trim() ||
      sameDiskCheck.sameDisk ||
      fingerprintInvalid
    ) {
      return;
    }

    exportingRef.current = true;
    setExporting(true);
    setCancellingExport(false);
    setExportError(null);
    setExportResult(null);
    setExportProgress(null);
    setIdleDisconnected(false);

    let unlisten: (() => void) | null = null;
    try {
      unlisten = await onPartSearchExportProgress((evt) => {
        if (!mountedRef.current) return;
        if (evt.diskNumber !== diskNumber || evt.candidateId !== candidate.id) return;
        setExportProgress(evt);
      });
      if (!mountedRef.current) {
        unlisten();
        return;
      }
      exportUnlistenRef.current = unlisten;

      const result = await recoveryPartSearchExportFiles(
        diskNumber,
        candidate.id,
        selectedList,
        exportDestDir.trim(),
      );
      if (!mountedRef.current) return;
      setExportResult(result);
      if (result.cancelled) {
        onNotify({ type: 'warning', message: '已取消应急只读导出' });
      } else if (result.failedCount > 0 || result.partialCount > 0) {
        onNotify({
          type: 'warning',
          message: `导出完成：成功 ${result.succeededCount} 项（坏块降级 ${result.partialCount} 项），失败 ${result.failedCount} 项`,
        });
      } else {
        onNotify({
          type: 'success',
          message: `应急导出完成：成功 ${result.succeededCount} 个文件`,
        });
      }
    } catch (e) {
      if (!mountedRef.current) return;
      const msg = toErrorMessage(e);
      if (isDiskFingerprintChangedError(msg)) {
        setFingerprintInvalid(true);
        setExportError(msg);
        invalidatedCallbackRef.current(msg);
      } else if (isWorkerIdleDisconnectedError(msg)) {
        setIdleDisconnected(true);
        setExportError(msg);
      } else {
        setExportError(msg);
        onNotify({ type: 'error', message: `应急导出失败：${msg}` });
      }
    } finally {
      if (exportUnlistenRef.current) {
        exportUnlistenRef.current();
        exportUnlistenRef.current = null;
      } else if (unlisten) {
        unlisten();
      }
      exportingRef.current = false;
      if (mountedRef.current) {
        setExporting(false);
        setCancellingExport(false);
      }
    }
  };

  const handleCancelExport = async () => {
    if (!exporting || cancellingExport) return;
    setCancellingExport(true);
    try {
      await recoveryPartSearchCancel();
    } catch (e) {
      onNotify({ type: 'error', message: toErrorMessage(e) });
      setCancellingExport(false);
    }
  };

  const progressPercent =
    exportProgress && exportProgress.totalBytes > 0
      ? Math.min(100, Math.round((exportProgress.bytesWritten / exportProgress.totalBytes) * 100))
      : exportProgress && exportProgress.totalFiles > 0
        ? Math.min(100, Math.round((exportProgress.currentIndex / exportProgress.totalFiles) * 100))
        : 0;

  return (
    <div
      className="fixed inset-0 z-50 grid place-items-center bg-black/45 p-4"
      role="dialog"
      aria-modal="true"
      aria-label="在用目录树预览与应急只读导出"
    >
      <div className="rs-card flex h-[86vh] w-full max-w-4xl flex-col overflow-hidden">
        {/* Header */}
        <header className="flex items-start justify-between gap-3 border-b border-line px-5 py-3.5">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-base font-semibold text-fg">
                在用目录树预览（只读）
              </h2>
              <span className="rs-pill bg-accent/15 text-accent">
                {formatCandidateFsLabel(candidate.fsKind)}
              </span>
              {candidate.writebackEligibility.status === 'read_only_export_only' && (
                <span className="rs-pill bg-warn/15 text-warn">仅限只读导出</span>
              )}
            </div>
            <p className="mt-0.5 font-mono text-[11px] text-muted">
              PhysicalDrive{diskNumber} · 偏移 0x{candidate.startingOffset.toString(16).toUpperCase()} ·{' '}
              {formatBytes(candidate.partitionLength)}
              {candidate.volumeLabel ? ` · 卷标「${candidate.volumeLabel}」` : ''}
            </p>
          </div>
          <button
            type="button"
            className="rs-btn rs-btn-ghost rs-btn-sm px-1.5"
            disabled={exporting}
            aria-label="关闭目录预览"
            onClick={onClose}
          >
            <X size={16} />
          </button>
        </header>

        {/* Breadcrumb bar */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line bg-hover/30 px-5 py-2 text-xs">
          <nav className="flex min-w-0 flex-wrap items-center gap-1" aria-label="目录面包屑">
            {breadcrumbs.map((crumb, idx) => {
              const isLast = idx === breadcrumbs.length - 1;
              return (
                <span key={`${crumb.nodeId ?? 'root'}-${idx}`} className="inline-flex items-center gap-1">
                  {idx > 0 && <ChevronRight size={12} className="text-muted" />}
                  <button
                    type="button"
                    className={`rounded px-1.5 py-0.5 ${
                      isLast
                        ? 'font-medium text-fg'
                        : 'text-muted hover:bg-hover hover:text-fg'
                    }`}
                    disabled={loading || exporting || isLast}
                    onClick={() => handleClickCrumb(idx)}
                  >
                    {crumb.name}
                  </button>
                </span>
              );
            })}
          </nav>
          <div className="flex shrink-0 items-center gap-2">
            <button
              type="button"
              className="rs-btn rs-btn-sm"
              disabled={loading || exporting || fingerprintInvalid}
              onClick={handleReconnectAndBrowse}
            >
              <RefreshCw size={12} className={loading ? 'animate-spin' : ''} />
              刷新本层
            </button>
          </div>
        </div>

        {/* Body */}
        <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto px-5 py-3.5 text-xs">
          {candidate.writebackEligibility.status === 'read_only_export_only' && (
            <Notice tone="warn" title="该候选仅支持只读预览与异盘导出">
              {candidate.writebackEligibility.reason}
            </Notice>
          )}

          {fingerprintInvalid && (
            <Notice tone="danger" title="检测到磁盘分区状态已变化，旧扫描结果已失效">
              <div className="flex flex-col gap-2">
                <p>
                  为防止读取错位或损坏数据，当前候选列表已被清空。请关闭预览窗口并重新执行只读扫描。
                </p>
                {browseError && <p className="font-mono text-[11px]">{browseError}</p>}
                <div>
                  <button type="button" className="rs-btn rs-btn-danger rs-btn-sm" onClick={onClose}>
                    关闭并重新扫描
                  </button>
                </div>
              </div>
            </Notice>
          )}

          {!fingerprintInvalid && idleDisconnected && (
            <Notice tone="warn" title="只读会话空闲休眠已自动退出">
              <div className="flex flex-col gap-2">
                <p>
                  底层只读提权助手因长时间空闲已自动释放句柄，点击下方按钮可一键重新建立只读会话并继续浏览当前目录。
                </p>
                <div>
                  <button
                    type="button"
                    className="rs-btn rs-btn-primary rs-btn-sm"
                    disabled={loading}
                    onClick={handleReconnectAndBrowse}
                  >
                    <RefreshCw size={12} />
                    重新连接并继续浏览
                  </button>
                </div>
              </div>
            </Notice>
          )}

          {!fingerprintInvalid && !idleDisconnected && browseError && (
            <Notice tone="danger" title="目录读取失败">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span>{browseError}</span>
                <button
                  type="button"
                  className="rs-btn rs-btn-sm"
                  disabled={loading}
                  onClick={handleReconnectAndBrowse}
                >
                  重试
                </button>
              </div>
            </Notice>
          )}

          {listing?.truncated && (
            <Notice tone="warn" title="单层目录条目超过预览上限，已截断展示前 1000 条">
              为保障内存安全与响应速度，本视图仅展示当前单层目录的前 1000 条活跃条目，不会自动递归扫爆整盘。
            </Notice>
          )}

          {listing && listing.warnings.length > 0 && (
            <Notice tone="warn" title="目录解析提示">
              <ul className="list-disc space-y-0.5 pl-4 text-[11px]">
                {listing.warnings.map((w, i) => (
                  <li key={i}>{w}</li>
                ))}
              </ul>
            </Notice>
          )}

          {/* Directory table */}
          {loading ? (
            <div className="flex items-center justify-center gap-2 py-12 text-muted">
              <LoaderCircle size={16} className="animate-spin" />
              正在按需读取单层目录条目…
            </div>
          ) : listing && !fingerprintInvalid ? (
            listing.entries.length === 0 ? (
              <div className="rounded-card border border-line py-10 text-center text-muted">
                当前目录为空（或无活跃条目）
              </div>
            ) : (
              <div className="overflow-x-auto rounded-card border border-line">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-line bg-hover/40 text-muted">
                    <tr>
                      <th className="w-9 px-3 py-2">
                        <Checkbox
                          checked={allCurrentFilesSelected}
                          disabled={currentDirFiles.length === 0 || exporting}
                          label="全选本层文件"
                          onChange={handleSelectAllCurrentFiles}
                        />
                      </th>
                      <th className="px-3 py-2 font-medium">名称</th>
                      <th className="w-28 px-3 py-2 text-right font-medium">大小</th>
                      <th className="w-40 px-3 py-2 text-right font-medium">修改时间</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line">
                    {listing.entries.map((entry) => {
                      const relPath = joinRelativePath(breadcrumbs, entry.name);
                      const checked = !entry.isDir && Boolean(selectedFiles[relPath]);
                      return (
                        <tr
                          key={`${entry.nodeId}-${entry.name}-${entry.isDir ? 'd' : 'f'}`}
                          className={
                            entry.isDir
                              ? 'cursor-pointer hover:bg-hover/50'
                              : checked
                                ? 'bg-accent/5 hover:bg-accent/10'
                                : 'hover:bg-hover/40'
                          }
                          onClick={() => {
                            if (entry.isDir) {
                              handleEnterFolder(entry);
                            } else if (!exporting) {
                              handleToggleFile(entry, !checked);
                            }
                          }}
                        >
                          <td className="px-3 py-1.5">
                            {entry.isDir ? (
                              <span className="inline-block w-4" />
                            ) : (
                              <Checkbox
                                checked={checked}
                                disabled={exporting}
                                label={`选择文件 ${entry.name}`}
                                onChange={(next) => handleToggleFile(entry, next)}
                              />
                            )}
                          </td>
                          <td className="px-3 py-1.5">
                            <div className="flex min-w-0 items-center gap-2">
                              {entry.isDir ? (
                                <Folder size={14} className="shrink-0 text-accent" />
                              ) : (
                                <File size={14} className="shrink-0 text-muted" />
                              )}
                              <span className="truncate text-fg" title={entry.name}>
                                {entry.name}
                              </span>
                            </div>
                          </td>
                          <td className="px-3 py-1.5 text-right font-mono tabular-nums text-muted">
                            {entry.isDir ? '文件夹' : formatBytes(entry.size)}
                          </td>
                          <td className="px-3 py-1.5 text-right font-mono tabular-nums text-muted">
                            {entry.modifiedMs ? formatTimestamp(entry.modifiedMs) : '—'}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )
          ) : null}

          {/* Export Drawer */}
          {exportPanelOpen && (
            <section className="rounded-card border border-line bg-hover/25 p-3.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="font-semibold text-fg">
                  零写盘应急只读导出（已选 {selectedList.length} 项 ·{' '}
                  {formatBytes(selectedTotalBytes)}）
                </div>
                {!exporting && (
                  <button
                    type="button"
                    className="rs-btn rs-btn-ghost rs-btn-sm"
                    onClick={() => setExportPanelOpen(false)}
                  >
                    收起
                  </button>
                )}
              </div>

              <div className="mt-2.5 flex flex-col gap-2">
                <label className="flex flex-col gap-1">
                  <span className="text-muted">
                    导出目标目录（必须选择<strong>其他物理盘</strong>，严禁同盘覆写）
                  </span>
                  <div className="flex gap-2">
                    <input
                      type="text"
                      className="rs-input min-w-0 flex-1 font-mono text-xs"
                      placeholder="例如：F:\RepoSlimRescue"
                      disabled={exporting}
                      value={exportDestDir}
                      onChange={(e) => setExportDestDir(e.target.value)}
                    />
                    <button
                      type="button"
                      className="rs-btn shrink-0"
                      disabled={exporting}
                      onClick={() => void handlePickExportDir()}
                    >
                      <FolderOpen size={13} />
                      选择目录
                    </button>
                  </div>
                </label>

                {sameDiskCheck.sameDisk && (
                  <div className="flex items-start gap-2 rounded-card border border-danger/50 bg-danger/10 px-3 py-2 text-danger">
                    <ShieldAlert size={14} className="mt-0.5 shrink-0" />
                    <span>
                      防呆拦截：目标盘符 <strong>{sameDiskCheck.matchedDrive}</strong> 与源物理盘{' '}
                      <code>PhysicalDrive{diskNumber}</code> 属于同一块物理硬盘，禁止同盘导出以防覆写！请选择其他物理盘目录。
                    </span>
                  </div>
                )}

                {exportError && (
                  <Notice tone="danger" title="应急导出异常">
                    {exportError}
                  </Notice>
                )}

                {(exporting || exportProgress) && (
                  <div className="rounded-card border border-line bg-card p-3">
                    <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                      <div className="flex items-center gap-2 font-medium text-fg">
                        {exporting && <LoaderCircle size={13} className="animate-spin text-accent" />}
                        <span>
                          {exporting ? '正在只读流式导出…' : `导出状态：${exportProgress?.phase ?? 'completed'}`}
                        </span>
                        {exportProgress && (
                          <span className="font-mono text-muted">
                            {exportProgress.currentIndex} / {exportProgress.totalFiles}
                          </span>
                        )}
                      </div>
                      <div className="flex items-center gap-2">
                        <span className="font-mono tabular-nums text-fg">{progressPercent}%</span>
                        {exporting && (
                          <button
                            type="button"
                            className="rs-btn rs-btn-sm"
                            disabled={cancellingExport}
                            onClick={() => void handleCancelExport()}
                          >
                            <Square size={11} />
                            {cancellingExport ? '正在取消…' : '取消导出'}
                          </button>
                        )}
                      </div>
                    </div>
                    <div className="mt-2 h-2 overflow-hidden rounded-full bg-hover">
                      <div
                        className="h-full bg-accent transition-all duration-200"
                        style={{ width: `${Math.max(exporting ? 2 : 0, progressPercent)}%` }}
                      />
                    </div>
                    {exportProgress && (
                      <div className="mt-1.5 flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted">
                        <span className="truncate">
                          {exportProgress.currentFileName || exportProgress.message || '准备中…'}
                        </span>
                        <span className="font-mono tabular-nums">
                          {formatBytes(exportProgress.bytesWritten)} /{' '}
                          {formatBytes(exportProgress.totalBytes)} · 成功{' '}
                          {exportProgress.succeededCount} / 失败 {exportProgress.failedCount}
                        </span>
                      </div>
                    )}
                  </div>
                )}

                {exportResult && (
                  <div className="flex flex-col gap-2 rounded-card border border-line bg-card p-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2 font-medium text-fg">
                        <span>
                          {exportResult.cancelled ? '导出已取消' : '应急导出回执'}
                        </span>
                        <span className="rs-pill bg-success/15 text-success">
                          成功 {exportResult.succeededCount}
                        </span>
                        {exportResult.partialCount > 0 && (
                          <span className="rs-pill bg-warn/15 text-warn">
                            坏块降级 {exportResult.partialCount}
                          </span>
                        )}
                        {exportResult.failedCount > 0 && (
                          <span className="rs-pill bg-danger/15 text-danger">
                            失败 {exportResult.failedCount}
                          </span>
                        )}
                      </div>
                      <button
                        type="button"
                        className="rs-btn rs-btn-sm"
                        onClick={() => void openInFileManager(exportResult.destDir)}
                      >
                        <FolderOpen size={12} />
                        打开导出目录
                      </button>
                    </div>
                    {exportResult.stopReason && (
                      <div className="flex items-center gap-1.5 text-[11px] text-warn">
                        <TriangleAlert size={12} />
                        {exportResult.stopReason}
                      </div>
                    )}
                    <div className="max-h-44 overflow-y-auto rounded-ctl border border-line">
                      <table className="w-full text-left text-[11px]">
                        <thead className="border-b border-line bg-hover/40 text-muted">
                          <tr>
                            <th className="px-2.5 py-1.5 font-medium">文件</th>
                            <th className="w-20 px-2.5 py-1.5 font-medium">状态</th>
                            <th className="w-24 px-2.5 py-1.5 text-right font-medium">写入</th>
                            <th className="px-2.5 py-1.5 font-medium">详情 / 路径</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-line">
                          {exportResult.items.map((item, idx) => (
                            <tr key={`${item.nodeId}-${idx}`}>
                              <td className="max-w-[180px] truncate px-2.5 py-1 font-mono text-fg" title={item.requestedPath}>
                                {item.requestedPath}
                              </td>
                              <td className="px-2.5 py-1">
                                {item.succeeded ? (
                                  item.partialBadBytes > 0 || item.fixupDegraded ? (
                                    <span className="rs-pill bg-warn/15 text-warn">部分</span>
                                  ) : (
                                    <span className="rs-pill bg-success/15 text-success">成功</span>
                                  )
                                ) : (
                                  <span className="rs-pill bg-danger/15 text-danger">失败</span>
                                )}
                              </td>
                              <td className="px-2.5 py-1 text-right font-mono tabular-nums text-muted">
                                {formatBytes(item.bytesWritten)}
                              </td>
                              <td className="max-w-[260px] truncate px-2.5 py-1 text-muted" title={item.error ?? item.savedPath ?? undefined}>
                                {item.succeeded ? (
                                  <>
                                    {item.savedPath}
                                    {item.partialBadBytes > 0 ? `（坏块 ${formatBytes(item.partialBadBytes)}）` : ''}
                                    {item.fixupDegraded ? '（Fixup 降级）' : ''}
                                  </>
                                ) : (
                                  <span className="text-danger">{item.error || '未知错误'}</span>
                                )}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}

                <div className="flex items-center justify-end gap-2">
                  <button
                    type="button"
                    className="rs-btn rs-btn-primary rs-btn-sm"
                    disabled={
                      exporting ||
                      selectedList.length === 0 ||
                      !exportDestDir.trim() ||
                      sameDiskCheck.sameDisk ||
                      fingerprintInvalid
                    }
                    onClick={() => void handleStartExport()}
                  >
                    {exporting ? (
                      <LoaderCircle size={12} className="animate-spin" />
                    ) : (
                      <Download size={12} />
                    )}
                    {exporting ? '正在导出…' : '确认开始只读导出'}
                  </button>
                </div>
              </div>
            </section>
          )}
        </div>

        {/* Footer */}
        <footer className="flex flex-wrap items-center justify-between gap-2 border-t border-line bg-hover/25 px-5 py-3 text-xs">
          <div className="flex flex-wrap items-center gap-2 text-muted">
            <span>
              已跨目录勾选 <strong className="text-fg">{selectedList.length}</strong> 个在用文件（
              {formatBytes(selectedTotalBytes)}）
            </span>
            {selectedList.length > 0 && !exporting && (
              <button
                type="button"
                className="rs-btn rs-btn-ghost rs-btn-sm"
                onClick={() => setSelectedFiles({})}
              >
                清空已选
              </button>
            )}
          </div>
          <div className="flex items-center gap-2">
            <button type="button" className="rs-btn" disabled={exporting} onClick={onClose}>
              关闭
            </button>
            <button
              type="button"
              className="rs-btn rs-btn-primary"
              disabled={exporting || selectedList.length === 0 || fingerprintInvalid}
              onClick={() => setExportPanelOpen(true)}
            >
              <Download size={14} />
              应急只读导出
            </button>
          </div>
        </footer>
      </div>
    </div>
  );
}
