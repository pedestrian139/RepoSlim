import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { UnlistenFn } from '@tauri-apps/api/event';
import {
  ChevronLeft,
  ChevronRight,
  Download,
  Eye,
  FileArchive,
  FolderOpen,
  HardDrive,
  LoaderCircle,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  Square,
  Trash2,
  X,
} from 'lucide-react';
import { formatBytes, toErrorMessage } from '../lib/format';
import {
  RECOVERY_CATEGORIES,
  RECOVERY_PAGE_SIZE,
  base64ToUint8Array,
  buildImagePartitionHints,
  buildRecoveryQuery,
  buildVolumeHints,
  calcScanProgressPercent,
  canConfirmRecoveryExport,
  formatHexDump,
  formatImageFormatLabel,
  formatRecoveryTimestamp,
  getDataEncodingMeta,
  getFileHealthMeta,
  isDeepScanAvailable,
  resolveEffectiveImageScanMode,
  resolveEffectiveScanMode,
  shouldMarkWorkerConnectedAfterOp,
  summarizeExportPreflight,
  type DeletedFileEntry,
  type ExportFilesResult,
  type ExportPathMode,
  type ExportPreflightReport,
  type FileHealth,
  type PreviewMode,
  type RecoveryCategoryKey,
  type RecoveryExportProgress,
  type RecoveryImageInfo,
  type RecoveryPage,
  type RecoveryPreviewResponse,
  type RecoveryScanMode,
  type RecoveryScanProgress,
  type RecoverySortField,
  type RecoverySortOrder,
  type RecoverySourceKind,
  type RecoveryVolumeListResponse,
} from '../lib/recovery';
import { getMediaKindMeta } from '../lib/shredder';
import {
  cancelRecoveryScan,
  clearRecoverySession,
  exportRecoveryFiles,
  inspectRecoveryImage,
  isUserCancelledUacError,
  listRecoveryVolumes,
  onRecoveryExportProgress,
  onRecoveryScanProgress,
  onWindowCloseRequested,
  openInFileManager,
  pickDirectory,
  pickRecoveryImageFile,
  preflightRecoveryExport,
  previewRecoveryFile,
  queryRecoveryEntries,
  releaseRecoveryWorker,
  startRecoveryScan,
} from '../lib/tauri';
import type { RuntimeOS } from '../types/contract';
import { Checkbox } from './Checkbox';
import type { ToastInput } from './DynamicIslandToast';
import { Notice } from './Notice';
import { Segmented } from './Segmented';

type Props = {
  active: boolean;
  os: RuntimeOS;
  onNotify: (input: ToastInput) => void;
  initialVolumeList?: RecoveryVolumeListResponse | null;
  initialImageInfo?: RecoveryImageInfo | null;
  initialSourceKind?: RecoverySourceKind;
  initialPage?: RecoveryPage | null;
  onOpenLostPartitionSearch?: () => void;
};

const HEALTH_BADGE_CLASS: Record<'success' | 'warning' | 'danger' | 'neutral', string> = {
  success: 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-300',
  warning: 'bg-amber-500/12 text-amber-700 dark:text-amber-300',
  danger: 'bg-rose-500/12 text-rose-700 dark:text-rose-300',
  neutral: 'bg-hover text-muted',
};

const PREVIEW_MODE_OPTIONS: { value: PreviewMode; label: string }[] = [
  { value: 'auto', label: '自动' },
  { value: 'text', label: '文本' },
  { value: 'hex', label: 'Hex' },
  { value: 'image', label: '图片' },
];

const PATH_MODE_OPTIONS: { value: ExportPathMode; label: string }[] = [
  { value: 'preserve_structure', label: '保留目录结构' },
  { value: 'flatten', label: '扁平导出' },
];

const SCAN_MODE_OPTIONS: { value: RecoveryScanMode; label: string }[] = [
  { value: 'quick', label: '快速扫描' },
  { value: 'deep', label: '深度签名扫描' },
];

const SOURCE_KIND_OPTIONS: { value: RecoverySourceKind; label: string }[] = [
  { value: 'live_volume', label: '本地逻辑卷' },
  { value: 'disk_image', label: '离线磁盘镜像' },
];

export function DataRecoveryView({
  active,
  os,
  onNotify,
  initialVolumeList = null,
  initialImageInfo = null,
  initialSourceKind,
  initialPage = null,
  onOpenLostPartitionSearch,
}: Props) {
  const isWindows = os === 'windows';

  // Source mode state (Windows defaults to live_volume; macOS/Linux directly use disk_image)
  const [sourceKind, setSourceKind] = useState<RecoverySourceKind>(() =>
    isWindows ? (initialSourceKind ?? 'live_volume') : 'disk_image',
  );
  const [activeSessionSourceKind, setActiveSessionSourceKind] = useState<RecoverySourceKind>(() =>
    isWindows ? (initialSourceKind ?? 'live_volume') : 'disk_image',
  );

  // Volume discovery state
  const [volumeList, setVolumeList] = useState<RecoveryVolumeListResponse | null>(
    initialVolumeList,
  );
  const [loadingVolumes, setLoadingVolumes] = useState(false);
  const [releasingWorker, setReleasingWorker] = useState(false);
  const [selectedDrive, setSelectedDrive] = useState<string | null>(
    () =>
      initialVolumeList?.volumes.find((v) => v.supported || v.deepScanSupported)?.driveLetter ??
      initialVolumeList?.volumes[0]?.driveLetter ??
      null,
  );

  // Offline disk image state
  const [imageInfo, setImageInfo] = useState<RecoveryImageInfo | null>(initialImageInfo);
  const [loadingImage, setLoadingImage] = useState(false);
  const [imageError, setImageError] = useState<string | null>(null);
  const [selectedPartitionIndex, setSelectedPartitionIndex] = useState<number | null>(
    () =>
      initialImageInfo?.partitions.find((p) => p.quickScanSupported || p.deepScanSupported)
        ?.index ??
      initialImageInfo?.partitions[0]?.index ??
      null,
  );

  const [scanMode, setScanMode] = useState<RecoveryScanMode>('quick');

  // Scan lifecycle state
  const [scanning, setScanning] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const [scanProgress, setScanProgress] = useState<RecoveryScanProgress | null>(null);
  const [scanVersion, setScanVersion] = useState(initialPage ? 1 : 0);
  const [scanError, setScanError] = useState<string | null>(null);

  // Backend filter & pagination state
  const [keywordInput, setKeywordInput] = useState('');
  const [debouncedKeyword, setDebouncedKeyword] = useState('');
  const [category, setCategory] = useState<RecoveryCategoryKey>('all');
  const [healthFilter, setHealthFilter] = useState<FileHealth | 'all'>('all');
  const [hideSystemMeta, setHideSystemMeta] = useState(true);
  const [sortBy, setSortBy] = useState<RecoverySortField>('modified');
  const [sortOrder, setSortOrder] = useState<RecoverySortOrder>('desc');
  const [pageIndex, setPageIndex] = useState(0);
  const [pageData, setPageData] = useState<RecoveryPage | null>(initialPage);
  const [loadingPage, setLoadingPage] = useState(false);

  // Cross-page selection & on-demand TRIM badge overrides
  const [selectedMap, setSelectedMap] = useState<Record<number, DeletedFileEntry>>({});
  const [trimOverrides, setTrimOverrides] = useState<Record<number, boolean>>({});

  // Safe whitelist preview state
  const [activeEntry, setActiveEntry] = useState<DeletedFileEntry | null>(null);
  const [previewMode, setPreviewMode] = useState<PreviewMode>('auto');
  const [previewData, setPreviewData] = useState<RecoveryPreviewResponse | null>(null);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewError, setPreviewError] = useState<string | null>(null);
  const [previewImageUrl, setPreviewImageUrl] = useState<string | null>(null);

  // Export modal & execution state
  const [exportModalOpen, setExportModalOpen] = useState(false);
  const [exportTargetDir, setExportTargetDir] = useState('');
  const [exportPathMode, setExportPathMode] = useState<ExportPathMode>('preserve_structure');
  const [exportPreflight, setExportPreflight] = useState<ExportPreflightReport | null>(null);
  const [preflightLoading, setPreflightLoading] = useState(false);
  const [allowSameVolume, setAllowSameVolume] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [exportProgress, setExportProgress] = useState<RecoveryExportProgress | null>(null);
  const [exportResult, setExportResult] = useState<ExportFilesResult | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);

  const initialLoadedRef = useRef(initialVolumeList !== null);
  const scanningRef = useRef(false);
  const exportingRef = useRef(false);
  const queryRequestIdRef = useRef(0);
  const previewRequestIdRef = useRef(0);

  const selectedVolume = useMemo(
    () => volumeList?.volumes.find((v) => v.driveLetter === selectedDrive) ?? null,
    [volumeList, selectedDrive],
  );
  const selectedPartition = useMemo(
    () => imageInfo?.partitions.find((p) => p.index === selectedPartitionIndex) ?? null,
    [imageInfo, selectedPartitionIndex],
  );
  const effectiveScanMode = useMemo(
    () =>
      sourceKind === 'live_volume'
        ? resolveEffectiveScanMode(selectedVolume, scanMode)
        : resolveEffectiveImageScanMode(selectedPartition, scanMode),
    [sourceKind, selectedVolume, selectedPartition, scanMode],
  );
  const canScanSelected = useMemo(() => {
    if (sourceKind === 'live_volume') {
      return Boolean(
        selectedVolume && (selectedVolume.supported || isDeepScanAvailable(selectedVolume)),
      );
    }
    return Boolean(
      imageInfo &&
        selectedPartition &&
        (selectedPartition.quickScanSupported || selectedPartition.deepScanSupported),
    );
  }, [sourceKind, selectedVolume, imageInfo, selectedPartition]);

  const volumeHints = useMemo(
    () =>
      sourceKind === 'live_volume'
        ? buildVolumeHints(selectedVolume, effectiveScanMode)
        : buildImagePartitionHints(imageInfo, selectedPartition, effectiveScanMode),
    [sourceKind, selectedVolume, imageInfo, selectedPartition, effectiveScanMode],
  );

  const selectedEntries = useMemo(() => Object.values(selectedMap), [selectedMap]);
  const selectedTotalBytes = useMemo(
    () => selectedEntries.reduce((sum, e) => sum + Math.max(0, e.fileSize), 0),
    [selectedEntries],
  );
  const selectedUnsupportedCount = useMemo(
    () => selectedEntries.filter((e) => !getDataEncodingMeta(e.encoding).exportable).length,
    [selectedEntries],
  );
  const selectedUncertainFragCount = useMemo(
    () => selectedEntries.filter((e) => Boolean(e.fragmentationUncertain)).length,
    [selectedEntries],
  );

  // Debounce keyword input (250ms) to avoid hammering backend query IPC.
  useEffect(() => {
    const timer = window.setTimeout(() => {
      setDebouncedKeyword(keywordInput);
      setPageIndex(0);
    }, 250);
    return () => window.clearTimeout(timer);
  }, [keywordInput]);

  // Mandatory Object URL lifecycle management for safe raster image previews.
  useEffect(() => {
    const payload = previewData?.payload;
    if (!payload || payload.kind !== 'raster_image') {
      setPreviewImageUrl(null);
      return;
    }
    let objectUrl: string | null = null;
    try {
      const bytes = base64ToUint8Array(payload.data_base64);
      const blob = new Blob([bytes], { type: payload.mime });
      objectUrl = URL.createObjectURL(blob);
      setPreviewImageUrl(objectUrl);
    } catch {
      setPreviewImageUrl(null);
    }
    return () => {
      if (objectUrl) {
        URL.revokeObjectURL(objectUrl);
      }
    };
  }, [previewData]);

  // Strict listener lifecycle for scan & export progress events.
  useEffect(() => {
    let alive = true;
    let unlistenScan: UnlistenFn | null = null;
    let unlistenExport: UnlistenFn | null = null;

    onRecoveryScanProgress((ev) => {
      if (alive) setScanProgress(ev);
    })
      .then((fn) => {
        if (alive) unlistenScan = fn;
        else fn();
      })
      .catch(() => {
        /* ignore outside Tauri */
      });

    onRecoveryExportProgress((ev) => {
      if (alive) setExportProgress(ev);
    })
      .then((fn) => {
        if (alive) unlistenExport = fn;
        else fn();
      })
      .catch(() => {
        /* ignore outside Tauri */
      });

    return () => {
      alive = false;
      if (unlistenScan) {
        unlistenScan();
        unlistenScan = null;
      }
      if (unlistenExport) {
        unlistenExport();
        unlistenExport = null;
      }
    };
  }, []);

  // Prevent accidental window close while export is actively writing files.
  useEffect(() => {
    if (!exporting) return;
    let alive = true;
    let unlisten: UnlistenFn | null = null;
    onWindowCloseRequested((event) => {
      event.preventDefault();
      onNotify({
        type: 'warning',
        message: '正在导出恢复文件，请先取消或等待导出完成后再关闭窗口',
      });
    })
      .then((fn) => {
        if (alive) unlisten = fn;
        else fn();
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
  }, [exporting, onNotify]);

  const loadVolumes = useCallback(
    async (notifyUser = false) => {
      setLoadingVolumes(true);
      try {
        const res = await listRecoveryVolumes();
        setVolumeList(res);
        setSelectedDrive((prev) => {
          if (prev && res.volumes.some((v) => v.driveLetter === prev)) return prev;
          return (
            res.volumes.find((v) => v.supported)?.driveLetter ??
            res.volumes[0]?.driveLetter ??
            null
          );
        });
        if (notifyUser) {
          onNotify({
            type: 'info',
            message: `已刷新逻辑卷，共检测到 ${res.volumes.length} 个卷`,
          });
        }
      } catch (e) {
        onNotify({ type: 'error', message: `获取卷列表失败：${toErrorMessage(e)}` });
      } finally {
        setLoadingVolumes(false);
      }
    },
    [onNotify],
  );

  useEffect(() => {
    if (!isWindows && sourceKind !== 'disk_image') {
      setSourceKind('disk_image');
    }
  }, [isWindows, sourceKind]);

  useEffect(() => {
    if (!active || !isWindows || sourceKind !== 'live_volume' || initialLoadedRef.current) return;
    initialLoadedRef.current = true;
    void loadVolumes(false);
  }, [active, isWindows, sourceKind, loadVolumes]);

  // Clear preview & selection helper on drive switch / rescan / session clear.
  const resetSelectionAndPreview = useCallback(() => {
    previewRequestIdRef.current += 1;
    setSelectedMap({});
    setTrimOverrides({});
    setActiveEntry(null);
    setPreviewData(null);
    setPreviewError(null);
    setPreviewLoading(false);
    setExportResult(null);
    setExportPreflight(null);
  }, []);

  // Backend paginated query.
  useEffect(() => {
    if (scanVersion === 0) return;
    const reqId = ++queryRequestIdRef.current;
    let alive = true;
    setLoadingPage(true);
    const query = buildRecoveryQuery({
      keyword: debouncedKeyword,
      category,
      healthFilter,
      hideSystemMeta,
      sortBy,
      sortOrder,
      pageIndex,
      pageSize: RECOVERY_PAGE_SIZE,
    });
    queryRecoveryEntries(query)
      .then((res) => {
        if (alive && reqId === queryRequestIdRef.current) {
          setPageData(res);
        }
      })
      .catch((e) => {
        if (alive && reqId === queryRequestIdRef.current) {
          onNotify({ type: 'error', message: `筛选查询失败：${toErrorMessage(e)}` });
        }
      })
      .finally(() => {
        if (alive && reqId === queryRequestIdRef.current) {
          setLoadingPage(false);
        }
      });
    return () => {
      alive = false;
    };
  }, [
    scanVersion,
    debouncedKeyword,
    category,
    healthFilter,
    hideSystemMeta,
    sortBy,
    sortOrder,
    pageIndex,
    onNotify,
  ]);

  const handleSelectDrive = useCallback(
    (driveLetter: string) => {
      if (scanning || exporting || driveLetter === selectedDrive) return;
      setSelectedDrive(driveLetter);
      const nextVol = volumeList?.volumes.find((v) => v.driveLetter === driveLetter) ?? null;
      if (nextVol && !nextVol.supported && nextVol.deepScanSupported) {
        setScanMode('deep');
      }
      setScanError(null);
    },
    [scanning, exporting, selectedDrive, volumeList],
  );

  const handleSelectPartition = useCallback(
    (partitionIndex: number) => {
      if (scanning || exporting || partitionIndex === selectedPartitionIndex) return;
      setSelectedPartitionIndex(partitionIndex);
      const nextPart = imageInfo?.partitions.find((p) => p.index === partitionIndex) ?? null;
      if (nextPart && !nextPart.quickScanSupported && nextPart.deepScanSupported) {
        setScanMode('deep');
      }
      setScanError(null);
    },
    [scanning, exporting, selectedPartitionIndex, imageInfo],
  );

  const handlePickImage = useCallback(async () => {
    if (scanning || exporting || loadingImage) return;
    try {
      const picked = await pickRecoveryImageFile();
      if (!picked) return;
      setLoadingImage(true);
      setImageError(null);
      setScanError(null);
      const info = await inspectRecoveryImage(picked);
      setImageInfo(info);
      const firstPart =
        info.partitions.find((p) => p.quickScanSupported || p.deepScanSupported) ??
        info.partitions[0] ??
        null;
      setSelectedPartitionIndex(firstPart?.index ?? null);
      if (firstPart && !firstPart.quickScanSupported && firstPart.deepScanSupported) {
        setScanMode('deep');
      }
      onNotify({
        type: 'info',
        message: `已加载 ${formatImageFormatLabel(info.format)} 镜像，识别到 ${info.partitions.length} 个分区`,
      });
    } catch (e) {
      const msg = toErrorMessage(e);
      setImageInfo(null);
      setSelectedPartitionIndex(null);
      setImageError(msg);
      onNotify({ type: 'error', message: `加载镜像失败：${msg}` });
    } finally {
      setLoadingImage(false);
    }
  }, [scanning, exporting, loadingImage, onNotify]);

  const handleStartScan = useCallback(async () => {
    if (scanningRef.current || exportingRef.current) return;
    const opSourceKind = sourceKind;

    if (opSourceKind === 'live_volume') {
      if (!selectedVolume) return;
      if (!selectedVolume.supported && !isDeepScanAvailable(selectedVolume)) {
        onNotify({
          type: 'warning',
          message:
            selectedVolume.unsupportedReason ?? '当前支持 NTFS、exFAT 与 FAT32 纯只读恢复引擎',
        });
        return;
      }
    } else if (!imageInfo || !selectedPartition) {
      onNotify({ type: 'warning', message: '请先选择离线磁盘镜像及待扫描分区' });
      return;
    }

    const modeToRun =
      opSourceKind === 'live_volume'
        ? resolveEffectiveScanMode(selectedVolume, scanMode)
        : resolveEffectiveImageScanMode(selectedPartition, scanMode);

    scanningRef.current = true;
    setScanning(true);
    setCancelling(false);
    setScanError(null);
    setScanProgress(null);
    resetSelectionAndPreview();
    setPageData(null);
    setPageIndex(0);

    try {
      const summary = await startRecoveryScan(
        opSourceKind === 'live_volume'
          ? {
              driveLetter: selectedVolume!.driveLetter,
              scanMode: modeToRun,
            }
          : {
              imageSource: {
                imagePath: imageInfo!.imagePath,
                partitionIndex: selectedPartition!.index,
                partitionOffset: selectedPartition!.startOffset,
                partitionLength: selectedPartition!.length,
                sectorSize: imageInfo!.sectorSize,
                format: imageInfo!.format,
              },
              scanMode: modeToRun,
            },
      );
      setActiveSessionSourceKind(opSourceKind);
      setVolumeList((prev) =>
        shouldMarkWorkerConnectedAfterOp(opSourceKind, prev)
          ? { ...prev!, workerConnected: true }
          : prev,
      );
      setScanVersion((v) => v + 1);
      if (summary.phase === 'cancelled') {
        onNotify({
          type: 'warning',
          message: `已取消扫描，保留已发现的 ${summary.stats.deletedFiles} 个可查条目`,
        });
      } else {
        onNotify({
          type: 'success',
          message: `扫描完成，共发现 ${summary.stats.deletedFiles} 条已删文件记录`,
        });
      }
    } catch (e) {
      const msg = toErrorMessage(e);
      if (opSourceKind === 'live_volume' && isUserCancelledUacError(msg)) {
        onNotify({ type: 'info', message: '已取消 UAC 只读授权，未对磁盘执行任何操作' });
      } else {
        setScanError(msg);
        onNotify({ type: 'error', message: msg });
        if (opSourceKind === 'live_volume' && volumeList && !volumeList.isElevated) {
          void loadVolumes(false);
        }
      }
    } finally {
      scanningRef.current = false;
      setScanning(false);
      setCancelling(false);
    }
  }, [
    sourceKind,
    selectedVolume,
    imageInfo,
    selectedPartition,
    scanMode,
    volumeList,
    loadVolumes,
    onNotify,
    resetSelectionAndPreview,
  ]);

  const handleCancel = useCallback(async () => {
    setCancelling(true);
    try {
      await cancelRecoveryScan();
    } catch {
      /* ignore cancel race */
    }
  }, []);

  const handleClearSession = useCallback(async () => {
    if (scanningRef.current || exportingRef.current) return;
    try {
      await clearRecoverySession();
      resetSelectionAndPreview();
      setPageData(null);
      setScanProgress(null);
      setScanError(null);
      setScanVersion(0);
      setPageIndex(0);
      onNotify({ type: 'info', message: '已释放恢复扫描缓存' });
    } catch (e) {
      onNotify({ type: 'error', message: toErrorMessage(e) });
    }
  }, [onNotify, resetSelectionAndPreview]);

  const handleReleaseWorker = useCallback(async () => {
    if (scanningRef.current || exportingRef.current || releasingWorker) return;
    setReleasingWorker(true);
    try {
      await releaseRecoveryWorker();
      setVolumeList((prev) => (prev ? { ...prev, workerConnected: false } : prev));
      onNotify({ type: 'info', message: '已释放只读提权助手' });
    } catch (e) {
      onNotify({ type: 'error', message: toErrorMessage(e) });
    } finally {
      setReleasingWorker(false);
    }
  }, [releasingWorker, onNotify]);

  const runPreview = useCallback(
    async (entry: DeletedFileEntry, mode: PreviewMode) => {
      const reqId = ++previewRequestIdRef.current;
      setActiveEntry(entry);
      setPreviewMode(mode);
      setPreviewLoading(true);
      setPreviewError(null);
      setPreviewData(null);
      try {
        const res = await previewRecoveryFile({ frn: entry.frn, mode });
        if (reqId !== previewRequestIdRef.current) return;
        setVolumeList((prev) =>
          shouldMarkWorkerConnectedAfterOp(activeSessionSourceKind, prev)
            ? { ...prev!, workerConnected: true }
            : prev,
        );
        setPreviewData(res);
        if (res.suspectedTrim === true) {
          setTrimOverrides((prev) => ({ ...prev, [entry.frn]: true }));
        }
      } catch (e) {
        if (reqId !== previewRequestIdRef.current) return;
        const msg = toErrorMessage(e);
        if (activeSessionSourceKind === 'live_volume' && isUserCancelledUacError(msg)) {
          onNotify({ type: 'info', message: '已取消 UAC 只读授权，未对磁盘执行读取' });
        } else {
          setPreviewError(msg);
          if (activeSessionSourceKind === 'live_volume' && volumeList && !volumeList.isElevated) {
            void loadVolumes(false);
          }
        }
      } finally {
        if (reqId === previewRequestIdRef.current) {
          setPreviewLoading(false);
        }
      }
    },
    [activeSessionSourceKind, volumeList, loadVolumes, onNotify],
  );

  const toggleSelectEntry = useCallback((entry: DeletedFileEntry) => {
    setSelectedMap((prev) => {
      if (prev[entry.frn]) {
        const next = { ...prev };
        delete next[entry.frn];
        return next;
      }
      return { ...prev, [entry.frn]: entry };
    });
  }, []);

  const toggleSelectCurrentPage = useCallback(() => {
    const items = pageData?.items ?? [];
    if (items.length === 0) return;
    setSelectedMap((prev) => {
      const allChecked = items.every((it) => Boolean(prev[it.frn]));
      const next = { ...prev };
      if (allChecked) {
        for (const it of items) delete next[it.frn];
      } else {
        for (const it of items) next[it.frn] = it;
      }
      return next;
    });
  }, [pageData]);

  const runPreflightForDir = useCallback(
    async (targetDir: string) => {
      const frns = Object.keys(selectedMap).map((k) => Number(k));
      if (!targetDir.trim() || frns.length === 0) return;
      setPreflightLoading(true);
      setExportError(null);
      setAllowSameVolume(false);
      try {
        const report = await preflightRecoveryExport({ targetDir, frns });
        setExportPreflight(report);
      } catch (e) {
        setExportPreflight(null);
        setExportError(toErrorMessage(e));
      } finally {
        setPreflightLoading(false);
      }
    },
    [selectedMap],
  );

  const handleOpenExport = useCallback(async () => {
    if (selectedEntries.length === 0 || scanningRef.current || exportingRef.current) return;
    setExportResult(null);
    setExportError(null);
    setExportPreflight(null);
    setAllowSameVolume(false);
    setExportModalOpen(true);

    if (exportTargetDir.trim()) {
      void runPreflightForDir(exportTargetDir);
      return;
    }

    try {
      const picked = await pickDirectory({ title: '选择恢复文件导出目录（强烈建议选择其他盘符）' });
      if (picked) {
        setExportTargetDir(picked);
        await runPreflightForDir(picked);
      }
    } catch (e) {
      setExportError(toErrorMessage(e));
    }
  }, [selectedEntries.length, exportTargetDir, runPreflightForDir]);

  const handlePickExportDir = useCallback(async () => {
    try {
      const picked = await pickDirectory({
        title: '选择恢复文件导出目录',
        defaultPath: exportTargetDir || undefined,
      });
      if (picked) {
        setExportTargetDir(picked);
        await runPreflightForDir(picked);
      }
    } catch (e) {
      setExportError(toErrorMessage(e));
    }
  }, [exportTargetDir, runPreflightForDir]);

  const handleConfirmExport = useCallback(async () => {
    if (
      !canConfirmRecoveryExport({
        preflight: exportPreflight,
        allowSameVolume,
        exporting: exportingRef.current,
      })
    ) {
      return;
    }
    const frns = selectedEntries.map((e) => e.frn);
    exportingRef.current = true;
    setExporting(true);
    setExportError(null);
    setExportProgress(null);

    try {
      const res = await exportRecoveryFiles({
        targetDir: exportTargetDir,
        frns,
        pathMode: exportPathMode,
        allowSameVolume,
      });
      setVolumeList((prev) =>
        shouldMarkWorkerConnectedAfterOp(activeSessionSourceKind, prev)
          ? { ...prev!, workerConnected: true }
          : prev,
      );
      setExportResult(res);
      if (res.cancelled) {
        onNotify({ type: 'warning', message: '已取消导出' });
      } else if (res.partialCount > 0) {
        onNotify({
          type: 'warning',
          message: `导出完成：成功 ${res.succeededCount} 项（其中 ${res.partialCount} 项含坏块补零），失败 ${res.failedCount} 项`,
        });
      } else if (res.failedCount > 0) {
        onNotify({
          type: 'warning',
          message: `导出完成：成功 ${res.succeededCount} 项，失败 ${res.failedCount} 项`,
        });
      } else {
        onNotify({
          type: 'success',
          message: `已成功导出 ${res.succeededCount} 个文件`,
        });
      }
    } catch (e) {
      const msg = toErrorMessage(e);
      if (activeSessionSourceKind === 'live_volume' && isUserCancelledUacError(msg)) {
        onNotify({ type: 'info', message: '已取消 UAC 只读授权，未对磁盘执行导出' });
      } else {
        setExportError(msg);
        onNotify({ type: 'error', message: `导出失败：${msg}` });
        if (activeSessionSourceKind === 'live_volume' && volumeList && !volumeList.isElevated) {
          void loadVolumes(false);
        }
      }
    } finally {
      exportingRef.current = false;
      setExporting(false);
    }
  }, [
    activeSessionSourceKind,
    exportPreflight,
    allowSameVolume,
    selectedEntries,
    exportTargetDir,
    exportPathMode,
    volumeList,
    loadVolumes,
    onNotify,
  ]);

  const pageItems = pageData?.items ?? [];
  const totalMatched = pageData?.totalMatched ?? 0;
  const totalPages = Math.max(1, Math.ceil(totalMatched / RECOVERY_PAGE_SIZE));
  const allCurrentPageChecked =
    pageItems.length > 0 && pageItems.every((it) => Boolean(selectedMap[it.frn]));
  const scanPercent = calcScanProgressPercent(scanProgress);
  const preflightSummary = exportPreflight ? summarizeExportPreflight(exportPreflight) : null;
  const canConfirmExport = canConfirmRecoveryExport({
    preflight: exportPreflight,
    allowSameVolume,
    exporting,
  });

  return (
    <div className="rs-page flex h-full flex-col gap-3 overflow-y-auto">
      <header className="flex shrink-0 flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-lg font-semibold">
            {isWindows ? '数据恢复（纯只读）' : '数据恢复 · 离线磁盘镜像（.img / .vhd / .vhdx）'}
          </h1>
          <p className="mt-0.5 text-xs text-muted">
            {isWindows
              ? '全程仅以只读方式访问逻辑卷或离线镜像，不写入、不锁盘，支持已删文件与清空回收站条目还原。'
              : '原生只读解析裸镜像与虚拟磁盘（免提权、零写入、不锁文件）；本地裸逻辑卷扫描仅支持 Windows，离线镜像恢复双端可用。'}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {isWindows && (
            <Segmented
              label="恢复来源"
              options={SOURCE_KIND_OPTIONS}
              value={sourceKind}
              onChange={(next) => {
                if (scanning || exporting) return;
                setSourceKind(next);
                setScanError(null);
              }}
            />
          )}
          <button
            type="button"
            className="rs-btn rs-btn-sm"
            disabled={scanning || exporting}
            onClick={() => {
              if (!isWindows) {
                onNotify({
                  type: 'info',
                  message:
                    '无快照丢失分区搜索与写回仅支持 Windows 物理磁盘；当前平台可使用离线镜像恢复。',
                });
                return;
              }
              onOpenLostPartitionSearch?.();
            }}
          >
            <Search size={13} />
            丢失分区搜索
          </button>
          {isWindows && volumeList && !volumeList.isElevated && volumeList.workerConnected && (
            <>
              <span className="rs-pill bg-emerald-500/12 text-emerald-700 dark:text-emerald-300">
                只读提权助手已就绪
              </span>
              <button
                type="button"
                className="rs-btn rs-btn-sm"
                disabled={scanning || exporting || releasingWorker}
                onClick={() => void handleReleaseWorker()}
              >
                释放提权助手
              </button>
            </>
          )}
          {isWindows && sourceKind === 'live_volume' && (
            <button
              type="button"
              className="rs-btn rs-btn-sm"
              disabled={loadingVolumes || scanning || exporting}
              onClick={() => void loadVolumes(true)}
            >
              <RefreshCw size={13} className={loadingVolumes ? 'animate-spin' : ''} />
              刷新卷列表
            </button>
          )}
          <button
            type="button"
            className="rs-btn rs-btn-sm"
            disabled={scanning || exporting || scanVersion === 0}
            onClick={() => void handleClearSession()}
          >
            <Trash2 size={13} />
            清空缓存
          </button>
        </div>
      </header>

      {isWindows &&
        sourceKind === 'live_volume' &&
        volumeList &&
        !volumeList.isElevated &&
        !volumeList.workerConnected && (
          <Notice tone="info" title="按需免重启 UAC 只读授权">
            首次扫描将请求一次 UAC 只读授权，无需重启 RepoSlim；扫描与导出结束后自动释放卷锁。
          </Notice>
        )}

      {/* Top Volume or Offline Image Selector */}
      <section className="rs-card flex shrink-0 flex-col gap-2.5 p-3">
        <div className="flex flex-wrap items-center gap-2">
          {sourceKind === 'live_volume' && isWindows ? (
            volumeList && volumeList.volumes.length > 0 ? (
              volumeList.volumes.map((vol) => {
                const selected = vol.driveLetter === selectedDrive;
                const media = getMediaKindMeta(vol.mediaKind);
                return (
                  <button
                    key={vol.driveLetter}
                    type="button"
                    disabled={scanning || exporting}
                    onClick={() => handleSelectDrive(vol.driveLetter)}
                    className={`flex min-w-[168px] flex-col items-start rounded-card border px-3 py-2 text-left text-xs transition ${
                      selected
                        ? 'border-accent bg-accent/8'
                        : 'border-line bg-transparent hover:bg-hover'
                    }`}
                  >
                    <div className="flex w-full items-center justify-between gap-2">
                      <span className="flex items-center gap-1.5 font-semibold text-fg">
                        <HardDrive size={13} />
                        {vol.driveLetter} {vol.label ? `(${vol.label})` : ''}
                      </span>
                      <span
                        className={`rs-pill ${
                          vol.supported
                            ? 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-300'
                            : vol.deepScanSupported
                              ? 'bg-amber-500/12 text-amber-700 dark:text-amber-300'
                              : 'bg-hover text-muted'
                        }`}
                      >
                        {vol.filesystem ?? (vol.deepScanSupported ? 'RAW' : '未知')}
                      </span>
                    </div>
                    <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[11px] text-muted">
                      <span>{formatBytes(vol.totalBytes)}</span>
                      <span>·</span>
                      <span>{media.label}</span>
                      {vol.isRemovable && <span className="rs-pill bg-hover text-muted">可移动</span>}
                      {vol.dirtyBit === 'dirty' && (
                        <span className="rs-pill bg-amber-500/12 text-amber-700 dark:text-amber-300">
                          脏卷
                        </span>
                      )}
                    </div>
                  </button>
                );
              })
            ) : (
              <div className="py-1 text-xs text-muted">
                {loadingVolumes ? '正在枚举本地逻辑卷与可移动介质…' : '暂未检测到可用逻辑卷'}
              </div>
            )
          ) : (
            <div className="flex min-w-0 flex-1 flex-col gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  className="rs-btn rs-btn-sm"
                  disabled={loadingImage || scanning || exporting}
                  onClick={() => void handlePickImage()}
                >
                  {loadingImage ? (
                    <LoaderCircle size={13} className="animate-spin" />
                  ) : (
                    <FileArchive size={13} />
                  )}
                  {imageInfo ? '更换镜像文件' : '选择镜像文件'}
                </button>
                {imageInfo ? (
                  <div className="flex min-w-0 flex-wrap items-center gap-1.5 text-xs text-muted">
                    <span className="rs-pill bg-accent/12 text-accent">
                      {formatImageFormatLabel(imageInfo.format)}
                    </span>
                    <span
                      className="max-w-[340px] truncate font-mono text-fg"
                      title={imageInfo.imagePath}
                    >
                      {imageInfo.imagePath}
                    </span>
                    <span>· 虚拟容量 {formatBytes(imageInfo.virtualDiskSize)}</span>
                    <span>· 扇区 {imageInfo.sectorSize} B</span>
                  </div>
                ) : (
                  <span className="text-xs text-muted">
                    支持 .img / .raw / .dd / .vhd / .vhdx（免提权、严格只读、不跟随差异盘父路径）
                  </span>
                )}
              </div>
              {imageInfo && imageInfo.partitions.length > 0 && (
                <div className="flex flex-wrap items-center gap-2">
                  {imageInfo.partitions.map((part) => {
                    const selected = part.index === selectedPartitionIndex;
                    return (
                      <button
                        key={part.index}
                        type="button"
                        disabled={scanning || exporting}
                        onClick={() => handleSelectPartition(part.index)}
                        className={`flex min-w-[180px] flex-col items-start rounded-card border px-3 py-2 text-left text-xs transition ${
                          selected
                            ? 'border-accent bg-accent/8'
                            : 'border-line bg-transparent hover:bg-hover'
                        }`}
                      >
                        <div className="flex w-full items-center justify-between gap-2">
                          <span className="font-semibold text-fg">
                            分区 #{part.index + 1}
                            {part.label ? ` · ${part.label}` : ''}
                          </span>
                          <span
                            className={`rs-pill ${
                              part.quickScanSupported
                                ? 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-300'
                                : 'bg-amber-500/12 text-amber-700 dark:text-amber-300'
                            }`}
                          >
                            {part.filesystem}
                          </span>
                        </div>
                        <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[11px] text-muted">
                          <span>{formatBytes(part.length)}</span>
                          <span>·</span>
                          <span>偏移 {part.startOffset}</span>
                          <span>·</span>
                          <span>{part.partitionScheme}</span>
                        </div>
                      </button>
                    );
                  })}
                </div>
              )}
            </div>
          )}

          <div className="ml-auto flex flex-wrap items-center gap-2">
            <Segmented
              label="扫描模式"
              options={SCAN_MODE_OPTIONS}
              value={effectiveScanMode}
              onChange={(next) => {
                if (scanning || exporting) return;
                if (
                  sourceKind === 'live_volume' &&
                  selectedVolume &&
                  !selectedVolume.supported &&
                  next === 'quick'
                ) {
                  return;
                }
                if (
                  sourceKind === 'disk_image' &&
                  selectedPartition &&
                  !selectedPartition.quickScanSupported &&
                  next === 'quick'
                ) {
                  return;
                }
                setScanMode(next);
              }}
            />
            {scanning ? (
              <button
                type="button"
                className="rs-btn rs-btn-sm"
                disabled={cancelling}
                onClick={() => void handleCancel()}
              >
                <Square size={13} />
                {cancelling ? '正在取消…' : '取消扫描'}
              </button>
            ) : (
              <button
                type="button"
                className="rs-btn rs-btn-primary rs-btn-sm"
                disabled={!canScanSelected || exporting}
                onClick={() => void handleStartScan()}
              >
                <RotateCcw size={13} />
                开始只读扫描
              </button>
            )}
          </div>
        </div>

        {sourceKind === 'disk_image' && imageError && (
          <Notice tone="danger" title="无法读取离线镜像">
            {imageError}
          </Notice>
        )}

        {volumeHints.map((hint, idx) => (
          <Notice key={idx} tone={hint.tone} title={hint.title}>
            {hint.message}
          </Notice>
        ))}

        {scanError && (
          <Notice tone="danger" title="扫描未完成">
            {scanError}
          </Notice>
        )}

        {(scanning || scanProgress) && (
          <div className="flex flex-col gap-1.5 pt-1 text-xs">
            <div className="flex items-center justify-between text-muted">
              <span>
                {scanning
                  ? effectiveScanMode === 'deep'
                    ? '正在深度签名扫描扇区…'
                    : '正在只读扫描卷元数据…'
                  : '扫描状态'}{' '}
                · 已扫描{' '}
                {scanProgress?.scannedRecords ?? 0} / {scanProgress?.totalRecords ?? 0} 条记录
                {scanProgress && scanProgress.skippedBadChunks > 0
                  ? ` · 跳过坏块 ${scanProgress.skippedBadChunks}`
                  : ''}
              </span>
              <span>
                已发现 {scanProgress?.deletedFiles ?? 0} 条 · {scanPercent}%
              </span>
            </div>
            <div className="h-1.5 overflow-hidden rounded-full bg-hover">
              <div
                className="h-full bg-accent transition-all"
                style={{ width: `${scanPercent}%` }}
              />
            </div>
          </div>
        )}
      </section>

      {/* Main Split: Backend-Paginated Table + Safe Preview Drawer */}
      <div className="flex min-h-[420px] flex-1 gap-3">
        <section className="rs-card flex min-w-0 flex-1 flex-col overflow-hidden">
          {/* Filter bar */}
          <div className="flex flex-col gap-2 border-b border-line p-3">
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative min-w-[200px] flex-1">
                <Search
                  size={13}
                  className="pointer-events-none absolute top-1/2 left-2.5 -translate-y-1/2 text-muted"
                />
                <input
                  type="text"
                  value={keywordInput}
                  onChange={(e) => setKeywordInput(e.target.value)}
                  placeholder="按文件名或原路径筛选（支持 .env / .git / 原回收站名）"
                  className="h-8 w-full rounded-control border border-line bg-transparent pr-3 pl-8 text-xs text-fg outline-none focus:border-accent"
                />
              </div>
              <select
                aria-label="健康度筛选"
                value={healthFilter}
                onChange={(e) => {
                  setHealthFilter(e.target.value as FileHealth | 'all');
                  setPageIndex(0);
                }}
                className="h-8 rounded-control border border-line bg-app px-2 text-xs text-fg"
              >
                <option value="all">全部健康度</option>
                <option value="good">完好</option>
                <option value="partial">部分覆盖</option>
                <option value="overwritten">已覆盖</option>
                <option value="suspected_trimmed">疑似 TRIM</option>
                <option value="degraded">校验降级</option>
              </select>
              <select
                aria-label="排序方式"
                value={`${sortBy}:${sortOrder}`}
                onChange={(e) => {
                  const [f, o] = e.target.value.split(':') as [RecoverySortField, RecoverySortOrder];
                  setSortBy(f);
                  setSortOrder(o);
                  setPageIndex(0);
                }}
                className="h-8 rounded-control border border-line bg-app px-2 text-xs text-fg"
              >
                <option value="modified:desc">修改时间（最新）</option>
                <option value="size:desc">文件大小（最大）</option>
                <option value="name:asc">文件名（A–Z）</option>
                <option value="health:desc">健康度（优先完好）</option>
              </select>
              <label className="flex cursor-pointer items-center gap-1.5 text-xs text-muted">
                <Checkbox
                  checked={hideSystemMeta}
                  label="隐藏系统元文件"
                  onChange={(checked) => {
                    setHideSystemMeta(checked);
                    setPageIndex(0);
                  }}
                />
                隐藏系统元文件
              </label>
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              {RECOVERY_CATEGORIES.map((cat) => (
                <button
                  key={cat.key}
                  type="button"
                  onClick={() => {
                    setCategory(cat.key);
                    setPageIndex(0);
                  }}
                  className={`rs-pill cursor-pointer transition ${
                    category === cat.key
                      ? 'bg-accent text-white'
                      : 'bg-hover text-muted hover:text-fg'
                  }`}
                >
                  {cat.label}
                </button>
              ))}
              <div className="ml-auto flex items-center gap-2 text-xs">
                {selectedEntries.length > 0 && (
                  <span className="text-muted">
                    已选 <strong className="text-fg">{selectedEntries.length}</strong> 项（
                    {formatBytes(selectedTotalBytes)}）
                  </span>
                )}
                {selectedEntries.length > 0 && (
                  <button
                    type="button"
                    className="rs-btn rs-btn-ghost rs-btn-sm"
                    onClick={() => setSelectedMap({})}
                  >
                    清空已选
                  </button>
                )}
                <button
                  type="button"
                  className="rs-btn rs-btn-primary rs-btn-sm"
                  disabled={selectedEntries.length === 0 || scanning || exporting}
                  onClick={() => void handleOpenExport()}
                >
                  <Download size={13} />
                  导出选中项
                </button>
              </div>
            </div>
          </div>

          {/* File Table */}
          <div className="min-h-[300px] flex-1 overflow-auto">
            {loadingPage ? (
              <div className="flex h-40 items-center justify-center gap-2 text-xs text-muted">
                <LoaderCircle size={15} className="animate-spin" />
                正在加载筛选结果…
              </div>
            ) : pageItems.length === 0 ? (
              <div className="flex h-44 flex-col items-center justify-center gap-1 text-xs text-muted">
                <span>
                  {scanVersion === 0
                    ? sourceKind === 'disk_image'
                      ? '请选择 .img / .vhd / .vhdx 镜像文件与分区，并点击「开始只读扫描」'
                      : '请选择 NTFS、exFAT 或 FAT32 逻辑卷并点击「开始只读扫描」'
                    : '当前筛选条件下没有匹配的已删文件'}
                </span>
              </div>
            ) : (
              <table className="w-full table-fixed border-collapse text-left text-xs">
                <thead className="sticky top-0 z-10 border-b border-line bg-app text-[11px] text-muted">
                  <tr>
                    <th className="w-9 shrink-0 whitespace-nowrap px-2.5 py-2">
                      <Checkbox
                        checked={allCurrentPageChecked}
                        label="全选当前页"
                        onChange={toggleSelectCurrentPage}
                      />
                    </th>
                    <th className="min-w-0 shrink-0 whitespace-nowrap px-2 py-2 font-medium">文件名 / 原路径</th>
                    <th className="w-[84px] shrink-0 whitespace-nowrap px-2 py-2 font-medium">大小</th>
                    <th className="w-24 shrink-0 whitespace-nowrap px-2 py-2 font-medium">健康度</th>
                    <th className="w-[136px] shrink-0 whitespace-nowrap px-2 py-2 font-medium">修改时间</th>
                    <th className="w-12 shrink-0 whitespace-nowrap px-2 py-2 text-right font-medium">预览</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line">
                  {pageItems.map((entry) => {
                    const effectiveHealth: FileHealth = trimOverrides[entry.frn]
                      ? 'suspected_trimmed'
                      : entry.health;
                    const hMeta = getFileHealthMeta(effectiveHealth);
                    const eMeta = getDataEncodingMeta(entry.encoding);
                    const isChecked = Boolean(selectedMap[entry.frn]);
                    const isPreviewed = activeEntry?.frn === entry.frn;
                    return (
                      <tr
                        key={entry.frn}
                        className={`transition hover:bg-hover/60 ${
                          isPreviewed ? 'bg-accent/6' : ''
                        }`}
                      >
                        <td className="px-2.5 py-2">
                          <Checkbox
                            checked={isChecked}
                            label={`选择 ${entry.name}`}
                            onChange={() => toggleSelectEntry(entry)}
                          />
                        </td>
                        <td
                          className="min-w-0 cursor-pointer px-2 py-2"
                          onClick={() => void runPreview(entry, 'auto')}
                        >
                          <div className="flex min-w-0 items-center gap-1.5 overflow-hidden">
                            <span className="min-w-0 truncate font-medium text-fg" title={entry.name}>
                              {entry.name}
                            </span>
                            {entry.fromRecycleBin && (
                              <span className="rs-pill shrink-0 bg-sky-500/12 text-sky-700 dark:text-sky-300">
                                回收站还原
                              </span>
                            )}
                            {entry.isResident && (
                              <span className="rs-pill shrink-0 bg-hover text-muted">驻留</span>
                            )}
                            {entry.isSparse && (
                              <span className="rs-pill shrink-0 bg-hover text-muted">稀疏</span>
                            )}
                            {entry.fragmentationUncertain && (
                              <span
                                className="rs-pill shrink-0 bg-amber-500/12 text-amber-700 dark:text-amber-300"
                                title="多簇 FAT 链已清零或高位簇号可能丢失，已按首簇连续区间估算"
                              >
                                连续估算 / 碎片不确定
                              </span>
                            )}
                            {entry.encoding === 'compressed_lznt1' && (
                              <span
                                className="rs-pill shrink-0 bg-sky-500/12 text-sky-700 dark:text-sky-300"
                                title={eMeta.note}
                              >
                                {eMeta.label}
                              </span>
                            )}
                            {!eMeta.exportable && (
                              <span
                                className="rs-pill shrink-0 bg-rose-500/12 text-rose-700 dark:text-rose-300"
                                title={eMeta.note}
                              >
                                {eMeta.label}
                              </span>
                            )}
                          </div>
                          <div className="min-w-0 truncate font-mono text-[11px] text-muted" title={entry.fullPath}>
                            {entry.fullPath}
                          </div>
                        </td>
                        <td className="whitespace-nowrap px-2 py-2 font-mono text-muted">
                          {formatBytes(entry.fileSize)}
                        </td>
                        <td className="whitespace-nowrap px-2 py-2">
                          <span
                            className={`rs-pill ${HEALTH_BADGE_CLASS[hMeta.tone]}`}
                            title={hMeta.description}
                          >
                            {hMeta.label}
                          </span>
                        </td>
                        <td className="truncate whitespace-nowrap px-2 py-2 text-muted">
                          {formatRecoveryTimestamp(entry.modifiedMs)}
                        </td>
                        <td className="whitespace-nowrap px-2 py-2 text-right">
                          <button
                            type="button"
                            className="rs-btn rs-btn-ghost rs-btn-sm px-1.5"
                            aria-label={`预览 ${entry.name}`}
                            onClick={() => void runPreview(entry, 'auto')}
                          >
                            <Eye size={13} />
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </div>

          {/* Pagination Footer */}
          <footer className="flex items-center justify-between border-t border-line px-3 py-2 text-xs text-muted">
            <span>
              共匹配 <strong className="text-fg">{totalMatched}</strong> 条 · 第 {pageIndex + 1} /{' '}
              {totalPages} 页（每页 {RECOVERY_PAGE_SIZE} 条）
            </span>
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                className="rs-btn rs-btn-sm px-2"
                disabled={pageIndex <= 0 || loadingPage}
                onClick={() => setPageIndex((p) => Math.max(0, p - 1))}
              >
                <ChevronLeft size={13} />
                上一页
              </button>
              <button
                type="button"
                className="rs-btn rs-btn-sm px-2"
                disabled={pageIndex + 1 >= totalPages || loadingPage}
                onClick={() => setPageIndex((p) => Math.min(totalPages - 1, p + 1))}
              >
                下一页
                <ChevronRight size={13} />
              </button>
            </div>
          </footer>
        </section>

        {/* Safe Whitelist Preview Side Panel */}
        <aside className="rs-card flex w-72 shrink-0 flex-col overflow-hidden xl:w-80">
          <div className="flex items-center justify-between border-b border-line px-3 py-2.5">
            <span className="truncate text-xs font-semibold text-fg">
              {activeEntry ? activeEntry.name : '安全预览'}
            </span>
            {activeEntry && (
              <button
                type="button"
                className="rs-btn rs-btn-ghost rs-btn-sm px-1"
                aria-label="关闭预览"
                onClick={() => {
                  previewRequestIdRef.current += 1;
                  setActiveEntry(null);
                  setPreviewData(null);
                  setPreviewError(null);
                }}
              >
                <X size={13} />
              </button>
            )}
          </div>

          {activeEntry && (
            <div className="border-b border-line px-3 py-2">
              <Segmented
                label="预览模式"
                options={PREVIEW_MODE_OPTIONS}
                value={previewMode}
                onChange={(m) => void runPreview(activeEntry, m)}
              />
            </div>
          )}

          <div className="min-h-0 flex-1 overflow-auto p-3 text-xs">
            {!activeEntry ? (
              <div className="flex h-full items-center justify-center text-center text-muted">
                点击左侧任意文件即可安全预览（严格禁止 HTML/SVG/PDF 渲染）
              </div>
            ) : previewLoading ? (
              <div className="flex h-32 items-center justify-center gap-2 text-muted">
                <LoaderCircle size={14} className="animate-spin" />
                正在按白名单截断读取预览…
              </div>
            ) : previewError ? (
              <Notice tone="danger" title="无法预览">
                {previewError}
              </Notice>
            ) : previewData ? (
              <div className="flex flex-col gap-2">
                <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-muted">
                  <span>读取 {formatBytes(previewData.bytesRead)}</span>
                  {previewData.suspectedTrim && (
                    <span className="rs-pill bg-amber-500/12 text-amber-700 dark:text-amber-300">
                      疑似 TRIM（抽样全零）
                    </span>
                  )}
                  {previewData.fixupDegraded && (
                    <span className="rs-pill bg-amber-500/12 text-amber-700 dark:text-amber-300">
                      校验降级
                    </span>
                  )}
                  {activeEntry.fragmentationUncertain && (
                    <span className="rs-pill bg-amber-500/12 text-amber-700 dark:text-amber-300">
                      连续估算 / 碎片不确定
                    </span>
                  )}
                </div>
                {activeEntry.fragmentationUncertain && (
                  <Notice tone="warn" title="碎片不确定（连续估算）">
                    该文件的多簇 FAT 链已清零或高位簇号可能丢失，当前预览和导出按首簇起连续区间估算，大文件若曾发生碎片化，后段内容可能不连续。
                  </Notice>
                )}

                {previewData.payload.kind === 'text' && (
                  <>
                    <pre className="overflow-x-auto whitespace-pre-wrap break-all rounded-control border border-line bg-hover/40 p-2 font-mono text-[11px] text-fg">
                      {previewData.payload.text}
                    </pre>
                    {previewData.payload.truncated && (
                      <div className="text-[11px] text-muted">仅展示前 64 KiB 内容。</div>
                    )}
                  </>
                )}

                {previewData.payload.kind === 'hex' && (
                  <>
                    <pre className="overflow-x-auto rounded-control border border-line bg-hover/40 p-2 font-mono text-[10px] leading-relaxed text-fg">
                      {formatHexDump(previewData.payload.bytes)}
                    </pre>
                    {previewData.payload.truncated && (
                      <div className="text-[11px] text-muted">仅展示前 4 KiB 十六进制转储。</div>
                    )}
                  </>
                )}

                {previewData.payload.kind === 'raster_image' && previewImageUrl && (
                  <img
                    src={previewImageUrl}
                    alt={previewData.name}
                    className="max-h-72 w-full rounded-control border border-line object-contain"
                  />
                )}

                {previewData.payload.kind === 'blocked' && (
                  <Notice tone="warn" title="已阻止应用内预览">
                    {previewData.payload.reason}
                  </Notice>
                )}
              </div>
            ) : null}
          </div>
        </aside>
      </div>

      {/* Single Export Confirmation & Progress Modal */}
      {exportModalOpen && (
        <div
          className="fixed inset-0 z-50 grid place-items-center bg-black/40 p-6"
          onClick={() => {
            if (!exporting) setExportModalOpen(false);
          }}
        >
          <div
            className="rs-card flex w-full max-w-xl flex-col shadow-2xl"
            role="dialog"
            aria-modal="true"
            aria-labelledby="recovery-export-title"
            onClick={(e) => e.stopPropagation()}
          >
            <header className="flex items-start justify-between gap-3 border-b border-line px-5 py-4">
              <div>
                <h2 id="recovery-export-title" className="text-base font-semibold">
                  导出恢复文件
                </h2>
                <p className="mt-0.5 text-xs text-muted">
                  已选 {selectedEntries.length} 项（逻辑总大小 {formatBytes(selectedTotalBytes)}），默认自动重命名防止覆盖已有文件。
                </p>
              </div>
              <button
                type="button"
                className="rs-btn rs-btn-ghost rs-btn-sm px-1.5"
                disabled={exporting}
                aria-label="关闭"
                onClick={() => setExportModalOpen(false)}
              >
                <X size={15} />
              </button>
            </header>

            <div className="flex max-h-[65vh] flex-col gap-3 overflow-y-auto px-5 py-4 text-xs">
              <div className="flex items-center gap-2">
                <input
                  type="text"
                  readOnly
                  value={exportTargetDir}
                  placeholder="请选择导出目标目录（建议选择其他盘符或 U 盘）"
                  className="h-8 flex-1 rounded-control border border-line bg-hover/30 px-2.5 font-mono text-xs text-fg"
                />
                <button
                  type="button"
                  className="rs-btn rs-btn-sm"
                  disabled={exporting || preflightLoading}
                  onClick={() => void handlePickExportDir()}
                >
                  <FolderOpen size={13} />
                  选择目录
                </button>
              </div>

              <div className="flex items-center justify-between">
                <span className="text-muted">导出目录结构</span>
                <Segmented
                  label="导出目录结构"
                  options={PATH_MODE_OPTIONS}
                  value={exportPathMode}
                  onChange={setExportPathMode}
                />
              </div>

              {selectedUnsupportedCount > 0 && (
                <Notice tone="warn" title="包含暂不支持直接解码的文件">
                  当前选中项中有 {selectedUnsupportedCount} 个 EFS / WOF 文件，导出时将自动跳过并记录在失败明细中。
                </Notice>
              )}

              {selectedUncertainFragCount > 0 && (
                <Notice tone="warn" title="包含碎片不确定的条目">
                  当前选中项中有 {selectedUncertainFragCount} 个条目的 FAT 链已清零或高位簇号可能丢失，导出时将按首簇连续区间尽力抢救，请导出后校验文件内容完整性。
                </Notice>
              )}

              {preflightLoading && (
                <div className="flex items-center gap-2 text-muted">
                  <LoaderCircle size={14} className="animate-spin" />
                  正在执行导出安全预检…
                </div>
              )}

              {exportPreflight && preflightSummary && (
                <div className="flex flex-col gap-2 rounded-card border border-line p-3">
                  <div className="font-medium text-fg">{preflightSummary.headline}</div>
                  <div className="text-muted">
                    目标卷：{exportPreflight.targetFilesystem ?? '未知'} · 可用空间{' '}
                    {exportPreflight.targetFreeBytes !== null
                      ? formatBytes(exportPreflight.targetFreeBytes)
                      : '未知'}
                  </div>
                  {exportPreflight.blockingReasons.length > 0 && (
                    <Notice tone="danger" title="阻断原因">
                      {exportPreflight.blockingReasons.join('；')}
                    </Notice>
                  )}
                  {preflightSummary.riskLines.map((line, i) => (
                    <div key={i} className="text-[11px] text-amber-700 dark:text-amber-300">
                      • {line}
                    </div>
                  ))}
                  {exportPreflight.isSameVolume && exportPreflight.canProceed && (
                    <label className="mt-1 flex cursor-pointer items-center gap-2 rounded-control border border-amber-500/30 bg-amber-500/8 p-2 text-fg">
                      <Checkbox
                        checked={allowSameVolume}
                        label="确认同盘恢复风险"
                        onChange={setAllowSameVolume}
                      />
                      <span className="flex items-center gap-1">
                        <ShieldAlert size={13} className="shrink-0 text-amber-600" />
                        我了解同盘恢复可能覆盖尚未恢复的待救数据，仍继续导出
                      </span>
                    </label>
                  )}
                </div>
              )}

              {exportError && (
                <Notice tone="danger" title="导出异常">
                  {exportError}
                </Notice>
              )}

              {(exporting || exportProgress) && !exportResult && (
                <div className="flex flex-col gap-1.5 rounded-card border border-line p-3">
                  <div className="flex justify-between text-muted">
                    <span>
                      正在导出 {exportProgress?.currentIndex ?? 0} / {exportProgress?.totalFiles ?? selectedEntries.length}
                      {exportProgress?.currentFileName ? ` · ${exportProgress.currentFileName}` : ''}
                    </span>
                    <span>{formatBytes(exportProgress?.bytesWritten ?? 0)}</span>
                  </div>
                </div>
              )}

              {exportResult && (
                <div className="flex flex-col gap-2 rounded-card border border-line p-3">
                  <div className="font-semibold text-fg">
                    导出结果：成功 {exportResult.succeededCount} 项
                    {exportResult.partialCount > 0
                      ? `（含 ${exportResult.partialCount} 项部分恢复，坏块补零 ${formatBytes(exportResult.totalBadBytes)}）`
                      : ''}
                    {exportResult.failedCount > 0 ? ` · 失败 ${exportResult.failedCount} 项` : ''}
                  </div>
                  {exportResult.failedItems.length > 0 && (
                    <ul className="max-h-28 overflow-auto text-[11px] text-muted">
                      {exportResult.failedItems.map((fi) => (
                        <li key={fi.frn}>
                          • {fi.name}：{fi.reason}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              )}
            </div>

            <footer className="flex justify-end gap-2 border-t border-line px-5 py-3">
              {exportResult && exportResult.targetDir && (
                <button
                  type="button"
                  className="rs-btn rs-btn-sm mr-auto"
                  onClick={() => void openInFileManager(exportResult.targetDir)}
                >
                  <FolderOpen size={13} />
                  打开导出目录
                </button>
              )}
              {exporting ? (
                <button
                  type="button"
                  className="rs-btn rs-btn-sm"
                  onClick={() => void handleCancel()}
                >
                  <Square size={13} />
                  取消导出
                </button>
              ) : (
                <>
                  <button
                    type="button"
                    className="rs-btn rs-btn-sm"
                    onClick={() => setExportModalOpen(false)}
                  >
                    {exportResult ? '完成' : '取消'}
                  </button>
                  {!exportResult && (
                    <button
                      type="button"
                      className="rs-btn rs-btn-primary rs-btn-sm"
                      disabled={!canConfirmExport}
                      onClick={() => void handleConfirmExport()}
                    >
                      <Download size={13} />
                      开始导出
                    </button>
                  )}
                </>
              )}
            </footer>
          </div>
        </div>
      )}
    </div>
  );
}
