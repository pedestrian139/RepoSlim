import { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  Check,
  ChevronDown,
  ChevronUp,
  CircleCheck,
  Copy,
  Eye,
  EyeOff,
  HardDrive,
  LoaderCircle,
  RefreshCw,
  ShieldAlert,
  Thermometer,
  TriangleAlert,
} from 'lucide-react';
import { formatBytes, formatTimestamp, toErrorMessage } from '../lib/format';
import {
  formatPowerOnHours,
  formatTbwBytes,
  getAlignmentStatusMeta,
  getDirtyBitStatusMeta,
  getHealthStatusMeta,
  maskSerialNumber,
  scanDiskSmartHealth,
  shouldShowElevationBanner,
  summarizeDiskPartitionSignals,
  summarizeDiskSmartReport,
  type DiskSmartEntry,
  type DiskSmartReport,
} from '../lib/diskSmart';
import type { RuntimeOS } from '../types/contract';
import type { ToastInput } from './DynamicIslandToast';
import { Notice } from './Notice';

type Props = {
  active: boolean;
  os: RuntimeOS;
  onNotify: (toast: ToastInput) => void;
  initialReport?: DiskSmartReport | null;
};

function formatAnomalySummary(disk: DiskSmartEntry): string {
  const parts: string[] = [];
  if (disk.mediaErrors !== null) {
    parts.push(`媒体错误 ${disk.mediaErrors}`);
  }
  if (disk.badSectors !== null) {
    parts.push(`异常扇区 ${disk.badSectors}`);
  }
  if (disk.unsafeShutdowns !== null) {
    parts.push(`异常断电 ${disk.unsafeShutdowns}`);
  }
  return parts.length > 0 ? parts.join(' / ') : '—';
}

export function DiskSmartView({ active, os, onNotify, initialReport = null }: Props) {
  const [report, setReport] = useState<DiskSmartReport | null>(initialReport);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({});
  const [partitionExpandedIds, setPartitionExpandedIds] = useState<Record<string, boolean>>({});
  const [revealedSerialIds, setRevealedSerialIds] = useState<Record<string, boolean>>({});
  const [copiedCmdKey, setCopiedCmdKey] = useState<string | null>(null);
  const initialLoadedRef = useRef(initialReport !== null);

  const runScan = useCallback(
    async (forceRefresh = false) => {
      setLoading(true);
      setError(null);
      try {
        const next = await scanDiskSmartHealth({ forceRefresh });
        setReport(next);
        if (forceRefresh) {
          onNotify({
            type: 'info',
            message: next.supported
              ? `已完成体检，共检测 ${next.disks.length} 块物理硬盘`
              : '当前系统不支持原生 Win32 S.M.A.R.T. 体检',
          });
        }
      } catch (e) {
        const msg = toErrorMessage(e);
        setError(msg);
        if (forceRefresh) {
          onNotify({ type: 'error', message: `硬盘体检失败：${msg}` });
        }
      } finally {
        setLoading(false);
      }
    },
    [onNotify],
  );

  useEffect(() => {
    if (!active || initialLoadedRef.current) return;
    initialLoadedRef.current = true;
    void runScan(false);
  }, [active, runScan]);

  const summary = summarizeDiskSmartReport(report);
  const showElevationBanner = shouldShowElevationBanner(report);
  const unsupportedPlatform = os !== 'windows' || (report !== null && !report.supported);

  const toggleExpand = (id: string) => {
    setExpandedIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const togglePartitionExpand = (id: string) => {
    setPartitionExpandedIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const toggleRevealSerial = (id: string) => {
    setRevealedSerialIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const handleCopyChkdsk = async (key: string, command: string) => {
    try {
      await navigator.clipboard.writeText(command);
      setCopiedCmdKey(key);
      window.setTimeout(() => {
        setCopiedCmdKey((curr) => (curr === key ? null : curr));
      }, 1800);
      onNotify({ type: 'success', message: `已复制只读排查命令：${command}` });
    } catch {
      onNotify({ type: 'error', message: '无法写入剪贴板，请手动选中命令复制' });
    }
  };

  return (
    <div className="flex h-full flex-col overflow-y-auto px-6 py-5">
      <div className="mx-auto flex w-full max-w-4xl flex-col gap-4 pb-6">
        <header className="flex items-start justify-between gap-4">
          <div className="min-w-0">
            <h1 className="flex items-center gap-2 text-lg font-semibold text-fg">
              <Activity size={19} className="text-accent" />
              硬盘体检
            </h1>
            <p className="mt-1 text-xs text-muted">
              通过原生只读 Win32 IOCTL 读取 NVMe 与 SATA 硬盘 S.M.A.R.T. 健康指标，不执行任何写入或自检指令。
              {report && report.scannedAtMs > 0 ? ` 上次检测：${formatTimestamp(report.scannedAtMs)}` : ''}
            </p>
          </div>
          {!unsupportedPlatform && (
            <button
              type="button"
              className="rs-btn rs-btn-primary shrink-0"
              disabled={loading}
              onClick={() => void runScan(true)}
            >
              {loading ? <LoaderCircle size={14} className="animate-spin" /> : <RefreshCw size={14} />}
              {loading ? '正在体检…' : '重新体检'}
            </button>
          )}
        </header>

        {error && (
          <Notice tone="danger" title="硬盘体检读取失败">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <span>{error}</span>
              <button type="button" className="rs-btn rs-btn-sm" onClick={() => void runScan(true)}>
                重试
              </button>
            </div>
          </Notice>
        )}

        {unsupportedPlatform ? (
          <section className="rs-card flex flex-col items-center gap-2.5 p-10 text-center">
            <HardDrive size={28} strokeWidth={1.5} className="text-muted" />
            <div className="text-sm font-medium">当前平台暂不支持原生 S.M.A.R.T. 体检</div>
            <p className="max-w-md text-xs text-muted">
              目前硬盘健康体检仅在 Windows 上通过原生只读 Win32 IOCTL 提供支持。
            </p>
          </section>
        ) : (
          <>
            {showElevationBanner && (
              <Notice tone="warn" title="当前为非管理员运行，部分硬盘需提权读取完整 S.M.A.R.T.">
                基础型号、接口与容量信息不受影响；如需查看底层 NVMe/SATA 完整健康指标与坏扇区计数，请退出后右键 RepoSlim 选择「以管理员身份运行」。
              </Notice>
            )}

            <section className="grid grid-cols-2 gap-3 sm:grid-cols-4">
              <div className="rs-card px-4 py-3">
                <div className="text-xs text-muted">物理硬盘总数</div>
                <div className="mt-1 text-2xl font-semibold tabular-nums text-fg">
                  {report ? summary.total : loading ? '—' : 0}
                </div>
              </div>
              <div className="rs-card px-4 py-3">
                <div className="text-xs text-muted">健康</div>
                <div className="mt-1 text-2xl font-semibold tabular-nums text-success">
                  {report ? summary.healthyCount : loading ? '—' : 0}
                </div>
              </div>
              <div className="rs-card px-4 py-3">
                <div className="text-xs text-muted">需关注</div>
                <div className="mt-1 text-2xl font-semibold tabular-nums text-warn">
                  {report ? summary.warningCount : loading ? '—' : 0}
                </div>
              </div>
              <div className="rs-card px-4 py-3">
                <div className="text-xs text-muted">高危告警</div>
                <div className="mt-1 text-2xl font-semibold tabular-nums text-danger">
                  {report ? summary.criticalCount : loading ? '—' : 0}
                </div>
              </div>
            </section>

            {loading && !report ? (
              <section className="rs-card flex items-center justify-center gap-2.5 p-10 text-sm text-muted">
                <LoaderCircle size={16} className="animate-spin" />
                正在只读探测物理硬盘与 S.M.A.R.T. 数据…
              </section>
            ) : report && report.disks.length === 0 ? (
              <section className="rs-card flex flex-col items-center gap-2.5 p-10 text-center">
                <HardDrive size={28} strokeWidth={1.5} className="text-muted" />
                <div className="text-sm font-medium">未检测到可枚举的物理硬盘</div>
                <p className="max-w-md text-xs text-muted">
                  可尝试点击右上角「重新体检」或以管理员身份运行 RepoSlim 后再试。
                </p>
              </section>
            ) : (
              <div className="flex flex-col gap-3">
                {report?.disks.map((disk) => {
                  const meta = getHealthStatusMeta(disk.status);
                  const expanded = Boolean(expandedIds[disk.id]);
                  const partitionExpanded = Boolean(partitionExpandedIds[disk.id]);
                  const serialRevealed = Boolean(revealedSerialIds[disk.id]);
                  const layout = disk.partitionLayout ?? null;
                  const partitionSignals = summarizeDiskPartitionSignals(layout);
                  const hasSmartMetrics =
                    disk.healthPercent !== null ||
                    disk.temperatureCelsius !== null ||
                    disk.powerOnHours !== null ||
                    disk.powerCycles !== null ||
                    disk.totalBytesWritten !== null ||
                    disk.mediaErrors !== null ||
                    disk.badSectors !== null;
                  const healthBarValue =
                    disk.healthPercent !== null
                      ? Math.max(0, Math.min(100, disk.healthPercent))
                      : 0;
                  const hasAnomaly =
                    (disk.mediaErrors ?? 0) > 0 ||
                    (disk.badSectors ?? 0) > 0;

                  return (
                    <article key={disk.id} className="rs-card flex flex-col gap-3.5 p-4">
                      <div className="flex flex-wrap items-center justify-between gap-2.5">
                        <div className="flex min-w-0 flex-wrap items-center gap-2">
                          <HardDrive size={16} className="shrink-0 text-accent" />
                          <h2 className="truncate text-sm font-semibold text-fg">{disk.model}</h2>
                          {disk.driveLetters.map((letter) => (
                            <span
                              key={letter}
                              className="rs-pill bg-accent/10 font-mono text-accent"
                            >
                              {letter}
                            </span>
                          ))}
                          <span className="rs-pill bg-hover text-muted">{disk.busType}</span>
                          {disk.capacityBytes > 0 && (
                            <span className="text-xs text-muted tabular-nums">
                              {formatBytes(disk.capacityBytes)}
                            </span>
                          )}
                          {partitionSignals.hasMisaligned && (
                            <span className="rs-pill bg-warn/15 text-warn">
                              存在未 4K 对齐分区
                            </span>
                          )}
                          {partitionSignals.hasDirtyVolume && (
                            <span className="rs-pill bg-warn/15 text-warn">
                              卷脏位待排查 ({partitionSignals.dirtyDriveLetters.join(', ')})
                            </span>
                          )}
                        </div>
                        <span className={`rs-pill shrink-0 ${meta.badgeClass}`}>
                          {disk.status === 'Healthy' && <CircleCheck size={12} />}
                          {disk.status === 'Warning' && <TriangleAlert size={12} />}
                          {disk.status === 'Critical' && <ShieldAlert size={12} />}
                          {meta.label}
                        </span>
                      </div>

                      {disk.warnings.length > 0 && (
                        <div
                          className={`flex flex-col gap-1 rounded-card border px-3.5 py-2.5 text-xs ${
                            disk.status === 'Critical'
                              ? 'border-danger/40 bg-danger/10 text-danger'
                              : 'border-warn/40 bg-warn/10 text-warn'
                          }`}
                          role={disk.status === 'Critical' ? 'alert' : 'status'}
                        >
                          {disk.warnings.map((w) => (
                            <div key={w} className="flex items-start gap-2">
                              {disk.status === 'Critical' ? (
                                <ShieldAlert size={13} className="mt-0.5 shrink-0" />
                              ) : (
                                <TriangleAlert size={13} className="mt-0.5 shrink-0" />
                              )}
                              <span className="text-fg">{w}</span>
                            </div>
                          ))}
                        </div>
                      )}

                      {disk.statusNote && disk.warnings.length === 0 && (
                        <div className="rounded-card border border-line bg-hover/40 px-3.5 py-2 text-xs text-muted">
                          {disk.statusNote}
                        </div>
                      )}

                      {hasSmartMetrics && (
                        <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
                          <div className="rounded-card border border-line px-3 py-2 sm:col-span-2">
                            <div className="flex items-center justify-between text-[11px] text-muted">
                              <span>剩余健康度</span>
                              <span className="font-semibold tabular-nums text-fg">
                                {disk.healthPercent !== null ? `${disk.healthPercent}%` : '—'}
                              </span>
                            </div>
                            <div className="mt-2 h-2 overflow-hidden rounded-full bg-hover">
                              <div
                                className={`h-full rounded-full ${meta.barClass}`}
                                style={{ width: `${healthBarValue}%` }}
                              />
                            </div>
                          </div>

                          <div className="rounded-card border border-line px-3 py-2">
                            <div className="flex items-center gap-1 text-[11px] text-muted">
                              <Thermometer size={11} />
                              <span>实时温度</span>
                            </div>
                            <div className="mt-1 text-sm font-semibold tabular-nums text-fg">
                              {disk.temperatureCelsius !== null
                                ? `${disk.temperatureCelsius}°C`
                                : '—'}
                            </div>
                          </div>

                          <div className="rounded-card border border-line px-3 py-2">
                            <div className="text-[11px] text-muted">通电时长</div>
                            <div className="mt-1 text-xs font-medium tabular-nums text-fg">
                              {formatPowerOnHours(disk.powerOnHours)}
                            </div>
                          </div>

                          <div className="rounded-card border border-line px-3 py-2">
                            <div className="text-[11px] text-muted">通电次数</div>
                            <div className="mt-1 text-sm font-semibold tabular-nums text-fg">
                              {disk.powerCycles !== null
                                ? disk.powerCycles.toLocaleString('zh-CN')
                                : '—'}
                            </div>
                          </div>

                          <div className="rounded-card border border-line px-3 py-2">
                            <div className="text-[11px] text-muted">累计写入 (TBW)</div>
                            <div className="mt-1 text-sm font-semibold tabular-nums text-fg">
                              {formatTbwBytes(disk.totalBytesWritten)}
                            </div>
                          </div>

                          <div className="rounded-card border border-line px-3 py-2 sm:col-span-3 lg:col-span-6">
                            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                              <span className="text-muted">错误与断电计数</span>
                              <span
                                className={`font-medium tabular-nums ${
                                  hasAnomaly ? 'text-danger' : 'text-fg'
                                }`}
                              >
                                {formatAnomalySummary(disk)}
                              </span>
                            </div>
                          </div>
                        </div>
                      )}

                      {layout && (
                        <div className="border-t border-line pt-2.5">
                          <button
                            type="button"
                            className="flex w-full flex-wrap items-center justify-between gap-2 text-xs text-muted hover:text-fg"
                            aria-expanded={partitionExpanded}
                            onClick={() => togglePartitionExpand(disk.id)}
                          >
                            <span className="flex flex-wrap items-center gap-2">
                              <span>分区布局、4K 对齐与卷状态</span>
                              <span className="text-[11px] text-muted">
                                {partitionSignals.requiresElevation
                                  ? '需管理员权限查看分区布局'
                                  : layout.status === 'available'
                                    ? `${partitionSignals.tableStyleLabel} · ${layout.partitions.length} 个分区`
                                    : layout.statusNote || '暂不可用'}
                              </span>
                            </span>
                            {partitionExpanded ? (
                              <ChevronUp size={14} />
                            ) : (
                              <ChevronDown size={14} />
                            )}
                          </button>

                          {partitionExpanded && (
                            <div className="mt-3 flex flex-col gap-3 text-xs">
                              <div className="flex flex-wrap items-center gap-x-5 gap-y-2 rounded-card border border-line bg-hover/30 px-3.5 py-2.5">
                                <div>
                                  <span className="text-muted">分区表：</span>
                                  <span className="font-mono text-fg">
                                    {partitionSignals.tableStyleLabel}
                                  </span>
                                </div>
                                <div>
                                  <span className="text-muted">逻辑 / 物理扇区：</span>
                                  <span className="font-mono tabular-nums text-fg">
                                    {layout.logicalSectorSize ?? '—'} B /{' '}
                                    {layout.physicalSectorSize ?? '—'} B
                                  </span>
                                </div>
                                <div>
                                  <span className="text-muted">对齐基准：</span>
                                  <span className="font-mono tabular-nums text-fg">
                                    {layout.alignmentUnitBytes} B
                                  </span>
                                </div>
                              </div>

                              {partitionSignals.requiresElevation && (
                                <div className="rounded-card border border-line bg-hover/40 px-3.5 py-2 text-muted">
                                  需管理员权限查看分区布局（已挂载卷的只读状态见下表，未提权不判定为异常或未对齐）。
                                </div>
                              )}

                              {!partitionSignals.requiresElevation &&
                                layout.status !== 'available' &&
                                layout.statusNote && (
                                  <div className="rounded-card border border-line bg-hover/40 px-3.5 py-2 text-muted">
                                    {layout.statusNote}
                                  </div>
                                )}

                              {layout.partitions.length > 0 && (
                                <div className="overflow-x-auto rounded-card border border-line">
                                  <table className="w-full text-left text-xs">
                                    <thead className="border-b border-line bg-hover/40 text-muted">
                                      <tr>
                                        <th className="px-3 py-2 font-medium">#</th>
                                        <th className="px-3 py-2 font-medium">盘符 / 卷标</th>
                                        <th className="px-3 py-2 font-medium">分区类型</th>
                                        <th className="px-3 py-2 text-right font-medium">大小</th>
                                        <th className="px-3 py-2 font-medium">文件系统</th>
                                        <th className="px-3 py-2 font-medium">4K 对齐</th>
                                        <th className="px-3 py-2 font-medium">Dirty Bit</th>
                                      </tr>
                                    </thead>
                                    <tbody className="divide-y divide-line">
                                      {layout.partitions.map((part) => {
                                        const alignMeta = getAlignmentStatusMeta(
                                          part.alignmentStatus,
                                        );
                                        const dirtyMeta = getDirtyBitStatusMeta(part.dirtyBit);
                                        return (
                                          <tr
                                            key={`${part.partitionNumber}-${part.startingOffset}`}
                                          >
                                            <td className="px-3 py-1.5 font-mono text-muted">
                                              {part.partitionNumber > 0 ? part.partitionNumber : '—'}
                                            </td>
                                            <td className="px-3 py-1.5 text-fg">
                                              {part.driveLetter ? (
                                                <span className="font-mono">
                                                  {part.driveLetter}
                                                  {part.volumeLabel ? ` (${part.volumeLabel})` : ''}
                                                </span>
                                              ) : (
                                                <span className="text-muted">—</span>
                                              )}
                                            </td>
                                            <td className="px-3 py-1.5 text-fg">{part.typeLabel}</td>
                                            <td className="px-3 py-1.5 text-right font-mono tabular-nums text-fg">
                                              {formatBytes(part.sizeBytes)}
                                            </td>
                                            <td className="px-3 py-1.5 font-mono text-fg">
                                              {part.filesystem || '—'}
                                            </td>
                                            <td className="px-3 py-1.5">
                                              <span className={`rs-pill ${alignMeta.badgeClass}`}>
                                                {alignMeta.label}
                                              </span>
                                            </td>
                                            <td className="px-3 py-1.5">
                                              <span
                                                className={`rs-pill ${dirtyMeta.badgeClass}`}
                                                title={part.dirtyNote ?? undefined}
                                              >
                                                {dirtyMeta.label}
                                              </span>
                                            </td>
                                          </tr>
                                        );
                                      })}
                                    </tbody>
                                  </table>
                                </div>
                              )}

                              {layout.partitions.length === 0 && layout.volumes.length > 0 && (
                                <div className="overflow-x-auto rounded-card border border-line">
                                  <table className="w-full text-left text-xs">
                                    <thead className="border-b border-line bg-hover/40 text-muted">
                                      <tr>
                                        <th className="px-3 py-2 font-medium">盘符 / 卷标</th>
                                        <th className="px-3 py-2 font-medium">文件系统</th>
                                        <th className="px-3 py-2 font-medium">Dirty Bit</th>
                                      </tr>
                                    </thead>
                                    <tbody className="divide-y divide-line">
                                      {layout.volumes.map((vol) => {
                                        const dirtyMeta = getDirtyBitStatusMeta(vol.dirtyBit);
                                        return (
                                          <tr key={vol.driveLetter}>
                                            <td className="px-3 py-1.5 font-mono text-fg">
                                              {vol.driveLetter}
                                              {vol.volumeLabel ? ` (${vol.volumeLabel})` : ''}
                                            </td>
                                            <td className="px-3 py-1.5 font-mono text-fg">
                                              {vol.filesystem || '—'}
                                            </td>
                                            <td className="px-3 py-1.5">
                                              <span
                                                className={`rs-pill ${dirtyMeta.badgeClass}`}
                                                title={vol.dirtyNote ?? undefined}
                                              >
                                                {dirtyMeta.label}
                                              </span>
                                            </td>
                                          </tr>
                                        );
                                      })}
                                    </tbody>
                                  </table>
                                </div>
                              )}

                              {partitionSignals.dirtyCommands.length > 0 && (
                                <div className="rounded-card border border-warn/40 bg-warn/10 px-3.5 py-2.5">
                                  <div className="font-medium text-fg">
                                    检测到文件系统脏位（Dirty Bit）已置位
                                  </div>
                                  <p className="mt-1 text-muted">
                                    RepoSlim 仅做只读检测，绝不自动执行修复。可自行复制下方只读排查命令到管理员终端检查：
                                  </p>
                                  <div className="mt-2 flex flex-col gap-1.5">
                                    {partitionSignals.dirtyCommands.map((item) => {
                                      const cmdKey = `${disk.id}:${item.driveLetter}`;
                                      return (
                                        <div
                                          key={cmdKey}
                                          className="flex flex-wrap items-center justify-between gap-2 rounded-ctl border border-line bg-card px-3 py-1.5"
                                        >
                                          <code className="font-mono text-fg">{item.command}</code>
                                          <button
                                            type="button"
                                            className="rs-btn rs-btn-sm"
                                            onClick={() =>
                                              void handleCopyChkdsk(cmdKey, item.command)
                                            }
                                          >
                                            {copiedCmdKey === cmdKey ? (
                                              <Check size={12} className="text-success" />
                                            ) : (
                                              <Copy size={12} />
                                            )}
                                            {copiedCmdKey === cmdKey ? '已复制' : '复制只读命令'}
                                          </button>
                                        </div>
                                      );
                                    })}
                                  </div>
                                </div>
                              )}
                            </div>
                          )}
                        </div>
                      )}

                      <div className="border-t border-line pt-2.5">
                        <button
                          type="button"
                          className="flex w-full items-center justify-between text-xs text-muted hover:text-fg"
                          aria-expanded={expanded}
                          onClick={() => toggleExpand(disk.id)}
                        >
                          <span>详细 S.M.A.R.T. 原始属性表</span>
                          {expanded ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
                        </button>

                        {expanded && (
                          <div className="mt-3 flex flex-col gap-3">
                            <div className="flex flex-wrap items-center gap-x-5 gap-y-2 rounded-card border border-line bg-hover/30 px-3.5 py-2.5 text-xs">
                              <div>
                                <span className="text-muted">设备路径：</span>
                                <span className="font-mono text-fg">{disk.devicePath}</span>
                              </div>
                              <div>
                                <span className="text-muted">固件版本：</span>
                                <span className="font-mono text-fg">
                                  {disk.firmwareVersion || '—'}
                                </span>
                              </div>
                              <div className="flex items-center gap-1.5">
                                <span className="text-muted">序列号：</span>
                                <span className="font-mono text-fg">
                                  {disk.serialNumber
                                    ? serialRevealed
                                      ? disk.serialNumber
                                      : maskSerialNumber(disk.serialNumber)
                                    : '—'}
                                </span>
                                {disk.serialNumber && (
                                  <button
                                    type="button"
                                    className="rs-btn rs-btn-ghost rs-btn-sm px-1 py-0.5"
                                    aria-label={serialRevealed ? '隐藏序列号' : '显示序列号'}
                                    onClick={() => toggleRevealSerial(disk.id)}
                                  >
                                    {serialRevealed ? <EyeOff size={12} /> : <Eye size={12} />}
                                  </button>
                                )}
                              </div>
                            </div>

                            {disk.nvmeData && (
                              <div className="grid grid-cols-2 gap-2 text-xs sm:grid-cols-3">
                                <div className="rounded-card border border-line px-3 py-2">
                                  <div className="text-muted">可用备用空间</div>
                                  <div className="mt-0.5 font-mono text-fg">
                                    {disk.nvmeData.availableSpare}%（阈值 {disk.nvmeData.availableSpareThreshold}%）
                                  </div>
                                </div>
                                <div className="rounded-card border border-line px-3 py-2">
                                  <div className="text-muted">已用寿命百分比</div>
                                  <div className="mt-0.5 font-mono text-fg">
                                    {disk.nvmeData.percentageUsed}%
                                  </div>
                                </div>
                                <div className="rounded-card border border-line px-3 py-2">
                                  <div className="text-muted">临界告警掩码</div>
                                  <div className="mt-0.5 font-mono text-fg">
                                    0x{disk.nvmeData.criticalWarning.raw.toString(16).toUpperCase().padStart(2, '0')}
                                  </div>
                                </div>
                                <div className="rounded-card border border-line px-3 py-2">
                                  <div className="text-muted">累计读取量</div>
                                  <div className="mt-0.5 font-mono text-fg">
                                    {formatBytes(disk.nvmeData.totalBytesRead)}
                                  </div>
                                </div>
                                <div className="rounded-card border border-line px-3 py-2">
                                  <div className="text-muted">累计写入量</div>
                                  <div className="mt-0.5 font-mono text-fg">
                                    {formatBytes(disk.nvmeData.totalBytesWritten)}
                                  </div>
                                </div>
                                <div className="rounded-card border border-line px-3 py-2">
                                  <div className="text-muted">媒体错误 / 异常断电</div>
                                  <div className="mt-0.5 font-mono text-fg">
                                    {disk.nvmeData.mediaErrors} / {disk.nvmeData.unsafeShutdowns}
                                  </div>
                                </div>
                              </div>
                            )}

                            {disk.ataData && disk.ataData.attributes.length > 0 && (
                              <div className="overflow-x-auto rounded-card border border-line">
                                <table className="w-full text-left text-xs">
                                  <thead className="border-b border-line bg-hover/40 text-muted">
                                    <tr>
                                      <th className="px-3 py-2 font-medium">ID</th>
                                      <th className="px-3 py-2 font-medium">属性名称</th>
                                      <th className="px-3 py-2 font-medium text-right">当前值</th>
                                      <th className="px-3 py-2 font-medium text-right">最差值</th>
                                      <th className="px-3 py-2 font-medium text-right">原始值</th>
                                    </tr>
                                  </thead>
                                  <tbody className="divide-y divide-line">
                                    {disk.ataData.attributes.map((attr) => (
                                      <tr key={attr.id}>
                                        <td className="px-3 py-1.5 font-mono text-muted">
                                          0x{attr.id.toString(16).toUpperCase().padStart(2, '0')}
                                        </td>
                                        <td className="px-3 py-1.5 text-fg">{attr.name}</td>
                                        <td className="px-3 py-1.5 text-right font-mono tabular-nums text-fg">
                                          {attr.current}
                                        </td>
                                        <td className="px-3 py-1.5 text-right font-mono tabular-nums text-muted">
                                          {attr.worst}
                                        </td>
                                        <td className="px-3 py-1.5 text-right font-mono tabular-nums text-fg">
                                          {attr.rawValue.toLocaleString('zh-CN')}
                                        </td>
                                      </tr>
                                    ))}
                                  </tbody>
                                </table>
                              </div>
                            )}

                            {!disk.nvmeData && (!disk.ataData || disk.ataData.attributes.length === 0) && (
                              <div className="text-xs text-muted">暂无可用的原始 S.M.A.R.T. 属性表。</div>
                            )}
                          </div>
                        )}
                      </div>
                    </article>
                  );
                })}
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}
