import { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  ChevronDown,
  ChevronUp,
  CircleCheck,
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
  getHealthStatusMeta,
  maskSerialNumber,
  scanDiskSmartHealth,
  shouldShowElevationBanner,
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
  const [revealedSerialIds, setRevealedSerialIds] = useState<Record<string, boolean>>({});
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

  const toggleRevealSerial = (id: string) => {
    setRevealedSerialIds((prev) => ({ ...prev, [id]: !prev[id] }));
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
                  const serialRevealed = Boolean(revealedSerialIds[disk.id]);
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
                    (disk.badSectors ?? 0) > 0 ||
                    (disk.unsafeShutdowns ?? 0) >= 50;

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
                              <span className="text-muted">异常计数</span>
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
