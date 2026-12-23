import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  ChevronDown,
  ChevronUp,
  Container,
  Copy,
  Database,
  FolderOpen,
  FolderSync,
  HardDrive,
  LoaderCircle,
  MessageSquareText,
  RefreshCw,
  ShieldCheck,
} from 'lucide-react';
import type { ToastInput } from './DynamicIslandToast';
import { Notice } from './Notice';
import { formatBytes, stripExtendedPrefix, toErrorMessage } from '../lib/format';
import {
  buildCustomWslCommands,
  buildDefaultTarPath,
  evaluateWslTargetSpace,
  filterHeavyStorageItems,
  groupHeavyStorageItems,
  sanitizeWslSlug,
  scanHeavyStorage,
  summarizeHeavyStorage,
  toggleExpandedItemId,
  type HeavyStorageCategory,
  type HeavyStorageItem,
  type HeavyStorageReport,
  type RiskLevel,
  type StorageDriveFreeSpace,
} from '../lib/heavyStorage';
import { openInFileManager } from '../lib/tauri';
import type { RuntimeOS } from '../types/contract';

type Props = {
  active: boolean;
  os: RuntimeOS;
  onRequestMigrate: (sourcePath: string) => void;
  onNotify: (toast: ToastInput) => void;
};

const RISK_META: Record<RiskLevel, { label: string; cls: string }> = {
  safe_guide: { label: '零风险引导', cls: 'bg-success/12 text-success' },
  caution: { label: '需按步骤操作', cls: 'bg-warn/12 text-warn' },
  high: { label: '高敏感数据', cls: 'bg-danger/12 text-danger' },
};

export function HeavyStorageView({ active, os, onRequestMigrate, onNotify }: Props) {
  const isWindows = os === 'windows';
  const [report, setReport] = useState<HeavyStorageReport | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [categoryFilter, setCategoryFilter] = useState<'all' | HeavyStorageCategory>('all');
  const [onlySystemDrive, setOnlySystemDrive] = useState(false);
  const [expandedIds, setExpandedIds] = useState<Set<string>>(() => new Set());
  const [targetDirs, setTargetDirs] = useState<Record<string, string>>({});
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const initialScanDone = useRef(false);

  const runScan = useCallback(async () => {
    if (!isWindows) return;
    setLoading(true);
    setError(null);
    try {
      const next = await scanHeavyStorage(true);
      setReport(next);
      setTargetDirs((prev) => {
        const merged = { ...prev };
        for (const item of next.items) {
          if (item.wslPlan && !merged[item.id]) {
            merged[item.id] = item.wslPlan.defaultTargetDir;
          }
        }
        return merged;
      });
      setExpandedIds((prev) => {
        if (prev.size > 0) return prev;
        const firstWsl = next.items.find((i) => i.wslPlan && i.onSystemDrive);
        return firstWsl ? new Set([firstWsl.id]) : prev;
      });
    } catch (e) {
      setError(toErrorMessage(e));
    } finally {
      setLoading(false);
    }
  }, [isWindows]);

  useEffect(() => {
    if (!isWindows || !active || initialScanDone.current) return;
    initialScanDone.current = true;
    void runScan();
  }, [isWindows, active, runScan]);

  const items = report?.items ?? [];
  const drives = report?.drives ?? [];
  const nonSystemDrives = useMemo(
    () => drives.filter((d) => !d.isSystemDrive),
    [drives],
  );
  const summary = useMemo(() => summarizeHeavyStorage(items), [items]);
  const filteredItems = useMemo(
    () => filterHeavyStorageItems(items, { category: categoryFilter, onlySystemDrive }),
    [items, categoryFilter, onlySystemDrive],
  );
  const grouped = useMemo(() => groupHeavyStorageItems(filteredItems), [filteredItems]);

  const handleOpenDir = useCallback(
    async (dirPath: string) => {
      try {
        await openInFileManager(dirPath);
      } catch (e) {
        onNotify({ type: 'error', message: toErrorMessage(e) });
      }
    },
    [onNotify],
  );

  const handleCopyCommands = useCallback(
    async (itemId: string, commands: string[]) => {
      const text = commands.join('\n');
      try {
        await navigator.clipboard.writeText(text);
        setCopiedId(itemId);
        onNotify({ type: 'success', message: '已复制 WSL2 安全迁移命令清单' });
        window.setTimeout(() => {
          setCopiedId((cur) => (cur === itemId ? null : cur));
        }, 1800);
      } catch (e) {
        onNotify({ type: 'error', message: `复制失败：${toErrorMessage(e)}` });
      }
    },
    [onNotify],
  );

  if (!isWindows || (report && !report.supported)) {
    return (
      <div className="rs-page flex h-full flex-col gap-4 overflow-y-auto">
        <header className="pt-2">
          <h1 className="text-xl font-semibold tracking-tight">C 盘重型大户治理</h1>
          <p className="mt-1 text-sm text-muted">
            专项识别 WSL2 虚拟磁盘、Docker Desktop 与聊天/办公重型数据目录。
          </p>
        </header>
        <Notice tone="info" title="当前系统无需使用此 Windows 专项模块">
          WSL2 注册表探测、Docker Desktop 磁盘镜像与微信/QQ 落盘配置解析目前仅适用于 Windows 环境。
        </Notice>
      </div>
    );
  }

  return (
    <div className="rs-page flex h-full flex-col gap-4 overflow-y-auto">
      <header className="flex flex-wrap items-start justify-between gap-3 pt-2">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">C 盘重型大户治理</h1>
          <p className="mt-1 text-sm text-muted">
            只读精准探测 WSL2、Docker Desktop 与主流聊天办公数据，提供零风险迁移引导与命令预案。
          </p>
        </div>
        <button
          type="button"
          className="rs-btn rs-btn-primary"
          disabled={loading}
          onClick={() => void runScan()}
        >
          {loading ? <LoaderCircle size={15} className="animate-spin" /> : <RefreshCw size={15} />}
          {loading ? '正在探测…' : '重新探测'}
        </button>
      </header>

      <Notice tone="info" title="零风险只读探测原则">
        本模块不会强杀聊天软件、不会直接搬运 WSL2 ext4.vhdx 或 Docker 镜像，也不会代执行破坏性的{' '}
        <code>wsl --unregister</code>。所有路径与体积均通过注册表/配置文件只读核验且不跟随符号链接。
      </Notice>

      {error && (
        <Notice tone="danger" title="探测失败" onDismiss={() => setError(null)}>
          {error}
        </Notice>
      )}

      <section className="grid grid-cols-1 gap-3 sm:grid-cols-3" aria-label="重型大户空间汇总">
        <div className="rs-card p-4">
          <div className="flex items-center gap-2 text-xs text-muted">
            <HardDrive size={14} className="text-coral" />
            <span>C 盘重型大户总占用</span>
          </div>
          <div className="mt-2 text-2xl font-semibold tabular-nums">
            {formatBytes(summary.systemDriveTotalBytes)}
          </div>
          <div className="mt-1 text-xs text-muted">
            共 {summary.systemDriveCount} 项仍在系统盘（总检出 {items.length} 项）
          </div>
        </div>

        <div className="rs-card p-4">
          <div className="flex items-center gap-2 text-xs text-muted">
            <Container size={14} className="text-accent" />
            <span>WSL2 / Docker 占用</span>
          </div>
          <div className="mt-2 text-2xl font-semibold tabular-nums">
            {formatBytes(summary.wslDockerBytes)}
          </div>
          <div className="mt-1 text-xs text-muted">
            系统盘 {formatBytes(summary.wslDockerSystemBytes)} · {summary.wslDockerCount} 项
          </div>
        </div>

        <div className="rs-card p-4">
          <div className="flex items-center gap-2 text-xs text-muted">
            <MessageSquareText size={14} className="text-warn" />
            <span>聊天 / 办公数据占用</span>
          </div>
          <div className="mt-2 text-2xl font-semibold tabular-nums">
            {formatBytes(summary.chatOfficeBytes)}
          </div>
          <div className="mt-1 text-xs text-muted">
            系统盘 {formatBytes(summary.chatOfficeSystemBytes)} · {summary.chatOfficeCount} 项
          </div>
        </div>
      </section>

      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="rs-seg" role="tablist" aria-label="重型大户分类筛选">
          {(
            [
              { key: 'all', label: `全部 (${items.length})` },
              { key: 'wsl_docker', label: `WSL2 / Docker (${summary.wslDockerCount})` },
              { key: 'chat_office', label: `聊天 / 办公 (${summary.chatOfficeCount})` },
            ] as const
          ).map((tab) => (
            <button
              key={tab.key}
              type="button"
              role="tab"
              aria-selected={categoryFilter === tab.key}
              className={
                categoryFilter === tab.key ? 'bg-card text-fg shadow-xs' : 'hover:text-fg'
              }
              onClick={() => setCategoryFilter(tab.key)}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <label className="flex cursor-pointer items-center gap-2 text-xs text-muted select-none">
          <input
            type="checkbox"
            className="rs-check"
            checked={onlySystemDrive}
            onChange={(e) => setOnlySystemDrive(e.target.checked)}
          />
          <span>仅看仍在 C 盘的大户</span>
        </label>
      </div>

      {loading && !report ? (
        <div className="rs-card flex items-center justify-center gap-2 py-14 text-sm text-muted">
          <LoaderCircle size={18} className="animate-spin" />
          正在只读探测 WSL2 注册表、Docker 磁盘与聊天软件配置…
        </div>
      ) : filteredItems.length === 0 ? (
        <div className="rs-card flex flex-col items-center justify-center gap-2 py-14 text-center">
          <ShieldCheck size={28} className="text-success" />
          <div className="text-sm font-medium">
            {items.length === 0 ? '未检测到重型大户目录' : '当前筛选条件下没有匹配项'}
          </div>
          <p className="max-w-md text-xs text-muted">
            {items.length === 0
              ? '当前机器未检出 WSL2 / Docker 镜像或常见聊天软件数据目录；若在浏览器预览模式下，请通过桌面客户端运行真实探测。'
              : '可以关闭「仅看仍在 C 盘的大户」或切换全部分类查看已迁移至其他盘的目录。'}
          </p>
        </div>
      ) : (
        <div className="flex flex-col gap-5 pb-4">
          {grouped.wslDocker.length > 0 && (
            <section className="flex flex-col gap-2.5">
              <h2 className="flex items-center gap-2 text-sm font-semibold">
                <Database size={15} className="text-accent" />
                WSL2 / Docker Desktop
              </h2>
              {grouped.wslDocker.map((item) => (
                <HeavyStorageCard
                  key={item.id}
                  item={item}
                  drives={drives}
                  nonSystemDrives={nonSystemDrives}
                  expanded={expandedIds.has(item.id)}
                  targetDir={targetDirs[item.id] ?? item.wslPlan?.defaultTargetDir ?? ''}
                  copied={copiedId === item.id}
                  onToggleExpand={() =>
                    setExpandedIds((prev) => toggleExpandedItemId(prev, item.id))
                  }
                  onTargetDirChange={(val) =>
                    setTargetDirs((prev) => ({ ...prev, [item.id]: val }))
                  }
                  onOpenDir={handleOpenDir}
                  onCopyCommands={handleCopyCommands}
                  onRequestMigrate={onRequestMigrate}
                />
              ))}
            </section>
          )}

          {grouped.chatOffice.length > 0 && (
            <section className="flex flex-col gap-2.5">
              <h2 className="flex items-center gap-2 text-sm font-semibold">
                <MessageSquareText size={15} className="text-warn" />
                聊天 / 办公数据
              </h2>
              {grouped.chatOffice.map((item) => (
                <HeavyStorageCard
                  key={item.id}
                  item={item}
                  drives={drives}
                  nonSystemDrives={nonSystemDrives}
                  expanded={expandedIds.has(item.id)}
                  targetDir={targetDirs[item.id] ?? ''}
                  copied={copiedId === item.id}
                  onToggleExpand={() =>
                    setExpandedIds((prev) => toggleExpandedItemId(prev, item.id))
                  }
                  onTargetDirChange={(val) =>
                    setTargetDirs((prev) => ({ ...prev, [item.id]: val }))
                  }
                  onOpenDir={handleOpenDir}
                  onCopyCommands={handleCopyCommands}
                  onRequestMigrate={onRequestMigrate}
                />
              ))}
            </section>
          )}
        </div>
      )}
    </div>
  );
}

type CardProps = {
  item: HeavyStorageItem;
  drives: StorageDriveFreeSpace[];
  nonSystemDrives: StorageDriveFreeSpace[];
  expanded: boolean;
  targetDir: string;
  copied: boolean;
  onToggleExpand: () => void;
  onTargetDirChange: (next: string) => void;
  onOpenDir: (path: string) => void;
  onCopyCommands: (id: string, commands: string[]) => void;
  onRequestMigrate: (sourcePath: string) => void;
};

function HeavyStorageCard({
  item,
  drives,
  nonSystemDrives,
  expanded,
  targetDir,
  copied,
  onToggleExpand,
  onTargetDirChange,
  onOpenDir,
  onCopyCommands,
  onRequestMigrate,
}: CardProps) {
  const risk = RISK_META[item.riskLevel];
  const displayPath = stripExtendedPrefix(item.path);
  const wslPlan = item.wslPlan;
  const effectiveTarget = targetDir || wslPlan?.defaultTargetDir || '';
  const liveTarPath = wslPlan
    ? buildDefaultTarPath(effectiveTarget, wslPlan.distroName)
    : '';
  const liveCommands = wslPlan
    ? buildCustomWslCommands(wslPlan.distroName, effectiveTarget, liveTarPath)
    : [];
  const spaceCheck = wslPlan
    ? evaluateWslTargetSpace(wslPlan.vhdxBytes, effectiveTarget, drives)
    : null;

  return (
    <article className="rs-card overflow-hidden">
      <div className="flex flex-wrap items-start justify-between gap-3 p-4">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-sm font-semibold">{item.name}</span>
            {item.onSystemDrive ? (
              <span className="rs-pill bg-danger/12 text-danger">
                位于 {item.driveLetter ?? 'C:'} · 建议迁出
              </span>
            ) : (
              <span className="rs-pill bg-success/12 text-success">
                已位于 {item.driveLetter ?? '非系统盘'}
              </span>
            )}
            <span className={`rs-pill ${risk.cls}`}>{risk.label}</span>
            <span className="rs-pill bg-hover text-muted">{item.detectionSource}</span>
          </div>
          <div className="mt-1.5 break-all font-mono text-xs text-muted">{displayPath}</div>
        </div>

        <div className="flex shrink-0 flex-col items-end gap-2">
          <div className="text-lg font-semibold tabular-nums">{formatBytes(item.sizeBytes)}</div>
          <div className="flex flex-wrap items-center justify-end gap-1.5">
            <button
              type="button"
              className="rs-btn rs-btn-sm"
              onClick={() => onOpenDir(item.openDir)}
            >
              <FolderOpen size={13} />
              打开所在目录
            </button>
            {item.canPrefillMigrator && (
              <button
                type="button"
                className="rs-btn rs-btn-sm"
                onClick={() => onRequestMigrate(item.path)}
              >
                <FolderSync size={13} />
                前往软件搬家
              </button>
            )}
            <button
              type="button"
              className="rs-btn rs-btn-sm rs-btn-primary"
              aria-expanded={expanded}
              onClick={onToggleExpand}
            >
              {expanded ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
              {expanded ? '收起方案' : '安全方案'}
            </button>
          </div>
        </div>
      </div>

      {expanded && (
        <div className="border-t border-line bg-app/50 p-4 text-xs">
          <div className="font-semibold text-fg">{item.guideTitle}</div>
          <ol className="mt-2 list-decimal space-y-1 pl-4 text-muted">
            {item.guideSteps.map((step, idx) => (
              <li key={idx}>{step}</li>
            ))}
          </ol>

          {wslPlan && (
            <div className="mt-3 flex flex-col gap-2.5 rounded-card border border-line bg-card p-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-medium text-fg">
                  定制化安全迁移命令（目标盘建议 ≥ {formatBytes(wslPlan.recommendedMinFreeBytes)}）
                </span>
                <button
                  type="button"
                  className="rs-btn rs-btn-sm"
                  onClick={() => onCopyCommands(item.id, liveCommands)}
                >
                  {copied ? <Check size={13} className="text-success" /> : <Copy size={13} />}
                  {copied ? '已复制' : '一键复制命令'}
                </button>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <span className="text-muted">目标迁移目录：</span>
                <input
                  type="text"
                  className="rs-input min-w-[240px] flex-1 font-mono text-xs"
                  value={effectiveTarget}
                  onChange={(e) => onTargetDirChange(e.target.value)}
                  placeholder={`D:\\WSL\\${sanitizeWslSlug(wslPlan.distroName)}`}
                  aria-label="WSL 目标迁移目录"
                />
                {nonSystemDrives.map((d) => (
                  <button
                    key={d.drive}
                    type="button"
                    className="rs-btn rs-btn-sm"
                    onClick={() =>
                      onTargetDirChange(
                        `${d.drive}\\WSL\\${sanitizeWslSlug(wslPlan.distroName)}`,
                      )
                    }
                  >
                    {d.drive} ({formatBytes(d.freeBytes)})
                  </button>
                ))}
              </div>

              {spaceCheck?.message && (
                <div
                  className={`flex items-start gap-2 rounded-ctl border px-2.5 py-2 ${
                    spaceCheck.insufficient
                      ? 'border-danger/30 bg-danger/10 text-danger'
                      : 'border-warn/30 bg-warn/10 text-warn'
                  }`}
                >
                  <AlertTriangle size={14} className="mt-0.5 shrink-0" />
                  <span>{spaceCheck.message}</span>
                </div>
              )}

              <pre className="overflow-x-auto rounded-ctl border border-line bg-app p-3 font-mono text-[12px] leading-relaxed text-fg">
                {liveCommands.join('\n')}
              </pre>

              <p className="text-muted">
                <strong>默认用户恢复提示：</strong>
                {wslPlan.defaultUserHint}
              </p>
            </div>
          )}

          {item.warningNote && (
            <div className="mt-3 flex items-start gap-2 text-warn">
              <AlertTriangle size={14} className="mt-0.5 shrink-0" />
              <span>{item.warningNote}</span>
            </div>
          )}
        </div>
      )}
    </article>
  );
}
