import { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Copy,
  FolderOpen,
  FolderSync,
  HardDrive,
  LoaderCircle,
  X,
} from 'lucide-react';
import { formatBytes, stripExtendedPrefix, toErrorMessage } from '../lib/format';
import {
  buildCustomWslCommands,
  buildDefaultTarPath,
  evaluateWslTargetSpace,
  inspectHeavyStoragePath,
  sanitizeWslSlug,
  type HeavyStorageAdvice,
  type RiskLevel,
} from '../lib/heavyStorage';
import { openInFileManager } from '../lib/tauri';
import type { ToastInput } from './DynamicIslandToast';
import { Notice } from './Notice';

type Props = {
  targetPath: string;
  onClose: () => void;
  onRequestMigrate?: (sourcePath: string) => void;
  onNotify: (input: ToastInput) => void;
};

const RISK_META: Record<RiskLevel, { label: string; cls: string }> = {
  safe_guide: { label: '推荐官方方式', cls: 'bg-success/12 text-success' },
  caution: { label: '谨慎操作', cls: 'bg-warn/15 text-warn' },
  high: { label: '高风险', cls: 'bg-danger/12 text-danger' },
};

export function HeavyStorageGuideModal({
  targetPath,
  onClose,
  onRequestMigrate,
  onNotify,
}: Props) {
  const [advice, setAdvice] = useState<HeavyStorageAdvice | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [targetDir, setTargetDir] = useState('');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  useEffect(() => {
    let alive = true;
    setLoading(true);
    setError(null);
    inspectHeavyStoragePath(targetPath)
      .then((res) => {
        if (!alive) return;
        setAdvice(res);
        setTargetDir(res?.wslPlan?.defaultTargetDir ?? '');
      })
      .catch((e) => {
        if (!alive) return;
        setError(toErrorMessage(e));
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [targetPath]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.stopPropagation();
        onClose();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);

  const nonSystemDrives = useMemo(
    () => (advice?.drives ?? []).filter((d) => !d.isSystemDrive),
    [advice],
  );

  const wslPlan = advice?.wslPlan ?? null;
  const effectiveTarget = targetDir || wslPlan?.defaultTargetDir || '';
  const liveTarPath = wslPlan ? buildDefaultTarPath(effectiveTarget, wslPlan.distroName) : '';
  const liveWslCommands = wslPlan
    ? buildCustomWslCommands(wslPlan.distroName, effectiveTarget, liveTarPath)
    : [];
  const spaceCheck = wslPlan
    ? evaluateWslTargetSpace(wslPlan.vhdxBytes, effectiveTarget, advice?.drives ?? [])
    : null;

  async function handleCopyText(key: string, text: string) {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      window.setTimeout(() => {
        setCopiedKey((curr) => (curr === key ? null : curr));
      }, 1800);
      onNotify({ type: 'success', message: '命令已复制到剪贴板，请自行在终端核对执行' });
    } catch {
      onNotify({ type: 'error', message: '无法写入剪贴板，请手动选中命令复制' });
    }
  }

  async function handleOpenDir(dirPath: string) {
    try {
      await openInFileManager(dirPath);
    } catch (e) {
      onNotify({ type: 'error', message: `打开目录失败：${toErrorMessage(e)}` });
    }
  }

  const risk = advice ? RISK_META[advice.riskLevel] : null;
  const displayPath = stripExtendedPrefix(advice?.matchedPath || targetPath);

  return (
    <div
      className="fixed inset-0 z-[60] grid place-items-center bg-black/45 p-6"
      onClick={onClose}
    >
      <div
        className="rs-card flex max-h-[88vh] w-full max-w-2xl flex-col shadow-2xl"
        role="dialog"
        aria-modal="true"
        aria-labelledby="heavy-guide-modal-title"
        onClick={(e) => e.stopPropagation()}
      >
        <header className="flex items-start gap-3 border-b border-line px-5 py-4">
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <h2 id="heavy-guide-modal-title" className="text-base font-semibold">
                {advice?.name ?? '空间回收与安全迁移方案'}
              </h2>
              {advice && (
                <span className="rs-pill bg-hover text-muted">{advice.badgeLabel}</span>
              )}
              {risk && <span className={`rs-pill ${risk.cls}`}>{risk.label}</span>}
              {advice?.onSystemDrive && (
                <span className="rs-pill bg-danger/12 text-danger">
                  位于 {advice.driveLetter ?? 'C:'}
                </span>
              )}
            </div>
            <p className="mt-1 break-all font-mono text-[11px] text-muted" title={displayPath}>
              {displayPath}
            </p>
          </div>
          <button
            type="button"
            className="rs-btn rs-btn-ghost rs-btn-sm px-1.5"
            aria-label="关闭"
            onClick={onClose}
          >
            <X size={15} />
          </button>
        </header>

        <div className="flex flex-col gap-3.5 overflow-y-auto px-5 py-4 text-xs">
          {loading ? (
            <div className="flex items-center justify-center gap-2 py-10 text-muted">
              <LoaderCircle size={15} className="animate-spin text-accent" />
              正在以只读方式识别目录特征与 VHDX 元数据…
            </div>
          ) : error ? (
            <Notice tone="danger" title="加载方案失败">
              {error}
            </Notice>
          ) : !advice ? (
            <Notice tone="info" title="未命中特殊目录特征">
              该路径未识别为 WSL2、Docker Desktop、VHDX 镜像或常见聊天办公目录，无需特殊回收指引。
            </Notice>
          ) : (
            <>
              <p className="leading-relaxed text-muted">{advice.summary}</p>

              {advice.vhdx && (
                <section className="rounded-card border border-line bg-app/50 p-3.5">
                  <div className="mb-2 flex items-center gap-1.5 font-semibold text-fg">
                    <HardDrive size={14} className="text-accent" />
                    VHDX 只读元数据
                  </div>
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                    <div className="rounded-ctl border border-line bg-card px-3 py-2">
                      <div className="text-[11px] text-muted">当前实际文件体积</div>
                      <div className="mt-0.5 text-sm font-semibold tabular-nums text-fg">
                        {formatBytes(advice.vhdx.actualSizeBytes)}
                      </div>
                    </div>
                    <div className="rounded-ctl border border-line bg-card px-3 py-2">
                      <div className="text-[11px] text-muted">逻辑虚拟容量（Virtual Disk Size）</div>
                      <div className="mt-0.5 text-sm font-semibold tabular-nums text-fg">
                        {advice.vhdx.virtualSizeBytes !== null
                          ? formatBytes(advice.vhdx.virtualSizeBytes)
                          : '未解析（已优雅降级）'}
                      </div>
                    </div>
                  </div>
                  {advice.vhdx.statusNote && (
                    <div className="mt-2 flex items-start gap-2 text-warn">
                      <AlertTriangle size={13} className="mt-0.5 shrink-0" />
                      <span>{advice.vhdx.statusNote}</span>
                    </div>
                  )}
                </section>
              )}

              {advice.reclaimGuide && (
                <section className="rounded-card border border-line bg-card p-3.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-semibold text-fg">{advice.reclaimGuide.title}</span>
                    <button
                      type="button"
                      className="rs-btn rs-btn-sm"
                      onClick={() =>
                        void handleCopyText(
                          'reclaim',
                          advice.reclaimGuide!.commands.join('\n'),
                        )
                      }
                    >
                      {copiedKey === 'reclaim' ? (
                        <Check size={13} className="text-success" />
                      ) : (
                        <Copy size={13} />
                      )}
                      {copiedKey === 'reclaim' ? '已复制' : '复制压缩命令'}
                    </button>
                  </div>
                  <ol className="mt-2 list-decimal space-y-1 pl-4 text-muted">
                    {advice.reclaimGuide.steps.map((step, idx) => (
                      <li key={idx}>{step}</li>
                    ))}
                  </ol>
                  <pre className="mt-2.5 overflow-x-auto rounded-ctl border border-line bg-app p-3 font-mono text-[12px] leading-relaxed text-fg">
                    {advice.reclaimGuide.commands.join('\n')}
                  </pre>

                  {advice.reclaimGuide.optionalCommand && (
                    <div className="mt-2.5 rounded-ctl border border-line bg-app/50 p-2.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="text-[11px] text-muted">
                          {advice.reclaimGuide.optionalNote}
                        </span>
                        <button
                          type="button"
                          className="rs-btn rs-btn-sm"
                          onClick={() =>
                            void handleCopyText(
                              'optimize',
                              advice.reclaimGuide!.optionalCommand!,
                            )
                          }
                        >
                          {copiedKey === 'optimize' ? (
                            <Check size={12} className="text-success" />
                          ) : (
                            <Copy size={12} />
                          )}
                          复制 Optimize-VHD
                        </button>
                      </div>
                      <pre className="mt-1.5 overflow-x-auto font-mono text-[11px] text-fg">
                        {advice.reclaimGuide.optionalCommand}
                      </pre>
                    </div>
                  )}

                  <p className="mt-2.5 text-[11px] leading-relaxed text-muted">
                    {advice.reclaimGuide.disclaimer}
                  </p>
                </section>
              )}

              <section className="rounded-card border border-line bg-card p-3.5">
                <div className="font-semibold text-fg">{advice.guideTitle}</div>
                <ol className="mt-2 list-decimal space-y-1 pl-4 text-muted">
                  {advice.guideSteps.map((step, idx) => (
                    <li key={idx}>{step}</li>
                  ))}
                </ol>

                {wslPlan && (
                  <div className="mt-3 flex flex-col gap-2.5 rounded-ctl border border-line bg-app/50 p-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-medium text-fg">
                        导出/导入命令（目标盘建议 ≥ {formatBytes(wslPlan.recommendedMinFreeBytes)}）
                      </span>
                      <button
                        type="button"
                        className="rs-btn rs-btn-sm"
                        onClick={() =>
                          void handleCopyText('wsl-migrate', liveWslCommands.join('\n'))
                        }
                      >
                        {copiedKey === 'wsl-migrate' ? (
                          <Check size={13} className="text-success" />
                        ) : (
                          <Copy size={13} />
                        )}
                        {copiedKey === 'wsl-migrate' ? '已复制' : '复制迁移命令'}
                      </button>
                    </div>

                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-muted">目标迁移目录：</span>
                      <input
                        type="text"
                        className="rs-input min-w-[200px] flex-1 font-mono text-xs"
                        value={effectiveTarget}
                        onChange={(e) => setTargetDir(e.target.value)}
                        placeholder={`D:\\WSL\\${sanitizeWslSlug(wslPlan.distroName)}`}
                        aria-label="WSL 目标迁移目录"
                      />
                      {nonSystemDrives.map((d) => (
                        <button
                          key={d.drive}
                          type="button"
                          className="rs-btn rs-btn-sm"
                          onClick={() =>
                            setTargetDir(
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
                        <AlertTriangle size={13} className="mt-0.5 shrink-0" />
                        <span>{spaceCheck.message}</span>
                      </div>
                    )}

                    <pre className="overflow-x-auto rounded-ctl border border-line bg-app p-3 font-mono text-[12px] leading-relaxed text-fg">
                      {liveWslCommands.join('\n')}
                    </pre>

                    <p className="text-[11px] text-muted">
                      <strong>默认用户恢复提示：</strong>
                      {wslPlan.defaultUserHint}
                    </p>
                  </div>
                )}
              </section>

              {advice.warningNote && (
                <div className="flex items-start gap-2 text-warn">
                  <AlertTriangle size={14} className="mt-0.5 shrink-0" />
                  <span>{advice.warningNote}</span>
                </div>
              )}
            </>
          )}
        </div>

        <footer className="flex flex-wrap items-center justify-end gap-2 border-t border-line px-5 py-3">
          {advice && (
            <button
              type="button"
              className="rs-btn"
              onClick={() => void handleOpenDir(advice.openDir)}
            >
              <FolderOpen size={13} />
              打开所在目录
            </button>
          )}
          {advice?.canPrefillMigrator && onRequestMigrate && (
            <button
              type="button"
              className="rs-btn rs-btn-primary"
              onClick={() => {
                const path = advice.matchedPath;
                onClose();
                onRequestMigrate(path);
              }}
            >
              <FolderSync size={13} />
              前往软件搬家
            </button>
          )}
          <button type="button" className="rs-btn" onClick={onClose}>
            关闭
          </button>
        </footer>
      </div>
    </div>
  );
}
