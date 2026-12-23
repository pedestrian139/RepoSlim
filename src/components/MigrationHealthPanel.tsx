import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  FolderOpen,
  Link2,
  LoaderCircle,
  MapPin,
  Shield,
  Stethoscope,
  Trash2,
  X,
} from 'lucide-react';
import { stripExtendedPrefix, toErrorMessage } from '../lib/format';
import {
  evaluateRepairConfirmationGate,
  formatSplitBrainComparison,
  getAbnormalDiagnostics,
  getDiagnosticActionVisibility,
  getHealthStatusMeta,
  inspectMigratedRecords,
  repairRebuildJunction,
  repairRelinkTarget,
  repairRemoveOrphanRecord,
  summarizeHealthDiagnostics,
  type RecordHealthDiagnostic,
} from '../lib/migrationHealth';
import { pickDirectory } from '../lib/tauri';
import { Checkbox } from './Checkbox';
import type { ToastInput } from './DynamicIslandToast';
import { Notice } from './Notice';

export interface MigrationHealthPanelProps {
  recordsCount: number;
  refreshSignal?: number;
  onOpenFolder: (path: string) => void | Promise<void>;
  onRepaired: () => void;
  onNotify: (input: ToastInput) => void;
  initialDiagnostics?: RecordHealthDiagnostic[];
}

export function MigrationHealthPanel({
  recordsCount,
  refreshSignal = 0,
  onOpenFolder,
  onRepaired,
  onNotify,
  initialDiagnostics,
}: MigrationHealthPanelProps) {
  const [diagnostics, setDiagnostics] = useState<RecordHealthDiagnostic[]>(
    () => initialDiagnostics ?? [],
  );
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  // Relink target modal state
  const [relinkItem, setRelinkItem] = useState<RecordHealthDiagnostic | null>(null);
  const [relinkPath, setRelinkPath] = useState('');
  const [relinkAck, setRelinkAck] = useState(false);
  const [relinkSubmitting, setRelinkSubmitting] = useState(false);

  // Remove orphan modal state
  const [removeItem, setRemoveItem] = useState<RecordHealthDiagnostic | null>(null);
  const [removeAck, setRemoveAck] = useState(false);
  const [removeSubmitting, setRemoveSubmitting] = useState(false);

  const inspectSeqRef = useRef(0);

  const runInspection = useCallback(async (showToast = false) => {
    const seq = ++inspectSeqRef.current;
    setLoading(true);
    setError(null);
    try {
      const items = await inspectMigratedRecords();
      if (seq !== inspectSeqRef.current) return;
      setDiagnostics(items);
      if (showToast) {
        const s = summarizeHealthDiagnostics(items);
        if (s.total === 0) {
          onNotify({ type: 'info', message: '账本暂无可巡检的已迁移记录' });
        } else if (s.abnormal === 0) {
          onNotify({
            type: 'success',
            message: `健康巡检完成：共 ${s.total} 条记录，全部健康`,
          });
        } else {
          onNotify({
            type: 'warning',
            message: `健康巡检完成：发现 ${s.abnormal} 条异常记录，请按提示安全处理`,
          });
        }
      }
    } catch (e) {
      if (seq !== inspectSeqRef.current) return;
      setError(toErrorMessage(e));
    } finally {
      if (seq === inspectSeqRef.current) {
        setLoading(false);
      }
    }
  }, [onNotify]);

  useEffect(() => {
    if (initialDiagnostics !== undefined && refreshSignal === 0) {
      setDiagnostics(initialDiagnostics);
      return;
    }
    void runInspection(false);
  }, [initialDiagnostics, refreshSignal, runInspection]);

  useEffect(() => {
    if (!relinkItem && !removeItem) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      if (relinkItem && !relinkSubmitting) setRelinkItem(null);
      if (removeItem && !removeSubmitting) setRemoveItem(null);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [relinkItem, relinkSubmitting, removeItem, removeSubmitting]);

  const summary = useMemo(() => summarizeHealthDiagnostics(diagnostics), [diagnostics]);
  const abnormalItems = useMemo(() => getAbnormalDiagnostics(diagnostics), [diagnostics]);

  async function handleRebuild(item: RecordHealthDiagnostic) {
    if (busyId) return;
    const gate = evaluateRepairConfirmationGate('rebuildJunction', item, true);
    if (!gate.allowed) {
      onNotify({ type: 'error', message: gate.warningText });
      return;
    }
    setBusyId(item.recordId);
    try {
      await repairRebuildJunction(item.recordId);
      onNotify({
        type: 'success',
        message: `已零拷贝重建「${item.appName}」的目录联接`,
      });
      await runInspection(false);
      onRepaired();
    } catch (e) {
      onNotify({ type: 'error', message: `重建联接失败：${toErrorMessage(e)}` });
    } finally {
      setBusyId(null);
    }
  }

  function openRelinkModal(item: RecordHealthDiagnostic) {
    setRelinkItem(item);
    setRelinkPath(stripExtendedPrefix(item.targetPath));
    setRelinkAck(false);
  }

  async function handlePickRelinkDir() {
    if (relinkSubmitting || !relinkItem) return;
    try {
      const picked = await pickDirectory({
        title: `选择「${relinkItem.appName}」的新目标目录`,
        defaultPath: relinkPath.trim() || undefined,
      });
      if (picked) {
        setRelinkPath(stripExtendedPrefix(picked));
      }
    } catch (e) {
      onNotify({ type: 'error', message: `打开目录选择器失败：${toErrorMessage(e)}` });
    }
  }

  async function handleConfirmRelink() {
    if (!relinkItem || relinkSubmitting) return;
    const gate = evaluateRepairConfirmationGate('relocateTarget', relinkItem, relinkAck);
    if (!gate.allowed || !relinkPath.trim()) return;
    setRelinkSubmitting(true);
    try {
      await repairRelinkTarget(relinkItem.recordId, relinkPath.trim());
      onNotify({
        type: 'success',
        message: `已将「${relinkItem.appName}」重新绑定到新目标目录`,
      });
      setRelinkItem(null);
      await runInspection(false);
      onRepaired();
    } catch (e) {
      onNotify({ type: 'error', message: `重新绑定失败：${toErrorMessage(e)}` });
    } finally {
      setRelinkSubmitting(false);
    }
  }

  function openRemoveModal(item: RecordHealthDiagnostic) {
    setRemoveItem(item);
    setRemoveAck(false);
  }

  async function handleConfirmRemove() {
    if (!removeItem || removeSubmitting) return;
    const gate = evaluateRepairConfirmationGate('removeStaleRecord', removeItem, removeAck);
    if (!gate.allowed) return;
    setRemoveSubmitting(true);
    try {
      await repairRemoveOrphanRecord(removeItem.recordId);
      onNotify({
        type: 'success',
        message: `已清理失效记录「${removeItem.appName}」`,
      });
      setRemoveItem(null);
      await runInspection(false);
      onRepaired();
    } catch (e) {
      onNotify({ type: 'error', message: `清理失效记录失败：${toErrorMessage(e)}` });
    } finally {
      setRemoveSubmitting(false);
    }
  }

  if (recordsCount === 0 && diagnostics.length === 0 && !loading && !error) {
    return null;
  }

  const relinkGate = relinkItem
    ? evaluateRepairConfirmationGate('relocateTarget', relinkItem, relinkAck)
    : null;
  const removeGate = removeItem
    ? evaluateRepairConfirmationGate('removeStaleRecord', removeItem, removeAck)
    : null;

  return (
    <section className="flex flex-col gap-2" aria-label="已迁移账本健康巡检">
      {error && (
        <Notice tone="danger" title="健康巡检失败">
          {error}
        </Notice>
      )}

      {summary.allHealthy && !error ? (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-card border border-success/30 bg-success/10 px-3.5 py-2 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            <CheckCircle2 size={14} className="shrink-0 text-success" />
            <span className="font-medium text-fg">已迁移账本全部健康</span>
            <span className="rs-pill bg-card/80 text-muted tabular-nums">总数 {summary.total}</span>
            <span className="rs-pill bg-success/15 text-success tabular-nums">
              健康 {summary.healthy}
            </span>
            <span className="rs-pill bg-card/80 text-muted tabular-nums">异常 0</span>
          </div>
          <button
            type="button"
            className="rs-btn rs-btn-sm shrink-0"
            disabled={loading}
            onClick={() => void runInspection(true)}
          >
            {loading ? (
              <LoaderCircle size={12} className="animate-spin" />
            ) : (
              <Stethoscope size={12} />
            )}
            健康巡检
          </button>
        </div>
      ) : (
        <div className="rs-card flex flex-col gap-3 p-3.5">
          <header className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              {summary.abnormal > 0 ? (
                <AlertTriangle size={15} className="shrink-0 text-warn" />
              ) : (
                <Stethoscope size={15} className="shrink-0 text-accent" />
              )}
              <span className="text-sm font-medium text-fg">账本健康巡检</span>
              <span className="rs-pill bg-hover text-muted tabular-nums">总数 {summary.total}</span>
              <span className="rs-pill bg-success/15 text-success tabular-nums">
                健康 {summary.healthy}
              </span>
              <span
                className={`rs-pill tabular-nums ${
                  summary.abnormal > 0 ? 'bg-danger/15 text-danger' : 'bg-hover text-muted'
                }`}
              >
                异常 {summary.abnormal}
              </span>
            </div>
            <button
              type="button"
              className="rs-btn rs-btn-sm shrink-0"
              disabled={loading}
              onClick={() => void runInspection(true)}
            >
              {loading ? (
                <LoaderCircle size={12} className="animate-spin" />
              ) : (
                <Stethoscope size={12} />
              )}
              健康巡检
            </button>
          </header>

          {loading && diagnostics.length === 0 ? (
            <div className="flex items-center gap-2 py-2 text-xs text-muted">
              <LoaderCircle size={13} className="animate-spin" />
              正在逐条检查 NTFS 联接点与目标磁盘状态…
            </div>
          ) : (
            abnormalItems.length > 0 && (
              <div className="flex flex-col gap-2">
                {abnormalItems.map((item) => {
                  const meta = getHealthStatusMeta(item.status);
                  const vis = getDiagnosticActionVisibility(item);
                  const split = formatSplitBrainComparison(item);
                  const srcDisplay = stripExtendedPrefix(item.sourcePath);
                  const dstDisplay = stripExtendedPrefix(item.targetPath);
                  const actualDisplay = item.actualJunctionTarget
                    ? stripExtendedPrefix(item.actualJunctionTarget)
                    : null;
                  const isBusy = busyId === item.recordId;

                  return (
                    <div
                      key={item.recordId}
                      className="flex flex-col gap-2 rounded-card border border-line bg-hover/30 px-3.5 py-2.5 text-xs"
                    >
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-medium text-fg">{item.appName}</span>
                            <span className={`rs-pill ${meta.pillClass}`}>{meta.label}</span>
                            {item.requiresAdmin && (
                              <span className="rs-pill bg-warn/15 text-warn">
                                <Shield size={10} />
                                需管理员权限
                              </span>
                            )}
                          </div>

                          <div className="mt-1 flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
                            <span className="max-w-full truncate text-muted" title={srcDisplay}>
                              {srcDisplay}
                            </span>
                            <ArrowRight size={11} className="shrink-0 text-accent" />
                            <span className="max-w-full truncate text-fg" title={dstDisplay}>
                              {dstDisplay}
                            </span>
                          </div>

                          {actualDisplay && item.status === 'targetMismatch' && (
                            <div className="mt-1 font-mono text-[11px] text-warn">
                              当前实际指向：{actualDisplay}
                            </div>
                          )}

                          <p className="mt-1.5 whitespace-pre-line text-xs text-muted">
                            {item.reason}
                          </p>

                          {split && (
                            <div className="mt-2 rounded-card border border-danger/30 bg-danger/10 px-3 py-2 text-[11px] text-fg">
                              <div className="font-medium text-danger">
                                双目录体量对比（严禁自动删除任一侧）
                              </div>
                              <div className="mt-1 flex flex-wrap gap-x-4 gap-y-0.5 tabular-nums">
                                <span>源目录：{split.sourceLabel}</span>
                                <span>目标目录：{split.targetLabel}</span>
                              </div>
                              <div className="mt-0.5 text-muted">{split.diffLabel}</div>
                            </div>
                          )}
                        </div>

                        <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                          {vis.showOpenSourceDir && (
                            <button
                              type="button"
                              className="rs-btn rs-btn-sm"
                              onClick={() => void onOpenFolder(item.sourcePath)}
                            >
                              <FolderOpen size={12} />
                              打开源目录
                            </button>
                          )}
                          {vis.showOpenTargetDir && (
                            <button
                              type="button"
                              className="rs-btn rs-btn-sm"
                              onClick={() => void onOpenFolder(item.targetPath)}
                            >
                              <FolderOpen size={12} />
                              打开目标目录
                            </button>
                          )}
                          {vis.showRebuildJunction && (
                            <button
                              type="button"
                              className="rs-btn rs-btn-primary rs-btn-sm"
                              disabled={isBusy}
                              onClick={() => void handleRebuild(item)}
                            >
                              {isBusy ? (
                                <LoaderCircle size={12} className="animate-spin" />
                              ) : (
                                <Link2 size={12} />
                              )}
                              一键重建联接
                            </button>
                          )}
                          {vis.showRelocateTarget && (
                            <button
                              type="button"
                              className="rs-btn rs-btn-sm"
                              onClick={() => openRelinkModal(item)}
                            >
                              <MapPin size={12} />
                              重新指定目标目录
                            </button>
                          )}
                          {vis.showRemoveStaleRecord && (
                            <button
                              type="button"
                              className="rs-btn rs-btn-sm text-danger"
                              onClick={() => openRemoveModal(item)}
                            >
                              <Trash2 size={12} />
                              清理失效记录
                            </button>
                          )}
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
            )
          )}
        </div>
      )}

      {relinkItem && relinkGate && (
        <div
          className="fixed inset-0 z-50 grid place-items-center bg-black/40 p-6"
          onClick={() => {
            if (!relinkSubmitting) setRelinkItem(null);
          }}
        >
          <div
            className="rs-card flex w-full max-w-lg flex-col shadow-2xl"
            role="dialog"
            aria-modal="true"
            aria-labelledby="relink-target-title"
            onClick={(e) => e.stopPropagation()}
          >
            <header className="flex items-start gap-3 border-b border-line px-5 py-4">
              <div className="min-w-0 flex-1">
                <h2 id="relink-target-title" className="text-base font-semibold">
                  重新指定目标目录
                </h2>
                <p className="mt-0.5 text-xs text-muted">
                  为「{relinkItem.appName}」绑定迁移后的新位置，系统将执行 C1–C7 与固定 NTFS 盘校验。
                </p>
              </div>
              <button
                type="button"
                className="rs-btn rs-btn-ghost rs-btn-sm px-1.5"
                aria-label="关闭"
                disabled={relinkSubmitting}
                onClick={() => setRelinkItem(null)}
              >
                <X size={15} />
              </button>
            </header>

            <div className="flex flex-col gap-3 px-5 py-4 text-xs">
              <div className="rounded-card border border-warn/30 bg-warn/10 px-3 py-2 text-fg">
                {relinkGate.warningText}
              </div>

              <div className="flex items-center gap-2">
                <input
                  type="text"
                  value={relinkPath}
                  onChange={(e) => setRelinkPath(e.target.value)}
                  placeholder="输入或选择新目标目录路径…"
                  aria-label="新目标目录路径"
                  className="rs-input min-w-0 flex-1 font-mono text-xs"
                />
                <button
                  type="button"
                  className="rs-btn shrink-0"
                  disabled={relinkSubmitting}
                  onClick={() => void handlePickRelinkDir()}
                >
                  <FolderOpen size={13} />
                  浏览
                </button>
              </div>

              <label className="flex cursor-pointer items-center gap-2 text-fg">
                <Checkbox
                  checked={relinkAck}
                  label="确认新目标目录无误"
                  onChange={setRelinkAck}
                />
                <span>我已确认新目标目录无误，允许更新账本并安全重建联接</span>
              </label>
            </div>

            <footer className="flex justify-end gap-2 border-t border-line px-5 py-3">
              <button
                type="button"
                className="rs-btn"
                disabled={relinkSubmitting}
                onClick={() => setRelinkItem(null)}
              >
                取消
              </button>
              <button
                type="button"
                className="rs-btn rs-btn-primary"
                disabled={relinkSubmitting || !relinkGate.allowed || !relinkPath.trim()}
                onClick={() => void handleConfirmRelink()}
              >
                {relinkSubmitting && <LoaderCircle size={13} className="animate-spin" />}
                {relinkGate.confirmLabel}
              </button>
            </footer>
          </div>
        </div>
      )}

      {removeItem && removeGate && (
        <div
          className="fixed inset-0 z-50 grid place-items-center bg-black/40 p-6"
          onClick={() => {
            if (!removeSubmitting) setRemoveItem(null);
          }}
        >
          <div
            className="rs-card flex w-full max-w-md flex-col shadow-2xl"
            role="dialog"
            aria-modal="true"
            aria-labelledby="remove-stale-title"
            onClick={(e) => e.stopPropagation()}
          >
            <header className="flex items-start gap-3 border-b border-line px-5 py-4">
              <div className="min-w-0 flex-1">
                <h2 id="remove-stale-title" className="text-base font-semibold">
                  清理失效记录
                </h2>
                <p className="mt-0.5 text-xs text-muted">
                  确认放弃并归档移除「{removeItem.appName}」的失效账本记录。
                </p>
              </div>
              <button
                type="button"
                className="rs-btn rs-btn-ghost rs-btn-sm px-1.5"
                aria-label="关闭"
                disabled={removeSubmitting}
                onClick={() => setRemoveItem(null)}
              >
                <X size={15} />
              </button>
            </header>

            <div className="flex flex-col gap-3 px-5 py-4 text-xs">
              <div className="rounded-card border border-danger/30 bg-danger/10 px-3 py-2 text-fg">
                {removeGate.warningText}
              </div>

              <label className="flex cursor-pointer items-center gap-2 text-fg">
                <Checkbox
                  checked={removeAck}
                  label="确认清理失效记录"
                  onChange={setRemoveAck}
                />
                <span>我已了解并确认清理此失效记录（不删除真实目录）</span>
              </label>
            </div>

            <footer className="flex justify-end gap-2 border-t border-line px-5 py-3">
              <button
                type="button"
                className="rs-btn"
                disabled={removeSubmitting}
                onClick={() => setRemoveItem(null)}
              >
                取消
              </button>
              <button
                type="button"
                className="rs-btn rs-btn-danger"
                disabled={removeSubmitting || !removeGate.allowed}
                onClick={() => void handleConfirmRemove()}
              >
                {removeSubmitting && <LoaderCircle size={13} className="animate-spin" />}
                {removeGate.confirmLabel}
              </button>
            </footer>
          </div>
        </div>
      )}
    </section>
  );
}
