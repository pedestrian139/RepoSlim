import { invoke } from '@tauri-apps/api/core';
import { formatBytes } from './format';

export type RecordHealthStatus =
  | 'healthy'
  | 'driveOffline'
  | 'targetMissing'
  | 'junctionMissing'
  | 'junctionOverwritten'
  | 'targetMismatch';

export interface RecordHealthDiagnostic {
  recordId: string;
  appName: string;
  sourcePath: string;
  targetPath: string;
  actualJunctionTarget: string | null;
  status: RecordHealthStatus;
  reason: string;
  canRebuildJunction: boolean;
  canRelocateTarget: boolean;
  canRemoveStaleRecord: boolean;
  requiresAdmin: boolean;
  recordedBytes: number;
  sourceBytes: number | null;
  targetBytes: number | null;
  sourceFiles: number | null;
  targetFiles: number | null;
  migratedAt: number;
}

export interface MigrationHealthSummary {
  total: number;
  healthy: number;
  abnormal: number;
  allHealthy: boolean;
  byStatus: Record<RecordHealthStatus, number>;
}

export interface HealthStatusMeta {
  label: string;
  tone: 'success' | 'warn' | 'danger';
  pillClass: string;
}

export interface HealthActionVisibility {
  showRebuildJunction: boolean;
  showRelocateTarget: boolean;
  showRemoveStaleRecord: boolean;
  showOpenSourceDir: boolean;
  showOpenTargetDir: boolean;
}

export type RepairActionKind = 'rebuildJunction' | 'relocateTarget' | 'removeStaleRecord';

export interface HighRiskConfirmSpec {
  allowed: boolean;
  requiresConfirm: boolean;
  title: string;
  confirmLabel: string;
  warningText: string;
}

export interface SplitBrainComparison {
  sourceLabel: string;
  targetLabel: string;
  diffLabel: string;
}

const SEVERITY_ORDER: Record<RecordHealthStatus, number> = {
  junctionOverwritten: 0,
  targetMissing: 1,
  driveOffline: 2,
  targetMismatch: 3,
  junctionMissing: 4,
  healthy: 5,
};

function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

/** Read-only health inspection of all persisted migration ledger records. */
export function inspectMigratedRecords(): Promise<RecordHealthDiagnostic[]> {
  if (!isTauriRuntime()) {
    return Promise.resolve([]);
  }
  return invoke<RecordHealthDiagnostic[]>('inspect_migrated_records');
}

/** Zero-copy rebuild of a missing source junction when target data is intact. */
export function repairRebuildJunction(recordId: string): Promise<RecordHealthDiagnostic> {
  if (!isTauriRuntime()) {
    return Promise.reject(new Error('当前为浏览器预览模式，无法重建目录联接'));
  }
  return invoke<RecordHealthDiagnostic>('repair_rebuild_junction', { recordId });
}

/** Relinks a record to a verified local fixed NTFS directory and rebuilds the junction. */
export function repairRelinkTarget(
  recordId: string,
  newTargetPath: string,
): Promise<RecordHealthDiagnostic> {
  if (!isTauriRuntime()) {
    return Promise.reject(new Error('当前为浏览器预览模式，无法重新指定目标目录'));
  }
  return invoke<RecordHealthDiagnostic>('repair_relink_target', { recordId, newTargetPath });
}

/** Removes an orphan ledger record and unlinks only a dangling junction (never real dirs). */
export function repairRemoveOrphanRecord(recordId: string): Promise<void> {
  if (!isTauriRuntime()) {
    return Promise.reject(new Error('当前为浏览器预览模式，无法清理失效记录'));
  }
  return invoke<void>('repair_remove_orphan_record', { recordId });
}

export function summarizeHealthDiagnostics(
  items: readonly RecordHealthDiagnostic[],
): MigrationHealthSummary {
  const byStatus: Record<RecordHealthStatus, number> = {
    healthy: 0,
    driveOffline: 0,
    targetMissing: 0,
    junctionMissing: 0,
    junctionOverwritten: 0,
    targetMismatch: 0,
  };
  for (const item of items) {
    byStatus[item.status] += 1;
  }
  const total = items.length;
  const healthy = byStatus.healthy;
  const abnormal = total - healthy;
  return {
    total,
    healthy,
    abnormal,
    allHealthy: total > 0 && abnormal === 0,
    byStatus,
  };
}

export function getHealthStatusMeta(status: RecordHealthStatus): HealthStatusMeta {
  switch (status) {
    case 'healthy':
      return {
        label: '健康',
        tone: 'success',
        pillClass: 'bg-success/15 text-success',
      };
    case 'driveOffline':
      return {
        label: '磁盘离线',
        tone: 'warn',
        pillClass: 'bg-warn/15 text-warn',
      };
    case 'targetMissing':
      return {
        label: '目标缺失',
        tone: 'danger',
        pillClass: 'bg-danger/15 text-danger',
      };
    case 'junctionMissing':
      return {
        label: '联接缺失',
        tone: 'warn',
        pillClass: 'bg-warn/15 text-warn',
      };
    case 'junctionOverwritten':
      return {
        label: '分裂高危（被覆盖）',
        tone: 'danger',
        pillClass: 'bg-danger/15 text-danger',
      };
    case 'targetMismatch':
      return {
        label: '指向不一致',
        tone: 'warn',
        pillClass: 'bg-warn/15 text-warn',
      };
  }
}

export function getAbnormalDiagnostics(
  items: readonly RecordHealthDiagnostic[],
): RecordHealthDiagnostic[] {
  return items
    .filter((item) => item.status !== 'healthy')
    .sort((a, b) => SEVERITY_ORDER[a.status] - SEVERITY_ORDER[b.status]);
}

export function getDiagnosticActionVisibility(
  item: RecordHealthDiagnostic,
): HealthActionVisibility {
  switch (item.status) {
    case 'healthy':
      return {
        showRebuildJunction: false,
        showRelocateTarget: false,
        showRemoveStaleRecord: false,
        showOpenSourceDir: false,
        showOpenTargetDir: true,
      };
    case 'junctionOverwritten':
      // High-risk split-brain state: strictly read-only inspection of both directories.
      return {
        showRebuildJunction: false,
        showRelocateTarget: false,
        showRemoveStaleRecord: false,
        showOpenSourceDir: true,
        showOpenTargetDir: true,
      };
    case 'junctionMissing':
      return {
        showRebuildJunction: item.canRebuildJunction,
        showRelocateTarget: false,
        showRemoveStaleRecord: false,
        showOpenSourceDir: false,
        showOpenTargetDir: true,
      };
    case 'driveOffline':
      return {
        showRebuildJunction: false,
        showRelocateTarget: item.canRelocateTarget,
        showRemoveStaleRecord: item.canRemoveStaleRecord,
        showOpenSourceDir: false,
        showOpenTargetDir: false,
      };
    case 'targetMissing':
      return {
        showRebuildJunction: false,
        showRelocateTarget: item.canRelocateTarget,
        showRemoveStaleRecord: item.canRemoveStaleRecord,
        showOpenSourceDir: false,
        showOpenTargetDir: false,
      };
    case 'targetMismatch':
      return {
        showRebuildJunction: false,
        showRelocateTarget: item.canRelocateTarget,
        showRemoveStaleRecord: item.canRemoveStaleRecord,
        showOpenSourceDir: true,
        showOpenTargetDir: true,
      };
  }
}

export function evaluateRepairConfirmationGate(
  action: RepairActionKind,
  item: RecordHealthDiagnostic,
  acknowledged: boolean,
): HighRiskConfirmSpec {
  if (action === 'rebuildJunction') {
    const allowed = item.status === 'junctionMissing' && item.canRebuildJunction;
    return {
      allowed,
      requiresConfirm: false,
      title: '一键重建联接',
      confirmLabel: '立即重建',
      warningText: allowed
        ? '将零拷贝重新创建源路径联接点，不会改动目标盘数据。'
        : '当前状态不允许自动重建联接。',
    };
  }

  if (action === 'relocateTarget') {
    const canRelocate = item.canRelocateTarget && item.status !== 'junctionOverwritten';
    return {
      allowed: canRelocate && acknowledged,
      requiresConfirm: true,
      title: '重新指定目标目录',
      confirmLabel: '确认重新绑定',
      warningText: canRelocate
        ? '此操作会更新已迁移账本记录，并尝试安全重建源路径联接（不会删除普通真实目录）。请确认新目标目录确为该软件的完整数据目录。'
        : '当前状态禁止重新指定目标目录。',
    };
  }

  const canRemove = item.canRemoveStaleRecord && item.status !== 'junctionOverwritten';
  return {
    allowed: canRemove && acknowledged,
    requiresConfirm: true,
    title: '清理失效记录',
    confirmLabel: '确认清理记录',
    warningText: canRemove
      ? '将从账本中移除此失效条目，并在源路径为悬空联接点时安全解除联接（绝不删除普通目录或目标盘真实数据）。'
      : '当前状态禁止直接清理记录。',
  };
}

export function formatSplitBrainComparison(
  item: RecordHealthDiagnostic,
): SplitBrainComparison | null {
  if (item.status !== 'junctionOverwritten') {
    return null;
  }

  const sourceLabel =
    item.sourceBytes !== null && item.sourceFiles !== null
      ? `${formatBytes(item.sourceBytes)}（${item.sourceFiles} 个文件）`
      : '体积不可读取';
  const targetLabel =
    item.targetBytes !== null && item.targetFiles !== null
      ? `${formatBytes(item.targetBytes)}（${item.targetFiles} 个文件）`
      : '体积不可读取';

  let diffLabel = '请分别打开双目录人工核对差异。';
  if (item.sourceBytes !== null && item.targetBytes !== null) {
    const diffBytes = Math.abs(item.sourceBytes - item.targetBytes);
    if (diffBytes === 0 && item.sourceFiles === item.targetFiles) {
      diffLabel = '两侧总字节与文件数相同，仍需人工核对内容差异后决定保留哪一侧。';
    } else {
      const larger = item.sourceBytes >= item.targetBytes ? '源目录' : '目标目录';
      diffLabel = `两侧体积相差 ${formatBytes(diffBytes)}（${larger}更大），请人工核对后再合并。`;
    }
  }

  return { sourceLabel, targetLabel, diffLabel };
}
