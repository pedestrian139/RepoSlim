import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { MigrationHealthPanel } from '../../components/MigrationHealthPanel';
import {
  evaluateRepairConfirmationGate,
  formatSplitBrainComparison,
  getAbnormalDiagnostics,
  getDiagnosticActionVisibility,
  getHealthStatusMeta,
  summarizeHealthDiagnostics,
  type RecordHealthDiagnostic,
} from '../migrationHealth';

function makeDiag(
  overrides: Partial<RecordHealthDiagnostic> & Pick<RecordHealthDiagnostic, 'recordId' | 'status'>,
): RecordHealthDiagnostic {
  const status = overrides.status;
  return {
    recordId: overrides.recordId,
    appName: overrides.appName ?? `App-${overrides.recordId}`,
    sourcePath: overrides.sourcePath ?? `C:\\Apps\\${overrides.recordId}`,
    targetPath: overrides.targetPath ?? `D:\\Moved\\${overrides.recordId}`,
    actualJunctionTarget: overrides.actualJunctionTarget ?? null,
    status,
    reason: overrides.reason ?? `诊断原因：${status}`,
    canRebuildJunction: overrides.canRebuildJunction ?? status === 'junctionMissing',
    canRelocateTarget:
      overrides.canRelocateTarget ??
      (status === 'targetMissing' || status === 'driveOffline' || status === 'targetMismatch'),
    canRemoveStaleRecord:
      overrides.canRemoveStaleRecord ??
      (status === 'targetMissing' || status === 'driveOffline' || status === 'targetMismatch'),
    requiresAdmin: overrides.requiresAdmin ?? false,
    recordedBytes: overrides.recordedBytes ?? 4096,
    sourceBytes: overrides.sourceBytes ?? null,
    targetBytes: overrides.targetBytes ?? null,
    sourceFiles: overrides.sourceFiles ?? null,
    targetFiles: overrides.targetFiles ?? null,
    migratedAt: overrides.migratedAt ?? 1_700_000_000_000,
  };
}

describe('migrationHealth helpers', () => {
  it('summarizes empty, all-healthy, and mixed 6-state diagnostics', () => {
    expect(summarizeHealthDiagnostics([])).toEqual({
      total: 0,
      healthy: 0,
      abnormal: 0,
      allHealthy: false,
      byStatus: {
        healthy: 0,
        driveOffline: 0,
        targetMissing: 0,
        junctionMissing: 0,
        junctionOverwritten: 0,
        targetMismatch: 0,
      },
    });

    const allHealthy = summarizeHealthDiagnostics([
      makeDiag({ recordId: '1', status: 'healthy' }),
      makeDiag({ recordId: '2', status: 'healthy' }),
    ]);
    expect(allHealthy.allHealthy).toBe(true);
    expect(allHealthy.healthy).toBe(2);
    expect(allHealthy.abnormal).toBe(0);

    const mixed = summarizeHealthDiagnostics([
      makeDiag({ recordId: '1', status: 'healthy' }),
      makeDiag({ recordId: '2', status: 'driveOffline' }),
      makeDiag({ recordId: '3', status: 'targetMissing' }),
      makeDiag({ recordId: '4', status: 'junctionMissing' }),
      makeDiag({ recordId: '5', status: 'junctionOverwritten' }),
      makeDiag({ recordId: '6', status: 'targetMismatch' }),
    ]);
    expect(mixed.total).toBe(6);
    expect(mixed.healthy).toBe(1);
    expect(mixed.abnormal).toBe(5);
    expect(mixed.allHealthy).toBe(false);
    expect(mixed.byStatus.junctionOverwritten).toBe(1);
    expect(mixed.byStatus.driveOffline).toBe(1);
  });

  it('orders abnormal diagnostics by severity and excludes healthy items', () => {
    const ordered = getAbnormalDiagnostics([
      makeDiag({ recordId: 'h', status: 'healthy' }),
      makeDiag({ recordId: 'jm', status: 'junctionMissing' }),
      makeDiag({ recordId: 'mm', status: 'targetMismatch' }),
      makeDiag({ recordId: 'do', status: 'driveOffline' }),
      makeDiag({ recordId: 'tm', status: 'targetMissing' }),
      makeDiag({ recordId: 'ov', status: 'junctionOverwritten' }),
    ]);
    expect(ordered.map((d) => d.recordId)).toEqual(['ov', 'tm', 'do', 'mm', 'jm']);
  });

  it('enforces action button visibility for all 6 states', () => {
    const overwritten = getDiagnosticActionVisibility(
      makeDiag({ recordId: 'ov', status: 'junctionOverwritten' }),
    );
    expect(overwritten).toEqual({
      showRebuildJunction: false,
      showRelocateTarget: false,
      showRemoveStaleRecord: false,
      showOpenSourceDir: true,
      showOpenTargetDir: true,
    });

    const missingJunction = getDiagnosticActionVisibility(
      makeDiag({ recordId: 'jm', status: 'junctionMissing' }),
    );
    expect(missingJunction.showRebuildJunction).toBe(true);
    expect(missingJunction.showRelocateTarget).toBe(false);
    expect(missingJunction.showRemoveStaleRecord).toBe(false);
    expect(missingJunction.showOpenTargetDir).toBe(true);

    for (const status of ['targetMissing', 'driveOffline'] as const) {
      const vis = getDiagnosticActionVisibility(makeDiag({ recordId: status, status }));
      expect(vis.showRebuildJunction).toBe(false);
      expect(vis.showRelocateTarget).toBe(true);
      expect(vis.showRemoveStaleRecord).toBe(true);
    }

    const mismatch = getDiagnosticActionVisibility(
      makeDiag({ recordId: 'mm', status: 'targetMismatch' }),
    );
    expect(mismatch.showRelocateTarget).toBe(true);
    expect(mismatch.showRemoveStaleRecord).toBe(true);
    expect(mismatch.showOpenSourceDir).toBe(true);
    expect(mismatch.showOpenTargetDir).toBe(true);
  });

  it('blocks high-risk actions until explicit user confirmation', () => {
    const targetMissing = makeDiag({ recordId: 'tm', status: 'targetMissing' });
    expect(evaluateRepairConfirmationGate('relocateTarget', targetMissing, false).allowed).toBe(
      false,
    );
    expect(evaluateRepairConfirmationGate('relocateTarget', targetMissing, true).allowed).toBe(
      true,
    );
    expect(evaluateRepairConfirmationGate('removeStaleRecord', targetMissing, false).allowed).toBe(
      false,
    );
    expect(evaluateRepairConfirmationGate('removeStaleRecord', targetMissing, true).allowed).toBe(
      true,
    );

    const junctionMissing = makeDiag({ recordId: 'jm', status: 'junctionMissing' });
    expect(evaluateRepairConfirmationGate('rebuildJunction', junctionMissing, false)).toMatchObject(
      { allowed: true, requiresConfirm: false },
    );

    const overwritten = makeDiag({ recordId: 'ov', status: 'junctionOverwritten' });
    expect(evaluateRepairConfirmationGate('rebuildJunction', overwritten, true).allowed).toBe(
      false,
    );
    expect(evaluateRepairConfirmationGate('relocateTarget', overwritten, true).allowed).toBe(false);
    expect(evaluateRepairConfirmationGate('removeStaleRecord', overwritten, true).allowed).toBe(
      false,
    );
  });

  it('formats split-brain volume comparison only for junctionOverwritten', () => {
    expect(formatSplitBrainComparison(makeDiag({ recordId: 'h', status: 'healthy' }))).toBeNull();
    const cmp = formatSplitBrainComparison(
      makeDiag({
        recordId: 'ov',
        status: 'junctionOverwritten',
        sourceBytes: 2048,
        sourceFiles: 3,
        targetBytes: 1024,
        targetFiles: 1,
      }),
    );
    expect(cmp).not.toBeNull();
    expect(cmp?.sourceLabel).toContain('3 个文件');
    expect(cmp?.targetLabel).toContain('1 个文件');
    expect(cmp?.diffLabel).toContain('源目录更大');
    expect(getHealthStatusMeta('junctionOverwritten').label).toBe('分裂高危（被覆盖）');
  });
});

describe('MigrationHealthPanel rendering', () => {
  it('renders a compact green bar when all records are healthy', () => {
    const html = renderToStaticMarkup(
      createElement(MigrationHealthPanel, {
        recordsCount: 2,
        initialDiagnostics: [
          makeDiag({ recordId: '1', status: 'healthy' }),
          makeDiag({ recordId: '2', status: 'healthy' }),
        ],
        onOpenFolder: () => {},
        onRepaired: () => {},
        onNotify: () => {},
      }),
    );

    expect(html).toContain('已迁移账本全部健康');
    expect(html).toContain('总数 2');
    expect(html).toContain('健康 2');
    expect(html).toContain('异常 0');
    expect(html).toContain('健康巡检');
    expect(html).not.toContain('一键重建联接');
    expect(html).not.toContain('清理失效记录');
  });

  it('renders abnormal items with split-brain dual-open protection and safe repair buttons', () => {
    const html = renderToStaticMarkup(
      createElement(MigrationHealthPanel, {
        recordsCount: 3,
        initialDiagnostics: [
          makeDiag({
            recordId: 'ov',
            appName: 'OverwrittenApp',
            status: 'junctionOverwritten',
            sourceBytes: 4096,
            sourceFiles: 2,
            targetBytes: 8192,
            targetFiles: 5,
          }),
          makeDiag({
            recordId: 'jm',
            appName: 'MissingJunctionApp',
            status: 'junctionMissing',
          }),
          makeDiag({
            recordId: 'tm',
            appName: 'MissingTargetApp',
            status: 'targetMissing',
          }),
        ],
        onOpenFolder: () => {},
        onRepaired: () => {},
        onNotify: () => {},
      }),
    );

    expect(html).toContain('总数 3');
    expect(html).toContain('异常 3');
    expect(html).toContain('分裂高危（被覆盖）');
    expect(html).toContain('双目录体量对比');
    expect(html).toContain('打开源目录');
    expect(html).toContain('打开目标目录');
    expect(html).toContain('一键重建联接');
    expect(html).toContain('重新指定目标目录');
    expect(html).toContain('清理失效记录');
  });
});
