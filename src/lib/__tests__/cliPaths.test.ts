import { describe, expect, it } from 'vitest';
import {
  analyzeCliTargetRootHints,
  canTrashCliOldCache,
  CLI_PATHS_LAST_ROOT_STORAGE_KEY,
  getCliCarrierBadge,
  getCliToolStatusMeta,
  getDefaultCheckedCliToolIds,
  loadLastCliTargetRoot,
  markCliToolRolledBack,
  partitionCliTools,
  saveLastCliTargetRoot,
  summarizeCliPreview,
  type CliPathPreviewResult,
  type CliToolStatusItem,
} from '../tauri';

function makeTool(overrides: Partial<CliToolStatusItem>): CliToolStatusItem {
  return {
    id: 'npm_cache',
    name: 'npm / npx',
    group: 'safeCache',
    status: 'onSystemDrive',
    carrierKind: 'iniFile',
    carrierPath: 'C:\\Users\\dev\\.npmrc',
    effectiveTiming: 'immediateConfigFile',
    detected: true,
    primaryEffectivePath: 'C:\\Users\\dev\\AppData\\Local\\npm-cache',
    primarySource: 'default',
    oldDefaultPath: null,
    oldDefaultExists: false,
    canTrashOldDefault: false,
    canRollback: false,
    hasExistingToolchains: false,
    updatesPathEnv: false,
    keys: [],
    notes: [],
    riskNote: null,
    warnings: [],
    ...overrides,
  };
}

describe('cliPaths pure helpers', () => {
  it('checks only detected safe-cache tools still on the system drive by default', () => {
    const items = [
      makeTool({ id: 'npm_cache', group: 'safeCache', detected: true, status: 'onSystemDrive' }),
      makeTool({ id: 'pip', group: 'safeCache', detected: true, status: 'redirectedOffSystemDrive' }),
      makeTool({ id: 'go', group: 'safeCache', detected: true, status: 'junctionMigrated' }),
      makeTool({ id: 'uv', group: 'safeCache', detected: false, status: 'notDetected' }),
      makeTool({ id: 'cargo_rustup', group: 'advancedStateful', detected: true, status: 'onSystemDrive' }),
      makeTool({ id: 'ollama', group: 'advancedStateful', detected: true, status: 'onSystemDrive' }),
    ];

    expect(getDefaultCheckedCliToolIds(items)).toEqual(['npm_cache']);

    const partitioned = partitionCliTools(items);
    expect(partitioned.detectedSafeCache.map((i) => i.id)).toEqual(['npm_cache', 'pip', 'go']);
    expect(partitioned.detectedAdvanced.map((i) => i.id)).toEqual(['cargo_rustup', 'ollama']);
    expect(partitioned.undetected.map((i) => i.id)).toEqual(['uv']);
  });

  it('detects bare drive root, spaces/CJK characters, and system drive hints', () => {
    const bare = analyzeCliTargetRootHints('D:\\', 'C');
    expect(bare.isBareRoot).toBe(true);
    expect(bare.isSystemDrive).toBe(false);
    expect(bare.hasSpaceOrNonAscii).toBe(false);
    expect(bare.warnings.some((w) => w.includes('裸盘符'))).toBe(true);

    const cjkSpace = analyzeCliTargetRootHints('D:\\开发 缓存', 'C');
    expect(cjkSpace.hasSpaceOrNonAscii).toBe(true);
    expect(cjkSpace.warnings.some((w) => w.includes('空格或非 ASCII'))).toBe(true);

    const sysDrive = analyzeCliTargetRootHints('C:\\DevCache', 'C');
    expect(sysDrive.isSystemDrive).toBe(true);
    expect(sysDrive.warnings.some((w) => w.includes('系统盘'))).toBe(true);

    const clean = analyzeCliTargetRootHints('D:\\DevCache', 'C');
    expect(clean.warnings).toEqual([]);
  });

  it('persists and loads last target root from storage', () => {
    const store = new Map<string, string>();
    const fakeStorage = {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => {
        store.set(k, v);
      },
    };
    expect(loadLastCliTargetRoot(fakeStorage)).toBeNull();
    saveLastCliTargetRoot('E:\\CacheRoot', fakeStorage);
    expect(store.get(CLI_PATHS_LAST_ROOT_STORAGE_KEY)).toBe('E:\\CacheRoot');
    expect(loadLastCliTargetRoot(fakeStorage)).toBe('E:\\CacheRoot');
  });

  it('summarizes diff previews, blocks on errors, and transitions rollback state', () => {
    const preview: CliPathPreviewResult = {
      valid: true,
      normalizedTargetRoot: 'D:\\DevCache',
      globalErrors: [],
      globalWarnings: ['全局提醒'],
      diffs: [
        {
          toolId: 'cargo_rustup',
          toolName: 'Cargo / Rustup',
          carrierKind: 'envVar',
          carrierLabel: 'HKCU\\Environment',
          effectiveTiming: 'restartTerminal',
          keyDiffs: [
            {
              keyId: 'CARGO_HOME',
              displayKey: 'CARGO_HOME',
              oldValue: null,
              oldSource: 'default',
              newValue: 'D:\\DevCache\\cargo',
            },
          ],
          pathEnvDiff: {
            action: 'append',
            entry: 'D:\\DevCache\\cargo\\bin',
            alreadyPresent: false,
          },
          warnings: ['已有工具链'],
          errors: [],
        },
      ],
    };

    const okSummary = summarizeCliPreview(preview);
    expect(okSummary.canApply).toBe(true);
    expect(okSummary.toolCount).toBe(1);
    expect(okSummary.keyChangeCount).toBe(1);
    expect(okSummary.touchesPathEnv).toBe(true);
    expect(okSummary.allWarnings).toHaveLength(2);

    const badSummary = summarizeCliPreview({
      ...preview,
      valid: false,
      globalErrors: ['路径不合法'],
    });
    expect(badSummary.canApply).toBe(false);
    expect(badSummary.blockingErrors).toEqual(['路径不合法']);

    expect(getCliToolStatusMeta('junctionMigrated').label).toBe('已通过联接迁出');
    expect(getCliToolStatusMeta('onSystemDrive').label).toBe('仍在 C 盘');

    const before = [makeTool({ id: 'pip', canRollback: true })];
    const after = markCliToolRolledBack(before, {
      toolId: 'pip',
      toolName: 'pip',
      success: true,
      broadcastedEnvChange: true,
      message: '已还原',
    });
    expect(after[0].canRollback).toBe(false);
  });

  it('partitions the 5 phase-2 tools and maps Maven xmlFile carrier badge', () => {
    const items = [
      makeTool({ id: 'conda', name: 'Conda / Mamba', group: 'safeCache', status: 'onSystemDrive' }),
      makeTool({ id: 'flutter_pub', name: 'Flutter / Dart Pub', group: 'safeCache', status: 'onSystemDrive' }),
      makeTool({ id: 'bun', name: 'Bun', group: 'safeCache', status: 'onSystemDrive' }),
      makeTool({
        id: 'maven',
        name: 'Maven',
        group: 'advancedStateful',
        carrierKind: 'xmlFile',
        effectiveTiming: 'immediateConfigFile',
        status: 'onSystemDrive',
      }),
      makeTool({
        id: 'android_avd',
        name: 'Android AVD / 缓存',
        group: 'advancedStateful',
        carrierKind: 'envVar',
        status: 'onSystemDrive',
      }),
    ];

    expect(getDefaultCheckedCliToolIds(items)).toEqual(['conda', 'flutter_pub', 'bun']);
    const partitioned = partitionCliTools(items);
    expect(partitioned.detectedSafeCache.map((i) => i.id)).toEqual([
      'conda',
      'flutter_pub',
      'bun',
    ]);
    expect(partitioned.detectedAdvanced.map((i) => i.id)).toEqual(['maven', 'android_avd']);
    expect(getCliCarrierBadge({ id: 'maven', carrierKind: 'xmlFile' })).toBe('settings.xml');
    expect(getCliCarrierBadge({ id: 'bun', carrierKind: 'envVar' })).toBe('HKCU\\Environment');
  });

  it('enforces old-cache Recycle-Bin button eligibility strictly', () => {
    const eligible = makeTool({
      id: 'conda',
      group: 'safeCache',
      status: 'redirectedOffSystemDrive',
      oldDefaultPath: 'C:\\Users\\dev\\.conda\\pkgs',
      oldDefaultExists: true,
      canTrashOldDefault: true,
    });
    expect(canTrashCliOldCache(eligible, { exists: true, sizeBytes: 4096 })).toBe(true);
    expect(canTrashCliOldCache(eligible, { exists: true, sizeBytes: 0 })).toBe(false);
    expect(canTrashCliOldCache(eligible, null)).toBe(false);

    expect(
      canTrashCliOldCache(
        { ...eligible, group: 'advancedStateful' },
        { exists: true, sizeBytes: 4096 },
      ),
    ).toBe(false);
    expect(
      canTrashCliOldCache(
        { ...eligible, status: 'junctionMigrated' },
        { exists: true, sizeBytes: 4096 },
      ),
    ).toBe(false);
    expect(
      canTrashCliOldCache(
        { ...eligible, canTrashOldDefault: false },
        { exists: true, sizeBytes: 4096 },
      ),
    ).toBe(false);
    expect(
      canTrashCliOldCache(
        { ...eligible, id: 'winget' },
        { exists: true, sizeBytes: 4096 },
      ),
    ).toBe(false);
  });
});
