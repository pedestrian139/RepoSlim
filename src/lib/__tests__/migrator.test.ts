import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { MigrationCandidateRow } from '../../components/MigratorView';
import type { DriveInfo, MigrationCandidate } from '../../types/contract';
import {
  calcRequiredMigrationBytes,
  evaluateRiskConfirmationGate,
  EXTERNAL_LINK_REASON,
  extractDriveLetter,
  filterAndSortMigrationCandidates,
  formatJournalRecoveryMessage,
  getCandidateBadgeInfo,
  isBareDriveRoot,
  LAST_MIGRATION_TARGET_DIR_KEY,
  loadLastMigrationTargetDir,
  MIN_SAFETY_BUFFER_BYTES,
  pickInitialDriveAndRoot,
  resolveInitialMigrationTarget,
  resolveTargetPath,
  saveLastMigrationTargetDir,
  sortMigrationCandidates,
  summarizeMigrationCandidates,
} from '../migrator';

const SAMPLE_DRIVES: DriveInfo[] = [
  {
    driveLetter: 'C',
    rootPath: 'C:\\',
    label: 'Windows',
    filesystem: 'NTFS',
    totalBytes: 256 * 1024 ** 3,
    freeBytes: 40 * 1024 ** 3,
  },
  {
    driveLetter: 'D',
    rootPath: 'D:\\',
    label: 'Games',
    filesystem: 'NTFS',
    totalBytes: 1024 * 1024 ** 3,
    freeBytes: 300 * 1024 ** 3,
  },
  {
    driveLetter: 'E',
    rootPath: 'E:\\',
    label: 'Data',
    filesystem: 'NTFS',
    totalBytes: 2048 * 1024 ** 3,
    freeBytes: 800 * 1024 ** 3,
  },
];

describe('migrator helpers', () => {
  it('calculates required space with 1.15x multiplier and 512 MiB buffer', () => {
    expect(calcRequiredMigrationBytes(0)).toBe(MIN_SAFETY_BUFFER_BYTES);
    expect(calcRequiredMigrationBytes(-100)).toBe(MIN_SAFETY_BUFFER_BYTES);

    const oneGb = 1024 ** 3;
    expect(calcRequiredMigrationBytes(oneGb)).toBe(
      Math.ceil(oneGb * 1.15) + MIN_SAFETY_BUFFER_BYTES,
    );
    expect(calcRequiredMigrationBytes(101)).toBe(117 + MIN_SAFETY_BUFFER_BYTES);
  });

  it('extracts uppercase drive letters from normal, lowercase, and extended paths', () => {
    expect(extractDriveLetter('C:\\Users\\demo\\WeChat Files')).toBe('C');
    expect(extractDriveLetter('\\\\?\\d:\\Apps\\Target')).toBe('D');
    expect(extractDriveLetter('e:/projects')).toBe('E');
    expect(extractDriveLetter('/Users/demo/project')).toBeNull();
  });

  it('resolves full target paths across trailing slashes and forward slashes', () => {
    expect(resolveTargetPath('D:\\RepoSlim-Moved', 'Social\\WeChat Files')).toBe(
      'D:\\RepoSlim-Moved\\Social\\WeChat Files',
    );
    expect(resolveTargetPath('D:\\RepoSlim-Moved\\', '/Social/WeChat Files/')).toBe(
      'D:\\RepoSlim-Moved\\Social\\WeChat Files',
    );
    expect(resolveTargetPath('D:\\', 'Apps\\Game')).toBe('D:\\Apps\\Game');
  });

  it('filters source drive and resolves initial drive from defaultMigrationRoot or largest free space', () => {
    const withCustomRoot = pickInitialDriveAndRoot(
      SAMPLE_DRIVES,
      'C:\\Users\\demo\\Documents\\WeChat Files',
      'D:\\CustomMoved\\',
    );
    expect(withCustomRoot.eligibleDrives.map((d) => d.driveLetter)).toEqual(['D', 'E']);
    expect(withCustomRoot.selectedDrive?.driveLetter).toBe('D');
    expect(withCustomRoot.targetRoot).toBe('D:\\CustomMoved');

    const fallbackFirst = pickInitialDriveAndRoot(
      SAMPLE_DRIVES,
      'C:\\Users\\demo\\Documents\\WeChat Files',
      '',
    );
    expect(fallbackFirst.selectedDrive?.driveLetter).toBe('D');
    expect(fallbackFirst.targetRoot).toBe('D:\\');

    const defaultOnSourceDrive = pickInitialDriveAndRoot(
      SAMPLE_DRIVES,
      'C:\\Users\\demo\\AppData',
      'C:\\Apps',
    );
    expect(defaultOnSourceDrive.selectedDrive?.driveLetter).toBe('D');
    expect(defaultOnSourceDrive.targetRoot).toBe('D:\\');

    const noEligible = pickInitialDriveAndRoot(
      [SAMPLE_DRIVES[0]],
      'C:\\Users\\demo\\AppData',
      '',
    );
    expect(noEligible.eligibleDrives).toEqual([]);
    expect(noEligible.selectedDrive).toBeNull();
    expect(noEligible.targetRoot).toBe('');
  });

  it('formats all journal recovery actions', () => {
    expect(
      formatJournalRecoveryMessage({
        txId: 'tx-1',
        foundStage: 'swapping',
        action: 'rolledBackSourceFromBackup',
        detail: 'WeChat Files',
      }),
    ).toBe('已自动回滚上次未完成的迁移事务，原目录完好无损（WeChat Files）');

    expect(
      formatJournalRecoveryMessage({
        txId: 'tx-2',
        foundStage: 'copying',
        action: 'cleanedStaging',
        detail: '',
      }),
    ).toBe('已自动清理上次中断迁移残留的临时文件，原目录完好无损');

    expect(
      formatJournalRecoveryMessage({
        txId: 'tx-3',
        foundStage: 'cleaning',
        action: 'completedCleaningFromValidJunction',
        detail: 'done',
      }),
    ).toBe('已自动完成上次迁移的收尾清理，目录联接已生效（done）');

    expect(
      formatJournalRecoveryMessage({
        txId: 'tx-4',
        foundStage: 'verifying',
        action: 'clearedStaleJournal',
        detail: '',
      }),
    ).toBe('已清理过期的迁移事务日志');
  });
});

function makeCandidate(overrides: Partial<MigrationCandidate>): MigrationCandidate {
  return {
    id: overrides.id ?? 'cand-1',
    name: overrides.name ?? 'App',
    category: overrides.category ?? 'userApp',
    source: overrides.source ?? 'registryHklm64',
    status: overrides.status ?? 'ready',
    sourcePath: overrides.sourcePath ?? 'C:\\Apps\\App',
    sizeBytes: overrides.sizeBytes ?? 0,
    estimatedSizeBytes: overrides.estimatedSizeBytes ?? 0,
    riskLevel: overrides.riskLevel ?? 'safe',
    riskReason: overrides.riskReason ?? null,
    publisher: overrides.publisher ?? null,
    displayVersion: overrides.displayVersion ?? null,
    driveLetter: overrides.driveLetter ?? 'C',
    isSystemComponent: overrides.isSystemComponent ?? false,
    requiresAdmin: overrides.requiresAdmin ?? false,
    alreadyMigrated: overrides.alreadyMigrated ?? false,
    blockReason: overrides.blockReason ?? null,
    warningNote: overrides.warningNote ?? null,
    suggestedTargetSubpath: overrides.suggestedTargetSubpath ?? 'RepoSlim_Migrated\\App',
  };
}

describe('migrator unified list & force-gate helpers', () => {
  const ITEMS: MigrationCandidate[] = [
    makeCandidate({ id: 'hard', name: 'Windows', status: 'hardBlocked', riskLevel: 'highRisk' }),
    makeCandidate({ id: 'unloc', name: 'UnknownTool', status: 'unlocated', sourcePath: '' }),
    makeCandidate({ id: 'uwp', name: 'Terminal', status: 'uwpReadOnly', source: 'uwpPackage' }),
    makeCandidate({ id: 'other', name: 'GameD', status: 'otherDrive', driveLetter: 'D', estimatedSizeBytes: 900 }),
    makeCandidate({ id: 'linked', name: 'WeChat', status: 'linked', alreadyMigrated: true, sizeBytes: 500 }),
    makeCandidate({ id: 'high', name: 'NVIDIA Driver', status: 'ready', riskLevel: 'highRisk', publisher: 'NVIDIA', estimatedSizeBytes: 800 }),
    makeCandidate({ id: 'caution', name: 'Steam Game', status: 'ready', riskLevel: 'caution', sourcePath: 'C:\\Steam\\steamapps\\common\\CS2', estimatedSizeBytes: 1200 }),
    makeCandidate({ id: 'safe-small', name: 'Motrix', status: 'ready', riskLevel: 'safe', estimatedSizeBytes: 100 }),
    makeCandidate({ id: 'safe-big', name: 'Telegram', status: 'ready', riskLevel: 'safe', publisher: 'Telegram FZ-LLC', estimatedSizeBytes: 400 }),
    makeCandidate({ id: 'sys-patch', name: 'KB5001234', status: 'unlocated', sourcePath: '', isSystemComponent: true }),
  ];

  it('sorts ready(safe -> caution -> highRisk) -> linked -> otherDrive -> uwpReadOnly -> unlocated -> hardBlocked and by size desc', () => {
    const sorted = sortMigrationCandidates(ITEMS.filter((i) => !i.isSystemComponent));
    expect(sorted.map((i) => i.id)).toEqual([
      'safe-big',
      'safe-small',
      'caution',
      'high',
      'linked',
      'other',
      'uwp',
      'unloc',
      'hard',
    ]);
  });

  it('filters by tabs, search query (name/publisher/path), and system component toggle', () => {
    const hiddenSummary = summarizeMigrationCandidates(ITEMS, false);
    expect(hiddenSummary.total).toBe(9);
    expect(hiddenSummary.hiddenSystemComponentCount).toBe(1);
    expect(hiddenSummary.readyCount).toBe(2);
    expect(hiddenSummary.cautionCount).toBe(1);
    expect(hiddenSummary.highRiskCount).toBe(1);
    expect(hiddenSummary.otherOrUwpCount).toBe(4);

    const shownSummary = summarizeMigrationCandidates(ITEMS, true);
    expect(shownSummary.total).toBe(10);
    expect(shownSummary.hiddenSystemComponentCount).toBe(0);

    expect(
      filterAndSortMigrationCandidates(ITEMS, { filter: 'ready', query: '', showSystemComponents: false }).map((i) => i.id),
    ).toEqual(['safe-big', 'safe-small']);
    expect(
      filterAndSortMigrationCandidates(ITEMS, { filter: 'risky', query: '', showSystemComponents: false }).map((i) => i.id),
    ).toEqual(['caution', 'high']);
    expect(
      filterAndSortMigrationCandidates(ITEMS, { filter: 'otherDrive', query: '', showSystemComponents: false }).map((i) => i.id),
    ).toEqual(['other']);
    expect(
      filterAndSortMigrationCandidates(ITEMS, { filter: 'linked', query: '', showSystemComponents: false }).map((i) => i.id),
    ).toEqual(['linked']);
    expect(
      filterAndSortMigrationCandidates(ITEMS, { filter: 'uwpOrUnlocated', query: '', showSystemComponents: false }).map((i) => i.id),
    ).toEqual(['uwp', 'unloc', 'hard']);
    expect(
      filterAndSortMigrationCandidates(ITEMS, { filter: 'uwpOrUnlocated', query: '', showSystemComponents: true }).map((i) => i.id),
    ).toEqual(['uwp', 'sys-patch', 'unloc', 'hard']);
    expect(
      filterAndSortMigrationCandidates(ITEMS, { filter: 'all', query: 'nvidia', showSystemComponents: false }).map((i) => i.id),
    ).toEqual(['high']);
    expect(
      filterAndSortMigrationCandidates(ITEMS, { filter: 'all', query: 'steamapps', showSystemComponents: false }).map((i) => i.id),
    ).toEqual(['caution']);
  });

  it('enforces force-migration disclaimer gate for highRisk and caution entries', () => {
    const highRisk = makeCandidate({ status: 'ready', riskLevel: 'highRisk' });
    expect(evaluateRiskConfirmationGate(highRisk, false)).toEqual({
      requiresConfirmation: true,
      isHighRiskForce: true,
      canProceed: false,
      allowHighRiskPayload: false,
    });
    expect(evaluateRiskConfirmationGate(highRisk, true)).toEqual({
      requiresConfirmation: true,
      isHighRiskForce: true,
      canProceed: true,
      allowHighRiskPayload: true,
    });

    const caution = makeCandidate({ status: 'ready', riskLevel: 'caution' });
    expect(evaluateRiskConfirmationGate(caution, false).canProceed).toBe(false);
    expect(evaluateRiskConfirmationGate(caution, true)).toEqual({
      requiresConfirmation: true,
      isHighRiskForce: false,
      canProceed: true,
      allowHighRiskPayload: false,
    });

    const hardBlocked = makeCandidate({ status: 'hardBlocked', riskLevel: 'highRisk' });
    expect(evaluateRiskConfirmationGate(hardBlocked, true)).toEqual({
      requiresConfirmation: false,
      isHighRiskForce: false,
      canProceed: false,
      allowHighRiskPayload: false,
    });

    const safe = makeCandidate({ status: 'ready', riskLevel: 'safe' });
    expect(evaluateRiskConfirmationGate(safe, false)).toEqual({
      requiresConfirmation: false,
      isHighRiskForce: false,
      canProceed: true,
      allowHighRiskPayload: false,
    });
  });

  it('renders externalLink as neutral gray badge with migration disabled', () => {
    const extItem = makeCandidate({
      id: 'ext-1',
      name: 'PreLinkedApp',
      status: 'externalLink',
      sourcePath: 'C:\\Apps\\PreLinkedApp',
      blockReason: EXTERNAL_LINK_REASON,
    });

    expect(getCandidateBadgeInfo(extItem)).toEqual({
      label: '外部链接',
      className: 'bg-hover text-muted',
      muted: true,
      canMigrate: false,
    });
    expect(evaluateRiskConfirmationGate(extItem, true).canProceed).toBe(false);

    const summary = summarizeMigrationCandidates([extItem], false);
    expect(summary.otherOrUwpCount).toBe(1);
    expect(
      filterAndSortMigrationCandidates([extItem], {
        filter: 'uwpOrUnlocated',
        query: '',
        showSystemComponents: false,
      }).map((i) => i.id),
    ).toEqual(['ext-1']);

    const html = renderToStaticMarkup(
      createElement(MigrationCandidateRow, {
        item: extItem,
        onOpenFolder: () => {},
        onMigrate: () => {},
        onRestore: () => {},
      }),
    );
    expect(html).toContain('外部链接');
    expect(html).toContain('bg-hover text-muted');
    expect(html).toContain(EXTERNAL_LINK_REASON);
    expect(html).toContain('disabled=""');
    expect(html).not.toContain('系统禁区');
    expect(html).not.toContain('bg-danger/15 text-danger');
  });

  it('detects bare Windows drive roots for non-blocking root warning hint', () => {
    expect(isBareDriveRoot('D:\\')).toBe(true);
    expect(isBareDriveRoot('C:')).toBe(true);
    expect(isBareDriveRoot('d:/')).toBe(true);
    expect(isBareDriveRoot('\\\\?\\D:\\')).toBe(true);

    expect(isBareDriveRoot('D:\\Apps')).toBe(false);
    expect(isBareDriveRoot('D:\\Apps\\')).toBe(false);
    expect(isBareDriveRoot('C:\\Program Files\\Demo')).toBe(false);
    expect(isBareDriveRoot('')).toBe(false);
  });

  it('persists last target directory and falls back silently when missing or unplugged', async () => {
    const store = new Map<string, string>();
    const mockStorage = {
      getItem: (key: string) => store.get(key) ?? null,
      setItem: (key: string, value: string) => {
        store.set(key, value);
      },
    };

    expect(LAST_MIGRATION_TARGET_DIR_KEY).toBe('reposlim:migrator:lastTargetDir');
    expect(loadLastMigrationTargetDir(mockStorage)).toBeNull();
    expect(saveLastMigrationTargetDir('E:\\MyApps\\', mockStorage)).toBe('E:\\MyApps');
    expect(store.get(LAST_MIGRATION_TARGET_DIR_KEY)).toBe('E:\\MyApps');
    expect(loadLastMigrationTargetDir(mockStorage)).toBe('E:\\MyApps');

    // Existing remembered directory wins over default.
    const valid = await resolveInitialMigrationTarget({
      drives: SAMPLE_DRIVES,
      sourcePath: 'C:\\Apps\\Demo',
      defaultMigrationRoot: '',
      rememberedTargetDir: loadLastMigrationTargetDir(mockStorage),
      dirExists: async (p) => p === 'E:\\MyApps',
    });
    expect(valid.usedRemembered).toBe(true);
    expect(valid.selectedDrive?.driveLetter).toBe('E');
    expect(valid.targetRoot).toBe('E:\\MyApps');

    // Deleted directory silently falls back to first available non-system drive (D:\).
    const deleted = await resolveInitialMigrationTarget({
      drives: SAMPLE_DRIVES,
      sourcePath: 'C:\\Apps\\Demo',
      defaultMigrationRoot: '',
      rememberedTargetDir: 'E:\\DeletedApps',
      dirExists: async () => false,
    });
    expect(deleted.usedRemembered).toBe(false);
    expect(deleted.selectedDrive?.driveLetter).toBe('D');
    expect(deleted.targetRoot).toBe('D:\\');

    // Unplugged drive silently falls back to D:\.
    const unplugged = await resolveInitialMigrationTarget({
      drives: SAMPLE_DRIVES,
      sourcePath: 'C:\\Apps\\Demo',
      defaultMigrationRoot: '',
      rememberedTargetDir: 'Z:\\Portable',
      dirExists: async () => true,
    });
    expect(unplugged.usedRemembered).toBe(false);
    expect(unplugged.selectedDrive?.driveLetter).toBe('D');
    expect(unplugged.targetRoot).toBe('D:\\');

    // Remembered dir on same drive as source silently falls back to D:\.
    const sameDrive = await resolveInitialMigrationTarget({
      drives: SAMPLE_DRIVES,
      sourcePath: 'C:\\Apps\\Demo',
      defaultMigrationRoot: '',
      rememberedTargetDir: 'C:\\OtherApps',
      dirExists: async () => true,
    });
    expect(sameDrive.usedRemembered).toBe(false);
    expect(sameDrive.selectedDrive?.driveLetter).toBe('D');
    expect(sameDrive.targetRoot).toBe('D:\\');
  });
});
