import { describe, expect, it } from 'vitest';
import {
  applySelectionStrategy,
  buildTrashPayload,
  canToggleFileSelection,
  classifyDuplicateCategory,
  countGroupsByCategory,
  countSmartSkippedGroups,
  filterDuplicateGroups,
  isAllSelectedInGroup,
  isFileSelectionLocked,
  pruneTrashedFromGroups,
  summarizeDuplicates,
  summarizeSelectionRisk,
  summarizeTrashFailures,
  toggleFileSelection,
  type DuplicateFileEntry,
  type DuplicateGroup,
  type DuplicateSafetyTier,
} from '../duplicateFinder';

const MB = 1024 * 1024;

function makeFile(overrides: Partial<DuplicateFileEntry> & { path: string }): DuplicateFileEntry {
  const parts = overrides.path.split(/[\\/]/);
  const name = parts[parts.length - 1] ?? overrides.path;
  const dot = name.lastIndexOf('.');
  const extension = dot > 0 ? name.slice(dot + 1).toLowerCase() : '';
  return {
    name,
    parentDir: parts.slice(0, -1).join('\\'),
    extension,
    sizeBytes: 10 * MB,
    modifiedMs: 1_700_000_000_000,
    ...overrides,
  };
}

function makeGroup(
  id: string,
  sizeBytes: number,
  files: DuplicateFileEntry[],
  safetyTier: DuplicateSafetyTier = 'safe',
): DuplicateGroup {
  return {
    id,
    fullHash: 'a'.repeat(64),
    sizeBytes,
    reclaimableBytes: sizeBytes * Math.max(0, files.length - 1),
    safetyTier,
    files,
  };
}

describe('duplicateFinder pure helpers', () => {
  const videoGroup = makeGroup('g-video', 100 * MB, [
    makeFile({
      path: 'D:\\Videos\\Archive\\very_deep_copy_demo.mp4',
      sizeBytes: 100 * MB,
      modifiedMs: 1_700_000_000_000, // oldest
    }),
    makeFile({
      path: 'D:\\v.mp4', // shortest path
      sizeBytes: 100 * MB,
      modifiedMs: 1_700_050_000_000,
    }),
    makeFile({
      path: 'D:\\Videos\\latest_copy.mp4',
      sizeBytes: 100 * MB,
      modifiedMs: 1_700_100_000_000, // newest
    }),
  ]);

  const docGroup = makeGroup('g-doc', 5 * MB, [
    makeFile({
      path: 'D:\\Docs\\report.pdf',
      sizeBytes: 5 * MB,
      modifiedMs: 1_700_000_000_000,
    }),
    makeFile({
      path: 'D:\\Docs\\backup\\report_copy.pdf',
      sizeBytes: 5 * MB,
      modifiedMs: 1_700_200_000_000,
    }),
  ]);

  it('applies keep_oldest, keep_newest, keep_shortest_path and clear strategies', () => {
    const oldest = applySelectionStrategy([videoGroup], 'keep_oldest');
    expect(oldest.has('D:\\Videos\\Archive\\very_deep_copy_demo.mp4')).toBe(false);
    expect(oldest.has('D:\\v.mp4')).toBe(true);
    expect(oldest.has('D:\\Videos\\latest_copy.mp4')).toBe(true);

    const newest = applySelectionStrategy([videoGroup], 'keep_newest');
    expect(newest.has('D:\\Videos\\latest_copy.mp4')).toBe(false);
    expect(newest.has('D:\\v.mp4')).toBe(true);
    expect(newest.has('D:\\Videos\\Archive\\very_deep_copy_demo.mp4')).toBe(true);

    const shortest = applySelectionStrategy([videoGroup], 'keep_shortest_path');
    expect(shortest.has('D:\\v.mp4')).toBe(false);
    expect(shortest.has('D:\\Videos\\Archive\\very_deep_copy_demo.mp4')).toBe(true);
    expect(shortest.has('D:\\Videos\\latest_copy.mp4')).toBe(true);

    const cleared = applySelectionStrategy([videoGroup, docGroup], 'clear');
    expect(cleared.size).toBe(0);
  });

  it('breaks ties deterministically and always keeps at least one file', () => {
    const tied = makeGroup('g-tied', 2 * MB, [
      makeFile({ path: 'D:\\b\\same.zip', sizeBytes: 2 * MB, modifiedMs: 5000 }),
      makeFile({ path: 'D:\\a.zip', sizeBytes: 2 * MB, modifiedMs: 5000 }),
    ]);

    const selOldest = applySelectionStrategy([tied], 'keep_oldest');
    expect(selOldest.size).toBe(1);
    expect(selOldest.has('D:\\a.zip')).toBe(false);
    expect(selOldest.has('D:\\b\\same.zip')).toBe(true);
  });

  it('allows manual full-group selection and sets explicit allowDeleteAll per group', () => {
    const initial = new Set(['D:\\Videos\\Archive\\very_deep_copy_demo.mp4', 'D:\\v.mp4']);
    const lastPath = 'D:\\Videos\\latest_copy.mp4';

    expect(canToggleFileSelection(videoGroup, lastPath, initial)).toBe(true);
    expect(isAllSelectedInGroup(videoGroup, initial)).toBe(false);

    // Manual toggle unlocks selecting the last remaining file in a group
    const allSelected = toggleFileSelection(videoGroup, lastPath, initial);
    expect(allSelected.has(lastPath)).toBe(true);
    expect(allSelected.size).toBe(3);
    expect(isAllSelectedInGroup(videoGroup, allSelected)).toBe(true);

    const payload = buildTrashPayload([videoGroup, docGroup], allSelected);
    expect(payload).toHaveLength(1);
    expect(payload[0].keepPaths).toEqual([]);
    expect(payload[0].deletePaths).toHaveLength(3);
    expect(payload[0].allowDeleteAll).toBe(true);

    // Unchecking one copy restores keep-at-least-one payload (`allowDeleteAll: false`)
    const partial = toggleFileSelection(videoGroup, 'D:\\v.mp4', allSelected);
    expect(isAllSelectedInGroup(videoGroup, partial)).toBe(false);
    const partialPayload = buildTrashPayload([videoGroup], partial);
    expect(partialPayload[0].keepPaths).toEqual(['D:\\v.mp4']);
    expect(partialPayload[0].allowDeleteAll).toBe(false);
  });

  it('never auto-selects protected or caution files and summarizes manual selection risk', () => {
    const protectedGroup = makeGroup(
      'g-quark',
      10 * MB,
      [
        makeFile({ path: 'D:\\Quark\\app.asar', safetyTier: 'protected', safetyReason: '程序组件' }),
        makeFile({
          path: 'D:\\Quark\\app_asar.dll',
          safetyTier: 'protected',
          safetyReason: '程序组件',
        }),
      ],
      'protected',
    );
    const cautionGroup = makeGroup(
      'g-setup',
      50 * MB,
      [
        makeFile({ path: 'D:\\Downloads\\AppSetup.exe', safetyTier: 'caution' }),
        makeFile({ path: 'D:\\Downloads\\AppSetup (1).exe', safetyTier: 'caution' }),
      ],
      'caution',
    );
    const mixedGroup = makeGroup(
      'g-mixed',
      2 * MB,
      [
        makeFile({ path: 'D:\\Tools\\App\\logo.png', safetyTier: 'protected' }),
        makeFile({ path: 'D:\\Desktop\\logo.png', safetyTier: 'safe' }),
      ],
      'protected',
    );

    const allGroups = [videoGroup, protectedGroup, cautionGroup, mixedGroup];
    const smart = applySelectionStrategy(allGroups, 'keep_oldest');
    // Only videoGroup (3 safe copies) yields 2 selections; protected/caution/1-safe mixed are skipped.
    expect(smart.size).toBe(2);
    expect(smart.has('D:\\Quark\\app.asar')).toBe(false);
    expect(smart.has('D:\\Downloads\\AppSetup (1).exe')).toBe(false);
    expect(smart.has('D:\\Desktop\\logo.png')).toBe(false);
    expect(countSmartSkippedGroups(allGroups)).toBe(3);

    // Manual selection across all copies of protectedGroup + one caution file reports exact risk counts.
    const manual = new Set([
      'D:\\Quark\\app.asar',
      'D:\\Quark\\app_asar.dll',
      'D:\\Downloads\\AppSetup (1).exe',
    ]);
    expect(summarizeSelectionRisk(allGroups, manual)).toEqual({
      deleteAllGroupCount: 1,
      protectedFileCount: 2,
      cautionFileCount: 1,
    });

    // When default protection lock is enabled (`lockProtected = true`), protected entries in a
    // mixed group cannot be toggled on, while safe entries remain freely selectable.
    expect(isFileSelectionLocked(mixedGroup.files[0], true)).toBe(true);
    expect(isFileSelectionLocked(mixedGroup.files[1], true)).toBe(false);
    expect(canToggleFileSelection(mixedGroup, 'D:\\Tools\\App\\logo.png', new Set(), true)).toBe(
      false,
    );
    expect(toggleFileSelection(mixedGroup, 'D:\\Tools\\App\\logo.png', new Set(), true).size).toBe(
      0,
    );
    expect(toggleFileSelection(mixedGroup, 'D:\\Desktop\\logo.png', new Set(), true).size).toBe(1);

    // Turning protection lock off (`lockProtected = false`) unlocks manual inspection/selection.
    expect(canToggleFileSelection(mixedGroup, 'D:\\Tools\\App\\logo.png', new Set(), false)).toBe(
      true,
    );
    expect(
      toggleFileSelection(mixedGroup, 'D:\\Tools\\App\\logo.png', new Set(), false).has(
        'D:\\Tools\\App\\logo.png',
      ),
    ).toBe(true);

    // Reclaimable summary under lockProtected=true excludes locked Protected copies in mixed groups.
    const twoProtOneSafe = makeGroup(
      'g-2p-1s',
      5 * MB,
      [
        makeFile({ path: 'D:\\Tools\\App\\a\\logo.png', sizeBytes: 5 * MB, safetyTier: 'protected' }),
        makeFile({ path: 'D:\\Tools\\App\\b\\logo.png', sizeBytes: 5 * MB, safetyTier: 'protected' }),
        makeFile({ path: 'D:\\Desktop\\logo.png', sizeBytes: 5 * MB, safetyTier: 'safe' }),
      ],
      'protected',
    );
    const lockedSummary = summarizeDuplicates([twoProtOneSafe], new Set(), true);
    expect(lockedSummary.redundantFileCount).toBe(1);
    expect(lockedSummary.reclaimableBytes).toBe(5 * MB);
    const unlockedSummary = summarizeDuplicates([twoProtOneSafe], new Set(), false);
    expect(unlockedSummary.redundantFileCount).toBe(2);
    expect(unlockedSummary.reclaimableBytes).toBe(10 * MB);
  });

  it('classifies categories, filters groups, summarizes space, and prunes trashed items', () => {
    expect(classifyDuplicateCategory('mp4')).toBe('video');
    expect(classifyDuplicateCategory('C:\\x\\photo.PNG')).toBe('image');
    expect(classifyDuplicateCategory('7z')).toBe('archive');
    expect(classifyDuplicateCategory('msi')).toBe('installer');
    expect(classifyDuplicateCategory('docx')).toBe('document');
    expect(classifyDuplicateCategory('bin')).toBe('other');

    const groups = [videoGroup, docGroup];
    expect(countGroupsByCategory(groups)).toEqual({
      all: 2,
      video: 1,
      image: 0,
      archive: 0,
      installer: 0,
      document: 1,
      other: 0,
    });
    expect(filterDuplicateGroups(groups, 'video').map((g) => g.id)).toEqual(['g-video']);
    expect(filterDuplicateGroups(groups, 'document').map((g) => g.id)).toEqual(['g-doc']);

    const selected = applySelectionStrategy(groups, 'keep_oldest');
    const summary = summarizeDuplicates(groups, selected);
    expect(summary).toEqual({
      groupCount: 2,
      redundantFileCount: 3,
      reclaimableBytes: 205 * MB,
      selectedFileCount: 3,
      selectedBytes: 205 * MB,
    });

    const payload = buildTrashPayload(groups, selected);
    expect(payload).toHaveLength(2);
    expect(payload[0].keepPaths).toEqual(['D:\\Videos\\Archive\\very_deep_copy_demo.mp4']);
    expect(payload[0].deletePaths).toHaveLength(2);

    // Full-group manual selection explicitly sets allowDeleteAll: true
    const allSelected = new Set(docGroup.files.map((f) => f.path));
    expect(buildTrashPayload([docGroup], allSelected)).toEqual([
      {
        groupId: 'g-doc',
        expectedSizeBytes: 5 * MB,
        expectedHash: 'a'.repeat(64),
        keepPaths: [],
        deletePaths: docGroup.files.map((f) => f.path),
        allowDeleteAll: true,
      },
    ]);

    const pruned = pruneTrashedFromGroups(groups, [
      'D:\\v.mp4',
      'D:\\Docs\\backup\\report_copy.pdf',
    ]);
    // docGroup drops to 1 remaining file so it is removed; videoGroup keeps 2
    expect(pruned).toHaveLength(1);
    expect(pruned[0].id).toBe('g-video');
    expect(pruned[0].files).toHaveLength(2);
    expect(pruned[0].reclaimableBytes).toBe(100 * MB);
  });

  it('summarizes batch trash failures concisely without leaking raw paths', () => {
    const accessDenied =
      '权限不足或文件受系统/管理员权限保护，请检查文件权限或以管理员身份运行（错误码 0x80270021）';
    const inUse = '文件正被其他程序占用，请关闭相关程序后重试（错误码 0x80270027）';

    expect(
      summarizeTrashFailures([{ groupId: 'g1', path: 'D:\\a.pdf', reason: accessDenied }]),
    ).toBe(`有 1 项未能移入回收站：${accessDenied}`);

    const sixSame = Array.from({ length: 6 }, (_, i) => ({
      groupId: 'g1',
      path: `D:\\texlive\\2026\\file-${i}.pdf`,
      reason: accessDenied,
    }));
    const sixMsg = summarizeTrashFailures(sixSame);
    expect(sixMsg).toBe(`有 6 项未能移入回收站，主要原因：${accessDenied}`);
    expect(sixMsg).not.toContain('texlive');
    expect(sixMsg).not.toContain('\\\\');

    const mixed = [
      ...sixSame.slice(0, 4),
      { groupId: 'g2', path: 'D:\\b.pdf', reason: inUse },
      { groupId: 'g3', path: 'D:\\c.pdf', reason: '文件为只读属性或受写保护，无法移入回收站（错误码 0x8027003F）' },
    ];
    expect(summarizeTrashFailures(mixed)).toBe(
      `有 6 项未能移入回收站，主要原因：${accessDenied}（另有 2 项因其他原因失败）`,
    );
  });
});
