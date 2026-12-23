import { describe, expect, it } from 'vitest';
import {
  applySelectionStrategy,
  buildTrashPayload,
  canToggleFileSelection,
  classifyDuplicateCategory,
  countGroupsByCategory,
  filterDuplicateGroups,
  isLastUnselectedInGroup,
  pruneTrashedFromGroups,
  summarizeDuplicates,
  toggleFileSelection,
  type DuplicateFileEntry,
  type DuplicateGroup,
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
): DuplicateGroup {
  return {
    id,
    fullHash: 'a'.repeat(64),
    sizeBytes,
    reclaimableBytes: sizeBytes * Math.max(0, files.length - 1),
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

  it('locks the last unselected file in each group so users cannot wipe all copies', () => {
    const initial = new Set(['D:\\Videos\\Archive\\very_deep_copy_demo.mp4', 'D:\\v.mp4']);
    const lastPath = 'D:\\Videos\\latest_copy.mp4';

    expect(isLastUnselectedInGroup(videoGroup, lastPath, initial)).toBe(true);
    expect(canToggleFileSelection(videoGroup, lastPath, initial)).toBe(false);
    expect(canToggleFileSelection(videoGroup, 'D:\\v.mp4', initial)).toBe(true);

    // Trying to check the last remaining file is a no-op
    const attempted = toggleFileSelection(videoGroup, lastPath, initial);
    expect(attempted.has(lastPath)).toBe(false);
    expect(attempted.size).toBe(2);

    // Unchecking one copy unlocks the previously locked file
    const afterUncheck = toggleFileSelection(videoGroup, 'D:\\v.mp4', initial);
    expect(afterUncheck.size).toBe(1);
    expect(isLastUnselectedInGroup(videoGroup, lastPath, afterUncheck)).toBe(false);
    expect(canToggleFileSelection(videoGroup, lastPath, afterUncheck)).toBe(true);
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

    // Unsafe all-selected set is filtered out by buildTrashPayload too
    const allSelected = new Set(docGroup.files.map((f) => f.path));
    expect(buildTrashPayload([docGroup], allSelected)).toEqual([]);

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
});
