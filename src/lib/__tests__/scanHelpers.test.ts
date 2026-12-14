import { describe, expect, it } from 'vitest';
import type { ProjectGroup, ScanResult, SlimItem } from '../../types/contract';
import {
  applyIgnoredProjects,
  collectUniqueProjectsForItems,
  pruneCleanedResult,
  resolveSucceededCleanIds,
} from '../scanHelpers';

function makeItem(overrides: Partial<SlimItem> & Pick<SlimItem, 'id' | 'path' | 'sizeBytes'>): SlimItem {
  return {
    relativePath: 'node_modules',
    category: 'node-modules',
    anchorFile: 'package.json',
    hasRustRelease: false,
    ...overrides,
  };
}

function makeProject(
  id: string,
  name: string,
  rootPath: string,
  items: SlimItem[],
): ProjectGroup {
  return {
    id,
    name,
    rootPath,
    sourceActiveDays: 40,
    lastModifiedTs: 1_700_000_000_000,
    techTags: ['node'],
    totalBloatBytes: items.reduce((sum, item) => sum + item.sizeBytes, 0),
    items,
    recommendedToClean: true,
  };
}

function makeScanResult(): ScanResult {
  const projA = makeProject('proj-a', 'repo-a', 'D:\\Work\\repo-a', [
    makeItem({
      id: 'a-nm',
      path: 'D:\\Work\\repo-a\\node_modules',
      relativePath: 'node_modules',
      sizeBytes: 1000,
    }),
    makeItem({
      id: 'a-target',
      path: 'D:\\Work\\repo-a\\src-tauri\\target',
      relativePath: 'src-tauri/target',
      category: 'rust-target',
      anchorFile: 'Cargo.toml',
      hasRustRelease: true,
      sizeBytes: 4000,
    }),
  ]);
  const projB = makeProject('proj-b', 'repo-b', 'D:\\Work\\repo-b', [
    makeItem({
      id: 'b-build',
      path: 'D:\\Work\\repo-b\\build',
      relativePath: 'build',
      category: 'gradle-build',
      anchorFile: 'build.gradle',
      sizeBytes: 2500,
    }),
  ]);

  return {
    workspacePath: 'D:\\Work',
    projects: [projA, projB],
    totalBloatBytes: 7500,
    totalItems: 3,
    elapsedMs: 42,
    ignoredProjectCount: 1,
  };
}

describe('scanHelpers', () => {
  it('prunes all cleaned items and drops emptied projects when cleanup fully succeeds', () => {
    const scan = makeScanResult();
    const succeeded = resolveSucceededCleanIds(['a-nm', 'b-build'], scan, []);
    expect([...succeeded]).toEqual(['a-nm', 'b-build']);

    const next = pruneCleanedResult(scan, succeeded);
    expect(next.projects).toHaveLength(1);
    expect(next.projects[0].id).toBe('proj-a');
    expect(next.projects[0].items.map((i) => i.id)).toEqual(['a-target']);
    expect(next.projects[0].totalBloatBytes).toBe(4000);
    expect(next.totalBloatBytes).toBe(4000);
    expect(next.totalItems).toBe(1);
  });

  it('retains items whose exact path or child path failed during partial cleanup', () => {
    const scan = makeScanResult();
    const succeeded = resolveSucceededCleanIds(
      ['a-nm', 'a-target', 'b-build'],
      scan,
      [
        // Nested failure under keepRustRelease (e.g. locked file inside target/debug)
        { path: 'd:/work/repo-a/src-tauri/target/debug', reason: 'file locked' },
        // Direct target failure
        { path: '\\\\?\\D:\\Work\\repo-b\\build', reason: 'access denied' },
      ],
    );

    expect([...succeeded]).toEqual(['a-nm']);

    const next = pruneCleanedResult(scan, succeeded);
    expect(next.projects).toHaveLength(2);
    expect(next.projects[0].items.map((i) => i.id)).toEqual(['a-target']);
    expect(next.projects[0].totalBloatBytes).toBe(4000);
    expect(next.projects[1].items.map((i) => i.id)).toEqual(['b-build']);
    expect(next.totalBloatBytes).toBe(6500);
    expect(next.totalItems).toBe(2);
  });

  it('removes ignored projects, collects removed item IDs, recomputes bytes, and increments ignoredProjectCount', () => {
    const scan = makeScanResult();
    const outcome = applyIgnoredProjects(scan, [
      { projectName: 'repo-a', projectPath: 'd:/work/repo-a/' },
    ]);

    expect(outcome.matchedCount).toBe(1);
    expect([...outcome.removedProjectIds]).toEqual(['proj-a']);
    expect([...outcome.removedItemIds]).toEqual(['a-nm', 'a-target']);
    expect(outcome.nextResult.projects.map((p) => p.id)).toEqual(['proj-b']);
    expect(outcome.nextResult.totalBloatBytes).toBe(2500);
    expect(outcome.nextResult.totalItems).toBe(1);
    expect(outcome.nextResult.ignoredProjectCount).toBe(2);
  });

  it('deduplicates multiple selected artifacts from the same project into one project input', () => {
    const scan = makeScanResult();
    const unique = collectUniqueProjectsForItems(
      ['a-nm', 'a-target', 'unknown-id', 'b-build'],
      scan.projects,
    );

    expect(unique).toEqual([
      { projectName: 'repo-a', projectPath: 'D:\\Work\\repo-a' },
      { projectName: 'repo-b', projectPath: 'D:\\Work\\repo-b' },
    ]);
  });
});
