import { pathKey } from './format';
import type { CleanFailure, IgnoreProjectInput, ProjectGroup, ScanResult } from '../types/contract';

export interface IgnoredPruneOutcome {
  nextResult: ScanResult;
  removedProjectIds: Set<string>;
  removedItemIds: Set<string>;
  matchedCount: number;
}

/**
 * Determines which requested `pendingIds` succeeded cleanup given `failedItems`.
 * With `keepRustRelease`, a failure path may be a child (e.g. `target/debug`) inside an item,
 * so an item counts as succeeded only when no failure path equals it or lies beneath it.
 */
export function resolveSucceededCleanIds(
  pendingIds: string[],
  result: ScanResult,
  failedItems: CleanFailure[],
): Set<string> {
  const pathById = new Map<string, string>();
  for (const project of result.projects) {
    for (const item of project.items) {
      pathById.set(item.id, pathKey(item.path));
    }
  }

  const failedPaths = failedItems.map((f) => pathKey(f.path));
  const succeeded = new Set<string>();

  for (const id of pendingIds) {
    const itemPath = pathById.get(id);
    if (!itemPath) continue;
    const hasFailure = failedPaths.some((f) => f === itemPath || f.startsWith(`${itemPath}/`));
    if (!hasFailure) {
      succeeded.add(id);
    }
  }

  return succeeded;
}

/**
 * Prunes `removedIds` in-place from a `ScanResult`, dropping emptied projects
 * and recomputing per-project and workspace totals.
 */
export function pruneCleanedResult(result: ScanResult, removedIds: Set<string>): ScanResult {
  const projects = result.projects
    .map((p) => {
      const items = p.items.filter((i) => !removedIds.has(i.id));
      return items.length === p.items.length
        ? p
        : { ...p, items, totalBloatBytes: items.reduce((s, i) => s + i.sizeBytes, 0) };
    })
    .filter((p) => p.items.length > 0);

  return {
    ...result,
    projects,
    totalBloatBytes: projects.reduce((s, p) => s + p.totalBloatBytes, 0),
    totalItems: projects.reduce((s, p) => s + p.items.length, 0),
  };
}

/**
 * Removes projects matching `ignoredInputs` (by normalized `pathKey`) from a `ScanResult`,
 * recomputes totals, increments `ignoredProjectCount`, and reports removed project/item IDs.
 */
export function applyIgnoredProjects(
  result: ScanResult,
  ignoredInputs: IgnoreProjectInput[],
): IgnoredPruneOutcome {
  const ignoredKeys = new Set(ignoredInputs.map((p) => pathKey(p.projectPath)));
  const removedProjectIds = new Set<string>();
  const removedItemIds = new Set<string>();
  const keptProjects: ProjectGroup[] = [];

  for (const project of result.projects) {
    if (ignoredKeys.has(pathKey(project.rootPath))) {
      removedProjectIds.add(project.id);
      for (const item of project.items) {
        removedItemIds.add(item.id);
      }
    } else {
      keptProjects.push(project);
    }
  }

  const matchedCount = removedProjectIds.size;
  return {
    nextResult: {
      ...result,
      projects: keptProjects,
      totalBloatBytes: keptProjects.reduce((s, p) => s + p.totalBloatBytes, 0),
      totalItems: keptProjects.reduce((s, p) => s + p.items.length, 0),
      ignoredProjectCount: (result.ignoredProjectCount ?? 0) + matchedCount,
    },
    removedProjectIds,
    removedItemIds,
    matchedCount,
  };
}

/**
 * Maps selected item IDs across views (e.g. size view) back to deduplicated owning projects
 * keyed by normalized `pathKey(project.rootPath)`.
 */
export function collectUniqueProjectsForItems(
  selectedIds: Iterable<string>,
  projects: ProjectGroup[],
): IgnoreProjectInput[] {
  const projectByItemId = new Map<string, ProjectGroup>();
  for (const project of projects) {
    for (const item of project.items) {
      projectByItemId.set(item.id, project);
    }
  }

  const seen = new Set<string>();
  const list: IgnoreProjectInput[] = [];

  for (const id of selectedIds) {
    const project = projectByItemId.get(id);
    if (!project) continue;
    const key = pathKey(project.rootPath);
    if (seen.has(key)) continue;
    seen.add(key);
    list.push({
      projectName: project.name,
      projectPath: project.rootPath,
    });
  }

  return list;
}
