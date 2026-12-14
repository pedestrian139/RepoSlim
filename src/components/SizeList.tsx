import { useMemo } from 'react';
import { Lock } from 'lucide-react';
import { formatBytes, getAnchorLabel, stripExtendedPrefix } from '../lib/format';
import type { ProjectGroup } from '../types/contract';
import { Checkbox } from './Checkbox';
import { getTechStackLabel, TechChip } from './TechIcon';

type Props = {
  projects: ProjectGroup[];
  selected: Set<string>;
  onToggleItems: (ids: string[], next: boolean) => void;
};

export function SizeList({ projects, selected, onToggleItems }: Props) {
  const rows = useMemo(
    () =>
      projects
        .flatMap((project) => project.items.map((item) => ({ item, project })))
        .sort((a, b) => b.item.sizeBytes - a.item.sizeBytes),
    [projects],
  );

  return (
    <ul className="rs-card divide-y divide-line overflow-hidden">
      {rows.map(({ item, project }, idx) => (
        <li key={item.id}>
          <label className="flex cursor-pointer items-center gap-3 px-4 py-2.5 hover:bg-hover">
            <Checkbox
              checked={selected.has(item.id)}
              label={`选择 ${project.name}/${item.relativePath}`}
              onChange={(next) => onToggleItems([item.id], next)}
            />
            <span className="w-6 text-right text-xs text-muted tabular-nums">{idx + 1}</span>
            <span className="min-w-0 flex-1">
              <span className="flex flex-wrap items-center gap-2 text-xs text-muted">
                <TechChip
                  stack={item.category}
                  label={item.relativePath}
                  title={`${getTechStackLabel(item.category)} · ${stripExtendedPrefix(item.path)}`}
                  mono
                />
                <span className="truncate font-medium text-fg">{project.name}</span>
                <span>
                  锚点 <code className="font-mono text-fg">{getAnchorLabel(item.anchorFile)}</code>
                </span>
                {item.hasRustRelease && (
                  <span className="rs-pill bg-accent/12 text-accent">
                    <Lock size={10} />
                    release
                  </span>
                )}
              </span>
            </span>
            <span className="font-semibold tabular-nums">{formatBytes(item.sizeBytes)}</span>
          </label>
        </li>
      ))}
    </ul>
  );
}
