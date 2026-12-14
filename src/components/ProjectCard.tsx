import { ChevronRight, EyeOff, FolderOpen, Lock, Trash2 } from 'lucide-react';
import { formatBytes, getAnchorLabel, stripExtendedPrefix } from '../lib/format';
import type { ProjectGroup, RuntimeOS } from '../types/contract';
import { Checkbox } from './Checkbox';
import { ActivityPill } from './Tags';
import { getTechStackLabel, TechChip, TechIcon } from './TechIcon';

type Props = {
  os: RuntimeOS;
  project: ProjectGroup;
  selected: Set<string>;
  expanded: boolean;
  keepRustRelease: boolean;
  disabled: boolean;
  onToggleExpand: () => void;
  onToggleItems: (ids: string[], next: boolean) => void;
  onOpenFolder: () => void;
  onIgnore: () => void;
  onClean: () => void;
};

export function ProjectCard({
  os,
  project,
  selected,
  expanded,
  keepRustRelease,
  disabled,
  onToggleExpand,
  onToggleItems,
  onOpenFolder,
  onIgnore,
  onClean,
}: Props) {
  const ids = project.items.map((i) => i.id);
  const count = ids.filter((id) => selected.has(id)).length;
  const all = count > 0 && count === ids.length;
  const openFolderLabel = os === 'macos' ? '在访达中打开' : '在资源管理器中打开';

  return (
    <article className="rs-card rs-project-card overflow-hidden">
      <div className="flex items-center gap-3 px-4 py-3">
        <Checkbox
          checked={all}
          indeterminate={count > 0 && !all}
          label={`选择项目 ${project.name} 的全部条目`}
          onChange={(next) => onToggleItems(ids, next)}
        />
        <button
          type="button"
          className="flex min-w-0 flex-1 items-center gap-2 text-left"
          aria-expanded={expanded}
          onClick={onToggleExpand}
        >
          <ChevronRight
            size={16}
            className={`shrink-0 text-muted transition-transform ${expanded ? 'rotate-90' : ''}`}
          />
          <span className="truncate font-medium">{project.name}</span>
          {project.techTags.length > 0 && (
            <span
              className="flex shrink-0 items-center gap-1.5"
              aria-label={project.techTags.map(getTechStackLabel).join('、')}
            >
              {project.techTags.map((t) => (
                <TechIcon key={t} stack={t} size={15} title={getTechStackLabel(t)} />
              ))}
            </span>
          )}
          <ActivityPill days={project.sourceActiveDays} />
          <span className="text-xs text-muted tabular-nums">{project.items.length} 项</span>
        </button>
        <div className="rs-card-hover-actions flex shrink-0 items-center gap-1">
          <button
            type="button"
            className="rs-icon-btn"
            title={openFolderLabel}
            aria-label={`${openFolderLabel}：${project.name}`}
            onClick={(e) => {
              e.stopPropagation();
              onOpenFolder();
            }}
          >
            <FolderOpen size={14} />
          </button>
          <button
            type="button"
            className="rs-icon-btn"
            title="永久忽略此项目"
            aria-label={`永久忽略此项目：${project.name}`}
            disabled={disabled}
            onClick={(e) => {
              e.stopPropagation();
              onIgnore();
            }}
          >
            <EyeOff size={14} />
          </button>
        </div>
        <span className="w-24 text-right font-semibold tabular-nums">{formatBytes(project.totalBloatBytes)}</span>
        <button type="button" className="rs-btn rs-btn-sm" disabled={disabled} onClick={onClean}>
          <Trash2 size={13} />
          一键清理
        </button>
      </div>

      {expanded && (
        <div className="border-t border-line px-4 pb-2 pt-3">
          <div className="mb-1 truncate font-mono text-xs text-muted" title={project.rootPath}>
            {stripExtendedPrefix(project.rootPath)}
          </div>
          <ul className="divide-y divide-line">
            {project.items.map((item) => (
              <li key={item.id} className="flex items-center gap-3 py-2 pl-7">
                <Checkbox
                  checked={selected.has(item.id)}
                  label={`选择 ${item.relativePath}`}
                  onChange={(next) => onToggleItems([item.id], next)}
                />
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2 text-xs text-muted">
                    <TechChip
                      stack={item.category}
                      label={item.relativePath}
                      title={`${getTechStackLabel(item.category)} · ${stripExtendedPrefix(item.path)}`}
                      mono
                    />
                    <span>
                      锚点 <code className="font-mono text-fg">{getAnchorLabel(item.anchorFile)}</code>
                    </span>
                    {item.hasRustRelease && (
                      <span className="rs-pill bg-accent/12 text-accent">
                        <Lock size={10} />
                        {keepRustRelease ? 'release 受保护' : '含 release（未保护）'}
                      </span>
                    )}
                  </div>
                </div>
                <span className="text-sm tabular-nums">{formatBytes(item.sizeBytes)}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </article>
  );
}
