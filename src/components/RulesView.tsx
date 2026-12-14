import { useEffect, useMemo, useState } from 'react';
import { Ban, Eye, Link2Off, Lock, Recycle, Ruler, ShieldCheck, TriangleAlert } from 'lucide-react';
import type { DefaultCleanMode } from '../lib/settings';
import { getRules } from '../lib/tauri';
import type { AnchorSpec, CleanRule } from '../types';
import { Segmented } from './Segmented';
import {
  getTechStackLabel,
  resolveTechStack,
  TECH_STACK_ORDER,
  TechIcon,
  type TechStackId,
} from './TechIcon';

type RuleRow = { id: string; target: string; anchor: string; stack: string };
type AnchorBucket = { anchor: string; targets: string[] };
type StackGroup = { stack: TechStackId; label: string; buckets: AnchorBucket[] };

const NODE_ANCHOR = '同级 package.json';
const PYTHON_TOOL_ANCHOR = '同级 pyproject.toml / setup.py / setup.cfg / requirements.txt';
const GRADLE_ANCHOR = '同级 build.gradle(.kts) / settings.gradle(.kts)';
const CMAKE_ANCHOR = '同级 CMakeLists.txt 且内部含 CMakeCache.txt';
const UNITY_ANCHOR = '同级 ProjectSettings/ProjectVersion.txt 且存在 Assets/';
const DOTNET_ANCHOR = '同级 *.csproj / *.fsproj / *.vbproj（排除 Unity）';

/** Built-in 15-stack T1 rules shown when `get_rules` IPC is unavailable. */
const FALLBACK_RULES: RuleRow[] = [
  { id: 'node-modules', target: 'node_modules', anchor: NODE_ANCHOR, stack: 'node' },
  { id: 'next-build', target: '.next', anchor: '同级 package.json / next.config.*', stack: 'node' },
  { id: 'nuxt-build', target: '.nuxt', anchor: NODE_ANCHOR, stack: 'node' },
  { id: 'svelte-kit-build', target: '.svelte-kit', anchor: NODE_ANCHOR, stack: 'node' },
  { id: 'turbo-cache', target: '.turbo', anchor: NODE_ANCHOR, stack: 'node' },
  { id: 'parcel-cache', target: '.parcel-cache', anchor: NODE_ANCHOR, stack: 'node' },
  { id: 'angular-cache', target: '.angular', anchor: NODE_ANCHOR, stack: 'node' },
  { id: 'vite-cache', target: '.vite', anchor: NODE_ANCHOR, stack: 'node' },
  { id: 'rust-target', target: 'target', anchor: '同级 Cargo.toml', stack: 'rust' },
  { id: 'python-venv-dot', target: '.venv', anchor: '内部 pyvenv.cfg', stack: 'python' },
  { id: 'python-venv', target: 'venv', anchor: '内部 pyvenv.cfg', stack: 'python' },
  { id: 'python-pycache', target: '__pycache__', anchor: '同级 Python 源码/清单或内部 *.pyc', stack: 'python' },
  { id: 'python-tox', target: '.tox', anchor: PYTHON_TOOL_ANCHOR, stack: 'python' },
  { id: 'python-nox', target: '.nox', anchor: PYTHON_TOOL_ANCHOR, stack: 'python' },
  { id: 'python-pytest-cache', target: '.pytest_cache', anchor: PYTHON_TOOL_ANCHOR, stack: 'python' },
  { id: 'python-mypy-cache', target: '.mypy_cache', anchor: PYTHON_TOOL_ANCHOR, stack: 'python' },
  { id: 'python-ruff-cache', target: '.ruff_cache', anchor: PYTHON_TOOL_ANCHOR, stack: 'python' },
  { id: 'gradle-cache', target: '.gradle', anchor: GRADLE_ANCHOR, stack: 'java-gradle' },
  { id: 'gradle-build', target: 'build', anchor: GRADLE_ANCHOR, stack: 'java-gradle' },
  { id: 'maven-target', target: 'target', anchor: '同级 pom.xml', stack: 'java-maven' },
  { id: 'cmake-build', target: 'build', anchor: CMAKE_ANCHOR, stack: 'cpp-cmake' },
  { id: 'cmake-build-prefix', target: 'cmake-build-*', anchor: CMAKE_ANCHOR, stack: 'cpp-cmake' },
  { id: 'dotnet-bin', target: 'bin', anchor: DOTNET_ANCHOR, stack: 'dotnet' },
  { id: 'dotnet-obj', target: 'obj', anchor: DOTNET_ANCHOR, stack: 'dotnet' },
  { id: 'swift-build', target: '.build', anchor: '同级 Package.swift', stack: 'swift' },
  { id: 'zig-dot-cache', target: '.zig-cache', anchor: '同级 build.zig', stack: 'zig' },
  { id: 'zig-cache', target: 'zig-cache', anchor: '同级 build.zig', stack: 'zig' },
  { id: 'zig-out', target: 'zig-out', anchor: '同级 build.zig', stack: 'zig' },
  { id: 'scala-target', target: 'target', anchor: '同级 build.sbt', stack: 'scala' },
  { id: 'elixir-build', target: '_build', anchor: '同级 mix.exs', stack: 'elixir' },
  { id: 'elixir-deps', target: 'deps', anchor: '同级 mix.exs', stack: 'elixir' },
  { id: 'flutter-build', target: 'build', anchor: '同级 pubspec.yaml', stack: 'flutter' },
  { id: 'flutter-dart-tool', target: '.dart_tool', anchor: '同级 pubspec.yaml', stack: 'flutter' },
  { id: 'unity-library', target: 'Library', anchor: UNITY_ANCHOR, stack: 'unity' },
  { id: 'unity-temp', target: 'Temp', anchor: UNITY_ANCHOR, stack: 'unity' },
  { id: 'unity-obj', target: 'Obj', anchor: UNITY_ANCHOR, stack: 'unity' },
  { id: 'unity-logs', target: 'Logs', anchor: UNITY_ANCHOR, stack: 'unity' },
  { id: 'godot-cache', target: '.godot', anchor: '同级 project.godot', stack: 'godot' },
  { id: 'unreal-intermediate', target: 'Intermediate', anchor: '同级 *.uproject', stack: 'unreal' },
  { id: 'unreal-ddc', target: 'DerivedDataCache', anchor: '同级 *.uproject', stack: 'unreal' },
];

function describeAnchor(a: AnchorSpec): string {
  const ext = (v: string) => (v.startsWith('.') ? `*${v}` : `*.${v}`);
  switch (a.kind) {
    case 'siblingFile':
      return `同级 ${a.value}`;
    case 'siblingDir':
      return `同级 ${a.value}/`;
    case 'internalFile':
      return `内部 ${a.value}`;
    case 'siblingExtension':
      return `同级 ${ext(a.value)}`;
    case 'internalExtension':
      return `内部 ${ext(a.value)}`;
  }
}

function summarizeRuleAnchors(r: CleanRule): string {
  if (r.anchorSummary) return r.anchorSummary;
  const primary = r.anchors.map(describeAnchor).join(' / ');
  const req = r.requiredAnchors?.map(describeAnchor).join(' 且 ');
  const exc = r.excludeAnchors?.map(describeAnchor).join(' / ');
  let text = req ? `${primary} 且 ${req}` : primary;
  if (exc) text += `（排除 ${exc}）`;
  return text;
}

function toRow(r: CleanRule): RuleRow {
  return {
    id: r.id,
    target: r.targetDir,
    anchor: summarizeRuleAnchors(r),
    stack: r.ecosystem,
  };
}

function groupRulesByStack(rows: RuleRow[]): StackGroup[] {
  const map = new Map<TechStackId, Map<string, string[]>>();

  for (const row of rows) {
    const stack = resolveTechStack(row.stack);
    if (!stack) continue;
    let buckets = map.get(stack);
    if (!buckets) {
      buckets = new Map<string, string[]>();
      map.set(stack, buckets);
    }
    const list = buckets.get(row.anchor) ?? [];
    if (!list.includes(row.target)) list.push(row.target);
    buckets.set(row.anchor, list);
  }

  return TECH_STACK_ORDER.flatMap((stack) => {
    const buckets = map.get(stack);
    if (!buckets || buckets.size === 0) return [];
    return [
      {
        stack,
        label: getTechStackLabel(stack),
        buckets: [...buckets.entries()].map(([anchor, targets]) => ({ anchor, targets })),
      },
    ];
  });
}

const RED_LINES = [
  { Icon: Ruler, title: 'T1 强制锚点', text: '绝不按目录名删除，每个目标必须命中同级或内部锚点文件。' },
  { Icon: Link2Off, title: '禁止穿透软链 / Junction', text: '扫描与删除仅检查 symlink_metadata，跳过符号链接、macOS Alias 与 Windows 目录联接。' },
  { Icon: Ban, title: '系统禁区拦截', text: '永久拦截 .git、.env、.ssh、C:\\Windows、Program Files、/System、/usr、/Library 及用户主目录根。' },
  { Icon: Eye, title: 'Dry-Run 二次确认', text: '任何清理均先展示完整路径清单与预计释放空间，确认后才执行。' },
] as const;

type Props = {
  defaultCleanMode: DefaultCleanMode;
  onDefaultCleanModeChange: (next: DefaultCleanMode) => void;
  keepRustRelease: boolean;
  onKeepRustReleaseChange: (next: boolean) => void;
  embedded?: boolean;
};

export function RulesView({
  defaultCleanMode,
  onDefaultCleanModeChange,
  keepRustRelease,
  onKeepRustReleaseChange,
  embedded = false,
}: Props) {
  const [rules, setRules] = useState<RuleRow[]>(FALLBACK_RULES);

  useEffect(() => {
    let alive = true;
    getRules()
      .then((r) => {
        if (alive && r.length > 0) setRules(r.map(toRow));
      })
      .catch(() => {
        /* command not registered in this build: keep built-in list */
      });
    return () => {
      alive = false;
    };
  }, []);

  const groups = useMemo(() => groupRulesByStack(rules), [rules]);

  return (
    <div className={embedded ? '' : 'rs-page h-full overflow-y-auto'}>
      {!embedded && (
        <header className="mb-5">
          <h1 className="text-xl font-semibold">安全规则</h1>
          <p className="mt-1 text-sm text-muted">所有清理均受以下规则与红线约束</p>
        </header>
      )}

      <section className="rs-card divide-y divide-line overflow-hidden">
        <div className="flex flex-col gap-2 px-5 py-4">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="flex min-w-0 flex-1 items-start gap-3">
              {defaultCleanMode === 'permanent' ? (
                <TriangleAlert size={18} className="mt-0.5 shrink-0 text-danger" />
              ) : (
                <Recycle size={18} className="mt-0.5 shrink-0 text-accent" />
              )}
              <div className="min-w-0 flex-1">
                <div className="font-medium">默认清理模式</div>
                <div className="mt-0.5 text-xs text-muted">
                  设置清理执行时的默认方式，仍可在扫描页底部操作栏针对当次清理临时切换。
                </div>
              </div>
            </div>
            <Segmented<DefaultCleanMode>
              label="默认清理模式"
              value={defaultCleanMode}
              onChange={onDefaultCleanModeChange}
              options={[
                { value: 'trash', label: '移入系统回收站（推荐）', icon: <Recycle size={13} /> },
                { value: 'permanent', label: '彻底删除', icon: <TriangleAlert size={13} />, danger: true },
              ]}
            />
          </div>
          {defaultCleanMode === 'permanent' && (
            <div className="flex items-center gap-1.5 pl-7 text-xs text-danger">
              <TriangleAlert size={13} className="shrink-0" />
              <span>彻底删除会绕过系统回收站直接从磁盘抹除且无法恢复，请谨慎核对清理清单。</span>
            </div>
          )}
        </div>

        <div className="flex items-center gap-4 px-5 py-4">
          <Lock size={18} className="shrink-0 text-accent" />
          <div className="flex-1">
            <div className="font-medium">保留 Rust target/release</div>
            <div className="mt-0.5 text-xs text-muted">
              清理 Rust target 时仅删除 debug、incremental 等构建缓存，保留 release 发布产物。
            </div>
          </div>
          <button
            type="button"
            role="switch"
            className="rs-switch"
            aria-checked={keepRustRelease}
            aria-label="保留 Rust target/release"
            onClick={() => onKeepRustReleaseChange(!keepRustRelease)}
          />
        </div>
      </section>

      <div className="mb-2 mt-6 flex items-baseline justify-between gap-2">
        <h2 className="text-sm font-semibold">T1 锚点规则</h2>
        <span className="text-xs text-muted tabular-nums">
          {groups.length} 大技术栈 · {rules.length} 条规则
        </span>
      </div>
      <div className="rs-card divide-y divide-line overflow-hidden">
        {groups.map((group) => (
          <div
            key={group.stack}
            className="flex flex-col gap-2 px-4 py-2.5 sm:flex-row sm:items-start sm:gap-4"
          >
            <div className="flex w-40 shrink-0 items-center gap-2 pt-0.5">
              <TechIcon stack={group.stack} size={16} />
              <span className="truncate text-[13px] font-medium">{group.label}</span>
            </div>
            <div className="flex min-w-0 flex-1 flex-col gap-1.5">
              {group.buckets.map((bucket) => (
                <div key={bucket.anchor} className="flex flex-wrap items-center gap-x-2 gap-y-1">
                  <div className="flex flex-wrap items-center gap-1">
                    {bucket.targets.map((target) => (
                      <span key={target} className="rs-tech-chip font-mono">
                        {target}
                      </span>
                    ))}
                  </div>
                  <span className="text-xs text-muted">{bucket.anchor}</span>
                </div>
              ))}
            </div>
          </div>
        ))}
      </div>

      <h2 className="mb-2 mt-6 flex items-center gap-1.5 text-sm font-semibold">
        <ShieldCheck size={15} className="text-accent" />
        安全红线
      </h2>
      <ul className="grid gap-3 sm:grid-cols-2">
        {RED_LINES.map(({ Icon, title, text }) => (
          <li key={title} className="rs-card flex gap-3 p-4">
            <Icon size={18} className="mt-px shrink-0 text-accent" />
            <div>
              <div className="text-sm font-medium">{title}</div>
              <div className="mt-0.5 text-xs text-muted">{text}</div>
            </div>
          </li>
        ))}
      </ul>
    </div>
  );
}
