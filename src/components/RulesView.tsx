import { useEffect, useState } from 'react';
import { Ban, Eye, Link2Off, Lock, Recycle, Ruler, ShieldCheck, TriangleAlert } from 'lucide-react';
import type { DefaultCleanMode } from '../lib/settings';
import { getRules } from '../lib/tauri';
import type { AnchorSpec, CleanRule } from '../types';
import { Segmented } from './Segmented';
import { StackTag } from './Tags';

type RuleRow = { id: string; name: string; target: string; anchor: string; stack: string };

/** Built-in T1 rules (docs/CONTRACT_v0.5.md §1), shown when `get_rules` is unavailable. */
const FALLBACK_RULES: RuleRow[] = [
  { id: 'node-modules', name: 'node_modules', target: 'node_modules/', anchor: '同级 package.json', stack: 'node' },
  { id: 'next', name: 'Next.js 缓存', target: '.next/', anchor: '同级 package.json', stack: 'node' },
  { id: 'rust-target', name: 'Rust target', target: 'target/', anchor: '同级 Cargo.toml', stack: 'rust' },
  { id: 'dot-venv', name: '.venv', target: '.venv/', anchor: '内部 pyvenv.cfg', stack: 'python' },
  { id: 'venv', name: 'venv', target: 'venv/', anchor: '内部 pyvenv.cfg', stack: 'python' },
  { id: 'pycache', name: '__pycache__', target: '__pycache__/', anchor: '内部 *.pyc', stack: 'python' },
  { id: 'gradle-cache', name: '.gradle', target: '.gradle/', anchor: '同级 settings.gradle(.kts) / build.gradle(.kts)', stack: 'gradle' },
  { id: 'gradle-build', name: 'Gradle build', target: 'build/', anchor: '同级 build.gradle(.kts)', stack: 'gradle' },
];

function describeAnchor(a: AnchorSpec): string {
  const ext = (v: string) => (v.startsWith('.') ? `*${v}` : `*.${v}`);
  switch (a.kind) {
    case 'siblingFile':
      return `同级 ${a.value}`;
    case 'internalFile':
      return `内部 ${a.value}`;
    case 'siblingExtension':
      return `同级 ${ext(a.value)}`;
    case 'internalExtension':
      return `内部 ${ext(a.value)}`;
  }
}

function toRow(r: CleanRule): RuleRow {
  return {
    id: r.id,
    name: r.name,
    target: r.targetDir,
    anchor: r.anchors.map(describeAnchor).join(' / '),
    stack: r.ecosystem,
  };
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

      <h2 className="mb-2 mt-6 text-sm font-semibold">T1 锚点规则</h2>
      <div className="rs-card overflow-hidden">
        <table className="w-full text-left text-sm">
          <thead className="text-xs text-muted">
            <tr className="border-b border-line">
              <th className="px-4 py-2 font-medium">规则</th>
              <th className="px-4 py-2 font-medium">目标目录</th>
              <th className="px-4 py-2 font-medium">锚点依据</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-line">
            {rules.map((r) => (
              <tr key={r.id}>
                <td className="px-4 py-2.5">
                  <span className="flex items-center gap-2">
                    {r.name}
                    <StackTag value={r.stack} />
                  </span>
                </td>
                <td className="px-4 py-2.5 font-mono text-xs">{r.target}</td>
                <td className="px-4 py-2.5 text-xs text-muted">{r.anchor}</td>
              </tr>
            ))}
          </tbody>
        </table>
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
