export type StackKey = 'rust' | 'node' | 'python' | 'java' | 'other';

export const STACK_META: Record<StackKey, { label: string; color: string }> = {
  rust: { label: 'Rust', color: 'var(--rs-stack-rust)' },
  node: { label: 'Node', color: 'var(--rs-stack-node)' },
  python: { label: 'Python', color: 'var(--rs-stack-python)' },
  java: { label: 'Java / Gradle', color: 'var(--rs-stack-java)' },
  other: { label: '其他', color: 'var(--rs-stack-other)' },
};

/** Maps a backend category or tech tag (e.g. `rust-target`, `node-modules`, `.venv`) to a stack. */
export function stackOf(value: string): StackKey {
  const v = value.toLowerCase();
  if (v.includes('rust') || v === 'target') return 'rust';
  if (
    v.includes('node') ||
    v.includes('next') ||
    v.includes('nuxt') ||
    v.includes('svelte') ||
    v.includes('turbo') ||
    v.includes('parcel') ||
    v.includes('angular') ||
    v.includes('vite') ||
    v.includes('npm')
  ) {
    return 'node';
  }
  if (
    v.includes('py') ||
    v.includes('venv') ||
    v.includes('tox') ||
    v.includes('nox') ||
    v.includes('pytest') ||
    v.includes('mypy') ||
    v.includes('ruff')
  ) {
    return 'python';
  }
  if (v.includes('gradle') || v.includes('maven') || v.includes('java')) return 'java';
  return 'other';
}
