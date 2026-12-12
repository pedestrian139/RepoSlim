import { open } from '@tauri-apps/plugin-dialog';
import { FolderOpen, LoaderCircle, Search } from 'lucide-react';

type Props = {
  path: string;
  scanning: boolean;
  onPathChange: (path: string) => void;
  onScan: () => void;
};

export function ScanBar({ path, scanning, onPathChange, onScan }: Props) {
  async function browse() {
    try {
      const picked = await open({ directory: true, multiple: false, title: '选择要扫描的工作区' });
      if (typeof picked === 'string') onPathChange(picked);
    } catch {
      /* dialog cancelled or unavailable: keep current path */
    }
  }

  return (
    <form
      className="flex gap-2"
      onSubmit={(e) => {
        e.preventDefault();
        onScan();
      }}
    >
      <input
        className="rs-input min-w-0 flex-1 font-mono"
        value={path}
        placeholder="输入或选择要扫描的工作区目录，例如 D:\code"
        spellCheck={false}
        aria-label="扫描路径"
        disabled={scanning}
        onChange={(e) => onPathChange(e.target.value)}
      />
      <button type="button" className="rs-btn" disabled={scanning} onClick={browse}>
        <FolderOpen size={15} />
        浏览
      </button>
      <button type="submit" className="rs-btn rs-btn-primary min-w-28" disabled={scanning || !path.trim()}>
        {scanning ? <LoaderCircle size={15} className="animate-spin" /> : <Search size={15} />}
        {scanning ? '扫描中…' : '开始扫描'}
      </button>
    </form>
  );
}
