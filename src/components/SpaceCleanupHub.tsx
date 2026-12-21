import { useEffect, useMemo, useRef, useState } from 'react';
import { getDefaultSpaceCleanupTab, type SpaceCleanupSubTab } from '../lib/tauri';
import type { AppSettings } from '../lib/settings';
import type { IgnoreProjectInput, IgnoredProjectEntry, RuntimeOS } from '../types/contract';
import { BasicCleanupView } from './BasicCleanupView';
import type { ToastInput } from './DynamicIslandToast';
import { ScanView } from './ScanView';
import { Segmented, type SegmentedOption } from './Segmented';
import { SpaceAnalyzerView } from './SpaceAnalyzerView';

type Props = {
  active: boolean;
  os: RuntimeOS;
  settings: AppSettings;
  history: string[];
  onPushHistory: (path: string) => void;
  onRemoveHistory: (path: string) => void;
  onClearHistory: () => void;
  onCleaned: () => void;
  onIgnoreProjects: (inputs: IgnoreProjectInput[]) => Promise<IgnoredProjectEntry[]>;
  onOpenIgnoredManager: () => void;
  onOpenMigrator: () => void;
  onRequestMigrate: (sourcePath: string) => void;
  requestedSubTab?: { tab: SpaceCleanupSubTab; seq: number } | null;
  onNotify: (input: ToastInput) => void;
};

export function SpaceCleanupHub({
  active,
  os,
  settings,
  history,
  onPushHistory,
  onRemoveHistory,
  onClearHistory,
  onCleaned,
  onIgnoreProjects,
  onOpenIgnoredManager,
  onOpenMigrator,
  onRequestMigrate,
  requestedSubTab,
  onNotify,
}: Props) {
  const isWindows = os === 'windows';
  const [subTab, setSubTab] = useState<SpaceCleanupSubTab>(() => getDefaultSpaceCleanupTab(os));
  const [basicMounted, setBasicMounted] = useState(() => isWindows);
  const [devCacheMounted, setDevCacheMounted] = useState(() => !isWindows);
  const [analyzerMounted, setAnalyzerMounted] = useState(false);
  const userSelectedRef = useRef(false);

  useEffect(() => {
    if (!requestedSubTab) return;
    if (!isWindows && requestedSubTab.tab === 'basic') return;
    userSelectedRef.current = true;
    setSubTab(requestedSubTab.tab);
    if (requestedSubTab.tab === 'basic') setBasicMounted(true);
    else if (requestedSubTab.tab === 'devCache') setDevCacheMounted(true);
    else if (requestedSubTab.tab === 'analyzer') setAnalyzerMounted(true);
  }, [requestedSubTab, isWindows]);

  // Sync default tab if OS resolves asynchronously before the user manually switches tabs,
  // and guard against staying on Windows-only 'basic' tab on macOS/Linux.
  useEffect(() => {
    if (!isWindows && subTab === 'basic') {
      setSubTab('devCache');
      setDevCacheMounted(true);
    } else if (isWindows && !userSelectedRef.current && subTab !== 'basic') {
      setSubTab('basic');
      setBasicMounted(true);
    }
  }, [isWindows, subTab]);

  const handleSelectTab = (next: SpaceCleanupSubTab) => {
    userSelectedRef.current = true;
    setSubTab(next);
    if (next === 'basic') setBasicMounted(true);
    else if (next === 'devCache') setDevCacheMounted(true);
    else if (next === 'analyzer') setAnalyzerMounted(true);
  };

  const tabOptions = useMemo<SegmentedOption<SpaceCleanupSubTab>[]>(() => {
    if (isWindows) {
      return [
        { value: 'basic', label: '一键清理' },
        { value: 'devCache', label: '开发缓存' },
        { value: 'analyzer', label: '空间分析' },
      ];
    }
    return [
      { value: 'devCache', label: '开发缓存' },
      { value: 'analyzer', label: '空间分析' },
    ];
  }, [isWindows]);

  return (
    <div className="flex h-full flex-col overflow-hidden">
      <div className="flex shrink-0 items-center justify-between border-b border-line px-6 py-2.5">
        <Segmented<SpaceCleanupSubTab>
          label="空间清理子模块"
          value={subTab}
          onChange={handleSelectTab}
          options={tabOptions}
        />
      </div>

      <div className="min-h-0 flex-1 overflow-hidden">
        {/* Keep each mounted sub-view alive with hidden so scan results never reset on tab switch. */}
        {isWindows && basicMounted && (
          <div className="h-full" hidden={subTab !== 'basic'}>
            <BasicCleanupView
              active={active && subTab === 'basic'}
              onOpenMigrator={onOpenMigrator}
              onNotify={onNotify}
            />
          </div>
        )}

        {devCacheMounted && (
          <div className="h-full" hidden={subTab !== 'devCache'}>
            <ScanView
              os={os}
              settings={settings}
              history={history}
              onPushHistory={onPushHistory}
              onRemoveHistory={onRemoveHistory}
              onClearHistory={onClearHistory}
              onCleaned={onCleaned}
              onIgnoreProjects={onIgnoreProjects}
              onOpenIgnoredManager={onOpenIgnoredManager}
              onNotify={onNotify}
            />
          </div>
        )}

        {analyzerMounted && (
          <div className="h-full" hidden={subTab !== 'analyzer'}>
            <SpaceAnalyzerView
              os={os}
              active={active && subTab === 'analyzer'}
              onRequestMigrate={onRequestMigrate}
              onNotify={onNotify}
            />
          </div>
        )}
      </div>
    </div>
  );
}
