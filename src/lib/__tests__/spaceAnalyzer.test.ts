import { describe, expect, it } from 'vitest';
import {
  buildSpaceBreadcrumbs,
  calcSpaceSharePercent,
  getDefaultSpaceCleanupTab,
  getParentDirPath,
  getSpaceItemActionState,
} from '../tauri';

describe('spaceAnalyzer pure helpers', () => {
  it('selects default SpaceCleanupHub sub-tab by OS', () => {
    expect(getDefaultSpaceCleanupTab('windows')).toBe('basic');
    expect(getDefaultSpaceCleanupTab('macos')).toBe('devCache');
    expect(getDefaultSpaceCleanupTab('linux')).toBe('devCache');
  });

  it('splits Windows drive and subdirectory paths into breadcrumbs', () => {
    expect(buildSpaceBreadcrumbs('C:\\', 'C:\\Users\\Alice\\Downloads')).toEqual([
      { name: 'C:\\', path: 'C:\\' },
      { name: 'Users', path: 'C:\\Users' },
      { name: 'Alice', path: 'C:\\Users\\Alice' },
      { name: 'Downloads', path: 'C:\\Users\\Alice\\Downloads' },
    ]);

    expect(buildSpaceBreadcrumbs('D:\\Projects', 'D:\\Projects\\RepoSlim\\src')).toEqual([
      { name: 'Projects', path: 'D:\\Projects' },
      { name: 'RepoSlim', path: 'D:\\Projects\\RepoSlim' },
      { name: 'src', path: 'D:\\Projects\\RepoSlim\\src' },
    ]);

    expect(buildSpaceBreadcrumbs('\\\\?\\D:\\Projects\\', 'D:/Projects')).toEqual([
      { name: 'Projects', path: 'D:\\Projects' },
    ]);
  });

  it('splits macOS / POSIX paths into breadcrumbs', () => {
    expect(buildSpaceBreadcrumbs('/', '/Users/alice/Projects')).toEqual([
      { name: '/', path: '/' },
      { name: 'Users', path: '/Users' },
      { name: 'alice', path: '/Users/alice' },
      { name: 'Projects', path: '/Users/alice/Projects' },
    ]);

    expect(buildSpaceBreadcrumbs('/Users/alice', '/Users/alice/Library/Caches')).toEqual([
      { name: 'alice', path: '/Users/alice' },
      { name: 'Library', path: '/Users/alice/Library' },
      { name: 'Caches', path: '/Users/alice/Library/Caches' },
    ]);
  });

  it('calculates clamped space share percentages safely', () => {
    expect(calcSpaceSharePercent(250, 1000)).toBe(25);
    expect(calcSpaceSharePercent(0, 1000)).toBe(0);
    expect(calcSpaceSharePercent(100, 0)).toBe(0);
    expect(calcSpaceSharePercent(-50, 100)).toBe(0);
    expect(calcSpaceSharePercent(1500, 1000)).toBe(100);
    expect(calcSpaceSharePercent(Number.NaN, 1000)).toBe(0);
  });

  it('computes canTrash and canMigrate action button states for Windows and macOS', () => {
    // Normal directory on Windows: trash enabled, migrate visible & enabled.
    expect(
      getSpaceItemActionState(
        { isDir: true, isLink: false, canTrash: true, canMigrate: true },
        'windows',
      ),
    ).toEqual({
      showTrash: true,
      trashDisabled: false,
      showMigrate: true,
      migrateDisabled: false,
      showLinkedBadge: false,
    });

    // Linked directory (NTFS junction) on Windows: linked badge shown, migrate shown but disabled, trash disabled.
    expect(
      getSpaceItemActionState(
        { isDir: true, isLink: true, canTrash: false, canMigrate: false },
        'windows',
      ),
    ).toEqual({
      showTrash: true,
      trashDisabled: true,
      showMigrate: true,
      migrateDisabled: true,
      showLinkedBadge: true,
    });

    // Protected directory on Windows: trash disabled, migrate hidden.
    expect(
      getSpaceItemActionState(
        { isDir: true, isLink: false, canTrash: false, canMigrate: false },
        'windows',
      ),
    ).toEqual({
      showTrash: true,
      trashDisabled: true,
      showMigrate: false,
      migrateDisabled: true,
      showLinkedBadge: false,
    });

    // Normal file on Windows: trash enabled, migrate hidden.
    expect(
      getSpaceItemActionState(
        { isDir: false, isLink: false, canTrash: true, canMigrate: false },
        'windows',
      ),
    ).toEqual({
      showTrash: true,
      trashDisabled: false,
      showMigrate: false,
      migrateDisabled: true,
      showLinkedBadge: false,
    });

    // Normal directory on macOS: trash enabled, migrate always hidden.
    expect(
      getSpaceItemActionState(
        { isDir: true, isLink: false, canTrash: true, canMigrate: false },
        'macos',
      ),
    ).toEqual({
      showTrash: true,
      trashDisabled: false,
      showMigrate: false,
      migrateDisabled: true,
      showLinkedBadge: false,
    });
  });

  it('resolves parent directory path cleanly on Windows and macOS', () => {
    expect(getParentDirPath('C:\\Users\\Alice\\big.iso')).toBe('C:\\Users\\Alice');
    expect(getParentDirPath('C:\\pagefile.sys')).toBe('C:\\');
    expect(getParentDirPath('/Users/alice/Downloads/archive.zip')).toBe('/Users/alice/Downloads');
    expect(getParentDirPath('/file.bin')).toBe('/');
  });
});
