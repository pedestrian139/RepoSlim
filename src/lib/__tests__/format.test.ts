import { describe, expect, it } from 'vitest';
import { formatBytes, getAnchorLabel, pathKey, stripExtendedPrefix } from '../format';

describe('format', () => {
  it('formats byte sizes accurately across B, KB, MB, GB, and edge inputs', () => {
    expect(formatBytes(0)).toBe('0 B');
    expect(formatBytes(-128)).toBe('0 B');
    expect(formatBytes(Number.NaN)).toBe('0 B');
    expect(formatBytes(Number.POSITIVE_INFINITY)).toBe('0 B');
    expect(formatBytes(512)).toBe('512 B');
    expect(formatBytes(1024)).toBe('1.00 KB');
    expect(formatBytes(1536)).toBe('1.50 KB');
    expect(formatBytes(100 * 1024)).toBe('100.0 KB');
    expect(formatBytes(1024 * 1024)).toBe('1.00 MB');
    expect(formatBytes(2.5 * 1024 ** 3)).toBe('2.50 GB');
    expect(formatBytes(1024 ** 4)).toBe('1.00 TB');
  });

  it('normalizes Windows and Unix paths consistently in pathKey', () => {
    expect(pathKey('\\\\?\\D:\\Work\\RepoSlim\\')).toBe('d:/work/reposlim');
    expect(pathKey('d:/work/reposlim///')).toBe('d:/work/reposlim');
    expect(pathKey('\\\\?\\UNC\\Server\\Share\\App\\')).toBe('//server/share/app');
    expect(pathKey('/Users/Dev/App/')).toBe('/users/dev/app');
  });

  it('strips extended prefixes and extracts anchor filenames', () => {
    expect(stripExtendedPrefix('\\\\?\\C:\\dev\\app')).toBe('C:\\dev\\app');
    expect(stripExtendedPrefix('\\\\?\\UNC\\nas\\code')).toBe('\\\\nas\\code');
    expect(getAnchorLabel('\\\\?\\D:\\app\\ProjectSettings\\ProjectVersion.txt')).toBe(
      'ProjectVersion.txt',
    );
  });
});
