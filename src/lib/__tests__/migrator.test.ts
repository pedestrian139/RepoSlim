import { describe, expect, it } from 'vitest';
import type { DriveInfo } from '../../types/contract';
import {
  calcRequiredMigrationBytes,
  extractDriveLetter,
  formatJournalRecoveryMessage,
  MIN_SAFETY_BUFFER_BYTES,
  pickInitialDriveAndRoot,
  resolveTargetPath,
} from '../migrator';

const SAMPLE_DRIVES: DriveInfo[] = [
  {
    driveLetter: 'C',
    rootPath: 'C:\\',
    label: 'Windows',
    filesystem: 'NTFS',
    totalBytes: 256 * 1024 ** 3,
    freeBytes: 40 * 1024 ** 3,
  },
  {
    driveLetter: 'D',
    rootPath: 'D:\\',
    label: 'Games',
    filesystem: 'NTFS',
    totalBytes: 1024 * 1024 ** 3,
    freeBytes: 300 * 1024 ** 3,
  },
  {
    driveLetter: 'E',
    rootPath: 'E:\\',
    label: 'Data',
    filesystem: 'NTFS',
    totalBytes: 2048 * 1024 ** 3,
    freeBytes: 800 * 1024 ** 3,
  },
];

describe('migrator helpers', () => {
  it('calculates required space with 1.15x multiplier and 512 MiB buffer', () => {
    expect(calcRequiredMigrationBytes(0)).toBe(MIN_SAFETY_BUFFER_BYTES);
    expect(calcRequiredMigrationBytes(-100)).toBe(MIN_SAFETY_BUFFER_BYTES);

    const oneGb = 1024 ** 3;
    expect(calcRequiredMigrationBytes(oneGb)).toBe(
      Math.ceil(oneGb * 1.15) + MIN_SAFETY_BUFFER_BYTES,
    );
    expect(calcRequiredMigrationBytes(101)).toBe(117 + MIN_SAFETY_BUFFER_BYTES);
  });

  it('extracts uppercase drive letters from normal, lowercase, and extended paths', () => {
    expect(extractDriveLetter('C:\\Users\\demo\\WeChat Files')).toBe('C');
    expect(extractDriveLetter('\\\\?\\d:\\Apps\\Target')).toBe('D');
    expect(extractDriveLetter('e:/projects')).toBe('E');
    expect(extractDriveLetter('/Users/demo/project')).toBeNull();
  });

  it('resolves full target paths across trailing slashes and forward slashes', () => {
    expect(resolveTargetPath('D:\\RepoSlim-Moved', 'Social\\WeChat Files')).toBe(
      'D:\\RepoSlim-Moved\\Social\\WeChat Files',
    );
    expect(resolveTargetPath('D:\\RepoSlim-Moved\\', '/Social/WeChat Files/')).toBe(
      'D:\\RepoSlim-Moved\\Social\\WeChat Files',
    );
    expect(resolveTargetPath('D:\\', 'Apps\\Game')).toBe('D:\\Apps\\Game');
  });

  it('filters source drive and resolves initial drive from defaultMigrationRoot or largest free space', () => {
    const withCustomRoot = pickInitialDriveAndRoot(
      SAMPLE_DRIVES,
      'C:\\Users\\demo\\Documents\\WeChat Files',
      'D:\\CustomMoved\\',
    );
    expect(withCustomRoot.eligibleDrives.map((d) => d.driveLetter)).toEqual(['D', 'E']);
    expect(withCustomRoot.selectedDrive?.driveLetter).toBe('D');
    expect(withCustomRoot.targetRoot).toBe('D:\\CustomMoved');

    const fallbackLargest = pickInitialDriveAndRoot(
      SAMPLE_DRIVES,
      'C:\\Users\\demo\\Documents\\WeChat Files',
      '',
    );
    expect(fallbackLargest.selectedDrive?.driveLetter).toBe('E');
    expect(fallbackLargest.targetRoot).toBe('E:\\RepoSlim-Moved');

    const defaultOnSourceDrive = pickInitialDriveAndRoot(
      SAMPLE_DRIVES,
      'C:\\Users\\demo\\AppData',
      'C:\\RepoSlim-Moved',
    );
    expect(defaultOnSourceDrive.selectedDrive?.driveLetter).toBe('E');
    expect(defaultOnSourceDrive.targetRoot).toBe('E:\\RepoSlim-Moved');

    const noEligible = pickInitialDriveAndRoot(
      [SAMPLE_DRIVES[0]],
      'C:\\Users\\demo\\AppData',
      '',
    );
    expect(noEligible.eligibleDrives).toEqual([]);
    expect(noEligible.selectedDrive).toBeNull();
    expect(noEligible.targetRoot).toBe('');
  });

  it('formats all journal recovery actions', () => {
    expect(
      formatJournalRecoveryMessage({
        txId: 'tx-1',
        foundStage: 'swapping',
        action: 'rolledBackSourceFromBackup',
        detail: 'WeChat Files',
      }),
    ).toBe('已自动回滚上次未完成的迁移事务，原目录完好无损（WeChat Files）');

    expect(
      formatJournalRecoveryMessage({
        txId: 'tx-2',
        foundStage: 'copying',
        action: 'cleanedStaging',
        detail: '',
      }),
    ).toBe('已自动清理上次中断迁移残留的临时文件，原目录完好无损');

    expect(
      formatJournalRecoveryMessage({
        txId: 'tx-3',
        foundStage: 'cleaning',
        action: 'completedCleaningFromValidJunction',
        detail: 'done',
      }),
    ).toBe('已自动完成上次迁移的收尾清理，目录联接已生效（done）');

    expect(
      formatJournalRecoveryMessage({
        txId: 'tx-4',
        foundStage: 'verifying',
        action: 'clearedStaleJournal',
        detail: '',
      }),
    ).toBe('已清理过期的迁移事务日志');
  });
});
