import { describe, expect, it } from 'vitest';
import {
  buildCustomWslCommands,
  evaluateWslTargetSpace,
  matchHeavyStoragePath,
  normalizePathSlashes,
  quoteWslArg,
  type StorageDriveFreeSpace,
} from '../heavyStorage';

const GB = 1024 * 1024 * 1024;

describe('heavyStorage helpers', () => {
  it('normalizes Windows and POSIX paths with forward slashes', () => {
    expect(normalizePathSlashes('\\\\?\\c:\\Users\\Alice\\WeChat Files\\')).toBe(
      'C:/Users/Alice/WeChat Files',
    );
    expect(normalizePathSlashes('"d:\\\\WSL\\\\Ubuntu\\\\ext4.vhdx"')).toBe(
      'D:/WSL/Ubuntu/ext4.vhdx',
    );
    expect(normalizePathSlashes('\\\\?\\D:\\')).toBe('D:/');
    expect(normalizePathSlashes('/Users/alice/Downloads/')).toBe('/Users/alice/Downloads');
  });

  it('matches WSL2, Docker Desktop, generic VHDX, and chat/office paths accurately', () => {
    const wsl = matchHeavyStoragePath(
      '\\\\?\\C:\\Users\\Alice\\AppData\\Local\\Packages\\CanonicalGroupLimited.Ubuntu_79rhkp1fndgsc\\LocalState\\ext4.vhdx',
      false,
    );
    expect(wsl?.kind).toBe('wsl_distro');
    expect(wsl?.isVhdxFile).toBe(true);

    const dockerVhdx = matchHeavyStoragePath(
      'C:\\Users\\Alice\\AppData\\Local\\Docker\\wsl\\disk\\docker_data.vhdx',
      false,
    );
    expect(dockerVhdx?.kind).toBe('docker_desktop');
    expect(dockerVhdx?.isVhdxFile).toBe(true);

    const dockerDir = matchHeavyStoragePath('D:\\Docker\\wsl', true);
    expect(dockerDir?.kind).toBe('docker_desktop');
    expect(dockerDir?.isVhdxFile).toBe(false);

    const genericVhdx = matchHeavyStoragePath('E:\\VMs\\dev.vhdx', false);
    expect(genericVhdx?.kind).toBe('vhdx_disk');

    expect(matchHeavyStoragePath('C:\\Users\\Alice\\Documents\\WeChat Files', true)?.id).toBe(
      'wechat-3x',
    );
    expect(matchHeavyStoragePath('D:\\Data\\xwechat_files', true)?.id).toBe('wechat-4x');
    expect(matchHeavyStoragePath('C:\\Users\\Alice\\Documents\\Tencent Files', true)?.kind).toBe(
      'qq',
    );
    expect(matchHeavyStoragePath('C:\\Users\\Alice\\Documents\\WXWork', true)?.kind).toBe(
      'we_com',
    );
    expect(matchHeavyStoragePath('C:\\Users\\Alice\\AppData\\Roaming\\DingTalk', true)?.kind).toBe(
      'ding_talk',
    );
    expect(matchHeavyStoragePath('C:\\Users\\Alice\\AppData\\Roaming\\LarkShell', true)?.kind).toBe(
      'feishu',
    );
    expect(
      matchHeavyStoragePath('C:\\Users\\Alice\\AppData\\Roaming\\Telegram Desktop\\tdata', true)
        ?.kind,
    ).toBe('telegram');
  });

  it('does not false-positive on ordinary software or project paths', () => {
    expect(matchHeavyStoragePath('C:\\Projects\\my-wechat-bot\\src', true)).toBeNull();
    expect(matchHeavyStoragePath('D:\\Code\\docker-demo', true)).toBeNull();
    expect(matchHeavyStoragePath('C:\\Program Files\\Git', true)).toBeNull();
    expect(matchHeavyStoragePath('D:\\Games\\Cyberpunk 2077', true)).toBeNull();
    expect(matchHeavyStoragePath('/Users/alice/Projects/reposlim', true)).toBeNull();
  });

  it('quotes WSL args and builds safe migration commands', () => {
    expect(quoteWslArg('Ubuntu-22.04')).toBe('Ubuntu-22.04');
    expect(quoteWslArg('D:\\WSL\\My Distro\\')).toBe('"D:\\WSL\\My Distro"');
    expect(quoteWslArg('Work (2026)')).toBe('"Work (2026)"');
    expect(quoteWslArg('a$b\r\n--evil')).toBe('"a`$b--evil"');

    const cmds = buildCustomWslCommands('Ubuntu (Work)', 'D:\\WSL\\My Ubuntu\\');
    expect(cmds).toHaveLength(4);
    expect(cmds[0]).toBe('wsl --shutdown');
    expect(cmds[1]).toBe('wsl --export "Ubuntu (Work)" "D:\\WSL\\My Ubuntu-backup.tar"');
    expect(cmds[2]).toBe('wsl --unregister "Ubuntu (Work)"');
    expect(cmds[3]).toBe(
      'wsl --import "Ubuntu (Work)" "D:\\WSL\\My Ubuntu" "D:\\WSL\\My Ubuntu-backup.tar" --version 2',
    );
  });

  it('evaluates 2x vhdx target space warning accurately', () => {
    const drives: StorageDriveFreeSpace[] = [
      { drive: 'C:', isSystemDrive: true, freeBytes: 80 * GB, totalBytes: 256 * GB },
      { drive: 'D:', isSystemDrive: false, freeBytes: 15 * GB, totalBytes: 200 * GB },
      { drive: 'E:', isSystemDrive: false, freeBytes: 50 * GB, totalBytes: 500 * GB },
    ];

    const onSys = evaluateWslTargetSpace(10 * GB, 'C:\\WSL\\Ubuntu', drives);
    expect(onSys.insufficient).toBe(true);
    expect(onSys.message).toContain('系统盘');

    const lowD = evaluateWslTargetSpace(10 * GB, 'D:\\WSL\\Ubuntu', drives);
    expect(lowD.insufficient).toBe(true);
    expect(lowD.requiredBytes).toBe(20 * GB);
    expect(lowD.message).toContain('不足');

    const okE = evaluateWslTargetSpace(10 * GB, 'E:\\WSL\\Ubuntu', drives);
    expect(okE.insufficient).toBe(false);
    expect(okE.message).toBeNull();

    const unknownF = evaluateWslTargetSpace(10 * GB, 'F:\\WSL\\Ubuntu', drives);
    expect(unknownF.insufficient).toBe(false);
    expect(unknownF.freeBytes).toBeNull();
  });
});
