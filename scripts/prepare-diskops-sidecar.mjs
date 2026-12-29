#!/usr/bin/env node
/**
 * Stages the physically isolated `reposlim-diskops.exe` sidecar binary under
 * `src-tauri/binaries/reposlim-diskops-<target-triple>.exe` for Windows Tauri bundling.
 *
 * Usage:
 *   node scripts/prepare-diskops-sidecar.mjs [--skip-build] [--target <triple>] [--if-windows]
 *
 * Safety:
 * - Never executes `reposlim-diskops.exe`.
 * - Rejects symlinked source/destination paths.
 * - Leaves `src-tauri/tauri.conf.json` untouched so macOS/Linux CI stays green.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');
const MANIFEST_PATH = path.join(ROOT_DIR, 'src-tauri', 'Cargo.toml');
const BINARIES_DIR = path.join(ROOT_DIR, 'src-tauri', 'binaries');

const args = process.argv.slice(2);
const skipBuild = args.includes('--skip-build');
const ifWindows = args.includes('--if-windows');
const targetFlagIdx = args.indexOf('--target');
const explicitTarget =
  targetFlagIdx !== -1 && args[targetFlagIdx + 1] ? args[targetFlagIdx + 1].trim() : null;

if (process.platform !== 'win32') {
  if (ifWindows) {
    console.log('[prepare-diskops-sidecar] Non-Windows host detected; skipping (--if-windows).');
    process.exit(0);
  }
  console.error(
    '[prepare-diskops-sidecar] Error: reposlim-diskops.exe sidecar staging is Windows-only.',
  );
  process.exit(1);
}

function detectHostTriple() {
  const output = execFileSync('rustc', ['-vV'], { encoding: 'utf8' });
  const match = output.match(/^host:\s*(.+)$/m);
  if (!match) {
    throw new Error('Failed to detect Rust host target triple from `rustc -vV`.');
  }
  return match[1].trim();
}

function assertNotSymlink(filePath, label) {
  if (!fs.existsSync(filePath)) return;
  const stat = fs.lstatSync(filePath);
  if (stat.isSymbolicLink()) {
    throw new Error(`Refusing symlink for ${label}: ${filePath}`);
  }
}

const triple = explicitTarget || detectHostTriple();
if (!/^[a-zA-Z0-9_-]+$/.test(triple) || !triple.includes('windows')) {
  throw new Error(`Invalid or non-Windows target triple: ${triple}`);
}

if (!skipBuild) {
  console.log(`[prepare-diskops-sidecar] Building reposlim-diskops (release, target=${triple})...`);
  const cargoArgs = [
    'build',
    '--manifest-path',
    MANIFEST_PATH,
    '--release',
    '--bin',
    'reposlim-diskops',
  ];
  if (explicitTarget) {
    cargoArgs.push('--target', explicitTarget);
  }
  execFileSync('cargo', cargoArgs, { stdio: 'inherit', cwd: ROOT_DIR });
}

const sourceExe = explicitTarget
  ? path.join(ROOT_DIR, 'src-tauri', 'target', explicitTarget, 'release', 'reposlim-diskops.exe')
  : path.join(ROOT_DIR, 'src-tauri', 'target', 'release', 'reposlim-diskops.exe');

assertNotSymlink(sourceExe, 'source helper binary');
if (!fs.existsSync(sourceExe)) {
  throw new Error(`Built helper binary not found: ${sourceExe}`);
}
const sourceStat = fs.lstatSync(sourceExe);
if (!sourceStat.isFile() || sourceStat.size === 0) {
  throw new Error(`Helper binary is not a non-empty regular file: ${sourceExe}`);
}

fs.mkdirSync(BINARIES_DIR, { recursive: true });
assertNotSymlink(BINARIES_DIR, 'binaries directory');

const destExe = path.join(BINARIES_DIR, `reposlim-diskops-${triple}.exe`);
assertNotSymlink(destExe, 'destination sidecar binary');
fs.copyFileSync(sourceExe, destExe);

const sha256 = crypto.createHash('sha256').update(fs.readFileSync(destExe)).digest('hex');
console.log(
  `[prepare-diskops-sidecar] Staged ${path.relative(ROOT_DIR, destExe)} (${sourceStat.size} bytes, sha256=${sha256})`,
);
