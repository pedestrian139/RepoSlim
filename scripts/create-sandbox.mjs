import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");
const sandboxRoot = path.resolve(process.argv[2] || path.join(repoRoot, "sandbox-mock"));

const isWindows = process.platform === "win32";

/** Apply \\?\ extended-length prefix on Windows when path approaches MAX_PATH. */
function toFsPath(p) {
  const resolved = path.resolve(p);
  if (isWindows && !resolved.startsWith("\\\\?\\") && resolved.length >= 240) {
    return `\\\\?\\${resolved}`;
  }
  return resolved;
}

/** Restore write bits recursively before reset so read-only test fixtures can be removed. */
function makeWritableRecursive(dir) {
  const fsDir = toFsPath(dir);
  if (!fs.existsSync(fsDir)) return;
  const stat = fs.lstatSync(fsDir);
  if (stat.isSymbolicLink()) return;
  if (stat.isDirectory()) {
    for (const entry of fs.readdirSync(fsDir)) {
      makeWritableRecursive(path.join(dir, entry));
    }
  } else {
    try {
      fs.chmodSync(fsDir, 0o666);
    } catch {
      // Ignore permission errors on non-writable edge cases.
    }
  }
}

function writePayload(relPath, content, { readonly = false } = {}) {
  const fullPath = path.join(sandboxRoot, relPath);
  const fsPath = toFsPath(fullPath);
  fs.mkdirSync(toFsPath(path.dirname(fullPath)), { recursive: true });
  fs.writeFileSync(fsPath, content);
  if (readonly) {
    fs.chmodSync(fsPath, 0o444);
  }
  return fullPath;
}

function bytes(kb, fill = "x") {
  return fill.repeat(kb * 1024);
}

function resetSandbox() {
  if (fs.existsSync(toFsPath(sandboxRoot))) {
    makeWritableRecursive(sandboxRoot);
    fs.rmSync(toFsPath(sandboxRoot), { recursive: true, force: true });
  }
  fs.mkdirSync(toFsPath(sandboxRoot), { recursive: true });
}

function buildSandbox() {
  resetSandbox();

  // 1. Valid T1 targets (with mandatory anchors)
  writePayload("valid-node-app/package.json", JSON.stringify({ name: "demo-node" }, null, 2));
  writePayload("valid-node-app/node_modules/lodash/index.js", bytes(16));
  writePayload("valid-node-app/node_modules/readonly-pkg/locked.txt", "readonly-artifact", {
    readonly: true,
  });
  writePayload("valid-node-app/.next/cache/chunk.bin", bytes(8));

  writePayload("valid-rust-app/Cargo.toml", '[package]\nname = "demo-rust"\nversion = "0.1.0"\n');
  writePayload("valid-rust-app/target/debug/app.bin", bytes(32));

  writePayload("valid-python-app/pyproject.toml", '[project]\nname = "demo-py"\n');
  writePayload("valid-python-app/.venv/pyvenv.cfg", "home = /usr/bin\n");
  writePayload("valid-python-app/.venv/lib/site-packages/pkg.py", bytes(12));
  writePayload("valid-python-app/__pycache__/main.cpython-312.pyc", bytes(4));

  writePayload("valid-gradle-app/build.gradle", "plugins { id 'java' }\n");
  writePayload("valid-gradle-app/build/classes/Main.class", bytes(8));

  // 2. Windows long-path T1 target (> 260 chars total)
  writePayload("valid-long-path-node/package.json", JSON.stringify({ name: "long-path-app" }));
  const deepSegments = Array.from({ length: 12 }, (_, i) => `nested_pkg_segment_${String(i).padStart(2, "0")}_padding`);
  const deepFile = writePayload(
    path.join("valid-long-path-node", "node_modules", ...deepSegments, "deep.js"),
    bytes(4),
  );

  // 3. Anchorless traps (same folder name, missing anchor -> MUST NOT be matched/deleted)
  writePayload("trap-anchorless-node/node_modules/important.txt", "keep-me-no-package-json");
  writePayload("trap-anchorless-rust/target/important.txt", "keep-me-no-cargo-toml");
  writePayload("trap-anchorless-venv/.venv/important.txt", "keep-me-no-pyvenv-cfg");

  // 4. Symlink / Junction trap (MUST NOT follow or delete target contents)
  const preciousDir = path.join(sandboxRoot, "precious-external-data");
  writePayload("precious-external-data/do-not-delete.txt", "CRITICAL_USER_DATA");
  writePayload("trap-symlink-node/package.json", JSON.stringify({ name: "symlink-trap" }));
  const linkPath = path.join(sandboxRoot, "trap-symlink-node", "node_modules");
  // Prefer 'junction' on Windows so non-elevated terminals do not hit EPERM.
  fs.symlinkSync(preciousDir, linkPath, isWindows ? "junction" : "dir");

  // 5. Hardcoded blacklist traps (.git, .env, .ssh)
  writePayload("trap-blacklist/.git/HEAD", "ref: refs/heads/main\n");
  writePayload("trap-blacklist/.git/package.json", '{"name":"inside-git"}');
  writePayload("trap-blacklist/.git/node_modules/fake.js", bytes(4));
  writePayload("trap-blacklist/.env", "SECRET_KEY=do_not_touch\n");
  writePayload("trap-blacklist/.ssh/id_ed25519", "FAKE_PRIVATE_KEY\n");

  const linkStat = fs.lstatSync(linkPath);
  if (!linkStat.isSymbolicLink()) {
    throw new Error(`Expected symlink/junction at ${linkPath}`);
  }

  console.log(`[sandbox] Created mock fixtures at: ${sandboxRoot}`);
  console.log(`[sandbox] Link type: ${isWindows ? "junction" : "dir-symlink"} (isSymbolicLink=${linkStat.isSymbolicLink()})`);
  console.log(`[sandbox] Deep path length: ${deepFile.length} chars`);
}

buildSandbox();
