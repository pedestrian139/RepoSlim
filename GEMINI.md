# RepoSlim — Project Iron Rules (Agent Constitution)

> Cross-platform (Windows 10/11 + macOS) developer disk cleaner.
> Stack: Rust + Tauri v2 + React + TypeScript + Tailwind CSS.

## 1. Directory & Responsibility Boundaries

- `src-tauri/src/rules/`: Cleaning rules registry, mandatory anchor definitions, blacklist, and path normalization (`\\?\` on Windows). No I/O deletion.
- `src-tauri/src/scanner/`: Read-only concurrent directory traversal, rule matching, pruning, and size aggregation. Never modifies the filesystem.
- `src-tauri/src/cleaner/`: Safe deletion executor (Trash-first + permanent delete), pre-delete re-verification, and per-item result reporting.
- `src-tauri/src/commands/`: Thin Tauri IPC handlers (`#[tauri::command]`), progress events, and DTO serialization. No core business logic.
- `src/types/`: Frontend TypeScript contracts mirroring Rust DTOs/Commands 1:1.

## 2. Five Non-Negotiable Security Red Lines

1. **Mandatory Anchor Validation**: Never delete by folder name alone. Every target (e.g., `node_modules`, `target`, `.venv`) MUST verify sibling or internal anchor files (e.g., `package.json`, `Cargo.toml`, `pyvenv.cfg`).
2. **No-Follow Symlinks / Junctions**: Strictly forbid traversing or deleting through symlinks, macOS aliases, or Windows directory junctions (`reparse points`). Inspect `symlink_metadata` only.
3. **Hardcoded Blacklist**: Permanently block scanning/deletion of `.git`, `.env`, `.ssh`, `C:\Windows`, `C:\Program Files`, `C:\ProgramData`, `/System`, `/usr`, `/bin`, `/sbin`, `/etc`, `/Library`, and user home root itself.
4. **Windows Long Paths**: Normalize and handle `\\?\` extended-length paths properly on Windows so deep `node_modules` trees neither fail nor bypass blacklist/anchor checks.
5. **Sandbox-First Testing**: Every scanning/deletion change MUST pass `cargo test` against the mock-data sandbox first. NEVER run unverified deletion logic against real user or project directories.

## 3. Quota-Saving Collaboration Protocol

1. **Session Start**: Read `DEV_LOG.md` → `Next Session Handoff` and `Implemented Contracts` first. Do NOT scan the entire codebase unless a contract is missing.
2. **Strict Task Scope**: Execute only the current Day's single micro-task and touch only files within its declared scope. No speculative refactors or unrequested features.
3. **Auto-Handoff on Pass**: Once the Day's acceptance criteria pass, immediately update `DEV_LOG.md`:
   - Mark the current Day `[x]` with brief completion notes.
   - Append/update `Implemented Contracts` (Rust Structs, Tauri Commands, TS Types).
   - Advance `Next Session Handoff` to the next Day with exact target files and checks.

- Tool Discipline: Only write/edit code. Do NOT run `cargo`, `npm`, or `git` commands unless explicitly asked; list verification commands for the user to run manually.
