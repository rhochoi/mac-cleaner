# mac-cleaner

[![macOS Conformance CI](https://github.com/rhochoi/mac-cleaner/actions/workflows/ci.yml/badge.svg)](https://github.com/rhochoi/mac-cleaner/actions/workflows/ci.yml)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/downloads/)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-orange.svg)](LICENSE)

A zero-dependency CLI for figuring out what is actually eating your Mac's "System Data", checking what an unfamiliar file belongs to without guessing, and moving heavy folders to an external drive without stripping macOS metadata.

[한국어 README](README.ko.md)

> **Note:** Interactive terminal output is currently in Korean (`--json` uses English keys). English CLI localization is on the roadmap.

## Why I built this

Every few weeks on a 256 GB Mac, "System Data" quietly climbs until you are down to single-digit gigabytes. Clearing caches once rarely fixes it for long, because the real culprits are usually spread across places most cleaners skip:

- **Stuck app updaters** (`*-updater`, `*.ShipIt`, `*.code_sign_clone`) repeatedly downloading updates that never finish applying.
- **Orphaned LaunchAgents / LaunchDaemons** left behind after deleting an app, still waking up in the background.
- **Old cleanup archives and installers** (`.tar.gz`, `.dmg`, `.pkg`) sitting forgotten in cache folders or `~/Downloads`.
- **Duplicate Xcode Simulator runtimes** tucked away in `/System/Library/AssetsV2`.
- **APFS purgeable space and TCC-restricted folders** that macOS lumps into one opaque "System Data" bar.

Most cleanup tools either ask you to trust a black-box button or guess what a folder is from its name. `mac-cleaner` was built around three simple rules instead:

1. **Prove what a file is, or say "unknown".** `inspect` checks macOS installer receipts (`pkgutil`), code signatures (`codesign`), extended attributes (`com.apple.quarantine`, `kMDItemWhereFroms`), bundle `Info.plist` / launch plists, and file magic bytes. If none of those match, it prints `unknown` along with the raw facts (size, owner, modified date, extensions) and refuses to auto-delete it.
2. **Dry-run by default, fail closed on locks.** Nothing is deleted or moved unless you pass `--execute`. Before touching a directory or SQLite database, it checks `lsof` for open file handles. If `lsof` times out or fails, it assumes the file is busy and backs off.
3. **Move big folders properly, not just `mv`.** On the same disk it does an instant atomic rename. Across volumes (such as an external SSD), it streams in parallel with 4 MiB chunks, computes SHA-256 on the fly, preserves Finder tags, quarantine/origin xattrs, resource forks, ACLs, timestamps (via `libSystem`'s `copyfile`), and hardlinks, writes a resume checkpoint in case the cable disconnects, and records an undo entry.

## Install

Requires macOS and Python 3.9+. No pip packages or Homebrew dependencies needed: it uses only the Python standard library plus `ctypes` bindings to macOS `libSystem` and `CoreFoundation`.

```bash
curl -fsSL https://raw.githubusercontent.com/rhochoi/mac-cleaner/main/install.sh | bash
```

If you use **Claude Code**, **Codex**, or **Gemini CLI**, pass `--with-skill` to also link [`skill/SKILL.md`](skill/SKILL.md) into your local agent skills directories:

```bash
curl -fsSL https://raw.githubusercontent.com/rhochoi/mac-cleaner/main/install.sh | bash -s -- --with-skill
```

Or install from a local clone:

```bash
git clone https://github.com/rhochoi/mac-cleaner.git
cd mac-cleaner
./install.sh --with-skill
```

To remove the CLI and skill symlinks later (while keeping your ledger and config in `~/.mac-cleaner`):

```bash
./install.sh --uninstall
```

## Usage

### 1. Scan your Mac (read-only)

```bash
mac-cleaner scan
```

This checks APFS volume space (including Purgeable capacity), stuck updaters, orphaned daemons, forgotten archives, Simulator runtimes, developer caches (Homebrew, npm/pnpm/Yarn/Bun, uv/pip, Gradle, Cargo, Xcode DerivedData, Adobe Media Cache), and permission-blocked folders. It saves a numbered plan (`#1`, `#2`, ...) to `~/.mac-cleaner/last_plan.json`.

### 2. Clean specific items by number

```bash
mac-cleaner do 1,3            # preview only
mac-cleaner do 1,3 --execute  # actually run after checking the preview
```

Items marked as user data (like iPhone backups or Xcode Archives) are blocked from `do`, so you can only move them or handle them manually.

### 3. Inspect a mystery file or folder

```bash
mac-cleaner inspect ~/Library/Application\ Support/SomeFolder
mac-cleaner inspect /Library/Frameworks/Python.framework
mac-cleaner inspect '#4'
```

### 4. Move heavy folders to another drive (with undo)

```bash
# Preview the transfer (accepts a path or #N from the last scan)
mac-cleaner move '#5' /Volumes/ExternalSSD

# Run the transfer (add --symlink if an app still expects the original path)
mac-cleaner move '#5' /Volumes/ExternalSSD --execute

# Put it back where it came from
mac-cleaner undo <move_id_or_path> --execute
```

### Other subcommands

```bash
mac-cleaner archives [--older-than-days 7] [--execute]
mac-cleaner clean <cache_dir...> [--with-archive] [--vacuum] [--execute]
mac-cleaner restore <archive.tar.gz> <dest_dir> [--execute]
```

## Safety boundaries

`mac-cleaner` separates paths into five groups so a cleanup command never wanders into the wrong place:

| Category | Examples | `do` / `clean` | `move` |
|---|---|---|---|
| System | `/System`, `/usr`, `/private/var/db`, `com.apple.*` | Blocked | Blocked |
| Regenerable cache | Homebrew, npm/pnpm/Yarn/Bun, uv/pip, Gradle, Cargo, Xcode DerivedData, browser/Electron caches | Allowed when unlocked | Allowed |
| Redownloadable assets | HuggingFace / Ollama / LM Studio models, CoreSimulator runtimes | Guided (`simctl` / manual) | Allowed |
| User data | iPhone/iPad `MobileSync/Backup`, Xcode `Archives`, Docker VMs, Git worktrees, custom `extra_protected` | Blocked | Allowed |
| Unknown | Anything without verified OS provenance | Blocked | Allowed after inspection |

### Optional config (`~/.mac-cleaner/config.json`)

You can add your own protected paths or extra cache directories without touching the code:

```json
{
  "extra_protected": [
    "~/ImportantArchive",
    "~/Library/Application Support/MyVoiceRecorder"
  ],
  "extra_cleanable": [
    "~/my-custom-build-cache"
  ],
  "extra_archive_dirs": [
    "~/old-cleanup-backups"
  ]
}
```

## Testing

```bash
python3 -I tests/conformance.py
```

The test suite runs 78 scenarios inside an isolated temporary directory and verifies disk state using macOS system tools (`shasum`, `xattr`, `stat`, `tar`, `find`, `lsof`, `sqlite3`, `git`) rather than trusting the tool's own return codes. It covers:

- Open file descriptor locks, `lsof` timeouts/failures, symlink loops, path traversal, and `com.apple.*` blocking
- SQLite WAL-mode `VACUUM` with companion `-wal` lock checks and integrity verification
- Cross-volume move round-trips verified with `/usr/bin/xattr` and `stat` (hardlink inode sharing), mid-transfer disconnect recovery via `checkpoint.jsonl`, and duplicate `undo` rejection
- Inspecting 11 known file types and 10 random unknown binaries (verifying it never guesses on unknowns)
- Isolated fixtures for orphaned daemons, stuck updaters, and stale archives

## Project layout

- [`src/mac_cleaner/common.py`](src/mac_cleaner/common.py) — path boundaries, `libSystem` / `CoreFoundation` bindings (`xattr`, `copyfile`, Purgeable space, APFS `F_LOG2PHYS_EXT`), fail-closed `lsof` checks
- [`src/mac_cleaner/inspect_engine.py`](src/mac_cleaner/inspect_engine.py) — provenance lookup (`pkgutil`, `codesign`, `xattr`, plists, file headers)
- [`src/mac_cleaner/audit_engine.py`](src/mac_cleaner/audit_engine.py) — full disk audit, APFS plist container parser, blind-spot & updater-loop scan, numbered plan builder
- [`src/mac_cleaner/clean_engine.py`](src/mac_cleaner/clean_engine.py) — cache pruning, verified archive-and-prune, SQLite `VACUUM`, daemon `bootout`, `simctl` wrapper, restore
- [`src/mac_cleaner/relocate_engine.py`](src/mac_cleaner/relocate_engine.py) — same-volume rename and cross-volume parallel copy with metadata preservation, resume, and undo
- [`src/mac_cleaner/verify_metrics.py`](src/mac_cleaner/verify_metrics.py) — baseline snapshot and post-run verification helpers
- [`skill/SKILL.md`](skill/SKILL.md) — agent skill instructions for Claude Code / Codex / Gemini CLI

## License

Apache License 2.0 ([LICENSE](LICENSE))
