# mac-cleaner (맥 청소부)

[![macOS Conformance CI](https://github.com/rhochoi/mac-cleaner/actions/workflows/ci.yml/badge.svg)](https://github.com/rhochoi/mac-cleaner/actions/workflows/ci.yml)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/downloads/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen.svg)](#architecture)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-orange.svg)](LICENSE)

> **Honest macOS storage inspector, blind-spot & updater-loop detector, fail-closed cleaner, and metadata-preserving high-speed file relocator — zero external dependencies, plus an AI Agent Skill.**

[한국어 설명서 (README.ko.md)](README.ko.md)

---

## Why `mac-cleaner`?

Most macOS disk cleaners do two risky things: they **guess** what a folder is from its name, and they hide **why** your "System Data" keeps growing back every week.

`mac-cleaner` takes a ground-truth engineering approach:

1. **Honest provenance tracing (0% hallucination on unknowns)**
   Queries native macOS metadata in order: `pkgutil` receipts → `codesign` signer → `xattr` (`com.apple.quarantine` & `kMDItemWhereFroms`) → `Info.plist`/LaunchAgents → file magic bytes. If no direct OS evidence exists, it **explicitly says "unknown"** and blocks auto-deletion.
2. **Finds the real "System Data" blind spots**
   Detects Electron/Squirrel **updater infinite loops** (`*-updater`, `*.ShipIt`, `*.code_sign_clone`), **orphan LaunchAgents/LaunchDaemons** left behind by deleted apps, **forgotten cleanup archives** (`.tar.gz`), duplicate **Xcode Simulator runtimes**, **APFS Purgeable space** (`NSURLVolumeAvailableCapacityForImportantUsageKey`), and **TCC/permission blind-spot gaps**.
3. **5-tier fail-closed safety boundaries**
   Every write/delete defaults to **DRY-RUN**, checks live file locks via `lsof` (failing **closed** on timeout/error), quarantines before deleting, and separates `system_immutable` from `user_precious` (so your backups & archives are protected from auto-delete, while still allowed to relocate to an external SSD).
4. **Fast, macOS-native metadata-preserving relocation**
   - Same volume: `O(1)` atomic rename (`< 0.1s`).
   - Cross volume (external SSD): 4 MiB parallel streaming + single-pass SHA-256 + native `libSystem` `copyfile(ACL | STAT | XATTR)` (preserving Finder tags, quarantine, `WhereFroms`, resource forks, ACLs, timestamps) + hardlink inode topology + APFS clone warning + `checkpoint.jsonl` resume + `undo`.
5. **1-step human-friendly CLI + AI Agent Skill**
   `scan` creates a numbered action plan (`#1, #2...`) written in plain language — run `mac-cleaner do 1,3 --execute` or `mac-cleaner move #5 /Volumes/SSD --execute`. Also ships with a portable Agent Skill ([`skill/SKILL.md`](skill/SKILL.md)) for **Gemini, Codex, and Claude Code**.

---

## Quick Start

### Option 1: One-line install (macOS, Python 3.9+, zero pip downloads)

```bash
curl -fsSL https://raw.githubusercontent.com/rhochoi/mac-cleaner/main/install.sh | bash
```

To also link the AI Agent Skill into `~/.gemini/config/skills`, `~/.codex/skills`, and `~/.claude/skills`:

```bash
curl -fsSL https://raw.githubusercontent.com/rhochoi/mac-cleaner/main/install.sh | bash -s -- --with-skill
```

### Option 2: From a local clone

```bash
git clone https://github.com/rhochoi/mac-cleaner.git
cd mac-cleaner
./install.sh --with-skill
```

---

## Usage

### 1. Full diagnostic & numbered action plan (100% read-only)

```bash
mac-cleaner scan
```

Produces a plain-language report covering:
- Disk usage, APFS Purgeable space, and unmeasured/TCC blind-spot gap
- Auto-updater infinite loops (`*-updater`, `*.ShipIt`, `*.code_sign_clone`)
- Orphan LaunchAgents / LaunchDaemons (apps deleted, background plists still firing)
- Forgotten `.tar.gz` archives & old `.dmg`/`.pkg` installers in `~/Downloads`
- Xcode Simulator runtimes & regenerable developer caches (Homebrew, npm/pnpm/Yarn/Bun, uv/pip, Gradle, Cargo, Xcode DerivedData, Adobe Media Cache)
- Numbered Action Plan (`#1, #2...`) saved to `~/.mac-cleaner/last_plan.json`

### 2. Clean chosen items in 1 step

```bash
mac-cleaner do 1,3            # Dry-run preview (deletes nothing)
mac-cleaner do 1,3 --execute  # Execute after reviewing preview
```

### 3. Inspect any mystery file or folder honestly

```bash
mac-cleaner inspect ~/Library/Application\ Support/SomeFolder
mac-cleaner inspect /Library/Frameworks/Python.framework
mac-cleaner inspect '#4'
```

### 4. Relocate heavy folders fast & losslessly (with Undo)

```bash
# Preview move (supports #N from scan plan or any path)
mac-cleaner move '#5' /Volumes/ExternalSSD

# Execute move (add --symlink if an app still expects the original path)
mac-cleaner move '#5' /Volumes/ExternalSSD --execute

# Revert cleanly to original location (duplicate undo is blocked automatically)
mac-cleaner undo <move_id_or_path> --execute
```

### 5. Other commands

```bash
mac-cleaner archives [--older-than-days 7] [--execute]
mac-cleaner clean <allowlisted_cache_dir...> [--with-archive] [--vacuum] [--execute]
mac-cleaner restore <archive.tar.gz> <dest_dir> [--execute]
```

---

## 5-Tier Safety Boundaries

| Tier | Examples | Auto-Delete (`do`/`clean`) | Relocate (`move`) |
|---|---|---|---|
| **1. `system_immutable`** | `/System`, `/usr`, `/private/var/db`, `com.apple.*` | Blocked | Blocked |
| **2. `ephemeral_cache`** | Homebrew, npm/pnpm/Yarn/Bun, uv/pip, Gradle, Cargo, Xcode DerivedData, browser/Electron caches | Allowed (when unlocked) | Allowed |
| **3. `redownloadable_asset`** | HuggingFace / Ollama / LM Studio models, CoreSimulator runtimes | Guided (`simctl` / manual) | Allowed |
| **4. `user_precious`** | iPhone/iPad `MobileSync/Backup`, Xcode `Archives`, Docker VMs, Git worktrees, `extra_protected` | **Blocked** | **Allowed** |
| **5. `unknown_or_general`** | Anything without verified OS provenance | **Blocked** | Allowed (with inspection) |

### Custom Configuration (`~/.mac-cleaner/config.json`)

Optionally add your own protected or cleanable paths without modifying source code:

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

---

## Verification (`78/78` Adversarial Conformance Suite)

`tests/conformance.py` verifies **7 objective third-party metrics (`M1–M7`)** using external macOS tools (`shasum`, `xattr`, `stat`, `tar`, `find`, `lsof`, `sqlite3`, `git`) inside isolated temporary sandboxes — never trusting the engine's self-report.

```bash
python3 -I tests/conformance.py
```

| Metric | What is Proven | Pass Criterion |
|---|---|---|
| **M1 Asset Safety** | Protected file SHA-256 + `xattr` digests + `git status` | `1.0` (0 byte or xattr changes) |
| **M2 Recovery Yield** | `statvfs` net reclaim, dry-run prediction accuracy, idempotency | Yield `> 0`, accuracy `>= 95%`, residual ops `== 0` |
| **M3 Lock & Boundary Guard** | Fail-closed `lsof` (open fd / timeout / missing binary), symlink loops, WAL locks, `com.apple.*` guard | `0` violations |
| **M4 Inspection Calibration** | Blind golden corpus (11 known + 10 unknown random binary items) | **`0%` unknown hallucination**, `100%` verified precision |
| **M5 Relocation Fidelity** | External `/usr/bin/xattr` + `shasum` + `stat` hardlink inode sharing + disconnect resume + duplicate undo block + O(1) speed | `100%` fidelity, same-vol `< 0.1s` |
| **M6 Blind-Spot Detection F1** | Isolated fixtures for orphan daemons, updater loops, forgotten archives + APFS Purgeable & gap | `F1 = 1.0` (100% recall, 0 FP) |
| **M7 Human UX & Repo Hygiene** | Forbidden kernel jargon linter + 1-step `scan → do / move #N` E2E + zero hardcoded personal paths | `0` leaks |

---

## Architecture

- Zero third-party Python dependencies (pure Python 3.9+ standard library + direct `ctypes` bindings to macOS `/usr/lib/libSystem.B.dylib` and `CoreFoundation.framework`).
- Package layout:
  - [`src/mac_cleaner/common.py`](src/mac_cleaner/common.py) — 5-tier boundary guard, native `xattr`/`copyfile`/CoreFoundation Purgeable/APFS `F_LOG2PHYS_EXT` clone detection, fail-closed `lsof` locking
  - [`src/mac_cleaner/inspect_engine.py`](src/mac_cleaner/inspect_engine.py) — Provenance chain (`pkgutil`, `codesign`, `xattr`, `Info.plist`, magic bytes) with honest `unknown` boundary
  - [`src/mac_cleaner/audit_engine.py`](src/mac_cleaner/audit_engine.py) — Full storage scan, updater loops, orphan daemons, forgotten archives, Simulator runtimes, Purgeable/TCC gap, numbered plan generator
  - [`src/mac_cleaner/clean_engine.py`](src/mac_cleaner/clean_engine.py) — Fail-closed direct prune, verified archive-and-prune, SQLite WAL-safe VACUUM, orphan daemon bootout, `simctl` wrapper, atomic restore
  - [`src/mac_cleaner/relocate_engine.py`](src/mac_cleaner/relocate_engine.py) — O(1) same-volume rename & parallel cross-volume streaming move with metadata/hardlink fidelity, checkpoint resume, and state-machine `undo`
  - [`src/mac_cleaner/verify_metrics.py`](src/mac_cleaner/verify_metrics.py) — Objective `M1–M7` measurement & scoring engine
  - [`skill/SKILL.md`](skill/SKILL.md) — Portable AI Agent Skill definition

---

## License

Apache License 2.0 — see [LICENSE](LICENSE).
