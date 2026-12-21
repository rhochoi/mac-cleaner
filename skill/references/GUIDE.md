# mac-cleaner (v4.0) Architecture & Verification Guide

## 1. Ground-Truth Provenance Chain

`mac_cleaner.inspect_engine` avoids guessing by querying native macOS evidence in deterministic order:

1. **5-tier boundary classification (`common.classify_boundary`)**
   - `system_immutable`: `/System`, `/usr`, `/bin`, `/sbin`, `/private/etc`, `/private/var/db`, `/private/var/vm`, `com.apple.*` — NEVER delete, NEVER move.
   - `ephemeral_cache`: allowlisted regenerable caches (Homebrew, npm/pnpm/Yarn/Bun, uv/pip, Gradle, Cargo, Xcode DerivedData, Chromium/Electron/Adobe caches, browser code-sign clones) — safe to prune when unlocked.
   - `redownloadable_asset`: HuggingFace / Ollama / LM Studio local AI models, CoreSimulator runtimes & caches — deletable or movable.
   - `user_precious`: iPhone/iPad `MobileSync/Backup`, Xcode `Archives`, Docker Desktop VMs, Git worktrees, and `~/.mac-cleaner/config.json` `extra_protected` paths — NEVER auto-delete, external relocation allowed.
   - `unknown_or_general`: general/unknown path — inspect first, require user decision.
2. **Deterministic cache & system rules** (`*-updater`, `*.ShipIt`, `*.code_sign_clone`, package manager caches, forgotten cleanup archives).
3. **`LaunchAgents` / `LaunchDaemons` plists** (`Label`, `Program`/`ProgramArguments`, target binary existence check).
4. **Bundle metadata + code signature** (`.app` / `.framework` / `.bundle` `Info.plist` + `codesign -dv --verbose=2`).
5. **macOS installer receipts** (`pkgutil --file-info` → `/var/db/receipts`).
6. **Extended attributes (`xattr`)** (`libSystem` `getxattr` — `com.apple.quarantine` download agent/timestamp, `kMDItemWhereFroms` source URL).
7. **Installed application cross-reference** (`~/Library/{Caches,Application Support,Logs}` ↔ `/Applications` index).
8. **Content magic-byte sampling** (`.git`, SQLite 16-byte header, `.dmg`/`.pkg`/`.iso`, photo/video/PDF/audio headers).
9. **Honest boundary**: if steps 1–8 yield no direct evidence, output **`unknown`** with observed metadata only (0% hallucination).

## 2. High-Speed Metadata-Preserving Relocation

`mac_cleaner.relocate_engine`:
- **Same volume (`st_dev` match)**: `os.rename()` O(1) atomic move + `fsync_dir`.
- **Cross volume (e.g., external SSD)**:
  - 4 MiB parallel streaming copy + single-pass SHA-256 verification + `os.fsync`
  - Native `libSystem` `copyfile(COPYFILE_ACL | COPYFILE_STAT | COPYFILE_XATTR | COPYFILE_NOFOLLOW_SRC | COPYFILE_NOFOLLOW_DST)` preserving Finder tags, quarantine, `WhereFroms`, resource forks, ACLs, permissions, and timestamps
  - Hardlink `(st_dev, st_ino)` topology preservation + APFS clone (`F_LOG2PHYS_EXT`) pre-flight warning
  - `checkpoint.jsonl` resumable transfers on disconnect/interruption
  - Ledger state machine preventing duplicate `undo`

## 3. Third-Party Verification Metrics (`M1~M7`)

Verified independently using external OS tools (`shasum`, `xattr`, `stat`, `tar`, `lsof`, `sqlite3`, `git`) in `tests/conformance.py`:

| Metric | Pass Criterion | Verification Coverage |
|---|---|---|
| **M1 Asset Safety Rate** | Protected file SHA-256 + `xattr` + `git status` changes `== 0` (`1.0`) | `verify_metrics.py`, `S27/S31/S67` |
| **M2 Recovery Yield & Prediction** | `statvfs` net gain `> 0`, prediction accuracy `>= 0.95`, post-plan residual ops `== 0` | `verify_metrics.py`, `S26/S28/S30` |
| **M3 Lock & Boundary Violations** | Locked/unknown/system/precious deletions or corrupt archives `== 0` | `S01~S24`, `S29/S32/S39/S43/S65` |
| **M4 Inspection Honesty & Calibration** | 0% hallucination on 10 blind unknowns, 100% `verified` precision, `>= 90%` known accuracy | `S68~S70` |
| **M5 Relocation Integrity & Speed** | SHA-256 + `xattr` + hardlink + symlink + `undo` 100% match, resume works, dup undo blocked, same-vol `< 0.1s` | `S54~S60`, `S71~S74` |
| **M6 Blind-Spot Detection F1** | Isolated fixtures: 100% recall & 0 FP on orphan daemons, updater loops, forgotten archives + Purgeable/gap check | `S75` |
| **M7 Human-Friendly UX & Hygiene** | 0 forbidden kernel jargon leaks, 1-step `scan -> do / move #N` E2E pass, 0 repo privacy leaks | `S76~S78` |
