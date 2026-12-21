---
name: mac-cleaner
description: >-
  mac-cleaner (맥 청소부 v4.0). Honest macOS storage inspector, blind-spot & updater-loop
  detector, fail-closed cleaner, and metadata-preserving high-speed file relocator.
  Traces file provenance via pkgutil, codesign, xattr, plist, and magic headers (honestly
  reporting 'unknown' when evidence is absent), presents numbered human-readable plans
  (#1, #2...), cleans safely in 1 step, and relocates large folders with xattr/ACL/hardlink
  preservation. Activate on requests like "mac-cleaner", "맥 청소부", "free up Mac storage",
  "저장공간 줄여줘", "시스템 데이터 줄여줘", "what is this file", "이 파일 뭐야",
  "move large folder to external SSD", "updater loop", or "orphan daemon".
---

# mac-cleaner (맥 청소부 v4.0)

## 5 Core Commitments

1. **Human-readable output only (no AI/kernel jargon or raw JSON by default)**
   - Never expose raw kernel/internal jargon (`st_blocks`, `inode`, `wal_checkpoint`, raw JSON) in user-facing summaries.
   - Present every item clearly with **number (`#1, #2...`), identity, location, impact if removed, and recommended action**.
2. **Trace provenance first — honestly say "unknown" when evidence is absent**
   - Chain: `pkgutil` receipts → `codesign` signer → `xattr` download origin → `Info.plist`/LaunchAgents → file magic headers.
   - If no direct OS evidence exists, never guess: report **`unknown (정체 모름)`** with observed facts only, and exclude it from auto-delete.
3. **5-tier safety boundaries (never auto-delete user originals; allow external relocation)**
   - `system_immutable`: macOS SIP/system & `com.apple.*` — NEVER delete, NEVER move.
   - `user_precious`: iPhone/iPad backups, Xcode Archives, Docker VMs, agent worktrees, user-configured protected paths — NEVER auto-delete, external `move #N` allowed.
   - `ephemeral_cache` / `redownloadable_asset`: regenerable caches & local AI models/simulators — safe to clean or relocate after explicit approval.
4. **1-step numbered workflow with explicit pre-approval**
   - `scan`, `inspect`, and preview commands (without `--execute`) are 100% read-only and safe to run autonomously.
   - Destructive or mutating runs (`do ... --execute`, `move ... --execute`, `clean ... --execute`, `sudo` commands) MUST receive explicit user approval first.
5. **Fast, lossless relocation with full macOS metadata fidelity**
   - Same volume: `O(1)` atomic rename.
   - Cross volume (external SSD): parallel 4 MiB streaming + single-pass SHA-256 + native `copyfile` (`xattr`, Finder tags, quarantine, resource forks, ACLs, timestamps) + hardlink topology + `fsync` + checkpoint resume + `undo`.

## Standard Workflow

### A. Full Storage & Blind-Spot Scan
```bash
mac-cleaner scan
```
Summarize the numbered plan (`#1, #2...`), updater loops, orphan daemons, forgotten archives, and Purgeable/blind-spot gap in plain language, then ask which item numbers the user wants to clean or relocate.

### B. 1-Step Cleanup by Plan Number
```bash
mac-cleaner do 1,3            # Dry-run preview (read-only)
mac-cleaner do 1,3 --execute  # Execute after explicit user approval
```
If a system-level orphan daemon requires `sudo`, show the exact command reported by `mac-cleaner` and obtain approval before running it.

### C. Honest File/Folder Provenance Inspection
```bash
mac-cleaner inspect "<path_or_#N>"
```

### D. High-Speed Metadata-Preserving Relocation
```bash
mac-cleaner move #5 /Volumes/SSD              # Preview (O(1) same-vol / parallel cross-vol)
mac-cleaner move #5 /Volumes/SSD --execute    # Execute after approval (add --symlink if needed)
mac-cleaner undo <move_id_or_path> --execute  # Revert cleanly (duplicate undo blocked)
```

## Reference & Verification
- Provenance chain, 5-tier boundaries, and M1–M7 third-party metrics: [references/GUIDE.md](./references/GUIDE.md)
- Optional custom paths (`extra_protected`, `extra_cleanable`, `extra_archive_dirs`): `~/.mac-cleaner/config.json`
