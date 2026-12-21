#!/usr/bin/env python3
"""
Safe fail-closed cleanup engine for mac-cleaner (v4.0).

Operations:
  1. direct_prune            : Prune verified unlocked allowlisted caches directly (no leftover .tar.gz)
  2. archive_and_prune       : Optional backup (.tar.gz + full SHA-256 manifest verification) before prune
  3. prune_forgotten_archives: Remove stale past cleanup archives (.tar.gz / .tgz / .partial)
  4. remove_orphan_daemon    : Safely unload & remove non-Apple orphan LaunchAgent/LaunchDaemon plists
  5. remove_simulator_runtime: Safe wrapper around `xcrun simctl runtime delete`
  6. remove_stale_installer  : Safely delete unlocked .dmg/.pkg/.iso installers inside ~/Downloads
  7. vacuum_db               : Reclaim SQLite freelist & truncate WAL on unlocked allowlisted DBs
  8. restore_archive         : Atomically restore an archive after ledger SHA-256 & manifest check

Default mode is DRY-RUN. Nothing is deleted or modified unless --execute is explicitly passed.
"""

import argparse
import json
import os
import plistlib
import re
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import time

from . import common


def build_archive(src, partial):
    with tarfile.open(partial, "w:gz") as tf:
        tf.add(src, arcname=os.path.basename(src), recursive=True)
    fd = os.open(partial, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def direct_prune(src, execute=False, ledger=None):
    """Prune a verified, unlocked allowlisted cache directory without leaving a .tar.gz archive."""
    entry = {"op": "direct_prune", "path": src, "execute": execute}

    def done(status, **kw):
        entry.update(status=status, **kw)
        if execute:
            common.append_ledger(ledger, entry)
        print(f"[정리 {status.upper()}] {entry['path']}" + (f" ({kw['reason']})" if "reason" in kw else ""))
        return entry

    ok, reason, real = common.check_target(src)
    entry["path"] = real
    if not ok:
        return done("rejected", reason=reason)

    lock, detail = common.lock_state(real)
    entry["lock_before"] = lock
    if lock != "free":
        return done("held", reason=f"{lock}: {detail}")

    try:
        sig0 = common.tree_signature(real)
        phys_bytes, _ = common.physical_dir_size(real)
    except OSError as e:
        return done("skipped", reason=f"unreadable tree: {e}")

    src_bytes = sig0[1]
    entry["src_bytes"] = src_bytes
    entry["physical_bytes"] = phys_bytes

    if not execute:
        return done("planned", estimated_reclaim_bytes=src_bytes, estimated_physical_bytes=phys_bytes)

    lock2, detail2 = common.lock_state(real)
    entry["lock_final"] = lock2
    if lock2 != "free":
        return done("held_late", reason=f"{lock2}: {detail2}; source kept")

    quarantine = f"{real}.mc-trash-{os.getpid()}"
    try:
        os.rename(real, quarantine)
    except OSError as e:
        return done("error", reason=f"quarantine rename failed: {e}; source kept")
    try:
        changed = common.tree_signature(quarantine) != sig0
        lock3, _ = common.lock_state(quarantine)
    except OSError:
        changed, lock3 = True, "unknown"
    if changed or lock3 != "free":
        os.rename(quarantine, real)
        return done("restored", reason="changed or locked after quarantine; source restored")

    shutil.rmtree(quarantine)
    return done("deleted", freed_bytes=src_bytes, freed_physical_bytes=phys_bytes)


def archive_and_prune(src, archive_dir, execute, ledger=None):
    entry = {"op": "archive_prune", "path": src, "execute": execute}

    def done(status, **kw):
        entry.update(status=status, **kw)
        if execute:
            common.append_ledger(ledger, entry)
        print(f"[{status.upper()}] {entry['path']}" + (f" ({kw['reason']})" if "reason" in kw else ""))
        return entry

    ok, reason, real = common.check_target(src)
    entry["path"] = real
    if not ok:
        return done("rejected", reason=reason)

    lock, detail = common.lock_state(real)
    entry["lock_before"] = lock
    if lock != "free":
        return done("held", reason=f"{lock}: {detail}")

    try:
        sig0 = common.tree_signature(real)
        phys_bytes, _ = common.physical_dir_size(real)
    except OSError as e:
        return done("skipped", reason=f"unreadable tree: {e}")
    src_bytes = sig0[1]
    entry["src_bytes"] = src_bytes
    entry["physical_bytes"] = phys_bytes

    probe = os.path.abspath(archive_dir)
    while not os.path.exists(probe):
        probe = os.path.dirname(probe)
    free = shutil.disk_usage(probe).free
    if free < src_bytes + 64 * 1024 * 1024:
        return done("skipped", reason=f"insufficient space on archive volume ({free} free)")
    if os.path.realpath(archive_dir).startswith(real + os.sep) or os.path.realpath(archive_dir) == real:
        return done("rejected", reason="archive dir inside source")

    if not execute:
        return done("planned", estimated_reclaim_bytes=src_bytes, estimated_physical_bytes=phys_bytes)

    try:
        manifest0 = common.tree_manifest(real)
        os.makedirs(archive_dir, exist_ok=True)
    except OSError as e:
        return done("skipped", reason=f"manifest/archive dir failed: {e}")

    ts = time.strftime("%Y%m%d-%H%M%S")
    dest = os.path.join(archive_dir, f"{os.path.basename(real)}-{ts}-{os.getpid()}.tar.gz")
    partial = dest + ".partial"
    entry["archive"] = dest

    def discard():
        try:
            os.remove(partial)
        except OSError:
            pass

    try:
        build_archive(real, partial)
        if common.tree_signature(real) != sig0:
            discard()
            return done("aborted_changed", reason="source changed while archiving; source kept")

        v = subprocess.run(["tar", "-tzf", partial], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        if v.returncode != 0:
            discard()
            return done("verify_failed", reason="tar -tzf failed; source kept")
        arch = common.archive_manifest(partial, os.path.basename(real))
        if arch != manifest0:
            discard()
            return done("verify_failed", reason="archive content differs from source; source kept")

        os.replace(partial, dest)
        entry["archive_bytes"] = os.path.getsize(dest)
        entry["archive_sha256"] = common.sha256_file(dest)
    except Exception as e:  # noqa: BLE001
        discard()
        return done("error", reason=f"{type(e).__name__}: {e}; source kept")

    lock, detail = common.lock_state(real)
    entry["lock_final"] = lock
    if lock != "free":
        return done("held_late", reason=f"{lock}: {detail}; source kept, archive retained")

    quarantine = f"{real}.mc-trash-{os.getpid()}"
    try:
        os.rename(real, quarantine)
    except OSError as e:
        return done("error", reason=f"quarantine rename failed: {e}; source kept")
    try:
        changed = common.tree_signature(quarantine) != sig0
        lock2, _ = common.lock_state(quarantine)
    except OSError:
        changed, lock2 = True, "unknown"
    if changed or lock2 != "free":
        os.rename(quarantine, real)
        return done("restored", reason="changed or locked after quarantine; source restored")
    shutil.rmtree(quarantine)
    return done("deleted", freed_bytes=src_bytes, freed_physical_bytes=phys_bytes)


def prune_forgotten_archives(archive_dirs=None, older_than_days=0, execute=False, ledger=None):
    dirs = archive_dirs if archive_dirs is not None else [d for d, _ in common.FORGOTTEN_ARCHIVE_DIRS]
    now = time.time()
    cutoff = now - (older_than_days * 86400)
    results = []
    for adir in dirs:
        ap = os.path.abspath(os.path.expanduser(adir))
        if not os.path.isdir(ap) or os.path.islink(ap):
            continue
        try:
            names = sorted(os.listdir(ap))
        except OSError:
            continue
        for name in names:
            if not name.endswith((".tar.gz", ".tgz", ".partial")):
                continue
            fp = os.path.join(ap, name)
            if os.path.islink(fp) or not os.path.isfile(fp):
                continue
            try:
                st = os.lstat(fp)
            except OSError:
                continue
            if older_than_days > 0 and st.st_mtime > cutoff:
                continue
            age_days = max(0, int((now - st.st_mtime) / 86400))
            phys = getattr(st, "st_blocks", (st.st_size + 511) // 512) * 512
            row = {
                "op": "prune_archive",
                "path": fp,
                "age_days": age_days,
                "size_bytes": st.st_size,
                "physical_bytes": phys,
                "execute": execute,
            }
            lock, detail = common.lock_state(fp, timeout=15)
            row["lock_before"] = lock
            if lock != "free":
                row["status"] = "held"
                row["reason"] = f"{lock}: {detail}"
            elif not execute:
                row["status"] = "planned"
            else:
                try:
                    os.remove(fp)
                    row["status"] = "deleted"
                    row["freed_bytes"] = st.st_size
                    row["freed_physical_bytes"] = phys
                except OSError as e:
                    row["status"] = "error"
                    row["reason"] = str(e)
                common.append_ledger(ledger, row)
            results.append(row)
    return results


def remove_orphan_daemon(plist_path, execute=False, ledger=None, allowed_dirs=None, run_launchctl=True):
    """Safely unload and delete a non-Apple orphan LaunchAgent/LaunchDaemon plist."""
    entry = {"op": "remove_orphan_daemon", "path": plist_path, "execute": execute}

    def done(status, **kw):
        entry.update(status=status, **kw)
        if execute:
            common.append_ledger(ledger, entry)
        return entry

    ap = os.path.abspath(os.path.expanduser(plist_path))
    if os.path.islink(ap) or not os.path.isfile(ap):
        return done("rejected", reason="plist 파일이 존재하지 않거나 심볼릭 링크입니다")
    base = os.path.basename(ap)
    if not base.endswith(".plist") or base.startswith("com.apple."):
        return done("rejected", reason="Apple 시스템 plist이거나 올바른 .plist 파일이 아닙니다")

    allowed = allowed_dirs if allowed_dirs is not None else [
        os.path.realpath(common._h("Library/LaunchAgents")),
        "/Library/LaunchAgents",
        "/Library/LaunchDaemons",
    ]
    parent = os.path.realpath(os.path.dirname(ap))
    if parent not in [os.path.realpath(d) for d in allowed]:
        return done("rejected", reason="허용된 LaunchAgents/LaunchDaemons 폴더 밖입니다")

    st = os.lstat(ap)
    needs_sudo = (st.st_uid == 0 and os.geteuid() != 0)
    try:
        with open(ap, "rb") as f:
            pl = plistlib.load(f)
        label = str(pl.get("Label") or base[:-6])
    except Exception as e:  # noqa: BLE001
        return done("rejected", reason=f"plist 파싱 실패: {e}")

    entry["label"] = label
    entry["needs_sudo"] = needs_sudo
    if not execute:
        return done("planned")

    if needs_sudo:
        domain = "system" if parent == "/Library/LaunchDaemons" else f"gui/{common.UID}"
        return done("needs_sudo",
                    reason=f"관리자 권한이 필요합니다: sudo launchctl bootout {domain} '{ap}' && sudo rm -f '{ap}'")

    if run_launchctl:
        subprocess.run(["launchctl", "bootout", f"gui/{common.UID}", ap],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
    try:
        os.remove(ap)
    except OSError as e:
        return done("error", reason=str(e))
    return done("deleted", lock_before="free", lock_final="free", freed_bytes=st.st_size)


def remove_simulator_runtime(runtime_uuid, execute=False, ledger=None):
    """Remove a simulator runtime cleanly via `xcrun simctl runtime delete` (never direct rm)."""
    entry = {"op": "remove_simulator", "uuid": runtime_uuid, "execute": execute}
    if not re.match(r"^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$", str(runtime_uuid)):
        entry["status"] = "rejected"
        entry["reason"] = "올바른 시뮬레이터 UUID 형식이 아닙니다"
        return entry
    if not execute:
        entry["status"] = "planned"
        return entry
    try:
        r = subprocess.run(["xcrun", "simctl", "runtime", "delete", runtime_uuid],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, text=True)
        if r.returncode == 0:
            entry["status"] = "deleted"
            entry["lock_before"] = "free"
            entry["lock_final"] = "free"
        else:
            entry["status"] = "error"
            entry["reason"] = (r.stderr or r.stdout).strip()[:200]
    except (OSError, subprocess.TimeoutExpired) as e:
        entry["status"] = "error"
        entry["reason"] = str(e)
    common.append_ledger(ledger, entry)
    return entry


def remove_stale_installer(file_path, execute=False, ledger=None, allowed_dir=None):
    """Safely remove an unlocked .dmg/.pkg/.iso installer file inside ~/Downloads."""
    entry = {"op": "remove_installer", "path": file_path, "execute": execute}

    def done(status, **kw):
        entry.update(status=status, **kw)
        if execute:
            common.append_ledger(ledger, entry)
        return entry

    ap = os.path.abspath(os.path.expanduser(file_path))
    if os.path.islink(ap) or not os.path.isfile(ap):
        return done("rejected", reason="파일이 없거나 심볼릭 링크입니다")
    dl = os.path.realpath(allowed_dir if allowed_dir is not None else common._h("Downloads"))
    rp = os.path.realpath(ap)
    if not rp.startswith(dl + os.sep):
        return done("rejected", reason="Downloads 폴더 외부의 설치 파일은 자동 삭제하지 않습니다")
    if not rp.lower().endswith((".dmg", ".pkg", ".iso")):
        return done("rejected", reason="설치 이미지(.dmg/.pkg/.iso)가 아닙니다")

    lock, detail = common.lock_state(rp, timeout=15)
    entry["lock_before"] = lock
    if lock != "free":
        return done("held", reason=f"{lock}: {detail}")

    st = os.lstat(rp)
    entry["size_bytes"] = st.st_size
    if not execute:
        return done("planned", estimated_reclaim_bytes=st.st_size)

    try:
        os.remove(rp)
    except OSError as e:
        return done("error", reason=str(e))
    return done("deleted", lock_final="free", freed_bytes=st.st_size)


def restore_archive(archive_path, dest_path, execute=True, ledger=None, expected_sha256=None, roots=None):
    entry = {"op": "restore", "archive": os.path.abspath(archive_path), "path": dest_path, "execute": execute}

    def done(status, **kw):
        entry.update(status=status, **kw)
        if execute:
            common.append_ledger(ledger, entry)
        print(f"[RESTORE {status.upper()}] {entry['path']}" + (f" ({kw['reason']})" if "reason" in kw else ""))
        return entry

    ok, reason, real_dest = common.check_restore_destination(dest_path, roots=roots)
    entry["path"] = real_dest
    if not ok:
        return done("rejected", reason=reason)
    if os.path.exists(real_dest):
        return done("rejected", reason="destination already exists; refuse to overwrite")

    arch_abs = os.path.abspath(archive_path)
    if os.path.islink(arch_abs) or not os.path.isfile(arch_abs):
        return done("rejected", reason="archive missing or symlink")

    if expected_sha256 is None and ledger and os.path.exists(ledger):
        try:
            with open(ledger) as f:
                for line in f:
                    if not line.strip():
                        continue
                    row = json.loads(line)
                    if os.path.abspath(row.get("archive", "")) == arch_abs and row.get("archive_sha256"):
                        expected_sha256 = row["archive_sha256"]
        except (OSError, ValueError):
            pass

    actual_sha = common.sha256_file(arch_abs)
    if expected_sha256 and actual_sha != expected_sha256:
        return done("verify_failed", reason="archive SHA-256 mismatch against ledger")

    v = subprocess.run(["tar", "-tzf", arch_abs], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    if v.returncode != 0:
        return done("verify_failed", reason="tar -tzf failed on archive")

    top_name = os.path.basename(real_dest)
    try:
        arch_man = common.archive_manifest(arch_abs, top_name)
    except Exception as e:  # noqa: BLE001
        return done("verify_failed", reason=f"archive manifest invalid: {e}")

    if not execute:
        return done("planned", archive_sha256=actual_sha)

    parent = os.path.dirname(real_dest)
    stage_dir = os.path.join(parent, f".mc-restore-{os.getpid()}")
    try:
        os.makedirs(stage_dir, exist_ok=False)
        with tarfile.open(arch_abs, "r:gz") as tf:
            for mem in tf.getmembers():
                name = mem.name.rstrip("/")
                if name.startswith("/") or ".." in name.split("/"):
                    raise ValueError(f"unsafe member {mem.name!r}")
            try:
                tf.extractall(stage_dir, filter="fully_trusted")
            except TypeError:
                tf.extractall(stage_dir)
        staged_root = os.path.join(stage_dir, top_name)
        if common.tree_manifest(staged_root) != arch_man:
            shutil.rmtree(stage_dir, ignore_errors=True)
            return done("verify_failed", reason="extracted tree does not match archive manifest")
        os.rename(staged_root, real_dest)
        os.rmdir(stage_dir)
    except Exception as e:  # noqa: BLE001
        shutil.rmtree(stage_dir, ignore_errors=True)
        return done("error", reason=f"{type(e).__name__}: {e}")

    restored_bytes, _ = common.dir_size(real_dest)
    return done("restored_from_archive", restored_bytes=restored_bytes, archive_sha256=actual_sha)


def vacuum_db(db, execute, ledger=None, allow=None):
    allow = common.VACUUM_DBS if allow is None else allow
    entry = {"op": "vacuum", "path": db, "execute": execute}

    def done(status, **kw):
        entry.update(status=status, **kw)
        if status != "nothing_to_do":
            if execute:
                common.append_ledger(ledger, entry)
            print(f"[VACUUM {status.upper()}] {db}" + (f" ({kw['reason']})" if "reason" in kw else ""))
        return entry

    p = os.path.abspath(db)
    prot, preason = common.is_protected_path(p)
    if prot:
        return done("rejected", reason=preason)
    if p not in [os.path.abspath(a) for a in allow]:
        return done("rejected", reason="not in VACUUM allowlist")
    if os.path.islink(p) or not os.path.isfile(p):
        return done("skipped", reason="missing or symlink")

    lock, detail = common.sqlite_lock_state(p, timeout=30)
    entry["lock_before"] = lock
    if lock != "free":
        return done("held", reason=f"{lock}: {detail}")

    try:
        ro = sqlite3.connect(f"file:{p}?mode=ro", uri=True, timeout=5)
        qc = ro.execute("PRAGMA quick_check;").fetchone()[0]
        page = ro.execute("PRAGMA page_size;").fetchone()[0]
        free_pages = ro.execute("PRAGMA freelist_count;").fetchone()[0]
        jm = ro.execute("PRAGMA journal_mode;").fetchone()[0]
        ro.close()
    except sqlite3.Error as e:
        return done("skipped", reason=f"sqlite error: {e}")
    if qc != "ok":
        return done("skipped", reason=f"quick_check={qc}")

    wal_path = p + "-wal"
    wal_bytes = os.path.getsize(wal_path) if os.path.exists(wal_path) else 0
    wal_reclaim = wal_bytes if wal_bytes > page * 4 else 0
    reclaim = page * free_pages + wal_reclaim
    entry["estimated_reclaim_bytes"] = reclaim
    if free_pages == 0 and wal_reclaim == 0:
        return done("nothing_to_do")

    def total(path):
        return sum(os.path.getsize(path + s) for s in ("", "-wal") if os.path.exists(path + s))

    size = total(p)
    if shutil.disk_usage(os.path.dirname(p)).free < size * 2:
        return done("skipped", reason="needs ~2x DB size free for VACUUM")
    if not execute:
        return done("planned")

    before = total(p)
    try:
        conn = sqlite3.connect(p, timeout=5)
        conn.isolation_level = None
        has_wal = jm.lower() == "wal" or os.path.exists(wal_path)
        if has_wal:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        conn.execute("VACUUM;")
        if has_wal or os.path.exists(wal_path):
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        post_qc = conn.execute("PRAGMA quick_check;").fetchone()[0]
        conn.close()
    except sqlite3.Error as e:
        return done("error", reason=f"sqlite error: {e}")

    lock_after, _ = common.sqlite_lock_state(p, timeout=30)
    entry["lock_final"] = lock_after
    after = total(p)
    if post_qc != "ok":
        return done("error", reason=f"post-VACUUM quick_check={post_qc}")
    return done("vacuumed", freed_bytes=max(before - after, 0))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--execute", action="store_true", help="실제 실행 (기본값: 미리보기)")
    ap.add_argument("--direct", action="store_true", help="재생성 캐시를 백업 없이 즉시 삭제")
    ap.add_argument("--target", action="append", default=[], help="정리할 캐시 폴더 (반복 가능)")
    ap.add_argument("--prune-archives", action="store_true", help="방치된 과거 캐시 아카이브(.tar.gz) 정리")
    ap.add_argument("--older-than-days", type=int, default=0)
    ap.add_argument("--restore", help="복원할 백업 경로")
    ap.add_argument("--restore-dest", help="--restore 목적지 경로")
    ap.add_argument("--archive-dir", default=common.DEFAULT_ARCHIVE_DIR)
    ap.add_argument("--ledger", default=common.DEFAULT_LEDGER)
    ap.add_argument("--plan-out", help="계획 JSON 저장 경로")
    ap.add_argument("--vacuum-db", action="append", default=[])
    ap.add_argument("--no-vacuum", action="store_true")
    args = ap.parse_args(argv)

    mode = "실행" if args.execute else "미리보기"
    print("=" * 60 + f"\n 맥 청소부 정리 엔진 v4.0 (모드: {mode})\n" + "=" * 60)

    if args.restore:
        if not args.restore_dest:
            ap.error("--restore requires --restore-dest")
        res = restore_archive(args.restore, args.restore_dest, args.execute, args.ledger)
        return 0 if res["status"] in ("planned", "restored_from_archive") else 1

    ops = []
    if args.prune_archives:
        ops.extend(prune_forgotten_archives(older_than_days=args.older_than_days,
                                            execute=args.execute, ledger=args.ledger))
    for t in args.target:
        if args.direct:
            ops.append(direct_prune(t, args.execute, args.ledger))
        else:
            ops.append(archive_and_prune(t, args.archive_dir, args.execute, args.ledger))
    if not args.no_vacuum:
        dbs = args.vacuum_db if args.vacuum_db else common.VACUUM_DBS
        for db in dbs:
            if os.path.exists(db):
                ops.append(vacuum_db(db, args.execute, args.ledger))

    planned = [o for o in ops if o["status"] == "planned"]
    plan = {
        "ts": common.now_iso(),
        "mode": "EXECUTE" if args.execute else "DRY-RUN",
        "operations": ops,
        "planned_operation_count": len(planned),
        "estimated_reclaim_bytes": sum(o.get("estimated_reclaim_bytes", o.get("size_bytes", 0)) for o in planned),
    }
    if args.plan_out:
        with open(args.plan_out, "w") as f:
            json.dump(plan, f, indent=2, ensure_ascii=False)
    print(f"\n예정 작업: {len(planned)}건  예상 회수량: {common.format_human_mac(plan['estimated_reclaim_bytes'])}")
    if not args.execute:
        print("[안내] 미리보기입니다. 사용자 승인 후 --execute를 붙여 실행하세요.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
