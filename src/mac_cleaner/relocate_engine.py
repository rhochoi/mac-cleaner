#!/usr/bin/env python3
"""
mac-cleaner (v4.0) High-Speed Lossless Relocation Engine.

Features:
  * Same volume (st_dev match): O(1) atomic os.rename() (< 0.01s, 0 extra space) + fsync_dir.
  * Cross volume (e.g. internal SSD -> external SSD):
      - 4 MiB parallel streaming copy + single-pass SHA-256 on the fly + os.fsync
      - Native macOS copyfile(COPYFILE_ACL|STAT|XATTR|NOFOLLOW) preserving Finder tags,
        quarantine, WhereFroms, resource forks, ACLs, permissions & timestamps
      - (st_dev, st_ino) hardlink topology preservation + APFS clone expansion warning
      - Checkpoint/resume (--resume) across interrupted transfers
  * Symlink offload mode (--mode symlink) with fail-closed guards on unsafe paths.
  * State-machine undo (prevents duplicate undo).
"""

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import json
import os
import shutil
import stat
import sys
import threading
import time
import uuid

from . import common
from . import inspect_engine

CHUNK_SIZE = 4 * 1024 * 1024


def _validate_relocate(src, dest, mode):
    src_abs = os.path.abspath(os.path.expanduser(src))
    if not os.path.lexists(src_abs):
        return (False, "원본 경로가 존재하지 않습니다", None, None)
    if os.path.islink(src_abs):
        return (False, "원본이 심볼릭 링크입니다(안전상 이동 거부)", None, None)
    src_real = os.path.realpath(src_abs)
    if os.path.ismount(src_real):
        return (False, "마운트 포인트 자체는 이동할 수 없습니다", None, None)

    sys_imm, sreason = common.is_system_immutable(src_real)
    if sys_imm:
        return (False, sreason, None, None)

    is_dir = os.path.isdir(src_real)
    if mode == "symlink":
        sym_ok, sym_reason = inspect_engine._check_symlink_move_allowed(src_real, is_dir)
        if not sym_ok:
            return (False, f"심볼릭 링크 이동 불가: {sym_reason}", None, None)

    dest_abs = os.path.abspath(os.path.expanduser(dest))
    if os.path.isdir(dest_abs):
        final_dest = os.path.join(os.path.realpath(dest_abs), os.path.basename(src_real))
    else:
        parent = os.path.dirname(dest_abs)
        if not os.path.isdir(parent) or os.path.islink(parent):
            return (False, f"목적지 상위 폴더가 없거나 심볼릭 링크입니다: {parent}", None, None)
        final_dest = os.path.join(os.path.realpath(parent), os.path.basename(dest_abs))

    if os.path.lexists(final_dest):
        return (False, f"목적지에 이미 같은 이름이 존재합니다(덮어쓰기 방지): {final_dest}", None, None)
    if final_dest == src_real or final_dest.startswith(src_real + os.sep):
        return (False, "목적지가 원본 내부에 있을 수 없습니다", None, None)

    return (True, "ok", src_real, final_dest)


def _copy_file_with_metadata_and_hash(src_file, dst_file, progress_cb=None):
    h = hashlib.sha256()
    copied = 0
    with open(src_file, "rb") as rf, open(dst_file, "wb") as wf:
        while True:
            buf = rf.read(CHUNK_SIZE)
            if not buf:
                break
            h.update(buf)
            wf.write(buf)
            copied += len(buf)
            if progress_cb:
                progress_cb(len(buf))
        wf.flush()
        os.fsync(wf.fileno())
    common.copy_macos_metadata(src_file, dst_file)
    src_xattrs = common.xattr_digest_map(src_file)
    return (copied, h.hexdigest(), src_xattrs)


def _verify_file_integrity(dst_file, expected_sha, expected_xattrs):
    actual_sha = common.sha256_file(dst_file, bufsize=CHUNK_SIZE)
    if actual_sha != expected_sha:
        return (False, f"content sha mismatch ({actual_sha[:12]} != {expected_sha[:12]})")
    actual_xattrs = common.xattr_digest_map(dst_file)
    if expected_xattrs and actual_xattrs != expected_xattrs:
        missing = sorted(set(expected_xattrs) - set(actual_xattrs))
        diff = sorted(k for k in expected_xattrs if k in actual_xattrs and actual_xattrs[k] != expected_xattrs[k])
        return (False, f"xattr mismatch (missing={missing}, diff={diff})")
    return (True, actual_sha)


def _collect_plan_items(src_real):
    if os.path.isfile(src_real):
        st = os.lstat(src_real)
        return {
            "is_dir": False, "dirs": [], "links": [],
            "files": [(".", src_real, st.st_size, st.st_mtime_ns, stat.S_IMODE(st.st_mode))],
            "hardlinks": [], "total_bytes": st.st_size, "entry_count": 1,
        }
    dirs, links, files, hardlinks = [], [], [], []
    seen_inodes = {}
    total_bytes = count = 0
    for rel, ap in common._walk_entries(src_real, strict=True):
        st = os.lstat(ap)
        count += 1
        mode = stat.S_IMODE(st.st_mode)
        if stat.S_ISLNK(st.st_mode):
            links.append((rel, ap, os.readlink(ap)))
        elif stat.S_ISDIR(st.st_mode):
            dirs.append((rel, ap, mode))
        elif stat.S_ISREG(st.st_mode):
            if st.st_nlink > 1:
                key = (st.st_dev, st.st_ino)
                if key in seen_inodes:
                    hardlinks.append((rel, seen_inodes[key]))
                    continue
                seen_inodes[key] = rel
            files.append((rel, ap, st.st_size, st.st_mtime_ns, mode))
            total_bytes += st.st_size
        elif stat.S_ISSOCK(st.st_mode) or stat.S_ISFIFO(st.st_mode):
            continue
        else:
            raise OSError(f"지원하지 않는 특수 파일: {ap}")
    return {
        "is_dir": True, "dirs": dirs, "links": links, "files": files,
        "hardlinks": hardlinks, "total_bytes": total_bytes, "entry_count": count,
    }


def _single_file_sig(path):
    st = os.lstat(path)
    return (1, st.st_size, st.st_mtime_ns)


def _stage_dir_for(dst_parent, src_real, final_dest):
    key = hashlib.sha256(f"{src_real}->{final_dest}".encode("utf-8")).hexdigest()[:12]
    return os.path.join(dst_parent, f".mac-cleaner-stage-{key}")


def _load_checkpoint(ckpt_path):
    done = {}
    if not os.path.isfile(ckpt_path):
        return done
    try:
        with open(ckpt_path) as f:
            for line in f:
                if not line.strip():
                    continue
                row = json.loads(line)
                if "rel" in row and "sha256" in row:
                    done[row["rel"]] = row
    except (OSError, ValueError):
        pass
    return done


def _append_checkpoint(ckpt_path, lock_obj, row):
    with lock_obj:
        with open(ckpt_path, "a") as f:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
            f.flush()
            os.fsync(f.fileno())


def relocate(src, dest, mode="move", execute=False, ledger=common.DEFAULT_LEDGER,
             workers=4, show_progress=True, force_cross_volume=False, resume=True):
    move_id = uuid.uuid4().hex[:10]
    entry = {
        "op": "relocate", "move_id": move_id,
        "src": src, "dest": dest, "mode": mode, "execute": execute,
    }

    def finish(status, **kw):
        entry.update(status=status, **kw)
        if execute and ledger:
            common.append_ledger(ledger, entry)
        return entry

    if mode not in ("move", "symlink"):
        return finish("rejected", reason=f"지원하지 않는 이동 모드: {mode}")

    ok, reason, src_real, final_dest = _validate_relocate(src, dest, mode)
    if not ok:
        return finish("rejected", reason=reason)
    entry["src"] = src_real
    entry["dest"] = final_dest

    lock, detail = common.lock_state(src_real)
    entry["lock_before"] = lock
    if lock != "free":
        return finish("held", reason=f"사용 중이라 이동을 중단했습니다 ({lock}: {detail})")

    try:
        plan = _collect_plan_items(src_real)
        sig0 = common.tree_signature(src_real) if plan["is_dir"] else _single_file_sig(src_real)
        phys_bytes = common.dir_stats(src_real)["physical_bytes"]
    except OSError as e:
        return finish("skipped", reason=f"원본 읽기 오류: {e}")

    src_dev = os.lstat(src_real).st_dev
    dst_parent = os.path.dirname(final_dest)
    dst_dev = os.lstat(dst_parent).st_dev
    same_volume = (src_dev == dst_dev) and not force_cross_volume

    clones = {"clone_files": 0, "clone_shared_bytes": 0}
    if not same_volume and plan["is_dir"]:
        clones = common.detect_apfs_clones(src_real, sample_limit=1000)

    method = "same_volume_atomic_rename" if same_volume else "cross_volume_parallel_verified"
    entry.update(
        method=method, same_volume=same_volume,
        total_bytes=plan["total_bytes"], physical_bytes=phys_bytes,
        entry_count=plan["entry_count"], hardlink_count=len(plan["hardlinks"]),
        apfs_clone_files=clones["clone_files"],
    )
    if clones["clone_files"] > 0:
        entry["apfs_clone_warning"] = (
            f"APFS 복제 파일 {clones['clone_files']}건이 있어 다른 디스크로 옮기면 "
            f"약 {common.format_human_mac(clones['clone_shared_bytes'])}가 추가로 차지될 수 있습니다."
        )

    if not same_volume:
        free = shutil.disk_usage(dst_parent).free
        if free < plan["total_bytes"] + 64 * 1024 * 1024:
            return finish(
                "skipped",
                reason=f"목적지 용량 부족 (필요 {common.format_human_mac(plan['total_bytes'])}, 여유 {common.format_human_mac(free)})",
            )

    if not execute:
        return finish("planned")

    t0 = time.monotonic()

    if same_volume:
        lock2, detail2 = common.lock_state(src_real)
        entry["lock_final"] = lock2
        if lock2 != "free":
            return finish("held_late", reason=f"이동 직전 잠금 감지: {detail2}")
        try:
            os.rename(src_real, final_dest)
            if mode == "symlink":
                os.symlink(final_dest, src_real)
            common.fsync_dir(dst_parent)
            common.fsync_dir(os.path.dirname(src_real))
        except OSError as e:
            return finish("error", reason=f"이동 실패: {e}")
        elapsed = max(time.monotonic() - t0, 1e-4)
        return finish(
            "relocated",
            elapsed_sec=round(elapsed, 4),
            speed_mbps=round((plan["total_bytes"] / (1024 * 1024)) / elapsed, 1) if plan["total_bytes"] else 0.0,
        )

    stage_parent = _stage_dir_for(dst_parent, src_real, final_dest)
    staged_target = os.path.join(stage_parent, os.path.basename(final_dest))
    ckpt_path = os.path.join(stage_parent, "checkpoint.jsonl")
    ckpt_lock = threading.Lock()
    resumed_files = 0

    try:
        if not resume and os.path.exists(stage_parent):
            shutil.rmtree(stage_parent, ignore_errors=True)
        os.makedirs(stage_parent, exist_ok=True)
        prior_ckpt = _load_checkpoint(ckpt_path) if resume else {}

        if plan["is_dir"]:
            for rel, _ap, _dmode in plan["dirs"]:
                tp = staged_target if rel == "." else os.path.join(staged_target, rel)
                os.makedirs(tp, exist_ok=True)
            for rel, ap, ltarget in plan["links"]:
                lp = os.path.join(staged_target, rel)
                if not os.path.lexists(lp):
                    os.symlink(ltarget, lp)
                    common.copy_macos_metadata(ap, lp)

        prog_lock = threading.Lock()
        prog_state = {"done": 0, "last_print": 0.0}
        total_b = max(plan["total_bytes"], 1)

        def on_chunk(n):
            if not show_progress or plan["total_bytes"] < 50 * 1024 * 1024:
                return
            with prog_lock:
                prog_state["done"] += n
                now = time.monotonic()
                if now - prog_state["last_print"] >= 0.5:
                    pct = min(100.0, prog_state["done"] * 100.0 / total_b)
                    mbps = (prog_state["done"] / (1024 * 1024)) / max(now - t0, 1e-3)
                    print(f"  복사 중... {pct:5.1f}% ({common.format_human_mac(prog_state['done'])} / "
                          f"{common.format_human_mac(plan['total_bytes'])}, {mbps:.0f} MB/s)",
                          file=sys.stderr, flush=True)
                    prog_state["last_print"] = now

        src_records = {}
        to_copy = []
        for rel, ap, sz, mtime_ns, _fm in plan["files"]:
            dp = staged_target if not plan["is_dir"] else os.path.join(staged_target, rel)
            prev = prior_ckpt.get(rel)
            if (prev and os.path.isfile(dp) and not os.path.islink(dp)
                    and prev.get("size") == sz and prev.get("mtime_ns") == mtime_ns
                    and os.path.getsize(dp) == sz):
                resumed_files += 1
                src_records[rel] = (dp, prev["sha256"], prev.get("xattrs", {}))
                on_chunk(sz)
            else:
                to_copy.append((rel, ap, dp, sz, mtime_ns))

        max_w = max(1, min(workers, len(to_copy) or 1))
        if to_copy:
            with ThreadPoolExecutor(max_workers=max_w) as ex:
                fut_map = {
                    ex.submit(_copy_file_with_metadata_and_hash, ap, dp, on_chunk): (rel, dp, sz, mtime_ns)
                    for rel, ap, dp, sz, mtime_ns in to_copy
                }
                for fut in as_completed(fut_map):
                    rel, dp, sz, mtime_ns = fut_map[fut]
                    _copied, digest, xmap = fut.result()
                    src_records[rel] = (dp, digest, xmap)
                    _append_checkpoint(ckpt_path, ckpt_lock, {
                        "rel": rel, "size": sz, "mtime_ns": mtime_ns, "sha256": digest, "xattrs": xmap,
                    })

        if plan["is_dir"] and plan["hardlinks"]:
            for rel, target_rel in plan["hardlinks"]:
                dst_link = os.path.join(staged_target, rel)
                dst_orig = os.path.join(staged_target, target_rel)
                if os.path.lexists(dst_link):
                    os.unlink(dst_link)
                os.link(dst_orig, dst_link)

        cur_sig = common.tree_signature(src_real) if plan["is_dir"] else _single_file_sig(src_real)
        if cur_sig != sig0:
            shutil.rmtree(stage_parent, ignore_errors=True)
            return finish("aborted_changed", reason="복사 도중 원본이 변경되어 이동을 중단했습니다(원본 보존)")

        verify_w = max(1, min(workers, len(src_records) or 1))
        with ThreadPoolExecutor(max_workers=verify_w) as ex:
            vfuts = {
                ex.submit(_verify_file_integrity, dp, expected_sha, expected_xattrs): rel
                for rel, (dp, expected_sha, expected_xattrs) in src_records.items()
            }
            for fut in as_completed(vfuts):
                rel = vfuts[fut]
                matched, vdetail = fut.result()
                if not matched:
                    shutil.rmtree(stage_parent, ignore_errors=True)
                    return finish("verify_failed", reason=f"복사본 검증 실패({rel}: {vdetail}); 원본을 그대로 유지했습니다")

        if plan["is_dir"]:
            for rel, ap, _dmode in reversed(plan["dirs"]):
                tp = staged_target if rel == "." else os.path.join(staged_target, rel)
                common.copy_macos_metadata(ap, tp)
                common.fsync_dir(tp)

        os.rename(staged_target, final_dest)
        common.fsync_dir(dst_parent)
        shutil.rmtree(stage_parent, ignore_errors=True)
    except Exception as e:  # noqa: BLE001
        if not os.path.isfile(ckpt_path):
            shutil.rmtree(stage_parent, ignore_errors=True)
        return finish("error", reason=f"복사/검증 오류({type(e).__name__}: {e}); 원본은 안전하게 보존됨",
                      resumable=os.path.isfile(ckpt_path))

    lock2, detail2 = common.lock_state(src_real)
    entry["lock_final"] = lock2
    try:
        unchanged = (common.tree_signature(src_real) if plan["is_dir"] else _single_file_sig(src_real)) == sig0
    except OSError:
        unchanged = False

    if lock2 != "free" or not unchanged:
        return finish(
            "copied_kept_source",
            reason=f"복사는 완료되었으나 직전 변경/잠금({detail2})이 감지되어 원본을 삭제하지 않고 남겨두었습니다",
        )

    if plan["is_dir"]:
        shutil.rmtree(src_real)
    else:
        os.remove(src_real)
    if mode == "symlink":
        os.symlink(final_dest, src_real)
    common.fsync_dir(os.path.dirname(src_real))

    elapsed = max(time.monotonic() - t0, 1e-4)
    mh = hashlib.sha256(
        json.dumps(sorted((r, sha) for r, (_dp, sha, _x) in src_records.items())).encode()
    ).hexdigest()
    return finish(
        "relocated",
        elapsed_sec=round(elapsed, 3),
        speed_mbps=round((plan["total_bytes"] / (1024 * 1024)) / elapsed, 1) if plan["total_bytes"] else 0.0,
        resumed_files=resumed_files,
        manifest_sha256=mh,
    )


def undo_relocate(query, execute=False, ledger=common.DEFAULT_LEDGER, workers=4, force_cross_volume=False):
    if not ledger or not os.path.exists(ledger):
        return {"op": "undo_relocate", "status": "rejected", "reason": "이동 원장(ledger)이 없습니다"}
    q_abs = os.path.abspath(os.path.expanduser(query))
    match = None
    undone_ids = set()
    with open(ledger) as f:
        for line in f:
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if row.get("op") == "undo_relocate" and row.get("status") == "undone" and row.get("move_id"):
                undone_ids.add(row["move_id"])
            if row.get("op") == "relocate" and row.get("status") == "relocated":
                if query == row.get("move_id") or q_abs in (row.get("src"), row.get("dest")):
                    match = row
    if not match:
        return {"op": "undo_relocate", "status": "rejected", "reason": f"일치하는 이동 기록을 찾지 못했습니다: {query}"}
    if match["move_id"] in undone_ids:
        return {"op": "undo_relocate", "status": "rejected", "reason": f"이미 되돌리기가 완료된 이동 기록입니다 (move_id={match['move_id']})"}

    orig_src = match["src"]
    moved_dest = match["dest"]
    was_symlink = match.get("mode") == "symlink"

    if not os.path.lexists(moved_dest):
        return {"op": "undo_relocate", "status": "rejected", "reason": f"이동된 대상이 현재 경로에 없습니다: {moved_dest}"}

    if was_symlink:
        if not os.path.islink(orig_src) or os.readlink(orig_src) != moved_dest:
            return {"op": "undo_relocate", "status": "rejected", "reason": "원래 자리의 심볼릭 링크가 변경되어 자동 복원을 중단했습니다"}
    elif os.path.lexists(orig_src):
        return {"op": "undo_relocate", "status": "rejected", "reason": f"원래 자리에 이미 다른 파일이 있습니다: {orig_src}"}

    if not execute:
        return {
            "op": "undo_relocate", "status": "planned",
            "move_id": match["move_id"], "from": moved_dest, "to": orig_src, "was_symlink": was_symlink,
        }

    if was_symlink:
        os.unlink(orig_src)
    res = relocate(moved_dest, orig_src, mode="move", execute=True, ledger=ledger,
                   workers=workers, show_progress=False, force_cross_volume=force_cross_volume)
    if res["status"] != "relocated":
        if was_symlink and not os.path.lexists(orig_src):
            os.symlink(moved_dest, orig_src)
        return {"op": "undo_relocate", "status": res["status"], "reason": res.get("reason", "복원 실패")}

    out = {
        "op": "undo_relocate", "status": "undone", "execute": True,
        "move_id": match["move_id"], "restored_to": orig_src, "from_dest": moved_dest,
        "elapsed_sec": res.get("elapsed_sec"),
    }
    common.append_ledger(ledger, out)
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description="mac-cleaner 고속·안전 위치 이동 엔진 (기본값: 미리보기)")
    ap.add_argument("src", nargs="?")
    ap.add_argument("dest", nargs="?")
    ap.add_argument("--mode", choices=("move", "symlink"), default="move")
    ap.add_argument("--undo")
    ap.add_argument("--no-resume", action="store_true")
    ap.add_argument("--execute", action="store_true")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--ledger", default=common.DEFAULT_LEDGER)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)

    if a.undo:
        res = undo_relocate(a.undo, execute=a.execute, ledger=a.ledger, workers=a.workers)
    else:
        if not a.src or not a.dest:
            ap.error("src와 dest 경로를 모두 입력하거나 --undo를 사용하세요.")
        res = relocate(a.src, a.dest, mode=a.mode, execute=a.execute, ledger=a.ledger,
                       workers=a.workers, resume=not a.no_resume)

    if a.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        st = res["status"]
        if st == "planned":
            if res.get("op") == "undo_relocate":
                print(f"[미리보기] 되돌리기 예정: {res['from']}  ->  {res['to']}")
            else:
                speed_hint = "즉시 완료(같은 디스크 내 이동, 추가 공간 불필요)" if res["same_volume"] else "병렬 고속 복사 + 확장속성·하드링크·무결성 검증 후 이동"
                print(f"[미리보기] 이동 예정 ({'바로가기 유지 이동' if res['mode'] == 'symlink' else '순수 이동'})")
                print(f"  • 원본  : {res['src']}")
                print(f"  • 목적지: {res['dest']}")
                print(f"  • 크기  : {common.format_human_mac(res['physical_bytes'])} ({res['entry_count']:,}개 항목)")
                print(f"  • 방식  : {speed_hint}")
                if res.get("apfs_clone_warning"):
                    print(f"  • 주의  : {res['apfs_clone_warning']}")
            print("  -> 실제 실행하려면 --execute 옵션을 붙이세요.")
        elif st == "relocated":
            print(f"[이동 완료] {res['src']}  ->  {res['dest']}  "
                  f"({common.format_human_mac(res['total_bytes'])}, {res['elapsed_sec']}초, 이동번호={res['move_id']})")
        elif st == "undone":
            print(f"[되돌리기 완료] 원래 위치({res['restored_to']})로 복원했습니다.")
        else:
            print(f"[{st.upper()}] {res.get('reason', '')}")
    return 0 if res["status"] in ("planned", "relocated", "undone") else 1
