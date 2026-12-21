#!/usr/bin/env python3
"""
mac-cleaner (v4.0) Universal macOS Storage & Blind-Spot Audit Engine -- 100% read-only.
"""

from concurrent.futures import ThreadPoolExecutor
import glob
import json
import os
import plistlib
import re
import stat
import subprocess
import sys
import time
from datetime import datetime, timezone

from . import common

STALE_DAYS = 90
MIN_FOOTPRINT_BYTES = 10 * 1024 * 1024
ARCHIVE_STALE_DAYS = 7

_SUITE_VENDORS = {
    "adobe": {
        "label": "Adobe",
        "app_keywords": ("adobe", "photoshop", "illustrator", "premiere", "acrobat", "lightroom", "indesign", "after effects"),
        "residual_dirs": ["/Users/Shared/Adobe", "/Users/Shared/AdobeGCData", "/Library/Application Support/Adobe"],
    },
    "malwarebytes": {
        "label": "Malwarebytes",
        "app_keywords": ("malwarebytes",),
        "residual_dirs": ["/Library/Application Support/Malwarebytes"],
    },
    "avast": {
        "label": "Avast",
        "app_keywords": ("avast",),
        "residual_dirs": ["/Library/Application Support/Avast"],
    },
    "norton": {
        "label": "Norton",
        "app_keywords": ("norton", "symantec"),
        "residual_dirs": ["/Library/Application Support/Symantec"],
    },
    "mcafee": {
        "label": "McAfee",
        "app_keywords": ("mcafee",),
        "residual_dirs": ["/Library/Application Support/McAfee"],
    },
}


def _parse_mdls_date(val):
    val = val.strip().strip('"')
    if not val or val == "(null)":
        return ("never_recorded", None, None)
    try:
        dt = datetime.strptime(val, "%Y-%m-%d %H:%M:%S %z")
    except ValueError:
        return ("unknown", val, None)
    return ("used", dt.isoformat(), (datetime.now(timezone.utc) - dt).days)


def last_used(path):
    try:
        out = subprocess.run(["mdls", "-raw", "-name", "kMDItemLastUsedDate", path],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15, text=True)
    except (OSError, subprocess.TimeoutExpired):
        return ("unknown", None, None)
    if out.returncode != 0:
        return ("unknown", None, None)
    return _parse_mdls_date(out.stdout)


def batch_app_metadata(app_paths):
    if not app_paths:
        return {}
    cmd = [
        "mdls",
        "-name", "kMDItemLastUsedDate",
        "-name", "kMDItemLogicalSize",
        "-name", "kMDItemPhysicalSize",
    ] + list(app_paths)
    try:
        out = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20, text=True)
    except (OSError, subprocess.TimeoutExpired):
        return {}
    if out.returncode != 0:
        return {}
    lines = out.stdout.splitlines()
    if len(lines) != len(app_paths) * 3:
        return {}
    meta = {}
    for i, p in enumerate(app_paths):
        chunk = lines[i * 3:(i + 1) * 3]
        kv = {}
        for line in chunk:
            if "=" in line:
                k, v = line.split("=", 1)
                kv[k.strip()] = v.strip()
        status, iso, days = _parse_mdls_date(kv.get("kMDItemLastUsedDate", ""))
        try:
            lsize = int(kv.get("kMDItemLogicalSize", ""))
        except ValueError:
            lsize = None
        try:
            psize = int(kv.get("kMDItemPhysicalSize", ""))
        except ValueError:
            psize = None
        meta[p] = {
            "status": status, "last_used": iso, "days": days,
            "logical_bytes": lsize, "physical_bytes": psize,
        }
    return meta


def audit_applications(running_procs=None):
    app_dir = "/Applications"
    res = []
    if not os.path.isdir(app_dir):
        return res
    running_blob = "\n".join(p["comm"] for p in (running_procs or []))
    apps = [
        os.path.join(app_dir, item)
        for item in sorted(os.listdir(app_dir))
        if item.endswith(".app") and os.path.isdir(os.path.join(app_dir, item))
    ]
    batch = batch_app_metadata(apps)
    missing = [
        p for p in apps
        if not batch.get(p) or batch[p]["logical_bytes"] is None or batch[p]["physical_bytes"] is None
    ]
    fallback_stats = {}
    if missing:
        with ThreadPoolExecutor(max_workers=8) as ex:
            fallback_stats = dict(zip(missing, ex.map(common.dir_stats, missing)))

    for p in apps:
        item = os.path.basename(p)
        m = batch.get(p)
        if m and m["logical_bytes"] is not None and m["physical_bytes"] is not None:
            lsize, psize, errs = m["logical_bytes"], m["physical_bytes"], 0
            status, iso, days = m["status"], m["last_used"], m["days"]
        else:
            st = fallback_stats[p]
            lsize, psize, errs = st["logical_bytes"], st["physical_bytes"], st["errors"]
            status, iso, days = (m["status"], m["last_used"], m["days"]) if m else last_used(p)
        res.append({
            "name": item, "path": p,
            "size_bytes": lsize, "physical_bytes": psize,
            "size_human": common.format_bytes(psize or lsize),
            "size_mac": common.format_human_mac(psize or lsize),
            "running": (p + "/Contents/") in running_blob,
            "last_used_status": status, "last_used": iso, "days_since_use": days,
            "stale": status == "never_recorded" or (days is not None and days > STALE_DAYS),
            "read_errors": errs,
            "note": "참고용 정보입니다(자동 삭제 금지).",
        })
    return sorted(res, key=lambda x: x["physical_bytes"] or x["size_bytes"], reverse=True)


def audit_sqlite(open_snapshot=None):
    res = []
    if open_snapshot is None:
        open_snapshot = common.snapshot_open_paths()
    for db in common.VACUUM_DBS:
        if not os.path.exists(db):
            continue
        row = {"db_path": db}
        lock_st, holders = common.match_open_holders(db, open_snapshot)
        row["lock_status"] = lock_st
        if holders:
            row["held_by_pids"] = holders
        try:
            hdr = common.read_sqlite_header(db)
            page, free, jm = hdr["page_size"], hdr["freelist_pages"], hdr["journal_mode"]
            db_bytes = os.path.getsize(db)
            wal_bytes = os.path.getsize(db + "-wal") if os.path.exists(db + "-wal") else 0
            freelist_bytes = page * free
            wal_reclaim = wal_bytes if wal_bytes > page * 4 else 0
            reclaim = freelist_bytes + wal_reclaim
            row.update(
                total_bytes=db_bytes + wal_bytes, db_bytes=db_bytes, wal_bytes=wal_bytes,
                freelist_pages=free, page_size=page, journal_mode=jm,
                freelist_bytes=freelist_bytes, reclaimable_bytes=reclaim,
                reclaimable_human=common.format_bytes(reclaim),
                reclaimable_mac=common.format_human_mac(reclaim),
            )
        except Exception as e:  # noqa: BLE001
            row["error"] = f"{type(e).__name__}: {e}"
        res.append(row)
    return sorted(res, key=lambda x: x.get("reclaimable_bytes", -1), reverse=True)


def classify_pattern(path):
    base = os.path.basename(path)
    if base.endswith(".ShipIt") or base.endswith("-updater"):
        return "pattern_1_electron_updater"
    if base.endswith(".code_sign_clone"):
        return "pattern_2_code_sign_clone"
    if "/C/clang" in path or base == "ModuleCache":
        return "pattern_3_compiler_module_cache"
    if ("Service Worker/CacheStorage" in path
            or base in ("Code Cache", "Code Cache.noindex", "Cache.noindex",
                        "GPUCache", "DawnCache", "ShaderCache", "Cache_Data")):
        return "pattern_4_chromium_electron_cache"
    return "general_cache"


def _audit_single_root(item, open_snapshot):
    path, desc, cleanable, allow_self, boundary = item
    if not os.path.isdir(path):
        return None
    if cleanable and not allow_self:
        lsize = psize = errs = 0
        children = []
        child_dirs = []
        seen_inodes = set()
        try:
            with os.scandir(path) as it:
                for ch in it:
                    try:
                        if ch.is_symlink():
                            continue
                        if ch.is_dir(follow_symlinks=False):
                            if not common.is_protected_path(ch.path)[0]:
                                child_dirs.append(ch.path)
                        else:
                            st = ch.stat(follow_symlinks=False)
                            if stat.S_ISREG(st.st_mode):
                                if st.st_nlink > 1:
                                    key = (st.st_dev, st.st_ino)
                                    if key in seen_inodes:
                                        continue
                                    seen_inodes.add(key)
                                lsize += st.st_size
                                psize += getattr(st, "st_blocks", (st.st_size + 511) // 512) * 512
                    except OSError:
                        errs += 1
        except OSError:
            errs += 1
        if child_dirs:
            with ThreadPoolExecutor(max_workers=8) as ex:
                cstats = list(ex.map(common.dir_stats, child_dirs))
            for cpath, cst in zip(child_dirs, cstats):
                cl, cp, cerr = cst["logical_bytes"], cst["physical_bytes"], cst["errors"]
                lsize += cl; psize += cp; errs += cerr
                if max(cl, cp) > MIN_FOOTPRINT_BYTES:
                    clock, cholders = common.match_open_holders(cpath, open_snapshot)
                    children.append({
                        "name": os.path.basename(cpath), "path": cpath,
                        "size_bytes": cl, "physical_bytes": cp,
                        "size_human": common.format_bytes(cp or cl),
                        "size_mac": common.format_human_mac(cp or cl),
                        "pattern": classify_pattern(cpath), "targetable": True,
                        "lock_status": clock, "held_by_pids": cholders, "read_errors": cerr,
                    })
    else:
        st = common.dir_stats(path)
        lsize, psize, errs = st["logical_bytes"], st["physical_bytes"], st["errors"]
        children = None

    if max(lsize, psize) <= MIN_FOOTPRINT_BYTES:
        return None
    lock_st, holders = common.match_open_holders(path, open_snapshot)
    entry = {
        "path": path, "description": desc, "boundary": boundary,
        "size_bytes": lsize, "physical_bytes": psize,
        "size_human": common.format_bytes(psize or lsize),
        "size_mac": common.format_human_mac(psize or lsize),
        "cleanable": cleanable, "targetable": bool(cleanable and allow_self),
        "pattern": classify_pattern(path) if cleanable else "report_only",
        "lock_status": lock_st, "read_errors": errs,
    }
    if holders:
        entry["held_by_pids"] = holders
    if children is not None:
        entry["targetable_children"] = sorted(
            children, key=lambda x: x["physical_bytes"] or x["size_bytes"], reverse=True
        )
    return entry


def audit_leftovers(open_snapshot=None):
    if open_snapshot is None:
        open_snapshot = common.snapshot_open_paths()
    eff_roots = common.effective_cleanable_roots()
    items = (
        [(p, d, True, allow_self, "ephemeral_cache") for p, d, allow_self in eff_roots]
        + [(p, d, False, False, "user_precious") for p, d in common.REPORT_ONLY]
        + [(p, d, False, False, "redownloadable_asset") for p, d in common.REDOWNLOADABLE_ASSETS]
    )
    out = []
    with ThreadPoolExecutor(max_workers=8) as ex:
        results = list(ex.map(lambda it: _audit_single_root(it, open_snapshot), items))
    for r in results:
        if r is not None:
            out.append(r)
    return sorted(out, key=lambda x: x["physical_bytes"] or x["size_bytes"], reverse=True)


def _launchctl_user_jobs():
    jobs = {}
    try:
        r = subprocess.run(["launchctl", "list"],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=4, text=True)
        if r.returncode != 0:
            return jobs
        for line in r.stdout.splitlines()[1:]:
            parts = line.split("\t")
            if len(parts) == 3:
                pid_s, status_s, label = parts
                pid = None if pid_s == "-" else pid_s
                try:
                    status = int(status_s)
                except ValueError:
                    status = 0
                jobs[label] = (pid, status)
    except (OSError, subprocess.TimeoutExpired):
        pass
    return jobs


def audit_updater_loops(running_procs=None, app_index=None, caches_dir=None, darwin_base=None,
                        spotify_update_dir=None, min_bytes=20 * 1024 * 1024):
    loops = []
    running_procs = running_procs or []
    running_blob = "\n".join(p["comm"] for p in running_procs)
    app_index = app_index or {"by_bundle": {}, "by_name": {}, "apps": []}

    cdir = caches_dir if caches_dir is not None else common._h("Library/Caches")
    if cdir and os.path.isdir(cdir):
        try:
            entries = sorted(os.listdir(cdir))
        except OSError:
            entries = []
        for name in entries:
            if not (name.endswith("-updater") or name.endswith(".ShipIt")):
                continue
            p = os.path.join(cdir, name)
            if not os.path.isdir(p) or os.path.islink(p):
                continue
            st = common.dir_stats(p)
            phys = st["physical_bytes"] or st["logical_bytes"]
            if phys < min_bytes:
                continue
            app_name = pending_ver = None
            app_running = False
            detail = "업데이트 설치 파일이 캐시에 쌓여 있습니다."

            if name.endswith(".ShipIt"):
                bid = name[:-len(".ShipIt")]
                plist_p = os.path.join(p, "ShipItState.plist")
                if os.path.isfile(plist_p):
                    try:
                        with open(plist_p, "rb") as f:
                            raw = f.read()
                        try:
                            pl = plistlib.loads(raw)
                        except Exception:
                            pl = json.loads(raw.decode("utf-8", errors="replace"))
                        tb = pl.get("targetBundleURL", "")
                        if tb:
                            m = re.search(r"/([^/]+\.app)", tb)
                            if m:
                                app_name = m.group(1)[:-4]
                    except Exception:
                        pass
                info = app_index["by_bundle"].get(bid.lower())
                if info:
                    app_name = info["name"]
                    app_running = (info["path"] + "/Contents/") in running_blob
                shipit_alive = any("ShipIt" in pr["comm"] and (not app_name or app_name in pr["comm"]) for pr in running_procs)
                if shipit_alive or app_running:
                    detail = f"{app_name or bid} 앱이 켜져 있어 업데이터가 종료만 기다리며 대기 중입니다."
                else:
                    detail = f"{app_name or bid}의 업데이트 임시 파일이 남아 있습니다."
            else:
                stem = name[:-len("-updater")]
                info = app_index["by_name"].get(stem.lower())
                app_name = info["name"] if info else stem
                if info:
                    app_running = (info["path"] + "/Contents/") in running_blob
                uinfo = os.path.join(p, "pending", "update-info.json")
                if os.path.isfile(uinfo):
                    try:
                        pending_ver = json.load(open(uinfo)).get("fileName")
                    except Exception:
                        pass
                has_dup = os.path.isfile(os.path.join(p, "update.zip")) and os.path.isdir(os.path.join(p, "pending"))
                if has_dup:
                    detail = f"{app_name} 업데이트 파일이 2벌 중복 저장되어 반복 다운로드 중입니다."
                elif app_running:
                    detail = f"{app_name} 앱이 켜진 채 업데이트 대기 중이라 캐시만 지워도 곧 다시 받습니다."

            loops.append({
                "kind": "app_updater", "app_name": app_name or name, "path": p,
                "physical_bytes": phys, "size_mac": common.format_human_mac(phys),
                "app_running": app_running, "pending_file": pending_ver, "detail": detail,
                "recommendation": (
                    f"계속 쓸 앱이면 '{app_name or name}'을 ⌘Q로 완전 종료 후 재실행(업데이트 완료), "
                    f"안 쓰는 앱이면 앱 본체와 함께 삭제하세요."
                ),
            })

    sp_upd = spotify_update_dir if spotify_update_dir is not None else common._h("Library/Application Support/Spotify/PersistentCache/Update")
    if sp_upd and os.path.isdir(sp_upd):
        st = common.dir_stats(sp_upd)
        phys = st["physical_bytes"] or st["logical_bytes"]
        if phys >= min_bytes:
            ujson = os.path.join(sp_upd, "update.json")
            ver_info = ""
            if os.path.isfile(ujson):
                try:
                    j = json.load(open(ujson))
                    ver_info = f" ({j.get('version_from', '?')} → {j.get('version_to', '?')})"
                except Exception:
                    pass
            sp_running = "/Applications/Spotify.app/Contents/" in running_blob
            loops.append({
                "kind": "spotify_updater", "app_name": "Spotify", "path": sp_upd,
                "physical_bytes": phys, "size_mac": common.format_human_mac(phys),
                "app_running": sp_running,
                "detail": f"Spotify 자동업데이트 패키지{ver_info}가 적용 대기 중입니다.",
                "recommendation": "Spotify를 ⌘Q로 완전 종료 후 재실행하면 업데이트가 적용되고 정리됩니다.",
            })

    dbase = darwin_base if darwin_base is not None else common.darwin_user_base()
    if dbase:
        x_dir = os.path.join(dbase, "X")
        if os.path.isdir(x_dir):
            for p in sorted(glob.glob(os.path.join(x_dir, "*.code_sign_clone"))):
                try:
                    subs = [d for d in os.listdir(p) if os.path.isdir(os.path.join(p, d))]
                except OSError:
                    continue
                if len(subs) >= 2:
                    st = common.dir_stats(p)
                    phys = st["physical_bytes"] or st["logical_bytes"]
                    loops.append({
                        "kind": "code_sign_clone_dup",
                        "app_name": os.path.basename(p).replace(".code_sign_clone", ""),
                        "path": p, "physical_bytes": phys,
                        "size_mac": common.format_human_mac(phys), "copies": len(subs),
                        "detail": f"브라우저 서명 확인용 복제본이 {len(subs)}벌 쌓여 있습니다(구버전 잔여물).",
                        "recommendation": "브라우저를 ⌘Q로 재시작하거나 구버전 복제본 폴더를 정리하세요.",
                    })

    return sorted(loops, key=lambda x: x["physical_bytes"], reverse=True)


def audit_orphan_daemons(app_index=None, running_procs=None, scan_dirs=None, launchctl_jobs=None):
    app_index = app_index or {"apps": [], "by_bundle": {}, "by_name": {}}
    installed_names = " ".join(
        f"{a['name']} {a.get('display_name', '')} {a.get('bundle_id') or ''}".lower()
        for a in app_index.get("apps", [])
    )
    running_blob = "\n".join(p["comm"] for p in (running_procs or []))
    if launchctl_jobs is None:
        launchctl_jobs = _launchctl_user_jobs() if scan_dirs is None else {}

    if scan_dirs is None:
        scan_dirs = [
            (common._h("Library/LaunchAgents"), "user", False),
            ("/Library/LaunchAgents", "system_agent", True),
            ("/Library/LaunchDaemons", "system_daemon", True),
        ]
    orphans = []
    seen_vendor_residuals = set()
    generic_bins = ("/bin/sh", "/bin/bash", "/bin/zsh", "/usr/bin/env", "/usr/bin/open",
                    "/usr/bin/python3", "/usr/bin/sandbox-exec")

    for d, scope, needs_sudo in scan_dirs:
        if not os.path.isdir(d):
            continue
        try:
            files = sorted(os.listdir(d))
        except OSError:
            continue
        for fname in files:
            if not fname.endswith(".plist") or fname.startswith("com.apple."):
                continue
            ppath = os.path.join(d, fname)
            if os.path.islink(ppath) or not os.path.isfile(ppath):
                continue
            try:
                with open(ppath, "rb") as f:
                    pl = plistlib.load(f)
            except Exception:
                continue
            label = str(pl.get("Label") or fname[:-6])
            prog = pl.get("Program")
            if not prog:
                pargs = pl.get("ProgramArguments")
                if isinstance(pargs, list) and pargs:
                    prog = str(pargs[0])
            prog = str(prog) if prog else ""

            reason = vendor_label = None
            residual_dirs = []

            if prog.startswith("/") and prog not in generic_bins and not os.path.exists(prog):
                reason = f"연결된 실행 파일이 사라짐 ({prog})"

            low_key = (label + " " + fname + " " + prog).lower()
            for vkey, vinfo in _SUITE_VENDORS.items():
                if vkey in low_key:
                    has_app = any(kw in installed_names for kw in vinfo["app_keywords"])
                    if not has_app:
                        vendor_label = vinfo["label"]
                        reason = f"{vinfo['label']} 앱이 설치되어 있지 않은 유령 백그라운드 항목"
                        if scan_dirs is None:
                            for rd in vinfo["residual_dirs"]:
                                if os.path.exists(rd) and rd not in seen_vendor_residuals:
                                    seen_vendor_residuals.add(rd)
                                    residual_dirs.append(rd)
                    break

            loaded_info = launchctl_jobs.get(label)
            if reason:
                orphans.append({
                    "label": label, "plist_path": ppath, "program": prog or None,
                    "scope": scope, "needs_sudo": needs_sudo, "vendor": vendor_label,
                    "running": bool(prog and prog in running_blob),
                    "loaded_in_launchd": loaded_info is not None,
                    "last_exit_status": loaded_info[1] if loaded_info else None,
                    "reason": reason, "residual_dirs": residual_dirs,
                })
    return orphans


def audit_forgotten_archives(archive_dirs=None, downloads_dir=None, system_leftover_patterns=None,
                             min_archive_bytes=1 * 1024 * 1024, min_installer_bytes=30 * 1024 * 1024):
    items = []
    now = time.time()

    adirs = archive_dirs if archive_dirs is not None else common.FORGOTTEN_ARCHIVE_DIRS
    for adir, desc in adirs:
        if not os.path.isdir(adir):
            continue
        try:
            entries = [e for e in os.listdir(adir) if not e.startswith(".")]
        except OSError:
            continue
        if not entries:
            continue
        st = common.dir_stats(adir)
        phys = st["physical_bytes"] or st["logical_bytes"]
        if phys < min_archive_bytes:
            continue
        mtimes = []
        for e in entries:
            try:
                mtimes.append(os.lstat(os.path.join(adir, e)).st_mtime)
            except OSError:
                pass
        oldest_days = int((now - min(mtimes)) / 86400) if mtimes else 0
        items.append({
            "kind": "cleanup_archive_dir", "path": adir, "description": desc,
            "file_count": len(entries), "oldest_age_days": oldest_days,
            "physical_bytes": phys, "size_mac": common.format_human_mac(phys),
            "needs_sudo": False,
            "stale": oldest_days >= ARCHIVE_STALE_DAYS or phys >= 100 * 1024 * 1024,
            "recommendation": "복원할 일이 없는 과거 캐시 백업이라면 바로 지워도 안전합니다.",
        })

    sys_pats = system_leftover_patterns if system_leftover_patterns is not None else [
        ("/Users/Shared/Previously Relocated Items*", "macOS 업그레이드 시 격리된 구버전 비호환 파일", True),
        ("/System/Volumes/Data/.adobeTemp", "Adobe 구버전 설치 임시 잔여 폴더", True),
    ]
    for pat, desc, sudo_req in sys_pats:
        for p in sorted(glob.glob(pat)):
            if not os.path.isdir(p) or os.path.islink(p):
                continue
            st = common.dir_stats(p)
            phys = st["physical_bytes"] or st["logical_bytes"]
            if phys >= 50 * 1024 * 1024:
                items.append({
                    "kind": "system_leftover", "path": p, "description": desc,
                    "physical_bytes": phys, "size_mac": common.format_human_mac(phys),
                    "needs_sudo": sudo_req, "stale": True,
                    "recommendation": "오래된 설치/업그레이드 잔여물입니다. 관리자 권한으로 안전하게 지울 수 있습니다.",
                })

    dl_dir = downloads_dir if downloads_dir is not None else common._h("Downloads")
    if dl_dir and os.path.isdir(dl_dir):
        try:
            for e in os.scandir(dl_dir):
                if e.is_symlink() or not e.is_file(follow_symlinks=False):
                    continue
                if not e.name.lower().endswith((".dmg", ".pkg", ".iso")):
                    continue
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                age_days = int((now - st.st_mtime) / 86400)
                phys = getattr(st, "st_blocks", (st.st_size + 511) // 512) * 512
                if phys >= min_installer_bytes or age_days >= 14:
                    items.append({
                        "kind": "stale_installer", "path": e.path,
                        "description": f"다운로드 폴더의 설치 파일 ({e.name}, {age_days}일 전)",
                        "oldest_age_days": age_days,
                        "physical_bytes": phys, "size_mac": common.format_human_mac(phys),
                        "needs_sudo": False, "stale": True,
                        "recommendation": "앱 설치가 끝났다면 삭제해도 설치된 앱에는 영향이 없습니다.",
                    })
        except OSError:
            pass

    return sorted(items, key=lambda x: x["physical_bytes"], reverse=True)


def audit_simulators():
    runtimes = []
    total_gb = 0.0
    try:
        r = subprocess.run(["xcrun", "simctl", "runtime", "list"],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5, text=True)
        if r.returncode == 0:
            for line in r.stdout.splitlines():
                line = line.strip()
                m = re.match(r"^(.+?)\s+-\s+([0-9A-F-]{36})\s+\((.+?)\)", line)
                if m:
                    runtimes.append({"name": m.group(1), "uuid": m.group(2), "state": m.group(3)})
                mt = re.search(r"Total Disk Images:\s*\d+\s*\(([\d.]+)G\)", line)
                if mt:
                    total_gb = float(mt.group(1))
    except (OSError, subprocess.TimeoutExpired):
        pass

    asset_dir = "/System/Library/AssetsV2/com_apple_MobileAsset_iOSSimulatorRuntime"
    asset_bytes = common.dir_stats(asset_dir)["physical_bytes"] if os.path.isdir(asset_dir) else 0
    return {
        "count": len(runtimes), "runtimes": runtimes, "reported_total_gb": total_gb,
        "asset_bytes": asset_bytes, "asset_mac": common.format_human_mac(asset_bytes),
        "has_duplicates": len(runtimes) >= 2,
        "note": "시뮬레이터는 `mac-cleaner do <번호>` 또는 `xcrun simctl runtime delete <UUID>`로 안전하게 제거하세요.",
    }


def audit_blind_spots(data_consumed_bytes=None, accounted_bytes=None):
    """Report TCC/SIP protected locations that actually exist & block access on this Mac."""
    checks = [
        (common._h(".Trash"), "휴지통 (Trash)", "Finder → 휴지통 비우기에서 바로 확인하세요."),
        (common._h("Library/Application Support/Google/Chrome"), "Chrome 사용자 프로필", "Chrome 설정 → 인터넷 사용 기록 삭제에서 정리하세요."),
        (common._h("Library/Mail"), "Apple Mail 첨부파일", "시스템 설정 → 일반 → 저장 공간 → Mail에서 확인하세요."),
        (common._h("Library/Messages"), "메시지(iMessage) 첨부파일", "시스템 설정 → 일반 → 저장 공간 → 메시지에서 확인하세요."),
        (common._h("Library/Safari"), "Safari 데이터", "Safari 설정 → 개인정보 보호에서 웹사이트 데이터를 확인하세요."),
        (common._h("Library/Group Containers/UBF8T346G9.Office"), "Microsoft Office 컨테이너", "Word/Excel/Outlook 캐시를 앱 설정에서 확인하세요."),
        (common._h("Library/Containers/com.kakao.KakaoTalkMac/Data"), "카카오톡 캐시·미디어", "카카오톡 설정 → 저장공간 관리에서 정리하세요."),
        ("/System/Library/AssetsV2/com_apple_MobileAsset_UAF_FM_GenerativeModels", "Apple Intelligence 온디바이스 모델", "미사용 시 시스템 설정 → Apple Intelligence 및 Siri에서 끌 수 있습니다."),
        ("/System/Volumes/Data/.Spotlight-V100", "Spotlight 검색 인덱스", "시스템 보호 영역입니다(직접 삭제 금지)."),
    ]
    blocked = []
    for p, label, tip in checks:
        if not os.path.exists(p):
            continue
        try:
            os.listdir(p)
        except PermissionError:
            blocked.append({"path": p, "label": label, "tip": tip})
        except OSError:
            pass

    unaccounted = None
    if data_consumed_bytes is not None and accounted_bytes is not None:
        unaccounted = max(0, data_consumed_bytes - accounted_bytes)

    return {
        "blocked_locations": blocked,
        "blocked_count": len(blocked),
        "data_consumed_bytes": data_consumed_bytes,
        "fast_accounted_bytes": accounted_bytes,
        "unmeasured_or_other_bytes": unaccounted,
        "unmeasured_or_other_mac": common.format_human_mac(unaccounted) if unaccounted is not None else None,
        "note": "빠른 스캔에서 직접 측정한 앱·캐시·시뮬레이터 외 나머지 데이터 볼륨 합계입니다.",
    }


def _parse_uptime_days():
    try:
        r = subprocess.run(["uptime"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=3, text=True)
        if r.returncode == 0:
            m = re.search(r"up\s+(\d+)\s+day", r.stdout)
            return int(m.group(1)) if m else 0
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None


def _parse_apfs_container_info():
    """Query boot APFS container via `diskutil apfs list -plist` using APFS Roles (volume-name agnostic)."""
    info = {}
    try:
        r = subprocess.run(["diskutil", "apfs", "list", "-plist"],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
        if r.returncode != 0 or not r.stdout:
            return info
        pl = plistlib.loads(r.stdout)
        containers = pl.get("Containers") or []
        if not containers:
            return info

        def _score(c):
            vols = c.get("Volumes") or []
            all_roles = {role for v in vols for role in (v.get("Roles") or [])}
            mounts = {v.get("MountPoint") for v in vols}
            has_root = ("/" in mounts) or ("/System/Volumes/Data" in mounts)
            has_sys_and_data = ("System" in all_roles) and ("Data" in all_roles)
            has_data = "Data" in all_roles
            return (1 if has_root else 0, 1 if has_sys_and_data else 0, 1 if has_data else 0, int(c.get("CapacityCeiling") or 0))

        target = max(containers, key=_score)
        cap = target.get("CapacityCeiling")
        free = target.get("CapacityFree")
        if cap is not None:
            info["container_total_bytes"] = int(cap)
        if free is not None:
            info["container_free_bytes"] = int(free)
        if cap is not None and free is not None:
            info["container_used_bytes"] = max(0, int(cap) - int(free))

        for v in target.get("Volumes") or []:
            roles = set(v.get("Roles") or [])
            used = v.get("CapacityInUse")
            if used is None:
                continue
            used = int(used)
            if "Data" in roles or v.get("MountPoint") == "/System/Volumes/Data":
                info["data_bytes"] = used
            elif "VM" in roles:
                info["vm_bytes"] = used
            elif "Preboot" in roles:
                info["preboot_bytes"] = used
    except (OSError, subprocess.TimeoutExpired, plistlib.InvalidFileException, ValueError):
        pass
    return info


def audit_apfs_volume():
    home = common.HOME
    st = os.statvfs(home)
    free_b = st.f_bavail * st.f_frsize
    total_b = st.f_blocks * st.f_frsize
    snapshots = []
    try:
        r = subprocess.run(["tmutil", "listlocalsnapshotdates", "/"],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5, text=True)
        if r.returncode == 0:
            snapshots = [l.strip() for l in r.stdout.splitlines()[1:] if l.strip()]
    except (OSError, subprocess.TimeoutExpired):
        pass
    apfs = _parse_apfs_container_info()
    purge = common.query_volume_purgeable("/")
    uptime_days = _parse_uptime_days()
    vm_bytes = apfs.get("vm_bytes", 0)
    real_free = apfs.get("container_free_bytes", free_b)
    real_total = apfs.get("container_total_bytes", total_b)
    data_consumed = apfs.get("data_bytes")
    if data_consumed is None:
        data_consumed = apfs.get("container_used_bytes")
    if data_consumed is None:
        data_consumed = max(0, total_b - free_b)
    purge_bytes = purge.get("purgeable_bytes") or 0
    return {
        "volume_path": home, "total_bytes": total_b, "free_bytes": free_b,
        "free_human": common.format_bytes(free_b),
        "mac_total": common.format_human_mac(real_total),
        "mac_free": common.format_human_mac(real_free),
        "purgeable_bytes": purge_bytes, "purgeable_mac": common.format_human_mac(purge_bytes),
        "important_free_bytes": purge.get("important_usage_bytes"),
        "important_free_mac": common.format_human_mac(purge["important_usage_bytes"]) if purge.get("important_usage_bytes") else None,
        "container_total_bytes": real_total, "container_free_bytes": real_free,
        "container_used_bytes": apfs.get("container_used_bytes"),
        "data_consumed_bytes": data_consumed,
        "vm_swap_bytes": vm_bytes, "vm_swap_mac": common.format_human_mac(vm_bytes),
        "uptime_days": uptime_days,
        "reboot_recommended": (vm_bytes >= 6 * 1000**3) or (uptime_days is not None and uptime_days >= 7),
        "block_size": st.f_frsize,
        "apfs_local_snapshots": snapshots, "apfs_local_snapshot_count": len(snapshots),
        "darwin_user_base": common.darwin_user_base(),
        "note": "로컬 스냅샷이나 VM 스왑이 많으면 재부팅 시 여유 공간이 추가로 회복됩니다.",
    }


def build_action_plan(report):
    items = []
    idx = 1

    for a in report.get("forgotten_archives", []):
        if a["kind"] in ("cleanup_archive_dir", "stale_installer"):
            items.append({
                "id": idx,
                "action_type": "archive_dir" if a["kind"] == "cleanup_archive_dir" else "stale_installer",
                "category": "방치된 과거 백업" if a["kind"] == "cleanup_archive_dir" else "다운로드 설치 파일",
                "title": a["description"], "path": a["path"],
                "size_bytes": a["physical_bytes"], "size_mac": a["size_mac"],
                "needs_sudo": a.get("needs_sudo", False), "safe_to_do": True, "impact": a["recommendation"],
            })
            idx += 1

    for o in report.get("orphan_daemons", []):
        items.append({
            "id": idx, "action_type": "orphan_daemon", "category": "앱 없는 유령 데몬",
            "title": f"{o['label']} ({o['reason']})", "path": o["plist_path"], "scope": o["scope"],
            "size_bytes": 0, "size_mac": "백그라운드 정리",
            "needs_sudo": o["needs_sudo"], "safe_to_do": not o["needs_sudo"],
            "impact": "실행 파일이나 앱이 없는 자동 실행 설정을 해제·삭제합니다.",
        })
        idx += 1

    sim = report.get("simulators", {})
    for rt in sim.get("runtimes", []):
        per_b = int((sim.get("asset_bytes", 0)) // max(1, sim.get("count", 1)))
        items.append({
            "id": idx, "action_type": "simulator", "category": "iOS 시뮬레이터",
            "title": f"{rt['name']} ({rt['state']})", "path": rt["uuid"], "uuid": rt["uuid"],
            "size_bytes": per_b, "size_mac": f"약 {common.format_human_mac(per_b)}",
            "needs_sudo": False, "safe_to_do": True,
            "impact": "Xcode에서 언제든 다시 내려받을 수 있는 시뮬레이터 OS 이미지입니다.",
        })
        idx += 1

    cache_candidates = []
    for entry in report.get("system_data_leftovers", []):
        if not entry["cleanable"]:
            continue
        if entry["targetable"]:
            cache_candidates.append({
                "title": entry["description"], "path": entry["path"],
                "size_bytes": entry["physical_bytes"], "size_mac": entry["size_mac"],
                "lock_status": entry["lock_status"],
            })
        for ch in entry.get("targetable_children", []):
            cache_candidates.append({
                "title": f"{ch['name']} 캐시", "path": ch["path"],
                "size_bytes": ch["physical_bytes"], "size_mac": ch["size_mac"],
                "lock_status": ch["lock_status"],
            })
    cache_candidates.sort(key=lambda x: (0 if x["lock_status"] == "free" else 1, -x["size_bytes"]))
    for c in cache_candidates[:12]:
        locked = c["lock_status"] != "free"
        items.append({
            "id": idx, "action_type": "cache",
            "category": "바로 비우는 캐시" if not locked else "사용 중 캐시(앱 종료 필요)",
            "title": c["title"], "path": c["path"],
            "size_bytes": c["size_bytes"], "size_mac": c["size_mac"],
            "lock_status": c["lock_status"], "needs_sudo": False, "safe_to_do": not locked,
            "impact": "지워도 작업 파일은 안전하며 필요 시 자동 재생성됩니다." if not locked else "관련 앱을 ⌘Q로 종료한 뒤 정리할 수 있습니다.",
        })
        idx += 1

    for entry in report.get("system_data_leftovers", []):
        if entry["cleanable"]:
            continue
        items.append({
            "id": idx, "action_type": "move_candidate", "category": "원본·대용량",
            "title": entry["description"], "path": entry["path"],
            "size_bytes": entry["physical_bytes"], "size_mac": entry["size_mac"],
            "needs_sudo": False, "safe_to_do": False,
            "impact": "자동 삭제 대상이 아닙니다. 외장 드라이브로 옮기려면 `mac-cleaner move #<번호> <목적지>`를 쓰세요.",
        })
        idx += 1

    return {"version": "4.0.0", "generated_at": report["timestamp_utc"], "items": items}


def run_full_audit(save_plan=True, plan_file=common.LAST_PLAN_FILE):
    with ThreadPoolExecutor(max_workers=6) as ex:
        f_snap = ex.submit(common.snapshot_open_paths)
        f_procs = ex.submit(common.list_running_processes)
        f_idx = ex.submit(common.index_installed_apps)
        f_vol = ex.submit(audit_apfs_volume)
        f_arch = ex.submit(audit_forgotten_archives)
        f_sim = ex.submit(audit_simulators)
        f_lctl = ex.submit(_launchctl_user_jobs)

        open_snap = f_snap.result()
        running_procs = f_procs.result()
        app_idx = f_idx.result()
        lctl_jobs = f_lctl.result()

        f_apps = ex.submit(audit_applications, running_procs)
        f_sql = ex.submit(audit_sqlite, open_snap)
        f_left = ex.submit(audit_leftovers, open_snap)
        f_loops = ex.submit(audit_updater_loops, running_procs, app_idx)
        f_orphans = ex.submit(audit_orphan_daemons, app_idx, running_procs, None, lctl_jobs)

        vol = f_vol.result()
        apps = f_apps.result()
        left = f_left.result()
        sim = f_sim.result()
        archs = f_arch.result()

        accounted = (
            sum(a.get("physical_bytes") or 0 for a in apps)
            + sum(l.get("physical_bytes") or 0 for l in left)
            + sum(a.get("physical_bytes") or 0 for a in archs)
            + (sim.get("asset_bytes") or 0)
        )
        blind = audit_blind_spots(vol.get("data_consumed_bytes"), accounted)

        report = {
            "version": "4.0.0", "timestamp_utc": common.now_iso(),
            "apfs_volume": vol, "updater_loops": f_loops.result(),
            "orphan_daemons": f_orphans.result(), "forgotten_archives": archs,
            "simulators": sim, "blind_spots": blind, "unused_applications": apps,
            "sqlite_freelists": f_sql.result(), "system_data_leftovers": left,
        }
        plan = build_action_plan(report)
        report["action_plan"] = plan
        if save_plan and plan_file:
            try:
                common.save_last_plan(plan, plan_file)
            except OSError:
                pass
        return report


def print_human_report(report):
    vol = report["apfs_volume"]
    print("=" * 66)
    print("  맥 청소부 (mac-cleaner v4.0) 진단 요약  [읽기 전용]")
    print("=" * 66)
    purge_txt = f" (자동 해제 여력 +{vol['purgeable_mac']})" if vol.get("purgeable_bytes", 0) >= 100 * 1000**2 else ""
    print(f"• 남은 공간: {vol['mac_free']}{purge_txt} / 전체 {vol['mac_total']}")
    print(f"• 메모리 스왑(VM): {vol['vm_swap_mac']}  |  연속 가동: {vol['uptime_days']}일  |  로컬 스냅샷: {vol['apfs_local_snapshot_count']}개")
    if vol["reboot_recommended"]:
        print("  -> [추천] 재부팅 한 번으로 누적된 스왑과 임시 파일을 안전하게 비울 수 있습니다.")

    loops = report.get("updater_loops", [])
    if loops:
        print(f"\n[주의] 업데이터 반복 다운로드·대기 감지 ({len(loops)}건)")
        for item in loops:
            print(f"  • {item['app_name']} ({item['size_mac']}) — {item['detail']}")
            print(f"    해결: {item['recommendation']}")

    plan_items = report.get("action_plan", {}).get("items", [])
    if plan_items:
        print(f"\n[번호별 정리·이동 후보 — 총 {len(plan_items)}건]")
        for it in plan_items:
            tag = "바로 정리 가능" if it["safe_to_do"] else (
                "외장 이동 추천" if it["action_type"] == "move_candidate" else (
                    "관리자 권한 필요" if it["needs_sudo"] else "앱 종료 후 정리"
                )
            )
            print(f"  [#{it['id']:>2}] [{it['size_mac']:>10}] {it['title']}  ({it['category']} · {tag})")
            print(f"       위치: {it['path']}")
            print(f"       설명: {it['impact']}")

    blind = report.get("blind_spots", {})
    blist = blind.get("blocked_locations", [])
    gap_mac = blind.get("unmeasured_or_other_mac")
    if blist:
        gap_txt = f" (직접 미측정·기타 영역 약 {gap_mac})" if gap_mac else ""
        print(f"\n[권한상 직접 확인 못한 사각지대 {len(blist)}곳{gap_txt}]")
        for b in blist:
            print(f"  • {b['label']}: {b['tip']}")

    print("\n[한 줄 실행 방법]")
    print("  • 번호로 정리 미리보기 : mac-cleaner do 1,2")
    print("  • 승인 후 실제 정리    : mac-cleaner do 1,2 --execute")
    print("  • 번호로 외장 이동     : mac-cleaner move #번호 /Volumes/외장디스크 --execute")


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    save = "--no-save-plan" not in args
    report = run_full_audit(save_plan=save)
    if "--json" in args:
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0
    print_human_report(report)
    return 0
