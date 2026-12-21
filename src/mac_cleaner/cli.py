#!/usr/bin/env python3
"""
Unified CLI for mac-cleaner (맥 청소부 v4.0).

Usage examples:
  mac-cleaner scan                                        # Full audit + numbered action plan
  mac-cleaner do 1,3 [--execute]                          # 1-step preview/clean by plan numbers
  mac-cleaner inspect <path|#N>                           # Honest provenance inspection
  mac-cleaner move <#N|path> <dest> [--symlink] [--execute]  # High-speed metadata-preserving move
  mac-cleaner undo <move_id|path> [--execute]             # Undo a relocation
  mac-cleaner archives [--execute]                        # Inspect/prune forgotten cache archives
  mac-cleaner clean <cache_path...> [--execute]           # Direct clean allowlisted caches
  mac-cleaner restore <archive> <dest> [--execute]        # Restore from verified backup archive
"""

import argparse
import json
import sys

from . import (
    __version__,
    audit_engine,
    clean_engine,
    common,
    inspect_engine,
    relocate_engine,
)


def _parse_id_spec(spec):
    """Parse '1,3,5-7' or '#1,#2' into sorted unique integer IDs."""
    ids = set()
    for part in spec.replace(" ", ",").split(","):
        p = part.strip().lstrip("#")
        if not p:
            continue
        if "-" in p:
            a, b = p.split("-", 1)
            lo, hi = int(a), int(b)
            for n in range(min(lo, hi), max(lo, hi) + 1):
                ids.add(n)
        else:
            ids.add(int(p))
    return sorted(ids)


def _resolve_plan_ref(ref, plan_file=common.LAST_PLAN_FILE):
    """If ref is '#N', resolve its path from last_plan.json."""
    if not str(ref).startswith("#"):
        return ref
    plan = common.load_last_plan(plan_file)
    if not plan:
        raise ValueError("저장된 진단 번호표가 없습니다. 먼저 `mac-cleaner scan`을 실행하세요.")
    want = int(str(ref).lstrip("#"))
    for it in plan.get("items", []):
        if it["id"] == want:
            return it["path"]
    raise ValueError(f"진단 번호표에서 #{want} 항목을 찾지 못했습니다.")


def cmd_scan(a):
    rep = audit_engine.run_full_audit(save_plan=not a.no_save_plan, plan_file=a.plan_file)
    if a.json:
        print(json.dumps(rep, indent=2, ensure_ascii=False))
    else:
        audit_engine.print_human_report(rep)
    return 0


def cmd_do(a):
    plan = common.load_last_plan(a.plan_file)
    if not plan or not plan.get("items"):
        print("저장된 진단 번호표가 없습니다. 먼저 `mac-cleaner scan`을 실행하세요.", file=sys.stderr)
        return 1
    try:
        want_ids = _parse_id_spec(a.ids)
    except ValueError:
        print(f"번호 형식이 올바르지 않습니다: {a.ids} (예: 1,3 또는 1-3)", file=sys.stderr)
        return 2

    by_id = {it["id"]: it for it in plan["items"]}
    results = []
    mode_ko = "실행" if a.execute else "미리보기"
    if not a.json:
        print("=" * 64)
        print(f"  맥 청소부 번호 실행 [{mode_ko}]  (선택 번호: {', '.join('#' + str(i) for i in want_ids)})")
        print("=" * 64)

    for wid in want_ids:
        it = by_id.get(wid)
        if not it:
            res = {"id": wid, "status": "rejected", "reason": f"#{wid} 번호가 현재 스캔 목록에 없습니다"}
            results.append(res)
            if not a.json:
                print(f"  [#{wid}] 거부 — {res['reason']}")
            continue

        atype = it["action_type"]
        if atype == "move_candidate":
            res = {
                "id": wid, "status": "rejected",
                "reason": f"원본/대용량 폴더는 자동 삭제하지 않습니다. 이동하려면 `mac-cleaner move #{wid} <목적지> --execute`를 쓰세요.",
            }
        elif atype == "cache":
            res = clean_engine.direct_prune(it["path"], execute=a.execute, ledger=a.ledger)
        elif atype == "archive_dir":
            rows = clean_engine.prune_forgotten_archives([it["path"]], older_than_days=0,
                                                         execute=a.execute, ledger=a.ledger)
            total_b = sum(r.get("freed_bytes", r.get("size_bytes", 0)) for r in rows)
            st = "deleted" if (a.execute and any(r["status"] == "deleted" for r in rows)) else (
                "planned" if rows else "nothing_to_do"
            )
            res = {"op": "prune_archive_dir", "path": it["path"], "status": st,
                   "file_count": len(rows), "bytes": total_b}
        elif atype == "stale_installer":
            res = clean_engine.remove_stale_installer(it["path"], execute=a.execute, ledger=a.ledger)
        elif atype == "orphan_daemon":
            res = clean_engine.remove_orphan_daemon(it["path"], execute=a.execute, ledger=a.ledger)
        elif atype == "simulator":
            res = clean_engine.remove_simulator_runtime(it["uuid"], execute=a.execute, ledger=a.ledger)
        else:
            res = {"status": "rejected", "reason": f"지원하지 않는 항목 유형: {atype}"}

        res["id"] = wid
        res["title"] = it["title"]
        results.append(res)
        if not a.json:
            st_ko = {
                "planned": "정리 예정",
                "deleted": "삭제 완료",
                "held": "사용 중(앱 종료 필요)",
                "needs_sudo": "관리자 권한 필요",
                "rejected": "차단됨",
                "nothing_to_do": "정리할 항목 없음",
            }.get(res.get("status"), res.get("status"))
            extra = f" — {res['reason']}" if res.get("reason") else ""
            print(f"  [#{wid}] {st_ko}: {it['title']}{extra}")

    if a.json:
        print(json.dumps({"execute": a.execute, "results": results}, indent=2, ensure_ascii=False))
    elif not a.execute:
        print("\n위 항목을 실제로 정리하려면 `--execute`를 붙여 다시 실행하세요.")
    return 0 if all(r.get("status") in ("planned", "deleted", "nothing_to_do") for r in results) else 1


def cmd_inspect(a):
    app_idx = common.index_installed_apps()
    procs = common.list_running_processes()
    results = []
    for p in a.paths:
        try:
            rp = _resolve_plan_ref(p, a.plan_file)
        except ValueError as e:
            print(str(e), file=sys.stderr)
            return 1
        results.append(inspect_engine.inspect_path(rp, app_idx, procs))
    if a.json:
        print(json.dumps(results[0] if len(results) == 1 else results, indent=2, ensure_ascii=False))
    else:
        for res in results:
            inspect_engine.print_human_inspect(res)
    return 0


def cmd_archives(a):
    rows = clean_engine.prune_forgotten_archives(
        older_than_days=a.older_than_days, execute=a.execute, ledger=a.ledger,
    )
    if a.json:
        print(json.dumps(rows, indent=2, ensure_ascii=False))
        return 0
    if not rows:
        print("방치된 과거 캐시 아카이브가 없습니다.")
        return 0
    total = sum(r.get("physical_bytes", r.get("size_bytes", 0)) for r in rows)
    header = "정리 완료" if a.execute else "방치된 과거 캐시 아카이브 발견 (미리보기)"
    print(f"=== {header}: {len(rows)}개, 총 {common.format_human_mac(total)} ===")
    for i, r in enumerate(rows, 1):
        print(f"  {i}. [{common.format_human_mac(r['physical_bytes']):>7}] ({r['age_days']}일 전) {r['path']}  -> {r['status']}")
    if not a.execute:
        print("\n실제로 비우려면: mac-cleaner archives --execute")
    return 0


def cmd_clean(a):
    argv = []
    if a.execute:
        argv.append("--execute")
    if not a.with_archive:
        argv.append("--direct")
    if not a.vacuum:
        argv.append("--no-vacuum")
    for t in a.targets:
        argv.extend(["--target", t])
    if a.archive_dir:
        argv.extend(["--archive-dir", a.archive_dir])
    if a.ledger:
        argv.extend(["--ledger", a.ledger])
    return clean_engine.main(argv)


def cmd_move(a):
    try:
        src = _resolve_plan_ref(a.src, a.plan_file)
    except ValueError as e:
        print(str(e), file=sys.stderr)
        return 1
    mode = "symlink" if a.symlink else "move"
    argv = [src, a.dest, "--mode", mode, "--workers", str(a.workers), "--ledger", a.ledger]
    if a.no_resume:
        argv.append("--no-resume")
    if a.execute:
        argv.append("--execute")
    if a.json:
        argv.append("--json")
    return relocate_engine.main(argv)


def cmd_undo(a):
    argv = ["--undo", a.target, "--ledger", a.ledger]
    if a.execute:
        argv.append("--execute")
    if a.json:
        argv.append("--json")
    return relocate_engine.main(argv)


def cmd_restore(a):
    argv = ["--restore", a.archive, "--restore-dest", a.dest, "--ledger", a.ledger]
    if a.execute:
        argv.append("--execute")
    return clean_engine.main(argv)


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="mac-cleaner",
        description="맥 청소부 (mac-cleaner) — 출처 기반 정직 판독 · 1단계 번호 정리 · 무손실 고속 이동",
    )
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser("scan", help="저장공간·사각지대·업데이터 루프·유령 데몬 진단 및 번호표 생성")
    p_scan.add_argument("--plan-file", default=common.LAST_PLAN_FILE)
    p_scan.add_argument("--no-save-plan", action="store_true", help="번호표 파일(last_plan.json) 저장 안 함")
    p_scan.add_argument("--json", action="store_true")
    p_scan.set_defaults(fn=cmd_scan)

    p_do = sub.add_parser("do", help="스캔 번호표(#1, #2...)를 골라 1단계로 정리")
    p_do.add_argument("ids", help="정리할 번호 (예: 1,3 또는 1-3)")
    p_do.add_argument("--plan-file", default=common.LAST_PLAN_FILE)
    p_do.add_argument("--ledger", default=common.DEFAULT_LEDGER)
    p_do.add_argument("--execute", action="store_true", help="실제 정리 실행 (기본: 미리보기)")
    p_do.add_argument("--json", action="store_true")
    p_do.set_defaults(fn=cmd_do)

    p_ins = sub.add_parser("inspect", help="모르는 파일/폴더의 정체·출처·안전도를 솔직하게 판독")
    p_ins.add_argument("paths", nargs="+", help="확인할 경로 또는 #번호")
    p_ins.add_argument("--plan-file", default=common.LAST_PLAN_FILE)
    p_ins.add_argument("--json", action="store_true")
    p_ins.set_defaults(fn=cmd_inspect)

    p_arch = sub.add_parser("archives", help="방치된 과거 캐시 아카이브(.tar.gz) 확인 및 정리")
    p_arch.add_argument("--older-than-days", type=int, default=0)
    p_arch.add_argument("--ledger", default=common.DEFAULT_LEDGER)
    p_arch.add_argument("--execute", action="store_true")
    p_arch.add_argument("--json", action="store_true")
    p_arch.set_defaults(fn=cmd_archives)

    p_clean = sub.add_parser("clean", help="허용된 캐시 폴더 직접 정리 (기본: 미리보기)")
    p_clean.add_argument("targets", nargs="+")
    p_clean.add_argument("--with-archive", action="store_true")
    p_clean.add_argument("--archive-dir")
    p_clean.add_argument("--ledger", default=common.DEFAULT_LEDGER)
    p_clean.add_argument("--vacuum", action="store_true")
    p_clean.add_argument("--execute", action="store_true")
    p_clean.set_defaults(fn=cmd_clean)

    p_move = sub.add_parser("move", help="무거운 파일/폴더 고속·무손실 이동 (경로 또는 #번호 지원)")
    p_move.add_argument("src", help="옮길 경로 또는 #번호")
    p_move.add_argument("dest", help="목적지 폴더 또는 새 경로")
    p_move.add_argument("--symlink", action="store_true", help="옮긴 뒤 원래 자리에 바로가기 유지")
    p_move.add_argument("--no-resume", action="store_true")
    p_move.add_argument("--workers", type=int, default=4)
    p_move.add_argument("--plan-file", default=common.LAST_PLAN_FILE)
    p_move.add_argument("--ledger", default=common.DEFAULT_LEDGER)
    p_move.add_argument("--execute", action="store_true")
    p_move.add_argument("--json", action="store_true")
    p_move.set_defaults(fn=cmd_move)

    p_undo = sub.add_parser("undo", help="이동한 파일/폴더를 원래 자리로 되돌리기")
    p_undo.add_argument("target", help="이동번호 또는 원래/이동 경로")
    p_undo.add_argument("--ledger", default=common.DEFAULT_LEDGER)
    p_undo.add_argument("--execute", action="store_true")
    p_undo.add_argument("--json", action="store_true")
    p_undo.set_defaults(fn=cmd_undo)

    p_rest = sub.add_parser("restore", help="백업 아카이브(.tar.gz)에서 복원")
    p_rest.add_argument("archive")
    p_rest.add_argument("dest")
    p_rest.add_argument("--ledger", default=common.DEFAULT_LEDGER)
    p_rest.add_argument("--execute", action="store_true")
    p_rest.set_defaults(fn=cmd_restore)

    a = ap.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
