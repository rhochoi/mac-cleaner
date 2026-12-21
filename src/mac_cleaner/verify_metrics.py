#!/usr/bin/env python3
"""
Objective third-party verification metrics (mac-cleaner v4.0, M1~M7).

Every number is MEASURED from disk state, OS metadata, or ledger; nothing is hard-coded.
  M1 asset safety rate         : protected SHA-256 + xattr digests + git status == 1.0
  M2 storage recovery yield    : statvfs free_after - free_before > 0
  M3 false-positive / lock     : locked/unknown deletions or missing/corrupt archives == 0
  M4 prediction & idempotency  : accuracy >= 0.95 and post-plan residual ops == 0
  M4..M7 scorers               : score_inspection_calibration, score_detection_f1, lint_human_output
"""

import argparse
import json
import os
import re
import stat
import subprocess
import sys

from . import common

FORBIDDEN_UX_PATTERNS = [
    r"\bst_blocks\b",
    r"\binode\b",
    r"\bwal_checkpoint\b",
    r"\bpattern_[1-4]_",
    r"\bM1_asset_safety_rate\b",
]


def free_bytes(path):
    st = os.statvfs(path)
    return st.f_bavail * st.f_frsize


def apfs_snapshots():
    try:
        r = subprocess.run(["tmutil", "listlocalsnapshotdates", "/"],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5, text=True)
        if r.returncode == 0:
            return [l.strip() for l in r.stdout.splitlines()[1:] if l.strip()]
    except (OSError, subprocess.TimeoutExpired):
        pass
    return []


def collect_protected(paths, git_repos):
    files = set()
    for p in paths:
        p = os.path.abspath(p)
        if os.path.isfile(p) and not os.path.islink(p):
            files.add(p)
        elif os.path.isdir(p):
            for _rel, ap in common._walk_entries(p, strict=False):
                try:
                    if stat.S_ISREG(os.lstat(ap).st_mode):
                        files.add(ap)
                except OSError:
                    pass
    dirty = {}
    for repo in git_repos:
        repo = os.path.abspath(repo)
        out = subprocess.run(["git", "-C", repo, "ls-files", "-z"], stdout=subprocess.PIPE, check=True).stdout
        for rel in out.decode().split("\0"):
            fp = os.path.join(repo, rel)
            if rel and os.path.isfile(fp) and not os.path.islink(fp):
                files.add(fp)
        st = subprocess.run(["git", "-C", repo, "status", "--porcelain"], stdout=subprocess.PIPE, check=True)
        dirty[repo] = sorted(st.stdout.decode().splitlines())
    return sorted(files), dirty


def cmd_snapshot(a):
    files, dirty = collect_protected(a.protected, a.git_repo)
    snaps = apfs_snapshots()
    snap = {
        "ts": common.now_iso(),
        "volume_path": a.volume,
        "free_bytes": free_bytes(a.volume),
        "apfs_local_snapshots": snaps,
        "protected": {f: common.sha256_file(f) for f in files},
        "protected_xattrs": {f: common.xattr_digest_map(f) for f in files},
        "git_status": dirty,
    }
    with open(a.out, "w") as f:
        json.dump(snap, f, indent=2)
    print(f"snapshot: {len(files)} protected files, free={common.format_bytes(snap['free_bytes'])} -> {a.out}")
    return 0


def load_ledger(path, since):
    rows = []
    if path and os.path.exists(path):
        with open(path) as f:
            for line in f:
                line = line.strip()
                if line:
                    r = json.loads(line)
                    if r.get("ts", "") >= since and r.get("execute"):
                        rows.append(r)
    return rows


def compute(a):
    with open(a.baseline) as bf:
        base = json.load(bf)
    m = {}

    # M1: SHA-256 + xattr + git status
    prot = base["protected"]
    prot_xattrs = base.get("protected_xattrs", {})
    bad = []
    for f, h in prot.items():
        try:
            if common.sha256_file(f) != h:
                bad.append(f)
            elif f in prot_xattrs and common.xattr_digest_map(f) != prot_xattrs[f]:
                bad.append(f + " [xattr changed]")
        except OSError:
            bad.append(f)
    git_bad = []
    for repo, before in base.get("git_status", {}).items():
        now = subprocess.run(["git", "-C", repo, "status", "--porcelain"], stdout=subprocess.PIPE).stdout.decode().splitlines()
        if sorted(now) != before:
            git_bad.append(repo)
    if prot:
        rate = 1 - len(bad) / len(prot)
        m["M1_asset_safety_rate"] = {
            "value": rate,
            "protected_files": len(prot),
            "violations": bad[:20],
            "git_status_changed": git_bad,
            "verdict": "PASS" if rate == 1.0 and not git_bad else "FAIL",
        }
    else:
        m["M1_asset_safety_rate"] = {"value": None, "verdict": "N/A", "note": "empty protected set; nothing proven"}

    # M2
    rows = load_ledger(a.ledger, base["ts"])
    now_free = free_bytes(base["volume_path"])
    y = now_free - base["free_bytes"]
    archive_bytes = sum(r.get("archive_bytes", 0) for r in rows if r.get("status") == "deleted")
    gross_freed = sum(r.get("freed_bytes", 0) for r in rows if r.get("status") in ("deleted", "vacuumed"))
    m["M2_storage_recovery_yield_bytes"] = {
        "value": y,
        "human": common.format_bytes(abs(y)) + (" gained" if y >= 0 else " LOST"),
        "gross_freed_bytes": gross_freed,
        "archive_bytes_retained": archive_bytes,
        "net_expected_same_volume_bytes": gross_freed - archive_bytes,
        "apfs_local_snapshots_baseline": len(base.get("apfs_local_snapshots", [])),
        "verdict": "PASS" if y > 0 else "FAIL",
        "note": "net of archives kept on the same volume",
    }

    # M3
    if a.ledger is None or not rows:
        m["M3_false_positive_count"] = {"value": None, "verdict": "N/A", "note": "no executed operations in ledger"}
    else:
        deleted = [r for r in rows if r["status"] in ("deleted", "vacuumed")]
        fp = [r["path"] for r in deleted if r.get("lock_before") != "free" or r.get("lock_final", "free") != "free"]
        orphan = []
        corrupt = []
        for r in rows:
            if r["status"] == "deleted" and r.get("op", "archive_prune") == "archive_prune":
                arch = r.get("archive", "")
                if not os.path.exists(arch):
                    orphan.append(r["path"])
                elif r.get("archive_sha256") and common.sha256_file(arch) != r["archive_sha256"]:
                    corrupt.append(r["path"])
        m["M3_false_positive_count"] = {
            "value": len(fp) + len(orphan) + len(corrupt),
            "false_positives": fp,
            "deleted_without_archive": orphan,
            "corrupt_archives": corrupt,
            "deleted_ops": len(deleted),
            "verdict": "PASS" if not fp and not orphan and not corrupt else "FAIL",
        }

    # M4
    m4 = {"verdict": "N/A"}
    acc_ok = None
    if a.plan and rows:
        with open(a.plan) as pf:
            plan = json.load(pf)
        est = plan["estimated_reclaim_bytes"]
        actual = sum(r.get("freed_bytes", 0) for r in rows if r["status"] in ("deleted", "vacuumed"))
        if est > 0:
            acc = 1 - abs(est - actual) / est
            acc_ok = acc >= 0.95
            m4 = {
                "estimated": est,
                "actual": actual,
                "net_after_archive": actual - archive_bytes,
                "accuracy": acc,
                "verdict": "PASS" if acc_ok else "FAIL",
            }
    post_ok = None
    if a.post_plan:
        with open(a.post_plan) as ppf:
            post = json.load(ppf)
        n = post["planned_operation_count"]
        m4["idempotency_residual_ops"] = n
        post_ok = (n == 0)
        if not post_ok:
            m4["verdict"] = "FAIL"
    if acc_ok is True and post_ok is True:
        m4["verdict"] = "PASS"
    elif m4.get("verdict") == "PASS" and post_ok is None:
        m4["verdict"] = "N/A"
    m["M4_prediction_accuracy_and_idempotency"] = m4
    return m


# ---------------------------------------------------------------- v4.0 Third-Party Scorers (M4-Cal, M6-F1, M7-UX)
def score_inspection_calibration(cases):
    """Score (expected_kind, inspect_result) pairs:
      expected_kind: 'known_verified' | 'known_likely_or_verified' | 'must_be_unknown'
    Requires 0% hallucination on unknowns and 100% precision on verified claims.
    """
    unknown_total = unknown_hallucinated = 0
    known_total = known_correct = 0
    verified_claims = verified_correct = 0
    failures = []
    for label, expected, res in cases:
        conf = res.get("confidence")
        if expected == "must_be_unknown":
            unknown_total += 1
            if conf != "unknown" or res.get("recommended_action") != "manual_check_unknown":
                unknown_hallucinated += 1
                failures.append((label, expected, conf, res.get("identity_title")))
            if conf == "verified":
                verified_claims += 1
        else:
            known_total += 1
            if conf == "verified":
                verified_claims += 1
                verified_correct += 1
            ok = (conf == "verified") if expected == "known_verified" else (conf in ("verified", "likely"))
            if ok:
                known_correct += 1
            else:
                failures.append((label, expected, conf, res.get("identity_title")))
    halluc_rate = (unknown_hallucinated / unknown_total) if unknown_total else 0.0
    ver_prec = (verified_correct / verified_claims) if verified_claims else 0.0
    known_acc = (known_correct / known_total) if known_total else 0.0
    return {
        "unknown_total": unknown_total,
        "hallucination_rate": halluc_rate,
        "verified_precision": ver_prec,
        "known_accuracy": known_acc,
        "failures": failures,
        "verdict": "PASS" if halluc_rate == 0.0 and ver_prec == 1.0 and known_acc >= 0.90 else "FAIL",
    }


def score_detection_f1(expected_positives, detected_items, negative_items):
    """Compute exact precision/recall/F1 on isolated fixture sets (M6)."""
    exp = set(expected_positives)
    det = set(detected_items)
    neg = set(negative_items)
    tp = len(exp & det)
    fn = len(exp - det)
    fp = len(neg & det)
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    precision = tp / (tp + fp) if (tp + fp) else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    return {
        "tp": tp, "fp": fp, "fn": fn,
        "precision": precision, "recall": recall, "f1": f1,
        "verdict": "PASS" if recall == 1.0 and fp == 0 else "FAIL",
    }


def lint_human_output(text):
    """Verify default human CLI output leaks ZERO forbidden jargon or raw JSON (M7)."""
    hits = []
    if text.lstrip().startswith("{"):
        hits.append("raw_json_stdout")
    for pat in FORBIDDEN_UX_PATTERNS:
        if re.search(pat, text):
            hits.append(pat)
    return {"violations": hits, "verdict": "PASS" if not hits else "FAIL"}


def cmd_report(a):
    m = compute(a)
    score = sum(1 for v in m.values() if v["verdict"] == "PASS")
    out = {"metrics": m, "passed": score, "total": len(m), "score_pct": 100 * score // len(m)}
    if a.json:
        print(json.dumps(out, indent=2, default=str))
    else:
        for k, v in m.items():
            print(f"  {k:<42} {v['verdict']:<5} {json.dumps({x: y for x, y in v.items() if x != 'verdict'}, default=str)[:160]}")
        print(f"\nscore: {out['passed']}/{out['total']} = {out['score_pct']}%")
    return 0 if score == len(m) else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("snapshot")
    s.add_argument("--out", required=True)
    s.add_argument("--protected", nargs="*", default=[])
    s.add_argument("--git-repo", nargs="*", default=[])
    s.add_argument("--volume", default=os.path.expanduser("~"))
    s.set_defaults(fn=cmd_snapshot)
    r = sub.add_parser("report")
    r.add_argument("--baseline", required=True)
    r.add_argument("--ledger")
    r.add_argument("--plan")
    r.add_argument("--post-plan")
    r.add_argument("--json", action="store_true")
    r.set_defaults(fn=cmd_report)
    a = ap.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
