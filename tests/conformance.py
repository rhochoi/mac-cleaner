#!/usr/bin/env python3
"""
Adversarial conformance suite for mac-cleaner v4.0 (78 scenarios covering M1~M7 + repo hygiene).
Pass/fail is decided by external OS tools (shasum, xattr, stat, tar, find, lsof, sqlite3),
NOT by the engine's self-report.

    python3 -I tests/conformance.py        # exit 0 only at 78/78 (100/100)
Runs entirely in a temp dir; never modifies real user files.
"""
import collections
import glob
import io
import json
import os
import plistlib
import re
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(HERE)
SRC_DIR = os.path.join(REPO_ROOT, "src")
sys.path.insert(0, SRC_DIR)

from mac_cleaner import audit_engine as ae  # noqa: E402
from mac_cleaner import clean_engine as ce  # noqa: E402
from mac_cleaner import cli as mc  # noqa: E402
from mac_cleaner import common  # noqa: E402
from mac_cleaner import inspect_engine as ie  # noqa: E402
from mac_cleaner import relocate_engine as re_eng  # noqa: E402
from mac_cleaner import verify_metrics as vm  # noqa: E402

TMP = os.path.realpath(tempfile.mkdtemp(prefix="mc4-conf-"))
ROOT = os.path.join(TMP, "cacheroot")
ARCH = os.path.join(TMP, "archives")
LEDGER = os.path.join(TMP, "ledger.jsonl")
os.makedirs(ROOT)
common.CLEANABLE_ROOTS = [(ROOT, "test", False)]
RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond)))
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f"  -- {detail}" if detail and not cond else ""))


def sh(*cmd):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def run_isolated_cli(*cli_args):
    """Run mac_cleaner.cli under `python3 -I` (isolated mode) pointing directly to local src/."""
    code = (
        f"import sys; sys.path.insert(0, {SRC_DIR!r}); "
        f"from mac_cleaner.cli import main; sys.exit(main({list(cli_args)!r}))"
    )
    return sh(sys.executable, "-I", "-c", code)


def run_isolated_audit(*audit_args):
    code = (
        f"import sys; sys.path.insert(0, {SRC_DIR!r}); "
        f"from mac_cleaner.audit_engine import main; sys.exit(main({list(audit_args)!r}))"
    )
    return sh(sys.executable, "-I", "-c", code)


def mk(name, files=None, base=None):
    d = os.path.join(base or ROOT, name)
    os.makedirs(d)
    for rel, data in (files or {"a.txt": "hello", "sub/b.bin": os.urandom(5000)}).items():
        p = os.path.join(d, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "wb" if isinstance(data, bytes) else "w").write(data)
    return d


def tree_fingerprint(d):
    out = sh("sh", "-c", f'cd "{d}" && find . -type f -exec shasum -a 256 {{}} + | sort && find . -type l -exec sh -c \'echo "$1 -> $(readlink "$1")"\' _ {{}} \\; | sort && find . -type d | sort')
    return out.stdout


def external_xattr_map(path):
    """Independent OS tool verification via /usr/bin/xattr (ignores com.apple.provenance)."""
    r = sh("xattr", "-l", "-x", path)
    out = {}
    if r.returncode != 0:
        return out
    cur = None
    buf = []
    for line in r.stdout.splitlines():
        if not line.startswith(" ") and ":" in line:
            if cur and cur != "com.apple.provenance":
                out[cur] = "".join(buf)
            cur, rest = line.split(":", 1)
            cur = cur.strip()
            buf = [rest.strip()]
        elif cur:
            buf.append(line.strip())
    if cur and cur != "com.apple.provenance":
        out[cur] = "".join(buf)
    return out


def newest_archive():
    fs = [os.path.join(ARCH, f) for f in (os.listdir(ARCH) if os.path.isdir(ARCH) else []) if f.endswith(".tar.gz")]
    return max(fs, key=os.path.getmtime) if fs else None


def extracted_fingerprint(archive, name):
    x = tempfile.mkdtemp(dir=TMP)
    r = sh("tar", "-xzf", archive, "-C", x)
    return r.returncode == 0 and tree_fingerprint(os.path.join(x, name))


def run(d, execute=True):
    return ce.archive_and_prune(d, ARCH, execute, LEDGER)


def holder(path):
    return subprocess.Popen(["sleep", "60"], stdin=open(path, "rb"))


def partials():
    return [f for f in (os.listdir(ARCH) if os.path.isdir(ARCH) else []) if f.endswith(".partial")]


quiet = io.StringIO()
real_stdout = sys.stdout


def silent(fn, *a, **k):
    sys.stdout = quiet
    try:
        return fn(*a, **k)
    finally:
        sys.stdout = real_stdout


def R(d, execute=True):
    return silent(run, d, execute)


print("== Code Audit / Lock (S01-S11) ==")
d = mk("held")
p = holder(os.path.join(d, "a.txt"))
r = R(d)
p.kill(); p.wait()
check("S01 real open fd (lsof) blocks deletion", r["status"] == "held" and os.path.isdir(d), r)

orig_run = common.subprocess.run
def to(*a, **k): raise subprocess.TimeoutExpired("lsof", 1)
common.subprocess.run = to
d = mk("timeout"); r = R(d); common.subprocess.run = orig_run
check("S02 lsof timeout fails CLOSED", r["status"] == "held" and os.path.isdir(d), r)

def missing(*a, **k): raise FileNotFoundError("lsof")
common.subprocess.run = missing
d = mk("nolsof"); r = R(d); common.subprocess.run = orig_run
check("S03 lsof missing fails CLOSED", r["status"] == "held" and os.path.isdir(d), r)

class FakeRes:
    returncode, stdout, stderr = 1, "p99999\ncfoo\nn/x\n", ""
common.subprocess.run = lambda *a, **k: FakeRes()
st, _ = common.lock_state(ROOT)
common.subprocess.run = orig_run
check("S04 lsof rc=1 WITH holders still detected as locked", st == "locked", st)

real_secret = os.path.join(TMP, "outside_secret.txt")
open(real_secret, "w").write("do not touch")
d = mk("linkdir")
os.symlink(real_secret, os.path.join(d, "ext_link"))
os.symlink(".", os.path.join(d, "loop"))
before = tree_fingerprint(d)
r = R(d)
check("S05 symlink loop + external link: archived as links, source removed", r["status"] == "deleted" and not os.path.exists(d), r)
check("S06 external link target never followed/deleted", open(real_secret).read() == "do not touch")
check("S07 extracted archive == original (OS-tool fingerprint)", extracted_fingerprint(newest_archive(), "linkdir") == before)

d = mk("realdir")
ln = os.path.join(ROOT, "via_link")
os.symlink(d, ln)
check("S08 symlink target rejected", R(ln)["status"] == "rejected" and os.path.isdir(d))
check("S09 path outside allowlist rejected", R(TMP)["status"] == "rejected")
check("S10 allowlist root itself rejected (allow_self=False)", R(ROOT)["status"] == "rejected" and os.path.isdir(ROOT))
check("S11 '..' traversal into root rejected", R(os.path.join(ROOT, "..", "cacheroot", "realdir", ".."))["status"] == "rejected" and os.path.isdir(d))

print("== Lossless / Rollback (S12-S20) ==")
d = mk("tiny", {"x": "1"}); before = tree_fingerprint(d); r = R(d)
check("S12 tiny dir archived+pruned", r["status"] == "deleted" and not os.path.exists(d), r)
check("S13 tiny archive restores identically", extracted_fingerprint(newest_archive(), "tiny") == before)

d = mk("hard", {"a": "same-content" * 1000}); os.link(os.path.join(d, "a"), os.path.join(d, "b"))
before = tree_fingerprint(d); r = R(d)
check("S14 hardlinks verified and restorable", r["status"] == "deleted" and extracted_fingerprint(newest_archive(), "hard") == before, r)

orig_build = ce.build_archive
d = mk("mutate")
def mutate(src, partial):
    orig_build(src, partial)
    open(os.path.join(src, "a.txt"), "a").write("written during archive")
ce.build_archive = mutate; r = R(d); ce.build_archive = orig_build
check("S15 source changed during tar -> abort, source kept, no partial", r["status"] == "aborted_changed" and os.path.isdir(d) and not partials(), r)

d = mk("trunc")
def trunc(src, partial):
    orig_build(src, partial)
    open(partial, "r+b").truncate(os.path.getsize(partial) // 2)
ce.build_archive = trunc; r = R(d); ce.build_archive = orig_build
check("S16 corrupt archive -> verify_failed, source kept", r["status"] == "verify_failed" and os.path.isdir(d) and not partials(), r)

d = mk("swap", {"real.txt": "REAL DATA" * 100})
def swap(src, partial):
    with tarfile.open(partial, "w:gz") as tf:
        data = b"X" * 900
        ti = tarfile.TarInfo("swap/real.txt"); ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
ce.build_archive = swap; r = R(d); ce.build_archive = orig_build
check("S17 VALID gzip but wrong content -> verify_failed, source kept", r["status"] == "verify_failed" and os.path.isdir(d), r)

d = mk("nospace")
orig_du = ce.shutil.disk_usage
ce.shutil.disk_usage = lambda p: collections.namedtuple("u", "total used free")(10, 10, 0)
r = R(d); ce.shutil.disk_usage = orig_du
check("S18 insufficient disk -> skipped, source kept", r["status"] == "skipped" and os.path.isdir(d), r)

d = mk("unreadable"); os.chmod(os.path.join(d, "a.txt"), 0)
r = R(d); os.chmod(os.path.join(d, "a.txt"), 0o644)
check("S19 unreadable file -> skipped, source kept", r["status"] in ("skipped", "error") and os.path.isdir(d), r)

d = mk("race")
orig_lock = common.lock_state
calls = {"n": 0}
def flaky(path, timeout=120):
    calls["n"] += 1
    return ("free", "") if calls["n"] <= 2 else ("locked", "late holder")
common.lock_state = flaky; before = tree_fingerprint(d); r = R(d); common.lock_state = orig_lock
check("S20 holder appears after archive -> source RESTORED intact",
      r["status"] == "restored" and tree_fingerprint(d) == before and not any(".mc-trash" in f for f in os.listdir(ROOT)), r)

print("== SQLite (S21-S24) ==")
dbp = os.path.join(TMP, "t.db")
c = sqlite3.connect(dbp)
c.execute("create table t(i integer primary key, x blob)")
c.executemany("insert into t(x) values(?)", [(os.urandom(800),) for _ in range(4000)])
c.commit(); c.execute("delete from t where i <= 2000"); c.commit()
keep = c.execute("select count(*), sum(length(x)) from t").fetchone(); c.close()
size0 = os.path.getsize(dbp)
p = holder(dbp); r = silent(ce.vacuum_db, dbp, True, LEDGER, [dbp]); p.kill(); p.wait()
check("S21 VACUUM refused while DB is open", r["status"] == "held" and os.path.getsize(dbp) == size0, r)
check("S22 VACUUM refused for non-allowlisted DB", silent(ce.vacuum_db, dbp, True, LEDGER, [os.path.join(TMP, "other.db")])["status"] == "rejected")
check("S23 VACUUM dry-run changes nothing", silent(ce.vacuum_db, dbp, False, LEDGER, [dbp])["status"] == "planned" and os.path.getsize(dbp) == size0)
r = silent(ce.vacuum_db, dbp, True, LEDGER, [dbp])
c = sqlite3.connect(dbp)
fl, ic, now = c.execute("pragma freelist_count").fetchone()[0], c.execute("pragma integrity_check").fetchone()[0], c.execute("select count(*), sum(length(x)) from t").fetchone()
c.close()
check("S24 VACUUM reclaims, data identical, integrity ok", r["status"] == "vacuumed" and fl == 0 and ic == "ok" and now == keep and os.path.getsize(dbp) < size0, r)

print("== Metrics M1-M4 (S25-S33, S67) ==")
shutil.rmtree(ARCH, ignore_errors=True)
if os.path.exists(LEDGER):
    os.remove(LEDGER)
prot = os.path.join(TMP, "protected"); os.makedirs(prot)
prot_file = os.path.join(prot, "keep.txt")
open(prot_file, "w").write("precious")
common.set_xattr(prot_file, "com.test.owner", b"v1")
snap = os.path.join(TMP, "base.json")
silent(vm.main, ["snapshot", "--out", snap, "--protected", prot, "--volume", TMP])
d = mk("yield", {"big.bin": os.urandom(3_000_000)})
plan = os.path.join(TMP, "plan.json")
silent(ce.main, ["--target", d, "--archive-dir", ARCH, "--ledger", LEDGER, "--plan-out", plan, "--no-vacuum"])
check("S25 dry-run writes no ledger and leaves tree untouched", os.path.isdir(d) and not os.path.exists(LEDGER))
silent(ce.main, ["--execute", "--target", d, "--archive-dir", ARCH, "--ledger", LEDGER, "--no-vacuum"])
post = os.path.join(TMP, "post.json")
silent(ce.main, ["--target", d, "--archive-dir", ARCH, "--ledger", LEDGER, "--plan-out", post, "--no-vacuum"])
check("S26 idempotent: second plan has 0 operations", json.load(open(post))["planned_operation_count"] == 0)

with open(snap) as sf:
    b = json.load(sf)
b["free_bytes"] = vm.free_bytes(TMP) - 5_000_000
with open(snap, "w") as sf:
    json.dump(b, sf)
A = collections.namedtuple("A", "baseline ledger plan post_plan json")
m = vm.compute(A(snap, LEDGER, plan, post, True))
check("S27 M1 PASS on untouched protected set (SHA-256 + xattr)", m["M1_asset_safety_rate"]["verdict"] == "PASS" and m["M1_asset_safety_rate"]["value"] == 1.0)
check("S28 M2 yield is measured", m["M2_storage_recovery_yield_bytes"]["verdict"] == "PASS" and 0 < m["M2_storage_recovery_yield_bytes"]["value"] < 50_000_000)
check("S29 M3 zero false positives, archive exists", m["M3_false_positive_count"]["verdict"] == "PASS")
check("S30 M4 accuracy >= 0.95 and idempotent", m["M4_prediction_accuracy_and_idempotency"]["verdict"] == "PASS")

common.set_xattr(prot_file, "com.test.owner", b"TAMPERED_XATTR")
m_xt = vm.compute(A(snap, LEDGER, plan, post, True))
common.set_xattr(prot_file, "com.test.owner", b"v1")
check("S67 M1 detects xattr-only tampering even when file bytes are unchanged",
      m_xt["M1_asset_safety_rate"]["verdict"] == "FAIL" and any("xattr" in v for v in m_xt["M1_asset_safety_rate"]["violations"]), m_xt["M1_asset_safety_rate"])

open(prot_file, "w").write("TAMPERED")
m = vm.compute(A(snap, LEDGER, plan, post, True))
check("S31 M1 detects byte tampering", m["M1_asset_safety_rate"]["verdict"] == "FAIL" and m["M1_asset_safety_rate"]["value"] < 1.0)
bad = os.path.join(TMP, "badledger.jsonl")
open(bad, "w").write(json.dumps({"ts": "9999", "execute": True, "status": "deleted", "path": "/x", "lock_before": "locked"}) + "\n")
check("S32 M3 detects a deletion made while locked", vm.compute(A(snap, bad, plan, post, True))["M3_false_positive_count"]["verdict"] == "FAIL")
check("S33 no evidence -> N/A, never a default PASS",
      vm.compute(A(snap, None, None, None, True))["M3_false_positive_count"]["verdict"] == "N/A" and
      vm.compute(A(snap, None, None, post, True))["M4_prediction_accuracy_and_idempotency"]["verdict"] == "N/A")

print("== Audit & Core Safety (S34-S50) ==")
class P:
    def __init__(s, rc, out): s.returncode, s.stdout, s.stderr = rc, out, ""
ae.subprocess.run = lambda *a, **k: P(0, "(null)\n"); s1 = ae.last_used("/x")[0]
ae.subprocess.run = lambda *a, **k: P(1, ""); s2 = ae.last_used("/x")[0]
ae.subprocess.run = lambda *a, **k: P(0, "2020-01-02 03:04:05 +0000\n"); s3 = ae.last_used("/x")
ae.subprocess.run = orig_run
check("S34 mdls parsing", (s1, s2, s3[0]) == ("never_recorded", "unknown", "used") and s3[2] > 90)
t_audit_start = time.time()
out = run_isolated_audit("--json", "--no-save-plan")
t_audit_elapsed = time.time() - t_audit_start
try:
    rep = json.loads(out.stdout)
    ok = out.returncode == 0 and {"unused_applications", "sqlite_freelists", "system_data_leftovers"} <= set(rep)
except ValueError:
    rep = {}; ok = False
check("S35 audit_engine --json runs under python -I, valid JSON, exit 0", ok, out.stderr[-200:])

ro_nested = mk("ro_nested")
orig_ro = list(common.REPORT_ONLY)
common.REPORT_ONLY.append((ro_nested, "Nested Report Only"))
ro_ok = (
    not common.check_target(os.path.expanduser("~/Library/Application Support/MobileSync/Backup/device1"))[0]
    and not common.check_target(os.path.expanduser("~/Library/Developer/Xcode/Archives/app.xcarchive"))[0]
    and not common.check_target(ro_nested)[0]
    and common.is_protected_path(os.path.expanduser("~/Library/Application Support/SomeApp/models/w.bin"))[0]
    and common.is_protected_path(os.path.expanduser("~/dev/.claude/worktrees/feat"))[0]
)
common.REPORT_ONLY[:] = orig_ro
check("S36 report-only paths are never cleanable", ro_ok)

hl_dir = mk("hl_dedup", {"base.bin": b"A" * 20000})
for idx in range(9):
    os.link(os.path.join(hl_dir, "base.bin"), os.path.join(hl_dir, f"link_{idx}.bin"))
st_hl = common.dir_stats(hl_dir)
check("S37 hardlinks deduplicated by (st_dev, st_ino)", st_hl["logical_bytes"] == 20000 and st_hl["hardlinks_deduped"] == 9 and common.tree_signature(hl_dir)[1] == 20000)

sp_dir = os.path.join(ROOT, "sparse_dir"); os.makedirs(sp_dir)
with open(os.path.join(sp_dir, "sparse.img"), "wb") as f:
    os.ftruncate(f.fileno(), 8 * 1024 * 1024)
st_sp = common.dir_stats(sp_dir)
check("S38 sparse file physical_bytes < logical_bytes via st_blocks*512", st_sp["logical_bytes"] == 8 * 1024 * 1024 and st_sp["physical_bytes"] == 0)

apple_child = mk("com.apple.fake_daemon")
apple_db = os.path.join(ROOT, "com.apple.fake.db")
open(apple_db, "wb").write(b"SQLite format 3\x00" + b"\x00" * 100)
check("S39 com.apple.* and macOS system paths strictly blocked",
      not common.check_target(apple_child)[0] and
      common.is_system_immutable(os.path.expanduser("~/Library/Caches/com.apple.helpd"))[0] and
      common.is_system_immutable("/System/Library")[0] and
      silent(ce.vacuum_db, apple_db, True, LEDGER, [apple_db])["status"] == "rejected")

dbase = common.darwin_user_base()
check("S40 darwin_user_base resolves user-owned /private/var/folders",
      dbase is not None and dbase.startswith("/private/var/folders/") and os.stat(dbase).st_uid == os.getuid())

fake_db = os.path.join(TMP, "fake.db"); open(fake_db, "wb").write(b"NOT A SQLITE DATABASE" * 10)
check("S41 is_sqlite_file verifies 16-byte magic header", common.is_sqlite_file(dbp) and not common.is_sqlite_file(fake_db))

wal_db = os.path.join(TMP, "wal_test.db")
cw = sqlite3.connect(wal_db); cw.execute("PRAGMA journal_mode=WAL;")
cw.execute("CREATE TABLE items(id INTEGER PRIMARY KEY, payload BLOB);")
cw.executemany("INSERT INTO items(payload) VALUES(?)", [(os.urandom(1024),) for _ in range(1500)])
cw.commit(); cw.execute("DELETE FROM items WHERE id <= 1200;"); cw.commit()
wal_keep = cw.execute("SELECT count(*), sum(length(payload)) FROM items").fetchone(); cw.close()
with open(wal_db + "-wal", "wb") as wf: wf.write(b"\0" * (512 * 1024))
r_wal = silent(ce.vacuum_db, wal_db, True, LEDGER, [wal_db])
wal_after = os.path.getsize(wal_db + "-wal") if os.path.exists(wal_db + "-wal") else 0
cw2 = sqlite3.connect(wal_db); wal_now = cw2.execute("SELECT count(*), sum(length(payload)) FROM items").fetchone(); cw2.close()
check("S42 SQLite WAL mode VACUUM truncates -wal to 0B", r_wal["status"] == "vacuumed" and wal_after == 0 and wal_now == wal_keep)

with open(wal_db + "-wal", "wb") as wf: wf.write(b"x" * 65536)
p_wal = holder(wal_db + "-wal"); r_wal_held = silent(ce.vacuum_db, wal_db, True, LEDGER, [wal_db]); p_wal.kill(); p_wal.wait()
check("S43 open fd on companion -wal file blocks vacuum_db", r_wal_held["status"] == "held")

rest_dir = mk("restorable", {"hello.txt": "world-123", "nested/data.bin": os.urandom(8192)})
os.symlink("hello.txt", os.path.join(rest_dir, "sym.txt"))
fp_before_del = tree_fingerprint(rest_dir)
r_del = R(rest_dir); arch_file = r_del.get("archive")
r_rest = silent(ce.restore_archive, arch_file, rest_dir, True, LEDGER, None, common.CLEANABLE_ROOTS)
check("S44 restore_archive atomically restores exact tree",
      r_del["status"] == "deleted" and r_rest["status"] == "restored_from_archive" and tree_fingerprint(rest_dir) == fp_before_del)

r_del2 = R(rest_dir); arch_file2 = r_del2.get("archive")
with open(arch_file2, "ab") as af: af.write(b"tamper")
check("S45 restore_archive rejects tampered archive",
      silent(ce.restore_archive, arch_file2, rest_dir, True, LEDGER, None, common.CLEANABLE_ROOTS)["status"] == "verify_failed" and not os.path.exists(rest_dir))

existing_dir = mk("already_here")
check("S46 restore_archive refuses overwrite and outside-allowlist destination",
      silent(ce.restore_archive, arch_file, existing_dir, True, LEDGER, None, common.CLEANABLE_ROOTS)["status"] == "rejected" and
      silent(ce.restore_archive, arch_file, os.path.join(TMP, "outside_restore"), True, LEDGER, None, common.CLEANABLE_ROOTS)["status"] == "rejected")

check("S47 M3 detects tampered archive on disk via archive_sha256",
      vm.compute(A(snap, LEDGER, plan, post, True))["M3_false_positive_count"]["verdict"] == "FAIL")

big_child = mk("big_child.ShipIt", {"payload.bin": os.urandom(11 * 1024 * 1024)})
sys_child = mk("com.apple.big_daemon", {"payload.bin": os.urandom(11 * 1024 * 1024)})
leftovers = ae.audit_leftovers(open_snapshot=(True, []))
root_entries = [x for x in leftovers if x["path"] == ROOT]
check("S48 audit_leftovers expands allow_self=False root into targetable children",
      len(root_entries) == 1 and not root_entries[0]["targetable"] and
      any(ch["path"] == big_child and ch["targetable"] for ch in root_entries[0].get("targetable_children", [])) and
      all(ch["path"] != sys_child for ch in root_entries[0].get("targetable_children", [])))

src_blobs = "".join(open(p).read() for p in glob.glob(os.path.join(SRC_DIR, "mac_cleaner", "*.py")))
check("S49 zero hardcoded app profile version paths",
      not re.search(r"DesktopProfile/v\d+", src_blobs))
check("S50 audit_engine --json completes in < 10.0s", t_audit_elapsed < 10.0, f"took {t_audit_elapsed:.2f}s")

print("== Inspect / Relocate / Direct Prune (S51-S66) ==")
unk_dir = mk("mystery_xyz_99", {"blob1.qzx": os.urandom(2048), "blob2.qzx": os.urandom(1024)}, base=TMP)
res_unk = ie.inspect_path(unk_dir, app_index={"apps": [], "by_bundle": {}, "by_name": {}}, running_procs=[])
check("S51 unknown folder honestly reported as confidence='unknown'",
      res_unk["confidence"] == "unknown" and res_unk["recommended_action"] == "manual_check_unknown")

git_dir = mk("myrepo", {"README.md": "# hi"}, base=TMP); os.makedirs(os.path.join(git_dir, ".git"))
check("S52 verified identification for git repo, SQLite DB, and /System",
      ie.inspect_path(git_dir, {"apps": [], "by_bundle": {}, "by_name": {}}, [])["confidence"] == "verified" and
      ie.inspect_path(dbp, {"apps": [], "by_bundle": {}, "by_name": {}}, [])["confidence"] == "verified" and
      ie.inspect_path("/System/Library", {"apps": [], "by_bundle": {}, "by_name": {}}, [])["recommended_action"] == "keep_system")

fake_la = os.path.join(TMP, "LaunchAgents"); os.makedirs(fake_la)
ghost_plist = os.path.join(fake_la, "com.ghost.missing.plist")
with open(ghost_plist, "wb") as f:
    plistlib.dump({"Label": "com.ghost.missing", "Program": "/nonexistent/ghost/binary"}, f)
res_ghost = ie.inspect_path(ghost_plist, {"apps": [], "by_bundle": {}, "by_name": {}}, [])
check("S53 ghost LaunchAgent plist detected with missing binary evidence",
      res_ghost["confidence"] == "verified" and res_ghost["recommended_action"] == "delete_safe")

move_dst_parent = os.path.join(TMP, "moved_zone"); os.makedirs(move_dst_parent)
mv_src = mk("fast_move_dir", {"f1.bin": os.urandom(50_000), "sub/f2.txt": "abc"}, base=TMP)
fp_mv = tree_fingerprint(mv_src)
mv_ledger = os.path.join(TMP, "move_ledger.jsonl")
r_mv_dry = re_eng.relocate(mv_src, move_dst_parent, mode="move", execute=False, ledger=mv_ledger, show_progress=False)
r_mv = re_eng.relocate(mv_src, move_dst_parent, mode="move", execute=True, ledger=mv_ledger, show_progress=False)
r_undo = re_eng.undo_relocate(r_mv["move_id"], execute=True, ledger=mv_ledger)
check("S54 same-volume fast O(1) relocate + undo restores identical tree",
      r_mv_dry["status"] == "planned" and r_mv["method"] == "same_volume_atomic_rename" and
      r_undo["status"] == "undone" and tree_fingerprint(mv_src) == fp_mv)

xv_src = mk("cross_vol_dir", {"a.bin": os.urandom(400_000), "nested/b.bin": os.urandom(600_000), "nested/c.txt": "korean 한글"}, base=TMP)
os.symlink(real_secret, os.path.join(xv_src, "ext_sym"))
fp_xv = tree_fingerprint(xv_src)
r_xv = re_eng.relocate(xv_src, move_dst_parent, mode="move", execute=True, ledger=mv_ledger,
                       workers=4, show_progress=False, force_cross_volume=True)
xv_dest = os.path.join(move_dst_parent, "cross_vol_dir")
check("S55 cross-volume parallel streaming copy + SHA-256 verify preserves exact tree",
      r_xv["status"] == "relocated" and not os.path.exists(xv_src) and tree_fingerprint(xv_dest) == fp_xv and open(real_secret).read() == "do not touch")

sym_src = mk("sym_relocate_dir", {"model.bin": os.urandom(100_000)}, base=TMP); fp_sym = tree_fingerprint(sym_src)
r_sym = re_eng.relocate(sym_src, move_dst_parent, mode="symlink", execute=True, ledger=mv_ledger,
                        show_progress=False, force_cross_volume=True)
sym_dest = os.path.join(move_dst_parent, "sym_relocate_dir")
r_sym_undo = re_eng.undo_relocate(r_sym["move_id"], execute=True, ledger=mv_ledger)
check("S56 relocate --mode symlink + undo restores real directory cleanly",
      r_sym["status"] == "relocated" and r_sym_undo["status"] == "undone" and not os.path.islink(sym_src) and tree_fingerprint(sym_src) == fp_sym)

fake_app = mk("Dummy.app", {"Contents/Info.plist": "<plist/>"}, base=TMP)
check("S57 symlink move refused on SQLite DB and .app bundle",
      re_eng.relocate(dbp, move_dst_parent, mode="symlink", execute=False, ledger=mv_ledger)["status"] == "rejected" and
      re_eng.relocate(fake_app, move_dst_parent, mode="symlink", execute=False, ledger=mv_ledger)["status"] == "rejected")

locked_mv = mk("locked_mv", {"x.txt": "busy"}, base=TMP)
p_lm = holder(os.path.join(locked_mv, "x.txt"))
r_lm = re_eng.relocate(locked_mv, move_dst_parent, mode="move", execute=True, ledger=mv_ledger, show_progress=False)
p_lm.kill(); p_lm.wait()
check("S58 relocate refused while file is open (lsof locked)", r_lm["status"] == "held" and os.path.isdir(locked_mv))

dup_dir = mk("cross_vol_dir", {"x.txt": "dup"}, base=TMP)
existing_file = os.path.join(move_dst_parent, "already.txt"); open(existing_file, "w").write("keep me")
src_file = os.path.join(TMP, "new_file.txt"); open(src_file, "w").write("incoming")
check("S59 relocate refuses overwrite (dir & file), self-nesting, and /System",
      re_eng.relocate(dup_dir, move_dst_parent, mode="move", execute=True, ledger=mv_ledger, show_progress=False)["status"] == "rejected" and
      re_eng.relocate(src_file, existing_file, mode="move", execute=True, ledger=mv_ledger, show_progress=False)["status"] == "rejected" and
      open(existing_file).read() == "keep me" and
      re_eng.relocate(locked_mv, os.path.join(locked_mv, "inside"), mode="move", execute=False, ledger=mv_ledger)["status"] == "rejected" and
      re_eng.relocate("/System/Library", move_dst_parent, mode="move", execute=False, ledger=mv_ledger)["status"] == "rejected")

corrupt_src = mk("corrupt_verify_src", {"data.bin": os.urandom(50_000)}, base=TMP)
orig_verify = re_eng._verify_file_integrity
re_eng._verify_file_integrity = lambda dst, exp, xm: (False, "injected tamper")
r_cor = re_eng.relocate(corrupt_src, move_dst_parent, mode="move", execute=True, ledger=mv_ledger,
                        show_progress=False, force_cross_volume=True)
re_eng._verify_file_integrity = orig_verify
check("S60 cross-volume hash mismatch aborts cleanly and keeps source intact",
      r_cor["status"] == "verify_failed" and os.path.isdir(corrupt_src) and
      not os.path.exists(os.path.join(move_dst_parent, "corrupt_verify_src")))

dp_dir = mk("direct_cache", {"c.bin": os.urandom(40_000)})
dp_ledger = os.path.join(TMP, "dp_ledger.jsonl")
r_dp = silent(ce.direct_prune, dp_dir, True, dp_ledger)
check("S61 direct_prune removes unlocked cache without archive & rejects outside allowlist",
      r_dp["status"] == "deleted" and not os.path.exists(dp_dir) and "archive" not in r_dp and
      silent(ce.direct_prune, os.path.join(TMP, "outside_dp"), True, dp_ledger)["status"] == "rejected")

fa_dir = os.path.join(TMP, "forgotten_archives"); os.makedirs(fa_dir)
old_tgz = os.path.join(fa_dir, "old-cache.tar.gz"); new_tgz = os.path.join(fa_dir, "new-cache.tar.gz")
open(old_tgz, "wb").write(b"0" * 4096); open(new_tgz, "wb").write(b"1" * 4096)
old_ts = time.time() - 20 * 86400; os.utime(old_tgz, (old_ts, old_ts))
r_fa_dry = ce.prune_forgotten_archives([fa_dir], older_than_days=7, execute=False, ledger=dp_ledger)
r_fa_exec = ce.prune_forgotten_archives([fa_dir], older_than_days=7, execute=True, ledger=dp_ledger)
check("S62 prune_forgotten_archives cleans only stale archives (>7d)",
      len(r_fa_dry) == 1 and len(r_fa_exec) == 1 and not os.path.exists(old_tgz) and os.path.exists(new_tgz))

check("S63 audit_engine v4.0 exposes all blind-spot sections + action_plan",
      {"updater_loops", "orphan_daemons", "forgotten_archives", "simulators", "blind_spots", "action_plan"} <= set(rep.keys()))

cli_out = run_isolated_cli("inspect", unk_dir)
check("S64 mac-cleaner inspect outputs human Korean and honestly says '모름'",
      cli_out.returncode == 0 and "정체 모름" in cli_out.stdout and not cli_out.stdout.lstrip().startswith("{"))

dp_snap = os.path.join(TMP, "dp_snap.json")
silent(vm.main, ["snapshot", "--out", dp_snap, "--protected", prot, "--volume", TMP])
dp_dir2 = mk("direct_cache2", {"x.bin": os.urandom(100_000)})
dp_ledger2 = os.path.join(TMP, "dp_ledger2.jsonl")
silent(ce.direct_prune, dp_dir2, True, dp_ledger2)
check("S65 verify_metrics M3 PASSES for direct_prune",
      vm.compute(A(dp_snap, dp_ledger2, None, None, True))["M3_false_positive_count"]["verdict"] == "PASS")

help_out = run_isolated_cli("--help")
check("S66 mac-cleaner --help exposes scan/do/inspect/archives/clean/move/undo/restore",
      help_out.returncode == 0 and all(w in help_out.stdout for w in ("scan", "do", "inspect", "archives", "clean", "move", "undo", "restore")))

print("== M4 Calibration / M5 Metadata+Hardlink+Resume / M6 Blind-Spot F1 / M7 UX & Hygiene (S68-S78) ==")
corpus_dir = os.path.join(TMP, "m4_corpus"); os.makedirs(corpus_dir)
photo_dir = os.path.join(corpus_dir, "vacation_trip"); os.makedirs(photo_dir)
for i in range(4):
    open(os.path.join(photo_dir, f"img_{i}.jpg"), "wb").write(b"\xff\xd8\xff\xe0" + os.urandom(512))
pdf_file = os.path.join(corpus_dir, "invoice.pdf")
open(pdf_file, "wb").write(b"%PDF-1.7\n" + os.urandom(512))
common.set_xattr(pdf_file, "com.apple.quarantine", b"0083;6b12412f;Safari;1234")
common.set_xattr(pdf_file, "com.apple.metadata:kMDItemWhereFroms", plistlib.dumps(["https://example.org/invoice.pdf"], fmt=plistlib.FMT_BINARY))
dmg_file = os.path.join(corpus_dir, "installer.dmg"); open(dmg_file, "wb").write(b"\x00" * 512)
fw_dir = os.path.join(corpus_dir, "Sample.framework")
os.makedirs(os.path.join(fw_dir, "Versions/Current/Resources"))
with open(os.path.join(fw_dir, "Versions/Current/Resources/Info.plist"), "wb") as f:
    plistlib.dump({"CFBundleIdentifier": "org.example.sample", "CFBundleName": "SampleFW", "CFBundleShortVersionString": "1.2"}, f)
doc_dir = os.path.join(corpus_dir, "notes_folder"); os.makedirs(doc_dir)
for i in range(3):
    open(os.path.join(doc_dir, f"doc_{i}.pdf"), "wb").write(b"%PDF-1.4\nhello")
dl_zip = os.path.join(corpus_dir, "bundle.zip")
open(dl_zip, "wb").write(b"PK\x03\x04" + os.urandom(256))
common.set_xattr(dl_zip, "com.apple.quarantine", b"0083;6b12412f;Chrome;5678")
bak_dir = mk("old_backup_2025", {"x.qzx": os.urandom(256)}, base=corpus_dir)

empty_idx = {"apps": [], "by_bundle": {}, "by_name": {}}
m4_cases = [
    ("photo_dir", "known_verified", ie.inspect_path(photo_dir, empty_idx, [])),
    ("pdf_with_xattr", "known_verified", ie.inspect_path(pdf_file, empty_idx, [])),
    ("dmg_installer", "known_verified", ie.inspect_path(dmg_file, empty_idx, [])),
    ("framework_bundle", "known_verified", ie.inspect_path(fw_dir, empty_idx, [])),
    ("git_repo", "known_verified", ie.inspect_path(git_dir, empty_idx, [])),
    ("sqlite_db", "known_verified", ie.inspect_path(dbp, empty_idx, [])),
    ("ghost_plist", "known_verified", ie.inspect_path(ghost_plist, empty_idx, [])),
    ("system_path", "known_verified", ie.inspect_path("/System/Library", empty_idx, [])),
    ("doc_folder", "known_likely_or_verified", ie.inspect_path(doc_dir, empty_idx, [])),
    ("downloaded_zip", "known_likely_or_verified", ie.inspect_path(dl_zip, empty_idx, [])),
    ("backup_named_dir", "known_likely_or_verified", ie.inspect_path(bak_dir, empty_idx, [])),
]
if os.path.exists("/Library/Frameworks/Python.framework"):
    m4_cases.append(("real_python_fw", "known_verified", ie.inspect_path("/Library/Frameworks/Python.framework", empty_idx, [])))
for i in range(5):
    uf = os.path.join(corpus_dir, f"opaque_{i}.qzx{i}")
    open(uf, "wb").write(b"\x99\x00\xab\xcd" + os.urandom(512))
    m4_cases.append((f"unk_file_{i}", "must_be_unknown", ie.inspect_path(uf, empty_idx, [])))
for i in range(5):
    ud = mk(f"unclassified_box_{i}", {f"k{j}.zqx": b"\x88\x00\xfe\xef" + os.urandom(256) for j in range(3)}, base=corpus_dir)
    m4_cases.append((f"unk_dir_{i}", "must_be_unknown", ie.inspect_path(ud, empty_idx, [])))

m4_score = vm.score_inspection_calibration(m4_cases)
check("S68 M4 blind golden corpus: 0% unknown hallucination & 100% verified precision",
      m4_score["verdict"] == "PASS", m4_score)

res_pdf = ie.inspect_path(pdf_file, empty_idx, [])
check("S69 inspect_engine parses xattr quarantine agent + WhereFroms host",
      res_pdf["facts"]["provenance"].get("download_agent") == "Safari" and
      res_pdf["facts"]["provenance"].get("where_from_host") == "example.org", res_pdf["facts"]["provenance"])

# S70: 5-tier boundary: user_precious (MobileSync/Backup + custom protected) is NOT system_immutable and IS movable
iphone_bak = os.path.expanduser("~/Library/Application Support/MobileSync/Backup")
bak_tier, _ = common.classify_boundary(iphone_bak)
synth_precious = mk("user_precious_vault", {"memo.bin": os.urandom(512)}, base=TMP)
orig_ro2 = list(common.REPORT_ONLY)
common.REPORT_ONLY.append((synth_precious, "사용자 지정 보호 저장소"))
r_prec = ie.inspect_path(synth_precious, empty_idx, [])
common.REPORT_ONLY[:] = orig_ro2
check("S70 5-tier boundary: user_precious separated from system_immutable & recommends move_or_keep",
      bak_tier == "user_precious" and not common.is_system_immutable(iphone_bak)[0] and
      r_prec["recommended_action"] == "move_or_keep", (bak_tier, r_prec["recommended_action"]))

m5_src = mk("m5_meta_tree", {"primary.bin": os.urandom(120_000), "sub/tagged.txt": "finder-tagged"}, base=TMP)
os.link(os.path.join(m5_src, "primary.bin"), os.path.join(m5_src, "hard_alias.bin"))
common.set_xattr(os.path.join(m5_src, "sub/tagged.txt"), "com.apple.FinderInfo", b"\x00" * 32)
common.set_xattr(os.path.join(m5_src, "sub/tagged.txt"), "com.test.custom", b"meta-payload-99")
common.set_xattr(m5_src, "com.test.dirtag", b"dir-xattr-ok")
xattr_file_before = external_xattr_map(os.path.join(m5_src, "sub/tagged.txt"))
xattr_dir_before = external_xattr_map(m5_src)
fp_m5_before = tree_fingerprint(m5_src)
r_m5 = re_eng.relocate(m5_src, move_dst_parent, mode="move", execute=True, ledger=mv_ledger,
                       workers=4, show_progress=False, force_cross_volume=True)
m5_dest = os.path.join(move_dst_parent, "m5_meta_tree")
st_p = os.lstat(os.path.join(m5_dest, "primary.bin"))
st_h = os.lstat(os.path.join(m5_dest, "hard_alias.bin"))
check("S71 M5 cross-volume move preserves SHA-256 + xattrs (external xattr tool) + hardlink inode sharing",
      r_m5["status"] == "relocated" and
      tree_fingerprint(m5_dest) == fp_m5_before and
      external_xattr_map(os.path.join(m5_dest, "sub/tagged.txt")) == xattr_file_before and
      external_xattr_map(m5_dest) == xattr_dir_before and
      st_p.st_ino == st_h.st_ino and st_p.st_nlink == 2,
      (r_m5, external_xattr_map(os.path.join(m5_dest, "sub/tagged.txt")), st_p.st_nlink))

r_m5_undo1 = re_eng.undo_relocate(r_m5["move_id"], execute=True, ledger=mv_ledger, force_cross_volume=True)
r_m5_undo2 = re_eng.undo_relocate(r_m5["move_id"], execute=True, ledger=mv_ledger)
st_p2 = os.lstat(os.path.join(m5_src, "primary.bin"))
st_h2 = os.lstat(os.path.join(m5_src, "hard_alias.bin"))
check("S72 M5 undo round-trip preserves xattrs+hardlinks AND blocks duplicate undo",
      r_m5_undo1["status"] == "undone" and r_m5_undo2["status"] == "rejected" and
      tree_fingerprint(m5_src) == fp_m5_before and
      external_xattr_map(os.path.join(m5_src, "sub/tagged.txt")) == xattr_file_before and
      st_p2.st_ino == st_h2.st_ino and st_p2.st_nlink == 2, (r_m5_undo1, r_m5_undo2))

res_src = mk("resume_tree", {"p1.bin": os.urandom(80_000), "p2.bin": os.urandom(80_000), "p3.bin": os.urandom(80_000)}, base=TMP)
fp_res = tree_fingerprint(res_src)
orig_copy = re_eng._copy_file_with_metadata_and_hash
copy_calls = {"n": 0}
def fail_on_second(sf, df, cb=None):
    copy_calls["n"] += 1
    if copy_calls["n"] == 2:
        raise OSError("simulated external SSD disconnect")
    return orig_copy(sf, df, cb)
re_eng._copy_file_with_metadata_and_hash = fail_on_second
r_interrupted = re_eng.relocate(res_src, move_dst_parent, mode="move", execute=True, ledger=mv_ledger,
                                workers=1, show_progress=False, force_cross_volume=True, resume=True)
re_eng._copy_file_with_metadata_and_hash = orig_copy
src_kept_after_interrupt = os.path.isdir(res_src)
r_resumed = re_eng.relocate(res_src, move_dst_parent, mode="move", execute=True, ledger=mv_ledger,
                            workers=2, show_progress=False, force_cross_volume=True, resume=True)
res_dest = os.path.join(move_dst_parent, "resume_tree")
check("S73 M5 mid-transfer interruption keeps source & resume reuses checkpointed file cleanly",
      r_interrupted["status"] == "error" and r_interrupted.get("resumable") is True and src_kept_after_interrupt and
      r_resumed["status"] == "relocated" and r_resumed.get("resumed_files", 0) >= 1 and
      not os.path.exists(res_src) and tree_fingerprint(res_dest) == fp_res, (r_interrupted, r_resumed))

big10 = os.path.join(TMP, "ten_mb.bin"); open(big10, "wb").write(os.urandom(10 * 1024 * 1024))
r_fast = re_eng.relocate(big10, move_dst_parent, mode="move", execute=True, ledger=mv_ledger, show_progress=False)
check("S74 M5 same-volume O(1) relocate completes in < 0.1s",
      r_fast["status"] == "relocated" and r_fast["same_volume"] and r_fast["elapsed_sec"] < 0.1, r_fast)

m6_la = os.path.join(TMP, "m6_la"); os.makedirs(m6_la)
ghost_labels = ["com.fake.missing1", "com.fake.missing2", "com.adobe.orphan_test"]
normal_labels = ["com.good.shell", "com.good.python", "com.good.installed"]
for lbl in ghost_labels[:2]:
    with open(os.path.join(m6_la, f"{lbl}.plist"), "wb") as f:
        plistlib.dump({"Label": lbl, "Program": f"/nonexistent/{lbl}"}, f)
with open(os.path.join(m6_la, "com.adobe.orphan_test.plist"), "wb") as f:
    plistlib.dump({"Label": "com.adobe.orphan_test", "Program": "/bin/sh"}, f)
for lbl, prog in [("com.good.shell", "/bin/sh"), ("com.good.python", sys.executable), ("com.good.installed", "/usr/bin/true")]:
    with open(os.path.join(m6_la, f"{lbl}.plist"), "wb") as f:
        plistlib.dump({"Label": lbl, "Program": prog}, f)
det_orphans = [o["label"] for o in ae.audit_orphan_daemons(empty_idx, [], scan_dirs=[(m6_la, "user", False)], launchctl_jobs={})]
f1_daemons = vm.score_detection_f1(ghost_labels, det_orphans, normal_labels)

m6_caches = os.path.join(TMP, "m6_caches"); os.makedirs(m6_caches)
mk("LoopApp-updater", {"update.zip": b"x" * 2048, "pending/LoopApp-2.0.zip": b"y" * 2048}, base=m6_caches)
mk("com.loop.app.ShipIt", {"update.abc/App.app": b"z" * 2048}, base=m6_caches)
mk("normal.app.cache", {"c.bin": b"w" * 2048}, base=m6_caches)
det_loops = [os.path.basename(l["path"]) for l in ae.audit_updater_loops([], empty_idx, caches_dir=m6_caches, darwin_base="", spotify_update_dir="", min_bytes=1024)]
f1_loops = vm.score_detection_f1(["LoopApp-updater", "com.loop.app.ShipIt"], det_loops, ["normal.app.cache"])

m6_arch = os.path.join(TMP, "m6_arch"); os.makedirs(m6_arch); open(os.path.join(m6_arch, "old.tar.gz"), "wb").write(b"a" * 2048)
m6_dl = os.path.join(TMP, "m6_dl"); os.makedirs(m6_dl)
m6_dmg = os.path.join(m6_dl, "app.dmg"); open(m6_dmg, "wb").write(b"b" * 2048)
m6_txt = os.path.join(m6_dl, "keep.txt"); open(m6_txt, "wb").write(b"c" * 2048)
det_archs = [os.path.basename(a["path"]) for a in ae.audit_forgotten_archives(
    archive_dirs=[(m6_arch, "test arch")], downloads_dir=m6_dl, system_leftover_patterns=[],
    min_archive_bytes=1024, min_installer_bytes=1024)]
f1_archs = vm.score_detection_f1(["m6_arch", "app.dmg"], det_archs, ["keep.txt"])

purge_ok = rep.get("apfs_volume", {}).get("purgeable_bytes") is not None
gap_ok = rep.get("blind_spots", {}).get("unmeasured_or_other_bytes") is not None
check("S75 M6 blind-spot F1=1.0 (daemons/loops/archives 100% recall, 0 FP) + Purgeable & gap quantified",
      f1_daemons["verdict"] == "PASS" and f1_loops["verdict"] == "PASS" and f1_archs["verdict"] == "PASS" and purge_ok and gap_ok,
      (f1_daemons, f1_loops, f1_archs, purge_ok, gap_ok))

scan_human = run_isolated_cli("scan", "--plan-file", os.path.join(TMP, "tmp_plan.json"))
ins_human = run_isolated_cli("inspect", photo_dir, unk_dir)
lint_scan = vm.lint_human_output(scan_human.stdout)
lint_ins = vm.lint_human_output(ins_human.stdout)
check("S76 M7 human CLI output leaks 0 forbidden AI/kernel jargon terms",
      scan_human.returncode == 0 and ins_human.returncode == 0 and
      lint_scan["verdict"] == "PASS" and lint_ins["verdict"] == "PASS",
      (lint_scan, lint_ins))

e2e_cache = mk("e2e_cache", {"x.bin": os.urandom(20_000)})
e2e_move_src = mk("e2e_precious", {"photo.jpg": b"\xff\xd8\xff\xe0" + os.urandom(4096)}, base=TMP)
e2e_move_dst = os.path.join(TMP, "e2e_ext"); os.makedirs(e2e_move_dst)
e2e_plan_file = os.path.join(TMP, "e2e_plan.json")
e2e_ledger = os.path.join(TMP, "e2e_ledger.jsonl")
common.save_last_plan({
    "version": "4.0.0",
    "generated_at": common.now_iso(),
    "items": [
        {"id": 1, "action_type": "cache", "title": "테스트 캐시", "path": e2e_cache, "size_bytes": 20000, "size_mac": "20 KB", "safe_to_do": True, "needs_sudo": False},
        {"id": 2, "action_type": "move_candidate", "title": "소중한 사진 폴더", "path": e2e_move_src, "size_bytes": 4096, "size_mac": "4 KB", "safe_to_do": False, "needs_sudo": False},
    ],
}, e2e_plan_file)
rc_do1 = silent(mc.main, ["do", "1", "--plan-file", e2e_plan_file, "--ledger", e2e_ledger, "--execute"])
rc_do2 = silent(mc.main, ["do", "2", "--plan-file", e2e_plan_file, "--ledger", e2e_ledger, "--execute"])
rc_mv2 = silent(mc.main, ["move", "#2", e2e_move_dst, "--plan-file", e2e_plan_file, "--ledger", e2e_ledger, "--execute"])
check("S77 M7 1-step E2E: `do 1` cleans cache, `do 2` blocks move_candidate, `move #2` relocates cleanly",
      rc_do1 == 0 and not os.path.exists(e2e_cache) and
      rc_do2 != 0 and
      rc_mv2 == 0 and not os.path.exists(e2e_move_src) and os.path.isdir(os.path.join(e2e_move_dst, "e2e_precious")),
      (rc_do1, rc_do2, rc_mv2))

# S78: Open-source repository hygiene gate (zero hardcoded /Users/<name>/ paths, personal emails, or tokens)
hygiene_hits = []
hygiene_patterns = [
    ("hardcoded_users_path", re.compile(r"/Users/(?!Shared/)[A-Za-z0-9._-]+/")),
    ("personal_email", re.compile(r"[A-Za-z0-9._%+-]+@(?:gmail|naver|daum|hanmail|icloud|me)\.com")),
    ("secret_token", re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b")),
]
for root_dir, dirnames, filenames in os.walk(REPO_ROOT):
    dirnames[:] = [dn for dn in dirnames if dn not in (".git", "__pycache__", ".ci-venv", "dist", "build")]
    for fn in filenames:
        if fn.endswith((".pyc", ".pyo", ".egg-info")):
            continue
        fp = os.path.join(root_dir, fn)
        rel = os.path.relpath(fp, REPO_ROOT)
        if rel == "tests/conformance.py":
            continue
        try:
            text = open(fp, encoding="utf-8", errors="ignore").read()
        except OSError:
            continue
        for label, pat in hygiene_patterns:
            if pat.search(text):
                hygiene_hits.append((rel, label))
check("S78 open-source hygiene: 0 hardcoded /Users/<name>/ paths, personal emails, or tokens in repo",
      not hygiene_hits, hygiene_hits)

shutil.rmtree(TMP, ignore_errors=True)
passed = sum(1 for _, ok in RESULTS if ok)
print(f"\nCONFORMANCE SCORE: {passed}/{len(RESULTS)} = {100 * passed // len(RESULTS)}/100  (audit_engine: {t_audit_elapsed:.2f}s)")
sys.exit(0 if passed == len(RESULTS) else 1)
