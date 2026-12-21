#!/usr/bin/env python3
"""
Shared safety & macOS kernel/metadata primitives for mac-cleaner (v4.0).

Zero external dependencies (Python 3.9+ stdlib + native macOS libSystem/CoreFoundation).
Design rules (all fail-CLOSED):
  * 5-tier boundary separation:
      1. system_immutable    : OS/SIP/com.apple.* — NEVER delete, NEVER move.
      2. ephemeral_cache     : allowlisted regenerable caches — safe to prune when unlocked.
      3. redownloadable_asset: local AI models & simulator runtimes — deletable or movable.
      4. user_precious       : user backups/archives/Docker VM/worktrees — NEVER auto-delete,
                               but relocating (move) to external drive IS allowed.
      5. unknown_or_general  : honest inspection required; never auto-deleted.
  * Optional user overrides in ~/.mac-cleaner/config.json:
      {"extra_protected": [...], "extra_cleanable": [...], "extra_archive_dirs": [...]}
"""

from concurrent.futures import ThreadPoolExecutor
import ctypes
import fcntl
import glob
import hashlib
import json
import os
import plistlib
import stat
import struct
import subprocess
import tarfile
from datetime import datetime, timezone

HOME = os.path.expanduser("~")
UID = os.getuid()
STATE_DIR = os.path.join(HOME, ".mac-cleaner")
CONFIG_FILE = os.path.join(STATE_DIR, "config.json")
DEFAULT_LEDGER = os.path.join(STATE_DIR, "ledger.jsonl")
DEFAULT_ARCHIVE_DIR = os.path.join(STATE_DIR, "archives")
LAST_PLAN_FILE = os.path.join(STATE_DIR, "last_plan.json")


def _h(*parts):
    return os.path.join(HOME, *parts)


def load_user_config(config_path=CONFIG_FILE):
    """Load optional ~/.mac-cleaner/config.json without failing on missing/corrupt files."""
    if not os.path.isfile(config_path):
        return {}
    try:
        with open(config_path) as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


# Universal macOS regenerable cache roots: (path, description, allow_self).
# allow_self=False -> only children may be targeted.
_DEFAULT_CLEANABLE_ROOTS = [
    (_h("Library/Caches"), "사용자 앱 캐시 (User Caches)", False),
    (_h("Library/Caches/Homebrew"), "Homebrew 다운로드 캐시", True),
    (_h(".npm/_npx"), "NPX 일회성 실행 캐시", True),
    (_h(".npm/_cacache"), "NPM 패키지 다운로드 캐시", True),
    (_h("Library/pnpm/store"), "pnpm 패키지 캐시 저장소", True),
    (_h("Library/Caches/Yarn"), "Yarn 패키지 캐시", True),
    (_h(".bun/install/cache"), "Bun 패키지 캐시", True),
    (_h(".cache/uv"), "Python uv 패키지 캐시", True),
    (_h(".cache/pip"), "Python pip 패키지 캐시", True),
    (_h(".cache/puppeteer"), "Puppeteer 헤드리스 브라우저 캐시", True),
    (_h(".gradle/caches"), "Gradle 빌드 캐시", True),
    (_h(".cargo/registry/cache"), "Rust Cargo 패키지 캐시", True),
    (_h("Library/Application Support/Google/GoogleUpdater/crx_cache"), "Google 업데이터 컴포넌트 캐시", True),
    (_h("Library/Developer/Xcode/DerivedData"), "Xcode 빌드 임시 파일 (DerivedData)", False),
]

CLEANABLE_ROOTS = list(_DEFAULT_CLEANABLE_ROOTS)

# Universal user precious data: reported by audit, NEVER auto-deleted, but CAN be moved.
_DEFAULT_REPORT_ONLY = [
    (_h("Library/Application Support/MobileSync/Backup"), "iPhone/iPad 로컬 백업"),
    (_h("Library/Developer/Xcode/Archives"), "Xcode 앱 배포 아카이브"),
    (_h("Library/Containers/com.docker.docker/Data/vms"), "Docker Desktop 가상 디스크 (docker system prune 권장)"),
]
REPORT_ONLY = list(_DEFAULT_REPORT_ONLY)

# Universal re-downloadable large assets (separate from user_precious and ephemeral_cache).
REDOWNLOADABLE_ASSETS = [
    (_h(".cache/huggingface/hub"), "HuggingFace 로컬 AI 모델 (재다운로드 가능)"),
    (_h(".ollama/models"), "Ollama 로컬 AI 모델 (재다운로드 가능)"),
    (_h(".cache/lm-studio/models"), "LM Studio 로컬 AI 모델 (재다운로드 가능)"),
    (_h("Library/Developer/CoreSimulator/Caches"), "Xcode 시뮬레이터 캐시"),
]

# Archive directories watched for forgotten cleanup backups.
FORGOTTEN_ARCHIVE_DIRS = [
    (DEFAULT_ARCHIVE_DIR, "맥 청소부(.mac-cleaner)의 임시 보관 아카이브"),
]


def _apply_user_config():
    cfg = load_user_config()
    for p in cfg.get("extra_protected", []):
        if isinstance(p, str) and p.strip():
            REPORT_ONLY.append((os.path.expanduser(p), "사용자 지정 보호 경로"))
    for p in cfg.get("extra_archive_dirs", []):
        if isinstance(p, str) and p.strip():
            FORGOTTEN_ARCHIVE_DIRS.append((os.path.expanduser(p), "사용자 지정 백업 아카이브 폴더"))


_apply_user_config()

# Names / prefixes inside ~/Library/{Caches,Application Support} belonging to macOS system daemons
_SYSTEM_LIBRARY_EXACT = frozenset({
    "Apple",
    "AddressBook",
    "Animoji",
    "App Store",
    "Automator",
    "CallHistoryDB",
    "CallHistoryTransactions",
    "CampoUIInternal",
    "Categories",
    "CloudDocs",
    "CloudKit",
    "CrashReporter",
    "DifferentialPrivacy",
    "DiskImages",
    "FaceTime",
    "FamilyCircle",
    "FileProvider",
    "GameKit",
    "GeoServices",
    "IntelligenceFlow",
    "Knowledge",
    "MobileSync",
    "Music",
    "PassKit",
    "ProApps",
    "appSubscriptions",
    "familycircled",
    "homeenergyd",
    "iCloud",
    "icdd",
    "locationaccessstored",
    "networkserviceproxy",
})
_SYSTEM_APPSUPPORT_PREFIXES = ("com.apple.",) + tuple(sorted(_SYSTEM_LIBRARY_EXACT))

_HARD_SYSTEM_PREFIXES = (
    "/System",
    "/usr",
    "/bin",
    "/sbin",
    "/private/etc",
    "/private/var/db",
    "/private/var/vm",
    "/dev",
)

# ---------------------------------------------------------------- native macOS libc / CoreFoundation
_LIBC = None
_CF = None
XATTR_NOFOLLOW = 0x0001
COPYFILE_ACL = 1 << 0
COPYFILE_STAT = 1 << 1
COPYFILE_XATTR = 1 << 2
COPYFILE_NOFOLLOW_SRC = 1 << 18
COPYFILE_NOFOLLOW_DST = 1 << 19
COPYFILE_METADATA_NOFOLLOW = COPYFILE_ACL | COPYFILE_STAT | COPYFILE_XATTR | COPYFILE_NOFOLLOW_SRC | COPYFILE_NOFOLLOW_DST
F_LOG2PHYS_EXT = 65


def _get_libc():
    global _LIBC
    if _LIBC is None:
        lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
        lib.listxattr.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_int]
        lib.listxattr.restype = ctypes.c_ssize_t
        lib.getxattr.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_int]
        lib.getxattr.restype = ctypes.c_ssize_t
        lib.setxattr.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_int]
        lib.setxattr.restype = ctypes.c_int
        lib.copyfile.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_uint32]
        lib.copyfile.restype = ctypes.c_int
        lib.lchflags.argtypes = [ctypes.c_char_p, ctypes.c_uint32]
        lib.lchflags.restype = ctypes.c_int
        _LIBC = lib
    return _LIBC


def _get_cf():
    global _CF
    if _CF is None:
        cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
        cf.CFURLCreateFromFileSystemRepresentation.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_long, ctypes.c_bool]
        cf.CFURLCreateFromFileSystemRepresentation.restype = ctypes.c_void_p
        cf.CFStringCreateWithCString.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32]
        cf.CFStringCreateWithCString.restype = ctypes.c_void_p
        cf.CFURLCopyResourcePropertyForKey.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p)]
        cf.CFURLCopyResourcePropertyForKey.restype = ctypes.c_bool
        cf.CFNumberGetValue.argtypes = [ctypes.c_void_p, ctypes.c_long, ctypes.c_void_p]
        cf.CFNumberGetValue.restype = ctypes.c_bool
        cf.CFRelease.argtypes = [ctypes.c_void_p]
        _CF = cf
    return _CF


def list_xattrs(path):
    try:
        lib = _get_libc()
        pb = os.fsencode(path)
        sz = lib.listxattr(pb, None, 0, XATTR_NOFOLLOW)
        if sz <= 0:
            return []
        buf = ctypes.create_string_buffer(sz)
        sz2 = lib.listxattr(pb, buf, sz, XATTR_NOFOLLOW)
        if sz2 <= 0:
            return []
        return sorted(n.decode("utf-8", errors="replace") for n in buf.raw[:sz2].split(b"\x00") if n)
    except OSError:
        return []


def get_xattr(path, name):
    try:
        lib = _get_libc()
        pb = os.fsencode(path)
        nb = name.encode("utf-8") if isinstance(name, str) else name
        sz = lib.getxattr(pb, nb, None, 0, 0, XATTR_NOFOLLOW)
        if sz < 0:
            return None
        if sz == 0:
            return b""
        buf = ctypes.create_string_buffer(sz)
        sz2 = lib.getxattr(pb, nb, buf, sz, 0, XATTR_NOFOLLOW)
        if sz2 < 0:
            return None
        return buf.raw[:sz2]
    except OSError:
        return None


def set_xattr(path, name, data):
    try:
        lib = _get_libc()
        pb = os.fsencode(path)
        nb = name.encode("utf-8") if isinstance(name, str) else name
        return lib.setxattr(pb, nb, data, len(data), 0, XATTR_NOFOLLOW) == 0
    except OSError:
        return False


def xattr_digest_map(path, ignore_volatile=True):
    volatile = {"com.apple.provenance"} if ignore_volatile else set()
    out = {}
    for name in list_xattrs(path):
        if name in volatile:
            continue
        raw = get_xattr(path, name)
        if raw is not None:
            out[name] = hashlib.sha256(raw).hexdigest()
    return out


def copy_macos_metadata(src, dst):
    try:
        lib = _get_libc()
        if lib.copyfile(os.fsencode(src), os.fsencode(dst), None, COPYFILE_METADATA_NOFOLLOW) == 0:
            return True
    except OSError:
        pass
    try:
        for name in list_xattrs(src):
            if name == "com.apple.provenance":
                continue
            raw = get_xattr(src, name)
            if raw is not None:
                set_xattr(dst, name, raw)
        st = os.lstat(src)
        if not stat.S_ISLNK(st.st_mode):
            os.chmod(dst, stat.S_IMODE(st.st_mode))
            os.utime(dst, ns=(st.st_atime_ns, st.st_mtime_ns))
        return True
    except OSError:
        return False


def query_volume_purgeable(path="/"):
    try:
        cf = _get_cf()

        def prop(key_name):
            pb = os.fsencode(path)
            url = cf.CFURLCreateFromFileSystemRepresentation(None, pb, len(pb), True)
            if not url:
                return None
            key = cf.CFStringCreateWithCString(None, key_name.encode("utf-8"), 0x08000100)
            val = ctypes.c_void_p()
            err = ctypes.c_void_p()
            out = None
            if cf.CFURLCopyResourcePropertyForKey(url, key, ctypes.byref(val), ctypes.byref(err)) and val.value:
                num = ctypes.c_int64()
                if cf.CFNumberGetValue(val, 4, ctypes.byref(num)):
                    out = num.value
                cf.CFRelease(val)
            cf.CFRelease(key)
            cf.CFRelease(url)
            return out

        avail = prop("NSURLVolumeAvailableCapacityKey")
        imp = prop("NSURLVolumeAvailableCapacityForImportantUsageKey")
        if avail is not None and imp is not None:
            return {
                "available_bytes": avail,
                "important_usage_bytes": imp,
                "purgeable_bytes": max(0, imp - avail),
            }
    except Exception:  # noqa: BLE001
        pass
    return {"available_bytes": None, "important_usage_bytes": None, "purgeable_bytes": None}


def get_apfs_physical_offset(path):
    try:
        fd = os.open(path, os.O_RDONLY)
        try:
            res = fcntl.fcntl(fd, F_LOG2PHYS_EXT, struct.pack("<Iqq", 0, 4096, 0))
            _flags, contig, dev_offset = struct.unpack("<Iqq", res)
            if dev_offset > 0:
                return (contig, dev_offset)
        finally:
            os.close(fd)
    except OSError:
        pass
    return None


def detect_apfs_clones(root, sample_limit=2000):
    seen_offsets = {}
    clone_files = 0
    clone_shared_bytes = 0
    checked = 0
    if os.path.isfile(root):
        return {"clone_files": 0, "clone_shared_bytes": 0, "checked_files": 1}
    stack = [root]
    while stack and checked < sample_limit:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for e in it:
                    if e.is_symlink():
                        continue
                    if e.is_dir(follow_symlinks=False):
                        stack.append(e.path)
                        continue
                    try:
                        st = e.stat(follow_symlinks=False)
                        if not stat.S_ISREG(st.st_mode) or st.st_size < 4096:
                            continue
                        checked += 1
                        po = get_apfs_physical_offset(e.path)
                        if po:
                            _contig, off = po
                            prev_ino = seen_offsets.get(off)
                            if prev_ino is None:
                                seen_offsets[off] = st.st_ino
                            elif prev_ino != st.st_ino:
                                clone_files += 1
                                clone_shared_bytes += getattr(st, "st_blocks", (st.st_size + 511) // 512) * 512
                    except OSError:
                        pass
                    if checked >= sample_limit:
                        break
        except OSError:
            pass
    return {"clone_files": clone_files, "clone_shared_bytes": clone_shared_bytes, "checked_files": checked}


# ---------------------------------------------------------------- 5-tier boundary classification
def _is_system_library_name(name):
    return name.startswith("com.apple.") or name in _SYSTEM_LIBRARY_EXACT


def _is_system_appsupport(rel_path):
    top = rel_path.split(os.sep, 1)[0]
    return _is_system_library_name(top)


def is_hard_system_path(path):
    ap = os.path.abspath(os.path.expanduser(path))
    rp = os.path.realpath(ap)
    for c in (ap, rp):
        if c in ("/", HOME, os.path.realpath(HOME)):
            return (True, "루트 또는 홈 폴더 자체는 건드릴 수 없습니다")
        for pref in _HARD_SYSTEM_PREFIXES:
            if c == pref or c.startswith(pref + os.sep):
                return (True, f"macOS 시스템 보호 영역({pref})입니다")
    return (False, "ok")


def is_system_immutable(path):
    ap = os.path.abspath(os.path.expanduser(path))
    rp = os.path.realpath(ap)
    hs, hreason = is_hard_system_path(ap)
    if hs:
        return (True, hreason)

    candidates = {ap, rp}
    # Allow explicit user_precious subpaths (e.g. MobileSync/Backup) to be classified as user_precious rather than system_immutable
    for ro_path, _desc in REPORT_ONLY:
        ro_abs = os.path.abspath(ro_path)
        ro_real = os.path.realpath(ro_abs)
        for c in candidates:
            if c == ro_abs or c == ro_real or c.startswith(ro_abs + os.sep) or c.startswith(ro_real + os.sep):
                return (False, "ok")

    for lib_sub in ("Library/Caches", "Library/Application Support"):
        base = os.path.realpath(_h(lib_sub))
        for c in candidates:
            if c == base:
                return (True, f"system library root ({lib_sub})")
            if c.startswith(base + os.sep):
                rel = os.path.relpath(c, base)
                if _is_system_library_name(rel.split(os.sep, 1)[0]):
                    return (True, f"macOS system path in {lib_sub}")

    for c in candidates:
        if any(pt.startswith("com.apple.") for pt in c.split(os.sep) if pt):
            return (True, "macOS com.apple.* system component")
    return (False, "ok")


def classify_boundary(path, check_cleanable=True):
    ap = os.path.abspath(os.path.expanduser(path))
    rp = os.path.realpath(ap)
    candidates = {ap, rp}

    if rp.startswith("/System/Library/AssetsV2/com_apple_MobileAsset_iOSSimulatorRuntime"):
        return ("redownloadable_asset", "Xcode iOS 시뮬레이터 런타임 (simctl로 제거 가능)")
    if rp.startswith("/System/Volumes/Data/.adobeTemp"):
        return ("ephemeral_cache", "Adobe 설치 임시 폴더")

    sys_imm, sreason = is_system_immutable(ap)
    if sys_imm:
        return ("system_immutable", sreason)

    for ra_path, desc in REDOWNLOADABLE_ASSETS:
        ra_abs = os.path.abspath(ra_path)
        ra_real = os.path.realpath(ra_abs)
        for c in candidates:
            for r in (ra_abs, ra_real):
                if c == r or c.startswith(r + os.sep):
                    return ("redownloadable_asset", desc)

    for ro_path, desc in REPORT_ONLY:
        ro_abs = os.path.abspath(ro_path)
        ro_real = os.path.realpath(ro_abs)
        for c in candidates:
            for r in (ro_abs, ro_real):
                if c == r or c.startswith(r + os.sep) or r.startswith(c + os.sep):
                    return ("user_precious", desc)

    app_sup = os.path.realpath(_h("Library/Application Support"))
    home_real = os.path.realpath(HOME)
    for c in candidates:
        if c.startswith(app_sup + os.sep):
            rel_parts = os.path.relpath(c, app_sup).split(os.sep)
            if "models" in rel_parts[1:]:
                return ("redownloadable_asset", "앱 로컬 AI 모델 폴더")
        if c.startswith(home_real + os.sep):
            rel_parts = os.path.relpath(c, home_real).split(os.sep)
            for idx in range(len(rel_parts) - 1):
                if rel_parts[idx] == ".claude" and rel_parts[idx + 1] == "worktrees":
                    return ("user_precious", "에이전트 Git 워크트리")

    if check_cleanable:
        for root, desc, allow_self in effective_cleanable_roots():
            r = os.path.realpath(root)
            if (rp == r and allow_self) or rp.startswith(r + os.sep):
                return ("ephemeral_cache", desc)

    return ("unknown_or_general", "일반 경로")


def is_protected_path(path):
    """Fail-closed O(1) guard for clean_engine/vacuum_db."""
    tier, reason = classify_boundary(path, check_cleanable=False)
    if tier == "system_immutable":
        return (True, reason)
    if tier == "user_precious":
        return (True, f"report-only protected path ({reason})")
    if tier == "redownloadable_asset":
        return (True, f"report-only redownloadable asset ({reason})")
    return (False, "ok")


def darwin_user_base():
    try:
        r = subprocess.run(["getconf", "DARWIN_USER_DIR"],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=5, text=True)
        if r.returncode != 0 or not r.stdout.strip():
            return None
        base = os.path.realpath(os.path.dirname(r.stdout.strip().rstrip("/")))
        st = os.lstat(base)
        if stat.S_ISDIR(st.st_mode) and st.st_uid == UID and base.startswith("/private/var/folders/"):
            return base
    except (OSError, subprocess.TimeoutExpired):
        return None
    return None


def discover_cleanable_roots():
    """Dynamically discover safe, regenerable cache roots on any Mac."""
    found = []
    seen = {os.path.realpath(p) for p, _, _ in _DEFAULT_CLEANABLE_ROOTS if os.path.exists(p)}

    def add(path, desc, allow_self=True):
        if os.path.islink(path) or not os.path.isdir(path):
            return
        rp = os.path.realpath(path)
        if rp != os.path.abspath(path) and not path.startswith("/var/folders/"):
            return
        try:
            st = os.lstat(rp)
        except OSError:
            return
        if st.st_uid != UID or rp in seen:
            return
        seen.add(rp)
        found.append((rp, desc, allow_self))

    dbase = darwin_user_base()
    if dbase:
        x_dir = os.path.join(dbase, "X")
        if os.path.isdir(x_dir):
            for p in sorted(glob.glob(os.path.join(x_dir, "*.code_sign_clone"))):
                if not is_system_immutable(p)[0]:
                    add(p, f"브라우저 코드서명 복제본 ({os.path.basename(p)})", True)
        c_dir = os.path.join(dbase, "C")
        if os.path.isdir(c_dir):
            for cname, cdesc in (("clang", "컴파일러 모듈 캐시 (clang)"), ("org.python.python", "Python 임시 컴파일 캐시")):
                p = os.path.join(c_dir, cname)
                if os.path.isdir(p) and not is_system_immutable(p)[0]:
                    add(p, cdesc, True)

    app_sup = _h("Library/Application Support")
    if os.path.isdir(app_sup):
        patterns = [
            ("*/Service Worker/CacheStorage", "웹 서비스워커 캐시"),
            ("*/*/Service Worker/CacheStorage", "웹 서비스워커 캐시"),
            ("*/*/*/Service Worker/CacheStorage", "웹 서비스워커 캐시"),
            ("*/Code Cache", "스크립트 코드 캐시"),
            ("*/*/Code Cache", "스크립트 코드 캐시"),
            ("*/*/*/Code Cache", "스크립트 코드 캐시"),
            ("*/Code Cache.noindex", "스크립트 코드 캐시"),
            ("*/*/*/Code Cache.noindex", "스크립트 코드 캐시"),
            ("*/Cache.noindex", "앱 캐시"),
            ("*/*/*/Cache.noindex", "앱 캐시"),
            ("*/GPUCache", "GPU 그래픽 캐시"),
            ("*/*/GPUCache", "GPU 그래픽 캐시"),
            ("*/DawnCache", "그래픽 셰이더 캐시"),
            ("*/ShaderCache", "그래픽 셰이더 캐시"),
            ("*/Cache/Cache_Data", "Chromium 웹 캐시"),
            ("*/*/Cache/Cache_Data", "Chromium 웹 캐시"),
            ("*/*/*/Cache/Cache_Data", "Chromium 웹 캐시"),
            ("Spotify/PersistentCache", "스트리밍 임시 캐시"),
            ("Adobe/Common/Media Cache Files", "Adobe 미디어 캐시"),
            ("Adobe/Common/Media Cache", "Adobe 미디어 캐시 인덱스"),
        ]
        for pat, kind in patterns:
            for p in sorted(glob.glob(os.path.join(app_sup, pat))):
                rel = os.path.relpath(p, app_sup)
                if _is_system_appsupport(rel) or is_system_immutable(p)[0]:
                    continue
                app_name = rel.split(os.sep, 1)[0]
                add(p, f"{app_name} {kind}", True)

    # Optional user-configured extra cleanable dirs
    cfg = load_user_config()
    for p in cfg.get("extra_cleanable", []):
        if isinstance(p, str) and p.strip():
            ep = os.path.expanduser(p)
            if not is_system_immutable(ep)[0]:
                add(ep, f"사용자 지정 캐시 ({os.path.basename(ep)})", True)

    return found


def effective_cleanable_roots(roots=None):
    if roots is not None:
        return roots
    if CLEANABLE_ROOTS != _DEFAULT_CLEANABLE_ROOTS:
        return CLEANABLE_ROOTS
    return CLEANABLE_ROOTS + discover_cleanable_roots()


def is_sqlite_file(path):
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != UID or st.st_size < 100:
            return False
        with open(path, "rb") as f:
            return f.read(16) == b"SQLite format 3\x00"
    except OSError:
        return False


def read_sqlite_header(path):
    with open(path, "rb") as f:
        hdr = f.read(100)
    if len(hdr) < 100 or hdr[:16] != b"SQLite format 3\x00":
        raise ValueError("not a valid SQLite3 header")
    raw_page_size, write_ver, _read_ver = struct.unpack(">HBB", hdr[16:20])
    page_size = 65536 if raw_page_size == 1 else raw_page_size
    page_count, first_trunk, freelist_count = struct.unpack(">III", hdr[28:40])
    journal_mode = "wal" if (write_ver == 2 or os.path.exists(path + "-wal")) else "delete"
    return {
        "page_size": page_size,
        "page_count": page_count,
        "first_freelist_trunk_page": first_trunk,
        "freelist_pages": freelist_count,
        "journal_mode": journal_mode,
    }


def discover_vacuum_dbs():
    patterns = [
        _h("Library/Application Support", "*", "*.db"),
        _h("Library/Application Support", "*", "*.sqlite"),
        _h("Library/Application Support", "*", "*", "*.db"),
        _h("Library/Application Support", "*", "*", "*.sqlite"),
        _h("Library/Application Support", "*", "*", "*", "*.db"),
        _h("Library/Application Support", "*", "*", "*", "*.sqlite"),
    ]
    app_sup = _h("Library/Application Support")
    found, seen = [], set()
    for pat in patterns:
        for p in sorted(glob.glob(pat)):
            if p.endswith(("-wal", "-shm", "-journal")) or os.path.islink(p):
                continue
            ap = os.path.abspath(p)
            if os.path.realpath(ap) != ap or ap in seen:
                continue
            if ap.startswith(app_sup + os.sep):
                rel = os.path.relpath(ap, app_sup)
                if _is_system_appsupport(rel):
                    continue
            if is_protected_path(ap)[0]:
                continue
            if is_sqlite_file(ap):
                seen.add(ap)
                found.append(ap)
    return found


VACUUM_DBS = discover_vacuum_dbs()


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def format_bytes(size):
    size = float(size)
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if abs(size) < 1024.0:
            return f"{size:.2f} {unit}"
        size /= 1024.0
    return f"{size:.2f} PB"


def format_human_mac(size):
    size = float(size)
    if abs(size) < 1000:
        return f"{int(size)} B"
    for unit in ["KB", "MB", "GB", "TB"]:
        size /= 1000.0
        if abs(size) < 1000.0:
            if unit in ("GB", "TB"):
                return f"{size:.1f} {unit}"
            return f"{size:.0f} {unit}" if abs(size) >= 10 else f"{size:.1f} {unit}"
    return f"{size:.1f} PB"


def sha256_file(path, bufsize=1 << 20):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(bufsize)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def fsync_dir(path):
    try:
        fd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


# ---------------------------------------------------------------- app & process indexing
def index_installed_apps():
    apps = []
    by_bundle = {}
    by_name = {}
    app_dirs = ["/Applications", os.path.join(HOME, "Applications")]
    app_paths = []
    for d in app_dirs:
        if not os.path.isdir(d):
            continue
        try:
            for item in sorted(os.listdir(d)):
                if item.endswith(".app"):
                    p = os.path.join(d, item)
                    if os.path.isdir(p):
                        app_paths.append(p)
        except OSError:
            pass

    def read_one(p):
        info = {
            "path": p,
            "name": os.path.basename(p)[:-4],
            "bundle_name": os.path.basename(p),
            "bundle_id": None,
            "version": None,
            "executable": None,
        }
        plist_p = os.path.join(p, "Contents", "Info.plist")
        if os.path.isfile(plist_p):
            try:
                with open(plist_p, "rb") as f:
                    pl = plistlib.load(f)
                info["bundle_id"] = pl.get("CFBundleIdentifier")
                info["version"] = pl.get("CFBundleShortVersionString") or pl.get("CFBundleVersion")
                info["display_name"] = pl.get("CFBundleDisplayName") or pl.get("CFBundleName") or info["name"]
                info["executable"] = pl.get("CFBundleExecutable")
            except Exception:  # noqa: BLE001
                pass
        return info

    with ThreadPoolExecutor(max_workers=8) as ex:
        for info in ex.map(read_one, app_paths):
            apps.append(info)
            if info["bundle_id"]:
                by_bundle[info["bundle_id"].lower()] = info
            by_name[info["name"].lower()] = info
            if info.get("display_name"):
                by_name[info["display_name"].lower()] = info

    return {"apps": apps, "by_bundle": by_bundle, "by_name": by_name}


def list_running_processes():
    try:
        r = subprocess.run(["ps", "-axo", "pid=,user=,comm="],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=5, text=True, errors="replace")
        if r.returncode != 0:
            return []
    except (OSError, subprocess.TimeoutExpired):
        return []
    procs = []
    for line in r.stdout.splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) == 3:
            procs.append({"pid": parts[0], "user": parts[1], "comm": parts[2]})
    return procs


# ---------------------------------------------------------------- tree helpers
def _walk_entries(root, strict):
    yield ".", root
    stack = [root]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError as e:
            if strict:
                raise e
            continue
        dirs = []
        for entry in entries:
            ap = entry.path
            rel = os.path.relpath(ap, root)
            yield rel, ap
            try:
                if not entry.is_symlink() and entry.is_dir(follow_symlinks=False):
                    dirs.append(ap)
            except OSError as e:
                if strict:
                    raise e
        for d in reversed(dirs):
            stack.append(d)


def dir_stats(path):
    logical = physical = count = deduped = errs = 0
    seen_inodes = set()
    try:
        st0 = os.lstat(path)
        if stat.S_ISLNK(st0.st_mode):
            return {"logical_bytes": 0, "physical_bytes": 0, "entry_count": 1,
                    "hardlinks_deduped": 0, "errors": 0}
        if stat.S_ISREG(st0.st_mode):
            pbytes = getattr(st0, "st_blocks", (st0.st_size + 511) // 512) * 512
            return {"logical_bytes": st0.st_size, "physical_bytes": pbytes, "entry_count": 1,
                    "hardlinks_deduped": 0, "errors": 0}
    except OSError:
        return {"logical_bytes": 0, "physical_bytes": 0, "entry_count": 0,
                "hardlinks_deduped": 0, "errors": 1}

    count = 1
    stack = [path]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    count += 1
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                            continue
                        st = entry.stat(follow_symlinks=False)
                        if stat.S_ISREG(st.st_mode):
                            if st.st_nlink > 1:
                                key = (st.st_dev, st.st_ino)
                                if key in seen_inodes:
                                    deduped += 1
                                    continue
                                seen_inodes.add(key)
                            logical += st.st_size
                            physical += getattr(st, "st_blocks", (st.st_size + 511) // 512) * 512
                    except OSError:
                        errs += 1
        except OSError:
            errs += 1

    return {
        "logical_bytes": logical,
        "physical_bytes": physical,
        "entry_count": count,
        "hardlinks_deduped": deduped,
        "errors": errs,
    }


def dir_size(path):
    st = dir_stats(path)
    return st["logical_bytes"], st["errors"]


def physical_dir_size(path):
    st = dir_stats(path)
    return st["physical_bytes"], st["errors"]


def tree_signature(root):
    count = total = mx = 0
    seen_inodes = set()
    for _rel, ap in _walk_entries(root, strict=True):
        st = os.lstat(ap)
        count += 1
        if stat.S_ISREG(st.st_mode):
            if st.st_nlink > 1:
                key = (st.st_dev, st.st_ino)
                if key not in seen_inodes:
                    seen_inodes.add(key)
                    total += st.st_size
            else:
                total += st.st_size
        mx = max(mx, st.st_mtime_ns)
    return (count, total, mx)


def tree_manifest(root):
    m = {}
    inode_hashes = {}
    for rel, ap in _walk_entries(root, strict=True):
        st = os.lstat(ap)
        mode = stat.S_IMODE(st.st_mode)
        if stat.S_ISLNK(st.st_mode):
            m[rel] = ("l", os.readlink(ap))
        elif stat.S_ISDIR(st.st_mode):
            m[rel] = ("d", mode)
        elif stat.S_ISREG(st.st_mode):
            if st.st_nlink > 1:
                key = (st.st_dev, st.st_ino)
                if key not in inode_hashes:
                    inode_hashes[key] = sha256_file(ap)
                digest = inode_hashes[key]
            else:
                digest = sha256_file(ap)
            m[rel] = ("f", mode, st.st_size, digest)
        elif stat.S_ISSOCK(st.st_mode) or stat.S_ISFIFO(st.st_mode):
            continue
        else:
            raise OSError(f"unsupported special file: {ap}")
    return m


def archive_manifest(archive, top):
    m, hashes = {}, {}
    with tarfile.open(archive, "r:gz") as tf:
        for mem in tf:
            name = mem.name.rstrip("/")
            if name.startswith("/") or ".." in name.split("/"):
                raise ValueError(f"unsafe member name {mem.name!r}")
            if name == top:
                rel = "."
            elif name.startswith(top + "/"):
                rel = name[len(top) + 1:]
            else:
                raise ValueError(f"member outside top dir: {mem.name!r}")
            mode = mem.mode & 0o7777
            if mem.isdir():
                m[rel] = ("d", mode)
            elif mem.issym():
                m[rel] = ("l", mem.linkname)
            elif mem.isreg():
                h = hashlib.sha256()
                f = tf.extractfile(mem)
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
                digest = h.hexdigest()
                hashes[name] = (mem.size, digest)
                m[rel] = ("f", mode, mem.size, digest)
            elif mem.islnk():
                size, digest = hashes[mem.linkname.rstrip("/")]
                hashes[name] = (size, digest)
                m[rel] = ("f", mode, size, digest)
            elif mem.isfifo():
                continue
            else:
                raise ValueError(f"unsupported member type: {mem.name!r}")
    return m


# ---------------------------------------------------------------- lock check
def lock_state(path, timeout=120):
    isdir = os.path.isdir(path) and not os.path.islink(path)
    cmd = ["lsof", "-nP", "-F", "pcn"] + (["+D", path] if isdir else ["--", path])
    try:
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=timeout, text=True, errors="replace")
    except subprocess.TimeoutExpired:
        return ("unknown", f"lsof timed out after {timeout}s")
    except OSError as e:
        return ("unknown", f"lsof unavailable: {e}")
    if r.returncode not in (0, 1):
        return ("unknown", f"lsof rc={r.returncode}: {r.stderr.strip()[:200]}")
    me = str(os.getpid())
    holders = {}
    cur_pid = None
    for l in r.stdout.splitlines():
        if l.startswith("p"):
            cur_pid = l[1:]
        elif l.startswith("c") and cur_pid and cur_pid != me:
            holders[cur_pid] = l[1:]
    if holders:
        summary = ", ".join(f"{name}(pid {pid})" for pid, name in sorted(holders.items())[:5])
        return ("locked", "사용 중인 프로그램: " + summary)
    pids = sorted({l[1:] for l in r.stdout.splitlines() if l.startswith("p")} - {me})
    if pids:
        return ("locked", "held by pid(s) " + ",".join(pids))
    return ("free", "열려 있는 프로세스 없음")


def sqlite_lock_state(db_path, timeout=30):
    candidates = [db_path] + [db_path + s for s in ("-wal", "-shm", "-journal") if os.path.exists(db_path + s)]
    for c in candidates:
        st, detail = lock_state(c, timeout=timeout)
        if st != "free":
            return (st, f"{os.path.basename(c)}: {detail}")
    return ("free", "no open file descriptors on db/wal/shm/journal")


def snapshot_open_paths(timeout=30):
    try:
        r = subprocess.run(["lsof", "-nP", "-F", "pcn"],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=timeout, text=True, errors="replace")
    except (OSError, subprocess.TimeoutExpired):
        return (False, [])
    if r.returncode not in (0, 1):
        return (False, [])
    me = str(os.getpid())
    cur_pid = None
    cur_cmd = ""
    items = []
    for line in r.stdout.splitlines():
        if line.startswith("p"):
            cur_pid = line[1:]
            cur_cmd = ""
        elif line.startswith("c"):
            cur_cmd = line[1:]
        elif line.startswith("n") and cur_pid and cur_pid != me:
            p = line[1:]
            if p.startswith("/"):
                items.append((cur_pid, cur_cmd, p))
    return (True, items)


def match_open_holders(target_path, open_snapshot):
    ok, items = open_snapshot
    if not ok:
        return ("unknown", [])
    rp = os.path.realpath(target_path)
    prefix = rp + os.sep
    wal_companions = {rp + s for s in ("-wal", "-shm", "-journal")}
    pids = set()
    for item in items:
        pid, p = (item[0], item[2]) if len(item) == 3 else (item[0], item[1])
        if p == rp or p.startswith(prefix) or p in wal_companions:
            pids.add(pid)
    pids_sorted = sorted(pids)
    return ("locked" if pids_sorted else "free", pids_sorted)


# ---------------------------------------------------------------- allowlist
def check_target(path, roots=None):
    eff_roots = effective_cleanable_roots(roots)
    p = os.path.abspath(os.path.expanduser(path))
    if os.path.islink(p):
        return (False, "target is a symlink", p)
    if not os.path.isdir(p):
        return (False, "target is not an existing directory", p)
    rp = os.path.realpath(p)
    if rp != p:
        if p.startswith("/var/folders/") and rp == "/private" + p:
            p = rp
        else:
            return (False, "symlink in path components", p)
    if os.path.ismount(p):
        return (False, "target is a mount point", p)
    prot, preason = is_protected_path(p)
    if prot:
        return (False, preason, p)
    for root, _desc, allow_self in eff_roots:
        r = os.path.realpath(root)
        if p == r and allow_self:
            return (True, "ok", p)
        if p.startswith(r + os.sep):
            return (True, "ok", p)
    return (False, "outside cleanable allowlist", p)


def check_restore_destination(dest_path, roots=None):
    eff_roots = effective_cleanable_roots(roots)
    p = os.path.abspath(os.path.expanduser(dest_path))
    if os.path.islink(p):
        return (False, "destination is a symlink", p)
    parent = os.path.dirname(p)
    if not os.path.isdir(parent) or os.path.islink(parent):
        return (False, "destination parent does not exist or is a symlink", p)
    rparent = os.path.realpath(parent)
    if rparent != parent:
        if parent.startswith("/var/folders/") and rparent == "/private" + parent:
            p = os.path.join(rparent, os.path.basename(p))
        else:
            return (False, "symlink in parent path components", p)
    prot, preason = is_protected_path(p)
    if prot:
        return (False, preason, p)
    for root, _desc, allow_self in eff_roots:
        r = os.path.realpath(root)
        if p == r and allow_self:
            return (True, "ok", p)
        if p.startswith(r + os.sep):
            return (True, "ok", p)
    return (False, "destination outside cleanable allowlist", p)


def append_ledger(ledger, entry):
    if not ledger:
        return
    entry = dict(entry, ts=now_iso())
    parent = os.path.dirname(os.path.abspath(ledger))
    os.makedirs(parent, exist_ok=True)
    with open(ledger, "a") as f:
        f.write(json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n")
        f.flush()
        os.fsync(f.fileno())


def save_last_plan(plan, plan_file=LAST_PLAN_FILE):
    os.makedirs(os.path.dirname(os.path.abspath(plan_file)), exist_ok=True)
    tmp = plan_file + f".tmp-{os.getpid()}"
    with open(tmp, "w") as f:
        json.dump(plan, f, indent=2, ensure_ascii=False)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, plan_file)


def load_last_plan(plan_file=LAST_PLAN_FILE):
    if not os.path.isfile(plan_file):
        return None
    try:
        with open(plan_file) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None
