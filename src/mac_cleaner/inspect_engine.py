#!/usr/bin/env python3
"""
mac-cleaner (v4.0) macOS Provenance-Chain Honest Inspector -- 100% read-only.

Provenance Chain (never hallucinates):
  1. 5-tier boundary classification
  2. Universal deterministic developer/system cache rules
  3. LaunchAgents / LaunchDaemons plist inspection
  4. Bundle (.app/.framework/.bundle/.kext) Info.plist + codesign -dv
  5. pkgutil --file-info (/var/db/receipts)
  6. xattr provenance (com.apple.quarantine, kMDItemWhereFroms)
  7. ~/Library/{Caches,Application Support,Logs} <-> installed apps
  8. Content magic headers (.git, SQLite, installers, media/doc folders, single files)
  9. If no direct evidence -> honestly report `unknown ("모름")` (0% hallucination).
"""

from collections import Counter
import json
import os
import plistlib
import pwd
import re
import stat
import subprocess
import sys
import time
from datetime import datetime
from urllib.parse import urlparse

from . import common

_MEDIA_EXTS = frozenset({
    ".jpg", ".jpeg", ".png", ".heic", ".heif", ".webp", ".gif", ".tif", ".tiff",
    ".raw", ".cr2", ".cr3", ".nef", ".arw", ".dng", ".bmp",
    ".mp4", ".mov", ".m4v", ".mkv", ".avi", ".webm", ".mp3", ".m4a", ".wav", ".flac",
})
_DOC_EXTS = frozenset({
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".hwp", ".hwpx",
    ".pages", ".numbers", ".key", ".md", ".txt", ".rtf", ".csv", ".epub",
})


def _known_rules():
    home = os.path.realpath(common.HOME)

    def under(rp, rel):
        base = os.path.realpath(os.path.join(home, rel))
        return rp == base or rp.startswith(base + os.sep)

    return [
        (
            lambda rp, base: rp == os.path.realpath(common.DEFAULT_ARCHIVE_DIR) or rp.startswith(os.path.realpath(common.DEFAULT_ARCHIVE_DIR) + os.sep),
            "맥 청소부(.mac-cleaner)의 임시 백업 아카이브",
            "삭제 전 백업 옵션으로 묶어둔 압축 파일입니다.",
            "복원할 계획이 없다면 삭제해도 현재 앱·문서에 영향이 없습니다.",
            "delete_safe",
            "알려진 경로 (~/.mac-cleaner/archives)",
        ),
        (
            lambda rp, base: under(rp, ".cache/huggingface"),
            "HuggingFace 로컬 AI 모델 캐시",
            "로컬 AI/NLP 실행을 위해 내려받아 둔 사전학습 모델 파일입니다.",
            "지워도 개인 문서는 안전하며, 나중에 같은 모델을 다시 실행하면 인터넷에서 다시 받습니다.",
            "move_or_delete_redownloadable",
            "표준 HuggingFace 캐시 경로 (~/.cache/huggingface)",
        ),
        (
            lambda rp, base: under(rp, ".ollama/models"),
            "Ollama 로컬 AI 모델 저장소",
            "Ollama로 실행하는 로컬 LLM 모델 가중치 파일입니다.",
            "지워도 개인 문서는 안전하며 `ollama pull`로 다시 받을 수 있습니다. 외장 SSD로 링크 이동도 가능합니다.",
            "move_or_delete_redownloadable",
            "표준 Ollama 모델 경로 (~/.ollama/models)",
        ),
        (
            lambda rp, base: under(rp, ".cache/lm-studio/models"),
            "LM Studio 로컬 AI 모델 저장소",
            "LM Studio에서 내려받은 로컬 LLM(GGUF/MLX) 모델 파일입니다.",
            "지워도 개인 문서는 안전하며 재다운로드하거나 외장 SSD로 옮길 수 있습니다.",
            "move_or_delete_redownloadable",
            "표준 LM Studio 모델 경로 (~/.cache/lm-studio/models)",
        ),
        (
            lambda rp, base: under(rp, "Library/Caches/Homebrew"),
            "Homebrew 패키지 다운로드 캐시",
            "Homebrew가 패키지 설치·업그레이드 시 받아둔 압축 파일 캐시입니다.",
            "지워도 이미 설치된 도구에는 전혀 영향이 없습니다.",
            "delete_safe",
            "표준 Homebrew 캐시 경로 (~/Library/Caches/Homebrew)",
        ),
        (
            lambda rp, base: rp == os.path.realpath(os.path.join(home, ".npm")) or under(rp, ".npm/_cacache") or under(rp, ".npm/_npx"),
            "Node.js(npm/npx) 패키지 다운로드 캐시",
            "npm 설치나 npx 일회성 명령 실행 시 재사용하려고 저장해 둔 캐시입니다.",
            "지워도 기존 프로젝트는 깨지지 않으며 다음 실행 시 필요한 패키지만 다시 받습니다.",
            "delete_safe",
            "표준 npm/npx 캐시 경로 (~/.npm)",
        ),
        (
            lambda rp, base: under(rp, "Library/pnpm/store") or under(rp, "Library/Caches/Yarn") or under(rp, ".bun/install/cache"),
            "JavaScript 패키지 매니저 캐시 (pnpm / Yarn / Bun)",
            "JS/TS 패키지 설치 속도를 높이려고 저장해 두는 전역 캐시입니다.",
            "지워도 기존 프로젝트 소스는 안전하며 다음 설치 시 다시 내려받습니다.",
            "delete_safe",
            "표준 JS 패키지 매니저 캐시 경로",
        ),
        (
            lambda rp, base: under(rp, ".cache/uv") or under(rp, ".cache/pip") or under(rp, "Library/Caches/pip"),
            "Python 패키지 다운로드 캐시 (uv / pip)",
            "Python 패키지를 빠르게 설치하기 위해 보관하는 휠·아카이브 캐시입니다.",
            "지워도 이미 만든 가상환경(.venv)은 유지됩니다.",
            "delete_safe",
            "표준 Python 패키지 캐시 경로",
        ),
        (
            lambda rp, base: under(rp, ".gradle/caches") or under(rp, ".cargo/registry/cache"),
            "빌드 도구 패키지 캐시 (Gradle / Cargo)",
            "Java/Android(Gradle) 또는 Rust(Cargo) 의존성 다운로드 캐시입니다.",
            "지워도 소스 코드는 안전하며 다음 빌드 때 필요한 의존성만 다시 받습니다.",
            "delete_safe",
            "표준 Gradle/Cargo 캐시 경로",
        ),
        (
            lambda rp, base: under(rp, ".cache/puppeteer") or under(rp, "Library/Caches/ms-playwright"),
            "브라우저 자동화용 헤드리스 브라우저 (Puppeteer / Playwright)",
            "웹 자동화·스크린샷·테스트 도구가 사용하는 별도 브라우저 바이너리입니다.",
            "지워도 개인 브라우저(Chrome 등)에는 영향이 없으며 필요 시 재설치할 수 있습니다.",
            "delete_safe",
            "표준 Puppeteer/Playwright 캐시 경로",
        ),
        (
            lambda rp, base: under(rp, "Library/Developer/Xcode/DerivedData"),
            "Xcode 빌드 임시 파일 (DerivedData)",
            "Xcode가 앱을 컴파일할 때 속도를 높이려고 만드는 임시 빌드 캐시입니다.",
            "지워도 소스 코드는 전혀 손상되지 않으며 다음 빌드 때 자동으로 다시 생성됩니다.",
            "delete_safe",
            "표준 Xcode DerivedData 경로",
        ),
        (
            lambda rp, base: under(rp, "Library/Developer/Xcode/Archives"),
            "Xcode 앱 배포 아카이브 (Archives)",
            "App Store 제출이나 배포를 위해 빌드해 둔 과거 앱 아카이브(.xcarchive)입니다.",
            "이미 배포 완료되어 더 이상 심볼(dSYM)이 필요 없는 구버전만 선별 정리하거나 외장으로 이동하세요.",
            "move_or_keep",
            "표준 Xcode Archives 경로",
        ),
        (
            lambda rp, base: under(rp, "Library/Application Support/MobileSync/Backup"),
            "iPhone / iPad 로컬 백업 폴더",
            "Finder로 아이폰·아이패드를 맥에 백업해 둔 전체 기기 백업 데이터입니다.",
            "삭제하면 해당 백업 시점으로 기기를 복원할 수 없습니다. 외장 SSD로 안전하게 이동하거나 Finder에서 오래된 백업만 정리하세요.",
            "move_or_keep",
            "표준 iOS 로컬 백업 경로 (MobileSync/Backup)",
        ),
        (
            lambda rp, base: under(rp, "Library/Containers/com.docker.docker/Data/vms"),
            "Docker Desktop 가상 디스크 이미지 (Docker.raw)",
            "Docker 컨테이너·이미지·볼륨이 저장되는 가상 디스크입니다.",
            "파일을 직접 삭제하지 말고 `docker system prune -a` 또는 Docker Desktop 설정에서 디스크 크기를 줄이세요.",
            "move_or_keep",
            "Docker Desktop 표준 VM 디스크 경로",
        ),
        (
            lambda rp, base: rp.startswith("/System/Library/AssetsV2/com_apple_MobileAsset_iOSSimulatorRuntime"),
            "Xcode iOS 시뮬레이터 OS 이미지",
            "Mac에서 아이폰 화면을 띄워 테스트할 때 쓰는 iOS 가상 런타임입니다.",
            "직접 삭제하지 말고 `mac-cleaner do` 또는 `xcrun simctl runtime delete`로 제거해야 합니다.",
            "simctl_delete",
            "Apple MobileAsset 시뮬레이터 경로",
        ),
        (
            lambda rp, base: rp.startswith("/System/Volumes/Data/.adobeTemp"),
            "Adobe 구버전 설치 임시 폴더 (.adobeTemp)",
            "Adobe 프로그램 설치·업데이트 중 생성되어 정리가 안 된 시스템 임시 폴더입니다.",
            "오래된 설치 잔여물이며 관리자 권한(sudo)으로 삭제해도 안전합니다.",
            "delete_safe_sudo",
            "Adobe 설치 임시 폴더 (/System/Volumes/Data/.adobeTemp)",
        ),
        (
            lambda rp, base: rp.startswith("/Users/Shared/Previously Relocated Items"),
            "macOS 업그레이드 시 격리된 구버전 비호환 파일",
            "macOS 업그레이드 중 시스템 규칙에 맞지 않는 옛날 파일을 따로 빼둔 폴더입니다.",
            "대부분 구형 백신·드라이버 잔여물이며 내부에 개인 파일이 없다면 관리자 권한으로 삭제해도 안전합니다.",
            "delete_safe_sudo",
            "macOS 업그레이드 격리 경로",
        ),
        (
            lambda rp, base: ".code_sign_clone" in rp,
            "브라우저 코드서명 검증용 임시 복제본",
            "Chrome·Whale 같은 브라우저가 업데이트 서명을 검증하려고 앱 전체를 복제해 둔 임시 폴더입니다.",
            "구버전 복제본은 지워도 안전합니다. 최신 복제본은 브라우저를 ⌘Q로 껐다 켜면 정리됩니다.",
            "delete_safe",
            "Darwin 사용자 임시 영역의 *.code_sign_clone",
        ),
        (
            lambda rp, base: base.endswith("-updater") or base.endswith(".ShipIt"),
            "앱 자동 업데이터 대기/임시 폴더",
            "앱이 새 버전을 백그라운드에서 내려받아 두고 재시작 설치를 기다리는 공간입니다.",
            "지워도 작업 파일은 안전하지만 앱이 켜져 있으면 곧 다시 받습니다. 안 쓰는 앱은 앱째 삭제, 쓰는 앱은 ⌘Q 재실행하세요.",
            "quit_or_update_first",
            "Electron/Squirrel 업데이터 패턴 (*-updater / *.ShipIt)",
        ),
        (
            lambda rp, base: "Service Worker/CacheStorage" in rp or base in (
                "Code Cache", "Code Cache.noindex", "Cache.noindex",
                "GPUCache", "DawnCache", "ShaderCache", "Cache_Data",
            ),
            "웹/데스크톱 앱 내부 캐시",
            "앱이 화면 로딩을 빠르게 하려고 저장한 임시 파일입니다.",
            "앱을 종료한 뒤 지우면 안전하며, 계정·서버 문서는 유지되고 캐시만 새로 쌓입니다.",
            "delete_safe",
            "Chromium/Electron 표준 캐시 구조",
        ),
        (
            lambda rp, base: under(rp, "Library/Caches/pnpm") or under(rp, "Library/Caches/node-gyp"),
            "개발 패키지 매니저 캐시",
            "pnpm / node-gyp가 설치 속도를 높이려고 쌓아둔 임시 파일입니다.",
            "지워도 설치된 패키지나 프로젝트 코드에는 영향이 없습니다.",
            "delete_safe",
            "표준 개발 도구 캐시 경로",
        ),
        (
            lambda rp, base: under(rp, "Library/Application Support/Google/GoogleUpdater/crx_cache"),
            "Google 업데이터 컴포넌트 캐시",
            "Chrome/GoogleUpdater가 내부 구성요소를 업데이트할 때 받아둔 임시 파일입니다.",
            "지워도 Chrome 북마크·비밀번호·설정은 유지되며 필요 시 다시 받습니다.",
            "delete_safe",
            "GoogleUpdater 표준 캐시 경로",
        ),
        (
            lambda rp, base: under(rp, "Library/Application Support/Spotify/PersistentCache"),
            "Spotify 스트리밍 임시 캐시",
            "Spotify가 재생한 음악·앨범 커버·업데이트 파일을 임시 저장해 두는 공간입니다.",
            "지워도 플레이리스트와 계정은 서버에 그대로 유지됩니다.",
            "delete_safe",
            "Spotify 표준 캐시 경로",
        ),
        (
            lambda rp, base: under(rp, "Library/Application Support/Adobe/Common/Media Cache"),
            "Adobe 미디어 캐시",
            "Premiere Pro / After Effects 등이 영상 미리보기용으로 생성한 임시 캐시입니다.",
            "지워도 원본 프로젝트와 영상은 안전하며 필요 시 다시 생성됩니다.",
            "delete_safe",
            "Adobe 표준 미디어 캐시 경로",
        ),
    ]


def _detect_file_magic(path):
    try:
        with open(path, "rb") as f:
            head = f.read(32)
    except OSError:
        return (None, None)
    if not head:
        return ("empty", "빈 파일 (0 B)")
    if head.startswith(b"SQLite format 3\x00"):
        return ("sqlite", "SQLite3 데이터베이스")
    if head[:4] in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"):
        return ("macho", "macOS 실행 바이너리 (Mach-O)")
    if head.startswith(b"\x1f\x8b"):
        return ("gzip", "GZIP 압축 파일 (.gz / .tar.gz)")
    if head.startswith(b"PK\x03\x04"):
        return ("zip", "ZIP 아카이브 (.zip / Office 문서 등)")
    if head.startswith(b"%PDF-"):
        return ("pdf", "PDF 문서")
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return ("image", "PNG 이미지")
    if head.startswith(b"\xff\xd8\xff"):
        return ("image", "JPEG 이미지")
    if head.startswith(b"GIF87a") or head.startswith(b"GIF89a"):
        return ("image", "GIF 이미지")
    if head.startswith(b"RIFF") and head[8:12] == b"WEBP":
        return ("image", "WebP 이미지")
    if head[4:8] == b"ftyp":
        brand = head[8:12]
        if brand in (b"heic", b"heix", b"hevc", b"mif1", b"msf1"):
            return ("image", "HEIC 이미지 (아이폰/맥 사진)")
        return ("video", "MP4/MOV 동영상 파일")
    if head.startswith(b"ID3") or head[:2] in (b"\xff\xfb", b"\xff\xf3"):
        return ("audio", "MP3 오디오 파일")
    if head.startswith(b"fLaC"):
        return ("audio", "FLAC 오디오 파일")
    if head.startswith(b"RIFF") and head[8:12] == b"WAVE":
        return ("audio", "WAV 오디오 파일")
    if head.startswith(b"bplist00"):
        return ("plist", "Apple 바이너리 설정 파일 (plist)")
    if head.startswith(b"<?xml"):
        return ("xml", "XML / 텍스트 설정 파일")
    if b"\x00" not in head:
        try:
            head.decode("utf-8")
            return ("text", "텍스트 파일")
        except UnicodeDecodeError:
            pass
    return ("unknown_binary", "알 수 없는 바이너리 파일")


def _probe_xattr_provenance(path):
    prov = {}
    q_raw = common.get_xattr(path, "com.apple.quarantine")
    if q_raw:
        try:
            parts = q_raw.decode("utf-8", errors="replace").strip("\x00").split(";")
            if len(parts) >= 3:
                ts_hex, agent = parts[1], parts[2]
                if agent:
                    prov["download_agent"] = agent
                if ts_hex:
                    try:
                        prov["download_date"] = datetime.fromtimestamp(int(ts_hex, 16)).strftime("%Y-%m-%d %H:%M")
                    except (ValueError, OSError):
                        pass
        except Exception:
            pass

    wf_raw = common.get_xattr(path, "com.apple.metadata:kMDItemWhereFroms")
    if wf_raw:
        try:
            urls = plistlib.loads(wf_raw)
            if isinstance(urls, list):
                valid = [u for u in urls if isinstance(u, str) and u.strip()]
                if valid:
                    prov["where_from_urls"] = valid[:2]
                    host = urlparse(valid[0]).netloc
                    if host:
                        prov["where_from_host"] = host
        except Exception:
            pass
    return prov


def _probe_bundle_info(path):
    candidates = [
        os.path.join(path, "Contents", "Info.plist"),
        os.path.join(path, "Versions", "Current", "Resources", "Info.plist"),
        os.path.join(path, "Resources", "Info.plist"),
    ]
    for cp in candidates:
        if os.path.isfile(cp):
            try:
                with open(cp, "rb") as f:
                    pl = plistlib.load(f)
                return {
                    "plist_path": cp,
                    "bundle_id": pl.get("CFBundleIdentifier"),
                    "name": pl.get("CFBundleDisplayName") or pl.get("CFBundleName") or os.path.basename(path),
                    "version": pl.get("CFBundleShortVersionString") or pl.get("CFBundleVersion"),
                    "package_type": pl.get("CFBundlePackageType"),
                }
            except Exception:
                pass
    return None


def _probe_codesign(path):
    try:
        r = subprocess.run(["codesign", "-dv", "--verbose=2", path],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=3, text=True, errors="replace")
        text = r.stderr + "\n" + r.stdout
        if "code object is not signed" in text or r.returncode != 0:
            return None
        auths = re.findall(r"^Authority=(.+)$", text, flags=re.MULTILINE)
        m_id = re.search(r"^Identifier=(.+)$", text, flags=re.MULTILINE)
        m_team = re.search(r"^TeamIdentifier=(.+)$", text, flags=re.MULTILINE)
        if auths or m_id:
            return {
                "identifier": m_id.group(1).strip() if m_id else None,
                "authority": auths[0].strip() if auths else None,
                "team_id": m_team.group(1).strip() if m_team else None,
            }
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None


def _probe_pkgutil(path):
    probes = [path]
    if os.path.isdir(path):
        for sub in ("Versions/Current/Resources/Info.plist", "Contents/Info.plist"):
            cand = os.path.join(path, sub)
            if os.path.exists(cand):
                probes.append(os.path.realpath(cand))
        try:
            for e in os.scandir(path):
                if e.is_file(follow_symlinks=False):
                    probes.append(e.path)
                    break
        except OSError:
            pass
    for target in probes[:3]:
        try:
            r = subprocess.run(["pkgutil", "--file-info", target],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=3, text=True, errors="replace")
            if r.returncode == 0:
                m_pkg = re.search(r"^pkgid:\s*(.+)$", r.stdout, flags=re.MULTILINE)
                m_ver = re.search(r"^pkg-version:\s*(.+)$", r.stdout, flags=re.MULTILINE)
                if m_pkg:
                    return {
                        "pkgid": m_pkg.group(1).strip(),
                        "pkg_version": m_ver.group(1).strip() if m_ver else None,
                    }
        except (OSError, subprocess.TimeoutExpired):
            pass
    return None


def _sample_dir_clues(path, max_files=2000):
    ext_counter = Counter()
    clue_files = []
    notable = {"readme.md", "readme", "package.json", "pyproject.toml", "info.plist",
               "cargo.toml", "go.mod", "makefile", ".git"}
    newest_mtime = 0.0
    sampled = total_regular = media_ext_count = doc_ext_count = 0
    magic_verified_media = magic_verified_doc = magic_checked = 0
    sample_xattr_prov = {}

    stack = [path]
    while stack and sampled < max_files:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for e in it:
                    sampled += 1
                    low = e.name.lower()
                    if cur == path and (low in notable or low.endswith((".xcodeproj", ".xcworkspace"))):
                        clue_files.append(e.name)
                    try:
                        st = e.stat(follow_symlinks=False)
                        if st.st_mtime > newest_mtime:
                            newest_mtime = st.st_mtime
                    except OSError:
                        pass
                    if e.is_symlink():
                        continue
                    if e.is_dir(follow_symlinks=False):
                        if e.name != ".git":
                            stack.append(e.path)
                    else:
                        if e.name == ".DS_Store":
                            continue
                        total_regular += 1
                        _, ext = os.path.splitext(low)
                        ext_counter[ext if ext else "(확장자 없음)"] += 1
                        if ext in _MEDIA_EXTS:
                            media_ext_count += 1
                        elif ext in _DOC_EXTS:
                            doc_ext_count += 1
                        if magic_checked < 24:
                            magic_checked += 1
                            mkind, _ = _detect_file_magic(e.path)
                            if mkind in ("image", "video", "audio"):
                                magic_verified_media += 1
                            elif mkind in ("pdf", "text", "zip") and ext in _DOC_EXTS:
                                magic_verified_doc += 1
                            if not sample_xattr_prov:
                                xp = _probe_xattr_provenance(e.path)
                                if xp:
                                    sample_xattr_prov = xp
                    if sampled >= max_files:
                        break
        except OSError:
            pass
    return {
        "top_extensions": ext_counter.most_common(5),
        "clue_files": sorted(set(clue_files)),
        "newest_mtime": newest_mtime,
        "total_regular": total_regular,
        "media_ratio": (media_ext_count / total_regular) if total_regular else 0.0,
        "doc_ratio": (doc_ext_count / total_regular) if total_regular else 0.0,
        "magic_checked": magic_checked,
        "magic_verified_media": magic_verified_media,
        "magic_verified_doc": magic_verified_doc,
        "sample_xattr_prov": sample_xattr_prov,
        "truncated": sampled >= max_files,
    }


def _match_owner_app(rp, app_index):
    home = os.path.realpath(common.HOME)
    for sub in ("Library/Caches", "Library/Application Support", "Library/Logs"):
        base = os.path.realpath(os.path.join(home, sub))
        if rp.startswith(base + os.sep):
            top = os.path.relpath(rp, base).split(os.sep, 1)[0]
            low = top.lower()
            if low in app_index["by_bundle"]:
                return (top, app_index["by_bundle"][low], True)
            if low in app_index["by_name"]:
                return (top, app_index["by_name"][low], True)
            for suf in ("-updater", ".shipit"):
                if low.endswith(suf):
                    stem = low[:-len(suf)]
                    if stem in app_index["by_bundle"]:
                        return (top, app_index["by_bundle"][stem], True)
                    if stem in app_index["by_name"]:
                        return (top, app_index["by_name"][stem], True)
            return (top, None, False)
    return (None, None, False)


def _check_symlink_move_allowed(rp, is_dir):
    sys_imm, sreason = common.is_system_immutable(rp)
    if sys_imm:
        return (False, sreason)
    if rp.endswith(".app") or "/Contents/" in rp or rp.endswith(".framework"):
        return (False, "앱 번들(.app)이나 프레임워크는 심볼릭 링크로 옮기면 서명·업데이트가 깨질 수 있습니다.")
    home = os.path.realpath(common.HOME)
    unsafe_prefixes = (
        os.path.join(home, "Library/Containers"),
        os.path.join(home, "Library/Group Containers"),
        os.path.join(home, "Library/Keychains"),
        os.path.join(home, "Library/Preferences"),
        os.path.join(home, "Library/Mail"),
        os.path.join(home, "Library/Messages"),
    )
    for pref in unsafe_prefixes:
        if rp == pref or rp.startswith(pref + os.sep):
            return (False, "macOS 샌드박스/시스템 보호 폴더는 심볼릭 링크 이관이 안전하지 않습니다.")
    if not is_dir and common.is_sqlite_file(rp):
        return (False, "SQLite DB 파일은 심볼릭 링크보다 순수 이동 또는 앱 내 설정을 권장합니다.")
    return (True, "외장 드라이브 등으로 옮긴 뒤 원래 자리에 바로가기(심볼릭 링크)를 둘 수 있습니다.")


def inspect_path(target_path, app_index=None, running_procs=None):
    ap = os.path.abspath(os.path.expanduser(target_path))
    if not os.path.lexists(ap):
        return {
            "exists": False, "path": ap, "boundary": "none",
            "confidence": "unknown", "confidence_ko": "확인 불가",
            "identity_title": "존재하지 않는 경로",
            "purpose": "해당 경로에 파일이나 폴더가 없습니다.",
            "if_deleted": "-", "recommended_action": "none",
            "recommended_action_ko": "경로를 다시 확인하세요",
            "evidence": [], "facts": {},
        }

    st0 = os.lstat(ap)
    is_link = stat.S_ISLNK(st0.st_mode)
    is_dir = stat.S_ISDIR(st0.st_mode) and not is_link
    rp = os.path.realpath(ap) if not is_link else ap
    base = os.path.basename(rp.rstrip("/")) or rp

    if app_index is None:
        app_index = common.index_installed_apps()
    if running_procs is None:
        running_procs = common.list_running_processes()

    boundary, boundary_reason = common.classify_boundary(rp)

    try:
        owner_name = pwd.getpwuid(st0.st_uid).pw_name
    except KeyError:
        owner_name = str(st0.st_uid)

    magic_kind, magic_label = (None, None)
    xattr_prov = {}
    hard_sys_dir = is_dir and common.is_hard_system_path(rp)[0]
    if is_link:
        stats = {"logical_bytes": 0, "physical_bytes": 0, "entry_count": 1, "hardlinks_deduped": 0, "errors": 0}
        clues = {"top_extensions": [], "clue_files": [], "newest_mtime": st0.st_mtime, "total_regular": 0,
                 "media_ratio": 0.0, "doc_ratio": 0.0, "magic_checked": 0,
                 "magic_verified_media": 0, "magic_verified_doc": 0, "sample_xattr_prov": {}}
        magic_label = f"심볼릭 링크 -> {os.readlink(ap)}"
    elif hard_sys_dir:
        stats = {"logical_bytes": 0, "physical_bytes": 0, "entry_count": 0, "hardlinks_deduped": 0, "errors": 0, "skipped_deep_walk": True}
        clues = {"top_extensions": [], "clue_files": [], "newest_mtime": st0.st_mtime, "total_regular": 0,
                 "media_ratio": 0.0, "doc_ratio": 0.0, "magic_checked": 0,
                 "magic_verified_media": 0, "magic_verified_doc": 0, "sample_xattr_prov": {}}
    elif is_dir:
        stats = common.dir_stats(rp)
        clues = _sample_dir_clues(rp)
        xattr_prov = _probe_xattr_provenance(rp) or clues.get("sample_xattr_prov", {})
    else:
        pbytes = getattr(st0, "st_blocks", (st0.st_size + 511) // 512) * 512
        stats = {"logical_bytes": st0.st_size, "physical_bytes": pbytes, "entry_count": 1,
                 "hardlinks_deduped": 0, "errors": 0}
        clues = {"top_extensions": [(os.path.splitext(base.lower())[1] or "(확장자 없음)", 1)],
                 "clue_files": [], "newest_mtime": st0.st_mtime, "total_regular": 1,
                 "media_ratio": 0.0, "doc_ratio": 0.0, "magic_checked": 1,
                 "magic_verified_media": 0, "magic_verified_doc": 0, "sample_xattr_prov": {}}
        magic_kind, magic_label = _detect_file_magic(rp)
        xattr_prov = _probe_xattr_provenance(rp)

    if is_link:
        lock_st, lock_detail = ("free", "심볼릭 링크")
    elif hard_sys_dir:
        lock_st, lock_detail = ("system_protected", "macOS 시스템 보호 영역 (깊은 스캔 생략)")
    else:
        lock_st, lock_detail = common.lock_state(rp, timeout=15)
    newest_ts = clues["newest_mtime"] or st0.st_mtime
    age_days = max(0, int((time.time() - newest_ts) / 86400))
    last_mod_str = datetime.fromtimestamp(newest_ts).strftime("%Y-%m-%d %H:%M")

    sym_ok, sym_reason = _check_symlink_move_allowed(rp, is_dir)
    xattr_names = [x for x in common.list_xattrs(rp) if x != "com.apple.provenance"]
    facts = {
        "kind": "심볼릭 링크" if is_link else ("폴더" if is_dir else "파일"),
        "physical_bytes": stats["physical_bytes"],
        "logical_bytes": stats["logical_bytes"],
        "physical_mac": common.format_human_mac(stats["physical_bytes"]),
        "logical_mac": common.format_human_mac(stats["logical_bytes"]),
        "entry_count": stats["entry_count"],
        "read_errors": stats["errors"],
        "skipped_deep_walk": stats.get("skipped_deep_walk", False),
        "owner": owner_name,
        "needs_sudo": st0.st_uid == 0,
        "last_modified": last_mod_str,
        "age_days": age_days,
        "lock_status": lock_st,
        "lock_detail": lock_detail,
        "file_magic": magic_label,
        "top_extensions": clues["top_extensions"],
        "clue_files": clues["clue_files"],
        "xattr_count": len(xattr_names),
        "provenance": xattr_prov,
        "symlink_move_allowed": sym_ok,
        "symlink_move_reason": sym_reason,
    }

    evidence = []
    confidence = "unknown"
    identity_title = "정체 모름 (자동 판별 불가)"
    purpose = "이 파일/폴더가 어떤 프로그램의 어떤 용도인지 확실한 근거를 찾지 못했습니다. 아래 관찰 사실만 참고해 직접 확인하세요."
    if_deleted = "정체를 모르므로 함부로 지우지 마세요. 공간을 비워야 한다면 삭제 전에 외장 드라이브나 다른 폴더로 먼저 옮겨두는 편이 안전합니다."
    recommended_action = "manual_check_unknown"
    owner_app_info = None
    matched = False

    if boundary == "system_immutable":
        confidence = "verified"
        identity_title = "macOS 시스템 핵심 영역"
        purpose = boundary_reason
        if_deleted = "삭제하거나 옮기면 macOS가 정상 작동하지 않을 수 있습니다."
        recommended_action = "keep_system"
        evidence.append(boundary_reason)
        matched = True

    if not matched:
        for fn, title, purp, impact, act, ev in _known_rules():
            if fn(rp, base):
                confidence = "verified"
                identity_title = title
                purpose = purp
                if_deleted = impact
                recommended_action = act
                evidence.append(ev)
                matched = True
                break

    if not matched and boundary == "user_precious":
        confidence = "verified"
        identity_title = f"{boundary_reason} (사용자 원본 데이터)"
        purpose = f"자동 삭제에서 보호되는 개인 작업·기록 폴더입니다({boundary_reason})."
        if_deleted = "자동 삭제는 차단되어 있습니다. 원본을 지우면 복구할 수 없지만, 용량이 크면 외장 드라이브로 안전하게 이동할 수 있습니다."
        recommended_action = "move_or_keep"
        evidence.append(f"사용자 원본 경계({boundary_reason})")
        matched = True

    if not matched and rp.endswith(".plist") and ("/LaunchAgents/" in rp or "/LaunchDaemons/" in rp):
        try:
            with open(rp, "rb") as f:
                pl = plistlib.load(f)
            lbl = pl.get("Label", base)
            prog = pl.get("Program") or (pl.get("ProgramArguments") or [None])[0]
            prog_exists = bool(prog and os.path.exists(str(prog)))
            confidence = "verified"
            identity_title = f"백그라운드 자동 실행 설정 ({lbl})"
            purpose = f"로그인/부팅 시 `{prog or '지정 프로그램'}`을 백그라운드에서 실행하도록 등록하는 파일입니다."
            if prog and not prog_exists:
                if_deleted = "연결된 실행 파일이 이미 사라진 유령 설정입니다. 등록 해제 후 삭제해도 안전합니다."
                recommended_action = "delete_safe_sudo" if st0.st_uid == 0 else "delete_safe"
                evidence.append(f"plist 내부 실행 경로({prog})가 디스크에 존재하지 않음")
            else:
                if_deleted = "지우면 해당 백그라운드 서비스가 자동 실행되지 않습니다."
                recommended_action = "manual_check_known"
                evidence.append(f"plist 확인 (Label={lbl})")
            matched = True
        except Exception:
            pass

    if not matched and is_dir and base.endswith((".app", ".framework", ".bundle", ".kext", ".prefPane")):
        binfo = _probe_bundle_info(rp)
        cs = _probe_codesign(rp)
        pkg = _probe_pkgutil(rp) if not base.endswith(".app") else None
        if binfo or cs or pkg:
            confidence = "verified"
            kind_ko = "설치된 앱" if base.endswith(".app") else ("시스템/개발 프레임워크" if base.endswith(".framework") else "macOS 번들")
            ver_raw = str(binfo.get("version") or "").split(",")[0].strip() if binfo else ""
            ver_part = f" v{ver_raw}" if ver_raw else ""
            name_part = (binfo["name"] if binfo else base)
            identity_title = f"{kind_ko}: {name_part}{ver_part}"
            parts = []
            if binfo and binfo.get("bundle_id"):
                parts.append(f"식별자 {binfo['bundle_id']}")
                evidence.append(f"Info.plist 확인 ({binfo['bundle_id']})")
            if cs and cs.get("authority"):
                parts.append(f"서명자 {cs['authority']}")
                evidence.append(f"codesign 서명 확인 ({cs['authority']})")
            if pkg and pkg.get("pkgid"):
                parts.append(f"설치 패키지 {pkg['pkgid']}")
                evidence.append(f"pkgutil 영수증 확인 ({pkg['pkgid']})")
            purpose = f"공식 서명/메타데이터가 확인된 {kind_ko}입니다 ({', '.join(parts)})."
            if base.endswith(".app"):
                if_deleted = "앱을 삭제해도 보통 작업 문서는 남지만, 앱 자체는 다시 설치해야 합니다."
                recommended_action = "manual_check_app"
            else:
                if_deleted = "이 프레임워크에 의존하는 개발 도구나 앱이 동작하지 않을 수 있습니다. 사용하지 않는 것이 확실할 때만 제거하세요."
                recommended_action = "manual_check_known"
            matched = True

    if not matched and not rp.startswith(os.path.realpath(common.HOME) + os.sep):
        pkg = _probe_pkgutil(rp)
        cs = _probe_codesign(rp) if not is_dir else None
        if pkg or cs:
            confidence = "verified"
            if pkg:
                identity_title = f"설치 패키지 구성 파일 ({pkg['pkgid']})"
                purpose = f"macOS 설치 영수증에 등록된 프로그램({pkg['pkgid']})의 구성 요소입니다."
                evidence.append(f"pkgutil 설치 영수증 확인 ({pkg['pkgid']})")
            else:
                identity_title = f"서명된 실행 프로그램 ({cs.get('identifier') or base})"
                purpose = f"코드 서명({cs.get('authority')})이 확인된 프로그램 파일입니다."
                evidence.append(f"codesign 확인 ({cs.get('authority')})")
            if_deleted = "설치된 프로그램의 일부이므로 임의로 삭제하면 관련 앱/도구가 깨질 수 있습니다."
            recommended_action = "manual_check_known"
            matched = True

    if not matched:
        top_name, app_info, found_app = _match_owner_app(rp, app_index)
        if top_name:
            home = os.path.realpath(common.HOME)
            in_caches = rp.startswith(os.path.realpath(os.path.join(home, "Library/Caches")) + os.sep)
            in_logs = rp.startswith(os.path.realpath(os.path.join(home, "Library/Logs")) + os.sep)
            in_appsup = rp.startswith(os.path.realpath(os.path.join(home, "Library/Application Support")) + os.sep)
            if found_app:
                owner_app_info = app_info
                confidence = "verified"
                if in_caches:
                    identity_title = f"{app_info['name']} 앱의 캐시 폴더"
                    purpose = f"설치된 '{app_info['name']}' 앱이 로딩 속도를 높이려고 쌓아둔 임시 파일입니다."
                    if_deleted = "지워도 앱과 계정은 안전하며 필요 시 자동으로 다시 생성됩니다."
                    recommended_action = "delete_safe"
                elif in_logs:
                    identity_title = f"{app_info['name']} 앱의 실행 로그"
                    purpose = f"'{app_info['name']}' 앱의 오류 기록·진단 로그입니다."
                    if_deleted = "지워도 앱 실행에는 영향이 없으며 과거 오류 기록만 사라집니다."
                    recommended_action = "delete_safe"
                elif in_appsup:
                    identity_title = f"{app_info['name']} 앱의 설정·저장 데이터"
                    purpose = f"'{app_info['name']}' 앱이 사용하는 로컬 DB·설정·로그인 상태·내부 캐시가 함께 들어 있습니다."
                    if_deleted = "통째로 지우면 로그인·로컬 데이터가 초기화될 수 있습니다. 내부 Cache 폴더만 지우거나 외장으로 이동하세요."
                    recommended_action = "move_or_keep"
                evidence.append(f"설치된 앱 '{app_info['name']}' ({app_info['path']})과 일치")
                matched = True
            elif in_caches or in_logs:
                confidence = "likely"
                identity_title = f"'{top_name}' 관련 {'캐시' if in_caches else '로그'} (설치 앱 미확인)"
                purpose = f"~/Library/{'Caches' if in_caches else 'Logs'} 아래에 있어 임시 파일로 추정되지만, /Applications에서 일치하는 앱을 찾지 못했습니다(이미 지운 앱의 찌꺼기일 수 있음)."
                if_deleted = "대체로 지워도 안전하지만 쓰던 도구의 캐시가 맞는지 이름만 한 번 확인하세요."
                recommended_action = "delete_safe"
                evidence.append(f"표준 {'Caches' if in_caches else 'Logs'} 위치, 일치하는 /Applications 앱 없음")
                matched = True

    if not matched:
        if is_dir and ".git" in clues["clue_files"]:
            confidence = "verified"
            identity_title = f"Git 코드 프로젝트 폴더 ({base})"
            purpose = "Git 버전 관리가 적용된 개발 프로젝트 폴더입니다."
            if_deleted = "원격 저장소(GitHub 등)에 올리지 않은 작업이 있으면 영구 손실됩니다. 안 쓰는 과거 프로젝트는 외장 드라이브로 옮기는 편이 안전합니다."
            recommended_action = "move_or_keep"
            evidence.append("내부에 .git 디렉터리 확인")
            matched = True
        elif not is_dir and magic_kind == "sqlite":
            confidence = "verified"
            identity_title = f"SQLite 데이터베이스 파일 ({base})"
            purpose = "앱의 대화 기록·설정·인덱스 같은 구조화 데이터를 저장하는 DB 파일입니다."
            if_deleted = "직접 삭제하면 해당 앱의 기록/데이터가 사라질 수 있습니다. 빈 공간 정리만 하거나 원본을 보존하세요."
            recommended_action = "move_or_keep"
            evidence.append("SQLite3 16바이트 매직 헤더 확인")
            matched = True
        elif not is_dir and base.lower().endswith((".dmg", ".pkg", ".iso")):
            confidence = "verified"
            identity_title = f"프로그램 설치 이미지/패키지 ({base})"
            purpose = "앱을 설치할 때 내려받은 설치 파일입니다."
            if_deleted = "앱 설치가 이미 끝났다면 삭제해도 설치된 앱에는 전혀 영향이 없습니다."
            recommended_action = "delete_safe"
            evidence.append(f"설치 파일 확장자({os.path.splitext(base.lower())[1]}) 확인")
            matched = True
        elif is_dir and clues["total_regular"] >= 2 and clues["media_ratio"] >= 0.70 and clues["magic_verified_media"] >= 2:
            pct = int(round(clues["media_ratio"] * 100))
            confidence = "verified"
            identity_title = f"사진·영상 미디어 보관 폴더 ({base})"
            purpose = f"실제 이미지·동영상 파일이 대부분({pct}%)을 차지하는 개인 미디어 폴더입니다."
            if_deleted = "개인 사진·영상 원본이므로 지우면 복구할 수 없습니다. 공간을 비우려면 외장 SSD나 클라우드로 이동하세요."
            recommended_action = "move_or_keep"
            evidence.append(f"내부 파일 헤더 실측으로 사진·영상 비율 {pct}% 확인 ({clues['magic_verified_media']}건 샘플 검증)")
            matched = True
        elif is_dir and clues["total_regular"] >= 2 and clues["doc_ratio"] >= 0.70 and clues["magic_verified_doc"] >= 1:
            pct = int(round(clues["doc_ratio"] * 100))
            confidence = "likely"
            identity_title = f"문서 자료 폴더로 추정 ({base})"
            purpose = f"PDF·오피스·텍스트 문서가 {pct}% 이상을 차지하는 자료 폴더로 추정됩니다."
            if_deleted = "개인 문서가 들어 있을 가능성이 높으므로 바로 삭제하지 말고 확인 후 외장으로 옮기세요."
            recommended_action = "move_or_keep"
            evidence.append(f"문서 확장자 비율 {pct}% 및 파일 헤더 샘플 확인")
            matched = True
        elif not is_dir and magic_kind in ("pdf", "image", "video", "audio"):
            confidence = "verified"
            identity_title = f"개인 {magic_label} ({base})"
            purpose = f"파일 내용 헤더로 확인된 {magic_label}입니다."
            if xattr_prov.get("download_agent"):
                purpose += f" ({xattr_prov['download_agent']}에서 내려받음)"
            if_deleted = "원본 문서/미디어 파일입니다. 더 이상 필요 없다면 삭제하거나 외장으로 옮기세요."
            recommended_action = "move_or_keep"
            evidence.append(f"파일 바이너리 헤더 확인 ({magic_label})")
            matched = True
        elif not is_dir and xattr_prov.get("download_agent") and magic_kind in ("zip", "gzip"):
            confidence = "likely"
            host_txt = f" ({xattr_prov['where_from_host']})" if xattr_prov.get("where_from_host") else ""
            identity_title = f"{xattr_prov['download_agent']}에서 내려받은 압축 파일 ({base})"
            purpose = f"{xattr_prov['download_agent']}{host_txt}를 통해 내려받은 {magic_label}입니다."
            if_deleted = "압축을 이미 풀어 사용 중이라면 삭제해도 되지만, 원본 보관이 필요하면 외장으로 옮기세요."
            recommended_action = "move_or_keep"
            evidence.append(f"xattr 다운로드 출처 확인 ({xattr_prov['download_agent']})")
            matched = True
        elif is_dir and any(k in base.lower() for k in ("backup", "archive", "백업", "아카이브")):
            confidence = "likely"
            identity_title = f"과거 백업/아카이브로 추정되는 폴더 ({base})"
            purpose = "폴더 이름으로 보아 과거 작업을 묶어둔 백업 폴더로 추정되지만, 내부 중요도는 자동 판단할 수 없습니다."
            if_deleted = "복구가 불가능하므로 바로 삭제하지 말고 내용을 확인하거나 외장 드라이브로 옮겨두세요."
            recommended_action = "move_or_keep"
            evidence.append(f"폴더 이름 패턴('{base}') 기반 추정 — 내부 파일 직접 확인 필요")
            matched = True

    if xattr_prov.get("where_from_host"):
        evidence.append(f"다운로드 출처 도메인: {xattr_prov['where_from_host']}")
    elif xattr_prov.get("download_agent") and all("xattr" not in e for e in evidence):
        evidence.append(f"다운로드 앱: {xattr_prov['download_agent']} ({xattr_prov.get('download_date', '?')})")

    if lock_st != "free" and recommended_action == "delete_safe":
        recommended_action = "quit_or_update_first"

    conf_ko = {"verified": "확실함", "likely": "추정됨", "unknown": "모름"}[confidence]
    action_ko = {
        "delete_safe": "바로 삭제해도 안전함",
        "delete_safe_sudo": "관리자 권한(sudo)으로 삭제 가능",
        "quit_or_update_first": "현재 사용 중이거나 업데이트 대기 중 — 해당 앱을 ⌘Q로 종료 후 정리",
        "move_or_delete_redownloadable": "삭제(필요 시 재다운로드) 또는 외장 드라이브로 이동 추천",
        "move_or_keep": "함부로 삭제 금지 — 보존하거나 외장 드라이브로 이동 추천",
        "simctl_delete": "직접 삭제 금지 — `mac-cleaner do` 또는 `xcrun simctl runtime delete`로 제거",
        "keep_system": "삭제·이동 금지 (macOS 시스템 보호 영역)",
        "manual_check_app": "안 쓰는 앱이면 앱 본체와 지원 파일 함께 삭제",
        "manual_check_known": "필요 여부를 확인한 뒤 결정",
        "manual_check_unknown": "정체를 모르므로 자동 삭제 금지 — 관찰 사실을 보고 직접 판단하거나 백업 이동",
    }.get(recommended_action, recommended_action)

    return {
        "exists": True, "path": rp, "boundary": boundary,
        "confidence": confidence, "confidence_ko": conf_ko,
        "identity_title": identity_title, "purpose": purpose, "if_deleted": if_deleted,
        "recommended_action": recommended_action, "recommended_action_ko": action_ko,
        "evidence": evidence, "owner_app": owner_app_info, "facts": facts,
    }


def print_human_inspect(res):
    print("=" * 64)
    print(f"  파일 정체 판독 결과  [확신도: {res['confidence_ko']}]")
    print("=" * 64)
    print(f"• 위치     : {res['path']}")
    print(f"• 정체     : {res['identity_title']}")
    print(f"• 용도     : {res['purpose']}")
    print(f"• 지우면?  : {res['if_deleted']}")
    print(f"• 추천 행동: {res['recommended_action_ko']}")

    if res.get("evidence"):
        print(f"• 판단 근거: {'; '.join(res['evidence'])}")
    elif res["confidence"] == "unknown":
        print("• 판단 근거: 영수증·코드서명·다운로드 기록·표준 경로·파일 형식 어디에도 일치 근거가 없어 추측하지 않았습니다.")

    f = res.get("facts", {})
    if f:
        print("\n[객관적 관찰 사실]")
        if f.get("skipped_deep_walk"):
            print(f"  • 유형/크기 : {f['kind']} · macOS 시스템 보호 영역 (깊은 용량 집계 생략)")
        else:
            size_note = f"{f['physical_mac']}"
            if abs(f["logical_bytes"] - f["physical_bytes"]) > max(10 * 1024 * 1024, f["logical_bytes"] * 0.25):
                size_note += f" (겉보기 크기 {f['logical_mac']})"
            print(f"  • 유형/크기 : {f['kind']} · 실제 차지 {size_note} (항목 {f['entry_count']:,}개)")
        print(f"  • 소유/수정 : 소유자 {f['owner']}{' (sudo 필요)' if f['needs_sudo'] else ''} · 마지막 수정 {f['last_modified']} ({f['age_days']}일 전)")
        lock_txt = "열어둔 프로그램 없음" if f["lock_status"] == "free" else f"사용 중/확인 불가 ({f['lock_detail']})"
        print(f"  • 사용 상태 : {lock_txt}")
        if f.get("file_magic"):
            print(f"  • 파일 형식 : {f['file_magic']}")
        prov = f.get("provenance") or {}
        if prov.get("download_agent") or prov.get("where_from_host"):
            pbits = []
            if prov.get("download_agent"):
                pbits.append(f"받은 앱: {prov['download_agent']}")
            if prov.get("download_date"):
                pbits.append(f"받은 시각: {prov['download_date']}")
            if prov.get("where_from_host"):
                pbits.append(f"출처: {prov['where_from_host']}")
            print(f"  • 다운로드 출처: {', '.join(pbits)}")
        if f.get("top_extensions"):
            exts = ", ".join(f"{ext} {cnt}개" for ext, cnt in f["top_extensions"])
            print(f"  • 주요 확장자: {exts}")
        if f.get("clue_files"):
            print(f"  • 단서 파일 : {', '.join(f['clue_files'])}")
        sym_txt = "가능" if f.get("symlink_move_allowed") else f"불가 ({f.get('symlink_move_reason')})"
        print(f"  • 링크 이동 : {sym_txt}")


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    as_json = "--json" in args
    targets = [a for a in args if not a.startswith("--")]
    if not targets:
        print("사용법: inspect <파일_또는_폴더_경로> [--json]", file=sys.stderr)
        return 2
    app_idx = common.index_installed_apps()
    procs = common.list_running_processes()
    results = [inspect_path(t, app_idx, procs) for t in targets]
    if as_json:
        print(json.dumps(results[0] if len(results) == 1 else results, indent=2, ensure_ascii=False))
    else:
        for res in results:
            print_human_inspect(res)
    return 0
