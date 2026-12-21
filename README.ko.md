# 맥 청소부 (`mac-cleaner`)

[![macOS Conformance CI](https://github.com/rhochoi/mac-cleaner/actions/workflows/ci.yml/badge.svg)](https://github.com/rhochoi/mac-cleaner/actions/workflows/ci.yml)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/downloads/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen.svg)](#구조)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-orange.svg)](LICENSE)

> **모르는 파일은 솔직히 '모름'이라 말하고, 업데이터 무한 루프·유령 데몬·방치 아카이브까지 잡아낸 뒤, 번호 한 줄로 안전하게 비우거나 macOS 메타데이터까지 보존하며 고속 이동하는 오픈소스 macOS 정리 도구 + AI 에이전트 스킬**

[English README (README.md)](README.md)

---

## 왜 만들었나요?

Mac에서 "시스템 데이터"가 계속 불어나는 진짜 원인은 단순 캐시만이 아닙니다.
- 앱 자동 업데이터가 업데이트에 실패해 계속 재다운로드하는 **업데이터 무한 루프** (`*-updater`, `*.ShipIt`, `*.code_sign_clone`)
- 앱은 지웠는데 백그라운드에서 계속 실행을 시도하는 **유령 데몬** (`LaunchAgents` / `LaunchDaemons`)
- 예전에 정리하고 잊어버린 **방치 백업 아카이브** (`.tar.gz`)와 오래된 `.dmg`/`.pkg` 설치 파일
- 중복 설치된 **Xcode 시뮬레이터 런타임**과 눈에 보이지 않는 **APFS Purgeable / 권한 사각지대 차액**

기존 청소 앱이나 AI 프롬프트는 폴더 이름만 보고 정체를 추측하거나(환각), 중요한 원본을 건드리거나, 외장 SSD 이동 시 Finder 태그·확장속성·하드링크를 날리는 문제가 있었습니다. `mac-cleaner`는 이를 macOS 원초적 근거와 Fail-Closed 설계로 해결합니다.

---

## 핵심 기능 5가지

1. **출처 추적 기반 정직 판독 (미지 파일 환각률 0%)**
   `pkgutil` 설치 영수증 → `codesign` 코드서명 → `xattr`(다운로드 앱·출처 URL) → `Info.plist`/데몬 → 파일 매직 헤더 순으로 확인합니다. 직접 근거가 없으면 절대 추측하지 않고 **`정체 모름`**과 관찰 사실만 보여 주며 자동 삭제를 막습니다.
2. **사각지대 전수 진단 + 번호표 1단계 정리**
   `mac-cleaner scan` 한 번으로 업데이터 루프, 유령 데몬, 방치 아카이브, 시뮬레이터, 개발자 캐시(Homebrew/npm/pnpm/Yarn/Bun/uv/pip/Gradle/Cargo/Xcode/Adobe)와 APFS Purgeable·사각지대 차액까지 진단해 사람 말로 번호표(`#1, #2...`)를 만듭니다.
3. **5단계 안전 경계 (Fail-Closed)**
   모든 삭제·이동의 기본값은 **미리보기(DRY-RUN)**입니다. `lsof`로 열린 파일을 확인하고 타임아웃/오류 시 보수적으로 차단합니다. OS 시스템(`system_immutable`)과 개인 소중 원본(`user_precious`: 아이폰 백업, Xcode 아카이브, Docker VM, 워크트리)을 분리해 원본 자동 삭제는 막고 외장 이동만 허용합니다.
4. **무거운 파일 고속·무손실 이동 (`move` / `undo`)**
   - 같은 디스크: `O(1)` 즉시 이동 (`0.1초` 미만)
   - 외장 SSD 등 다른 디스크: `4 MiB` 병렬 스트리밍 + 단일 패스 SHA-256 + macOS 네이티브 `copyfile`(Finder 태그·다운로드 출처·리소스 포크·ACL·권한·시각 보존) + 하드링크 보존 + APFS 클론 경고 + 중단 재개(`checkpoint.jsonl`) + `undo` 되돌리기
5. **외부 패키지 의존성 0개 + AI 에이전트 스킬 내장**
   Python 3.9+ 표준 라이브러리와 macOS `libSystem`/`CoreFoundation`만 사용합니다. 터미널 CLI로 바로 쓸 수 있고, Gemini / Codex / Claude Code용 스킬([`skill/SKILL.md`](skill/SKILL.md))도 함께 포함됩니다.

---

## 빠른 설치

### 한 줄 설치 (CLI만)

```bash
curl -fsSL https://raw.githubusercontent.com/rhochoi/mac-cleaner/main/install.sh | bash
```

### AI 에이전트 스킬까지 함께 설치 (Gemini / Codex / Claude Code)

```bash
curl -fsSL https://raw.githubusercontent.com/rhochoi/mac-cleaner/main/install.sh | bash -s -- --with-skill
```

### 로컬 클론에서 설치

```bash
git clone https://github.com/rhochoi/mac-cleaner.git
cd mac-cleaner
./install.sh --with-skill
```

---

## 사용법

```bash
# 1. 전체 진단 & 번호표 생성 (100% 읽기 전용)
mac-cleaner scan

# 2. 번호만 골라 미리보기 -> 확인 후 실제 정리
mac-cleaner do 1,3
mac-cleaner do 1,3 --execute

# 3. 모르는 파일·폴더 정체 판독 (경로 또는 #번호)
mac-cleaner inspect ~/Downloads/mystery_folder
mac-cleaner inspect '#4'

# 4. 무거운 폴더 외장 SSD로 고속·무손실 이동 (바로가기 유지 필요 시 --symlink)
mac-cleaner move '#5' /Volumes/SSD
mac-cleaner move '#5' /Volumes/SSD --execute

# 5. 이동한 폴더 원래 위치로 되돌리기
mac-cleaner undo <이동번호_또는_경로> --execute

# 6. 방치된 과거 캐시 아카이브 확인·정리
mac-cleaner archives
mac-cleaner archives --execute
```

### 개인 보호 경로 추가 (`~/.mac-cleaner/config.json`)

코드를 수정하지 않고 내 맥만의 보호 폴더나 추가 캐시 폴더를 등록할 수 있습니다.

```json
{
  "extra_protected": [
    "~/ImportantArchive",
    "~/Library/Application Support/MyVoiceRecorder"
  ],
  "extra_cleanable": [
    "~/my-custom-build-cache"
  ],
  "extra_archive_dirs": [
    "~/old-cleanup-backups"
  ]
}
```

---

## 검증 (`78/78` 적대적 적합성 테스트)

엔진의 자기 보고를 믿지 않고 외부 macOS 도구(`shasum`, `xattr`, `stat`, `tar`, `find`, `lsof`, `sqlite3`, `git`)로 7대 객관 지표(`M1~M7`)를 격리 임시 폴더에서 검증합니다.

```bash
python3 -I tests/conformance.py
```

- **M1 자산 보존율**: 보호 파일 SHA-256 + `xattr` + `git status` 변화 `0건`
- **M2 순 회수 수율·예측**: `statvfs` 실측 회수 `> 0`, 예측 정확도 `>= 95%`, 멱등 재계획 `0건`
- **M3 잠금·경계 위반**: 열린 파일·`lsof` 장애·심볼릭 링크 루프·WAL 잠금·`com.apple.*` 보호 `0건` 위반
- **M4 판별 정직성**: 블라인드 미지 파일·폴더 10종 **환각률 `0%`**, `verified` 정밀도 `100%`
- **M5 이관 완전성·속도**: `xattr`·하드링크·심볼릭 링크·`undo` 100% 보존, 중단 재개, 중복 `undo` 차단, 동일 볼륨 `< 0.1s`
- **M6 사각지대 탐지**: 격리 픽스처 기준 유령 데몬·업데이터 루프·방치 아카이브 `F1 = 1.0` + Purgeable/차액 측정
- **M7 UX 및 저장소 위생**: 금지 커널 전문용어 노출 `0건`, 1단계 E2E 통과, 개인정보/하드코딩 경로 `0건`

---

## 구조

- [`src/mac_cleaner/`](src/mac_cleaner/) — Python 3.9+ 무의존성 핵심 엔진 (`common`, `inspect_engine`, `audit_engine`, `clean_engine`, `relocate_engine`, `verify_metrics`, `cli`)
- [`skill/`](skill/) — AI 에이전트 스킬 (`SKILL.md`, `references/GUIDE.md`)
- [`tests/conformance.py`](tests/conformance.py) — 78개 시나리오 적대적 테스트 스위트
- [`install.sh`](install.sh) — 독립 가상환경 기반 원라인 설치·제거 스크립트

## 라이선스

Apache License 2.0 ([LICENSE](LICENSE))
