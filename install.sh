#!/usr/bin/env bash
set -euo pipefail

# mac-cleaner installer (macOS, Python 3.9+, zero third-party dependencies)
#
# Usage:
#   ./install.sh                  # Install CLI into ~/.mac-cleaner/venv & ~/.local/bin/mac-cleaner
#   ./install.sh --with-skill     # Also link the AI Agent Skill for Gemini / Codex / Claude Code
#   ./install.sh --uninstall      # Remove ~/.mac-cleaner/venv, ~/.local/bin/mac-cleaner, and skill symlinks
#
# Remote one-liner:
#   curl -fsSL https://raw.githubusercontent.com/rhochoi/mac-cleaner/main/install.sh | bash
#   curl -fsSL https://raw.githubusercontent.com/rhochoi/mac-cleaner/main/install.sh | bash -s -- --with-skill

REPO_URL="${MAC_CLEANER_REPO_URL:-https://github.com/rhochoi/mac-cleaner.git}"
INSTALL_HOME="${HOME}/.mac-cleaner"
SRC_DIR="${INSTALL_HOME}/repo"
VENV_DIR="${INSTALL_HOME}/venv"
BIN_DIR="${HOME}/.local/bin"
BIN_LINK="${BIN_DIR}/mac-cleaner"

WITH_SKILL=0
UNINSTALL=0

for arg in "$@"; do
  case "$arg" in
    --with-skill) WITH_SKILL=1 ;;
    --uninstall)  UNINSTALL=1 ;;
    -h|--help)
      sed -n '3,13p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 2
      ;;
  esac
done

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "Error: mac-cleaner supports macOS (Darwin) only." >&2
  exit 1
fi

if [[ "$UNINSTALL" -eq 1 ]]; then
  rm -f "$BIN_LINK"
  rm -rf "$VENV_DIR"
  for skill_target in \
    "${HOME}/.gemini/config/skills/mac-cleaner" \
    "${HOME}/.codex/skills/mac-cleaner" \
    "${HOME}/.claude/skills/mac-cleaner"; do
    if [[ -L "$skill_target" ]]; then
      rm -f "$skill_target"
      echo "Removed skill link: $skill_target"
    fi
  done
  echo "Uninstalled mac-cleaner CLI (preserved ledger/config in ${INSTALL_HOME})."
  exit 0
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "Error: python3 (>= 3.9) is required." >&2
  exit 1
fi

python3 -c 'import sys; assert sys.version_info >= (3, 9), f"Python 3.9+ required, got {sys.version}"'

# Determine source checkout: local repo directory if script sits inside one, else clone/update into ~/.mac-cleaner/repo
SCRIPT_DIR=""
if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi

if [[ -n "$SCRIPT_DIR" && -f "${SCRIPT_DIR}/pyproject.toml" && -d "${SCRIPT_DIR}/src/mac_cleaner" ]]; then
  PACKAGE_ROOT="$SCRIPT_DIR"
else
  mkdir -p "$INSTALL_HOME"
  if [[ -d "${SRC_DIR}/.git" ]]; then
    git -C "$SRC_DIR" pull --ff-only
  else
    git clone --depth 1 "$REPO_URL" "$SRC_DIR"
  fi
  PACKAGE_ROOT="$SRC_DIR"
fi

echo "==> Creating isolated runtime at ${VENV_DIR}"
mkdir -p "$INSTALL_HOME" "$BIN_DIR"
python3 -m venv "$VENV_DIR"

# Zero-dependency editable/direct install without network downloads (works offline too)
SITE_PKGS="$("$VENV_DIR/bin/python3" -c 'import sysconfig; print(sysconfig.get_path("purelib"))')"
echo "${PACKAGE_ROOT}/src" > "${SITE_PKGS}/mac_cleaner.pth"

cat > "${VENV_DIR}/bin/mac-cleaner" <<EOF
#!${VENV_DIR}/bin/python3
import sys
from mac_cleaner.cli import main
if __name__ == "__main__":
    sys.exit(main())
EOF
chmod +x "${VENV_DIR}/bin/mac-cleaner"
ln -sf "${VENV_DIR}/bin/mac-cleaner" "$BIN_LINK"

echo "==> Installed CLI: ${BIN_LINK} ($("$BIN_LINK" --version))"

if [[ "$WITH_SKILL" -eq 1 ]]; then
  SKILL_SRC="${PACKAGE_ROOT}/skill"
  for base in \
    "${HOME}/.gemini/config/skills" \
    "${HOME}/.codex/skills" \
    "${HOME}/.claude/skills"; do
    if [[ -d "$(dirname "$base")" ]]; then
      mkdir -p "$base"
      ln -sfn "$SKILL_SRC" "${base}/mac-cleaner"
      echo "==> Linked AI Agent Skill: ${base}/mac-cleaner -> ${SKILL_SRC}"
    fi
  done
fi

case ":${PATH}:" in
  *":${BIN_DIR}:"*) ;;
  *)
    echo ""
    echo "Note: Add ${BIN_DIR} to your PATH:"
    echo "  export PATH=\"\$HOME/.local/bin:\$PATH\""
    ;;
esac

echo ""
echo "Done! Try:"
echo "  mac-cleaner scan"
echo "  mac-cleaner inspect ~/Downloads"
