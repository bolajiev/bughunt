#!/usr/bin/env bash
# Install or update bughunt for OpenCode, Codex, Claude Code, or another
# Agent Skills-compatible client. No network access is performed.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/install.sh [TARGET] [--update]

Targets (choose one; default: --codex-user):
  --opencode-user              Install to ~/.config/opencode/skills/bughunt
  --opencode-repo DIR          Install to DIR/.opencode/skills/bughunt
  --codex-user                 Install to ~/.agents/skills/bughunt
  --codex-repo DIR             Install to DIR/.agents/skills/bughunt
  --claude-user                Install to ~/.claude/skills/bughunt
  --claude-repo DIR            Install to DIR/.claude/skills/bughunt
  --dest DIR                   Install to an exact destination directory for another client

Options:
  --update                     Refresh shipped files in an existing installation.
                               Extra files (such as engagement data) are preserved.
  -h, --help                   Show this help.

The installer refuses to overwrite an existing installation without --update.
It validates a staging copy before committing it. Python 3.11+ is required.
EOF
}

die() {
  printf 'install.sh: error: %s\n' "$*" >&2
  exit 1
}

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd -P)"
SKILL_SRC="$REPO_ROOT/.agents/skills/bughunt"
[[ -f "$SKILL_SRC/SKILL.md" ]] || die "source skill not found at $SKILL_SRC"
[[ -f "$REPO_ROOT/LICENSE" ]] || die "source LICENSE not found at $REPO_ROOT/LICENSE"

TARGET_KIND="codex-user"
TARGET_SET=0
REPO_DIR=""
DEST_OVERRIDE=""
UPDATE=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --opencode-user|--codex-user|--claude-user)
      [[ "$TARGET_SET" -eq 0 ]] || die "choose exactly one target"
      TARGET_KIND="${1#--}"
      TARGET_SET=1
      shift
      ;;
    --opencode-repo|--codex-repo|--claude-repo)
      [[ "$TARGET_SET" -eq 0 ]] || die "choose exactly one target"
      TARGET_KIND="${1#--}"
      TARGET_SET=1
      shift
      [[ $# -gt 0 ]] || die "$TARGET_KIND requires a repository directory"
      REPO_DIR="$1"
      shift
      ;;
    --dest)
      [[ "$TARGET_SET" -eq 0 ]] || die "choose exactly one target"
      TARGET_KIND="dest"
      TARGET_SET=1
      shift
      [[ $# -gt 0 ]] || die "--dest requires an exact skill directory"
      DEST_OVERRIDE="$1"
      shift
      ;;
    --update)
      UPDATE=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      usage >&2
      die "unknown argument: $1"
      ;;
  esac
done

PYTHON_BIN="${PYTHON:-python3}"
command -v "$PYTHON_BIN" >/dev/null 2>&1 || die "python3 was not found; Python 3.11+ is required"
"$PYTHON_BIN" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' \
  || die "Python 3.11 or newer is required"

case "$TARGET_KIND" in
  opencode-user)
    DEST="$HOME/.config/opencode/skills/bughunt"
    ;;
  codex-user)
    DEST="$HOME/.agents/skills/bughunt"
    ;;
  claude-user)
    DEST="$HOME/.claude/skills/bughunt"
    ;;
  opencode-repo|codex-repo|claude-repo)
    [[ -d "$REPO_DIR" ]] || die "repository directory does not exist: $REPO_DIR"
    REPO_DIR="$(cd "$REPO_DIR" && pwd -P)"
    case "$TARGET_KIND" in
      opencode-repo) DEST="$REPO_DIR/.opencode/skills/bughunt" ;;
      codex-repo) DEST="$REPO_DIR/.agents/skills/bughunt" ;;
      claude-repo) DEST="$REPO_DIR/.claude/skills/bughunt" ;;
    esac
    ;;
  dest)
    [[ -n "$DEST_OVERRIDE" ]] || die "--dest must not be empty"
    case "$DEST_OVERRIDE" in
      /*) DEST="$DEST_OVERRIDE" ;;
      *) DEST="$PWD/$DEST_OVERRIDE" ;;
    esac
    ;;
  *)
    die "unsupported target kind: $TARGET_KIND"
    ;;
esac

DEST="${DEST%/}"
[[ -n "$DEST" ]] || die "destination must not be empty or the filesystem root"

if [[ -L "$DEST" ]]; then
  die "destination is a symlink; refusing to install through it: $DEST"
fi
if [[ -e "$DEST" && ! -d "$DEST" ]]; then
  die "destination exists and is not a directory: $DEST"
fi

PARENT="$(dirname "$DEST")"
BASE="$(basename "$DEST")"
mkdir -p "$PARENT"
PARENT="$(cd "$PARENT" && pwd -P)"
DEST="$PARENT/$BASE"
if [[ -d "$DEST" ]]; then
  DEST="$(cd "$DEST" && pwd -P)"
fi

SKILL_SRC_REAL="$(cd "$SKILL_SRC" && pwd -P)"
if [[ "$DEST" == "$SKILL_SRC_REAL" ]]; then
  printf 'bughunt is already in the source tree at %s; no copy needed.\n' "$DEST"
  exit 0
fi

if [[ -d "$DEST" && "$UPDATE" -ne 1 ]]; then
  die "existing installation found at $DEST; rerun with --update to refresh shipped files (extra files are preserved)"
fi

VERSION="$(sed -n 's/^  version: "\(.*\)"$/\1/p' "$SKILL_SRC/SKILL.md" | head -n 1)"
VERSION="${VERSION:-unknown}"

STAGE_ROOT="$(mktemp -d "$PARENT/.bughunt.install.XXXXXX")"
STAGE="$STAGE_ROOT/bughunt"
mkdir -p "$STAGE"
OLD_LIST="$(mktemp "${TMPDIR:-/tmp}/bughunt-old.XXXXXX")"
NEW_LIST="$(mktemp "${TMPDIR:-/tmp}/bughunt-new.XXXXXX")"
cleanup() {
  if [[ -n "${STAGE_ROOT:-}" && -d "$STAGE_ROOT" ]]; then rm -rf "$STAGE_ROOT"; fi
  rm -f "${OLD_LIST:-}" "${NEW_LIST:-}"
}
trap cleanup EXIT

cp "$SKILL_SRC/SKILL.md" "$STAGE/SKILL.md"
cp "$REPO_ROOT/LICENSE" "$STAGE/LICENSE"
for directory in agents references scripts assets; do
  cp -R "$SKILL_SRC/$directory" "$STAGE/$directory"
done
find "$STAGE" -type d -name '__pycache__' -prune -exec rm -rf {} +
find "$STAGE" -type f \( -name '*.pyc' -o -name '.DS_Store' \) -delete

{
  printf '# bughunt install manifest v1\n'
  printf '# installed_at=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf '# source=%s\n' "$SKILL_SRC_REAL"
  printf '# version=%s\n' "$VERSION"
  (cd "$STAGE" && find . -type f ! -name '.bughunt-install-manifest' | sed 's#^\./##' | LC_ALL=C sort)
} > "$STAGE/.bughunt-install-manifest"

(cd "$STAGE" && find . -type f ! -name '.bughunt-install-manifest' | sed 's#^\./##' | LC_ALL=C sort) > "$NEW_LIST"

printf 'Validating staged skill ...\n'
PYTHONDONTWRITEBYTECODE=1 "$PYTHON_BIN" "$REPO_ROOT/scripts/validate_repo.py" --installed "$STAGE" \
  || die "staged skill failed validation; nothing was installed"

if [[ -d "$DEST" ]]; then
  printf 'Updating existing installation at %s (preserving non-bughunt files) ...\n' "$DEST"
  if [[ -f "$DEST/.bughunt-install-manifest" ]]; then
    cp "$DEST/.bughunt-install-manifest" "$OLD_LIST"
    while IFS= read -r relative || [[ -n "$relative" ]]; do
      case "$relative" in
        ''|\#*|/*|*..*) continue ;;
      esac
      if ! grep -Fxq "$relative" "$NEW_LIST"; then
        rm -f "$DEST/$relative"
      fi
    done < "$OLD_LIST"
  else
    printf 'Warning: no previous install manifest found; shipping files will be overwritten, other files preserved.\n' >&2
  fi
  cp -R "$STAGE/." "$DEST/"
else
  mv "$STAGE" "$DEST"
fi

FILE_COUNT="$(grep -vc '^#' "$DEST/.bughunt-install-manifest" || true)"
printf 'Installed bughunt skill version %s (%s shipped files) to:\n  %s\n' "$VERSION" "$FILE_COUNT" "$DEST"
case "$TARGET_KIND" in
  opencode-*)
    printf '\nOpenCode activation: @bughunt in a prompt (or let OpenCode load it automatically).\n'
    printf 'OpenCode loads local skills live; run /reload if it does not appear.\n'
    ;;
  codex-*)
    printf '\nCodex activation: $bughunt\n'
    printf 'Codex normally detects skill changes automatically; restart Codex if the skill does not appear.\n'
    ;;
  claude-*)
    printf '\nClaude Code activation: /bughunt\n'
    printf 'Restart Claude Code if the skill does not appear.\n'
    ;;
  *)
    printf '\nActivate the skill using your client'"'"'s skill-name syntax (for example @, $, or / plus bughunt).\n'
    printf 'Reload or restart the client if the skill does not appear.\n'
    ;;
esac
