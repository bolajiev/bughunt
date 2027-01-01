#!/usr/bin/env bash
# Uninstall bughunt while preserving files the installer did not create.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/uninstall.sh [TARGET]

Targets (choose one; default: --codex-user):
  --opencode-user              Remove from ~/.config/opencode/skills/bughunt
  --opencode-repo DIR          Remove from DIR/.opencode/skills/bughunt
  --codex-user                 Remove from ~/.agents/skills/bughunt
  --codex-repo DIR             Remove from DIR/.agents/skills/bughunt
  --claude-user                Remove from ~/.claude/skills/bughunt
  --claude-repo DIR            Remove from DIR/.claude/skills/bughunt
  --dest DIR                   Remove from an exact destination directory
  -h, --help                   Show this help.

Only files listed in the installation's .bughunt-install-manifest are
removed. Extra files, including engagement workspaces created inside the skill
directory, are preserved. If no manifest exists, uninstall refuses to guess.
EOF
}

die() {
  printf 'uninstall.sh: error: %s\n' "$*" >&2
  exit 1
}

TARGET_KIND="codex-user"
TARGET_SET=0
REPO_DIR=""
DEST_OVERRIDE=""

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
if [[ -L "$DEST" ]]; then
  die "destination is a symlink; refusing to uninstall through it: $DEST"
fi
if [[ ! -d "$DEST" ]]; then
  printf 'bughunt is not installed at %s\n' "$DEST"
  exit 1
fi
DEST="$(cd "$DEST" && pwd -P)"
MANIFEST="$DEST/.bughunt-install-manifest"
if [[ ! -f "$MANIFEST" ]]; then
  die "no install manifest found at $MANIFEST; refusing to delete files. Remove the directory manually after reviewing its contents."
fi

REMOVED=0
while IFS= read -r relative || [[ -n "$relative" ]]; do
  case "$relative" in
    ''|\#*|/*|*..*) continue ;;
  esac
  if [[ -f "$DEST/$relative" || -L "$DEST/$relative" ]]; then
    rm -f "$DEST/$relative"
    REMOVED=$((REMOVED + 1))
  fi
done < "$MANIFEST"

rm -f "$MANIFEST"
# Remove only empty directories; anything preserved keeps its directory tree.
find "$DEST" -depth -type d -empty -exec rmdir {} + 2>/dev/null || true

PRESERVED=0
if [[ -d "$DEST" ]]; then
  PRESERVED="$(find "$DEST" -type f | wc -l | tr -d ' ')"
fi
printf 'Removed %s installed file(s) from %s\n' "$REMOVED" "$DEST"
if [[ "$PRESERVED" -gt 0 ]]; then
  printf 'Preserved %s non-installed file(s) in %s\n' "$PRESERVED" "$DEST"
  printf 'Review and delete them manually if no longer needed.\n'
else
  printf 'Removed empty installation directory: %s\n' "$DEST"
fi
