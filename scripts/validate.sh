#!/usr/bin/env bash
# Run bughunt's full validation suite, or validate an installed skill copy.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
PYTHON_BIN="${PYTHON:-python3}"

if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
  printf 'validate.sh: error: python3 was not found; Python 3.11+ is required\n' >&2
  exit 2
fi
if ! "$PYTHON_BIN" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)'; then
  printf 'validate.sh: error: Python 3.11 or newer is required\n' >&2
  exit 2
fi

PYTHONDONTWRITEBYTECODE=1 exec "$PYTHON_BIN" "$SCRIPT_DIR/validate_repo.py" "$@"
