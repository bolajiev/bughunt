.PHONY: help validate test install-codex-user install-codex-repo uninstall-codex-user clean

PYTHON ?= python3
SKILL := .agents/skills/bughunt

help:
	@printf '%s\n' \
	  'bughunt targets:' \
	  '  make validate              Run full repository validation (structure, links, syntax, scripts, example, tests)' \
	  '  make test                  Run the offline unittest suite' \
	  '  make install-codex-user    Install to ~/.agents/skills/bughunt' \
	  '  make install-codex-repo REPO=/path/to/repo' \
	  '  make uninstall-codex-user  Remove a manifest-tracked user installation, preserving extra files' \
	  '  make clean                 Remove generated caches and build artifacts'

validate:
	PYTHON="$(PYTHON)" bash scripts/validate.sh

test:
	PYTHONDONTWRITEBYTECODE=1 "$(PYTHON)" -m unittest discover -s tests -p 'test_*.py' -v

install-codex-user:
	PYTHON="$(PYTHON)" bash scripts/install.sh --codex-user

install-codex-repo:
	@test -n "$(REPO)" || (printf 'usage: make install-codex-repo REPO=/path/to/repo\n' >&2; exit 2)
	PYTHON="$(PYTHON)" bash scripts/install.sh --codex-repo "$(REPO)"

uninstall-codex-user:
	bash scripts/uninstall.sh --codex-user

clean:
	find . -type d -name '__pycache__' -prune -exec rm -rf {} +
	find . -type f \( -name '*.pyc' -o -name '*.pyo' \) -delete
	rm -rf .pytest_cache .coverage htmlcov build dist *.egg-info
