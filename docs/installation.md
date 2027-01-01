# Installation

bughunt is distributed as this repository. Installation copies the self-contained skill directory (`.agents/skills/bughunt/`) into a location your agent client reads. No package download, network access, or background service is required.

## 1. Requirements

- Python **3.11 or newer** on the machine that runs the bundled scripts.
- The repository checkout (or extracted release archive).
- For agent use: an Agent Skills-compatible client. Codex is the primary target; Claude Code installation paths are also supported; other clients can use `--dest` with the exact directory documented by that client.
- No third-party Python packages.
- Optional security tools (Burp Suite, Nmap, etc.) are not installed by bughunt.

Check Python:

```bash
python3 --version
```

```powershell
python --version
```

If the system Python is older than 3.11, install a newer Python or point `PYTHON` at a suitable interpreter for the shell installer (`PYTHON=/path/to/python3.12 ./scripts/install.sh ...`).

## 2. Supported client locations

These paths are based on the clients' documentation as recorded in the [source index](../.agents/skills/bughunt/references/source-index.md).

| Client | Scope | Location | Installer option |
| --- | --- | --- | --- |
| Codex | User | `~/.agents/skills/bughunt/` | `--codex-user` / `-CodexUser` |
| Codex | Repository | `<repo>/.agents/skills/bughunt/` | `--codex-repo <repo>` / `-CodexRepo <repo>` |
| Claude Code | Personal | `~/.claude/skills/bughunt/` | `--claude-user` / `-ClaudeUser` |
| Claude Code | Project | `<repo>/.claude/skills/bughunt/` | `--claude-repo <repo>` / `-ClaudeRepo <repo>` |
| Other compatible client | Client-defined | Exact skill directory | `--dest <dir>` / `-Destination <dir>` |

Codex scans `.agents/skills` from the current directory up to the repository root and also reads `$HOME/.agents/skills`. The skill folder name and the `name` in `SKILL.md` are both `bughunt`.

### Important path distinctions

- `--codex-repo` and `--claude-repo` take the **repository root**, not the skill folder.
- `--dest` takes the **exact skill directory**, for example `/opt/agent/skills/bughunt`.
- If your client only reads a different directory, follow its documentation. bughunt does not claim that every client reads `.agents/skills`; it uses the documented path for each supported client.

## 3. Codex installation (recommended)

### Linux, macOS, WSL, Git Bash

From the bughunt repository root:

```bash
# User-wide
./scripts/install.sh --codex-user

# Repository-local for another repository
./scripts/install.sh --codex-repo /path/to/your/repo
```

If the script is not executable in your checkout, run `bash scripts/install.sh --codex-user` or `chmod +x scripts/install.sh scripts/uninstall.sh scripts/validate.sh` first.

### Windows PowerShell

From the repository root:

```powershell
.\scripts\install.ps1 -CodexUser

.\scripts\install.ps1 -CodexRepo C:\path\to\your\repo
```

If PowerShell blocks local scripts, either unblock just this file or run it in the current process:

```powershell
Unblock-File .\scripts\install.ps1
# or
powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1 -CodexUser
```

### What the installer does

1. Resolves the destination and refuses a symlink or non-directory destination.
2. Refuses to continue if an installation already exists and update mode was not requested.
3. Copies `SKILL.md`, `LICENSE`, `agents/`, `references/`, `scripts/`, and `assets/` into a staging directory beside the destination, excluding `__pycache__` and `.pyc` files.
4. Writes `.bughunt-install-manifest` with the installed files and version.
5. Runs `validate_repo.py --installed` against the staging copy.
6. On a fresh install, renames the staging directory into place. On update, removes obsolete previously shipped files, copies the new shipped files, and leaves all non-shipped files untouched.
7. Prints the destination, version, activation command, and restart guidance.

## 4. Claude Code installation

```bash
./scripts/install.sh --claude-user
./scripts/install.sh --claude-repo /path/to/your/repo
```

```powershell
.\scripts\install.ps1 -ClaudeUser
.\scripts\install.ps1 -ClaudeRepo C:\path\to\your\repo
```

Claude Code uses `~/.claude/skills/<name>/SKILL.md` for personal skills and `.claude/skills/<name>/SKILL.md` for project skills. Its slash-command activation is `/bughunt`. If you maintain one shared checkout for Codex only, no Claude-specific copy is required.

## 5. Other compatible clients

Use the exact destination documented by your client:

```bash
./scripts/install.sh --dest /absolute/path/to/skills/bughunt
```

```powershell
.\scripts\install.ps1 -Destination C:\absolute\path\to\skills\bughunt
```

The client must read a `SKILL.md` with YAML frontmatter and sibling `references/`, `scripts/`, and `assets/` directories. Check your client's current documentation for how it discovers skills, whether it requires a restart, and which frontmatter fields it supports. bughunt only requires the standard `name` and `description` fields and uses optional standard fields plus documented Codex metadata.

## 6. Activation and restart

### Codex

- Explicit activation: `$bughunt`
- Skill picker: `/skills`
- Implicit activation may occur when a request matches the description, but Codex CLI 0.176.0 and later omit skill descriptions from the initial list by default. Use `$bughunt` when you want to be certain.

Codex detects new and changed skills automatically in current versions. If the skill does not appear, restart Codex. If descriptions are still not shown in the picker, check your Codex version and configuration; explicit `$bughunt` invocation does not depend on description listing.

### Claude Code

- Explicit activation: `/bughunt`
- Restart the session if the skill does not appear.

### Other clients

Use the client's documented activation syntax (commonly a `/` or `$` prefix plus `bughunt`). Restart the client if it does not detect the new directory.

## 7. Verify the installation

Run the installed-skill check:

```bash
python3 scripts/validate_repo.py --installed ~/.agents/skills/bughunt
```

For a repository install or custom destination, pass that path instead. The installed check validates structure, frontmatter, Codex metadata, reference links, Python syntax, and that every bundled script starts with `--help`. It does not run the repository unit tests (those are not copied into the installed skill).

You can also confirm the files exist:

```bash
ls ~/.agents/skills/bughunt
python3 ~/.agents/skills/bughunt/scripts/scope_guard.py --help
```

```powershell
Get-ChildItem "$HOME\.agents\skills\bughunt"
python "$HOME\.agents\skills\bughunt\scripts\scope_guard.py" --help
```

## 8. Update procedure

1. Get the newer repository version (`git pull` or replace the checkout with the new release).
2. Preview or review the changelog if needed.
3. Run the same install command with update mode:

   ```bash
   ./scripts/install.sh --codex-user --update
   ```

   ```powershell
   .\scripts\install.ps1 -CodexUser -Update
   ```

4. The staging copy is validated before it replaces shipped files. Files not listed in the previous or new install manifest are preserved.
5. Restart the client if the updated skill does not appear.

If the previous installation has no `.bughunt-install-manifest`, update prints a warning: shipped files are overwritten, other files preserved, and obsolete shipped files may remain. Run the installed validator afterward.

### If you customized the skill

Installed files under `SKILL.md`, `references/`, `scripts/`, and `assets/` are refreshed on update. Keep organization-specific changes in a fork/separate overlay or separate skill, or reapply them after updating. Better customization options are described in [customization.md](customization.md). Engagement workspaces and other non-shipped files are preserved.

## 9. Uninstall procedure

```bash
./scripts/uninstall.sh --codex-user
# or --codex-repo /path/to/repo, --claude-user, --claude-repo /path/to/repo, --dest <exact-dir>
```

```powershell
.\scripts\uninstall.ps1 -CodexUser
```

Uninstall removes only files listed in `.bughunt-install-manifest`, then removes empty directories. It preserves any files you created inside the skill directory (for example an `engagements/` workspace) and prints how many remain for manual review. If the manifest is missing, uninstall refuses to delete files rather than guessing.

Recommended practice: keep engagement workspaces outside the installed skill directory (for example in your research repository). Then uninstall can remove the empty skill directory cleanly, and your data is independent of skill updates.

## 10. Manual installation

If you prefer not to run a script, copy the skill directory and record what you copied:

```bash
mkdir -p ~/.agents/skills
cp -R .agents/skills/bughunt ~/.agents/skills/bughunt
cp LICENSE ~/.agents/skills/bughunt/LICENSE
python3 scripts/validate_repo.py --installed ~/.agents/skills/bughunt
```

Manual installs do not have an install manifest, so `uninstall.sh` will refuse to remove them. Remove a manual install only after reviewing the directory yourself.

Do not copy `__pycache__` or `.pyc` files. They are generated locally and unnecessary.

## 11. Installing into another repository

```bash
cd /path/to/your/research-repo
/path/to/bughunt/scripts/install.sh --codex-repo "$PWD"
```

This creates `.agents/skills/bughunt/` in that repository. Commit it if your team should share the skill. Keep `engagements/`, raw evidence, and `*.har` ignored via `.gitignore`; the bundled `.gitignore` provides a starting point.

## 12. Installing without network access

Everything needed is in the repository. No installer step downloads tools, rules, packages, or skills. `pip` is not used. If a future environment has no network, all bundled scripts and tests still work against local files.

## 13. Platform notes

- **macOS:** system Python may be older than 3.11. Use a recent python.org, Homebrew, or pyenv interpreter and set `PYTHON` if `python3` is too old. The shell installer uses POSIX tools available by default.
- **Linux:** `tar` is not required by the installer; `cp`, `find`, `sed`, `sort`, `mktemp`, and `grep` are used. Minimal containers need `coreutils` and `findutils`.
- **Windows:** use `install.ps1`/`uninstall.ps1` in PowerShell 5.1 or newer, or run the shell scripts under WSL/Git Bash. The Python scripts are cross-platform.
- **Spaces in paths:** quote paths in shell commands. Both installers quote paths they handle.

## 14. Installation troubleshooting

| Symptom | Likely cause | Action |
| --- | --- | --- |
| `existing installation found` | Destination already exists | Review it; use `--update` only if it is bughunt |
| `destination is a symlink` | Destination or its target is a symlink | Manage the target directly or remove the symlink after confirming where it points |
| `Python 3.11 or newer is required` | Interpreter too old or not found | Install Python 3.11+ or set `PYTHON` to a suitable interpreter |
| `staged skill failed validation` | Copy is incomplete/corrupt or validator found a problem | Nothing was committed; re-clone the repository and rerun; read the validator message |
| Skill installed but not visible | Client not restarted, wrong client, or wrong path | Confirm the path for that client, restart, and invoke explicitly with `$bughunt` (Codex) or `/bughunt` (Claude Code) |
| Update did not remove a customized file | File is no longer in manifest or is user-created | Review preserved files; remove deliberate obsolete files manually |
| Uninstall refuses to delete | Missing install manifest | Review the directory manually before removing it |

For script-level errors, see [troubleshooting.md](troubleshooting.md).
