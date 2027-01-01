# Source index

bughunt references the standards and public guidance below. All were checked on **2027-01-01**. Versions are recorded as observed on that date; re-check before relying on a version-specific claim. Links are provided for attribution and verification; bughunt does not copy large portions of these works.

## Agent Skills and client documentation

| Source | Version / status observed | URL | What bughunt uses from it |
| --- | --- | --- | --- |
| Agent Skills specification | Living specification; page checked 2027-01-01 | https://agentskills.io/specification | `SKILL.md` frontmatter fields and limits, directory conventions, progressive disclosure, file-reference guidance |
| Agent Skills repository | `main` branch README checked 2027-01-01 | https://github.com/agentskills/agentskills | Standard overview, skill directory structure, license information |
| Agent Skills client showcase | Living page checked 2027-01-01 | https://agentskills.io/clients | Confirmation that multiple clients support the format; client-specific paths are documented by each client |
| OpenAI Codex: Build skills | Web documentation checked 2027-01-01; page notes Codex CLI behavior from 0.176.0 | https://learn.chatgpt.com/docs/build-skills | Repository/user/admin skill locations (`.agents/skills`), optional `agents/openai.yaml` metadata fields, activation, restart guidance |
| Claude Code: Extend Claude with skills | Web documentation checked 2027-01-01 | https://code.claude.com/docs/en/skills | Personal (`~/.claude/skills`) and project (`.claude/skills`) skill locations for optional installation |
| OpenCode V2: Skills | V2 documentation checked 2027-01-01 | https://opencode.ai/docs/skills | Native global (`~/.config/opencode/skills`) and project (`.opencode/skills`) locations, compatibility sources (`.claude/skills`, `.agents/skills`), path-derived skill IDs, `@skill-id` prompt activation, `opencode/autoinvoke`, reload behavior |
| OpenCode V2: Configuration | V2 documentation checked 2027-01-01 | https://opencode.ai/docs/config | Config locations, `skills` array, live reload and `/reload`; no restart required for config/skill changes |

Notes:

- Codex documentation states that repository skills are read from `.agents/skills` and user skills from `$HOME/.agents/skills`. Starting in Codex CLI 0.176.0, the initial skill list omits descriptions by default; explicit `$skill-name` invocation is therefore documented as the reliable activation method.
- Codex documents optional `agents/openai.yaml` fields under `interface` and `policy`; bughunt uses only documented fields and no unsupported dependency metadata.
- OpenCode V2 derives skill IDs from the file/directory path (not the frontmatter `name`). `bughunt/SKILL.md` therefore has ID `bughunt`; `@bughunt` loads it in a prompt. OpenCode also reads `.claude/skills` and `.agents/skills` for compatibility, while `--opencode-user` and `--opencode-repo` install to OpenCode's native locations. OpenCode documentation states local config/skill changes reload live and `/reload` forces a full reload; bughunt does not tell users to restart OpenCode after install.
- The Agent Skills specification requires `name` and `description`, limits `name` to 64 characters and `description` to 1024 characters, and recommends keeping `SKILL.md` under 500 lines and the instruction body under about 5000 tokens.

## OWASP and application security references

| Source | Version / status observed | URL | What bughunt uses from it |
| --- | --- | --- | --- |
| OWASP Web Security Testing Guide (WSTG) | Stable release 4.2 (2020-12-03); version 5.0 in development on the project site at check time | https://github.com/OWASP/wstg · https://wstg.owasp.org/ · https://github.com/OWASP/wstg/releases/tag/v4.2 | Testing categories and general web test structure |
| OWASP Application Security Verification Standard (ASVS) | Stable release 5.0.0, published 2025-05-30; `latest` prerelease branch excluded from version claims | https://owasp.org/www-project-application-security-verification-standard/ · https://github.com/OWASP/ASVS/releases/tag/v5.0.0_release | Verification-control categories and requirement-focused language |
| OWASP Top 10 | 2025 edition (current released version at check time) | https://owasp.org/www-project-top-ten/ · https://owasp.org/Top10/2025/ | Web risk categories and awareness framing |
| OWASP API Security Top 10 | 2023 edition (current edition at check time) | https://owasp.org/www-project-api-security/ | API risk categories: BOLA, broken authentication, property-level authorization, resource consumption, BFLA, sensitive flows, SSRF, misconfiguration, inventory, unsafe third-party consumption |
| PortSwigger Web Security Academy | Continuously updated; no single release version | https://portswigger.net/web-security | General vulnerability concepts and public learning references |
| CVSS v4.0 specification | CVSS v4.0, specification document version 1.2 (updated 2024-06-18 per document history); current generation per FIRST | https://www.first.org/cvss/ · https://www.first.org/cvss/v4.0/specification-document | CVSS v4.0 metric groups, vector format, and qualitative rating bands |
| FIRST CVSS v3.1 archive | CVSS v3.1 specification retained by FIRST | https://www.first.org/cvss/v3.1/specification-document | CVSS v3.1 metrics and vector format for programs that require that version |

### Version-sensitive observations

- WSTG 4.2 is the latest stable release listed by the OWASP project pages at check time; WSTG 5.0 was described as in development. Do not label content as WSTG 5.0 until that release is published.
- ASVS `latest` branch/release reflects bleeding-edge development (checked 2026-12-08 via GitHub releases API) and is not treated as the stable release. The stable version recorded here is 5.0.0.
- OWASP Top 10 has a 2025 edition; the older 2021 edition remains available. bughunt avoids edition-specific numbering in playbooks so it does not become stale when editions change.
- OWASP API Security Top 10 remains the 2023 edition at check time.
- CVSS v4.0 is current; v3.1 remains supported and common in bug bounty programs. bughunt accepts both vector prefixes and does not convert scores between versions.

## How references were used

bughunt playbooks are original explanations and procedures written for this project. OWASP, PortSwigger, FIRST, OpenAI, Anthropic, and Agent Skills materials are referenced for concepts, structures, and standards only. No third-party text is reproduced at length. Licenses of referenced works remain with their respective owners:

- Agent Skills repository: code under Apache 2.0, documentation under CC-BY-4.0 (as stated in its README).
- OWASP WSTG and ASVS: Creative Commons Attribution-ShareAlike 4.0 (as stated by the projects).
- OWASP API Security Top 10: CC-BY-SA-4.0 (as stated by the project).
- PortSwigger Web Security Academy: content owned by PortSwigger; referenced by URL only.
- CVSS: owned by FIRST.Org, Inc.; used by permission under FIRST's terms, which require attribution and display of the vector string with any published score.

## Maintenance

When updating a reference:

1. Check the current stable version on the official project page or release feed.
2. Update the version, URL, and checked date in this file.
3. Adjust any playbook wording that depends on a changed standard; avoid unexplained edition-specific claims.
4. Run `bash scripts/validate.sh` to confirm links and structure.
