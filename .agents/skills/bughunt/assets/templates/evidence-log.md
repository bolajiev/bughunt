# Evidence log

Record each artifact when it is captured. Store originals under `evidence/raw/`
or outside the repository, and share only redacted copies. Never record live
passwords, session tokens, or another person's private data in this log.

| Evidence ID | Captured at (UTC) | Finding ID | Target / source | Description | Collector | Redacted file | SHA-256 | Manifest verified |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| E-001 | | | | | | evidence/ | | |

## Custody notes

- **Capture origin:** browser devtools export, local HAR, script output, or supplied document.
- **Transformation:** tools and commands used to redact, truncate, or normalize the artifact.
- **Review:** who reviewed the redacted copy, and when.
- **Retention:** where the original is kept and when it will be deleted.

## Verification commands

```bash
python3 .agents/skills/bughunt/scripts/redact_secrets.py \
  evidence/raw/capture.har --output evidence/redacted.har
python3 .agents/skills/bughunt/scripts/evidence_manifest.py \
  evidence --base-dir . --output manifest.json
python3 .agents/skills/bughunt/scripts/evidence_manifest.py \
  --verify manifest.json --base-dir .
```
