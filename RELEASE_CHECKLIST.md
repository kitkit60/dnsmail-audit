# dnsmail-audit — Release Checklist

`v0.1.0` exists (published 2026-11-28) and must not be overwritten. These are backward-compatible repairs plus a corrected DMARC alignment classification, so the release is **v0.1.1**.

| Gate | Status | Evidence |
|---|---|---|
| Clean baseline tree / no destructive Git operations | PASS | Phase Zero inventory |
| Implementation audit | PASS | ENGINEERING_AUDIT.md |
| 39 tests pass | PASS | `python -m unittest discover -q` |
| Lint / SAST / dependency audit | PASS | ruff 0; bandit 0 high/medium; pip-audit clean |
| Mutation testing | PASS with caveat | 1/2 mutants killed; see TEST_REPORT.md |
| Clean install from built wheel | PASS | fresh venv, bundled reports parsed |
| Documentation set complete | PASS | audit, security, test, validation, README, CHANGELOG, CONTRIBUTING, SECURITY |
| CI green on release commit | PENDING | fill after push/watch |
| Tag and Release v0.1.1 with artifacts/checksums | PENDING | fill after publishing |
| Clean install from published artifact | PENDING | fill after publishing |

Status: **public beta ready** pending release gates; no unresolved critical/high security issue.
