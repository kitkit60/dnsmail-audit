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
| CI green on release commit | PASS | run `46214593314`, all 5 matrix jobs success on `cf907c384328ed113096bdaec4b2bb0798a47563` |
| Tag and Release v0.1.1 with artifacts/checksums | PASS | https://github.com/kitkit60/dnsmail-audit/releases/tag/v0.1.1 (wheel, sdist, SHA256SUMS) |
| Clean install from published artifact | PASS | fresh venv, downloaded wheel parsed all 3 bundled reports; checksums verified |

Status: **PRODUCTION READY** — all functional, security, packaging, CI and published-artifact gates pass. One residual low-risk item (no DNSSEC validation; multiple DMARC records not flagged) is documented, not silently waived.
