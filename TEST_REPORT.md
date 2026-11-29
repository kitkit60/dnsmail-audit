# dnsmail-audit — Test Report

2026-11-29, Python 3.14.9, Linux 6.8.0-124-generic; audit venv with ruff 0.17.6, bandit 1.9.4, pip-audit 2.10.1.

| Command | Result |
|---|---|
| `python -m unittest discover -q` (baseline) | 26 tests, OK |
| `python -m unittest discover -q` (final) | **39 tests, OK** in 0.9 s |
| `ruff check .` | 0 findings |
| `bandit -r dnsmail_audit.py` | 0 high/medium severity |
| `pip-audit -r requirements-audit.txt` | No known vulnerabilities |
| `python -m build` | wheel + sdist built |
| Fresh-venv wheel install | `dnsmail-audit 0.1.1`; `parse-reports examples/reports` → 3 reports, 2 domains (client-one YELLOW, client-two GREEN) |

Adversarial coverage: SPF sibling includes, void lookups, true loops, DKIM loose `p=`, four DMARC alignment shapes, invalid CLI numbers, gzip report, oversized ZIP member, XXE/billion-laughs, malformed XML, empty directory, HTML escaping. No live DNS was required; the resolver is injected (tests are deterministic local simulations, not real DNS integration).

Mutation testing (scratch copy): reverting alignment OR→AND killed 4 tests. Removing the per-path loop guard survived because the depth cap still converts a true loop to permerror; the guard is defence-in-depth and the sibling-include false positive (the actual bug) is covered by its own test. Honest result: **1/2 mutants killed**.

Fixed: DN-1..DN-6. No unresolved functional defect.
