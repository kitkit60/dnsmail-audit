# dnsmail-audit — Security Audit

2026-11-29.

## Automated checks

- Bandit: 0 high severity, 0 medium severity. Findings: B405/B314 (ElementTree) and B105 false positives on counter literals `'0'`. The XML findings are mitigated in `_safe_xml` by explicit `DOCTYPE`/`ENTITY` rejection before parsing; regression-tested with a billion-laughs-style document and the existing external-entity fixture.
- Ruff (`E4,E7,E9,F,W`, py39): 0 findings after removing four unused imports.
- pip-audit: no known vulnerabilities (stdlib-only runtime).
- Secret scan: no credentials in source/history; fixtures use `example.test` domains and documentation IP ranges.
- Workflow: `permissions: contents: read`; no untrusted `run:` interpolation; only tag-pinned first-party actions (low residual supply-chain risk).

## Controls

| Threat | Control | Evidence |
|---|---|---|
| XXE / entity expansion | DOCTYPE and ENTITY rejected before `ET.fromstring` | two regression tests |
| ZIP decompression bomb | declared size check + capped streaming read | `test_oversized_zip_member_is_rejected` |
| Resource exhaustion | 10 MB per report, 20 ZIP members, DNS timeouts, bounded workers | tests + source review |
| Injection / unsafe deserialization | JSON + ElementTree only; no eval/pickle/shell | source review |
| HTML injection in output | `html.escape` on all interpolated fields | `test_html_output_escapes_domain` |
| Unverifiable DNS treated as broken | DnsUnavailable → `unverified` → YELLOW/inconclusive | `test_dns_outage_is_yellow_never_red` |

## Residual risks

- Low: real DNS queries go to public resolvers; no DNSSEC validation is performed. A forged response could mislead the audit. Local CLI only; no automatic remediation.
- Low: multiple DMARC records are not flagged; verify manually.
- No unresolved critical or high-severity security issue.
