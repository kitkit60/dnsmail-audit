# dnsmail-audit — Real-World Validation

2026-11-29.

- Fresh venv, installed `dnsmail_audit-0.1.1-py3-none-any.whl`.
- `dnsmail-audit --version` → `dnsmail-audit 0.1.1`.
- `dnsmail-audit parse-reports examples/reports --format json` → exit 0, 3 reports, 2 domains: `client-one.example` YELLOW (80% observed DMARC pass), `client-two.example` GREEN (100% after standards-correct alignment).
- DNS batch behaviour was validated with injected fake resolvers, not live DNS; the CI smoke test performs a bounded real DNS query but accepts RED/YELLOW outcomes and asserts only structure. No real provider DNS result is claimed by this audit.
- Locally verified Python 3.10.12 and 3.14.9. CI covers 3.9-3.13; those interpreters were not available locally.
