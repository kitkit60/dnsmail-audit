# dnsmail-audit

Zero-dependency CLI & local report parser to audit SPF, DKIM, and DMARC XML reports across dozens of domains at once.

Small agencies and MSPs manage 10–100 client domains. Per-domain SaaS pricing makes that painful. This tool takes a `domains.txt` file, runs bounded concurrent DNS checks, and gives you a RED / YELLOW / GREEN table plus the exact fix in plain English — no RFC jargon required.

## What it catches

- **The hidden SPF 10-lookup limit.** `include:`, `a`, `mx`, `exists:` and `redirect=` are resolved recursively and counted against RFC 7208's limit. A domain with 11 lookups reports `11/10 — FAIL` and tells you to reduce nested includes.
- **Multiple SPF TXT records, unknown mechanisms, recursion loops** — all classified as `permerror` with evidence.
- **DKIM selectors** probed across `google`, `selector1`, `selector2`, `k1`, `s1`, `s2`, `default`, `resend`, `postmark` (override with `--selector`).
- **DMARC policy posture**: missing records, `p=none`, `p=quarantine`, `pct<100`, missing `rua=`.
- **DMARC aggregate reports** in `.xml`, `.xml.gz` and `.zip`, with inconsistent namespaces, aggregated per domain with pass rates and failing source IPs.
- **DNS timeouts** never hang the batch: strict per-query timeouts, `1.1.1.1` then `8.8.8.8` fallback, and bounded worker concurrency. Unreachable DNS is reported as `YELLOW` / inconclusive — never as a broken domain.

## Install

```bash
pipx install .                          # isolated CLI
uvx --from . dnsmail-audit --help       # no install (also works from a Git URL)
python3 -m pip install .
python3 dnsmail_audit.py --help         # single-script mode
```

Python 3.9+, standard library only. The DNS client is implemented with `socket`/`struct` — no `dnspython`, `requests` or cloud service.

## Batch audit

```bash
dnsmail-audit check domains.txt --format table
dnsmail-audit check domains.txt --format json > audit.json
dnsmail-audit check domains.txt --format html > client-report.html
dnsmail-audit check domains.txt --selector k1 --selector selector1 --timeout 1.0 --workers 16
```

`domains.txt` is one domain per line; blank lines and `#` comments are ignored and duplicates removed.

Actual output from the mocked test resolver:

```text
dnsmail-audit: 3 domain(s) — RED=2 YELLOW=0 GREEN=1

DOMAIN                       GRADE    SPF          DKIM         DMARC        FIRST FIX
client-one.example           GREEN    1/10 ok      present      reject       none
client-two.example           RED      0/10 ok      missing      absent       Publish a v=spf1 TXT record listing your mail senders.
client-three.example         RED      0/10 ok      missing      absent       Publish a v=spf1 TXT record listing your mail senders.
```

A lookup-limit failure looks like this in JSON:

```json
{"status": "permerror", "lookup_count": 11, "lookup_limit": 10,
 "limit_exceeded": true,
 "fix": "Reduce nested include:/a/mx mechanisms (currently 11/10 lookups)"}
```

Exit codes: `0` no RED domains, `1` at least one RED domain (CI fails), `2` runtime error. YELLOW never fails the build — that is where inconclusive DNS results and soft policy posture live.

## Parse DMARC reports

```bash
dnsmail-audit parse-reports ./dmarc-zips/ --format table
dnsmail-audit parse-reports ./dmarc-zips/ --format json > reports.json
```

Real output from the anonymous fixtures in `examples/reports/`:

```text
dnsmail-audit: 3 report(s), 2 domain(s), 0 unreadable

DOMAIN                       GRADE    MESSAGES   DMARC OK  SPF OK    POLICIES
client-one.example           YELLOW   300        80.0%     240       reject
client-two.example           GREEN    100        100.0%    100       quarantine
```

XML parsing rejects DOCTYPE/ENTITY declarations, caps individual reports at 10 MB, caps decompressed ZIP members at 10 MB and archives at 20 members. Bad files are listed under `unreadable` rather than crashing the batch. All committed fixtures use `example` domains and documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`).

## For agencies

Run the CLI across a client list for free. Automated weekly monitoring, white-label PDF client reports and Slack alerts are the hosted layer teams would pay for — they are not implemented here. This repository stays local, auditable and dependency-free.

## Limitations

- SPF evaluates structure, lookup count and a synthetic sender IP (`--ip`, default `192.0.2.1`), not your real mail flows; `ptr` is counted but not reverse-resolved.
- DKIM discovery checks TXT presence, not signature validity.
- DMARC grading is policy-posture based; it does not evaluate real alignment from your mail stream. Use `parse-reports` for observed alignment.
- Report parsing targets standard DMARC aggregate schemas; unusual vendor extensions may be ignored.
- Real DNS queries go to public resolvers; private/split-horizon DNS is not consulted unless you pass `--resolver`.

## Tests

```bash
python3 -m pip install -e '.[dev]'
python3 -m unittest discover -v   # 39 tests: SPF limits, alignment semantics, DKIM discovery,
                                  # grading, gz/zip XML, doctype safety, CLI, adversarial cases
python3 -m ruff check .
```

DNS remediation advice is informational: changing live SPF/DKIM/DMARC records can disrupt mail delivery. Stage policy changes (`p=none` → `quarantine` → `reject`) and verify alignment first.

## Project documentation

- [Engineering audit](ENGINEERING_AUDIT.md), [Security audit](SECURITY_AUDIT.md), [Test report](TEST_REPORT.md), [Real-world validation](REAL_WORLD_VALIDATION.md)
- [Changelog](CHANGELOG.md), [Release checklist](RELEASE_CHECKLIST.md), [Contributing](CONTRIBUTING.md), [Security policy](SECURITY.md)

## License

MIT — see [LICENSE](LICENSE).
