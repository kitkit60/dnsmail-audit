# dnsmail-audit — Engineering Audit

Baseline commit `da1e113c639446228d36b8ad08916f3b7d5b0c2c`; audit 2026-11-29.

## Feature inventory

| Capability | Implementation | Verification | Classification |
|---|---|---|---|
| Raw DNS wire client with timeouts, fallback resolvers, cache | `_exchange`, `DNSResolver` | unit tests + local clean-install smoke | IMPLEMENTED_AND_VERIFIED (live DNS not required for correctness) |
| Recursive SPF with RFC 7208 10-lookup budget | `evaluate_spf`, `SpfState.spend` | 11-lookup, nested, MX, loop, void-lookup tests | IMPLEMENTED_AND_VERIFIED |
| Multiple SPF records / unknown mechanisms → permerror | `evaluate_spf` | unit tests | IMPLEMENTED_AND_VERIFIED |
| DKIM selector discovery | `dkim_result` | unit + adversarial loose-`p=` test | IMPLEMENTED_AND_VERIFIED (after fix) |
| DMARC policy posture and alignment grading | `dmarc_result`, `grade_domain` | unit + 4 alignment regression tests | IMPLEMENTED_AND_VERIFIED (after fix) |
| Report ingestion (.xml/.gz/.zip), XXE rejection, size caps | `report_documents`, `_safe_xml`, `parse_aggregate` | unit + adversarial tests | IMPLEMENTED_AND_VERIFIED |
| Stable PASS/FAIL/TEMPORARY_FAILURE/UNKNOWN semantics | statuses `ok`/`permerror`/`unverified`/`none`, grades | grading and DNS-outage tests | IMPLEMENTED_AND_VERIFIED |
| JSON/table/HTML output, exit codes | `render_check`, `render_reports`, `main` | CLI tests, escaping test | IMPLEMENTED_AND_VERIFIED |

## Confirmed defects and repairs

1. **DN-1 (high, standards):** DMARC aggregate alignment counted a message as passing only when *both* DKIM and SPF passed. RFC 7489 requires at least one aligned passing mechanism. Fixed to OR semantics, and an explicit `<dmarc>` result is now authoritative when present. Fixture `client-two.example` correctly moves from YELLOW (80%) to GREEN (100%); the baseline test expectation was updated because the old assertion encoded the bug.
2. **DN-2 (medium):** a global `visited` set treated a domain included twice in *sibling* branches as a recursion loop, producing a false permerror. Loop detection is now per evaluation path; genuine loops remain permerror via path detection and depth cap. Regression: `test_sibling_includes_of_same_domain_are_not_a_loop`.
3. **DN-3 (medium):** any TXT record containing `p=` at a `_domainkey` name was accepted as DKIM. Now requires `v=DKIM1` or `k=rsa` together with `p=`. Regression: `test_loose_p_string_is_not_a_dkim_record`.
4. **DN-4 (medium):** ZIP members were read with `archive.read()` after trusting `file_size`; expanded data was not capped. Now streamed through `archive.open()` with a hard `MAX_REPORT_BYTES + 1` read and explicit size check. Regression: `test_oversized_zip_member_is_rejected`.
5. **DN-5 (low):** negative/NaN/zero timeout and zero/negative workers were accepted. Now runtime errors (exit 2). Regression: `test_invalid_cli_numbers_are_runtime_errors`.
6. **DN-6 (low):** CI matrix claimed 3.9+ support but only tested 3.11-3.13; extended to 3.9-3.13 with lint, audit and build-from-artifact steps.

## Limitations

`ptr` is counted but not reverse-resolved; DKIM discovery checks TXT presence, not signature validity; SPF uses a synthetic sender IP; DMARC grading is policy posture, while `parse-reports` reports observed alignment. Multiple DMARC TXT records are not yet flagged as permerror (documented, not silently claimed). Recommendations change live DNS and can disrupt mail delivery — stage policy changes (`p=none` → `quarantine` → `reject`) and verify alignment before enforcement.
