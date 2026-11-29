# Changelog

## 0.1.1 — 2026-11-29

### Fixed
- DMARC aggregate alignment now passes when either SPF or DKIM is aligned; an explicit `<dmarc>` result is authoritative.
- Sibling SPF includes of the same domain no longer trigger a false recursion loop.
- DKIM discovery no longer accepts arbitrary TXT records containing `p=`.
- ZIP report members are read with a hard decompression cap.
- `--timeout` and `--workers` are validated.
- CI covers Python 3.9-3.13 and builds/installs the wheel.

### Added
- 13 adversarial regression tests (39 total).

### Note
The corrected DMARC alignment changes one bundled fixture from YELLOW (80%) to GREEN (100%). This is a bug fix, not a policy change.

## 0.1.0 — 2026-11-28

- Initial release: batch SPF/DKIM/DMARC audit and DMARC report parser.
