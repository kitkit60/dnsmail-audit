# Contributing

```bash
python3 -m venv .venv && . .venv/bin/activate
python -m pip install -e '.[dev]'
python -m ruff check .
python -m unittest discover -v
```

Tests must use injected resolvers and local XML fixtures; never query live DNS in unit tests. Add a regression test for each fix. Do not use destructive Git commands or rewrite existing releases. Report security issues privately per SECURITY.md.
