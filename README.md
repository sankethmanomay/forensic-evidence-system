# Digital Forensic Evidence Analysis System

A Python desktop application (PyQt6 + SQLite) for basic digital-forensic work: case management,
evidence import into a protected vault, SHA-256 integrity checks, file / image / network-capture
analysis, a tamper-evident activity log, PDF reports and secure archiving of closed cases.

Final-year project, SSIT CSE (22CSPW706), 2026-27. The full design is in [CLAUDE.md](CLAUDE.md).

## Setup (Windows)

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

On Linux use `source .venv/bin/activate`. Reading capture files does not need Npcap or libpcap.

## Run

```powershell
python -m forensics_app.app
```

Runtime data (database, evidence vault, reports, archives) is kept in `data/`, which is not in git.

## Test

```powershell
pytest -q
ruff check .
```

Tests use only the synthetic files in `tests/fixtures/` (regenerate them with
`python tests/make_fixtures.py`) and a temporary data folder, never the real `data/`.

## Status

See the Progress list in [CLAUDE.md](CLAUDE.md#15-progress).
