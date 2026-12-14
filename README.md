# Digital Forensic Evidence Analysis System

A Python desktop application (PyQt6 + SQLite) that brings basic digital-forensic work into one tool:
case management, evidence import into a protected vault, SHA-256 integrity checks, file / image /
network-capture analysis, a tamper-evident activity log, PDF reports and secure archiving of
closed cases.

Final-year project, SSIT CSE (22CSPW706), 2026-27. The full design is in [CLAUDE.md](CLAUDE.md).

![Evidence tab](docs/screenshots/evidence.png)

## Features (synopsis 5.1-5.13)

| Synopsis | Feature | Where |
|---|---|---|
| 5.2 | Create, search and close investigation cases | Case list, File → New Case |
| 5.3 | Import evidence into a read-only vault; the original is never modified | Evidence tab → Import / drag-and-drop |
| 5.4 | SHA-256 of the original and of the vault copy; both must match | Evidence tab (hash column) |
| 5.5 | Re-verify integrity at any time: PASS / FAIL / MISSING | Evidence tab → Verify Selected / Verify All |
| 5.6 | File metadata, including a content-vs-extension mismatch check | Analysis tab → File Metadata |
| 5.7 | Image format, dimensions, EXIF and GPS position | Analysis tab → Image |
| 5.8 | PCAP / PCAPNG summary: protocols, top talkers, ports, DNS names, packets | Analysis tab → Network |
| 5.9 | Append-only, hash-chained activity log with a chain check and CSV export | Activity Log tab |
| 5.10 | PDF report with integrity results, analysis and activity log | Reports tab |
| 5.11 | Everything stored in SQLite | `data/forensics.db` |
| 5.12 | Close and Archive: verify, report, zip, hash and seal the case | Case → Close and Archive |

### How evidence is protected

1. The original file is only ever opened read-only, and never moved or changed.
2. On import: hash the original → copy it into `data/vault/<case>/` → hash the copy. If the two
   hashes differ, the copy is deleted and the failure is logged.
3. The vault copy is made read-only, and all analysis reads the vault copy only.
4. Every action is written to the activity log. Each entry contains the hash of the entry before it,
   so editing or deleting any entry breaks the chain, and **Verify Chain** finds where. The database
   also refuses UPDATE and DELETE on the log.
5. Closing and archiving refuses to go ahead if any evidence fails its check or the chain is broken.

## Screenshots

| | |
|---|---|
| ![Image analysis](docs/screenshots/analysis_image.png) | ![Network analysis](docs/screenshots/analysis_network.png) |
| Image: EXIF and GPS | Network: summary, top talkers, packet table with filter |
| ![File mismatch](docs/screenshots/analysis_file_mismatch.png) | ![Activity log](docs/screenshots/activity_log.png) |
| A ZIP file disguised as a `.jpg` is flagged | Activity log with a verified hash chain |

All screenshots use synthetic test data.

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

On first start the app asks for the investigator's name; every logged action is recorded under it
(change it under File → Settings). Runtime data (database, vault, reports, archives) is kept in
`data/`, which is not in git. The files in `tests/fixtures/` are safe sample evidence to try.

## Test

```powershell
pytest -q
ruff check .
```

The tests use only the synthetic files in `tests/fixtures/` (regenerate them with
`python tests/make_fixtures.py`) and a temporary data folder, never the real `data/`.
`tests/test_workflow.py` runs the whole synopsis 5.13 workflow end to end, and
`tests/test_ui_smoke.py` drives the window without showing it.

## Build a Windows .exe

```powershell
pyinstaller --name ForensicEvidenceSystem --windowed forensics_app/app.py
```

The program is `dist\ForensicEvidenceSystem\ForensicEvidenceSystem.exe`. Copy the whole
`dist\ForensicEvidenceSystem` folder; the app creates its `data\` folder next to the `.exe`.

Windows 11 **Smart App Control** blocks unsigned programs it doesn't know, including this one.
On a PC where it is on, run the app with `python -m forensics_app.app` instead.

## Project layout

```
forensics_app/
  config.py        paths and version
  core/            all forensic logic, no PyQt6: db, cases, evidence, hashing, audit,
                   reports, archive, analyzers/ (file_meta, image_meta, pcap)
  ui/              PyQt6 window, tabs, dialogs and the background worker
tests/             pytest suite and synthetic fixtures
```

## Out of scope

Live acquisition or disk imaging, memory forensics, deleted-file recovery, live packet capture,
multi-user login, database encryption and malware analysis are future enhancements (synopsis
section 8).
