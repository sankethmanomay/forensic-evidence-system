# CLAUDE.md: Digital Forensic Evidence Analysis System

This is the build guide for the whole project. Read all of it before any task.
It covers the full scope of the Phase-I synopsis (22CSPW706, SSIT CSE, 2026-27). Section numbers like (5.7)
refer to that synopsis.

---

## 1. What we are building

A Python desktop application (PyQt6 + SQLite) that brings basic digital-forensic work into one tool:

1. Create and manage investigation cases (5.2)
2. Import evidence files and keep a separate, protected copy (5.3)
3. Calculate SHA-256 hashes (5.4) and re-verify integrity later (5.5)
4. Extract file metadata (5.6)
5. Analyse images: format, dimensions, EXIF (5.7)
6. Analyse captured network traffic: PCAP / PCAPNG (5.8)
7. Record every important action in an activity log (5.9)
8. Generate PDF reports (5.10)
9. Store everything in SQLite (5.11)
10. Securely archive completed investigations (5.12)
11. Follow the workflow in 5.13 end to end

Audience: students and examiners. Priorities, in order: **correct forensic handling > clarity of code >
features > looks.** Every module must be explainable in a viva.

### Out of scope (say so if asked, don't build it)
Live acquisition or disk imaging, memory forensics, deleted-file recovery or carving, live packet capture,
multi-user login or networked server, encryption of the database, malware analysis.
These are "future enhancements" (synopsis section 8).

---

## 2. Synopsis coverage map

| Synopsis | Feature | Module | UI location | Test file |
|---|---|---|---|---|
| 5.1 | Desktop app (PyQt6) | `ui/` | Main window | manual + `test_ui_smoke.py` |
| 5.2 | Case management | `core/cases.py` | Case list + New Case dialog | `test_cases.py` |
| 5.3 | Evidence import and storage | `core/evidence.py` | Evidence tab → Import | `test_evidence.py` |
| 5.4 | SHA-256 calculation | `core/hashing.py` | Evidence tab (hash column) | `test_hashing.py` |
| 5.5 | Integrity verification | `core/hashing.py` | Evidence tab → Verify / Verify All | `test_hashing.py` |
| 5.6 | File metadata analysis | `core/analyzers/file_meta.py` | Analysis tab → File | `test_file_meta.py` |
| 5.7 | Image forensic analysis | `core/analyzers/image_meta.py` | Analysis tab → Image | `test_image_meta.py` |
| 5.8 | Network packet analysis | `core/analyzers/pcap.py` | Analysis tab → Network | `test_pcap.py` |
| 5.9 | Activity logging | `core/audit.py` | Activity Log tab | `test_audit.py` |
| 5.10 | PDF report generation | `core/reports.py` | Reports tab | `test_reports.py` |
| 5.11 | Database management | `core/db.py` | (none) | `test_db.py` |
| 5.12 | Secure archive | `core/archive.py` | Case menu → Close and Archive | `test_archive.py` |
| 5.13 | Full workflow | all | all | `test_workflow.py` (end-to-end) |

Nothing is done until its row has code, UI and a passing test.

---

## 3. Tech stack

| Purpose | Library | Notes |
|---|---|---|
| Language | Python 3.11+ | |
| GUI | PyQt6 | |
| Database | `sqlite3` (stdlib) | No ORM. Parameterised queries only. |
| Hashing | `hashlib` (stdlib) | SHA-256, 1 MB chunks |
| File type | `filetype` + `mimetypes` | `filetype` checks the file's first bytes; fall back to `mimetypes` (by extension) for text files |
| Images | Pillow | `getexif()`, `get_ifd()` for Exif and GPS sub-IFDs |
| PCAP | Scapy | `PcapReader` / `PcapNgReader` to stream. Reading files does not need Npcap. |
| PDF | ReportLab | `platypus` (SimpleDocTemplate, Table, Paragraph) |
| Tests | pytest, pytest-qt (UI smoke only) | |
| Lint | ruff | |
| Packaging | PyInstaller | Final phase only |

Do not add other dependencies without asking.

---

## 4. Project layout

```
forensic-evidence-system/
├── CLAUDE.md
├── README.md
├── requirements.txt
├── pyproject.toml            # ruff + pytest config
├── .gitignore                # data/, __pycache__/, dist/, build/, *.db
├── forensics_app/
│   ├── __init__.py
│   ├── app.py                # entry point: python -m forensics_app.app
│   ├── config.py             # paths (data dir, vault, reports, archives), app name, version
│   ├── core/                 # NO PyQt6 imports anywhere in core/
│   │   ├── db.py
│   │   ├── models.py
│   │   ├── cases.py
│   │   ├── evidence.py
│   │   ├── hashing.py
│   │   ├── audit.py
│   │   ├── reports.py
│   │   ├── archive.py
│   │   ├── errors.py         # custom exceptions
│   │   └── analyzers/
│   │       ├── __init__.py   # run_analyzer(evidence) picks analyzers by file type
│   │       ├── file_meta.py
│   │       ├── image_meta.py
│   │       └── pcap.py
│   └── ui/
│       ├── main_window.py
│       ├── workers.py        # QThread workers for slow jobs
│       ├── dialogs/
│       │   ├── new_case_dialog.py
│       │   └── confirm_dialog.py
│       └── tabs/
│           ├── evidence_tab.py
│           ├── analysis_tab.py
│           ├── activity_tab.py
│           └── reports_tab.py
├── tests/
│   ├── conftest.py           # tmp data dir + fresh DB per test
│   ├── make_fixtures.py      # generates synthetic evidence
│   ├── fixtures/             # generated, committed
│   └── test_*.py
└── data/                     # runtime only, gitignored
    ├── forensics.db
    ├── vault/<case_number>/
    ├── reports/<case_number>/
    └── archives/
```

---

## 5. Architecture rules

1. **Layering:** `ui` → `core` → `sqlite`. `core/` never imports PyQt6. UI files contain no SQL and no
   forensic logic; they call `core` functions and display results.
2. **Slow work off the UI thread:** hashing, import, PCAP parsing, report building and archiving run in
   `ui/workers.py` workers that emit `progress(int)`, `finished(result)` and `failed(str)`.
3. **Every state change is logged** through `audit.log_action(...)` inside the same core function that makes
   the change, so the UI can't forget to log it.
4. **Time:** store UTC ISO-8601 (`datetime.now(timezone.utc).isoformat()`); show local time in the UI.
5. **Paths:** `pathlib.Path` everywhere; must work on Windows and Linux. All runtime paths come from `config.py`.
6. **Errors:** core raises clear custom exceptions from `errors.py` (`CaseClosedError`, `IntegrityError`,
   `ImportFailedError`, ...). Analyzers never raise; they return `{"ok": False, "error": "..."}`.
   The UI turns exceptions into friendly message boxes.
7. **Small functions with docstrings.** Type hints on all public functions.

---

## 6. Forensic rules (do not break these)

1. **Never modify the original.** Open it only with `"rb"`. Never move, rename or touch it.
2. **Import procedure (5.3, 5.4):**
   hash original → copy to `data/vault/<case_number>/<evidence_id>_<safe_name>` with `shutil.copy2`
   (keeps timestamps) → hash the copy → the two hashes must match, else delete the partial copy, log
   `IMPORT_FAILED` and raise `ImportFailedError`.
3. Make the vault copy **read-only** (`os.chmod(path, stat.S_IREAD)`) once the import succeeds.
4. **All analysis reads the vault copy**, never the original path.
5. **Verification (5.5):** re-hash the vault copy and compare with the stored import hash. Save every
   attempt to `verifications`. On mismatch or a missing file, log `INTEGRITY_FAIL` and show a red warning.
6. **The audit log is append-only and hash-chained:**
   `row_hash = sha256(prev_hash | timestamp | case_id | actor | action | details)`; the first row uses
   `prev_hash = "0"*64`. Provide `verify_chain()` → `(ok: bool, first_bad_id: int | None)`.
   No code may UPDATE or DELETE `audit_log` rows.
7. **Closed cases are frozen:** no new evidence and no edits. Verification, viewing and reports are still allowed.
8. Duplicate import (same SHA-256 already in the same case): warn and let the user choose to continue.
   If they do, log it.

---

## 7. Database (5.11)

`db.py` creates this schema on first run, with `PRAGMA foreign_keys = ON` and `PRAGMA journal_mode = WAL`.
Keep a `schema_version` table for future changes.

```sql
CREATE TABLE cases (
  id INTEGER PRIMARY KEY,
  case_number TEXT NOT NULL UNIQUE,      -- e.g. CASE-2026-0001, auto-suggested, editable
  name TEXT NOT NULL,
  description TEXT,
  investigator TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','closed')),
  created_at TEXT NOT NULL,
  closed_at TEXT
);

CREATE TABLE evidence (
  id INTEGER PRIMARY KEY,
  case_id INTEGER NOT NULL REFERENCES cases(id),
  original_name TEXT NOT NULL,
  original_path TEXT NOT NULL,
  vault_path TEXT NOT NULL,
  size_bytes INTEGER NOT NULL,
  mime_type TEXT,
  category TEXT NOT NULL CHECK (category IN ('document','image','network','other')),
  sha256 TEXT NOT NULL,
  imported_at TEXT NOT NULL,
  imported_by TEXT NOT NULL,
  notes TEXT
);

CREATE TABLE verifications (
  id INTEGER PRIMARY KEY,
  evidence_id INTEGER NOT NULL REFERENCES evidence(id),
  computed_sha256 TEXT,                   -- NULL if the file was missing
  result TEXT NOT NULL CHECK (result IN ('pass','fail','missing')),
  verified_at TEXT NOT NULL,
  verified_by TEXT NOT NULL
);

CREATE TABLE analysis_results (
  id INTEGER PRIMARY KEY,
  evidence_id INTEGER NOT NULL REFERENCES evidence(id),
  analyzer TEXT NOT NULL CHECK (analyzer IN ('file_meta','image_meta','pcap')),
  result_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE reports (
  id INTEGER PRIMARY KEY,
  case_id INTEGER NOT NULL REFERENCES cases(id),
  path TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  generated_at TEXT NOT NULL,
  generated_by TEXT NOT NULL
);

CREATE TABLE archives (
  id INTEGER PRIMARY KEY,
  case_id INTEGER NOT NULL REFERENCES cases(id),
  path TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE audit_log (
  id INTEGER PRIMARY KEY,
  case_id INTEGER REFERENCES cases(id),   -- NULL for app-level events
  timestamp TEXT NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  details TEXT,                           -- short JSON string
  prev_hash TEXT NOT NULL,
  row_hash TEXT NOT NULL
);

-- Make the log append-only at the database level too
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
```

`models.py` holds one dataclass per table. Category rules: images by MIME `image/*`; network by extension
`.pcap/.pcapng/.cap`; documents by `pdf, doc(x), xls(x), ppt(x), txt, csv, rtf, odt`; everything else `other`.

---

## 8. Module specifications

### 8.1 cases.py (5.2)
- `create_case(conn, case_number, name, description, investigator) -> Case`: validates non-empty fields and
  a unique case number; logs `CASE_CREATED`.
- `suggest_case_number(conn) -> str`: `CASE-<year>-<NNNN>`.
- `list_cases(conn, status=None) -> list[Case]`, `get_case(conn, case_id) -> Case`
- `update_case(conn, case_id, **fields)`: only while open; logs `CASE_UPDATED` with the changed fields.
- `close_case(conn, case_id, actor)`: sets the status and `closed_at`; logs `CASE_CLOSED`.

### 8.2 evidence.py (5.3)
- `import_evidence(conn, case_id, source_path, actor, progress_cb=None) -> Evidence`: follows rule 6.2 exactly;
  detects MIME and category; logs `EVIDENCE_IMPORTED` (name, size, sha256) or `IMPORT_FAILED`.
- `list_evidence(conn, case_id)`, `get_evidence(conn, evidence_id)`
- `add_note(conn, evidence_id, note, actor)`: logs `EVIDENCE_NOTE_ADDED`.

### 8.3 hashing.py (5.4, 5.5)
- `sha256_file(path, chunk_size=1_048_576, progress_cb=None) -> str`: streams in chunks and never loads the whole file.
- `verify_evidence(conn, evidence_id, actor) -> Verification`: result is pass/fail/missing; stored and logged
  (`INTEGRITY_PASS` / `INTEGRITY_FAIL`).
- `verify_case(conn, case_id, actor) -> list[Verification]`: the Verify All button.

### 8.4 analyzers/file_meta.py (5.6)
Returns: `file_name, extension, size_bytes, size_human, mime_detected, mime_by_extension,
extension_mismatch (bool), created, modified, accessed, is_read_only`.
- `created`: use `st_birthtime` if present; on Windows `st_ctime`; otherwise `"not available"`.
- Report the **original file's** timestamps captured at import (store them in the result at import time)
  as well as the vault copy's. `copy2` keeps modified/accessed times but not creation time.

### 8.5 analyzers/image_meta.py (5.7)
Returns: `format, width, height, mode, has_exif`, and an `exif` dict with readable tag names
(Make, Model, DateTimeOriginal, Software, Orientation, ExposureTime, FNumber, ISO, LensModel, ...),
plus `gps` `{lat, lon}` in decimal degrees when present.
- Use `img.getexif()`, `exif.get_ifd(0x8769)` (Exif) and `exif.get_ifd(0x8825)` (GPS); convert DMS to decimal.
- Convert bytes/rational values to strings or floats so the result is JSON-safe. Skip MakerNote.
- An image without EXIF is a valid result (`has_exif: False`), not an error.

### 8.6 analyzers/pcap.py (5.8)
Stream with `PcapReader` (or `PcapNgReader` for `.pcapng`, detected by magic bytes). Returns:
- `packet_count, first_packet_time, last_packet_time, duration_s, total_bytes`
- `protocol_counts` (TCP, UDP, ICMP, ARP, DNS, HTTP (port 80), TLS (port 443), Other)
- `top_src_ips`, `top_dst_ips`, `top_conversations` (src↔dst pairs), `top_dst_ports`: top 10 each
- `packets`: the first 500 rows `{no, time, src, dst, protocol, sport, dport, length}`
- `dns_queries`: unique queried names (if any), capped at 100
- `truncated: bool` if more than 500 packets
Handles IPv4 and IPv6; non-IP packets show MAC addresses as src/dst.

### 8.7 analyzers/__init__.py
`run_analysis(conn, evidence_id, actor) -> dict`: always runs `file_meta`; adds `image_meta` for images and
`pcap` for network files; saves each result to `analysis_results`; logs `ANALYSIS_RUN` with the analyzer name.
Before analysing, verify integrity. If it fails, still analyse, but flag it in the result and the UI.

### 8.8 audit.py (5.9)
- `log_action(conn, action, actor, case_id=None, details: dict | None = None)`
- `get_log(conn, case_id=None) -> list[LogEntry]`
- `verify_chain(conn) -> tuple[bool, int | None]`
- `export_log_csv(conn, case_id, path)`

**Action names (use exactly these):**
`APP_STARTED, CASE_CREATED, CASE_UPDATED, CASE_CLOSED, EVIDENCE_IMPORTED, IMPORT_FAILED,
DUPLICATE_IMPORTED, EVIDENCE_NOTE_ADDED, HASH_COMPUTED, INTEGRITY_PASS, INTEGRITY_FAIL, ANALYSIS_RUN,
REPORT_GENERATED, LOG_EXPORTED, CASE_ARCHIVED, AUDIT_CHAIN_VERIFIED`

### 8.9 reports.py (5.10)
`generate_report(conn, case_id, actor, out_dir) -> Report` builds an A4 PDF named
`<case_number>_report_<YYYYMMDD_HHMMSS>.pdf` with these sections:
1. **Title page:** app name, "Digital Forensic Evidence Report", case number, generation time, investigator
2. **Case details:** number, name, description, investigator, status, created/closed dates
3. **Evidence summary table:** #, file name, category, size, SHA-256 (wrapped), imported at
4. **Integrity verification:** latest result per item (PASS green / FAIL red) and verification time
5. **Analysis results:** per evidence item: file metadata; image/EXIF table; PCAP summary (counts,
   protocol table, top IPs/ports, DNS names). Not the raw 500-packet list.
6. **Activity log:** the case's log entries, plus the chain check result ("Audit log integrity: VERIFIED")
7. **Footer** on every page: "Page X of Y" and the generation time

After saving: hash the PDF, insert it into `reports`, log `REPORT_GENERATED` with the hash.

### 8.10 archive.py (5.12)
`close_and_archive(conn, case_id, actor) -> Archive`:
1. Verify all evidence (`verify_case`) and the audit chain
2. Close the case (`close_case`)
3. Generate the final PDF report
4. Write `manifest.json`: case details, an evidence list with SHA-256 values and the latest verification,
   report filename and hash, audit chain result, archive creation time, app version
5. Zip `vault/<case_number>/`, the report, `manifest.json` and an `audit_log.csv` export into
   `data/archives/<case_number>_archive.zip`
6. Hash the zip, store it in `archives`, set the zip read-only, log `CASE_ARCHIVED` with the hash
- `verify_archive(path, expected_sha256) -> bool`: re-hash the archive.

---

## 9. UI specification (5.1)

**Main window** (minimum size 1200×750, title "Digital Forensic Evidence Analysis System")
- **Menu bar:** File (New Case, Exit) · Case (Close and Archive, Export Log) · Tools (Verify Audit Chain) · Help (About)
- **Left panel:** case list with a search box and status filter (All/Open/Closed). Shows number, name, status badge.
- **Top of right panel:** selected case header (number, name, investigator, status, created date).
- **Status bar:** current action and a progress bar for workers.

**Tabs (right panel):**
1. **Evidence:** table (name, category, size, SHA-256 shortened with full value in the tooltip, imported at,
   integrity status icon). Buttons: Import Evidence (multi-select file dialog), Verify Selected, Verify All,
   Copy Hash, Open Vault Folder, Add Note. Drag-and-drop import. Import is disabled for closed cases.
2. **Analysis:** pick an evidence item, then Run Analysis. Results in sub-tabs: File Metadata
   (key/value table with mismatch highlighted), Image (thumbnail preview + EXIF table + GPS coordinates),
   Network (summary cards, protocol table, top IPs/ports tables, packet table with a filter box).
3. **Activity Log:** table (time, actor, action, details), filter by action, Export CSV, a Verify Chain
   button with a green/red result.
4. **Reports:** Generate Report button; list of past reports (time, hash) with Open and Show-in-folder.

**Dialogs:** New Case (case number pre-filled, name, description, investigator), confirmation before
Close and Archive, error/warning message boxes. An integrity failure uses a red warning dialog.

**Investigator / actor:** asked once at first start and stored in settings (`QSettings`); can be changed
under File → Settings. Every logged action uses it.

---

## 10. End-to-end workflow (5.13)

```
Create Case → Import Evidence → SHA-256 (original) → Store Copy in Vault → SHA-256 (copy) must match
→ Forensic Analysis (file / image / network) → Verify Integrity → [Activity logged at every step]
→ Generate PDF Report → Close and Archive
```
`tests/test_workflow.py` runs this whole sequence on the fixtures, then checks: DB rows exist, every
expected action is in the log, the chain verifies, the report PDF exists with a stored hash, and the archive
zip contains the manifest, report, log CSV and evidence copies.

---

## 11. Test fixtures and testing

`tests/make_fixtures.py` generates synthetic files only (no real personal data):
- `sample.txt`, `sample.csv`, a small `sample.pdf` (built with ReportLab)
- `photo_with_exif.jpg`: Pillow image with Make/Model/DateTimeOriginal/Software and GPS (e.g. Tumakuru, 13.34 N 77.10 E)
- `photo_no_exif.png`
- `fake_image.jpg`: actually a ZIP (for the extension-mismatch test)
- `traffic.pcap` and `traffic.pcapng`: ~200 Scapy packets with TCP (80/443), UDP, DNS queries, ICMP, ARP, one IPv6 packet
- `empty.bin` (0 bytes) and `corrupt.pcap` (random bytes)

Testing rules:
- `conftest.py` gives every test a temp data dir and a fresh DB. Tests never touch the real `data/`.
- Each core module has unit tests, including failure cases: tampered vault copy → `fail`; deleted vault
  copy → `missing`; a direct SQL UPDATE on audit_log → aborted by the trigger; a row's hash edited via a
  raw copy of the DB → `verify_chain` finds it; import into a closed case → `CaseClosedError`; corrupt PCAP →
  `ok: False` with no crash.
- `test_ui_smoke.py` (pytest-qt): the main window opens and the New Case dialog creates a case.
- Run `pytest -q` and `ruff check .` before finishing any task.

---

## 12. Build phases

Work one phase per session. Start in plan mode, then implement, then test, then commit
(`git commit -m "phase N: ..."`). Tick the Progress list at the bottom when a phase is done.

| Phase | Scope | Done when |
|---|---|---|
| 0 | Scaffold: layout, requirements, pyproject (ruff/pytest), .gitignore, config.py, README, `make_fixtures.py` | `pytest -q` runs (0 tests OK), fixtures generated |
| 1 | db.py (full schema + triggers), models.py, audit.py, cases.py | case CRUD + log + chain tests pass |
| 2 | hashing.py, evidence.py (import procedure, read-only vault, duplicates, closed-case block), verification | all rule-6 tests pass |
| 3 | file_meta, image_meta, pcap, analyzers/__init__ | analyzer tests pass on all fixtures including corrupt ones |
| 4 | reports.py | PDF generated with all 7 sections; hash stored and logged |
| 5 | archive.py + test_workflow.py | end-to-end test passes |
| 6 | UI: main window, case list, New Case dialog, Evidence tab, workers | can create a case and import/verify evidence in the GUI |
| 7 | UI: Analysis tab (3 sub-tabs), Activity Log tab, Reports tab, Close and Archive, settings | the full workflow can be done in the GUI |
| 8 | Polish: error messages, empty states, icons, About dialog, README with screenshots, PyInstaller `.exe` | the `.exe` runs on a clean Windows machine |

Core comes before UI on purpose: it can be fully tested without a window.

---

## 13. Conventions for Claude

- Read this file first. If a request conflicts with section 6 (forensic rules), stop and ask.
- Plan first for anything touching more than two files.
- Write tests with every core change; never mark a task done with failing tests.
- No new dependencies, no ORM, no web framework, no network calls at runtime.
- Keep functions under ~40 lines; add docstrings explaining *why* for forensic steps (for the viva).
- No real personal data in code, fixtures or screenshots.
- Do not edit or delete anything in `data/` while developing; use the temp dirs from the tests.
- Update the Progress list and README after each phase.

---

## 14. Commands

```
python -m venv .venv && .venv\Scripts\activate     # Windows (Linux: source .venv/bin/activate)
pip install -r requirements.txt
python tests/make_fixtures.py
pytest -q
ruff check . && ruff format .
python -m forensics_app.app
pyinstaller --name ForensicEvidenceSystem --windowed forensics_app/app.py
```

---

## 15. Progress
- [x] Phase 0: scaffold and fixtures
- [x] Phase 1: database, audit log, cases
- [x] Phase 2: evidence import, hashing, verification
- [x] Phase 3: analyzers (file, image, network)
- [x] Phase 4: PDF reports
- [x] Phase 5: archive + end-to-end workflow test
- [x] Phase 6: UI part 1 (cases, evidence)
- [x] Phase 7: UI part 2 (analysis, log, reports, archive)
- [ ] Phase 8: polish and packaging

---

## 16. Agreed deviations and implementation notes

Decisions agreed with the project owner that refine or depart from the spec above:

1. **Original timestamps columns.** `evidence` has three extra nullable columns, `original_created`,
   `original_modified`, `original_accessed`. They are read from the original with `os.stat` (metadata
   only) **before** hashing, because reading the file to hash it can update its accessed time.
   file_meta reports these alongside the vault copy's own times (8.4).
2. **Old database auto-backup.** If `data/forensics.db` exists in an older format (tables but no
   `schema_version`), the app renames it and its `-wal`/`-shm` files to `forensics_old_schema.db*`
   and starts fresh. This is runtime app behaviour; developers still never edit `data/` by hand.
3. **Helper files not in the layout:** `core/analyzers/summary.py` (label/value rows shared by the PDF
   and the UI, so both always show the same facts), `ui/messages.py` (message boxes in one place,
   so tests can replace them) and `ui/tables.py` (read-only table helpers shared by the tabs).
4. **Archiving stops on an integrity failure.** `close_and_archive` raises `IntegrityError` and leaves
   the case open if any evidence fails verification or the audit chain is broken.
5. **Threads and SQLite.** The UI thread only reads; every write runs in the single worker thread
   (`ui/workers.py`). Each thread opens its own connection. `audit.log_action` starts
   `BEGIN IMMEDIATE` when no transaction is open, so two writers can never chain onto the same row.
6. **Paths in tests.** `config.DATA_DIR` is set to a temp folder by an autouse fixture in
   `tests/conftest.py`; all runtime paths are read from `config` at call time.
