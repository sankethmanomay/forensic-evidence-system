"""Enforce the CLAUDE.md conventions mechanically (sections 5 and 13)."""

import ast
import re
from pathlib import Path

APP = Path(__file__).parent.parent / "forensics_app"
MAX_FUNCTION_LINES = 40
# Old functions that their rebuild phase will split up. This set must only shrink.
KNOWN_LONG = {
    "core/analyzers/pcap.py:analyze",  # phase 3
    "core/evidence.py:import_evidence",  # phase 2
    "core/reports.py:generate_case_report",  # phase 4
}


def _py_files(folder: Path) -> list[Path]:
    return sorted(folder.rglob("*.py"))


def test_core_never_imports_pyqt():
    offenders = [p for p in _py_files(APP / "core") if "PyQt6" in p.read_text(encoding="utf-8")]
    assert offenders == []


def test_ui_contains_no_sql():
    sql = re.compile(r"\.execute\(|\bSELECT\b|\bINSERT INTO\b|\bUPDATE \w+ SET\b")
    offenders = [p for p in _py_files(APP / "ui") if sql.search(p.read_text(encoding="utf-8"))]
    assert offenders == []


def test_functions_are_short():
    too_long = []
    for path in _py_files(APP):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                length = node.end_lineno - node.lineno + 1
                name = f"{path.relative_to(APP).as_posix()}:{node.name}"
                if length > MAX_FUNCTION_LINES and name not in KNOWN_LONG:
                    too_long.append(f"{name} ({length} lines)")
    assert too_long == []
