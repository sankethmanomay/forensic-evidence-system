"""Read-only table helpers shared by the tabs."""

from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import QAbstractItemView, QHeaderView, QTableWidget, QTableWidgetItem

RED, GREEN = QColor("#c62828"), QColor("#1a7f37")


def new_table(headers: list[str]) -> QTableWidget:
    """An empty read-only table that selects whole rows and stretches its last column."""
    table = QTableWidget(0, len(headers))
    table.setHorizontalHeaderLabels(headers)
    table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    table.verticalHeader().setVisible(False)
    table.horizontalHeader().setStretchLastSection(True)
    return table


def fill(table: QTableWidget, rows: list[list], red_rows: set[int] = frozenset()) -> None:
    """Replace the table's rows; rows whose index is in red_rows are bold red."""
    table.setRowCount(len(rows))
    for r, row in enumerate(rows):
        for c, value in enumerate(row):
            item = QTableWidgetItem("" if value is None else str(value))
            if r in red_rows:
                item.setForeground(RED)
                font = item.font()
                font.setBold(True)
                item.setFont(font)
            table.setItem(r, c, item)
    table.resizeColumnsToContents()
    table.horizontalHeader().setSectionResizeMode(
        table.columnCount() - 1, QHeaderView.ResizeMode.Stretch
    )


def key_value(rows: list[tuple[str, str, bool]]) -> QTableWidget:
    """A Field/Value table from summary rows (label, value, highlight)."""
    table = new_table(["Field", "Value"])
    fill(table, [[k, v] for k, v, _ in rows], {i for i, (_, _, red) in enumerate(rows) if red})
    return table


def badge(colour: QColor) -> str:
    """Style sheet for a status label: white bold text on a coloured box (readable in light
    and dark mode)."""
    return f"background: {colour.name()}; color: white; font-weight: bold; padding: 2px 6px"
