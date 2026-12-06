"""Éléments partagés : contexte de session, bandeau de messages, tableaux, mise en forme."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import contextmanager
from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QFont, QFontDatabase, QGuiApplication
from PySide6.QtWidgets import QAbstractItemView, QHeaderView, QLabel, QTableWidget, QTableWidgetItem

from argus.config import Paths
from argus.core import db as dbmod
from argus.core.authz import LEVEL_LABELS, Actor, Level
from argus.core.errors import ArgusError
from argus.services import accounts

ALERT = QColor("#9b1c1c")
MUTED = QColor("#5b6675")


class Context:
    """Session ouverte dans l'interface : base, jeton, acteur (relu à chaque appel, la session peut expirer)."""

    def __init__(self, paths: Paths):
        self.paths = paths
        self.db = dbmod.open_db(paths.db)
        self.token: str | None = None

    def login(self, username: str, password: str) -> None:
        self.token = accounts.login(self.db, username, password)

    @property
    def actor(self) -> Actor | None:
        return accounts.actor_from_token(self.db, self.token)

    def describe(self) -> str:
        a = self.actor
        return f"{a.username} — {LEVEL_LABELS[Level(a.level)]}" if a else "session expirée"

    def logout(self) -> None:
        if self.token:
            accounts.logout(self.db, self.token)
            self.token = None

    def close(self) -> None:
        self.logout()
        self.db.close()
        self.db.get_bind().dispose()


class Banner(QLabel):
    """Message en tête d'onglet : refus, erreur ou information. Jamais de fenêtre modale."""

    def __init__(self):
        super().__init__()
        self.setWordWrap(True)
        self.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.hide()

    def error(self, text: str) -> None:
        self._show(text, "#fdecec", "#9b1c1c")

    def info(self, text: str) -> None:
        self._show(text, "#eef4fb", "#1a3a5c")

    def _show(self, text: str, background: str, color: str) -> None:
        self.setText(text)
        self.setStyleSheet(f"QLabel {{ background: {background}; color: {color}; padding: 6px 8px; border-radius: 3px; }}")
        self.show()

    def clear_message(self) -> None:
        self.setText("")
        self.hide()

    @property
    def message(self) -> str:
        return self.text()


@contextmanager
def busy():
    QGuiApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
    try:
        yield
    finally:
        QGuiApplication.restoreOverrideCursor()


def attempt(banner: Banner, fn: Callable, *args, **kwargs) -> tuple[bool, Any]:
    """Appelle un service ; une erreur ARGUS (refus, introuvable, saisie) s'affiche dans le bandeau."""
    try:
        with busy():
            return True, fn(*args, **kwargs)
    except ArgusError as exc:
        banner.error(str(exc))
        return False, None


def monospace() -> QFont:
    """Police à chasse fixe : indispensable pour aligner l'hexadécimal."""
    font = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
    font.setFamilies(["Consolas", "DejaVu Sans Mono", "Liberation Mono", "Menlo", "Courier New", font.family()])
    font.setStyleHint(QFont.StyleHint.TypeWriter)
    font.setFixedPitch(True)
    return font


def make_table(headers: list[str], stretch: int | None = None) -> QTableWidget:
    table = QTableWidget(0, len(headers))
    table.setHorizontalHeaderLabels(headers)
    table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    table.verticalHeader().setVisible(False)
    table.verticalHeader().setDefaultSectionSize(table.fontMetrics().height() + 6)
    table.setWordWrap(False)
    table.setAlternatingRowColors(True)
    header = table.horizontalHeader()
    header.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
    if stretch is not None:
        header.setSectionResizeMode(stretch, QHeaderView.ResizeMode.Stretch)
    return table


def fill_table(table: QTableWidget, rows: list[list], data: list | None = None, alert: list[bool] | None = None) -> None:
    """Remplit un tableau ; `data` est rangé dans la première colonne, `alert` colore une ligne."""
    table.setRowCount(0)
    table.setRowCount(len(rows))
    for r, row in enumerate(rows):
        for c, value in enumerate(row):
            item = QTableWidgetItem("" if value is None else str(value))
            if c == 0 and data is not None:
                item.setData(Qt.ItemDataRole.UserRole, data[r])
            if alert and alert[r]:
                item.setForeground(ALERT)
            table.setItem(r, c, item)


def selected_data(table: QTableWidget):
    rows = table.selectionModel().selectedRows()
    if not rows:
        return None
    return table.item(rows[0].row(), 0).data(Qt.ItemDataRole.UserRole)


def yes(value) -> str:
    return {True: "oui", False: "non", None: "—"}.get(value, str(value))
