"""Onglet « Chronologie » : événements filtrés, affichés dans un fuseau déclaré, export CSV."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QFileDialog, QGridLayout, QHBoxLayout, QLabel, QLineEdit, QPushButton, QVBoxLayout, QWidget,
)  # fmt: skip

from argus.forensics import timeline as tl
from argus.gui.common import MUTED, Banner, Context, attempt, fill_table, make_table
from argus.services import timeline

MAX_ROWS = 5000
ZONES = ["UTC", "Africa/Dakar", "Europe/Paris", "Africa/Abidjan", "America/New_York", "Asia/Tokyo"]
TYPE_LABELS = {"m": "m modifié", "a": "a accédé", "c": "c changé", "b": "b créé", "suppression": "corbeille"}


class TimelineTab(QWidget):
    def __init__(self, ctx: Context):
        super().__init__()
        self.ctx = ctx
        self.number: str | None = None
        self.view: timeline.TimelineView | None = None
        self.banner = Banner()

        self.since = QLineEdit()
        self.until = QLineEdit()
        for w in (self.since, self.until):
            w.setPlaceholderText("AAAA-MM-JJ ou AAAA-MM-JJTHH:MM")
        self.path = QLineEdit()
        self.path.setPlaceholderText("Chemin ou motif, ex. docs/*")
        self.source = QComboBox()
        self.source.addItem("Toutes", None)
        for s in tl.SOURCES:
            self.source.addItem(f"{s} — {tl.SOURCE_LABELS[s]}", s)
        self.zone = QComboBox()
        self.zone.setEditable(True)
        self.zone.addItems(ZONES)
        self.types = {t: QCheckBox(TYPE_LABELS[t]) for t in tl.TYPES}
        self.deleted_only = QCheckBox("Supprimés seulement")
        apply = QPushButton("Appliquer les filtres")
        apply.clicked.connect(self.refresh)
        export = QPushButton("Exporter en CSV…")
        export.clicked.connect(self._export_dialog)

        grid = QGridLayout()
        grid.addWidget(QLabel("Depuis :"), 0, 0)
        grid.addWidget(self.since, 0, 1)
        grid.addWidget(QLabel("Jusqu'à :"), 0, 2)
        grid.addWidget(self.until, 0, 3)
        grid.addWidget(QLabel("Fuseau d'affichage :"), 0, 4)
        grid.addWidget(self.zone, 0, 5)
        grid.addWidget(QLabel("Chemin :"), 1, 0)
        grid.addWidget(self.path, 1, 1)
        grid.addWidget(QLabel("Source :"), 1, 2)
        grid.addWidget(self.source, 1, 3)
        types = QHBoxLayout()
        for box in (*self.types.values(), self.deleted_only):
            types.addWidget(box)
        types.addStretch()
        grid.addLayout(types, 1, 4, 1, 2)
        buttons = QHBoxLayout()
        buttons.addWidget(apply)
        buttons.addWidget(export)
        buttons.addStretch()

        self.summary = QLabel()
        self.summary.setWordWrap(True)
        self.summary.setStyleSheet(f"color: {MUTED.name()}")
        self.table = make_table(["Date", "macb", "Source", "Preuve", "Chemin", "Taille", "Description"], stretch=4)

        layout = QVBoxLayout(self)
        layout.addWidget(self.banner)
        layout.addLayout(grid)
        layout.addLayout(buttons)
        layout.addWidget(self.summary)
        layout.addWidget(self.table, 1)

    def load(self, number: str) -> None:
        self.number = number
        self.zone.setCurrentText("")
        self.refresh()

    def event_filter(self) -> timeline.EventFilter:
        return timeline.EventFilter(
            since=self.since.text().strip() or None,
            until=self.until.text().strip() or None,
            types=tuple(t for t, box in self.types.items() if box.isChecked()),
            path=self.path.text().strip() or None,
            sources=(self.source.currentData(),) if self.source.currentData() else (),
            deleted_only=self.deleted_only.isChecked(),
        )

    @property
    def tz(self) -> str | None:
        return self.zone.currentText().strip() or None

    def refresh(self) -> None:
        self.banner.clear_message()
        fill_table(self.table, [])
        self.summary.setText("")
        ok, view = attempt(
            self.banner, timeline.events, self.ctx.db, self.ctx.actor, self.number, self.event_filter(), self.tz, MAX_ROWS
        )  # fmt: skip
        self.view = view if ok else None
        if not ok:
            return
        run = view.timeline
        if not self.tz:
            self.zone.setCurrentText(run.display_tz)
        self.table.horizontalHeaderItem(0).setText(f"Date ({view.zone.key})")
        fill_table(
            self.table,
            [[tl.format_local(e.ts_ns, view.zone), e.macb, e.source, e.evidence_label, "/" + e.path, e.size, e.description]
             for e in view.events],  # fmt: skip
            alert=[e.deleted or e.source == tl.SOURCE_RECYCLE for e in view.events],
        )
        shown = f", {len(view.events)} affichés" if len(view.events) < view.total else ""
        self.summary.setText(
            f"Chronologie {run.id} construite le {run.finished_at[:19]} UTC : {view.total} événement(s) retenu(s){shown}. "
            f"Heures FAT et exFAT lues dans le fuseau {run.source_tz}. Dates stockées en UTC, affichées en {view.zone.key}."
        )

    def _export_dialog(self) -> None:
        target, _ = QFileDialog.getSaveFileName(self, "Exporter la chronologie", f"{self.number}-chronologie.csv", "CSV (*.csv)")
        if target:
            self.export_to(Path(target))

    def export_to(self, dest: Path):
        ok, result = attempt(
            self.banner, timeline.export_csv, self.ctx.db, self.ctx.actor, self.number, dest, self.event_filter(), self.tz
        )  # fmt: skip
        if ok:
            self.banner.info(
                f"{result.count} événement(s) exporté(s) vers {result.path} (SHA-256 {result.sha256}, inscrit au journal). "
                f"Provenance : {result.provenance_path.name}"
            )
        return result
