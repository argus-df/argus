"""Fenêtre principale : liste des dossiers à gauche, onglets du dossier sélectionné à droite."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QAction
from PySide6.QtWidgets import (
    QLabel, QMainWindow, QPushButton, QSplitter, QTabWidget, QVBoxLayout, QWidget,
)  # fmt: skip

from argus import __version__
from argus.core.authz import Level
from argus.gui.case_tab import CaseTab
from argus.gui.common import Banner, Context, attempt, fill_table, make_table, selected_data
from argus.gui.explorer import ExplorerTab
from argus.gui.reports_tab import ReportsTab
from argus.gui.timeline_tab import TimelineTab
from argus.services import cases


class MainWindow(QMainWindow):
    logged_out = Signal()

    def __init__(self, ctx: Context):
        super().__init__()
        self.ctx = ctx
        self.number: str | None = None
        self.setWindowTitle(f"ARGUS DF {__version__} — {ctx.describe()}")
        self.resize(1360, 820)

        self.banner = Banner()
        self.cases = make_table(["Dossier", "Intitulé", "État"], stretch=1)
        self.cases.itemSelectionChanged.connect(self._case_selected)
        refresh = QPushButton("Actualiser")
        refresh.clicked.connect(self.refresh_cases)
        left = QWidget()
        left_layout = QVBoxLayout(left)
        left_layout.addWidget(QLabel("<b>Dossiers</b>"))
        left_layout.addWidget(self.banner)
        left_layout.addWidget(self.cases, 1)
        left_layout.addWidget(refresh)

        self.case_tab = CaseTab(ctx)
        self.explorer = ExplorerTab(ctx)
        self.timeline = TimelineTab(ctx)
        self.reports = ReportsTab(ctx)
        self.tabs = QTabWidget()
        for widget, title in ((self.case_tab, "Dossier"), (self.explorer, "Explorateur"),
                              (self.timeline, "Chronologie"), (self.reports, "Rapports")):  # fmt: skip
            self.tabs.addTab(widget, title)
        self.tabs.setEnabled(False)
        self.tabs.currentChanged.connect(lambda _: self._load_current())
        self._loaded: set[int] = set()

        split = QSplitter(Qt.Orientation.Horizontal)
        split.addWidget(left)
        split.addWidget(self.tabs)
        split.setSizes([330, 1030])
        self.setCentralWidget(split)

        menu = self.menuBar().addMenu("&Session")
        logout = QAction("Se déconnecter", self)
        logout.triggered.connect(self.logout)
        quit_action = QAction("Quitter", self)
        quit_action.triggered.connect(self.close)
        menu.addAction(logout)
        menu.addAction(quit_action)
        self.statusBar().showMessage(f"Connecté : {ctx.describe()} · espace {ctx.paths.home}")
        self.refresh_cases()

    def refresh_cases(self) -> None:
        self.banner.clear_message()
        ok, items = attempt(self.banner, cases.list_cases, self.ctx.db, self.ctx.actor)
        items = items or []
        fill_table(self.cases, [[c.number, c.title, c.status] for c in items], data=[c.number for c in items])
        if not items and ok:
            actor = self.ctx.actor
            if actor is not None and actor.level == Level.ADMIN:
                self.banner.info("Aucun dossier pour l'instant. Créez-en un avec « argus-df case create ».")
            else:
                self.banner.info("Aucun dossier : vous n'êtes affecté à aucun dossier ouvert.")

    def select_case(self, number: str) -> None:
        for row in range(self.cases.rowCount()):
            if self.cases.item(row, 0).text() == number:
                self.cases.selectRow(row)
                return
        raise LookupError(number)

    def _case_selected(self) -> None:
        number = selected_data(self.cases)
        if number is None or number == self.number:
            return
        self.number = number
        self._loaded.clear()
        self.tabs.setEnabled(True)
        self._load_current()

    def _load_current(self) -> None:
        # Chaque onglet n'interroge les services (et le journal) que lorsqu'il est ouvert.
        index = self.tabs.currentIndex()
        if self.number is None or index in self._loaded:
            return
        self._loaded.add(index)
        self.tabs.widget(index).load(self.number)

    def show_tab(self, widget: QWidget) -> None:
        self.tabs.setCurrentWidget(widget)
        self._load_current()

    def logout(self) -> None:
        self.ctx.logout()
        self.logged_out.emit()
        self.close()
