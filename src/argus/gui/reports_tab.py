"""Onglet « Rapports » : rapports signés du dossier, établissement (L3) et vérification."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QFileDialog, QHBoxLayout, QInputDialog, QLabel, QLineEdit, QPlainTextEdit, QProgressBar, QPushButton, QVBoxLayout, QWidget,
)  # fmt: skip

from argus.gui.common import Banner, Context, attempt, fill_table, make_table, monospace, selected_data
from argus.gui.workers import BackgroundRunner
from argus.services import report


class ReportsTab(BackgroundRunner, QWidget):
    def __init__(self, ctx: Context):
        super().__init__()
        self._init_runner()
        self.ctx = ctx
        self.number: str | None = None
        self.banner = Banner()
        self.table = make_table(["Rapport", "Établi le (UTC)", "Par", "SHA-256 du PDF", "Fichier"], stretch=4)
        self.generate_button = QPushButton("Établir et signer le rapport…")
        self.verify_button = QPushButton("Vérifier un rapport…")
        self.open_button = QPushButton("Ouvrir le PDF sélectionné")
        self.generate_button.clicked.connect(self._generate_dialog)
        self.verify_button.clicked.connect(self._verify_dialog)
        self.open_button.clicked.connect(self._open_selected)
        # Indicateur d'activité et annulation, en ligne (jamais de fenêtre modale), masqués au repos.
        self.progress = QProgressBar()
        self.progress.setRange(0, 0)  # activité indéterminée : l'établissement n'a pas de pourcentage
        self.progress.setTextVisible(False)
        self.progress.setMaximumWidth(220)
        self.progress.hide()
        self.cancel_button = QPushButton("Annuler")
        self.cancel_button.clicked.connect(self._cancel_generate)
        self.cancel_button.hide()
        buttons = QHBoxLayout()
        for b in (self.generate_button, self.verify_button, self.open_button):
            buttons.addWidget(b)
        buttons.addWidget(self.progress)
        buttons.addWidget(self.cancel_button)
        buttons.addStretch()
        self.result = QPlainTextEdit()
        self.result.setReadOnly(True)
        self.result.setFont(monospace())
        self.result.setPlaceholderText("Résultat de la vérification d'un rapport.")

        layout = QVBoxLayout(self)
        layout.addWidget(self.banner)
        layout.addWidget(QLabel("Établir un rapport demande le niveau L3 Expert forensic et la phrase de passe de la clé de signature."))
        layout.addLayout(buttons)
        layout.addWidget(self.table, 2)
        layout.addWidget(QLabel("<b>Vérification</b>"))
        layout.addWidget(self.result, 1)

    def load(self, number: str) -> None:
        self.number = number
        self.banner.clear_message()
        self.refresh()

    def refresh(self) -> None:
        ok, views = attempt(self.banner, report.report_views, self.ctx.db, self.ctx.actor, self.number)
        views = views or []
        fill_table(
            self.table,
            [[v.report.label, v.report.created_at[:19], v.signed_by, v.report.pdf_sha256, v.report.path] for v in views],
            data=[v.report.path for v in views],
        )

    def _generate_dialog(self) -> None:
        dest = QFileDialog.getExistingDirectory(self, "Répertoire où écrire le rapport")
        if not dest:
            return
        passphrase, ok = QInputDialog.getText(
            self, "Signature du rapport", "Phrase de passe de la clé de signature :", QLineEdit.EchoMode.Password
        )
        if ok:
            # La phrase de passe est saisie dans le fil de l'interface, puis confiée telle quelle au fil de travail.
            self._start_generate(Path(dest), passphrase)

    def generate_to(self, dest: Path, passphrase: str):
        """Établissement synchrone (CLI sans écran, tests) : sur le fil appelant, avec la session de l'interface."""
        ok, result = attempt(
            self.banner, report.generate, self.ctx.db, self.ctx.actor, self.ctx.paths, self.number, dest, passphrase
        )  # fmt: skip
        if ok:
            self._generate_done(result)
        return result

    def _start_generate(self, dest: Path, passphrase: str) -> None:
        """Déclencheur de l'interface : l'établissement du rapport tourne en arrière-plan, la fenêtre reste réactive."""
        if self.task_running:
            return
        # Instantané pris dans le fil de l'interface : actor et paths sont des valeurs figées, sûres à passer
        # au fil de travail, qui ouvrira SA PROPRE session (jamais self.ctx.db).
        actor, number, paths = self.ctx.actor, self.number, self.ctx.paths
        # Libère tout verrou de lecture de la session de l'interface : sous le journal de
        # restauration de SQLite, un lecteur qui garde son verrou bloquerait l'écriture du fil
        # de travail (sur sa propre connexion) ; après coup, l'interface relira des données
        # fraîches, qui incluent le rapport que le fil aura inscrit.
        self.ctx.db.rollback()
        self.banner.info("Établissement et signature du rapport en cours…")
        self._begin_busy()
        self.run_in_background(
            paths.db,
            lambda db: report.generate(db, actor, paths, number, dest, passphrase),
            on_success=self._generate_done,
            on_failure=self.banner.error,
            on_finished=self._hide_indicator,
            on_closed=self._enable_trigger,
        )

    def _generate_done(self, result) -> None:
        r = result.report
        self.banner.info(
            f"Rapport {r.label} établi et signé : {result.pdf_path}. SHA-256 du PDF {r.pdf_sha256}, inscrit au journal."
        )
        self.refresh()

    def _cancel_generate(self) -> None:
        self.cancel_active_task()
        self.banner.info("Établissement abandonné. L'opération en cours s'achève en arrière-plan ; son résultat sera ignoré.")

    def _begin_busy(self) -> None:
        # Le déclencheur reste désactivé tant que le fil tourne ; il n'est réactivé qu'à la fin réelle.
        self.generate_button.setEnabled(False)
        self.progress.show()
        self.cancel_button.show()

    def _hide_indicator(self) -> None:
        self.progress.hide()
        self.cancel_button.hide()

    def _enable_trigger(self) -> None:
        self.generate_button.setEnabled(True)

    def _verify_dialog(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Rapport à vérifier", "", "Rapports ARGUS (*.pdf *.json)")
        if path:
            self.verify_file(Path(path))

    def verify_file(self, path: Path):
        self.banner.clear_message()
        ok, v = attempt(self.banner, report.verify, self.ctx.db, self.ctx.actor, self.ctx.paths, path)
        if not ok:
            self.result.setPlainText("")
            return None
        lines = [f"Fichier : {v.pdf_path}"]
        lines += [f"  conforme : {c}" for c in v.checks]
        lines += [f"  ÉCHEC : {p}" for p in v.problems]
        lines.append("Rapport authentique et intact." if v.ok else "RAPPORT NON CONFORME.")
        self.result.setPlainText("\n".join(lines))
        (self.banner.info if v.ok else self.banner.error)(
            "Rapport authentique et intact." if v.ok else f"Rapport non conforme : {len(v.problems)} problème(s)."
        )
        return v

    def _open_selected(self) -> None:
        path = selected_data(self.table)
        if path:
            QDesktopServices.openUrl(QUrl.fromLocalFile(path))
        else:
            self.banner.info("Sélectionnez un rapport dans la liste.")
