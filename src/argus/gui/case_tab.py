"""Onglet « Dossier » : fiche du dossier, équipe, preuves et vérification d'empreinte."""

from __future__ import annotations

from PySide6.QtWidgets import QFormLayout, QHBoxLayout, QLabel, QProgressBar, QPushButton, QVBoxLayout, QWidget

from argus.core.authz import LEVEL_LABELS, Level
from argus.gui.common import Banner, Context, attempt, fill_table, make_table, selected_data
from argus.gui.workers import BackgroundRunner
from argus.services import cases, evidence


class CaseTab(BackgroundRunner, QWidget):
    def __init__(self, ctx: Context):
        super().__init__()
        self._init_runner()
        self.ctx = ctx
        self.number: str | None = None
        self.banner = Banner()
        self.fields = {key: QLabel() for key in ("numero", "titre", "service", "reference", "etat", "preuves", "attente")}
        form = QFormLayout()
        labels = {
            "numero": "Numéro", "titre": "Intitulé", "service": "Service", "reference": "Référence",
            "etat": "État", "preuves": "Preuves", "attente": "Validations en attente",
        }  # fmt: skip
        for key, label in labels.items():
            self.fields[key].setWordWrap(True)
            form.addRow(f"{label} :", self.fields[key])
        self.team = make_table(["Membre", "Niveau", "Fin d'affectation", "Active"], stretch=0)
        self.evidence = make_table(
            ["Preuve", "Scellé", "Format", "Taille (octets)", "SHA-256", "État", "Dernière vérification (UTC)"], stretch=4
        )
        self.verify_button = QPushButton("Vérifier l'empreinte de la preuve sélectionnée")
        self.verify_button.clicked.connect(self._start_verify)
        # Indicateur d'activité et annulation, en ligne (jamais de fenêtre modale), masqués au repos.
        self.progress = QProgressBar()
        self.progress.setRange(0, 0)  # activité indéterminée : le calcul n'a pas de pourcentage
        self.progress.setTextVisible(False)
        self.progress.setMaximumWidth(220)
        self.progress.hide()
        self.cancel_button = QPushButton("Annuler")
        self.cancel_button.clicked.connect(self._cancel_verify)
        self.cancel_button.hide()
        buttons = QHBoxLayout()
        buttons.addWidget(self.verify_button)
        buttons.addWidget(self.progress)
        buttons.addWidget(self.cancel_button)
        buttons.addStretch()

        layout = QVBoxLayout(self)
        layout.addWidget(self.banner)
        layout.addLayout(form)
        layout.addWidget(QLabel("<b>Équipe affectée</b>"))
        layout.addWidget(self.team, 1)
        layout.addWidget(QLabel("<b>Preuves</b>"))
        layout.addWidget(self.evidence, 2)
        layout.addLayout(buttons)

    def load(self, number: str) -> None:
        self.number = number
        self.banner.clear_message()
        ok, view = attempt(self.banner, cases.show_case, self.ctx.db, self.ctx.actor, number)
        if not ok:
            for label in self.fields.values():
                label.setText("")
            fill_table(self.team, [])
            fill_table(self.evidence, [])
            return
        c = view.case
        values = {
            "numero": c.number, "titre": c.title, "service": c.service or "—", "reference": c.legal_reference or "—",
            "etat": c.status + (f" (clôturé le {c.closed_at[:19]})" if c.closed_at else ""),
            "preuves": str(view.evidence_count), "attente": str(len(view.pending_approvals)) or "0",
        }  # fmt: skip
        for key, value in values.items():
            self.fields[key].setText(value)
        fill_table(
            self.team,
            [[u, LEVEL_LABELS[Level(lvl)], (end or "—")[:19], "oui" if active else "non"] for u, lvl, end, active in view.assignments],
            alert=[not active for *_, active in view.assignments],
        )
        self._load_evidence()

    def _load_evidence(self) -> None:
        ok, items = attempt(self.banner, evidence.list_evidence, self.ctx.db, self.ctx.actor, self.number)
        items = items or []
        fill_table(
            self.evidence,
            [[e.label, e.seal_number, e.format, e.size, e.sha256, e.status, (e.last_verified_at or "—")[:19]] for e in items],
            data=[e.label for e in items],
            alert=[e.status != "intacte" for e in items],
        )

    def verify_selected(self) -> None:
        """Vérification synchrone (CLI sans écran, tests) : sur le fil appelant, avec la session de l'interface."""
        label = selected_data(self.evidence)
        if label is None:
            self.banner.info("Sélectionnez une preuve à vérifier.")
            return
        ok, results = attempt(self.banner, evidence.verify_evidence, self.ctx.db, self.ctx.actor, self.number, label)
        if ok:
            self._verify_done(label, results)

    def _start_verify(self) -> None:
        """Déclencheur de l'interface : la vérification tourne en arrière-plan, la fenêtre reste réactive."""
        if self.task_running:
            return
        label = selected_data(self.evidence)
        if label is None:
            self.banner.info("Sélectionnez une preuve à vérifier.")
            return
        # Instantané pris dans le fil de l'interface : Actor est un objet figé de valeurs simples,
        # sûr à passer au fil de travail, qui ouvrira SA PROPRE session (jamais self.ctx.db).
        actor, number = self.ctx.actor, self.number
        # Libère tout verrou de lecture de la session de l'interface : sous le journal de
        # restauration de SQLite, un lecteur qui garde son verrou bloquerait l'écriture finale
        # du fil de travail (sur sa propre connexion) ; après coup, l'interface relira des
        # données fraîches, qui incluent ce que le fil aura écrit.
        self.ctx.db.rollback()
        self.banner.info(f"Vérification de l'empreinte de {label} en cours…")
        self._begin_busy()
        self.run_in_background(
            self.ctx.paths.db,
            lambda db: evidence.verify_evidence(db, actor, number, label),
            on_success=lambda results: self._verify_done(label, results),
            on_failure=self.banner.error,
            on_finished=self._hide_indicator,
            on_closed=self._enable_trigger,
        )

    def _verify_done(self, label: str, results) -> None:
        [r] = results
        if r.ok:
            self.banner.info(f"Preuve {label} intacte : SHA-256 et SHA-512 recalculés identiques à l'enregistrement.")
        else:
            self.banner.error(f"Preuve {label} {r.status} : l'empreinte recalculée ne correspond pas à l'enregistrement.")
        self._load_evidence()

    def _cancel_verify(self) -> None:
        self.cancel_active_task()
        self.banner.info("Vérification abandonnée. Le calcul en cours s'achève en arrière-plan ; son résultat sera ignoré.")

    def _begin_busy(self) -> None:
        # Le déclencheur reste désactivé tant que le fil tourne ; il n'est réactivé qu'à la fin réelle.
        self.verify_button.setEnabled(False)
        self.progress.show()
        self.cancel_button.show()

    def _hide_indicator(self) -> None:
        self.progress.hide()
        self.cancel_button.hide()

    def _enable_trigger(self) -> None:
        self.verify_button.setEnabled(True)
