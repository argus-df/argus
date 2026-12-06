"""Onglet « Dossier » : fiche du dossier, équipe, preuves et vérification d'empreinte."""

from __future__ import annotations

from PySide6.QtWidgets import QFormLayout, QHBoxLayout, QLabel, QPushButton, QVBoxLayout, QWidget

from argus.core.authz import LEVEL_LABELS, Level
from argus.gui.common import Banner, Context, attempt, fill_table, make_table, selected_data
from argus.services import cases, evidence


class CaseTab(QWidget):
    def __init__(self, ctx: Context):
        super().__init__()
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
        self.verify_button.clicked.connect(self.verify_selected)
        buttons = QHBoxLayout()
        buttons.addWidget(self.verify_button)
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
        label = selected_data(self.evidence)
        if label is None:
            self.banner.info("Sélectionnez une preuve à vérifier.")
            return
        ok, results = attempt(self.banner, evidence.verify_evidence, self.ctx.db, self.ctx.actor, self.number, label)
        if ok:
            [r] = results
            if r.ok:
                self.banner.info(f"Preuve {label} intacte : SHA-256 et SHA-512 recalculés identiques à l'enregistrement.")
            else:
                self.banner.error(f"Preuve {label} {r.status} : l'empreinte recalculée ne correspond pas à l'enregistrement.")
            self._load_evidence()
