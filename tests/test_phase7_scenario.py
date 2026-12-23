"""Critère de passage de la phase 7, joué par la CLI : acquérir un support sous
mandat et double validation, l'inscrire comme preuve, puis l'analyser.

Ignoré là où `ewfacquire` manque (joué en intégration continue sous Linux)."""

from __future__ import annotations

import json
import shutil

import pytest

from conftest import ADMIN_PW, KEY_PP, USER_PW
from test_phase1_scenario import argus

CASE = "CASE-2026-007"
needs_ewfacquire = pytest.mark.skipif(shutil.which("ewfacquire") is None, reason="ewfacquire absent (ewf-tools, Linux)")


@needs_ewfacquire
def test_acquisition_sous_mandat_et_double_validation(tmp_path, fat16):
    home = tmp_path / "espace"
    raw, _ = fat16

    # L'administrateur prépare l'équipe : deux experts (L3) et un dossier avec mandat.
    argus(home, "init", "--admin", "admin", "--nom", "Administrateur", input=f"{ADMIN_PW}\n{ADMIN_PW}\n{KEY_PP}\n{KEY_PP}\n")
    argus(home, "login", "admin", input=f"{ADMIN_PW}\n")
    argus(home, "user", "add", "diop", "--nom", "A. Diop", "--niveau", "3", input=f"{USER_PW}\n{USER_PW}\n")
    argus(home, "user", "add", "sow", "--nom", "B. Sow", "--niveau", "3", input=f"{USER_PW}\n{USER_PW}\n")
    argus(home, "case", "create", CASE, "--titre", "Saisie d'un disque", "--reference", "Réquisition 9/2026")
    argus(home, "case", "assign", CASE, "diop")
    argus(home, "case", "assign", CASE, "sow")
    # Garde-fou certification : les deux experts doivent être habilités pour l'acquisition.
    argus(home, "habilitation", "grant", "diop", "acquisition", "--certificat", "ISO 27037 / attest. 2026-14")
    argus(home, "habilitation", "grant", "sow", "acquisition", "--certificat", "ISO 27037 / attest. 2026-15")
    argus(home, "logout")

    # Le premier expert demande l'acquisition ; il ne peut pas l'approuver lui-même.
    argus(home, "login", "diop", input=f"{USER_PW}\n")
    out = argus(home, "acquisition", "request", CASE, str(raw), "--format", "ewf", "--scelle", "S-7", "--bloqueur", "Tableau T8u")
    assert "n° 1" in out
    argus(home, "case", "approve", "1", code=2)  # refus : le demandeur ne peut pas s'auto-approuver (ValidationError)
    argus(home, "logout")

    # Le second expert approuve.
    argus(home, "login", "sow", input=f"{USER_PW}\n")
    assert "approuvée" in argus(home, "case", "approve", "1")
    argus(home, "logout")

    # Le premier expert exécute l'acquisition approuvée : l'image est produite et vérifiée.
    argus(home, "login", "diop", input=f"{USER_PW}\n")
    run = argus(home, "acquisition", "run", "1")
    assert "terminée" in run and "concordent" in run

    # La preuve est inscrite dans le dossier, intacte, et s'analyse comme toute image.
    assert "E-01" in argus(home, "acquisition", "list", CASE)
    assert "E-01" in argus(home, "evidence", "list", CASE)
    verified = json.loads(argus(home, "evidence", "verify", CASE, "--json"))
    assert [v["status"] for v in verified] == ["intacte"]
    assert "Analyse" in argus(home, "evidence", "analyze", CASE, "E-01")
    argus(home, "logout")

    # Le journal retrace la demande, l'approbation (par l'autre expert) et l'exécution.
    argus(home, "login", "admin", input=f"{ADMIN_PW}\n")
    log = json.loads(argus(home, "audit", "log", "--dossier", CASE, "--limite", "100", "--json"))
    actions = {(e["actor"], e["action"], e["outcome"]) for e in log}
    assert {("diop", "acquisition.request", "ok"), ("sow", "acquisition.approve", "ok"),
            ("diop", "acquisition.run", "ok")} <= actions  # fmt: skip
    assert json.loads(argus(home, "audit", "verify", "--json"))["ok"]
