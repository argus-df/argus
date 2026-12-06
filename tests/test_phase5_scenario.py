"""Critère de passage de la phase 5, joué par la CLI : l'expert établit le rapport signé du
dossier, n'importe quel opérateur le vérifie, et toute falsification est détectée."""

from __future__ import annotations

import hashlib
import json
import os
import stat

from conftest import ADMIN_PW, KEY_PP, USER_PW
from test_phase1_scenario import argus
from test_phase2_scenario import CASE, setup_team


def test_expert_signs_report_operator_verifies(tmp_path, fat16):
    home = tmp_path / "espace"
    out = tmp_path / "rapports"
    setup_team(home)
    argus(home, "login", "admin", input=f"{ADMIN_PW}\n")
    argus(home, "user", "add", "diop", "--nom", "Mamadou Diop", "--niveau", "3", input=f"{USER_PW}\n{USER_PW}\n")
    argus(home, "case", "assign", CASE, "diop")
    argus(home, "report", "generate", CASE, "--vers", str(out), input=f"{KEY_PP}\n", code=3)  # admin : refusé
    argus(home, "logout")

    argus(home, "login", "sarr", input=f"{USER_PW}\n")
    argus(home, "evidence", "add", CASE, str(fat16[0]), "--scelle", "S-501")
    argus(home, "report", "generate", CASE, "--vers", str(out), input=f"{KEY_PP}\n", code=3)
    argus(home, "logout")

    argus(home, "login", "fall", input=f"{USER_PW}\n")
    argus(home, "evidence", "analyze", CASE, "E-01")
    argus(home, "evidence", "recover", CASE, "E-01")
    argus(home, "timeline", "build", CASE, "--tz", "Africa/Dakar")
    argus(home, "report", "generate", CASE, "--vers", str(out), input=f"{KEY_PP}\n", code=3)  # L2 : refusé
    assert json.loads(argus(home, "report", "list", CASE, "--json")) == []
    argus(home, "logout")

    argus(home, "login", "diop", input=f"{USER_PW}\n")
    argus(home, "report", "generate", CASE, "--vers", str(out), "--format", "docx", input=f"{KEY_PP}\n", code=2)
    argus(home, "report", "generate", CASE, "--vers", str(out), input="mauvaise\n", code=2)
    assert not out.exists()
    text = argus(home, "report", "generate", CASE, "--vers", str(out), input=f"{KEY_PP}\n")
    pdf = out / f"{CASE}-R001.pdf"
    assert "R001" in text and hashlib.sha256(pdf.read_bytes()).hexdigest() in text
    [row] = json.loads(argus(home, "report", "list", CASE, "--json"))
    assert (row["numero"], row["par"]) == (f"{CASE}-R001", "diop")
    argus(home, "logout")

    # L'opérateur vérifie le rapport ; une falsification donne le code 5.
    argus(home, "login", "sarr", input=f"{USER_PW}\n")
    result = json.loads(argus(home, "report", "verify", str(pdf), "--json"))
    assert result["ok"] and result["rapport"] == f"{CASE}-R001" and len(result["controles"]) == 6
    assert "Rapport authentique et intact." in argus(home, "report", "verify", str(pdf))
    os.chmod(pdf, stat.S_IWRITE | stat.S_IREAD)
    pdf.write_bytes(pdf.read_bytes() + b"%")
    text = argus(home, "report", "verify", str(pdf), code=5)
    assert "ÉCHEC" in text and "RAPPORT NON CONFORME" in text

    log = json.loads(argus(home, "audit", "log", "--dossier", CASE, "--limite", "200", "--json"))
    actions = {(e["actor"], e["action"], e["outcome"]) for e in log}
    assert {
        ("admin", "report.generate", "refuse"), ("sarr", "report.generate", "refuse"), ("fall", "report.generate", "refuse"),
        ("diop", "report.generate", "echec"), ("diop", "report.generate", "ok"),
        ("sarr", "report.verify", "ok"), ("sarr", "report.verify", "discordance"),
    } <= actions  # fmt: skip
    assert json.loads(argus(home, "audit", "verify", "--json"))["ok"]
