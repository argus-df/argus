"""Critère de passage de la phase 1, joué par la CLI comme un utilisateur réel :
enregistrer, vérifier et auditer une preuve."""

from __future__ import annotations

import json

from typer.testing import CliRunner

from argus.cli.main import app
from conftest import ADMIN_PW, KEY_PP, USER_PW

runner = CliRunner()


def argus(home, *args, input: str | None = None, code: int = 0):
    result = runner.invoke(app, ["--home", str(home), *args], input=input)
    assert result.exit_code == code, f"argus {' '.join(args)} -> {result.exit_code}\n{result.output}"
    return result.output


def test_register_verify_and_audit_evidence(tmp_path, fat16):
    home = tmp_path / "espace"
    raw, _ = fat16
    seal_file = tmp_path / "sceau-hors-poste.json"

    # L'administrateur initialise l'espace, crée l'équipe et le dossier.
    argus(home, "init", "--admin", "admin", "--nom", "Administrateur", input=f"{ADMIN_PW}\n{ADMIN_PW}\n{KEY_PP}\n{KEY_PP}\n")
    argus(home, "login", "admin", input=f"{ADMIN_PW}\n")
    argus(home, "user", "add", "fall", "--nom", "Awa Fall", "--niveau", "2", input=f"{USER_PW}\n{USER_PW}\n")
    argus(home, "user", "add", "ndiaye", "--nom", "Moussa Ndiaye", "--niveau", "3", input=f"{USER_PW}\n{USER_PW}\n")
    argus(home, "case", "create", "CASE-2026-001", "--titre", "Fraude bancaire", "--reference", "Réquisition 42/2026")
    argus(home, "case", "assign", "CASE-2026-001", "fall", "--jusqu-au", "2099-12-31")
    argus(home, "case", "assign", "CASE-2026-001", "ndiaye")
    # L'administrateur n'a pas accès aux preuves.
    argus(home, "evidence", "list", "CASE-2026-001", code=3)
    argus(home, "logout")

    # Le technicien enregistre puis vérifie la preuve.
    argus(home, "login", "fall", input=f"{USER_PW}\n")
    out = argus(home, "evidence", "add", "CASE-2026-001", str(raw), "--scelle", "S-014", "--saisi-par", "OPJ Diallo", "--saisi-le", "2026-11-30")
    assert "E-01" in out
    verified = json.loads(argus(home, "evidence", "verify", "CASE-2026-001", "--json"))
    assert [v["status"] for v in verified] == ["intacte"]
    # Il ne peut ni créer de compte ni sceller le journal.
    argus(home, "user", "add", "intrus", "--nom", "X", "--niveau", "4", input=f"{USER_PW}\n{USER_PW}\n", code=3)
    argus(home, "audit", "seal", input=f"{KEY_PP}\n", code=3)
    argus(home, "logout")

    # L'expert scelle le journal et exporte le sceau hors du poste.
    argus(home, "login", "ndiaye", input=f"{USER_PW}\n")
    argus(home, "audit", "seal", "--export", str(seal_file), input=f"{KEY_PP}\n")
    report = json.loads(argus(home, "audit", "verify", "--sceau", str(seal_file), "--json"))
    assert report["ok"] and report["seals_checked"] == 2

    # Le journal du dossier retrace toute l'histoire de la preuve, refus compris.
    log = json.loads(argus(home, "audit", "log", "--dossier", "CASE-2026-001", "--json"))
    actions = [(e["actor"], e["action"], e["outcome"]) for e in log]
    assert ("admin", "evidence.list", "refuse") in actions
    assert ("fall", "evidence.add", "ok") in actions
    assert ("fall", "evidence.verify", "ok") in actions


def test_commands_without_session_are_refused(tmp_path):
    home = tmp_path / "espace"
    argus(home, "init", "--admin", "admin", "--nom", "Admin", input=f"{ADMIN_PW}\n{ADMIN_PW}\n{KEY_PP}\n{KEY_PP}\n")
    argus(home, "case", "create", "CASE-2026-001", "--titre", "X", code=3)
    argus(home, "whoami", code=1)


def test_tampered_evidence_fails_with_integrity_code(tmp_path, fat16):
    home = tmp_path / "espace"
    copy = tmp_path / "copie.raw"
    copy.write_bytes(fat16[0].read_bytes())
    argus(home, "init", "--admin", "admin", "--nom", "Admin", input=f"{ADMIN_PW}\n{ADMIN_PW}\n{KEY_PP}\n{KEY_PP}\n")
    argus(home, "login", "admin", input=f"{ADMIN_PW}\n")
    argus(home, "user", "add", "fall", "--nom", "Awa Fall", "--niveau", "1", input=f"{USER_PW}\n{USER_PW}\n")
    argus(home, "case", "create", "CASE-2026-001", "--titre", "X")
    argus(home, "case", "assign", "CASE-2026-001", "fall")
    argus(home, "login", "fall", input=f"{USER_PW}\n")
    argus(home, "evidence", "add", "CASE-2026-001", str(copy), "--scelle", "S-1")
    with open(copy, "r+b") as f:
        f.seek(4096)
        f.write(b"X")
    out = argus(home, "evidence", "verify", "CASE-2026-001", code=5)
    assert "compromise" in out


def test_init_twice_is_refused(tmp_path):
    home = tmp_path / "espace"
    answers = f"{ADMIN_PW}\n{ADMIN_PW}\n{KEY_PP}\n{KEY_PP}\n"
    argus(home, "init", "--admin", "admin", "--nom", "Admin", input=answers)
    argus(home, "init", "--admin", "admin", "--nom", "Admin", input=answers, code=2)
