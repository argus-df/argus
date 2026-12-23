"""Corrections d'ergonomie et de valeur probante (relecture) vérifiables sans interface graphique ni
sous-processus : l'horodatage du journal reste entier sur 80 colonnes, le fichier .desktop reste
cohérent avec l'identité d'application de la fenêtre, et une connexion refusée consigne l'identifiant
tenté (visible dans « audit log ») sans jamais écrire un mot de passe tapé par erreur dans ce champ."""

from __future__ import annotations

import configparser
import inspect
import io
from pathlib import Path

import pytest
from rich.console import Console

from argus.cli.main import _audit_table
from argus.core import audit
from argus.core.errors import ValidationError
from argus.services import accounts


def test_audit_log_timestamp_never_truncated_at_80_columns():
    ts = "2026-12-22T09:08:07"
    rows = [
        {
            "seq": 1,
            "ts": ts + ".123456+00:00",
            "actor": "expert-forensic",
            "case": "CASE-2026-001",
            "action": "artefacts.extract",
            "outcome": "ok",
            "detail": "source=Users/paul/NTUSER.DAT " + "x" * 90,
        }
    ]
    out = io.StringIO()
    Console(width=80, file=out, highlight=False).print(_audit_table(rows))
    text = out.getvalue()
    # La date et l'heure complètes apparaissent d'un seul tenant, jamais coupées ni abrégées (…).
    assert ts in text


def test_desktop_entry_matches_application_id():
    desktop = Path(__file__).resolve().parents[1] / "packaging" / "argus-df.desktop"
    assert desktop.is_file()
    cp = configparser.ConfigParser(interpolation=None)
    cp.read(desktop, encoding="utf-8")
    entry = cp["Desktop Entry"]
    assert entry["Exec"].split()[0] == "argus-df-gui"
    # Nom de base du .desktop, StartupWMClass et argument de setDesktopFileName doivent coïncider,
    # sinon la barre des tâches ne relie pas la fenêtre à son lanceur sous Wayland/GNOME.
    assert desktop.stem == "argus-df" == entry["StartupWMClass"]
    from argus.gui import app as gui_app

    assert 'setDesktopFileName("argus-df")' in inspect.getsource(gui_app)


def test_failed_login_records_attempted_identifier_in_the_log(workspace):
    # Point 7 : un identifiant tenté de forme valide est consigné tel quel et devient visible dans
    # « audit log » (colonne Détail), ce qui permet de repérer un balayage de comptes.
    with pytest.raises(ValidationError):
        accounts.login(workspace.db, "inconnu", "peu-importe-0000")
    entry = audit.last_entry(workspace.db)
    assert (entry.action, entry.outcome) == ("auth.login", "refuse")
    assert "inconnu" in entry.detail


def test_failed_login_never_stores_a_password_typed_as_username(workspace):
    # Point 7 (suite) : si la saisie du champ identifiant n'a pas la forme d'un identifiant — cas
    # typique d'un mot de passe tapé par erreur — on ne garde qu'une mention neutre, jamais la valeur.
    secret = "Mon-Mot-De-Passe-Secret!"
    with pytest.raises(ValidationError):
        accounts.login(workspace.db, secret, "")
    entry = audit.last_entry(workspace.db)
    assert secret not in entry.detail
    assert secret not in entry.params  # params est le JSON canonique stocké
    assert "format d'identifiant invalide" in entry.detail
