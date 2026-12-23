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
    # Deux mécanismes de regroupement dans la barre des tâches :
    #  - sous Wayland, GNOME relie la fenêtre à son lanceur par l'app-id (setDesktopFileName), égal au
    #    nom de base du fichier .desktop ;
    #  - sous X11, il compare StartupWMClass à WM_CLASS, dont l'instance observée sur Kali est le nom
    #    du binaire « argus-df-gui » (et non « argus-df »).
    assert desktop.stem == "argus-df"
    assert entry["StartupWMClass"] == "argus-df-gui"
    from argus.gui import app as gui_app

    assert 'setDesktopFileName("argus-df")' in inspect.getsource(gui_app)


def test_failed_login_on_existing_account_records_the_identifier(workspace):
    # Point 7 : un compte existant visé avec un mauvais mot de passe voit son identifiant consigné et
    # visible dans « audit log » (colonne Détail) — utile pour repérer un compte réellement ciblé.
    with pytest.raises(ValidationError):
        accounts.login(workspace.db, "tech", "mauvais-mot-de-passe-0000")
    entry = audit.last_entry(workspace.db)
    assert (entry.action, entry.outcome) == ("auth.login", "refuse")
    assert "tech" in entry.detail


def test_failed_login_never_stores_a_password_typed_as_username(workspace):
    # Point 7 (suite) : si aucun compte ne porte la saisie du champ identifiant — cas d'un mot de passe
    # tapé par erreur, même s'il a la forme d'un identifiant valide — on ne garde qu'« (compte inconnu) »,
    # jamais la valeur saisie.
    secret = "motdepasse2026"  # forme d'identifiant valide, mais aucun compte ne le porte
    with pytest.raises(ValidationError):
        accounts.login(workspace.db, secret, "")
    entry = audit.last_entry(workspace.db)
    assert secret not in entry.detail
    assert secret not in entry.params  # params est le JSON canonique stocké
    assert "(compte inconnu)" in entry.detail
