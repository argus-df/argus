"""Corrections d'ergonomie (relecture) vérifiables sans interface graphique ni sous-processus :
l'horodatage du journal reste entier sur 80 colonnes, et le fichier .desktop reste cohérent avec
l'identité d'application déclarée par la fenêtre."""

from __future__ import annotations

import configparser
import inspect
import io
from pathlib import Path

from rich.console import Console

from argus.cli.main import _audit_table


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
