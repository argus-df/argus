"""EF-61 : l'interface PySide6, pilotée sans écran (pytest-qt).

Chaque écran passe par les services : un refus s'affiche dans l'onglet et figure au journal,
exactement comme en CLI.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import stat

import pytest

from argus.core import audit
from argus.gui.app import LoginDialog, main, not_initialized
from argus.gui.common import Context
from argus.gui.window import MainWindow
from argus.services import analysis, evidence, recovery, setup, timeline
from conftest import ADMIN_PW, CASE, KEY_PP, USER_PW, resolve_home


@pytest.fixture
def prepared(workspace, fat16):
    """FAT16 enregistrée, analysée, récupérée ; chronologie construite à Dakar."""
    evidence.add_evidence(workspace.db, workspace.actor("ope"), CASE, fat16[0], "S-700")
    analysis.analyze(workspace.db, workspace.actor("tech"), CASE, "E-01")
    recovery.recover(workspace.db, workspace.actor("tech"), CASE, "E-01")
    timeline.build(workspace.db, workspace.actor("tech"), CASE, "Africa/Dakar")
    return workspace, fat16[1]


@pytest.fixture
def open_window(qtbot, workspace):
    contexts = []

    def _open(username: str) -> MainWindow:
        ctx = Context(workspace.paths)
        contexts.append(ctx)
        ctx.login(username, USER_PW)
        window = MainWindow(ctx)
        qtbot.addWidget(window)
        return window

    yield _open
    for ctx in contexts:
        ctx.close()


def _all_entries(ws):
    from sqlalchemy import select

    from argus.core.models import AuditEntry

    return list(ws.db.scalars(select(AuditEntry).order_by(AuditEntry.seq)))


# --- Connexion -----------------------------------------------------------------------------


def test_login_dialog_refuses_then_accepts(qtbot, workspace):
    ctx = Context(workspace.paths)
    try:
        dialog = LoginDialog(ctx)
        qtbot.addWidget(dialog)
        dialog.username.setText("tech")
        dialog.password.setText("mauvais")
        assert not dialog.submit()
        assert "invalides" in dialog.banner.message and dialog.password.text() == ""
        dialog.password.setText(USER_PW)
        assert dialog.submit() and ctx.actor.username == "tech"
    finally:
        ctx.close()
    logins = [(e.actor, e.outcome) for e in _all_entries(workspace) if e.action == "auth.login"]
    assert logins[-2:] == [("-", "refuse"), ("tech", "ok")]
    assert [e.action for e in _all_entries(workspace)][-1] == "auth.logout"  # fermeture = déconnexion


def test_gui_needs_an_initialized_workspace(tmp_path, capsys):
    from argus.config import resolve_paths

    assert "argus-df init" in not_initialized(resolve_paths(tmp_path / "vide"))
    assert main(tmp_path / "vide") == 2
    assert "non initialisé" in capsys.readouterr().err


def test_admin_sees_create_hint_when_no_case_exists(qtbot, tmp_path):
    """L'administrateur voit tous les dossiers : s'il n'en voit aucun, c'est qu'il n'y en a pas
    encore — le message invite à en créer un, au lieu de parler d'affectation."""
    paths = resolve_home(tmp_path)
    setup.initialize(paths, "admin", "Administrateur", ADMIN_PW, KEY_PP)
    ctx = Context(paths)
    try:
        ctx.login("admin", ADMIN_PW)
        window = MainWindow(ctx)
        qtbot.addWidget(window)
        assert window.cases.rowCount() == 0
        assert "Aucun dossier pour l'instant" in window.banner.message and "case create" in window.banner.message
    finally:
        ctx.close()


# --- Liste des dossiers et fiche ------------------------------------------------------------


def test_case_list_follows_assignments(prepared, open_window):
    ws, _ = prepared
    window = open_window("tech")
    assert [window.cases.item(r, 0).text() for r in range(window.cases.rowCount())] == [CASE]
    window.select_case(CASE)
    tab = window.case_tab
    assert tab.fields["numero"].text() == CASE and tab.fields["reference"].text() == "Réquisition 42/2026"
    assert tab.evidence.rowCount() == 1 and tab.evidence.item(0, 0).text() == "E-01"

    outsider = open_window("outsider")
    assert outsider.cases.rowCount() == 0 and "Aucun dossier" in outsider.banner.message


def test_operator_verifies_evidence_but_cannot_explore(prepared, open_window):
    ws, _ = prepared
    window = open_window("ope")
    window.select_case(CASE)
    window.case_tab.evidence.selectRow(0)
    window.case_tab.verify_selected()
    assert "intacte" in window.case_tab.banner.message

    # L'onglet reste ouvrable : c'est le service qui refuse, et le refus est journalisé.
    window.show_tab(window.explorer)
    assert window.explorer.tree.topLevelItemCount() == 0
    assert "Niveau insuffisant" in window.explorer.banner.message
    window.show_tab(window.timeline)
    assert window.timeline.table.rowCount() == 0 and "Niveau insuffisant" in window.timeline.banner.message
    window.show_tab(window.reports)
    assert "Niveau insuffisant" in window.reports.banner.message
    refused = {e.action for e in _all_entries(ws) if e.actor == "ope" and e.outcome == "refuse"}
    assert {"evidence.browse", "timeline.view", "report.list"} <= refused


# --- Explorateur et détail d'un fichier ------------------------------------------------------


def test_explorer_shows_tree_metadata_and_hex(prepared, open_window, tmp_path):
    ws, truth = prepared
    window = open_window("tech")
    window.select_case(CASE)
    window.show_tab(window.explorer)
    ex = window.explorer
    assert ex.tree.topLevelItemCount() == 1 and "FAT16" in ex.tree.topLevelItem(0).text(0)
    assert ex.find_item("DOSSIER/LISTE.CSV") is not None

    # Le détail n'ouvre pas le contenu tant que la vue hexadécimale n'est pas affichée.
    before = len(_all_entries(ws))
    ex.tree.setCurrentItem(ex.find_item("PHOTO.JPG"))
    meta = {ex.detail.meta.item(r, 0).text(): ex.detail.meta.item(r, 1).text() for r in range(ex.detail.meta.rowCount())}
    photo = next(f for f in truth["files"] if f["path"] == "/PHOTO.JPG")
    assert meta["SHA-256 (index)"] == photo["sha256"] and meta["Type réel"] == "jpeg"
    assert meta["Taille"] == "5000 octets" and "heure locale de l'appareil" in meta["Modifié (m)"]
    hex_reads = [e for e in _all_entries(ws)[before:] if '"hexadecimal"' in e.params]
    assert hex_reads == [] and ex.detail.hex.toPlainText() == ""

    ex.detail.tabs.setCurrentIndex(1)
    lines = ex.detail.hex.toPlainText().splitlines()
    assert len(lines) == 256 and lines[0].startswith("00000000  ff d8 ff")
    assert ex.detail.position.text() == "Octets 0 à 4095 sur 5000" and ex.detail.next.isEnabled()
    ex.detail.next.click()
    assert ex.detail.hex.toPlainText().startswith("00001000") and not ex.detail.next.isEnabled()
    assert ex.detail.position.text() == "Octets 4096 à 4999 sur 5000"
    reads = [json.loads(e.params) for e in _all_entries(ws) if e.actor == "tech" and '"hexadecimal"' in e.params]
    assert [(r["offset"], r["lus"]) for r in reads] == [(0, 4096), (4096, 904)]

    # Extraction depuis le détail : fichier en lecture seule, empreinte identique à l'index.
    result = ex.detail.extract_to(tmp_path / "extraits")
    assert hashlib.sha256(result.path.read_bytes()).hexdigest() == photo["sha256"]
    assert "empreinte identique" in ex.banner.message


def test_explorer_filters_and_deleted_entry(prepared, open_window):
    ws, _ = prepared
    window = open_window("tech")
    window.select_case(CASE)
    window.show_tab(window.explorer)
    ex = window.explorer
    ex.deleted_only.setChecked(True)
    ex.refresh()
    item = ex.find_item("_ECRET.DOC")
    assert item is not None and item.text(5).startswith("supprimé")
    ex.tree.setCurrentItem(item)
    meta = {ex.detail.meta.item(r, 0).text(): ex.detail.meta.item(r, 1).text() for r in range(ex.detail.meta.rowCount())}
    assert meta["Supprimé"] == "oui" and meta["Récupération : état"] == "intact"
    assert "ont pu être réalloués" in ex.detail.title.text()

    ex.deleted_only.setChecked(False)
    ex.incoherent_only.setChecked(True)
    ex.refresh()
    assert ex.find_item("NOTES.TXT").text(5) == "extension trompeuse"
    assert ex.find_item("PHOTO.JPG") is None


# --- Chronologie --------------------------------------------------------------------------------


def test_timeline_filters_zone_and_export(prepared, open_window, tmp_path):
    ws, _ = prepared
    window = open_window("tech")
    window.select_case(CASE)
    window.show_tab(window.timeline)
    tab = window.timeline
    assert tab.zone.currentText() == "Africa/Dakar" and tab.table.rowCount() == tab.view.total > 0
    assert tab.table.horizontalHeaderItem(0).text() == "Date (Africa/Dakar)"

    tab.deleted_only.setChecked(True)
    tab.refresh()
    assert {tab.table.item(r, 4).text() for r in range(tab.table.rowCount())} == {"/_ECRET.DOC"}

    tab.deleted_only.setChecked(False)
    tab.path.setText("RAPPORT*")
    tab.types["m"].setChecked(True)
    tab.zone.setCurrentText("Europe/Paris")
    tab.refresh()
    assert tab.table.rowCount() == 1 and tab.table.item(0, 0).text().endswith("+01:00")

    tab.zone.setCurrentText("Afrique/Inconnue")
    tab.refresh()
    assert tab.table.rowCount() == 0 and "Afrique/Inconnue" in tab.banner.message

    tab.zone.setCurrentText("UTC")
    result = tab.export_to(tmp_path / "chrono.csv")
    rows = list(csv.DictReader(io.StringIO(result.path.read_bytes().decode("utf-8-sig"))))
    assert [r["chemin"] for r in rows] == ["/RAPPORT.TXT"] and "inscrit au journal" in tab.banner.message
    assert tab.export_to(tmp_path / "chrono.csv") is None and "rien n'est écrasé" in tab.banner.message


# --- Rapports --------------------------------------------------------------------------------------


def test_reports_generate_and_verify(prepared, open_window, tmp_path):
    ws, _ = prepared
    tech = open_window("tech")
    tech.select_case(CASE)
    tech.show_tab(tech.reports)
    assert tech.reports.generate_to(tmp_path / "r", KEY_PP) is None
    assert "Niveau insuffisant" in tech.reports.banner.message and not (tmp_path / "r").exists()

    expert = open_window("expert")
    expert.select_case(CASE)
    expert.show_tab(expert.reports)
    tab = expert.reports
    assert tab.generate_to(tmp_path / "r", "mauvaise") is None and "Phrase de passe" in tab.banner.message
    result = tab.generate_to(tmp_path / "r", KEY_PP)
    assert tab.table.rowCount() == 1 and tab.table.item(0, 0).text() == f"{CASE}-R001" and tab.table.item(0, 2).text() == "expert"

    v = tab.verify_file(result.pdf_path)
    assert v.ok and tab.result.toPlainText().count("conforme :") == 6 and "authentique" in tab.banner.message
    os.chmod(result.pdf_path, stat.S_IWRITE | stat.S_IREAD)
    result.pdf_path.write_bytes(result.pdf_path.read_bytes() + b"%")
    v = tab.verify_file(result.pdf_path)
    assert not v.ok and "ÉCHEC" in tab.result.toPlainText() and "non conforme" in tab.banner.message
    outcomes = [(e.actor, e.action, e.outcome) for e in _all_entries(ws) if e.action.startswith("report.")]
    assert ("tech", "report.generate", "refuse") in outcomes and ("expert", "report.generate", "ok") in outcomes
    assert ("expert", "report.verify", "discordance") in outcomes
    assert audit.verify_chain(ws.db).ok


def test_logout_closes_the_session(prepared, open_window):
    ws, _ = prepared
    window = open_window("tech")
    ctx = window.ctx
    window.logout()
    assert ctx.token is None and ctx.actor is None
    window.refresh_cases()
    assert window.cases.rowCount() == 0
