"""EF-61 / point #10 : les opérations longues de l'interface tournent en arrière-plan.

Deux commandes relisent le disque en entier et figeaient la fenêtre : vérifier
l'empreinte d'une preuve (onglet « Dossier ») et établir un rapport signé (onglet
« Rapports »). Elles passent par un ``QThread`` qui ouvre SA PROPRE session
SQLAlchemy ; la fenêtre reste réactive, un indicateur d'activité s'affiche en
ligne et « Annuler » abandonne proprement l'attente.

Tests sans écran (``QT_QPA_PLATFORM=offscreen``, fixé dans conftest), sur le
modèle de ``test_gui_screens.py``. Une « barrière » (``_Gate``) bloque le fil de
travail à l'intérieur du service pour rendre l'état « occupé » déterministe, puis
le libère.
"""

from __future__ import annotations

import threading

import pytest

from argus.core import audit
from argus.gui.common import Context
from argus.gui.window import MainWindow
from argus.gui.workers import BackgroundTask
from argus.services import evidence, report
from conftest import CASE, KEY_PP, USER_PW


class _Gate:
    """Enveloppe un appel de service : signale son entrée (``entered``) puis attend ``release``.

    Posée à la place du service, elle s'exécute dans le fil de travail. Tant qu'elle
    n'est pas libérée, l'opération est « en cours » de façon déterministe, ce qui permet
    d'observer que la fenêtre, elle, n'est pas bloquée.
    """

    def __init__(self, inner):
        self._inner = inner
        self.entered = threading.Event()
        self.release = threading.Event()

    def __call__(self, *args, **kwargs):
        self.entered.set()
        if not self.release.wait(timeout=30):
            raise AssertionError("barrière de test jamais libérée")
        return self._inner(*args, **kwargs)


@pytest.fixture
def open_window(qtbot, workspace):
    """Ouvre une fenêtre pour un compte donné, sur une session distincte de celle du test."""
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


def _select_first_evidence(window):
    window.select_case(CASE)
    window.case_tab.evidence.selectRow(0)
    return window.case_tab


# --- Le worker : session dédiée, hors du fil de l'interface --------------------------------


def test_worker_opens_its_own_session_off_the_gui_thread(qtbot, workspace, fat16):
    """Le fil de travail tourne ailleurs que le fil de l'interface et sur SA PROPRE session."""
    evidence.add_evidence(workspace.db, workspace.actor("ope"), CASE, fat16[0], "S-700")
    actor = workspace.actor("ope")
    main_ident = threading.get_ident()
    seen: dict = {}

    def call(db):
        seen["ident"] = threading.get_ident()
        seen["own_session"] = db is not workspace.db
        return evidence.verify_evidence(db, actor, CASE, "E-01")

    task = BackgroundTask(workspace.paths.db, call)
    got: dict = {}
    task.succeeded.connect(lambda r: got.update(results=r))
    with qtbot.waitSignal(task.closed, timeout=20000):
        task.start()

    assert seen["ident"] != main_ident  # le calcul n'a pas tourné sur le fil de l'interface
    assert seen["own_session"] is True  # session dédiée, jamais celle partagée par l'interface
    [r] = got["results"]
    assert r.ok and r.label == "E-01"
    assert task.wait(5000)  # le fil s'est bien terminé


# --- Vérification d'empreinte en arrière-plan ----------------------------------------------


def test_verify_stays_responsive_then_completes(qtbot, workspace, fat16, open_window, monkeypatch):
    """Pendant le calcul, la fenêtre répond ; à la fin, l'empreinte est rapportée."""
    evidence.add_evidence(workspace.db, workspace.actor("ope"), CASE, fat16[0], "S-700")
    window = open_window("ope")
    tab = _select_first_evidence(window)

    gate = _Gate(evidence.verify_evidence)
    monkeypatch.setattr("argus.services.evidence.verify_evidence", gate)

    tab.verify_button.click()
    task = tab._active_task
    assert task is not None
    assert gate.entered.wait(10)  # le fil de travail a démarré et atteint le service

    # Occupé : indicateur d'activité en ligne visible, déclencheur désactivé, message informatif.
    assert task.running
    assert not tab.progress.isHidden() and not tab.cancel_button.isHidden()
    assert not tab.verify_button.isEnabled()
    assert "en cours" in tab.banner.message

    # La fenêtre n'est PAS figée : une autre opération de l'interface répond pendant le calcul.
    window.refresh_cases()
    assert window.cases.rowCount() == 1

    # Fin du calcul : le worker émet son résultat, rapatrié dans le fil de l'interface.
    with qtbot.waitSignal(task.closed, timeout=20000):
        gate.release.set()
    assert "intacte" in tab.banner.message
    assert tab.verify_button.isEnabled() and tab.progress.isHidden() and tab.cancel_button.isHidden()


def test_verify_cancel_abandons_wait_and_ignores_result(qtbot, workspace, fat16, open_window, monkeypatch):
    """« Annuler » abandonne l'attente, le résultat est ignoré, et rien n'est corrompu."""
    evidence.add_evidence(workspace.db, workspace.actor("ope"), CASE, fat16[0], "S-700")
    window = open_window("ope")
    tab = _select_first_evidence(window)

    gate = _Gate(evidence.verify_evidence)
    monkeypatch.setattr("argus.services.evidence.verify_evidence", gate)

    tab.verify_button.click()
    task = tab._active_task
    assert gate.entered.wait(10)
    assert task.running and not tab.verify_button.isEnabled()

    # Annuler : l'indicateur disparaît tout de suite ; le déclencheur reste désactivé tant que
    # le fil tourne (il n'est réactivé qu'à sa fin réelle, quand plus rien ne tourne).
    tab.cancel_button.click()
    assert task.cancelled
    assert tab.progress.isHidden() and tab.cancel_button.isHidden()
    assert not tab.verify_button.isEnabled()
    assert "abandonn" in tab.banner.message

    # Le fil va jusqu'au bout sur sa propre session, puis se termine ; le déclencheur revient.
    with qtbot.waitSignal(task.closed, timeout=20000):
        gate.release.set()
    assert tab.verify_button.isEnabled()
    # Résultat ignoré : le bandeau n'annonce pas « intacte », il garde le message d'abandon.
    assert "abandonn" in tab.banner.message and "intacte" not in tab.banner.message
    # Ni la base ni le journal d'audit ne sont laissés à moitié : la chaîne reste intègre.
    assert audit.verify_chain(window.ctx.db).ok


# --- Établissement d'un rapport signé en arrière-plan --------------------------------------


def test_report_generation_runs_in_background_with_passphrase(qtbot, workspace, fat16, open_window, monkeypatch, tmp_path):
    """L'établissement signé tourne en arrière-plan ; la phrase de passe reste transmise telle quelle."""
    evidence.add_evidence(workspace.db, workspace.actor("ope"), CASE, fat16[0], "S-700")
    window = open_window("expert")
    window.select_case(CASE)
    window.show_tab(window.reports)
    tab = window.reports

    gate = _Gate(report.generate)
    monkeypatch.setattr("argus.services.report.generate", gate)

    # On appelle directement le déclencheur de l'interface avec la bonne phrase de passe
    # (les boîtes de dialogue natives de saisie ne sont pas pilotables sans écran).
    tab._start_generate(tmp_path / "rapports", KEY_PP)
    task = tab._active_task
    assert task is not None
    assert gate.entered.wait(15)

    assert task.running and not tab.generate_button.isEnabled()
    assert not tab.progress.isHidden() and not tab.cancel_button.isHidden()

    with qtbot.waitSignal(task.closed, timeout=30000):
        gate.release.set()

    assert tab.table.rowCount() == 1 and tab.table.item(0, 0).text() == f"{CASE}-R001"
    assert tab.table.item(0, 2).text() == "expert"
    assert "établi et signé" in tab.banner.message
    assert tab.generate_button.isEnabled() and tab.progress.isHidden()
    # Un établissement réel a bien eu lieu et il est inscrit au journal, qui reste intègre.
    outcomes = [(e.actor, e.action, e.outcome) for e in _entries(window.ctx.db) if e.action == "report.generate"]
    assert ("expert", "report.generate", "ok") in outcomes
    assert audit.verify_chain(window.ctx.db).ok


def test_report_generation_wrong_passphrase_reports_in_banner(qtbot, workspace, fat16, open_window, tmp_path):
    """Une mauvaise phrase de passe est rapportée dans le bandeau (comme en synchrone), sans figer."""
    evidence.add_evidence(workspace.db, workspace.actor("ope"), CASE, fat16[0], "S-700")
    window = open_window("expert")
    window.select_case(CASE)
    window.show_tab(window.reports)
    tab = window.reports

    tab._start_generate(tmp_path / "rapports", "mauvaise-phrase")
    task = tab._active_task
    with qtbot.waitSignal(task.closed, timeout=20000):
        pass

    assert "Phrase de passe" in tab.banner.message
    assert tab.table.rowCount() == 0
    assert tab.generate_button.isEnabled() and tab.progress.isHidden()


def _entries(db):
    from sqlalchemy import select

    from argus.core.models import AuditEntry

    return list(db.scalars(select(AuditEntry).order_by(AuditEntry.seq)))
