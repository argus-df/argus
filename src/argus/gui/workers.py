"""Opérations longues de l'interface exécutées hors du fil graphique.

Deux commandes de l'interface peuvent durer, car le disque est relu en entier :
vérifier l'empreinte d'une preuve et établir un rapport signé. Les lancer
directement sur le fil de l'interface fige la fenêtre. On les exécute donc dans
un ``QThread`` et on rapatrie le résultat dans le fil de l'interface par signaux.

Point crucial : une session SQLAlchemy n'est pas sûre entre fils, et l'interface
en partage une seule (``Context.db``). Le fil de travail ouvre donc SA PROPRE
session sur le même fichier SQLite — exactement comme ``Context`` — et ne touche
jamais celle de l'interface.

Les services visés n'offrent pas de point d'interruption. « Annuler » abandonne
l'attente côté interface et réactive les commandes ; le fil, lui, va jusqu'au
bout sur sa propre session. Une opération reste atomique (le service écrit ses
effets et leur trace au journal dans une seule transaction, ou rien) : ni la
base ni le journal d'audit ne sont laissés à moitié écrits. Seul le résultat est
ignoré.

Le fil redéfinit ``run()`` (pas de boucle d'événements) : il se termine dès que
le travail est fini, et ``wait()`` rend la main aussitôt — pas d'interblocage
possible avec le fil de l'interface, ni à la fermeture ni dans les tests.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from PySide6.QtCore import QObject, QThread, Signal
from PySide6.QtWidgets import QApplication
from sqlalchemy.orm import Session

from argus.core import db as dbmod
from argus.core.errors import ArgusError


class _WorkerThread(QThread):
    """Ouvre une session dédiée, appelle le service et émet le résultat. Le fil se termine à la fin de ``run()``."""

    succeeded = Signal(object)
    failed = Signal(str)

    def __init__(self, db_path: Path, call: Callable[[Session], Any], parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._db_path = db_path
        self._call = call

    def run(self) -> None:
        try:
            db = dbmod.open_db(self._db_path)
            try:
                result = self._call(db)
            finally:
                db.close()
                db.get_bind().dispose()
        except ArgusError as exc:
            # Refus, saisie invalide, introuvable : même message que la version synchrone.
            self.failed.emit(str(exc))
        except Exception as exc:  # un fil ne meurt jamais sans prévenir l'interface
            self.failed.emit(f"Erreur inattendue pendant l'opération : {exc}")
        else:
            self.succeeded.emit(result)


class BackgroundTask(QObject):
    """Pilote un ``_WorkerThread`` et gère l'annulation côté interface.

    Signaux :

    - ``succeeded(objet)`` / ``failed(texte)`` : résultat du service — JAMAIS émis
      après une annulation ;
    - ``finished()`` : émis une seule fois, après succès, échec OU annulation ;
      l'interface y masque l'indicateur d'activité ;
    - ``closed()`` : le fil est réellement terminé ; l'interface peut alors réactiver
      le déclencheur et oublier la tâche.
    """

    succeeded = Signal(object)
    failed = Signal(str)
    finished = Signal()
    closed = Signal()

    def __init__(self, db_path: Path, call: Callable[[Session], Any], parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._cancelled = False
        self._finished_emitted = False
        self._thread = _WorkerThread(db_path, call, parent=self)
        self._thread.succeeded.connect(self._on_succeeded)
        self._thread.failed.connect(self._on_failed)
        self._thread.finished.connect(self._on_thread_finished)

    def start(self) -> None:
        self._thread.start()

    @property
    def running(self) -> bool:
        return self._thread.isRunning()

    @property
    def cancelled(self) -> bool:
        return self._cancelled

    def cancel(self) -> None:
        """Abandonne l'attente ; le fil s'achève seul, son résultat sera ignoré."""
        if self._cancelled:
            return
        self._cancelled = True
        self._emit_finished()

    def wait(self, timeout_ms: int | None = None) -> bool:
        """Bloque jusqu'à la fin réelle du fil (sortie propre de l'application, tests)."""
        return self._thread.wait() if timeout_ms is None else self._thread.wait(timeout_ms)

    def _on_succeeded(self, result: Any) -> None:
        if not self._cancelled:
            self.succeeded.emit(result)

    def _on_failed(self, message: str) -> None:
        if not self._cancelled:
            self.failed.emit(message)

    def _on_thread_finished(self) -> None:
        self._emit_finished()
        self.closed.emit()

    def _emit_finished(self) -> None:
        if not self._finished_emitted:
            self._finished_emitted = True
            self.finished.emit()


class BackgroundRunner:
    """Mixin pour un widget qui lance des opérations de service en arrière-plan.

    Appeler ``_init_runner()`` dans ``__init__``, après ``super().__init__()``.
    """

    def _init_runner(self) -> None:
        self._tasks: list[BackgroundTask] = []
        self._active_task: BackgroundTask | None = None
        app = QApplication.instance()
        if app is not None:
            # À la fermeture, attendre les fils encore en cours : sortie propre, aucune
            # tâche laissée à moitié, aucun avertissement « QThread détruit en cours ».
            app.aboutToQuit.connect(self.wait_for_tasks)

    def run_in_background(
        self,
        db_path: Path,
        call: Callable[[Session], Any],
        *,
        on_success: Callable[[Any], None],
        on_failure: Callable[[str], None],
        on_finished: Callable[[], None],
        on_closed: Callable[[], None] | None = None,
    ) -> BackgroundTask:
        task = BackgroundTask(db_path, call, parent=self)  # type: ignore[arg-type]  # self est un QObject
        task.succeeded.connect(on_success)
        task.failed.connect(on_failure)
        task.finished.connect(on_finished)

        def _on_closed() -> None:
            self._forget(task)
            if on_closed is not None:
                on_closed()

        task.closed.connect(_on_closed)
        self._tasks.append(task)
        self._active_task = task
        task.start()
        return task

    def cancel_active_task(self) -> None:
        if self._active_task is not None:
            self._active_task.cancel()

    @property
    def task_running(self) -> bool:
        return self._active_task is not None and self._active_task.running

    def wait_for_tasks(self, timeout_ms: int | None = None) -> None:
        for task in list(self._tasks):
            task.wait(timeout_ms)

    def _forget(self, task: BackgroundTask) -> None:
        if task in self._tasks:
            self._tasks.remove(task)
        if self._active_task is task:
            self._active_task = None
