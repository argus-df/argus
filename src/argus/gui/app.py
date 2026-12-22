"""Point d'entrée de l'interface graphique : connexion, puis fenêtre principale."""

from __future__ import annotations

import sys
from pathlib import Path

from PySide6.QtWidgets import (
    QApplication, QDialog, QDialogButtonBox, QFormLayout, QLabel, QLineEdit, QMessageBox, QVBoxLayout,
)  # fmt: skip

from argus import __version__
from argus.config import Paths, resolve_paths
from argus.core.errors import ArgusError
from argus.gui.common import Banner, Context
from argus.gui.window import MainWindow


class LoginDialog(QDialog):
    def __init__(self, ctx: Context):
        super().__init__()
        self.ctx = ctx
        self.setWindowTitle(f"ARGUS DF {__version__} — connexion")
        self.banner = Banner()
        self.username = QLineEdit()
        self.password = QLineEdit()
        self.password.setEchoMode(QLineEdit.EchoMode.Password)
        form = QFormLayout()
        form.addRow("Identifiant :", self.username)
        form.addRow("Mot de passe :", self.password)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.button(QDialogButtonBox.StandardButton.Ok).setText("Se connecter")
        buttons.button(QDialogButtonBox.StandardButton.Cancel).setText("Annuler")
        buttons.accepted.connect(self.submit)
        buttons.rejected.connect(self.reject)
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel(f"<b>ARGUS DF</b> — espace {ctx.paths.home}"))
        layout.addWidget(self.banner)
        layout.addLayout(form)
        layout.addWidget(buttons)
        self.resize(460, 0)

    def submit(self) -> bool:
        try:
            self.ctx.login(self.username.text().strip(), self.password.text())
        except ArgusError as exc:
            self.banner.error(str(exc))
            self.password.clear()
            return False
        self.accept()
        return True


def not_initialized(paths: Paths) -> str | None:
    if not paths.db.is_file():
        return (
            f"Espace ARGUS non initialisé dans {paths.home}. Créez-le d'abord : "
            'argus-df init --admin <identifiant> --nom "<nom complet>".'
        )
    return None


def home_from_argv(argv: list[str]) -> str | None:
    """`argus-df-gui --home DIR` (sinon ARGUS_HOME, sinon l'emplacement par défaut)."""
    for i, arg in enumerate(argv):
        if arg == "--home" and i + 1 < len(argv):
            return argv[i + 1]
        if arg.startswith("--home="):
            return arg.split("=", 1)[1]
    return None


def main(home: str | Path | None = None) -> int:
    paths = resolve_paths(home if home is not None else home_from_argv(sys.argv[1:]))
    problem = not_initialized(paths)
    if problem:
        if sys.stderr is not None:
            print(problem, file=sys.stderr)
        else:  # exécutable sans console (argus-df-gui sous Windows) : pas de sortie d'erreur
            _ = QApplication.instance() or QApplication(sys.argv[:1])
            QMessageBox.critical(None, "ARGUS DF", problem)
        return 2
    app = QApplication.instance() or QApplication(sys.argv[:1])
    app.setApplicationName("ARGUS DF")
    # Associe la fenêtre au fichier packaging/argus-df.desktop (icône et regroupement corrects
    # dans la barre des tâches sous Wayland/GNOME ; sans effet sous Windows et macOS).
    app.setDesktopFileName("argus-df")
    app.setStyle("Fusion")
    ctx = Context(paths)
    try:
        dialog = LoginDialog(ctx)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return 0
        window = MainWindow(ctx)
        window.show()
        return app.exec()
    finally:
        ctx.close()


if __name__ == "__main__":
    sys.exit(main())
