# Recette PyInstaller : un dossier par système avec deux exécutables qui partagent les mêmes
# bibliothèques, `argus-df` (console) et `argus-df-gui` (fenêtre, sans console sous Windows).
#
#   uv sync --group dist
#   uv run pyinstaller packaging/argus.spec --noconfirm
#
# Résultat : dist/argus-df/ (argus-df, argus-df-gui et _internal/).

from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files, collect_submodules, copy_metadata

ROOT = Path(SPECPATH).parent
SRC = ROOT / "src"

datas = [
    # Migrations Alembic : lues comme fichiers par argus.core.db (script_location).
    (str(SRC / "argus" / "migrations"), "argus/migrations"),
    # Polices Vera du rapport PDF (argus.reporting.pdf lit le dossier fonts de reportlab).
    *collect_data_files("reportlab", subdir="fonts"),
    # Licences d'ARGUS DF et des bibliothèques embarquées (Qt et libewf : LGPL), dans _internal/*.dist-info.
    *copy_metadata("argus-df", recursive=True),
    (str(ROOT / "packaging" / "LICENCES-TIERCES.md"), "."),
]
hiddenimports = [
    *collect_submodules("argus"),
    # importés par les fichiers de migration, chargés à l'exécution
    *collect_submodules("alembic", filter=lambda name: not name.startswith("alembic.testing")),
]
excludes = ["tkinter", "pytest", "pytestqt", "pypdf", "PyInstaller"]


def analysis(script):
    return Analysis(
        [str(ROOT / "packaging" / script)],
        pathex=[str(SRC)],
        datas=datas,
        hiddenimports=hiddenimports,
        excludes=excludes,
        noarchive=False,
    )


cli = analysis("argus_cli.py")
gui = analysis("argus_gui.py")


# Mode UTF-8 : sorties et fichiers en UTF-8 quel que soit la page de code (sortie redirigée sous Windows).
OPTIONS = [("X utf8", None, "OPTION")]


def executable(a, name, console):
    return EXE(
        PYZ(a.pure),
        a.scripts,
        OPTIONS,
        exclude_binaries=True,
        name=name,
        console=console,
        upx=False,
    )


coll = COLLECT(
    executable(cli, "argus-df", console=True),
    executable(gui, "argus-df-gui", console=False),
    cli.binaries, cli.datas,
    gui.binaries, gui.datas,
    name="argus-df",
    upx=False,
)
