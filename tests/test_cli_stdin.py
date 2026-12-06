"""Secrets fournis par l'entrée standard redirigée : la CLI se pilote par script, y compris sous
Windows où `getpass` lit la console et resterait bloqué. Lancée dans un vrai processus, pas avec
le CliRunner (qui remplace la saisie masquée)."""

from __future__ import annotations

import os
import subprocess
import sys

from conftest import ADMIN_PW, KEY_PP

from argus.gui.app import home_from_argv


def argus_process(home, *args, input: str):
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    return subprocess.run(
        [sys.executable, "-c", "from argus.cli.main import app; app()", "--home", str(home), *args],
        input=input, capture_output=True, text=True, encoding="utf-8", env=env, timeout=120,
    )  # fmt: skip


def test_secrets_read_from_redirected_stdin(tmp_path):
    home = tmp_path / "espace"
    r = argus_process(home, "init", "--admin", "admin", "--nom", "Administrateur", input=f"{ADMIN_PW}\n{ADMIN_PW}\n{KEY_PP}\n{KEY_PP}\n")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "Empreinte de la clé de signature" in r.stdout

    r = argus_process(home, "login", "admin", input="mauvais\n")
    assert r.returncode != 0 and "invalides" in r.stdout
    r = argus_process(home, "login", "admin", input=f"{ADMIN_PW}\r\n")  # fin de ligne Windows
    assert r.returncode == 0 and "Connecté : admin" in r.stdout


def test_redirected_confirmation_must_match(tmp_path):
    home = tmp_path / "espace"
    r = argus_process(home, "init", "--admin", "admin", "--nom", "Administrateur", input=f"{ADMIN_PW}\nautre\n")
    assert r.returncode == 2 and "ne correspondent pas" in r.stdout
    r = argus_process(home, "init", "--admin", "admin", "--nom", "Administrateur", input=f"{ADMIN_PW}\n{ADMIN_PW}\n")
    assert r.returncode == 2 and "rien à lire" in r.stdout
    assert not (home / "argus.db").exists()


def test_gui_home_option():
    assert home_from_argv(["--home", "D:/espace"]) == "D:/espace"
    assert home_from_argv(["--home=D:/espace"]) == "D:/espace"
    assert home_from_argv([]) is None and home_from_argv(["--home"]) is None
