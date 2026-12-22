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


def test_installed_command_uses_utf8_when_redirected(tmp_path):
    """Commande installée par pip : sortie redirigée en UTF-8, même sous une page de code Windows."""
    env = {k: v for k, v in os.environ.items() if k != "PYTHONUTF8"} | {"PYTHONIOENCODING": "cp1252"}
    pw = "Clé-Été-Dakar-2026!"
    r = subprocess.run(
        [sys.executable, "-c", "from argus.cli.main import principal; principal()", "--home", str(tmp_path / "espace"),
         "init", "--admin", "admin", "--nom", "Aïssatou"],
        input=f"{pw}\n{pw}\n{KEY_PP}\n{KEY_PP}\n".encode(), capture_output=True, env=env, timeout=120,
    )  # fmt: skip
    assert r.returncode == 0, r.stdout + r.stderr
    assert "Empreinte de la clé de signature" in r.stdout.decode("utf-8")
    # Le mot de passe accentué a été lu en UTF-8 : un autre processus, en UTF-8, ouvre la session.
    assert argus_process(tmp_path / "espace", "login", "admin", input=f"{pw}\n").returncode == 0


def test_gui_home_option():
    assert home_from_argv(["--home", "D:/espace"]) == "D:/espace"
    assert home_from_argv(["--home=D:/espace"]) == "D:/espace"
    assert home_from_argv([]) is None and home_from_argv(["--home"]) is None


def test_init_rejects_short_password_before_passphrase(tmp_path):
    """La règle des 12 caractères est vérifiée dès la saisie du mot de passe, avant de demander la
    phrase de passe de la clé : l'échec est immédiat et aucun espace n'est créé."""
    home = tmp_path / "espace"
    r = argus_process(home, "init", "--admin", "admin", "--nom", "Administrateur", input="court1\ncourt1\n")
    assert r.returncode == 2 and "au moins 12 caractères" in r.stdout
    assert not (home / "argus.db").exists()


def test_uninitialised_space_prints_the_full_init_command(tmp_path):
    """Un espace non initialisé renvoie la commande complète à recopier (--admin, --nom, --home)."""
    r = argus_process(tmp_path / "vide", "case", "list", input="")
    assert r.returncode == 6
    out = r.stdout
    assert "non initialisé" in out and "--admin" in out and "--nom" in out and "--home" in out


def test_audit_verify_warns_when_no_seal(tmp_path):
    """Sans aucun sceau, « audit verify » reste vert mais prévient et propose de sceller."""
    home = tmp_path / "espace"
    created = argus_process(
        home, "init", "--admin", "admin", "--nom", "Administrateur",
        input=f"{ADMIN_PW}\n{ADMIN_PW}\n{KEY_PP}\n{KEY_PP}\n",
    )  # fmt: skip
    assert created.returncode == 0, created.stdout + created.stderr
    assert argus_process(home, "login", "admin", input=f"{ADMIN_PW}\n").returncode == 0
    r = argus_process(home, "audit", "verify", input="")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "Aucun sceau" in r.stdout and "Scellez" in r.stdout
