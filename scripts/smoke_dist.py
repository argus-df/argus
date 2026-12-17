"""Essai de l'exécutable produit par PyInstaller, hors de l'environnement Python du projet.

    python scripts/smoke_dist.py dist/argus-df tests/data/disks/disk-mbr.E01

Joue avec `argus-df` le parcours complet d'un dossier sur une image E01 (initialisation, comptes,
enregistrement, analyse, récupération, chronologie, rapport signé, vérification, journal), puis
lance `argus-df-gui` sans écran et vérifie que la fenêtre de connexion tient. Chaque étape touche
une bibliothèque embarquée : libewf, TSK, Pillow, Argon2, cryptography, Alembic, tzdata, les
polices de reportlab, Qt.
"""

from __future__ import annotations

import csv
import io
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ADMIN_PW = "Admin-Essai-2026!"
USER_PW = "Agent-Essai-2026!"
KEY_PP = "Cle-Essai-Signature-2026"
CASE = "CASE-2026-901"


def main(dist: Path, image: Path) -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    suffix = ".exe" if os.name == "nt" else ""
    cli, gui = dist / f"argus-df{suffix}", dist / f"argus-df-gui{suffix}"
    for exe in (cli, gui):
        if not exe.is_file():
            sys.exit(f"Exécutable absent : {exe}")
    work = Path(tempfile.mkdtemp(prefix="argus-essai-"))
    home, out = work / "espace", work / "sorties"
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PYTHON", "VIRTUAL_ENV", "ARGUS_"))}

    def argus(*args: str, input: str = "", code: int = 0) -> str:
        r = subprocess.run(
            [str(cli), "--home", str(home), *args], input=input.encode(), capture_output=True,
            env=env, cwd=work, timeout=600,
        )  # fmt: skip
        text = r.stdout.decode("utf-8") + r.stderr.decode("utf-8")
        status = "ok" if r.returncode == code else "ÉCHEC"
        print(f"[{status}] argus-df {' '.join(args)} -> {r.returncode}")
        if r.returncode != code:
            print(text)
            sys.exit(1)
        return text

    version = argus("--version")
    argus("init", "--admin", "admin", "--nom", "Administrateur", input=f"{ADMIN_PW}\n{ADMIN_PW}\n{KEY_PP}\n{KEY_PP}\n")
    argus("login", "admin", input=f"{ADMIN_PW}\n")
    for name, level in (("ope", "1"), ("tech", "2"), ("expert", "3")):
        argus("user", "add", name, "--nom", f"Agent {name}", "--niveau", level, input=f"{USER_PW}\n{USER_PW}\n")
    argus("case", "create", CASE, "--titre", "Essai de l'exécutable", "--reference", "Essai")
    for name in ("ope", "tech", "expert"):
        argus("case", "assign", CASE, name)
    argus("logout")

    argus("login", "ope", input=f"{USER_PW}\n")
    argus("evidence", "add", CASE, str(image), "--scelle", "S-1")
    argus("evidence", "verify", CASE, "E-01")
    argus("logout")

    argus("login", "tech", input=f"{USER_PW}\n")
    argus("evidence", "analyze", CASE, "E-01")
    parts = json.loads(argus("evidence", "partitions", CASE, "E-01", "--json"))
    files = json.loads(argus("evidence", "files", CASE, "E-01", "--json"))
    argus("evidence", "recover", CASE, "E-01")
    argus("timeline", "build", CASE, "--tz", "Africa/Dakar")
    argus("timeline", "export", CASE, "--vers", str(out / "chronologie.csv"))
    rows = list(csv.DictReader(io.StringIO((out / "chronologie.csv").read_bytes().decode("utf-8-sig"))))
    argus("logout")

    argus("login", "expert", input=f"{USER_PW}\n")
    argus("report", "generate", CASE, "--vers", str(out), input=f"{KEY_PP}\n")
    argus("logout")

    argus("login", "ope", input=f"{USER_PW}\n")
    check = json.loads(argus("report", "verify", str(out / f"{CASE}-R001.pdf"), "--json"))
    argus("audit", "verify")
    argus("logout")

    problems = []
    if len(parts) < 2:
        problems.append(f"{len(parts)} partition(s) seulement")
    if not files:
        problems.append("aucun fichier indexé")
    if not rows:
        problems.append("chronologie vide")
    if not (check["ok"] and len(check["controles"]) == 6):
        problems.append(f"rapport non conforme : {check}")

    # Interface : la fenêtre de connexion doit tenir (Qt et ses greffons chargés, modules présents).
    gui_env = dict(env, QT_QPA_PLATFORM="offscreen")
    proc = subprocess.Popen([str(gui), "--home", str(home)], env=gui_env, cwd=work, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    time.sleep(10)
    alive = proc.poll() is None
    if alive:
        proc.kill()
    output = proc.communicate()[0].decode("utf-8", "replace")
    print(f"[{'ok' if alive else 'ÉCHEC'}] argus-df-gui démarrée sans écran")
    if not alive:
        problems.append(f"argus-df-gui s'est arrêtée (code {proc.returncode}) : {output}")

    print(f"\n{version.strip()} : {len(parts)} partitions, {len(files)} entrées, {len(rows)} événements, rapport {check['rapport']}")
    if problems:
        print("ÉCHEC :", *problems, sep="\n  ")
        return 1
    print("Exécutable conforme.")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    sys.exit(main(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()))
