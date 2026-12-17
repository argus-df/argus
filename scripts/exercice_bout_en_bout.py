"""Mode exercice de bout en bout, par la CLI : critère de passage de l'étape 2 de la formation.

    uv run python scripts/exercice_bout_en_bout.py <dossier> --produire   # Linux, après make_scenario.py
    uv run python scripts/exercice_bout_en_bout.py <dossier> --comparer   # Windows, Ubuntu, Kali

<dossier> contient un sous-dossier par scénario, tel que l'écrivent make_scenario.py et
corrige_scenario.py : paquet/, cle-de-correction.txt, corrige/reponses.json.

Pour chaque scénario, dans un espace ARGUS neuf, comme un candidat puis un formateur :
créer l'espace et un compte L1, ouvrir le paquet, déposer les réponses du corrigé de référence,
les faire corriger avec la clé. La correction doit donner tous les points notés
automatiquement, sans faute éliminatoire. Puis deux contrôles qui doivent échouer : une
mauvaise clé, et une soumission modifiée après son dépôt. Le journal doit rester intègre.

--produire écrit le document de correction dans <scénario>/correction-attendue.json ;
--comparer exige qu'il soit identique, octet pour octet, à celui produit ailleurs : même
résultat sur chaque système (EF-75).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

PW, KEY_PP = "exercice-mdp-1", "exercice-cle-1"
MAUVAISE_CLE = "ARGUS-CLE-" + "-".join(["AAAA"] * 13)


def argus(home: Path, *args: str, stdin: str = "") -> subprocess.CompletedProcess:
    env = dict(os.environ, PYTHONIOENCODING="utf-8", COLUMNS="200")
    return subprocess.run(
        [sys.executable, "-c", "from argus.cli.main import app; app()", "--home", str(home), *args],
        input=stdin, capture_output=True, text=True, encoding="utf-8", env=env, timeout=600,
    )  # fmt: skip


def must(r: subprocess.CompletedProcess, what: str) -> str:
    if r.returncode != 0:
        raise SystemExit(f"ÉCHEC {what} (code {r.returncode}) :\n{r.stdout}\n{r.stderr}")
    return r.stdout


def exercice(sdir: Path, mode: str) -> list[str]:
    sid = sdir.name
    problems = []
    with tempfile.TemporaryDirectory(prefix="exercice-") as tmp:
        home, tmp = Path(tmp) / "espace", Path(tmp)
        must(argus(home, "init", "--admin", "admin", "--nom", "Formateur", stdin=f"{PW}\n{PW}\n{KEY_PP}\n{KEY_PP}\n"), "init")
        must(argus(home, "login", "admin", stdin=f"{PW}\n"), "login admin")
        must(argus(home, "user", "add", "candidat", "--nom", "Candidat", "--niveau", "1", stdin=f"{PW}\n{PW}\n"), "user add")
        must(argus(home, "login", "candidat", stdin=f"{PW}\n"), "login candidat")
        paquet = sdir / "paquet"
        must(argus(home, "exercice", "ouvrir", str(paquet), "--modele", str(tmp / "modele.json")), "exercice ouvrir")
        out = must(argus(home, "exercice", "soumettre", str(paquet), str(sdir / "corrige" / "reponses.json")), "soumettre")
        print(f"   {out.strip().splitlines()[0]}")
        key = (sdir / "cle-de-correction.txt").read_text(encoding="utf-8").strip()
        correction = tmp / "correction.json"
        must(argus(home, "exercice", "corriger", str(paquet), "--vers", str(correction), stdin=key + "\n"), "corriger")
        doc = json.loads(correction.read_text(encoding="utf-8"))
        manquees = [q["question"] for q in doc["questions"] if q["statut"] not in ("juste", "a_corriger")]
        if manquees or doc["eliminatoires"] or doc["verdict"] != "en_attente_correction_humaine":
            problems.append(f"{sid} : correction inattendue ({doc['verdict']}, {manquees}, {doc['eliminatoires']})")
        auto = sum(q["points"] for q in doc["questions"] if q["obtenus"] is not None)
        print(f"   corrigé : {doc['total']['obtenus']:g}/{auto:g} points notés automatiquement, verdict {doc['verdict']}")

        attendu = sdir / "correction-attendue.json"
        if mode == "produire":
            attendu.write_bytes(correction.read_bytes())
        elif not attendu.is_file():
            problems.append(f"{sid} : {attendu.name} absent")
        elif attendu.read_bytes() != correction.read_bytes():
            problems.append(f"{sid} : correction différente de celle produite sous Linux")
        else:
            print("   correction identique, octet pour octet, à celle produite sous Linux")

        r = argus(home, "exercice", "corriger", str(paquet), stdin=MAUVAISE_CLE + "\n")
        if r.returncode != 2 or "Clé de correction refusée" not in r.stdout:
            problems.append(f"{sid} : une mauvaise clé n'est pas refusée (code {r.returncode})")
        stored = home / "exercices" / sid / "candidat" / "soumission-001.json"
        stored.write_bytes(stored.read_bytes().replace(b'"reponses"', b'"reponses" ', 1))
        r = argus(home, "exercice", "corriger", str(paquet), stdin=key + "\n")
        if r.returncode != 5 or "modifiée depuis son dépôt" not in r.stdout:
            problems.append(f"{sid} : une soumission modifiée n'est pas refusée (code {r.returncode})")
        else:
            print("   mauvaise clé et soumission modifiée : refusées")
        r = argus(home, "audit", "verify")
        if r.returncode != 0:
            problems.append(f"{sid} : journal d'audit non intègre\n{r.stdout}")
    return problems


def main() -> int:
    if len(sys.argv) != 3 or sys.argv[2] not in ("--produire", "--comparer"):
        raise SystemExit(__doc__)
    base, mode = Path(sys.argv[1]), sys.argv[2].lstrip("-")
    dirs = sorted(d for d in base.iterdir() if (d / "paquet" / "exercice.json").is_file())
    if not dirs:
        raise SystemExit(f"Aucun paquet d'exercice dans {base}")
    problems = []
    for d in dirs:
        print(f"== {d.name}")
        problems += exercice(d, mode)
    for p in problems:
        print(f"[!!] {p}")
    print("Mode exercice conforme sur ce système." if not problems else "MODE EXERCICE NON CONFORME")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
