"""Contrôle du paquet Python (wheel et archive source) avant une publication sur PyPI.

    python scripts/verifier_paquet.py dist                        # contenu et métadonnées
    python scripts/verifier_paquet.py dist --publication 0.1.0    # exige en plus version, licence et verrou retiré

Le contenu publié sur PyPI est public et définitif : ce contrôle refuse tout fichier inattendu.
Bibliothèque standard seulement.
"""

from __future__ import annotations

import argparse
import re
import sys
import tarfile
import zipfile
from email.parser import BytesParser
from pathlib import Path

VERROU = "Private :: Do Not Upload"
EXTENSIONS = (".py", ".mako")
COMMANDES = {"argus-df", "argus-df-gui"}  # jamais `argus` : conflit avec argus-server (Debian, Kali)
SECRETS = re.compile(rb"BEGIN [A-Z ]*PRIVATE KEY|AKIA[0-9A-Z]{16}|pypi-[A-Za-z0-9_-]{30,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_")


def attendu_wheel(nom: str) -> bool:
    if nom.startswith("argus/"):
        return nom.endswith(EXTENSIONS)
    return bool(re.fullmatch(r"argus_df-[^/]+\.dist-info/(METADATA|WHEEL|RECORD|entry_points\.txt|licenses/(LICENSE|NOTICE))", nom))


def attendu_source(nom: str) -> bool:
    nom = nom.split("/", 1)[1]
    if nom.startswith("src/argus/"):
        return nom.endswith(EXTENSIONS)
    return nom in {"PKG-INFO", "pyproject.toml", "packaging/pypi.md", ".gitignore", "LICENSE", "NOTICE"}


def lire(dist: Path) -> tuple[dict[str, bytes], dict[str, bytes]]:
    wheels, sources = sorted(dist.glob("*.whl")), sorted(dist.glob("*.tar.gz"))
    if len(wheels) != 1 or len(sources) != 1:
        sys.exit(f"Il faut une wheel et une archive source dans {dist}, trouvé : {len(wheels)} et {len(sources)}.")
    with zipfile.ZipFile(wheels[0]) as z:
        w = {n: z.read(n) for n in z.namelist() if not n.endswith("/")}
    with tarfile.open(sources[0]) as t:
        s = {m.name: t.extractfile(m).read() if m.isfile() else b"" for m in t.getmembers() if not m.isdir()}
    return w, s


def defauts(w: dict[str, bytes], s: dict[str, bytes], publication: str | None) -> list[str]:
    d = [f"wheel, fichier inattendu : {n}" for n in w if not attendu_wheel(n)]
    d += [f"archive source, fichier inattendu : {n}" for n in s if not attendu_source(n)]
    d += [f"secret probable dans {n}" for n, c in [*w.items(), *s.items()] if SECRETS.search(c)]
    # La wheel et l'archive source doivent porter le même code, migrations comprises.
    code_w = {n: c for n, c in w.items() if n.startswith("argus/")}
    code_s = {n.split("/src/", 1)[1]: c for n, c in s.items() if "/src/argus/" in n}
    if code_w != code_s:
        d.append("la wheel et l'archive source n'ont pas le même code")
    if not any(n.startswith("argus/migrations/versions/") for n in code_w):
        d.append("migrations de la base absentes")
    meta = next((c for n, c in w.items() if n.endswith(".dist-info/METADATA")), None)
    if meta is None:
        return [*d, "métadonnées absentes de la wheel"]
    m = BytesParser().parsebytes(meta)
    version = re.search(rb'__version__ = "([^"]+)"', w.get("argus/__init__.py", b""))
    if not version or version[1].decode() != m["Version"]:
        d.append(f"version différente entre pyproject.toml ({m['Version']}) et argus.__version__")
    entrees = next((c for n, c in w.items() if n.endswith(".dist-info/entry_points.txt")), b"").decode()
    if (commandes := set(re.findall(r"^([\w.-]+)\s*=", entrees, re.M))) != COMMANDES:
        d.append(f"commandes installées inattendues : {', '.join(sorted(commandes)) or 'aucune'}")
    if publication is not None:
        if m["Version"] != publication:
            d.append(f"version demandée {publication}, version construite {m['Version']}")
        if VERROU in m.get_all("Classifier", []):
            d.append(f"verrou « {VERROU} » encore présent : publication non décidée")
        if not m["License-Expression"] or not any("/licenses/LICENSE" in n for n in w):
            d.append("licence absente (champ license de pyproject.toml et fichier LICENSE)")
    return d


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    p = argparse.ArgumentParser()
    p.add_argument("dist", type=Path)
    p.add_argument("--publication", metavar="VERSION")
    a = p.parse_args()
    w, s = lire(a.dist)
    d = defauts(w, s, a.publication)
    for x in d:
        print(f"[ÉCHEC] {x}")
    print(f"{len(w)} fichiers dans la wheel, {len(s)} dans l'archive source. " + ("Paquet refusé." if d else "Paquet conforme."))
    return 1 if d else 0


if __name__ == "__main__":
    sys.exit(main())
