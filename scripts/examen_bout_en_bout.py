"""Examen de bout en bout, par la CLI : critère de passage de l'étape 3 de la formation.

    uv run python scripts/examen_bout_en_bout.py <dossier> [--par-scenario N]

<dossier> contient un sous-dossier par variante (à n'importe quelle profondeur), tel que
l'écrivent make_scenario.py (variante, contenus, image, paquet --examen) et corrige_scenario.py :
paquet/, cle-de-correction.txt, corrige/reponses.json, corrige/rapport/.

Deux espaces ARGUS neufs : le poste du candidat (compte L1) et celui de l'examinateur. Pour
chaque variante, le candidat ouvre la session, consulte son état, scelle son rendu (les
constatations du corrigé de référence, le rapport signé et le journal) ; l'examinateur vérifie
le rendu avec les codes et heures de réception du surveillant, puis le corrige avec la clé.
Chaque variante doit obtenir tous les points notés automatiquement, sans faute éliminatoire.

Sur la première variante de chaque scénario, les fraudes et accidents qui doivent être
détectés : session ouverte deux fois, constatations modifiées après le scellement, journal
retouché, fichier ajouté, rendu modifié puis signé de nouveau avec la clé du candidat (seul le
code de fin le trahit), rendu présenté pour le sujet d'un autre candidat, heure de fin qui ne
correspond pas à la réception du code, nom de fichier scellé qui sort du rendu, correction d'un
rendu non conforme, mauvaise clé.

Le correcteur remplit ensuite la feuille de notes de chaque rendu (examen grille), et le bilan de
la promotion (examen promotion) doit compter toutes les variantes admises.

Si les vérités terrain sont présentes (verite-terrain.json, sous Linux seulement), le script
mesure aussi la diversité des variantes : pour chaque question notée automatiquement, combien
de réponses attendues distinctes ; aucune paire de variantes ne doit avoir toutes les mêmes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

PW, KEY_PP = "examen-mdp-cand-1", "examen-cle-cand-1"
PW_EX, KEY_EX = "examen-mdp-exam-1", "examen-cle-exam-1"
MAUVAISE_CLE = "ARGUS-CLE-" + "-".join(["AAAA"] * 13)
CODE = re.compile(r"Code de (début|fin)[^:]*: ([0-9A-F]{4}(?:-[0-9A-F]{4}){4})")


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


def maintenant() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def code_dans(sortie: str, nom: str) -> str:
    for m in CODE.finditer(sortie):
        if m.group(1) == nom:
            return m.group(2)
    raise SystemExit(f"Code de {nom} absent de la sortie :\n{sortie}")


def espace(home: Path, admin_pw: str, key_pp: str, candidat: bool) -> None:
    must(argus(home, "init", "--admin", "admin", "--nom", "Admin", stdin=f"{admin_pw}\n{admin_pw}\n{key_pp}\n{key_pp}\n"), "init")
    must(argus(home, "login", "admin", stdin=f"{admin_pw}\n"), "login admin")
    if candidat:
        must(argus(home, "user", "add", "candidat", "--nom", "Candidat", "--niveau", "1", stdin=f"{PW}\n{PW}\n"), "user add")
        must(argus(home, "login", "candidat", stdin=f"{PW}\n"), "login candidat")


def copie(rendu: Path, tmp: Path, nom: str) -> Path:
    dest = tmp / nom
    shutil.copytree(rendu, dest)
    return dest


def resigner(rendu: Path, home: Path, ajouts: dict[str, str] | None = None) -> None:
    """Fraude du candidat qui garde sa clé : il change une constatation, recalcule les empreintes
    et signe de nouveau. Tout est cohérent, sauf le code de fin déjà transmis."""
    from argus.config import resolve_paths
    from argus.core import security
    from argus.formation import paquet
    from argus.services import exam

    f = rendu / exam.CONSTATATIONS
    data = json.loads(f.read_text(encoding="utf-8"))
    q = sorted(data["reponses"])[0]
    data["reponses"][q] = "0" * 64 if isinstance(data["reponses"][q], str) else data["reponses"][q]
    f.write_text(json.dumps(data, indent=1, ensure_ascii=False), encoding="utf-8")
    m = json.loads((rendu / exam.RENDU).read_text(encoding="utf-8"))
    m["fichiers"][exam.CONSTATATIONS] = paquet.sha256_fichier(f)
    m["fichiers"].update(ajouts or {})
    raw = (json.dumps(m, indent=1, ensure_ascii=False) + "\n").encode("utf-8")
    (rendu / exam.RENDU).write_bytes(raw)
    h = hashlib.sha256(raw).hexdigest()
    key = security.load_private_key(resolve_paths(home).private_key, KEY_PP)
    sceau = json.loads((rendu / exam.SCEAU).read_text(encoding="utf-8"))
    sceau.update(rendu_sha256=h, signature=key.sign(exam.sceller_message(h)).hex())
    (rendu / exam.SCEAU).write_text(json.dumps(sceau, indent=1), encoding="utf-8")


def attendre_refus(r: subprocess.CompletedProcess, code: int, motif: str, quoi: str, problems: list[str]) -> None:
    if r.returncode != code or motif not in r.stdout:
        problems.append(f"{quoi} : non détecté (code {r.returncode}, motif « {motif} » attendu)\n{r.stdout[-1500:]}")
    else:
        print(f"     détecté : {quoi}")


def examen(
    v: Path, cand: Path, exam_home: Path, tmp: Path, fraudes: bool, autre_paquet: Path | None, corrections: Path
) -> list[str]:
    problems: list[str] = []
    paquet = v / "paquet"
    sujet = json.loads((paquet / "exercice.json").read_text(encoding="utf-8"))
    nom = f"{sujet['scenario']['id']} {sujet['scenario'].get('variante')} ({sujet['examen']['candidat']})"
    print(f"== {nom}")
    tmp = tmp / sujet["examen"]["candidat"]
    tmp.mkdir()

    out = must(argus(cand, "examen", "commencer", str(paquet)), "examen commencer")
    code_debut, recu_debut = code_dans(out, "début"), maintenant()
    etat = json.loads(must(argus(cand, "examen", "etat", str(paquet), "--json"), "examen etat"))
    if not 0 < etat["restant_min"] <= sujet["examen"]["duree_min"]:
        problems.append(f"{nom} : temps restant incohérent ({etat['restant_min']} min)")
    if fraudes:
        attendre_refus(argus(cand, "examen", "commencer", str(paquet)), 2, "déjà été ouverte", "session ouverte deux fois", problems)

    rendu = tmp / f"rendu-{sujet['examen']['candidat']}"
    pieces = [x for p in sorted((v / "corrige" / "rapport").glob("*")) for x in ("--rapport", str(p))]
    out = must(argus(cand, "examen", "terminer", str(paquet), str(v / "corrige" / "reponses.json"), "--vers", str(rendu),
                     *pieces, stdin=f"{KEY_PP}\n"), "examen terminer")  # fmt: skip
    code_fin, recu_fin = code_dans(out, "fin"), maintenant()
    print(f"   session : code de début {code_debut}, code de fin {code_fin}")
    if fraudes:
        attendre_refus(argus(cand, "examen", "terminer", str(paquet), str(v / "corrige" / "reponses.json"), "--vers",
                             str(tmp / "rendu-bis"), stdin=f"{KEY_PP}\n"), 2, "déjà terminée", "session terminée deux fois",
                       problems)  # fmt: skip

    temoins = ["--code-debut", code_debut, "--code-fin", code_fin, "--recu-debut", recu_debut, "--recu-fin", recu_fin]
    r = argus(exam_home, "examen", "verifier", str(rendu), str(paquet), *temoins)
    if r.returncode != 0:
        problems.append(f"{nom} : rendu authentique refusé (code {r.returncode})\n{r.stdout}")
    key = (v / "cle-de-correction.txt").read_text(encoding="utf-8").strip()
    correction = tmp / f"correction-{sujet['examen']['candidat']}.json"
    must(argus(exam_home, "examen", "corriger", str(rendu), str(paquet), *temoins, "--vers", str(correction),
               stdin=key + "\n"), "examen corriger")  # fmt: skip
    doc = json.loads(correction.read_text(encoding="utf-8"))
    manquees = [q["question"] for q in doc["questions"] if q["statut"] not in ("juste", "a_corriger")]
    auto = sum(q["points"] for q in doc["questions"] if q["obtenus"] is not None)
    if manquees or doc["eliminatoires"] or doc["verdict"] != "en_attente_correction_humaine" or doc["total"]["obtenus"] != auto:
        problems.append(f"{nom} : correction inattendue ({doc['verdict']}, {manquees}, {doc['eliminatoires']})")
    print(f"   corrigé juste : {doc['total']['obtenus']:g}/{auto:g} points notés automatiquement, "
          f"rendu vérifié ({len(doc['examen']['avertissements'])} avertissement(s))")  # fmt: skip
    # Le correcteur remplit sa feuille (tous les points), puis la correction devient définitive.
    feuille = tmp / "notes.json"
    must(argus(exam_home, "examen", "grille", str(rendu), str(paquet), "--vers", str(feuille)), "examen grille")
    notes = json.loads(feuille.read_text(encoding="utf-8"))
    for q in notes["questions"].values():
        for c in q["criteres"].values():
            c["points"] = 1
    feuille.write_text(json.dumps(notes, ensure_ascii=False), encoding="utf-8")
    finale = corrections / correction.name
    must(argus(exam_home, "examen", "corriger", str(rendu), str(paquet), *temoins, "--notes", str(feuille), "--vers", str(finale),
               stdin=key + "\n"), "examen corriger avec la feuille de notes")  # fmt: skip
    doc = json.loads(finale.read_text(encoding="utf-8"))
    if doc["verdict"] != "reussite" or doc["total"]["obtenus"] != doc["total"]["points"]:
        problems.append(f"{nom} : correction définitive inattendue ({doc['verdict']}, {doc['total']})")
    if not fraudes:
        return problems

    def verifier(d: Path, *extra: str, avec: list[str] = temoins, paq: Path = paquet) -> subprocess.CompletedProcess:
        return argus(exam_home, "examen", "verifier", str(d), str(paq), *avec, *extra)

    d = copie(rendu, tmp, "f-constatations")
    f = d / "constatations.json"
    f.write_bytes(f.read_bytes().replace(b'"reponses"', b'"reponses" ', 1))
    attendre_refus(verifier(d), 5, "constatations.json modifié après le scellement", "constatations modifiées", problems)
    attendre_refus(argus(exam_home, "examen", "corriger", str(d), str(paquet), *temoins, stdin=key + "\n"), 5,
                   "ne sera pas corrigé", "correction d'un rendu modifié", problems)  # fmt: skip

    d = copie(rendu, tmp, "f-journal")
    j = json.loads((d / "journal.json").read_text(encoding="utf-8"))
    j["entrees"][-1]["detail"] += " (retouché)"
    (d / "journal.json").write_text(json.dumps(j, indent=1, ensure_ascii=False), encoding="utf-8")
    attendre_refus(verifier(d), 5, "Journal exporté altéré", "journal retouché", problems)

    d = copie(rendu, tmp, "f-ajout")
    (d / "rapport" / "annexe.txt").write_text("ajoutée après coup\n", encoding="utf-8")
    attendre_refus(verifier(d), 5, "ajouté au rendu après le scellement", "fichier ajouté au rendu", problems)

    d = copie(rendu, tmp, "f-resigne")
    resigner(d, cand)
    r = verifier(d, avec=[])
    if r.returncode != 0:
        problems.append(f"{nom} : rendu re-signé refusé sans les codes, la fraude devrait passer ce contrôle-là\n{r.stdout}")
    attendre_refus(verifier(d), 5, "Code de fin différent", "rendu modifié et re-signé par le candidat", problems)

    d = copie(rendu, tmp, "f-nom")
    resigner(d, cand, {"../../ailleurs.txt": "0" * 64})
    attendre_refus(verifier(d, avec=[]), 5, "Nom de fichier scellé refusé", "fichier scellé désigné hors du rendu", problems)

    if autre_paquet is not None:
        attendre_refus(verifier(rendu, paq=autre_paquet), 5, "ne porte pas sur ce sujet", "rendu présenté pour un autre sujet", problems)
    tard = (datetime.strptime(recu_fin, "%Y-%m-%dT%H:%M:%SZ") + timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    attendre_refus(verifier(rendu, avec=temoins[:-1] + [tard]), 5, "écart de", "heure de fin contredite par la réception du code",
                   problems)  # fmt: skip
    attendre_refus(argus(exam_home, "examen", "corriger", str(rendu), str(paquet), stdin=MAUVAISE_CLE + "\n"), 2,
                   "Clé de correction refusée", "mauvaise clé de correction", problems)  # fmt: skip
    return problems


def diversite(variantes: list[Path]) -> list[str]:
    """Réponses attendues distinctes par question, d'après les vérités terrain."""
    par_scenario: dict[str, list[dict]] = defaultdict(list)
    for v in variantes:
        f = v / "verite-terrain.json"
        if f.is_file():
            par_scenario[json.loads(f.read_text(encoding="utf-8"))["scenario"]].append(
                json.loads(f.read_text(encoding="utf-8"))["reponses"])
    problems = []
    for sid, reps in sorted(par_scenario.items()):
        cles = [{q: json.dumps(r["attendu"], sort_keys=True) for q, r in rep.items()} for rep in reps]
        distinctes = {q: len({c[q] for c in cles}) for q in sorted(cles[0], key=lambda x: int(x[1:]))}
        detail = ", ".join(f"{q} {n}" for q, n in distinctes.items())
        print(f"   {sid} : {len(reps)} variantes ; réponses attendues distinctes par question : {detail}")
        varient = sum(n > 1 for n in distinctes.values())
        print(f"   {varient} question(s) notées automatiquement sur {len(distinctes)} changent de réponse d'une variante à l'autre")
        vues = set()
        for c in cles:
            k = json.dumps(c, sort_keys=True)
            if k in vues:
                problems.append(f"{sid} : deux variantes ont exactement les mêmes réponses attendues")
            vues.add(k)
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("dossier", type=Path)
    parser.add_argument("--par-scenario", type=int, default=0, help="limiter à N variantes par scénario (0 : toutes)")
    args = parser.parse_args()
    variantes = sorted(m.parent.parent for m in args.dossier.rglob("paquet/exercice.json")
                       if "examen" in json.loads(m.read_text(encoding="utf-8")))  # fmt: skip
    if not variantes:
        raise SystemExit(f"Aucun sujet d'examen dans {args.dossier}")
    groupes: dict[str, list[Path]] = defaultdict(list)
    for v in variantes:
        groupes[json.loads((v / "paquet" / "exercice.json").read_text(encoding="utf-8"))["scenario"]["id"]].append(v)
    if args.par_scenario:
        groupes = {k: g[: args.par_scenario] for k, g in groupes.items()}

    problems, n = [], 0
    with tempfile.TemporaryDirectory(prefix="examen-") as tmp:
        tmp = Path(tmp)
        cand, exam_home = tmp / "poste-candidat", tmp / "poste-examinateur"
        corrections = tmp / "corrections"
        corrections.mkdir()
        espace(cand, PW, KEY_PP, candidat=True)
        espace(exam_home, PW_EX, KEY_EX, candidat=False)
        for sid, groupe in sorted(groupes.items()):
            for i, v in enumerate(groupe):
                autre = groupe[1] / "paquet" if i == 0 and len(groupe) > 1 else None
                problems += examen(v, cand, exam_home, tmp, fraudes=(i == 0), autre_paquet=autre, corrections=corrections)
                n += 1
        print("== Bilan de la promotion")
        bilan = json.loads(must(argus(exam_home, "examen", "promotion", str(corrections), "--json"), "examen promotion"))
        for s in bilan["scenarios"]:
            print(f"   {s['scenario']} : {s['candidats']} candidat(s), verdicts {s['verdicts']}, admis par seuil {s['seuils']}")
            if s["verdicts"] != {"reussite": len(groupes[s["scenario"]])} or set(s["seuils"].values()) != {s["candidats"]}:
                problems.append(f"{s['scenario']} : bilan de promotion inattendu")
        if {s["scenario"] for s in bilan["scenarios"]} != set(groupes):
            problems.append("bilan de promotion : scénarios manquants")
        for home, qui in ((cand, "candidat"), (exam_home, "examinateur")):
            r = argus(home, "audit", "verify")
            if r.returncode != 0:
                problems.append(f"journal d'audit du poste {qui} non intègre\n{r.stdout}")
    print("== Diversité des variantes")
    problems += diversite([v for g in groupes.values() for v in g])
    for p in problems:
        print(f"[!!] {p}")
    print(f"Examen conforme : {n} variante(s) corrigée(s) juste, fraudes détectées." if not problems else "EXAMEN NON CONFORME")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
