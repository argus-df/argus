"""Corrigé de référence d'un scénario de formation : le résoudre avec ARGUS DF, puis le noter.

    uv run python scripts/corrige_scenario.py formation/scenarios/<id> <dossier produit par make_scenario.py>

Le script fait ce qu'un candidat ferait, par les services d'ARGUS DF (ceux de la CLI) :
enregistrer l'image remise, la vérifier, l'analyser, lancer la récupération, construire la
chronologie, puis répondre à chaque question à partir de ce qu'ARGUS DF affiche. Il ne lit
jamais la vérité terrain pour répondre ; il ne s'en sert qu'à la fin, pour noter sa copie
avec argus.formation.notation, comme le serait celle d'un candidat.

Il produit aussi le rapport signé du dossier et le vérifie (bloc C5 : la chaîne fonctionne ;
le contenu du rapport reste noté par un correcteur).

Écrit dans le dossier : corrige/reponses.json, corrige/bilan.json, corrige/rapport/.
Échoue (code 1) si une question notée automatiquement n'obtient pas tous ses points, ou si
l'image remise a changé : le scénario ne serait pas faisable avec l'outil tel qu'il est.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import shutil
import sys
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from argus.formation import notation  # noqa: E402

PW, KEY_PP = "corrige-formation-mdp-1", "corrige-formation-cle-1"


def iso(ns: int) -> str:
    return datetime.fromtimestamp(ns / 1e9, timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


class Copie:
    """État d'ARGUS DF après les opérations d'un candidat, et réponses tirées de ce qu'il affiche."""

    def __init__(self, scenario: dict, remise: Path, work: Path):
        from argus.config import resolve_paths
        from argus.core import db as dbmod
        from argus.services import accounts, analysis, cases, evidence, recovery, setup, timeline

        self.s, self.case, self.label = scenario, scenario["dossier"]["numero"], "E-01"
        self.paths = resolve_paths(work / "espace")
        setup.initialize(self.paths, "admin", "Administrateur", PW, KEY_PP)
        self.db = db = dbmod.open_db(self.paths.db)
        admin = accounts.actor_from_token(db, accounts.login(db, "admin", PW))
        accounts.create_user(db, admin, "candidat", "Candidat", 3, PW)
        cases.create_case(db, admin, self.case, scenario["dossier"]["intitule"], "Formation", "Exercice")
        cases.assign(db, admin, self.case, "candidat")
        self.actor = accounts.actor_from_token(db, accounts.login(db, "candidat", PW))
        first = sorted(remise.iterdir())[0]  # .raw, ou le premier segment .E01
        self.ev = evidence.add_evidence(db, self.actor, self.case, first, scenario["dossier"]["scelle"])
        self.verified = evidence.verify_evidence(db, self.actor, self.case, self.label)
        analysis.analyze(db, self.actor, self.case, self.label)
        recovery.recover(db, self.actor, self.case, self.label)
        tz = scenario["dossier"].get("fuseau_source", "UTC")
        timeline.build(db, self.actor, self.case, display_tz="UTC", source_tz=tz)
        _, parts = analysis.partitions(db, self.actor, self.case, self.label)
        self.parts = sorted((p for p in parts if p.fs_type), key=lambda p: p.start)
        self.files = analysis.files(db, self.actor, self.case, self.label)
        self.deleted = recovery.deleted(db, self.actor, self.case, self.label)
        self.carved = recovery.carved(db, self.actor, self.case, self.label)
        self.recycle = recovery.recycle_bin(db, self.actor, self.case, self.label)
        self.work = work

    def close(self) -> None:
        self.db.close()
        self.db.get_bind().dispose()

    # --- lecture ---------------------------------------------------------------------------------

    def record(self, path: str, stream: str | None = None):
        hits = [f for f in self.files if f.path == path and f.stream == stream and not f.deleted]
        if len(hits) != 1:
            raise LookupError(f"{path} ({stream}) : {len(hits)} entrée(s) dans ARGUS DF")
        return hits[0]

    def content(self, rec) -> bytes:
        from argus.services import analysis

        out, off = b"", 0
        while off < rec.size:
            page = analysis.read_content(self.db, self.actor, self.case, self.label, rec.id, off, analysis.PAGE_MAX)
            out += page.data
            off += len(page.data)
            if not page.data:
                break
        return out

    def carved_bytes(self, view) -> bytes:
        from argus.services import recovery

        dest = Path(tempfile.mkdtemp(dir=self.work))
        ext = recovery.extract_carved(self.db, self.actor, self.case, self.label, view.item.id, dest)
        return ext.path.read_bytes()

    def deleted_files(self, prefix: str = "") -> list:
        return [v for v in self.deleted if v.file.type_letters.endswith("/r") and v.file.stream is None
                and v.file.path.startswith(prefix)]  # fmt: skip

    # --- réponses --------------------------------------------------------------------------------

    def answer(self, q: dict):
        cle = q["cle"]
        nom = cle["nom"]
        if nom in ("image_sha256", "fichier_remis_sha256"):
            assert all(r.ok for r in self.verified), "preuve non intacte à la vérification"
            return self.ev.sha256
        if nom == "e01_md5_support":
            return self.ev.ewf_md5
        if nom == "systeme":
            return self.parts[cle["partition"]].fs_type
        if nom == "debut_partition":
            return self.parts[cle["partition"]].start
        if nom == "constante":  # Q1 de s2 : le profil qui contient les documents comptables
            rec = next(f for f in self.files if "/Documents/Comptabilite/" in f.path and not f.deleted)
            return rec.path.split("/")[1]
        if nom == "extension_trompeuse":
            return {f.path: f.real_type for f in self.files if f.coherent is False and not f.deleted and f.stream is None}
        if nom == "exif":
            return json.loads(self.record(cle["chemin"]).exif or "{}").get(cle["champ"])
        if nom == "etats_supprimes":
            return {v.file.path: v.state.state for v in self.deleted_files(cle.get("prefixe", ""))}
        if nom == "sha256_intacts":
            return {v.file.path: v.state.sha256 for v in self.deleted_files() if v.state.state == "intact"}
        if nom == "etat_supprime":
            hits = [v for v in self.deleted_files() if v.file.path == cle["chemin"]]
            return hits[0].state.state if hits else "non_liste"
        if nom == "flux":
            text = self.content(self.record(cle["chemin"], cle["flux"])).decode("utf-8")
            return re.search(cle["motif"], text, re.M).group(1)
        if nom == "corbeille_chemin":
            return self.recycle[cle["index"]].entry.original_path
        if nom == "corbeille_date":
            return iso(self.recycle[cle["index"]].entry.deleted_at_ns)
        if nom == "mtime":
            return iso(self.record(cle["chemin"]).mtime_ns)
        if nom == "ordre":
            def when(ev: dict) -> int:
                if "mtime" in ev:
                    return self.record(ev["mtime"]).mtime_ns
                return self.recycle[ev["corbeille"]].entry.deleted_at_ns

            evs = cle["evenements"]
            return sorted(evs, key=lambda k: when(evs[k]))
        if nom == "entree_mft":
            return self.record(cle["chemin"]).meta_addr
        if nom in ("motif", "ligne"):
            text = self.content(self.record(cle["chemin"])).decode("utf-8")
            if nom == "motif":
                return re.search(cle["motif"], text, re.M).group(1)
            return next(line for line in text.splitlines() if cle["contient"] in line)
        if nom in ("carving_sha256", "zip_noms"):
            zips = [c for c in self.carved if c.item.kind == "zip" and c.item.state == "recupere"]
            if len(zips) != 1:
                raise LookupError(f"{len(zips)} archive(s) ZIP récupérée(s) par carving")
            if nom == "carving_sha256":
                return zips[0].item.sha256
            data = self.carved_bytes(zips[0])
            assert hashlib.sha256(data).hexdigest() == zips[0].item.sha256
            return sorted(zipfile.ZipFile(io.BytesIO(data)).namelist())
        if nom == "carving_intact":
            kind = Path(cle["chemin"]).suffix.lstrip(".").replace("jpg", "jpeg")
            meta = [v for v in self.deleted_files() if v.file.path == cle["chemin"] and v.state.state == "intact"]
            carved = [c for c in self.carved if c.item.kind == kind and c.item.state == "recupere"]
            return "oui" if meta or carved else "non"
        raise ValueError(f"clé inconnue : {nom}")

    def report(self, dest: Path) -> list[str]:
        from argus.services import report

        gen = report.generate(self.db, self.actor, self.paths, self.case, dest, KEY_PP)
        check = report.verify(self.db, self.actor, self.paths, gen.pdf_path)
        return check.problems


def main() -> int:
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    sdir, out = Path(sys.argv[1]), Path(sys.argv[2])
    scenario = json.loads((sdir / "scenario.json").read_text(encoding="utf-8"))
    verite = json.loads((out / "verite-terrain.json").read_text(encoding="utf-8"))
    remise = out / "remise"
    before = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in remise.iterdir()}
    dest = out / "corrige"
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir()

    work = Path(tempfile.mkdtemp(prefix="corrige-"))
    copie = Copie(scenario, remise, work)
    try:
        reponses, erreurs = {}, {}
        for q in scenario["questions"]:
            if q["type"] == "humain":
                continue
            try:
                reponses[q["id"]] = copie.answer(q)
            except (LookupError, AssertionError, AttributeError, StopIteration, ValueError, TypeError) as exc:
                erreurs[q["id"]] = f"{type(exc).__name__} : {exc}"
        problems = copie.report(dest / "rapport")
    finally:
        copie.close()
        shutil.rmtree(work, ignore_errors=True)

    copie_json = {"scenario": scenario["id"], "candidat": "corrigé de référence", "reponses": reponses}
    (dest / "reponses.json").write_text(json.dumps(copie_json, indent=1, ensure_ascii=False, default=str),
                                        encoding="utf-8")  # fmt: skip
    bilan = notation.noter(scenario, verite, json.loads(json.dumps(copie_json, default=str)))
    doc = bilan.as_dict() | {"erreurs_de_resolution": erreurs, "rapport_problemes": problems}
    (dest / "bilan.json").write_text(json.dumps(doc, indent=1, ensure_ascii=False), encoding="utf-8")

    print(f"== {scenario['id']} : {doc['verdict']}, {doc['total']['obtenus']}/{doc['total']['points']} points")
    for r in bilan.resultats:
        mark = {"juste": "ok", "a_corriger": "--"}.get(r.statut, "!!")
        print(f"  [{mark}] {r.question} {r.bloc} {r.statut} {r.obtenus}/{r.points} {r.detail}")
    for qid, e in erreurs.items():
        print(f"  [!!] {qid} : résolution impossible avec ARGUS DF : {e}")
    if problems:
        print(f"  [!!] rapport : {problems}")
    after = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in remise.iterdir()}
    auto_ok = all(r.statut in ("juste", "a_corriger") for r in bilan.resultats)
    ok = auto_ok and not erreurs and not problems and before == after and not bilan.eliminatoires
    if before != after:
        print("  [!!] l'image remise a changé pendant l'exercice")
    print("  Corrigé conforme : le scénario se résout entièrement avec ARGUS DF." if ok else "  CORRIGÉ NON CONFORME")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
