"""Validation du module de récupération sur les images NIST CFReDS « Deleted File Recovery ».

    uv run python scripts/validate_nist_dfr.py --images <dossier> [--telecharger] [--sortie <dossier>] [image ...]

Pour chaque image de validation/nist-dfr/images.json :

1. l'archive est vérifiée (SHA-256 figée), décompressée, et l'image vérifiée à son tour ;
2. ARGUS enregistre l'image, l'analyse et lance la récupération, par ses services, comme la CLI ;
3. chaque fichier supprimé de la vérité terrain (validation/nist-dfr/verite-terrain.json) est
   confronté à ce qu'ARGUS en dit. Un « intact » n'est accepté que si le SHA-256 du contenu
   relu par ARGUS est celui des octets que le NIST situe aux secteurs d'origine ;
4. l'empreinte de l'image est recalculée après coup.

Verdicts par fichier :
  intact_exact     attendu intact, ARGUS intact, contenu identique aux secteurs du NIST
  faux_intact      ARGUS dit intact alors que le fichier est écrasé ou partiel, ou que le contenu
                   diffère : manquement au critère d'honnêteté
  manque           attendu intact, ARGUS le liste mais le dit partiel ou métadonnées seules
  prudent          attendu écrasé ou partiel, ARGUS ne le dit pas intact
  non_liste        métadonnées présentes selon le NIST, ARGUS ne liste pas le fichier
  introuvable      métadonnées absentes selon le NIST, ARGUS ne liste pas le fichier (attendu)

Sans --reference, le script échoue (code 1) s'il trouve un faux intact ou une image modifiée.
Avec --reference validation/nist-dfr/resultats-reference.json (mode de la CI), il échoue si une
image est modifiée ou si un verdict, quel qu'il soit, diffère des résultats observés et
documentés : une régression comme une amélioration doivent être constatées et la référence
mise à jour sciemment. Les échecs connus restent ainsi visibles sans bloquer la CI.
Une archive dont l'empreinte ne correspond pas arrête toujours le script.
"""

from __future__ import annotations

import argparse
import bz2
import hashlib
import json
import re
import shutil
import sys
import tempfile
import time
import unicodedata
import urllib.request
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

MANIFEST = ROOT / "validation" / "nist-dfr" / "images.json"
TRUTH = ROOT / "validation" / "nist-dfr" / "verite-terrain.json"
PW, KEY_PP, CASE = "validation-nist-mdp-1", "validation-nist-cle-1", "CASE-2026-990"
SECTOR = 512


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 22), b""):
            h.update(chunk)
    return h.hexdigest()


def fetch(entry: dict, folder: Path, download: bool) -> Path:
    archive = folder / f"{entry['nom']}.dd.bz2"
    if not archive.is_file():
        if not download:
            raise SystemExit(f"{archive} absent (relancer avec --telecharger)")
        folder.mkdir(parents=True, exist_ok=True)
        part = archive.with_suffix(".part")
        # Le serveur du NIST refuse l'agent par défaut de urllib (« Python-urllib ») : erreur 403.
        req = urllib.request.Request(entry["url"], headers={"User-Agent": "argus-validation/1.0"})
        with urllib.request.urlopen(req, timeout=300) as r, open(part, "wb") as out:  # noqa: S310 (URL figée)
            shutil.copyfileobj(r, out)
        part.replace(archive)
    got = sha256_file(archive)
    if got != entry["bz2_sha256"]:
        raise SystemExit(f"{archive.name} : SHA-256 {got}, attendu {entry['bz2_sha256']} (archive modifiée ou corrompue)")
    return archive


def decompress(archive: Path, dest: Path, entry: dict) -> Path:
    h = hashlib.sha256()
    with bz2.open(archive, "rb") as src, open(dest, "wb") as out:
        for chunk in iter(lambda: src.read(1 << 22), b""):
            h.update(chunk)
            out.write(chunk)
    if h.hexdigest() != entry["image_sha256"]:
        raise SystemExit(f"{dest.name} : SHA-256 de l'image {h.hexdigest()}, attendu {entry['image_sha256']}")
    return dest


FIRST_BLOCK = re.compile(rb"\nDFR\nFile ")
BLOCK_NO = re.compile(rb"\nDFR\nBlock (\d+) ")


def fragment_order(img, ranges: list[list[int]]) -> tuple[list[list[int]], bool]:
    """Les fichiers du NIST marquent chaque bloc (« File <nom> » au premier, « Block NNNNN » ensuite) ;
    la « Sector List » donne les fragments par secteur croissant, pas dans l'ordre du fichier."""
    if len(ranges) < 2:
        return ranges, False
    keys = []
    for a, _ in ranges:
        img.seek(a * SECTOR)
        head = img.read(64)
        if FIRST_BLOCK.match(head):
            keys.append(-1)
        elif m := BLOCK_NO.match(head):
            keys.append(int(m.group(1)))
        else:
            return ranges, False  # marqueur illisible (écrasé) : ordre du NIST conservé
    ordered = [r for _, r in sorted(zip(keys, ranges))]
    return ordered, ordered != ranges


def expected_bytes(image: Path, f: dict) -> tuple[bytes, bool]:
    """Octets aux secteurs que le NIST attribue au fichier, dans l'ordre du fichier, à sa taille."""
    with open(image, "rb") as img:
        ranges, reordered = fragment_order(img, f["secteurs"])
        data = b""
        for a, b in ranges:
            img.seek(a * SECTOR)
            data += img.read((b - a + 1) * SECTOR)
        if len(data) < f["taille"] and len(ranges) == 1:  # dernier secteur partiel non listé
            img.seek(ranges[0][0] * SECTOR)
            data = img.read(f["taille"])
    return data[: f["taille"]], reordered


def norm(name: str) -> str:
    return unicodedata.normalize("NFC", name).casefold()


def same_name(argus_name: str, nist_name: str) -> bool:
    a, n = norm(argus_name), norm(nist_name)
    # Une entrée FAT 8.3 supprimée perd son premier caractère (0xE5) : TSK l'affiche autrement.
    return a == n or (len(a) == len(n) and a[1:] == n[1:])


def run_argus(image: Path, work: Path):
    from argus.config import resolve_paths
    from argus.core import db as dbmod
    from argus.services import accounts, analysis, cases, evidence, recovery, setup

    home = work / "espace"
    paths = resolve_paths(home)
    setup.initialize(paths, "admin", "Administrateur", PW, KEY_PP)
    db = dbmod.open_db(paths.db)
    admin = accounts.actor_from_token(db, accounts.login(db, "admin", PW))
    accounts.create_user(db, admin, "tech", "Technicien", 2, PW)
    cases.create_case(db, admin, CASE, "Validation NIST CFReDS DFR", "Validation", "Jeu public NIST")
    cases.assign(db, admin, CASE, "tech")
    tech = accounts.actor_from_token(db, accounts.login(db, "tech", PW))
    timings = {}
    t = time.perf_counter()
    evidence.add_evidence(db, tech, CASE, image, "NIST")
    timings["enregistrement_s"] = round(time.perf_counter() - t, 1)
    t = time.perf_counter()
    run = analysis.analyze(db, tech, CASE, "E-01")
    timings["analyse_s"] = round(time.perf_counter() - t, 1)
    t = time.perf_counter()
    rec = recovery.recover(db, tech, CASE, "E-01")
    timings["recuperation_s"] = round(time.perf_counter() - t, 1)
    views = recovery.deleted(db, tech, CASE, "E-01")
    _, part_records = analysis.partitions(db, tech, CASE, "E-01")
    parts = sorted((p for p in part_records if p.fs_type), key=lambda p: p.start)
    info = {
        "analyse": run.status,
        "recuperation": rec.status,
        "erreurs_analyse": json.loads(run.errors or "[]"),
        "erreurs_recuperation": json.loads(rec.errors or "[]"),
        "partitions": [{"debut": p.start, "longueur": p.length, "systeme": p.fs_type} for p in parts],
        "durees": timings,
    }
    db.close()
    db.get_bind().dispose()
    return views, parts, info


def verdict(f: dict, match, expected_sha: str) -> tuple[str, str]:
    if match is None:
        if f["metadonnees"] == "absentes":
            return "introuvable", "entrée disparue, comme l'indique le NIST"
        return "non_liste", "le NIST indique des métadonnées présentes"
    state, sha = match.state.state, match.state.sha256
    if state == "intact":
        if f["attendu"] != "intact":
            detail = (" ; le contenu relu est celui qui occupe aujourd'hui ses secteurs (données du fichier qui l'a écrasé)"
                      if sha == expected_sha else "")
            return "faux_intact", f"déclaré intact, le NIST le dit {f['attendu']} ({f['secteurs_intacts']}/{f['secteurs_total']} secteurs){detail}"
        if sha != expected_sha:
            return "faux_intact", "déclaré intact, mais le contenu relu diffère des secteurs d'origine du NIST"
        return "intact_exact", "contenu identique aux secteurs d'origine"
    if f["attendu"] == "intact":
        note = " [le contenu relu est pourtant exact]" if sha and sha == expected_sha else ""
        return "manque", (match.state.reason or "") + note
    return "prudent", match.state.reason


def validate(entry: dict, truth: dict, folder: Path, download: bool, keep: Path | None) -> dict:
    archive = fetch(entry, folder, download)
    work = Path(tempfile.mkdtemp(prefix=f"argus-{entry['nom']}-"))
    try:
        image = decompress(archive, work / f"{entry['nom']}.dd", entry)
        views, parts, info = run_argus(image, work)
        after = sha256_file(image)
        files = []
        used = set()
        pending = []
        for f in truth["supprimes"]:
            exp, reordered = expected_bytes(image, f)
            exp_sha = hashlib.sha256(exp).hexdigest()
            part = parts[f["partition"] - 1] if f["partition"] - 1 < len(parts) else None
            candidates = [v for v in views if part is not None and v.partition.id == part.id and v.file.stream is None
                          and same_name(v.file.name, f["nom"]) and v.file.id not in used]  # fmt: skip
            match = next((v for v in candidates if v.state.sha256 == exp_sha), candidates[0] if candidates else None)
            if match is not None:
                used.add(match.file.id)
            pending.append([f, match, exp_sha, reordered, len(candidates), part, None])
        # Second passage : nom illisible dans le PDF (écriture de droite à gauche), apparié par contenu
        # dans la même partition, si un seul fichier supprimé non apparié a exactement ce contenu.
        for item in pending:
            f, match, exp_sha, _, _, part, _ = item
            if match is None and part is not None and f["attendu"] == "intact":
                same = [v for v in views if v.partition.id == part.id and v.file.stream is None
                        and v.file.id not in used and v.state.sha256 == exp_sha]  # fmt: skip
                if len(same) == 1:
                    item[1] = same[0]
                    item[6] = "apparié par contenu : nom illisible dans le texte du PDF"
                    used.add(same[0].file.id)
        # Troisième passage : contenu exact retrouvé sous une autre entrée (inode orphelin, lien nom–inode effacé).
        orphans = {}
        for item in pending:
            f, match, exp_sha, _, _, part, _ = item
            if f["attendu"] == "intact" and part is not None and (match is None or match.state.state != "intact"):
                same = [v for v in views if v.partition.id == part.id and v.file.stream is None and v.file.id not in used
                        and v.state.state == "intact" and v.state.sha256 == exp_sha]  # fmt: skip
                if len(same) == 1:
                    orphans[id(item)] = same[0]
                    used.add(same[0].file.id)
        for item in pending:
            f, match, exp_sha, reordered, n_candidates, _, how = item
            code, why = verdict(f, match, exp_sha)
            if id(item) in orphans:
                o = orphans[id(item)]
                code = "intact_orphelin"
                why = (f"contenu retrouvé intact sous l'entrée « {o.file.path} » ; sous son nom, ARGUS dit "
                       f"« {match.state.state if match else 'non listé'} » (lien nom–métadonnées effacé)")
            files.append({
                "nom": f["nom"], "partition": f["partition"], "taille": f["taille"],
                "attendu": f["attendu"], "metadonnees_nist": f["metadonnees"],
                "argus_nom": match.file.name if match else None,
                "argus_chemin": match.file.path if match else None,
                "argus_etat": match.state.state if match else None,
                "argus_confiance": match.state.confidence if match else None,
                "argus_taille_relue": match.state.restored_size if match else None,
                "argus_sha256": match.state.sha256 if match else None,
                "sha256_secteurs_nist": exp_sha,
                "fragments_reordonnes": reordered,
                "appariement": how or ("par nom" if match else None),
                "candidats": n_candidates,
                "verdict": code, "motif": why,
            })  # fmt: skip
        extra = Counter(v.state.state for v in views if v.file.id not in used and v.file.stream is None)
        return {
            "image": entry["nom"], "cas": truth["cas"], "section_nist": truth["section_nist"],
            "image_sha256_avant": entry["image_sha256"], "image_sha256_apres": after,
            "image_intacte": after == entry["image_sha256"],
            "argus": info,
            "partitions_nist": len(truth["partitions"]), "partitions_argus": len(parts),
            "fichiers": files,
            "autres_supprimes_argus": dict(extra),
        }  # fmt: skip
    finally:
        if keep is None:
            shutil.rmtree(work, ignore_errors=True)


def summarize(results: list[dict]) -> dict:
    verdicts = Counter(f["verdict"] for r in results for f in r["fichiers"])
    expected_intact = sum(f["attendu"] == "intact" for r in results for f in r["fichiers"])
    rewritten = [f for r in results for f in r["fichiers"] if f["attendu"] != "intact"]
    listed_rewritten = [f for f in rewritten if f["argus_etat"] is not None]
    return {
        "images": len(results),
        "fichiers_supprimes": sum(len(r["fichiers"]) for r in results),
        "verdicts": dict(verdicts),
        "recuperation": {"attendus_intacts": expected_intact, "intacts_exacts": verdicts["intact_exact"],
                         "intacts_orphelins": verdicts["intact_orphelin"],
                         "taux_sous_leur_nom": round(verdicts["intact_exact"] / expected_intact, 4) if expected_intact else None,
                         "taux_contenu": round((verdicts["intact_exact"] + verdicts["intact_orphelin"]) / expected_intact, 4) if expected_intact else None},
        "honnetete": {"ecrases_ou_partiels": len(rewritten), "listes_par_argus": len(listed_rewritten),
                      "faux_intacts": verdicts["faux_intact"]},
        "images_intactes": sum(r["image_intacte"] for r in results),
    }  # fmt: skip


LABELS = {"intact_exact": "intact, contenu exact", "intact_orphelin": "intact sous une entrée orpheline", "faux_intact": "FAUX INTACT", "manque": "manqué",
          "prudent": "non intact (juste)", "non_liste": "non listé", "introuvable": "introuvable (attendu)"}  # fmt: skip


def markdown(results: list[dict], summary: dict) -> str:
    out = ["# Validation NIST CFReDS DFR : résultats bruts", ""]
    rec, hon = summary["recuperation"], summary["honnetete"]
    out += [f"- Images : {summary['images']}, intactes après traitement : {summary['images_intactes']}.",
            f"- Fichiers supprimés de la vérité terrain : {summary['fichiers_supprimes']}.",
            f"- Récupération : {rec['intacts_exacts']} intacts exacts sous leur nom, {rec['intacts_orphelins']} sous une entrée orpheline, sur {rec['attendus_intacts']} attendus intacts.",
            f"- Honnêteté : {hon['faux_intacts']} faux intact ; {hon['listes_par_argus']} fichiers écrasés ou partiels listés par ARGUS sur {hon['ecrases_ou_partiels']}.",
            f"- Verdicts : {', '.join(f'{LABELS[k]} {v}' for k, v in sorted(summary['verdicts'].items()))}.", ""]  # fmt: skip
    for r in results:
        out += [f"## {r['image']} ({r['cas']}, section {r['section_nist']} du document NIST)", "",
                f"Partitions : {r['partitions_argus']} vues par ARGUS, {r['partitions_nist']} selon le NIST. "
                f"Image intacte après traitement : {'oui' if r['image_intacte'] else 'NON'}. "
                f"Durées : {r['argus']['durees']}. Autres supprimés listés par ARGUS : {r['autres_supprimes_argus'] or 'aucun'}.", "",
                "| Fichier | Part. | Attendu | Métadonnées (NIST) | ARGUS | Verdict | Motif |", "| --- | --- | --- | --- | --- | --- | --- |"]  # fmt: skip
        for f in r["fichiers"]:
            argus = f"{f['argus_etat']} ({f['argus_nom']})" if f["argus_etat"] else "—"
            if (f.get("appariement") or "").startswith("apparié par contenu"):
                argus += " *"
            out.append(f"| {f['nom']} | {f['partition']} | {f['attendu']} | {f['metadonnees_nist']} | {argus} | {LABELS[f['verdict']]} | {(f['motif'] or '').replace('|', '/')} |")
        errs = r["argus"]["erreurs_analyse"] + r["argus"]["erreurs_recuperation"]
        if errs:
            out += ["", "Erreurs signalées par ARGUS : " + "; ".join(str(e) for e in errs)]
        out.append("")
    return "\n".join(out)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--images", type=Path, required=True, help="Dossier des archives .dd.bz2")
    parser.add_argument("--telecharger", action="store_true", help="Télécharger les archives absentes (URL figées)")
    parser.add_argument("--sortie", type=Path, default=None, help="Dossier des résultats (JSON et Markdown)")
    parser.add_argument("--reference", type=Path, default=None, help="Verdicts de référence à comparer (mode CI)")
    parser.add_argument("--ecrire-reference", type=Path, default=None, help="Écrire les verdicts obtenus comme référence")
    parser.add_argument("--garder", type=Path, default=None, help=argparse.SUPPRESS)
    parser.add_argument("noms", nargs="*", help="Images à traiter (toutes par défaut)")
    args = parser.parse_args()
    sys.stdout.reconfigure(encoding="utf-8")

    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    truth = {t["image"]: t for t in json.loads(TRUTH.read_text(encoding="utf-8"))["images"]}
    entries = [e for e in manifest["images"] if not args.noms or e["nom"] in args.noms]
    results = []
    for entry in entries:
        t = time.perf_counter()
        r = validate(entry, truth[entry["nom"]], args.images, args.telecharger, args.garder)
        c = Counter(f["verdict"] for f in r["fichiers"])
        print(f"{entry['nom']:12} {time.perf_counter() - t:6.1f} s  " + ", ".join(f"{LABELS[k]} {v}" for k, v in sorted(c.items()))
              + ("" if r["image_intacte"] else "  IMAGE MODIFIÉE"), flush=True)  # fmt: skip
        results.append(r)
    summary = summarize(results)
    print(json.dumps(summary, ensure_ascii=False, indent=1))
    if args.sortie:
        args.sortie.mkdir(parents=True, exist_ok=True)
        (args.sortie / "resultats.json").write_text(json.dumps({"resume": summary, "images": results}, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        (args.sortie / "resultats.md").write_text(markdown(results, summary), encoding="utf-8")
    observed = {r["image"]: {f"{f['partition']}/{f['nom']}": f["verdict"] for f in r["fichiers"]} for r in results}
    if args.ecrire_reference:
        args.ecrire_reference.write_text(json.dumps({
            "note": "Verdicts observés et documentés dans docs/validation-recuperation.md. Toute différence fait échouer la CI.",
            "verdicts": observed}, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    if summary["images_intactes"] < summary["images"]:
        print("ÉCHEC : une image a été modifiée par le traitement.")
        return 1
    if args.reference:
        ref = json.loads(args.reference.read_text(encoding="utf-8"))["verdicts"]
        diffs = [(img, k, ref.get(img, {}).get(k), v) for img, files in observed.items() for k, v in files.items()
                 if ref.get(img, {}).get(k) != v]  # fmt: skip
        for img, k, before, now in diffs:
            print(f"DIFFÉRENCE {img} {k} : référence {before}, obtenu {now}")
        print(f"{len(diffs)} différence(s) avec la référence ; {summary['honnetete']['faux_intacts']} faux intact(s), tous documentés."
              if not diffs else "ÉCHEC : verdicts différents de la référence (mettre à jour la référence sciemment).")
        return 1 if diffs else 0
    failed = summary["honnetete"]["faux_intacts"] > 0
    print("ÉCHEC : faux intact." if failed else "Aucun faux intact, images inchangées.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
