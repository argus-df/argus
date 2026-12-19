"""Notation d'un exercice : réponses du candidat confrontées à la vérité terrain.

Trois fichiers JSON interviennent :

- le scénario (formation/scenarios/<id>/scenario.json) : questions, bloc de compétences,
  points, type de réponse attendu ;
- la vérité terrain (verite-terrain.json), produite avec l'image par
  scripts/make_scenario.py : pour chaque question notée automatiquement,
  {"attendu": ..., options} ;
- les réponses du candidat : {"scenario": <id>, "reponses": {"Q1": ..., ...}}.

Types de réponse :
    sha256, texte, entier, choix, date   tout ou rien
    correspondance   {clé: valeur} ; points au prorata des clés justes, une demi-clé retirée
                     par clé en trop ; « valeur » dit comment comparer (texte, sha256, etat)
    ensemble         liste ; même règle que correspondance
    ordre            liste ; tout ou rien
    humain           noté par un correcteur sur la grille publique

Fautes éliminatoires (cahier des charges, 8.1) : déclarer « intact » un fichier qui ne l'est pas
(valeur « etat »), ou donner la réponse qu'une question marque « eliminatoire_si » quand ce
n'est pas la bonne. Elles font échouer l'exercice quelle que soit la note.

Ce module ne lit ni n'écrit aucun fichier : il sert au corrigé de référence
(scripts/corrige_scenario.py) et servira au mode exercice (EF-71, EF-75).
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime, timezone

BLOCS = ("C1", "C2", "C3", "C4", "C5", "C6")
TYPES = ("sha256", "texte", "entier", "choix", "date", "correspondance", "ensemble", "ordre", "humain")
VALEURS = ("texte", "sha256", "etat")
ETATS = ("intact", "partiel", "metadonnees_seules")
SEUIL_BLOC = 0.7
MALUS_EN_TROP = 0.5

# Clés de vérité terrain que scripts/make_scenario.py sait calculer.
CLES = (
    "image_sha256", "fichier_remis_sha256", "e01_md5_support", "systeme", "debut_partition", "extension_trompeuse", "exif",
    "etats_supprimes", "sha256_intacts", "constante", "flux", "corbeille_chemin", "corbeille_date",
    "mtime", "ordre", "entree_mft", "motif", "ligne", "etat_supprime", "carving_sha256", "zip_noms",
    "carving_intact",
)  # fmt: skip


# --- normalisation -------------------------------------------------------------------------------


def texte(value) -> str:
    """Comparaison de textes : Unicode NFC, casse ignorée, espaces réduits, « \\ » lu comme « / »."""
    s = unicodedata.normalize("NFC", str(value)).casefold().replace("\\", "/")
    return re.sub(r"\s+", " ", s).strip()


def sans_accents(value: str) -> str:
    decomposed = unicodedata.normalize("NFD", value)
    return "".join(c for c in decomposed if unicodedata.category(c) != "Mn")


def etat(value) -> str:
    """« Métadonnées seules », « metadonnees-seules »... deviennent « metadonnees_seules »."""
    return re.sub(r"[\s\-]+", "_", sans_accents(texte(value)))


def chemin(value) -> str:
    return texte(value).strip("/")


def meme_chemin(reponse: str, attendu: str, premier_caractere_libre: bool = False) -> bool:
    """Sur FAT, une entrée supprimée perd le premier caractère de son nom (octet 0xE5) :
    l'outil l'affiche alors autrement. Si la vérité terrain le permet, ce caractère est ignoré."""
    r, a = chemin(reponse), chemin(attendu)
    if r == a:
        return True
    if not premier_caractere_libre or len(r) != len(a):
        return False
    rd, _, rn = r.rpartition("/")
    ad, _, an = a.rpartition("/")
    return rd == ad and len(rn) == len(an) and rn[1:] == an[1:]


def instant(value) -> datetime:
    """Date ISO 8601 ; sans fuseau, l'heure est lue en UTC."""
    s = str(value).strip().replace(" ", "T")
    d = datetime.fromisoformat(s[:-1] + "+00:00" if s.endswith(("Z", "z")) else s)
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


# --- résultats -----------------------------------------------------------------------------------


@dataclass
class Resultat:
    question: str
    bloc: str
    points: float
    obtenus: float | None  # None : question humaine pas encore notée
    statut: str  # juste | partiel | faux | sans_reponse | illisible | a_corriger
    detail: str = ""
    eliminatoire: str | None = None


@dataclass
class Bilan:
    scenario: str
    resultats: list[Resultat]
    eliminatoires: list[str] = field(default_factory=list)
    seuil: float = SEUIL_BLOC

    def blocs(self) -> dict[str, dict]:
        out: dict[str, dict] = {}
        for r in self.resultats:
            b = out.setdefault(r.bloc, {"points": 0.0, "obtenus": 0.0, "en_attente": 0.0})
            b["points"] += r.points
            if r.obtenus is None:
                b["en_attente"] += r.points
            else:
                b["obtenus"] += r.obtenus
        for b in out.values():
            b["obtenus"] = round(b["obtenus"], 2)
            b["taux"] = round(b["obtenus"] / b["points"], 3) if b["points"] else None
            # Validé (True), manqué quoi que donne le correcteur (False), ou suspendu à sa note (None).
            seuil = self.seuil * b["points"]
            b["valide"] = True if b["obtenus"] >= seuil else (False if b["obtenus"] + b["en_attente"] < seuil else None)
        return dict(sorted(out.items()))

    @property
    def total(self) -> tuple[float, float]:
        return (round(sum(r.obtenus or 0 for r in self.resultats), 2), sum(r.points for r in self.resultats))

    @property
    def verdict(self) -> str:
        if self.eliminatoires:
            return "echec_eliminatoire"
        blocs = self.blocs()
        if any(b["obtenus"] + b["en_attente"] < self.seuil * b["points"] for b in blocs.values()):
            return "echec"
        if any(b["en_attente"] for b in blocs.values()):
            return "en_attente_correction_humaine"
        return "reussite"

    def as_dict(self) -> dict:
        obtenus, points = self.total
        return {
            "scenario": self.scenario,
            "verdict": self.verdict,
            "total": {"obtenus": obtenus, "points": points},
            "seuil_par_bloc": self.seuil,
            "blocs": self.blocs(),
            "eliminatoires": self.eliminatoires,
            "questions": [r.__dict__ for r in self.resultats],
        }


# --- comparaison ---------------------------------------------------------------------------------


def _valeur_egale(kind: str, reponse, attendu) -> bool:
    if kind == "sha256":
        return texte(reponse) == texte(attendu)
    if kind == "etat":
        return etat(reponse) == etat(attendu)
    return texte(reponse) == texte(attendu)


def _correspondance(q: dict, v: dict, reponse) -> tuple[float, str, str | None]:
    if not isinstance(reponse, dict):
        raise TypeError("une correspondance {chemin: valeur} est attendue")
    attendu: dict = v["attendu"]
    tolerer = v.get("tolerer", [])
    libre = v.get("premier_caractere_libre", False)
    kind = q.get("valeur", "texte")
    justes, en_trop, faux, eliminatoire = 0, [], [], None
    utilisees: set[str] = set()
    for cle_att, val_att in attendu.items():
        cle_rep = next((k for k in reponse if k not in utilisees and meme_chemin(k, cle_att, libre)), None)
        if cle_rep is None:
            faux.append(f"{cle_att} : absent")
            continue
        utilisees.add(cle_rep)
        if _valeur_egale(kind, reponse[cle_rep], val_att):
            justes += 1
        else:
            faux.append(f"{cle_att} : {reponse[cle_rep]!r} au lieu de {val_att!r}")
            if kind == "etat" and etat(reponse[cle_rep]) == "intact" and etat(val_att) != "intact":
                eliminatoire = f"{cle_att} déclaré intact alors qu'il est {etat(val_att)}"
    for k in reponse:
        if k not in utilisees and not any(meme_chemin(k, t, libre) for t in tolerer):
            en_trop.append(k)
    taux = max(0.0, justes - MALUS_EN_TROP * len(en_trop)) / len(attendu) if attendu else 1.0
    detail = "; ".join(faux + [f"en trop : {k}" for k in en_trop])
    return taux, detail, eliminatoire


def _ensemble(v: dict, reponse) -> tuple[float, str]:
    if not isinstance(reponse, list):
        raise TypeError("une liste est attendue")
    attendu = {chemin(x) for x in v["attendu"]}
    donne = {chemin(x) for x in reponse}
    justes, en_trop = attendu & donne, donne - attendu
    taux = max(0.0, len(justes) - MALUS_EN_TROP * len(en_trop)) / len(attendu) if attendu else 1.0
    manquants = sorted(attendu - donne)
    detail = "; ".join([f"manquant : {m}" for m in manquants] + [f"en trop : {k}" for k in sorted(en_trop)])
    return taux, detail


def noter_question(q: dict, v: dict | None, reponse) -> Resultat:
    r = Resultat(q["id"], q["bloc"], float(q["points"]), 0.0, "faux")
    if q["type"] == "humain":
        r.obtenus, r.statut = None, "a_corriger"
        return r
    if v is None:
        raise KeyError(f"{q['id']} : absente de la vérité terrain")
    if reponse is None or reponse == "" or reponse == [] or reponse == {}:
        r.statut = "sans_reponse"
        return r
    attendu = v["attendu"]
    try:
        kind = q["type"]
        if kind == "correspondance":
            taux, r.detail, r.eliminatoire = _correspondance(q, v, reponse)
        elif kind == "ensemble":
            taux, r.detail = _ensemble(v, reponse)
        elif kind == "ordre":
            taux = 1.0 if [texte(x) for x in reponse] == [texte(x) for x in attendu] else 0.0
        elif kind == "entier":
            taux = 1.0 if int(str(reponse).strip()) == int(attendu) else 0.0
        elif kind == "date":
            ecart = abs((instant(reponse) - instant(attendu)).total_seconds())
            taux = 1.0 if ecart <= q.get("tolerance_s", 1) else 0.0
            if not taux:
                r.detail = f"écart de {ecart:.0f} s"
        elif kind == "sha256":
            taux = 1.0 if texte(reponse) == texte(attendu) else 0.0
        else:  # texte, choix
            taux = 1.0 if texte(reponse) == texte(attendu) else 0.0
            piege = q.get("eliminatoire_si")
            if piege is not None and not taux and texte(reponse) == texte(piege):
                r.eliminatoire = f"réponse « {reponse} » alors que la bonne est « {attendu} »"
    except (TypeError, ValueError, OverflowError, RecursionError) as exc:
        r.statut, r.detail = "illisible", str(exc)
        return r
    r.obtenus = round(r.points * taux, 2)
    r.statut = "juste" if taux == 1.0 else ("partiel" if taux > 0 else "faux")
    if r.statut != "juste" and not r.detail and kind in ("texte", "choix", "sha256", "entier", "ordre"):
        r.detail = f"{reponse!r} au lieu de {attendu!r}"
    return r


def noter(
    scenario: dict, verite: dict, reponses: dict, notes_humaines: dict | None = None, seuil: float = SEUIL_BLOC
) -> Bilan:
    """Note un exercice. notes_humaines : {question: points} donnés par le correcteur."""
    if reponses.get("scenario") not in (None, scenario["id"]):
        raise ValueError(f"réponses du scénario {reponses.get('scenario')}, pas de {scenario['id']}")
    donnees = reponses.get("reponses", {})
    resultats = []
    for q in scenario["questions"]:
        r = noter_question(q, verite["reponses"].get(q["id"]), donnees.get(q["id"]))
        if q["type"] == "humain" and notes_humaines and q["id"] in notes_humaines:
            note = float(notes_humaines[q["id"]])
            if not 0 <= note <= r.points:
                raise ValueError(f"{q['id']} : note humaine {note} hors de [0, {r.points}]")
            r.obtenus, r.statut = note, "juste" if note == r.points else ("partiel" if note else "faux")
        resultats.append(r)
    bilan = Bilan(scenario["id"], resultats, seuil=seuil)
    bilan.eliminatoires = [f"{r.question} : {r.eliminatoire}" for r in resultats if r.eliminatoire]
    return bilan


# --- contrôle des scénarios ----------------------------------------------------------------------


def verifier_scenario(s: dict) -> list[str]:
    """Erreurs de structure d'un scénario (liste vide si tout va bien)."""
    err = []
    for k in ("id", "titre", "niveau", "blocs", "dossier", "disque", "fichiers", "questions"):
        if k not in s:
            err.append(f"champ « {k} » absent")
    if err:
        return err
    ids = [q.get("id") for q in s["questions"]]
    if len(ids) != len(set(ids)):
        err.append("identifiants de questions en double")
    couverts = set()
    for q in s["questions"]:
        qid = q.get("id", "?")
        if q.get("bloc") not in BLOCS:
            err.append(f"{qid} : bloc {q.get('bloc')!r} inconnu")
        couverts.add(q.get("bloc"))
        if q.get("type") not in TYPES:
            err.append(f"{qid} : type {q.get('type')!r} inconnu")
        if not isinstance(q.get("points"), (int, float)) or q["points"] <= 0:
            err.append(f"{qid} : points invalides")
        if not q.get("intitule"):
            err.append(f"{qid} : intitulé absent")
        if q.get("type") == "humain":
            continue
        if q.get("cle", {}).get("nom") not in CLES:
            err.append(f"{qid} : clé de vérité {q.get('cle', {}).get('nom')!r} inconnue")
        if q.get("type") == "correspondance" and q.get("valeur", "texte") not in VALEURS:
            err.append(f"{qid} : valeur {q.get('valeur')!r} inconnue")
        if q.get("type") == "choix":
            choix = q.get("choix") or []
            if not choix:
                err.append(f"{qid} : liste de choix absente")
            if "eliminatoire_si" in q and q["eliminatoire_si"] not in choix:
                err.append(f"{qid} : eliminatoire_si hors des choix")
    if set(s["blocs"]) != couverts:
        err.append(f"blocs déclarés {sorted(s['blocs'])}, blocs évalués {sorted(couverts)}")
    chemins = [f.get("chemin") for f in s["fichiers"]]
    if len(chemins) != len(set(chemins)):
        err.append("chemins de fichiers en double")
    for f in s["fichiers"]:
        if f.get("sort") not in ("conserve", "supprime", "ecrase"):
            err.append(f"{f.get('chemin')} : sort {f.get('sort')!r} inconnu")
    return err
