"""Variantes d'un scénario (EF-72) : une graine secrète donne à chaque candidat son propre sujet.

La variante garde la grille : mêmes questions, mêmes blocs, mêmes points, mêmes compétences.
Ce qui change est décrit par la section « variantes » du scénario :

    substitutions   groupes de jetons remplacés ensemble (nom du compte, d'un fichier, d'un
                    fournisseur, adresse IP...) : partout, dans les chemins, les contenus, les
                    intitulés, l'énoncé et les clés de la vérité terrain ;
    sorts           fichiers dont le sort est tiré (conserve, supprime, ecrase), avec un nombre
                    minimal de fichiers écrasés (ecrases_min) pour garder le piège du faux intact ;
    decalage_jours  toutes les dates glissent d'un même nombre de jours, plus quelques minutes
                    (decalage_minutes, en nombre pair de secondes : FAT les arrondit à 2 s) :
                    horodatages, journaux Apache, EXIF, dates écrites dans les contenus et l'énoncé ;
    contenus        les octets des fichiers sont tirés d'une graine propre à la variante ;
    classement      les lettres des questions « ordre » sont redistribuées.

La vérité terrain de la variante se calcule ensuite comme celle du scénario de base, par
scripts/make_scenario.py : une variante est un scénario comme un autre.

La graine d'un candidat est dérivée d'un secret du formateur par HMAC-SHA256 : avec le secret,
on régénère n'importe quel sujet ; sans lui, personne ne peut prédire le sien. Le code de
variante affiché au candidat est une empreinte de la graine : il ne la révèle pas.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import os
import random
import re
from datetime import date, datetime, timedelta

from argus.formation import paquet

PREFIXE_SECRET = "ARGUS-GRAINE-"
FORMAT_GRAINE = "argus-df-variante/1"

MOIS_FR = ["janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre", "octobre",
           "novembre", "décembre"]  # fmt: skip
MOIS_EN = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]

DATES = re.compile(
    r"(?P<iso>\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)"
    r"|(?P<apache>\b\d{2}/(?:" + "|".join(MOIS_EN) + r")/\d{4}:\d{2}:\d{2}:\d{2}\b)"
    r"|(?P<exif>\b\d{4}:\d{2}:\d{2} \d{2}:\d{2}:\d{2}\b)"
    r"|(?P<jour>\b\d{4}-\d{2}-\d{2}\b)"
    r"|(?P<fr>\b(?:(?P<fr_d1>1er|\d{1,2}) au )?(?P<fr_d>1er|\d{1,2}) (?P<fr_m>" + "|".join(MOIS_FR) + r")"
    r"(?: (?P<fr_y>\d{4}))?)"
)


# --- secret et graine ----------------------------------------------------------------------------


def nouveau_secret() -> bytes:
    return os.urandom(32)


def secret_en_texte(secret: bytes) -> str:
    return paquet.en_texte(PREFIXE_SECRET, secret)


def lire_secret(texte: str) -> bytes:
    return paquet.depuis_texte(PREFIXE_SECRET, texte, "Secret des variantes")


def graine(secret: bytes, scenario_id: str, candidat: str) -> bytes:
    return hmac.new(secret, f"{FORMAT_GRAINE}|{scenario_id}|{candidat}".encode(), hashlib.sha256).digest()


def code_variante(g: bytes) -> str:
    return "V-" + hashlib.sha256(b"code|" + g).hexdigest()[:8].upper()


# --- transformations -----------------------------------------------------------------------------


def _jour_fr(d: date) -> str:
    return "1er" if d.day == 1 else str(d.day)


def _num_fr(s: str) -> int:
    return 1 if s == "1er" else int(s)


def decaler(texte: str, jours: int, secondes: int, annee: int) -> str:
    """Décale les dates reconnues dans un texte : jours et secondes pour un instant, jours seuls
    pour une date sans heure (ou sans année : annee)."""
    delta = timedelta(days=jours, seconds=secondes)
    en_jours = timedelta(days=jours)

    def remplacer(m: re.Match) -> str:
        s = m.group(0)
        try:
            if m["iso"]:
                return (datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ") + delta).strftime("%Y-%m-%dT%H:%M:%SZ")
            if m["apache"]:
                j, mo, reste = s.split("/")
                a, h, mi, se = reste.split(":")
                t = datetime(int(a), MOIS_EN.index(mo) + 1, int(j), int(h), int(mi), int(se)) + delta
                return f"{t.day:02d}/{MOIS_EN[t.month - 1]}/{t.year}:{t:%H:%M:%S}"
            if m["exif"]:
                return (datetime.strptime(s, "%Y:%m:%d %H:%M:%S") + delta).strftime("%Y:%m:%d %H:%M:%S")
            if m["jour"]:
                return (date.fromisoformat(s) + en_jours).isoformat()
            mois = MOIS_FR.index(m["fr_m"]) + 1
            an = int(m["fr_y"]) if m["fr_y"] else annee
            fin = date(an, mois, _num_fr(m["fr_d"]))
            nouvelle_fin = fin + en_jours
            texte_fin = f"{_jour_fr(nouvelle_fin)} {MOIS_FR[nouvelle_fin.month - 1]}"
            if m["fr_y"]:
                texte_fin += f" {nouvelle_fin.year}"
            if not m["fr_d1"]:
                return texte_fin
            d1 = _num_fr(m["fr_d1"])
            # « du 13 au 14 mai » : même mois ; « du 30 avril au 2 mai » s'écrit « du 30 au 2 mai ».
            debut = fin.replace(day=d1) if d1 <= fin.day else (fin - timedelta(days=fin.day)).replace(day=d1)
            nouveau_debut = debut + en_jours
            if nouveau_debut.month == nouvelle_fin.month:
                return f"{_jour_fr(nouveau_debut)} au {texte_fin}"
            return f"{_jour_fr(nouveau_debut)} {MOIS_FR[nouveau_debut.month - 1]} au {texte_fin}"
        except ValueError:
            return s  # ressemble à une date sans en être une : laissé tel quel

    return DATES.sub(remplacer, texte)


def _substituer(table: dict[str, str]):
    if not table:
        return lambda s: s
    motif = re.compile("|".join(re.escape(t) for t in sorted(table, key=len, reverse=True)))
    return lambda s: motif.sub(lambda m: table[m.group(0)], s)


def _appliquer(valeur, f):
    """Applique f à chaque chaîne (clés de dictionnaire comprises) d'une structure JSON."""
    if isinstance(valeur, str):
        return f(valeur)
    if isinstance(valeur, list):
        return [_appliquer(v, f) for v in valeur]
    if isinstance(valeur, dict):
        return {f(k): _appliquer(v, f) for k, v in valeur.items()}
    return valeur


def _permuter_classement(q: dict, rnd: random.Random) -> str:
    """Redistribue les lettres d'une question « ordre » ; renvoie le nouvel intitulé.

    L'intitulé a la forme « Consigne : A libellé ; B libellé ; ... . »"""
    evenements = q["cle"]["evenements"]
    lettres = sorted(evenements)
    tete, sep, corps = q["intitule"].partition(" : ")
    libelles = {}
    for item in corps.rstrip(".").split(" ; "):
        lettre, _, libelle = item.partition(" ")
        libelles[lettre] = libelle
    if not sep or sorted(libelles) != lettres:
        raise ValueError(f"{q['id']} : intitulé de classement à la forme « Consigne : A ... ; B ... . » attendu")
    nouvelles = lettres[:]
    rnd.shuffle(nouvelles)
    vers = dict(zip(lettres, nouvelles))
    depuis = {v: k for k, v in vers.items()}
    q["cle"]["evenements"] = {n: evenements[depuis[n]] for n in sorted(nouvelles)}
    return f"{tete} : " + " ; ".join(f"{n} {libelles[depuis[n]]}" for n in sorted(nouvelles)) + "."


# --- dérivation ----------------------------------------------------------------------------------


def deriver(scenario: dict, enonce: str, g: bytes) -> tuple[dict, str]:
    """Scénario et énoncé de la variante tirée par la graine g (même résultat à chaque appel)."""
    spec = scenario.get("variantes")
    if not spec:
        raise ValueError(f"{scenario['id']} : pas de section « variantes », ce scénario n'a pas de variantes")
    rnd = random.Random(int.from_bytes(hashlib.sha256(b"tirage|" + g).digest(), "big"))
    code = code_variante(g)
    s = copy.deepcopy({k: v for k, v in scenario.items() if k != "variantes"})

    # Sorts des fichiers, tirés jusqu'à garder assez de fichiers écrasés (le piège du faux intact).
    fichiers = {f["chemin"]: f for f in s["fichiers"]}
    inconnus = [c for c in spec.get("sorts", {}) if c not in fichiers]
    if inconnus:
        raise ValueError(f"sorts : fichier(s) absent(s) du scénario : {', '.join(inconnus)}")
    for _ in range(1000):
        tirage = {c: rnd.choice(options) for c, options in sorted(spec.get("sorts", {}).items())}
        sorts = {c: tirage.get(c, f["sort"]) for c, f in fichiers.items()}
        if sum(v == "ecrase" for v in sorts.values()) >= spec.get("ecrases_min", 0):
            break
    else:
        raise ValueError("sorts : aucun tirage ne respecte ecrases_min")
    for c, sort in tirage.items():
        fichiers[c]["sort"] = sort

    # Lettres des questions de classement ; l'énoncé reprend les intitulés mot pour mot.
    for q in s["questions"]:
        if q["type"] == "ordre":
            nouveau = _permuter_classement(q, rnd)
            if q["intitule"] not in enonce:
                raise ValueError(f"{q['id']} : intitulé absent de l'énoncé, il ne peut pas y être mis à jour")
            enonce = enonce.replace(q["intitule"], nouveau)
            q["intitule"] = nouveau

    # Substitutions : un choix par groupe, les jetons d'un groupe changent ensemble.
    table: dict[str, str] = {}
    for groupe in spec.get("substitutions", []):
        jetons = groupe["jetons"]
        choix = rnd.choice([jetons] + groupe["choix"])
        if len(choix) != len(jetons):
            raise ValueError(f"substitution {jetons} : chaque choix doit avoir {len(jetons)} élément(s)")
        table.update(zip(jetons, choix))
    substituer = _substituer(table)

    # Dates : un même décalage pour tout le sujet, en nombre pair de secondes.
    jours_max = spec.get("decalage_jours", 0)
    jours = rnd.choice([d for d in range(-jours_max, jours_max + 1) if d != 0] or [0])
    minutes = spec.get("decalage_minutes", 0)
    secondes = 2 * rnd.randrange(-minutes * 30, minutes * 30 + 1)
    annee = spec.get("annee", 2026)

    def transformer(texte: str) -> str:
        return decaler(substituer(texte), jours, secondes, annee)

    s = _appliquer(s, transformer)
    enonce = transformer(enonce)
    chemins = [f["chemin"] for f in s["fichiers"]]
    if len(set(chemins)) != len(chemins):
        raise ValueError("substitutions : deux fichiers de la variante ont le même chemin")
    s["variante"] = code
    s["graine_contenus"] = f"{s['id']}/{code}"
    return s, enonce
