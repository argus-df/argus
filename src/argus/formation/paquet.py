"""Paquet d'exercice (EF-70) : ce que reçoit le candidat, avec une vérité terrain qu'il ne peut pas lire.

Un paquet est un dossier :

    exercice.json     manifeste public : format, partie publique du scénario (questions sans
                      leur clé de vérité), empreinte SHA-256 de chaque fichier, paramètres du chiffrement
    enonce.md         énoncé remis au candidat
    remise/           image disque (RAW, ou segments E01)
    verite.chiffree   scénario complet et vérité terrain, chiffrés en AES-256-GCM

La clé de correction (256 bits) n'est pas dans le paquet : le formateur la garde et ne la
donne qu'une fois les réponses déposées. Le chiffrement authentifie aussi le manifeste
(données associées) : changer une question, un barème ou l'empreinte de l'image rend la
vérité terrain indéchiffrable, et l'ouverture du paquet contrôle chaque fichier contre le
manifeste. Le scénario complet reste chiffré, parce qu'il trahirait les réponses : sorts des
fichiers, valeurs attendues, réponse piège d'une question éliminatoire.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from argus.core.errors import IntegrityFailure, NotFound, ValidationError

FORMAT = "argus-df-exercice/1"
MANIFESTE, ENONCE, VERITE, REMISE = "exercice.json", "enonce.md", "verite.chiffree", "remise"
CHAMPS_PUBLICS = ("id", "variante", "titre", "niveau", "duree_conseillee_h", "blocs", "dossier")
CHAMPS_QUESTION = ("id", "bloc", "points", "type", "intitule", "choix", "valeur")
PREFIXE_CLE = "ARGUS-CLE-"


def _sans_doublon(paires: list[tuple[str, object]]) -> dict:
    d = dict(paires)
    if len(d) != len(paires):
        raise ValueError("clé en double dans un objet JSON")
    return d


def _constante_refusee(nom: str):
    raise ValueError(f"valeur {nom} interdite")


def lire_json_strict(raw: bytes):
    """JSON venu d'un tiers (candidat) : toute anomalie devient une ValueError. Refuse les clés en
    double, NaN et Infinity, les demi-codets isolés (texte impossible à réécrire en UTF-8), les
    entiers démesurés et les imbrications qui épuisent la pile."""
    try:
        data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_sans_doublon, parse_constant=_constante_refusee)
        json.dumps(data, ensure_ascii=False).encode("utf-8")
    except RecursionError:
        raise ValueError("imbrication trop profonde") from None
    return data


def canonique(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_fichier(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def partie_publique(scenario: dict) -> dict:
    """Ce que le candidat peut voir du scénario : le dossier et les questions, sans leur vérité."""
    pub = {k: scenario[k] for k in CHAMPS_PUBLICS if k in scenario}
    pub["questions"] = [{k: q[k] for k in CHAMPS_QUESTION if k in q} for q in scenario["questions"]]
    return pub


def modele_reponses(public: dict) -> dict:
    """Fichier de réponses à remplir : une entrée par question notée automatiquement."""
    formes = {"sha256": "<64 caractères hexadécimaux>", "texte": "<texte>", "entier": 0, "date": "AAAA-MM-JJTHH:MM:SSZ",
              "ensemble": ["<élément>"], "ordre": ["<lettre>"]}  # fmt: skip
    valeurs = {"etat": "<intact | partiel | metadonnees_seules>", "sha256": "<SHA-256>", "texte": "<type réel>"}
    rep = {}
    for q in public["questions"]:
        if q["type"] == "humain":
            continue
        if q["type"] == "correspondance":
            rep[q["id"]] = {"<chemin>": valeurs[q.get("valeur", "texte")]}
        elif q["type"] == "choix":
            rep[q["id"]] = f"<{' | '.join(q['choix'])}>"
        else:
            rep[q["id"]] = formes[q["type"]]
    return {"scenario": public["id"], "candidat": "<nom>", "reponses": rep}


# --- clé de correction ---------------------------------------------------------------------------


def nouvelle_cle() -> bytes:
    return os.urandom(32)


def en_texte(prefixe: str, octets: bytes) -> str:
    """256 bits en base 32, par groupes de 4 : lisible, dictable, recopiable."""
    b32 = base64.b32encode(octets).decode("ascii").rstrip("=")
    return prefixe + "-".join(b32[i : i + 4] for i in range(0, len(b32), 4))


def depuis_texte(prefixe: str, texte: str, nom: str) -> bytes:
    s = "".join(c for c in texte.upper() if c not in "- \t\r\n")
    compact = prefixe.replace("-", "")
    if s.startswith(compact):
        s = s[len(compact) :]
    try:
        octets = base64.b32decode(s + "=" * (-len(s) % 8))
    except ValueError:
        raise ValidationError(f"{nom} illisible (format {prefixe}XXXX-…).") from None
    if len(octets) != 32:
        raise ValidationError(f"{nom} illisible : 256 bits attendus.")
    return octets


def cle_en_texte(cle: bytes) -> str:
    return en_texte(PREFIXE_CLE, cle)


def lire_cle(texte: str) -> bytes:
    return depuis_texte(PREFIXE_CLE, texte, "Clé de correction")


# --- construction --------------------------------------------------------------------------------


def _donnees_associees(manifeste: dict) -> bytes:
    return canonique({k: manifeste[k] for k in ("format", "scenario", "fichiers", "examen") if k in manifeste})


def empaqueter(
    scenario: dict, verite: dict, enonce: Path, remise: list[Path], dest: Path, cle: bytes, examen: dict | None = None
) -> dict:
    """Écrit le paquet dans dest (vidé au préalable) et renvoie son manifeste.

    examen : {"candidat": ..., "duree_min": ...} pour un sujet d'examen (EF-73) ; absent pour un
    exercice d'entraînement. Comme le scénario public, il est authentifié par le chiffrement."""
    if dest.exists():
        shutil.rmtree(dest)
    (dest / REMISE).mkdir(parents=True)
    shutil.copyfile(enonce, dest / ENONCE)
    for f in remise:
        shutil.copyfile(f, dest / REMISE / f.name)
    fichiers = {ENONCE: sha256_fichier(dest / ENONCE)}
    for f in sorted(remise, key=lambda p: p.name):
        fichiers[f"{REMISE}/{f.name}"] = sha256_fichier(dest / REMISE / f.name)
    manifeste = {"format": FORMAT, "scenario": partie_publique(scenario), "fichiers": fichiers}
    if examen is not None:
        if not str(examen.get("candidat", "")).strip() or int(examen.get("duree_min", 0)) <= 0:
            raise ValidationError("Sujet d'examen : identifiant du candidat et durée (minutes) attendus.")
        manifeste["examen"] = {"candidat": str(examen["candidat"]).strip(), "duree_min": int(examen["duree_min"])}
    nonce = os.urandom(12)
    secret = canonique({"scenario": scenario, "verite": verite})
    (dest / VERITE).write_bytes(AESGCM(cle).encrypt(nonce, secret, _donnees_associees(manifeste)))
    manifeste["chiffrement"] = {"algorithme": "AES-256-GCM", "nonce": nonce.hex(),
                                "verite_sha256": sha256_fichier(dest / VERITE)}  # fmt: skip
    (dest / MANIFESTE).write_text(json.dumps(manifeste, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    return manifeste


# --- ouverture -----------------------------------------------------------------------------------


@dataclass(frozen=True)
class Paquet:
    dossier: Path
    manifeste: dict
    sha256: str  # empreinte du manifeste : identifie le paquet

    @property
    def scenario(self) -> dict:
        return self.manifeste["scenario"]

    @property
    def images(self) -> list[Path]:
        return [self.dossier / k for k in self.manifeste["fichiers"] if k.startswith(REMISE + "/")]

    @property
    def enonce(self) -> Path:
        return self.dossier / ENONCE

    @property
    def examen(self) -> dict | None:
        """{"candidat", "duree_min"} pour un sujet d'examen ; None pour un exercice."""
        return self.manifeste.get("examen")


def ouvrir(dossier: Path) -> Paquet:
    """Lit le manifeste et contrôle chaque fichier du paquet contre son empreinte."""
    dossier = Path(dossier)
    path = dossier / MANIFESTE
    if not path.is_file():
        raise NotFound(f"Paquet d'exercice introuvable : {path} absent.")
    raw = path.read_bytes()
    try:
        manifeste = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValidationError(f"Manifeste illisible : {exc}") from None
    if manifeste.get("format") != FORMAT:
        raise ValidationError(f"Format de paquet non pris en charge : {manifeste.get('format')!r} (attendu {FORMAT}).")
    problemes = []
    attendus = dict(manifeste["fichiers"]) | {VERITE: manifeste["chiffrement"]["verite_sha256"]}
    for nom, empreinte in attendus.items():
        f = dossier / nom
        if not f.is_file():
            problemes.append(f"{nom} absent")
        elif sha256_fichier(f) != empreinte:
            problemes.append(f"{nom} modifié (empreinte différente du manifeste)")
    if problemes:
        raise IntegrityFailure("Paquet d'exercice altéré : " + " ; ".join(problemes) + ".")
    return Paquet(dossier, manifeste, hashlib.sha256(raw).hexdigest())


def dechiffrer(paquet: Paquet, cle: bytes) -> dict:
    """Scénario complet et vérité terrain : {"scenario": ..., "verite": ...}."""
    m = paquet.manifeste
    try:
        clair = AESGCM(cle).decrypt(bytes.fromhex(m["chiffrement"]["nonce"]), (paquet.dossier / VERITE).read_bytes(),
                                    _donnees_associees(m))  # fmt: skip
    except InvalidTag:
        raise ValidationError(
            "Clé de correction refusée : ce n'est pas la clé de ce paquet, ou le manifeste a été modifié."
        ) from None
    contenu = json.loads(clair.decode("utf-8"))
    if partie_publique(contenu["scenario"]) != m["scenario"]:
        raise IntegrityFailure("Le manifeste ne correspond pas au scénario chiffré.")
    return contenu
