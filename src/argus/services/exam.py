"""Session d'examen (EF-73) et soumission signée (EF-74).

Sur le poste du candidat (Kali, hors ligne) :

    commencer  ouvre la session sur un sujet d'examen nominatif : contrôle le paquet, puis
               inscrit au journal le candidat, le sujet, la durée et la clé publique de
               l'installation. L'heure de cette entrée est le début de l'épreuve. Le code de début
               qui s'affiche est à transmettre au surveillant, qui note l'heure de réception.
    etat       temps écoulé et temps restant.
    terminer   scelle le rendu : constatations JSON, rapport et ses pièces, export complet du
               journal d'audit. Le manifeste du rendu (empreintes, horaires, tête du journal) est
               signé avec la clé de l'installation, puis inscrit au journal. Le code de fin est à
               transmettre au surveillant à l'heure de fin.

Chez l'examinateur :

    verifier   contrôle un rendu sans rien en croire : signature, empreinte de chaque fichier,
               chaîne complète du journal exporté, session (sujet, candidat, clé, début, fin,
               durée) et, s'ils sont fournis, les codes et heures de réception du surveillant.
    corriger   vérifie, puis note les constatations avec la clé de correction, comme un exercice.

Ce que cela prouve. Les heures viennent de l'horloge du poste du candidat ; ce qui les rend
opposables, ce sont les deux codes reçus par le surveillant. Le code de début engage le journal
jusqu'à l'ouverture de la session (empreinte de son entrée), le code de fin engage tout le
rendu (empreinte du sceau, qui couvre le manifeste, qui couvre chaque fichier et la tête du
journal). Rien ne peut changer après l'envoi du code de fin sans que la vérification échoue.

Ce que cela ne prouve pas. Entre les deux codes, le journal est celui qu'a écrit le poste du
candidat : il témoigne du travail déclaré, pas de l'absence d'aide ou de réseau, qui relèvent de
la surveillance. L'état du réseau relevé à l'ouverture et au scellement n'est qu'un indice : une
route par défaut présente ou absente, sans aucun envoi de données.
"""

from __future__ import annotations

import hashlib
import itertools
import json
import re
import shutil
import socket
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from argus.config import Paths
from argus.core import audit, clock, security
from argus.core.authz import Actor
from argus.core.errors import IntegrityFailure, NotFound, ValidationError
from argus.core.models import AuditEntry
from argus.core.operations import operation
from argus.formation import grille, notation, paquet, promotion
from argus.services.exercise import FORMAT_CORRECTION, parse_answers

FORMAT_RENDU = "argus-df-rendu/1"
FORMAT_SCEAU = "argus-df-sceau-rendu/1"
FORMAT_JOURNAL = "argus-df-journal/1"
RENDU, SCEAU, CONSTATATIONS, JOURNAL, PIECES = "rendu.json", "sceau.json", "constatations.json", "journal.json", "rapport"
TOLERANCE_MIN = 15
TAILLE_JSON_MAX = 64 * 1024 * 1024
_HORODATAGE = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z", re.ASCII)
_SHA256 = re.compile(r"[0-9a-f]{64}", re.ASCII)


def code(hexdigest: str) -> str:
    """80 bits d'une empreinte, en 5 groupes de 4 : assez court pour être dicté."""
    h = hexdigest[:20].upper()
    return "-".join(h[i : i + 4] for i in range(0, 20, 4))


def inerte(texte: str) -> str:
    """Sans caractère de contrôle : un texte du candidat ne peut pas imiter une ligne d'ARGUS."""
    return "".join(c if c.isprintable() else "\N{REPLACEMENT CHARACTER}" for c in texte)


def _code_normal(texte: str) -> str:
    return "".join(c for c in texte.upper() if c not in "- \t\r\n")


def instant(ts: str) -> datetime:
    """Horodatage du journal (ou ISO 8601 en UTC, « Z » final) en datetime UTC."""
    s = ts.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        raise ValidationError(f"Horodatage illisible : {ts!r} (ISO 8601 attendu, ex. 2026-12-18T09:00:00Z).") from None
    if dt.tzinfo is None:
        raise ValidationError(f"Horodatage sans fuseau : {ts!r} (préciser Z pour UTC).")
    try:
        return dt.astimezone(UTC)
    except OverflowError:
        raise ValidationError(f"Horodatage hors plage : {ts!r}.") from None


def nom_de_piece(nom: str) -> bool:
    """Nom de fichier simple, sans chemin ni caractère réservé : un rendu scellé sous Linux doit se
    vérifier sous Windows, et un nom ne doit jamais désigner un fichier hors du rendu."""
    return bool(nom) and nom not in (".", "..") and nom.isprintable() and not set(nom) & set('/\\:*?"<>|') and nom[-1] not in ". "


def reseau() -> str:
    """Indice d'isolement : une route vers l'extérieur existe-t-elle ? Un « connect » UDP vers
    une adresse de documentation (192.0.2.1) ne fait que chercher la route : aucun paquet ne part."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 9))
        return "route_presente"
    except OSError:
        return "aucune_route"
    finally:
        s.close()


def _params(e: AuditEntry) -> dict:
    return json.loads(e.params)


def _entries(db: Session, action: str, package_sha256: str) -> list[AuditEntry]:
    rows = db.scalars(select(AuditEntry).where(AuditEntry.action == action, AuditEntry.outcome == "ok").order_by(AuditEntry.seq))
    return [e for e in rows if _params(e).get("paquet_sha256") == package_sha256]


@dataclass(frozen=True)
class ExamSession:
    scenario: str
    variante: str | None
    candidat: str
    compte: str
    paquet_sha256: str
    duree_min: int
    debut: str
    debut_seq: int
    code_debut: str
    fin: str | None = None
    code_fin: str | None = None

    @property
    def limite(self) -> datetime:
        return instant(self.debut) + timedelta(minutes=self.duree_min)


def _session(db: Session, package_sha256: str) -> ExamSession | None:
    starts = _entries(db, "exam.start", package_sha256)
    if not starts:
        return None
    s = starts[0]
    p = _params(s)
    ends = _entries(db, "exam.finish", package_sha256)
    fin = _params(ends[0]) if ends else None
    return ExamSession(p["scenario"], p.get("variante"), p["candidat"], s.actor, package_sha256, p["duree_min"], s.ts, s.seq,
                       code(s.entry_hash), fin["fin"] if fin else None, fin["code_fin"] if fin else None)  # fmt: skip


def _exam_package(package_dir: Path) -> paquet.Paquet:
    p = paquet.ouvrir(package_dir)
    if not p.examen:
        raise ValidationError("Ce paquet est un exercice d'entraînement, pas un sujet d'examen : utilisez « argus-df exercice ».")
    return p


# --- poste du candidat -----------------------------------------------------------------------------


def start(db: Session, actor: Actor | None, paths: Paths, package_dir: Path) -> ExamSession:
    with operation(db, actor, "exam.start", params={"paquet": str(package_dir)}) as op:
        p = _exam_package(package_dir)
        deja = _session(db, p.sha256)
        if deja is not None:
            raise ValidationError(f"La session d'examen de ce sujet a déjà été ouverte le {deja.debut[:19]} UTC : elle ne s'ouvre qu'une fois.")
        public_key = security.load_public_key(paths.public_key)
        ex = p.examen
        op.params = {
            "paquet_sha256": p.sha256,
            "scenario": p.scenario["id"],
            "variante": p.scenario.get("variante"),
            "candidat": ex["candidat"],
            "duree_min": ex["duree_min"],
            "cle_publique": security.public_raw_hex(public_key),
            "reseau": reseau(),
        }
        op.detail = f"Examen {p.scenario['id']} commencé, candidat {ex['candidat']}, durée {ex['duree_min']} min"
    return _session(db, p.sha256)


def status(db: Session, actor: Actor | None, package_dir: Path) -> ExamSession:
    with operation(db, actor, "exam.status", params={"paquet": str(package_dir)}) as op:
        p = _exam_package(package_dir)
        s = _session(db, p.sha256)
        if s is None:
            raise NotFound("Aucune session ouverte pour ce sujet : lancez « argus-df examen commencer ».")
        op.params.update(paquet_sha256=p.sha256)
        op.detail = f"Examen {s.scenario} : {'terminé' if s.fin else 'en cours'}"
    return s


@dataclass(frozen=True)
class Rendu:
    dossier: Path
    manifeste: dict
    code_fin: str
    hors_delai: bool
    sans_reponse: tuple[str, ...]


def _export_journal(db: Session) -> dict:
    entrees = [audit.entry_fields(e) | {"entry_hash": e.entry_hash} for e in db.scalars(select(AuditEntry).order_by(AuditEntry.seq))]
    return {"format": FORMAT_JOURNAL, "entrees": entrees}


def _ecrire_json(path: Path, data: dict) -> bytes:
    raw = (json.dumps(data, indent=1, ensure_ascii=False) + "\n").encode("utf-8")
    path.write_bytes(raw)
    return raw


def sceller_message(rendu_sha256: str) -> bytes:
    return f"ARGUS-DF-RENDU|v1|{rendu_sha256}".encode()


def finish(
    db: Session,
    actor: Actor | None,
    paths: Paths,
    package_dir: Path,
    answers: Path,
    dest: Path,
    passphrase: str,
    pieces: list[Path] = (),
) -> Rendu:
    with operation(db, actor, "exam.finish", params={"paquet": str(package_dir), "vers": str(dest)}) as op:
        p = _exam_package(package_dir)
        s = _session(db, p.sha256)
        if s is None:
            raise NotFound("Aucune session ouverte pour ce sujet : lancez « argus-df examen commencer ».")
        if s.fin is not None:
            raise ValidationError(f"Cette session est déjà terminée (rendu scellé le {s.fin[:19]} UTC, code {s.code_fin}).")
        if actor is None or actor.username != s.compte:
            raise ValidationError(f"La session a été ouverte par le compte {s.compte} : lui seul peut la terminer.")
        if not Path(answers).is_file():
            raise NotFound(f"Fichier de constatations introuvable : {answers}")
        raw = Path(answers).read_bytes()
        _, missing = parse_answers(p.scenario, raw)
        noms = [Path(x).name for x in pieces]
        for x in pieces:
            if not Path(x).is_file():
                raise NotFound(f"Pièce du rapport introuvable : {x}")
        refuses = [n for n in noms if not nom_de_piece(n)]
        if refuses:
            raise ValidationError(f"Nom de pièce refusé : {refuses[0]!r} (sans / \\ : * ? \" < > | ni caractère de contrôle).")
        if len({n.casefold() for n in noms}) != len(noms):
            raise ValidationError("Deux pièces du rapport portent le même nom.")
        start_entry = db.get(AuditEntry, s.debut_seq)
        private_key = security.load_private_key(paths.private_key, passphrase)
        public_hex = security.public_raw_hex(private_key.public_key())
        if public_hex != _params(start_entry)["cle_publique"]:
            raise IntegrityFailure("La clé de signature de l'installation n'est plus celle de l'ouverture de session.")
        dest = Path(dest)
        if dest.exists() and any(dest.iterdir()):
            raise ValidationError(f"{dest} n'est pas vide : le rendu s'écrit dans un dossier neuf.")

        dest.mkdir(parents=True, exist_ok=True)
        (dest / CONSTATATIONS).write_bytes(raw)
        for x in pieces:
            (dest / PIECES).mkdir(exist_ok=True)
            shutil.copyfile(x, dest / PIECES / Path(x).name)
        journal = _export_journal(db)
        _ecrire_json(dest / JOURNAL, journal)
        tete = journal["entrees"][-1]
        fin = clock.now_iso()
        hors_delai = instant(fin) > s.limite
        fichiers = {CONSTATATIONS: paquet.sha256_fichier(dest / CONSTATATIONS)}
        for nom in sorted(noms):
            fichiers[f"{PIECES}/{nom}"] = paquet.sha256_fichier(dest / PIECES / nom)
        fichiers[JOURNAL] = paquet.sha256_fichier(dest / JOURNAL)
        manifeste = {
            "format": FORMAT_RENDU,
            "paquet_sha256": p.sha256,
            "scenario": p.scenario["id"],
            "variante": p.scenario.get("variante"),
            "candidat": s.candidat,
            "compte": s.compte,
            "cle_publique": public_hex,
            "duree_min": s.duree_min,
            "debut": {"seq": s.debut_seq, "ts": s.debut, "entry_hash": start_entry.entry_hash},
            "fin": fin,
            "hors_delai": hors_delai,
            "reseau": reseau(),
            "sans_reponse": list(missing),
            "journal": {"entrees": len(journal["entrees"]), "tete_seq": tete["seq"], "tete_hash": tete["entry_hash"]},
            "fichiers": fichiers,
        }
        rendu_sha = hashlib.sha256(_ecrire_json(dest / RENDU, manifeste)).hexdigest()
        sceau = {
            "format": FORMAT_SCEAU,
            "rendu_sha256": rendu_sha,
            "signature": private_key.sign(sceller_message(rendu_sha)).hex(),
            "cle_publique": public_hex,
        }
        _ecrire_json(dest / SCEAU, sceau)
        code_fin = code(hashlib.sha256(paquet.canonique(sceau)).hexdigest())
        op.params = {"paquet_sha256": p.sha256, "scenario": p.scenario["id"], "candidat": s.candidat, "fin": fin,
                     "rendu_sha256": rendu_sha, "code_fin": code_fin, "hors_delai": hors_delai}  # fmt: skip
        op.detail = f"Rendu de l'examen {p.scenario['id']} scellé ({'HORS DÉLAI' if hors_delai else 'dans le délai'}), code {code_fin}"
    return Rendu(dest, manifeste, code_fin, hors_delai, missing)


# --- examinateur -----------------------------------------------------------------------------------


@dataclass
class Verification:
    controles: list[str] = field(default_factory=list)
    problemes: list[str] = field(default_factory=list)
    avertissements: list[str] = field(default_factory=list)
    manifeste: dict | None = None
    rendu_sha256: str | None = None

    @property
    def ok(self) -> bool:
        return not self.problemes

    def as_dict(self) -> dict:
        return {"ok": self.ok, "rendu_sha256": self.rendu_sha256, "controles": self.controles,
                "problemes": self.problemes, "avertissements": self.avertissements}  # fmt: skip


def _lire_json(path: Path, v: Verification) -> tuple[dict | None, bytes | None]:
    if not path.is_file():
        v.problemes.append(f"{path.name} absent du rendu.")
        return None, None
    if path.stat().st_size > TAILLE_JSON_MAX:
        v.problemes.append(f"{path.name} démesuré ({path.stat().st_size} octets) : non lu.")
        return None, None
    raw = path.read_bytes()
    try:
        data = paquet.lire_json_strict(raw)
    except ValueError:
        v.problemes.append(f"{path.name} illisible.")
        return None, raw
    if not isinstance(data, dict):
        v.problemes.append(f"{path.name} : un objet JSON est attendu.")
        return None, raw
    return data, raw


def _entier(x) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)


def _sha256(x) -> bool:
    return isinstance(x, str) and _SHA256.fullmatch(x) is not None


def _horodatage(x) -> bool:
    """Forme exacte écrite par ARGUS : l'ordre des textes y est l'ordre du temps."""
    if not isinstance(x, str) or not _HORODATAGE.fullmatch(x):
        return False
    try:
        instant(x)
    except ValidationError:
        return False
    return True


def _nom_scelle(x: str) -> bool:
    return x in (CONSTATATIONS, JOURNAL) or (x.startswith(f"{PIECES}/") and nom_de_piece(x[len(PIECES) + 1 :]))


def _defauts_de_structure(m: dict, sceau: dict) -> list[str]:
    """Champs du manifeste et du sceau absents ou d'un autre type que celui qu'écrit « terminer »."""
    debut = m.get("debut") if isinstance(m.get("debut"), dict) else {}
    journal = m.get("journal") if isinstance(m.get("journal"), dict) else {}
    fichiers = m.get("fichiers")
    conforme = {
        **{k: isinstance(m.get(k), str) for k in ("scenario", "candidat", "compte", "reseau")},
        "variante": m.get("variante") is None or isinstance(m["variante"], str),
        "paquet_sha256": _sha256(m.get("paquet_sha256")),
        "cle_publique": _sha256(m.get("cle_publique")),
        "duree_min": _entier(m.get("duree_min")),
        "debut": _entier(debut.get("seq")) and _horodatage(debut.get("ts")) and _sha256(debut.get("entry_hash")),
        "fin": _horodatage(m.get("fin")),
        "hors_delai": isinstance(m.get("hors_delai"), bool),
        "sans_reponse": isinstance(m.get("sans_reponse"), list) and all(isinstance(x, str) for x in m["sans_reponse"]),
        "journal": _entier(journal.get("entrees")) and _entier(journal.get("tete_seq")) and _sha256(journal.get("tete_hash")),
        "fichiers": isinstance(fichiers, dict) and all(_sha256(x) for x in fichiers.values()),
        "sceau.rendu_sha256": _sha256(sceau.get("rendu_sha256")),
        "sceau.cle_publique": _sha256(sceau.get("cle_publique")),
        "sceau.signature": isinstance(sceau.get("signature"), str),
    }
    return [k for k, ok in conforme.items() if not ok]


def _entree_lisible(e) -> bool:
    if not isinstance(e, dict) or not all(k in e for k in audit.HASHED_FIELDS):
        return False
    if not (_entier(e["seq"]) and _horodatage(e["ts"]) and _sha256(e.get("entry_hash"))):
        return False
    if not all(isinstance(e[k], str) for k in ("actor", "action", "outcome", "params", "prev_hash")):
        return False
    try:
        return isinstance(paquet.lire_json_strict(e["params"].encode("utf-8")), dict)
    except ValueError:
        return False


def _verifier_journal(m: dict, journal: dict, p: paquet.Paquet, v: Verification) -> None:
    entrees = journal.get("entrees")
    if journal.get("format") != FORMAT_JOURNAL or not isinstance(entrees, list) or not entrees:
        v.problemes.append("Journal exporté : format non reconnu ou vide.")
        return
    attendu_seq, precedent, casses = 1, audit.GENESIS, []
    for e in entrees:
        if not _entree_lisible(e):
            casses.append(f"entrée {attendu_seq} incomplète ou mal formée")
            break
        champs = {k: e[k] for k in audit.HASHED_FIELDS}
        if e["seq"] != attendu_seq:
            casses.append(f"séquence {attendu_seq} attendue, {e['seq']} trouvée")
        if e["prev_hash"] != precedent:
            casses.append(f"entrée {e['seq']} : chaînage rompu")
        if audit.compute_hash(champs) != e.get("entry_hash"):
            casses.append(f"entrée {e['seq']} : contenu modifié après écriture")
        attendu_seq, precedent = e["seq"] + 1, e.get("entry_hash")
    if casses:
        v.problemes.append("Journal exporté altéré : " + " ; ".join(casses[:5]) + (" ; ..." if len(casses) > 5 else "") + ".")
        return
    tete = entrees[-1]
    j = m["journal"]
    if (tete["seq"], tete["entry_hash"], len(entrees)) != (j.get("tete_seq"), j.get("tete_hash"), j.get("entrees")):
        v.problemes.append("Journal exporté : sa tête ne correspond pas à celle que le rendu a scellée.")
        return
    v.controles.append(f"Journal exporté : {len(entrees)} entrées, chaîne intègre de la première à la tête scellée")

    debut = m["debut"]
    par_seq = {e["seq"]: e for e in entrees}
    s = par_seq.get(debut.get("seq"))
    if s is None or s["entry_hash"] != debut.get("entry_hash") or s["ts"] != debut.get("ts"):
        v.problemes.append("Ouverture de session : l'entrée annoncée par le rendu n'est pas dans le journal.")
        return
    sp = json.loads(s["params"])
    attendu = {"action": "exam.start", "outcome": "ok", "paquet_sha256": p.sha256, "cle_publique": m["cle_publique"],
               "candidat": p.examen["candidat"], "duree_min": p.examen["duree_min"], "actor": m["compte"]}  # fmt: skip
    trouve = {"action": s["action"], "outcome": s["outcome"], "actor": s["actor"]} | {k: sp.get(k) for k in attendu if k in sp}
    ecarts = [k for k in attendu if trouve.get(k) != attendu[k]]
    if ecarts:
        v.problemes.append(f"Ouverture de session : {', '.join(ecarts)} ne correspond(ent) pas au sujet et au rendu.")
        return
    autres = [e["seq"] for e in entrees if e["action"] == "exam.start" and e["seq"] != s["seq"]
              and e["outcome"] == "ok" and json.loads(e["params"]).get("paquet_sha256") == p.sha256]  # fmt: skip
    if autres:
        v.problemes.append(f"Journal : session de ce sujet ouverte plusieurs fois (entrées {autres}).")
    v.controles.append(f"Session ouverte à l'entrée {s['seq']} pour le candidat {sp['candidat']}, avec la clé qui signe le rendu")

    apres = [e for e in entrees if e["seq"] >= s["seq"]]
    fin = m["fin"]
    desordre = [e["seq"] for a, e in itertools.pairwise(apres) if e["ts"] < a["ts"]]
    hors = [e["seq"] for e in apres if e["ts"] > fin]
    if desordre or hors:
        v.problemes.append(f"Horaires du journal incohérents : entrées {(desordre + hors)[:5]} hors de l'ordre du temps "
                           "ou après la fin déclarée.")  # fmt: skip
    etrangers = sorted({e["actor"] for e in apres if e["actor"] not in (m["compte"], "-")})
    if etrangers:
        v.avertissements.append(f"Pendant la session, d'autres comptes ont agi sur le poste : {', '.join(etrangers)}.")
    if sp.get("reseau") == "route_presente":
        v.avertissements.append("À l'ouverture de session, le poste avait une route réseau vers l'extérieur.")


def verify_rendu(
    rendu_dir: Path,
    p: paquet.Paquet,
    code_debut: str | None = None,
    code_fin: str | None = None,
    recu_debut: str | None = None,
    recu_fin: str | None = None,
    tolerance_min: int = TOLERANCE_MIN,
) -> Verification:
    """Contrôle complet d'un rendu contre le sujet ; ne lève pas d'exception pour un rendu non
    conforme : chaque écart est un problème du résultat. Le candidat maîtrise chaque octet du
    rendu : rien n'y est tenu pour bien formé."""
    v = Verification()
    recus = {"début": instant(recu_debut) if recu_debut else None, "fin": instant(recu_fin) if recu_fin else None}
    try:
        _controler(v, Path(rendu_dir), p, {"début": code_debut, "fin": code_fin}, recus, tolerance_min)
    except (TypeError, ValueError, LookupError, AttributeError, ArithmeticError, RecursionError) as exc:
        # Filet : une malformation que les contrôles de structure n'ont pas prévue reste un refus.
        v.problemes.append(f"Rendu mal formé, contrôle interrompu ({type(exc).__name__}).")
    for liste in (v.controles, v.problemes, v.avertissements):
        liste[:] = [inerte(x) for x in liste]
    return v


def _controler(
    v: Verification, rendu_dir: Path, p: paquet.Paquet, codes: dict[str, str | None],
    recus: dict[str, datetime | None], tolerance_min: int,
) -> Verification:  # fmt: skip
    if not p.examen:
        v.problemes.append("Ce paquet est un exercice, pas un sujet d'examen.")
        return v
    liens = [f for f in rendu_dir.rglob("*") if f.is_symlink() or f.is_junction()]
    if liens:
        v.problemes.append(f"Le rendu contient un lien ({liens[0].relative_to(rendu_dir).as_posix()}) : seuls des fichiers sont admis.")
        return v
    m, raw = _lire_json(rendu_dir / RENDU, v)
    sceau, _ = _lire_json(rendu_dir / SCEAU, v)
    if m is None or sceau is None:
        return v
    if m.get("format") != FORMAT_RENDU or sceau.get("format") != FORMAT_SCEAU:
        v.problemes.append("Format de rendu non pris en charge.")
        return v
    defauts = _defauts_de_structure(m, sceau)
    if defauts:
        v.problemes.append(f"Rendu mal formé : {', '.join(defauts)} absent(s) ou de type inattendu.")
        return v
    v.manifeste = m
    v.rendu_sha256 = hashlib.sha256(raw).hexdigest()

    # 1. Sceau : le manifeste est celui qui a été signé, par la clé de la session.
    if sceau.get("rendu_sha256") != v.rendu_sha256:
        v.problemes.append("rendu.json modifié après sa signature (empreinte différente du sceau).")
    try:
        cle = security.public_key_from_hex(sceau["cle_publique"])
        signe = security.verify_signature(cle, sceau["signature"], sceller_message(sceau["rendu_sha256"]))
    except ValueError:
        signe = False
    if not signe:
        v.problemes.append("Signature du rendu invalide.")
    elif sceau["cle_publique"] != m.get("cle_publique"):
        v.problemes.append("Le rendu est signé par une autre clé que celle qu'il déclare.")
    else:
        v.controles.append(f"Signature Ed25519 valide (clé {security.fingerprint(cle)[:16]}…)")

    # 2. Fichiers : chacun a l'empreinte scellée ; aucun fichier ajouté.
    scelles = m["fichiers"]
    refuses = [nom for nom in scelles if not _nom_scelle(nom)]
    if refuses:  # jamais ouvert : un nom peut désigner un autre fichier, ou un partage réseau
        v.problemes.append(f"Nom de fichier scellé refusé : {refuses[0]!r}.")
        return v
    avant = len(v.problemes)
    for nom in (CONSTATATIONS, JOURNAL):
        if nom not in scelles:
            v.problemes.append(f"{nom} ne figure pas parmi les fichiers scellés.")
    for nom, empreinte in sorted(scelles.items()):
        f = rendu_dir / nom
        if not f.is_file():
            v.problemes.append(f"{nom} absent du rendu.")
        elif paquet.sha256_fichier(f) != empreinte:
            v.problemes.append(f"{nom} modifié après le scellement (empreinte différente).")
    presents = {f.relative_to(rendu_dir).as_posix() for f in rendu_dir.rglob("*") if f.is_file()} - {RENDU, SCEAU}
    for nom in sorted(presents - set(scelles)):
        v.problemes.append(f"{nom} : fichier ajouté au rendu après le scellement.")
    if len(v.problemes) == avant:
        v.controles.append(f"{len(scelles)} fichier(s) conformes à leur empreinte scellée")

    # 3. Sujet : le rendu porte sur ce paquet, pour ce candidat.
    attendu = {"paquet_sha256": p.sha256, "scenario": p.scenario["id"], "variante": p.scenario.get("variante"),
               "candidat": p.examen["candidat"], "duree_min": p.examen["duree_min"]}  # fmt: skip
    ecarts = [k for k, val in attendu.items() if m.get(k) != val]
    if ecarts:
        v.problemes.append(f"Le rendu ne porte pas sur ce sujet : {', '.join(ecarts)} différent(s).")
        return v
    v.controles.append(f"Rendu du sujet {m['scenario']} {m.get('variante') or ''} pour le candidat {m['candidat']}".replace("  ", " "))

    # 4. Journal et session.
    if JOURNAL in scelles and (rendu_dir / JOURNAL).is_file():
        journal, _ = _lire_json(rendu_dir / JOURNAL, v)
        if journal is not None:
            _verifier_journal(m, journal, p, v)

    # 5. Horaires : durée, puis heures de réception des codes.
    debut, fin = instant(m["debut"]["ts"]), instant(m["fin"])
    utilise = (fin - debut).total_seconds() / 60
    if utilise < 0:
        v.problemes.append("Fin déclarée avant le début.")
    elif utilise > m["duree_min"]:
        v.problemes.append(f"Rendu hors délai : {utilise:.0f} min utilisées pour {m['duree_min']} autorisées.")
    else:
        v.controles.append(f"Durée : {utilise:.0f} min sur {m['duree_min']} autorisées")
    if m.get("reseau") == "route_presente":
        v.avertissements.append("Au scellement, le poste avait une route réseau vers l'extérieur.")
    for nom, heure in (("début", debut), ("fin", fin)):
        recu = recus[nom]
        if recu is None:
            v.avertissements.append(f"Heure de réception du code de {nom} non fournie : l'heure de {nom} n'est attestée que par le poste du candidat.")
            continue
        ecart = abs((recu - heure).total_seconds()) / 60
        if ecart > tolerance_min:
            v.problemes.append(f"Heure de {nom} déclarée {heure:%H:%M:%S} UTC, code reçu à {recu:%H:%M:%S} UTC : écart de {ecart:.0f} min.")
        else:
            v.controles.append(f"Heure de {nom} conforme à la réception du code (écart {ecart:.0f} min, tolérance {tolerance_min})")

    # 6. Codes transmis au surveillant.
    attendus = {"début": code(m["debut"]["entry_hash"]), "fin": code(hashlib.sha256(paquet.canonique(sceau)).hexdigest())}
    for nom, donne in codes.items():
        if donne is None:
            v.avertissements.append(f"Code de {nom} non fourni : non confronté.")
        elif _code_normal(donne) != _code_normal(attendus[nom]):
            v.problemes.append(f"Code de {nom} différent de celui reçu par le surveillant : le rendu n'est pas celui annoncé.")
        else:
            v.controles.append(f"Code de {nom} conforme ({attendus[nom]})")

    # 7. Constatations lisibles pour ce sujet.
    f = rendu_dir / CONSTATATIONS
    if CONSTATATIONS in scelles and f.is_file():
        if f.stat().st_size > TAILLE_JSON_MAX:
            v.problemes.append(f"{CONSTATATIONS} démesuré ({f.stat().st_size} octets) : non lu.")
            return v
        try:
            parse_answers(p.scenario, f.read_bytes())
        except ValidationError as exc:
            v.problemes.append(f"Constatations : {exc}")
    return v


def verify(
    db: Session, actor: Actor | None, rendu_dir: Path, package_dir: Path, **kwargs
) -> Verification:
    with operation(db, actor, "exam.verify", params={"rendu": str(rendu_dir), "paquet": str(package_dir)}) as op:
        p = paquet.ouvrir(package_dir)
        v = verify_rendu(rendu_dir, p, **kwargs)
        op.params.update(paquet_sha256=p.sha256, rendu_sha256=v.rendu_sha256, problemes=len(v.problemes),
                         candidat=(v.manifeste or {}).get("candidat"))  # fmt: skip
        op.outcome = "ok" if v.ok else "discordance"
        op.detail = "Rendu conforme" if v.ok else f"Rendu non conforme : {len(v.problemes)} problème(s)"
    return v


@dataclass(frozen=True)
class ExamCorrection:
    verification: Verification
    bilan: notation.Bilan
    document: dict

    def to_json(self) -> str:
        return json.dumps(self.document, indent=1, ensure_ascii=False) + "\n"


def _lire_feuille(p: paquet.Paquet, v: Verification, notes: dict) -> tuple[dict, dict]:
    if notes["format"] != grille.FORMAT_NOTES:
        raise ValidationError("Feuille de notes : format non pris en charge.")
    try:
        return grille.lire(p.scenario, notes, p.examen["candidat"], v.rendu_sha256)
    except ValueError as exc:
        raise ValidationError(f"Feuille de notes : {exc}.") from None


def sheet(db: Session, actor: Actor | None, rendu_dir: Path, package_dir: Path, dest: Path) -> dict:
    """Feuille de notes vierge du correcteur, liée à ce rendu. N'écrase jamais une feuille."""
    with operation(db, actor, "exam.sheet", params={"rendu": str(rendu_dir), "paquet": str(package_dir), "vers": str(dest)}) as op:
        p = paquet.ouvrir(package_dir)
        v = verify_rendu(rendu_dir, p)
        if not v.ok:
            raise IntegrityFailure("Rendu non conforme, pas de feuille de notes : " + " ; ".join(v.problemes))
        try:
            feuille = grille.feuille(p.scenario, p.examen["candidat"], v.rendu_sha256)
            with open(dest, "x", encoding="utf-8", newline="\n") as out:
                out.write(json.dumps(feuille, indent=2, ensure_ascii=False) + "\n")
        except ValueError as exc:
            raise ValidationError(str(exc)) from None
        except FileExistsError:
            raise ValidationError(f"{dest} existe déjà : une feuille de notes ne s'écrase pas.") from None
        op.params.update(paquet_sha256=p.sha256, rendu_sha256=v.rendu_sha256)
        op.detail = f"Feuille de notes du candidat {p.examen['candidat']} ({p.scenario['id']})"
    return feuille


def cohort(db: Session, actor: Actor | None, corrections_dir: Path) -> dict:
    """Bilan d'une promotion à partir des documents écrits par « examen corriger --vers »."""
    with operation(db, actor, "exam.cohort", params={"dossier": str(corrections_dir)}) as op:
        fichiers = sorted(Path(corrections_dir).glob("*.json"))
        docs = []
        for f in fichiers:
            try:
                d = paquet.lire_json_strict(f.read_bytes())
            except ValueError as exc:
                raise ValidationError(f"{f.name} illisible : {exc}.") from None
            if not isinstance(d, dict) or d.get("format") != FORMAT_CORRECTION or "examen" not in d:
                raise ValidationError(f"{f.name} n'est pas une correction d'examen : ce dossier ne doit contenir qu'elles.")
            docs.append(d)
        if not docs:
            raise NotFound(f"Aucune correction (*.json) dans {corrections_dir}.")
        try:
            bilan = promotion.dresser(docs)
        except ValueError as exc:
            raise ValidationError(f"Bilan impossible : {exc}.") from None
        except (KeyError, TypeError, AttributeError, IndexError, ZeroDivisionError) as exc:
            raise ValidationError(f"Bilan impossible : correction incomplète ou mal formée ({type(exc).__name__}).") from None
        op.params.update(corrections=len(docs))
        op.detail = f"Bilan de promotion : {len(docs)} correction(s)"
    return bilan


def grade(
    db: Session,
    actor: Actor | None,
    rendu_dir: Path,
    package_dir: Path,
    key: str,
    human_notes: dict | None = None,
    **kwargs,
) -> ExamCorrection:
    with operation(db, actor, "exam.grade", params={"rendu": str(rendu_dir), "paquet": str(package_dir)}) as op:
        p = paquet.ouvrir(package_dir)
        v = verify_rendu(rendu_dir, p, **kwargs)
        op.params.update(paquet_sha256=p.sha256, rendu_sha256=v.rendu_sha256)
        if not v.ok:
            raise IntegrityFailure("Rendu non conforme, il ne sera pas corrigé : " + " ; ".join(v.problemes))
        secret = paquet.dechiffrer(p, paquet.lire_cle(key))
        details: dict = {}
        if isinstance(human_notes, dict) and "format" in human_notes:
            human_notes, details = _lire_feuille(p, v, human_notes)
        answers, missing = parse_answers(p.scenario, (Path(rendu_dir) / CONSTATATIONS).read_bytes())
        try:
            bilan = notation.noter(secret["scenario"], secret["verite"], answers, human_notes)
        except ValueError as exc:
            raise ValidationError(str(exc)) from None
        m = v.manifeste
        document = {
            "format": FORMAT_CORRECTION,
            "titre": p.scenario["titre"],
            "paquet_sha256": p.sha256,
            "examen": {"candidat": m["candidat"], "variante": m.get("variante"), "rendu_sha256": v.rendu_sha256,
                       "debut": m["debut"]["ts"], "fin": m["fin"], "duree_min": m["duree_min"],
                       "avertissements": v.avertissements},  # fmt: skip
            "soumission": {"sha256": m["fichiers"][CONSTATATIONS], "sans_reponse": list(missing)},
            "notes_humaines": dict(sorted((human_notes or {}).items())),
            "grille": details,
        } | bilan.as_dict()
        obtenus, points = bilan.total
        op.params.update(candidat=m["candidat"], verdict=bilan.verdict, obtenus=obtenus, points=points)
        op.detail = f"Examen {m['scenario']} du candidat {m['candidat']} corrigé : {bilan.verdict}, {obtenus:g}/{points:g} points"
    return ExamCorrection(v, bilan, document)
