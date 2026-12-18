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
from argus.formation import notation, paquet
from argus.services.exercise import FORMAT_CORRECTION, parse_answers

FORMAT_RENDU = "argus-df-rendu/1"
FORMAT_SCEAU = "argus-df-sceau-rendu/1"
FORMAT_JOURNAL = "argus-df-journal/1"
RENDU, SCEAU, CONSTATATIONS, JOURNAL, PIECES = "rendu.json", "sceau.json", "constatations.json", "journal.json", "rapport"
TOLERANCE_MIN = 15


def code(hexdigest: str) -> str:
    """80 bits d'une empreinte, en 5 groupes de 4 : assez court pour être dicté."""
    h = hexdigest[:20].upper()
    return "-".join(h[i : i + 4] for i in range(0, 20, 4))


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
    return dt.astimezone(UTC)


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
        if len(set(noms)) != len(noms):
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
    raw = path.read_bytes()
    try:
        return json.loads(raw.decode("utf-8")), raw
    except (UnicodeDecodeError, json.JSONDecodeError):
        v.problemes.append(f"{path.name} illisible.")
        return None, raw


def _verifier_journal(m: dict, journal: dict, p: paquet.Paquet, v: Verification) -> None:
    entrees = journal.get("entrees") if isinstance(journal, dict) else None
    if journal.get("format") != FORMAT_JOURNAL or not isinstance(entrees, list) or not entrees:
        v.problemes.append("Journal exporté : format non reconnu ou vide.")
        return
    attendu_seq, precedent, casses = 1, audit.GENESIS, []
    for e in entrees:
        try:
            champs = {k: e[k] for k in audit.HASHED_FIELDS}
        except (KeyError, TypeError):
            casses.append(f"entrée {e.get('seq') if isinstance(e, dict) else '?'} incomplète")
            break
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
    j = m.get("journal", {})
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
    conforme : chaque écart est un problème du résultat."""
    v = Verification()
    rendu_dir = Path(rendu_dir)
    if not p.examen:
        v.problemes.append("Ce paquet est un exercice, pas un sujet d'examen.")
        return v
    m, raw = _lire_json(rendu_dir / RENDU, v)
    sceau, _ = _lire_json(rendu_dir / SCEAU, v)
    if m is None or sceau is None:
        return v
    if m.get("format") != FORMAT_RENDU or sceau.get("format") != FORMAT_SCEAU:
        v.problemes.append("Format de rendu non pris en charge.")
        return v
    v.manifeste = m
    v.rendu_sha256 = hashlib.sha256(raw).hexdigest()

    # 1. Sceau : le manifeste est celui qui a été signé, par la clé de la session.
    if sceau.get("rendu_sha256") != v.rendu_sha256:
        v.problemes.append("rendu.json modifié après sa signature (empreinte différente du sceau).")
    try:
        cle = security.public_key_from_hex(sceau.get("cle_publique", ""))
        signe = security.verify_signature(cle, sceau.get("signature", ""), sceller_message(sceau.get("rendu_sha256", "")))
    except ValueError:
        signe = False
    if not signe:
        v.problemes.append("Signature du rendu invalide.")
    elif sceau["cle_publique"] != m.get("cle_publique"):
        v.problemes.append("Le rendu est signé par une autre clé que celle qu'il déclare.")
    else:
        v.controles.append(f"Signature Ed25519 valide (clé {security.fingerprint(cle)[:16]}…)")

    # 2. Fichiers : chacun a l'empreinte scellée ; aucun fichier ajouté.
    scelles = dict(m.get("fichiers", {}))
    avant = len(v.problemes)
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
    else:
        v.problemes.append("Le rendu ne contient pas le journal d'audit.")

    # 5. Horaires : durée, puis heures de réception des codes.
    try:
        debut, fin = instant(m["debut"]["ts"]), instant(m["fin"])
    except (KeyError, ValidationError):
        v.problemes.append("Horaires du rendu illisibles.")
        return v
    utilise = (fin - debut).total_seconds() / 60
    if utilise < 0:
        v.problemes.append("Fin déclarée avant le début.")
    elif utilise > m["duree_min"]:
        v.problemes.append(f"Rendu hors délai : {utilise:.0f} min utilisées pour {m['duree_min']} autorisées.")
    else:
        v.controles.append(f"Durée : {utilise:.0f} min sur {m['duree_min']} autorisées")
    if m.get("reseau") == "route_presente":
        v.avertissements.append("Au scellement, le poste avait une route réseau vers l'extérieur.")
    for nom, recu, heure in (("début", recu_debut, debut), ("fin", recu_fin, fin)):
        if recu is None:
            v.avertissements.append(f"Heure de réception du code de {nom} non fournie : l'heure de {nom} n'est attestée que par le poste du candidat.")
            continue
        ecart = abs((instant(recu) - heure).total_seconds()) / 60
        if ecart > tolerance_min:
            v.problemes.append(f"Heure de {nom} déclarée {heure:%H:%M:%S} UTC, code reçu à {instant(recu):%H:%M:%S} UTC : écart de {ecart:.0f} min.")
        else:
            v.controles.append(f"Heure de {nom} conforme à la réception du code (écart {ecart:.0f} min, tolérance {tolerance_min})")

    # 6. Codes transmis au surveillant.
    attendus = {"début": code(m["debut"]["entry_hash"]), "fin": code(hashlib.sha256(paquet.canonique(sceau)).hexdigest())}
    for nom, donne in (("début", code_debut), ("fin", code_fin)):
        if donne is None:
            v.avertissements.append(f"Code de {nom} non fourni : non confronté.")
        elif _code_normal(donne) != _code_normal(attendus[nom]):
            v.problemes.append(f"Code de {nom} différent de celui reçu par le surveillant : le rendu n'est pas celui annoncé.")
        else:
            v.controles.append(f"Code de {nom} conforme ({attendus[nom]})")

    # 7. Constatations lisibles pour ce sujet.
    if (rendu_dir / CONSTATATIONS).is_file():
        try:
            parse_answers(p.scenario, (rendu_dir / CONSTATATIONS).read_bytes())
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
        } | bilan.as_dict()
        obtenus, points = bilan.total
        op.params.update(candidat=m["candidat"], verdict=bilan.verdict, obtenus=obtenus, points=points)
        op.detail = f"Examen {m['scenario']} du candidat {m['candidat']} corrigé : {bilan.verdict}, {obtenus:g}/{points:g} points"
    return ExamCorrection(v, bilan, document)
