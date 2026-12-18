"""Mode exercice (EF-71) et correction automatique (EF-75).

    ouvrir     contrôle le paquet et le présente au candidat ;
    soumettre  dépose un fichier de réponses : une copie en est gardée dans l'espace ARGUS et son
               empreinte inscrite au journal, ce qui la scelle ;
    corriger   avec la clé du formateur, compare la soumission à la vérité terrain et donne le
               résultat par bloc de compétences, chaque écart expliqué.

La correction ne porte que sur une soumission scellée : si la copie gardée ne correspond plus à
l'empreinte du journal, elle est refusée. Son résultat ne dépend que du paquet, de la soumission
et des notes du correcteur : il est identique à chaque exécution et sur chaque système (aucune
date, aucun chemin local dans le document de correction).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from argus.config import Paths
from argus.core.authz import Actor
from argus.core.errors import IntegrityFailure, NotFound, ValidationError
from argus.core.models import AuditEntry
from argus.core.operations import operation
from argus.formation import notation, paquet

FORMAT_CORRECTION = "argus-df-correction/1"


@dataclass(frozen=True)
class Submission:
    scenario: str
    number: int
    sha256: str
    path: Path
    package_sha256: str
    unanswered: tuple[str, ...]


@dataclass(frozen=True)
class Correction:
    submission: Submission
    bilan: notation.Bilan
    document: dict

    def to_json(self) -> str:
        return json.dumps(self.document, indent=1, ensure_ascii=False) + "\n"


def exercises_dir(paths: Paths) -> Path:
    return paths.home / "exercices"


def _exercise_package(package_dir: Path) -> paquet.Paquet:
    p = paquet.ouvrir(package_dir)
    if p.examen:
        raise ValidationError("Ce paquet est un sujet d'examen : il se passe avec « argus-df examen », pas en mode exercice.")
    return p


def open_exercise(db: Session, actor: Actor | None, package_dir: Path) -> paquet.Paquet:
    with operation(db, actor, "exercise.open", params={"paquet": str(package_dir)}) as op:
        p = _exercise_package(package_dir)
        op.params.update(scenario=p.scenario["id"], paquet_sha256=p.sha256)
        op.detail = f"Exercice {p.scenario['id']} ouvert : paquet intact ({len(p.manifeste['fichiers'])} fichier(s) contrôlé(s))"
    return p


def parse_answers(public: dict, raw: bytes) -> tuple[dict, tuple[str, ...]]:
    try:
        data = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValidationError(f"Fichier de réponses illisible : {exc}") from None
    if not isinstance(data, dict) or not isinstance(data.get("reponses"), dict):
        raise ValidationError("Fichier de réponses : un objet JSON avec une clé « reponses » est attendu.")
    if data.get("scenario") != public["id"]:
        raise ValidationError(f"Ces réponses portent sur le scénario {data.get('scenario')!r}, pas sur {public['id']!r}.")
    questions = {q["id"]: q for q in public["questions"]}
    unknown = [k for k in data["reponses"] if k not in questions]
    if unknown:
        raise ValidationError(f"Question(s) inconnue(s) dans les réponses : {', '.join(unknown)}.")
    human = [k for k in data["reponses"] if questions[k]["type"] == "humain"]
    if human:
        raise ValidationError(f"{', '.join(human)} : réponse attendue dans le rapport, pas dans le fichier de réponses.")
    missing = tuple(k for k, q in questions.items() if q["type"] != "humain" and k not in data["reponses"])
    return data, missing


def _submissions(db: Session, scenario: str, username: str) -> list[AuditEntry]:
    rows = db.scalars(
        select(AuditEntry).where(AuditEntry.action == "exercise.submit", AuditEntry.outcome == "ok").order_by(AuditEntry.seq)
    )
    out = []
    for e in rows:
        p = json.loads(e.params)
        if p.get("scenario") == scenario and e.actor == username:
            out.append(e)
    return out


def submit(db: Session, actor: Actor | None, paths: Paths, package_dir: Path, answers: Path) -> Submission:
    with operation(db, actor, "exercise.submit", params={"paquet": str(package_dir), "fichier": str(answers)}) as op:
        p = _exercise_package(package_dir)
        sid = p.scenario["id"]
        if not Path(answers).is_file():
            raise NotFound(f"Fichier de réponses introuvable : {answers}")
        raw = Path(answers).read_bytes()
        _, missing = parse_answers(p.scenario, raw)
        number = len(_submissions(db, sid, actor.username)) + 1
        dest = exercises_dir(paths) / sid / actor.username / f"soumission-{number:03d}.json"
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(raw)
        digest = hashlib.sha256(raw).hexdigest()
        op.params = {"scenario": sid, "paquet_sha256": p.sha256, "soumission": number, "sha256": digest,
                     "sans_reponse": list(missing)}  # fmt: skip
        op.detail = f"Soumission {number} de l'exercice {sid} scellée (SHA-256 {digest})"
    return Submission(sid, number, digest, dest, p.sha256, missing)


def grade(
    db: Session,
    actor: Actor | None,
    paths: Paths,
    package_dir: Path,
    key: str,
    number: int | None = None,
    human_notes: dict | None = None,
) -> Correction:
    with operation(db, actor, "exercise.grade", params={"paquet": str(package_dir), "soumission": number}) as op:
        p = paquet.ouvrir(package_dir)
        sid = p.scenario["id"]
        op.params["scenario"] = sid
        entries = _submissions(db, sid, actor.username)
        if not entries:
            raise NotFound(f"Aucune soumission scellée pour l'exercice {sid} : lancez d'abord « argus-df exercice soumettre ».")
        if number is None:
            entry = entries[-1]
        else:
            matches = [e for e in entries if json.loads(e.params)["soumission"] == number]
            if not matches:
                raise NotFound(f"Soumission {number} inconnue pour l'exercice {sid}.")
            entry = matches[0]
        sealed = json.loads(entry.params)
        n = sealed["soumission"]
        op.params["soumission"] = n
        if sealed["paquet_sha256"] != p.sha256:
            raise IntegrityFailure(f"La soumission {n} a été déposée pour un autre paquet que celui-ci.")
        stored = exercises_dir(paths) / sid / actor.username / f"soumission-{n:03d}.json"
        if not stored.is_file():
            raise IntegrityFailure(f"Copie de la soumission {n} introuvable : {stored}")
        raw = stored.read_bytes()
        if hashlib.sha256(raw).hexdigest() != sealed["sha256"]:
            raise IntegrityFailure(f"La soumission {n} a été modifiée depuis son dépôt (empreinte différente du journal).")
        secret = paquet.dechiffrer(p, paquet.lire_cle(key))
        answers, missing = parse_answers(p.scenario, raw)
        try:
            bilan = notation.noter(secret["scenario"], secret["verite"], answers, human_notes)
        except ValueError as exc:
            raise ValidationError(str(exc)) from None
        submission = Submission(sid, n, sealed["sha256"], stored, p.sha256, missing)
        document = {
            "format": FORMAT_CORRECTION,
            "titre": p.scenario["titre"],
            "paquet_sha256": p.sha256,
            "soumission": {"numero": n, "sha256": sealed["sha256"], "sans_reponse": list(missing)},
            "notes_humaines": dict(sorted((human_notes or {}).items())),
        } | bilan.as_dict()
        obtenus, points = bilan.total
        op.params.update(verdict=bilan.verdict, obtenus=obtenus, points=points,
                         correction_sha256=hashlib.sha256(Correction(submission, bilan, document).to_json().encode()).hexdigest())  # fmt: skip
        op.detail = f"Soumission {n} de l'exercice {sid} corrigée : {bilan.verdict}, {obtenus:g}/{points:g} points"
    return Correction(submission, bilan, document)
