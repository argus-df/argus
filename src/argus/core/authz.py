"""Habilitations : la seule source de vérité sur qui peut faire quoi.

Toutes les opérations passent par check() dans le moteur. La CLI et la GUI
ne font qu'afficher : masquer un bouton n'est jamais une protection.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum

from sqlalchemy import select
from sqlalchemy.orm import Session

from argus.core import clock
from argus.core.models import Assignment, Case, Habilitation


class Level(IntEnum):
    OPERATEUR = 1
    TECHNICIEN = 2
    EXPERT = 3
    ADMIN = 4


LEVEL_LABELS = {
    Level.OPERATEUR: "L1 Opérateur",
    Level.TECHNICIEN: "L2 Technicien forensic",
    Level.EXPERT: "L3 Expert forensic",
    Level.ADMIN: "L4 Administrateur",
}


@dataclass(frozen=True)
class Actor:
    user_id: int
    username: str
    level: int


# Gestion des comptes et des affectations : administrateur uniquement.
ADMIN_ACTIONS = {
    "user.create",
    "user.disable",
    "user.list",
    "case.create",
    "case.assign",
    "case.revoke",
    "audit.log",
    # Habilitation d'une personne à un domaine d'actes sensibles (liée à sa certification).
    "habilitation.grant",
    "habilitation.revoke",
    "habilitation.list",
}

# Actions sur le contenu d'un dossier : affectation active + niveau minimal.
CASE_ACTIONS: dict[str, int] = {
    "case.show": Level.OPERATEUR,
    "evidence.list": Level.OPERATEUR,
    "evidence.add": Level.OPERATEUR,
    "evidence.verify": Level.OPERATEUR,
    "audit.case": Level.OPERATEUR,
    # Phase 2 : explorer et extraire (L2 Technicien forensic et au-delà)
    "evidence.analyze": Level.TECHNICIEN,
    "evidence.browse": Level.TECHNICIEN,
    "evidence.extract": Level.TECHNICIEN,
    "evidence.search": Level.TECHNICIEN,
    "evidence.export": Level.TECHNICIEN,
    # Phase 3 : récupérer (fichiers supprimés, carving, corbeille)
    "evidence.recover": Level.TECHNICIEN,
    # Phase 4 : construire, consulter et exporter la chronologie du dossier
    "timeline.build": Level.TECHNICIEN,
    "timeline.view": Level.TECHNICIEN,
    "timeline.export": Level.TECHNICIEN,
    # Phase 6 : extraire et consulter les artefacts Windows (registre, navigateurs)
    "artefacts.extract": Level.TECHNICIEN,
    "artefacts.view": Level.TECHNICIEN,
    "artefacts.export": Level.TECHNICIEN,
    # Phase 5 : établir et signer un rapport (L3), consulter la liste des rapports (L2)
    "report.generate": Level.EXPERT,
    "report.list": Level.TECHNICIEN,
    "case.close.request": Level.EXPERT,
    "case.close.approve": Level.EXPERT,
    # Phase 7 : acquisition d'un support (crée la preuve d'origine). Mandat obligatoire et double
    # validation (L3 Expert forensic) ; l'administrateur n'y touche pas (ce sont des preuves).
    "acquisition.request": Level.EXPERT,
    "acquisition.approve": Level.EXPERT,
    "acquisition.run": Level.EXPERT,
    "acquisition.view": Level.EXPERT,
}

# Ce que l'administrateur peut faire sur un dossier sans y être affecté :
# ses métadonnées et la seconde validation, jamais les preuves.
ADMIN_CASE_ACTIONS = {"case.show", "audit.case", "case.close.approve"}

# Actions qui modifient un dossier : interdites une fois le dossier clôturé.
WRITE_ACTIONS = {
    "evidence.add", "evidence.analyze", "evidence.recover", "artefacts.extract", "timeline.build",
    "case.assign", "case.close.request", "case.close.approve",
    "acquisition.request", "acquisition.approve", "acquisition.run",
}  # fmt: skip

# Domaines d'habilitation. Un acte sensible n'est permis qu'avec une habilitation active pour son
# domaine (en plus du niveau et de l'affectation). L'administrateur l'enregistre (voir ADMIN_ACTIONS).
KNOWN_DOMAINS = {"acquisition"}  # modules 3-4 ajouteront « dechiffrement », « mots_de_passe »

# Action sensible -> domaine requis. La consultation (acquisition.view) n'en relève pas.
HABILITATION_DOMAINS: dict[str, str] = {
    "acquisition.request": "acquisition",
    "acquisition.approve": "acquisition",
    "acquisition.run": "acquisition",
}

# Actions hors dossier : niveau minimal.
GLOBAL_ACTIONS: dict[str, int] = {
    "audit.verify": Level.OPERATEUR,
    "audit.seal": Level.EXPERT,
    # Vérifier un rapport (fichiers, signature, journal) : à la portée de tout compte, comme le journal.
    "report.verify": Level.OPERATEUR,
    # Formation : ouvrir un exercice, déposer ses réponses, les faire corriger (la clé du formateur
    # protège la vérité terrain, pas le niveau du compte).
    "exercise.open": Level.OPERATEUR,
    "exercise.submit": Level.OPERATEUR,
    "exercise.grade": Level.OPERATEUR,
    # Examen : le candidat ouvre et scelle sa session sur son poste ; l'examinateur vérifie et
    # corrige sur le sien. La clé de correction et les codes du surveillant font la sécurité.
    "exam.start": Level.OPERATEUR,
    "exam.status": Level.OPERATEUR,
    "exam.finish": Level.OPERATEUR,
    "exam.verify": Level.OPERATEUR,
    "exam.grade": Level.OPERATEUR,
    "exam.sheet": Level.OPERATEUR,
    "exam.cohort": Level.OPERATEUR,
}

UNKNOWN_CASE = "Dossier inconnu ou non autorisé."


def has_active_assignment(db: Session, user_id: int, case_id: int) -> bool:
    now = clock.now_iso()
    rows = db.scalars(
        select(Assignment).where(
            Assignment.user_id == user_id,
            Assignment.case_id == case_id,
            Assignment.revoked_at.is_(None),
        )
    )
    return any(a.expires_at is None or a.expires_at > now for a in rows)


def has_active_habilitation(db: Session, user_id: int, domain: str) -> bool:
    now = clock.now_iso()
    rows = db.scalars(
        select(Habilitation).where(
            Habilitation.user_id == user_id,
            Habilitation.domain == domain,
            Habilitation.revoked_at.is_(None),
        )
    )
    return any(h.expires_at is None or h.expires_at > now for h in rows)


def check(db: Session, actor: Actor | None, action: str, case: Case | None = None) -> str | None:
    """Retourne None si l'action est permise, sinon le motif du refus."""
    if actor is None:
        return "Authentification requise : lancez « argus-df login »."

    if action in ADMIN_ACTIONS:
        if actor.level != Level.ADMIN:
            return "Action réservée à l'administrateur (L4)."
        if action in WRITE_ACTIONS and case is not None and case.status == "cloture":
            return "Dossier clôturé : il est en lecture seule."
        return None

    if action in GLOBAL_ACTIONS:
        if actor.level < GLOBAL_ACTIONS[action]:
            return f"Niveau insuffisant : {LEVEL_LABELS[Level(GLOBAL_ACTIONS[action])]} requis."
        return None

    if action in CASE_ACTIONS:
        # Même message pour « inexistant » et « non affecté » : ne pas révéler l'existence d'un dossier.
        if case is None:
            return UNKNOWN_CASE
        if actor.level == Level.ADMIN:
            if action not in ADMIN_CASE_ACTIONS:
                return "L'administrateur n'accède pas au contenu des dossiers."
        else:
            if not has_active_assignment(db, actor.user_id, case.id):
                return UNKNOWN_CASE
            if actor.level < CASE_ACTIONS[action]:
                return f"Niveau insuffisant : {LEVEL_LABELS[Level(CASE_ACTIONS[action])]} requis."
        if action in WRITE_ACTIONS and case.status == "cloture":
            return "Dossier clôturé : il est en lecture seule."
        # Acte sensible : exiger une habilitation active pour le domaine (l'administrateur, lui,
        # n'atteint pas ce point — ces actions ne sont pas dans ADMIN_CASE_ACTIONS).
        domain = HABILITATION_DOMAINS.get(action)
        if domain is not None and not has_active_habilitation(db, actor.user_id, domain):
            return (
                f"Habilitation requise : aucune habilitation active pour « {domain} ». "
                "L'administrateur doit l'enregistrer (« habilitation grant »)."
            )
        return None

    return f"Action inconnue : {action}."
