"""Dossiers d'enquête, affectations et clôture à double validation."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date

from sqlalchemy import select
from sqlalchemy.orm import Session

from argus.core import clock
from argus.core.authz import Actor, Level, has_active_assignment
from argus.core.errors import NotFound, ValidationError
from argus.core.models import Approval, Assignment, Case, Evidence, User
from argus.core.operations import operation

CASE_NUMBER_RE = re.compile(r"^CASE-\d{4}-\d{3,6}$")


def find_case(db: Session, number: str) -> Case | None:
    return db.scalar(select(Case).where(Case.number == number))


def _user(db: Session, username: str) -> User:
    user = db.scalar(select(User).where(User.username == username))
    if user is None:
        raise NotFound(f"Utilisateur inconnu : {username}")
    return user


def create_case(
    db: Session, actor: Actor | None, number: str, title: str, service: str = "", legal_reference: str = ""
) -> Case:
    params = {"number": number, "title": title, "service": service, "legal_reference": legal_reference}
    with operation(db, actor, "case.create", case_number=number, params=params):
        if not CASE_NUMBER_RE.match(number):
            raise ValidationError("Numéro attendu au format CASE-AAAA-NNN, par exemple CASE-2026-001.")
        if find_case(db, number):
            raise ValidationError(f"Le dossier {number} existe déjà.")
        case = Case(
            number=number,
            title=title,
            service=service,
            legal_reference=legal_reference,
            created_by=actor.user_id,
            created_at=clock.now_iso(),
        )
        db.add(case)
        db.flush()
    return case


def assign(db: Session, actor: Actor | None, number: str, username: str, until: date | None = None) -> Assignment:
    case = find_case(db, number)
    params = {"username": username, "until": until.isoformat() if until else None}
    with operation(db, actor, "case.assign", case=case, case_number=number, params=params):
        if case is None:
            raise NotFound(f"Dossier inconnu : {number}")
        user = _user(db, username)
        if user.level == Level.ADMIN:
            raise ValidationError("Un administrateur n'est pas affecté aux dossiers : il n'accède pas aux preuves.")
        if not user.active:
            raise ValidationError(f"Le compte {username} est désactivé.")
        if has_active_assignment(db, user.id, case.id):
            raise ValidationError(f"{username} est déjà affecté au dossier {number}.")
        expires = clock.end_of_day_iso(until) if until else None
        if expires is not None and expires <= clock.now_iso():
            raise ValidationError("La date de fin d'habilitation est déjà passée.")
        assignment = Assignment(
            case_id=case.id, user_id=user.id, granted_by=actor.user_id, granted_at=clock.now_iso(), expires_at=expires
        )
        db.add(assignment)
        db.flush()
    return assignment


def revoke(db: Session, actor: Actor | None, number: str, username: str) -> None:
    case = find_case(db, number)
    with operation(db, actor, "case.revoke", case=case, case_number=number, params={"username": username}):
        if case is None:
            raise NotFound(f"Dossier inconnu : {number}")
        user = _user(db, username)
        rows = list(
            db.scalars(
                select(Assignment).where(
                    Assignment.case_id == case.id, Assignment.user_id == user.id, Assignment.revoked_at.is_(None)
                )
            )
        )
        if not rows:
            raise ValidationError(f"{username} n'est pas affecté au dossier {number}.")
        for a in rows:
            a.revoked_at = clock.now_iso()


def list_cases(db: Session, actor: Actor | None) -> list[Case]:
    """L'administrateur voit tous les dossiers ; les autres, ceux où ils sont affectés."""
    if actor is None:
        return []
    cases = list(db.scalars(select(Case).order_by(Case.number)))
    if actor.level == Level.ADMIN:
        return cases
    return [c for c in cases if has_active_assignment(db, actor.user_id, c.id)]


@dataclass
class CaseView:
    case: Case
    assignments: list[tuple[str, int, str | None, bool]]  # identifiant, niveau, fin, active
    evidence_count: int
    pending_approvals: list[Approval]


def show_case(db: Session, actor: Actor | None, number: str) -> CaseView:
    case = find_case(db, number)
    with operation(db, actor, "case.show", case=case, case_number=number):
        now = clock.now_iso()
        assignments = []
        for a, u in db.execute(
            select(Assignment, User).join(User, User.id == Assignment.user_id).where(Assignment.case_id == case.id)
        ):
            active = a.revoked_at is None and (a.expires_at is None or a.expires_at > now)
            assignments.append((u.username, u.level, a.expires_at, active))
        evidence_count = len(list(db.scalars(select(Evidence.id).where(Evidence.case_id == case.id))))
        pending = list(
            db.scalars(select(Approval).where(Approval.case_id == case.id, Approval.status == "en_attente"))
        )
        return CaseView(case, assignments, evidence_count, pending)


def request_close(db: Session, actor: Actor | None, number: str) -> Approval:
    case = find_case(db, number)
    with operation(db, actor, "case.close.request", case=case, case_number=number) as op:
        existing = db.scalar(
            select(Approval).where(
                Approval.case_id == case.id, Approval.action == "case.close", Approval.status == "en_attente"
            )
        )
        if existing:
            raise ValidationError(f"Une demande de clôture est déjà en attente (n° {existing.id}).")
        approval = Approval(
            case_id=case.id, action="case.close", requested_by=actor.user_id, requested_at=clock.now_iso()
        )
        db.add(approval)
        db.flush()
        op.detail = f"Demande n° {approval.id} : seconde validation requise"
    return approval


# Action d'autorisation de la seconde validation, selon le type de demande.
APPROVE_ACTION = {"case.close": "case.close.approve", "acquisition": "acquisition.approve"}


def approve(db: Session, actor: Actor | None, approval_id: int) -> Approval:
    """Seconde validation d'une demande en attente (clôture, acquisition…).

    L'effet dépend du type : « case.close » clôture le dossier ; les autres se
    contentent de passer la demande à « approuvee » — leur effet est produit par
    l'étape dédiée (p. ex. « acquisition run »). Dans tous les cas, l'approbateur
    doit être une autre personne que le demandeur.
    """
    approval = db.get(Approval, approval_id)
    case = db.get(Case, approval.case_id) if approval else None
    action = APPROVE_ACTION.get(approval.action, "case.close.approve") if approval else "case.close.approve"
    with operation(db, actor, action, case=case, params={"approval_id": approval_id}) as op:
        if approval is None:
            raise NotFound(f"Demande inconnue : n° {approval_id}")
        if approval.status != "en_attente":
            raise ValidationError(f"La demande n° {approval_id} n'est plus en attente.")
        if approval.requested_by == actor.user_id:
            raise ValidationError("La seconde validation doit venir d'une autre personne que le demandeur.")
        now = clock.now_iso()
        approval.status, approval.decided_by, approval.decided_at = "approuvee", actor.user_id, now
        if approval.action == "case.close":
            case.status, case.closed_at = "cloture", now
            op.detail = f"Dossier clôturé sur demande n° {approval_id}"
        else:
            op.detail = f"Demande n° {approval_id} ({approval.action}) approuvée"
    return approval
