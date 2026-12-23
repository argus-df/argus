"""Habilitations : l'administrateur atteste qu'une personne est certifiée pour un domaine
d'actes sensibles (acquisition…), avant de lui ouvrir ces commandes.

Enregistrement daté et révocable, globale à l'utilisateur (pas à un dossier), comme une
affectation. La vérification se fait dans core/authz ; ici on ne fait que tenir le registre.
"""

from __future__ import annotations

from datetime import date

from sqlalchemy import select
from sqlalchemy.orm import Session

from argus.core import clock
from argus.core.authz import KNOWN_DOMAINS, Actor, Level, has_active_habilitation
from argus.core.errors import NotFound, ValidationError
from argus.core.models import Habilitation, User
from argus.core.operations import operation


def _user(db: Session, username: str) -> User:
    user = db.scalar(select(User).where(User.username == username))
    if user is None:
        raise NotFound(f"Utilisateur inconnu : {username}")
    return user


def grant(
    db: Session, actor: Actor | None, username: str, domain: str, certificate: str, until: date | None = None
) -> Habilitation:
    """Habilite une personne pour un domaine (administrateur). Refusé sans référence d'attestation."""
    params = {"username": username, "domain": domain, "until": until.isoformat() if until else None}
    with operation(db, actor, "habilitation.grant", params=params) as op:
        if domain not in KNOWN_DOMAINS:
            raise ValidationError(f"Domaine inconnu : {domain}. Attendu : {', '.join(sorted(KNOWN_DOMAINS))}.")
        user = _user(db, username)
        if user.level == Level.ADMIN:
            raise ValidationError("Un administrateur n'est pas habilité : il n'exécute pas d'actes sensibles.")
        if not user.active:
            raise ValidationError(f"Le compte {username} est désactivé.")
        if not certificate.strip():
            raise ValidationError("La référence de l'attestation (certificat) est obligatoire.")
        if has_active_habilitation(db, user.id, domain):
            raise ValidationError(f"{username} a déjà une habilitation active pour « {domain} ».")
        expires = clock.end_of_day_iso(until) if until else None
        if expires is not None and expires <= clock.now_iso():
            raise ValidationError("La date de fin d'habilitation est déjà passée.")
        habilitation = Habilitation(
            user_id=user.id,
            domain=domain,
            certificate=certificate.strip(),
            granted_by=actor.user_id,
            granted_at=clock.now_iso(),
            expires_at=expires,
        )
        db.add(habilitation)
        db.flush()
        op.detail = f"Habilitation « {domain} » accordée à {username}"
    return habilitation


def revoke(db: Session, actor: Actor | None, username: str, domain: str) -> None:
    """Révoque l'habilitation d'une personne pour un domaine (administrateur)."""
    with operation(db, actor, "habilitation.revoke", params={"username": username, "domain": domain}):
        user = _user(db, username)
        rows = list(
            db.scalars(
                select(Habilitation).where(
                    Habilitation.user_id == user.id,
                    Habilitation.domain == domain,
                    Habilitation.revoked_at.is_(None),
                )
            )
        )
        if not rows:
            raise ValidationError(f"{username} n'a pas d'habilitation active pour « {domain} ».")
        for h in rows:
            h.revoked_at = clock.now_iso()


def list_habilitations(db: Session, actor: Actor | None, username: str | None = None) -> list[Habilitation]:
    """Liste les habilitations (administrateur) ; filtrées sur une personne si demandé."""
    with operation(db, actor, "habilitation.list", params={"username": username}):
        stmt = select(Habilitation).order_by(Habilitation.user_id, Habilitation.domain, Habilitation.granted_at)
        if username is not None:
            stmt = stmt.where(Habilitation.user_id == _user(db, username).id)
        return list(db.scalars(stmt))
