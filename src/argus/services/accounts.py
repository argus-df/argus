"""Comptes utilisateurs et sessions."""

from __future__ import annotations

import re

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from argus.core import audit, clock, security
from argus.core.authz import Actor, Level
from argus.core.errors import NotFound, ValidationError
from argus.core.models import LoginSession, User
from argus.core.operations import operation

SESSION_HOURS = 8
USERNAME_RE = re.compile(r"^[a-z][a-z0-9._-]{2,31}$")
INVALID_LOGIN = "Identifiants invalides."


def _validate_username(username: str) -> None:
    if not USERNAME_RE.match(username):
        raise ValidationError("Identifiant : 3 à 32 caractères, minuscules, chiffres, « . », « _ » ou « - ».")


def _actor(user: User) -> Actor:
    return Actor(user_id=user.id, username=user.username, level=user.level)


def user_count(db: Session) -> int:
    return db.scalar(select(func.count()).select_from(User)) or 0


def bootstrap_admin(db: Session, username: str, full_name: str, password: str) -> User:
    """Crée le premier administrateur. Possible une seule fois."""
    if user_count(db):
        raise ValidationError("Des comptes existent déjà : l'initialisation a déjà eu lieu.")
    _validate_username(username)
    security.check_password_policy(password)
    user = User(
        username=username,
        full_name=full_name,
        level=Level.ADMIN,
        password_hash=security.hash_password(password),
        created_at=clock.now_iso(),
    )
    db.add(user)
    db.flush()
    audit.append(db, actor=_actor(user), action="system.init", outcome="ok", params={"admin": username})
    db.commit()
    return user


def create_user(db: Session, actor: Actor | None, username: str, full_name: str, level: int, password: str) -> User:
    with operation(db, actor, "user.create", params={"username": username, "level": int(level)}) as op:
        _validate_username(username)
        if level not in tuple(Level):
            raise ValidationError("Niveau attendu : 1, 2, 3 ou 4.")
        security.check_password_policy(password)
        if db.scalar(select(User).where(User.username == username)):
            raise ValidationError(f"L'identifiant « {username} » existe déjà.")
        user = User(
            username=username,
            full_name=full_name,
            level=int(level),
            password_hash=security.hash_password(password),
            created_at=clock.now_iso(),
        )
        db.add(user)
        db.flush()
        op.detail = f"Compte créé : {full_name}"
    return user


def disable_user(db: Session, actor: Actor | None, username: str) -> None:
    with operation(db, actor, "user.disable", params={"username": username}):
        user = db.scalar(select(User).where(User.username == username))
        if user is None:
            raise NotFound(f"Utilisateur inconnu : {username}")
        if actor is not None and user.id == actor.user_id:
            raise ValidationError("Un administrateur ne peut pas désactiver son propre compte.")
        user.active = False
        for s in db.scalars(select(LoginSession).where(LoginSession.user_id == user.id)):
            db.delete(s)


def list_users(db: Session, actor: Actor | None) -> list[User]:
    with operation(db, actor, "user.list"):
        return list(db.scalars(select(User).order_by(User.username)))


def login(db: Session, username: str, password: str) -> str:
    """Retourne un jeton de session. Un échec ne dit pas si le compte existe."""
    user = db.scalar(select(User).where(User.username == username))
    # Toujours exécuter une vérification Argon2id, même pour un compte inconnu ou désactivé : sinon le
    # temps de réponse révélerait l'existence du compte (Argon2id coûte des dizaines de ms, un arrêt
    # anticipé ~1 ms). Pour un compte absent ou désactivé, on vérifie contre une empreinte factice aux
    # mêmes paramètres ; le résultat est ignoré, seules les trois conditions ci-dessous décident.
    empreinte = user.password_hash if (user is not None and user.active) else security.dummy_hash()
    mot_de_passe_ok = security.verify_password(empreinte, password)
    if user is None or not user.active or not mot_de_passe_ok:
        # On consigne l'identifiant tenté, visible dans « audit log » (colonne Détail), UNIQUEMENT si le
        # compte existe : un identifiant valide tenté avec un mauvais mot de passe est utile (compte réel
        # visé) et ne révèle aucun secret. Si aucun compte ne porte cette saisie, on n'écrit qu'« (compte
        # inconnu) » — ainsi un mot de passe tapé par erreur dans le champ identifiant (qui peut avoir la
        # forme d'un identifiant valide) n'est jamais journalisé. Argon2id (coûteux en mémoire et en temps)
        # ralentit aussi les essais répétés ; pas de verrouillage de compte, pour ne jamais bloquer
        # l'enquêteur sur son propre poste au milieu d'une investigation.
        tente = username if user is not None else "(compte inconnu)"
        audit.append(
            db,
            actor=None,
            action="auth.login",
            outcome="refuse",
            params={"username": tente},
            detail=f"{INVALID_LOGIN} Identifiant tenté : {tente}",
        )
        db.commit()
        raise ValidationError(INVALID_LOGIN)
    token = security.new_token()
    db.add(
        LoginSession(
            token_hash=security.token_hash(token),
            user_id=user.id,
            created_at=clock.now_iso(),
            expires_at=clock.in_hours(SESSION_HOURS),
        )
    )
    audit.append(db, actor=_actor(user), action="auth.login", outcome="ok")
    db.commit()
    return token


def logout(db: Session, token: str) -> None:
    session = db.scalar(select(LoginSession).where(LoginSession.token_hash == security.token_hash(token)))
    if session is None:
        return
    user = db.get(User, session.user_id)
    db.delete(session)
    audit.append(db, actor=_actor(user) if user else None, action="auth.logout", outcome="ok")
    db.commit()


def actor_from_token(db: Session, token: str | None) -> Actor | None:
    if not token:
        return None
    session = db.scalar(select(LoginSession).where(LoginSession.token_hash == security.token_hash(token)))
    if session is None or session.expires_at <= clock.now_iso():
        return None
    user = db.get(User, session.user_id)
    if user is None or not user.active:
        return None
    return _actor(user)
