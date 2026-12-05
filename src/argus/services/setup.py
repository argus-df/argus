"""Initialisation d'un espace ARGUS : base, clé de signature, premier administrateur."""

from __future__ import annotations

from sqlalchemy.orm import Session

from argus.config import Paths
from argus.core import db as dbmod
from argus.core import security
from argus.core.errors import ValidationError
from argus.core.models import Setting
from argus.services import accounts


def initialize(paths: Paths, admin_username: str, admin_full_name: str, admin_password: str, key_passphrase: str) -> str:
    """Crée l'espace et retourne l'empreinte de la clé publique de signature."""
    if paths.db.exists():
        raise ValidationError(f"Un espace ARGUS existe déjà dans {paths.home}.")
    security.check_password_policy(admin_password)
    security.check_password_policy(key_passphrase)
    if admin_password == key_passphrase:
        raise ValidationError("La phrase de passe de la clé doit différer du mot de passe administrateur.")

    for folder in (paths.home, paths.keys, paths.sessions, paths.seals):
        folder.mkdir(parents=True, exist_ok=True)
    fingerprint = security.generate_signing_key(paths.private_key, paths.public_key, key_passphrase)
    engine = dbmod.create_schema(paths.db)
    with Session(engine, expire_on_commit=False) as db:
        db.add(Setting(key="signing_key_fingerprint", value=fingerprint))
        db.commit()
        accounts.bootstrap_admin(db, admin_username, admin_full_name, admin_password)
    engine.dispose()
    return fingerprint
