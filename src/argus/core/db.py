"""Accès à la base SQLite locale et migrations du schéma (Alembic).

Le schéma est créé et mis à jour uniquement par les migrations de
`argus/migrations`. Une base plus ancienne est migrée à l'ouverture, et la
migration est inscrite au journal d'audit (action « system.migrate »).
"""

from __future__ import annotations

from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import Engine, create_engine, event, inspect
from sqlalchemy.orm import Session

from argus.core.errors import NotInitialized
from argus.core.models import Setting

MIGRATIONS = Path(__file__).resolve().parents[1] / "migrations"
PHASE1_REVISION = "0001"  # bases créées avant Alembic (schema_version = 1)


def make_engine(db_path: Path) -> Engine:
    engine = create_engine(f"sqlite:///{db_path}")

    @event.listens_for(engine, "connect")
    def _pragmas(dbapi_conn, _record) -> None:
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.execute("PRAGMA busy_timeout=5000")
        cur.close()

    return engine


def _config() -> Config:
    cfg = Config()
    cfg.set_main_option("script_location", str(MIGRATIONS))
    return cfg


def head_revision() -> str:
    return ScriptDirectory.from_config(_config()).get_current_head()


def current_revision(engine: Engine) -> str | None:
    with engine.connect() as conn:
        rev = MigrationContext.configure(conn).get_current_revision()
        if rev is None and inspect(conn).has_table("settings"):
            return PHASE1_REVISION
        return rev


def _upgrade(engine: Engine, stamp_phase1: bool) -> None:
    cfg = _config()
    with engine.begin() as conn:
        cfg.attributes["connection"] = conn
        if stamp_phase1:
            command.stamp(cfg, PHASE1_REVISION)
        command.upgrade(cfg, "head")


def create_schema(db_path: Path) -> Engine:
    engine = make_engine(db_path)
    _upgrade(engine, stamp_phase1=False)
    with Session(engine) as db:
        db.merge(Setting(key="schema_version", value=head_revision()))
        db.commit()
    return engine


def open_db(db_path: Path) -> Session:
    if not db_path.is_file():
        raise NotInitialized(
            f"Espace ARGUS non initialisé ({db_path.parent}). Créez-le : "
            'argus-df init --admin <identifiant> --nom "<nom complet>" '
            "(ajoutez --home <dossier> pour un autre emplacement)."
        )
    engine = make_engine(db_path)
    before, head = current_revision(engine), head_revision()
    db = Session(engine, expire_on_commit=False)
    if before != head:
        with engine.connect() as conn:
            stamp = MigrationContext.configure(conn).get_current_revision() is None
        _upgrade(engine, stamp_phase1=stamp)
        from argus.core import audit  # import local : audit dépend des modèles

        db.merge(Setting(key="schema_version", value=head))
        audit.append(db, actor=None, action="system.migrate", outcome="ok", params={"de": before, "vers": head})
        db.commit()
    return db


def get_setting(db: Session, key: str) -> str | None:
    row = db.get(Setting, key)
    return row.value if row else None
