"""Accès à la base SQLite locale."""

from __future__ import annotations

from pathlib import Path

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import Session

from argus.core.errors import NotInitialized
from argus.core.models import Base, Setting

SCHEMA_VERSION = "1"


def make_engine(db_path: Path) -> Engine:
    engine = create_engine(f"sqlite:///{db_path}")

    @event.listens_for(engine, "connect")
    def _pragmas(dbapi_conn, _record) -> None:
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.execute("PRAGMA busy_timeout=5000")
        cur.close()

    return engine


def create_schema(db_path: Path) -> Engine:
    engine = make_engine(db_path)
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        db.merge(Setting(key="schema_version", value=SCHEMA_VERSION))
        db.commit()
    return engine


def open_db(db_path: Path) -> Session:
    if not db_path.is_file():
        raise NotInitialized(f"Espace ARGUS non initialisé ({db_path.parent}). Lancez « argus init ».")
    return Session(make_engine(db_path), expire_on_commit=False)


def get_setting(db: Session, key: str) -> str | None:
    row = db.get(Setting, key)
    return row.value if row else None
