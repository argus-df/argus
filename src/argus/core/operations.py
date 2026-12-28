"""Enveloppe commune à toutes les opérations : permission, exécution, journal.

Une opération permise est journalisée dans la même transaction que ses effets :
pas d'effet sans trace. Un refus ou un échec est journalisé à part, après
annulation des effets.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy.orm import Session

from argus.core import audit, authz
from argus.core.authz import Actor
from argus.core.errors import ArgusError, PermissionDenied
from argus.core.models import Case


@dataclass
class Op:
    case_number: str | None
    evidence_label: str | None = None
    outcome: str = "ok"
    detail: str = ""
    params: dict[str, Any] = field(default_factory=dict)


@contextmanager
def operation(
    db: Session,
    actor: Actor | None,
    action: str,
    *,
    case: Case | None = None,
    case_number: str | None = None,
    params: dict[str, Any] | None = None,
) -> Iterator[Op]:
    number = case.number if case is not None else case_number
    op = Op(case_number=number, params=dict(params or {}))

    reason = authz.check(db, actor, action, case)
    if reason:
        db.rollback()
        audit.append(db, actor=actor, action=action, outcome="refuse", case_number=number, params=op.params, detail=reason)
        db.commit()
        raise PermissionDenied(reason)

    try:
        yield op
    except (Exception, KeyboardInterrupt) as exc:
        # KeyboardInterrupt compris : une opération interrompue (Ctrl+C) laisse une trace « echec »
        # avant que l'interruption ne remonte — pas d'arrêt silencieux sans journal.
        db.rollback()
        detail = str(exc) if isinstance(exc, ArgusError) else f"{type(exc).__name__}: {exc}"
        audit.append(
            db,
            actor=actor,
            action=action,
            outcome="echec",
            case_number=op.case_number,
            evidence_label=op.evidence_label,
            params=op.params,
            detail=detail,
        )
        db.commit()
        raise
    else:
        audit.append(
            db,
            actor=actor,
            action=action,
            outcome=op.outcome,
            case_number=op.case_number,
            evidence_label=op.evidence_label,
            params=op.params,
            detail=op.detail,
        )
        db.commit()
