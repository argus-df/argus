"""Opérations sur le journal d'audit exposées aux interfaces."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from argus.config import Paths
from argus.core import audit, security
from argus.core.audit import VerifyReport
from argus.core.authz import Actor
from argus.core.models import AuditEntry
from argus.core.operations import operation
from argus.services.cases import find_case


def verify(db: Session, actor: Actor | None, paths: Paths, external_seals: list[Path] = ()) -> VerifyReport:
    with operation(db, actor, "audit.verify", params={"external_seals": [str(p) for p in external_seals]}) as op:
        public_key = security.load_public_key(paths.public_key)
        report = audit.verify_chain(db, public_key)
        for seal_path in external_seals:
            seal = json.loads(Path(seal_path).read_text(encoding="utf-8"))
            report.seals_checked += 1
            report.problems.extend(audit.check_seal(db, seal, public_key))
        op.outcome = "ok" if report.ok else "discordance"
        op.detail = (
            f"{report.entries} entrées, {report.seals_checked} sceau(x), "
            + ("journal intègre" if report.ok else f"{len(report.problems)} problème(s)")
        )
    return report


def seal(db: Session, actor: Actor | None, paths: Paths, passphrase: str, export: Path | None = None) -> dict[str, Any]:
    with operation(db, actor, "audit.seal") as op:
        private_key = security.load_private_key(paths.private_key, passphrase)
        sealed = audit.create_seal(db, actor, private_key)
        data = audit.seal_to_dict(sealed, private_key.public_key())
        paths.seals.mkdir(parents=True, exist_ok=True)
        targets = [paths.seals / f"sceau-{sealed.seq:06d}.json"] + ([Path(export)] if export else [])
        for target in targets:
            target.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        op.params.update(seq=sealed.seq, head_hash=sealed.head_hash, files=[str(t) for t in targets])
        op.detail = f"Tête du journal scellée à l'entrée {sealed.seq}"
    return data


def log(db: Session, actor: Actor | None, number: str | None = None, limit: int = 50) -> list[AuditEntry]:
    if number is None:
        with operation(db, actor, "audit.log", params={"limit": limit}):
            rows = db.scalars(select(AuditEntry).order_by(AuditEntry.seq.desc()).limit(limit))
            return list(reversed(list(rows)))
    case = find_case(db, number)
    with operation(db, actor, "audit.case", case=case, case_number=number, params={"limit": limit}):
        rows = db.scalars(
            select(AuditEntry).where(AuditEntry.case_number == number).order_by(AuditEntry.seq.desc()).limit(limit)
        )
        return list(reversed(list(rows)))
