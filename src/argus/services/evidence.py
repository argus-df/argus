"""Enregistrement et vérification des preuves (images disque)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

import pyewf
from sqlalchemy import select
from sqlalchemy.orm import Session

from argus.core import clock
from argus.core.authz import Actor
from argus.core.errors import NotFound, ValidationError
from argus.core.hashing import hash_files
from argus.core.models import Acquisition, Evidence
from argus.core.operations import operation
from argus.forensics.image import ewf_stored_hashes, is_ewf
from argus.services.cases import find_case


def _segments(path: Path) -> list[Path]:
    if is_ewf(path):
        return [Path(p) for p in pyewf.glob(str(path))]
    return [path]


def _next_label(db: Session, case_id: int) -> str:
    count = len(list(db.scalars(select(Evidence.id).where(Evidence.case_id == case_id))))
    return f"E-{count + 1:02d}"


def add_evidence(
    db: Session,
    actor: Actor | None,
    number: str,
    path: str | Path,
    seal_number: str,
    description: str = "",
    seized_by: str = "",
    seized_at: str = "",
) -> Evidence:
    case = find_case(db, number)
    path = Path(path).resolve()
    params = {"path": str(path), "seal_number": seal_number, "seized_by": seized_by, "seized_at": seized_at}
    with operation(db, actor, "evidence.add", case=case, case_number=number, params=params) as op:
        if not path.is_file():
            raise NotFound(f"Fichier introuvable : {path}")
        if not seal_number.strip():
            raise ValidationError("Le numéro de scellé est obligatoire.")
        segments = _segments(path)
        digests = hash_files(segments)
        duplicate = db.scalar(select(Evidence).where(Evidence.case_id == case.id, Evidence.sha256 == digests.sha256))
        if duplicate:
            raise ValidationError(f"Cette image est déjà enregistrée dans le dossier sous {duplicate.label}.")
        stored = ewf_stored_hashes(path) if is_ewf(path) else {}
        evidence = Evidence(
            case_id=case.id,
            label=_next_label(db, case.id),
            seal_number=seal_number,
            description=description,
            seized_by=seized_by,
            seized_at=seized_at,
            path=str(path),
            format="ewf" if is_ewf(path) else "raw",
            segments=json.dumps([str(s) for s in segments]),
            size=digests.size,
            sha256=digests.sha256,
            sha512=digests.sha512,
            ewf_md5=stored.get("md5"),
            ewf_sha1=stored.get("sha1"),
            added_by=actor.user_id,
            added_at=clock.now_iso(),
            last_verified_at=clock.now_iso(),
        )
        db.add(evidence)
        db.flush()
        op.evidence_label = evidence.label
        op.params.update(size=digests.size, sha256=digests.sha256, sha512=digests.sha512)
        op.detail = f"Preuve {evidence.label} enregistrée ({len(segments)} fichier(s))"
    return evidence


def list_evidence(db: Session, actor: Actor | None, number: str) -> list[Evidence]:
    case = find_case(db, number)
    with operation(db, actor, "evidence.list", case=case, case_number=number):
        return list(db.scalars(select(Evidence).where(Evidence.case_id == case.id).order_by(Evidence.label)))


@dataclass(frozen=True)
class VerifyResult:
    label: str
    status: str  # intacte | compromise | introuvable
    expected_sha256: str
    actual_sha256: str | None
    expected_sha512: str
    actual_sha512: str | None
    # L'acquisition d'origine a-t-elle constaté une discordance source/image ? Une preuve peut être
    # « intacte » (inchangée depuis son acquisition) tout en ne reflétant pas fidèlement la source.
    source_discordante: bool = False

    @property
    def ok(self) -> bool:
        return self.status == "intacte"


def verify_evidence(db: Session, actor: Actor | None, number: str, label: str | None = None) -> list[VerifyResult]:
    """Recalcule les empreintes. Chaque preuve vérifiée produit sa propre entrée de journal."""
    case = find_case(db, number)
    # Contrôle d'accès et liste des preuves visées, journalisés une fois.
    targets = list_evidence(db, actor, number)
    if label is not None:
        targets = [e for e in targets if e.label == label]
        if not targets:
            with operation(db, actor, "evidence.verify", case=case, params={"label": label}) as op:
                op.evidence_label = label
                raise NotFound(f"Preuve inconnue dans le dossier {number} : {label}")

    results = []
    for evidence in targets:
        acq = db.scalar(select(Acquisition).where(Acquisition.evidence_id == evidence.id))
        source_discordante = acq is not None and acq.verify_status == "discordance"
        with operation(db, actor, "evidence.verify", case=case) as op:
            op.evidence_label = evidence.label
            segments = [Path(p) for p in json.loads(evidence.segments)]
            if not all(p.is_file() for p in segments):
                evidence.status = "introuvable"
                result = VerifyResult(
                    evidence.label, "introuvable", evidence.sha256, None, evidence.sha512, None,
                    source_discordante=source_discordante,
                )
                op.outcome, op.detail = "echec", "Fichier de preuve introuvable"
            else:
                digests = hash_files(segments)
                match = digests.sha256 == evidence.sha256 and digests.sha512 == evidence.sha512
                evidence.status = "intacte" if match else "compromise"
                result = VerifyResult(
                    evidence.label, evidence.status, evidence.sha256, digests.sha256, evidence.sha512, digests.sha512,
                    source_discordante=source_discordante,
                )
                op.params.update(sha256=digests.sha256, sha512=digests.sha512)
                op.outcome = "ok" if match else "discordance"
                op.detail = "Empreintes concordantes" if match else "EMPREINTES DIFFÉRENTES : preuve compromise"
            if source_discordante:
                # L'intégrité depuis l'acquisition n'efface pas une non-conformité à la source : on la rappelle.
                op.detail += " ; acquisition d'origine NON CONFORME à la source (discordance)"
            evidence.last_verified_at = clock.now_iso()
        results.append(result)
    return results
