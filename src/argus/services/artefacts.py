"""Phase 6 : extraction d'artefacts Windows (registre, navigateurs).

Une extraction porte sur la dernière analyse d'une preuve. Comme l'analyse et la
récupération, elle commence par recalculer l'empreinte de l'image (EF-12), puis :

1. repère, parmi les fichiers déjà indexés, les hives de registre
   (SOFTWARE, SYSTEM, SAM, et chaque NTUSER.DAT) et les bases des navigateurs
   (« History » de Chrome/Edge, « places.sqlite » de Firefox) ;
2. en lit les octets par TSK (comme l'extraction d'un fichier) vers un fichier
   temporaire ;
3. les analyse avec les parseurs purs Python (forensics.registre, forensics.navigateurs) ;
4. enregistre chaque artefact (ArtifactRecord), rattaché à son fichier d'origine.

Lecture seule : rien n'est écrit dans l'image. Une source illisible est
consignée dans les erreurs de la passe et n'interrompt jamais l'extraction.
"""

from __future__ import annotations

import json
import tempfile
from collections import Counter
from pathlib import Path

import regipy
from sqlalchemy import select
from sqlalchemy.orm import Session

from argus import __version__
from argus.core import clock
from argus.core.authz import Actor
from argus.core.errors import IntegrityFailure, NotFound
from argus.core.models import (
    Analysis,
    ArtifactRecord,
    ArtifactRun,
    Evidence,
    FileRecord,
    PartitionRecord,
)
from argus.core.operations import operation
from argus.forensics import navigateurs, registre
from argus.forensics.artefact import Artefact
from argus.services.analysis import (
    _evidence,
    _filesystems,
    _iter_record_content,
    latest_analysis,
    verify_image,
)
from argus.services.cases import find_case

MAX_ERRORS_KEPT = 200
REGISTRE_FAMILIES = ("systeme", "usb", "execution", "compte")
NAVIGATEUR_FAMILIES = ("navigation", "telechargement")


# --- Repérage des fichiers cibles --------------------------------------------------


def _classer(rec: FileRecord) -> tuple[str, str] | None:
    """(catégorie, rôle) d'un fichier, ou None s'il n'est pas une cible.

    Catégories : « hive » (registre) ou « navigateur ».
    """
    if rec.deleted or rec.stream or rec.size <= 0 or not rec.type_letters.endswith("/r"):
        return None
    path = rec.path.replace("\\", "/").lower()
    name = path.rstrip("/").split("/")[-1]
    if path.endswith("windows/system32/config/software"):
        return ("hive", "software")
    if path.endswith("windows/system32/config/system"):
        return ("hive", "system")
    if path.endswith("windows/system32/config/sam"):
        return ("hive", "sam")
    if name == "ntuser.dat":
        return ("hive", "ntuser")
    if name == "places.sqlite":
        return ("navigateur", "firefox")
    if name == "history" and "user data" in path:
        return ("navigateur", "chrome")
    return None


# --- Extraction --------------------------------------------------------------------


def _store(db: Session, run: ArtifactRun, source_file_id: int, arts: list[Artefact], counts: Counter) -> None:
    for a in arts:
        db.add(
            ArtifactRecord(
                run_id=run.id, source_file_id=source_file_id, family=a.family, subject=a.subject,
                label=a.label, value=a.value, ts_ns=a.ts_ns, ts_kind=a.ts_kind, confidence=a.confidence,
                detail=json.dumps(a.detail, ensure_ascii=False, sort_keys=True),
            )  # fmt: skip
        )
        counts[a.family] += 1


def _extract(db: Session, ev: Evidence, analysis: Analysis, run: ArtifactRun, errors: list[str]) -> dict[str, int]:
    parts = {p.id: p for p in db.scalars(select(PartitionRecord).where(PartitionRecord.analysis_id == analysis.id))}
    hive_files: dict[str, FileRecord] = {}  # software | system | sam -> fiche
    ntusers: list[FileRecord] = []
    browsers: list[tuple[str, FileRecord]] = []
    for rec in db.scalars(select(FileRecord).where(FileRecord.analysis_id == analysis.id).order_by(FileRecord.id)):
        classed = _classer(rec)
        if classed is None:
            continue
        cat, role = classed
        if cat == "hive" and role == "ntuser":
            ntusers.append(rec)
        elif cat == "hive":
            hive_files.setdefault(role, rec)
        else:
            browsers.append((role, rec))

    counts: Counter = Counter()
    with _filesystems(ev) as get_fs, tempfile.TemporaryDirectory(prefix="argus-artefacts-") as tmp:
        tmpdir = Path(tmp)

        def extract_bytes(rec: FileRecord) -> Path | None:
            dest = tmpdir / f"{rec.id}"
            try:
                with open(dest, "xb") as out:
                    for chunk in _iter_record_content(get_fs(parts[rec.partition_id]), rec):
                        out.write(chunk)
            except OSError as exc:
                errors.append(f"{rec.path} : lecture impossible ({exc})")
                dest.unlink(missing_ok=True)
                return None
            return dest

        def open_hive(rec: FileRecord):
            path = extract_bytes(rec)
            if path is None:
                return None
            try:
                return registre.open_hive(str(path))
            except Exception as exc:  # noqa: BLE001 - un hive illisible ne doit pas interrompre la passe
                errors.append(f"{rec.path} : hive illisible ({exc})")
                return None

        # Hives système (un seul de chacun en principe).
        hives = {role: open_hive(rec) for role, rec in hive_files.items()}
        if hives.get("software") is not None:
            src = hive_files["software"].id
            _store(db, run, src, registre.windows_version(hives["software"]), counts)
            _store(db, run, src, registre.profils(hives["software"]), counts)
        if hives.get("system") is not None:
            src = hive_files["system"].id
            _store(db, run, src, registre.poste(hives["system"]), counts)
            _store(db, run, src, registre.usb(hives["system"]), counts)
        if hives.get("sam") is not None:
            _store(db, run, hive_files["sam"].id, registre.comptes_sam(hives["sam"]), counts)

        # UserAssist : un hive NTUSER.DAT par utilisateur.
        for rec in ntusers:
            hive = open_hive(rec)
            if hive is None:
                continue
            try:
                arts = registre.userassist(hive)
            except Exception as exc:  # noqa: BLE001 - un hive illisible ne doit pas interrompre la passe
                errors.append(f"{rec.path} : UserAssist illisible ({exc})")
                continue
            _store(db, run, rec.id, arts, counts)

        # Navigateurs.
        for role, rec in browsers:
            path = extract_bytes(rec)
            if path is None:
                continue
            try:
                arts = navigateurs.lire(str(path), source=f"{role}:{rec.path}")
            except Exception as exc:  # noqa: BLE001 - une base illisible ne doit pas interrompre la passe
                errors.append(f"{rec.path} : base illisible ({exc})")
                continue
            _store(db, run, rec.id, arts, counts)

    return dict(counts)


def extract(db: Session, actor: Actor | None, number: str, label: str) -> ArtifactRun:
    """Revérifie l'image, puis extrait les artefacts du registre et des navigateurs."""
    case = find_case(db, number)
    compromised = None
    with operation(db, actor, "artefacts.extract", case=case, case_number=number) as op:
        op.evidence_label = label
        ev = _evidence(db, case, label)
        analysis = latest_analysis(db, ev)
        digests, compromised = verify_image(ev, op, "extraction d'artefacts")
        if not compromised:
            run = ArtifactRun(
                analysis_id=analysis.id, actor_id=actor.user_id, started_at=clock.now_iso(),
                image_sha256=digests.sha256, argus_version=__version__,
                regipy_version=getattr(regipy, "__version__", "?"),
            )  # fmt: skip
            db.add(run)
            db.flush()
            errors: list[str] = []
            counts = _extract(db, ev, analysis, run, errors)
            run.summary = json.dumps(counts, ensure_ascii=False, sort_keys=True)
            run.errors = json.dumps(errors[:MAX_ERRORS_KEPT], ensure_ascii=False)
            run.status, run.finished_at = "terminee", clock.now_iso()
            op.params.update(
                analyse=analysis.id, extraction=run.id, sha256_verifie=digests.sha256,
                artefacts=sum(counts.values()), par_famille=counts, erreurs=len(errors),
            )  # fmt: skip
            detaille = ", ".join(f"{k} {v}" for k, v in sorted(counts.items()) if v)
            op.detail = f"Extraction {run.id} : {sum(counts.values())} artefact(s)" + (f" ({detaille})" if detaille else "")
    if compromised:
        raise IntegrityFailure(compromised)
    return run


# --- Consultation ------------------------------------------------------------------


def latest_run(db: Session, analysis: Analysis, ev: Evidence) -> ArtifactRun:
    run = db.scalar(
        select(ArtifactRun)
        .where(ArtifactRun.analysis_id == analysis.id, ArtifactRun.status == "terminee")
        .order_by(ArtifactRun.id.desc())
        .limit(1)
    )
    if run is None:
        raise NotFound(f"Aucune extraction d'artefacts sur la dernière analyse de {ev.label} : lancez « argus-df artefacts extract ».")
    return run


def _records(db: Session, run: ArtifactRun, families: tuple[str, ...]) -> list[ArtifactRecord]:
    rows = db.scalars(
        select(ArtifactRecord)
        .where(ArtifactRecord.run_id == run.id, ArtifactRecord.family.in_(families))
        .order_by(ArtifactRecord.family, ArtifactRecord.ts_ns.is_(None), ArtifactRecord.ts_ns, ArtifactRecord.id)
    )
    return list(rows)


def _consulter(db: Session, actor: Actor | None, number: str, label: str, vue: str, families: tuple[str, ...]):
    case = find_case(db, number)
    with operation(db, actor, "artefacts.view", case=case, case_number=number, params={"vue": vue}) as op:
        op.evidence_label = label
        ev = _evidence(db, case, label)
        run = latest_run(db, latest_analysis(db, ev), ev)
        return run, _records(db, run, families)


def registre_records(db, actor, number, label, famille: str | None = None):
    families = (famille,) if famille else REGISTRE_FAMILIES
    return _consulter(db, actor, number, label, "registre", families)


def navigateur_records(db, actor, number, label, type_: str | None = None):
    families = (type_,) if type_ else NAVIGATEUR_FAMILIES
    return _consulter(db, actor, number, label, "navigateurs", families)


def export(db: Session, actor: Actor | None, number: str, label: str, dest: str | Path) -> Path:
    """Exporte tous les artefacts en JSON reproductible (sans horodatage d'exécution)."""
    case = find_case(db, number)
    dest = Path(dest)
    with operation(db, actor, "artefacts.export", case=case, case_number=number, params={"vers": str(dest)}) as op:
        op.evidence_label = label
        ev = _evidence(db, case, label)
        analysis = latest_analysis(db, ev)
        run = latest_run(db, analysis, ev)
        all_families = REGISTRE_FAMILIES + NAVIGATEUR_FAMILIES
        document = {
            "format": "argus-artefacts-v1",
            "dossier": case.number,
            "preuve": {"label": ev.label, "scelle": ev.seal_number, "sha256_image": run.image_sha256},
            "analyse": analysis.id,
            "argus": __version__,
            "regipy": run.regipy_version,
            "resume": json.loads(run.summary),
            "artefacts": [
                {
                    "famille": r.family, "sujet": r.subject, "libelle": r.label, "valeur": r.value,
                    "horodatage_utc": clock.iso_ns(r.ts_ns) if r.ts_ns is not None else None,
                    "nature": r.ts_kind, "confiance": r.confidence, "detail": json.loads(r.detail),
                }  # fmt: skip
                for r in _records(db, run, all_families)
            ],
        }
        dest.write_text(json.dumps(document, indent=2, ensure_ascii=False), encoding="utf-8")
        op.params.update(artefacts=len(document["artefacts"]))
        op.detail = f"Export de {len(document['artefacts'])} artefact(s) vers {dest}"
    return dest
