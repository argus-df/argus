"""Récupération (phase 3) : fichiers supprimés, carving, corbeille Windows.

Une récupération porte sur la dernière analyse d'une preuve. Elle commence,
comme l'analyse, par recalculer l'empreinte de l'image (EF-12), puis, pour
chaque système de fichiers :

1. lit l'allocation de chaque bloc (forensics.allocation) ;
2. classe chaque fichier supprimé indexé : intact, partiel ou métadonnées
   seules, avec motif et confiance (forensics.recovery) ;
3. carve l'espace non alloué (forensics.carving) et rapproche chaque objet
   trouvé du fichier supprimé qui commençait au même bloc ;
4. lit les fiches $I de la corbeille Windows (forensics.recyclebin).

Chaque élément récupéré porte sa méthode et son niveau de confiance (EF-32).
Un fragment ou un contenu altéré n'est jamais présenté comme récupéré.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

import pytsk3
from sqlalchemy import select
from sqlalchemy.orm import Session

from argus import __version__
from argus.core import clock
from argus.core.authz import Actor
from argus.core.errors import IntegrityFailure, NotFound, ValidationError
from argus.core.models import (
    Analysis,
    CarvedRecord,
    DeletedFileState,
    Evidence,
    FileRecord,
    PartitionRecord,
    Recovery,
    RecycleEntry,
)
from argus.core.operations import operation
from argus.forensics import allocation, carving, recovery, recyclebin, tree, volumes
from argus.forensics.image import open_image
from argus.services.analysis import (
    SAFE_NAME,
    _evidence,
    _filesystems,
    _iter_record_content,
    _segments,
    latest_analysis,
    tsk_version,
    verify_image,
)
from argus.services.cases import find_case

MAX_ERRORS_KEPT = 200
STATE_LABELS = {
    recovery.INTACT: "contenu intact",
    recovery.PARTIEL: "partiellement réalloué ou réécrit",
    recovery.METADONNEES: "métadonnées seules",
    carving.RECUPERE: "récupéré",
    carving.ALTERE: "altéré : ne pas présenter comme récupéré",
    carving.FRAGMENT: "fragment : ne pas présenter comme récupéré",
}
CARVED_WARNING = {
    carving.ALTERE: (
        "Objet ALTÉRÉ : sa structure est complète mais son contrôle échoue (contenu modifié, ou blocs "
        "assemblés à tort). Ce n'est pas un fichier récupéré ; il ne doit pas être présenté comme tel."
    ),
    carving.FRAGMENT: (
        "FRAGMENT : début de fichier dont la fin n'a pas été trouvée. Ce n'est pas un fichier récupéré ; "
        "il ne doit pas être présenté comme tel."
    ),
}


# --- Accès -------------------------------------------------------------------------


def latest_recovery(db: Session, analysis: Analysis, ev: Evidence) -> Recovery:
    rec = db.scalar(
        select(Recovery)
        .where(Recovery.analysis_id == analysis.id, Recovery.status == "terminee")
        .order_by(Recovery.id.desc())
        .limit(1)
    )
    if rec is None:
        raise NotFound(f"Aucune récupération sur la dernière analyse de {ev.label} : lancez « argus-df evidence recover ».")
    return rec


def _partitions(db: Session, analysis: Analysis) -> list[PartitionRecord]:
    return list(
        db.scalars(
            select(PartitionRecord).where(PartitionRecord.analysis_id == analysis.id).order_by(PartitionRecord.addr)
        )
    )


# --- Récupération ------------------------------------------------------------------


def _recover_fs(
    db: Session,
    run: Recovery,
    part: PartitionRecord,
    img: pytsk3.Img_Info,
    fs: pytsk3.FS_Info,
    errors: list[str],
) -> dict:
    offset = part.start * part.sector_size
    records = list(
        db.scalars(select(FileRecord).where(FileRecord.partition_id == part.id).order_by(FileRecord.id))
    )
    summary: dict = {"systeme_de_fichiers": part.fs_type}
    try:
        amap = allocation.read_allocation(img, offset, fs)
    except (allocation.UnsupportedFilesystem, OSError) as exc:
        errors.append(f"Partition {part.addr} : allocation des blocs illisible ({exc}) ; récupération non faite.")
        summary["erreur"] = str(exc)
        return summary
    summary.update(taille_bloc=amap.block_size, blocs=amap.block_count, blocs_libres=amap.free_count())

    # 1. Fichiers supprimés. L'index a été construit dans l'ordre du parcours : on le rejoue.
    ftype = int(fs.info.ftype)
    assessed: list[tuple[FileRecord, recovery.Claim]] = []
    nodes = tree.walk(fs)
    for rec, node in zip(records, nodes, strict=False):
        if node.fls_line() != rec.fls_line:
            raise IntegrityFailure(
                f"Partition {part.addr} : le système de fichiers ne correspond plus à l'index "
                f"({rec.fls_line!r} attendu, {node.fls_line()!r} lu). Relancez l'analyse."
            )
        if not recovery.is_candidate(node):
            continue
        assessed.append((rec, recovery.claim(node, recovery.assess(node, amap, ftype))))
    # Entrées supprimées qui désignent les mêmes blocs : seule la plus récente peut être intacte.
    resolved = recovery.resolve_overlaps([c for _, c in assessed])
    states: list[DeletedFileState] = [
        DeletedFileState(
            recovery_id=run.id, file_id=rec.id, state=st.state, confidence=st.confidence, method=recovery.METHOD,
            reason=st.reason, resident=st.resident, blocks_described=st.blocks_described,
            blocks_reallocated=st.blocks_reallocated, first_block=st.first_block, restored_size=st.restored_size,
            sha256=st.sha256, real_type=st.real_type, check_status=st.check_status, check_detail=st.check_detail,
        )  # fmt: skip
        for (rec, _), st in zip(assessed, resolved, strict=True)
    ]
    db.add_all(states)
    db.flush()
    summary["supprimes"] = dict(sorted(Counter(s.state for s in states).items()))

    # 2. Carving de l'espace non alloué, rapproché des fichiers supprimés par leur premier bloc.
    by_first_block = {s.first_block: s.file_id for s in states if s.first_block is not None and not s.resident}
    stream = carving.UnallocatedStream(img, offset, amap)
    items = carving.carve(stream)
    db.add_all(
        CarvedRecord(
            recovery_id=run.id, partition_id=part.id, image_offset=it.image_offset, length=it.length, kind=it.kind,
            state=it.state, confidence=it.confidence, method=carving.METHOD, check_status=it.check_status,
            detail=it.detail, sha256=it.sha256, block_runs=json.dumps(it.block_runs), block_size=amap.block_size,
            matches_file_id=by_first_block.get(it.first_block),
        )  # fmt: skip
        for it in items
    )
    db.flush()
    summary["octets_non_alloues"] = stream.size
    summary["carving"] = dict(sorted(Counter(it.state for it in items).items()))

    # 3. Corbeille Windows
    by_dir_name = {(r.path.rsplit("/", 1)[0] if "/" in r.path else "", r.name, r.deleted): r for r in records}
    entries = 0
    for rec in records:
        if rec.stream or not recyclebin.is_info_name(rec.name) or not recyclebin.in_recycle_bin(rec.path):
            continue
        if rec.deleted or rec.sha256 is None or rec.size > recyclebin.MAX_INFO_BYTES:
            continue
        try:
            data = b"".join(_iter_record_content(fs, rec))
        except OSError as exc:
            errors.append(f"{rec.path} : {exc}")
            continue
        info = recyclebin.parse(data)
        if info is None:
            continue
        parent = rec.path.rsplit("/", 1)[0]
        content = by_dir_name.get((parent, recyclebin.content_name(rec.name), False))
        db.add(
            RecycleEntry(
                recovery_id=run.id, info_file_id=rec.id, content_file_id=content.id if content else None,
                version=info.version, original_path=info.original_path, size=info.size,
                deleted_at_ns=info.deleted_at_ns,
            )  # fmt: skip
        )
        entries += 1
    summary["corbeille"] = entries
    return summary


def recover(db: Session, actor: Actor | None, number: str, label: str) -> Recovery:
    """Revérifie l'image, puis classe les supprimés, carve l'espace libre et lit la corbeille."""
    case = find_case(db, number)
    with operation(db, actor, "evidence.recover", case=case, case_number=number) as op:
        op.evidence_label = label
        ev = _evidence(db, case, label)
        analysis = latest_analysis(db, ev)
        digests, compromised = verify_image(ev, op, "récupération")
        if not compromised:
            run = Recovery(
                analysis_id=analysis.id, actor_id=actor.user_id, started_at=clock.now_iso(),
                image_sha256=digests.sha256, argus_version=__version__, tsk_version=tsk_version(),
            )  # fmt: skip
            db.add(run)
            db.flush()
            img = open_image(ev.path)
            errors: list[str] = []
            summary = {}
            for part in _partitions(db, analysis):
                if part.fs_type is None:
                    continue
                fs, _, error = volumes.open_fs(img, part.start * part.sector_size)
                if fs is None:
                    errors.append(f"Partition {part.addr} : {error}")
                    continue
                summary[str(part.addr)] = _recover_fs(db, run, part, img, fs, errors)
            run.summary = json.dumps(summary, ensure_ascii=False, sort_keys=True)
            run.errors = json.dumps(errors[:MAX_ERRORS_KEPT], ensure_ascii=False)
            run.status, run.finished_at = "terminee", clock.now_iso()
            totals = {"supprimes": Counter(), "carving": Counter()}
            for s in summary.values():
                for key in totals:
                    totals[key].update(s.get(key, {}))
            op.params.update(
                analyse=analysis.id, recuperation=run.id, sha256_verifie=digests.sha256,
                supprimes=dict(totals["supprimes"]), carving=dict(totals["carving"]), erreurs=len(errors),
            )  # fmt: skip
            op.detail = (
                f"Récupération {run.id} : {sum(totals['supprimes'].values())} supprimé(s) classé(s), "
                f"{totals['carving'].get(carving.RECUPERE, 0)} objet(s) récupéré(s) par carving"
            )
    if compromised:
        raise IntegrityFailure(compromised)
    return run


# --- Consultation ------------------------------------------------------------------


@dataclass(frozen=True)
class DeletedView:
    state: DeletedFileState
    file: FileRecord
    partition: PartitionRecord


@dataclass(frozen=True)
class CarvedView:
    item: CarvedRecord
    partition: PartitionRecord
    matches: FileRecord | None


@dataclass(frozen=True)
class RecycleView:
    entry: RecycleEntry
    info: FileRecord
    content: FileRecord | None


def _context(db: Session, actor, number: str, label: str, view: str, extra: dict | None = None):
    case = find_case(db, number)
    return case, operation(db, actor, "evidence.browse", case=case, case_number=number,
                           params={"vue": view, **(extra or {})})  # fmt: skip


def summary(db: Session, actor: Actor | None, number: str, label: str) -> Recovery:
    case, op_ctx = _context(db, actor, number, label, "recuperation")
    with op_ctx as op:
        op.evidence_label = label
        ev = _evidence(db, case, label)
        return latest_recovery(db, latest_analysis(db, ev), ev)


def deleted(db: Session, actor: Actor | None, number: str, label: str, state: str | None = None) -> list[DeletedView]:
    case, op_ctx = _context(db, actor, number, label, "supprimes", {"etat": state} if state else None)
    with op_ctx as op:
        op.evidence_label = label
        ev = _evidence(db, case, label)
        analysis = latest_analysis(db, ev)
        run = latest_recovery(db, analysis, ev)
        parts = {p.id: p for p in _partitions(db, analysis)}
        query = (
            select(DeletedFileState, FileRecord)
            .join(FileRecord, FileRecord.id == DeletedFileState.file_id)
            .where(DeletedFileState.recovery_id == run.id)
        )
        if state:
            query = query.where(DeletedFileState.state == state)
        rows = db.execute(query.order_by(FileRecord.partition_id, FileRecord.path, FileRecord.inode)).all()
        return [DeletedView(s, f, parts[f.partition_id]) for s, f in rows]


def carved(db: Session, actor: Actor | None, number: str, label: str, state: str | None = None) -> list[CarvedView]:
    case, op_ctx = _context(db, actor, number, label, "carving", {"etat": state} if state else None)
    with op_ctx as op:
        op.evidence_label = label
        ev = _evidence(db, case, label)
        analysis = latest_analysis(db, ev)
        run = latest_recovery(db, analysis, ev)
        return _carved_views(db, analysis, run, state)


def _carved_views(db: Session, analysis: Analysis, run: Recovery, state: str | None = None) -> list[CarvedView]:
    parts = {p.id: p for p in _partitions(db, analysis)}
    query = select(CarvedRecord).where(CarvedRecord.recovery_id == run.id)
    if state:
        query = query.where(CarvedRecord.state == state)
    items = db.scalars(query.order_by(CarvedRecord.image_offset)).all()
    return [
        CarvedView(c, parts[c.partition_id], db.get(FileRecord, c.matches_file_id) if c.matches_file_id else None)
        for c in items
    ]


def recycle_bin(db: Session, actor: Actor | None, number: str, label: str) -> list[RecycleView]:
    case, op_ctx = _context(db, actor, number, label, "corbeille")
    with op_ctx as op:
        op.evidence_label = label
        ev = _evidence(db, case, label)
        run = latest_recovery(db, latest_analysis(db, ev), ev)
        return _recycle_views(db, run)


def _recycle_views(db: Session, run: Recovery) -> list[RecycleView]:
    entries = db.scalars(
        select(RecycleEntry).where(RecycleEntry.recovery_id == run.id).order_by(RecycleEntry.deleted_at_ns, RecycleEntry.id)
    ).all()
    return [
        RecycleView(e, db.get(FileRecord, e.info_file_id), db.get(FileRecord, e.content_file_id) if e.content_file_id else None)
        for e in entries
    ]


# --- Extraction d'un objet carvé ------------------------------------------------------


@dataclass(frozen=True)
class CarvedExtraction:
    path: Path
    provenance_path: Path
    sha256: str
    state: str

    @property
    def concordant(self) -> bool:
        return True


def extract_carved(
    db: Session, actor: Actor | None, number: str, label: str, carved_id: int, dest_dir: str | Path
) -> CarvedExtraction:
    """Écrit les octets d'un objet carvé, en lecture seule, avec sa fiche de provenance."""
    case = find_case(db, number)
    dest_dir = Path(dest_dir).resolve()
    with operation(db, actor, "evidence.extract", case=case, case_number=number, params={"carving": carved_id}) as op:
        op.evidence_label = label
        ev = _evidence(db, case, label)
        analysis = latest_analysis(db, ev)
        run = latest_recovery(db, analysis, ev)
        item = db.get(CarvedRecord, carved_id)
        if item is None or item.recovery_id != run.id:
            raise NotFound(f"Objet carvé {carved_id} inconnu dans la dernière récupération de {ev.label}.")
        part = db.get(PartitionRecord, item.partition_id)
        _segments(ev)
        ext = carving.EXTENSIONS.get(item.kind, "bin")
        suffix = "" if item.state == carving.RECUPERE else f"-{item.state.upper()}"
        target = dest_dir / SAFE_NAME.sub("_", f"{ev.label}-C{item.id:06d}{suffix}.{ext}")
        sidecar = target.with_name(target.name + ".provenance.json")
        if target.exists() or sidecar.exists():
            raise ValidationError(f"Destination déjà présente, rien n'est écrasé : {target}")
        dest_dir.mkdir(parents=True, exist_ok=True)

        img = open_image(ev.path)
        fs_offset = part.start * part.sector_size
        h, remaining = hashlib.sha256(), item.length
        with open(target, "xb") as out:
            for block, count in json.loads(item.block_runs):
                take = min(remaining, count * item.block_size)
                data = img.read(fs_offset + block * item.block_size, take)
                h.update(data)
                out.write(data)
                remaining -= len(data)
        digest = h.hexdigest()
        if remaining or digest != item.sha256:
            target.unlink(missing_ok=True)
            op.outcome = "discordance"
            op.detail = "Octets relus différents de ceux de la récupération : l'image a changé"
            raise IntegrityFailure(f"L'objet carvé {carved_id} ne se relit plus à l'identique : rien n'est conservé.")
        os.chmod(target, stat.S_IREAD)

        match = db.get(FileRecord, item.matches_file_id) if item.matches_file_id else None
        provenance = {
            "format": "argus-provenance-v1",
            "dossier": case.number,
            "preuve": {"label": ev.label, "scelle": ev.seal_number, "sha256_image": ev.sha256, "fichier_image": ev.path},
            "partition": {
                "numero": part.addr, "description": part.description, "secteur_debut": part.start,
                "taille_secteur": part.sector_size, "offset_octets": fs_offset, "systeme_de_fichiers": part.fs_type,
            },  # fmt: skip
            "objet_carve": {
                "id": item.id, "type": item.kind, "offset_image": item.image_offset, "taille": item.length,
                "taille_bloc": item.block_size, "blocs": json.loads(item.block_runs),
                "fichier_supprime_correspondant": (match.path + (f":{match.stream}" if match.stream else "")) if match else None,
            },  # fmt: skip
            "recuperation": {
                "methode": item.method, "etat": item.state, "libelle": STATE_LABELS[item.state],
                "confiance": item.confidence, "controle": item.check_status, "detail": item.detail,
            },  # fmt: skip
            "extraction": {
                "fichier": target.name, "sha256": digest, "par": actor.username, "le": clock.now_iso(),
                "argus": __version__, "tsk": tsk_version(), "recuperation_id": run.id,
            },  # fmt: skip
        }
        if item.state in CARVED_WARNING:
            provenance["avertissement"] = CARVED_WARNING[item.state]
        sidecar.write_text(json.dumps(provenance, indent=2, ensure_ascii=False), encoding="utf-8")
        os.chmod(sidecar, stat.S_IREAD)
        op.params.update(etat=item.state, confiance=item.confidence, sha256=digest, vers=str(target))
        op.detail = f"Objet carvé {item.id} ({STATE_LABELS[item.state]}) extrait vers {target}"
    return CarvedExtraction(target, sidecar, digest, item.state)


# --- Export ------------------------------------------------------------------------


def export_section(db: Session, analysis: Analysis) -> tuple[dict | None, dict | None]:
    """Bloc « recuperation » de l'export, et ce qui relève de l'exécution (identifiants, dates)."""
    run = db.scalar(
        select(Recovery)
        .where(Recovery.analysis_id == analysis.id, Recovery.status == "terminee")
        .order_by(Recovery.id.desc())
        .limit(1)
    )
    if run is None:
        return None, None
    parts = {p.id: p.addr for p in _partitions(db, analysis)}
    rows = db.execute(
        select(DeletedFileState, FileRecord)
        .join(FileRecord, FileRecord.id == DeletedFileState.file_id)
        .where(DeletedFileState.recovery_id == run.id)
    ).all()
    supprimes = sorted(
        (
            {
                "partition": parts[f.partition_id], "chemin": f.path, "flux": f.stream, "inode": f.inode,
                "etat": s.state, "confiance": s.confidence, "methode": s.method, "motif": s.reason,
                "blocs_decrits": s.blocks_described, "blocs_realloues": s.blocks_reallocated,
                "premier_bloc": s.first_block, "resident": s.resident, "taille_relue": s.restored_size,
                "sha256": s.sha256, "type_reel": s.real_type, "controle": s.check_status,
            }  # fmt: skip
            for s, f in rows
        ),
        key=lambda r: (r["partition"], r["chemin"], r["flux"] or "", r["inode"]),
    )
    carves = []
    for view in _carved_views(db, analysis, run):
        c = view.item
        carves.append(
            {
                "partition": view.partition.addr, "offset_image": c.image_offset, "taille": c.length, "type": c.kind,
                "etat": c.state, "confiance": c.confidence, "methode": c.method, "controle": c.check_status,
                "detail": c.detail, "sha256": c.sha256, "blocs": json.loads(c.block_runs),
                "fichier_supprime": (view.matches.path if view.matches else None),
            }  # fmt: skip
        )
    corbeille = [
        {
            "fiche": v.info.path, "contenu": v.content.path if v.content else None, "version": v.entry.version,
            "chemin_origine": v.entry.original_path, "taille": v.entry.size,
            "supprime_le": clock.iso_ns(v.entry.deleted_at_ns),
        }  # fmt: skip
        for v in _recycle_views(db, run)
    ]
    section = {
        "partitions": json.loads(run.summary),
        "supprimes": supprimes,
        "carving": carves,
        "corbeille": corbeille,
        "erreurs": json.loads(run.errors),
    }
    execution = {"id": run.id, "debut": run.started_at, "fin": run.finished_at,
                 "image_sha256_verifiee": run.image_sha256}  # fmt: skip
    return section, execution
