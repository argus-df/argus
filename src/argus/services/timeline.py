"""Chronologie d'un dossier (EF-40, EF-41) : construction, consultation filtrée, export CSV.

La chronologie se construit à partir de l'index (dernière analyse terminée de
chaque preuve) et, si elle existe, de la dernière récupération (dates de mise
à la corbeille). Elle ne relit pas les images : leur empreinte a été vérifiée
au début de l'analyse dont elle provient, et cette empreinte est inscrite dans
la chronologie, son export et le journal.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path
from zoneinfo import ZoneInfo

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from argus import __version__
from argus.core import clock
from argus.core.authz import Actor
from argus.core.errors import NotFound, ValidationError
from argus.core.models import (
    Analysis, ArtifactRecord, ArtifactRun, Case, Evidence, FileRecord, PartitionRecord, RecycleEntry, Recovery,
    Timeline, TimelineEvent,
)  # fmt: skip
from argus.core.operations import operation
from argus.forensics import timeline as tl
from argus.services.cases import find_case

EXPORT_FORMAT = "argus-chronologie-v1"
CSV_COLUMNS = [
    "date", "date_utc", "macb", "source", "preuve", "partition", "systeme_de_fichiers", "inode", "chemin",
    "supprime", "taille", "mode", "uid", "gid", "heure_locale_convertie", "description",
]  # fmt: skip
FN_DESCRIPTION = "Dates de l'attribut $FILE_NAME (modifiées par le système, rarement par un logiciel)"
LOCAL_DESCRIPTION = "Heure locale de l'appareil, convertie avec le fuseau {tz}"


# --- Construction ------------------------------------------------------------------


def _latest_analysis(db: Session, ev: Evidence) -> Analysis | None:
    return db.scalar(
        select(Analysis).where(Analysis.evidence_id == ev.id, Analysis.status == "terminee").order_by(Analysis.id.desc()).limit(1)
    )


def _latest_recovery(db: Session, analysis: Analysis) -> Recovery | None:
    return db.scalar(
        select(Recovery).where(Recovery.analysis_id == analysis.id, Recovery.status == "terminee").order_by(Recovery.id.desc()).limit(1)
    )


def _latest_artifact_run(db: Session, analysis: Analysis) -> ArtifactRun | None:
    return db.scalar(
        select(ArtifactRun).where(ArtifactRun.analysis_id == analysis.id, ArtifactRun.status == "terminee").order_by(ArtifactRun.id.desc()).limit(1)
    )


# Familles d'artefacts du registre -> SOURCE_REGISTRE ; des navigateurs -> SOURCE_NAVIGATEUR.
_ARTIFACT_SOURCE = {
    "systeme": tl.SOURCE_REGISTRE, "usb": tl.SOURCE_REGISTRE, "execution": tl.SOURCE_REGISTRE,
    "compte": tl.SOURCE_REGISTRE, "navigation": tl.SOURCE_NAVIGATEUR, "telechargement": tl.SOURCE_NAVIGATEUR,
}  # fmt: skip


def _artifact_events(db: Session, run: ArtifactRun, label: str, parts: dict[int, PartitionRecord]) -> list[dict]:
    """Un événement ponctuel (« .... ») par artefact horodaté de la dernière extraction."""
    out = []
    rows = db.scalars(
        select(ArtifactRecord).where(ArtifactRecord.run_id == run.id, ArtifactRecord.ts_ns.is_not(None))
    )
    for rec in rows:
        source = _ARTIFACT_SOURCE.get(rec.family, tl.SOURCE_REGISTRE)
        src_file = db.get(FileRecord, rec.source_file_id)
        part = parts.get(src_file.partition_id) if src_file else None
        detail = f"{rec.label} : {rec.value}".strip(" :") if rec.value else rec.label
        out.append(
            dict(
                ts_ns=rec.ts_ns, macb="....", source=source, evidence_label=label,
                partition_addr=part.addr if part else -1, fs_type=part.fs_type if part else None,
                file_id=rec.source_file_id, inode=src_file.inode if src_file else "",
                path=rec.subject, deleted=False, size=0, mode="", uid=0, gid=0, local_time=False,
                description=detail,
            )  # fmt: skip
        )
    return out


def _events_for_record(rec: FileRecord, part: PartitionRecord, label: str, source_tz: ZoneInfo) -> list[dict]:
    """Événements d'une entrée de l'index ; une entrée sans métadonnées (dates nulles) n'en produit aucun."""
    convert = (lambda ns: tl.local_to_utc_ns(ns, source_tz)) if part.local_time else (lambda ns: ns)
    display = rec.path + (f":{rec.stream}" if rec.stream else "")
    is_ntfs = part.fs_type == "NTFS"
    common = dict(
        evidence_label=label, partition_addr=part.addr, fs_type=part.fs_type, file_id=rec.id, deleted=rec.deleted,
        mode=rec.mode, uid=rec.uid, gid=rec.gid, local_time=part.local_time,
        description=LOCAL_DESCRIPTION.format(tz=source_tz.key) if part.local_time else "",
    )  # fmt: skip
    times = {"m": rec.mtime_ns, "a": rec.atime_ns, "c": rec.ctime_ns, "b": rec.crtime_ns}
    out = [
        dict(common, ts_ns=ts, macb=macb, source=tl.SOURCE_SI if is_ntfs else tl.SOURCE_FS, inode=rec.inode,
             path=display, size=rec.size)  # fmt: skip
        for ts, macb in tl.group({k: convert(v) for k, v in times.items()})
    ]
    if rec.fn_attr_id is not None:
        fn = {"m": rec.fn_mtime_ns, "a": rec.fn_atime_ns, "c": rec.fn_ctime_ns, "b": rec.fn_crtime_ns}
        out += [
            dict(common, ts_ns=ts, macb=macb, source=tl.SOURCE_FN, inode=f"{rec.meta_addr}-48-{rec.fn_attr_id}",
                 path=rec.path, size=rec.fn_size or 0, description=FN_DESCRIPTION)  # fmt: skip
            for ts, macb in tl.group({k: v or 0 for k, v in fn.items()})
        ]
    return out


def _recycle_events(db: Session, run: Recovery, label: str, parts: dict[int, PartitionRecord]) -> list[dict]:
    out = []
    for entry in db.scalars(select(RecycleEntry).where(RecycleEntry.recovery_id == run.id)):
        info = db.get(FileRecord, entry.info_file_id)
        part = parts[info.partition_id]
        out.append(
            dict(
                ts_ns=entry.deleted_at_ns, macb="....", source=tl.SOURCE_RECYCLE, evidence_label=label,
                partition_addr=part.addr, fs_type=part.fs_type, file_id=info.id, inode=info.inode,
                path=entry.original_path, deleted=info.deleted, size=entry.size, mode="", uid=0, gid=0,
                local_time=False,
                description=f"Mis à la corbeille ({entry.size} octets) ; fiche {info.path}",
            )  # fmt: skip
        )
    return out


def _sort_key(e: dict) -> tuple:
    return (e["ts_ns"], e["evidence_label"], e["partition_addr"], e["path"], e["inode"], e["source"], e["macb"])


def build(
    db: Session, actor: Actor | None, number: str, display_tz: str = "UTC", source_tz: str | None = None
) -> Timeline:
    """Construit la chronologie du dossier à partir de la dernière analyse de chaque preuve."""
    case = find_case(db, number)
    source_tz = source_tz or display_tz
    params = {"fuseau": display_tz, "fuseau_source": source_tz}
    with operation(db, actor, "timeline.build", case=case, case_number=number, params=params) as op:
        shown, device = tl.zone(display_tz), tl.zone(source_tz)
        evidences = db.scalars(select(Evidence).where(Evidence.case_id == case.id).order_by(Evidence.label)).all()
        sources, skipped, events = [], [], []
        for ev in evidences:
            analysis = _latest_analysis(db, ev)
            if analysis is None:
                skipped.append(ev.label)
                continue
            parts = {p.id: p for p in db.scalars(select(PartitionRecord).where(PartitionRecord.analysis_id == analysis.id))}
            records = db.scalars(select(FileRecord).where(FileRecord.analysis_id == analysis.id).order_by(FileRecord.id))
            for rec in records:
                events += _events_for_record(rec, parts[rec.partition_id], ev.label, device)
            recovery = _latest_recovery(db, analysis)
            if recovery is not None:
                events += _recycle_events(db, recovery, ev.label, parts)
            artefacts = _latest_artifact_run(db, analysis)
            if artefacts is not None:
                events += _artifact_events(db, artefacts, ev.label, parts)
            sources.append({
                "preuve": ev.label, "scelle": ev.seal_number, "statut": ev.status, "analyse": analysis.id,
                "sha256_image": analysis.image_sha256, "recuperation": recovery.id if recovery else None,
                "artefacts": artefacts.id if artefacts else None,
                "heure_locale": sorted({f"{p.addr}:{p.fs_type}" for p in parts.values() if p.local_time}),
            })  # fmt: skip
        if not sources:
            raise NotFound(
                f"Aucune preuve analysée dans le dossier {case.number} : lancez « argus-df evidence analyze »."
            )
        events.sort(key=_sort_key)
        run = Timeline(
            case_id=case.id, actor_id=actor.user_id, started_at=clock.now_iso(), display_tz=shown.key,
            source_tz=device.key, argus_version=__version__, sources=json.dumps(sources, ensure_ascii=False),
        )  # fmt: skip
        db.add(run)
        db.flush()
        db.add_all(TimelineEvent(timeline_id=run.id, **e) for e in events)
        by_source: dict[str, int] = {}
        for e in events:
            by_source[e["source"]] = by_source.get(e["source"], 0) + 1
        summary = {
            "evenements": len(events), "par_source": by_source, "preuves_non_analysees": skipped,
            "premier": tl.format_utc(events[0]["ts_ns"]) if events else None,
            "dernier": tl.format_utc(events[-1]["ts_ns"]) if events else None,
        }  # fmt: skip
        run.summary = json.dumps(summary, ensure_ascii=False, sort_keys=True)
        run.status, run.finished_at = "terminee", clock.now_iso()
        op.params.update(
            chronologie=run.id, evenements=len(events), preuves=[s["preuve"] for s in sources],
            analyses=[s["analyse"] for s in sources], non_analysees=skipped,
        )  # fmt: skip
        op.detail = f"Chronologie {run.id} : {len(events)} événement(s), {len(sources)} preuve(s)"
    return run


# --- Consultation ------------------------------------------------------------------


@dataclass(frozen=True)
class EventFilter:
    since: str | None = None  # saisies de l'enquêteur, lues dans le fuseau d'affichage
    until: str | None = None
    types: tuple[str, ...] = ()
    path: str | None = None
    evidence: str | None = None
    sources: tuple[str, ...] = ()
    deleted_only: bool = False

    def params(self) -> dict:
        return {k: list(v) if isinstance(v, tuple) else v for k, v in self.__dict__.items() if v}


@dataclass
class TimelineView:
    timeline: Timeline
    zone: ZoneInfo
    events: list[TimelineEvent] = field(default_factory=list)
    total: int = 0


def latest_timeline(db: Session, case: Case) -> Timeline:
    run = db.scalar(
        select(Timeline).where(Timeline.case_id == case.id, Timeline.status == "terminee").order_by(Timeline.id.desc()).limit(1)
    )
    if run is None:
        raise NotFound(f"Pas encore de chronologie pour {case.number} : lancez « argus-df timeline build ».")
    return run


def _query(run: Timeline, flt: EventFilter, shown: ZoneInfo):
    query = select(TimelineEvent).where(TimelineEvent.timeline_id == run.id)
    if flt.since:
        query = query.where(TimelineEvent.ts_ns >= tl.parse_moment(flt.since, shown))
    if flt.until:
        query = query.where(TimelineEvent.ts_ns <= tl.parse_moment(flt.until, shown, end=True))
    if flt.types:
        unknown = [t for t in flt.types if t not in tl.TYPES]
        if unknown:
            raise ValidationError(f"Type d'événement inconnu : {', '.join(unknown)} (attendus : m, a, c, b, suppression).")
        conditions = [TimelineEvent.macb.like("_" * tl.MACB.index(t) + t + "%") for t in flt.types if t in tl.KINDS]
        if tl.DELETION in flt.types:
            conditions.append(TimelineEvent.source == tl.SOURCE_RECYCLE)
        query = query.where(or_(*conditions))
    if flt.sources:
        unknown = [s for s in flt.sources if s not in tl.SOURCES]
        if unknown:
            raise ValidationError(f"Source inconnue : {', '.join(unknown)} (attendues : {', '.join(tl.SOURCES)}).")
        query = query.where(TimelineEvent.source.in_(flt.sources))
    if flt.path:
        query = query.where(TimelineEvent.path.like(tl.glob_to_like(flt.path.lstrip("/")), escape="\\"))
    if flt.evidence:
        query = query.where(TimelineEvent.evidence_label == flt.evidence)
    if flt.deleted_only:
        query = query.where(TimelineEvent.deleted.is_(True))
    return query.order_by(TimelineEvent.id)


def events(
    db: Session,
    actor: Actor | None,
    number: str,
    flt: EventFilter = EventFilter(),
    tz: str | None = None,
    limit: int | None = None,
) -> TimelineView:
    """Événements de la dernière chronologie, filtrés, dans l'ordre chronologique."""
    case = find_case(db, number)
    params = {**flt.params(), "fuseau": tz, "limite": limit}
    with operation(db, actor, "timeline.view", case=case, case_number=number, params=params) as op:
        run = latest_timeline(db, case)
        shown = tl.zone(tz or run.display_tz)
        rows = list(db.scalars(_query(run, flt, shown)))
        view = TimelineView(run, shown, rows[:limit] if limit else rows, len(rows))
        op.params.update(chronologie=run.id, resultats=len(rows))
    return view


# --- Export CSV ----------------------------------------------------------------------


def csv_rows(view: TimelineView) -> list[dict]:
    return [
        {
            "date": tl.format_local(e.ts_ns, view.zone), "date_utc": tl.format_utc(e.ts_ns), "macb": e.macb,
            "source": e.source, "preuve": e.evidence_label, "partition": e.partition_addr,
            "systeme_de_fichiers": e.fs_type or "", "inode": e.inode, "chemin": "/" + e.path,
            "supprime": "oui" if e.deleted else "non", "taille": e.size, "mode": e.mode, "uid": e.uid, "gid": e.gid,
            "heure_locale_convertie": "oui" if e.local_time else "non", "description": e.description,
        }  # fmt: skip
        for e in view.events
    ]


def render_csv(view: TimelineView) -> bytes:
    """CSV UTF-8 (avec BOM, lu tel quel par les tableurs), séparateur virgule, une ligne par événement."""
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=CSV_COLUMNS, lineterminator="\r\n")
    writer.writeheader()
    writer.writerows(csv_rows(view))
    return buffer.getvalue().encode("utf-8-sig")


@dataclass(frozen=True)
class TimelineExport:
    path: Path
    provenance_path: Path
    sha256: str
    count: int


def export_csv(
    db: Session,
    actor: Actor | None,
    number: str,
    dest: str | Path,
    flt: EventFilter = EventFilter(),
    tz: str | None = None,
) -> TimelineExport:
    """Écrit le CSV (lecture seule, jamais d'écrasement) et sa fiche de provenance."""
    case = find_case(db, number)
    dest = Path(dest).resolve()
    sidecar = dest.with_name(dest.name + ".provenance.json")
    params = {**flt.params(), "fuseau": tz, "vers": str(dest)}
    with operation(db, actor, "timeline.export", case=case, case_number=number, params=params) as op:
        if dest.exists() or sidecar.exists():
            raise ValidationError(f"Destination déjà présente, rien n'est écrasé : {dest}")
        run = latest_timeline(db, case)
        shown = tl.zone(tz or run.display_tz)
        view = TimelineView(run, shown, list(db.scalars(_query(run, flt, shown))))
        view.total = len(view.events)
        data = render_csv(view)
        digest = hashlib.sha256(data).hexdigest()
        dest.parent.mkdir(parents=True, exist_ok=True)
        with open(dest, "xb") as out:
            out.write(data)
        os.chmod(dest, stat.S_IREAD)
        provenance = {
            "format": EXPORT_FORMAT,
            "dossier": case.number,
            "chronologie": {
                "id": run.id, "construite_le": run.finished_at, "fuseau_source_fat": run.source_tz,
                "argus": run.argus_version, "sources": json.loads(run.sources),
            },  # fmt: skip
            "filtres": flt.params(),
            "fuseau_affichage": shown.key,
            "fichier": {"nom": dest.name, "sha256": digest, "evenements": view.total, "colonnes": CSV_COLUMNS},
            "export": {"par": actor.username, "le": clock.now_iso(), "argus": __version__},
            "lecture": {
                "macb": "m : contenu modifié, a : accès, c : métadonnées changées, b : création ; « . » : non concerné",
                "sources": tl.SOURCE_LABELS,
                "heure_locale_convertie": "FAT et exFAT : heure de l'appareil convertie en UTC avec le fuseau déclaré",
            },  # fmt: skip
        }
        sidecar.write_text(json.dumps(provenance, indent=2, ensure_ascii=False), encoding="utf-8")
        os.chmod(sidecar, stat.S_IREAD)
        op.params.update(chronologie=run.id, evenements=view.total, sha256=digest)
        op.detail = f"{view.total} événement(s) exporté(s) vers {dest}"
    return TimelineExport(dest, sidecar, digest, view.total)
