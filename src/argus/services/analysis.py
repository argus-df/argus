"""Analyse disque d'une preuve : indexation, exploration, extraction, recherche, export.

Toute analyse commence par recalculer l'empreinte de l'image (EF-12) : une
image modifiée n'est pas analysée. L'index (partitions et entrées de systèmes
de fichiers) est conservé en base ; l'exploration et la recherche le lisent
sans rouvrir l'image, l'extraction relit l'image et compare l'empreinte du
fichier extrait à celle de l'index.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

import pytsk3
from sqlalchemy import select
from sqlalchemy.orm import Session

from argus import __version__
from argus.core import clock
from argus.core.authz import Actor
from argus.core.errors import IntegrityFailure, NotFound, ValidationError
from argus.core.hashing import hash_files
from argus.core.models import Analysis, Case, DeletedFileState, Evidence, FileRecord, PartitionRecord, Recovery
from argus.core.operations import operation
from argus.forensics import exif as exif_mod
from argus.forensics import signatures, tree, volumes
from argus.forensics.image import open_image
from argus.services.cases import find_case

HEAD_BYTES = 65536
MAX_ERRORS_KEPT = 200
EXPORT_FORMAT = "argus-analyse-v3"  # v2 : bloc « recuperation » (phase 3) ; v3 : dates $FILE_NAME, heure locale
DELETED_WARNING = (
    "Fichier supprimé : contenu lu tel que The Sleuth Kit le restitue à partir des "
    "métadonnées subsistantes ; ses blocs ont pu être réalloués. Intégrité non établie."
)


# --- Accès communs -------------------------------------------------------------


def _evidence(db: Session, case: Case, label: str) -> Evidence:
    ev = db.scalar(select(Evidence).where(Evidence.case_id == case.id, Evidence.label == label))
    if ev is None:
        raise NotFound(f"Preuve inconnue dans le dossier {case.number} : {label}")
    return ev


def _segments(ev: Evidence) -> list[Path]:
    segments = [Path(p) for p in json.loads(ev.segments)]
    missing = [str(p) for p in segments if not p.is_file()]
    if missing:
        raise NotFound(f"Fichier de preuve introuvable : {', '.join(missing)}")
    return segments


def latest_analysis(db: Session, ev: Evidence) -> Analysis:
    analysis = db.scalar(
        select(Analysis)
        .where(Analysis.evidence_id == ev.id, Analysis.status == "terminee")
        .order_by(Analysis.id.desc())
        .limit(1)
    )
    if analysis is None:
        raise NotFound(f"La preuve {ev.label} n'a pas encore été analysée : lancez « argus-df evidence analyze ».")
    return analysis


def tsk_version() -> str:
    return str(pytsk3.TSK_VERSION_STR)


# --- Indexation ------------------------------------------------------------------


def _file_record(node: tree.Node, analysis: Analysis, part: PartitionRecord, errors: list[str]) -> FileRecord:
    rec = FileRecord(
        analysis_id=analysis.id,
        partition_id=part.id,
        path=node.path,
        name=node.name,
        stream=node.stream,
        inode=node.inode,
        meta_addr=node.meta_addr,
        attr_type=node.attr_type,
        attr_id=node.attr_id,
        type_letters=node.type_letters,
        deleted=node.deleted,
        realloc=node.realloc,
        size=node.size,
        mode=node.mode_string(),
        uid=node.uid,
        gid=node.gid,
        atime_ns=node.atime_ns,
        mtime_ns=node.mtime_ns,
        ctime_ns=node.ctime_ns,
        crtime_ns=node.crtime_ns,
        extension=signatures.extension_of(node.stream or node.name),
        fls_line=node.fls_line(),
        body_line=node.body_line(),
        fn_body_line=node.fn_body_line(),
    )
    if node.fn is not None:
        rec.fn_attr_id, rec.fn_size = node.fn.attr_id, node.fn.size
        rec.fn_atime_ns, rec.fn_mtime_ns = node.fn.atime_ns, node.fn.mtime_ns
        rec.fn_ctime_ns, rec.fn_crtime_ns = node.fn.ctime_ns, node.fn.crtime_ns
    if not node.is_regular_content or node.meta_type is None:
        return rec
    try:
        data = None
        if node.deleted:
            head = node.head(HEAD_BYTES)
        elif node.size <= exif_mod.MAX_IMAGE_BYTES:
            data = node.read_all()
            head = data[:HEAD_BYTES]
            rec.sha256 = hashlib.sha256(data).hexdigest()
        else:
            head = node.head(HEAD_BYTES)
            rec.sha256 = node.sha256()
        # Un flux NTFS se juge sur son propre nom, pas sur l'extension du fichier qui le porte.
        verdict = signatures.verdict(node.stream or node.name, head)
        rec.real_type, rec.coherent, rec.type_reason = verdict.kind, verdict.coherent, verdict.reason
        if node.deleted:
            rec.type_reason += " (fichier supprimé : début du contenu seulement)"
        if data is not None and verdict.kind in exif_mod.EXIF_TYPES:
            meta = exif_mod.read_exif(data)
            rec.exif = json.dumps(meta, ensure_ascii=False, sort_keys=True) if meta else None
    except OSError as exc:
        rec.error = f"Lecture impossible : {exc}"
        if len(errors) < MAX_ERRORS_KEPT:
            errors.append(f"{part.description} / {node.display_path} : {exc}")
    return rec


def _index_fs(db: Session, analysis: Analysis, part: PartitionRecord, fs: pytsk3.FS_Info, errors: list[str]) -> int:
    count, batch = 0, []
    for node in tree.walk(fs):
        batch.append(_file_record(node, analysis, part, errors))
        count += 1
        if len(batch) >= 500:
            db.add_all(batch)
            db.flush()
            batch = []
    db.add_all(batch)
    db.flush()
    return count


def _index(db: Session, analysis: Analysis, ev: Evidence) -> tuple[int, list[str]]:
    img = open_image(ev.path)
    errors: list[str] = []
    total = 0
    vs = volumes.read_volume_system(img)
    analysis.vs_type = vs.vs_type
    if vs.vs_type is None:
        # Système de fichiers seul, sans table de partitions.
        part = PartitionRecord(
            analysis_id=analysis.id, addr=-1, slot="-", start=0, length=ev.size // 512, sector_size=512,
            description="Volume sans table de partitions", kind="volume",
        )  # fmt: skip
        candidates = [(part, 0)]
        db.add(part)
    else:
        candidates = []
        for p in vs.partitions:
            part = PartitionRecord(
                analysis_id=analysis.id, addr=p.addr, slot=p.slot, start=p.start, length=p.length,
                sector_size=p.sector_size, description=p.description, kind=p.kind, mmls_line=p.mmls_line(),
            )  # fmt: skip
            db.add(part)
            if p.kind == volumes.ALLOC:
                candidates.append((part, p.offset))
    db.flush()
    for part, offset in candidates:
        fs, fs_type, error = volumes.open_fs(img, offset)
        part.fs_type, part.fs_error = fs_type, error
        if fs is not None:
            part.local_time = tree.is_local_time(fs)
            total += _index_fs(db, analysis, part, fs, errors)
    return total, errors


def verify_image(ev: Evidence, op, what: str):
    """Recalcule l'empreinte de l'image (EF-12). Renvoie (empreintes, message si l'image a changé)."""
    digests = hash_files(_segments(ev))
    ev.last_verified_at = clock.now_iso()
    if digests.sha256 == ev.sha256 and digests.sha512 == ev.sha512:
        return digests, None
    ev.status = "compromise"
    op.outcome = "discordance"
    op.params.update(sha256_attendu=ev.sha256, sha256_calcule=digests.sha256)
    op.detail = f"EMPREINTES DIFFÉRENTES : {what} refusée, preuve compromise"
    return digests, f"La preuve {ev.label} ne correspond plus à son empreinte d'enregistrement : {what} refusée."


def analyze(db: Session, actor: Actor | None, number: str, label: str) -> Analysis:
    """Revérifie l'empreinte de l'image puis l'indexe entièrement."""
    case = find_case(db, number)
    with operation(db, actor, "evidence.analyze", case=case, case_number=number) as op:
        op.evidence_label = label
        ev = _evidence(db, case, label)
        digests, compromised = verify_image(ev, op, "analyse")
        if not compromised:
            analysis = Analysis(
                evidence_id=ev.id, actor_id=actor.user_id, started_at=clock.now_iso(), image_sha256=digests.sha256,
                argus_version=__version__, tsk_version=tsk_version(),
            )  # fmt: skip
            db.add(analysis)
            db.flush()
            total, errors = _index(db, analysis, ev)
            analysis.file_count, analysis.errors = total, json.dumps(errors, ensure_ascii=False)
            analysis.status, analysis.finished_at = "terminee", clock.now_iso()
            parts = db.scalars(select(PartitionRecord).where(PartitionRecord.analysis_id == analysis.id)).all()
            op.params.update(
                analyse=analysis.id,
                sha256_verifie=digests.sha256,
                tsk=analysis.tsk_version,
                table=analysis.vs_type,
                systemes=[f"{p.addr}:{p.fs_type}" for p in parts if p.fs_type],
                entrees=total,
                erreurs=len(errors),
            )
            op.detail = f"Analyse {analysis.id} : {total} entrées indexées, {len(errors)} erreur(s) de lecture"
    if compromised:
        raise IntegrityFailure(compromised)
    return analysis


# --- Exploration -------------------------------------------------------------------


@dataclass(frozen=True)
class FileFilter:
    prefix: str | None = None
    partition: int | None = None
    deleted_only: bool = False
    incoherent_only: bool = False
    real_type: str | None = None


def partitions(db: Session, actor: Actor | None, number: str, label: str) -> tuple[Analysis, list[PartitionRecord]]:
    case = find_case(db, number)
    with operation(db, actor, "evidence.browse", case=case, case_number=number, params={"vue": "partitions"}) as op:
        op.evidence_label = label
        analysis = latest_analysis(db, _evidence(db, case, label))
        parts = db.scalars(
            select(PartitionRecord).where(PartitionRecord.analysis_id == analysis.id).order_by(PartitionRecord.addr)
        ).all()
    return analysis, list(parts)


def files(db: Session, actor: Actor | None, number: str, label: str, flt: FileFilter = FileFilter()) -> list[FileRecord]:
    case = find_case(db, number)
    params = {"vue": "fichiers", **{k: v for k, v in flt.__dict__.items() if v}}
    with operation(db, actor, "evidence.browse", case=case, case_number=number, params=params) as op:
        op.evidence_label = label
        analysis = latest_analysis(db, _evidence(db, case, label))
        query = select(FileRecord).where(FileRecord.analysis_id == analysis.id)
        if flt.partition is not None:
            part_ids = select(PartitionRecord.id).where(
                PartitionRecord.analysis_id == analysis.id, PartitionRecord.addr == flt.partition
            )
            query = query.where(FileRecord.partition_id.in_(part_ids))
        if flt.prefix:
            query = query.where(FileRecord.path.startswith(flt.prefix.strip("/"), autoescape=True))
        if flt.deleted_only:
            query = query.where(FileRecord.deleted.is_(True))
        if flt.incoherent_only:
            query = query.where(FileRecord.coherent.is_(False))
        if flt.real_type:
            query = query.where(FileRecord.real_type == flt.real_type)
        return list(db.scalars(query.order_by(FileRecord.partition_id, FileRecord.path, FileRecord.inode)))


def file_detail(db: Session, actor: Actor | None, number: str, label: str, file_id: int) -> tuple[FileRecord, PartitionRecord]:
    case = find_case(db, number)
    with operation(db, actor, "evidence.browse", case=case, case_number=number, params={"fichier": file_id}) as op:
        op.evidence_label = label
        rec, part = _file_in_latest(db, _evidence(db, case, label), file_id)
    return rec, part


def _file_in_latest(db: Session, ev: Evidence, file_id: int) -> tuple[FileRecord, PartitionRecord]:
    analysis = latest_analysis(db, ev)
    rec = db.get(FileRecord, file_id)
    if rec is None or rec.analysis_id != analysis.id:
        raise NotFound(f"Entrée {file_id} inconnue dans la dernière analyse de {ev.label}.")
    return rec, db.get(PartitionRecord, rec.partition_id)


# --- Lecture du contenu dans l'image ---------------------------------------------


@contextmanager
def _filesystems(ev: Evidence) -> Iterator[callable]:
    """Ouvre l'image une fois et fournit les systèmes de fichiers par partition, à la demande."""
    img = open_image(ev.path)
    cache: dict[int, pytsk3.FS_Info] = {}

    def get(part: PartitionRecord) -> pytsk3.FS_Info:
        if part.id not in cache:
            fs, _, error = volumes.open_fs(img, part.start * part.sector_size)
            if fs is None:
                raise ValidationError(error or "Système de fichiers illisible.")
            cache[part.id] = fs
        return cache[part.id]

    yield get


def _iter_record_content(fs: pytsk3.FS_Info, rec: FileRecord) -> Iterator[bytes]:
    f = fs.open_meta(inode=rec.meta_addr)
    offset = 0
    while offset < rec.size:
        want = min(tree.READ_CHUNK, rec.size - offset)
        if rec.attr_type is None:
            chunk = f.read_random(offset, want)
        else:
            chunk = f.read_random(offset, want, rec.attr_type, rec.attr_id)
        if not chunk:
            raise OSError(f"TSK ne restitue plus rien à partir de l'octet {offset} sur {rec.size}")
        yield chunk
        offset += len(chunk)


# --- Consultation du contenu (interface graphique) ---------------------------------

PAGE_MAX = 65536


@dataclass(frozen=True)
class FileInfo:
    record: FileRecord
    partition: PartitionRecord
    recovery_state: DeletedFileState | None  # entrée supprimée : état de la dernière récupération


def file_info(db: Session, actor: Actor | None, number: str, label: str, file_id: int) -> FileInfo:
    """Détail d'une entrée, avec l'état de récupération d'une entrée supprimée (phase 3)."""
    case = find_case(db, number)
    with operation(db, actor, "evidence.browse", case=case, case_number=number, params={"fichier": file_id}) as op:
        op.evidence_label = label
        rec, part = _file_in_latest(db, _evidence(db, case, label), file_id)
        return FileInfo(rec, part, _deleted_state(db, rec) if rec.deleted else None)


@dataclass(frozen=True)
class ContentPage:
    offset: int
    data: bytes
    size: int  # taille de l'entrée dans l'index


def _readable(rec: FileRecord, file_id: int) -> None:
    if not rec.type_letters.endswith("/r") or rec.meta_addr == 0 and rec.deleted:
        raise ValidationError(f"L'entrée {file_id} ({rec.type_letters}) n'a pas de contenu lisible.")


def read_content(
    db: Session, actor: Actor | None, number: str, label: str, file_id: int, offset: int = 0, length: int = 4096
) -> ContentPage:
    """Lit une page du contenu d'une entrée dans l'image (lecture seule), pour l'affichage hexadécimal.

    Chaque lecture est journalisée avec sa position et sa longueur (EF-13). Le contenu
    d'une entrée supprimée est celui que TSK restitue : ses blocs ont pu être réalloués.
    """
    case = find_case(db, number)
    params = {"vue": "hexadecimal", "fichier": file_id, "offset": offset, "longueur": length}
    with operation(db, actor, "evidence.browse", case=case, case_number=number, params=params) as op:
        op.evidence_label = label
        if offset < 0 or not 0 < length <= PAGE_MAX:
            raise ValidationError(f"Lecture hors limites : position >= 0 et longueur de 1 à {PAGE_MAX} octets.")
        ev = _evidence(db, case, label)
        rec, part = _file_in_latest(db, ev, file_id)
        _readable(rec, file_id)
        _segments(ev)
        want = max(0, min(length, rec.size - offset))
        data = b""
        if want:
            with _filesystems(ev) as get_fs:
                f = get_fs(part).open_meta(inode=rec.meta_addr)
                try:
                    if rec.attr_type is None:
                        data = f.read_random(offset, want)
                    else:
                        data = f.read_random(offset, want, rec.attr_type, rec.attr_id)
                except OSError as exc:
                    raise ValidationError(f"Lecture impossible à la position {offset} : {exc}") from None
        op.params["lus"] = len(data)
        op.detail = f"Contenu de {rec.path} lu : {len(data)} octet(s) à la position {offset}"
    return ContentPage(offset, data, rec.size)


# --- Extraction --------------------------------------------------------------------


@dataclass(frozen=True)
class Extraction:
    path: Path
    provenance_path: Path
    sha256: str
    indexed_sha256: str | None

    @property
    def concordant(self) -> bool | None:
        return None if self.indexed_sha256 is None else self.sha256 == self.indexed_sha256


SAFE_NAME = re.compile(r'[<>:"/\\|?*\x00-\x1f]')


def extract(db: Session, actor: Actor | None, number: str, label: str, file_id: int, dest_dir: str | Path) -> Extraction:
    """Extrait un fichier (ou un flux) et écrit à côté sa fiche de provenance."""
    case = find_case(db, number)
    dest_dir = Path(dest_dir).resolve()
    with operation(db, actor, "evidence.extract", case=case, case_number=number, params={"fichier": file_id}) as op:
        op.evidence_label = label
        ev = _evidence(db, case, label)
        rec, part = _file_in_latest(db, ev, file_id)
        if not rec.type_letters.endswith("/r") or rec.meta_addr == 0 and rec.deleted:
            raise ValidationError(f"L'entrée {file_id} ({rec.type_letters}) n'a pas de contenu extractible.")
        _segments(ev)
        display = rec.path + (f":{rec.stream}" if rec.stream else "")
        safe = SAFE_NAME.sub("_", rec.name + (f"_{rec.stream}" if rec.stream else ""))
        target = dest_dir / f"{ev.label}-{rec.id:06d}-{safe}"
        sidecar = target.with_name(target.name + ".provenance.json")
        if target.exists() or sidecar.exists():
            raise ValidationError(f"Destination déjà présente, rien n'est écrasé : {target}")
        dest_dir.mkdir(parents=True, exist_ok=True)

        h = hashlib.sha256()
        try:
            with _filesystems(ev) as get_fs, open(target, "xb") as out:
                for chunk in _iter_record_content(get_fs(part), rec):
                    h.update(chunk)
                    out.write(chunk)
        except OSError as exc:
            target.unlink(missing_ok=True)
            raise ValidationError(f"Extraction incomplète, aucun fichier conservé : {exc}") from None
        os.chmod(target, stat.S_IREAD)
        result = Extraction(target, sidecar, h.hexdigest(), rec.sha256)

        provenance = {
            "format": "argus-provenance-v1",
            "dossier": case.number,
            "preuve": {"label": ev.label, "scelle": ev.seal_number, "sha256_image": ev.sha256, "fichier_image": ev.path},
            "partition": {
                "numero": part.addr, "emplacement": part.slot, "description": part.description,
                "secteur_debut": part.start, "taille_secteur": part.sector_size,
                "offset_octets": part.start * part.sector_size, "systeme_de_fichiers": part.fs_type,
            },  # fmt: skip
            "entree": {
                "id_index": rec.id, "chemin": display, "inode": rec.inode, "type": rec.type_letters,
                "supprime": rec.deleted, "taille": rec.size,
                "horodatages_utc": {k: clock.iso_ns(getattr(rec, f"{k}_ns")) for k in ("mtime", "atime", "ctime", "crtime")},
            },  # fmt: skip
            "extraction": {
                "fichier": target.name, "sha256": result.sha256, "sha256_index": rec.sha256,
                "concordance": result.concordant, "par": actor.username, "le": clock.now_iso(),
                "argus": __version__, "tsk": tsk_version(),
            },  # fmt: skip
        }
        if rec.deleted:
            provenance["avertissement"] = DELETED_WARNING
            state = _deleted_state(db, rec)
            if state is not None:
                provenance["recuperation"] = {
                    "methode": state.method, "etat": state.state, "confiance": state.confidence, "motif": state.reason,
                    "sha256_recuperation": state.sha256, "concordance": state.sha256 == result.sha256,
                }  # fmt: skip
        sidecar.write_text(json.dumps(provenance, indent=2, ensure_ascii=False), encoding="utf-8")
        os.chmod(sidecar, stat.S_IREAD)

        op.params.update(chemin=display, inode=rec.inode, partition=part.addr, sha256=result.sha256, vers=str(target))
        if result.concordant is False:
            op.outcome = "discordance"
            op.detail = "Contenu extrait différent de l'index : l'image a changé depuis l'analyse"
        else:
            op.detail = f"Extrait vers {target}"
    return result


def _deleted_state(db: Session, rec: FileRecord) -> DeletedFileState | None:
    """État de récupération (phase 3) d'une entrée supprimée, dans la dernière récupération de son analyse."""
    return db.scalar(
        select(DeletedFileState)
        .join(Recovery, Recovery.id == DeletedFileState.recovery_id)
        .where(DeletedFileState.file_id == rec.id, Recovery.status == "terminee")
        .order_by(Recovery.id.desc())
        .limit(1)
    )


# --- Recherche ---------------------------------------------------------------------


@dataclass(frozen=True)
class Hit:
    file: FileRecord
    reason: str


HASH_RE = re.compile(r"^[0-9a-f]{64}$")
SEARCH_MAX_BYTES = 256 * 1024 * 1024


def load_hash_list(path: str | Path) -> set[str]:
    """Liste d'empreintes SHA-256, une par ligne ; « # » commence un commentaire."""
    hashes, bad = set(), []
    for n, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        value = line.split("#", 1)[0].strip().lower()
        if not value:
            continue
        (hashes.add(value) if HASH_RE.match(value) else bad.append(n))
    if bad:
        raise ValidationError(f"Lignes qui ne sont pas des SHA-256 : {', '.join(map(str, bad[:10]))}")
    return hashes


def search(
    db: Session,
    actor: Actor | None,
    number: str,
    label: str,
    keyword: str | None = None,
    hashes: set[str] | None = None,
) -> list[Hit]:
    """Recherche par mot-clé (noms et contenus, UTF-8 et UTF-16) ou par empreintes connues."""
    if not keyword and not hashes:
        raise ValidationError("Indiquez un mot-clé ou une liste d'empreintes.")
    case = find_case(db, number)
    params = {"mot_cle": keyword, "empreintes": len(hashes or ())}
    with operation(db, actor, "evidence.search", case=case, case_number=number, params=params) as op:
        op.evidence_label = label
        ev = _evidence(db, case, label)
        analysis = latest_analysis(db, ev)
        hits: list[Hit] = []
        if hashes:
            for rec in db.scalars(
                select(FileRecord).where(FileRecord.analysis_id == analysis.id, FileRecord.sha256.in_(hashes))
            ):
                hits.append(Hit(rec, "empreinte connue"))
        if keyword:
            hits.extend(_keyword_hits(db, ev, analysis, keyword))
        op.params["resultats"] = len(hits)
        op.detail = f"{len(hits)} résultat(s)"
    return hits


def _keyword_hits(db: Session, ev: Evidence, analysis: Analysis, keyword: str) -> list[Hit]:
    needle = keyword.casefold()
    patterns = [needle.encode("utf-8"), needle.encode("utf-16-le")]
    overlap = max(len(p) for p in patterns)
    _segments(ev)
    hits = []
    records = db.scalars(
        select(FileRecord).where(FileRecord.analysis_id == analysis.id).order_by(FileRecord.id)
    ).all()
    parts = {p.id: p for p in db.scalars(select(PartitionRecord).where(PartitionRecord.analysis_id == analysis.id))}
    with _filesystems(ev) as get_fs:
        for rec in records:
            if needle in rec.name.casefold():
                hits.append(Hit(rec, "nom"))
                continue
            if rec.deleted or rec.sha256 is None or rec.size > SEARCH_MAX_BYTES:
                continue
            tail = b""
            for chunk in _iter_record_content(get_fs(parts[rec.partition_id]), rec):
                window = (tail + chunk).lower()
                found = next((enc for enc, p in zip(("UTF-8", "UTF-16"), patterns) if p in window), None)
                if found is None:
                    # Les octets non ASCII ne passent pas par lower() : on compare aussi le texte décodé.
                    if needle in window.decode("utf-8", errors="ignore").casefold():
                        found = "UTF-8"
                if found:
                    hits.append(Hit(rec, f"contenu ({found})"))
                    break
                tail = window[-overlap:]
    return hits


# --- Export --------------------------------------------------------------------------


def export(db: Session, actor: Actor | None, number: str, label: str, dest: str | Path) -> Path:
    """Export JSON de la dernière analyse. Hors bloc « execution », deux analyses donnent le même fichier."""
    case = find_case(db, number)
    dest = Path(dest).resolve()
    with operation(db, actor, "evidence.export", case=case, case_number=number, params={"vers": str(dest)}) as op:
        op.evidence_label = label
        if dest.exists():
            raise ValidationError(f"Fichier déjà présent, rien n'est écrasé : {dest}")
        ev = _evidence(db, case, label)
        analysis = latest_analysis(db, ev)
        document = export_document(db, case, ev, analysis)
        text = json.dumps(document, indent=1, ensure_ascii=False, sort_keys=True)
        dest.write_text(text, encoding="utf-8")
        op.params.update(analyse=analysis.id, sha256=hashlib.sha256(text.encode()).hexdigest())
    return dest


def export_document(db: Session, case: Case, ev: Evidence, analysis: Analysis) -> dict:
    parts = db.scalars(
        select(PartitionRecord).where(PartitionRecord.analysis_id == analysis.id).order_by(PartitionRecord.addr)
    ).all()
    by_id = {p.id: p.addr for p in parts}
    records = db.scalars(select(FileRecord).where(FileRecord.analysis_id == analysis.id)).all()
    fichiers = sorted(
        (
            {
                "partition": by_id[r.partition_id], "chemin": r.path, "flux": r.stream, "inode": r.inode,
                "type": r.type_letters, "supprime": r.deleted, "realloue": r.realloc, "taille": r.size,
                "mode": r.mode, "uid": r.uid, "gid": r.gid,
                "mtime_ns": r.mtime_ns, "atime_ns": r.atime_ns, "ctime_ns": r.ctime_ns, "crtime_ns": r.crtime_ns,
                "file_name": None if r.fn_attr_id is None else {
                    "attribut": r.fn_attr_id, "mtime_ns": r.fn_mtime_ns, "atime_ns": r.fn_atime_ns,
                    "ctime_ns": r.fn_ctime_ns, "crtime_ns": r.fn_crtime_ns,
                },
                "sha256": r.sha256, "type_reel": r.real_type, "extension": r.extension,
                "extension_coherente": r.coherent, "exif": json.loads(r.exif) if r.exif else None, "erreur": r.error,
            }  # fmt: skip
            for r in records
        ),
        key=lambda f: (f["partition"], f["chemin"], f["flux"] or "", f["inode"]),
    )
    from argus.services import recovery  # import tardif : recovery s'appuie sur ce module

    recuperation, recovery_run = recovery.export_section(db, analysis)
    execution = {
        "analyse": analysis.id, "debut": analysis.started_at, "fin": analysis.finished_at,
        "image_sha256_verifiee": analysis.image_sha256, "argus": analysis.argus_version, "tsk": analysis.tsk_version,
    }  # fmt: skip
    if recovery_run:
        execution["recuperation"] = recovery_run
    return {
        "format": EXPORT_FORMAT,
        "dossier": case.number,
        "preuve": {"label": ev.label, "sha256": ev.sha256, "sha512": ev.sha512, "taille": ev.size, "format": ev.format},
        "table_de_partitions": analysis.vs_type,
        "partitions": [
            {
                "numero": p.addr, "emplacement": p.slot, "debut": p.start, "longueur": p.length,
                "taille_secteur": p.sector_size, "description": p.description, "nature": p.kind,
                "systeme_de_fichiers": p.fs_type, "erreur": p.fs_error, "heure_locale": p.local_time,
            }  # fmt: skip
            for p in parts
        ],
        "fichiers": fichiers,
        "erreurs_de_lecture": json.loads(analysis.errors),
        "recuperation": recuperation,
        "execution": execution,
    }
