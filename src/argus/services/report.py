"""Rapport d'expertise (EF-50 à EF-53) : établissement, signature, vérification.

Un rapport, ce sont trois fichiers écrits ensemble, en lecture seule, sans
jamais écraser :

- `<dossier>-R<n>.pdf` : le rapport lisible (EF-50) ;
- `<dossier>-R<n>.json` : les mêmes données, exactes et lisibles par machine (EF-53) ;
- `<dossier>-R<n>.sig.json` : la signature Ed25519, par la clé de l'installation,
  des empreintes SHA-256 des deux fichiers, avec l'auteur et la date (EF-51).

Les empreintes sont aussi inscrites au journal d'audit (action
« report.generate »). `verify` contrôle les fichiers, la signature, et leur
présence dans le journal et dans la base.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import stat
from dataclasses import dataclass, field
from pathlib import Path

import pyewf
import pytsk3
import reportlab
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from argus import __version__
from argus.config import Paths
from argus.core import audit, clock, security
from argus.core.authz import LEVEL_LABELS, Actor, Level
from argus.core.errors import ValidationError
from argus.core.models import (
    Analysis, Assignment, AuditEntry, Case, CarvedRecord, DeletedFileState, Evidence, FileRecord, PartitionRecord,
    RecycleEntry, Recovery, Report, Timeline, TimelineEvent, User,
)  # fmt: skip
from argus.core.operations import operation
from argus.forensics import timeline as tl
from argus.reporting import pdf
from argus.services.cases import find_case

FORMAT = "argus-rapport-v1"
SIGNATURE_FORMAT = "argus-signature-rapport-v1"
MAX_FACTS = 500

LIMITS = [
    "Les images sont ouvertes en lecture seule ; leur empreinte est recalculée avant chaque analyse et chaque "
    "récupération. ARGUS détecte une modification de l'image, il ne peut pas l'empêcher.",
    "Systèmes de fichiers lus par The Sleuth Kit (version indiquée en section 2) ; les résultats sont comparés en "
    "intégration continue à ses outils en ligne de commande (mmls, fls, icat, blkls, mactime) sur des disques de "
    "référence générés par script.",
    "NTFS : les dates affichées sont celles de $STANDARD_INFORMATION ; celles de $FILE_NAME figurent dans la "
    "chronologie. Les attributs DOS (caché, système) ne sont pas lus.",
    "FAT et exFAT : heure locale de l'appareil, sans fuseau ; elle est convertie avec le fuseau déclaré à la "
    "construction de la chronologie (section 3). Les dates d'accès FAT n'ont pas d'heure.",
    "Fichiers supprimés : « intact » signifie que le contenu relu occupe des blocs encore libres et que sa structure "
    "est valide ; ce n'est pas une preuve que le contenu n'a jamais changé. Sur FAT, la chaîne de clusters d'un "
    "fichier supprimé est supposée contiguë. Sur ext4, la liste des blocs est effacée à la suppression.",
    "Carving : blocs libres supposés consécutifs ; un objet n'est dit « récupéré » que si sa structure est complète "
    "et valide. Le texte, les vidéos et les bases SQLite ne sont pas recherchés ; l'espace en fin de cluster "
    "(slack) n'est pas exploré.",
    "Chronologie : dates des systèmes de fichiers et de la corbeille Windows seulement (ni EXIF, ni journaux du "
    "système, ni historiques d'applications).",
    "Recherche par mot-clé : elle ignore les fichiers supprimés et ceux de plus de 256 Mio.",
]


# --- Rassemblement des données -------------------------------------------------------------


def _user_label(db: Session, user_id: int) -> str:
    user = db.get(User, user_id)
    return user.username if user else f"#{user_id}"


def _latest(db: Session, model, **where):
    query = select(model).where(model.status == "terminee", *(getattr(model, k) == v for k, v in where.items()))
    return db.scalar(query.order_by(model.id.desc()).limit(1))


def _display(rec: FileRecord) -> str:
    return "/" + rec.path + (f":{rec.stream}" if rec.stream else "")


def _analysis_section(db: Session, ev: Evidence, a: Analysis) -> dict:
    parts = db.scalars(select(PartitionRecord).where(PartitionRecord.analysis_id == a.id).order_by(PartitionRecord.addr)).all()
    addr = {p.id: p.addr for p in parts}
    records = db.scalars(select(FileRecord).where(FileRecord.analysis_id == a.id).order_by(FileRecord.id)).all()
    incoherent, gps = [], []
    for r in records:
        if r.coherent is False:
            incoherent.append({"partition": addr[r.partition_id], "chemin": _display(r), "extension": r.extension, "type_reel": r.real_type})
        if r.exif:
            meta = json.loads(r.exif)
            if "gps_latitude" in meta:
                gps.append({
                    "chemin": _display(r), "appareil": " ".join(filter(None, (meta.get("make"), meta.get("model")))),
                    "latitude": meta["gps_latitude"], "longitude": meta.get("gps_longitude"),
                    "date": meta.get("datetime_original") or meta.get("datetime"),
                })  # fmt: skip
    return {
        "id": a.id, "par": _user_label(db, a.actor_id), "debut": a.started_at, "fin": a.finished_at,
        "sha256_verifie": a.image_sha256, "concordance": a.image_sha256 == ev.sha256, "table": a.vs_type,
        "argus": a.argus_version, "tsk": a.tsk_version, "entrees": a.file_count,
        "fichiers": sum(1 for r in records if r.type_letters.endswith("/r") and not r.deleted),
        "supprimes": sum(1 for r in records if r.deleted),
        "partitions": [
            {"numero": p.addr, "debut": p.start, "longueur": p.length, "description": p.description,
             "systeme": p.fs_type, "erreur": p.fs_error, "heure_locale": p.local_time}  # fmt: skip
            for p in parts
        ],
        "extensions_incoherentes": sorted(incoherent, key=lambda x: (x["partition"], x["chemin"])),
        "gps": sorted(gps, key=lambda x: x["chemin"]),
    }


def _recovery_section(db: Session, run: Recovery) -> dict:
    deleted = []
    for state, rec, part in db.execute(
        select(DeletedFileState, FileRecord, PartitionRecord).join(FileRecord, FileRecord.id == DeletedFileState.file_id)
        .join(PartitionRecord, PartitionRecord.id == FileRecord.partition_id)
        .where(DeletedFileState.recovery_id == run.id).order_by(PartitionRecord.addr, FileRecord.path, FileRecord.inode)
    ):  # fmt: skip
        deleted.append({"partition": part.addr, "chemin": _display(rec), "inode": rec.inode, "etat": state.state,
                        "confiance": state.confidence, "motif": state.reason, "sha256": state.sha256})  # fmt: skip
    carved = [
        {"id": c.id, "type": c.kind, "etat": c.state, "confiance": c.confidence, "octet": c.image_offset,
         "taille": c.length, "sha256": c.sha256, "controle": c.check_status}  # fmt: skip
        for c in db.scalars(select(CarvedRecord).where(CarvedRecord.recovery_id == run.id).order_by(CarvedRecord.image_offset))
    ]
    recycle = []
    for e in db.scalars(select(RecycleEntry).where(RecycleEntry.recovery_id == run.id).order_by(RecycleEntry.deleted_at_ns, RecycleEntry.id)):
        content = db.get(FileRecord, e.content_file_id) if e.content_file_id else None
        recycle.append({"supprime_le": tl.format_utc(e.deleted_at_ns), "chemin_origine": e.original_path, "taille": e.size,
                        "fiche": _display(db.get(FileRecord, e.info_file_id)), "contenu": _display(content) if content else None})  # fmt: skip
    return {
        "id": run.id, "par": _user_label(db, run.actor_id), "fin": run.finished_at, "sha256_verifie": run.image_sha256,
        "supprimes": deleted, "carving": carved, "corbeille": recycle, "erreurs": json.loads(run.errors),
    }  # fmt: skip


def _timeline_section(db: Session, case: Case) -> dict | None:
    run = _latest(db, Timeline, case_id=case.id)
    if run is None:
        return None
    zone = tl.zone(run.display_tz)
    summary = json.loads(run.summary)
    facts = db.scalars(
        select(TimelineEvent).where(
            TimelineEvent.timeline_id == run.id,
            (TimelineEvent.source == tl.SOURCE_RECYCLE) | TimelineEvent.deleted.is_(True),
            TimelineEvent.source != tl.SOURCE_FN,
        ).order_by(TimelineEvent.id).limit(MAX_FACTS)
    ).all()  # fmt: skip
    return {
        "id": run.id, "construite_le": run.finished_at, "fuseau": run.display_tz, "fuseau_source": run.source_tz,
        "evenements": summary["evenements"], "par_source": summary["par_source"],
        "premier": summary["premier"], "dernier": summary["dernier"], "sources": json.loads(run.sources),
        "faits": [
            {"date": tl.format_local(e.ts_ns, zone), "macb": e.macb, "source": e.source, "preuve": e.evidence_label,
             "chemin": "/" + e.path + (" (supprimé)" if e.deleted and e.source != tl.SOURCE_RECYCLE else "")}  # fmt: skip
            for e in facts
        ],
    }


def _journal_section(db: Session, case: Case) -> dict:
    check = audit.verify_chain(db)
    ops = db.scalars(select(AuditEntry).where(AuditEntry.case_number == case.number).order_by(AuditEntry.seq)).all()
    return {
        "entrees": check.entries, "tete_seq": check.head_seq, "tete_hash": check.head_hash, "problemes": check.problems,
        "operations": [
            {"seq": e.seq, "date": e.ts, "acteur": e.actor, "action": e.action, "preuve": e.evidence_label,
             "resultat": e.outcome, "detail": e.detail, "empreinte": e.entry_hash}  # fmt: skip
            for e in ops
        ],
    }


def _tools() -> list[dict]:
    return [
        {"nom": "ARGUS DF", "version": __version__, "role": "Démonstrateur : dossiers, preuves, journal, analyses, rapport"},
        {"nom": "The Sleuth Kit", "version": str(pytsk3.TSK_VERSION_STR), "role": "Partitions et systèmes de fichiers"},
        {"nom": "pytsk3", "version": pytsk3.get_version(), "role": "Liaison Python de The Sleuth Kit"},
        {"nom": "libewf (pyewf)", "version": pyewf.get_version(), "role": "Lecture des images E01"},
        {"nom": "Python", "version": platform.python_version(), "role": "Interpréteur"},
        {"nom": "ReportLab", "version": reportlab.Version, "role": "Mise en page du rapport PDF"},
        {"nom": "Système", "version": f"{platform.system()} {platform.release()}", "role": "Poste d'établissement du rapport"},
    ]


def collect(db: Session, case: Case, author: User, number: str, generated_at: str, fingerprint: str) -> dict:
    """Toutes les données du rapport, dans un ordre stable."""
    evidences = db.scalars(select(Evidence).where(Evidence.case_id == case.id).order_by(Evidence.label)).all()
    team = db.execute(
        select(Assignment, User).join(User, User.id == Assignment.user_id)
        .where(Assignment.case_id == case.id).order_by(User.username, Assignment.id)
    ).all()  # fmt: skip
    preuves, resultats, erreurs, etapes = [], [], [], []
    for ev in evidences:
        preuves.append({
            "label": ev.label, "scelle": ev.seal_number, "description": ev.description, "saisi_par": ev.seized_by,
            "saisi_le": ev.seized_at, "fichiers": [Path(p).name for p in json.loads(ev.segments)], "format": ev.format,
            "taille": ev.size, "sha256": ev.sha256, "sha512": ev.sha512, "ewf_md5": ev.ewf_md5, "ewf_sha1": ev.ewf_sha1,
            "etat": ev.status, "ajoutee_par": _user_label(db, ev.added_by), "ajoutee_le": ev.added_at,
            "verifiee_le": ev.last_verified_at,
        })  # fmt: skip
        a = _latest(db, Analysis, evidence_id=ev.id)
        run = _latest(db, Recovery, analysis_id=a.id) if a else None
        resultats.append({
            "preuve": ev.label,
            "analyse": _analysis_section(db, ev, a) if a else None,
            "recuperation": _recovery_section(db, run) if run else None,
        })  # fmt: skip
        if a:
            errs = json.loads(a.errors) + (json.loads(run.errors) if run else [])
            erreurs.append({"preuve": ev.label, "erreurs": errs})
            etapes.append({
                "titre": f"{ev.label} : vérifier, puis analyser l'image",
                "commande": f"argus-df evidence verify {case.number} {ev.label}\nargus-df evidence analyze {case.number} {ev.label}",
                "parametres": {"SHA-256 de l'image": ev.sha256, "Analyse de référence": str(a.id),
                               "ARGUS": a.argus_version, "The Sleuth Kit": a.tsk_version},
            })  # fmt: skip
            if run:
                etapes.append({
                    "titre": f"{ev.label} : récupérer",
                    "commande": f"argus-df evidence recover {case.number} {ev.label}",
                    "parametres": {"Récupération de référence": str(run.id), "ARGUS": run.argus_version, "The Sleuth Kit": run.tsk_version},
                })  # fmt: skip
    chrono = _timeline_section(db, case)
    if chrono:
        etapes.append({
            "titre": "Chronologie",
            "commande": f"argus-df timeline build {case.number} --tz {chrono['fuseau']} --fuseau-source {chrono['fuseau_source']}",
            "parametres": {"Chronologie de référence": str(chrono["id"]), "Événements": str(chrono["evenements"])},
        })  # fmt: skip
    level = LEVEL_LABELS[Level(author.level)]
    return {
        "format": FORMAT,
        "rapport": {
            "numero": number, "genere_le": generated_at, "argus": __version__,
            "auteur": {"identifiant": author.username, "nom": author.full_name, "niveau": level},
            "signature": (
                f"Ce rapport est signé numériquement (Ed25519) par la clé de l'installation ARGUS, d'empreinte "
                f"{fingerprint}. La signature, et les empreintes SHA-256 de ce fichier et du fichier de données JSON qui "
                f"l'accompagne, figurent dans le fichier « {number}.sig.json » et dans le journal d'audit "
                f"(action report.generate). Vérification : argus-df report verify {number}.pdf"
            ),
            "lecture": (
                "Dates en UTC (ISO 8601) sauf mention d'un fuseau. Empreintes en SHA-256 hexadécimal. Le fichier JSON "
                "joint contient les mêmes données, au caractère près ; un caractère que la police du PDF ne sait pas "
                "dessiner y est écrit [U+XXXX]."
            ),
        },
        "dossier": {
            "numero": case.number, "titre": case.title, "service": case.service, "reference": case.legal_reference,
            "etat": case.status, "ouvert_le": case.created_at, "clos_le": case.closed_at,
            "equipe": [
                {"identifiant": u.username, "nom": u.full_name, "niveau": LEVEL_LABELS[Level(u.level)],
                 "depuis": a.granted_at, "fin": a.revoked_at or a.expires_at}  # fmt: skip
                for a, u in team
            ],
        },
        "preuves": preuves,
        "outils": _tools(),
        "resultats": resultats,
        "chronologie": chrono,
        "limites": LIMITS,
        "erreurs_de_lecture": erreurs,
        "reproduction": {
            "principe": (
                "Relancer les commandes ci-dessous, avec les mêmes versions d'ARGUS et de The Sleuth Kit, sur une image "
                "dont l'empreinte SHA-256 est identique, redonne les mêmes résultats : deux analyses produisent le même "
                "export (argus-df evidence export, hors bloc « execution »), deux constructions de la chronologie le même "
                "CSV. Les identifiants d'analyse, de récupération et de chronologie désignent les exécutions dont ce "
                "rapport présente les résultats."
            ),
            "etapes": etapes,
        },
        "journal": _journal_section(db, case),
    }


# --- Établissement et signature ------------------------------------------------------------


def signed_message(manifest: dict) -> bytes:
    f = manifest["fichiers"]
    return "|".join([
        "ARGUS-RAPPORT", "v1", str(manifest["rapport"]), manifest["dossier"], f["pdf"]["sha256"], f["json"]["sha256"],
        manifest["signe_le"], manifest["signe_par"],
    ]).encode()  # fmt: skip


@dataclass(frozen=True)
class GeneratedReport:
    report: Report
    pdf_path: Path
    json_path: Path
    signature_path: Path


def _write_readonly(path: Path, data: bytes) -> None:
    with open(path, "xb") as out:
        out.write(data)
    os.chmod(path, stat.S_IREAD)


def generate(db: Session, actor: Actor | None, paths: Paths, number: str, dest_dir: str | Path, passphrase: str) -> GeneratedReport:
    """Établit, signe et journalise le rapport du dossier (L3 Expert forensic)."""
    case = find_case(db, number)
    dest_dir = Path(dest_dir).resolve()
    with operation(db, actor, "report.generate", case=case, case_number=number, params={"vers": str(dest_dir)}) as op:
        private_key = security.load_private_key(paths.private_key, passphrase)
        public_key = private_key.public_key()
        fingerprint = security.fingerprint(public_key)
        now = clock.now_iso()
        report = Report(case_id=case.id, actor_id=actor.user_id, created_at=now, status="en_cours", key_fingerprint=fingerprint)
        db.add(report)
        db.flush()
        rank = db.scalar(select(func.count()).select_from(Report).where(Report.case_id == case.id, Report.status == "signe"))
        label = f"{case.number}-R{rank + 1:03d}"  # numérotation propre au dossier
        targets = [dest_dir / f"{label}{ext}" for ext in (".pdf", ".json", ".sig.json")]
        existing = [str(t) for t in targets if t.exists()]
        if existing:
            raise ValidationError(f"Destination déjà présente, rien n'est écrasé : {', '.join(existing)}")
        data = collect(db, case, db.get(User, actor.user_id), label, now, fingerprint)
        json_bytes = json.dumps(data, indent=1, ensure_ascii=False, sort_keys=True).encode("utf-8")
        pdf_bytes = pdf.render(data)
        manifest = {
            "format": SIGNATURE_FORMAT, "rapport": report.id, "numero": label, "dossier": case.number,
            "fichiers": {
                "pdf": {"nom": targets[0].name, "sha256": hashlib.sha256(pdf_bytes).hexdigest(), "taille": len(pdf_bytes)},
                "json": {"nom": targets[1].name, "sha256": hashlib.sha256(json_bytes).hexdigest(), "taille": len(json_bytes)},
            },
            "signe_par": actor.username, "niveau": LEVEL_LABELS[Level(actor.level)], "signe_le": now,
            "algorithme": "Ed25519", "cle_publique": security.public_raw_hex(public_key), "empreinte_cle": fingerprint,
        }  # fmt: skip
        manifest["signature"] = private_key.sign(signed_message(manifest)).hex()
        sig_bytes = json.dumps(manifest, indent=2, ensure_ascii=False).encode("utf-8")
        dest_dir.mkdir(parents=True, exist_ok=True)
        written = []
        try:
            for target, content in zip(targets, (pdf_bytes, json_bytes, sig_bytes), strict=True):
                _write_readonly(target, content)
                written.append(target)
        except OSError as exc:
            for t in written:
                os.chmod(t, stat.S_IWRITE | stat.S_IREAD)
                t.unlink(missing_ok=True)
            raise ValidationError(f"Écriture du rapport impossible, aucun fichier conservé : {exc}") from None
        report.label, report.status = label, "signe"
        report.pdf_sha256, report.json_sha256 = manifest["fichiers"]["pdf"]["sha256"], manifest["fichiers"]["json"]["sha256"]
        report.signature, report.path = manifest["signature"], str(targets[0])
        op.params.update(
            rapport=report.id, numero=label, sha256_pdf=report.pdf_sha256, sha256_json=report.json_sha256,
            signature=report.signature, empreinte_cle=fingerprint, tete_journal=data["journal"]["tete_seq"],
        )  # fmt: skip
        op.detail = f"Rapport {label} établi et signé ({targets[0].name})"
    return GeneratedReport(report, *targets)


def list_reports(db: Session, actor: Actor | None, number: str) -> list[Report]:
    case = find_case(db, number)
    with operation(db, actor, "report.list", case=case, case_number=number):
        return list(db.scalars(select(Report).where(Report.case_id == case.id, Report.status == "signe").order_by(Report.id)))


@dataclass(frozen=True)
class ReportView:
    report: Report
    signed_by: str


def report_views(db: Session, actor: Actor | None, number: str) -> list[ReportView]:
    """Rapports signés du dossier, avec l'identifiant de leur signataire (pour la CLI et l'interface)."""
    return [ReportView(r, _user_label(db, r.actor_id)) for r in list_reports(db, actor, number)]


# --- Vérification ---------------------------------------------------------------------------


@dataclass
class Verification:
    pdf_path: Path
    manifest: dict | None = None
    problems: list[str] = field(default_factory=list)
    checks: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.problems


def _sidecars(path: Path) -> tuple[Path, Path, Path]:
    name = path.name
    for suffix in (".sig.json", ".json", ".pdf"):
        if name.endswith(suffix):
            base = name[: -len(suffix)]
            break
    else:
        base = path.stem
    return tuple(path.with_name(base + ext) for ext in (".pdf", ".json", ".sig.json"))  # type: ignore[return-value]


def check_files(path: str | Path, public_key) -> Verification:
    """Contrôles hors base : présence, empreintes et signature (utilisable sur un autre poste avec la clé publique)."""
    pdf_path, json_path, sig_path = _sidecars(Path(path).resolve())
    v = Verification(pdf_path)
    if not sig_path.is_file():
        v.problems.append(f"Fichier de signature absent : {sig_path.name}")
        return v
    try:
        manifest = json.loads(sig_path.read_text(encoding="utf-8"))
        well_formed = (
            isinstance(manifest, dict) and manifest.get("format") == SIGNATURE_FORMAT
            and all(isinstance(manifest.get(k), str) for k in ("dossier", "signe_le", "signe_par", "signature", "empreinte_cle"))
            and all(isinstance(manifest["fichiers"][kind]["sha256"], str) for kind in ("pdf", "json"))
        )  # fmt: skip
    except (ValueError, KeyError, TypeError):
        well_formed = False
    if not well_formed:
        v.problems.append(f"Fichier de signature illisible ou d'un autre format : {sig_path.name}")
        return v
    v.manifest = manifest
    for kind, file_path in (("pdf", pdf_path), ("json", json_path)):
        expected = manifest["fichiers"][kind]["sha256"]
        if not file_path.is_file():
            v.problems.append(f"Fichier absent : {file_path.name}")
        elif hashlib.sha256(file_path.read_bytes()).hexdigest() != expected:
            v.problems.append(f"{file_path.name} a été modifié : son empreinte ne correspond plus à celle qui a été signée.")
        else:
            v.checks.append(f"{file_path.name} : empreinte SHA-256 identique à celle signée")
    if manifest.get("cle_publique") != security.public_raw_hex(public_key):
        v.problems.append("Signé par une autre clé que celle de cette installation.")
    elif not security.verify_signature(public_key, manifest.get("signature", ""), signed_message(manifest)):
        v.problems.append("Signature invalide : le fichier de signature a été modifié ou n'a pas été produit par ARGUS.")
    else:
        v.checks.append(f"Signature Ed25519 valide (clé {manifest['empreinte_cle'][:16]}…, signée par {manifest['signe_par']})")
    return v


def verify(db: Session, actor: Actor | None, paths: Paths, path: str | Path) -> Verification:
    """Vérifie un rapport : fichiers, signature, inscription dans la base et dans le journal (lui-même intègre)."""
    with operation(db, actor, "report.verify", params={"fichier": str(path)}) as op:
        v = check_files(path, security.load_public_key(paths.public_key))
        m = v.manifest
        if m is not None:
            op.case_number = m.get("dossier")
            report = db.get(Report, m.get("rapport"))
            if report is None or report.pdf_sha256 != m["fichiers"]["pdf"]["sha256"] or report.signature != m.get("signature"):
                v.problems.append("Rapport inconnu de cette installation, ou différent de celui qu'elle a enregistré.")
            else:
                v.checks.append(f"Rapport {report.label} enregistré dans la base")
            entries = db.scalars(
                select(AuditEntry).where(AuditEntry.action == "report.generate", AuditEntry.outcome == "ok",
                                         AuditEntry.case_number == m.get("dossier"))  # fmt: skip
            ).all()
            if not any(json.loads(e.params).get("sha256_pdf") == m["fichiers"]["pdf"]["sha256"] for e in entries):
                v.problems.append("Aucune entrée du journal d'audit n'enregistre l'établissement de ce rapport.")
            else:
                v.checks.append("Établissement inscrit au journal d'audit")
            chain = audit.verify_chain(db)
            if chain.problems:
                v.problems.append("Journal d'audit non intègre : " + " ; ".join(chain.problems[:3]))
            else:
                v.checks.append(f"Journal d'audit intègre ({chain.entries} entrées)")
        op.params.update(ok=v.ok, problemes=v.problems, numero=m.get("numero") if m else None)
        op.outcome = "ok" if v.ok else "discordance"
        op.detail = "Rapport authentique et intact" if v.ok else f"{len(v.problems)} problème(s)"
    return v
