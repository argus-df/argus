"""Modèle de données. Les horodatages sont des chaînes ISO 8601 UTC (voir clock.py)."""

from __future__ import annotations

from sqlalchemy import BigInteger, ForeignKey, Index, Integer, String, Text, UniqueConstraint, false
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class Setting(Base):
    __tablename__ = "settings"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(Text)


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    full_name: Mapped[str] = mapped_column(String(200))
    level: Mapped[int] = mapped_column(Integer)  # 1 à 4, voir authz.Level
    password_hash: Mapped[str] = mapped_column(String(200))
    active: Mapped[bool] = mapped_column(default=True)
    created_at: Mapped[str] = mapped_column(String(32))


class LoginSession(Base):
    __tablename__ = "sessions"
    id: Mapped[int] = mapped_column(primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[str] = mapped_column(String(32))
    expires_at: Mapped[str] = mapped_column(String(32))


class Case(Base):
    __tablename__ = "cases"
    id: Mapped[int] = mapped_column(primary_key=True)
    number: Mapped[str] = mapped_column(String(32), unique=True)
    title: Mapped[str] = mapped_column(String(300))
    service: Mapped[str] = mapped_column(String(200), default="")
    legal_reference: Mapped[str] = mapped_column(String(300), default="")
    status: Mapped[str] = mapped_column(String(16), default="ouvert")  # ouvert | cloture
    created_by: Mapped[int] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[str] = mapped_column(String(32))
    closed_at: Mapped[str | None] = mapped_column(String(32), default=None)


class Assignment(Base):
    """Affectation d'un utilisateur à un dossier, datée et révocable."""

    __tablename__ = "assignments"
    id: Mapped[int] = mapped_column(primary_key=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id"))
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    granted_by: Mapped[int] = mapped_column(ForeignKey("users.id"))
    granted_at: Mapped[str] = mapped_column(String(32))
    expires_at: Mapped[str | None] = mapped_column(String(32), default=None)
    revoked_at: Mapped[str | None] = mapped_column(String(32), default=None)


class Evidence(Base):
    __tablename__ = "evidence"
    __table_args__ = (UniqueConstraint("case_id", "label"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id"))
    label: Mapped[str] = mapped_column(String(16))  # E-01, E-02...
    seal_number: Mapped[str] = mapped_column(String(100))
    description: Mapped[str] = mapped_column(Text, default="")
    seized_by: Mapped[str] = mapped_column(String(200), default="")
    seized_at: Mapped[str] = mapped_column(String(32), default="")
    path: Mapped[str] = mapped_column(Text)
    format: Mapped[str] = mapped_column(String(8))  # raw | ewf
    segments: Mapped[str] = mapped_column(Text)  # liste JSON des fichiers, dans l'ordre
    size: Mapped[int] = mapped_column(Integer)
    sha256: Mapped[str] = mapped_column(String(64))
    sha512: Mapped[str] = mapped_column(String(128))
    ewf_md5: Mapped[str | None] = mapped_column(String(32), default=None)
    ewf_sha1: Mapped[str | None] = mapped_column(String(40), default=None)
    status: Mapped[str] = mapped_column(String(16), default="intacte")  # intacte | compromise | introuvable
    added_by: Mapped[int] = mapped_column(ForeignKey("users.id"))
    added_at: Mapped[str] = mapped_column(String(32))
    last_verified_at: Mapped[str | None] = mapped_column(String(32), default=None)


class Approval(Base):
    """Demande soumise à double validation (ex. clôture d'un dossier)."""

    __tablename__ = "approvals"
    id: Mapped[int] = mapped_column(primary_key=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id"))
    action: Mapped[str] = mapped_column(String(64))
    requested_by: Mapped[int] = mapped_column(ForeignKey("users.id"))
    requested_at: Mapped[str] = mapped_column(String(32))
    decided_by: Mapped[int | None] = mapped_column(ForeignKey("users.id"), default=None)
    decided_at: Mapped[str | None] = mapped_column(String(32), default=None)
    status: Mapped[str] = mapped_column(String(16), default="en_attente")  # en_attente | approuvee
    # Paramètres de la demande (JSON) : porte la cible d'une acquisition (source, format, scellé…).
    params: Mapped[str] = mapped_column(Text, default="{}", server_default="{}")


class AuditEntry(Base):
    """Une entrée du journal. entry_hash couvre tous les champs et prev_hash."""

    __tablename__ = "audit"
    seq: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
    ts: Mapped[str] = mapped_column(String(32))
    actor: Mapped[str] = mapped_column(String(64))
    actor_level: Mapped[int | None] = mapped_column(Integer, default=None)
    case_number: Mapped[str | None] = mapped_column(String(32), default=None)
    evidence_label: Mapped[str | None] = mapped_column(String(16), default=None)
    action: Mapped[str] = mapped_column(String(64))
    params: Mapped[str] = mapped_column(Text)  # JSON canonique
    outcome: Mapped[str] = mapped_column(String(16))  # ok | refuse | echec | discordance
    detail: Mapped[str] = mapped_column(Text, default="")
    argus_version: Mapped[str] = mapped_column(String(32))
    prev_hash: Mapped[str] = mapped_column(String(64))
    entry_hash: Mapped[str] = mapped_column(String(64))


class AuditSeal(Base):
    """Signature Ed25519 de la tête du journal à un instant donné."""

    __tablename__ = "audit_seals"
    id: Mapped[int] = mapped_column(primary_key=True)
    seq: Mapped[int] = mapped_column(Integer)
    head_hash: Mapped[str] = mapped_column(String(64))
    ts: Mapped[str] = mapped_column(String(32))
    signer: Mapped[str] = mapped_column(String(64))
    signature: Mapped[str] = mapped_column(String(128))
    key_fingerprint: Mapped[str] = mapped_column(String(64))


# --- Phase 2 : analyse disque -------------------------------------------------


class Analysis(Base):
    """Une analyse (indexation) d'une preuve, précédée d'une revérification de son empreinte."""

    __tablename__ = "analyses"
    id: Mapped[int] = mapped_column(primary_key=True)
    evidence_id: Mapped[int] = mapped_column(ForeignKey("evidence.id"), index=True)
    actor_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    started_at: Mapped[str] = mapped_column(String(32))
    finished_at: Mapped[str | None] = mapped_column(String(32), default=None)
    status: Mapped[str] = mapped_column(String(16), default="en_cours")  # en_cours | terminee | echec
    image_sha256: Mapped[str] = mapped_column(String(64))
    argus_version: Mapped[str] = mapped_column(String(32))
    tsk_version: Mapped[str] = mapped_column(String(32))
    vs_type: Mapped[str | None] = mapped_column(String(64), default=None)
    file_count: Mapped[int] = mapped_column(Integer, default=0)
    errors: Mapped[str] = mapped_column(Text, default="[]")  # liste JSON


class PartitionRecord(Base):
    """Une ligne de la table de partitions (allouée, non allouée ou méta), comme mmls."""

    __tablename__ = "partitions"
    id: Mapped[int] = mapped_column(primary_key=True)
    analysis_id: Mapped[int] = mapped_column(ForeignKey("analyses.id"), index=True)
    addr: Mapped[int] = mapped_column(Integer)  # -1 : volume sans table de partitions
    slot: Mapped[str] = mapped_column(String(16))
    start: Mapped[int] = mapped_column(BigInteger)  # secteurs
    length: Mapped[int] = mapped_column(BigInteger)  # secteurs
    sector_size: Mapped[int] = mapped_column(Integer)
    description: Mapped[str] = mapped_column(String(200))
    kind: Mapped[str] = mapped_column(String(16))  # allouee | non_allouee | meta | volume
    fs_type: Mapped[str | None] = mapped_column(String(32), default=None)
    fs_error: Mapped[str | None] = mapped_column(Text, default=None)
    mmls_line: Mapped[str | None] = mapped_column(Text, default=None)
    # FAT, exFAT : horodatages en heure locale de l'appareil, conservés comme s'ils étaient UTC.
    local_time: Mapped[bool] = mapped_column(default=False, server_default=false())


class FileRecord(Base):
    """Une entrée de système de fichiers (ou un flux NTFS), comme une ligne de fls."""

    __tablename__ = "files"
    __table_args__ = (Index("ix_files_analysis_sha256", "analysis_id", "sha256"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    analysis_id: Mapped[int] = mapped_column(ForeignKey("analyses.id"), index=True)
    partition_id: Mapped[int] = mapped_column(ForeignKey("partitions.id"))
    path: Mapped[str] = mapped_column(Text)  # sans « / » initial, flux NTFS non compris
    name: Mapped[str] = mapped_column(Text)
    stream: Mapped[str | None] = mapped_column(Text, default=None)
    inode: Mapped[str] = mapped_column(String(64))  # adresse, ou adresse-type-id sur NTFS
    meta_addr: Mapped[int] = mapped_column(BigInteger)
    attr_type: Mapped[int | None] = mapped_column(Integer, default=None)
    attr_id: Mapped[int | None] = mapped_column(Integer, default=None)
    type_letters: Mapped[str] = mapped_column(String(4))  # r/r, d/d, v/v...
    deleted: Mapped[bool] = mapped_column(default=False)
    realloc: Mapped[bool] = mapped_column(default=False)
    size: Mapped[int] = mapped_column(BigInteger)
    mode: Mapped[str] = mapped_column(String(16))
    uid: Mapped[int] = mapped_column(BigInteger, default=0)
    gid: Mapped[int] = mapped_column(BigInteger, default=0)
    atime_ns: Mapped[int] = mapped_column(BigInteger, default=0)
    mtime_ns: Mapped[int] = mapped_column(BigInteger, default=0)
    ctime_ns: Mapped[int] = mapped_column(BigInteger, default=0)
    crtime_ns: Mapped[int] = mapped_column(BigInteger, default=0)
    sha256: Mapped[str | None] = mapped_column(String(64), default=None)
    real_type: Mapped[str | None] = mapped_column(String(16), default=None)
    extension: Mapped[str] = mapped_column(String(32), default="")
    coherent: Mapped[bool | None] = mapped_column(default=None)
    type_reason: Mapped[str] = mapped_column(Text, default="")
    exif: Mapped[str | None] = mapped_column(Text, default=None)  # JSON
    error: Mapped[str | None] = mapped_column(Text, default=None)
    fls_line: Mapped[str] = mapped_column(Text)
    body_line: Mapped[str] = mapped_column(Text)
    # NTFS : dates de l'attribut $FILE_NAME, portées par la première entrée de chaque fiche MFT.
    fn_attr_id: Mapped[int | None] = mapped_column(Integer, default=None)
    fn_size: Mapped[int | None] = mapped_column(Integer, default=None)
    fn_atime_ns: Mapped[int | None] = mapped_column(BigInteger, default=None)
    fn_mtime_ns: Mapped[int | None] = mapped_column(BigInteger, default=None)
    fn_ctime_ns: Mapped[int | None] = mapped_column(BigInteger, default=None)
    fn_crtime_ns: Mapped[int | None] = mapped_column(BigInteger, default=None)
    fn_body_line: Mapped[str | None] = mapped_column(Text, default=None)


class Recovery(Base):
    """Une récupération (phase 3) sur une analyse : fichiers supprimés, carving, corbeille."""

    __tablename__ = "recoveries"
    id: Mapped[int] = mapped_column(primary_key=True)
    analysis_id: Mapped[int] = mapped_column(ForeignKey("analyses.id"), index=True)
    actor_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    started_at: Mapped[str] = mapped_column(String(32))
    finished_at: Mapped[str | None] = mapped_column(String(32), default=None)
    status: Mapped[str] = mapped_column(String(16), default="en_cours")  # en_cours | terminee | echec
    image_sha256: Mapped[str] = mapped_column(String(64))
    argus_version: Mapped[str] = mapped_column(String(32))
    tsk_version: Mapped[str] = mapped_column(String(32))
    summary: Mapped[str] = mapped_column(Text, default="{}")  # JSON : décomptes par partition
    errors: Mapped[str] = mapped_column(Text, default="[]")  # liste JSON


class DeletedFileState(Base):
    """État d'un fichier supprimé dont les métadonnées subsistent (EF-30)."""

    __tablename__ = "deleted_states"
    id: Mapped[int] = mapped_column(primary_key=True)
    recovery_id: Mapped[int] = mapped_column(ForeignKey("recoveries.id"), index=True)
    file_id: Mapped[int] = mapped_column(ForeignKey("files.id"))
    state: Mapped[str] = mapped_column(String(24))  # intact | partiel | metadonnees_seules
    confidence: Mapped[str | None] = mapped_column(String(8), default=None)  # elevee | moyenne | faible
    method: Mapped[str] = mapped_column(String(100))
    reason: Mapped[str] = mapped_column(Text)
    resident: Mapped[bool] = mapped_column(default=False)
    blocks_described: Mapped[int] = mapped_column(BigInteger, default=0)
    blocks_reallocated: Mapped[int] = mapped_column(BigInteger, default=0)
    first_block: Mapped[int | None] = mapped_column(BigInteger, default=None)
    restored_size: Mapped[int] = mapped_column(BigInteger, default=0)
    sha256: Mapped[str | None] = mapped_column(String(64), default=None)
    real_type: Mapped[str | None] = mapped_column(String(16), default=None)
    check_status: Mapped[str | None] = mapped_column(String(16), default=None)
    check_detail: Mapped[str | None] = mapped_column(Text, default=None)


class CarvedRecord(Base):
    """Un objet trouvé par carving dans l'espace non alloué (EF-31, EF-32)."""

    __tablename__ = "carved_items"
    id: Mapped[int] = mapped_column(primary_key=True)
    recovery_id: Mapped[int] = mapped_column(ForeignKey("recoveries.id"), index=True)
    partition_id: Mapped[int] = mapped_column(ForeignKey("partitions.id"))
    image_offset: Mapped[int] = mapped_column(BigInteger)  # octet de l'image où commence l'objet
    length: Mapped[int] = mapped_column(BigInteger)
    kind: Mapped[str] = mapped_column(String(16))
    state: Mapped[str] = mapped_column(String(16))  # recupere | altere | fragment
    confidence: Mapped[str] = mapped_column(String(8))
    method: Mapped[str] = mapped_column(String(100))
    check_status: Mapped[str] = mapped_column(String(16))
    detail: Mapped[str] = mapped_column(Text)
    sha256: Mapped[str] = mapped_column(String(64))
    block_runs: Mapped[str] = mapped_column(Text)  # JSON : [[premier bloc, nombre], ...]
    block_size: Mapped[int] = mapped_column(Integer)
    matches_file_id: Mapped[int | None] = mapped_column(ForeignKey("files.id"), default=None)


class RecycleEntry(Base):
    """Un élément de la corbeille Windows : fichier $I et, s'il subsiste, son $R (EF-33)."""

    __tablename__ = "recycle_entries"
    id: Mapped[int] = mapped_column(primary_key=True)
    recovery_id: Mapped[int] = mapped_column(ForeignKey("recoveries.id"), index=True)
    info_file_id: Mapped[int] = mapped_column(ForeignKey("files.id"))
    content_file_id: Mapped[int | None] = mapped_column(ForeignKey("files.id"), default=None)
    version: Mapped[int] = mapped_column(Integer)
    original_path: Mapped[str] = mapped_column(Text)
    size: Mapped[int] = mapped_column(BigInteger)
    deleted_at_ns: Mapped[int] = mapped_column(BigInteger)


# --- Phase 4 : chronologie ---------------------------------------------------------


class Timeline(Base):
    """Une construction de la chronologie d'un dossier, à partir des dernières analyses de ses preuves."""

    __tablename__ = "timelines"
    id: Mapped[int] = mapped_column(primary_key=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id"), index=True)
    actor_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    started_at: Mapped[str] = mapped_column(String(32))
    finished_at: Mapped[str | None] = mapped_column(String(32), default=None)
    status: Mapped[str] = mapped_column(String(16), default="en_cours")  # en_cours | terminee
    display_tz: Mapped[str] = mapped_column(String(64))  # fuseau d'affichage déclaré
    source_tz: Mapped[str] = mapped_column(String(64))  # fuseau de l'appareil, pour FAT et exFAT
    argus_version: Mapped[str] = mapped_column(String(32))
    sources: Mapped[str] = mapped_column(Text)  # JSON : preuves, analyses, récupérations, empreintes
    summary: Mapped[str] = mapped_column(Text, default="{}")  # JSON : décomptes


class TimelineEvent(Base):
    """Un instant d'une entrée : les horodatages égaux à la nanoseconde forment un seul événement (« macb »)."""

    __tablename__ = "timeline_events"
    id: Mapped[int] = mapped_column(primary_key=True)
    timeline_id: Mapped[int] = mapped_column(ForeignKey("timelines.id"), index=True)
    ts_ns: Mapped[int] = mapped_column(BigInteger, index=True)  # UTC, nanosecondes depuis 1970
    macb: Mapped[str] = mapped_column(String(4))  # « m.c. » ; « .... » pour une mise à la corbeille
    source: Mapped[str] = mapped_column(String(16))  # SI | FN | FS | CORBEILLE
    evidence_label: Mapped[str] = mapped_column(String(16))
    partition_addr: Mapped[int] = mapped_column(Integer)
    fs_type: Mapped[str | None] = mapped_column(String(32), default=None)
    file_id: Mapped[int | None] = mapped_column(ForeignKey("files.id"), default=None)
    inode: Mapped[str] = mapped_column(String(64))
    path: Mapped[str] = mapped_column(Text)  # chemin affiché, flux NTFS compris
    deleted: Mapped[bool] = mapped_column(default=False)
    size: Mapped[int] = mapped_column(BigInteger, default=0)
    mode: Mapped[str] = mapped_column(String(16), default="")
    uid: Mapped[int] = mapped_column(BigInteger, default=0)
    gid: Mapped[int] = mapped_column(BigInteger, default=0)
    local_time: Mapped[bool] = mapped_column(default=False)  # converti depuis le fuseau de l'appareil
    description: Mapped[str] = mapped_column(Text, default="")


# --- Phase 5 : rapports ----------------------------------------------------------------


class Report(Base):
    """Un rapport établi et signé ; ses empreintes figurent aussi au journal d'audit."""

    __tablename__ = "reports"
    id: Mapped[int] = mapped_column(primary_key=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id"), index=True)
    actor_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(16), default="en_cours")  # en_cours | signe
    label: Mapped[str | None] = mapped_column(String(64), default=None)  # CASE-2026-001-R001
    path: Mapped[str | None] = mapped_column(Text, default=None)
    pdf_sha256: Mapped[str | None] = mapped_column(String(64), default=None)
    json_sha256: Mapped[str | None] = mapped_column(String(64), default=None)
    signature: Mapped[str | None] = mapped_column(String(128), default=None)
    key_fingerprint: Mapped[str] = mapped_column(String(64))


# --- Phase 6 : artefacts Windows (registre, navigateurs) -------------------------------


class ArtifactRun(Base):
    """Une passe d'extraction d'artefacts sur la dernière analyse d'une preuve.

    Comme l'analyse et la récupération, elle commence par recalculer l'empreinte
    de l'image (EF-12). Lecture seule : rien n'est écrit dans l'image.
    """

    __tablename__ = "artifact_runs"
    id: Mapped[int] = mapped_column(primary_key=True)
    analysis_id: Mapped[int] = mapped_column(ForeignKey("analyses.id"), index=True)
    actor_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    started_at: Mapped[str] = mapped_column(String(32))
    finished_at: Mapped[str | None] = mapped_column(String(32), default=None)
    status: Mapped[str] = mapped_column(String(16), default="en_cours")  # en_cours | terminee | echec
    image_sha256: Mapped[str] = mapped_column(String(64))
    argus_version: Mapped[str] = mapped_column(String(32))
    regipy_version: Mapped[str] = mapped_column(String(32))
    summary: Mapped[str] = mapped_column(Text, default="{}")  # JSON : décomptes par famille
    errors: Mapped[str] = mapped_column(Text, default="[]")  # liste JSON


class ArtifactRecord(Base):
    """Un artefact extrait d'un hive de registre ou d'une base de navigateur.

    Modèle volontairement générique (EVTX, réseau… viendront s'y ranger) : une
    famille, un sujet, un libellé, une valeur, et au plus un horodatage UTC.
    """

    __tablename__ = "artifact_records"
    id: Mapped[int] = mapped_column(primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("artifact_runs.id"), index=True)
    source_file_id: Mapped[int] = mapped_column(ForeignKey("files.id"))  # hive ou base d'origine
    family: Mapped[str] = mapped_column(String(16))  # systeme | usb | execution | compte | navigation | telechargement
    subject: Mapped[str] = mapped_column(Text)  # clé/chemin logique (GUID d'une clé USB, URL…)
    label: Mapped[str] = mapped_column(Text, default="")  # nom lisible
    value: Mapped[str] = mapped_column(Text, default="")
    ts_ns: Mapped[int | None] = mapped_column(BigInteger, default=None, index=True)  # UTC, ns depuis 1970
    ts_kind: Mapped[str | None] = mapped_column(String(24), default=None)  # premiere_connexion | derniere_execution | visite | fin_telechargement
    confidence: Mapped[str | None] = mapped_column(String(8), default=None)  # elevee | moyenne | faible
    detail: Mapped[str] = mapped_column(Text, default="{}")  # JSON : champs bruts, hive d'origine


# --- Phase 7 : acquisition d'un disque physique ----------------------------------------


class Acquisition(Base):
    """Acquisition d'un support en image forensique (E01 via ewfacquire, RAW via dc3dd).

    Premier module qui crée la preuve d'origine : sous mandat (référence légale du
    dossier) et double validation (une demande, une approbation d'un autre L3, portées
    par un enregistrement Approval). La source est lue seule ; l'image produite est
    revérifiée puis inscrite comme preuve du dossier (evidence_id).
    """

    __tablename__ = "acquisitions"
    id: Mapped[int] = mapped_column(primary_key=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id"), index=True)
    approval_id: Mapped[int] = mapped_column(ForeignKey("approvals.id"))
    actor_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    started_at: Mapped[str] = mapped_column(String(32))
    finished_at: Mapped[str | None] = mapped_column(String(32), default=None)
    status: Mapped[str] = mapped_column(String(16), default="en_cours")  # en_cours | terminee | echec
    source: Mapped[str] = mapped_column(Text)
    source_kind: Mapped[str] = mapped_column(String(8))  # bloc | fichier
    fmt: Mapped[str] = mapped_column(String(8))  # ewf | raw
    write_blocker: Mapped[str] = mapped_column(Text, default="")  # bloqueur déclaré par l'opérateur
    device_model: Mapped[str | None] = mapped_column(String(200), default=None)
    device_serial: Mapped[str | None] = mapped_column(String(200), default=None)
    device_size: Mapped[int | None] = mapped_column(BigInteger, default=None)
    smart: Mapped[str | None] = mapped_column(Text, default=None)  # JSON : relevé SMART brut
    tool: Mapped[str] = mapped_column(String(32), default="")  # ewfacquire | dc3dd
    tool_version: Mapped[str] = mapped_column(String(64), default="")
    argus_version: Mapped[str] = mapped_column(String(32))
    source_size: Mapped[int] = mapped_column(BigInteger, default=0)
    source_md5: Mapped[str | None] = mapped_column(String(32), default=None)  # empreintes de la source,
    source_sha1: Mapped[str | None] = mapped_column(String(40), default=None)  # calculées indépendamment
    source_sha256: Mapped[str | None] = mapped_column(String(64), default=None)  # par ARGUS en lecture seule
    out_path: Mapped[str | None] = mapped_column(Text, default=None)
    out_segments: Mapped[str] = mapped_column(Text, default="[]")  # liste JSON des fichiers produits
    sha256: Mapped[str | None] = mapped_column(String(64), default=None)  # conteneur produit
    sha512: Mapped[str | None] = mapped_column(String(128), default=None)
    acquired_md5: Mapped[str | None] = mapped_column(String(32), default=None)  # empreinte source inscrite
    acquired_sha1: Mapped[str | None] = mapped_column(String(40), default=None)
    verify_status: Mapped[str | None] = mapped_column(String(16), default=None)  # ok | discordance
    evidence_id: Mapped[int | None] = mapped_column(ForeignKey("evidence.id"), default=None)
    errors: Mapped[str] = mapped_column(Text, default="[]")  # liste JSON


class Habilitation(Base):
    """Habilitation d'une personne à un domaine d'actes sensibles (acquisition…), liée à sa
    certification.

    Enregistrée par l'administrateur, datée et révocable comme une affectation (Assignment), mais
    globale à l'utilisateur et non rattachée à un dossier. Vérifiée dans core/authz : sans
    habilitation active pour le domaine, l'acte sensible est refusé, quel que soit le niveau.
    """

    __tablename__ = "habilitations"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    domain: Mapped[str] = mapped_column(String(32))  # acquisition | (dechiffrement, mots_de_passe à venir)
    certificate: Mapped[str] = mapped_column(String(300))  # référence de l'attestation : organisme, n°, date
    granted_by: Mapped[int] = mapped_column(ForeignKey("users.id"))
    granted_at: Mapped[str] = mapped_column(String(32))
    expires_at: Mapped[str | None] = mapped_column(String(32), default=None)
    revoked_at: Mapped[str | None] = mapped_column(String(32), default=None)
