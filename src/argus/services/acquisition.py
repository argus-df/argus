"""Phase 7 : acquisition d'un support en image forensique.

Premier module qui **crée la preuve d'origine**. Il arrive avec ses garde-fous :

- **Mandat obligatoire** : refus si le dossier n'a pas de référence légale.
- **Double validation** : une demande (L3), approuvée par un **autre** L3 (via le
  modèle `Approval`, comme la clôture — l'approbation passe par `cases.approve` et la
  commande `case approve`). L'exécution n'a lieu que sur une demande approuvée.
- **Journal complet** : outil, version, source, empreintes entrée et sortie, bloqueur
  déclaré.

ARGUS **ne garantit pas** le blocage d'écriture matériel : la source est ouverte en
lecture seule et le bloqueur déclaré par l'opérateur est journalisé. L'image produite
est revérifiée (RAW : identique octet pour octet ; E01 : le contenu du conteneur est
relu et décodé, puis comparé à la source par la taille et le SHA-256 — on ne se fie pas
à l'empreinte inscrite par ewfacquire) puis **inscrite comme preuve** du dossier.
"""

from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from argus import __version__
from argus.core import clock
from argus.core.authz import Actor
from argus.core.errors import NotFound, ValidationError
from argus.core.hashing import hash_files
from argus.core.models import Acquisition, Approval, Case, Evidence
from argus.core.operations import operation
from argus.forensics import acquire
from argus.forensics.image import ewf_stored_hashes
from argus.services.cases import find_case

VALID_FORMATS = {"ewf", "raw"}


def _next_label(db: Session, case_id: int) -> str:
    count = len(list(db.scalars(select(Evidence.id).where(Evidence.case_id == case_id))))
    return f"E-{count + 1:02d}"


def _safe(text: str) -> str:
    """Numéro de dossier rendu sûr pour un nom de fichier (lettres, chiffres, ., _ et -)."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", text).strip("._-")
    return cleaned or "dossier"


def _check_source(source: Path) -> None:
    """Refuse proprement une source absente, illisible, ou qui n'est ni un fichier ordinaire ni un
    périphérique bloc — au lieu de laisser remonter une trace Python (PermissionError, etc.)."""
    try:
        mode = source.stat().st_mode
    except FileNotFoundError:
        raise NotFound(f"Source introuvable : {source}") from None
    except OSError as exc:
        raise ValidationError(f"Source illisible : {source} ({exc.strerror or exc}).") from None
    if not (stat.S_ISREG(mode) or stat.S_ISBLK(mode)):
        raise ValidationError(
            f"Source inattendue : {source}. ARGUS n'acquiert qu'un fichier image ordinaire "
            "ou un périphérique bloc (ni dossier, ni fichier spécial)."
        )
    try:
        with open(source, "rb") as f:
            f.read(1)
    except OSError as exc:
        raise ValidationError(
            f"Source illisible : {source} ({exc.strerror or exc}). Vérifiez les droits d'accès."
        ) from None


def _restreindre_acces(dest: Path, segments: list[Path], *, dossier_cree: bool) -> list[str]:
    """Durcit les droits de l'image produite et renvoie les avertissements éventuels.

    Chaque image passe en lecture seule (0400), traitée séparément : un échec est signalé
    (l'image peut rester lisible par d'autres) plutôt qu'avalé en silence. Le dossier passe en
    0700 seulement s'il a été créé par ARGUS — on ne modifie pas les droits d'un dossier
    existant choisi avec « --vers ». Jamais fatal (la preuve est déjà inscrite) ; sous Windows
    les modes POSIX restent approximatifs.
    """
    avertissements: list[str] = []
    for seg in segments:
        try:
            os.chmod(seg, 0o400)
        except OSError as exc:
            avertissements.append(
                f"droits non appliqués sur {seg.name} ({exc.strerror or exc}) : "
                "l'image peut rester lisible par d'autres."
            )
    if dossier_cree:
        try:
            os.chmod(dest, 0o700)
        except OSError:
            pass  # dossier créé par ARGUS : échec improbable, non bloquant
    return avertissements


def request(
    db: Session,
    actor: Actor | None,
    number: str,
    source: str | Path,
    fmt: str,
    seal_number: str,
    *,
    description: str = "",
    seized_by: str = "",
    seized_at: str = "",
    write_blocker: str = "",
) -> Approval:
    """Demande une acquisition (L3). Refusée sans mandat ; une seconde personne approuve."""
    case = find_case(db, number)
    source = str(Path(source).expanduser())
    params = {
        "source": source, "format": fmt, "seal_number": seal_number, "description": description,
        "seized_by": seized_by, "seized_at": seized_at, "write_blocker": write_blocker,
    }
    with operation(db, actor, "acquisition.request", case=case, case_number=number, params=dict(params)) as op:
        # Le contrôle d'accès a déjà garanti un dossier existant, affecté, et un acteur L3.
        if not (case.legal_reference or "").strip():
            raise ValidationError(
                "Acquisition refusée : le dossier n'a pas de référence légale (mandat). "
                "Renseignez-la à la création du dossier (« case create --reference »)."
            )
        if fmt not in VALID_FORMATS:
            raise ValidationError(f"Format inconnu : {fmt}. Attendu : « ewf » ou « raw ».")
        if not seal_number.strip():
            raise ValidationError("Le numéro de scellé est obligatoire.")
        # Type et lisibilité de la source contrôlés dès la demande, avant de mobiliser l'approbateur.
        _check_source(Path(source))
        if fmt == "ewf":
            st = Path(source).stat()
            if stat.S_ISREG(st.st_mode) and st.st_size % 512 != 0:
                raise ValidationError(
                    f"Le format E01 n'enregistre que des blocs de 512 octets : cette source fait {st.st_size} "
                    "octets (non multiple de 512) et ewfacquire en tronquerait la fin. Utilisez le format RAW "
                    "(« --format raw »)."
                )
        approval = Approval(
            case_id=case.id,
            action="acquisition",
            requested_by=actor.user_id,
            requested_at=clock.now_iso(),
            params=json.dumps(params, ensure_ascii=False),
        )
        db.add(approval)
        db.flush()
        op.detail = f"Demande d'acquisition n° {approval.id} ({fmt}) : seconde validation requise"
    return approval


def run(db: Session, actor: Actor | None, approval_id: int, dest_dir: str | Path) -> Acquisition:
    """Exécute une acquisition approuvée : produit l'image, la vérifie, l'inscrit comme preuve."""
    approval = db.get(Approval, approval_id)
    case = db.get(Case, approval.case_id) if approval else None
    with operation(db, actor, "acquisition.run", case=case, params={"approval_id": approval_id}) as op:
        if approval is None or approval.action != "acquisition":
            raise NotFound(f"Demande d'acquisition inconnue : n° {approval_id}")
        if approval.status != "approuvee":
            raise ValidationError(
                f"La demande n° {approval_id} n'est pas approuvée : une seconde personne doit l'approuver "
                "(« case approve »)."
            )
        if not (case.legal_reference or "").strip():
            raise ValidationError("Acquisition refusée : le dossier n'a pas de référence légale (mandat).")
        done = db.scalar(
            select(Acquisition).where(Acquisition.approval_id == approval.id, Acquisition.status == "terminee")
        )
        if done:
            raise ValidationError(f"La demande n° {approval_id} a déjà été exécutée (acquisition n° {done.id}).")

        p = json.loads(approval.params or "{}")
        source = Path(p["source"])
        fmt = p["format"]
        seal = p.get("seal_number", "")
        _check_source(source)  # revérifié : la source a pu changer depuis la demande
        dest = Path(dest_dir)
        dossier_cree = not dest.exists()  # ne durcir les droits que d'un dossier créé par ARGUS
        dest.mkdir(parents=True, exist_ok=True)
        base = f"acq-{_safe(case.number)}-{approval.id}"
        existing = sorted(dest.glob(f"{base}.*"))
        if existing:
            partiels = [p for p in existing if p.name.endswith(".partiel")]
            if partiels and len(partiels) == len(existing):
                # Seuls des « .partiel » subsistent : une acquisition a été interrompue (arrêt brutal).
                # On le signale et on propose de les retirer, sans les effacer d'office.
                noms = ", ".join(p.name for p in partiels[:5])
                raise ValidationError(
                    f"Une acquisition précédente (« {base} ») a été interrompue et a laissé des fichiers "
                    f"inachevés dans {dest} ({noms}). ARGUS ne les efface pas de lui-même : vérifiez qu'aucune "
                    "acquisition n'est en cours sur ce dossier, retirez ces fichiers « .partiel », puis relancez."
                )
            noms = ", ".join(p.name for p in existing[:5])
            raise ValidationError(
                f"Acquisition refusée : des fichiers « {base}.* » existent déjà dans {dest} ({noms}). "
                "ARGUS n'écrase jamais une image : choisissez un autre dossier (« --vers ») ou retirez ces fichiers."
            )
        # Outil requis vérifié ici, avant la lecture complète de la source (longue sur un gros disque) :
        # une absence d'outil échoue vite, pas après des heures de lecture.
        acquire.require_tool(acquire.tool_for(fmt))

        kind = acquire.classify_source(source)
        dev = acquire.device_state(source)
        try:
            src = acquire.source_digests(source)
        except OSError as exc:
            raise ValidationError(
                f"Source illisible : {source} ({exc.strerror or exc}). Vérifiez les droits d'accès."
            ) from None
        label = _next_label(db, case.id)

        acq = Acquisition(
            case_id=case.id, approval_id=approval.id, actor_id=actor.user_id, started_at=clock.now_iso(),
            status="en_cours", source=str(source), source_kind=kind, fmt=fmt,
            write_blocker=p.get("write_blocker", ""), device_model=dev.model, device_serial=dev.serial,
            device_size=dev.size, smart=json.dumps(dev.smart, ensure_ascii=False) if dev.smart else None,
            argus_version=__version__, source_size=src.size,
            source_md5=src.md5, source_sha1=src.sha1, source_sha256=src.sha256, errors="[]",
        )
        db.add(acq)
        db.flush()

        ancien_umask = os.umask(0o077)  # l'image provisoire est créée en 0600 pendant la copie, pas 0664
        try:
            if fmt == "ewf":
                res = acquire.acquire_ewf(
                    source, dest / base, case_number=case.number,
                    description=p.get("description", "") or seal, label=label, examiner=actor.username,
                    note=f"ARGUS DF {__version__}",
                )
                stored = ewf_stored_hashes(res.out_path)
                acq.acquired_md5 = (stored.get("md5") or "").lower() or None
                acq.acquired_sha1 = (stored.get("sha1") or "").lower() or None
                # Vérification réelle : acquire_ewf a relu le CONTENU du conteneur (taille + SHA-256) avant
                # de le renommer ; on compare ces valeurs à la source. ewfacquire inscrit l'empreinte de la
                # source même s'il tronque la fin d'un fichier non multiple de 512 ; se fier à l'empreinte
                # inscrite masquerait la perte.
                verify_ok = res.content_size == src.size and res.content_sha256 == src.sha256
            else:  # raw
                res = acquire.acquire_raw(source, dest / f"{base}.raw")
                acq.acquired_md5, acq.acquired_sha1 = src.md5, src.sha1
        finally:
            os.umask(ancien_umask)

        digests = hash_files(res.segments)
        acq.out_path = str(res.out_path)
        acq.out_segments = json.dumps([str(s) for s in res.segments], ensure_ascii=False)
        acq.sha256, acq.sha512 = digests.sha256, digests.sha512
        acq.tool, acq.tool_version = res.tool, res.tool_version
        if fmt == "raw":
            verify_ok = digests.sha256 == src.sha256  # RAW = source octet pour octet
        acq.verify_status = "ok" if verify_ok else "discordance"
        avert = _restreindre_acces(dest, res.segments, dossier_cree=dossier_cree)
        if avert:
            acq.errors = json.dumps(avert, ensure_ascii=False)

        evidence = Evidence(
            case_id=case.id, label=label, seal_number=seal, description=p.get("description", ""),
            seized_by=p.get("seized_by", ""), seized_at=p.get("seized_at", ""), path=str(res.out_path),
            format=fmt, segments=acq.out_segments, size=digests.size, sha256=digests.sha256,
            sha512=digests.sha512, ewf_md5=acq.acquired_md5 if fmt == "ewf" else None,
            ewf_sha1=acq.acquired_sha1 if fmt == "ewf" else None, added_by=actor.user_id,
            added_at=clock.now_iso(), last_verified_at=clock.now_iso(),
        )
        db.add(evidence)
        db.flush()
        acq.evidence_id = evidence.id
        acq.status, acq.finished_at = "terminee", clock.now_iso()

        op.evidence_label = evidence.label
        op.params.update(
            source=str(source), source_kind=kind, format=fmt, source_sha256=src.sha256,
            image_sha256=digests.sha256, verify=acq.verify_status, tool=res.tool,
            tool_version=res.tool_version, write_blocker=acq.write_blocker,
        )
        verdict = "concordante" if verify_ok else "DISCORDANCE source/image"
        op.detail = f"Acquisition {fmt} de {source} → preuve {evidence.label} ; vérification : {verdict}"
        if not verify_ok:
            op.outcome = "discordance"
    return acq


def list_acquisitions(db: Session, actor: Actor | None, number: str) -> list[Acquisition]:
    """Liste les acquisitions d'un dossier (L3)."""
    case = find_case(db, number)
    with operation(db, actor, "acquisition.view", case=case, case_number=number):
        return list(db.scalars(select(Acquisition).where(Acquisition.case_id == case.id).order_by(Acquisition.id)))


def evidence_label(db: Session, acq: Acquisition) -> str | None:
    """Référence de la preuve inscrite par cette acquisition (ex. « E-01 »), si elle existe."""
    if acq.evidence_id is None:
        return None
    ev = db.get(Evidence, acq.evidence_id)
    return ev.label if ev is not None else None
