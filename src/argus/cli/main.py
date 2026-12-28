"""Interface en ligne de commande d'ARGUS.

La CLI ne décide d'aucune permission : elle transmet l'utilisateur connecté
aux services, qui contrôlent, exécutent et journalisent.
"""

from __future__ import annotations

import functools
import json
import sys
from collections.abc import Callable
from datetime import date
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Column, Table

from argus import __version__
from argus.config import Paths, resolve_paths
from argus.core import clock
from argus.core import db as dbmod
from argus.core import security
from argus.core.authz import LEVEL_LABELS, Level
from argus.core.errors import ArgusError, IntegrityFailure, ValidationError
from argus.core.models import User
from argus.forensics import timeline as tl
from argus.formation import promotion as promotion_mod
from argus.services import accounts, analysis, audit_service, cases, evidence, habilitations, setup
from argus.services import acquisition as acquisition_service
from argus.services import exam as exam_service
from argus.services import exercise as exercise_service
from argus.services import artefacts as artefacts_service
from argus.services import recovery as recovery_service
from argus.services import report as report_service
from argus.services import timeline as timeline_service

app = typer.Typer(help="ARGUS DF (Digital Forensics) - plateforme d'investigation numérique.", no_args_is_help=True, add_completion=False)
user_app = typer.Typer(help="Comptes utilisateurs (administrateur).", no_args_is_help=True)
habilitation_app = typer.Typer(help="Habilitations aux actes sensibles, liées à la certification (administrateur).", no_args_is_help=True)
case_app = typer.Typer(help="Dossiers d'enquête.", no_args_is_help=True)
evidence_app = typer.Typer(help="Preuves et empreintes.", no_args_is_help=True)
acquisition_app = typer.Typer(help="Acquisition d'un support en image forensique (mandat + double validation).", no_args_is_help=True)
audit_app = typer.Typer(help="Journal d'audit.", no_args_is_help=True)
report_app = typer.Typer(help="Rapports d'expertise signés.", no_args_is_help=True)
timeline_app = typer.Typer(help="Chronologie du dossier (horodatages des systèmes de fichiers).", no_args_is_help=True)
artefacts_app = typer.Typer(help="Artefacts Windows : registre et navigateurs.", no_args_is_help=True)
app.add_typer(user_app, name="user")
app.add_typer(habilitation_app, name="habilitation")
app.add_typer(case_app, name="case")
app.add_typer(evidence_app, name="evidence")
app.add_typer(acquisition_app, name="acquisition")
app.add_typer(audit_app, name="audit")
app.add_typer(timeline_app, name="timeline")
app.add_typer(artefacts_app, name="artefacts")
app.add_typer(report_app, name="report")
exercise_app = typer.Typer(help="Formation : exercices, dépôt des réponses et correction.", no_args_is_help=True)
app.add_typer(exercise_app, name="exercice")
exam_app = typer.Typer(help="Formation : session d'examen, rendu signé, vérification et correction.", no_args_is_help=True)
app.add_typer(exam_app, name="examen")

console = Console(highlight=False)
_paths: Paths | None = None

JsonOpt = Annotated[bool, typer.Option("--json", help="Sortie JSON.")]


def paths() -> Paths:
    return _paths or resolve_paths()


def handle_errors(fn: Callable) -> Callable:
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except ArgusError as exc:
            console.print(f"[red]Erreur :[/red] {escape(str(exc))}")
            raise typer.Exit(exc.exit_code) from None

    return wrapper


def open_db():
    return dbmod.open_db(paths().db)


def read_token() -> str | None:
    f = paths().session_file()
    if not f.is_file():
        return None
    return json.loads(f.read_text(encoding="utf-8")).get("token")


def current_actor(db):
    return accounts.actor_from_token(db, read_token())


def secret(label: str, confirm: bool = False) -> str:
    """Saisie masquée au terminal. Quand l'entrée standard est redirigée (script, CI), le secret
    y est lu ligne par ligne, deux fois s'il faut le confirmer : `getpass` lirait la console sous
    Windows et resterait bloqué."""
    stdin = sys.stdin
    if stdin is not None and stdin.isatty():
        return typer.prompt(label, hide_input=True, confirmation_prompt=confirm)
    first = _stdin_line(stdin, label)
    if confirm and _stdin_line(stdin, label) != first:
        raise ValidationError(f"{label} : les deux saisies ne correspondent pas.")
    return first


def _stdin_line(stdin, label: str) -> str:
    line = stdin.readline() if stdin is not None else ""
    if not line:
        raise ValidationError(f"{label} : rien à lire sur l'entrée standard.")
    return line.rstrip("\r\n")


def propre(texte: Any) -> str:
    """Texte venu d'un candidat, rendu inerte : ni balise Rich, ni retour à la ligne ou séquence
    de terminal qui imiterait une ligne d'ARGUS."""
    return escape(exam_service.inerte(str(texte)))


def emit_json(data: Any) -> None:
    typer.echo(json.dumps(data, indent=2, ensure_ascii=False))


def level_label(level: int) -> str:
    return LEVEL_LABELS[Level(level)]


def parse_day(value: str | None) -> date | None:
    if value is None:
        return None
    try:
        return date.fromisoformat(value)
    except ValueError:
        raise ValidationError("Date attendue au format AAAA-MM-JJ.") from None


def _show_version(value: bool) -> None:
    if value:
        typer.echo(f"ARGUS DF {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    home: Annotated[
        Path | None, typer.Option("--home", envvar="ARGUS_HOME", help="Dossier de l'espace ARGUS.")
    ] = None,
    version: Annotated[
        bool, typer.Option("--version", callback=_show_version, is_eager=True, help="Afficher la version.")
    ] = False,
) -> None:
    global _paths
    _paths = resolve_paths(home)


# --- Espace et session -------------------------------------------------------


@app.command()
@handle_errors
def init(
    admin: Annotated[str, typer.Option(help="Identifiant du premier administrateur.")],
    nom: Annotated[str, typer.Option(help="Nom complet de l'administrateur.")],
) -> None:
    """Crée l'espace ARGUS, la clé de signature et le premier administrateur."""
    password = secret(f"Mot de passe administrateur (au moins {security.MIN_PASSWORD_LENGTH} caractères)", confirm=True)
    security.check_password_policy(password)  # vérifié dès la saisie, avant de demander la phrase de passe
    passphrase = secret("Phrase de passe de la clé de signature", confirm=True)
    fingerprint = setup.initialize(paths(), admin, nom, password, passphrase)
    console.print(f"Espace créé : {paths().home}")
    console.print(f"Empreinte de la clé de signature : {fingerprint}")
    console.print("Conservez cette empreinte hors du poste : elle permet de vérifier les sceaux.")


@app.command()
@handle_errors
def login(username: str) -> None:
    """Ouvre une session (8 heures)."""
    password = secret("Mot de passe")
    with open_db() as db:
        token = accounts.login(db, username, password)
    f = paths().session_file()
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(json.dumps({"username": username, "token": token}), encoding="utf-8")
    console.print(f"Connecté : {username}")


@app.command()
@handle_errors
def logout() -> None:
    """Ferme la session en cours."""
    token = read_token()
    if token:
        with open_db() as db:
            accounts.logout(db, token)
    paths().session_file().unlink(missing_ok=True)
    console.print("Session fermée.")


@app.command()
def gui() -> None:
    """Ouvre l'interface graphique (exploration et consultation), avec sa propre connexion."""
    from argus.gui.app import main as gui_main  # PySide6 n'est chargé que pour l'interface

    raise typer.Exit(gui_main(paths().home))


@app.command()
@handle_errors
def whoami() -> None:
    """Affiche l'utilisateur connecté."""
    with open_db() as db:
        actor = current_actor(db)
    if actor is None:
        console.print("Aucune session active.")
        raise typer.Exit(1)
    console.print(f"{actor.username} ({level_label(actor.level)})")


# --- Utilisateurs ------------------------------------------------------------


@user_app.command("add")
@handle_errors
def user_add(
    username: str,
    nom: Annotated[str, typer.Option(help="Nom complet.")],
    niveau: Annotated[int, typer.Option(min=1, max=4, help="1 Opérateur, 2 Technicien, 3 Expert, 4 Admin.")],
) -> None:
    """Crée un compte."""
    password = secret(f"Mot de passe initial de {username}", confirm=True)
    with open_db() as db:
        accounts.create_user(db, current_actor(db), username, nom, niveau, password)
    console.print(f"Compte créé : {username} ({level_label(niveau)})")


@user_app.command("list")
@handle_errors
def user_list(as_json: JsonOpt = False) -> None:
    """Liste les comptes."""
    with open_db() as db:
        users = accounts.list_users(db, current_actor(db))
    rows = [
        {"username": u.username, "full_name": u.full_name, "level": u.level, "active": u.active} for u in users
    ]
    if as_json:
        return emit_json(rows)
    table = Table("Identifiant", "Nom", "Niveau", "Actif")
    for r in rows:
        table.add_row(r["username"], r["full_name"], level_label(r["level"]), "oui" if r["active"] else "non")
    console.print(table)


@user_app.command("disable")
@handle_errors
def user_disable(username: str) -> None:
    """Désactive un compte et ferme ses sessions."""
    with open_db() as db:
        accounts.disable_user(db, current_actor(db), username)
    console.print(f"Compte désactivé : {username}")


# --- Habilitations (actes sensibles, liées à la certification) ---------------


def _hab_dict(db, h) -> dict[str, Any]:
    user = db.get(User, h.user_id)
    if h.revoked_at is not None:
        etat = "révoquée"
    elif h.expires_at is not None and h.expires_at <= clock.now_iso():
        etat = "expirée"
    else:
        etat = "active"
    return {
        "username": user.username if user is not None else str(h.user_id),
        "domaine": h.domain, "certificat": h.certificate, "accordee_le": h.granted_at,
        "expire_le": h.expires_at, "revoquee_le": h.revoked_at, "etat": etat,
    }


@habilitation_app.command("grant")
@handle_errors
def habilitation_grant(
    username: str,
    domaine: str,
    certificat: Annotated[str, typer.Option("--certificat", help="Référence de l'attestation (organisme, n°, date).")],
    jusqu_au: Annotated[str | None, typer.Option("--jusqu-au", help="Fin d'habilitation, AAAA-MM-JJ.")] = None,
) -> None:
    """Habilite une personne à un domaine d'actes sensibles (ex. « acquisition »)."""
    with open_db() as db:
        habilitations.grant(db, current_actor(db), username, domaine, certificat, parse_day(jusqu_au))
    console.print(f"{username} habilité pour « {domaine} »" + (f" jusqu'au {jusqu_au}" if jusqu_au else ""))


@habilitation_app.command("revoke")
@handle_errors
def habilitation_revoke(username: str, domaine: str) -> None:
    """Révoque l'habilitation d'une personne pour un domaine."""
    with open_db() as db:
        habilitations.revoke(db, current_actor(db), username, domaine)
    console.print(f"Habilitation « {domaine} » de {username} révoquée")


@habilitation_app.command("list")
@handle_errors
def habilitation_list(
    username: Annotated[str | None, typer.Argument(help="Filtrer sur une personne.")] = None,
    as_json: JsonOpt = False,
) -> None:
    """Liste les habilitations (toutes, ou celles d'une personne)."""
    with open_db() as db:
        data = [_hab_dict(db, h) for h in habilitations.list_habilitations(db, current_actor(db), username)]
    if as_json:
        return emit_json(data)
    table = Table("Utilisateur", "Domaine", "Attestation", "Échéance", "État")
    for h in data:
        table.add_row(h["username"], h["domaine"], escape(h["certificat"]), (h["expire_le"] or "-")[:10], h["etat"])
    console.print(table)
    console.print(f"{len(data)} habilitation(s)")


# --- Dossiers ----------------------------------------------------------------


@case_app.command("create")
@handle_errors
def case_create(
    number: str,
    titre: Annotated[str, typer.Option(help="Intitulé du dossier.")],
    service: Annotated[str, typer.Option(help="Service enquêteur.")] = "",
    reference: Annotated[str, typer.Option(help="Réquisition ou ordonnance.")] = "",
) -> None:
    """Crée un dossier d'enquête."""
    with open_db() as db:
        cases.create_case(db, current_actor(db), number, titre, service, reference)
    console.print(f"Dossier créé : {number}")


@case_app.command("list")
@handle_errors
def case_list(as_json: JsonOpt = False) -> None:
    """Liste les dossiers accessibles."""
    with open_db() as db:
        rows = [
            {"number": c.number, "title": c.title, "status": c.status, "created_at": c.created_at}
            for c in cases.list_cases(db, current_actor(db))
        ]
    if as_json:
        return emit_json(rows)
    table = Table("Dossier", "Intitulé", "Statut", "Créé le (UTC)")
    for r in rows:
        table.add_row(r["number"], r["title"], r["status"], r["created_at"][:19])
    console.print(table)


@case_app.command("show")
@handle_errors
def case_show(number: str, as_json: JsonOpt = False) -> None:
    """Affiche un dossier, ses affectations et ses demandes en attente."""
    with open_db() as db:
        view = cases.show_case(db, current_actor(db), number)
    c = view.case
    data = {
        "number": c.number,
        "title": c.title,
        "service": c.service,
        "legal_reference": c.legal_reference,
        "status": c.status,
        "created_at": c.created_at,
        "closed_at": c.closed_at,
        "evidence_count": view.evidence_count,
        "assignments": [
            {"username": u, "level": lvl, "expires_at": exp, "active": act} for u, lvl, exp, act in view.assignments
        ],
        "pending_approvals": [{"id": a.id, "action": a.action, "requested_at": a.requested_at} for a in view.pending_approvals],
    }
    if as_json:
        return emit_json(data)
    console.print(f"[bold]{c.number}[/bold] - {c.title}  ({c.status})")
    console.print(f"Service : {c.service or '-'}   Référence : {c.legal_reference or '-'}   Preuves : {view.evidence_count}")
    table = Table("Affecté", "Niveau", "Jusqu'au (UTC)", "Active")
    for a in data["assignments"]:
        table.add_row(a["username"], level_label(a["level"]), (a["expires_at"] or "-")[:10], "oui" if a["active"] else "non")
    console.print(table)
    for a in data["pending_approvals"]:
        console.print(f"Demande en attente n° {a['id']} : {a['action']} ({a['requested_at'][:19]} UTC)")


@case_app.command("assign")
@handle_errors
def case_assign(
    number: str,
    username: str,
    jusqu_au: Annotated[str | None, typer.Option("--jusqu-au", help="Fin d'habilitation, AAAA-MM-JJ.")] = None,
) -> None:
    """Affecte un utilisateur à un dossier."""
    with open_db() as db:
        cases.assign(db, current_actor(db), number, username, parse_day(jusqu_au))
    console.print(f"{username} affecté au dossier {number}" + (f" jusqu'au {jusqu_au}" if jusqu_au else ""))


@case_app.command("revoke")
@handle_errors
def case_revoke(number: str, username: str) -> None:
    """Retire l'affectation d'un utilisateur."""
    with open_db() as db:
        cases.revoke(db, current_actor(db), number, username)
    console.print(f"Affectation de {username} retirée du dossier {number}")


@case_app.command("close")
@handle_errors
def case_close(number: str) -> None:
    """Demande la clôture d'un dossier (seconde validation requise)."""
    with open_db() as db:
        approval = cases.request_close(db, current_actor(db), number)
    console.print(f"Demande de clôture n° {approval.id} enregistrée : une seconde personne doit l'approuver.")


@case_app.command("approve")
@handle_errors
def case_approve(approval_id: int) -> None:
    """Approuve une demande en attente (seconde validation : clôture, acquisition…)."""
    with open_db() as db:
        approval = cases.approve(db, current_actor(db), approval_id)
    console.print(f"Demande n° {approval.id} approuvée.")
    if approval.action == "case.close":
        console.print("Le dossier est clôturé.")
    elif approval.action == "acquisition":
        console.print(f"L'acquisition peut maintenant être lancée : argus-df acquisition run {approval.id}")


# --- Preuves -----------------------------------------------------------------


@evidence_app.command("add")
@handle_errors
def evidence_add(
    number: str,
    path: Path,
    scelle: Annotated[str, typer.Option(help="Numéro de scellé.")],
    description: Annotated[str, typer.Option(help="Description du support.")] = "",
    saisi_par: Annotated[str, typer.Option("--saisi-par", help="Auteur de la saisie.")] = "",
    saisi_le: Annotated[str, typer.Option("--saisi-le", help="Date de la saisie, AAAA-MM-JJ.")] = "",
) -> None:
    """Enregistre une image disque (RAW ou E01) et calcule ses empreintes."""
    if saisi_le:
        parse_day(saisi_le)
    with open_db() as db:
        ev = evidence.add_evidence(db, current_actor(db), number, path, scelle, description, saisi_par, saisi_le)
    console.print(f"Preuve {ev.label} enregistrée dans {number}")
    console.print(f"  Taille  : {ev.size} octets")
    console.print(f"  SHA-256 : {ev.sha256}")
    console.print(f"  SHA-512 : {ev.sha512}")
    if ev.ewf_md5 or ev.ewf_sha1:
        console.print(f"  Empreintes inscrites dans l'E01 : MD5 {ev.ewf_md5 or '-'}  SHA-1 {ev.ewf_sha1 or '-'}")


@evidence_app.command("list")
@handle_errors
def evidence_list(number: str, as_json: JsonOpt = False) -> None:
    """Liste les preuves d'un dossier."""
    with open_db() as db:
        items = evidence.list_evidence(db, current_actor(db), number)
    rows = [
        {
            "label": e.label,
            "seal_number": e.seal_number,
            "format": e.format,
            "size": e.size,
            "sha256": e.sha256,
            "sha512": e.sha512,
            "ewf_md5": e.ewf_md5,
            "ewf_sha1": e.ewf_sha1,
            "status": e.status,
            "path": e.path,
            "last_verified_at": e.last_verified_at,
        }
        for e in items
    ]
    if as_json:
        return emit_json(rows)
    table = Table("Preuve", "Scellé", "Format", "Taille (octets)", "SHA-256", "Statut")
    for r in rows:
        table.add_row(r["label"], r["seal_number"], r["format"], str(r["size"]), r["sha256"][:16] + "…", r["status"])
    console.print(table)


@evidence_app.command("verify")
@handle_errors
def evidence_verify(number: str, label: Annotated[str | None, typer.Argument()] = None, as_json: JsonOpt = False) -> None:
    """Recalcule les empreintes et les compare à celles de l'enregistrement."""
    with open_db() as db:
        results = evidence.verify_evidence(db, current_actor(db), number, label)
    if as_json:
        emit_json([r.__dict__ for r in results])
    else:
        for r in results:
            colour = "green" if r.ok else "red"
            console.print(f"[{colour}]{r.label} : {r.status}[/{colour}]")
            if not r.ok and r.actual_sha256:
                console.print(f"  attendu SHA-256 : {r.expected_sha256}")
                console.print(f"  obtenu  SHA-256 : {r.actual_sha256}")
            if r.source_discordante:
                console.print(
                    "  [yellow]Attention : acquisition d'origine NON CONFORME à la source (discordance). "
                    "L'image est intègre depuis son acquisition, mais ne reflète pas fidèlement la source.[/yellow]"
                )
    if not all(r.ok for r in results):
        raise typer.Exit(IntegrityFailure.exit_code)


# --- Analyse disque (phase 2) ---------------------------------------------------


def file_row(f, parts_by_id: dict | None = None) -> dict:
    return {
        "id": f.id,
        "partition": parts_by_id.get(f.partition_id) if parts_by_id else None,
        "chemin": f.path + (f":{f.stream}" if f.stream else ""),
        "inode": f.inode,
        "type": f.type_letters,
        "supprime": f.deleted,
        "realloue": f.realloc,
        "taille": f.size,
        "mode": f.mode,
        "modifie": clock.iso_ns(f.mtime_ns),
        "accede": clock.iso_ns(f.atime_ns),
        "change": clock.iso_ns(f.ctime_ns),
        "cree": clock.iso_ns(f.crtime_ns),
        "sha256": f.sha256,
        "type_reel": f.real_type,
        "extension_coherente": f.coherent,
        "verdict_type": f.type_reason,
        "exif": json.loads(f.exif) if f.exif else None,
        "erreur": f.error,
    }


@evidence_app.command("analyze")
@handle_errors
def evidence_analyze(number: str, label: str) -> None:
    """Revérifie l'empreinte de la preuve puis indexe partitions et fichiers."""
    with open_db() as db:
        result = analysis.analyze(db, current_actor(db), number, label)
        parts = analysis.partitions(db, current_actor(db), number, label)[1]
    console.print(f"[green]Analyse {result.id} terminée[/green] : empreinte revérifiée, {result.file_count} entrées.")
    console.print(f"  Table de partitions : {result.vs_type or 'aucune (volume seul)'} ; TSK {result.tsk_version}")
    for p in parts:
        if p.kind in ("allouee", "volume"):
            console.print(f"  Partition {p.addr} ({p.description}) : {p.fs_type or p.fs_error}")
    errors = json.loads(result.errors)
    if errors:
        console.print(f"[yellow]{len(errors)} erreur(s) de lecture, voir « evidence files --json »[/yellow]")


@evidence_app.command("partitions")
@handle_errors
def evidence_partitions(number: str, label: str, as_json: JsonOpt = False) -> None:
    """Table de partitions de la preuve (format de mmls)."""
    with open_db() as db:
        result, parts = analysis.partitions(db, current_actor(db), number, label)
    rows = [
        {
            "numero": p.addr, "emplacement": p.slot, "debut": p.start, "longueur": p.length,
            "description": p.description, "nature": p.kind, "systeme_de_fichiers": p.fs_type, "erreur": p.fs_error,
        }  # fmt: skip
        for p in parts
    ]
    if as_json:
        return emit_json({"table": result.vs_type, "partitions": rows})
    console.print(result.vs_type or "Aucune table de partitions (volume seul)")
    table = Table("N°", "Emplacement", "Début", "Longueur", "Description", "Système de fichiers")
    for r in rows:
        table.add_row(str(r["numero"]), r["emplacement"], str(r["debut"]), str(r["longueur"]), r["description"],
                      r["systeme_de_fichiers"] or r["erreur"] or "")  # fmt: skip
    console.print(table)


@evidence_app.command("files")
@handle_errors
def evidence_files(
    number: str,
    label: str,
    chemin: Annotated[str | None, typer.Option(help="Préfixe de chemin.")] = None,
    partition: Annotated[int | None, typer.Option(help="Numéro de partition (colonne N° de « partitions »).")] = None,
    supprimes: Annotated[bool, typer.Option("--supprimes", help="Fichiers supprimés seulement.")] = False,
    incoherents: Annotated[bool, typer.Option("--incoherents", help="Extensions incohérentes seulement.")] = False,
    type_reel: Annotated[str | None, typer.Option("--type", help="Type réel (jpeg, pdf, texte...).")] = None,
    as_json: JsonOpt = False,
) -> None:
    """Arborescence indexée : MACB, inode, état, type réel."""
    flt = analysis.FileFilter(chemin, partition, supprimes, incoherents, type_reel)
    with open_db() as db:
        actor = current_actor(db)
        items = analysis.files(db, actor, number, label, flt)
        parts = {p.id: p.addr for p in analysis.partitions(db, actor, number, label)[1]} if items else {}
    rows = [file_row(f, parts) for f in items]
    if as_json:
        return emit_json(rows)
    table = Table("Id", "P.", "Type", "Chemin", "Inode", "Taille", "Modifié (UTC)", "Type réel")
    for r in rows:
        name = r["chemin"] + (" [red](supprimé)[/red]" if r["supprime"] else "")
        real = (r["type_reel"] or "") + (" [red]≠ extension[/red]" if r["extension_coherente"] is False else "")
        table.add_row(str(r["id"]), str(r["partition"]), r["type"], name, r["inode"], str(r["taille"]),
                      (r["modifie"] or "")[:19], real)  # fmt: skip
    console.print(table)
    console.print(f"{len(rows)} entrée(s)")


@evidence_app.command("file")
@handle_errors
def evidence_file(number: str, label: str, file_id: int, as_json: JsonOpt = False) -> None:
    """Détail d'une entrée : horodatages MACB, empreinte, type réel, EXIF."""
    with open_db() as db:
        f, part = analysis.file_detail(db, current_actor(db), number, label, file_id)
    row = file_row(f) | {"partition": part.addr, "systeme_de_fichiers": part.fs_type}
    if as_json:
        return emit_json(row)
    for key, value in row.items():
        if value is not None:
            console.print(f"  {key:<20} {value}")


@evidence_app.command("extract")
@handle_errors
def evidence_extract(
    number: str,
    label: str,
    file_id: int,
    vers: Annotated[Path, typer.Option(help="Dossier de destination.")],
) -> None:
    """Extrait un fichier avec sa fiche de provenance (image, partition, offset, inode, empreinte)."""
    with open_db() as db:
        result = analysis.extract(db, current_actor(db), number, label, file_id, vers)
    console.print(f"Extrait : {result.path}")
    console.print(f"  SHA-256 : {result.sha256}")
    console.print(f"  Provenance : {result.provenance_path}")
    if result.concordant is False:
        console.print("[red]Le contenu extrait diffère de l'index : l'image a changé depuis l'analyse.[/red]")
        raise typer.Exit(IntegrityFailure.exit_code)
    if result.concordant is None:
        console.print("[yellow]Fichier supprimé : intégrité du contenu non établie (voir la fiche).[/yellow]")


@evidence_app.command("search")
@handle_errors
def evidence_search(
    number: str,
    label: str,
    mot_cle: Annotated[str | None, typer.Option("--mot-cle", help="Mot-clé (noms et contenus).")] = None,
    empreintes: Annotated[Path | None, typer.Option(help="Fichier de SHA-256 connus, un par ligne.")] = None,
    as_json: JsonOpt = False,
) -> None:
    """Recherche par mot-clé ou par liste d'empreintes connues."""
    hashes = analysis.load_hash_list(empreintes) if empreintes else None
    with open_db() as db:
        hits = analysis.search(db, current_actor(db), number, label, mot_cle, hashes)
    rows = [file_row(h.file) | {"motif": h.reason} for h in hits]
    if as_json:
        return emit_json(rows)
    table = Table("Id", "Chemin", "Motif", "SHA-256")
    for r in rows:
        table.add_row(str(r["id"]), r["chemin"], r["motif"], (r["sha256"] or "")[:16])
    console.print(table)
    console.print(f"{len(rows)} résultat(s)")


@evidence_app.command("export")
@handle_errors
def evidence_export(number: str, label: str, vers: Annotated[Path, typer.Option(help="Fichier JSON à créer.")]) -> None:
    """Exporte la dernière analyse en JSON (reproductible hors bloc « execution »)."""
    with open_db() as db:
        dest = analysis.export(db, current_actor(db), number, label, vers)
    console.print(f"Export écrit : {dest}")


# --- Récupération (phase 3) -------------------------------------------------------

STATE_STYLE = {"intact": "green", "recupere": "green", "partiel": "yellow", "altere": "red",
               "fragment": "red", "metadonnees_seules": "red"}  # fmt: skip


def _styled(state: str) -> str:
    return f"[{STATE_STYLE.get(state, 'white')}]{recovery_service.STATE_LABELS.get(state, state)}[/]"


@evidence_app.command("recover")
@handle_errors
def evidence_recover(number: str, label: str) -> None:
    """Revérifie l'image, classe les fichiers supprimés, carve l'espace libre, lit la corbeille."""
    with open_db() as db:
        run = recovery_service.recover(db, current_actor(db), number, label)
    console.print(f"[green]Récupération {run.id} terminée[/green] : empreinte revérifiée.")
    for addr, s in json.loads(run.summary).items():
        if "erreur" in s:
            console.print(f"  Partition {addr} ({s['systeme_de_fichiers']}) : [red]{s['erreur']}[/red]")
            continue
        deleted = ", ".join(f"{n} {recovery_service.STATE_LABELS[k]}" for k, n in s["supprimes"].items()) or "aucun"
        carved = ", ".join(f"{n} {k}" for k, n in s["carving"].items()) or "rien"
        console.print(f"  Partition {addr} ({s['systeme_de_fichiers']}) : {s['octets_non_alloues']} octets libres")
        console.print(f"    Supprimés : {deleted}")
        console.print(f"    Carving : {carved} ; corbeille : {s['corbeille']} élément(s)")
    errors = json.loads(run.errors)
    if errors:
        console.print(f"[yellow]{len(errors)} erreur(s) :[/yellow] " + " ; ".join(errors[:5]))


def deleted_row(v) -> dict:
    s, f = v.state, v.file
    return {
        "id": f.id, "partition": v.partition.addr, "chemin": f.path + (f":{f.stream}" if f.stream else ""),
        "inode": f.inode, "taille": f.size, "etat": s.state, "confiance": s.confidence, "methode": s.method,
        "motif": s.reason, "blocs_decrits": s.blocks_described, "blocs_realloues": s.blocks_reallocated,
        "resident": s.resident, "sha256": s.sha256, "type_reel": s.real_type, "controle": s.check_status,
    }  # fmt: skip


@evidence_app.command("deleted")
@handle_errors
def evidence_deleted(
    number: str,
    label: str,
    etat: Annotated[str | None, typer.Option(help="intact, partiel ou metadonnees_seules.")] = None,
    as_json: JsonOpt = False,
) -> None:
    """Fichiers supprimés dont les métadonnées subsistent, avec leur état et sa justification."""
    with open_db() as db:
        rows = [deleted_row(v) for v in recovery_service.deleted(db, current_actor(db), number, label, etat)]
    if as_json:
        return emit_json(rows)
    table = Table("Id", "P.", "Chemin", "Taille", "État", "Confiance", "Motif")
    for r in rows:
        table.add_row(str(r["id"]), str(r["partition"]), r["chemin"], str(r["taille"]), _styled(r["etat"]),
                      r["confiance"] or "", r["motif"])  # fmt: skip
    console.print(table)
    console.print(f"{len(rows)} fichier(s) supprimé(s). Extraction : « evidence extract » avec l'id.")


def carved_row(v) -> dict:
    c = v.item
    return {
        "id": c.id, "partition": v.partition.addr, "offset_image": c.image_offset, "taille": c.length,
        "type": c.kind, "etat": c.state, "confiance": c.confidence, "methode": c.method, "controle": c.check_status,
        "detail": c.detail, "sha256": c.sha256, "blocs": json.loads(c.block_runs),
        "fichier_supprime": (v.matches.path if v.matches else None),
    }  # fmt: skip


@evidence_app.command("carved")
@handle_errors
def evidence_carved(
    number: str,
    label: str,
    etat: Annotated[str | None, typer.Option(help="recupere, altere ou fragment.")] = None,
    as_json: JsonOpt = False,
) -> None:
    """Objets trouvés par carving dans l'espace non alloué, avec méthode et confiance."""
    with open_db() as db:
        rows = [carved_row(v) for v in recovery_service.carved(db, current_actor(db), number, label, etat)]
    if as_json:
        return emit_json(rows)
    table = Table("Id", "P.", "Offset", "Taille", "Type", "État", "Confiance", "Supprimé correspondant", "Contrôle")
    for r in rows:
        table.add_row(str(r["id"]), str(r["partition"]), str(r["offset_image"]), str(r["taille"]), r["type"],
                      _styled(r["etat"]), r["confiance"], r["fichier_supprime"] or "", r["detail"])  # fmt: skip
    console.print(table)
    console.print(f"{len(rows)} objet(s). Seuls les objets « récupéré » sont des fichiers complets et contrôlés.")


@evidence_app.command("extract-carved")
@handle_errors
def evidence_extract_carved(
    number: str,
    label: str,
    carved_id: int,
    vers: Annotated[Path, typer.Option(help="Dossier de destination.")],
) -> None:
    """Extrait un objet carvé avec sa fiche de provenance (méthode, confiance, blocs)."""
    with open_db() as db:
        result = recovery_service.extract_carved(db, current_actor(db), number, label, carved_id, vers)
    console.print(f"Extrait : {result.path}")
    console.print(f"  SHA-256 : {result.sha256}")
    console.print(f"  Provenance : {result.provenance_path}")
    if result.state != "recupere":
        console.print(f"[red]{recovery_service.CARVED_WARNING[result.state]}[/red]")


@evidence_app.command("recycle-bin")
@handle_errors
def evidence_recycle_bin(number: str, label: str, as_json: JsonOpt = False) -> None:
    """Corbeille Windows : chemin d'origine et date de suppression de chaque élément ($I / $R)."""
    with open_db() as db:
        views = recovery_service.recycle_bin(db, current_actor(db), number, label)
    rows = [
        {
            "fiche_id": v.info.id, "fiche": v.info.path, "contenu_id": v.content.id if v.content else None,
            "contenu": v.content.path if v.content else None, "version": v.entry.version,
            "chemin_origine": v.entry.original_path, "taille": v.entry.size,
            "supprime_le": clock.iso_ns(v.entry.deleted_at_ns), "sha256_contenu": v.content.sha256 if v.content else None,
        }  # fmt: skip
        for v in views
    ]
    if as_json:
        return emit_json(rows)
    table = Table("Supprimé le (UTC)", "Chemin d'origine", "Taille", "Contenu ($R)")
    for r in rows:
        table.add_row(r["supprime_le"][:19], r["chemin_origine"], str(r["taille"]),
                      f"id {r['contenu_id']}" if r["contenu_id"] else "[red]absent[/red]")  # fmt: skip
    console.print(table)
    console.print(f"{len(rows)} élément(s) dans la corbeille")


# --- Artefacts Windows (phase 6) ---------------------------------------------

FAMILLE_LABELS = {
    "systeme": "Système", "usb": "Clé USB", "execution": "Exécution", "compte": "Compte",
    "navigation": "Navigation", "telechargement": "Téléchargement",
}  # fmt: skip


def artefact_row(r) -> dict:
    return {
        "famille": r.family, "sujet": r.subject, "libelle": r.label, "valeur": r.value,
        "horodatage_utc": clock.iso_ns(r.ts_ns) if r.ts_ns is not None else None,
        "nature": r.ts_kind, "confiance": r.confidence, "detail": json.loads(r.detail),
    }  # fmt: skip


@artefacts_app.command("extract")
@handle_errors
def artefacts_extract(number: str, label: str) -> None:
    """Revérifie l'image, puis extrait les artefacts du registre et des navigateurs."""
    with open_db() as db:
        run = artefacts_service.extract(db, current_actor(db), number, label)
    counts = json.loads(run.summary)
    total = sum(counts.values())
    console.print(f"[green]Extraction {run.id} terminée[/green] : empreinte revérifiée, {total} artefact(s).")
    for fam in ("systeme", "usb", "execution", "compte", "navigation", "telechargement"):
        if counts.get(fam):
            console.print(f"  {FAMILLE_LABELS[fam]} : {counts[fam]}")
    errors = json.loads(run.errors)
    if errors:
        console.print(f"[yellow]{len(errors)} source(s) illisible(s) :[/yellow] " + " ; ".join(errors[:5]))


def _artefacts_table(rows: list[dict], run_id: int, titre: str) -> None:
    table = Table("Famille", "Sujet", "Libellé", "Valeur", "Horodatage (UTC)", "Conf.")
    for r in rows:
        table.add_row(
            FAMILLE_LABELS.get(r["famille"], r["famille"]), escape(r["sujet"]), escape(r["libelle"]),
            escape(r["valeur"]), (r["horodatage_utc"] or "")[:19], r["confiance"] or "",
        )  # fmt: skip
    console.print(table)
    console.print(f"{len(rows)} {titre} — extraction {run_id}")


@artefacts_app.command("registre")
@handle_errors
def artefacts_registre(
    number: str,
    label: str,
    famille: Annotated[str | None, typer.Option(help="systeme, usb, execution ou compte.")] = None,
    as_json: JsonOpt = False,
) -> None:
    """Artefacts du registre Windows : système, clés USB, programmes exécutés, comptes."""
    with open_db() as db:
        run, records = artefacts_service.registre_records(db, current_actor(db), number, label, famille)
    rows = [artefact_row(r) for r in records]
    if as_json:
        return emit_json(rows)
    _artefacts_table(rows, run.id, "artefact(s) du registre")


@artefacts_app.command("navigateurs")
@handle_errors
def artefacts_navigateurs(
    number: str,
    label: str,
    type_: Annotated[str | None, typer.Option("--type", help="navigation ou telechargement.")] = None,
    as_json: JsonOpt = False,
) -> None:
    """Artefacts des navigateurs : historique de visites et téléchargements (Chrome/Edge, Firefox)."""
    with open_db() as db:
        run, records = artefacts_service.navigateur_records(db, current_actor(db), number, label, type_)
    rows = [artefact_row(r) for r in records]
    if as_json:
        return emit_json(rows)
    _artefacts_table(rows, run.id, "artefact(s) de navigation")


@artefacts_app.command("export")
@handle_errors
def artefacts_export(
    number: str,
    label: str,
    vers: Annotated[Path, typer.Option(help="Fichier JSON à créer.")],
) -> None:
    """Exporte tous les artefacts d'une preuve en JSON reproductible."""
    with open_db() as db:
        dest = artefacts_service.export(db, current_actor(db), number, label, vers)
    console.print(f"Artefacts exportés : {dest}")


# --- Acquisition d'un support (phase 7) --------------------------------------


@acquisition_app.command("request")
@handle_errors
def acquisition_request(
    number: str,
    source: str,
    format_: Annotated[str, typer.Option("--format", help="ewf (conteneur E01) ou raw (image brute).")] = "ewf",
    scelle: Annotated[str, typer.Option(help="Numéro de scellé de la future preuve.")] = "",
    description: Annotated[str, typer.Option(help="Description du support.")] = "",
    saisi_par: Annotated[str, typer.Option("--saisi-par", help="Auteur de la saisie.")] = "",
    saisi_le: Annotated[str, typer.Option("--saisi-le", help="Date de la saisie, AAAA-MM-JJ.")] = "",
    bloqueur: Annotated[str, typer.Option(help="Bloqueur d'écriture employé (ou « aucun »).")] = "",
) -> None:
    """Demande l'acquisition d'un support (L3, mandat requis) ; une autre personne doit approuver."""
    if saisi_le:
        parse_day(saisi_le)
    with open_db() as db:
        approval = acquisition_service.request(
            db, current_actor(db), number, source, format_, scelle,
            description=description, seized_by=saisi_par, seized_at=saisi_le, write_blocker=bloqueur,
        )
    console.print(f"Demande d'acquisition n° {approval.id} enregistrée : une seconde personne (L3) doit l'approuver.")
    console.print(f"  Approbation : argus-df case approve {approval.id}")


@acquisition_app.command("run")
@handle_errors
def acquisition_run(
    approval_id: int,
    vers: Annotated[Path | None, typer.Option(help="Dossier où écrire l'image (défaut : sous l'espace ARGUS).")] = None,
) -> None:
    """Exécute une acquisition approuvée : produit l'image, la vérifie, l'inscrit comme preuve."""
    dest = vers or (paths().home / "acquisitions")
    with open_db() as db:
        acq = acquisition_service.run(db, current_actor(db), approval_id, dest)
    conforme = acq.verify_status == "ok"
    if conforme:
        console.print(f"[green]Acquisition n° {acq.id} terminée[/green] ({acq.fmt}) — preuve inscrite dans le dossier.")
    else:
        console.print(
            f"[red]Acquisition n° {acq.id} NON CONFORME[/red] ({acq.fmt}) : la source et l'image ne concordent "
            "pas. La preuve est inscrite et le journal en garde la trace."
        )
    console.print(f"  Source        : {escape(acq.source)}")
    console.print(f"  Image         : {escape(acq.out_path or '-')}")
    console.print(f"  Outil         : {escape((acq.tool + ' ' + acq.tool_version).strip())}")
    console.print(f"  SHA-256 image : {acq.sha256}")
    if acq.verify_status == "ok":
        console.print("  Vérification  : [green]la source et l'image concordent[/green]")
    else:
        console.print("  Vérification  : [red]DISCORDANCE entre la source et l'image[/red]")
    if acq.write_blocker:
        console.print(f"  Bloqueur déclaré : {escape(acq.write_blocker)}")
    if acq.device_model or acq.device_serial:
        console.print(f"  Support       : {escape(acq.device_model or '?')} / n° {escape(acq.device_serial or '?')}")
    elif acq.source_kind == "bloc":
        console.print(
            "  Support       : [yellow]modèle, n° de série et état SMART non relevés[/yellow] "
            "(hdparm/smartctl indisponibles ou accès en lecture seule)."
        )
    for avert in json.loads(getattr(acq, "errors", "") or "[]"):
        console.print(f"  [yellow]Droits : {escape(avert)}[/yellow]")
    if not conforme:
        raise typer.Exit(IntegrityFailure.exit_code)


def _acq_dict(a, preuve: str | None = None) -> dict[str, Any]:
    return {
        "id": a.id, "format": a.fmt, "statut": a.status, "verification": a.verify_status,
        "source": a.source, "source_type": a.source_kind, "image": a.out_path,
        "outil": (a.tool + " " + a.tool_version).strip(), "sha256": a.sha256,
        "md5_source": a.source_md5, "sha1_source": a.source_sha1, "sha256_source": a.source_sha256,
        # Empreintes inscrites DANS le conteneur par ewfacquire : propres à l'E01, nulles pour un RAW.
        "empreintes_e01_inscrites": ({"md5": a.acquired_md5, "sha1": a.acquired_sha1} if a.fmt == "ewf" else None),
        "bloqueur": a.write_blocker,
        "support": {"modele": a.device_model, "serie": a.device_serial, "taille": a.device_size},
        "evidence_id": a.evidence_id, "preuve": preuve, "cree_le": a.started_at, "termine_le": a.finished_at,
    }


@acquisition_app.command("list")
@handle_errors
def acquisition_list(number: str, as_json: JsonOpt = False) -> None:
    """Liste les acquisitions d'un dossier."""
    with open_db() as db:
        acq_actor = current_actor(db)
        data = [
            _acq_dict(a, acquisition_service.evidence_label(db, a))
            for a in acquisition_service.list_acquisitions(db, acq_actor, number)
        ]
    if as_json:
        return emit_json(data)
    table = Table("N°", "Format", "Statut", "Vérif.", "Source", "Image", "Preuve", "Outil")
    for a in data:
        table.add_row(
            str(a["id"]), a["format"], a["statut"], a["verification"] or "-",
            escape(a["source"]), escape(Path(a["image"]).name if a["image"] else "-"),
            a["preuve"] or "-", escape(a["outil"] or "-"),
        )  # fmt: skip
    console.print(table)
    console.print(f"{len(data)} acquisition(s) — dossier {number}")


@acquisition_app.command("show")
@handle_errors
def acquisition_show(number: str, as_json: JsonOpt = False) -> None:
    """Détaille les acquisitions d'un dossier (source, image, empreintes, état du support)."""
    with open_db() as db:
        acq_actor = current_actor(db)
        data = [
            _acq_dict(a, acquisition_service.evidence_label(db, a))
            for a in acquisition_service.list_acquisitions(db, acq_actor, number)
        ]
    if as_json:
        return emit_json(data)
    for a in data:
        verdict = "concordance" if a["verification"] == "ok" else (a["verification"] or "-")
        console.print(f"[bold]Acquisition n° {a['id']}[/bold] — {a['format']} — {a['statut']} — vérif. {verdict}")
        console.print(f"  Source  : {escape(a['source'])} ({a['source_type']})")
        console.print(f"  Image   : {escape(a['image'] or '-')}")
        console.print(f"  Preuve  : {a['preuve'] or '-'}")
        console.print(f"  Outil   : {escape(a['outil'] or '-')}")
        console.print(f"  SHA-256 : {a['sha256'] or '-'}")
        if a["bloqueur"]:
            console.print(f"  Bloqueur déclaré : {escape(a['bloqueur'])}")
        s = a["support"]
        if s["modele"] or s["serie"]:
            console.print(f"  Support : {escape(s['modele'] or '?')} / n° {escape(s['serie'] or '?')}")
        elif a["source_type"] == "bloc":
            console.print("  Support : [yellow]modèle, n° de série et état SMART non relevés[/yellow] (droits insuffisants).")
    if not data:
        console.print(f"Aucune acquisition dans le dossier {number}.")


# --- Chronologie (phase 4) ---------------------------------------------------

TzOpt = Annotated[str | None, typer.Option("--tz", help="Fuseau d'affichage (IANA), par défaut celui de la construction.")]
SinceOpt = Annotated[str | None, typer.Option("--depuis", help="Début : AAAA-MM-JJ ou AAAA-MM-JJTHH:MM[:SS], dans le fuseau d'affichage.")]
UntilOpt = Annotated[str | None, typer.Option("--jusqua", help="Fin incluse, même format ; une date seule couvre toute la journée.")]
TypeOpt = Annotated[list[str] | None, typer.Option("--type", help="m, a, c, b ou suppression ; répétable.")]
PathOpt = Annotated[str | None, typer.Option("--chemin", help="Chemin : texte contenu, ou motif avec * et ?.")]
EvidenceOpt = Annotated[str | None, typer.Option("--preuve", help="Une seule preuve (E-01...).")]
SourceOpt = Annotated[list[str] | None, typer.Option("--source", help="SI, FN, FS, CORBEILLE, REGISTRE ou NAVIGATEUR ; répétable.")]
DeletedOpt = Annotated[bool, typer.Option("--supprimes", help="Seulement les entrées supprimées.")]


def _filter(depuis, jusqua, types, chemin, preuve, sources, supprimes) -> timeline_service.EventFilter:
    return timeline_service.EventFilter(
        since=depuis, until=jusqua, types=tuple(types or ()), path=chemin, evidence=preuve,
        sources=tuple(s.upper() for s in sources or ()), deleted_only=supprimes,
    )  # fmt: skip


@timeline_app.command("build")
@handle_errors
def timeline_build(
    number: str,
    tz: Annotated[str, typer.Option("--tz", help="Fuseau d'affichage déclaré (IANA), ex. Africa/Dakar.")] = "UTC",
    source_tz: Annotated[
        str | None, typer.Option("--fuseau-source", help="Fuseau de l'appareil pour les heures FAT et exFAT (défaut : --tz).")
    ] = None,
) -> None:
    """Construit la chronologie du dossier à partir de la dernière analyse de chaque preuve."""
    with open_db() as db:
        run = timeline_service.build(db, current_actor(db), number, tz, source_tz)
    summary = json.loads(run.summary)
    console.print(f"[green]Chronologie {run.id} construite[/green] : {summary['evenements']} événement(s), stockés en UTC.")
    console.print(f"  Fuseau d'affichage : {run.display_tz}")
    for src in json.loads(run.sources):
        line = f"  {src['preuve']} : analyse {src['analyse']}, image {src['sha256_image'][:16]}…"
        if src["heure_locale"]:
            line += f" ; heure locale FAT/exFAT ({', '.join(src['heure_locale'])}) lue dans le fuseau {run.source_tz}"
        if src["recuperation"] is None:
            line += " ; corbeille non lue (« argus-df evidence recover » l'ajoute)"
        console.print(line)
    for label in summary["preuves_non_analysees"]:
        console.print(f"  [yellow]{label} : non analysée, absente de la chronologie[/yellow]")
    if summary["premier"]:
        console.print(f"  Du {summary['premier']} au {summary['dernier']} (UTC)")


def timeline_row(e, zone) -> dict:
    return {
        "id": e.id, "date": tl.format_local(e.ts_ns, zone), "date_utc": tl.format_utc(e.ts_ns), "macb": e.macb,
        "source": e.source, "preuve": e.evidence_label, "partition": e.partition_addr, "inode": e.inode,
        "chemin": "/" + e.path, "supprime": e.deleted, "taille": e.size, "fichier_id": e.file_id,
        "heure_locale_convertie": e.local_time, "description": e.description,
    }  # fmt: skip


@timeline_app.command("show")
@handle_errors
def timeline_show(
    number: str,
    depuis: SinceOpt = None,
    jusqua: UntilOpt = None,
    types: TypeOpt = None,
    chemin: PathOpt = None,
    preuve: EvidenceOpt = None,
    sources: SourceOpt = None,
    supprimes: DeletedOpt = False,
    tz: TzOpt = None,
    limite: Annotated[int, typer.Option(help="Nombre maximal de lignes affichées (0 : toutes).")] = 200,
    as_json: JsonOpt = False,
) -> None:
    """Affiche les événements de la dernière chronologie, filtrés, dans le fuseau d'affichage."""
    flt = _filter(depuis, jusqua, types, chemin, preuve, sources, supprimes)
    with open_db() as db:
        view = timeline_service.events(db, current_actor(db), number, flt, tz, limite or None)
    rows = [timeline_row(e, view.zone) for e in view.events]
    if as_json:
        return emit_json(rows)
    table = Table(f"Date ({view.zone.key})", "macb", "Source", "Preuve", "Chemin", "Taille")
    for r in rows:
        path = r["chemin"] + (" [red](supprimé)[/red]" if r["supprime"] else "")
        table.add_row(r["date"], r["macb"], r["source"], r["preuve"], path, str(r["taille"]))
    console.print(table)
    shown = f"{len(rows)} sur {view.total}" if len(rows) < view.total else str(view.total)
    console.print(f"{shown} événement(s) — chronologie {view.timeline.id}")


@timeline_app.command("export")
@handle_errors
def timeline_export(
    number: str,
    vers: Annotated[Path, typer.Option(help="Fichier CSV à créer.")],
    depuis: SinceOpt = None,
    jusqua: UntilOpt = None,
    types: TypeOpt = None,
    chemin: PathOpt = None,
    preuve: EvidenceOpt = None,
    sources: SourceOpt = None,
    supprimes: DeletedOpt = False,
    tz: TzOpt = None,
) -> None:
    """Exporte les événements filtrés en CSV, avec leur fiche de provenance."""
    flt = _filter(depuis, jusqua, types, chemin, preuve, sources, supprimes)
    with open_db() as db:
        result = timeline_service.export_csv(db, current_actor(db), number, vers, flt, tz)
    console.print(f"{result.count} événement(s) exportés : {result.path}")
    console.print(f"  SHA-256 : {result.sha256}")
    console.print(f"  Provenance : {result.provenance_path}")


# --- Rapports (phase 5) --------------------------------------------------------


@report_app.command("generate")
@handle_errors
def report_generate(
    number: str,
    vers: Annotated[Path, typer.Option(help="Répertoire où écrire le rapport.")] = Path("."),
    fmt: Annotated[str, typer.Option("--format", help="Format du rapport (pdf, accompagné de ses données JSON).")] = "pdf",
) -> None:
    """Établit le rapport du dossier, le signe avec la clé de l'installation (L3) et l'inscrit au journal."""
    if fmt.lower() != "pdf":
        raise ValidationError("Seul le format pdf est disponible (les données sont jointes en JSON).")
    passphrase = secret("Phrase de passe de la clé de signature")
    with open_db() as db:
        result = report_service.generate(db, current_actor(db), paths(), number, vers, passphrase)
    r = result.report
    console.print(f"[green]Rapport {r.label} établi et signé.[/green]")
    console.print(f"  PDF : {result.pdf_path}")
    console.print(f"  Données : {result.json_path}")
    console.print(f"  Signature : {result.signature_path}")
    console.print(f"  SHA-256 du PDF : {r.pdf_sha256} (inscrit au journal)")


@report_app.command("list")
@handle_errors
def report_list(number: str, as_json: JsonOpt = False) -> None:
    """Rapports signés du dossier."""
    with open_db() as db:
        rows = [
            {"id": v.report.id, "numero": v.report.label, "etabli_le": v.report.created_at, "par": v.signed_by,
             "sha256_pdf": v.report.pdf_sha256, "fichier": v.report.path}  # fmt: skip
            for v in report_service.report_views(db, current_actor(db), number)
        ]
    if as_json:
        return emit_json(rows)
    table = Table("Rapport", "Établi le (UTC)", "Par", "SHA-256 du PDF")
    for r in rows:
        table.add_row(r["numero"], r["etabli_le"][:19], r["par"], r["sha256_pdf"])
    console.print(table)


@report_app.command("verify")
@handle_errors
def report_verify(fichier: Path, as_json: JsonOpt = False) -> None:
    """Vérifie un rapport : empreintes, signature, inscription dans la base et au journal."""
    with open_db() as db:
        v = report_service.verify(db, current_actor(db), paths(), fichier)
    if as_json:
        emit_json({"ok": v.ok, "rapport": v.manifest.get("numero") if v.manifest else None,
                   "controles": v.checks, "problemes": v.problems})  # fmt: skip
    else:
        for check in v.checks:
            console.print(f"  [green]conforme[/green] : {check}")
        for problem in v.problems:
            console.print(f"  [red]ÉCHEC : {problem}[/red]")
        console.print("[green]Rapport authentique et intact.[/green]" if v.ok else "[red]RAPPORT NON CONFORME.[/red]")
    if not v.ok:
        raise typer.Exit(IntegrityFailure.exit_code)


# --- Journal -----------------------------------------------------------------


@audit_app.command("verify")
@handle_errors
def audit_verify(
    sceau: Annotated[list[Path] | None, typer.Option("--sceau", help="Sceau exporté à confronter.")] = None,
    as_json: JsonOpt = False,
) -> None:
    """Vérifie la chaîne du journal et les sceaux."""
    with open_db() as db:
        report = audit_service.verify(db, current_actor(db), paths(), sceau or [])
    if as_json:
        emit_json(report.__dict__ | {"ok": report.ok})
    elif report.ok:
        console.print(f"[green]Journal intègre[/green] : {report.entries} entrées, {report.seals_checked} sceau(x) vérifié(s).")
        if report.seals_checked == 0:
            console.print(
                "[yellow]Aucun sceau :[/yellow] sans sceau conservé hors du poste, une troncature de la "
                "fin du journal passerait inaperçue. Scellez régulièrement : argus-df audit seal --export <fichier>."
            )
    else:
        console.print(f"[red]Journal altéré[/red] : {len(report.problems)} problème(s)")
        for p in report.problems:
            console.print(f"  - {p}")
    if not report.ok:
        raise typer.Exit(IntegrityFailure.exit_code)


@audit_app.command("seal")
@handle_errors
def audit_seal(
    export: Annotated[Path | None, typer.Option("--export", help="Copie du sceau, à conserver hors du poste.")] = None,
) -> None:
    """Signe la tête du journal avec la clé de l'installation."""
    passphrase = secret("Phrase de passe de la clé de signature")
    with open_db() as db:
        data = audit_service.seal(db, current_actor(db), paths(), passphrase, export)
    console.print(f"Journal scellé à l'entrée {data['seq']} : {data['head_hash']}")
    if export:
        console.print(f"Sceau exporté : {export}")


def _audit_table(rows: list[dict[str, Any]]) -> Table:
    # L'horodatage ne se tronque jamais (no_wrap) : sur un terminal étroit (80 colonnes), c'est la
    # colonne « Détail » qui se replie, pour que la date et l'heure restent toujours lisibles.
    table = Table(
        "N°",
        Column("Horodatage (UTC)", width=19, no_wrap=True),
        "Acteur", "Dossier", "Action", "Résultat",
        Column("Détail", overflow="fold"),
    )  # fmt: skip
    for r in rows:
        table.add_row(
            str(r["seq"]), r["ts"][:19], r["actor"], r["case"] or "-", r["action"], r["outcome"], r["detail"]
        )
    return table


@audit_app.command("log")
@handle_errors
def audit_log(
    dossier: Annotated[str | None, typer.Option(help="Limiter à un dossier.")] = None,
    limite: Annotated[int, typer.Option(min=1, max=10000)] = 50,
    as_json: JsonOpt = False,
) -> None:
    """Affiche les dernières entrées du journal."""
    with open_db() as db:
        entries = audit_service.log(db, current_actor(db), dossier, limite)
    rows = [
        {
            "seq": e.seq,
            "ts": e.ts,
            "actor": e.actor,
            "case": e.case_number,
            "evidence": e.evidence_label,
            "action": e.action,
            "outcome": e.outcome,
            "detail": e.detail,
            "entry_hash": e.entry_hash,
        }
        for e in entries
    ]
    if as_json:
        return emit_json(rows)
    console.print(_audit_table(rows))


# --- Formation : mode exercice (EF-71, EF-75) ---------------------------------


@exercise_app.command("ouvrir")
@handle_errors
def exercise_open(
    paquet: Annotated[Path, typer.Argument(help="Dossier du paquet d'exercice.")],
    modele: Annotated[Path | None, typer.Option(help="Écrire ici le modèle du fichier de réponses.")] = None,
) -> None:
    """Contrôle le paquet (empreintes de chaque fichier) et présente l'exercice."""
    with open_db() as db:
        p = exercise_service.open_exercise(db, current_actor(db), paquet)
    s, d = p.scenario, p.scenario["dossier"]
    console.print(f"[bold]Exercice {s['niveau']} : {s['titre']}[/bold]  ({s['id']})")
    console.print(f"Dossier {d['numero']} · {d['intitule']} · scellé {d['scelle']}")
    console.print(f"Blocs évalués : {', '.join(s['blocs'])} · durée conseillée : {s.get('duree_conseillee_h', '?')} h")
    console.print(f"Énoncé : {p.enonce}")
    for image in p.images:
        console.print(f"Image remise : {image}")
    console.print(f"Paquet intact (SHA-256 du manifeste {p.sha256}).")
    if modele is not None:
        from argus.formation import paquet as paquet_mod

        modele.write_text(json.dumps(paquet_mod.modele_reponses(s), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        console.print(f"Modèle de réponses écrit : {modele}")


@exercise_app.command("soumettre")
@handle_errors
def exercise_submit(
    paquet: Annotated[Path, typer.Argument(help="Dossier du paquet d'exercice.")],
    reponses: Annotated[Path, typer.Argument(help="Fichier de réponses (JSON).")],
) -> None:
    """Dépose les réponses : une copie est gardée et son empreinte inscrite au journal."""
    with open_db() as db:
        sub = exercise_service.submit(db, current_actor(db), paths(), paquet, reponses)
    console.print(f"[green]Soumission {sub.number} de l'exercice {sub.scenario} scellée.[/green]")
    console.print(f"SHA-256 : {sub.sha256}")
    if sub.unanswered:
        console.print(f"[yellow]Sans réponse : {', '.join(sub.unanswered)}[/yellow]")


@exercise_app.command("corriger")
@handle_errors
def exercise_grade(
    paquet: Annotated[Path, typer.Argument(help="Dossier du paquet d'exercice.")],
    soumission: Annotated[int | None, typer.Option(help="Numéro de la soumission (par défaut la dernière).")] = None,
    notes: Annotated[Path | None, typer.Option(help="Notes du correcteur, JSON {question: points}.")] = None,
    vers: Annotated[Path | None, typer.Option(help="Écrire le document de correction (JSON) dans ce fichier.")] = None,
    as_json: JsonOpt = False,
) -> None:
    """Corrige une soumission avec la clé du formateur : résultat par bloc, écarts expliqués."""
    human = read_notes(notes)
    key = secret("Clé de correction")
    with open_db() as db:
        c = exercise_service.grade(db, current_actor(db), paths(), paquet, key, soumission, human)
    if vers is not None:
        with open(vers, "w", encoding="utf-8", newline="\n") as f:
            f.write(c.to_json())
    if as_json:
        return emit_json(c.document)
    doc = c.document
    console.print(f"[bold]{doc['titre']}[/bold] : soumission {c.submission.number} (SHA-256 {c.submission.sha256[:16]}…)")
    show_correction(doc)


def read_notes(notes: Path | None) -> dict | None:
    if notes is None:
        return None
    try:
        return json.loads(notes.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValidationError(f"Notes du correcteur illisibles : {exc}") from None


def show_correction(doc: dict) -> None:
    table = Table("Bloc", "Obtenus", "Points", "Taux", "En attente", "Bloc validé")
    for bloc, b in doc["blocs"].items():
        ok = {True: "[green]oui[/green]", False: "[red]non[/red]", None: "[yellow]selon le rapport[/yellow]"}[b["valide"]]
        table.add_row(bloc, f"{b['obtenus']:g}", f"{b['points']:g}", f"{b['taux']:.0%}", f"{b['en_attente']:g}", ok)
    console.print(table)
    marks = {"juste": "[green]juste[/green]", "a_corriger": "[yellow]au correcteur[/yellow]"}
    for q in doc["questions"]:
        mark = marks.get(q["statut"], f"[red]{q['statut']}[/red]")
        obtenus = "-" if q["obtenus"] is None else f"{q['obtenus']:g}"
        console.print(f"  {q['question']} {q['bloc']} {mark} {obtenus}/{q['points']:g}  {propre(q['detail'])}")
    for e in doc["eliminatoires"]:
        console.print(f"[red]Éliminatoire : {propre(e)}[/red]")
    labels = {"reussite": "[green]RÉUSSITE[/green]", "echec": "[red]ÉCHEC[/red]",
              "echec_eliminatoire": "[red]ÉCHEC (faute éliminatoire)[/red]",
              "en_attente_correction_humaine": "[yellow]En attente de la correction humaine (rapport)[/yellow]"}  # fmt: skip
    console.print(f"Verdict : {labels.get(doc['verdict'], doc['verdict'])} · {doc['total']['obtenus']:g}/{doc['total']['points']:g} points")


# --- Formation : examen (EF-73, EF-74) -----------------------------------------

PaquetArg = Annotated[Path, typer.Argument(help="Dossier du sujet d'examen (paquet).")]
RenduArg = Annotated[Path, typer.Argument(help="Dossier du rendu scellé.")]
CodeDebut = Annotated[str | None, typer.Option("--code-debut", help="Code de début reçu par le surveillant.")]
CodeFin = Annotated[str | None, typer.Option("--code-fin", help="Code de fin reçu par le surveillant.")]
RecuDebut = Annotated[str | None, typer.Option("--recu-debut", help="Heure de réception du code de début (ISO 8601, UTC).")]
RecuFin = Annotated[str | None, typer.Option("--recu-fin", help="Heure de réception du code de fin (ISO 8601, UTC).")]
Tolerance = Annotated[int, typer.Option("--tolerance-min", min=0, help="Écart toléré avec les heures de réception, en minutes.")]


def _heure(dt) -> str:
    return dt.strftime("%Y-%m-%d %H:%M:%S UTC")


@exam_app.command("commencer")
@handle_errors
def exam_start(paquet: PaquetArg) -> None:
    """Ouvre la session d'examen : l'heure de début est inscrite au journal."""
    with open_db() as db:
        s = exam_service.start(db, current_actor(db), paths(), paquet)
    console.print(f"[bold]Examen {s.scenario}[/bold] {s.variante or ''} · candidat {s.candidat} · compte {s.compte}")
    console.print(f"Début : {_heure(exam_service.instant(s.debut))} · fin au plus tard : {_heure(s.limite)} ({s.duree_min} min)")
    console.print(f"[bold]Code de début, à transmettre au surveillant : {s.code_debut}[/bold]")


@exam_app.command("etat")
@handle_errors
def exam_status(paquet: PaquetArg, as_json: JsonOpt = False) -> None:
    """Temps écoulé et restant de la session."""
    with open_db() as db:
        s = exam_service.status(db, current_actor(db), paquet)
    maintenant = clock.now()
    restant = (s.limite - maintenant).total_seconds() / 60
    if as_json:
        return emit_json({"scenario": s.scenario, "variante": s.variante, "candidat": s.candidat, "debut": s.debut,
                          "limite": clock.iso(s.limite), "restant_min": round(restant, 1), "fin": s.fin,
                          "code_debut": s.code_debut, "code_fin": s.code_fin})  # fmt: skip
    console.print(f"Examen {s.scenario} {s.variante or ''} · candidat {s.candidat} · code de début {s.code_debut}")
    if s.fin:
        console.print(f"Terminé : rendu scellé le {s.fin[:19]} UTC, code de fin {s.code_fin}")
    elif restant >= 0:
        console.print(f"En cours : {restant:.0f} min restantes (fin au plus tard {_heure(s.limite)})")
    else:
        console.print(f"[red]Délai dépassé de {-restant:.0f} min[/red] : le rendu sera marqué hors délai.")


@exam_app.command("terminer")
@handle_errors
def exam_finish(
    paquet: PaquetArg,
    constatations: Annotated[Path, typer.Argument(help="Constatations (JSON, même forme que les réponses d'exercice).")],
    vers: Annotated[Path, typer.Option(help="Dossier du rendu à créer (neuf ou vide).")],
    rapport: Annotated[list[Path] | None, typer.Option("--rapport", help="Rapport et ses pièces (répétable).")] = None,
) -> None:
    """Scelle le rendu (constatations, rapport, journal) avec la clé de l'installation."""
    passphrase = secret("Phrase de passe de la clé de signature")
    with open_db() as db:
        r = exam_service.finish(db, current_actor(db), paths(), paquet, constatations, vers, passphrase, rapport or [])
    console.print(f"[green]Rendu scellé[/green] : {r.dossier} ({len(r.manifeste['fichiers'])} fichier(s), journal de {r.manifeste['journal']['entrees']} entrées)")
    if r.hors_delai:
        console.print("[red]Rendu HORS DÉLAI : l'examinateur le verra.[/red]")
    if r.sans_reponse:
        console.print(f"[yellow]Sans réponse : {', '.join(r.sans_reponse)}[/yellow]")
    console.print(f"[bold]Code de fin, à transmettre au surveillant maintenant : {r.code_fin}[/bold]")


def _show_verification(v) -> None:
    for c in v.controles:
        console.print(f"  [green]conforme[/green] : {propre(c)}")
    for a in v.avertissements:
        console.print(f"  [yellow]à noter[/yellow] : {propre(a)}")
    for p in v.problemes:
        console.print(f"  [red]ÉCHEC : {propre(p)}[/red]")


@exam_app.command("verifier")
@handle_errors
def exam_verify(
    rendu: RenduArg,
    paquet: PaquetArg,
    code_debut: CodeDebut = None,
    code_fin: CodeFin = None,
    recu_debut: RecuDebut = None,
    recu_fin: RecuFin = None,
    tolerance_min: Tolerance = exam_service.TOLERANCE_MIN,
    as_json: JsonOpt = False,
) -> None:
    """Contrôle un rendu : signature, empreintes, journal, horaires et codes du surveillant."""
    with open_db() as db:
        v = exam_service.verify(db, current_actor(db), rendu, paquet, code_debut=code_debut, code_fin=code_fin,
                                recu_debut=recu_debut, recu_fin=recu_fin, tolerance_min=tolerance_min)  # fmt: skip
    if as_json:
        emit_json(v.as_dict())
    else:
        _show_verification(v)
        console.print("[green]Rendu authentique et intact.[/green]" if v.ok else "[red]RENDU NON CONFORME.[/red]")
    if not v.ok:
        raise typer.Exit(IntegrityFailure.exit_code)


@exam_app.command("corriger")
@handle_errors
def exam_grade(
    rendu: RenduArg,
    paquet: PaquetArg,
    code_debut: CodeDebut = None,
    code_fin: CodeFin = None,
    recu_debut: RecuDebut = None,
    recu_fin: RecuFin = None,
    tolerance_min: Tolerance = exam_service.TOLERANCE_MIN,
    notes: Annotated[Path | None, typer.Option(help="Notes du correcteur, JSON {question: points}.")] = None,
    vers: Annotated[Path | None, typer.Option(help="Écrire le document de correction (JSON) dans ce fichier.")] = None,
    as_json: JsonOpt = False,
) -> None:
    """Vérifie le rendu, puis le corrige avec la clé de correction : résultat par bloc."""
    human = read_notes(notes)
    key = secret("Clé de correction")
    with open_db() as db:
        c = exam_service.grade(db, current_actor(db), rendu, paquet, key, human, code_debut=code_debut, code_fin=code_fin,
                               recu_debut=recu_debut, recu_fin=recu_fin, tolerance_min=tolerance_min)  # fmt: skip
    if vers is not None:
        with open(vers, "w", encoding="utf-8", newline="\n") as f:
            f.write(c.to_json())
    if as_json:
        return emit_json(c.document)
    doc = c.document
    e = doc["examen"]
    console.print(f"[bold]{doc['titre']}[/bold] {e['variante'] or ''} · candidat {e['candidat']} · rendu {e['rendu_sha256'][:16]}…")
    for a in e["avertissements"]:
        console.print(f"  [yellow]à noter[/yellow] : {propre(a)}")
    show_correction(doc)


@exam_app.command("grille")
@handle_errors
def exam_sheet(
    rendu: RenduArg,
    paquet: PaquetArg,
    vers: Annotated[Path, typer.Option(help="Feuille de notes à créer (JSON).")],
) -> None:
    """Prépare la feuille de notes du correcteur, critère par critère, liée à ce rendu."""
    with open_db() as db:
        feuille = exam_service.sheet(db, current_actor(db), rendu, paquet, vers)
    console.print(f"[green]Feuille de notes écrite[/green] : {escape(str(vers))} ({', '.join(feuille['questions'])})")
    console.print("À remplir, puis : argus-df examen corriger ... --notes <feuille>")


@exam_app.command("promotion")
@handle_errors
def exam_cohort(
    corrections: Annotated[Path, typer.Argument(help="Dossier des corrections écrites par « examen corriger --vers ».")],
    vers: Annotated[Path | None, typer.Option(help="Écrire le bilan (JSON) dans ce fichier, hors du dossier des corrections.")] = None,
    tableur: Annotated[Path | None, typer.Option("--csv", help="Écrire le détail par candidat et par question (CSV).")] = None,
    as_json: JsonOpt = False,
) -> None:
    """Bilan d'une promotion : durées, difficulté de chaque question, effet d'un autre seuil."""
    with open_db() as db:
        b = exam_service.cohort(db, current_actor(db), corrections)
    if vers is not None:
        vers.write_text(json.dumps(b, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    if tableur is not None:
        tableur.write_text(promotion_mod.en_csv(b), encoding="utf-8-sig", newline="")
    if as_json:
        return emit_json(b)
    for s in b["scenarios"]:
        u = s["duree"]["utilisee_min"]
        console.print(f"[bold]{propre(s['scenario'])}[/bold] : {s['candidats']} candidat(s), {s['en_attente_du_correcteur']} en attente du correcteur")
        console.print(f"  Durée : {u['min']:g} à {u['max']:g} min, médiane {u['mediane']:g}, pour {', '.join(map(str, s['duree']['autorisee_min']))} "
                      f"autorisées ; {s['duree']['plus_de_90_pour_cent']} candidat(s) au-delà de 90 %")  # fmt: skip
        table = Table("Question", "Bloc", "Taux moyen", "Réussies", "Sans réponse", "Éliminatoires", "Signal")
        for q in s["questions"]:
            taux = "-" if q["taux_moyen"] is None else f"{q['taux_moyen']:.0%}"
            table.add_row(propre(q["question"]), propre(q["bloc"]), taux, f"{q['reussies']}/{q['notees']}", str(q["sans_reponse"]),
                          str(q["eliminatoires"]), q["signal"] or "")  # fmt: skip
        console.print(table)
        if s["corrections_completes"]:
            console.print(f"  Admis selon le seuil par bloc ({s['corrections_completes']} correction(s) complète(s)) : "
                          + ", ".join(f"{k} : {n}" for k, n in s["seuils"].items()))  # fmt: skip
        else:
            console.print("  Seuils : à étudier une fois les rapports notés par le correcteur.")


def principal() -> None:
    """Commande installée par pip ou uv. Les flux redirigés sont en UTF-8, comme dans l'exécutable :
    sinon Windows prend la page de code du système et abîme les accents et les exports JSON."""
    for flux in (sys.stdin, sys.stdout, sys.stderr):
        if flux is not None and not flux.isatty():
            flux.reconfigure(encoding="utf-8")
    app()


if __name__ == "__main__":
    principal()
