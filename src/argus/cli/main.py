"""Interface en ligne de commande d'ARGUS.

La CLI ne décide d'aucune permission : elle transmet l'utilisateur connecté
aux services, qui contrôlent, exécutent et journalisent.
"""

from __future__ import annotations

import functools
import json
from collections.abc import Callable
from datetime import date
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.table import Table

from argus import __version__
from argus.config import Paths, resolve_paths
from argus.core import db as dbmod
from argus.core.authz import LEVEL_LABELS, Level
from argus.core.errors import ArgusError, IntegrityFailure, ValidationError
from argus.services import accounts, audit_service, cases, evidence, setup

app = typer.Typer(help="ARGUS - plateforme d'investigation numérique.", no_args_is_help=True, add_completion=False)
user_app = typer.Typer(help="Comptes utilisateurs (administrateur).", no_args_is_help=True)
case_app = typer.Typer(help="Dossiers d'enquête.", no_args_is_help=True)
evidence_app = typer.Typer(help="Preuves et empreintes.", no_args_is_help=True)
audit_app = typer.Typer(help="Journal d'audit.", no_args_is_help=True)
app.add_typer(user_app, name="user")
app.add_typer(case_app, name="case")
app.add_typer(evidence_app, name="evidence")
app.add_typer(audit_app, name="audit")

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
            console.print(f"[red]Erreur :[/red] {exc}")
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
        typer.echo(f"ARGUS {__version__}")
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
    password = typer.prompt("Mot de passe administrateur", hide_input=True, confirmation_prompt=True)
    passphrase = typer.prompt(
        "Phrase de passe de la clé de signature", hide_input=True, confirmation_prompt=True
    )
    fingerprint = setup.initialize(paths(), admin, nom, password, passphrase)
    console.print(f"Espace créé : {paths().home}")
    console.print(f"Empreinte de la clé de signature : {fingerprint}")
    console.print("Conservez cette empreinte hors du poste : elle permet de vérifier les sceaux.")


@app.command()
@handle_errors
def login(username: str) -> None:
    """Ouvre une session (8 heures)."""
    password = typer.prompt("Mot de passe", hide_input=True)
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
    password = typer.prompt(f"Mot de passe initial de {username}", hide_input=True, confirmation_prompt=True)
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
    """Approuve une demande en attente (seconde validation)."""
    with open_db() as db:
        case = cases.approve(db, current_actor(db), approval_id)
    console.print(f"Dossier {case.number} clôturé.")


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
    if not all(r.ok for r in results):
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
    passphrase = typer.prompt("Phrase de passe de la clé de signature", hide_input=True)
    with open_db() as db:
        data = audit_service.seal(db, current_actor(db), paths(), passphrase, export)
    console.print(f"Journal scellé à l'entrée {data['seq']} : {data['head_hash']}")
    if export:
        console.print(f"Sceau exporté : {export}")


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
    table = Table("N°", "Horodatage (UTC)", "Acteur", "Dossier", "Action", "Résultat", "Détail")
    for r in rows:
        table.add_row(
            str(r["seq"]), r["ts"][:19], r["actor"], r["case"] or "-", r["action"], r["outcome"], r["detail"]
        )
    console.print(table)


if __name__ == "__main__":
    app()
