"""Habilitations : chaque refus est effectif ET journalisé."""

from __future__ import annotations

from datetime import date

import pytest
from sqlalchemy import select

from argus.core import audit, authz
from argus.core.errors import PermissionDenied, ValidationError
from argus.core.models import Assignment, Case, User
from argus.services import accounts, audit_service, cases, evidence
from conftest import CASE, KEY_PP, USER_PW

# Chaque appel prend (workspace, actor) et tente une action.
CALLS = {
    "user.create": lambda ws, a: accounts.create_user(ws.db, a, "nouveau", "Nouveau", 1, USER_PW),
    "user.list": lambda ws, a: accounts.list_users(ws.db, a),
    "user.disable": lambda ws, a: accounts.disable_user(ws.db, a, "ope"),
    "case.create": lambda ws, a: cases.create_case(ws.db, a, "CASE-2026-002", "Autre"),
    "case.assign": lambda ws, a: cases.assign(ws.db, a, CASE, "outsider"),
    "case.revoke": lambda ws, a: cases.revoke(ws.db, a, CASE, "ope"),
    "case.show": lambda ws, a: cases.show_case(ws.db, a, CASE),
    "evidence.list": lambda ws, a: evidence.list_evidence(ws.db, a, CASE),
    "evidence.add": lambda ws, a: evidence.add_evidence(ws.db, a, CASE, ws.paths.public_key, "S-1"),
    "case.close.request": lambda ws, a: cases.request_close(ws.db, a, CASE),
    "audit.log": lambda ws, a: audit_service.log(ws.db, a),
    "audit.case": lambda ws, a: audit_service.log(ws.db, a, CASE),
    "audit.verify": lambda ws, a: audit_service.verify(ws.db, a, ws.paths),
    "audit.seal": lambda ws, a: audit_service.seal(ws.db, a, ws.paths, KEY_PP),
}

# Qui est autorisé, pour chaque action (les autres doivent être refusés).
ALLOWED = {
    "user.create": {"admin"},
    "user.list": {"admin"},
    "user.disable": {"admin"},
    "case.create": {"admin"},
    "case.assign": {"admin"},
    "case.revoke": {"admin"},
    "case.show": {"admin", "ope", "tech", "expert"},
    "evidence.list": {"ope", "tech", "expert"},
    "evidence.add": {"ope", "tech", "expert"},
    "case.close.request": {"expert"},
    "audit.log": {"admin"},
    "audit.case": {"admin", "ope", "tech", "expert"},
    "audit.verify": {"admin", "ope", "tech", "expert", "outsider"},
    "audit.seal": {"admin", "expert"},
}
PEOPLE = ["anonymous", "admin", "ope", "tech", "expert", "outsider"]


@pytest.mark.parametrize("person", PEOPLE)
@pytest.mark.parametrize("action", sorted(CALLS))
def test_permission_matrix(workspace, action, person):
    actor = None if person == "anonymous" else workspace.actor(person)
    if person in ALLOWED[action]:
        CALLS[action](workspace, actor)
        last = audit.last_entry(workspace.db)
        assert (last.action, last.outcome) == (action, "ok")
    else:
        with pytest.raises(PermissionDenied):
            CALLS[action](workspace, actor)
        last = audit.last_entry(workspace.db)
        assert (last.action, last.outcome) == (action, "refuse"), "un refus doit être journalisé"
        assert last.actor == ("-" if actor is None else person)


def test_unknown_and_unassigned_cases_look_the_same(workspace):
    outsider = workspace.actor("outsider")
    with pytest.raises(PermissionDenied) as unassigned:
        cases.show_case(workspace.db, outsider, CASE)
    with pytest.raises(PermissionDenied) as unknown:
        cases.show_case(workspace.db, outsider, "CASE-2099-999")
    assert str(unassigned.value) == str(unknown.value) == authz.UNKNOWN_CASE


def test_outsider_does_not_see_case_in_list(workspace):
    assert cases.list_cases(workspace.db, workspace.actor("outsider")) == []
    assert [c.number for c in cases.list_cases(workspace.db, workspace.actor("tech"))] == [CASE]


def test_expired_assignment_loses_access(workspace):
    tech = workspace.actor("tech")
    user = workspace.db.scalar(select(User).where(User.username == "tech"))
    a = workspace.db.scalar(select(Assignment).where(Assignment.user_id == user.id))
    a.expires_at = "2020-01-01T00:00:00.000000Z"
    workspace.db.commit()
    with pytest.raises(PermissionDenied):
        cases.show_case(workspace.db, tech, CASE)


def test_assignment_cannot_end_in_the_past(workspace):
    with pytest.raises(ValidationError):
        cases.assign(workspace.db, workspace.actor("admin"), CASE, "outsider", date(2020, 1, 1))


def test_revoked_assignment_loses_access(workspace):
    cases.revoke(workspace.db, workspace.actor("admin"), CASE, "tech")
    with pytest.raises(PermissionDenied):
        cases.show_case(workspace.db, workspace.actor("tech"), CASE)


def test_admin_cannot_be_assigned(workspace):
    accounts.create_user(workspace.db, workspace.actor("admin"), "admin2", "Admin 2", 4, USER_PW)
    with pytest.raises(ValidationError):
        cases.assign(workspace.db, workspace.actor("admin"), CASE, "admin2")


def test_close_requires_a_second_person(workspace):
    expert, expert2 = workspace.actor("expert"), workspace.actor("expert2")
    approval = cases.request_close(workspace.db, expert, CASE)
    with pytest.raises(ValidationError, match="autre personne"):
        cases.approve(workspace.db, expert, approval.id)
    assert workspace.db.scalar(select(Case).where(Case.number == CASE)).status == "ouvert"

    cases.approve(workspace.db, expert2, approval.id)
    assert workspace.db.scalar(select(Case).where(Case.number == CASE)).status == "cloture"


def test_closed_case_is_read_only(workspace):
    approval = cases.request_close(workspace.db, workspace.actor("expert"), CASE)
    cases.approve(workspace.db, workspace.actor("admin"), approval.id)
    with pytest.raises(PermissionDenied, match="clôturé"):
        evidence.add_evidence(workspace.db, workspace.actor("tech"), CASE, workspace.paths.public_key, "S-9")
    # La lecture et la vérification restent possibles.
    assert evidence.verify_evidence(workspace.db, workspace.actor("tech"), CASE) == []


def test_disabled_user_loses_session(workspace):
    token = accounts.login(workspace.db, "tech", USER_PW)
    accounts.disable_user(workspace.db, workspace.actor("admin"), "tech")
    assert accounts.actor_from_token(workspace.db, token) is None
    with pytest.raises(ValidationError):
        accounts.login(workspace.db, "tech", USER_PW)


def test_failed_login_is_logged_without_revealing_account(workspace):
    with pytest.raises(ValidationError) as wrong_pw:
        accounts.login(workspace.db, "tech", "mauvais-mot-de-passe")
    with pytest.raises(ValidationError) as no_account:
        accounts.login(workspace.db, "inconnu", "mauvais-mot-de-passe")
    assert str(wrong_pw.value) == str(no_account.value)
    last = audit.last_entry(workspace.db)
    assert (last.action, last.outcome) == ("auth.login", "refuse")
    assert "mauvais" not in last.params, "le mot de passe ne doit jamais être journalisé"


def test_login_verifie_toujours_un_mot_de_passe(workspace, monkeypatch):
    # Le temps de réponse ne doit pas révéler l'existence d'un compte : verify_password (Argon2id) est
    # appelé une fois par tentative, y compris pour un compte inconnu ou désactivé (vérifié contre une
    # empreinte factice). Test du branchement, pas chronométré (instable en CI).
    from argus.core import security

    # Préparé avant le patch : workspace.actor() se connecte (donc appelle verify_password).
    admin = workspace.actor("admin")
    accounts.disable_user(workspace.db, admin, "ope")

    appels = []
    vrai = security.verify_password
    monkeypatch.setattr(security, "verify_password", lambda h, p: (appels.append(h), vrai(h, p))[1])

    with pytest.raises(ValidationError):  # compte existant, mauvais mot de passe
        accounts.login(workspace.db, "tech", "mauvais-mot-de-passe")
    with pytest.raises(ValidationError):  # compte inconnu
        accounts.login(workspace.db, "fantome", "x" * 12)
    with pytest.raises(ValidationError):  # compte désactivé
        accounts.login(workspace.db, "ope", USER_PW)

    assert len(appels) == 3, "verify_password doit être appelé une fois par tentative"
    assert appels.count(security.dummy_hash()) == 2, "compte inconnu et désactivé : empreinte factice"


def test_short_password_rejected(workspace):
    with pytest.raises(ValidationError):
        accounts.create_user(workspace.db, workspace.actor("admin"), "court", "Court", 1, "court")
