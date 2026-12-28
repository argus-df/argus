"""Phase 8 : garde-fou « habilitation » (certification) des actes sensibles.

L'administrateur habilite une personne à un domaine (ici « acquisition ») ; sans habilitation
active, l'acte est refusé dans le moteur, quel que soit le niveau. Tout se vérifie sans outil ni
root : on s'arrête au contrôle d'accès, avant toute acquisition réelle. La fixture `workspace`
habilite déjà `expert` et `expert2` pour « acquisition ».
"""

from __future__ import annotations

from datetime import date

import pytest

from argus.core import audit
from argus.core.authz import has_active_habilitation
from argus.core.errors import PermissionDenied, ValidationError
from argus.services import accounts, acquisition, cases, habilitations
from conftest import CASE

SOURCE = "disque-source.raw"  # le refus survient au contrôle d'accès, avant toute lecture de la source


# --- Registre tenu par l'administrateur ------------------------------------------


def test_grant_revoke_list_par_admin(workspace):
    ws = workspace
    admin = ws.actor("admin")
    assert {h.domain for h in habilitations.list_habilitations(ws.db, admin, "expert")} == {"acquisition"}
    assert has_active_habilitation(ws.db, ws.actor("expert").user_id, "acquisition")
    # Révocation : plus d'habilitation active ; la ligne reste listée (révoquée).
    habilitations.revoke(ws.db, admin, "expert", "acquisition")
    assert not has_active_habilitation(ws.db, ws.actor("expert").user_id, "acquisition")
    assert any(h.revoked_at for h in habilitations.list_habilitations(ws.db, admin, "expert"))
    # Re-octroi possible une fois l'ancienne révoquée.
    habilitations.grant(ws.db, admin, "expert", "acquisition", "Nouvelle attestation")
    assert has_active_habilitation(ws.db, ws.actor("expert").user_id, "acquisition")


def test_grant_refuse_hors_admin(workspace):
    ws = workspace
    with pytest.raises(PermissionDenied):
        habilitations.grant(ws.db, ws.actor("expert"), "tech", "acquisition", "Attestation")


def test_grant_validations(workspace):
    ws = workspace
    admin = ws.actor("admin")
    with pytest.raises(ValidationError, match="Domaine inconnu"):
        habilitations.grant(ws.db, admin, "tech", "dechiffrement", "Att.")
    with pytest.raises(ValidationError, match="attestation"):
        habilitations.grant(ws.db, admin, "tech", "acquisition", "   ")
    with pytest.raises(ValidationError, match="administrateur"):
        habilitations.grant(ws.db, admin, "admin", "acquisition", "Att.")
    with pytest.raises(ValidationError, match="déjà"):  # expert déjà habilité par la fixture
        habilitations.grant(ws.db, admin, "expert", "acquisition", "Att.")
    accounts.disable_user(ws.db, admin, "ope")
    with pytest.raises(ValidationError, match="désactivé"):
        habilitations.grant(ws.db, admin, "ope", "acquisition", "Att.")
    with pytest.raises(ValidationError, match="déjà passée"):
        habilitations.grant(ws.db, admin, "tech", "acquisition", "Att.", until=date(2000, 1, 1))


def test_revoke_sans_habilitation(workspace):
    ws = workspace
    with pytest.raises(ValidationError, match="n'a pas d'habilitation"):
        habilitations.revoke(ws.db, ws.actor("admin"), "tech", "acquisition")


# --- Effet sur l'acquisition (contrôle d'accès, sans outil) -----------------------


def test_acquisition_refusee_sans_habilitation(workspace):
    ws = workspace
    habilitations.revoke(ws.db, ws.actor("admin"), "expert", "acquisition")
    with pytest.raises(PermissionDenied, match="Habilitation requise"):
        acquisition.request(ws.db, ws.actor("expert"), CASE, SOURCE, "ewf", "S-1")
    last = audit.last_entry(ws.db)
    assert (last.action, last.outcome) == ("acquisition.request", "refuse")


def test_approbateur_doit_etre_habilite(workspace, fat16):
    ws = workspace
    # Le demandeur est habilité : sa demande passe (source réelle — la demande contrôle désormais la source).
    ap = acquisition.request(ws.db, ws.actor("expert"), CASE, str(fat16[0]), "ewf", "S-1")
    # On retire l'habilitation du second expert : il ne peut plus approuver.
    habilitations.revoke(ws.db, ws.actor("admin"), "expert2", "acquisition")
    with pytest.raises(PermissionDenied, match="Habilitation requise"):
        cases.approve(ws.db, ws.actor("expert2"), ap.id)


def test_habilitation_expiree_refuse(workspace):
    ws = workspace
    h = habilitations.list_habilitations(ws.db, ws.actor("admin"), "expert")[0]
    h.expires_at = "2000-01-01T00:00:00Z"  # échéance dans le passé
    ws.db.flush()
    assert not has_active_habilitation(ws.db, ws.actor("expert").user_id, "acquisition")
    with pytest.raises(PermissionDenied, match="Habilitation requise"):
        acquisition.request(ws.db, ws.actor("expert"), CASE, SOURCE, "ewf", "S-1")
