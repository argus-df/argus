"""Journal d'audit : toute altération doit être détectée."""

from __future__ import annotations

import json

import pytest
from sqlalchemy import text

from argus.core import audit, security
from argus.core.errors import ValidationError
from argus.core.models import AuditEntry
from argus.services import audit_service, cases
from conftest import CASE, KEY_PP


def test_fresh_chain_is_valid(workspace):
    report = audit_service.verify(workspace.db, workspace.actor("tech"), workspace.paths)
    assert report.ok, report.problems
    assert report.entries > 10


def test_every_entry_links_to_previous(workspace):
    entries = list(workspace.db.query(AuditEntry).order_by(AuditEntry.seq))
    assert entries[0].prev_hash == audit.GENESIS
    for prev, cur in zip(entries, entries[1:]):
        assert cur.prev_hash == prev.entry_hash
        assert cur.seq == prev.seq + 1


def test_modified_entry_is_detected(workspace):
    workspace.db.execute(text("UPDATE audit SET actor = 'quelquun' WHERE seq = 3"))
    workspace.db.commit()
    report = audit.verify_chain(workspace.db)
    assert any("Entrée 3 : contenu modifié" in p for p in report.problems)


def test_recomputed_hash_still_breaks_next_link(workspace):
    """Un fraudeur qui recalcule le hash de l'entrée modifiée casse le lien suivant."""
    entry = workspace.db.get(AuditEntry, 3)
    entry.detail = "falsifié"
    entry.entry_hash = audit.compute_hash(audit.entry_fields(entry))
    workspace.db.commit()
    report = audit.verify_chain(workspace.db)
    assert any("Entrée 4 : chaînage rompu" in p for p in report.problems)


def test_deleted_entry_is_detected(workspace):
    workspace.db.execute(text("DELETE FROM audit WHERE seq = 5"))
    workspace.db.commit()
    report = audit.verify_chain(workspace.db)
    assert any("Entrées manquantes" in p for p in report.problems)


def test_truncation_needs_an_exported_seal(workspace, tmp_path):
    expert = workspace.actor("expert")
    export = tmp_path / "sceau.json"
    seal = audit_service.seal(workspace.db, expert, workspace.paths, KEY_PP, export)

    # Le fraudeur supprime la fin du journal, sceaux stockés compris.
    workspace.db.execute(text("DELETE FROM audit WHERE seq >= :s"), {"s": seal["seq"] - 2})
    workspace.db.execute(text("DELETE FROM audit_seals"))
    workspace.db.commit()

    assert audit.verify_chain(workspace.db).ok, "sans sceau, une troncature est indétectable"
    report = audit_service.verify(workspace.db, expert, workspace.paths, [export])
    assert any("tronqué" in p for p in report.problems)


def test_stored_seal_is_checked(workspace):
    expert = workspace.actor("expert")
    seal = audit_service.seal(workspace.db, expert, workspace.paths, KEY_PP)
    workspace.db.execute(text("UPDATE audit SET detail = 'x' WHERE seq = :s"), {"s": seal["seq"]})
    workspace.db.commit()
    report = audit.verify_chain(workspace.db, security.load_public_key(workspace.paths.public_key))
    assert any("l'entrée scellée a été modifiée" in p for p in report.problems)


def test_forged_seal_signature_is_rejected(workspace, tmp_path):
    expert = workspace.actor("expert")
    seal = audit_service.seal(workspace.db, expert, workspace.paths, KEY_PP)
    seal["signer"] = "autre-personne"
    forged = tmp_path / "faux.json"
    forged.write_text(json.dumps(seal), encoding="utf-8")
    report = audit_service.verify(workspace.db, expert, workspace.paths, [forged])
    assert any("signature invalide" in p for p in report.problems)


def test_seal_from_another_key_is_rejected(workspace, tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    other = Ed25519PrivateKey.generate()
    head = audit.last_entry(workspace.db)
    msg = audit.seal_message(head.seq, head.entry_hash, "2026-01-01T00:00:00.000000Z", "expert")
    seal = {
        "seq": head.seq,
        "head_hash": head.entry_hash,
        "ts": "2026-01-01T00:00:00.000000Z",
        "signer": "expert",
        "signature": other.sign(msg).hex(),
        "public_key": security.public_raw_hex(other.public_key()),
    }
    path = tmp_path / "autre-cle.json"
    path.write_text(json.dumps(seal), encoding="utf-8")
    report = audit_service.verify(workspace.db, workspace.actor("expert"), workspace.paths, [path])
    assert any("une autre clé" in p for p in report.problems)


def test_wrong_passphrase_is_refused_and_logged(workspace):
    expert = workspace.actor("expert")
    with pytest.raises(ValidationError):
        audit_service.seal(workspace.db, expert, workspace.paths, "mauvaise-phrase-de-passe")
    last = audit.last_entry(workspace.db)
    assert (last.action, last.outcome) == ("audit.seal", "echec")


def test_actions_are_logged_with_case(workspace):
    cases.show_case(workspace.db, workspace.actor("tech"), CASE)
    last = audit.last_entry(workspace.db)
    assert (last.action, last.case_number, last.actor, last.outcome) == ("case.show", CASE, "tech", "ok")
