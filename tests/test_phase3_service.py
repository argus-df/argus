"""Phase 3 : service de récupération (habilitations, intégrité, journal, extraction, export)."""

from __future__ import annotations

import hashlib
import json
import os
import shutil

import pytest

from argus.core import audit, authz
from argus.core.errors import IntegrityFailure, NotFound, PermissionDenied
from argus.services import analysis, cases, evidence
from argus.services import recovery as svc
from conftest import CASE, DISKS, corpus, needs_disks


def _add(ws, path, seal="S-100"):
    return evidence.add_evidence(ws.db, ws.actor("ope"), CASE, path, seal)


def _ready(ws, path, label="E-01", seal="S-100"):
    _add(ws, path, seal)
    analysis.analyze(ws.db, ws.actor("tech"), CASE, label)
    return svc.recover(ws.db, ws.actor("tech"), CASE, label)


# --- Image FAT16 (exécuté partout) ---------------------------------------------------


def test_recover_verifies_image_then_classifies(workspace, fat16):
    raw, truth = fat16
    run = _ready(workspace, raw)
    assert run.status == "terminee" and run.image_sha256 == hashlib.sha256(raw.read_bytes()).hexdigest()
    last = audit.last_entry(workspace.db)
    assert (last.action, last.outcome, last.evidence_label) == ("evidence.recover", "ok", "E-01")
    params = json.loads(last.params)
    assert params["recuperation"] == run.id and params["supprimes"] == {"intact": 1}

    [view] = svc.deleted(workspace.db, workspace.actor("tech"), CASE, "E-01")
    secret = next(f for f in truth["files"] if f["deleted"])
    assert view.file.path == "_ECRET.DOC" and view.state.sha256 == secret["sha256"]
    assert (view.state.state, view.state.confidence) == ("intact", "faible")
    assert view.state.method.startswith("métadonnées")
    assert svc.deleted(workspace.db, workspace.actor("tech"), CASE, "E-01", state="partiel") == []
    summary = json.loads(run.summary)["-1"]
    assert summary["systeme_de_fichiers"] == "FAT16" and summary["blocs_libres"] > 0


def test_recover_needs_an_analysis(workspace, fat16):
    _add(workspace, fat16[0])
    with pytest.raises(NotFound, match="analysée"):
        svc.recover(workspace.db, workspace.actor("tech"), CASE, "E-01")
    analysis.analyze(workspace.db, workspace.actor("tech"), CASE, "E-01")
    with pytest.raises(NotFound, match="recover"):
        svc.deleted(workspace.db, workspace.actor("tech"), CASE, "E-01")


ACTIONS = {
    "recover": lambda ws, a: svc.recover(ws.db, a, CASE, "E-01"),
    "summary": lambda ws, a: svc.summary(ws.db, a, CASE, "E-01"),
    "deleted": lambda ws, a: svc.deleted(ws.db, a, CASE, "E-01"),
    "carved": lambda ws, a: svc.carved(ws.db, a, CASE, "E-01"),
    "recycle-bin": lambda ws, a: svc.recycle_bin(ws.db, a, CASE, "E-01"),
    "extract-carved": lambda ws, a: svc.extract_carved(ws.db, a, CASE, "E-01", 1, ws.paths.home / "sortie"),
}


@pytest.mark.parametrize("action", sorted(ACTIONS))
@pytest.mark.parametrize("username", ["admin", "ope", "outsider", None])
def test_recovery_refused_below_l2_or_unassigned(workspace, fat16, action, username):
    _ready(workspace, fat16[0])
    actor = workspace.actor(username) if username else None
    with pytest.raises(PermissionDenied) as exc:
        ACTIONS[action](workspace, actor)
    if username == "outsider":
        assert str(exc.value) == authz.UNKNOWN_CASE
    assert audit.last_entry(workspace.db).outcome == "refuse"
    assert not (workspace.paths.home / "sortie").exists()


def test_modified_image_is_not_recovered(workspace, fat16, tmp_path):
    copy = tmp_path / "copie.raw"
    shutil.copyfile(fat16[0], copy)
    _add(workspace, copy)
    analysis.analyze(workspace.db, workspace.actor("tech"), CASE, "E-01")
    data = bytearray(copy.read_bytes())
    data[200_000] ^= 0xFF
    copy.write_bytes(bytes(data))
    with pytest.raises(IntegrityFailure, match="récupération refusée"):
        svc.recover(workspace.db, workspace.actor("tech"), CASE, "E-01")
    last = audit.last_entry(workspace.db)
    assert (last.action, last.outcome) == ("evidence.recover", "discordance")
    assert evidence.list_evidence(workspace.db, workspace.actor("tech"), CASE)[0].status == "compromise"
    assert audit.verify_chain(workspace.db).ok


def test_closed_case_keeps_recovery_readable_but_frozen(workspace, fat16):
    _ready(workspace, fat16[0])
    approval = cases.request_close(workspace.db, workspace.actor("expert"), CASE)
    cases.approve(workspace.db, workspace.actor("expert2"), approval.id)
    assert svc.deleted(workspace.db, workspace.actor("tech"), CASE, "E-01")
    with pytest.raises(PermissionDenied, match="lecture seule"):
        svc.recover(workspace.db, workspace.actor("tech"), CASE, "E-01")


def test_deleted_extraction_carries_recovery_state(workspace, fat16, tmp_path):
    _ready(workspace, fat16[0])
    [view] = svc.deleted(workspace.db, workspace.actor("tech"), CASE, "E-01")
    result = analysis.extract(workspace.db, workspace.actor("tech"), CASE, "E-01", view.file.id, tmp_path)
    prov = json.loads(result.provenance_path.read_text(encoding="utf-8"))
    rec = prov["recuperation"]
    assert (rec["etat"], rec["confiance"], rec["concordance"]) == ("intact", "faible", True)
    assert rec["methode"].startswith("métadonnées") and "Alerte" in rec["motif"]


# --- Disques de référence (CI) ---------------------------------------------------------


@needs_disks
@pytest.mark.parametrize("image", ["disk-mbr.E01", "disk-gpt.raw"])
def test_recovery_service_on_reference_disks(workspace, tmp_path, image):
    run = _ready(workspace, DISKS / image)
    truth = corpus()["files"]
    tech = workspace.actor("tech")

    # Fichiers supprimés : chaque fichier « supprime » listé est intact et identique à l'original.
    views = svc.deleted(workspace.db, tech, CASE, "E-01")
    for v in views:
        info = truth.get(v.file.path)
        if v.state.state == "intact":
            assert info and v.state.sha256 == info["sha256"]
        if info and info["scenario"] in ("realloue", "ecrase"):
            assert v.state.state != "intact"

    # Carving : chaque objet récupéré s'extrait à l'identique, avec méthode et confiance.
    out = tmp_path / "carving"
    recovered = svc.carved(workspace.db, tech, CASE, "E-01", state="recupere")
    assert recovered
    originals = {i["sha256"] for i in truth.values()}
    for v in recovered:
        result = svc.extract_carved(workspace.db, tech, CASE, "E-01", v.item.id, out)
        assert hashlib.sha256(result.path.read_bytes()).hexdigest() == v.item.sha256 == result.sha256
        assert result.sha256 in originals and not os.access(result.path, os.W_OK)
        prov = json.loads(result.provenance_path.read_text(encoding="utf-8"))
        assert prov["recuperation"]["etat"] == "recupere" and prov["recuperation"]["confiance"] in ("elevee", "moyenne")
        assert "avertissement" not in prov and prov["objet_carve"]["blocs"]
    # Un objet altéré s'extrait sous un nom qui le dit, avec un avertissement.
    [altered, *_] = svc.carved(workspace.db, tech, CASE, "E-01", state="altere")
    result = svc.extract_carved(workspace.db, tech, CASE, "E-01", altered.item.id, out)
    assert "-ALTERE" in result.path.name
    prov = json.loads(result.provenance_path.read_text(encoding="utf-8"))
    assert "pas un fichier récupéré" in prov["avertissement"] and prov["recuperation"]["confiance"] == "faible"
    assert (audit.last_entry(workspace.db).action, json.loads(audit.last_entry(workspace.db).params)["etat"]) == (
        "evidence.extract", "altere",
    )  # fmt: skip

    # Corbeille : deux éléments par système de fichiers, avec leur contenu $R.
    bins = svc.recycle_bin(workspace.db, tech, CASE, "E-01")
    expected = corpus()["corbeille"]
    assert sorted(v.info.path for v in bins) == sorted(list(expected) * 2)
    for v in bins:
        assert v.entry.original_path == expected[v.info.path]["chemin_origine"]
        assert v.content is not None and v.content.path == expected[v.info.path]["contenu"]

    # Export : bloc « recuperation », reproductible hors bloc « execution ».
    first = analysis.export_document(workspace.db, *_context(workspace))
    assert first["recuperation"]["supprimes"] and first["execution"]["recuperation"]["id"] == run.id
    analysis.analyze(workspace.db, tech, CASE, "E-01")
    svc.recover(workspace.db, tech, CASE, "E-01")
    second = analysis.export_document(workspace.db, *_context(workspace))
    first.pop("execution"), second.pop("execution")
    assert first == second


def _context(ws):
    from sqlalchemy import select

    from argus.core.models import Evidence

    case = cases.find_case(ws.db, CASE)
    ev = ws.db.scalar(select(Evidence).where(Evidence.case_id == case.id, Evidence.label == "E-01"))
    return case, ev, analysis.latest_analysis(ws.db, ev)
