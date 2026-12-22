"""Phase 6 : service d'extraction d'artefacts (repérage, habilitations, intégrité,
journal, consultation, export, chronologie).

L'extraction sur une vraie image est jouée ici sur l'image FAT16 (donc partout) :
elle ne contient ni hive ni base de navigateur, ce qui vérifie qu'une passe sans
cible aboutit proprement. La lecture d'artefacts réels dans une image NTFS est le
scénario de bout en bout (test_phase6_scenario, ignoré faute de corpus Linux). La
consultation, l'export et la chronologie sont éprouvés en injectant des artefacts.
"""

from __future__ import annotations

import json
import shutil
from types import SimpleNamespace

import pytest

from argus.core import audit
from argus.core.errors import IntegrityFailure, NotFound, PermissionDenied
from argus.core.models import ArtifactRecord, FileRecord
from argus.services import analysis, artefacts, evidence
from argus.services import timeline as timeline_service
from conftest import CASE
from sqlalchemy import select

NS_USB = 1_780_000_000_000_000_000
NS_VISITE = 1_780_315_200_000_000_000
NS_DL = 1_780_400_000_000_000_000


def _file(path, *, type_letters="r/r", size=4096, deleted=False, stream=None):
    return SimpleNamespace(path=path, type_letters=type_letters, size=size, deleted=deleted, stream=stream)


# --- Repérage des fichiers cibles --------------------------------------------------


def test_classer_hives_et_navigateurs():
    assert artefacts._classer(_file("Windows/System32/config/SOFTWARE")) == ("hive", "software")
    assert artefacts._classer(_file("Windows/System32/config/SYSTEM")) == ("hive", "system")
    assert artefacts._classer(_file("Windows/System32/config/SAM")) == ("hive", "sam")
    assert artefacts._classer(_file("Users/paul/NTUSER.DAT")) == ("hive", "ntuser")
    chrome = "Users/paul/AppData/Local/Google/Chrome/User Data/Default/History"
    assert artefacts._classer(_file(chrome)) == ("navigateur", "chrome")
    firefox = "Users/paul/AppData/Roaming/Mozilla/Firefox/Profiles/ab.default/places.sqlite"
    assert artefacts._classer(_file(firefox)) == ("navigateur", "firefox")


def test_classer_ignore_le_reste():
    assert artefacts._classer(_file("Users/paul/Documents/notes.txt")) is None
    assert artefacts._classer(_file("Downloads/History")) is None  # « History » hors « User Data »
    assert artefacts._classer(_file("Windows/System32/config/SOFTWARE", deleted=True)) is None
    assert artefacts._classer(_file("Windows/System32/config/SOFTWARE", stream="Zone.Identifier")) is None
    assert artefacts._classer(_file("Windows/System32/config/SOFTWARE", type_letters="d/d")) is None
    assert artefacts._classer(_file("Windows/System32/config/SOFTWARE", size=0)) is None


# --- Extraction sur l'image FAT16 (sans cible) -------------------------------------


def _ready(ws, raw, label="E-01"):
    evidence.add_evidence(ws.db, ws.actor("ope"), CASE, str(raw), "S-600")
    analysis.analyze(ws.db, ws.actor("tech"), CASE, label)


def test_extract_sans_cible_aboutit(workspace, fat16):
    raw, _ = fat16
    _ready(workspace, raw)
    run = artefacts.extract(workspace.db, workspace.actor("tech"), CASE, "E-01")
    assert run.status == "terminee"
    assert json.loads(run.summary) == {} and json.loads(run.errors) == []
    last = audit.last_entry(workspace.db)
    assert (last.action, last.outcome, last.evidence_label) == ("artefacts.extract", "ok", "E-01")
    assert json.loads(last.params)["artefacts"] == 0


def test_extract_exige_une_analyse(workspace, fat16):
    evidence.add_evidence(workspace.db, workspace.actor("ope"), CASE, str(fat16[0]), "S-600")
    with pytest.raises(NotFound, match="analysée"):
        artefacts.extract(workspace.db, workspace.actor("tech"), CASE, "E-01")


def test_consultation_avant_extraction(workspace, fat16):
    _ready(workspace, fat16[0])
    with pytest.raises(NotFound, match="artefacts extract"):
        artefacts.registre_records(workspace.db, workspace.actor("tech"), CASE, "E-01")


def test_extract_refuse_image_modifiee(workspace, fat16, tmp_path):
    copie = tmp_path / "copie.raw"
    shutil.copyfile(fat16[0], copie)
    _ready(workspace, copie)
    with copie.open("ab") as f:
        f.write(b"octets ajoutes apres l'analyse")
    with pytest.raises(IntegrityFailure):
        artefacts.extract(workspace.db, workspace.actor("tech"), CASE, "E-01")
    last = audit.last_entry(workspace.db)
    assert last.outcome == "discordance"


# --- Habilitations -----------------------------------------------------------------


@pytest.mark.parametrize("compte", ["outsider", "ope"])
def test_extract_habilitation(workspace, fat16, compte):
    _ready(workspace, fat16[0])
    with pytest.raises(PermissionDenied):
        artefacts.extract(workspace.db, workspace.actor(compte), CASE, "E-01")


@pytest.mark.parametrize("compte", ["outsider", "ope"])
def test_consultation_habilitation(workspace, fat16, compte):
    _ready(workspace, fat16[0])
    artefacts.extract(workspace.db, workspace.actor("tech"), CASE, "E-01")
    with pytest.raises(PermissionDenied):
        artefacts.registre_records(workspace.db, workspace.actor(compte), CASE, "E-01")


# --- Consultation, export, chronologie (artefacts injectés) ------------------------


def _inject(ws, run_id: int):
    src = ws.db.scalar(select(FileRecord.id))
    ws.db.add_all([
        ArtifactRecord(run_id=run_id, source_file_id=src, family="systeme", subject="ComputerName",
                       label="Nom du poste", value="PC-PAUL", detail="{}"),
        ArtifactRecord(run_id=run_id, source_file_id=src, family="usb", subject="Disk&Ven_SanDisk\\0001",
                       label="Clé SanDisk", value="première connexion", ts_ns=NS_USB,
                       ts_kind="premiere_connexion", confidence="elevee", detail="{}"),
        ArtifactRecord(run_id=run_id, source_file_id=src, family="navigation", subject="https://exemple.fr/",
                       label="Exemple", value="visite", ts_ns=NS_VISITE, ts_kind="visite",
                       confidence="elevee", detail="{}"),
        ArtifactRecord(run_id=run_id, source_file_id=src, family="telechargement", subject="C:\\x.zip",
                       label="x.zip", value="100 octets", ts_ns=NS_DL, ts_kind="fin_telechargement",
                       confidence="elevee", detail="{}"),
    ])  # fmt: skip
    ws.db.commit()


def test_consultation_filtree(workspace, fat16):
    _ready(workspace, fat16[0])
    run = artefacts.extract(workspace.db, workspace.actor("tech"), CASE, "E-01")
    _inject(workspace, run.id)

    _, reg = artefacts.registre_records(workspace.db, workspace.actor("tech"), CASE, "E-01")
    assert {r.family for r in reg} == {"systeme", "usb"}
    _, usb = artefacts.registre_records(workspace.db, workspace.actor("tech"), CASE, "E-01", "usb")
    assert [r.subject for r in usb] == ["Disk&Ven_SanDisk\\0001"]

    _, nav = artefacts.navigateur_records(workspace.db, workspace.actor("tech"), CASE, "E-01")
    assert {r.family for r in nav} == {"navigation", "telechargement"}
    _, dl = artefacts.navigateur_records(workspace.db, workspace.actor("tech"), CASE, "E-01", "telechargement")
    assert [r.subject for r in dl] == ["C:\\x.zip"]


def test_export(workspace, fat16, tmp_path):
    _ready(workspace, fat16[0])
    run = artefacts.extract(workspace.db, workspace.actor("tech"), CASE, "E-01")
    _inject(workspace, run.id)
    dest = tmp_path / "artefacts.json"
    artefacts.export(workspace.db, workspace.actor("tech"), CASE, "E-01", dest)
    doc = json.loads(dest.read_text(encoding="utf-8"))
    assert doc["format"] == "argus-artefacts-v1" and len(doc["artefacts"]) == 4
    usb = next(a for a in doc["artefacts"] if a["famille"] == "usb")
    assert usb["horodatage_utc"].startswith("2026-") and usb["nature"] == "premiere_connexion"
    systeme = next(a for a in doc["artefacts"] if a["famille"] == "systeme")
    assert systeme["horodatage_utc"] is None  # pas d'horodatage pour le nom du poste


def test_chronologie_integre_les_artefacts(workspace, fat16):
    _ready(workspace, fat16[0])
    run = artefacts.extract(workspace.db, workspace.actor("tech"), CASE, "E-01")
    _inject(workspace, run.id)
    timeline = timeline_service.build(workspace.db, workspace.actor("tech"), CASE)
    par_source = json.loads(timeline.summary)["par_source"]
    assert par_source.get("REGISTRE") == 1  # la clé USB (horodatée)
    assert par_source.get("NAVIGATEUR") == 2  # visite + téléchargement
