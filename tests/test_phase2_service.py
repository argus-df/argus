"""Phase 2 : service d'analyse (habilitations, intégrité, extraction, recherche, export, migrations)."""

from __future__ import annotations

import hashlib
import json
import os
import shutil

import pytest
from alembic.autogenerate import compare_metadata
from alembic.runtime.migration import MigrationContext
from sqlalchemy import create_engine, inspect, text

from argus.core import audit, authz
from argus.core import db as dbmod
from argus.core.errors import IntegrityFailure, NotFound, PermissionDenied, ValidationError
from argus.core.models import Base
from argus.services import analysis, cases, evidence
from conftest import CASE, DISKS, corpus, needs_disks, reference_partitions


def _add(ws, path, seal="S-100"):
    return evidence.add_evidence(ws.db, ws.actor("ope"), CASE, path, seal)


def _by_path(records):
    return {r.path + (f":{r.stream}" if r.stream else ""): r for r in records}


# --- Indexation de l'image FAT16 (exécuté partout) --------------------------------


def test_analyze_verifies_then_indexes(workspace, fat16):
    raw, truth = fat16
    _add(workspace, raw)
    result = analysis.analyze(workspace.db, workspace.actor("tech"), CASE, "E-01")
    assert result.status == "terminee" and result.vs_type is None
    last = audit.last_entry(workspace.db)
    assert (last.action, last.outcome, last.evidence_label) == ("evidence.analyze", "ok", "E-01")
    assert json.loads(last.params)["sha256_verifie"] == hashlib.sha256(raw.read_bytes()).hexdigest()

    _, parts = analysis.partitions(workspace.db, workspace.actor("tech"), CASE, "E-01")
    assert [(p.kind, p.fs_type) for p in parts] == [("volume", "FAT16")]
    files = _by_path(analysis.files(workspace.db, workspace.actor("tech"), CASE, "E-01"))
    for entry in truth["files"]:
        if entry["type"] != "file" or entry["deleted"]:
            continue
        rec = files[entry["path"].lstrip("/")]
        assert (rec.size, rec.sha256) == (entry["size"], entry["sha256"])
    assert files["NOTES.TXT"].real_type == "pdf" and files["NOTES.TXT"].coherent is False
    assert files["_ECRET.DOC"].deleted and files["_ECRET.DOC"].sha256 is None


ACTIONS = {
    "analyze": lambda ws, a: analysis.analyze(ws.db, a, CASE, "E-01"),
    "files": lambda ws, a: analysis.files(ws.db, a, CASE, "E-01"),
    "partitions": lambda ws, a: analysis.partitions(ws.db, a, CASE, "E-01"),
    "search": lambda ws, a: analysis.search(ws.db, a, CASE, "E-01", keyword="x"),
    "file": lambda ws, a: analysis.file_detail(ws.db, a, CASE, "E-01", 1),
    "extract": lambda ws, a: analysis.extract(ws.db, a, CASE, "E-01", 1, ws.paths.home / "sortie"),
    "export": lambda ws, a: analysis.export(ws.db, a, CASE, "E-01", ws.paths.home / "export.json"),
}


@pytest.mark.parametrize("action", sorted(ACTIONS))
@pytest.mark.parametrize("username", ["admin", "ope", "outsider", None])
def test_exploration_refused_below_l2_or_unassigned(workspace, fat16, action, username):
    _add(workspace, fat16[0])
    analysis.analyze(workspace.db, workspace.actor("tech"), CASE, "E-01")
    actor = workspace.actor(username) if username else None
    with pytest.raises(PermissionDenied) as exc:
        ACTIONS[action](workspace, actor)
    if username == "outsider":
        assert str(exc.value) == authz.UNKNOWN_CASE
    assert audit.last_entry(workspace.db).outcome == "refuse"


def test_extraction_refused_to_operator(workspace, fat16, tmp_path):
    _add(workspace, fat16[0])
    analysis.analyze(workspace.db, workspace.actor("tech"), CASE, "E-01")
    rec = _by_path(analysis.files(workspace.db, workspace.actor("tech"), CASE, "E-01"))["RAPPORT.TXT"]
    with pytest.raises(PermissionDenied):
        analysis.extract(workspace.db, workspace.actor("ope"), CASE, "E-01", rec.id, tmp_path / "out")
    assert not (tmp_path / "out").exists()


def test_modified_image_is_not_analyzed(workspace, fat16, tmp_path):
    copy = tmp_path / "copie.raw"
    shutil.copyfile(fat16[0], copy)
    _add(workspace, copy)
    data = bytearray(copy.read_bytes())
    data[4096] ^= 0xFF
    copy.write_bytes(bytes(data))
    with pytest.raises(IntegrityFailure):
        analysis.analyze(workspace.db, workspace.actor("tech"), CASE, "E-01")
    last = audit.last_entry(workspace.db)
    assert (last.action, last.outcome) == ("evidence.analyze", "discordance")
    assert evidence.list_evidence(workspace.db, workspace.actor("tech"), CASE)[0].status == "compromise"
    with pytest.raises(NotFound):
        analysis.files(workspace.db, workspace.actor("tech"), CASE, "E-01")


def test_extract_writes_file_and_provenance(workspace, fat16, tmp_path):
    raw, truth = fat16
    _add(workspace, raw)
    analysis.analyze(workspace.db, workspace.actor("tech"), CASE, "E-01")
    rec = _by_path(analysis.files(workspace.db, workspace.actor("tech"), CASE, "E-01"))["DOSSIER/LISTE.CSV"]
    out = tmp_path / "extractions"
    result = analysis.extract(workspace.db, workspace.actor("tech"), CASE, "E-01", rec.id, out)

    expected = next(e for e in truth["files"] if e["path"] == "/DOSSIER/LISTE.CSV")
    assert hashlib.sha256(result.path.read_bytes()).hexdigest() == expected["sha256"] == result.sha256
    assert result.concordant is True
    assert not os.access(result.path, os.W_OK), "le fichier extrait est en lecture seule"
    prov = json.loads(result.provenance_path.read_text(encoding="utf-8"))
    assert prov["entree"]["chemin"] == "DOSSIER/LISTE.CSV" and prov["entree"]["inode"] == rec.inode
    assert prov["partition"]["offset_octets"] == 0 and prov["partition"]["systeme_de_fichiers"] == "FAT16"
    assert prov["preuve"]["sha256_image"] == hashlib.sha256(raw.read_bytes()).hexdigest()
    assert prov["extraction"]["par"] == "tech" and prov["extraction"]["concordance"] is True
    last = audit.last_entry(workspace.db)
    assert (last.action, last.outcome) == ("evidence.extract", "ok")
    assert json.loads(last.params)["sha256"] == result.sha256

    with pytest.raises(ValidationError, match="rien n'est écrasé"):
        analysis.extract(workspace.db, workspace.actor("tech"), CASE, "E-01", rec.id, out)


def test_deleted_file_extraction_carries_a_warning(workspace, fat16, tmp_path):
    _add(workspace, fat16[0])
    analysis.analyze(workspace.db, workspace.actor("tech"), CASE, "E-01")
    files = _by_path(analysis.files(workspace.db, workspace.actor("tech"), CASE, "E-01"))
    result = analysis.extract(workspace.db, workspace.actor("tech"), CASE, "E-01", files["_ECRET.DOC"].id, tmp_path)
    assert result.concordant is None
    prov = json.loads(result.provenance_path.read_text(encoding="utf-8"))
    assert prov["entree"]["supprime"] is True and "Intégrité non établie" in prov["avertissement"]
    with pytest.raises(ValidationError):
        analysis.extract(workspace.db, workspace.actor("tech"), CASE, "E-01", files["DOSSIER"].id, tmp_path)


def test_export_is_reproducible(workspace, fat16, tmp_path):
    _add(workspace, fat16[0])
    analysis.analyze(workspace.db, workspace.actor("tech"), CASE, "E-01")
    first = json.loads(analysis.export(workspace.db, workspace.actor("tech"), CASE, "E-01", tmp_path / "a.json").read_text(encoding="utf-8"))
    analysis.analyze(workspace.db, workspace.actor("expert"), CASE, "E-01")
    second = json.loads(analysis.export(workspace.db, workspace.actor("tech"), CASE, "E-01", tmp_path / "b.json").read_text(encoding="utf-8"))
    assert first.pop("execution")["analyse"] != second.pop("execution")["analyse"]
    assert first == second


def test_search_by_keyword_and_known_hashes(workspace, fat16, tmp_path):
    raw, truth = fat16
    _add(workspace, raw)
    analysis.analyze(workspace.db, workspace.actor("tech"), CASE, "E-01")
    by_name = analysis.search(workspace.db, workspace.actor("tech"), CASE, "E-01", keyword="liste")
    assert [(h.file.path, h.reason) for h in by_name] == [("DOSSIER/LISTE.CSV", "nom")]

    rapport = next(e for e in truth["files"] if e["path"] == "/RAPPORT.TXT")
    hash_file = tmp_path / "connus.txt"
    hash_file.write_text(f"# liste de test\n{rapport['sha256'].upper()}\n{'0' * 64}\n", encoding="utf-8")
    hits = analysis.search(workspace.db, workspace.actor("tech"), CASE, "E-01", hashes=analysis.load_hash_list(hash_file))
    assert [(h.file.path, h.reason) for h in hits] == [("RAPPORT.TXT", "empreinte connue")]
    hash_file.write_text("pas une empreinte\n", encoding="utf-8")
    with pytest.raises(ValidationError):
        analysis.load_hash_list(hash_file)


def test_closed_case_is_browsable_but_not_reanalyzed(workspace, fat16):
    _add(workspace, fat16[0])
    analysis.analyze(workspace.db, workspace.actor("tech"), CASE, "E-01")
    approval = cases.request_close(workspace.db, workspace.actor("expert"), CASE)
    cases.approve(workspace.db, workspace.actor("expert2"), approval.id)
    assert analysis.files(workspace.db, workspace.actor("tech"), CASE, "E-01")
    with pytest.raises(PermissionDenied, match="lecture seule"):
        analysis.analyze(workspace.db, workspace.actor("tech"), CASE, "E-01")


# --- Schéma et migrations ----------------------------------------------------------


def test_models_match_migrations(tmp_path):
    engine = dbmod.create_schema(tmp_path / "argus.db")
    with engine.connect() as conn:
        diff = compare_metadata(MigrationContext.configure(conn), Base.metadata)
    assert diff == []


def test_phase1_database_is_migrated_and_logged(tmp_path):
    """Une base créée en phase 1 (sans Alembic) est migrée à l'ouverture, et la migration journalisée."""
    path = tmp_path / "argus.db"
    engine = create_engine(f"sqlite:///{path}")
    cfg = dbmod._config()
    with engine.begin() as conn:
        cfg.attributes["connection"] = conn
        from alembic import command

        command.upgrade(cfg, "0001")
        conn.execute(text("DROP TABLE alembic_version"))
        conn.execute(text("INSERT INTO settings (key, value) VALUES ('schema_version', '1')"))
    engine.dispose()

    db = dbmod.open_db(path)
    try:
        assert inspect(db.get_bind()).has_table("files")
        assert dbmod.get_setting(db, "schema_version") == dbmod.head_revision()
        entry = audit.last_entry(db)
        assert (entry.action, json.loads(entry.params)) == ("system.migrate", {"de": "0001", "vers": dbmod.head_revision()})
        assert audit.verify_chain(db).ok
    finally:
        db.close()
        db.get_bind().dispose()


# --- Disques de référence (CI) : l'index en base reproduit mmls, fls et icat ---------


@needs_disks
@pytest.mark.parametrize("image", ["disk-mbr.raw", "disk-gpt.raw", "disk-mbr.E01"])
def test_index_matches_sleuthkit(workspace, image):
    name = image.split(".")[0]
    _add(workspace, DISKS / image)
    analysis.analyze(workspace.db, workspace.actor("tech"), CASE, "E-01")
    _, parts = analysis.partitions(workspace.db, workspace.actor("tech"), CASE, "E-01")
    mmls = [l for l in (DISKS / f"{name}.mmls.txt").read_text(encoding="utf-8").splitlines() if l[:3].isdigit()]
    assert [p.mmls_line for p in parts] == mmls
    records = analysis.files(workspace.db, workspace.actor("tech"), CASE, "E-01")
    for _, start in (p for p in reference_partitions() if p[0] == name):
        part = next(p for p in parts if p.start == start)
        ours = sorted(r.fls_line for r in records if r.partition_id == part.id)
        ref = sorted((DISKS / f"{name}.p{start}.fls.txt").read_text(encoding="utf-8").splitlines())
        assert ours == ref
        icat = json.loads((DISKS / f"{name}.p{start}.icat.json").read_text(encoding="utf-8"))
        indexed = {
            f"{r.inode}\t{r.path}" + (f":{r.stream}" if r.stream else ""): r
            for r in records
            if r.partition_id == part.id and r.fls_line.startswith("r/r ") and not r.deleted
        }
        assert indexed.keys() == icat.keys()
        for key, rec in indexed.items():
            if icat[key]["size"] == rec.size:
                assert rec.sha256 == icat[key]["sha256"], key
            else:  # restitution incomplète (flux creux) : pas d'empreinte, erreur signalée
                assert rec.sha256 is None and "ne restitue plus rien" in rec.error, key


@needs_disks
def test_keyword_and_incoherent_extensions_on_every_filesystem(workspace):
    _add(workspace, DISKS / "disk-mbr.raw", "S-1")
    _add(workspace, DISKS / "disk-gpt.raw", "S-2")
    expected_incoherent = {
        rel for rel, i in corpus()["files"].items() if not i["extension_coherente"] and i["scenario"] == "conserve"
    }
    for label in ("E-01", "E-02"):
        analysis.analyze(workspace.db, workspace.actor("tech"), CASE, label)
        hits = analysis.search(workspace.db, workspace.actor("tech"), CASE, label, keyword="argus-canari-7731")
        # Sur NTFS, un petit fichier est stocké dans $MFT (contenu résident) : $MFT ressort aussi.
        assert sorted(h.file.path for h in hits if not h.file.path.startswith("$")) == ["procès-verbal.txt"] * 2
        flt = analysis.FileFilter(incoherent_only=True)
        found = analysis.files(workspace.db, workspace.actor("tech"), CASE, label, flt)
        # Les fichiers supprimés sont exclus : leurs blocs ont pu être repris (voir la phase 3).
        user_files = {r.path for r in found if not r.path.startswith("$") and not r.deleted}
        assert user_files == expected_incoherent
