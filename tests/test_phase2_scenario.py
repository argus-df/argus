"""Critère de passage de la phase 2, joué par la CLI : analyser, explorer, extraire,
rechercher et exporter, chaque accès étant habilité et journalisé."""

from __future__ import annotations

import hashlib
import json

import pytest

from conftest import ADMIN_PW, DISKS, KEY_PP, USER_PW, corpus, needs_disks
from test_phase1_scenario import argus

CASE = "CASE-2026-002"


def setup_team(home):
    argus(home, "init", "--admin", "admin", "--nom", "Administrateur", input=f"{ADMIN_PW}\n{ADMIN_PW}\n{KEY_PP}\n{KEY_PP}\n")
    argus(home, "login", "admin", input=f"{ADMIN_PW}\n")
    argus(home, "user", "add", "sarr", "--nom", "Fatou Sarr", "--niveau", "1", input=f"{USER_PW}\n{USER_PW}\n")
    argus(home, "user", "add", "fall", "--nom", "Awa Fall", "--niveau", "2", input=f"{USER_PW}\n{USER_PW}\n")
    argus(home, "case", "create", CASE, "--titre", "Escroquerie en ligne", "--reference", "Réquisition 7/2026")
    argus(home, "case", "assign", CASE, "sarr")
    argus(home, "case", "assign", CASE, "fall")
    argus(home, "logout")


def test_operator_registers_technician_analyzes(tmp_path, fat16):
    home = tmp_path / "espace"
    raw, _ = fat16
    setup_team(home)

    # L'opérateur (L1) enregistre la preuve mais ne peut pas l'explorer.
    argus(home, "login", "sarr", input=f"{USER_PW}\n")
    argus(home, "evidence", "add", CASE, str(raw), "--scelle", "S-201")
    for args in (["analyze", CASE, "E-01"], ["files", CASE, "E-01"], ["partitions", CASE, "E-01"]):
        argus(home, "evidence", *args, code=3)
    argus(home, "logout")

    # Le technicien (L2) analyse, explore, extrait, recherche et exporte.
    argus(home, "login", "fall", input=f"{USER_PW}\n")
    argus(home, "evidence", "files", CASE, "E-01", code=4)  # pas encore analysée
    assert "Analyse" in argus(home, "evidence", "analyze", CASE, "E-01")
    parts = json.loads(argus(home, "evidence", "partitions", CASE, "E-01", "--json"))
    assert parts["table"] is None and parts["partitions"][0]["systeme_de_fichiers"] == "FAT16"
    files = json.loads(argus(home, "evidence", "files", CASE, "E-01", "--json"))
    by_path = {f["chemin"]: f for f in files}
    assert by_path["NOTES.TXT"]["extension_coherente"] is False
    deleted = json.loads(argus(home, "evidence", "files", CASE, "E-01", "--supprimes", "--json"))
    assert [f["chemin"] for f in deleted] == ["_ECRET.DOC"]
    detail = json.loads(argus(home, "evidence", "file", CASE, "E-01", str(by_path["RAPPORT.TXT"]["id"]), "--json"))
    assert detail["modifie"].endswith("Z") and detail["sha256"]

    out_dir = tmp_path / "extractions"
    argus(home, "evidence", "extract", CASE, "E-01", str(by_path["RAPPORT.TXT"]["id"]), "--vers", str(out_dir))
    [extracted] = [p for p in out_dir.iterdir() if not p.name.endswith(".json")]
    assert hashlib.sha256(extracted.read_bytes()).hexdigest() == by_path["RAPPORT.TXT"]["sha256"]

    hits = json.loads(argus(home, "evidence", "search", CASE, "E-01", "--mot-cle", "liste", "--json"))
    assert [h["chemin"] for h in hits] == ["DOSSIER/LISTE.CSV"]
    argus(home, "evidence", "export", CASE, "E-01", "--vers", str(tmp_path / "analyse.json"))
    assert json.loads((tmp_path / "analyse.json").read_text(encoding="utf-8"))["format"] == "argus-analyse-v2"

    # Le journal du dossier retrace chaque accès, refus compris, et la chaîne est intacte.
    log = json.loads(argus(home, "audit", "log", "--dossier", CASE, "--limite", "100", "--json"))
    actions = {(e["actor"], e["action"], e["outcome"]) for e in log}
    assert {("sarr", "evidence.analyze", "refuse"), ("fall", "evidence.analyze", "ok"),
            ("fall", "evidence.extract", "ok"), ("fall", "evidence.export", "ok")} <= actions  # fmt: skip
    assert json.loads(argus(home, "audit", "verify", "--json"))["ok"]


@needs_disks
@pytest.mark.parametrize("image", ["disk-mbr.E01", "disk-gpt.raw"])
def test_disk_with_partitions(tmp_path, image):
    home = tmp_path / "espace"
    setup_team(home)
    argus(home, "login", "fall", input=f"{USER_PW}\n")
    argus(home, "evidence", "add", CASE, str(DISKS / image), "--scelle", "S-300")
    argus(home, "evidence", "analyze", CASE, "E-01")
    parts = json.loads(argus(home, "evidence", "partitions", CASE, "E-01", "--json"))
    systems = [p["systeme_de_fichiers"] for p in parts["partitions"] if p["nature"] == "allouee"]
    assert systems == (["FAT32", "NTFS"] if image.startswith("disk-mbr") else ["Ext4", "exFAT"])
    photos = json.loads(argus(home, "evidence", "files", CASE, "E-01", "--type", "jpeg", "--json"))
    vacances = [f for f in photos if f["chemin"] == "photos/vacances.jpg"]
    assert len(vacances) == 2
    for f in vacances:
        assert f["exif"]["gps_latitude"] == corpus()["exif"]["gps_latitude"]
