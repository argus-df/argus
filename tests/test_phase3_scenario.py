"""Critère de passage de la phase 3, joué par la CLI : récupérer, consulter, extraire,
chaque accès étant habilité et journalisé, et rien n'étant présenté comme récupéré à tort."""

from __future__ import annotations

import hashlib
import json

import pytest

from conftest import DISKS, USER_PW, corpus, needs_disks
from test_phase1_scenario import argus
from test_phase2_scenario import CASE, setup_team


def test_operator_cannot_recover_technician_can(tmp_path, fat16):
    home = tmp_path / "espace"
    raw, truth = fat16
    setup_team(home)
    argus(home, "login", "sarr", input=f"{USER_PW}\n")
    argus(home, "evidence", "add", CASE, str(raw), "--scelle", "S-301")
    for args in (["recover", CASE, "E-01"], ["deleted", CASE, "E-01"], ["carved", CASE, "E-01"],
                 ["recycle-bin", CASE, "E-01"]):  # fmt: skip
        argus(home, "evidence", *args, code=3)
    argus(home, "logout")

    argus(home, "login", "fall", input=f"{USER_PW}\n")
    argus(home, "evidence", "analyze", CASE, "E-01")
    argus(home, "evidence", "deleted", CASE, "E-01", code=4)  # pas encore de récupération
    assert "Récupération" in argus(home, "evidence", "recover", CASE, "E-01")
    [row] = json.loads(argus(home, "evidence", "deleted", CASE, "E-01", "--json"))
    secret = next(f for f in truth["files"] if f["deleted"])
    assert (row["chemin"], row["etat"], row["sha256"]) == ("_ECRET.DOC", "intact", secret["sha256"])
    assert row["confiance"] == "faible" and row["methode"]
    assert json.loads(argus(home, "evidence", "deleted", CASE, "E-01", "--etat", "partiel", "--json")) == []

    log = json.loads(argus(home, "audit", "log", "--dossier", CASE, "--limite", "200", "--json"))
    actions = {(e["actor"], e["action"], e["outcome"]) for e in log}
    assert {("sarr", "evidence.recover", "refuse"), ("fall", "evidence.recover", "ok")} <= actions
    assert json.loads(argus(home, "audit", "verify", "--json"))["ok"]


@needs_disks
@pytest.mark.parametrize("image", ["disk-mbr.E01", "disk-gpt.raw"])
def test_recover_disk_end_to_end(tmp_path, image):
    home = tmp_path / "espace"
    setup_team(home)
    argus(home, "login", "fall", input=f"{USER_PW}\n")
    argus(home, "evidence", "add", CASE, str(DISKS / image), "--scelle", "S-302")
    argus(home, "evidence", "analyze", CASE, "E-01")
    argus(home, "evidence", "recover", CASE, "E-01")
    truth = corpus()

    carved = json.loads(argus(home, "evidence", "carved", CASE, "E-01", "--json"))
    originals = {i["sha256"]: rel for rel, i in truth["files"].items()}
    for c in carved:
        if c["etat"] == "recupere":
            assert c["sha256"] in originals and c["confiance"] in ("elevee", "moyenne")
        else:
            assert c["sha256"] not in originals and c["confiance"] == "faible"
    jpeg = next(c for c in carved if c["etat"] == "recupere" and c["type"] == "jpeg")
    out = tmp_path / "sortie"
    argus(home, "evidence", "extract-carved", CASE, "E-01", str(jpeg["id"]), "--vers", str(out))
    [extracted] = [p for p in out.iterdir() if p.suffix == ".jpg"]
    assert hashlib.sha256(extracted.read_bytes()).hexdigest() == truth["files"]["photos/plage.jpg"]["sha256"]

    bins = json.loads(argus(home, "evidence", "recycle-bin", CASE, "E-01", "--json"))
    assert {b["chemin_origine"] for b in bins} == {e["chemin_origine"] for e in truth["corbeille"].values()}
    assert all(b["supprime_le"].startswith("2026-12-01T") and b["contenu_id"] for b in bins)

    argus(home, "evidence", "export", CASE, "E-01", "--vers", str(tmp_path / "export.json"))
    doc = json.loads((tmp_path / "export.json").read_text(encoding="utf-8"))
    assert doc["format"] == "argus-analyse-v2" and doc["recuperation"]["carving"]
    assert json.loads(argus(home, "audit", "verify", "--json"))["ok"]
