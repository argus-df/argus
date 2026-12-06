"""Critère de passage de la phase 4, joué par la CLI : construire la chronologie dans un
fuseau déclaré, la filtrer, l'exporter en CSV, chaque accès étant habilité et journalisé."""

from __future__ import annotations

import csv
import hashlib
import io
import json

from conftest import USER_PW
from test_phase1_scenario import argus
from test_phase2_scenario import CASE, setup_team


def test_operator_cannot_build_technician_can(tmp_path, fat16):
    home = tmp_path / "espace"
    setup_team(home)
    argus(home, "login", "sarr", input=f"{USER_PW}\n")
    argus(home, "evidence", "add", CASE, str(fat16[0]), "--scelle", "S-401")
    out = tmp_path / "chrono.csv"
    for args in (["build", CASE], ["show", CASE], ["export", CASE, "--vers", str(out)]):
        argus(home, "timeline", *args, code=3)
    argus(home, "logout")

    argus(home, "login", "fall", input=f"{USER_PW}\n")
    argus(home, "timeline", "build", CASE, code=4)  # aucune preuve analysée
    argus(home, "evidence", "analyze", CASE, "E-01")
    argus(home, "timeline", "build", CASE, "--tz", "Afrique", code=2)
    text = argus(home, "timeline", "build", CASE, "--tz", "Africa/Dakar", "--fuseau-source", "Europe/Paris")
    assert "Chronologie" in text and "Europe/Paris" in text

    rows = json.loads(argus(home, "timeline", "show", CASE, "--type", "m", "--chemin", "RAPPORT*", "--json"))
    assert [(r["chemin"], r["date"], r["date_utc"]) for r in rows] == [
        ("/RAPPORT.TXT", "2026-03-15T09:30:00+00:00", "2026-03-15T09:30:00Z")
    ]
    paris = json.loads(argus(home, "timeline", "show", CASE, "--chemin", "RAPPORT*", "--type", "m", "--tz", "Europe/Paris", "--json"))
    assert paris[0]["date"] == "2026-03-15T10:30:00+01:00"
    deleted = json.loads(argus(home, "timeline", "show", CASE, "--supprimes", "--json"))
    assert {r["chemin"] for r in deleted} == {"/_ECRET.DOC"} and all(r["supprime"] for r in deleted)
    assert json.loads(argus(home, "timeline", "show", CASE, "--depuis", "2026-03-16", "--json")) == []
    argus(home, "timeline", "show", CASE, "--type", "x", code=2)

    out = tmp_path / "chrono.csv"
    text = argus(home, "timeline", "export", CASE, "--vers", str(out), "--depuis", "2026-03-15T09:30")
    data = out.read_bytes()
    assert hashlib.sha256(data).hexdigest() in text
    rows = list(csv.DictReader(io.StringIO(data.decode("utf-8-sig"))))
    assert rows and all(r["date"] >= "2026-03-15T09:30" and r["heure_locale_convertie"] == "oui" for r in rows)
    argus(home, "timeline", "export", CASE, "--vers", str(out), code=2)  # jamais d'écrasement

    log = json.loads(argus(home, "audit", "log", "--dossier", CASE, "--limite", "200", "--json"))
    actions = {(e["actor"], e["action"], e["outcome"]) for e in log}
    assert {("sarr", "timeline.build", "refuse"), ("fall", "timeline.build", "ok"), ("fall", "timeline.export", "ok")} <= actions
    assert json.loads(argus(home, "audit", "verify", "--json"))["ok"]
