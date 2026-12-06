"""Phase 4 : service de chronologie (construction, filtres, fuseaux, export, habilitations, journal)."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os

import pytest

from argus.core import audit, authz
from argus.core.errors import NotFound, PermissionDenied, ValidationError
from argus.forensics import timeline as tl
from argus.services import analysis, cases, evidence
from argus.services import timeline as svc
from conftest import CASE

NS = tl.NS
F = svc.EventFilter


def _ready(ws, raw, tz="UTC", source_tz=None):
    evidence.add_evidence(ws.db, ws.actor("ope"), CASE, raw, "S-400")
    analysis.analyze(ws.db, ws.actor("tech"), CASE, "E-01")
    return svc.build(ws.db, ws.actor("tech"), CASE, tz, source_tz)


def _paths(view) -> list[tuple[str, str]]:
    return [(e.path, e.macb) for e in view.events]


# --- Construction ------------------------------------------------------------------


def test_build_records_sources_and_journal(workspace, fat16):
    raw, truth = fat16
    run = _ready(workspace, raw)
    sources = json.loads(run.sources)
    assert [(s["preuve"], s["sha256_image"], s["heure_locale"]) for s in sources] == [
        ("E-01", hashlib.sha256(raw.read_bytes()).hexdigest(), ["-1:FAT16"])
    ]
    assert (run.display_tz, run.source_tz) == ("UTC", "UTC")
    summary = json.loads(run.summary)
    last = audit.last_entry(workspace.db)
    assert (last.action, last.outcome) == ("timeline.build", "ok")
    params = json.loads(last.params)
    assert params["chronologie"] == run.id and params["evenements"] == summary["evenements"] > 0
    assert summary["par_source"] == {"FS": summary["evenements"]}  # FAT : ni $FILE_NAME ni corbeille

    view = svc.events(workspace.db, workspace.actor("tech"), CASE)
    assert view.total == summary["evenements"] and all(e.local_time for e in view.events)
    assert [e.ts_ns for e in view.events] == sorted(e.ts_ns for e in view.events)
    report = next(e for e in view.events if e.path == "RAPPORT.TXT" and "m" in e.macb)
    assert (report.ts_ns, report.macb) == (int(1773570600) * NS, "m..b")  # 2026-03-15T10:30:00Z


def test_device_zone_converts_fat_times(workspace, fat16):
    run = _ready(workspace, fat16[0], tz="Africa/Dakar", source_tz="Europe/Paris")
    assert (run.display_tz, run.source_tz) == ("Africa/Dakar", "Europe/Paris")
    view = svc.events(workspace.db, workspace.actor("tech"), CASE, F(path="RAPPORT.TXT", types=("m",)))
    [event] = view.events
    # 10:30 à l'heure de Paris (UTC+1 le 15 mars) : 09:30 UTC, affiché 09:30 à Dakar et 10:30 à Paris.
    assert tl.format_utc(event.ts_ns) == "2026-03-15T09:30:00Z"
    assert tl.format_local(event.ts_ns, view.zone) == "2026-03-15T09:30:00+00:00"
    paris = svc.events(workspace.db, workspace.actor("tech"), CASE, F(path="RAPPORT.TXT", types=("m",)), tz="Europe/Paris")
    assert tl.format_local(paris.events[0].ts_ns, paris.zone) == "2026-03-15T10:30:00+01:00"
    assert "Europe/Paris" in event.description


def test_build_needs_an_analysed_evidence(workspace, fat16):
    with pytest.raises(NotFound, match="Aucune preuve analysée"):
        svc.build(workspace.db, workspace.actor("tech"), CASE)
    evidence.add_evidence(workspace.db, workspace.actor("ope"), CASE, fat16[0], "S-401")
    with pytest.raises(NotFound, match="Aucune preuve analysée"):
        svc.build(workspace.db, workspace.actor("tech"), CASE)
    with pytest.raises(NotFound, match="timeline build"):
        svc.events(workspace.db, workspace.actor("tech"), CASE)


def test_unknown_zone_is_refused_and_journaled(workspace, fat16):
    evidence.add_evidence(workspace.db, workspace.actor("ope"), CASE, fat16[0], "S-402")
    analysis.analyze(workspace.db, workspace.actor("tech"), CASE, "E-01")
    with pytest.raises(ValidationError, match="Fuseau inconnu"):
        svc.build(workspace.db, workspace.actor("tech"), CASE, "Dakar")
    assert (audit.last_entry(workspace.db).action, audit.last_entry(workspace.db).outcome) == ("timeline.build", "echec")


# --- Filtres (EF-41) ---------------------------------------------------------------


def test_filters_by_period_type_path_and_state(workspace, fat16):
    _ready(workspace, fat16[0])
    tech = workspace.actor("tech")
    every = svc.events(workspace.db, tech, CASE).events
    day = svc.events(workspace.db, tech, CASE, F(since="2026-03-15", until="2026-03-15")).events
    assert day == every  # toutes les dates de l'image FAT16 tombent le 15 mars 2026
    assert svc.events(workspace.db, tech, CASE, F(since="2026-03-16")).events == []
    morning = svc.events(workspace.db, tech, CASE, F(until="2026-03-15T10:29")).events
    assert morning and all(e.macb == ".a.." for e in morning)  # accès : date seule, minuit
    assert svc.events(workspace.db, tech, CASE, F(since="2026-03-15T10:30", until="2026-03-15T10:30")).events == [
        e for e in every if e.macb != ".a.."
    ]
    accesses = svc.events(workspace.db, tech, CASE, F(types=("a",))).events
    assert accesses and all(e.macb[1] == "a" for e in accesses)
    both = svc.events(workspace.db, tech, CASE, F(types=("a", "m"))).events
    assert len(both) == len(every)
    docs = svc.events(workspace.db, tech, CASE, F(path="/DOSSIER/*")).events
    assert {e.path for e in docs} == {"DOSSIER/LISTE.CSV"}
    assert {e.path for e in svc.events(workspace.db, tech, CASE, F(path="rapport")).events} == {"RAPPORT.TXT"}
    deleted = svc.events(workspace.db, tech, CASE, F(deleted_only=True)).events
    assert {e.path for e in deleted} == {"_ECRET.DOC"}
    assert svc.events(workspace.db, tech, CASE, F(evidence="E-02")).events == []
    assert svc.events(workspace.db, tech, CASE, F(sources=("FN",))).events == []
    assert len(svc.events(workspace.db, tech, CASE, limit=3).events) == 3


@pytest.mark.parametrize("flt", [F(types=("x",)), F(sources=("MFT",)), F(since="15/03/2026")])
def test_invalid_filters_are_refused(workspace, fat16, flt):
    _ready(workspace, fat16[0])
    with pytest.raises(ValidationError):
        svc.events(workspace.db, workspace.actor("tech"), CASE, flt)


# --- Export CSV ----------------------------------------------------------------------


def _read_csv(path) -> list[dict]:
    return list(csv.DictReader(io.StringIO(path.read_bytes().decode("utf-8-sig"))))


def test_export_is_read_only_traced_and_never_overwrites(workspace, fat16, tmp_path):
    _ready(workspace, fat16[0], tz="Europe/Paris")
    dest = tmp_path / "sortie" / "chronologie.csv"
    result = svc.export_csv(workspace.db, workspace.actor("tech"), CASE, dest, F(types=("m",)))
    assert result.path == dest and not os.access(dest, os.W_OK) and not os.access(result.provenance_path, os.W_OK)
    rows = _read_csv(dest)
    assert list(rows[0]) == svc.CSV_COLUMNS and len(rows) == result.count
    assert all("m" in r["macb"] and r["date"].endswith("+01:00") and r["heure_locale_convertie"] == "oui" for r in rows)
    assert hashlib.sha256(dest.read_bytes()).hexdigest() == result.sha256
    prov = json.loads(result.provenance_path.read_text(encoding="utf-8"))
    assert prov["fichier"] == {"nom": dest.name, "sha256": result.sha256, "evenements": len(rows), "colonnes": svc.CSV_COLUMNS}
    assert prov["fuseau_affichage"] == "Europe/Paris" and prov["filtres"] == {"types": ["m"]}
    assert prov["chronologie"]["sources"][0]["sha256_image"] and prov["export"]["par"] == "tech"
    last = audit.last_entry(workspace.db)
    assert (last.action, json.loads(last.params)["sha256"]) == ("timeline.export", result.sha256)
    with pytest.raises(ValidationError, match="rien n'est écrasé"):
        svc.export_csv(workspace.db, workspace.actor("tech"), CASE, dest)


def test_export_is_reproducible(workspace, fat16, tmp_path):
    _ready(workspace, fat16[0], tz="Africa/Dakar")
    tech = workspace.actor("tech")
    first = svc.export_csv(workspace.db, tech, CASE, tmp_path / "a.csv")
    svc.build(workspace.db, tech, CASE, "Africa/Dakar")
    second = svc.export_csv(workspace.db, tech, CASE, tmp_path / "b.csv")
    analysis.analyze(workspace.db, tech, CASE, "E-01")
    svc.build(workspace.db, tech, CASE, "Africa/Dakar")
    third = svc.export_csv(workspace.db, tech, CASE, tmp_path / "c.csv")
    assert first.sha256 == second.sha256 == third.sha256


# --- Habilitations ------------------------------------------------------------------

ACTIONS = {
    "build": lambda ws, a: svc.build(ws.db, a, CASE),
    "show": lambda ws, a: svc.events(ws.db, a, CASE),
    "export": lambda ws, a: svc.export_csv(ws.db, a, CASE, ws.paths.home / "sortie.csv"),
}


@pytest.mark.parametrize("action", sorted(ACTIONS))
@pytest.mark.parametrize("username", ["admin", "ope", "outsider", None])
def test_timeline_refused_below_l2_or_unassigned(workspace, fat16, action, username):
    _ready(workspace, fat16[0])
    actor = workspace.actor(username) if username else None
    with pytest.raises(PermissionDenied) as exc:
        ACTIONS[action](workspace, actor)
    if username == "outsider":
        assert str(exc.value) == authz.UNKNOWN_CASE
    assert audit.last_entry(workspace.db).outcome == "refuse"
    assert not (workspace.paths.home / "sortie.csv").exists()


def test_closed_case_timeline_is_readable_but_frozen(workspace, fat16, tmp_path):
    _ready(workspace, fat16[0])
    approval = cases.request_close(workspace.db, workspace.actor("expert"), CASE)
    cases.approve(workspace.db, workspace.actor("expert2"), approval.id)
    assert svc.events(workspace.db, workspace.actor("tech"), CASE).events
    assert svc.export_csv(workspace.db, workspace.actor("tech"), CASE, tmp_path / "x.csv").count
    with pytest.raises(PermissionDenied, match="lecture seule"):
        svc.build(workspace.db, workspace.actor("tech"), CASE)
    assert audit.verify_chain(workspace.db).ok
