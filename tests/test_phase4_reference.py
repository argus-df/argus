"""Phase 4 : chronologie mesurée sur les disques de référence (FAT32, NTFS, ext4, exFAT).

Références :

- `mactime` de The Sleuth Kit (même version que celle embarquée par pytsk3),
  appliqué en CI au body de `fls -m`, dates en UTC ;
- les dates connues du corpus (make_corpus.py) : date de modification de
  chaque fichier, date de mise à la corbeille inscrite dans les fichiers $I.

`mactime` lit le format body, à la seconde ; ARGUS regroupe à la nanoseconde.
La comparaison ramène donc chaque événement d'ARGUS à sa seconde : pour chaque
entrée et chaque seconde, les lettres « macb » doivent être exactement celles
de `mactime`, sans ligne en plus ni en moins.

Date absente : quand une entrée a au moins une date, `mactime` publie celles
qui valent 0 (le « c » de FAT, qui n'existe pas) sur une ligne datée
« 0000-00-00 ». ARGUS n'en fait pas un événement : une date absente n'est pas
un instant. Ces lignes sont comparées à part, aux dates nulles de l'index.
"""

from __future__ import annotations

import csv
from collections import defaultdict
from datetime import datetime

import pytest
from sqlalchemy import select

from argus.core.models import FileRecord
from argus.forensics import timeline as tl
from argus.services import analysis, evidence, recovery
from argus.services import timeline as svc
from conftest import CASE, DISKS, corpus, needs_disks, reference_partitions

pytestmark = needs_disks
NS = tl.NS
DISKS_UNDER_TEST = ["disk-mbr.E01", "disk-gpt.raw"]


def _build(ws, image, source_tz="UTC", recover=False):
    evidence.add_evidence(ws.db, ws.actor("ope"), CASE, DISKS / image, "S-500")
    analysis.analyze(ws.db, ws.actor("tech"), CASE, "E-01")
    if recover:  # les dates de mise à la corbeille viennent de la récupération (phase 3)
        recovery.recover(ws.db, ws.actor("tech"), CASE, "E-01")
    return svc.build(ws.db, ws.actor("tech"), CASE, "UTC", source_tz)


ABSENT = "0000-00-00T00:00:00Z"


def _mactime(path) -> tuple[dict[tuple, str], dict[tuple, str]]:
    """mactime -d -y -z UTC → ({(seconde, nom, inode, taille, mode, uid, gid): "macb"}, {dates absentes})."""
    rows, absent, date = {}, {}, None
    with open(path, encoding="utf-8", newline="") as f:
        for rec in csv.reader(f):
            if not rec or rec[0] == "Date":
                continue
            date = rec[0] or date  # une date vide reprend celle de la ligne précédente
            size, macb, mode, uid, gid, meta, name = rec[1:8]
            entry = (name, meta, int(size), mode, int(uid), int(gid))
            if date == ABSENT:
                assert entry not in absent, f"ligne mactime en double : {rec}"
                absent[entry] = macb
                continue
            key = (int(datetime.fromisoformat(date.replace("Z", "+00:00")).timestamp()), *entry)
            assert key not in rows, f"ligne mactime en double : {rec}"
            rows[key] = macb
    return rows, absent


def _absent_dates(ws, part_id) -> dict[tuple, str]:
    """Dates nulles de l'index, pour les entrées qui ont au moins une date (règle de mactime)."""
    out = {}
    for r in ws.db.scalars(select(FileRecord).where(FileRecord.partition_id == part_id)):
        suffix = (" (deleted-realloc)" if r.realloc else " (deleted)") if r.deleted else ""
        times = {"m": r.mtime_ns, "a": r.atime_ns, "c": r.ctime_ns, "b": r.crtime_ns}
        if any(times.values()) and not all(times.values()):
            name = "/" + r.path + (f":{r.stream}" if r.stream else "") + suffix
            out[(name, r.inode, r.size, r.mode, r.uid, r.gid)] = "".join(k if not v else "." for k, v in times.items())
    return out


def _ours(ws, events) -> dict[tuple, str]:
    letters: dict[tuple, set] = defaultdict(set)
    for e in events:
        if e.source == tl.SOURCE_RECYCLE:
            continue
        rec = ws.db.get(FileRecord, e.file_id)
        name = "/" + e.path + (" ($FILE_NAME)" if e.source == tl.SOURCE_FN else "")
        if rec.deleted:
            name += " (deleted-realloc)" if rec.realloc else " (deleted)"
        key = (e.ts_ns // NS, name, e.inode, e.size, e.mode, e.uid, e.gid)
        letters[key] |= {c for c in e.macb if c != "."}
    return {k: "".join(c if c in v else "." for c in tl.MACB) for k, v in letters.items()}


@pytest.mark.parametrize("image", DISKS_UNDER_TEST)
def test_timeline_matches_mactime(workspace, image):
    _build(workspace, image)
    view = svc.events(workspace.db, workspace.actor("tech"), CASE)
    name = image.split(".")[0]
    compared = 0
    for disk, start in reference_partitions():
        if disk != name:
            continue
        part = _partition(workspace, start)
        part_events = [e for e in view.events if e.partition_addr == part.addr]
        (ref, ref_absent), ours = _mactime(DISKS / f"{disk}.p{start}.mactime.csv"), _ours(workspace, part_events)
        assert _absent_dates(workspace, part.id) == ref_absent, f"{disk} p{start} : dates absentes"
        missing = sorted(set(ref) - set(ours))[:5]
        extra = sorted(set(ours) - set(ref))[:5]
        assert not missing and not extra, f"{disk} p{start} : absents d'ARGUS {missing} ; en trop {extra}"
        diff = [(k, ours[k], ref[k]) for k in ref if ours[k] != ref[k]]
        assert not diff, f"{disk} p{start} : lettres macb différentes {diff[:5]}"
        compared += len(ref)
    assert compared > 100


def _partition(ws, start):
    from argus.core.models import PartitionRecord

    return ws.db.scalar(select(PartitionRecord).where(PartitionRecord.start == start).order_by(PartitionRecord.id.desc()))


@pytest.mark.parametrize("image", DISKS_UNDER_TEST)
def test_index_keeps_the_full_body(workspace, image):
    """L'index en base restitue le body de fls -m entier, lignes « ($FILE_NAME) » comprises."""
    from argus.core.models import PartitionRecord

    _build(workspace, image)
    name = image.split(".")[0]
    for disk, start in reference_partitions():
        if disk != name:
            continue
        part = workspace.db.scalar(select(PartitionRecord).where(PartitionRecord.start == start))
        records = workspace.db.scalars(select(FileRecord).where(FileRecord.partition_id == part.id).order_by(FileRecord.id))
        ours = [line for r in records for line in ([r.fn_body_line] if r.fn_body_line else []) + [r.body_line]]
        ref = (DISKS / f"{disk}.p{start}.body.txt").read_text(encoding="utf-8").splitlines()
        assert sorted(ours) == sorted(ref), f"{disk} p{start}"
        assert part.local_time == (part.fs_type in ("FAT32", "exFAT"))


@pytest.mark.parametrize("image", DISKS_UNDER_TEST)
def test_known_dates_are_found_on_every_filesystem(workspace, image):
    truth = corpus()
    _build(workspace, image, recover=True)
    view = svc.events(workspace.db, workspace.actor("tech"), CASE)
    by_fs = defaultdict(list)
    for e in view.events:
        by_fs[e.fs_type].append(e)
    assert len(by_fs) == 2
    for fs_type, events in by_fs.items():
        modified = {e.path for e in events if e.ts_ns == truth["mtime"] * NS and e.macb[0] == "m"}
        kept = {rel for rel, info in truth["files"].items() if info["scenario"] == "conserve"}
        assert kept <= modified, f"{fs_type} : date de modification absente pour {sorted(kept - modified)}"
        # Mise à la corbeille : date inscrite dans chaque $I, en UTC.
        recycled = {(e.path, e.ts_ns) for e in events if e.source == tl.SOURCE_RECYCLE}
        expected = {(info["chemin_origine"], info["supprime_le"] * NS) for info in truth["corbeille"].values()}
        assert recycled == expected, fs_type
        # Dates $FILE_NAME : NTFS seulement.
        assert any(e.source == tl.SOURCE_FN for e in events) == (fs_type == "NTFS")
        assert {e.source for e in events} - {tl.SOURCE_RECYCLE, tl.SOURCE_FN} == {"SI" if fs_type == "NTFS" else "FS"}


def test_device_zone_shifts_only_fat_and_exfat(workspace):
    truth = corpus()
    _build(workspace, "disk-mbr.raw", source_tz="Europe/Paris")
    run2 = svc.build(workspace.db, workspace.actor("tech"), CASE, "Europe/Paris", "Europe/Paris")
    events = svc.events(workspace.db, workspace.actor("tech"), CASE).events
    mtime = truth["mtime"] * NS
    for fs_type, shift in (("FAT32", -3600), ("NTFS", 0)):
        hits = {e.ts_ns - mtime for e in events if e.fs_type == fs_type and e.path == "rapport.txt" and e.macb[0] == "m" and e.source != tl.SOURCE_FN}
        assert hits == {shift * NS}, fs_type
    report = next(e for e in events if e.source == tl.SOURCE_SI and e.path == "rapport.txt" and e.macb[0] == "m")
    assert tl.format_local(report.ts_ns, tl.zone(run2.display_tz)) == "2026-11-30T11:00:00+01:00"
