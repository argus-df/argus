"""EF-61 : services ajoutés pour l'interface (détail d'un fichier, lecture hexadécimale) et mise en forme."""

from __future__ import annotations

import hashlib
import json

import pytest

from argus.core import audit
from argus.core.errors import PermissionDenied, ValidationError
from argus.gui.hexdump import format_hex
from argus.services import analysis, evidence, recovery
from conftest import CASE


def _ready(ws, raw, recover=False):
    evidence.add_evidence(ws.db, ws.actor("ope"), CASE, raw, "S-600")
    analysis.analyze(ws.db, ws.actor("tech"), CASE, "E-01")
    if recover:
        recovery.recover(ws.db, ws.actor("tech"), CASE, "E-01")
    return {f.path: f for f in analysis.files(ws.db, ws.actor("tech"), CASE, "E-01")}


def test_format_hex_matches_hexdump_layout():
    data = bytes(range(0x41, 0x41 + 20)) + b"\x00\xff\n"
    assert format_hex(data, 0x1000).splitlines() == [
        "00001000  41 42 43 44 45 46 47 48  49 4a 4b 4c 4d 4e 4f 50  |ABCDEFGHIJKLMNOP|",
        "00001010  51 52 53 54 00 ff 0a                              |QRST...|",
    ]
    assert format_hex(b"") == ""


def test_read_content_pages_rebuild_the_exact_file(workspace, fat16):
    raw, truth = fat16
    rec = _ready(workspace, raw)["PHOTO.JPG"]
    expected = next(f for f in truth["files"] if f["path"] == "/PHOTO.JPG")
    tech = workspace.actor("tech")
    pages = [analysis.read_content(workspace.db, tech, CASE, "E-01", rec.id, off, 4096) for off in (0, 4096, 8192)]
    assert [(p.offset, len(p.data), p.size) for p in pages] == [(0, 4096, 5000), (4096, 904, 5000), (8192, 0, 5000)]
    content = b"".join(p.data for p in pages)
    assert hashlib.sha256(content).hexdigest() == expected["sha256"] == rec.sha256
    assert content.startswith(b"\xff\xd8\xff")

    # Chaque lecture est journalisée avec sa position et sa longueur (EF-13).
    last = audit.last_entry(workspace.db)
    params = json.loads(last.params)
    assert (last.action, last.outcome, last.evidence_label) == ("evidence.browse", "ok", "E-01")
    assert (params["vue"], params["fichier"], params["offset"], params["longueur"], params["lus"]) == ("hexadecimal", rec.id, 8192, 4096, 0)


def test_read_content_limits_and_entry_types(workspace, fat16):
    records = _ready(workspace, fat16[0])
    tech = workspace.actor("tech")
    rec = records["RAPPORT.TXT"]
    for offset, length in ((-1, 16), (0, 0), (0, analysis.PAGE_MAX + 1)):
        with pytest.raises(ValidationError, match="hors limites"):
            analysis.read_content(workspace.db, tech, CASE, "E-01", rec.id, offset, length)
    with pytest.raises(ValidationError, match="pas de contenu lisible"):
        analysis.read_content(workspace.db, tech, CASE, "E-01", records["DOSSIER"].id)
    assert audit.last_entry(workspace.db).outcome == "echec"


@pytest.mark.parametrize("username", ["ope", "outsider", "admin", None])
def test_read_content_and_file_info_are_refused_below_l2(workspace, fat16, username):
    rec = _ready(workspace, fat16[0])["RAPPORT.TXT"]
    actor = workspace.actor(username) if username else None
    for call in (analysis.read_content, analysis.file_info):
        with pytest.raises(PermissionDenied):
            call(workspace.db, actor, CASE, "E-01", rec.id)
        last = audit.last_entry(workspace.db)
        assert (last.action, last.outcome) == ("evidence.browse", "refuse")


def test_deleted_file_carries_its_recovery_state(workspace, fat16):
    raw, truth = fat16
    records = _ready(workspace, raw, recover=True)
    secret = records["_ECRET.DOC"]
    info = analysis.file_info(workspace.db, workspace.actor("tech"), CASE, "E-01", secret.id)
    assert info.record.deleted and info.partition.fs_type == "FAT16"
    assert (info.recovery_state.state, info.recovery_state.confidence) == ("intact", "faible")
    page = analysis.read_content(workspace.db, workspace.actor("tech"), CASE, "E-01", secret.id, 0, 65536)
    expected = next(f for f in truth["files"] if f["deleted"])
    assert hashlib.sha256(page.data).hexdigest() == expected["sha256"]
    assert analysis.file_info(workspace.db, workspace.actor("tech"), CASE, "E-01", records["RAPPORT.TXT"].id).recovery_state is None
