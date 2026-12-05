"""Preuves : empreintes exactes, falsification et disparition détectées."""

from __future__ import annotations

import hashlib
import shutil

import pytest

from argus.core import audit
from argus.core.errors import ValidationError
from argus.services import evidence
from conftest import CASE, ewf_images


def digests(path):
    data = path.read_bytes()
    return hashlib.sha256(data).hexdigest(), hashlib.sha512(data).hexdigest()


def test_add_records_exact_hashes(workspace, fat16):
    raw, truth = fat16
    ev = evidence.add_evidence(workspace.db, workspace.actor("ope"), CASE, raw, "S-014", "Clé USB", "OPJ Diallo", "2026-11-30")
    sha256, sha512 = digests(raw)
    assert (ev.label, ev.format, ev.size) == ("E-01", "raw", truth["size"])
    assert (ev.sha256, ev.sha512) == (sha256, sha512)
    last = audit.last_entry(workspace.db)
    assert (last.action, last.evidence_label, last.outcome) == ("evidence.add", "E-01", "ok")
    assert sha256 in last.params, "les empreintes figurent dans le journal"


def test_duplicate_image_refused(workspace, fat16):
    raw, _ = fat16
    evidence.add_evidence(workspace.db, workspace.actor("ope"), CASE, raw, "S-014")
    with pytest.raises(ValidationError, match="déjà enregistrée"):
        evidence.add_evidence(workspace.db, workspace.actor("ope"), CASE, raw, "S-015")


def test_seal_number_required(workspace, fat16):
    with pytest.raises(ValidationError):
        evidence.add_evidence(workspace.db, workspace.actor("ope"), CASE, fat16[0], "  ")


def test_verify_intact(workspace, fat16):
    evidence.add_evidence(workspace.db, workspace.actor("ope"), CASE, fat16[0], "S-014")
    [result] = evidence.verify_evidence(workspace.db, workspace.actor("tech"), CASE)
    assert result.ok and result.actual_sha256 == result.expected_sha256


def test_one_modified_byte_is_detected(workspace, fat16, tmp_path):
    copy = tmp_path / "copie.raw"
    shutil.copyfile(fat16[0], copy)
    evidence.add_evidence(workspace.db, workspace.actor("ope"), CASE, copy, "S-014")
    data = bytearray(copy.read_bytes())
    data[1_000_000] ^= 0x01
    copy.write_bytes(bytes(data))

    [result] = evidence.verify_evidence(workspace.db, workspace.actor("tech"), CASE, "E-01")
    assert result.status == "compromise"
    last = audit.last_entry(workspace.db)
    assert (last.evidence_label, last.outcome) == ("E-01", "discordance")
    assert evidence.list_evidence(workspace.db, workspace.actor("tech"), CASE)[0].status == "compromise"


def test_missing_file_is_reported(workspace, fat16, tmp_path):
    copy = tmp_path / "copie.raw"
    shutil.copyfile(fat16[0], copy)
    evidence.add_evidence(workspace.db, workspace.actor("ope"), CASE, copy, "S-014")
    copy.unlink()
    [result] = evidence.verify_evidence(workspace.db, workspace.actor("tech"), CASE)
    assert result.status == "introuvable"


def test_labels_increment(workspace, fat16, tmp_path):
    copy = tmp_path / "autre.raw"
    copy.write_bytes(b"autre support" * 100)
    a = evidence.add_evidence(workspace.db, workspace.actor("ope"), CASE, fat16[0], "S-1")
    b = evidence.add_evidence(workspace.db, workspace.actor("ope"), CASE, copy, "S-2")
    assert (a.label, b.label) == ("E-01", "E-02")


@pytest.mark.skipif(not ewf_images(), reason="aucun E01 dans tests/data/ewf")
@pytest.mark.parametrize("image", ewf_images(), ids=lambda p: p.name)
def test_e01_records_acquisition_hashes(workspace, fat16, image):
    ev = evidence.add_evidence(workspace.db, workspace.actor("ope"), CASE, image, "S-020")
    assert ev.format == "ewf"
    assert ev.ewf_md5 == hashlib.md5(fat16[0].read_bytes()).hexdigest()
    assert ev.ewf_sha1 == hashlib.sha1(fat16[0].read_bytes()).hexdigest()
