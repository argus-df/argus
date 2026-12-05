"""Phase 0 : The Sleuth Kit lit une image RAW et retrouve la vérité terrain."""

from __future__ import annotations

import hashlib

import pytsk3

from argus.forensics.filesystem import iter_entries
from argus.forensics.image import open_image


def sha256_file(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def tsk_path(truth_path: str, deleted: bool) -> str:
    # En FAT, le premier caractère d'un nom supprimé est perdu ; TSK le remplace par « _ ».
    if not deleted:
        return truth_path
    head, _, name = truth_path.rpartition("/")
    return f"{head}/_{name[1:]}"


def test_generation_is_deterministic(fat16, tmp_path):
    from conftest import _load_generator

    image, truth = fat16
    _load_generator().main(tmp_path)
    assert sha256_file(tmp_path / "fat16.raw") == truth["sha256"] == sha256_file(image)


def test_filesystem_detected(fat16):
    image, _ = fat16
    fs = pytsk3.FS_Info(open_image(image))
    assert fs.info.ftype == pytsk3.TSK_FS_TYPE_FAT16


def test_listing_matches_truth(fat16):
    image, truth = fat16
    fs = pytsk3.FS_Info(open_image(image))
    found = {e.path: e for e in iter_entries(fs)}
    expected = {tsk_path(t["path"], t["deleted"]): t for t in truth["files"]}
    assert set(found) == set(expected)
    for path, t in expected.items():
        assert found[path].deleted == t["deleted"], path
        assert found[path].is_dir == (t["type"] == "directory"), path


def test_allocated_contents_match(fat16):
    image, truth = fat16
    fs = pytsk3.FS_Info(open_image(image))
    found = {e.path: e for e in iter_entries(fs)}
    for t in truth["files"]:
        if t["type"] == "file" and not t["deleted"]:
            entry = found[t["path"]]
            assert entry.size == t["size"], t["path"]
            assert entry.sha256() == t["sha256"], t["path"]


def test_deleted_file_recovered_intact(fat16):
    """Clusters non réécrits et contigus : le contenu doit être retrouvé à l'identique."""
    image, truth = fat16
    fs = pytsk3.FS_Info(open_image(image))
    found = {e.path: e for e in iter_entries(fs)}
    deleted = [t for t in truth["files"] if t["deleted"]]
    assert deleted
    for t in deleted:
        entry = found[tsk_path(t["path"], True)]
        assert entry.size == t["size"]
        assert entry.sha256() == t["sha256"]


def test_analysis_does_not_modify_image(fat16):
    image, truth = fat16
    fs = pytsk3.FS_Info(open_image(image))
    for entry in iter_entries(fs):
        if not entry.is_dir:
            entry.sha256()
    assert sha256_file(image) == truth["sha256"]
