"""Phase 0 : lecture d'images E01 produites par l'outil de référence ewfacquire.

Les E01 sont générés sous Linux par scripts/make_ewf_images.sh à partir de la
même image FAT16 déterministe. Sans E01 dans tests/data/ewf, ces tests sont
ignorés (et signalés comme tels).
"""

from __future__ import annotations

import hashlib

import pytest
import pytsk3

from argus.forensics.filesystem import iter_entries
from argus.forensics.image import ewf_stored_hashes, open_image
from conftest import ewf_images

pytestmark = pytest.mark.skipif(not ewf_images(), reason="aucun E01 dans tests/data/ewf")


def raw_digests(path) -> dict[str, str]:
    md5, sha1 = hashlib.md5(), hashlib.sha1()
    data = path.read_bytes()
    md5.update(data)
    sha1.update(data)
    return {"md5": md5.hexdigest(), "sha1": sha1.hexdigest()}


@pytest.fixture(params=ewf_images(), ids=lambda p: p.name)
def ewf(request):
    return request.param


def test_media_size(ewf, fat16):
    _, truth = fat16
    assert open_image(ewf).get_size() == truth["size"]


def test_stored_hashes_match_source(ewf, fat16):
    raw, _ = fat16
    stored = ewf_stored_hashes(ewf)
    expected = raw_digests(raw)
    assert stored.get("md5") == expected["md5"]
    assert stored.get("sha1") == expected["sha1"]


def test_full_media_read_matches_source(ewf, fat16):
    """Relit tout le support, donc décompresse chaque bloc : c'est le test clé."""
    _, truth = fat16
    img = open_image(ewf)
    h = hashlib.sha256()
    size, offset, step = img.get_size(), 0, 1 << 20
    while offset < size:
        chunk = img.read(offset, min(step, size - offset))
        assert chunk, f"lecture vide à l'offset {offset}"
        h.update(chunk)
        offset += len(chunk)
    assert h.hexdigest() == truth["sha256"]


def test_content_digests_match_source(ewf, fat16):
    """ewf_content_digests relit le contenu du conteneur : taille et SHA-256 doivent égaler la source.

    C'est la base de la vérification d'acquisition E01 : ne pas se fier à l'empreinte inscrite,
    mais relire ce que le conteneur restitue réellement.
    """
    from argus.forensics.image import ewf_content_digests

    _, truth = fat16
    size, sha = ewf_content_digests(ewf)
    assert size == truth["size"]
    assert sha == truth["sha256"]


def test_listing_and_contents_match_raw(ewf, fat16):
    raw, _ = fat16
    from_raw = {e.path: (e.deleted, e.size, e.sha256() if not e.is_dir else None)
                for e in iter_entries(pytsk3.FS_Info(open_image(raw)))}
    from_ewf = {e.path: (e.deleted, e.size, e.sha256() if not e.is_dir else None)
                for e in iter_entries(pytsk3.FS_Info(open_image(ewf)))}
    assert from_ewf == from_raw
