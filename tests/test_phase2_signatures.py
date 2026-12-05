"""Phase 2 : type réel par signature et métadonnées EXIF, sur le corpus généré (partout)."""

from __future__ import annotations

import importlib.util
import sys

import pytest

from argus.forensics import exif, signatures
from conftest import ROOT


def _corpus_module():
    spec = importlib.util.spec_from_file_location("make_corpus", ROOT / "scripts" / "make_corpus.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


CORPUS = _corpus_module()


@pytest.mark.parametrize("rel", sorted(CORPUS.FILES))
def test_corpus_types(rel):
    data, kind, coherent, _ = CORPUS.FILES[rel]
    verdict = signatures.verdict(rel.rsplit("/", 1)[-1], data[:65536])
    assert verdict.kind == kind
    if kind not in ("vide", "inconnu"):
        assert verdict.coherent is coherent, verdict.reason


@pytest.mark.parametrize(
    ("name", "head", "kind", "coherent"),
    [
        ("rapport.pdf", b"Bonjour\n", "texte", False),  # .pdf sans %PDF
        ("photo.JPG", b"\xff\xd8\xff\xe0" + b"\x00" * 20, "jpeg", True),  # extension en majuscules
        ("programme", b"\x7fELF\x02\x01", "elf", True),
        ("notes.dat", b"texte libre", "texte", None),  # pas de conclusion
        ("donnees.bin", b"\x00\x01\x02\x03", "inconnu", None),
        ("vide.pdf", b"", "vide", None),  # un fichier vide n'est jamais jugé
        ("ancien.doc", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 8, "ole2", True),
        ("faux.exe", b"MZ" + b"\x00" * 100, "inconnu", False),  # MZ sans en-tête PE
    ],
)
def test_signature_rules(name, head, kind, coherent):
    verdict = signatures.verdict(name, head)
    assert (verdict.kind, verdict.coherent) == (kind, coherent)


def test_exif_from_generated_photo():
    data = CORPUS.FILES["photos/vacances.jpg"][0]
    meta = exif.read_exif(data)
    assert {k: meta[k] for k in CORPUS.EXIF_EXPECTED} == CORPUS.EXIF_EXPECTED
    assert meta["dimensions"] == "64x48"


def test_exif_absent_or_unreadable():
    assert exif.read_exif(CORPUS.FILES["photos/capture.png"][0]) is None
    assert exif.read_exif(b"\xff\xd8\xff\xe0 tronque") is None
