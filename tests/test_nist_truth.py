"""Cohérence de la vérité terrain NIST CFReDS DFR versionnée (sans télécharger les images).

La validation elle-même (scripts/validate_nist_dfr.py) tourne dans un job de CI séparé, pour ne
pas ralentir la suite de tests.
"""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TRUTH = json.loads((ROOT / "validation" / "nist-dfr" / "verite-terrain.json").read_text(encoding="utf-8"))
MANIFEST = json.loads((ROOT / "validation" / "nist-dfr" / "images.json").read_text(encoding="utf-8"))


def test_every_pinned_image_has_a_ground_truth():
    names = [e["nom"] for e in MANIFEST["images"]]
    assert names == [t["image"] for t in TRUTH["images"]] and len(names) == 10
    for e in MANIFEST["images"]:
        assert e["url"] == f"https://cfreds-archive.nist.gov/dfr-images/{e['nom']}.dd.bz2"
        assert len(e["bz2_sha256"]) == len(e["image_sha256"]) == 64


def test_ground_truth_matches_nist_summaries():
    for img in TRUTH["images"]:
        files = img["supprimes"]
        states = [f["attendu"] for f in files]
        s = img["resume_nist"]
        assert (s["fichiers"], s["intacts"], s["partiels"], s["ecrases"]) == (
            len(files), states.count("intact"), states.count("partiel"), states.count("ecrase")), img["image"]
        for f in files:
            sectors = sum(b - a + 1 for a, b in f["secteurs"])
            assert f["taille"] > 0 and sectors * 512 >= f["taille"] - 511, (img["image"], f["nom"])
            assert 0 <= f["secteurs_intacts"] <= f["secteurs_total"]
            assert 1 <= f["partition"] <= len(img["partitions"])


def test_overlaps_are_symmetric():
    # Les paires de recouvrement du NIST sont relevées des deux côtés.
    for img in TRUTH["images"]:
        by_name = {f["nom"]: f for f in img["supprimes"]}
        for f in img["supprimes"]:
            for other in f["recouvrements"] or []:
                if other in by_name:
                    assert f["nom"] in (by_name[other]["recouvrements"] or []), (img["image"], f["nom"], other)
