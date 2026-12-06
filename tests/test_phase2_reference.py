"""Phase 2 : ARGUS comparé à The Sleuth Kit en ligne de commande sur les disques de référence.

Pour chaque disque (MBR : FAT32 + NTFS ; GPT : ext4 + exFAT), la CI produit
sous Linux les sorties de mmls, fls -r -p, fls -r -m et icat. Le critère du
cahier des charges est l'identité : 100 % des lignes de fls retrouvées, aucune
ligne en trop.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter

import pytest

from argus.forensics import exif, signatures, tree, volumes
from argus.forensics.image import open_image
from conftest import DISKS, corpus, needs_disks, reference_partitions

pytestmark = needs_disks
PARTS = reference_partitions()
PART_IDS = [f"{name}-p{start}" for name, start in PARTS]


def _lines(path, keep=lambda line: True) -> list[str]:
    text = path.read_text(encoding="utf-8", errors="surrogateescape")
    return [line for line in text.splitlines() if line and keep(line)]


def _compare(ours: list[str], ref: list[str]) -> None:
    missing = Counter(ref) - Counter(ours)
    extra = Counter(ours) - Counter(ref)
    assert not missing and not extra, (
        f"{len(missing)} ligne(s) de référence absentes d'ARGUS :\n  "
        + "\n  ".join(sorted(missing.elements())[:40])
        + f"\n{len(extra)} ligne(s) en trop dans ARGUS :\n  "
        + "\n  ".join(sorted(extra.elements())[:40])
    )


def _fs(name: str, start: int, suffix: str = "raw"):
    img = open_image(DISKS / f"{name}.{suffix}")
    vs = volumes.read_volume_system(img)
    fs, fs_type, error = volumes.open_fs(img, start * vs.sector_size)
    assert error is None, error
    return fs, fs_type


@pytest.mark.parametrize("name", ["disk-mbr", "disk-gpt"])
def test_partitions_match_mmls(name):
    vs = volumes.read_volume_system(open_image(DISKS / f"{name}.raw"))
    ref = _lines(DISKS / f"{name}.mmls.txt", lambda line: line[:3].isdigit())
    assert [p.mmls_line() for p in vs.partitions] == ref
    header = _lines(DISKS / f"{name}.mmls.txt")[0]
    assert vs.vs_type == header


@pytest.mark.parametrize(("name", "start"), PARTS, ids=PART_IDS)
def test_fs_type_matches_fsstat(name, start):
    _, fs_type = _fs(name, start)
    assert f"File System Type: {fs_type}" == _lines(DISKS / f"{name}.p{start}.fstype.txt")[0]


@pytest.mark.parametrize(("name", "start"), PARTS, ids=PART_IDS)
def test_listing_matches_fls(name, start):
    fs, _ = _fs(name, start)
    _compare([n.fls_line() for n in tree.walk(fs)], _lines(DISKS / f"{name}.p{start}.fls.txt"))


@pytest.mark.parametrize(("name", "start"), PARTS, ids=PART_IDS)
def test_macb_match_body_file(name, start):
    """Horodatages MACB, taille, mode et propriétaire identiques au format body de fls -m.

    Depuis la phase 4, la comparaison est intégrale : elle inclut les lignes
    « ($FILE_NAME) » de NTFS, qu'ARGUS lit dans l'attribut lui-même.
    """
    fs, _ = _fs(name, start)
    _compare([line for n in tree.walk(fs) for line in n.body_lines()], _lines(DISKS / f"{name}.p{start}.body.txt"))


@pytest.mark.parametrize(("name", "start"), PARTS, ids=PART_IDS)
def test_content_matches_icat(name, start):
    """Octets restitués identiques à icat ; une restitution incomplète est signalée, jamais masquée."""
    fs, _ = _fs(name, start)
    ref = json.loads((DISKS / f"{name}.p{start}.icat.json").read_text(encoding="utf-8"))
    ours = {}
    for node in tree.walk(fs):
        if node.fls_line().startswith("r/r ") and not node.deleted:
            data = b"".join(node.iter_content(strict=False))
            ours[f"{node.inode}\t{node.display_path}"] = {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
            if len(data) < node.size:
                with pytest.raises(OSError, match="ne restitue plus rien"):
                    node.sha256()
    assert ours == ref


@pytest.mark.parametrize(("name", "start"), PARTS, ids=PART_IDS)
def test_corpus_found_with_types_and_exif(name, start):
    fs, fs_type = _fs(name, start)
    nodes = {n.display_path: n for n in tree.walk(fs) if not n.deleted}
    manifest = corpus()
    for rel, info in manifest["files"].items():
        if info["supprime"]:
            continue
        node = nodes[rel]
        assert (node.size, node.sha256()) == (info["size"], info["sha256"]), rel
        verdict = signatures.verdict(node.name, node.head())
        assert verdict.kind == info["type"], rel
        if info["type"] not in ("vide", "inconnu"):
            assert verdict.coherent is info["extension_coherente"], rel
        assert node.mtime_ns // 1_000_000_000 == manifest["mtime"], f"{rel} ({fs_type})"
    for rel in ("photos/vacances.jpg", "photos/facture.doc"):
        meta = exif.read_exif(nodes[rel].read_all())
        expected = manifest["exif"]
        assert {k: meta[k] for k in expected} == expected
    if fs_type == "NTFS":
        for rel, ads in manifest["ads"].items():
            stream = nodes[f"{rel}:{ads['stream']}"]
            assert (stream.size, stream.sha256()) == (ads["size"], ads["sha256"])


@pytest.mark.parametrize(("name", "start"), PARTS, ids=PART_IDS)
def test_deleted_files_are_reported(name, start):
    fs, fs_type = _fs(name, start)
    deleted = [n for n in tree.walk(fs) if n.deleted]
    # Fichiers supprimés après le remplissage : leurs métadonnées n'ont pas été reprises.
    expected = [rel for rel, info in corpus()["files"].items() if info["scenario"] in ("supprime", "ecrase")]
    if fs_type == "Ext4":
        # ext4 efface le numéro d'inode dans l'entrée de répertoire : seuls des orphelins subsistent.
        assert sum(n.parent == "$OrphanFiles/" for n in deleted) >= len(expected)
    else:
        assert set(expected) <= {n.path for n in deleted}


def test_e01_equals_raw():
    raw = volumes.read_volume_system(open_image(DISKS / "disk-mbr.raw"))
    ewf = volumes.read_volume_system(open_image(DISKS / "disk-mbr.E01"))
    assert raw == ewf
    for part in (p for p in raw.partitions if p.kind == volumes.ALLOC):
        a, _ = _fs("disk-mbr", part.start, "raw")
        b, _ = _fs("disk-mbr", part.start, "E01")
        assert [n.fls_line() for n in tree.walk(a)] == [n.fls_line() for n in tree.walk(b)]


@pytest.mark.parametrize("name", ["disk-mbr", "disk-gpt"])
def test_image_unchanged_after_analysis(name):
    path = DISKS / f"{name}.raw"
    for _, start in (p for p in PARTS if p[0] == name):
        fs, _ = _fs(name, start)
        for node in tree.walk(fs):
            if node.is_regular_content and not node.deleted:
                node.sha256(strict=False)
    expected = (DISKS / f"{name}.sha256").read_text().strip()
    assert hashlib.sha256(path.read_bytes()).hexdigest() == expected
