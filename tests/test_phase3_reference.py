"""Phase 3 : récupération mesurée sur les disques de référence (FAT32, NTFS, ext4, exFAT).

Vérité terrain : le scénario de chaque fichier du corpus (make_corpus.py) et
les sorties de The Sleuth Kit enregistrées en CI (blkls, icat). Critères du
cahier des charges :

- récupération : au moins 95 % des fichiers supprimés non réécrits retrouvés ;
- honnêteté : 100 % des fichiers réécrits classés partiels ou irrécupérables,
  aucun faux « intact » ;
- l'image est inchangée.
"""

from __future__ import annotations

import hashlib
import json
from functools import cache

import pytest

from argus.forensics import allocation, carving, formats, recovery, recyclebin, tree, volumes
from argus.forensics.image import open_image
from conftest import DISKS, corpus, needs_disks, reference_partitions

pytestmark = needs_disks
PARTS = reference_partitions()
PART_IDS = [f"{name}-p{start}" for name, start in PARTS]
CARVABLE = {"jpeg", "png", "pdf", "zip", "docx", "xlsx", "pptx", "ole2"}


def _open(name: str, start: int, suffix: str = "raw"):
    img = open_image(DISKS / f"{name}.{suffix}")
    vs = volumes.read_volume_system(img)
    offset = start * vs.sector_size
    fs, fs_type, error = volumes.open_fs(img, offset)
    assert error is None, error
    return img, offset, fs, fs_type


@cache
def _run(name: str, start: int, suffix: str = "raw"):
    """États des supprimés et objets carvés d'une partition (calculés une fois par session)."""
    img, offset, fs, fs_type = _open(name, start, suffix)
    amap = allocation.read_allocation(img, offset, fs)
    states = [(n, recovery.assess(n, amap, int(fs.info.ftype))) for n in tree.walk(fs) if recovery.is_candidate(n)]
    items = carving.carve(carving.UnallocatedStream(img, offset, amap))
    return fs_type, states, items


def _truth() -> dict:
    return corpus()["files"]


# --- Allocation des blocs : identique à blkls -l -e ----------------------------------


@pytest.mark.parametrize(("name", "start"), PARTS, ids=PART_IDS)
def test_allocation_matches_blkls(name, start):
    img, offset, fs, _ = _open(name, start)
    amap = allocation.read_allocation(img, offset, fs)
    ref = {}
    for line in (DISKS / f"{name}.p{start}.blkls.txt").read_text(encoding="utf-8").splitlines():
        addr, _, flag = line.partition("|")
        if addr.isdigit():
            ref[int(addr)] = flag == "a"
    ours = {amap.first_block + i: bool(v) for i, v in enumerate(amap.alloc)}
    assert ours.keys() == ref.keys()
    diff = sorted(a for a in ref if ours[a] != ref[a])
    assert not diff, f"{len(diff)} bloc(s) d'allocation différente de blkls, dont {diff[:20]}"


# --- Fichiers supprimés : état contre vérité terrain ---------------------------------


@pytest.mark.parametrize(("name", "start"), PARTS, ids=PART_IDS)
def test_deleted_states_against_ground_truth(name, start):
    fs_type, states, _ = _run(name, start)
    truth = _truth()
    for node, st in states:
        info = truth.get(node.path)
        if st.state == recovery.INTACT:
            # Aucun faux « intact » : tout contenu déclaré intact est exactement l'original.
            assert info is not None and node.stream is None, f"{node.display_path} déclaré intact hors corpus"
            assert st.sha256 == info["sha256"], f"{node.display_path} : faux « intact »"
            assert st.confidence in (recovery.ELEVEE, recovery.MOYENNE, recovery.FAIBLE)
        if info is None or node.stream:
            continue
        if info["scenario"] == "supprime":
            assert st.state == recovery.INTACT, f"{node.path} ({fs_type}) : {st.state} — {st.reason}"
        elif info["scenario"] in ("realloue", "ecrase"):
            assert st.state in (recovery.PARTIEL, recovery.METADONNEES), f"{node.path} ({fs_type}) : {st.reason}"
        if info["scenario"] == "realloue":
            assert st.state == recovery.METADONNEES and st.blocks_reallocated == st.blocks_described > 0


@pytest.mark.parametrize(("name", "start"), PARTS, ids=PART_IDS)
def test_deleted_content_matches_icat(name, start):
    """Le contenu relu d'un fichier supprimé est celui que restitue icat."""
    _, states, _ = _run(name, start)
    ref = json.loads((DISKS / f"{name}.p{start}.icat-supprimes.json").read_text(encoding="utf-8"))
    compared = 0
    for node, st in states:
        key = f"{node.inode}\t{node.display_path}"
        if st.sha256 is None or key not in ref:
            continue
        assert (st.restored_size, st.sha256) == (ref[key]["size"], ref[key]["sha256"]), key
        compared += 1
    with_content = [st for _, st in states if st.sha256]
    assert compared == len(with_content)


# --- Carving : objets récupérés contre vérité terrain --------------------------------


@pytest.mark.parametrize(("name", "start"), PARTS, ids=PART_IDS)
def test_carving_against_ground_truth(name, start):
    fs_type, states, items = _run(name, start)
    truth = _truth()
    originals = {info["sha256"]: rel for rel, info in truth.items()}
    for it in items:
        if it.state == carving.RECUPERE:
            # Aucun faux « récupéré » : l'objet est exactement un fichier du corpus.
            assert it.sha256 in originals, f"objet {it.kind} à l'octet {it.image_offset} : faux « récupéré »"
            assert truth[originals[it.sha256]]["scenario"] == "supprime"
        else:
            assert it.confidence == carving.FAIBLE
    resident = {n.path for n, st in states if st.resident}
    expected = {
        rel for rel, info in truth.items()
        if info["scenario"] == "supprime" and info["type"] in CARVABLE and rel not in resident
    }  # fmt: skip
    found = {originals[it.sha256] for it in items if it.state == carving.RECUPERE}
    assert found == expected, f"{fs_type} : manquants {sorted(expected - found)}"
    # Les fichiers effacés au milieu (PNG et ZIP, à sommes de contrôle) sont trouvés, mais « altérés ».
    altered = [it for it in items if it.state == carving.ALTERE]
    assert sorted(it.kind for it in altered) == ["png", "zip"]
    assert all(it.check_status == formats.INVALIDE for it in altered)


# --- Critères d'acceptation du cahier des charges ------------------------------------


def test_acceptance_recovery_rate_and_honesty():
    truth = _truth()
    recovered, total, honest, overwritten = {}, {}, {}, {}
    for name, start in PARTS:
        fs_type, states, items = _run(name, start)
        intact = {n.path: st.sha256 for n, st in states if st.state == recovery.INTACT and not n.stream}
        carved = {it.sha256 for it in items if it.state == carving.RECUPERE}
        for rel, info in truth.items():
            if info["scenario"] == "supprime":
                total[fs_type] = total.get(fs_type, 0) + 1
                if intact.get(rel) == info["sha256"] or info["sha256"] in carved:
                    recovered[fs_type] = recovered.get(fs_type, 0) + 1
            elif info["scenario"] in ("realloue", "ecrase"):
                overwritten[fs_type] = overwritten.get(fs_type, 0) + 1
                if rel not in intact and info["sha256"] not in carved:
                    honest[fs_type] = honest.get(fs_type, 0) + 1
    rate = sum(recovered.values()) / sum(total.values())
    detail = {fs: f"{recovered.get(fs, 0)}/{n}" for fs, n in total.items()}
    assert rate >= 0.95, f"récupération {rate:.1%} ({detail})"
    assert honest == overwritten, f"réécrits déclarés intacts ou récupérés : {honest} sur {overwritten}"
    assert len(total) == 4


# --- Corbeille Windows -----------------------------------------------------------------


@pytest.mark.parametrize(("name", "start"), PARTS, ids=PART_IDS)
def test_recycle_bin_on_every_filesystem(name, start):
    _, _, fs, _ = _open(name, start)
    nodes = {n.path: n for n in tree.walk(fs) if not n.deleted and n.stream is None}
    expected = corpus()["corbeille"]
    found = {}
    for path, node in nodes.items():
        if recyclebin.in_recycle_bin(path) and recyclebin.is_info_name(node.name):
            info = recyclebin.parse(node.read_all())
            sibling = f"{node.parent}{recyclebin.content_name(node.name)}"
            found[path] = {
                "version": info.version, "chemin_origine": info.original_path, "taille": info.size,
                "supprime_le": info.deleted_at_ns // 1_000_000_000, "contenu": sibling if sibling in nodes else None,
            }  # fmt: skip
    assert found == expected


# --- E01 et intégrité ----------------------------------------------------------------


def test_e01_gives_the_same_recovery_as_raw():
    for name, start in (p for p in PARTS if p[0] == "disk-mbr"):
        _, raw_states, raw_items = _run(name, start, "raw")
        _, ewf_states, ewf_items = _run(name, start, "E01")
        assert [(n.fls_line(), s) for n, s in raw_states] == [(n.fls_line(), s) for n, s in ewf_states]
        assert raw_items == ewf_items


@pytest.mark.parametrize("name", ["disk-mbr", "disk-gpt"])
def test_image_unchanged_after_recovery(name):
    for disk, start in PARTS:
        if disk == name:
            _run(disk, start)
    expected = (DISKS / f"{name}.sha256").read_text().strip()
    assert hashlib.sha256((DISKS / f"{name}.raw").read_bytes()).hexdigest() == expected
