"""Phase 3 : moteur de récupération sur données construites (exécuté partout).

Contrôles de structure des formats, carving d'un espace libre synthétique dont
le contenu est connu octet par octet, lecture de la corbeille Windows, et état
du fichier supprimé de l'image FAT16.
"""

from __future__ import annotations

import hashlib
import struct
import zlib

import pytest

from argus.forensics import allocation, carving, formats, recovery, recyclebin, signatures, tree, volumes
from argus.forensics.allocation import AllocationMap
from argus.forensics.image import open_image
from test_phase2_signatures import CORPUS

FILES = CORPUS.FILES
STRUCTURED = sorted(rel for rel, (_, kind, _, _) in FILES.items() if kind in formats.CHECKERS)


def _data(rel: str) -> bytes:
    return FILES[rel][0]


# --- Contrôles de structure -------------------------------------------------------


@pytest.mark.parametrize("rel", STRUCTURED)
def test_complete_files_are_measured_exactly(rel):
    data = _data(rel)
    result = formats.check(signatures.identify(data), data + b"\x00" * 5000 + b"donnees sans rapport")
    assert result.complete, result.detail
    assert result.length == len(data)


@pytest.mark.parametrize("rel", STRUCTURED)
def test_truncated_files_are_never_complete(rel):
    data = _data(rel)
    result = formats.check(signatures.identify(data), data[: len(data) // 2])
    assert result.status in (formats.TRONQUE, formats.INVALIDE)
    assert not result.complete


@pytest.mark.parametrize("rel", ["photos/schema.png", "archives/ancien.zip", "archives/sauvegarde.zip", "photos/carte.png"])
def test_checksummed_formats_detect_a_wiped_block(rel):
    data = bytearray(_data(rel))
    data[CORPUS.WIPE_OFFSET : CORPUS.WIPE_OFFSET + CORPUS.WIPE_SIZE] = bytes(CORPUS.WIPE_SIZE)
    result = formats.check(signatures.identify(bytes(data)), bytes(data))
    assert result.status == formats.INVALIDE and result.length == len(data)


def test_confidence_reflects_what_the_format_can_prove():
    assert formats.check("png", _data("photos/schema.png")).status == formats.VERIFIE  # CRC par bloc
    assert formats.check("docx", _data("secret.docx")).status == formats.VERIFIE  # CRC-32 par entrée
    assert formats.check("jpeg", _data("photos/plage.jpg")).status == formats.COHERENT  # pas de somme de contrôle
    assert formats.check("pdf", _data("docs/brouillon.pdf")).status == formats.COHERENT
    assert formats.check("ole2", _data("docs/ancien.doc")).status == formats.COHERENT
    assert formats.check("texte", _data("notes/memo.txt")).status == formats.NON_VERIFIABLE


def test_pdf_with_displaced_objects_is_invalid():
    data = _data("docs/brouillon.pdf").replace(b"1 0 obj", b"1 0 xxx")
    assert formats.check("pdf", data).status == formats.INVALIDE


def test_ole2_with_broken_chain_is_invalid():
    data = bytearray(_data("docs/ancien.doc"))
    struct.pack_into("<I", data, 512 + 4 * 5, 2)  # secteur 5 du flux renvoie au secteur 2 : boucle
    assert formats.check("ole2", bytes(data)).status == formats.INVALIDE


def test_png_with_forged_crc_is_detected_on_every_chunk():
    data = bytearray(_data("photos/capture.png"))
    data[8 + 8] ^= 0x01  # premier octet de l'IHDR modifié, CRC laissé tel quel
    result = formats.check("png", bytes(data))
    assert result.status == formats.INVALIDE and "IHDR" in result.detail
    assert zlib.crc32(b"x") != 0  # garde-fou : zlib disponible


# --- Carving d'un espace libre synthétique ------------------------------------------


class FakeImage:
    def __init__(self, data: bytes) -> None:
        self.data = data

    def read(self, offset: int, size: int) -> bytes:
        return self.data[offset : offset + size]


def _pad(data: bytes, sector: int = 512) -> bytes:
    return data + b"\x00" * (-len(data) % sector)


def _layout(parts: list[bytes]) -> tuple[bytes, list[int]]:
    out, offsets = bytearray(), []
    for p in parts:
        offsets.append(len(out))
        out += _pad(p)
    return bytes(out), offsets


def _all_free(size: int, block: int = 512) -> AllocationMap:
    return AllocationMap(block, 0, size // block - 1, bytearray(size // block))


def test_carving_recovers_exact_files_and_never_overstates():
    wiped = bytearray(_data("archives/sauvegarde.zip"))
    wiped[16384:20480] = bytes(4096)
    junk = hashlib.sha256(b"x").digest() * 100
    parts = [
        junk,
        _data("photos/plage.jpg"),
        _data("photos/schema.png"),
        _data("docs/brouillon.pdf"),
        _data("docs/ancien.doc"),
        _data("secret.docx"),
        bytes(wiped),
        _data("notes/memo.txt"),  # texte : pas de signature, rien à carver
        _data("photos/carte.png")[:20000],  # tronqué : un fragment
    ]
    image, offsets = _layout(parts)
    stream = carving.UnallocatedStream(FakeImage(image), 0, _all_free(len(image)))
    items = {it.stream_offset: it for it in carving.carve(stream)}

    expect = {
        offsets[1]: ("jpeg", carving.RECUPERE, carving.MOYENNE, _data("photos/plage.jpg")),
        offsets[2]: ("png", carving.RECUPERE, carving.ELEVEE, _data("photos/schema.png")),
        offsets[3]: ("pdf", carving.RECUPERE, carving.MOYENNE, _data("docs/brouillon.pdf")),
        offsets[4]: ("ole2", carving.RECUPERE, carving.MOYENNE, _data("docs/ancien.doc")),
        offsets[5]: ("docx", carving.RECUPERE, carving.ELEVEE, _data("secret.docx")),
        offsets[6]: ("zip", carving.ALTERE, carving.FAIBLE, bytes(wiped)),
    }
    for off, (kind, state, confidence, content) in expect.items():
        it = items[off]
        assert (it.kind, it.state, it.confidence) == (kind, state, confidence), it.detail
        assert it.sha256 == hashlib.sha256(content).hexdigest()
        assert it.block_runs == [(off // 512, (len(content) + 511) // 512)]
    fragment = items[offsets[8]]
    assert fragment.state == carving.FRAGMENT and fragment.confidence == carving.FAIBLE
    # Rien d'autre n'est déclaré récupéré (pas de faux positif dans le bruit ni dans les objets eux-mêmes).
    recovered = {off for off, it in items.items() if it.state == carving.RECUPERE}
    assert recovered == {off for off, e in expect.items() if e[1] == carving.RECUPERE}


def test_file_spanning_an_allocated_block_is_not_recovered():
    """Un fichier dont un bloc du milieu est alloué à un autre fichier : le flux libre le saute."""
    data = _data("archives/ancien.zip")
    image, _ = _layout([data])
    amap = _all_free(len(image))
    amap.alloc[10] = 1  # bloc 10 (octets 5120 à 5631) alloué
    stream = carving.UnallocatedStream(FakeImage(image), 0, amap)
    [item] = carving.carve(stream)
    assert item.state != carving.RECUPERE
    assert item.sha256 != hashlib.sha256(data).hexdigest()


def test_stream_maps_back_to_blocks():
    image = bytes(range(256)) * 64  # 16 Kio, blocs de 1 Kio
    amap = AllocationMap(1024, 0, 15, bytearray(16))
    for b in (2, 3, 9):
        amap.alloc[b] = 1
    stream = carving.UnallocatedStream(FakeImage(image), 0, amap)
    assert stream.size == 13 * 1024
    assert stream.read(1024, 2048) == image[1024:2048] + image[4096:5120]
    assert stream.block_runs(1024, 2048) == [(1, 1), (4, 1)]
    assert stream.image_offset(2048) == 4096 and stream.image_offset(3072) == 5120
    assert amap.unallocated_runs() == [(0, 2), (4, 5), (10, 6)]
    assert amap.allocated_count(0, 16) == 3


# --- Corbeille Windows ------------------------------------------------------------


@pytest.mark.parametrize("rel", sorted(CORPUS.RECYCLE))
def test_recycle_bin_info_files(rel):
    info = recyclebin.parse(_data(rel))
    expected = CORPUS.RECYCLE[rel]
    assert (info.version, info.original_path, info.size) == (expected["version"], expected["chemin_origine"], expected["taille"])
    assert info.deleted_at_ns == expected["supprime_le"] * 1_000_000_000
    name = rel.rsplit("/", 1)[1]
    assert recyclebin.is_info_name(name) and recyclebin.content_name(name) == expected["contenu"].rsplit("/", 1)[1]
    assert signatures.verdict(name, _data(rel)).coherent is None  # l'extension est celle du fichier supprimé


def test_recycle_bin_rejects_other_content():
    assert recyclebin.parse(b"") is None
    assert recyclebin.parse(_data("rapport.txt")) is None
    assert recyclebin.parse(struct.pack("<QqQI", 2, 10, 0, 5000) + b"a\x00") is None


# --- Fichier supprimé de l'image FAT16 ---------------------------------------------


def test_fat16_deleted_file_state(fat16):
    raw, truth = fat16
    img = open_image(raw)
    fs, _, _ = volumes.open_fs(img, 0)
    amap = allocation.read_allocation(img, 0, fs)
    assert amap.block_size == 512 and amap.allocated_count(0, 116) == 116  # zone réservée, FAT, racine
    [node] = [n for n in tree.walk(fs) if recovery.is_candidate(n)]
    state = recovery.assess(node, amap, int(fs.info.ftype))
    expected = next(f for f in truth["files"] if f["deleted"])
    assert (state.state, state.sha256) == (recovery.INTACT, expected["sha256"])
    # Le contenu n'a pas la signature qu'annonce .doc : ce n'est pas une preuve de réécriture,
    # mais la confiance est faible et l'alerte figure dans le motif.
    assert state.confidence == recovery.FAIBLE and "Alerte" in state.reason
    assert state.blocks_reallocated == 0 and state.first_block == 152
