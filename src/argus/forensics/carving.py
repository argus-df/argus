"""Carving par signatures dans l'espace non alloué (EF-31, EF-32).

L'espace non alloué d'un système de fichiers est lu comme un flux continu,
bloc libre après bloc libre, dans l'ordre des adresses : c'est ce que produit
`blkls` de The Sleuth Kit. Une signature n'est retenue qu'au début d'un
secteur, là où commencent les fichiers.

Pour chaque candidat, la structure du format (forensics.formats) dit où
l'objet finit et s'il est intact. Le carving suppose que le fichier occupait
des blocs libres consécutifs : un fichier fragmenté, ou dont une partie a été
réécrite, échoue au contrôle et n'est jamais déclaré récupéré.

États (EF-32) :
    recupere  structure complète et contrôlée ; confiance « elevee » si les
              sommes de contrôle du format concordent, « moyenne » si le format
              n'en a pas (JPEG, PDF, OLE2) ;
    altere    structure complète mais contrôle en échec : contenu modifié ou
              assemblé à tort ; confiance « faible » ;
    fragment  début de fichier sans fin trouvée ; confiance « faible ».
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterator
from dataclasses import dataclass

import pytsk3

from argus.forensics import formats
from argus.forensics.allocation import AllocationMap

SECTOR = 512
SCAN_CHUNK = 8 * 1024 * 1024
FIRST_WINDOW = 1024 * 1024
MAX_CARVE = 64 * 1024 * 1024
MAX_FRAGMENT = 1024 * 1024

SIGNATURES: list[tuple[bytes, str]] = [
    (b"\xff\xd8\xff", "jpeg"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"%PDF-", "pdf"),
    (b"PK\x03\x04", "zip"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole2"),
]
EXTENSIONS = {"jpeg": "jpg", "png": "png", "pdf": "pdf", "zip": "zip", "docx": "docx", "xlsx": "xlsx",
              "pptx": "pptx", "odf": "odt", "ole2": "ole"}  # fmt: skip

RECUPERE, ALTERE, FRAGMENT = "recupere", "altere", "fragment"
ELEVEE, MOYENNE, FAIBLE = "elevee", "moyenne", "faible"
METHOD = "carving par signature, blocs libres supposés consécutifs"


class UnallocatedStream:
    """Les blocs libres d'un système de fichiers, lus bout à bout."""

    def __init__(self, img: pytsk3.Img_Info, fs_offset: int, amap: AllocationMap) -> None:
        self.img, self.fs_offset, self.block_size = img, fs_offset, amap.block_size
        self.runs: list[tuple[int, int, int]] = []  # (offset dans le flux, premier bloc, nombre de blocs)
        pos = 0
        for block, count in amap.unallocated_runs():
            self.runs.append((pos, block, count))
            pos += count * self.block_size
        self.size = pos

    def _segments(self, offset: int, size: int) -> Iterator[tuple[int, int, int]]:
        """(offset image, longueur, premier bloc) des morceaux qui couvrent [offset, offset + size)."""
        end = min(offset + size, self.size)
        lo, hi = 0, len(self.runs)
        while lo < hi:  # dernier run qui commence à ou avant offset
            mid = (lo + hi) // 2
            if self.runs[mid][0] <= offset:
                lo = mid + 1
            else:
                hi = mid
        i = max(lo - 1, 0)
        while offset < end and i < len(self.runs):
            start, block, count = self.runs[i]
            run_end = start + count * self.block_size
            if offset < run_end:
                take = min(end, run_end) - offset
                within = offset - start
                yield self.fs_offset + block * self.block_size + within, take, block + within // self.block_size
                offset += take
            i += 1

    def read(self, offset: int, size: int) -> bytes:
        return b"".join(self.img.read(img_off, length) for img_off, length, _ in self._segments(offset, size))

    def block_runs(self, offset: int, size: int) -> list[tuple[int, int]]:
        """Plages de blocs (premier bloc, nombre) occupées par [offset, offset + size) du flux."""
        out: list[tuple[int, int]] = []
        bs = self.block_size
        for img_off, length, first in self._segments(offset, size):
            within = (img_off - self.fs_offset) % bs
            count = (within + length + bs - 1) // bs
            if out and out[-1][0] + out[-1][1] == first:
                out[-1] = (out[-1][0], out[-1][1] + count)
            else:
                out.append((first, count))
        return out

    def image_offset(self, offset: int) -> int:
        return next(self._segments(offset, 1))[0]


@dataclass(frozen=True)
class CarvedItem:
    stream_offset: int
    image_offset: int  # octet de l'image où commence l'objet
    length: int
    kind: str  # type affiné : jpeg, png, pdf, zip, docx, xlsx, pptx, odf, ole2
    state: str  # recupere | altere | fragment
    confidence: str  # elevee | moyenne | faible
    check_status: str
    detail: str
    sha256: str
    block_runs: list[tuple[int, int]]

    @property
    def first_block(self) -> int:
        return self.block_runs[0][0]

    @property
    def extension(self) -> str:
        return EXTENSIONS.get(self.kind, "bin")

    @property
    def contiguous(self) -> bool:
        return len(self.block_runs) == 1


def _candidates(stream: UnallocatedStream) -> list[tuple[int, str]]:
    found: list[tuple[int, str]] = []
    overlap = max(len(s) for s, _ in SIGNATURES) - 1
    pos = 0
    while pos < stream.size:
        chunk = stream.read(pos, SCAN_CHUNK + overlap)
        for sig, kind in SIGNATURES:
            i = chunk.find(sig)
            while i >= 0:
                if (pos + i) % SECTOR == 0 and i < SCAN_CHUNK:
                    found.append((pos + i, kind))
                i = chunk.find(sig, i + 1)
        pos += SCAN_CHUNK
    return sorted(found)


def _measure(stream: UnallocatedStream, offset: int, kind: str) -> tuple[formats.Check, bytes]:
    """Lit une fenêtre croissante jusqu'à trouver la fin de l'objet (ou atteindre MAX_CARVE)."""
    window = FIRST_WINDOW
    while True:
        data = stream.read(offset, window)
        result = formats.check(kind, data)
        if result.status != formats.TRONQUE or len(data) < window or window >= MAX_CARVE:
            return result, data
        window = min(window * 4, MAX_CARVE)


def carve(stream: UnallocatedStream) -> list[CarvedItem]:
    items: list[CarvedItem] = []
    candidates = _candidates(stream)
    skip_until = 0
    for idx, (offset, kind) in enumerate(candidates):
        if offset < skip_until:
            continue  # à l'intérieur d'un objet déjà reconstitué
        result, data = _measure(stream, offset, kind)
        next_start = candidates[idx + 1][0] if idx + 1 < len(candidates) else stream.size
        if result.complete:
            length = result.length
            state = RECUPERE
            confidence = ELEVEE if result.status == formats.VERIFIE else MOYENNE
            skip_until = offset + length
        elif result.status == formats.INVALIDE and result.length:
            length, state, confidence = result.length, ALTERE, FAIBLE
            skip_until = offset + length
        else:
            # Pas de fin trouvée (ou structure illisible) : on ne garde qu'un fragment, jusqu'au candidat suivant.
            length = min(len(data), next_start - offset, MAX_FRAGMENT)
            state = FRAGMENT if result.status == formats.TRONQUE else ALTERE
            confidence = FAIBLE
        content = data[:length]
        items.append(
            CarvedItem(
                stream_offset=offset,
                image_offset=stream.image_offset(offset),
                length=length,
                kind=result.kind,
                state=state,
                confidence=confidence,
                check_status=result.status,
                detail=result.detail,
                sha256=hashlib.sha256(content).hexdigest(),
                block_runs=stream.block_runs(offset, length),
            )
        )
    return items
