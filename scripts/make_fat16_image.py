"""Génère une image disque FAT16 de test, déterministe, avec sa vérité terrain.

L'image contient :
- des fichiers connus à la racine et dans un sous-dossier ;
- un PDF déguisé en .TXT (extension trompeuse) ;
- un fichier supprimé dont les clusters n'ont pas été réécrits.

Usage : python scripts/make_fat16_image.py <dossier_de_sortie>
Produit fat16.raw et fat16.truth.json. Deux exécutions produisent des
fichiers identiques octet pour octet.
"""

from __future__ import annotations

import hashlib
import json
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path

SECTOR = 512
SEC_PER_CLUS = 4
CLUSTER = SECTOR * SEC_PER_CLUS
RESERVED = 4
NUM_FATS = 2
ROOT_ENTRIES = 512
TOTAL_SECTORS = 40960  # 20 Mio
MEDIA = 0xF8

ROOT_DIR_SECTORS = (ROOT_ENTRIES * 32 + SECTOR - 1) // SECTOR
_tmp1 = TOTAL_SECTORS - (RESERVED + ROOT_DIR_SECTORS)
_tmp2 = 256 * SEC_PER_CLUS + NUM_FATS
FAT_SECTORS = (_tmp1 + _tmp2 - 1) // _tmp2
FAT_OFFSET = RESERVED * SECTOR
ROOT_OFFSET = (RESERVED + NUM_FATS * FAT_SECTORS) * SECTOR
DATA_OFFSET = ROOT_OFFSET + ROOT_DIR_SECTORS * SECTOR
CLUSTER_COUNT = (TOTAL_SECTORS * SECTOR - DATA_OFFSET) // CLUSTER

# 15 mars 2026, 10:30:00 (heure locale du support, FAT ne stocke pas de fuseau)
FAT_DATE = ((2026 - 1980) << 9) | (3 << 5) | 15
FAT_TIME = (10 << 11) | (30 << 5) | 0

ATTR_ARCHIVE = 0x20
ATTR_DIRECTORY = 0x10
ATTR_VOLUME = 0x08


def pseudo_random(seed: str, size: int) -> bytes:
    """Octets déterministes (SHA-256 en mode compteur)."""
    out = bytearray()
    counter = 0
    while len(out) < size:
        out += hashlib.sha256(f"{seed}:{counter}".encode()).digest()
        counter += 1
    return bytes(out[:size])


def fake_jpeg(size: int) -> bytes:
    header = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    body = pseudo_random("jpeg", size - len(header) - 2)
    return header + body + b"\xff\xd9"


def fake_pdf() -> bytes:
    return (
        b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
        b"2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n"
        b"trailer\n<< /Root 1 0 R >>\n%%EOF\n"
    )


@dataclass
class Entry:
    name: str  # format 8.3, ex. "RAPPORT.TXT"
    data: bytes = b""
    directory: bool = False
    deleted: bool = False
    real_type: str = "text"
    children: list["Entry"] = field(default_factory=list)
    first_cluster: int = 0


def short_name(name: str) -> bytes:
    base, _, ext = name.partition(".")
    return base.upper().ljust(8)[:8].encode("ascii") + ext.upper().ljust(3)[:3].encode("ascii")


def dir_entry(raw_name: bytes, attr: int, cluster: int, size: int) -> bytes:
    return struct.pack(
        "<11sBBBHHHHHHHI",
        raw_name,
        attr,
        0,  # réservé NT
        0,  # dixièmes de seconde à la création
        FAT_TIME,  # heure de création
        FAT_DATE,  # date de création
        FAT_DATE,  # date de dernier accès
        0,  # cluster haut (toujours 0 en FAT16)
        FAT_TIME,  # heure de modification
        FAT_DATE,  # date de modification
        cluster,
        size,
    )


class Fat16Builder:
    def __init__(self) -> None:
        self.image = bytearray(TOTAL_SECTORS * SECTOR)
        self.fat = [0] * (CLUSTER_COUNT + 2)
        self.fat[0] = 0xFF00 | MEDIA
        self.fat[1] = 0xFFFF
        self.next_cluster = 2

    def allocate(self, data: bytes, keep_chain: bool = True) -> int:
        """Écrit les données dans des clusters contigus et retourne le premier."""
        if not data:
            return 0
        count = (len(data) + CLUSTER - 1) // CLUSTER
        first = self.next_cluster
        for i in range(count):
            cluster = first + i
            chunk = data[i * CLUSTER : (i + 1) * CLUSTER]
            offset = DATA_OFFSET + (cluster - 2) * CLUSTER
            self.image[offset : offset + len(chunk)] = chunk
            if keep_chain:
                self.fat[cluster] = 0xFFFF if i == count - 1 else cluster + 1
        self.next_cluster = first + count
        return first

    def directory_bytes(self, entries: list[Entry], self_cluster: int, parent_cluster: int) -> bytes:
        out = bytearray()
        out += dir_entry(b".          ", ATTR_DIRECTORY, self_cluster, 0)
        out += dir_entry(b"..         ", ATTR_DIRECTORY, parent_cluster, 0)
        for e in entries:
            out += self.entry_bytes(e)
        return bytes(out)

    def entry_bytes(self, e: Entry) -> bytes:
        raw = bytearray(short_name(e.name))
        if e.deleted:
            raw[0] = 0xE5
        attr = ATTR_DIRECTORY if e.directory else ATTR_ARCHIVE
        size = 0 if e.directory else len(e.data)
        return dir_entry(bytes(raw), attr, e.first_cluster, size)

    def build(self, root: list[Entry]) -> bytes:
        for e in root:
            self.place(e, parent_cluster=0)

        root_bytes = bytearray(dir_entry(b"ARGUS TEST ", ATTR_VOLUME, 0, 0))
        for e in root:
            root_bytes += self.entry_bytes(e)
        self.image[ROOT_OFFSET : ROOT_OFFSET + len(root_bytes)] = root_bytes

        fat_bytes = struct.pack(f"<{len(self.fat)}H", *self.fat)
        for n in range(NUM_FATS):
            offset = FAT_OFFSET + n * FAT_SECTORS * SECTOR
            self.image[offset : offset + len(fat_bytes)] = fat_bytes

        self.image[0:SECTOR] = boot_sector()
        return bytes(self.image)

    def place(self, e: Entry, parent_cluster: int) -> None:
        if e.directory:
            # Réserver le cluster du dossier, placer les enfants, puis écrire le dossier.
            e.first_cluster = self.next_cluster
            self.fat[e.first_cluster] = 0xFFFF
            self.next_cluster += 1
            for child in e.children:
                self.place(child, parent_cluster=e.first_cluster)
            content = self.directory_bytes(e.children, e.first_cluster, parent_cluster)
            offset = DATA_OFFSET + (e.first_cluster - 2) * CLUSTER
            self.image[offset : offset + len(content)] = content
        else:
            # Un fichier supprimé garde ses données mais sa chaîne FAT est remise à zéro,
            # comme le fait Windows.
            e.first_cluster = self.allocate(e.data, keep_chain=not e.deleted)


def boot_sector() -> bytes:
    bs = bytearray(SECTOR)
    bs[0:3] = b"\xeb\x3c\x90"
    bs[3:11] = b"ARGUSTST"
    struct.pack_into(
        "<HBHBHHBHHHII",
        bs,
        11,
        SECTOR,
        SEC_PER_CLUS,
        RESERVED,
        NUM_FATS,
        ROOT_ENTRIES,
        TOTAL_SECTORS,
        MEDIA,
        FAT_SECTORS,
        63,  # secteurs par piste
        255,  # têtes
        0,  # secteurs cachés
        0,  # total 32 bits (inutile ici)
    )
    struct.pack_into("<BBBI11s8s", bs, 36, 0x80, 0, 0x29, 0x20261205, b"ARGUS TEST ", b"FAT16   ")
    bs[510:512] = b"\x55\xaa"
    return bytes(bs)


def tree() -> list[Entry]:
    rapport = ("Rapport d'activité - document de test ARGUS.\n" * 70).encode("utf-8")
    liste = "\n".join(f"{i};element-{i};{i * 17 % 101}" for i in range(200)).encode("utf-8")
    secret = b"DOCUMENT CONFIDENTIEL - TEST ARGUS\n" + pseudo_random("secret", 6000)
    return [
        Entry("RAPPORT.TXT", rapport, real_type="text"),
        Entry("PHOTO.JPG", fake_jpeg(5000), real_type="jpeg"),
        Entry("NOTES.TXT", fake_pdf(), real_type="pdf"),
        Entry("DOSSIER", directory=True, children=[Entry("LISTE.CSV", liste, real_type="text")]),
        Entry("SECRET.DOC", secret, deleted=True, real_type="data"),
    ]


def truth(entries: list[Entry], prefix: str = "") -> list[dict]:
    out = []
    for e in entries:
        path = f"{prefix}/{e.name}"
        if e.directory:
            out.append({"path": path, "type": "directory", "deleted": e.deleted})
            out.extend(truth(e.children, path))
        else:
            out.append(
                {
                    "path": path,
                    "type": "file",
                    "deleted": e.deleted,
                    "size": len(e.data),
                    "real_type": e.real_type,
                    "first_cluster": e.first_cluster,
                    "sha256": hashlib.sha256(e.data).hexdigest(),
                }
            )
    return out


def main(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    entries = tree()
    image = Fat16Builder().build(entries)
    (out_dir / "fat16.raw").write_bytes(image)
    meta = {
        "image": "fat16.raw",
        "filesystem": "FAT16",
        "size": len(image),
        "sha256": hashlib.sha256(image).hexdigest(),
        "cluster_size": CLUSTER,
        "files": truth(entries),
    }
    (out_dir / "fat16.truth.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(f"{out_dir / 'fat16.raw'}  {meta['sha256']}")


if __name__ == "__main__":
    main(Path(sys.argv[1] if len(sys.argv) > 1 else "tests/data"))
