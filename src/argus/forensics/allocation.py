"""Allocation des blocs d'un système de fichiers : quels blocs sont libres.

pytsk3 n'expose pas le parcours des blocs de The Sleuth Kit. ARGUS relit donc
lui-même les structures d'allocation, en suivant les mêmes règles que TSK 4.15
(`*_block_getflags`), pour que le résultat soit comparable bloc par bloc à
`blkls -l -e` :

- NTFS : fichier $Bitmap (un bit par cluster) ; le bloc TSK est le cluster ;
- FAT12/16/32 : table FAT ; le bloc TSK est le secteur. Les secteurs avant le
  premier cluster (réservés, FAT, répertoire racine FAT12/16) sont alloués, les
  secteurs après le dernier cluster complet sont libres ;
- exFAT : bitmap d'allocation de la racine ; bloc TSK = secteur, comme FAT ;
- ext2/3/4 : bitmap de blocs de chaque groupe, lue telle qu'elle est sur le
  disque (TSK ignore l'indicateur BLOCK_UNINIT) ; le bloc 0 et les blocs avant
  `s_first_data_block` sont alloués.

Un bloc libre n'est pas un bloc vierge : il peut contenir les restes d'un
fichier supprimé, ou avoir été réécrit depuis. L'allocation dit seulement
qu'aucun fichier ne le revendique aujourd'hui.
"""

from __future__ import annotations

import struct
from array import array
from dataclasses import dataclass

import pytsk3

FAT_TYPES = {
    int(pytsk3.TSK_FS_TYPE_FAT12): 12,
    int(pytsk3.TSK_FS_TYPE_FAT16): 16,
    int(pytsk3.TSK_FS_TYPE_FAT32): 32,
}
EXFAT = int(pytsk3.TSK_FS_TYPE_EXFAT)
NTFS = int(pytsk3.TSK_FS_TYPE_NTFS)
EXT_TYPES = {int(pytsk3.TSK_FS_TYPE_EXT2), int(pytsk3.TSK_FS_TYPE_EXT3), int(pytsk3.TSK_FS_TYPE_EXT4)}
NTFS_BITMAP_INODE = 6


class UnsupportedFilesystem(Exception):
    """Système de fichiers dont ARGUS ne sait pas lire l'allocation."""


@dataclass
class AllocationMap:
    """Un octet par bloc, de `first_block` à `last_block` : 1 alloué, 0 libre."""

    block_size: int
    first_block: int
    last_block: int
    alloc: bytearray

    @property
    def block_count(self) -> int:
        return self.last_block - self.first_block + 1

    def is_allocated(self, addr: int) -> bool:
        return bool(self.alloc[addr - self.first_block])

    def allocated_count(self, start: int, length: int) -> int:
        """Nombre de blocs alloués dans [start, start + length)."""
        lo = max(start, self.first_block) - self.first_block
        hi = min(start + length, self.last_block + 1) - self.first_block
        return self.alloc.count(1, lo, hi) if hi > lo else 0

    def free_count(self) -> int:
        return self.alloc.count(0)

    def unallocated_runs(self) -> list[tuple[int, int]]:
        """Plages contiguës de blocs libres : (premier bloc, nombre de blocs)."""
        runs, i, n = [], 0, len(self.alloc)
        while True:
            i = self.alloc.find(0, i)
            if i < 0:
                break
            j = self.alloc.find(1, i)
            j = n if j < 0 else j
            runs.append((self.first_block + i, j - i))
            i = j
        return runs


def _read(img: pytsk3.Img_Info, offset: int, size: int) -> bytes:
    data = img.read(offset, size)
    if len(data) != size:
        raise OSError(f"Lecture incomplète à l'octet {offset} ({len(data)} sur {size})")
    return data


def _expand(cluster_alloc: bytes | bytearray, per_cluster: int) -> bytearray:
    """Un octet par cluster -> un octet par bloc (secteur)."""
    if per_cluster == 1:
        return bytearray(cluster_alloc)
    one, zero = b"\x01" * per_cluster, b"\x00" * per_cluster
    return bytearray(b"".join(one if a else zero for a in cluster_alloc))


def _bits(bitmap: bytes, count: int) -> bytearray:
    """Bitmap (bit de poids faible en premier) -> un octet par élément."""
    table = [bytes((b >> i) & 1 for i in range(8)) for b in range(256)]
    out = bytearray(b"".join(table[b] for b in bitmap))
    if len(out) < count:
        out.extend(b"\x01" * (count - len(out)))  # au-delà du bitmap : réputé alloué
    return out[:count]


# --- FAT12/16/32 ---------------------------------------------------------------------


def _fat_map(img, offset: int, fs: pytsk3.FS_Info, bits: int) -> AllocationMap:
    bs = _read(img, offset, 512)
    ssize, csize = struct.unpack_from("<H", bs, 11)[0], bs[13]
    reserved, numfat, numroot = struct.unpack_from("<HBH", bs, 14)
    sectors = struct.unpack_from("<H", bs, 19)[0] or struct.unpack_from("<I", bs, 32)[0]
    sectperfat = struct.unpack_from("<H", bs, 22)[0] or struct.unpack_from("<I", bs, 36)[0]
    firstdatasect = reserved + sectperfat * numfat
    firstclustsect = firstdatasect + (numroot * 32 + ssize - 1) // ssize
    clustcnt = (sectors - firstclustsect) // csize
    lastclust = 1 + clustcnt

    fat = _read(img, offset + reserved * ssize, sectperfat * ssize)
    if bits == 32:
        entries = array("I", fat[: (lastclust + 1) * 4])
        mask, values = 0x0FFFFFFF, [e & 0x0FFFFFFF for e in entries]
    elif bits == 16:
        entries = array("H", fat[: (lastclust + 1) * 2])
        mask, values = 0xFFFF, list(entries)
    else:
        mask, values = 0xFFF, []
        for c in range(lastclust + 1):
            v = struct.unpack_from("<H", fat, c + (c >> 1))[0]
            values.append((v >> 4) if c & 1 else (v & 0xFFF))
    # Contrôle de TSK : une valeur au-delà du dernier cluster (hors marqueurs) vaut « libre ».
    limit = 0x0FFFFFF7 & mask
    clusters = bytes(0 if (v == 0 or lastclust < v < limit) else 1 for v in values[2 : lastclust + 1])

    first, last = int(fs.info.first_block), int(fs.info.last_block)
    alloc = bytearray(b"\x01" * min(firstclustsect, last + 1))
    alloc += _expand(clusters, csize)
    if len(alloc) < last + 1:
        alloc.extend(b"\x00" * (last + 1 - len(alloc)))  # secteurs hors cluster : libres
    return AllocationMap(ssize, first, last, alloc[first : last + 1])


# --- exFAT ---------------------------------------------------------------------------


def _exfat_map(img, offset: int, fs: pytsk3.FS_Info) -> AllocationMap:
    bs = _read(img, offset, 512)
    ssize = 1 << bs[108]
    csize = 1 << bs[109]
    heap, clustcnt, root_cluster = struct.unpack_from("<III", bs, 88)

    def clust_offset(c: int) -> int:
        return offset + (heap + (c - 2) * csize) * ssize

    root = _read(img, clust_offset(root_cluster), csize * ssize)
    bitmap_cluster = None
    for pos in range(0, len(root), 32):
        etype = root[pos]
        if etype == 0x81 and not (root[pos + 1] & 1):  # bitmap d'allocation (le premier)
            bitmap_cluster = struct.unpack_from("<I", root, pos + 20)[0]
            break
        if etype == 0x00:
            break
    if bitmap_cluster is None:
        raise UnsupportedFilesystem("exFAT : bitmap d'allocation introuvable dans la racine")
    bitmap = _read(img, clust_offset(bitmap_cluster), (clustcnt + 7) // 8)
    clusters = _bits(bitmap, clustcnt)

    first, last = int(fs.info.first_block), int(fs.info.last_block)
    alloc = bytearray(b"\x01" * min(heap, last + 1))
    alloc += _expand(clusters, csize)
    if len(alloc) < last + 1:
        alloc.extend(b"\x00" * (last + 1 - len(alloc)))
    return AllocationMap(ssize, first, last, alloc[first : last + 1])


# --- NTFS ----------------------------------------------------------------------------


def _ntfs_map(fs: pytsk3.FS_Info) -> AllocationMap:
    f = fs.open_meta(inode=NTFS_BITMAP_INODE)
    size = int(f.info.meta.size)
    bitmap = f.read_random(0, size)
    if len(bitmap) != size:
        raise OSError("NTFS : $Bitmap illisible en entier")
    first, last = int(fs.info.first_block), int(fs.info.last_block)
    clusters = _bits(bitmap, last + 1)
    return AllocationMap(int(fs.info.block_size), first, last, clusters[first:])


# --- ext2/3/4 ------------------------------------------------------------------------


def _ext_map(img, offset: int, fs: pytsk3.FS_Info) -> AllocationMap:
    sb = _read(img, offset + 1024, 1024)
    blocks_lo, first_data = struct.unpack_from("<I", sb, 4)[0], struct.unpack_from("<I", sb, 20)[0]
    block_size = 1024 << struct.unpack_from("<I", sb, 24)[0]
    per_group = struct.unpack_from("<I", sb, 32)[0]
    incompat = struct.unpack_from("<I", sb, 96)[0]
    is64 = bool(incompat & 0x80)
    desc_size = struct.unpack_from("<H", sb, 254)[0] if is64 else 32
    blocks = blocks_lo | ((struct.unpack_from("<I", sb, 336)[0] << 32) if is64 else 0)
    groups = (blocks - first_data + per_group - 1) // per_group

    gdt = _read(img, offset + (first_data + 1) * block_size, groups * desc_size)
    first, last = int(fs.info.first_block), int(fs.info.last_block)
    alloc = bytearray(b"\x01" * (last + 1))  # bloc 0 et blocs avant s_first_data_block : alloués
    for g in range(groups):
        d = gdt[g * desc_size : (g + 1) * desc_size]
        bitmap_addr = struct.unpack_from("<I", d, 0)[0]
        if desc_size >= 64:
            bitmap_addr |= struct.unpack_from("<I", d, 0x20)[0] << 32
        base = first_data + g * per_group
        count = min(per_group, last + 1 - base)
        if count <= 0:
            break
        if bitmap_addr > last:
            continue  # TSK ne peut pas lire ce bitmap : il ne qualifie pas ces blocs
        bits = _bits(_read(img, offset + bitmap_addr * block_size, block_size), count)
        alloc[base : base + count] = bits
    alloc[0] = 1
    return AllocationMap(block_size, first, last, alloc[first : last + 1])


# --- Point d'entrée ------------------------------------------------------------------


def read_allocation(img: pytsk3.Img_Info, offset: int, fs: pytsk3.FS_Info) -> AllocationMap:
    """Allocation de chaque bloc du système de fichiers situé à `offset` octets."""
    ftype = int(fs.info.ftype)
    if ftype in FAT_TYPES:
        return _fat_map(img, offset, fs, FAT_TYPES[ftype])
    if ftype == EXFAT:
        return _exfat_map(img, offset, fs)
    if ftype == NTFS:
        return _ntfs_map(fs)
    if ftype in EXT_TYPES:
        return _ext_map(img, offset, fs)
    raise UnsupportedFilesystem(f"Allocation des blocs non prise en charge pour ce système de fichiers (type {ftype})")
