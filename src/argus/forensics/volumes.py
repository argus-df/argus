"""Tables de partitions (MBR, GPT...) et systèmes de fichiers qu'elles contiennent.

Le rendu `mmls_line` reproduit la sortie de `mmls` (The Sleuth Kit) pour que
la liste des partitions d'ARGUS soit comparable, ligne à ligne, à l'outil de
référence.
"""

from __future__ import annotations

from dataclasses import dataclass

import pytsk3

VS_TYPES = {
    int(pytsk3.TSK_VS_TYPE_DOS): "DOS Partition Table",
    int(pytsk3.TSK_VS_TYPE_BSD): "BSD Disk Label",
    int(pytsk3.TSK_VS_TYPE_SUN): "Sun VTOC",
    int(pytsk3.TSK_VS_TYPE_MAC): "Mac Partition Map",
    int(pytsk3.TSK_VS_TYPE_GPT): "GUID Partition Table (EFI)",
}

FS_TYPES = {
    int(pytsk3.TSK_FS_TYPE_FAT12): "FAT12",
    int(pytsk3.TSK_FS_TYPE_FAT16): "FAT16",
    int(pytsk3.TSK_FS_TYPE_FAT32): "FAT32",
    int(pytsk3.TSK_FS_TYPE_EXFAT): "exFAT",
    int(pytsk3.TSK_FS_TYPE_NTFS): "NTFS",
    int(pytsk3.TSK_FS_TYPE_EXT2): "Ext2",
    int(pytsk3.TSK_FS_TYPE_EXT3): "Ext3",
    int(pytsk3.TSK_FS_TYPE_EXT4): "Ext4",
    int(pytsk3.TSK_FS_TYPE_HFS): "HFS",
    int(pytsk3.TSK_FS_TYPE_ISO9660): "ISO9660",
    int(pytsk3.TSK_FS_TYPE_APFS): "APFS",
    int(pytsk3.TSK_FS_TYPE_FFS1): "UFS 1",
    int(pytsk3.TSK_FS_TYPE_FFS2): "UFS 2",
    int(pytsk3.TSK_FS_TYPE_YAFFS2): "YAFFS2",
}

ALLOC, UNALLOC, META = "allouee", "non_allouee", "meta"


@dataclass(frozen=True)
class Partition:
    addr: int  # numéro de ligne dans mmls
    slot: str  # « Meta », « ------- » ou « 000:000 »
    start: int  # en secteurs
    length: int  # en secteurs
    description: str
    kind: str  # allouee | non_allouee | meta
    sector_size: int

    @property
    def offset(self) -> int:
        return self.start * self.sector_size

    def mmls_line(self) -> str:
        end = self.start + self.length - 1
        return f"{self.addr:03d}:  {self.slot:<8}  {self.start:010d}   {end:010d}   {self.length:010d}   {self.description}"


@dataclass(frozen=True)
class VolumeSystem:
    vs_type: str | None  # None : pas de table de partitions (système de fichiers seul)
    sector_size: int
    partitions: list[Partition]


def _slot(part, kind: str) -> str:
    """Colonne « Slot » de mmls : dépend de la présence d'un numéro de table et d'emplacement."""
    table, slot = int(part.table_num), int(part.slot_num)
    if kind == META:
        return "Meta"
    if slot == -1:
        return "-------"
    if table == -1:
        return f"{slot:03d}"
    return f"{table:03d}:{slot:03d}"


def read_volume_system(img: pytsk3.Img_Info) -> VolumeSystem:
    try:
        vs = pytsk3.Volume_Info(img)
    except OSError:
        return VolumeSystem(None, 512, [])
    sector = vs.info.block_size
    parts = []
    for part in vs:
        flags = int(part.flags)
        if flags & int(pytsk3.TSK_VS_PART_FLAG_META):
            kind = META
        elif flags & int(pytsk3.TSK_VS_PART_FLAG_ALLOC):
            kind = ALLOC
        else:
            kind = UNALLOC
        desc = part.desc.decode("utf-8", errors="replace") if isinstance(part.desc, bytes) else str(part.desc)
        parts.append(Partition(part.addr, _slot(part, kind), part.start, part.len, desc, kind, sector))
    return VolumeSystem(VS_TYPES.get(int(vs.info.vstype), f"type {int(vs.info.vstype)}"), sector, parts)


def open_fs(img: pytsk3.Img_Info, offset: int) -> tuple[pytsk3.FS_Info | None, str | None, str | None]:
    """Ouvre le système de fichiers à `offset` octets. Renvoie (fs, type, erreur)."""
    try:
        fs = pytsk3.FS_Info(img, offset=offset)
    except OSError as exc:
        return None, None, f"Système de fichiers non reconnu : {exc}"
    ftype = int(fs.info.ftype)
    return fs, FS_TYPES.get(ftype, f"type {ftype}"), None
