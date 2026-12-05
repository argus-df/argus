"""Parcours d'un système de fichiers via The Sleuth Kit."""

from __future__ import annotations

import hashlib
from collections.abc import Iterator
from dataclasses import dataclass

import pytsk3

READ_CHUNK = 1024 * 1024


@dataclass(frozen=True)
class FsEntry:
    path: str
    is_dir: bool
    deleted: bool
    size: int
    meta_addr: int
    file: pytsk3.File

    def read_all(self) -> bytes:
        return b"".join(self.iter_content())

    def iter_content(self) -> Iterator[bytes]:
        offset = 0
        while offset < self.size:
            chunk = self.file.read_random(offset, min(READ_CHUNK, self.size - offset))
            if not chunk:
                break
            yield chunk
            offset += len(chunk)

    def sha256(self) -> str:
        h = hashlib.sha256()
        for chunk in self.iter_content():
            h.update(chunk)
        return h.hexdigest()


def iter_entries(fs: pytsk3.FS_Info, path: str = "/") -> Iterator[FsEntry]:
    """Parcourt récursivement l'arborescence, fichiers supprimés compris.

    Les fichiers virtuels de TSK ($MBR, $FAT1, $OrphanFiles...) et les
    entrées de nom de volume sont ignorés.
    """
    for f in fs.open_dir(path):
        name = f.info.name.name.decode("utf-8", errors="replace")
        if name in (".", "..") or f.info.meta is None:
            continue
        if name.startswith("$") or f.info.meta.type == pytsk3.TSK_FS_META_TYPE_VIRT:
            continue
        if f.info.name.type == pytsk3.TSK_FS_NAME_TYPE_UNDEF and "Volume Label" in name:
            continue
        if "(Volume Label Entry)" in name:
            continue
        full = f"{path.rstrip('/')}/{name}"
        is_dir = f.info.meta.type == pytsk3.TSK_FS_META_TYPE_DIR
        deleted = bool(f.info.name.flags & pytsk3.TSK_FS_NAME_FLAG_UNALLOC)
        yield FsEntry(full, is_dir, deleted, 0 if is_dir else f.info.meta.size, f.info.meta.addr, f)
        if is_dir and not deleted:
            yield from iter_entries(fs, full)
