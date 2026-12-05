"""Parcours complet d'un système de fichiers, entrée par entrée, comme `fls -r`.

Chaque entrée (`Node`) porte ce que The Sleuth Kit sait d'elle : nom, adresse
de métadonnées, état (allouée, supprimée, réallouée), taille, horodatages MACB
à la nanoseconde, mode. Sur NTFS, chaque flux de données ($DATA nommé ou non)
et chaque index de répertoire est une entrée distincte, comme dans `fls`.

`fls_line` et `body_line` reproduisent les sorties `fls -r -p` et `fls -r -m /`
de The Sleuth Kit : c'est ce qui permet de comparer ARGUS à l'outil de
référence ligne à ligne. Les entrées « ($FILE_NAME) » du format body (dates de
l'attribut $FILE_NAME de NTFS) ne sont pas produites : ARGUS lit les dates de
$STANDARD_INFORMATION, comme la ligne principale de `fls`.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterator
from dataclasses import dataclass, field

import pytsk3

READ_CHUNK = 1024 * 1024
NAME_TYPE_STR = "-pcdbrlshwvV"  # tsk_fs_name_type_str
META_TYPE_STR = "-rdpcblhswvV"  # tsk_fs_meta_type_str
ATTR_NTFS_DATA = int(pytsk3.TSK_FS_ATTR_TYPE_NTFS_DATA)
ATTR_NTFS_IDXROOT = int(pytsk3.TSK_FS_ATTR_TYPE_NTFS_IDXROOT)
NAME_UNALLOC = int(pytsk3.TSK_FS_NAME_FLAG_UNALLOC)
META_ALLOC = int(pytsk3.TSK_FS_META_FLAG_ALLOC)
DIR_META_TYPES = (int(pytsk3.TSK_FS_META_TYPE_DIR), int(pytsk3.TSK_FS_META_TYPE_VIRT_DIR))
NTFS_TYPES = (int(pytsk3.TSK_FS_TYPE_NTFS),)
MODE_BITS = "rwxrwxrwx"


def _text(value) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="replace")
    return value


def _sanitize(text: str) -> str:
    """Comme tsk_print_sanitized : les caractères de contrôle deviennent « ^ »."""
    return "".join("^" if ord(c) < 0x20 else c for c in text)


@dataclass(frozen=True)
class Node:
    parent: str  # chemin du répertoire parent, sans « / » initial, terminé par « / » (ou vide)
    name: str
    stream: str | None  # nom du flux NTFS affiché (ADS), sinon None
    name_type: int
    meta_type: int | None
    meta_addr: int
    attr_type: int | None
    attr_id: int | None
    name_unalloc: bool
    meta_alloc: bool | None
    size: int
    mode: int
    uid: int
    gid: int
    atime_ns: int
    mtime_ns: int
    ctime_ns: int
    crtime_ns: int
    file: pytsk3.File = field(compare=False, repr=False)

    # --- Propriétés dérivées ---------------------------------------------------

    @property
    def path(self) -> str:
        return f"{self.parent}{self.name}"

    @property
    def display_path(self) -> str:
        return self.path + (f":{self.stream}" if self.stream else "")

    @property
    def inode(self) -> str:
        if self.attr_type is None:
            return str(self.meta_addr)
        return f"{self.meta_addr}-{self.attr_type}-{self.attr_id}"

    @property
    def deleted(self) -> bool:
        return self.name_unalloc

    @property
    def realloc(self) -> bool:
        return self.name_unalloc and bool(self.meta_alloc)

    @property
    def type_letters(self) -> str:
        name_t = NAME_TYPE_STR[self.name_type] if self.name_type < len(NAME_TYPE_STR) else "-"
        if self.meta_type is None:
            meta_t = "-"
        elif self.attr_type == ATTR_NTFS_DATA and self.meta_type == int(pytsk3.TSK_FS_META_TYPE_DIR):
            meta_t = "r"  # flux de données sur un répertoire NTFS : affiché comme un fichier
        else:
            meta_t = META_TYPE_STR[self.meta_type] if self.meta_type < len(META_TYPE_STR) else "-"
        return f"{name_t}/{meta_t}"

    @property
    def is_dir(self) -> bool:
        return self.meta_type in DIR_META_TYPES and self.attr_type != ATTR_NTFS_DATA

    @property
    def is_regular_content(self) -> bool:
        """Entrée dont le contenu est un fichier (ou un flux) lisible."""
        return self.type_letters.endswith("/r")

    # --- Rendus The Sleuth Kit ------------------------------------------------

    def fls_line(self) -> str:
        """Ligne identique à `fls -r -p`."""
        star = "* " if self.name_unalloc else ""
        realloc = "(realloc)" if self.realloc else ""
        return f"{self.type_letters} {star}{self.inode}{realloc}:\t{_sanitize(self.display_path)}"

    def mode_string(self) -> str:
        bits = "".join(c if self.mode & (1 << (8 - i)) else "-" for i, c in enumerate(MODE_BITS))
        return f"{self.type_letters}{bits}"

    def body_line(self) -> str:
        """Ligne au format body de TSK 3 (`fls -r -m /`)."""
        name = "/" + _sanitize(self.display_path)
        if self.name_unalloc:
            name += " (deleted-realloc)" if self.realloc else " (deleted)"
        if self.meta_type is None:
            return f"0|{name}|{self.inode}|{self.type_letters}---------|0|0|0|0|0|0|0"
        times = "|".join(str(t // 1_000_000_000) for t in (self.atime_ns, self.mtime_ns, self.ctime_ns, self.crtime_ns))
        return f"0|{name}|{self.inode}|{self.mode_string()}|{self.uid}|{self.gid}|{self.size}|{times}"

    # --- Contenu --------------------------------------------------------------

    def iter_content(self, strict: bool = True) -> Iterator[bytes]:
        """Contenu tel que TSK le restitue.

        Si TSK s'arrête avant la taille déclarée (flux creux, données non stockées),
        `strict` lève une erreur ; sinon la lecture s'arrête là, comme icat.
        """
        offset = 0
        while offset < self.size:
            want = min(READ_CHUNK, self.size - offset)
            if self.attr_type is None:
                chunk = self.file.read_random(offset, want)
            else:
                chunk = self.file.read_random(offset, want, self.attr_type, self.attr_id)
            if not chunk:
                if strict:
                    raise OSError(f"TSK ne restitue plus rien à partir de l'octet {offset} sur {self.size}")
                return
            yield chunk
            offset += len(chunk)

    def head(self, size: int = 65536) -> bytes:
        if self.size == 0:
            return b""
        want = min(size, self.size)
        if self.attr_type is None:
            return self.file.read_random(0, want)
        return self.file.read_random(0, want, self.attr_type, self.attr_id)

    def read_all(self) -> bytes:
        return b"".join(self.iter_content())

    def sha256(self, strict: bool = True) -> str:
        h = hashlib.sha256()
        for chunk in self.iter_content(strict):
            h.update(chunk)
        return h.hexdigest()


def _ns(meta, name: str) -> int:
    return int(getattr(meta, name) or 0) * 1_000_000_000 + int(getattr(meta, f"{name}_nano", 0) or 0)


def _nodes_for(fs: pytsk3.FS_Info, f: pytsk3.File, parent: str, is_ntfs: bool) -> list[Node]:
    info = f.info
    name = _text(info.name.name)
    meta = info.meta
    if meta is None and int(info.name.meta_addr) != 0:
        # pytsk3 ne charge pas les métadonnées des noms non alloués (fichiers supprimés,
        # orphelins) ; fls le fait. On recharge l'inode pour obtenir le même résultat.
        try:
            f_meta = fs.open_meta(inode=int(info.name.meta_addr))
        except OSError:
            f_meta = None
        if f_meta is not None and f_meta.info.meta is not None:
            meta = f_meta.info.meta
            f = f_meta
    base = dict(
        parent=parent,
        name=name,
        name_type=int(info.name.type),
        meta_addr=int(info.name.meta_addr),
        name_unalloc=bool(int(info.name.flags) & NAME_UNALLOC),
        file=f,
    )
    if meta is None:
        return [Node(**base, stream=None, meta_type=None, attr_type=None, attr_id=None, meta_alloc=None,
                     size=0, mode=0, uid=0, gid=0, atime_ns=0, mtime_ns=0, ctime_ns=0, crtime_ns=0)]
    common = dict(
        base,
        meta_type=int(meta.type),
        meta_alloc=bool(int(meta.flags) & META_ALLOC),
        mode=int(meta.mode),
        # uid_t est non signé dans TSK ; pytsk3 le rend signé sous Windows (-1 au lieu de 4294967295).
        uid=int(meta.uid) & 0xFFFFFFFF,
        gid=int(meta.gid) & 0xFFFFFFFF,
        atime_ns=_ns(meta, "atime"),
        mtime_ns=_ns(meta, "mtime"),
        ctime_ns=_ns(meta, "ctime"),
        crtime_ns=_ns(meta, "crtime"),
    )
    if not is_ntfs:
        return [Node(**common, stream=None, attr_type=None, attr_id=None, size=int(meta.size))]

    # NTFS : une entrée par flux de données et par index racine, comme fls.
    nodes = []
    is_dir_meta = int(meta.type) == int(pytsk3.TSK_FS_META_TYPE_DIR)
    for attr in f:
        a_type = int(attr.info.type)
        a_name = _text(attr.info.name)
        if a_type == ATTR_NTFS_DATA:
            if is_dir_meta and name == "..":
                continue
            stream = a_name if a_name and a_name != "$Data" else None
        elif a_type == ATTR_NTFS_IDXROOT:
            if name in (".", ".."):
                continue
            stream = a_name if a_name and a_name != "$I30" else None
        else:
            continue
        nodes.append(Node(**common, stream=stream, attr_type=a_type, attr_id=int(attr.info.id), size=int(attr.info.size)))
    if not nodes:
        nodes.append(Node(**common, stream=None, attr_type=None, attr_id=None, size=int(meta.size)))
    return nodes


def walk(fs: pytsk3.FS_Info) -> Iterator[Node]:
    """Parcourt tout le système de fichiers, entrées supprimées et virtuelles comprises."""
    is_ntfs = int(fs.info.ftype) in NTFS_TYPES
    seen: list[int] = []

    def _walk(directory: pytsk3.Directory, parent: str) -> Iterator[Node]:
        for f in directory:
            name = _text(f.info.name.name)
            if name in (".", ".."):
                continue
            yield from _nodes_for(fs, f, parent, is_ntfs)
            meta = f.info.meta
            if meta is None or int(meta.type) not in DIR_META_TYPES:
                continue
            addr = int(f.info.name.meta_addr)
            if addr in seen:
                continue
            try:
                sub = fs.open_dir(inode=addr)
            except OSError:
                continue
            seen.append(addr)
            yield from _walk(sub, f"{parent}{name}/")
            seen.pop()

    root = fs.info.root_inum
    seen.append(int(root))
    yield from _walk(fs.open_dir(inode=root), "")
