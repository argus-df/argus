"""Corbeille Windows (EF-33) : fichiers $I (informations) et $R (contenu).

Quand un fichier est mis à la corbeille, Windows le renomme en `$R` + six
caractères + extension d'origine, et écrit à côté un petit fichier `$I` portant
le même suffixe. Le `$I` donne le chemin d'origine, la taille et la date de
suppression (FILETIME, en UTC) :

- version 1 (Vista à 8.1) : 8 octets version, 8 taille, 8 date, 520 octets de
  chemin UTF-16 de longueur fixe ;
- version 2 (Windows 10 et suivants) : 8 version, 8 taille, 8 date, 4 octets de
  longueur du chemin (en caractères, zéro final compris), puis le chemin UTF-16.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass

FILETIME_EPOCH = 11_644_473_600  # secondes entre 1601-01-01 et 1970-01-01
INFO_NAME = re.compile(r"^\$I([0-9A-Za-z]{6})(\.[^\\/]*)?$")
MAX_INFO_BYTES = 4096


@dataclass(frozen=True)
class RecycleInfo:
    version: int
    original_path: str
    size: int
    deleted_at_ns: int  # nanosecondes depuis 1970, UTC


def is_info_name(name: str) -> bool:
    return bool(INFO_NAME.match(name))


def content_name(info_name: str) -> str:
    """Nom du fichier $R associé à un fichier $I."""
    return "$R" + info_name[2:]


def in_recycle_bin(path: str) -> bool:
    return path.lower().startswith(("$recycle.bin/", "recycler/", "recycled/"))


def parse(data: bytes) -> RecycleInfo | None:
    """Lit un fichier $I. Renvoie None si le contenu n'en a pas la forme."""
    if len(data) < 24:
        return None
    version, size, filetime = struct.unpack_from("<QqQ", data, 0)
    if version == 1:
        raw = data[24 : 24 + 520]
    elif version == 2:
        if len(data) < 28:
            return None
        chars = struct.unpack_from("<I", data, 24)[0]
        if chars == 0 or 28 + chars * 2 > len(data):
            return None
        raw = data[28 : 28 + chars * 2]
    else:
        return None
    try:
        path = raw.decode("utf-16-le").split("\x00", 1)[0]
    except UnicodeDecodeError:
        return None
    if not path or size < 0:
        return None
    ticks = filetime  # unités de 100 ns depuis 1601
    deleted_at_ns = ticks * 100 - FILETIME_EPOCH * 1_000_000_000
    return RecycleInfo(version, path, size, deleted_at_ns)
