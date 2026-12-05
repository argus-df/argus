"""Empreintes SHA-256 et SHA-512 calculées en un seul passage."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path

CHUNK = 4 * 1024 * 1024


@dataclass(frozen=True)
class Digests:
    size: int
    sha256: str
    sha512: str


def hash_files(paths: list[Path]) -> Digests:
    """Empreintes du flux formé par les fichiers mis bout à bout, dans l'ordre donné.

    Pour un E01 en plusieurs segments, c'est l'empreinte du conteneur tel qu'il
    est stocké ; l'empreinte du support d'origine est celle qu'ewfacquire a
    inscrite dans le conteneur.
    """
    h256, h512, size = hashlib.sha256(), hashlib.sha512(), 0
    for path in paths:
        with open(path, "rb") as f:
            while chunk := f.read(CHUNK):
                h256.update(chunk)
                h512.update(chunk)
                size += len(chunk)
    return Digests(size=size, sha256=h256.hexdigest(), sha512=h512.hexdigest())
