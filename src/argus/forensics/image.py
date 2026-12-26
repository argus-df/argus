"""Ouverture d'images disque en lecture seule (RAW et E01) pour The Sleuth Kit."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pyewf
import pytsk3

EWF_SUFFIXES = {".e01", ".ex01", ".s01", ".l01"}


class EwfImgInfo(pytsk3.Img_Info):
    """Expose une image EWF (E01) à pytsk3 au travers de pyewf."""

    def __init__(self, ewf_handle: pyewf.handle) -> None:
        self._ewf = ewf_handle
        super().__init__(url="", type=pytsk3.TSK_IMG_TYPE_EXTERNAL)

    def close(self) -> None:
        self._ewf.close()

    def read(self, offset: int, size: int) -> bytes:
        self._ewf.seek(offset)
        return self._ewf.read(size)

    def get_size(self) -> int:
        return self._ewf.get_media_size()


def is_ewf(path: Path) -> bool:
    return path.suffix.lower() in EWF_SUFFIXES


def open_image(path: str | Path) -> pytsk3.Img_Info:
    """Ouvre une image RAW ou E01 en lecture seule.

    pytsk3 et pyewf n'ouvrent les images qu'en lecture : aucune écriture
    n'est possible sur la preuve par ce chemin.
    """
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(path)
    if is_ewf(path):
        handle = pyewf.handle()
        handle.open(pyewf.glob(str(path)))
        return EwfImgInfo(handle)
    return pytsk3.Img_Info(str(path))


def ewf_stored_hashes(path: str | Path) -> dict[str, str]:
    """Empreintes stockées dans le conteneur E01 au moment de l'acquisition."""
    handle = pyewf.handle()
    handle.open(pyewf.glob(str(path)))
    try:
        return {k.lower(): v for k, v in handle.get_hash_values().items()}
    finally:
        handle.close()


def ewf_content_digests(path: str | Path) -> tuple[int, str]:
    """Taille et SHA-256 du CONTENU réel d'un conteneur E01, relu bloc à bloc via pyewf.

    Vérifie une acquisition E01 sans se fier à l'empreinte inscrite par ewfacquire :
    celui-ci inscrit l'empreinte de la source même lorsqu'il tronque la fin d'un fichier
    non multiple de 512 octets, de sorte qu'une vérification qui ne lirait que cette
    empreinte ne détecterait pas la perte. On relit donc le support décodé et on compare
    taille et empreinte à la source.
    """
    handle = pyewf.handle()
    handle.open(pyewf.glob(str(path)))
    try:
        size = handle.get_media_size()
        sha, lu = hashlib.sha256(), 0
        handle.seek(0)
        while lu < size:
            bloc = handle.read(min(4 * 1024 * 1024, size - lu))
            if not bloc:
                break
            sha.update(bloc)
            lu += len(bloc)
    finally:
        handle.close()
    return lu, sha.hexdigest()
