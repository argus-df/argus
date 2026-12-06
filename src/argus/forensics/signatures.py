"""Type réel d'un fichier par sa signature, et cohérence avec son extension.

Règles de décision, volontairement prudentes :
- une signature binaire forte (JPEG, PDF, ZIP...) dont l'extension n'est pas
  une extension connue de ce type rend l'extension « incohérente » ;
- un fichier sans signature reconnue dont l'extension annonce un format à
  signature forte (un « .pdf » qui ne commence pas par %PDF) est aussi
  incohérent ;
- le texte et les contenus inconnus ne permettent pas d'autre conclusion ;
  une extension générique (.bin, .dat...) non plus ; un fichier vide n'est
  jamais jugé.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass
from pathlib import PurePosixPath

TEXT_EXTENSIONS = {
    "txt", "csv", "tsv", "log", "md", "xml", "json", "html", "htm", "ini", "cfg", "conf", "yaml", "yml",
    "py", "js", "css", "sql", "sh", "bat", "ps1", "c", "h", "java", "srt", "vcf", "ics", "eml", "nfo", "rtf",
}  # fmt: skip

# type -> extensions attendues
EXTENSIONS: dict[str, set[str]] = {
    "jpeg": {"jpg", "jpeg", "jpe", "jfif"},
    "png": {"png"},
    "gif": {"gif"},
    "tiff": {"tif", "tiff", "dng", "nef", "cr2", "arw"},
    "webp": {"webp"},
    "pdf": {"pdf"},
    "docx": {"docx", "docm", "dotx", "dotm"},
    "xlsx": {"xlsx", "xlsm", "xltx", "xltm"},
    "pptx": {"pptx", "pptm", "potx", "ppsx"},
    "odf": {"odt", "ods", "odp", "odg"},
    "zip": {"zip", "jar", "apk", "epub", "kmz", "xpi", "ipa"},
    "ole2": {"doc", "xls", "ppt", "msg", "msi", "dot", "xlt", "pot", "vsd", "pub"},
    "gzip": {"gz", "tgz"},
    "7z": {"7z"},
    "rar": {"rar"},
    "sqlite": {"sqlite", "sqlite3", "db", "db3"},
    "pe": {"exe", "dll", "sys", "scr", "ocx", "cpl", "efi", "drv", "mui"},
    "elf": {"", "so", "elf", "o", "ko"},
    "mp4": {"mp4", "m4a", "m4v", "mov", "3gp", "heic", "heif", "avif"},
    "mp3": {"mp3"},
    "wav": {"wav"},
    "avi": {"avi"},
    "ogg": {"ogg", "oga", "ogv", "opus"},
    "flac": {"flac"},
    "rtf": {"rtf"},
}

# Extensions génériques : elles n'annoncent aucun format, donc ne permettent aucune conclusion.
GENERIC_EXTENSIONS = {"bin", "dat", "tmp", "raw", "img", "dump", "dmp", "bak", "old", "out"}

STRONG_EXTENSIONS = {ext: kind for kind, exts in EXTENSIONS.items() for ext in exts if ext}

# Fichier $I de la corbeille Windows : il garde l'extension du fichier supprimé.
RECYCLE_INFO = re.compile(r"^\$I[0-9A-Za-z]{6}(\.|$)")


@dataclass(frozen=True)
class TypeVerdict:
    kind: str  # type réel : jpeg, pdf, texte, vide, inconnu...
    extension: str
    coherent: bool | None  # None : pas de conclusion possible
    reason: str


def _zip_names(head: bytes) -> list[str]:
    """Noms des premières entrées d'une archive ZIP, lus dans les en-têtes locaux."""
    names, pos = [], 0
    while pos + 30 <= len(head) and head[pos : pos + 4] == b"PK\x03\x04" and len(names) < 50:
        flags, = struct.unpack_from("<H", head, pos + 6)
        csize, = struct.unpack_from("<I", head, pos + 18)
        nlen, xlen = struct.unpack_from("<HH", head, pos + 26)
        names.append(head[pos + 30 : pos + 30 + nlen].decode("utf-8", errors="replace"))
        if flags & 0x08:  # taille connue seulement après les données : arrêt
            break
        pos += 30 + nlen + xlen + csize
    return names


def _zip_kind(head: bytes) -> str:
    names = _zip_names(head)
    if any(n.startswith("word/") for n in names):
        return "docx"
    if any(n.startswith("xl/") for n in names):
        return "xlsx"
    if any(n.startswith("ppt/") for n in names):
        return "pptx"
    if names and names[0] == "mimetype" and b"application/vnd.oasis.opendocument" in head[:200]:
        return "odf"
    return "zip"


def _looks_like_text(head: bytes) -> bool:
    if b"\x00" in head:
        return False
    try:
        head.decode("utf-8")
        return True
    except UnicodeDecodeError as exc:
        # Une coupure au milieu d'un caractère en fin de bloc n'est pas une erreur.
        return exc.start >= len(head) - 3


def identify(head: bytes) -> str:
    """Type réel d'après les premiers octets (64 Kio suffisent)."""
    if not head:
        return "vide"
    if head.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if head[:6] in (b"GIF87a", b"GIF89a"):
        return "gif"
    if head[:4] in (b"II*\x00", b"MM\x00*"):
        return "tiff"
    if head.startswith(b"%PDF-"):
        return "pdf"
    if head.startswith(b"PK\x03\x04"):
        return _zip_kind(head)
    if head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole2"
    if head.startswith(b"\x1f\x8b"):
        return "gzip"
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    if head.startswith(b"Rar!\x1a\x07"):
        return "rar"
    if head.startswith(b"SQLite format 3\x00"):
        return "sqlite"
    if head.startswith(b"\x7fELF"):
        return "elf"
    if head.startswith(b"MZ") and len(head) >= 64:
        pe_off, = struct.unpack_from("<I", head, 60)
        if head[pe_off : pe_off + 4] == b"PE\x00\x00":
            return "pe"
    if head[4:8] == b"ftyp":
        return "mp4"
    if head.startswith(b"ID3"):
        return "mp3"
    if head.startswith(b"RIFF") and len(head) >= 12:
        return {b"WAVE": "wav", b"AVI ": "avi", b"WEBP": "webp"}.get(head[8:12], "inconnu")
    if head.startswith(b"OggS"):
        return "ogg"
    if head.startswith(b"fLaC"):
        return "flac"
    if head.startswith(b"{\\rtf"):
        return "rtf"
    if _looks_like_text(head):
        return "texte"
    return "inconnu"


def extension_of(name: str) -> str:
    suffix = PurePosixPath(name).suffix
    return suffix[1:].lower() if suffix else ""


def verdict(name: str, head: bytes) -> TypeVerdict:
    kind = identify(head)
    ext = extension_of(name)
    if kind == "vide":
        return TypeVerdict(kind, ext, None, "Fichier vide.")
    if RECYCLE_INFO.match(name) and kind == "inconnu":
        return TypeVerdict(kind, ext, None, "Fiche $I de la corbeille Windows : l'extension est celle du fichier supprimé.")
    if ext in GENERIC_EXTENSIONS:
        return TypeVerdict(kind, ext, None, f"Extension générique .{ext} : pas de conclusion.")
    if kind in EXTENSIONS:
        if ext in EXTENSIONS[kind]:
            return TypeVerdict(kind, ext, True, f"Signature {kind}, extension .{ext} attendue.")
        shown = f".{ext}" if ext else "aucune extension"
        return TypeVerdict(kind, ext, False, f"Signature {kind} mais {shown}.")
    if ext in STRONG_EXTENSIONS:
        return TypeVerdict(kind, ext, False, f"Extension .{ext} ({STRONG_EXTENSIONS[ext]}) sans la signature attendue.")
    if kind == "texte":
        return TypeVerdict(kind, ext, True if ext in TEXT_EXTENSIONS else None, "Contenu texte.")
    return TypeVerdict(kind, ext, None, "Signature non reconnue.")
